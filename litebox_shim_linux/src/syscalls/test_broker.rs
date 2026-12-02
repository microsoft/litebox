// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! In-process broker setup for the Linux shim's unit tests.
//!
//! The broker core and its mutable in-memory fs are process-wide. The repository's supported
//! `cargo nextest` runner isolates each test in its own process.
//!
//! On Linux, IP sockets are backed by host sockets. Guests share a private
//! network and reach host-loopback TCP services through
//! [`HOST_GATEWAY_IPV4_ADDRESS`].

extern crate std;

use alloc::{sync::Arc, vec};
use core::convert::Infallible;
use std::sync::OnceLock;

use litebox_broker_core::{
    BrokerCoreLimits, CallerCredential, DestinationPortRange, DestinationRule, Ipv4Cidr,
    ObjectRights, PolicyEngine, SocketPolicy,
    fs::{in_mem::InitialNode, resolver::Resolver},
    random::{RandomProvider, RandomProviderError},
    socket::HOST_GATEWAY_IPV4_ADDRESS,
    stdio::{StdioProvider as _, StdioStream},
    test_support::{self, FailingRandomProvider, TestBrokerBuilder, TestStdioProvider},
};
use litebox_broker_host::{
    BrokerHostError, default_host_names,
    test_support::{InProcessBrokerChannel, InProcessBrokerSetup},
};
use litebox_broker_local::BrokerLocal;
use litebox_broker_protocol::{
    fs::{FileMode, FileUser},
    socket::{Ipv4Address, Port},
};
use litebox_broker_transport::channel::LocalCallChannel;

use crate::syscalls::tests::TestPlatform;

pub(crate) const MAX_TEST_BROKER_REFERENCES: usize = 64;

/// The byte the test broker's random provider fills every buffer with.
pub(crate) const TEST_RANDOM_BYTE: u8 = 0x5a;

/// Deterministic random source, so that tests can tell the broker's randomness and need it to
/// succeed, as signing shared memory IDs does.
struct FixedRandomProvider;

impl RandomProvider for FixedRandomProvider {
    fn fill(&self, output: &mut [u8]) -> core::result::Result<(), RandomProviderError> {
        output.fill(TEST_RANDOM_BYTE);
        Ok(())
    }
}

static BROKER: OnceLock<TestBroker> = OnceLock::new();

struct TestBroker {
    broker: test_support::TestBroker,
    stdio: Arc<TestStdioProvider>,
}

/// Returns the standard-I/O provider of the process-wide test broker.
///
/// Standard input stays open, so reads wait for [`TestStdioProvider::push_input`].
pub(crate) fn stdio() -> &'static TestStdioProvider {
    &BROKER
        .get()
        .expect("the test broker must be initialized")
        .stdio
}

/// Returns a LiteBox connected to the process-wide test broker.
pub(crate) fn litebox(platform: &'static TestPlatform) -> (litebox::LiteBox<TestPlatform>, i32) {
    litebox_with_limits(
        platform,
        BrokerCoreLimits::new(
            MAX_TEST_BROKER_REFERENCES,
            BrokerCoreLimits::DEFAULT.max_total_pipe_capacity,
        ),
    )
}

/// Returns a LiteBox connected to the process-wide test broker with explicit limits.
pub(crate) fn litebox_with_limits(
    platform: &'static TestPlatform,
    limits: BrokerCoreLimits,
) -> (litebox::LiteBox<TestPlatform>, i32) {
    litebox_with_channel(platform, limits, |channel| channel)
}

pub(crate) fn litebox_with_channel<Channel>(
    platform: &'static TestPlatform,
    limits: BrokerCoreLimits,
    wrap_channel: impl FnOnce(InProcessBrokerChannel) -> Channel,
) -> (litebox::LiteBox<TestPlatform>, i32)
where
    Channel: LocalCallChannel<Error = BrokerHostError<Infallible>> + Send + Sync + 'static,
{
    let TestBroker { broker, stdio } = test_broker(limits);
    let root = broker
        .create_process_with_terminal(CallerCredential::Unauthenticated, stdio.terminal())
        .expect("the test broker must create a root process");
    connect(platform, root, wrap_channel)
}

/// Returns a LiteBox connected to a new process of the process-wide test broker, and that
/// process.
pub(crate) fn litebox_and_process(
    platform: &'static TestPlatform,
) -> (
    litebox::LiteBox<TestPlatform>,
    i32,
    Arc<litebox_broker_core::BrokerProcess>,
) {
    let TestBroker { broker, stdio } = test_broker(BrokerCoreLimits::DEFAULT);
    let root = broker
        .create_process_with_terminal(CallerCredential::Unauthenticated, stdio.terminal())
        .expect("the test broker must create a root process");
    let (litebox, process_id) = connect(platform, Arc::clone(&root), |channel| channel);
    (litebox, process_id, root)
}

/// Returns a LiteBox connected to a new child of `parent` that inherits its address space, as a
/// native fork child does.
pub(crate) fn forked_litebox(
    platform: &'static TestPlatform,
    parent: &litebox_broker_core::BrokerProcess,
) -> (litebox::LiteBox<TestPlatform>, i32) {
    let child = parent
        .allocate_child_process(litebox_broker_protocol::process::AllocateChildRequest {
            inherit_address_space: true,
            ..Default::default()
        })
        .expect("the test broker must allocate a child")
        .own_process_id;
    let child = parent
        .take_child_process(child)
        .expect("the test broker must hand over the child");
    // Tests open the child's standard streams afresh.
    for number in 0..3 {
        let _ = child.close_fd(number);
    }
    connect(platform, child, |channel| channel)
}

fn connect<Channel>(
    platform: &'static TestPlatform,
    process: Arc<litebox_broker_core::BrokerProcess>,
    wrap_channel: impl FnOnce(InProcessBrokerChannel) -> Channel,
) -> (litebox::LiteBox<TestPlatform>, i32)
where
    Channel: LocalCallChannel<Error = BrokerHostError<Infallible>> + Send + Sync + 'static,
{
    let setup = InProcessBrokerSetup::new(process);
    let readiness = setup.readiness_sink();
    let (broker_local, _startup, ()) = BrokerLocal::negotiate(setup, |setup| {
        let memory = setup.shared_memory();
        Ok((wrap_channel(setup.activate()), memory, ()))
    })
    .expect("the test broker must negotiate");
    let process_id =
        i32::try_from(broker_local.process_id().0).expect("process ID must fit Linux pid_t");
    let litebox = litebox::LiteBox::new_with_broker_local(platform, broker_local);
    readiness.attach(litebox.broker_notification_dispatcher());
    (litebox, process_id)
}

fn test_broker(limits: BrokerCoreLimits) -> &'static TestBroker {
    BROKER.get_or_init(|| {
        let root = InitialNode::Directory {
            mode: FileMode::RWXU | FileMode::RWXG | FileMode::RWXO,
            owner: FileUser::ROOT,
        };
        let stdio = Arc::new(
            TestStdioProvider::default()
                .with_open_input()
                .with_terminal(StdioStream::Stdout),
        );
        let devices_stdio = Arc::clone(&stdio);
        let fs = litebox_broker_core::fs::composer::Composer::<TestPlatform>::builder()
            .mount("/", |allocator| {
                litebox_broker_core::fs::in_mem::InMem::<TestPlatform>::new_initialized(
                    vec![("/", root)],
                    allocator,
                )
            })
            .mount("/dev", |allocator| {
                litebox_broker_core::fs::devices::Devices::new(
                    allocator,
                    devices_stdio,
                    Arc::new(FailingRandomProvider),
                )
            })
            .build()
            .expect("the test filesystem must be valid");
        #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
        let socket_provider = litebox_broker_userland::socket::UserlandSocketProvider::new(
            limits.max_sockets,
            limits.max_sockets_per_process,
        )
        .expect("the test socket provider must start");
        let socket_policy = SocketPolicy::guest_network()
            .with_tcp_destination_rules(&[DestinationRule::new(
                CallerCredential::Unauthenticated,
                Ipv4Cidr::new(Ipv4Address(HOST_GATEWAY_IPV4_ADDRESS.octets()), 32)
                    .expect("the gateway CIDR must be valid"),
                DestinationPortRange::new(Port(1), Port(u16::MAX))
                    .expect("the gateway port range must be valid"),
            )])
            .expect("the test socket policy must be valid");
        let builder = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true)
                .with_socket_policy(socket_policy),
        )
        .with_limits(limits)
        .with_random_provider(Arc::new(FixedRandomProvider))
        .with_file_service(Arc::new(Resolver::<TestPlatform, _>::new(fs)))
        .with_host_names(default_host_names());
        #[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
        let builder = builder.with_socket_provider(Arc::new(socket_provider));
        let broker = builder
            .build()
            .expect("a test process may build only one broker core");
        TestBroker { broker, stdio }
    })
}
