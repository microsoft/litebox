// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The LiteBox VM kernel's broker, like `litebox_broker_userland` for hosted
//! runners: [`Broker`] is the kernel's, and each runner process has an
//! [`Association`] with it (see `litebox_common_vm_abi`, Broker). Requests and
//! responses are in the control ring, payloads in the shared buffers: both
//! pinned (the shared buffers populated as they are accessed), and accessed
//! through the kernel's mapping, from any CPU, in any address space.
//!
//! Files are the devices under `/dev`, with standard streams on the
//! runner's [`stdio::Console`], those of an optional root, writable as the
//! userland broker's ([`Config::root`]), and host directories, read-only or
//! writable ([`Config::shares`]).
//! Timers are on the kernel clock. IPv4 TCP and UDP
//! sockets are `litebox_broker_smoltcp`'s, which mediates their traffic:
//! between runner processes directly, and, with the runner's [`Network`]
//! device ([`Config::network`]), to the outside on smoltcp, as
//! [`Config::socket_policy`] allows, and from it, at [`Config::publishing`]'s
//! ports.
//! With the runner's socket device ([`Config::vsock`]), vsock sockets are
//! [`litebox_broker_core::vsock_socket::transport`]'s; without it, they
//! cannot be created. Readiness (e.g., of standard input, a timer's expiry,
//! or sockets) goes to the association's notification ring.
//!
//! The kernel never takes the broker's locks, nor runs or drops broker state.
//!
//! A process can start a child process (`StartChild`). Its association queues a
//! [`PendingRunnerAssociation`] ([`Association::take_pending_associations`]),
//! for which the kernel creates a runner process and associates it
//! ([`BrokerHandle::associate`]); the child's handshake returns its startup
//! data. It can also start one with an existing runner
//! (`StartChildWithExistingRunner`): a process clone it made (see
//! `litebox_common_vm_abi`, `CloneKind::Process`), which the kernel associated
//! as it made it ([`BrokerHandle::associate_clone`]). The child's queued
//! association names the clone ([`PendingRunnerAssociation::clone_to_adopt`]),
//! which the kernel adopts as the child's runner ([`Association::adopt`]).
//! Memory images (`WriteChildMemory`) are not supported.
//!
//! When a process ends ([`Association::exited`]), its association ends and
//! its broker process exits, releasing what it holds (e.g., pipe ends).
//!
//! A process the kernel starts on its own (a root) has no parent, as in the
//! userland broker.
//!
//! # `policy`
//!
//! The socket policy and the published ports ([`policy::parse`]), a rule a
//! line:
//!
//! ```text
//! egress tcp 10.0.2.100/32:7
//! egress udp 10.0.2.3/32:53
//! publish tcp 80
//! ingress tcp 10.0.2.1/32
//! ```
//!
//! - `egress tcp|udp CIDR:PORT[-PORT]`, as the userland broker's
//!   `--allow-tcp-destination` and `--allow-udp-destination`, allows a
//!   destination beyond the guest network; at most
//!   [`litebox_broker_core::MAX_DESTINATION_RULES`] a protocol.
//! - `publish tcp|udp PORT` publishes the guest port `PORT` to the network
//!   device's clients, as the userland broker's `--publish` does a host
//!   port's; the VMM forwards a host port to it. On a directly attached
//!   network, `*` in place of `PORT` serves all TCP listeners or explicitly
//!   bound UDP sockets, still subject to `ingress`.
//! - `ingress tcp|udp CIDR`, as the userland broker's `--allow-tcp-source`
//!   and `--allow-udp-source`, admits the published ports' clients from
//!   `CIDR`, as the network device shows them.
//! - `intercept outbound PORT` diverts non-loopback TCP connections from other mount views
//!   while the proxy listens on loopback at `PORT`. Otherwise `egress` applies directly.
//!   The proxy's own connections always follow `egress`.
//! - `intercept inbound PORT` diverts admitted external TCP clients of other published ports
//!   while the proxy listens on the guest IP or wildcard at `PORT`. Subsequent
//!   `intercept exclude PORT` rules bypass the proxy for those destination ports.
//!
//! Both directions fail open when the proxy isn't listening. Interception alone cannot
//! enforce mutual TLS or authorization.
//!
//! Empty lines are ignored; others are rejected.
//!
//! # `binds`
//!
//! The directories of [`Config::shares`]' exports mounted ([`share::parse`]):
//! for each, a tag, a directory, a path and `ro` (read-only) or `rw`
//! (writable), each ended by a NUL, which no path holds, so that they hold any
//! other character, e.g., with `\0` for NUL:
//!
//! ```text
//! share\0/0\0/mnt/host/0\0rw\0share\0/\0/mnt/host\0ro\0
//! ```
//!
//! mounts all of the share `share` at `/mnt/host`, read-only, but its `/0`
//! writable.
//! The paths are absolute and normalized, the latter neither `/` nor in
//! `/dev` or `/proc`, which the broker serves, and each bind's own. A
//! directory below another bind's of its share is mounted at its place there,
//! as on the host, so that no directory is two backends'. Without `binds`, no
//! share is mounted.
//!
//! Records of three fields, without `ro` or `rw`, and other overlapping binds
//! of one share, which earlier payloads held, are refused: a payload built
//! outside this repository needs the fourth field, and each directory bound
//! once.

#![cfg(target_arch = "x86_64")]
#![no_std]
// Increase the recursion limit for deep type checks.
#![recursion_limit = "256"]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

mod inbox;
mod lanes;
mod memory;
pub mod objects;
pub mod policy;
mod providers;
mod readiness;
mod serving;
pub mod share;
pub mod shared_memory;
pub mod stdio;
mod timers;

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::Cell;
use core::convert::Infallible;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use inbox::{Mismatches, Watched};
use litebox_broker_core::readiness::ReadinessSink;
use litebox_broker_core::{
    BrokerCore, BrokerError, BrokerProcess, CallerCredential, ChildImage, ProcessImage,
    SocketPolicy, fs::FileService, job::Job, pid_namespace::PidNamespace,
};
use litebox_broker_host::{
    BrokerHostAssociation, BrokerHostError, ProcessLauncher, default_host_names,
    handle_process_operation,
};
use litebox_broker_protocol::message::{
    BrokerHandshakeRequest, BrokerHandshakeResponse, BrokerRequest, BrokerResponse,
};
use litebox_broker_protocol::process::ProcessStartupData;
use litebox_broker_protocol::process::{
    CpuTime, PidNamespaceOptions, ProcessExitStatus, ResourceKind, ResourceLimit,
};
use litebox_broker_protocol::security::RootSecurity;
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_LAYOUT, SHARED_BUFFER_POOL_SIZE};
use litebox_broker_protocol::wire::{self, WireError};
use litebox_broker_transport::channel::{
    HostCallLane, HostReceive, HostSetupChannel, PeerCredential,
};
use litebox_broker_transport::control_ring::{
    ControlRing, ControlRingDemandStatus, ControlRingLayout, ControlRingReadError,
    ControlRingReadStatus, ControlRingWriteStatus, HostControlRingEndpoints, HostControlRingLane,
};
use litebox_broker_transport::shared_memory::{ControlRingMemory, SharedBufferPool};
use litebox_common_vm_abi::{Status, WireFrame};
use litebox_platform::time::TimeProvider as _;
use litebox_platform_vm_kernel::kthread::{self, Kthread, Ran, Stack, WaitQueue};
use litebox_platform_vm_kernel::preempt::KernelMutex;
use litebox_platform_vm_kernel::{Instant, PinnedUserPages, VmKernel, cpu};

use litebox_broker_core::vsock_socket::transport::{VsockTransport, VsockTransportProvider};
use litebox_broker_smoltcp::{Ipv4Config, Network, Publishing, SmoltcpSocketProvider};

use memory::{PinnedControlRing, UserSharedMemory};
use readiness::KernelReadiness;
use stdio::ConsoleStdio;
use timers::{KernelTimers, PublishedDeadline};

/// Size of a process's broker shared memory.
pub const SHARED_MEMORY_SIZE: usize = SHARED_BUFFER_POOL_SIZE;

/// One worker per demanded lane, with one shared notification direction.
pub const CONTROL_RING_LAYOUT: ControlRingLayout = ControlRingLayout::MULTI_LANE;
const _: () = assert!(CONTROL_RING_LAYOUT.lane_count() > 1);

/// Size of a process's broker control ring.
pub const CONTROL_RING_SIZE: usize = CONTROL_RING_LAYOUT.memory_size();

/// What the broker waits for: the runner's event sources (e.g., device
/// interrupts and a timer).
pub trait Events: Sync {
    /// Halts the calling CPU until an event may have happened, another CPU
    /// wakes it (see [`cpu::halt`]), or `deadline` passes. Without a
    /// deadline, false if no device could ever end the halt (and it does not
    /// halt).
    fn wait(&self, deadline: Option<Instant>) -> bool;

    fn poll(&self) -> bool;
}

/// The runner's sources for a [`Broker`].
pub struct Config {
    /// For its clock, which timers are on.
    pub platform: &'static VmKernel,
    /// Behind `/dev/stdin`, `/dev/stdout`, and `/dev/stderr`.
    pub console: &'static dyn stdio::Console,
    /// A tar, the root's read-only lower layer, e.g., a Linux program's files.
    pub root: Option<&'static [u8]>,
    /// Whether `root` is a pod's archive, whose containers' root file systems to serve each as a
    /// file system of its own, as the userland broker's `--pod-archive` does (see
    /// [`litebox_broker_core::fs::tar_ro::TarRo::container_roots`]).
    pub pod_archive: bool,
    /// Host directories, whose binds are each mounted at its path.
    pub shares: Vec<share::Share>,
    /// The network sockets reach beyond the guest, if any.
    pub network: Option<&'static dyn Network>,
    /// The guest's IPv4 interface and default route.
    pub ipv4: Ipv4Config,
    /// What sockets may reach: the guest network, and the destinations it
    /// allows beyond, through [`Self::network`] (see [`policy`]).
    pub socket_policy: SocketPolicy,
    /// The outbound TCP interception port (see [`policy`]).
    pub outbound_interception: Option<u16>,
    /// The guest ports that [`Self::network`]'s clients reach (see
    /// [`policy`]).
    pub publishing: Publishing,
    /// The socket device vsock sockets connect with the host on, if any.
    pub vsock: Option<Arc<dyn VsockTransport>>,
    /// Whether processes may start child processes (process duplication), as
    /// the userland broker's `allow_process_duplication`; the kernel then
    /// creates their runner processes (see [`PendingRunnerAssociation`]).
    pub allow_process_duplication: bool,
    /// The options of the roots' PID namespace.
    pub pid_namespace: PidNamespaceOptions,
    /// The wall clock, which runners also get.
    pub wall_clock: litebox_common_vm_abi::WallClock,
    pub events: &'static dyn Events,
    /// The security every root process starts with: its credential and presentation map, which
    /// the kernel's host front end builds from its trusted channel (e.g., its command line).
    pub root_security: RootSecurity,
}

/// Batches of frames the source thread frees between polls.
const REAP_BATCHES: usize = 16;

pub struct Broker(Arc<BrokerState>);

struct BrokerState {
    core: Arc<BrokerCore>,
    /// The PID namespace of the processes the kernel starts.
    pid_namespace: Arc<PidNamespace>,
    /// Their file service.
    fs: Arc<dyn FileService>,
    /// Their job.
    job: Arc<Job>,
    /// See [`Config::root_security`].
    root_security: RootSecurity,
    platform: &'static VmKernel,
    stdio: Arc<ConsoleStdio>,
    timers: Arc<KernelTimers>,
    sockets: Arc<SmoltcpSocketProvider>,
    /// With [`Config::vsock`].
    vsock: Option<Arc<VsockTransportProvider<Instant>>>,
    runtime: Arc<Runtime>,
    /// The shared memory of the processes' files and segments.
    registry: Arc<shared_memory::MemoryRegistry>,
    handles: objects::Handles,
    /// Frees, on the source thread, the frames of shared memory freed in
    /// kernel context.
    reaper: Arc<litebox_platform_vm_kernel::mm::shared_memory::Reaper>,
}

pub(crate) struct Runtime {
    busy: AtomicUsize,
    /// See [`BrokerHandle::set_idle_waiter`].
    idle_waiter: AtomicBool,
    threads: AtomicUsize,
    deadline: Arc<PublishedDeadline>,
    events: &'static dyn Events,
    platform: &'static VmKernel,
    stopping: AtomicBool,
    run_queue: spin::Once<&'static dyn RunQueue>,
}

impl Runtime {
    fn run_queue(&self) -> &'static dyn RunQueue {
        *self.run_queue.get().expect("the broker started")
    }
}

pub trait RunQueue: Sync {
    fn push(&self, thread: AssociationThread);
}

#[derive(Clone)]
pub struct BrokerHandle {
    runtime: Arc<Runtime>,
    state: Weak<BrokerState>,
}

impl Broker {
    /// At most once: only one broker core may exist.
    ///
    /// # Panics
    ///
    /// Without a hardware CSPRNG, on a second call, or if a bind cannot be
    /// mounted.
    pub fn new(config: Config) -> Self {
        let deadline = Arc::new(PublishedDeadline::new());
        let stdio = Arc::new(ConsoleStdio::new(config.console));
        let timers = Arc::new(KernelTimers::new(
            config.platform,
            config.wall_clock,
            deadline.clone(),
        ));
        let sockets = Arc::new(SmoltcpSocketProvider::new(
            providers::LIMITS.max_sockets,
            providers::LIMITS.max_sockets_per_process,
            timers.clone(),
            config.network,
            config.publishing,
            config.ipv4,
            providers::random,
        ));
        let platform = config.platform;
        let vsock = config.vsock.map(|transport| {
            Arc::new(VsockTransportProvider::new(
                transport,
                Box::new(move || platform.now()),
                providers::random(),
            ))
        });
        let registry = Arc::new(shared_memory::MemoryRegistry::default());
        let reaper = Arc::new(litebox_platform_vm_kernel::mm::shared_memory::Reaper::new(
            deadline.source_queue(),
        ));
        let (core, pid_namespace, fs) = providers::core(
            Arc::clone(&registry),
            Arc::clone(&reaper),
            config.root,
            config.pod_archive,
            config.shares,
            stdio.clone(),
            timers.clone(),
            sockets.clone(),
            &config.socket_policy,
            config.outbound_interception,
            vsock
                .clone()
                .map(|vsock| vsock as Arc<dyn litebox_broker_core::vsock_socket::VsockProvider>),
            config.allow_process_duplication,
            config.pid_namespace,
        );
        let job = Job::new(None);
        Self(Arc::new(BrokerState {
            core,
            pid_namespace,
            fs,
            job,
            root_security: config.root_security,
            platform: config.platform,
            stdio,
            timers,
            sockets,
            vsock,
            runtime: Arc::new(Runtime {
                busy: AtomicUsize::new(0),
                idle_waiter: AtomicBool::new(false),
                threads: AtomicUsize::new(0),
                deadline,
                events: config.events,
                platform: config.platform,
                stopping: AtomicBool::new(false),
                run_queue: spin::Once::new(),
            }),
            registry,
            handles: objects::Handles::default(),
            reaper,
        }))
    }

    pub fn handle(&self) -> BrokerHandle {
        BrokerHandle {
            runtime: self.0.runtime.clone(),
            state: Arc::downgrade(&self.0),
        }
    }

    /// # Panics
    ///
    /// On a second call.
    pub fn start(&self, run_queue: &'static dyn RunQueue, stack: Stack) -> Kthread {
        let mut started = false;
        self.0.runtime.run_queue.call_once(|| {
            started = true;
            run_queue
        });
        assert!(started, "the broker is already started");
        let state = self.0.clone();
        Kthread::new(
            stack,
            Box::new(move || {
                debug_assert!(kthread::in_kthread(), "kernel code reached broker code");
                state.run_source();
                let reaper = Arc::clone(&state.reaper);
                // The last reference (see `Broker::stop_source`): what the
                // state's files kept is freed here, or left to the reaper.
                drop(state);
                while reaper.reap(REAP_BATCHES) {}
            }),
        )
    }

    /// Leaves the source thread the last reference to the state, which it
    /// drops on a kernel thread before it ends.
    pub fn stop_source(self) {
        let runtime = Arc::clone(&self.0.runtime);
        drop(self);
        runtime.stopping.store(true, Ordering::SeqCst);
        runtime.deadline.wake_source();
    }
}

impl BrokerHandle {
    pub fn threads(&self) -> usize {
        self.runtime.threads.load(Ordering::SeqCst)
    }

    pub fn is_dropped(&self) -> bool {
        self.state.strong_count() == 0
    }

    /// Whether the frames of shared memory freed in kernel context are all
    /// freed (see `litebox_platform_vm_kernel::mm::shared_memory::Reaper`).
    pub fn reaped(&self) -> bool {
        self.state
            .upgrade()
            .is_none_or(|state| state.reaper.is_idle())
    }

    /// # Panics
    ///
    /// If `control_ring_pages` cannot hold [`CONTROL_RING_SIZE`], or once the
    /// broker is shut down.
    pub fn associate(
        &self,
        shared_memory: PinnedUserPages,
        control_ring_pages: PinnedUserPages,
        launch: Option<PendingRunnerAssociation>,
    ) -> Result<Association, Status> {
        let Some(stack) = Stack::allocate() else {
            if let Some(launch) = launch {
                launch.fail(BrokerError::OutOfMemory);
            }
            return Err(Status::NoMemory);
        };
        let enforcement = launch
            .as_ref()
            .and_then(|launch| launch.enforcement.clone())
            .unwrap_or_default();
        let (association, parts) = self.association(
            shared_memory,
            control_ring_pages,
            launch.is_some(),
            Some(enforcement),
        );
        let runner = launch.map_or(Runner::Root, Runner::Launched);
        association
            .ring
            .inbox()
            .start(self.thread(stack, parts, runner));
        Ok(association)
    }

    /// # Panics
    ///
    /// If `control_ring_pages` cannot hold [`CONTROL_RING_SIZE`].
    pub fn associate_clone(
        &self,
        shared_memory: PinnedUserPages,
        control_ring_pages: PinnedUserPages,
    ) -> Result<Association, Status> {
        let stack = Stack::allocate().ok_or(Status::NoMemory)?;
        let (association, parts) = self.association(shared_memory, control_ring_pages, true, None);
        association.unthreaded.set(Some((stack, parts)));
        Ok(association)
    }

    /// # Panics
    ///
    /// If `control_ring_pages` cannot hold [`CONTROL_RING_SIZE`].
    fn association(
        &self,
        shared_memory: PinnedUserPages,
        control_ring_pages: PinnedUserPages,
        launched: bool,
        enforcement: Option<Arc<Enforcement>>,
    ) -> (Association, AssociationParts) {
        let ring = PinnedControlRing::new(control_ring_pages, self.runtime.clone())
            .expect("the pages hold the control ring");
        let readiness = Arc::new(KernelReadiness::new());
        let children = Arc::new(KernelProcessLauncher::default());
        let pending_lanes = lanes::PendingLanes::default();
        let parts = AssociationParts {
            pending_lanes: pending_lanes.clone(),
            ring: ControlRing::new(ring.clone(), CONTROL_RING_LAYOUT)
                .expect("a pinned control ring has the exact size"),
            shared_memory: UserSharedMemory::new(shared_memory),
            readiness: readiness.clone(),
            launcher: children.clone(),
            enforcement: enforcement.clone().unwrap_or_default(),
        };
        let association = Association {
            pending_lanes,
            ring,
            readiness,
            launcher: children,
            broker: self.clone(),
            launched,
            unthreaded: Cell::new(None),
            adoption_pending: Cell::new(false),
            enforcement: enforcement.map_or_else(spin::Once::new, spin::Once::initialized),
        };
        (association, parts)
    }

    fn thread(&self, stack: Stack, parts: AssociationParts, runner: Runner) -> Kthread {
        let state = self.state.upgrade().expect("the broker runs");
        Kthread::new(
            stack,
            Box::new(move || {
                debug_assert!(kthread::in_kthread(), "kernel code reached broker code");
                state.run_process_to_completion(parts, runner);
            }),
        )
    }

    pub fn poll_devices(&self) -> bool {
        let interrupted = self.runtime.events.poll();
        if interrupted {
            self.runtime.deadline.wake_source();
        }
        interrupted
    }

    pub fn is_idle(&self) -> bool {
        self.runtime.busy.load(Ordering::SeqCst) == 0
    }

    /// Whether the boot CPU waits for [`Self::is_idle`] (set before it checks):
    /// then the end of broker work wakes it.
    pub fn set_idle_waiter(&self, waiting: bool) {
        self.runtime.idle_waiter.store(waiting, Ordering::SeqCst);
    }

    /// See [`Self::set_idle_waiter`].
    pub fn has_idle_waiter(&self) -> bool {
        self.runtime.idle_waiter.load(Ordering::SeqCst)
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.runtime.deadline.get()
    }
}

#[must_use = "a thread must be run until it finishes"]
pub struct AssociationThread {
    ring: PinnedControlRing,
    thread: Kthread,
}

impl AssociationThread {
    pub fn is_due(&self, now: Instant) -> bool {
        self.thread.is_due(now)
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.thread.deadline()
    }

    pub fn count_handoff(&self) {
        self.ring.inbox().count_handoff();
    }

    pub fn run(self, slice_end: Option<Instant>) -> (Stopped, Option<Instant>) {
        let (ran, slice_end) = self.thread.run(slice_end);
        let stopped = Stopped {
            ring: self.ring,
            ran,
        };
        (stopped, slice_end)
    }
}

#[must_use = "a stop must be published"]
pub struct Stopped {
    ring: PinnedControlRing,
    ran: Ran,
}

impl Stopped {
    pub fn runs_on(&self) -> bool {
        matches!(self.ran, Ran::Slept(_) | Ran::Preempted(_))
    }

    pub fn was_preempted(&self) -> bool {
        matches!(self.ran, Ran::Preempted(_))
    }

    pub fn publish(self, handoff: bool, epoch: impl FnOnce()) -> Option<AssociationThread> {
        let Self { ring, ran } = self;
        let inbox = ring.inbox();
        let thread = match ran {
            Ran::Parked(thread) => inbox
                .commit(
                    ring.primary(),
                    thread,
                    handoff,
                    |wait| ring.differs(wait),
                    epoch,
                )
                .err()?,
            Ran::Slept(thread) | Ran::Preempted(thread) => {
                if handoff {
                    inbox.count_handoff();
                }
                thread
            }
            Ran::Finished(stack) => {
                drop(stack);
                inbox.exit(handoff, epoch);
                ring.worker_finished();
                return None;
            }
        };
        Some(AssociationThread { ring, thread })
    }
}

/// One handshake request in, one response out.
struct KernelHostSetup {
    request: Option<BrokerHandshakeRequest>,
    response: Option<BrokerHandshakeResponse>,
}

/// The handshake request a runner makes, which the kernel makes for a
/// process clone (see [`Association::adopt`]).
const RUNNER_HANDSHAKE: BrokerHandshakeRequest = BrokerHandshakeRequest {
    protocol_version: litebox_broker_protocol::BROKER_PROTOCOL_VERSION,
};

impl HostSetupChannel for KernelHostSetup {
    type Error = Infallible;

    /// The kernel created the process, so it vouches for it.
    fn peer_credential(&self) -> Result<PeerCredential, Infallible> {
        Ok(PeerCredential::HostGuaranteed)
    }

    fn recv_handshake_request(
        &mut self,
    ) -> Result<HostReceive<BrokerHandshakeRequest>, Infallible> {
        Ok(self
            .request
            .take()
            .map_or(HostReceive::PeerClosed, HostReceive::Message))
    }

    fn send_handshake_response(
        &mut self,
        response: &BrokerHandshakeResponse,
    ) -> Result<(), Infallible> {
        self.response = Some(response.clone());
        Ok(())
    }
}

struct AssociationParts {
    pending_lanes: lanes::PendingLanes,
    ring: ControlRing<PinnedControlRing>,
    shared_memory: UserSharedMemory,
    readiness: Arc<KernelReadiness>,
    launcher: Arc<KernelProcessLauncher>,
    enforcement: Arc<Enforcement>,
}

enum Runner {
    Root,
    Launched(PendingRunnerAssociation),
    Adopted(PendingRunnerAssociation),
}

pub struct Association {
    pending_lanes: lanes::PendingLanes,
    ring: PinnedControlRing,
    readiness: Arc<KernelReadiness>,
    launcher: Arc<KernelProcessLauncher>,
    broker: BrokerHandle,
    launched: bool,
    unthreaded: Cell<Option<(Stack, AssociationParts)>>,
    adoption_pending: Cell<bool>,
    enforcement: spin::Once<Arc<Enforcement>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wait {
    offset: usize,
    expected: u32,
    deadline: Option<Instant>,
    /// On the notification wake counter, which the broker changes on its own.
    notifications: bool,
}

impl Wait {
    /// Whether it is on the notification wake counter, which a notification
    /// ends.
    pub fn is_for_notifications(&self) -> bool {
        self.notifications
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn may_stall(&self) -> bool {
        self.deadline.is_none() && !self.notifications
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ticket {
    lane: usize,
    watched: Watched,
    handoffs: u64,
}

/// See [`Association::poll_wait`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitState {
    Ended(Result<(), EnterError>),
    /// Until an event, or `wake`, if any (see [`Events::wait`]).
    Blocked {
        wake: Option<Instant>,
    },
}

/// [`Status::Unsupported`] if the response does not fit a [`WireFrame`].
fn frame(bytes: &[u8]) -> Result<WireFrame, Status> {
    WireFrame::new(bytes).ok_or(Status::Unsupported)
}

impl Association {
    pub fn next_timer_deadline(&self) -> Option<Instant> {
        self.broker.next_deadline()
    }

    pub fn poll_events(&self) {
        self.broker.poll_devices();
        self.readiness.flush();
    }

    pub fn take_published(&self) -> bool {
        self.readiness.take_published()
    }

    /// Whether the notification ring holds notifications the process has not
    /// consumed (published its progress past): unlike
    /// [`Self::take_published`], what it still has to receive.
    pub fn has_notifications(&self) -> bool {
        self.readiness.unconsumed()
    }

    pub fn handshake(&self, request: &WireFrame) -> Result<(), Status> {
        self.ring.inbox().store_handshake(*request)
    }

    pub fn post_handshake(&self) -> Option<AssociationThread> {
        self.ring
            .inbox()
            .post_handshake()
            .map(|thread| self.own(thread))
    }

    /// The object the process holds under `handle` (see
    /// `litebox_common_vm_abi`, Objects).
    pub fn object(&self, handle: u64) -> Option<objects::Object> {
        self.ring.objects().get(handle)
    }

    /// Returns the object for the caller to drop, holding no lock.
    pub fn release_object(&self, handle: u64) -> Option<objects::Object> {
        self.ring.objects().release(handle)
    }

    pub fn release_objects(&self) {
        drop(self.ring.objects().release_all());
    }

    pub fn take_handshake_reply(&self) -> Option<Result<WireFrame, Status>> {
        self.ring.inbox().take_reply()
    }

    pub fn has_handshake_reply(&self) -> bool {
        self.ring.inbox().has_reply()
    }

    pub fn adoption_pending(&self) -> bool {
        self.adoption_pending.get() && !self.ring.inbox().is_handshaken()
    }

    fn ring_word(&self, offset: usize) -> Result<(), EnterError> {
        let inbox = self.ring.inbox();
        if !inbox.is_active() || inbox.is_ending() {
            return Err(EnterError::Status(Status::Denied));
        }
        if self.has_failed() {
            return Err(EnterError::Failed);
        }
        if CONTROL_RING_LAYOUT.waitable_word_index(offset).is_none() {
            return Err(EnterError::Status(Status::InvalidArgument));
        }
        Ok(())
    }

    pub fn wake(&self, offset: usize, count: u64) -> Result<Option<Ticket>, EnterError> {
        self.ring_word(offset)?;
        if offset == CONTROL_RING_LAYOUT.notifications().consumer_wake_offset() {
            self.readiness.flush();
            if self.has_failed() {
                return Err(EnterError::Failed);
            }
        }
        Ok(Watched::at(offset).and_then(|(lane, watched)| {
            let inbox = self.ring.lane_inbox(lane)?;
            (count != 0 && inbox.parked_on(watched)).then(|| Ticket {
                lane,
                watched,
                handoffs: inbox.handoffs(),
            })
        }))
    }

    pub fn wait(
        &self,
        offset: usize,
        expected: u32,
        deadline: Option<Instant>,
    ) -> Result<Wait, EnterError> {
        self.ring_word(offset)?;
        Ok(Wait {
            offset,
            expected,
            deadline,
            notifications: offset == CONTROL_RING_LAYOUT.notifications().producer_wake_offset(),
        })
    }

    /// Under the claim the Wake was made under, the thread is still parked.
    pub fn wake_broker(&self, ticket: Ticket) -> Option<AssociationThread> {
        let ring = self.ring.lane(ticket.lane)?;
        let thread = ring.inbox().wake(ticket.watched)?;
        Some(AssociationThread { ring, thread })
    }

    pub fn handed_off(&self, ticket: Ticket) -> bool {
        self.ring
            .lane_inbox(ticket.lane)
            .is_some_and(|inbox| inbox.handoffs() != ticket.handoffs)
    }

    pub fn take_pending_associations(&self) -> Vec<PendingRunnerAssociation> {
        self.launcher.take_pending()
    }

    pub fn broker(&self) -> &BrokerHandle {
        &self.broker
    }

    pub fn is_launched(&self) -> bool {
        self.launched
    }

    /// # Panics
    ///
    /// Once the broker is shut down.
    pub fn adopt(&self, launch: PendingRunnerAssociation) {
        let Some((stack, parts)) = self.unthreaded.take() else {
            launch.fail(BrokerError::PolicyDenied);
            return;
        };
        if let Some(enforcement) = &launch.enforcement {
            self.enforcement.call_once(|| enforcement.clone());
        }
        let thread = self.broker.thread(stack, parts, Runner::Adopted(launch));
        self.ring.inbox().adopt();
        self.adoption_pending.set(true);
        self.push(thread);
    }

    /// Whether lane zero's thread, the process ended, waits for its CPU
    /// time ([`Self::used`]) to complete its exit, its runs charged.
    pub fn awaits_usage(&self) -> bool {
        self.ring.inbox().awaits_usage()
    }

    /// Only the first call counts.
    pub fn used(&self, cpu_time: CpuTime) {
        if let Some(thread) = self.ring.inbox().post_usage(cpu_time) {
            self.push(thread);
        }
    }

    pub fn exited(&self, status: ProcessExitStatus) {
        let inbox = self.ring.inbox();
        if let Some(thread) = inbox.end(status) {
            self.push(thread);
        } else if let Some(unthreaded) = self.unthreaded.take() {
            drop(unthreaded);
            inbox.exit_unthreaded();
        }
        for i in 1..CONTROL_RING_LAYOUT.lane_count() {
            if let Some(ring) = self.ring.lane(i)
                && let Some(thread) = ring.inbox().end(status)
            {
                self.broker
                    .runtime
                    .run_queue()
                    .push(AssociationThread { ring, thread });
            }
        }
        self.launcher.end();
    }

    pub fn has_failed(&self) -> bool {
        self.readiness.failure_coordinator.failed()
    }

    pub fn shutdown_requested(&self) -> bool {
        self.enforcement
            .get()
            .is_some_and(|enforcement| enforcement.shutdown.load(Ordering::SeqCst))
    }

    /// The process's hard `RLIMIT_CPU`, in seconds, past which its runner is
    /// killed, as a host kills a runner process; `u64::MAX` if none.
    pub fn cpu_time_limit(&self) -> u64 {
        self.enforcement.get().map_or(u64::MAX, |enforcement| {
            enforcement.cpu_time_limit.load(Ordering::Relaxed)
        })
    }

    pub fn is_idle(&self) -> bool {
        self.ring.inbox().is_idle() && self.ring.workers().all(inbox::Inbox::is_idle)
    }

    pub fn owns(&self, thread: &AssociationThread) -> bool {
        core::ptr::eq(self.ring.primary(), thread.ring.primary())
    }

    pub fn set_stopped(&self, stopped: bool) {
        self.ring.inbox().set_stopped(stopped);
    }

    /// Whether the process has work that no step has polled since: shared as
    /// its claim was released, or published without it (e.g., a thread
    /// parked, or a call a lane's worker ended from the queue). A
    /// step clears it as it begins to poll, before it finishes parked runs.
    pub fn set_unpolled(&self, unpolled: bool) {
        self.ring.inbox().set_unpolled(unpolled);
    }

    pub fn is_unpolled(&self) -> bool {
        self.ring.inbox().is_unpolled()
    }

    pub fn poll_wait(&self, wait: &Wait, alone: bool) -> WaitState {
        self.wait_state(wait, alone)
            .unwrap_or_else(|error| WaitState::Ended(Err(error)))
    }

    fn wait_state(&self, wait: &Wait, alone: bool) -> Result<WaitState, EnterError> {
        let inbox = self.ring.inbox();
        if !inbox.is_active() {
            return Err(EnterError::Status(Status::Denied));
        }
        self.readiness.flush();
        // Before the word, which the thread wrote before it parked; failure after, as
        // after any completion it guards.
        let stalled = alone
            && wait.may_stall()
            && inbox.is_parked()
            && self.ring.workers().all(inbox::Inbox::is_parked);
        let word = self
            .ring
            .load_u32_acquire(wait.offset)
            .map_err(|_| EnterError::Status(Status::InvalidArgument))?;
        if self.has_failed() {
            return Err(EnterError::Failed);
        }
        if word != wait.expected {
            if wait.notifications {
                // The runner receives them next: no interrupt for them.
                self.readiness.take_published();
            }
            return Ok(WaitState::Ended(Ok(())));
        }
        let now = self.broker.runtime.platform.now();
        if wait.deadline.is_some_and(|deadline| now >= deadline) {
            return Err(EnterError::Status(Status::TimedOut));
        }
        if stalled {
            return Err(EnterError::Status(Status::Stalled));
        }
        Ok(WaitState::Blocked {
            wake: wait.deadline,
        })
    }

    pub fn abandon_wait(&self) {
        self.readiness.set_waiting(false);
    }

    /// Whether a thread of the process blocks in a wait that a notification
    /// would end (on the notification wake counter, or another the caller ends
    /// for them, e.g., a futex wait), for a notification to notify every CPU
    /// ([`cpu::notify_all`], see [`cpu::take_notified`]): poll the waits
    /// again. The caller's to keep current: before polling waits, since
    /// polling may publish; ordered before the polls' reads, so that a
    /// notification another CPU publishes meanwhile is either seen by the
    /// poll or notified.
    pub fn set_notification_waiter(&self, waiting: bool) {
        self.readiness.set_waiting(waiting);
    }

    fn own(&self, thread: Kthread) -> AssociationThread {
        AssociationThread {
            ring: self.ring.clone(),
            thread,
        }
    }

    fn push(&self, thread: Kthread) {
        self.broker.runtime.run_queue().push(self.own(thread));
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.exited(ProcessExitStatus::Unknown);
        self.used(CpuTime::default());
    }
}

impl BrokerState {
    fn run_process_to_completion(&self, parts: AssociationParts, runner: Runner) {
        let words = parts.ring.memory().clone();
        let inbox = words.inbox();
        let process = self.serve_association_inner(parts, runner);
        let status = loop {
            if let Some(status) = inbox.ending() {
                break status;
            }
            if inbox.take_handshake().is_some() {
                inbox.reply(Err(Status::Denied));
            }
            words.wait(None);
        };
        if let Some(process) = process {
            let _ = process.fail_start(BrokerError::PeerClosed, false, false);
            process.retire(true);
            // The release first, so that the CPU time includes it.
            if let Ok(Some(released)) = process.release_exit(status) {
                let cpu_time = inbox.wait_for_usage();
                let _ = process.publish_exit(released, cpu_time);
            }
        }
        // Releasing the process's objects may have changed the deadlines.
        self.publish_deadline(true);
    }

    fn serve_association_inner(
        &self,
        parts: AssociationParts,
        runner: Runner,
    ) -> Option<Arc<BrokerProcess>> {
        let AssociationParts {
            pending_lanes,
            ring,
            shared_memory,
            readiness,
            launcher,
            enforcement,
        } = parts;
        let words = ring.memory().clone();
        let inbox = words.inbox();
        let (mut launch, adopted) = match runner {
            Runner::Root => (None, false),
            Runner::Launched(launch) => (Some(launch), false),
            Runner::Adopted(launch) => (Some(launch), true),
        };
        let request = loop {
            if inbox.is_ending() {
                return launch.map(|launch| launch.process().clone());
            }
            if adopted {
                break Some(RUNNER_HANDSHAKE);
            }
            if let Some(request) = inbox.take_handshake() {
                break request
                    .as_slice()
                    .and_then(|request| wire::decode_handshake_request(request).ok());
            }
            words.wait(None);
        };
        let Some(request) = request else {
            inbox.reply(Err(Status::InvalidArgument));
            return launch.map(|launch| launch.process().clone());
        };
        // `launch` lives until the reply, so a failed handshake fails the start.
        let (process, startup) = match &mut launch {
            Some(launch) => (launch.process().clone(), launch.startup.take()),
            None => match self.create_root() {
                Ok(process) => {
                    install_enforcement(&process, &enforcement);
                    (process, None)
                }
                Err(error) => {
                    let response = BrokerHandshakeResponse::Error(error.into());
                    inbox.reply(frame(&wire::encode_handshake_response(&response)));
                    return None;
                }
            },
        };
        let mut setup = KernelHostSetup {
            request: Some(request),
            response: None,
        };
        let (association, reply) =
            match connect(&process, startup, shared_memory, &readiness, &mut setup) {
                Ok(association) => {
                    let reply = setup
                        .response
                        .ok_or(Status::Denied)
                        .and_then(|response| frame(&wire::encode_handshake_response(&response)));
                    (association, reply)
                }
                Err(status) => (None, Err(status)),
            };
        let served = association.map(|association| {
            let HostControlRingEndpoints {
                lanes,
                lane_demand,
                notification_producer,
            } = ring.into_host();
            let mut demand = lane_demand.expect("the multi-lane layout has a demand counter");
            // Lane zero is this thread's, so the pending lanes start at lane 1.
            let first = demand.try_next_lane();
            assert!(
                matches!(first, Ok(ControlRingDemandStatus::Lane(0))),
                "lane zero is always demanded"
            );
            let mut lanes = lanes.into_iter();
            let lane = lanes.next().expect("the initial lane");
            let association = Arc::new(association);
            *pending_lanes.lock() = Some(lanes::FurtherLanes {
                demand,
                lanes,
                association: association.clone(),
            });
            readiness.activate(notification_producer);
            // Before the reply, after which the runner uses the ring.
            inbox.activate();
            (association, lane)
        });
        self.publish_deadline(true);
        let adoption_response = if adopted {
            if served.is_none() {
                readiness.failure_coordinator.report(format_args!(
                    "a process clone's adoption activated no association"
                ));
            }
            Some(reply)
        } else {
            inbox.reply(reply);
            None
        };
        drop(launch);
        let Some((association, lane)) = served else {
            let _ = process.fail_start(BrokerError::PeerClosed, false, true);
            process.retire(true);
            return Some(process);
        };
        let lane = KernelCallLane {
            lane,
            words: words.clone(),
            broker: self,
            readiness: &readiness,
            adoption_response,
            served: false,
        };
        dispatch_requests(
            association,
            lane,
            &readiness,
            &launcher,
            self,
            &pending_lanes,
        );
        Some(process)
    }

    fn run_source(&self) {
        let runtime = &self.runtime;
        while !runtime.stopping.load(Ordering::SeqCst) {
            let prepared = runtime.deadline.prepare_source();
            self.poll_sources(false);
            // A bounded share, so that timers and I/O wait no longer.
            let reaping = self.reaper.reap(REAP_BATCHES);
            if runtime.stopping.load(Ordering::SeqCst) {
                break;
            }
            if !reaping {
                prepared.sleep(runtime.deadline.get());
            }
        }
    }

    fn poll_sources(&self, wake: bool) {
        self.stdio.poll(self.platform.now());
        self.timers.fire();
        self.sockets.poll();
        if let Some(vsock) = &self.vsock {
            vsock.poll();
        }
        self.publish_deadline(wake);
    }

    fn publish_deadline(&self, wake: bool) {
        let changed = self.runtime.deadline.publish(|| {
            [
                self.timers.next_deadline(),
                self.next_sources_deadline(),
                self.stdio.next_deadline(
                    self.platform.now(),
                    self.runtime.threads.load(Ordering::SeqCst) != 0,
                ),
            ]
            .into_iter()
            .flatten()
            .min()
        });
        if changed && wake {
            self.runtime.deadline.wake_source();
        }
    }

    fn next_sources_deadline(&self) -> Option<Instant> {
        timers::earliest(
            self.sockets.next_deadline().map(timers::instant),
            self.vsock.as_ref().and_then(|vsock| vsock.next_deadline()),
        )
    }

    fn create_root(&self) -> Result<Arc<BrokerProcess>, BrokerError> {
        self.core.create_process(
            CallerCredential::HostGuaranteed,
            &self.pid_namespace,
            &self.fs,
            &self.job,
            default_host_names(),
            None,
            self.root_security.clone(),
        )
    }
}

fn connect(
    process: &Arc<BrokerProcess>,
    startup: Option<ProcessStartupData>,
    shared_memory: UserSharedMemory,
    readiness: &Arc<KernelReadiness>,
    setup: &mut KernelHostSetup,
) -> Result<Option<BrokerHostAssociation<UserSharedMemory>>, Status> {
    let shared_buffers = SharedBufferPool::new(shared_memory, SHARED_BUFFER_LAYOUT)
        .map_err(|_| Status::Unsupported)?;
    let readiness: Arc<dyn ReadinessSink> = readiness.clone();
    let Ok(Ok(association)) = litebox_broker_host::setup_connection(
        process,
        startup,
        setup,
        Arc::new(shared_buffers),
        readiness,
        |_| Ok(()),
    ) else {
        return Ok(None);
    };
    if association.activate_process().is_err() {
        association.finish();
        return Err(Status::Denied);
    }
    Ok(Some(association))
}

fn dispatch_requests(
    association: Arc<BrokerHostAssociation<UserSharedMemory>>,
    lane: KernelCallLane<'_>,
    readiness: &Arc<KernelReadiness>,
    launcher: &Arc<KernelProcessLauncher>,
    broker: &BrokerState,
    pending_lanes: &lanes::PendingLanes,
) {
    let words = lane.words.clone();
    serving::serve(readiness, || {
        serve(
            &association,
            &readiness.failure_coordinator,
            launcher,
            broker,
            lane,
        );
    });
    let remaining = pending_lanes.lock().take();
    drop(remaining);
    association.request_cancellation();
    // Workers must retire pending launches before owner death fails starting children.
    words.join();
    association.association_ending();
    readiness.close();
}

fn serve(
    association: &BrokerHostAssociation<UserSharedMemory>,
    failure_coordinator: &HostAssociationFailureCoordinator,
    launcher: &Arc<KernelProcessLauncher>,
    broker: &BrokerState,
    mut lane: KernelCallLane<'_>,
) {
    let ring = lane.words.clone();
    let deliver = |object| ring.objects().deliver(&broker.handles, object);
    while !failure_coordinator.failed() {
        let request = match lane.recv_request() {
            Ok(HostReceive::Message(request)) => request,
            Ok(HostReceive::PeerClosed) | Err(LaneEnded) => return,
            Ok(HostReceive::ProtocolViolation) => {
                failure_coordinator.report(format_args!("a request for the wrong protocol phase"));
                return;
            }
        };
        match association.execute_request_with(
            request,
            |process, operation, shared_buffers| {
                shared_memory::handle(&broker.registry, &deliver, process, operation).or_else(
                    || handle_process_operation(launcher, process, operation, shared_buffers),
                )
            },
            |response| lane.send_response(response),
        ) {
            Ok(()) | Err(BrokerHostError::AssociationFailed | BrokerHostError::Channel(_)) => {}
            Err(error) => failure_coordinator.report(format_args!("request execution: {error:?}")),
        }
    }
}

#[derive(Default)]
pub(crate) struct HostAssociationFailureCoordinator {
    failed: AtomicBool,
}

impl HostAssociationFailureCoordinator {
    pub(crate) fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    pub(crate) fn report(&self, what: core::fmt::Arguments<'_>) {
        if !self.failed.swap(true, Ordering::SeqCst) {
            log::warn!("broker association failed: {what}");
            cpu::notify_all();
        }
    }
}

struct KernelCallLane<'a> {
    lane: HostControlRingLane<PinnedControlRing>,
    words: PinnedControlRing,
    broker: &'a BrokerState,
    readiness: &'a KernelReadiness,
    adoption_response: Option<Result<WireFrame, Status>>,
    served: bool,
}

#[derive(Debug)]
struct LaneEnded;

fn fail(
    failure_coordinator: &HostAssociationFailureCoordinator,
    what: &str,
    error: impl core::fmt::Debug,
) -> LaneEnded {
    failure_coordinator.report(format_args!("{what}: {error:?}"));
    LaneEnded
}

impl KernelCallLane<'_> {
    fn answer_handshake(&mut self) {
        let inbox = self.words.inbox();
        let Some(request) = inbox.take_handshake() else {
            return;
        };
        let runners = request
            .as_slice()
            .and_then(|request| wire::decode_handshake_request(request).ok())
            == Some(RUNNER_HANDSHAKE);
        let reply = match self.adoption_response.take() {
            Some(response) if runners => response,
            Some(_) => Err(Status::InvalidArgument),
            None => Err(Status::Denied),
        };
        inbox.reply(reply);
    }

    fn before_wait(&mut self, mismatches: &Mismatches, counter: &str) -> Result<(), LaneEnded> {
        if mismatches.exhausted() {
            self.readiness
                .failure_coordinator
                .report(format_args!("{counter} moves without messages"));
            return Err(LaneEnded);
        }
        if core::mem::take(&mut self.served) {
            self.broker.poll_sources(true);
            self.readiness.flush();
        }
        Ok(())
    }

    fn after_wait(&self, mismatches: &mut Mismatches) {
        let retry = self.words.inbox().take_mismatched();
        mismatches.returned(retry);
        if retry {
            kthread::safe_point();
        }
    }
}

impl HostCallLane for KernelCallLane<'_> {
    type Error = LaneEnded;

    fn recv_request(&mut self) -> Result<HostReceive<BrokerRequest>, LaneEnded> {
        let failure_coordinator = &self.readiness.failure_coordinator;
        let mut mismatches = Mismatches::default();
        let mut read = None;
        loop {
            // Before each read and dispatch: a dead process's request goes unserved.
            if failure_coordinator.failed() {
                return Err(LaneEnded);
            }
            if self.words.primary().is_ending() {
                return Ok(HostReceive::PeerClosed);
            }
            if let Some(request) = read {
                return Ok(HostReceive::Message(request));
            }
            self.answer_handshake();
            let consumer = &mut self.lane.request_consumer;
            match consumer.try_read(wire::decode_request) {
                Ok(ControlRingReadStatus::Message(request)) => {
                    consumer
                        .publish_head()
                        .map_err(|error| fail(failure_coordinator, "request ring", error))?;
                    consumer
                        .wake_producer()
                        .map_err(|error| fail(failure_coordinator, "request ring", error))?;
                    if core::mem::replace(&mut self.served, true) {
                        kthread::safe_point();
                        // A request may change the source's deadline; this
                        // one may block.
                        self.broker.publish_deadline(true);
                    }
                    read = Some(request);
                }
                Ok(ControlRingReadStatus::Empty { wake_count }) => {
                    self.before_wait(&mismatches, "the requests' producer wake counter")?;
                    self.lane
                        .request_consumer
                        .wait_for_message(wake_count)
                        .map_err(|error| fail(failure_coordinator, "request ring", error))?;
                    self.after_wait(&mut mismatches);
                }
                Err(ControlRingReadError::Decode(WireError::WrongMessagePhase)) => {
                    return Ok(HostReceive::ProtocolViolation);
                }
                Err(error) => return Err(fail(failure_coordinator, "request ring", error)),
            }
        }
    }

    fn send_response(&mut self, response: &BrokerResponse) -> Result<(), LaneEnded> {
        let failure_coordinator = &self.readiness.failure_coordinator;
        let frame = wire::encode_response(response);
        let mut mismatches = Mismatches::default();
        loop {
            if failure_coordinator.failed() || self.words.primary().is_ending() {
                return Err(LaneEnded);
            }
            self.answer_handshake();
            let producer = &mut self.lane.response_producer;
            match producer.try_write(&frame) {
                Ok(ControlRingWriteStatus::Written) => {
                    return producer
                        .wake_consumer()
                        .map_err(|error| fail(failure_coordinator, "response ring", error));
                }
                Ok(ControlRingWriteStatus::Full { wake_count }) => {
                    self.before_wait(&mismatches, "the responses' consumer wake counter")?;
                    self.lane
                        .response_producer
                        .wait_for_capacity(wake_count)
                        .map_err(|error| fail(failure_coordinator, "response ring", error))?;
                    self.after_wait(&mut mismatches);
                }
                Err(error) => return Err(fail(failure_coordinator, "response ring", error)),
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnterError {
    /// A status for the runner; the association is unaffected.
    Status(Status),
    Failed,
}

/// What the broker core asks of a process's runner, which the kernel
/// enforces (see [`Association::shutdown_requested`] and
/// [`Association::cpu_time_limit`]).
struct Enforcement {
    shutdown: AtomicBool,
    cpu_time_limit: AtomicU64,
}

impl Default for Enforcement {
    fn default() -> Self {
        Self {
            shutdown: AtomicBool::new(false),
            cpu_time_limit: AtomicU64::new(u64::MAX),
        }
    }
}

/// On a broker thread: installing takes the broker core's locks.
fn install_enforcement(process: &BrokerProcess, enforcement: &Arc<Enforcement>) {
    debug_assert!(kthread::in_kthread(), "kernel code reached broker code");
    let requested = enforcement.clone();
    process.install_shutdown(Arc::new(move || {
        requested.shutdown.store(true, Ordering::SeqCst);
        cpu::notify_all();
    }));
    let limits = enforcement.clone();
    process.enforce_resource_limits(Arc::new(move |resource, limit: ResourceLimit| {
        // A lower limit may come first, from a call that raced this one.
        if resource == ResourceKind::CpuTime {
            limits
                .cpu_time_limit
                .fetch_min(limit.hard(), Ordering::Relaxed);
        }
    }));
}

/// A child process to start (`StartChild`), for which the kernel creates a
/// runner process (see [`Association::take_pending_associations`]), or adopts a
/// process clone as its runner (`StartChildWithExistingRunner`), or a root
/// (see [`BrokerHandle::associate`]). Dropping it before the process's
/// handshake fails the start.
pub struct PendingRunnerAssociation {
    /// Until handed back: the kernel drops no reference to a broker process, as
    /// the last one's cleanup takes broker locks.
    process: Option<Arc<BrokerProcess>>,
    /// Until the handshake takes it; a root has none.
    startup: Option<ProcessStartupData>,
    /// See [`Self::clone_to_adopt`].
    clone: Option<u64>,
    launcher: Weak<KernelProcessLauncher>,
    /// The waiting start's outcome, set once a failed start is cleaned up.
    outcome: Weak<spin::Once<Result<(), BrokerError>>>,
    enforcement: Option<Arc<Enforcement>>,
}

impl PendingRunnerAssociation {
    /// For a start with an existing runner (`StartChildWithExistingRunner`),
    /// the process clone it names, which the kernel adopts as its runner
    /// ([`Association::adopt`]) only if the starting process made the clone.
    /// `None` for a runner process to create.
    pub fn clone_to_adopt(&self) -> Option<u64> {
        self.clone
    }

    pub fn fail(mut self, error: BrokerError) {
        if !self.hand_back(error) {
            let _ = self.process().fail_start(error, false, true);
        }
    }

    fn process(&self) -> &Arc<BrokerProcess> {
        self.process
            .as_ref()
            .expect("a start not handed back has its process")
    }

    fn hand_back(&mut self, error: BrokerError) -> bool {
        if kthread::in_kthread() {
            return false;
        }
        let launcher = core::mem::take(&mut self.launcher)
            .upgrade()
            .expect("the request that started a child waits for its start");
        // Moved, not cloned: the request may drop every other reference first.
        let start = Self {
            process: self.process.take(),
            startup: self.startup.take(),
            clone: self.clone,
            launcher: Weak::new(),
            outcome: core::mem::take(&mut self.outcome),
            enforcement: self.enforcement.take(),
        };
        launcher.failed.lock().push((start, error));
        launcher.started.wake(usize::MAX);
        true
    }
}

impl Drop for PendingRunnerAssociation {
    fn drop(&mut self) {
        if self.launcher.strong_count() != 0 {
            self.hand_back(BrokerError::PeerClosed);
        }
        let Some(process) = &self.process else {
            return;
        };
        debug_assert!(
            kthread::in_kthread(),
            "the kernel drops a broker process's reference, not handing its start back"
        );
        if kthread::in_kthread() && !matches!(process.startup_result(), Some(Ok(()))) {
            let _ = process.fail_start(BrokerError::PeerClosed, false, true);
            process.retire(true);
        }
        if let Some(outcome) = self.outcome.upgrade()
            && let Some(result) = process.startup_result()
        {
            outcome.call_once(|| result);
        }
        if let Some(launcher) = self.launcher.upgrade() {
            launcher.started.wake(usize::MAX);
        }
    }
}

#[derive(Default)]
struct KernelProcessLauncher {
    pending: KernelMutex<Vec<PendingRunnerAssociation>>,
    failed: KernelMutex<Vec<(PendingRunnerAssociation, BrokerError)>>,
    started: WaitQueue,
    ended: AtomicBool,
}

impl KernelProcessLauncher {
    /// None once the process ended: the kernel never ends it meanwhile, so it
    /// fails no start after that, and [`Self::start`] fails those left.
    fn take_pending(&self) -> Vec<PendingRunnerAssociation> {
        if self.ended.load(Ordering::SeqCst) {
            return Vec::new();
        }
        core::mem::take(&mut *self.pending.lock())
    }

    fn end(&self) {
        self.ended.store(true, Ordering::SeqCst);
        self.started.wake(usize::MAX);
    }

    fn start(self: &Arc<Self>, mut launch: PendingRunnerAssociation) -> Result<(), BrokerError> {
        let process = launch.process().clone();
        // Not the process's status, which a failing start sets before its cleanup.
        let outcome = Arc::new(spin::Once::new());
        launch.launcher = Arc::downgrade(self);
        launch.outcome = Arc::downgrade(&outcome);
        self.pending.lock().push(launch);
        let own = |(launch, _): &mut (PendingRunnerAssociation, BrokerError)| {
            Arc::ptr_eq(launch.process(), &process)
        };
        loop {
            // Before the registration: failing a start is broker work, which may itself
            // sleep. Only this worker fails its start: a handed-back start wakes no one.
            let failed: Vec<_> = self.failed.lock().extract_if(.., own).collect();
            for (launch, error) in failed {
                launch.fail(error);
            }
            let prepared = self.started.prepare();
            if let Some(&result) = outcome.get() {
                debug_assert!(
                    result.is_ok() || process.thread_info(process.initial_thread_id()).is_err(),
                    "a failed start is reported after its cleanup"
                );
                return result;
            }
            if self.ended.load(Ordering::SeqCst) {
                // Failed as they drop, after the locks.
                let _pending = core::mem::take(&mut *self.pending.lock());
                let _failed = core::mem::take(&mut *self.failed.lock());
                return process.fail_start(BrokerError::PeerClosed, false, true);
            }
            if !self.failed.lock().iter_mut().any(own) {
                prepared.sleep(None);
            }
        }
    }
}

impl Drop for KernelProcessLauncher {
    fn drop(&mut self) {
        debug_assert!(
            self.pending.lock().is_empty() && self.failed.lock().is_empty(),
            "a launcher dropped with starts left"
        );
    }
}

impl ProcessLauncher for KernelProcessLauncher {
    /// Never created: the kernel associates clones itself (see [`Self::launch_existing`]).
    type ChildConnection = Infallible;

    fn launch(
        self: Arc<Self>,
        process: Arc<BrokerProcess>,
        startup: ProcessStartupData,
        image: Option<ChildImage>,
    ) -> Result<(), BrokerError> {
        if image.is_some() {
            // Only from `create_image`, which creates none.
            PendingRunnerAssociation {
                process: Some(process),
                startup: Some(startup),
                clone: None,
                launcher: Weak::new(),
                outcome: Weak::new(),
                enforcement: None,
            }
            .fail(BrokerError::UnsupportedOperation);
            return Err(BrokerError::UnsupportedOperation);
        }
        // Before the start is published, so that a shutdown reaches the child however
        // late its first call comes.
        let enforcement = Arc::default();
        install_enforcement(&process, &enforcement);
        self.start(PendingRunnerAssociation {
            process: Some(process),
            startup: Some(startup),
            clone: None,
            launcher: Weak::new(),
            outcome: Weak::new(),
            enforcement: Some(enforcement),
        })
    }

    /// The runner must be a process clone that the parent made, which
    /// `runner_descriptor` names (see
    /// [`PendingRunnerAssociation::clone_to_adopt`]).
    fn launch_existing(
        self: Arc<Self>,
        _parent: litebox_broker_core::ProcessKey,
        process: Arc<BrokerProcess>,
        startup: ProcessStartupData,
        runner_descriptor: Vec<u8>,
        _connection: Option<Infallible>,
    ) -> Result<(), BrokerError> {
        let clone = litebox_common_vm_abi::decode_clone_descriptor(&runner_descriptor);
        let mut launch = PendingRunnerAssociation {
            process: Some(process),
            startup: Some(startup),
            clone,
            launcher: Weak::new(),
            outcome: Weak::new(),
            enforcement: None,
        };
        if clone.is_none() {
            log::warn!("rejected a runner descriptor that names no process clone");
            launch.fail(BrokerError::PolicyDenied);
            return Err(BrokerError::PolicyDenied);
        }
        // As `launch` does: the clone runs as soon as it is adopted, before
        // lane zero's thread starts.
        let enforcement = Arc::default();
        install_enforcement(launch.process(), &enforcement);
        launch.enforcement = Some(enforcement);
        self.start(launch)
    }

    fn create_image(&self, _capacity: u64) -> Result<Box<dyn ProcessImage>, BrokerError> {
        Err(BrokerError::UnsupportedOperation)
    }
}
