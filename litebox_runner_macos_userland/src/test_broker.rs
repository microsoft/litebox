// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! In-process broker fixture for the test-broker runner feature.

use anyhow::{Context as _, Result, anyhow};
use litebox::LiteBox;
use litebox_broker_core::{
    CallerCredential, ObjectRights, PolicyEngine,
    fs::{
        composer::Composer,
        devices::Devices,
        in_mem::{InMem, InitialNode},
        resolver::Resolver,
    },
    random::{RandomProvider, RandomProviderError},
    stdio::StdioOutputStream,
    test_support::{TestBrokerBuilder, TestStdioProvider},
};
use litebox_broker_host::in_process::InProcessBrokerSetup;
use litebox_broker_local::BrokerLocal;
use litebox_broker_protocol::{
    fs::{FileAccessMode, FileMode, FileUser},
    process::{ResourceKind, ResourceLimit},
    shared_buffer::SHARED_BUFFER_POOL_SIZE,
};
use litebox_broker_transport::shared_memory::HeapSharedMemory;
use litebox_common_linux::root_security::{self, GuestFlavor};
use litebox_platform_macos_userland::MacosUserland;
use litebox_shim_macos::{DEFAULT_OPEN_FILE_LIMIT, MacosShimBuilder};
use std::{
    io::{Read as _, Write as _},
    sync::Arc,
};

/// Guest path of the executable under test.
pub(crate) const EXECUTABLE_PATH: &str = "/executable";

/// Host randomness for apple[] entropy keys, `/dev/random` and `getentropy`.
// TODO: the runner needs `getrandom` only because the broker runs in process.
// An out-of-process broker should provide randomness, as on the other platforms.
struct HostRandomProvider;

impl RandomProvider for HostRandomProvider {
    fn fill(&self, output: &mut [u8]) -> Result<(), RandomProviderError> {
        getrandom::fill(output).map_err(|_| RandomProviderError)
    }
}

pub(crate) fn setup(
    platform: &'static MacosUserland,
    executable: Vec<u8>,
    mmap_image: Option<&[u8]>,
) -> Result<(MacosShimBuilder<MacosUserland>, Arc<TestStdioProvider>)> {
    let stdio = Arc::new(TestStdioProvider::default());
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .context("reading test input")?;
    stdio.push_input(&input);
    let mut initial_nodes = vec![
        (
            "/",
            InitialNode::Directory {
                mode: FileMode::RWXU | FileMode::RWXG | FileMode::RWXO,
                owner: FileUser::ROOT,
            },
        ),
        (
            EXECUTABLE_PATH,
            InitialNode::File {
                mode: FileMode::from_u32_bits_truncate(0o555),
                owner: FileUser::ROOT,
                data: executable.into(),
            },
        ),
    ];
    if let Some(image) = mmap_image {
        initial_nodes.push((
            "/mmap-image",
            InitialNode::File {
                mode: FileMode::from_u32_bits_truncate(0o555),
                owner: FileUser::ROOT,
                data: image.to_vec().into(),
            },
        ));
    }
    let fs = Composer::<MacosUserland>::builder()
        .mount("/", |allocator| {
            InMem::<MacosUserland>::new_initialized(initial_nodes, allocator)
        })
        .mount("/dev", |allocator| {
            Devices::new(allocator, stdio.clone(), Arc::new(HostRandomProvider))
        })
        .build()
        .map_err(|error| anyhow!("test filesystem: {error:?}"))?;
    let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
        ObjectRights::all(),
    ))
    .with_file_service(Arc::new(Resolver::<MacosUserland, _>::new(fs)))
    .with_random_provider(Arc::new(HostRandomProvider))
    .with_root_security(root_security::default_posix_root_security(
        GuestFlavor::MacOs,
    ))
    .build()
    .map_err(|error| anyhow!("test broker: {error:?}"))?;
    let root = broker
        .create_process(CallerCredential::Unauthenticated)
        .map_err(|error| anyhow!("test broker root process: {error:?}"))?;
    root.set_resource_limit(
        root.id(),
        ResourceKind::OpenFiles,
        ResourceLimit::new(
            u64::from(DEFAULT_OPEN_FILE_LIMIT),
            ResourceKind::OpenFiles.default_limit().hard(),
        )
        .unwrap(),
    )
    .map_err(|error| anyhow!("test broker fd limit: {error:?}"))?;
    let setup = InProcessBrokerSetup::with_shared_memory(
        root,
        Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE)),
    );
    let readiness = setup.readiness_sink();
    let (local, _startup, ()) = BrokerLocal::negotiate(setup, |setup| {
        let memory = setup.shared_memory();
        Ok((setup.activate()?, memory, ()))
    })
    .map_err(|error| anyhow!("test broker negotiation: {error:?}"))?;
    let litebox = LiteBox::new_with_broker_local(platform, local);
    readiness.attach(litebox.broker_notification_dispatcher());
    let builder = MacosShimBuilder::new_with_litebox(platform, litebox);
    for (path, access) in [
        ("/dev/stdin", FileAccessMode::ReadOnly),
        ("/dev/stdout", FileAccessMode::WriteOnly),
        ("/dev/stderr", FileAccessMode::WriteOnly),
    ] {
        builder
            .inherit_file(path, access)
            .map_err(|error| anyhow!("inheriting {path}: {error}"))?;
    }
    Ok((builder, stdio))
}

pub(crate) fn flush_output(stdio: &TestStdioProvider) -> Result<()> {
    for (stream, bytes) in stdio.writes() {
        match stream {
            StdioOutputStream::Stdout => std::io::stdout().write_all(&bytes)?,
            StdioOutputStream::Stderr => std::io::stderr().write_all(&bytes)?,
        }
    }
    Ok(())
}
