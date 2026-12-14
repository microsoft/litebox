// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! In-process broker fixture for the test-broker runner feature.

use anyhow::{Context as _, Result, anyhow};
use litebox::{LiteBox, credential::SubjectCache};
use litebox_broker_core::{
    CallerCredential, DeploymentSetting, ObjectRights, PolicyEngine,
    authority::Authority,
    fs::{
        composer::Composer,
        devices::Devices,
        identity::{FileServiceSetting, NumericIdentityMap, Ownership},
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
    authority::{DomainId, Privileges},
    fs::{FileAccessMode, FileMode, FileOpenFlags},
    shared_buffer::SHARED_BUFFER_POOL_SIZE,
};
use litebox_broker_transport::shared_memory::HeapSharedMemory;
use litebox_common_linux::IdentityDomains;
use litebox_platform_macos_userland::MacosUserland;
use litebox_shim_macos::MacosShimBuilder;
use std::{
    io::{Read as _, Write as _},
    sync::Arc,
};

/// Guest path of the executable under test.
pub(crate) const EXECUTABLE_PATH: &str = "/executable";

/// The domain of the owners this deployment's guests may act as.
const OWNER_DOMAIN: DomainId = DomainId(1);
/// The domain of the groups and memberships this deployment's guests may act as.
const GROUP_DOMAIN: DomainId = DomainId(2);
/// Numeric owners in [`OWNER_DOMAIN`] and groups in [`GROUP_DOMAIN`].
const IDENTITIES: NumericIdentityMap =
    NumericIdentityMap::new(OWNER_DOMAIN, GROUP_DOMAIN).expect("the domains differ");
/// The test filesystem: numeric ids through [`IDENTITIES`], system objects owned by user and
/// group 0, and empty archives' roots by user and group 1000.
const FILE_SERVICE: FileServiceSetting = FileServiceSetting {
    identities: IDENTITIES,
    system: Ownership {
        owner: IDENTITIES.owner(0),
        group: IDENTITIES.group(0),
    },
    empty_archive: Ownership {
        owner: IDENTITIES.owner(1000),
        group: IDENTITIES.group(1000),
    },
};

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
                owner: FILE_SERVICE.system,
            },
        ),
        (
            EXECUTABLE_PATH,
            InitialNode::File {
                mode: FileMode::from_u32_bits_truncate(0o555),
                owner: FILE_SERVICE.system,
                data: executable.into(),
            },
        ),
    ];
    if let Some(image) = mmap_image {
        initial_nodes.push((
            "/mmap-image",
            InitialNode::File {
                mode: FileMode::from_u32_bits_truncate(0o555),
                owner: FILE_SERVICE.system,
                data: image.to_vec().into(),
            },
        ));
    }
    let fs = Composer::<MacosUserland>::builder(FILE_SERVICE)
        .mount("/", |allocator| {
            InMem::<MacosUserland>::new_initialized(initial_nodes, allocator)
        })
        .mount("/dev", |allocator| {
            Devices::new(allocator, stdio.clone(), Arc::new(HostRandomProvider))
        })
        .build()
        .map_err(|error| anyhow!("test filesystem: {error:?}"))?;
    let deployment = DeploymentSetting {
        root_authority: Authority::over_domains(OWNER_DOMAIN, GROUP_DOMAIN, Privileges::all())
            .map_err(|error| anyhow!("test broker authority: {error:?}"))?,
        file_service: FILE_SERVICE,
    };
    let broker = TestBrokerBuilder::new(
        PolicyEngine::with_unauthenticated_rights(ObjectRights::all()),
        deployment,
    )
    .with_file_service(Arc::new(Resolver::<MacosUserland, _>::new(fs)))
    .with_random_provider(Arc::new(HostRandomProvider))
    .build()
    .map_err(|error| anyhow!("test broker: {error:?}"))?;
    let root = broker
        .create_process(CallerCredential::Unauthenticated)
        .map_err(|error| anyhow!("test broker root process: {error:?}"))?;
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
    let domains = IdentityDomains::new(OWNER_DOMAIN, GROUP_DOMAIN).expect("the domains differ");
    // The stdio streams are opened as root (user and group 0), with the privileges of the term
    // that admits it.
    let setup_subject = SubjectCache::default()
        .get(&litebox, domains.user(0), domains.group(0), true)
        .map_err(|error| anyhow!("test broker setup subject: {error:?}"))?;
    let context = litebox::fs::Context::new(setup_subject);
    let mut builder = MacosShimBuilder::new_with_litebox(platform, litebox, domains);
    for (path, access) in [
        ("/dev/stdin", FileAccessMode::ReadOnly),
        ("/dev/stdout", FileAccessMode::WriteOnly),
        ("/dev/stderr", FileAccessMode::WriteOnly),
    ] {
        let fd = builder
            .litebox()
            .open_file(
                &context,
                None,
                path,
                access,
                FileOpenFlags::NONE,
                FileMode::empty(),
            )
            .with_context(|| format!("opening test stream {path}"))?;
        builder
            .inherit_file(fd)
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
