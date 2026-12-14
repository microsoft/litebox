// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! In-process broker fixture for the test-broker runner feature.

use anyhow::{Context as _, Result, anyhow};
use litebox::LiteBox;
use litebox_broker_core::{
    CallerCredential, DeploymentSetting, ObjectRights, PolicyEngine,
    authority::Authority,
    fs::{
        composer::Composer,
        devices::Devices,
        identity::{FileServiceSetting, NumericIdentityMap, Ownership},
        in_mem::{InMem, InitialNode},
        overlay::Overlay,
        resolver::Resolver,
        tar_ro::{EMPTY_TAR_FILE, TarRo},
    },
    random::{RandomProvider, RandomProviderError},
    stdio::StdioOutputStream,
    test_support::{TestBrokerBuilder, TestStdioProvider},
};
use litebox_broker_host::{default_host_names, in_process::InProcessBrokerSetup};
use litebox_broker_local::BrokerLocal;
use litebox_broker_protocol::{
    authority::{DomainId, Privileges},
    fs::FileMode,
    shared_buffer::SHARED_BUFFER_POOL_SIZE,
};
use litebox_broker_transport::shared_memory::HeapSharedMemory;
use litebox_common_linux::IdentityDomains;
use litebox_platform_macos_userland::MacosUserland4K;
use litebox_shim_linux::LinuxShimBuilder;
use std::{
    borrow::Cow,
    io::{Read as _, Write as _},
    path::Path,
    sync::Arc,
};

const HOST_PROGRAM_PATH: &str = "/.litebox-host-program";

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

struct TestRandomProvider;

impl RandomProvider for TestRandomProvider {
    fn fill(&self, output: &mut [u8]) -> Result<(), RandomProviderError> {
        output.fill(0x5a);
        Ok(())
    }
}

pub(crate) struct Setup {
    pub(crate) builder: LinuxShimBuilder<MacosUserland4K>,
    pub(crate) process_id: i32,
    pub(crate) initial_thread: litebox::thread::Thread,
    pub(crate) program_path: String,
    pub(crate) stdio: Arc<TestStdioProvider>,
}

pub(crate) fn setup(
    platform: &'static MacosUserland4K,
    initial_files: Option<&Path>,
    host_program: Option<&Path>,
) -> Result<Setup> {
    let stdio = Arc::new(TestStdioProvider::default());
    let mut input = Vec::new();
    std::io::stdin()
        .read_to_end(&mut input)
        .context("reading test input")?;
    stdio.push_input(&input);

    let directory = || InitialNode::Directory {
        mode: FileMode::RWXU | FileMode::RWXG | FileMode::RWXO,
        owner: FILE_SERVICE.system,
    };
    let mut entries = vec![("/tmp".to_owned(), directory())];
    if let Some(path) = host_program {
        entries.push((
            HOST_PROGRAM_PATH.to_owned(),
            InitialNode::File {
                mode: FileMode::RUSR
                    | FileMode::WUSR
                    | FileMode::XUSR
                    | FileMode::RGRP
                    | FileMode::XGRP
                    | FileMode::ROTH
                    | FileMode::XOTH,
                owner: FILE_SERVICE.system,
                data: std::fs::read(path)
                    .with_context(|| format!("reading guest program {}", path.display()))?
                    .into(),
            },
        ));
    }
    let tar_data = match initial_files {
        Some(path) => Cow::Owned(
            std::fs::read(path)
                .with_context(|| format!("reading initial files {}", path.display()))?,
        ),
        None => Cow::Borrowed(EMPTY_TAR_FILE),
    };
    let fs = Composer::<MacosUserland4K>::builder(FILE_SERVICE)
        .mount_nestable("/", |allocators| {
            Overlay::<MacosUserland4K>::new(
                InMem::<MacosUserland4K>::new_initialized(entries, allocators.next()),
                TarRo::new(tar_data, allocators.next()),
                allocators.next(),
            )
        })
        .mount("/proc", litebox_broker_core::fs::procfs::ProcFs::new)
        .mount("/dev", |allocator| {
            Devices::new(allocator, stdio.clone(), Arc::new(TestRandomProvider))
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
    .with_random_provider(Arc::new(TestRandomProvider))
    .with_file_service(Arc::new(Resolver::<MacosUserland4K, _>::new(fs)))
    .with_host_names(default_host_names())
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
    let (litebox, process_id, initial_thread) =
        LiteBox::new_process_with_broker_local(platform, local);
    let process_id = i32::try_from(process_id.0).context("process ID does not fit pid_t")?;
    readiness.attach(litebox.broker_notification_dispatcher());

    Ok(Setup {
        builder: LinuxShimBuilder::new_with_litebox(
            platform,
            litebox,
            process_id,
            IdentityDomains::new(OWNER_DOMAIN, GROUP_DOMAIN).expect("the domains differ"),
        ),
        process_id,
        initial_thread,
        program_path: host_program.map_or_else(String::new, |_| HOST_PROGRAM_PATH.to_owned()),
        stdio,
    })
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
