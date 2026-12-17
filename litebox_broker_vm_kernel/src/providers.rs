// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The broker core's providers: hardware randomness, timers, `/dev` (standard
//! streams from the runner's [`StdioProvider`], `null`, `urandom`),
//! optionally, a root over a tar, host directories ([`Share`]s' binds),
//! read-only or writable, over FUSE, sockets, and kernel shared memory for
//! files and segments ([`KernelMemoryProvider`]).

use crate::share::{self, Bind, Share};
use crate::shared_memory::{KernelMemoryProvider, MemoryRegistry};
use alloc::sync::Arc;
use alloc::vec::Vec;
use litebox_broker_core::fs::read_only::ReadOnly;
use litebox_broker_core::{
    BrokerCore, BrokerCoreLimits, BrokerError, ObjectRights, PolicyEngine, SocketPolicy,
    VsockPolicy,
    fs::{
        FileService, Mode, UserInfo,
        composer::{Composer, ComposerBuilder},
        devices::Devices,
        in_mem::{InMem, InitialNode},
        overlay::Overlay,
        procfs::ProcFs,
        resolver::Resolver,
        shared_storage::{SharedFileLimit, SharedFileMemoryProvider},
        tar_ro::TarRo,
    },
    pid_namespace::PidNamespace,
    random::{RandomProvider, RandomProviderError},
    socket::SocketProvider,
    stdio::StdioProvider,
    timer::TimerProvider,
    vsock_socket::VsockProvider,
};
use litebox_broker_protocol::process::PidNamespaceOptions;
use litebox_platform::sync::Mutex;
use litebox_platform_vm_kernel::VmKernel;
use litebox_platform_vm_kernel::mm::shared_memory::Reaper;

/// The HAL's hardware CSPRNG as the broker's randomness.
struct HardwareRandom(litebox_hal::rng::Hardware);

impl RandomProvider for HardwareRandom {
    fn fill(&self, output: &mut [u8]) -> Result<(), RandomProviderError> {
        self.0.fill(output).map_err(|_| RandomProviderError)
    }
}

type PendingMounts = (ComposerBuilder<VmKernel>, Vec<Share>);

/// A mediated mount needs a running scheduler: the first root's handshake
/// performs INIT and resolves the bind roots on its broker thread. A driver
/// cannot handshake, so it never needs the mounts it is serving. Serialize
/// initializers with a sleeping mutex, not a spin lock held across IPC.
pub(crate) struct Files {
    ready: spin::Once<Arc<dyn FileService>>,
    pending: Mutex<VmKernel, Option<PendingMounts>>,
}

impl Files {
    pub(crate) fn get(&self) -> Result<&Arc<dyn FileService>, BrokerError> {
        if let Some(fs) = self.ready.get() {
            return Ok(fs);
        }
        let mut pending = self.pending.lock();
        if let Some((composer, shares)) = pending.take() {
            let fs = mount_shares(composer, shares)?;
            return Ok(self.ready.call_once(|| fs));
        }
        // A failed mount must not expose a partially built namespace or
        // silently reveal the rootfs hidden beneath the missing mount.
        self.ready.get().ok_or(BrokerError::Internal)
    }
}

fn file_service(
    shared_memory: &Arc<dyn SharedFileMemoryProvider>,
    root: Option<&'static [u8]>,
    pod_archive: bool,
    shares: Vec<Share>,
    stdio: Arc<dyn StdioProvider>,
    random: Arc<dyn RandomProvider>,
) -> Files {
    let devices = move |allocator| Devices::new(allocator, Arc::clone(&stdio), Arc::clone(&random));
    // Files move into kernel shared memory once mapped `MAP_SHARED`, keeping
    // their slots, under one limit, until deleted.
    // TODO: a copied-up file keeps its slot and memory even once deleted, as
    // with the hosted broker: the overlay never drops its upper handle
    // (`copied_up`). The fix belongs in the broker core.
    let limit = Arc::new(SharedFileLimit::new(LIMITS.max_shared_files));
    let in_mem = |initial, allocator| {
        let in_mem = InMem::<VmKernel>::new_initialized(initial, allocator);
        if LIMITS.max_shared_files == 0 {
            in_mem
        } else {
            in_mem.with_shared_memory(Arc::clone(shared_memory), Arc::clone(&limit))
        }
    };
    let mut containers = Vec::new();
    let mut composer = Composer::<VmKernel>::builder().runtime_devices(devices.clone());
    if LIMITS.max_shared_files != 0 {
        // Those of in-memory file systems that guests mount too.
        composer = composer.runtime_shared_memory(Arc::clone(shared_memory), Arc::clone(&limit));
    }
    if let Some(root) = root {
        composer = composer.mount_nestable("/", |allocators| {
            let tmp = InitialNode::Directory {
                mode: Mode::RWXU | Mode::RWXG | Mode::RWXO,
                owner: UserInfo::ROOT,
            };
            let upper = in_mem([("/tmp", tmp)], allocators.next());
            let tar = TarRo::new(root.into(), allocators.next());
            if pod_archive {
                containers = tar.container_roots();
            }
            Overlay::<VmKernel>::new(upper, tar, allocators.next())
        });
    }
    composer = composer.mount("/proc", ProcFs::new).mount("/dev", &devices);
    for (path, tar) in containers {
        // Only what the containerd shim put in the archive, with the root's mode and owner too.
        let (mode, owner) = tar.root_mode_and_owner();
        composer = composer
            .mount_nestable(&path, |allocators| {
                let root = InitialNode::Directory { mode, owner };
                let upper = in_mem([("/", root)], allocators.next());
                Overlay::<VmKernel>::new(upper, tar, allocators.next())
            })
            .mount(&alloc::format!("{path}/proc"), ProcFs::new)
            .mount(&alloc::format!("{path}/dev"), &devices);
    }
    let deferred = shares
        .iter()
        .any(|s| !s.binds.is_empty() && s.transport.session().is_some());
    let files = Files {
        ready: spin::Once::new(),
        pending: Mutex::new(Some((composer, shares))),
    };
    if !deferred {
        files.get().expect("mounting the broker file service");
    }
    files
}

fn mount_shares(
    mut composer: ComposerBuilder<VmKernel>,
    shares: Vec<Share>,
) -> Result<Arc<dyn FileService>, BrokerError> {
    for Share {
        tag,
        transport,
        binds,
    } in shares.into_iter().filter(|share| !share.binds.is_empty())
    {
        let connection = share::connect(transport).map_err(|error| {
            log::warn!("connecting to the share {tag}: FUSE: {error}");
            BrokerError::Internal
        })?;
        for Bind {
            directory,
            path,
            writable,
            ..
        } in binds
        {
            let mounted = if writable {
                composer.try_mount(&path, |allocator| {
                    share::open(&connection, &directory, allocator)
                })
            } else {
                composer.try_mount(&path, |allocator| {
                    share::open(&connection, &directory, allocator).map(ReadOnly::new)
                })
            };
            composer = mounted.map_err(|error| {
                log::warn!("mounting {tag}'s {directory} at {path}: FUSE: {error}");
                BrokerError::Internal
            })?;
        }
    }
    let devices = composer.build().map_err(|error| {
        log::warn!("broker file service: {error:?}");
        BrokerError::Internal
    })?;
    Ok(Arc::new(Resolver::<VmKernel, _>::new(devices)))
}

/// The broker core's limits, which the network stack also applies.
pub(crate) const LIMITS: BrokerCoreLimits = BrokerCoreLimits::DEFAULT;

/// A random value, from the hardware CSPRNG.
///
/// # Panics
///
/// Without a hardware CSPRNG.
pub(crate) fn random() -> u64 {
    let mut random = [0; 8];
    litebox_hal::rng::hardware()
        .fill(&mut random)
        .unwrap_or_else(|_| panic!("hardware CSPRNG failed"));
    u64::from_ne_bytes(random)
}

/// Creates the broker core, along with the PID namespace and file service of
/// the processes the kernel starts.
///
/// Runner processes, which the kernel vouches for, may open and use files: the
/// devices, `root`'s, if any, and the shares' binds (read-only unless `rw`);
/// sockets, to `socket_policy`'s destinations; with a `vsock` provider, vsock
/// sockets, to and on any port; and, if `allow_process_duplication`, start
/// child processes.
///
/// # Panics
///
/// Without a hardware CSPRNG, on a second call, or if a bind cannot be
/// mounted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn core(
    objects: Arc<MemoryRegistry>,
    reaper: Arc<Reaper>,
    root: Option<&'static [u8]>,
    pod_archive: bool,
    shares: Vec<Share>,
    stdio: Arc<dyn StdioProvider>,
    timers: Arc<dyn TimerProvider>,
    sockets: Arc<dyn SocketProvider>,
    socket_policy: &SocketPolicy,
    vsock: Option<Arc<dyn VsockProvider>>,
    allow_process_duplication: bool,
    pid_namespace: PidNamespaceOptions,
) -> (Arc<BrokerCore>, Arc<PidNamespace>, Files) {
    let random: Arc<dyn RandomProvider> = Arc::new(HardwareRandom(litebox_hal::rng::hardware()));
    let shared_memory: Arc<dyn SharedFileMemoryProvider> =
        Arc::new(KernelMemoryProvider(objects, reaper));
    let core = BrokerCore::new(
        PolicyEngine::with_host_guaranteed_rights(ObjectRights::WAIT | ObjectRights::WRITE)
            .with_socket_policy(*socket_policy)
            .with_vsock_policy(if vsock.is_some() {
                VsockPolicy::any()
            } else {
                VsockPolicy::deny()
            })
            .with_process_duplication_enabled(allow_process_duplication),
        LIMITS,
        sockets,
        vsock,
        Arc::clone(&random),
        timers,
        Some(Arc::clone(&shared_memory)),
    )
    .unwrap_or_else(|error| panic!("broker core: {error:?}"));
    let pid_namespace = PidNamespace::with_options(&core, pid_namespace)
        .unwrap_or_else(|error| panic!("PID namespace: {error:?}"));
    let fs = file_service(&shared_memory, root, pod_archive, shares, stdio, random);
    (core, Arc::new(pid_namespace), fs)
}
