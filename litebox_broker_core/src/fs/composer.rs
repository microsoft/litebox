// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Support for composing [`Backend`]s by mounting them.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicUsize, Ordering};

use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use litebox_platform::sync::{Mutex, RawSyncPrimitivesProvider, RwLock};

use super::backend::{
    Backend, BackendHandles, Caller, CreationMetadata, DirHandle, DirPathResult, FileHandle,
    HandleRef, LinkTarget, PermissionCheck, PermissionInfo, Resolution, ResolvedDir, ResolvedFile,
    ResolvedTarget, SeekBehavior,
};
use super::errors::{
    ChmodError, ChownError, FileStatusError, MapSharedError, MkdirError, OpenError, PathError,
    ReadDirError, ReadError, RenameError, ResolutionError, RmdirError, SymlinkError, SyncError,
    TruncateError, UnlinkError, WalkError, WriteError,
};
use super::errors::{open_to_walk_error, walk_error_or};
use super::inode_allocator::{InodeAllocator, InodeAllocators};
use super::procfs::ProcFs;
use super::shared_storage::{SharedFile, SharedFileLimit, SharedFileMemoryProvider};
use super::{DirEntry, FileStatus, FileType, Mode, NodeInfo, OFlags, UserInfo};
use crate::readiness::ReadinessSource;
use thiserror::Error;

/// A [`Backend`] composed from mounted [`Backend`]s at various paths.
pub struct Composer<Platform: RawSyncPrimitivesProvider> {
    state: RwLock<Platform, MountState>,
    resources: Arc<MountResources>,
    /// Shared by all copies of this view. The resolver holds it from lookup to completion of
    /// each mount, mkdir, rmdir, and rename, so no view can mount on a directory that another
    /// is creating, removing, or renaming.
    pub(super) mount_lock: Arc<Mutex<Platform, ()>>,
}

#[derive(Clone)]
struct MountState {
    // Append-only in each view: borrowed backend handles point into the published mounts.
    mounts: Vec<Arc<Mount>>,
    // TODO(jayb): We have these to account for `/mnt` in something like mounting `/mnt/foo`; I am
    // not certain this is the best design (maybe we should have something _explicitly_ make
    // `/mnt`), but for now, this is the design I've chosen.
    virtual_dirs: Vec<VirtualDir>,
}

/// Device and inode allocators and the runtime mount budget, shared by all related views.
struct MountResources {
    allocators: InodeAllocators,
    virtual_dir_allocator: InodeAllocator,
    runtime_mounts: AtomicUsize,
    devices: Option<DevicesFactory>,
    shared_memory: Option<SharedMemory>,
}

/// What lets an `InMem`'s files be mapped shared (see `InMem::with_shared_memory`).
type SharedMemory = (Arc<dyn SharedFileMemoryProvider>, Arc<SharedFileLimit>);

type DevicesFactory = Box<dyn Fn(InodeAllocator) -> Box<dyn Backend> + Send + Sync>;

struct RuntimeMountSlot(Arc<MountResources>);

impl RuntimeMountSlot {
    fn reserve(resources: &Arc<MountResources>) -> Result<Self, MountError> {
        if crate::quota::try_increment(&resources.runtime_mounts, RUNTIME_MOUNT_CAPACITY) {
            Ok(Self(Arc::clone(resources)))
        } else {
            Err(MountError::NoSpace)
        }
    }
}

impl Drop for RuntimeMountSlot {
    fn drop(&mut self) {
        self.0.runtime_mounts.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A [`Composer`] builder.
// XXX(jayb): Possibly replaceable by `Composer::new(root)` + runtime `mount`, once that supports
// nestable/fallible constructors and startup mounts don't count against the runtime cap.
pub struct ComposerBuilder<Platform: RawSyncPrimitivesProvider> {
    mounts: Vec<(String, Box<dyn Backend>)>,
    allocators: InodeAllocators,
    devices: Option<DevicesFactory>,
    shared_memory: Option<SharedMemory>,
    _sync: PhantomData<fn() -> Platform>,
}

/// A backend mounted at a path in one or more views.
struct Mount {
    path: Vec<String>,
    shared: Arc<MountedBackend>,
}

/// What all mounts of one backend share, in any view and at any path.
struct MountedBackend {
    backend: Box<dyn Backend>,
    /// Mount points on this backend, relative to its root, from any related view. A live one
    /// keeps its directory and ancestors from being removed or renamed.
    points: spin::Mutex<Vec<(Vec<String>, Weak<Mount>)>>,
    /// Returns a unit of the runtime mount budget when the last view drops this backend's
    /// mounts; `None` for startup mounts.
    slot: Option<RuntimeMountSlot>,
}

impl Mount {
    fn new(path: Vec<String>, backend: Box<dyn Backend>, slot: Option<RuntimeMountSlot>) -> Self {
        Self {
            path,
            shared: Arc::new(MountedBackend {
                backend,
                points: spin::Mutex::default(),
                slot,
            }),
        }
    }

    fn backend(&self) -> &dyn Backend {
        self.shared.backend.as_ref()
    }

    fn pin(&self, mount: &Arc<Mount>) {
        let point = mount.path[self.path.len()..].to_vec();
        let mut points = self.shared.points.lock();
        points.retain(|(_, point)| point.strong_count() != 0);
        points.push((point, Arc::downgrade(mount)));
    }

    /// Whether a live mount point lies at or below `path`, in this mount's view.
    fn protects(&self, path: &[String]) -> bool {
        let Some(path) = path.strip_prefix(self.path.as_slice()) else {
            return false;
        };
        self.shared
            .points
            .lock()
            .iter()
            .any(|(point, mount)| mount.strong_count() != 0 && point.starts_with(path))
    }

    fn has_caller_relative_ancestor(&self, descendant: &[String]) -> bool {
        // XXX: Path-keyed mounts can't follow a procfs PID across namespaces or PID reuse; reject
        // until mounts bind to identity.
        descendant
            .strip_prefix(self.path.as_slice())
            .and_then(|suffix| suffix.first())
            .is_some_and(|name| {
                ProcFs::caller_relative_name(name)
                    && (self.backend() as &dyn core::any::Any).is::<ProcFs>()
            })
    }
}

/// Synthetic directory needed to connect mount points.
#[derive(Clone)]
struct VirtualDir {
    path: Vec<String>,
    node_info: NodeInfo,
}

/// Composer construction errors.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum BuildError {
    #[error("composer must have at least one mount")]
    NoMounts,
    #[error("mount paths must be absolute normalized paths")]
    InvalidMountPath,
    #[error("two backends were mounted at the same path")]
    DuplicateMountPath,
}

/// Runtime mount errors.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum MountError {
    #[error("mount paths must be absolute normalized paths")]
    InvalidMountPath,
    #[error("a backend is already mounted at this path")]
    Busy,
    #[error("runtime mount capacity is exhausted")]
    NoSpace,
}

// XXX(jayb): Arbitrary cap; Linux allows ~100k. Revisit once unmount exists.
const RUNTIME_MOUNT_CAPACITY: usize = 256;

fn parse_mount_path(raw: &str) -> Result<Vec<String>, MountError> {
    if !raw.starts_with('/') || raw.contains('\0') {
        return Err(MountError::InvalidMountPath);
    }
    let path: Vec<String> = raw
        .split('/')
        .skip(1)
        .filter(|component| !component.is_empty())
        .map(ToString::to_string)
        .collect();
    if path
        .iter()
        .any(|component| component == "." || component == "..")
        || raw != format!("/{}", path.join("/"))
    {
        return Err(MountError::InvalidMountPath);
    }
    Ok(path)
}

impl<Platform: RawSyncPrimitivesProvider> Composer<Platform> {
    /// Copy the mount layout into a new view. Existing mounts are shared, with the same device
    /// and inode numbers; later mounts appear only in the view that makes them. Related views
    /// share one runtime mount budget, and copying uses none of it. A handle works in another
    /// view only if [`Self::shares_handle`] accepts it.
    #[must_use]
    pub(super) fn copy_mount_view(&self) -> Self {
        Self {
            state: RwLock::new(self.state.read().clone()),
            resources: Arc::clone(&self.resources),
            mount_lock: Arc::clone(&self.mount_lock),
        }
    }

    /// Whether `dir`, opened by a walk from the root, is the root.
    pub(super) fn is_root(dir: &DirHandle) -> bool {
        match &dir.get_typed::<Self>().inner {
            ComposerDirHandleInner::Virtual { path }
            | ComposerDirHandleInner::Mounted { path, .. } => path.is_empty(),
        }
    }

    /// A new view of the mount whose root is `dir`, opened by a walk from the root, and of the
    /// mounts below it, with that mount at `/`. The mounts share their backends, mount points, and
    /// budget with this view's, but not their handles (see [`Self::shares_handle`]). `None` unless
    /// `dir` is the root of a mount other than `/`.
    pub(super) fn rerooted_view(&self, dir: &DirHandle) -> Option<Self> {
        let ComposerDirHandleInner::Mounted {
            path, mount_index, ..
        } = &dir.get_typed::<Self>().inner
        else {
            return None;
        };
        let mount = self.initialized_mount(*mount_index);
        // A walk from the root records the route it takes, which is a mount's path only where
        // the walk entered that mount, at its root.
        if path.is_empty() || *path != mount.path {
            return None;
        }
        Some(self.view_below(&mount.path))
    }

    /// See [`Self::rerooted_view`].
    fn view_below(&self, root: &[String]) -> Self {
        let state = self.state.read();
        let mounts: Vec<Arc<Mount>> = state
            .mounts
            .iter()
            .filter(|mount| mount.path.starts_with(root))
            .map(|mount| {
                Arc::new(Mount {
                    path: mount.path[root.len()..].to_vec(),
                    shared: Arc::clone(&mount.shared),
                })
            })
            .collect();
        for mount in &mounts {
            if let Some(parent) = mounts
                .iter()
                .filter(|other| {
                    other.path.len() < mount.path.len() && mount.path.starts_with(&other.path)
                })
                .max_by_key(|other| other.path.len())
            {
                parent.pin(mount);
            }
        }
        let mut virtual_dirs: Vec<VirtualDir> = vec![];
        for mount in &mounts {
            for len in 0..mount.path.len() {
                let path = &mount.path[..len];
                if virtual_dirs.iter().any(|dir| dir.path == path) {
                    continue;
                }
                // The same directory keeps its inode number.
                let node_info = state
                    .virtual_dirs
                    .iter()
                    .find(|dir| dir.path.strip_prefix(root) == Some(path))
                    .map_or_else(
                        || self.resources.virtual_dir_allocator.next(),
                        |dir| dir.node_info,
                    );
                virtual_dirs.push(VirtualDir {
                    path: path.to_vec(),
                    node_info,
                });
            }
        }
        Self {
            state: RwLock::new(MountState {
                mounts,
                virtual_dirs,
            }),
            resources: Arc::clone(&self.resources),
            mount_lock: Arc::clone(&self.mount_lock),
        }
    }

    /// Whether `handle`, produced by `other`, names the same object in this view, so walks
    /// may start from it here. This holds if both views contain the mount the handle came from
    /// or, for a synthesized directory, if both are related views with the same one at its path.
    pub(super) fn shares_handle(&self, other: &Self, handle: HandleRef<'_>) -> bool {
        let mount_index = match handle {
            HandleRef::File(file) => file.get_typed::<Self>().mount_index,
            HandleRef::Dir(dir) => match &dir.get_typed::<Self>().inner {
                ComposerDirHandleInner::Mounted { mount_index, .. } => *mount_index,
                ComposerDirHandleInner::Virtual { path } => {
                    // Unrelated views number their virtual directories alike.
                    let node = |view: &Self| {
                        view.state
                            .read()
                            .virtual_dirs
                            .iter()
                            .find(|dir| dir.path == *path)
                            .map(|dir| dir.node_info)
                    };
                    return Arc::ptr_eq(&self.resources, &other.resources)
                        && node(self).is_some_and(|node_info| node(other) == Some(node_info));
                }
            },
        };
        // Both views keep their mounts alive while borrowed, so equal addresses are one mount.
        self.mount_at(mount_index)
            .zip(other.mount_at(mount_index))
            .is_some_and(|(mine, theirs)| core::ptr::eq(mine, theirs))
    }

    /// Append a mounted backend without invalidating existing handles.
    ///
    /// Missing ancestor directories are synthesized; callers that require an existing target
    /// directory must validate it before calling this method.
    ///
    /// # Deadlocks
    ///
    /// `make` runs while the namespace state is exclusively locked; it must not access this
    /// `Composer`.
    pub fn mount<B: Backend>(
        &self,
        path: &str,
        make: impl FnOnce(InodeAllocator) -> B,
    ) -> Result<(), MountError> {
        self.mount_boxed(path, |allocator| Box::new(make(allocator)))
    }

    /// Mounts `/proc` and, with [`ComposerBuilder::runtime_devices`], `/dev` on the root's
    /// directories of those names, which `is_dir` looks up, unless mounts are at or below them.
    /// Fails with `is_dir`'s error before mounting anything. For mounts guests may request, see
    /// the `XXX` on `Resolver::mount_in_mem`.
    pub(super) fn mount_proc_and_dev<E>(
        &self,
        is_dir: impl Fn(&str) -> Result<bool, E>,
    ) -> Result<Result<(), MountError>, E> {
        // A missing directory would pin a name the backend lacks in other views.
        let vacant = |name: &str| {
            let path = [name.to_string()];
            let relation =
                MountRelation::of(self.state.read().mounts.iter().map(Arc::as_ref), &path);
            Ok(relation == MountRelation::Unrelated && is_dir(&format!("/{name}"))?)
        };
        let proc = vacant("proc")?;
        let dev = match &self.resources.devices {
            Some(make) if vacant("dev")? => Some(make),
            _ => None,
        };
        if proc && let Err(error) = self.mount("/proc", ProcFs::new) {
            return Ok(Err(error));
        }
        Ok(dev.map_or(Ok(()), |make| self.mount_boxed("/dev", make)))
    }

    /// What in-memory file systems that guests mount map their files shared with, if any (see
    /// [`ComposerBuilder::runtime_shared_memory`]).
    pub(super) fn runtime_shared_memory(&self) -> Option<SharedMemory> {
        self.resources.shared_memory.clone()
    }

    /// A new backend whose root is `dir`, for a bind mount of it (see [`Backend::subtree`]), to
    /// mount with [`Self::mount_subtree`]. Fails with `NotSupported` for a directory that no
    /// backend has, and, as Linux does for a nonrecursive bind over locked mounts, for one with
    /// startup mounts below it, which the bind would uncover.
    // XXX: A mount below a bind pins only the bind's backend, so the directory it covers can still
    // be renamed or removed through the source, as path-keyed mounts allow (see `insert_mount`).
    pub(super) fn bind_source(&self, dir: &DirHandle) -> Result<Box<dyn Backend>, OpenError> {
        let ComposerDirHandleInner::Mounted {
            path,
            mount_index,
            handle,
        } = &dir.get_typed::<Self>().inner
        else {
            return Err(OpenError::NotSupported);
        };
        if self.initialized_mounts().any(|(_, mount)| {
            mount.shared.slot.is_none()
                && mount.path.len() > path.len()
                && mount.path.starts_with(path)
        }) {
            return Err(OpenError::NotSupported);
        }
        self.backend(*mount_index).subtree(handle, false)
    }

    /// Mounts a backend from [`Self::bind_source`] at `path`. Fails with `Busy` if mounts are below
    /// `path`, which would still cover the bind's directories.
    pub(super) fn mount_subtree(
        &self,
        path: &str,
        backend: Box<dyn Backend>,
    ) -> Result<(), MountError> {
        let parsed = parse_mount_path(path)?;
        if MountRelation::of(self.state.read().mounts.iter().map(Arc::as_ref), &parsed)
            == MountRelation::AncestorOfMount
        {
            return Err(MountError::Busy);
        }
        self.insert_mount(path, || backend)
    }

    fn mount_boxed(
        &self,
        path: &str,
        make: impl FnOnce(InodeAllocator) -> Box<dyn Backend>,
    ) -> Result<(), MountError> {
        self.insert_mount(path, || make(self.resources.allocators.next()))
    }

    fn insert_mount(
        &self,
        path: &str,
        make: impl FnOnce() -> Box<dyn Backend>,
    ) -> Result<(), MountError> {
        let path = parse_mount_path(path)?;
        let mut state = self.state.write();
        // XXX(jayb): No mount stacking or unmount; Linux would stack here instead of EBUSY.
        if MountRelation::of(state.mounts.iter().map(Arc::as_ref), &path) == MountRelation::Exact {
            return Err(MountError::Busy);
        }
        let slot = RuntimeMountSlot::reserve(&self.resources)?;
        let mount = Mount::new(path, make(), Some(slot));
        if state.mounts.iter().any(|other| {
            other.has_caller_relative_ancestor(&mount.path)
                || mount.has_caller_relative_ancestor(&other.path)
        }) {
            return Err(MountError::InvalidMountPath);
        }
        let mount = Arc::new(mount);
        // The most specific mounted ancestor supplies the covered directory. Pins belong
        // to that backend, not to the pathname in unrelated private mounts at the same path.
        if let Some(parent) = state
            .mounts
            .iter()
            .filter(|other| mount.path.starts_with(&other.path))
            .max_by_key(|other| other.path.len())
        {
            parent.pin(&mount);
        }
        let MountState {
            mounts,
            virtual_dirs,
        } = &mut *state;
        for len in 0..mount.path.len() {
            let ancestor = &mount.path[..len];
            if virtual_dirs.iter().any(|dir| dir.path == ancestor) {
                continue;
            }
            virtual_dirs.push(VirtualDir {
                path: ancestor.to_vec(),
                node_info: self.resources.virtual_dir_allocator.next(),
            });
        }
        // Publish fallback metadata first: a host ancestor can disappear after validation.
        // XXX(jayb): Mounts are keyed by path, not dentry; renaming an ancestor doesn't move the
        // mount as on Linux.
        mounts.push(mount);
        Ok(())
    }

    fn with_metadata_handle<R, E>(
        &self,
        handle: HandleRef<'_>,
        read_only: E,
        update: impl FnOnce(&dyn Backend, HandleRef<'_>) -> Result<R, E>,
    ) -> Result<R, E> {
        match handle {
            HandleRef::File(handle) => {
                let handle = handle.get_typed::<Self>();
                update(
                    self.backend(handle.mount_index),
                    HandleRef::File(&handle.handle),
                )
            }
            HandleRef::Dir(handle) => match &handle.get_typed::<Self>().inner {
                ComposerDirHandleInner::Virtual { .. } => Err(read_only),
                ComposerDirHandleInner::Mounted {
                    mount_index,
                    handle,
                    ..
                } => update(self.backend(*mount_index), HandleRef::Dir(handle)),
            },
        }
    }

    fn with_metadata_target<R, E>(
        &self,
        target: ResolvedTarget<'_>,
        read_only: E,
        update: impl FnOnce(&dyn Backend, ResolvedTarget<'_>) -> Result<R, E>,
    ) -> Result<R, E> {
        match target {
            ResolvedTarget::File(target) => {
                let target = target.into_typed::<Self>();
                update(self.backend(target.mount_index), target.target)
            }
            ResolvedTarget::Dir(target) => match target.into_typed::<Self>().inner {
                ComposerWalkingDirHandleInner::Virtual { .. } => Err(read_only),
                ComposerWalkingDirHandleInner::Mounted {
                    mount_index,
                    target,
                    ..
                } => update(self.backend(mount_index), target),
            },
        }
    }

    /// Start building an empty composer.
    #[must_use]
    pub fn builder() -> ComposerBuilder<Platform> {
        ComposerBuilder {
            mounts: vec![],
            // XXX(jayb): Each builder numbers devices from 1, so nesting composers (unsupported
            // for now) would collide device IDs unless the outer `InodeAllocators` is threaded in.
            allocators: InodeAllocators::new(),
            devices: None,
            shared_memory: None,
            _sync: PhantomData,
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider> ComposerBuilder<Platform> {
    /// Lets a root moved onto `/` get devices made with `make` (see `Composer::mount_proc_and_dev`).
    #[must_use]
    pub fn runtime_devices<B: Backend>(
        mut self,
        make: impl Fn(InodeAllocator) -> B + Send + Sync + 'static,
    ) -> Self {
        self.devices = Some(Box::new(move |allocator| Box::new(make(allocator))));
        self
    }

    /// Lets in-memory file systems that guests mount (see `Resolver::mount_in_mem`) map their
    /// files shared, as `InMem::with_shared_memory` does.
    #[must_use]
    pub fn runtime_shared_memory(
        mut self,
        provider: Arc<dyn SharedFileMemoryProvider>,
        limit: Arc<SharedFileLimit>,
    ) -> Self {
        self.shared_memory = Some((provider, limit));
        self
    }

    /// Add a backend mounted at `path`.
    #[must_use]
    pub fn mount<B: Backend>(self, path: &str, backend: impl FnOnce(InodeAllocator) -> B) -> Self {
        self.try_mount(path, |allocator| Ok::<_, Infallible>(backend(allocator)))
            .unwrap_or_else(|never| match never {})
    }

    /// Add a backend mounted at `path`, propagating errors from its constructor.
    ///
    /// The backend is only mounted when construction succeeds.
    pub fn try_mount<B: Backend, E>(
        self,
        path: &str,
        backend: impl FnOnce(InodeAllocator) -> Result<B, E>,
    ) -> Result<Self, E> {
        self.try_mount_nestable(path, |allocators| backend(allocators.next()))
    }

    /// Add a backend mounted at `path`, which may draw an allocator per backend it is made of.
    #[must_use]
    pub fn mount_nestable<B: Backend>(
        self,
        path: &str,
        backend: impl FnOnce(&InodeAllocators) -> B,
    ) -> Self {
        self.try_mount_nestable(path, |allocators| Ok::<_, Infallible>(backend(allocators)))
            .unwrap_or_else(|never| match never {})
    }

    /// Add a backend mounted at `path` using a fallible constructor which may draw an allocator
    /// per backend it is made of.
    ///
    /// The backend is only mounted when construction succeeds.
    pub fn try_mount_nestable<B: Backend, E>(
        mut self,
        path: &str,
        backend: impl FnOnce(&InodeAllocators) -> Result<B, E>,
    ) -> Result<Self, E> {
        let backend = backend(&self.allocators)?;
        self.mounts.push((path.into(), Box::new(backend)));
        Ok(self)
    }

    /// Validate mount paths and finalize the composer.
    pub fn build(self) -> Result<Composer<Platform>, BuildError> {
        if self.mounts.is_empty() {
            return Err(BuildError::NoMounts);
        }

        let mut mounts = vec![];
        let mut paths = vec![];
        for (raw, backend) in self.mounts {
            let path = parse_mount_path(&raw).map_err(|_| BuildError::InvalidMountPath)?;
            paths.push(path.clone());
            mounts.push(Mount::new(path, backend, None));
        }

        let sorted_paths = {
            let mut p = paths.clone();
            p.sort();
            p
        };
        if sorted_paths.array_windows().any(|[a, b]| a == b) {
            return Err(BuildError::DuplicateMountPath);
        }
        if mounts.iter().any(|mount| {
            paths
                .iter()
                .any(|path| mount.has_caller_relative_ancestor(path))
        }) {
            return Err(BuildError::InvalidMountPath);
        }

        // TODO(jayb): Decide whether mounting a deep path should implicitly synthesize
        // missing ancestor directories like `/mnt` and `/mnt/foo`.
        let virtual_dir_allocator = self.allocators.next();
        let mut virtual_dirs = vec![];
        for mount_path in paths {
            for len in 0..mount_path.len() {
                let path = mount_path[..len].to_vec();
                if MountRelation::of(&mounts, &path) == MountRelation::Exact
                    || virtual_dirs.iter().any(|dir: &VirtualDir| dir.path == path)
                {
                    continue;
                }
                virtual_dirs.push(VirtualDir {
                    path,
                    node_info: virtual_dir_allocator.next(),
                });
            }
        }

        // TODO(jayb): Validate mounted backend device IDs once backends expose that cheaply.
        Ok(Composer {
            mount_lock: Arc::new(Mutex::new(())),
            state: RwLock::new(MountState {
                mounts: mounts.into_iter().map(Arc::new).collect(),
                virtual_dirs,
            }),
            resources: Arc::new(MountResources {
                allocators: self.allocators,
                virtual_dir_allocator,
                runtime_mounts: AtomicUsize::new(0),
                devices: self.devices,
                shared_memory: self.shared_memory,
            }),
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MountRelation {
    Exact,
    AncestorOfMount,
    Unrelated,
}

impl MountRelation {
    fn of<'a>(mounts: impl IntoIterator<Item = &'a Mount>, path: &[String]) -> Self {
        let mut relation = MountRelation::Unrelated;
        for mount in mounts {
            if mount.path == path {
                return MountRelation::Exact;
            }
            if path.len() < mount.path.len() && mount.path.starts_with(path) {
                relation = MountRelation::AncestorOfMount;
            }
        }
        relation
    }
}

fn append_components(mut path: Vec<String>, components: &[&str]) -> Vec<String> {
    path.extend(components.iter().map(|component| (*component).to_string()));
    path
}

impl<Platform: RawSyncPrimitivesProvider> Composer<Platform> {
    fn mount_at(&self, index: usize) -> Option<&Mount> {
        let mount = core::ptr::from_ref(self.state.read().mounts.get(index)?.as_ref());
        // SAFETY: This view only appends Arcs; its own strong reference keeps each published
        // mount at a stable address as long as `self` is borrowed, independently of other views.
        // The read lock synchronizes publication and is released before calling into a backend.
        Some(unsafe { &*mount })
    }

    fn initialized_mounts(&self) -> impl Iterator<Item = (usize, &Mount)> {
        (0..).map_while(move |index| self.mount_at(index).map(|mount| (index, mount)))
    }

    fn initialized_mount(&self, index: usize) -> &Mount {
        self.mount_at(index)
            .expect("handle refers to an initialized mount")
    }

    fn backend(&self, index: usize) -> &dyn Backend {
        self.initialized_mount(index).backend()
    }

    /// Namespace location of a directory inside `mount`, used to find mount crossings below it,
    /// or `None` if the location recorded when the handle was created should be used.
    ///
    /// The recorded location is only trusted when no mount is nested below `mount` and no mount
    /// in any related view lies on its backend, or when the backend cannot name the directory,
    /// since a rename or a later runtime mount can make it stale.
    fn current_route(
        &self,
        caller: Caller<'_>,
        mount: &Mount,
        dir: &DirHandle,
    ) -> Result<Option<Vec<String>>, WalkError> {
        if !self.needs_current_route(mount) {
            return Ok(None);
        }
        Self::route_from_backend_path(mount, mount.backend().dir_path(caller, dir))
    }

    /// Whether a mount nested in `mount` is above `route`, or, if `at`, at it: the directory
    /// `route` names in `mount` is no longer reachable by it, so it places no mount.
    fn covered(&self, mount: &Mount, route: &[String], at: bool) -> bool {
        self.nested_mounts(&mount.path)
            .any(|other| route.starts_with(&other.path) && (at || other.path.len() < route.len()))
    }

    /// A later mount can hide a handle's path. Fall back to its recorded name in that case.
    fn mounted_path(&self, mount: &Mount, suffix: Option<Vec<String>>) -> Option<Vec<String>> {
        let suffix = suffix?;
        let mut path = mount.path.clone();
        path.extend(suffix);
        (!self.covered(mount, &path, true)).then_some(path)
    }

    fn has_nested_mount(&self, path: &[String]) -> bool {
        self.nested_mounts(path).next().is_some()
    }

    /// Whether a rename could have made a recorded path in `mount` stale in a way that matters:
    /// a nested mount in this view, or a mount on this backend in any related view.
    fn needs_current_route(&self, mount: &Mount) -> bool {
        self.has_nested_mount(&mount.path)
            || mount
                .shared
                .points
                .lock()
                .iter()
                .any(|(_, point)| point.strong_count() != 0)
    }

    /// Mounts strictly below `path`.
    fn nested_mounts(&self, path: &[String]) -> impl Iterator<Item = &Mount> {
        self.initialized_mounts()
            .map(|(_, other)| other)
            .filter(move |other| other.path.len() > path.len() && other.path.starts_with(path))
    }

    /// The route of a directory inside `mount` whose backend path is `backend_path` (see
    /// [`Self::current_route`]).
    fn route_from_backend_path(
        mount: &Mount,
        backend_path: DirPathResult,
    ) -> Result<Option<Vec<String>>, WalkError> {
        // Mount paths never contain empty components. Use this marker to keep walking
        // the held directory (e.g., resolve `..` would pop the marker)
        const UNLINKED_ROUTE_COMPONENT: &str = "";

        let mut route = mount.path.clone();
        match backend_path {
            Ok(Some(path)) => route.extend(path),
            // XXX: A backend that can't name the directory (e.g., 9P) leaves a recorded route
            // that a rename may have made stale, so a mount point or pin below it can be missed;
            // fixing this needs dentry-keyed mounts (see `mount`).
            Ok(None) => return Ok(None),
            Err(WalkError::PathError(PathError::NoSuchFileOrDirectory)) => {
                route.push(UNLINKED_ROUTE_COMPONENT.to_string());
            }
            Err(error) => return Err(error),
        }
        Ok(Some(route))
    }

    fn mount_relation(&self, path: &[String]) -> MountRelation {
        MountRelation::of(self.initialized_mounts().map(|(_, mount)| mount), path)
    }

    fn creation_parent<'a, E>(
        &self,
        dir: ResolvedDir<'a>,
        name: &str,
        read_only: E,
    ) -> Result<(usize, ResolvedDir<'a>, Vec<String>), E> {
        let ComposerWalkingDirHandleInner::Mounted {
            path,
            mount_index,
            target,
        } = dir.into_typed::<Self>().inner
        else {
            return Err(read_only);
        };
        let ResolvedTarget::Dir(parent) = target else {
            unreachable!()
        };
        let child_path = self.checked_child_path(path, name, read_only)?;
        Ok((mount_index, parent, child_path))
    }

    /// This function exists primarily to simplify + mark implementations of mutating operations
    /// where the mutation semantics of exact mount points have not been fully figured out. This is
    /// equivalnet to `Ok(path + [name])`, but errors out if anything is either a mount point or an
    /// ancestor of a mount point.
    fn checked_child_path<E>(
        &self,
        path: Vec<String>,
        name: &str,
        error: E,
    ) -> Result<Vec<String>, E> {
        let path = append_components(path, &[name]);
        if self.mount_relation(&path) != MountRelation::Unrelated {
            // TODO(jayb): Define mutation semantics for exact mount points.
            // TODO: For unlink, rmdir and rename, check sticky ownership of the covered
            // entry before rejecting an exact mount point so non-owners get EPERM.
            return Err(error);
        }
        Ok(path)
    }

    fn check_backing_mount<E>(&self, mount: usize, path: &[String], error: E) -> Result<(), E> {
        if self
            .mount_at(mount)
            .expect("initialized mount")
            .protects(path)
        {
            Err(error)
        } else {
            Ok(())
        }
    }

    /// Returns child names from mount paths only; mounted backend contents are not inspected.
    fn immediate_mount_children(&self, path: &[String]) -> Vec<&str> {
        let mut children = vec![];
        for mount in self.nested_mounts(path) {
            let child = mount.path[path.len()].as_str();
            if !children.contains(&child) {
                children.push(child);
            }
        }
        children
    }

    fn mount_entry(name: &str) -> DirEntry {
        DirEntry {
            name: name.to_string(),
            file_type: FileType::Directory,
            // TODO(jayb): set up proper inode info for these
            ino_info: None,
        }
    }

    fn list_mount_children(&self, path: &[String]) -> Vec<DirEntry> {
        self.immediate_mount_children(path)
            .into_iter()
            .map(Self::mount_entry)
            .collect()
    }

    fn merge_mount_children(&self, mut entries: Vec<DirEntry>, path: &[String]) -> Vec<DirEntry> {
        for child in self.list_mount_children(path) {
            entries.retain(|entry| entry.name != child.name);
            entries.push(child);
        }
        entries
    }

    fn mounted_dir_status(&self, path: &[String], mut status: FileStatus) -> FileStatus {
        if status.link_count > 1 && self.has_nested_mount(path) {
            status.link_count = 1;
        }
        status
    }

    fn exact_mount_root(
        &self,
        caller: Caller<'_>,
        path: &[String],
    ) -> Result<Option<(usize, ResolvedDir<'_>)>, WalkError> {
        self.initialized_mounts()
            .find(|(_, mount)| mount.path == path)
            .map(|(index, mount)| mount.backend().root(caller).map(|root| (index, root)))
            .transpose()
    }

    fn resolved_dir<'a>(&self, dir: ComposerWalkingDirHandle<'a>) -> ResolvedDir<'a> {
        let permissions = match &dir.inner {
            ComposerWalkingDirHandleInner::Virtual { path } => {
                let status = self.virtual_dir_status(path);
                PermissionCheck::ByResolver(PermissionInfo {
                    mode: status.mode,
                    owner: status.owner,
                    on_read_only_fs: true,
                })
            }
            ComposerWalkingDirHandleInner::Mounted { target, .. } => match target {
                ResolvedTarget::Dir(handle) => handle.permissions.clone(),
                ResolvedTarget::File(_) => unreachable!(),
            },
        };
        ResolvedDir::from_typed::<Self>(dir, permissions)
    }

    fn virtual_dir_status(&self, path: &[String]) -> FileStatus {
        let node_info = self
            .state
            .read()
            .virtual_dirs
            .iter()
            .find(|dir| dir.path == path)
            .map(|dir| dir.node_info)
            .expect("virtual directory is precomputed");
        FileStatus {
            file_type: FileType::Directory,
            // rwxr-xr-x for virtual dirs
            mode: Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH,
            size: super::DEFAULT_DIRECTORY_SIZE,
            owner: UserInfo::ROOT,
            node_info,
            times: None,
            link_count: 2 + self.immediate_mount_children(path).len() as u64,
            blksize: super::DEFAULT_DIRECTORY_SIZE,
        }
    }

    /// Returns how many components can be walked before reaching another mount boundary.
    fn mounted_walk_prefix_len(&self, path: &[String], components: &[&str]) -> usize {
        let mut next_path = path.to_vec();
        for (idx, component) in components.iter().enumerate() {
            next_path = append_components(next_path, &[*component]);
            if self.mount_relation(&next_path) != MountRelation::Unrelated {
                return idx;
            }
        }
        components.len()
    }
}

/// Borrowed directory handle in a composed filesystem namespace.
pub struct ComposerWalkingDirHandle<'a> {
    inner: ComposerWalkingDirHandleInner<'a>,
}

enum ComposerWalkingDirHandleInner<'a> {
    Virtual {
        path: Vec<String>,
    },
    Mounted {
        path: Vec<String>,
        mount_index: usize,
        target: ResolvedTarget<'a>,
    },
}

impl<'a> From<ComposerWalkingDirHandleInner<'a>> for ComposerWalkingDirHandle<'a> {
    fn from(inner: ComposerWalkingDirHandleInner<'a>) -> Self {
        Self { inner }
    }
}

/// Resolved, unopened file in a composed filesystem namespace.
pub struct ComposerResolvedFile<'a> {
    mount_index: usize,
    target: ResolvedTarget<'a>,
}

/// File handle in a composed filesystem namespace.
pub struct ComposerFileHandle {
    mount_index: usize,
    handle: FileHandle,
}

/// Owned directory handle in a composed filesystem namespace.
pub struct ComposerDirHandle {
    inner: ComposerDirHandleInner,
}

enum ComposerDirHandleInner {
    Virtual {
        path: Vec<String>,
    },
    Mounted {
        path: Vec<String>,
        mount_index: usize,
        handle: DirHandle,
    },
}

impl From<ComposerDirHandleInner> for ComposerDirHandle {
    fn from(inner: ComposerDirHandleInner) -> Self {
        Self { inner }
    }
}

impl Clone for ComposerFileHandle {
    fn clone(&self) -> Self {
        Self {
            mount_index: self.mount_index,
            handle: self.handle.clone(),
        }
    }
}

impl Clone for ComposerDirHandle {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
        }
    }
}

impl Clone for ComposerDirHandleInner {
    fn clone(&self) -> Self {
        match self {
            Self::Virtual { path } => Self::Virtual { path: path.clone() },
            Self::Mounted {
                path,
                mount_index,
                handle,
            } => Self::Mounted {
                path: path.clone(),
                mount_index: *mount_index,
                handle: handle.clone(),
            },
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider> BackendHandles for Composer<Platform> {
    type ResolvedDir<'a> = ComposerWalkingDirHandle<'a>;
    type ResolvedFile<'a> = ComposerResolvedFile<'a>;
    type FileHandle = ComposerFileHandle;
    type DirHandle = ComposerDirHandle;
}

impl<Platform: RawSyncPrimitivesProvider> Backend for Composer<Platform> {
    fn root(&self, caller: Caller<'_>) -> Result<ResolvedDir<'_>, WalkError> {
        let inner = match self.exact_mount_root(caller, &[])? {
            Some((mount_index, handle)) => ComposerWalkingDirHandleInner::Mounted {
                path: vec![],
                mount_index,
                target: ResolvedTarget::Dir(handle),
            },
            None => ComposerWalkingDirHandleInner::Virtual { path: vec![] },
        };
        Ok(self.resolved_dir(inner.into()))
    }

    fn resolve<'a>(
        &'a self,
        caller: Caller<'_>,
        from: ResolvedDir<'a>,
        components: &[&str],
        authorize_dir_lookup: &dyn Fn(&PermissionInfo) -> Result<(), WalkError>,
    ) -> Result<Resolution<'a>, ResolutionError> {
        let mut current = from;
        let mut index = 0;
        while index < components.len() {
            let fail = |error| ResolutionError {
                component: Some(index),
                error,
            };
            let shift = |mut error: ResolutionError| {
                error.component = error.component.map(|component| component + index);
                error
            };
            let component = components[index];
            let permissions = current.permissions.clone();
            match current.into_typed::<Self>().inner {
                ComposerWalkingDirHandleInner::Virtual { path } => {
                    if let PermissionCheck::ByResolver(permissions) = permissions {
                        authorize_dir_lookup(&permissions).map_err(fail)?;
                    }
                    let child_path = append_components(path.clone(), &[component]);
                    let inner = if let Some((mount_index, handle)) =
                        self.exact_mount_root(caller, &child_path).map_err(fail)?
                    {
                        ComposerWalkingDirHandleInner::Mounted {
                            path: child_path,
                            mount_index,
                            target: ResolvedTarget::Dir(handle),
                        }
                    } else if self.mount_relation(&child_path) == MountRelation::AncestorOfMount {
                        ComposerWalkingDirHandleInner::Virtual { path: child_path }
                    } else if index + 1 == components.len() {
                        return Ok(Resolution::MissingFinal {
                            parent: self.resolved_dir(
                                ComposerWalkingDirHandleInner::Virtual { path }.into(),
                            ),
                        });
                    } else {
                        return Err(fail(PathError::NoSuchFileOrDirectory.into()));
                    };
                    current = self.resolved_dir(inner.into());
                    index += 1;
                }
                ComposerWalkingDirHandleInner::Mounted {
                    path,
                    mount_index,
                    target,
                } => {
                    let ResolvedTarget::Dir(handle) = target else {
                        unreachable!()
                    };
                    let child_path = append_components(path.clone(), &[component]);
                    let relation = self.mount_relation(&child_path);
                    let backend = self.backend(mount_index);
                    if relation == MountRelation::Exact {
                        // XXX: an overlay can hide a nested server's search denial at a mount
                        // crossing; precise enforcement needs a backend/9P API change.
                        match &handle.permissions {
                            PermissionCheck::ByResolver(permissions) => {
                                authorize_dir_lookup(permissions).map_err(fail)?;
                                drop(handle);
                            }
                            // A server-authorized parent must still be searched before crossing a mount.
                            PermissionCheck::ByBackend => {
                                let _ = backend
                                    .resolve(caller, handle, &[component], authorize_dir_lookup)
                                    .map_err(shift)?;
                            }
                        }
                        let (mount_index, handle) = self
                            .exact_mount_root(caller, &child_path)
                            .map_err(fail)?
                            .unwrap();
                        current = self.resolved_dir(
                            ComposerWalkingDirHandleInner::Mounted {
                                path: child_path,
                                mount_index,
                                target: ResolvedTarget::Dir(handle),
                            }
                            .into(),
                        );
                        index += 1;
                        continue;
                    }
                    let prefix_len = if relation == MountRelation::AncestorOfMount {
                        1
                    } else {
                        // TODO(jayb): Decide whether future backends need absolute-ish namespace
                        // views instead of this mount-root-relative suffix view. The resolver handles
                        // `..`, including across mount roots, before walking.
                        self.mounted_walk_prefix_len(&path, &components[index..])
                    };
                    let end = index + prefix_len;
                    match backend
                        .resolve(
                            caller,
                            handle,
                            &components[index..end],
                            authorize_dir_lookup,
                        )
                        .map_err(shift)?
                    {
                        Resolution::Found(ResolvedTarget::Dir(handle)) => {
                            current = self.resolved_dir(
                                ComposerWalkingDirHandleInner::Mounted {
                                    path: append_components(path, &components[index..end]),
                                    mount_index,
                                    target: ResolvedTarget::Dir(handle),
                                }
                                .into(),
                            );
                        }
                        Resolution::Found(ResolvedTarget::File(file))
                            if relation == MountRelation::AncestorOfMount
                                && file.file_type() != FileType::SymbolicLink =>
                        {
                            // TODO(jayb): files shadowed by a deeper mount return indexed ENOENT
                            // (never MissingFinal) so open/create can't touch them; symlinks still
                            // pass through.
                            return Err(fail(PathError::NoSuchFileOrDirectory.into()));
                        }
                        Resolution::Found(ResolvedTarget::File(handle)) => {
                            if end != components.len() {
                                return Err(ResolutionError {
                                    component: Some(end),
                                    error: PathError::ComponentNotADirectory.into(),
                                });
                            }
                            let permissions = handle.permissions.clone();
                            let file_type = handle.file_type();
                            let file = ResolvedFile::from_typed::<Self>(
                                ComposerResolvedFile {
                                    mount_index,
                                    target: ResolvedTarget::File(handle),
                                },
                                permissions,
                                file_type,
                            );
                            return Ok(Resolution::Found(ResolvedTarget::File(file)));
                        }
                        Resolution::MissingFinal { .. }
                            if relation == MountRelation::AncestorOfMount =>
                        {
                            current = self.resolved_dir(
                                ComposerWalkingDirHandleInner::Virtual { path: child_path }.into(),
                            );
                        }
                        Resolution::MissingFinal { parent } if end == components.len() => {
                            return Ok(Resolution::MissingFinal {
                                parent: self.resolved_dir(
                                    ComposerWalkingDirHandleInner::Mounted {
                                        path: append_components(path, &components[index..end - 1]),
                                        mount_index,
                                        target: ResolvedTarget::Dir(parent),
                                    }
                                    .into(),
                                ),
                            });
                        }
                        Resolution::MissingFinal { .. } => {
                            return Err(ResolutionError {
                                component: Some(end - 1),
                                error: PathError::NoSuchFileOrDirectory.into(),
                            });
                        }
                    }
                    index = end;
                }
            }
        }
        Ok(Resolution::Found(ResolvedTarget::Dir(current)))
    }

    fn open_dir(&self, dir: ResolvedDir<'_>, flags: OFlags) -> Result<DirHandle, OpenError> {
        let dir = dir.into_typed::<Self>();
        let inner = match dir.inner {
            ComposerWalkingDirHandleInner::Virtual { path } => {
                ComposerDirHandleInner::Virtual { path }
            }
            ComposerWalkingDirHandleInner::Mounted {
                path,
                mount_index,
                target,
            } => {
                let ResolvedTarget::Dir(handle) = target else {
                    unreachable!()
                };
                ComposerDirHandleInner::Mounted {
                    path,
                    mount_index,
                    handle: self.backend(mount_index).open_dir(handle, flags)?,
                }
            }
        };
        Ok(DirHandle::from_typed::<Self>(ComposerDirHandle { inner }))
    }

    fn walking_dir_at<'a>(&'a self, dir: &DirHandle) -> Result<ResolvedDir<'a>, WalkError> {
        let dir = dir.get_typed::<Self>();
        match &dir.inner {
            ComposerDirHandleInner::Virtual { path } => Ok(self.resolved_dir(
                ComposerWalkingDirHandleInner::Virtual { path: path.clone() }.into(),
            )),
            ComposerDirHandleInner::Mounted {
                path,
                mount_index,
                handle,
            } => {
                let mount = self.initialized_mount(*mount_index);
                // Take the route and the walk from one snapshot, so a concurrent rename cannot
                // make them disagree.
                let (handle, route) = if self.needs_current_route(mount) {
                    let (handle, name) = mount.backend().walking_dir_with_path(handle)?;
                    (handle, Self::route_from_backend_path(mount, name)?)
                } else {
                    (mount.backend().walking_dir_at(handle)?, None)
                };
                let path = route.unwrap_or_else(|| path.clone());
                Ok(self.resolved_dir(
                    ComposerWalkingDirHandleInner::Mounted {
                        path,
                        mount_index: *mount_index,
                        target: ResolvedTarget::Dir(handle),
                    }
                    .into(),
                ))
            }
        }
    }

    fn dir_path(
        &self,
        caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<Vec<String>>, WalkError> {
        match &dir.get_typed::<Self>().inner {
            ComposerDirHandleInner::Virtual { path } => Ok(Some(path.clone())),
            ComposerDirHandleInner::Mounted {
                mount_index,
                handle,
                ..
            } => {
                let mount = self.initialized_mount(*mount_index);
                Ok(self.mounted_path(mount, mount.backend().dir_path(caller, handle)?))
            }
        }
    }

    fn file_path(
        &self,
        caller: Caller<'_>,
        file: &FileHandle,
    ) -> Result<Option<Vec<String>>, WalkError> {
        let file = file.get_typed::<Self>();
        let mount = self.initialized_mount(file.mount_index);
        Ok(self.mounted_path(mount, mount.backend().file_path(caller, &file.handle)?))
    }

    fn parent_dir(
        &self,
        caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<DirHandle>, WalkError> {
        let mount_path = match &dir.get_typed::<Self>().inner {
            ComposerDirHandleInner::Virtual { path } => path,
            ComposerDirHandleInner::Mounted {
                path,
                mount_index,
                handle,
            } => {
                let mount = self.initialized_mount(*mount_index);
                if let Some(parent) = mount.backend().parent_dir(caller, handle)? {
                    let named = (self.current_route(caller, mount, &parent)?)
                        .filter(|route| !self.covered(mount, route, false));
                    // Like Linux, `..` onto a covered directory lands on the mount covering it.
                    // Only a route the backend named can identify that directory; an approximated
                    // one may be stale.
                    if let Some(route) = &named
                        && let Some((covering, root)) = self
                            .exact_mount_root(caller, route)?
                            .filter(|(index, _)| index != mount_index)
                    {
                        let route = route.clone();
                        let root = ComposerWalkingDirHandleInner::Mounted {
                            path: route,
                            mount_index: covering,
                            target: ResolvedTarget::Dir(root),
                        };
                        return self
                            .open_dir(self.resolved_dir(root.into()), OFlags::PATH)
                            .map(Some)
                            .map_err(open_to_walk_error);
                    }
                    let route = named.unwrap_or_else(|| {
                        // Approximate the parent's route from the saved child route.
                        // The backend returned a parent inside this mount, so keep the mount prefix.
                        let mut recorded = path.clone();
                        if recorded.len() > mount.path.len() {
                            recorded.pop();
                        }
                        recorded
                    });
                    return Ok(Some(DirHandle::from_typed::<Self>(ComposerDirHandle {
                        inner: ComposerDirHandleInner::Mounted {
                            path: route,
                            mount_index: *mount_index,
                            handle: parent,
                        },
                    })));
                }
                &mount.path
            }
        };
        let Some((_, parent)) = mount_path.split_last() else {
            return Ok(None);
        };
        let parts: Vec<_> = parent.iter().map(String::as_str).collect();
        let Resolution::Found(ResolvedTarget::Dir(parent)) = self
            .resolve(caller, self.root(caller)?, &parts, &|_| Ok(()))
            .map_err(|e| e.error)?
        else {
            return Err(PathError::NoSuchFileOrDirectory.into());
        };
        self.open_dir(parent, OFlags::PATH)
            .map(Some)
            .map_err(open_to_walk_error)
    }

    fn lookup_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<Option<DirEntry>, WalkError> {
        let (path, mounted) = match &dir.get_typed::<Self>().inner {
            ComposerWalkingDirHandleInner::Virtual { path } => (path, None),
            ComposerWalkingDirHandleInner::Mounted {
                path,
                mount_index,
                target: ResolvedTarget::Dir(dir),
            } => (path, Some((*mount_index, dir))),
            ComposerWalkingDirHandleInner::Mounted { .. } => {
                return Err(PathError::ComponentNotADirectory.into());
            }
        };
        if self.immediate_mount_children(path).contains(&name) {
            return Ok(Some(Self::mount_entry(name)));
        }
        match mounted {
            Some((index, dir)) => self.backend(index).lookup_at(caller, dir, name),
            None => Ok(None),
        }
    }

    fn check_search_permission(&self, dir: &ResolvedDir<'_>) -> Result<(), WalkError> {
        match &dir.get_typed::<Self>().inner {
            ComposerWalkingDirHandleInner::Mounted {
                mount_index,
                target: ResolvedTarget::Dir(dir),
                ..
            } => self.backend(*mount_index).check_search_permission(dir),
            ComposerWalkingDirHandleInner::Virtual { .. } => Ok(()),
            ComposerWalkingDirHandleInner::Mounted { .. } => {
                Err(PathError::ComponentNotADirectory.into())
            }
        }
    }

    fn read_link_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<String, WalkError> {
        match &dir.get_typed::<Self>().inner {
            ComposerWalkingDirHandleInner::Virtual { .. } => {
                Err(PathError::NoSuchFileOrDirectory.into())
            }
            ComposerWalkingDirHandleInner::Mounted {
                mount_index,
                target,
                ..
            } => {
                let ResolvedTarget::Dir(handle) = target else {
                    unreachable!()
                };
                self.backend(*mount_index)
                    .read_link_at(caller, handle, name)
            }
        }
    }

    fn follow_link_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<LinkTarget, WalkError> {
        match &dir.get_typed::<Self>().inner {
            ComposerWalkingDirHandleInner::Mounted {
                mount_index,
                target: ResolvedTarget::Dir(dir),
                ..
            } => self.backend(*mount_index).follow_link_at(caller, dir, name),
            _ => Err(PathError::NoSuchFileOrDirectory.into()),
        }
    }

    fn reopen_file(&self, file: FileHandle, flags: OFlags) -> Result<FileHandle, OpenError> {
        let file = file.into_typed::<Self>();
        Ok(FileHandle::from_typed::<Self>(ComposerFileHandle {
            mount_index: file.mount_index,
            handle: self
                .backend(file.mount_index)
                .reopen_file(file.handle, flags)?,
        }))
    }

    fn open_file(&self, file: ResolvedFile<'_>, flags: OFlags) -> Result<FileHandle, OpenError> {
        let ComposerResolvedFile {
            mount_index,
            target,
        } = file.into_typed::<Self>();
        let ResolvedTarget::File(handle) = target else {
            unreachable!()
        };
        let handle = self.backend(mount_index).open_file(handle, flags)?;
        Ok(FileHandle::from_typed::<Self>(ComposerFileHandle {
            mount_index,
            handle,
        }))
    }

    fn list_dir_at(
        &self,
        caller: Caller<'_>,
        handle: DirHandle,
    ) -> Result<Vec<DirEntry>, ReadDirError> {
        let handle = handle.into_typed::<Self>();
        match handle.inner {
            ComposerDirHandleInner::Virtual { path } => Ok(self.list_mount_children(&path)),
            ComposerDirHandleInner::Mounted {
                path,
                mount_index,
                handle,
            } => {
                let mount = self.initialized_mount(mount_index);
                // The route only places nested mount points; without it, use the recorded path.
                let path = self
                    .current_route(caller, mount, &handle)
                    .map_err(|_| ReadDirError::Io)?
                    .unwrap_or(path);
                let entries = mount.backend().list_dir_at(caller, handle)?;
                Ok(self.merge_mount_children(entries, &path))
            }
        }
    }

    fn read(
        &self,
        h: &FileHandle,
        buf: &mut dyn ReadBuffer,
        offset: usize,
    ) -> Result<usize, ReadError> {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index).read(&h.handle, buf, offset)
    }

    fn get_static_backing_data(&self, h: &FileHandle) -> Option<&'static [u8]> {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index)
            .get_static_backing_data(&h.handle)
    }

    fn map_shared(&self, h: &FileHandle) -> Result<Arc<SharedFile>, MapSharedError> {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index).map_shared(&h.handle)
    }

    fn write(
        &self,
        h: &FileHandle,
        buf: &dyn WriteBuffer,
        offset: usize,
    ) -> Result<usize, WriteError> {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index).write(&h.handle, buf, offset)
    }

    fn truncate(
        &self,
        h: &FileHandle,
        length: usize,
        size_limit: Option<u64>,
    ) -> Result<(), TruncateError> {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index)
            .truncate(&h.handle, length, size_limit)
    }

    fn sync(&self, h: HandleRef<'_>, data_only: bool) -> Result<(), SyncError> {
        match h {
            HandleRef::File(h) => {
                let h = h.get_typed::<Self>();
                self.backend(h.mount_index)
                    .sync(HandleRef::File(&h.handle), data_only)
            }
            HandleRef::Dir(h) => match &h.get_typed::<Self>().inner {
                ComposerDirHandleInner::Virtual { .. } => Ok(()),
                ComposerDirHandleInner::Mounted {
                    mount_index,
                    handle,
                    ..
                } => self
                    .backend(*mount_index)
                    .sync(HandleRef::Dir(handle), data_only),
            },
        }
    }

    fn seek_behavior(&self, h: &FileHandle) -> SeekBehavior {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index).seek_behavior(&h.handle)
    }

    fn reposition(&self, h: &FileHandle, offset: usize) {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index).reposition(&h.handle, offset);
    }

    fn status(&self, caller: Caller<'_>, h: HandleRef<'_>) -> Result<FileStatus, FileStatusError> {
        match h {
            HandleRef::File(h) => {
                let h = h.get_typed::<Self>();
                self.backend(h.mount_index)
                    .status(caller, HandleRef::File(&h.handle))
            }
            HandleRef::Dir(h) => match &h.get_typed::<Self>().inner {
                ComposerDirHandleInner::Virtual { path } => Ok(self.virtual_dir_status(path)),
                ComposerDirHandleInner::Mounted {
                    mount_index,
                    handle,
                    path,
                } => {
                    let mount = self.initialized_mount(*mount_index);
                    let status = mount.backend().status(caller, HandleRef::Dir(handle))?;
                    if status.link_count <= 1 || !self.has_nested_mount(&mount.path) {
                        return Ok(status);
                    }
                    let route = Self::route_from_backend_path(
                        mount,
                        mount.backend().dir_path(caller, handle),
                    )
                    .map_err(walk_error_or(FileStatusError::Io))?;
                    Ok(self.mounted_dir_status(route.as_deref().unwrap_or(path), status))
                }
            },
        }
    }

    fn terminal(&self, h: &FileHandle) -> Option<super::backend::FileTerminal> {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index).terminal(&h.handle)
    }

    fn lock_key(&self, h: HandleRef<'_>) -> Option<(usize, u64)> {
        match h {
            HandleRef::File(h) => {
                let h = h.get_typed::<Self>();
                self.backend(h.mount_index)
                    .lock_key(HandleRef::File(&h.handle))
            }
            HandleRef::Dir(h) => match &h.get_typed::<Self>().inner {
                ComposerDirHandleInner::Virtual { .. } => None,
                ComposerDirHandleInner::Mounted {
                    mount_index,
                    handle,
                    ..
                } => self.backend(*mount_index).lock_key(HandleRef::Dir(handle)),
            },
        }
    }

    fn readiness_source(&self, h: &FileHandle) -> Option<Arc<dyn ReadinessSource>> {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index).readiness_source(&h.handle)
    }

    fn fifo(&self, h: &FileHandle) -> Option<Arc<crate::pipe::Fifo>> {
        let h = h.get_typed::<Self>();
        self.backend(h.mount_index).fifo(&h.handle)
    }

    fn resolved_status(
        &self,
        caller: Caller<'_>,
        target: &ResolvedTarget<'_>,
    ) -> Result<FileStatus, FileStatusError> {
        match target {
            ResolvedTarget::File(h) => {
                let h = h.get_typed::<Self>();
                self.backend(h.mount_index)
                    .resolved_status(caller, &h.target)
            }
            ResolvedTarget::Dir(h) => match &h.get_typed::<Self>().inner {
                ComposerWalkingDirHandleInner::Virtual { path } => {
                    Ok(self.virtual_dir_status(path))
                }
                ComposerWalkingDirHandleInner::Mounted {
                    mount_index,
                    target,
                    path,
                } => {
                    let backend = self.backend(*mount_index);
                    let status = backend.resolved_status(caller, target)?;
                    let ResolvedTarget::Dir(_) = target else {
                        return Err(PathError::ComponentNotADirectory.into());
                    };
                    Ok(self.mounted_dir_status(path, status))
                }
            },
        }
    }

    fn create_file_at(
        &self,
        dir: ResolvedDir<'_>,
        name: &str,
        metadata: CreationMetadata,
    ) -> Result<FileHandle, OpenError> {
        let (mount_index, parent, _) =
            self.creation_parent(dir, name, OpenError::ReadOnlyFileSystem)?;
        let handle = self
            .backend(mount_index)
            .create_file_at(parent, name, metadata)?;
        Ok(FileHandle::from_typed::<Self>(ComposerFileHandle {
            mount_index,
            handle,
        }))
    }

    fn symlink_at(
        &self,
        dir: ResolvedDir<'_>,
        name: &str,
        target: &str,
        metadata: CreationMetadata,
    ) -> Result<(), SymlinkError> {
        let (mount_index, parent, _) =
            self.creation_parent(dir, name, SymlinkError::ReadOnlyFileSystem)?;
        self.backend(mount_index)
            .symlink_at(parent, name, target, metadata)
    }

    fn mkfifo_at(
        &self,
        dir: ResolvedDir<'_>,
        name: &str,
        metadata: CreationMetadata,
    ) -> Result<(), MkdirError> {
        let (mount_index, parent, _) =
            self.creation_parent(dir, name, MkdirError::ReadOnlyFileSystem)?;
        self.backend(mount_index).mkfifo_at(parent, name, metadata)
    }

    fn mkdir_at(
        &self,
        dir: ResolvedDir<'_>,
        name: &str,
        metadata: CreationMetadata,
    ) -> Result<DirHandle, MkdirError> {
        let (mount_index, parent, path) =
            self.creation_parent(dir, name, MkdirError::ReadOnlyFileSystem)?;
        let handle = self.backend(mount_index).mkdir_at(parent, name, metadata)?;
        Ok(DirHandle::from_typed::<Self>(
            ComposerDirHandleInner::Mounted {
                path,
                mount_index,
                handle,
            }
            .into(),
        ))
    }

    fn unlink_at(
        &self,
        caller_uid: u32,
        dir: ResolvedDir<'_>,
        name: &str,
    ) -> Result<(), UnlinkError> {
        let dir = dir.into_typed::<Self>();
        match dir.inner {
            ComposerWalkingDirHandleInner::Virtual { .. } => Err(UnlinkError::ReadOnlyFileSystem),
            ComposerWalkingDirHandleInner::Mounted {
                path,
                mount_index,
                target,
            } => {
                let ResolvedTarget::Dir(handle) = target else {
                    unreachable!()
                };
                self.checked_child_path(path, name, UnlinkError::ReadOnlyFileSystem)?;
                self.backend(mount_index)
                    .unlink_at(caller_uid, handle, name)
            }
        }
    }

    fn rmdir_at(
        &self,
        caller_uid: u32,
        dir: ResolvedDir<'_>,
        name: &str,
    ) -> Result<(), RmdirError> {
        let dir = dir.into_typed::<Self>();
        match dir.inner {
            ComposerWalkingDirHandleInner::Virtual { .. } => Err(RmdirError::ReadOnlyFileSystem),
            ComposerWalkingDirHandleInner::Mounted {
                path,
                mount_index,
                target,
            } => {
                let ResolvedTarget::Dir(handle) = target else {
                    unreachable!()
                };
                let path = self.checked_child_path(path, name, RmdirError::ReadOnlyFileSystem)?;
                self.check_backing_mount(mount_index, &path, RmdirError::Busy)?;
                self.backend(mount_index).rmdir_at(caller_uid, handle, name)
            }
        }
    }

    fn rename_at(
        &self,
        caller_uid: u32,
        old_dir: DirHandle,
        old_name: &str,
        new_dir: DirHandle,
        new_name: &str,
    ) -> Result<(), RenameError> {
        if [old_name, new_name].iter().any(|name| {
            name.is_empty() || matches!(*name, "." | "..") || name.contains(['/', '\0'])
        }) {
            return Err(PathError::InvalidPathname.into());
        }
        let old_dir = old_dir.into_typed::<Self>().inner;
        let new_dir = new_dir.into_typed::<Self>().inner;
        let path = |dir: &ComposerDirHandleInner, name: &str| match dir {
            ComposerDirHandleInner::Virtual { path }
            | ComposerDirHandleInner::Mounted { path, .. } => {
                self.checked_child_path(path.clone(), name, RenameError::Busy)
            }
        };
        let old_path = path(&old_dir, old_name)?;
        let new_path = path(&new_dir, new_name)?;
        match (old_dir, new_dir) {
            (
                ComposerDirHandleInner::Mounted {
                    mount_index: old_mount,
                    handle: old_handle,
                    ..
                },
                ComposerDirHandleInner::Mounted {
                    mount_index: new_mount,
                    handle: new_handle,
                    ..
                },
            ) if old_mount == new_mount => {
                // Mounts in other views pin only directories of the backend they cover.
                self.check_backing_mount(old_mount, &old_path, RenameError::Busy)?;
                self.check_backing_mount(old_mount, &new_path, RenameError::Busy)?;
                self.backend(old_mount)
                    .rename_at(caller_uid, old_handle, old_name, new_handle, new_name)
            }
            (ComposerDirHandleInner::Virtual { .. }, ComposerDirHandleInner::Virtual { .. }) => {
                Err(RenameError::ReadOnlyFileSystem)
            }
            // Different mounts are EXDEV even if they share a backend device.
            _ => Err(RenameError::CrossDevice),
        }
    }

    fn set_times(
        &self,
        target: ResolvedTarget<'_>,
        times: &super::SetFileTimes,
    ) -> Result<(), super::errors::SetTimesError> {
        self.with_metadata_target(
            target,
            super::errors::SetTimesError::ReadOnlyFileSystem,
            |backend, target| backend.set_times(target, times),
        )
    }

    fn try_chmod_handle(
        &self,
        h: HandleRef<'_>,
        mode: Mode,
        checked_user: Option<u32>,
    ) -> Result<bool, ChmodError> {
        self.with_metadata_handle(h, ChmodError::ReadOnlyFileSystem, |backend, handle| {
            backend.try_chmod_handle(handle, mode, checked_user)
        })
    }

    fn chmod(
        &self,
        h: ResolvedTarget<'_>,
        mode: Mode,
        checked_user: Option<u32>,
    ) -> Result<(), ChmodError> {
        self.with_metadata_target(h, ChmodError::ReadOnlyFileSystem, |backend, target| {
            backend.chmod(target, mode, checked_user)
        })
    }

    fn try_chown_handle(
        &self,
        h: HandleRef<'_>,
        user: Option<u32>,
        group: Option<u32>,
        checked_owner: Option<UserInfo>,
    ) -> Result<bool, ChownError> {
        self.with_metadata_handle(h, ChownError::ReadOnlyFileSystem, |backend, handle| {
            backend.try_chown_handle(handle, user, group, checked_owner)
        })
    }

    fn chown(
        &self,
        h: ResolvedTarget<'_>,
        user: Option<u32>,
        group: Option<u32>,
        checked_owner: Option<UserInfo>,
    ) -> Result<(), ChownError> {
        self.with_metadata_target(h, ChownError::ReadOnlyFileSystem, |backend, target| {
            backend.chown(target, user, group, checked_owner)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::in_mem::{InMem, InitialNode};
    use crate::test_platform::TestPlatform;

    #[test]
    fn runtime_mount_shadows_files_without_invalidating_handles() {
        let file = |data: &'static [u8]| InitialNode::File {
            mode: Mode::RWXU,
            owner: UserInfo::ROOT,
            data: data.into(),
        };
        let composer = Composer::<TestPlatform>::builder()
            .mount("/", |allocator| {
                InMem::<TestPlatform>::new_initialized(
                    [
                        (
                            "/mnt",
                            InitialNode::Directory {
                                mode: Mode::RWXU,
                                owner: UserInfo::ROOT,
                            },
                        ),
                        ("/mnt/file", file(b"old")),
                    ],
                    allocator,
                )
            })
            .build()
            .unwrap();
        let open_file = || {
            let Resolution::Found(ResolvedTarget::File(file)) = composer
                .resolve(
                    Caller::default(),
                    composer.root(Caller::default()).unwrap(),
                    &["mnt", "file"],
                    &|_| Ok(()),
                )
                .unwrap()
            else {
                panic!("expected mounted file");
            };
            composer.open_file(file, OFlags::RDONLY).unwrap()
        };
        let old_file = open_file();
        let Resolution::Found(ResolvedTarget::Dir(dir)) = composer
            .resolve(
                Caller::default(),
                composer.root(Caller::default()).unwrap(),
                &["mnt"],
                &|_| Ok(()),
            )
            .unwrap()
        else {
            panic!("expected original directory");
        };
        let old_dir = composer.open_dir(dir, OFlags::RDONLY).unwrap();
        let Resolution::Found(ResolvedTarget::File(unopened)) = composer
            .resolve(
                Caller::default(),
                composer.root(Caller::default()).unwrap(),
                &["mnt", "file"],
                &|_| Ok(()),
            )
            .unwrap()
        else {
            panic!("expected original file");
        };

        composer
            .mount("/mnt", |allocator| {
                InMem::<TestPlatform>::new_initialized([("/file", file(b"new"))], allocator)
            })
            .unwrap();
        let new_file = open_file();
        let late_open = composer.open_file(unopened, OFlags::RDONLY).unwrap();
        let Resolution::Found(ResolvedTarget::File(from_old_dir)) = composer
            .resolve(
                Caller::default(),
                composer.walking_dir_at(&old_dir).unwrap(),
                &["file"],
                &|_| Ok(()),
            )
            .unwrap()
        else {
            panic!("expected original directory's file");
        };
        let from_old_dir = composer.open_file(from_old_dir, OFlags::RDONLY).unwrap();
        for (handle, expected) in [
            (&old_file, b"old"),
            (&late_open, b"old"),
            (&from_old_dir, b"old"),
            (&new_file, b"new"),
        ] {
            let mut data = [0; 3];
            assert_eq!(composer.read(handle, &mut data, 0).unwrap(), 3);
            assert_eq!(&data, expected);
        }
        assert_ne!(
            composer
                .status(Caller::default(), HandleRef::File(&old_file))
                .unwrap()
                .node_info
                .dev,
            composer
                .status(Caller::default(), HandleRef::File(&new_file))
                .unwrap()
                .node_info
                .dev,
        );
    }

    #[test]
    fn runtime_mount_rejects_duplicates_and_exhaustion_before_construction() {
        let composer = Composer::<TestPlatform>::builder()
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        assert_eq!(
            composer.mount::<InMem<TestPlatform>>("/", |_| panic!("duplicate constructor")),
            Err(MountError::Busy),
        );
        for index in 0..RUNTIME_MOUNT_CAPACITY {
            composer
                .mount(&format!("/runtime/{index}"), InMem::<TestPlatform>::new)
                .unwrap();
        }
        assert_eq!(
            composer
                .mount::<InMem<TestPlatform>>("/runtime/0", |_| panic!("duplicate constructor")),
            Err(MountError::Busy),
        );
        assert_eq!(
            composer.mount::<InMem<TestPlatform>>("/overflow", |_| panic!("exhausted constructor")),
            Err(MountError::NoSpace),
        );
        assert!(matches!(
            composer
                .resolve(
                    Caller::default(),
                    composer.root(Caller::default()).unwrap(),
                    &["overflow"],
                    &|_| Ok(())
                )
                .unwrap(),
            Resolution::MissingFinal { .. },
        ));
        assert_eq!(
            composer.initialized_mounts().count(),
            1 + RUNTIME_MOUNT_CAPACITY
        );
    }

    #[test]
    fn copied_views_share_slots_until_the_last_view_releases_the_mount() {
        let parent = Composer::<TestPlatform>::builder()
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        parent.mount("/shared", InMem::<TestPlatform>::new).unwrap();
        let child = parent.copy_mount_view();
        for index in 1..RUNTIME_MOUNT_CAPACITY {
            child
                .mount(&format!("/private/{index}"), InMem::<TestPlatform>::new)
                .unwrap();
        }
        let grandchild = child.copy_mount_view();
        drop(child);
        assert_eq!(
            parent.mount::<InMem<TestPlatform>>("/other", |_| panic!("exhausted constructor")),
            Err(MountError::NoSpace),
        );
        drop(grandchild);
        parent.mount("/other", InMem::<TestPlatform>::new).unwrap();
    }

    #[test]
    fn builder_and_runtime_mount_paths_share_validation() {
        let composer = Composer::<TestPlatform>::builder()
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        for path in ["", "relative", "//a", "/a/", "/a/./b", "/a/../b", "/a\0b"] {
            assert_eq!(
                Composer::<TestPlatform>::builder()
                    .mount(path, InMem::<TestPlatform>::new)
                    .build()
                    .err(),
                Some(BuildError::InvalidMountPath),
            );
            assert_eq!(
                composer.mount::<InMem<TestPlatform>>(path, |_| panic!("invalid constructor")),
                Err(MountError::InvalidMountPath),
            );
        }
    }

    #[test]
    fn runtime_mounts_keep_directory_link_counts_consistent() {
        let composer = Composer::<TestPlatform>::builder()
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        let caller = Caller::default();
        let root = composer
            .open_dir(composer.root(caller).unwrap(), OFlags::PATH)
            .unwrap();
        let root_links = || {
            let held = composer.status(caller, HandleRef::Dir(&root)).unwrap();
            let resolved = composer
                .resolved_status(caller, &ResolvedTarget::Dir(composer.root(caller).unwrap()))
                .unwrap();
            assert_eq!(held.link_count, resolved.link_count);
            held.link_count
        };
        assert_eq!(root_links(), 2);
        composer.mount("/dev", InMem::<TestPlatform>::new).unwrap();
        assert!(matches!(root_links(), 1 | 3));
        composer
            .mount("/virtual/a", InMem::<TestPlatform>::new)
            .unwrap();
        composer
            .mount("/virtual/b", InMem::<TestPlatform>::new)
            .unwrap();
        assert!(matches!(root_links(), 1 | 4));
        let Resolution::Found(dir) = composer
            .resolve(
                caller,
                composer.root(caller).unwrap(),
                &["virtual"],
                &|_| Ok(()),
            )
            .unwrap()
        else {
            panic!("expected virtual directory");
        };
        assert_eq!(
            composer.resolved_status(caller, &dir).unwrap().link_count,
            4
        );
    }

    #[test]
    fn mounted_directory_link_counts_are_exact_or_unknown_when_merged() {
        use crate::fs::resolver::Resolver;
        use crate::fs::tar_ro::TarRo;

        let fs = Resolver::<TestPlatform, _>::new(
            Composer::<TestPlatform>::builder()
                .mount("/", |allocator| {
                    TarRo::new(include_bytes!("test.tar").as_slice().into(), allocator)
                })
                .mount("/bar", InMem::<TestPlatform>::new)
                .mount("/foo", InMem::<TestPlatform>::new)
                .mount("/dev", InMem::<TestPlatform>::new)
                .build()
                .unwrap(),
        );
        let links = |path: &str| {
            let dir = fs
                .open(UserInfo::ROOT, None, path, OFlags::PATH, Mode::empty())
                .unwrap();
            let status = fs.file_status(UserInfo::ROOT, None, path, true).unwrap();
            let held = fs.handle_status(Caller::default(), &dir).unwrap();
            assert_eq!(status.link_count, held.link_count, "{path}");
            status.link_count
        };
        assert!(matches!(links("/"), 1 | 5));
        for path in ["/bar", "/foo", "/dev"] {
            assert_eq!(links(path), 2, "{path}");
        }
    }

    #[test]
    fn runtime_mount_retains_virtual_metadata_when_host_ancestor_disappears() {
        let composer = Composer::<TestPlatform>::builder()
            .mount("/", |allocator| {
                InMem::<TestPlatform>::new_initialized(
                    [(
                        "/host",
                        InitialNode::Directory {
                            mode: Mode::RWXU,
                            owner: UserInfo::ROOT,
                        },
                    )],
                    allocator,
                )
            })
            .build()
            .unwrap();
        composer
            .mount("/host/child", InMem::<TestPlatform>::new)
            .unwrap();
        let caller = Caller::default();
        let Resolution::Found(ResolvedTarget::Dir(dir)) = composer
            .resolve(caller, composer.root(caller).unwrap(), &["host"], &|_| {
                Ok(())
            })
            .unwrap()
        else {
            panic!("expected backing directory");
        };
        let held = composer.open_dir(dir, OFlags::PATH).unwrap();
        let held_links = || {
            composer
                .status(caller, HandleRef::Dir(&held))
                .unwrap()
                .link_count
        };
        assert!(matches!(held_links(), 1 | 3));
        let host = composer.backend(0);
        host.rmdir_at(
            UserInfo::ROOT.user,
            host.root(Caller::default()).unwrap(),
            "host",
        )
        .unwrap();
        assert_eq!(held_links(), 0);

        let virtual_status = || {
            let Resolution::Found(target) = composer
                .resolve(
                    Caller::default(),
                    composer.root(Caller::default()).unwrap(),
                    &["host"],
                    &|_| Ok(()),
                )
                .unwrap()
            else {
                panic!("expected synthesized ancestor");
            };
            composer
                .resolved_status(Caller::default(), &target)
                .unwrap()
        };
        let status = virtual_status();
        assert_eq!(status.file_type, FileType::Directory);
        composer
            .mount("/host/sibling", InMem::<TestPlatform>::new)
            .unwrap();
        assert_eq!(virtual_status().node_info, status.node_info);
        let Resolution::Found(ResolvedTarget::Dir(dir)) = composer
            .resolve(
                Caller::default(),
                composer.root(Caller::default()).unwrap(),
                &["host"],
                &|_| Ok(()),
            )
            .unwrap()
        else {
            panic!("expected synthesized ancestor");
        };
        let entries = composer
            .list_dir_at(
                Caller::default(),
                composer.open_dir(dir, OFlags::RDONLY).unwrap(),
            )
            .unwrap();
        assert_eq!(
            entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["child", "sibling"],
        );
        assert!(matches!(
            composer.resolve(
                Caller::default(),
                composer.root(Caller::default()).unwrap(),
                &["host", "child"],
                &|_| Ok(())
            ),
            Ok(Resolution::Found(ResolvedTarget::Dir(_))),
        ));
    }

    #[test]
    fn runtime_mounts_publish_while_borrowed_backends_are_in_use() {
        let composer = Composer::<TestPlatform>::builder()
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        let original = composer.backend(0);
        let start = std::sync::Barrier::new(RUNTIME_MOUNT_CAPACITY + 1);
        std::thread::scope(|scope| {
            for index in 0..RUNTIME_MOUNT_CAPACITY {
                let composer = &composer;
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    composer
                        .mount(&format!("/runtime/{index}"), InMem::<TestPlatform>::new)
                        .unwrap();
                });
            }
            start.wait();
            for _ in 0..128 {
                original.root(Caller::default()).unwrap();
                for (_, mount) in composer.initialized_mounts() {
                    mount.backend().root(Caller::default()).unwrap();
                }
            }
        });
        assert_eq!(
            composer.initialized_mounts().count(),
            RUNTIME_MOUNT_CAPACITY + 1
        );
        for index in 0..RUNTIME_MOUNT_CAPACITY {
            assert!(matches!(
                composer.resolve(
                    Caller::default(),
                    composer.root(Caller::default()).unwrap(),
                    &["runtime", &index.to_string()],
                    &|_| Ok(())
                ),
                Ok(Resolution::Found(ResolvedTarget::Dir(_))),
            ));
        }
    }

    #[test]
    fn concurrent_mounts_of_the_same_path_construct_one_backend() {
        use core::sync::atomic::{AtomicUsize, Ordering};

        let composer = Composer::<TestPlatform>::builder()
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        let constructed = AtomicUsize::new(0);
        let start = std::sync::Barrier::new(RUNTIME_MOUNT_CAPACITY);
        let results = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..RUNTIME_MOUNT_CAPACITY)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        composer.mount("/runtime", |allocator| {
                            constructed.fetch_add(1, Ordering::Relaxed);
                            InMem::<TestPlatform>::new(allocator)
                        })
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| thread.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(constructed.load(Ordering::Relaxed), 1);
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert!(
            results
                .into_iter()
                .all(|result| matches!(result, Ok(()) | Err(MountError::Busy)))
        );
    }

    #[test]
    fn child_mount_before_parent_does_not_truncate_shadowed_file() {
        let file = || InitialNode::File {
            mode: Mode::RWXU,
            owner: UserInfo::ROOT,
            data: b"preserve".as_slice().into(),
        };
        let composer = Composer::<TestPlatform>::builder()
            .mount("/", |allocator| {
                InMem::<TestPlatform>::new_initialized(
                    [
                        (
                            "/a",
                            InitialNode::Directory {
                                mode: Mode::RWXU,
                                owner: UserInfo::ROOT,
                            },
                        ),
                        ("/a/file", file()),
                    ],
                    allocator,
                )
            })
            .mount("/a/b", InMem::<TestPlatform>::new)
            .mount("/a", |allocator| {
                InMem::<TestPlatform>::new_initialized([("/file", file())], allocator)
            })
            .build()
            .unwrap();

        let Resolution::Found(ResolvedTarget::File(target)) = composer
            .resolve(
                Caller::default(),
                composer.root(Caller::default()).unwrap(),
                &["a", "file"],
                &|_| Ok(()),
            )
            .unwrap()
        else {
            panic!("expected mounted file");
        };
        composer
            .open_file(target, OFlags::WRONLY | OFlags::TRUNC)
            .unwrap();

        for (index, components, expected) in [(0, &["a", "file"][..], 8), (2, &["file"][..], 0)] {
            let backend = composer.backend(index);
            let Resolution::Found(target) = backend
                .resolve(
                    Caller::default(),
                    backend.root(Caller::default()).unwrap(),
                    components,
                    &|_| Ok(()),
                )
                .unwrap()
            else {
                panic!("expected existing file");
            };
            assert_eq!(
                backend
                    .resolved_status(Caller::default(), &target)
                    .unwrap()
                    .size,
                expected
            );
        }
    }

    #[test]
    fn a_rerooted_view_holds_only_the_mount_and_those_below_it() {
        let dir = |path| {
            (
                path,
                InitialNode::Directory {
                    mode: Mode::RWXU,
                    owner: UserInfo::ROOT,
                },
            )
        };
        let composer = Composer::<TestPlatform>::builder()
            .mount("/", |allocator| {
                InMem::<TestPlatform>::new_initialized([dir("/secret")], allocator)
            })
            .mount("/c/rootfs", |allocator| {
                InMem::<TestPlatform>::new_initialized([dir("/data"), dir("/proc")], allocator)
            })
            .build()
            .unwrap();
        composer
            .mount("/c/rootfs/proc", InMem::<TestPlatform>::new)
            .unwrap();
        // Mounts are keyed by path, so a later mount at `/c` hides neither `/c/rootfs` nor
        // `/c/rootfs/proc`, in this view or the new one.
        composer.mount("/c", InMem::<TestPlatform>::new).unwrap();
        let open = |view: &Composer<TestPlatform>, components: &[&str]| {
            let Resolution::Found(ResolvedTarget::Dir(dir)) = view
                .resolve(
                    Caller::default(),
                    view.root(Caller::default()).unwrap(),
                    components,
                    &|_| Ok(()),
                )
                .unwrap()
            else {
                panic!("expected directory");
            };
            view.open_dir(dir, OFlags::RDONLY).unwrap()
        };
        assert!(Composer::<TestPlatform>::is_root(&open(&composer, &[])));
        assert!(!Composer::<TestPlatform>::is_root(&open(&composer, &["c"])));
        let rerooted = |components: &[&str]| composer.rerooted_view(&open(&composer, components));
        for components in [&[][..], &["c", "rootfs", "data"][..]] {
            assert!(rerooted(components).is_none(), "{components:?}");
        }
        let view = rerooted(&["c", "rootfs"]).unwrap();

        let found = |view: &Composer<TestPlatform>, components: &[&str]| {
            matches!(
                view.resolve(
                    Caller::default(),
                    view.root(Caller::default()).unwrap(),
                    components,
                    &|_| Ok(()),
                ),
                Ok(Resolution::Found(_))
            )
        };
        for (components, expected) in [
            (&["data"][..], true),
            (&["proc"][..], true),
            (&["secret"][..], false),
            (&["c"][..], false),
        ] {
            assert_eq!(found(&view, components), expected, "{components:?}");
        }
        let mut names: Vec<_> = view
            .list_dir_at(Caller::default(), open(&view, &[]))
            .unwrap()
            .into_iter()
            .map(|entry| entry.name)
            .collect();
        names.sort();
        assert_eq!(names, ["data", "proc"]);
        let root = open(&view, &[]);
        assert!(view.parent_dir(Caller::default(), &root).unwrap().is_none());

        // Handles work only in the view they come from and its copies.
        let old_root = open(&composer, &["c", "rootfs"]);
        assert!(!view.shares_handle(&composer, HandleRef::Dir(&old_root)));
        assert!(!composer.shares_handle(&view, HandleRef::Dir(&root)));
        assert!(
            view.copy_mount_view()
                .shares_handle(&view, HandleRef::Dir(&root))
        );

        // A mount point in the new view pins its directory in the old one.
        view.mount("/data", InMem::<TestPlatform>::new).unwrap();
        let Resolution::Found(ResolvedTarget::Dir(rootfs)) = composer
            .resolve(
                Caller::default(),
                composer.root(Caller::default()).unwrap(),
                &["c", "rootfs"],
                &|_| Ok(()),
            )
            .unwrap()
        else {
            panic!("expected directory");
        };
        assert!(matches!(
            composer.rmdir_at(UserInfo::ROOT.user, rootfs, "data"),
            Err(RmdirError::Busy)
        ));
    }

    #[test]
    fn related_views_share_handles_only_to_common_objects() {
        let parent = Composer::<TestPlatform>::builder()
            .mount("/data", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        let child = parent.copy_mount_view();
        // Both private mounts take index 1, and each view gets its own virtual `/p`.
        parent.mount("/p/q", InMem::<TestPlatform>::new).unwrap();
        child.mount("/p/r", InMem::<TestPlatform>::new).unwrap();
        let unrelated = Composer::<TestPlatform>::builder()
            .mount("/data", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        let dir = |view: &Composer<TestPlatform>, components: &[&str]| {
            let Resolution::Found(ResolvedTarget::Dir(dir)) = view
                .resolve(
                    Caller::default(),
                    view.root(Caller::default()).unwrap(),
                    components,
                    &|_| Ok(()),
                )
                .unwrap()
            else {
                panic!("expected directory");
            };
            view.open_dir(dir, OFlags::PATH).unwrap()
        };

        for (components, shared) in [
            (&[][..], true),
            (&["data"][..], true),
            (&["p"][..], false),
            (&["p", "q"][..], false),
        ] {
            let handle = dir(&parent, components);
            assert_eq!(
                child.shares_handle(&parent, HandleRef::Dir(&handle)),
                shared,
                "{components:?}",
            );
        }
        // Unrelated views number their mounts and virtual directories alike.
        for components in [&[][..], &["data"][..]] {
            let handle = dir(&unrelated, components);
            assert!(!parent.shares_handle(&unrelated, HandleRef::Dir(&handle)));
        }
    }
}
