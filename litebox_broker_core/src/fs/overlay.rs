// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A writable upper backend layered over one or more immutable lower backends.
//!
//! All backends are logically exclusively owned by the overlay while it exists: lower backends must
//! not change, and the upper backend must only be mutated through the overlay. The entire
//! `.litebox-overlay-*` namespace is permanently reserved; an upper backend must be fresh or have
//! been initialized by this overlay format.
//!
//! The immutability described above (i.e., logical exclusivity) is a correctness requirement, not a
//! safety requirement. If a lower is changed (say, externally), operations may observe stale
//! entries or fail, but the overlay treats stale/mismatched objects as ordinary errors. Such
//! changes do not compromise memory safety or the structural integrity of its internal state.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;

use hashbrown::HashMap;

use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use litebox_platform::sync::{Mutex, MutexGuard, RawSyncPrimitivesProvider};

use super::backend::{
    Backend, BackendHandles, Caller, CreationMetadata, DirHandle, DirPathResult, FileHandle,
    HandleRef, LinkTarget, PermissionCheck, PermissionInfo, Resolution, ResolvedDir as ScopedDir,
    ResolvedFile, ResolvedTarget, SeekBehavior,
};
use super::errors::{
    ChmodError, ChownError, FileStatusError, MapSharedError, MkdirError, OpenError, PathError,
    ReadDirError, ReadError, RenameError, ResolutionError, RmdirError, SymlinkError, SyncError,
    TruncateError, UnlinkError, WalkError, WriteError,
};
use super::errors::{open_to_mkdir_error, open_to_walk_error, walk_error_or};
use super::inode_allocator::InodeAllocator;
use super::shared_storage::SharedFile;
use super::{DirEntry, FileStatus, FileType, Mode, NodeInfo, OFlags, UserInfo};
use crate::readiness::ReadinessSource;

/// The reserved namespace prefix; no overlay-visible name may start with it.
const MARKER_PREFIX: &str = ".litebox-overlay-";
/// Prefix of a per-hidden-name whiteout marker; the suffix is the hidden name itself.
const WHITEOUT_PREFIX: &str = ".litebox-overlay-whiteout-";
/// Name of the per-directory marker that hides all lower entries of that directory.
const OPAQUE_MARKER: &str = ".litebox-overlay-opaque";

/// A layered backend with a writable upper backend and one or more immutable lower backends.
pub struct Overlay<Platform: RawSyncPrimitivesProvider> {
    upper: Box<dyn Backend>,
    // Lower backends are ordered from highest to lowest precedence.
    lowers: Vec<Box<dyn Backend>>,
    alloc: InodeAllocator,
    /// Keeps resolution, authorization, and any subsequent copy-up or mutation atomic.
    namespace: Mutex<Platform, Namespace<Platform>>,
    state: Mutex<Platform, State>,
}

/// A held namespace lock, marking mutability of the upper backend.
type NamespaceGuard<'a, Platform> = MutexGuard<'a, Platform, Namespace<Platform>>;
type SharedDirectory<P> = Mutex<P, DirectoryState<P>>;
/// A directory's path while linked, or else the parent it was removed from.
type PathOrDetachedParent<P> = Result<Vec<String>, Arc<SharedDirectory<P>>>;

/// The path of a still-linked directory; a removed one has no name.
fn linked_path_or_enoent<P: RawSyncPrimitivesProvider>(
    path: PathOrDetachedParent<P>,
) -> Result<Vec<String>, PathError> {
    path.map_err(|_| PathError::NoSuchFileOrDirectory)
}

struct DirectoryState<P: RawSyncPrimitivesProvider> {
    /// Updated under the namespace lock; once detached, the old name is never reused.
    path: PathOrDetachedParent<P>,
    layers: ResolvedDir,
    /// Indicates the resolved layers are stale and need to be refreshed.
    needs_refresh: bool,
    /// An opened upper handle, acquired before removal for opens that have not acquired their own:
    /// a removed object may no longer be reachable through a walked handle.
    removed_upper: Option<DirHandle>,
}

struct OpenDirectory {
    layer: Option<usize>,
    handle: DirHandle,
    flags: OFlags,
}

struct Namespace<P: RawSyncPrimitivesProvider> {
    // Reported inode numbers can collide; use current overlay paths to identify shared state.
    directories: HashMap<Vec<String>, Weak<SharedDirectory<P>>>,
}

impl<P: RawSyncPrimitivesProvider> Namespace<P> {
    fn directory(&mut self, path: Vec<String>, layers: ResolvedDir) -> Arc<SharedDirectory<P>> {
        if let Some(directory) = self.directories.get(&path).and_then(Weak::upgrade) {
            {
                let mut state = directory.lock();
                state.layers = layers;
                state.needs_refresh = false;
            }
            return directory;
        }
        if self.directories.len() == self.directories.capacity() {
            self.directories.retain(|_, dir| dir.strong_count() != 0);
        }
        let directory = Arc::new(Mutex::new(DirectoryState {
            path: Ok(path.clone()),
            layers,
            needs_refresh: false,
            removed_upper: None,
        }));
        self.directories.insert(path, Arc::downgrade(&directory));
        directory
    }

    /// Records that the directory at `old` moved to `new`, or was removed if `new` is `None`.
    /// Held directories below `old` follow it; with no `new`, and for any directory replaced at
    /// `new`, they become detached with `parent` as their `..`.
    fn relocate_or_detach_held_dirs(
        &mut self,
        old: &[String],
        new: Option<&[String]>,
        parent: &Arc<SharedDirectory<P>>,
    ) {
        let mut relocated = Vec::new();
        self.directories.retain(|path, dir| {
            let Some(dir) = dir.upgrade() else {
                return false;
            };
            let destination = if let Some(suffix) = path.strip_prefix(old) {
                new.map(|new| [new, suffix].concat())
            } else if new.is_some_and(|new| path.starts_with(new)) {
                None
            } else {
                return true;
            };
            let mut directory = dir.lock();
            if let Some(destination) = destination {
                directory.path = Ok(destination.clone());
                directory.needs_refresh = true;
                relocated.push((destination, Arc::downgrade(&dir)));
            } else {
                directory.path = Err(parent.clone());
                directory.needs_refresh = false;
            }
            false
        });
        self.directories.extend(relocated);
    }
}

struct State {
    /// Overlay-visible identity assigned to each per-layer node.
    ids: HashMap<LayerNode, NodeInfo>,
    /// Files that have been copied up, by overlay identity, and their handle in the upper backend.
    /// A handle opened against a lower backend stays valid, but every operation looks here first.
    copied_up: HashMap<NodeInfo, FileHandle>,
    /// Lower names removed by whiteout or replacement without changing the backing inode.
    hidden_links: HashMap<NodeInfo, u64>,
}

/// A node as identified by the layer that owns it; `Lower` carries the lower backend's index.
#[derive(Clone, PartialEq, Eq, Hash)]
enum LayerNode {
    Upper(NodeInfo),
    Lower(usize, NodeInfo),
}

/// A directory resolved through the overlay, holding the namespace lock so that its location
/// cannot change until it is consumed.
// Holds no nested-layer scopes: re-entering a layer during lazy lookup would deadlock.
pub struct OverlayWalkingDir<'a, Platform: RawSyncPrimitivesProvider> {
    path: PathOrDetachedParent<Platform>,
    resolved: ResolvedDir,
    locked: NamespaceGuard<'a, Platform>,
}

struct Removal<'a, Platform: RawSyncPrimitivesProvider> {
    path: Vec<String>,
    resolved: ResolvedDir,
    entry: ResolvedEntry,
    locked: NamespaceGuard<'a, Platform>,
}

pub struct OverlayResolvedFile<'a, Platform: RawSyncPrimitivesProvider> {
    parent: Vec<String>,
    name: String,
    layer: Option<usize>,
    target: ResolvedTarget<'a>,
    locked: NamespaceGuard<'a, Platform>,
}

/// An owned handle to a directory opened through the overlay. It follows the directory across
/// renames instead of naming the path it was opened at.
pub struct OverlayDir<P: RawSyncPrimitivesProvider> {
    directory: Arc<SharedDirectory<P>>,
    opened: Arc<Mutex<P, OpenDirectory>>,
}

impl<P: RawSyncPrimitivesProvider> Clone for OverlayDir<P> {
    fn clone(&self) -> Self {
        Self {
            directory: self.directory.clone(),
            opened: self.opened.clone(),
        }
    }
}

impl<P: RawSyncPrimitivesProvider> OverlayDir<P> {
    /// The directory's current path; callers hold the namespace lock so it cannot move.
    fn linked_path(&self) -> Result<Vec<String>, PathError> {
        linked_path_or_enoent(self.directory.lock().path.clone())
    }
}

/// An owned handle to a file opened through the overlay.
#[derive(Clone)]
pub struct OverlayFile {
    /// The layer this file was _opened_ against; a later copy-up can move it, which is what
    /// [`State::copied_up`] records.
    layer: OverlayFileLayer,
}

/// The layer backing an open overlay file.
#[derive(Clone)]
enum OverlayFileLayer {
    Upper(FileHandle),
    Lower {
        layer: usize,
        handle: FileHandle,
        file_type: FileType,
        /// The overlay identity of the file, under which a later copy-up records its upper handle.
        node: NodeInfo,
    },
}

/// A logical directory, resolved to the per-layer directories that make it up.
///
/// Its entries are looked up by name on demand (see [`Overlay::entry`]), so resolving a path never
/// reads whole lower directories.
#[derive(Clone)]
struct ResolvedDir {
    upper: Option<DirHandle>,
    /// Per lower backend, in precedence order, its directory at this path if any.
    lowers: Vec<Option<DirHandle>>,
}

impl ResolvedDir {
    /// This directory in `layer` (`None` for the upper backend), if that layer has it.
    fn layer(&self, layer: Option<usize>) -> Option<&DirHandle> {
        match layer {
            None => self.upper.as_ref(),
            Some(layer) => self.lowers[layer].as_ref(),
        }
    }
}

/// An overlay-visible directory entry, plus which layers contribute to it.
struct ResolvedEntry {
    /// The entry as reported by the layer that owns it.
    entry: DirEntry,
    upper: bool,
    /// The highest-precedence lower backend with an entry of this name, if any.
    lower: Option<usize>,
    /// Per lower backend, whether it has a *directory* of this name that merges into this entry.
    lower_directories: Vec<bool>,
}

/// One name's entries in the layers of a directory: its upper entry, and its lower entries (by
/// lower backend, in precedence order) that the upper directory does not hide.
type LayerEntries = (Option<DirEntry>, Vec<(usize, DirEntry)>);

impl<Platform: RawSyncPrimitivesProvider> Overlay<Platform> {
    /// Construct an overlay over a single `lower`, using `allocator` for overlay-visible inodes.
    pub fn new(upper: impl Backend, lower: impl Backend, allocator: InodeAllocator) -> Self {
        Self::with_boxed_lowers(upper, vec![Box::new(lower)], allocator)
    }

    /// Construct an overlay with lower backends ordered from highest to lowest precedence.
    ///
    /// # Panics
    ///
    /// Panics if `lowers` is empty.
    pub fn with_boxed_lowers(
        upper: impl Backend,
        lowers: Vec<Box<dyn Backend>>,
        allocator: InodeAllocator,
    ) -> Self {
        assert!(
            !lowers.is_empty(),
            "an overlay requires at least one lower backend"
        );
        Self {
            upper: Box::new(upper),
            lowers,
            alloc: allocator,
            namespace: Mutex::new(Namespace {
                directories: HashMap::new(),
            }),
            state: Mutex::new(State {
                ids: HashMap::new(),
                copied_up: HashMap::new(),
                hidden_links: HashMap::new(),
            }),
        }
    }

    fn held_walking_dir<'a>(
        &'a self,
        dir: &DirHandle,
        want_path: bool,
    ) -> Result<(ScopedDir<'a>, DirPathResult), WalkError> {
        self.walk_directory(
            dir.get_typed::<Self>().directory.clone(),
            self.namespace.lock(),
            want_path,
        )
    }

    fn refresh_directory(
        &self,
        _locked: &NamespaceGuard<'_, Platform>,
        directory: &mut DirectoryState<Platform>,
    ) -> Result<(), OpenError> {
        if directory.needs_refresh {
            if let Ok(path) = &directory.path {
                directory.layers = self.resolve_dir(path)?;
            }
            directory.needs_refresh = false;
        }
        Ok(())
    }

    fn walk_directory<'a>(
        &'a self,
        directory: Arc<SharedDirectory<Platform>>,
        locked: NamespaceGuard<'a, Platform>,
        want_path: bool,
    ) -> Result<(ScopedDir<'a>, DirPathResult), WalkError> {
        let (path, resolved) = {
            let mut state = directory.lock();
            self.refresh_directory(&locked, &mut state)
                .map_err(open_to_walk_error)?;
            (state.path.clone(), state.layers.clone())
        };
        let (path, name) = match path {
            Ok(path) => {
                let name = Ok(want_path.then(|| path.clone()));
                (Ok(path), name)
            }
            Err(_) => (Err(directory), Err(PathError::NoSuchFileOrDirectory.into())),
        };
        let walking = self
            .scoped_dir(path, resolved, locked)
            .map_err(open_to_walk_error)?;
        Ok((walking, name))
    }

    fn resolve_root(&self) -> Result<ResolvedDir, OpenError> {
        let upper = self.upper.open_dir(
            self.upper
                .root(Caller::default())
                .map_err(OpenError::from)?,
            OFlags::PATH,
        )?;
        let lowers = self
            .lowers
            .iter()
            .map(|lower| {
                lower
                    .open_dir(
                        lower.root(Caller::default()).map_err(OpenError::from)?,
                        OFlags::PATH,
                    )
                    .map(Some)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(ResolvedDir {
            upper: Some(upper),
            lowers,
        })
    }

    /// Resolve a child without inspecting the child's entries.
    fn resolve_child_dir(
        &self,
        parent: &ResolvedDir,
        dir_name: &str,
        entry: &ResolvedEntry,
    ) -> Result<ResolvedDir, OpenError> {
        fn walk_into_dir(
            backend: &dyn Backend,
            parent: &DirHandle,
            dir_name: &str,
        ) -> Result<DirHandle, OpenError> {
            let walking = backend.walking_dir_at(parent).map_err(OpenError::from)?;
            match backend
                .resolve(Caller::default(), walking, &[dir_name], &|_| Ok(()))
                .map_err(|error| OpenError::from(error.error))?
            {
                Resolution::Found(ResolvedTarget::Dir(dir)) => backend.open_dir(dir, OFlags::PATH),
                Resolution::Found(ResolvedTarget::File(_)) => {
                    Err(PathError::ComponentNotADirectory.into())
                }
                Resolution::MissingFinal { .. } => Err(PathError::NoSuchFileOrDirectory.into()),
            }
        }

        if entry.entry.file_type != FileType::Directory {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }

        let upper = match (&parent.upper, entry.upper) {
            (Some(parent), true) => Some(walk_into_dir(self.upper.as_ref(), parent, dir_name)?),
            _ => None,
        };

        let mut lowers = Vec::with_capacity(self.lowers.len());
        for ((layer, lower), parent) in self.lowers.iter().enumerate().zip(&parent.lowers) {
            let child = match parent {
                Some(parent) if entry.lower_directories[layer] => {
                    Some(walk_into_dir(lower.as_ref(), parent, dir_name)?)
                }
                _ => None,
            };
            lowers.push(child);
        }
        Ok(ResolvedDir { upper, lowers })
    }

    /// Resolve a logical `path` (relative to the overlay root) to its per-layer directories.
    fn resolve_dir(&self, path: &[String]) -> Result<ResolvedDir, OpenError> {
        let mut current = self.resolve_root()?;
        for name in path {
            let entry = self
                .entry(&current, name)?
                .ok_or(OpenError::PathError(PathError::MissingComponent))?;
            current = self.resolve_child_dir(&current, name, &entry)?;
        }
        Ok(current)
    }

    fn scoped_dir<'a>(
        &'a self,
        path: PathOrDetachedParent<Platform>,
        resolved: ResolvedDir,
        locked: NamespaceGuard<'a, Platform>,
    ) -> Result<ScopedDir<'a>, OpenError> {
        let (_, backend, handle) = self.owning_dir(&resolved).ok_or(OpenError::Io)?;
        let status = backend
            .resolved_status(
                Caller::default(),
                &ResolvedTarget::Dir(backend.walking_dir_at(handle).map_err(OpenError::from)?),
            )
            .map_err(file_status_to_open_error)?;
        Ok(ScopedDir::from_typed::<Self>(
            OverlayWalkingDir {
                path,
                resolved,
                locked,
            },
            PermissionCheck::ByResolver(PermissionInfo {
                mode: status.mode,
                owner: status.owner,
                on_read_only_fs: false,
            }),
        ))
    }

    /// Copy the lower file `lower` up into the upper backend as `name` within `upper_dir`.
    ///
    /// The namespace lock is held for the whole copy, so a partially written (or failed and
    /// unlinked) upper file is never observable.
    // XXX(jayb): holding the namespace lock across a whole-file byte copy blocks every other
    // namespace operation for as long as the copy takes. Ideally, we would avoid this by doing an
    // atomic link/rename, would need to update `Backend` for that.
    fn copy_up_file(
        &self,
        _guard: &NamespaceGuard<'_, Platform>,
        upper_dir: &DirHandle,
        name: &str,
        lower: (usize, &FileHandle),
        status: &FileStatus,
        truncate: bool,
    ) -> Result<FileHandle, OpenError> {
        let (layer, lower) = lower;
        let upper = self.upper.create_file_at(
            self.upper
                .walking_dir_at(upper_dir)
                .map_err(OpenError::from)?,
            name,
            CreationMetadata {
                mode: status.mode,
                owner: status.owner,
            },
        )?;
        let copied = if truncate {
            Ok(())
        } else {
            self.copy_bytes(layer, lower, &upper)
        };

        if let Err(error) = copied {
            // Ancestor directories materialised for this copy-up deliberately stay behind.
            let _rollback_result = self
                .upper
                .walking_dir_at(upper_dir)
                .map_err(walk_error_or(UnlinkError::Io))
                .and_then(|dir| self.upper.unlink_at(UserInfo::ROOT.user, dir, name));
            return Err(error);
        }
        self.finish_copy_up(layer, upper_dir, name, status, Some(&upper))?;
        Ok(upper)
    }

    /// Restore metadata and bind the upper node to the lower node's overlay identity.
    fn finish_copy_up(
        &self,
        layer: usize,
        upper_dir: &DirHandle,
        name: &str,
        status: &FileStatus,
        upper_file: Option<&FileHandle>,
    ) -> Result<(), OpenError> {
        let copied = (|| {
            let parent = self
                .upper
                .walking_dir_at(upper_dir)
                .map_err(OpenError::from)?;
            let Resolution::Found(target) = self
                .upper
                .resolve(Caller::default(), parent, &[name], &|_| Ok(()))
                .map_err(|error| OpenError::from(error.error))?
            else {
                return Err(OpenError::Io);
            };
            let upper_status = self
                .upper
                .resolved_status(Caller::default(), &target)
                .map_err(file_status_to_open_error)?;
            // Best effort: clockless lowers keep the upper's creation times. Like Linux overlayfs,
            // ctime is not preserved.
            if let Some(times) = status.times {
                let _restore_result = self.upper.set_times(
                    target,
                    &super::SetFileTimes {
                        access: super::FileTimeUpdate::Set(times.accessed),
                        modify: super::FileTimeUpdate::Set(times.modified),
                    },
                );
            }
            Ok(upper_status)
        })();
        let upper_status = match copied {
            Ok(status) => status,
            Err(error) => {
                if let Ok(parent) = self.upper.walking_dir_at(upper_dir) {
                    if status.file_type == FileType::Directory {
                        let _rollback_result =
                            self.upper.rmdir_at(UserInfo::ROOT.user, parent, name);
                    } else {
                        let _rollback_result =
                            self.upper.unlink_at(UserInfo::ROOT.user, parent, name);
                    }
                }
                return Err(error);
            }
        };
        self.bind_copy_up(layer, status.node_info, upper_status.node_info, upper_file);
        Ok(())
    }

    /// Copy the lower symlink `name` in `parent` up, returning the upper parent directory.
    fn copy_up_symlink(
        &self,
        locked: &NamespaceGuard<'_, Platform>,
        parent: &[String],
        layer: usize,
        name: &str,
        status: &FileStatus,
    ) -> Result<DirHandle, OpenError> {
        let lower_dir = self.resolve_dir(parent)?;
        let lower_dir = self.lowers[layer]
            .walking_dir_at(lower_dir.lowers[layer].as_ref().ok_or(OpenError::Io)?)
            .map_err(OpenError::from)?;
        let link = self.lowers[layer]
            .read_link_at(Caller::default(), &lower_dir, name)
            .map_err(OpenError::from)?;
        drop(lower_dir);
        let upper_dir = self.ensure_upper_dir(locked, parent)?;
        self.upper
            .symlink_at(
                self.upper
                    .walking_dir_at(&upper_dir)
                    .map_err(OpenError::from)?,
                name,
                &link,
                CreationMetadata {
                    mode: status.mode,
                    owner: status.owner,
                },
            )
            .map_err(|error| match error {
                SymlinkError::PathError(error) => OpenError::PathError(error),
                SymlinkError::AlreadyExists => OpenError::AlreadyExists,
                SymlinkError::ReadOnlyFileSystem => OpenError::ReadOnlyFileSystem,
                SymlinkError::NoWritePerms => OpenError::NoWritePerms,
                SymlinkError::NotSupported => OpenError::NotSupported,
                SymlinkError::Io => OpenError::Io,
            })?;
        // Open an O_PATH handle so existing symlink handles migrate to the upper node.
        let opened = (|| {
            let parent = self
                .upper
                .walking_dir_at(&upper_dir)
                .map_err(OpenError::from)?;
            match self
                .upper
                .resolve(Caller::default(), parent, &[name], &|_| Ok(()))
                .map_err(|error| OpenError::from(error.error))?
            {
                Resolution::Found(ResolvedTarget::File(file)) => {
                    self.upper.open_file(file, OFlags::PATH | OFlags::NOFOLLOW)
                }
                _ => Err(OpenError::Io),
            }
        })();
        let upper = match opened {
            Ok(upper) => upper,
            Err(error) => {
                let _rollback_result = self
                    .upper
                    .walking_dir_at(&upper_dir)
                    .map_err(walk_error_or(UnlinkError::Io))
                    .and_then(|dir| self.upper.unlink_at(UserInfo::ROOT.user, dir, name));
                return Err(error);
            }
        };
        self.finish_copy_up(layer, &upper_dir, name, status, Some(&upper))?;
        Ok(upper_dir)
    }

    fn copy_bytes(
        &self,
        layer: usize,
        lower: &FileHandle,
        upper: &FileHandle,
    ) -> Result<(), OpenError> {
        let mut offset = 0;
        let mut buf = [0u8; 4096];
        loop {
            let count = self.lowers[layer]
                .read(lower, &mut buf, offset)
                .map_err(|_| OpenError::Io)?;
            if count == 0 {
                return Ok(());
            }
            let mut written = 0;
            while written < count {
                let progress = self
                    .upper
                    .write(upper, &&buf[written..count], offset + written)
                    .map_err(|error| match error {
                        WriteError::NoSpace => OpenError::NoSpace,
                        _ => OpenError::Io,
                    })?;
                if progress == 0 {
                    return Err(OpenError::Io);
                }
                written += progress;
            }
            offset += count;
        }
    }

    /// Materialise the authorized target and retain the namespace lock through its mutation.
    // TODO: only the in-memory upper honors the lower owner and mode on copy-up. FUSE or 9P uppers
    // create the copy as their server's user, so they would need the owner restored first.
    fn with_upper<R>(
        &self,
        h: ResolvedTarget<'_>,
        f: impl FnOnce(ResolvedTarget<'_>) -> R,
    ) -> Result<R, OpenError> {
        match h {
            ResolvedTarget::Dir(dir) => {
                let OverlayWalkingDir {
                    path,
                    resolved,
                    locked,
                } = dir.into_typed::<Self>();
                let upper = match resolved.upper {
                    Some(upper) => upper,
                    None => self.ensure_upper_dir(&locked, &linked_path_or_enoent(path)?)?,
                };
                let target = self.upper.walking_dir_at(&upper).map_err(OpenError::from)?;
                Ok(f(ResolvedTarget::Dir(target)))
            }
            ResolvedTarget::File(file) => {
                let OverlayResolvedFile {
                    parent,
                    name,
                    layer,
                    target,
                    locked,
                } = file.into_typed::<Self>();
                let Some(layer) = layer else {
                    return Ok(f(target));
                };
                let status = self.lowers[layer]
                    .resolved_status(Caller::default(), &target)
                    .map_err(file_status_to_open_error)?;
                let upper_dir = match status.file_type {
                    FileType::RegularFile => {
                        let ResolvedTarget::File(file) = target else {
                            unreachable!()
                        };
                        // Release nested scopes before resolving ancestor directories there.
                        let lower = self.lowers[layer].open_file(file, OFlags::RDONLY)?;
                        let upper_dir = self.ensure_upper_dir(&locked, &parent)?;
                        self.copy_up_file(
                            &locked,
                            &upper_dir,
                            &name,
                            (layer, &lower),
                            &status,
                            false,
                        )?;
                        upper_dir
                    }
                    FileType::SymbolicLink => {
                        drop(target);
                        self.copy_up_symlink(&locked, &parent, layer, &name, &status)?
                    }
                    _ => return Err(OpenError::ReadOnlyFileSystem),
                };
                let parent = self
                    .upper
                    .walking_dir_at(&upper_dir)
                    .map_err(OpenError::from)?;
                match self
                    .upper
                    .resolve(Caller::default(), parent, &[&name], &|_| Ok(()))
                    .map_err(|error| OpenError::from(error.error))?
                {
                    Resolution::Found(target @ ResolvedTarget::File(_)) => Ok(f(target)),
                    _ => Err(OpenError::Io),
                }
            }
        }
    }

    fn marker_present(&self, dir: &DirHandle, marker: &str) -> Result<bool, WalkError> {
        Ok(lookup_layer_entry(self.upper.as_ref(), dir, marker)?.is_some())
    }

    /// Create `marker` in the upper directory `dir`, if not already there.
    fn create_marker(
        &self,
        _locked: &NamespaceGuard<'_, Platform>,
        dir: &DirHandle,
        marker: &str,
    ) -> Result<(), OpenError> {
        if self
            .marker_present(dir, marker)
            .map_err(|_| OpenError::Io)?
        {
            return Ok(());
        }
        // Markers are overlay-internal bookkeeping, never visible to callers, so they are owned by
        // root rather than by whoever happened to trigger the write.
        self.upper.create_file_at(
            self.upper.walking_dir_at(dir).map_err(OpenError::from)?,
            marker,
            CreationMetadata {
                mode: Mode::empty(),
                owner: UserInfo::ROOT,
            },
        )?;
        Ok(())
    }

    fn remove_marker(
        &self,
        _locked: &NamespaceGuard<'_, Platform>,
        dir: &DirHandle,
        marker: &str,
    ) -> Result<(), UnlinkError> {
        if self
            .marker_present(dir, marker)
            .map_err(|_| UnlinkError::Io)?
        {
            self.upper.unlink_at(
                UserInfo::ROOT.user,
                self.upper
                    .walking_dir_at(dir)
                    .map_err(walk_error_or(UnlinkError::Io))?,
                marker,
            )?;
        }
        Ok(())
    }

    /// Remove every overlay marker held directly by the upper directory `dir`, so that a
    /// caller-visibly empty directory is also empty to the upper backend.
    fn clear_markers(
        &self,
        _locked: &NamespaceGuard<'_, Platform>,
        dir: &DirHandle,
    ) -> Result<Vec<String>, UnlinkError> {
        let entries = list_layer_dir(self.upper.as_ref(), dir).map_err(|_| UnlinkError::Io)?;
        let mut removed = Vec::new();
        for entry in entries.iter().filter(|entry| !valid(&entry.name)) {
            self.upper.unlink_at(
                UserInfo::ROOT.user,
                self.upper
                    .walking_dir_at(dir)
                    .map_err(walk_error_or(UnlinkError::Io))?,
                &entry.name,
            )?;
            removed.push(entry.name.clone());
        }
        Ok(removed)
    }

    /// Materialise `path` in the upper backend, creating any missing directory along the way.
    ///
    /// Only mutating operations call this: reads never write to the upper backend.
    fn ensure_upper_dir(
        &self,
        locked: &NamespaceGuard<'_, Platform>,
        path: &[String],
    ) -> Result<DirHandle, OpenError> {
        let mut upper = self.upper.open_dir(
            self.upper
                .root(Caller::default())
                .map_err(OpenError::from)?,
            OFlags::PATH,
        )?;
        for index in 0..path.len() {
            // Re-resolve after each materialisation, since it changed the upper namespace.
            let resolved = self.resolve_dir(&path[..=index])?;
            upper = if let Some(handle) = resolved.upper {
                handle
            } else {
                let child = self.materialize_dir(locked, &upper, &resolved, &path[index])?;
                if let Some(directory) = locked
                    .directories
                    .get(&path[..=index])
                    .and_then(Weak::upgrade)
                {
                    directory.lock().layers.upper = Some(child.clone());
                }
                child
            };
        }
        Ok(upper)
    }

    /// Create the upper counterpart of the lower-only directory `resolved`, named `name` in
    /// `parent`.
    fn materialize_dir(
        &self,
        _locked: &NamespaceGuard<'_, Platform>,
        parent: &DirHandle,
        resolved: &ResolvedDir,
        name: &str,
    ) -> Result<DirHandle, OpenError> {
        let (Some(layer), backend, handle) = self.owning_dir(resolved).ok_or(OpenError::Io)? else {
            return Err(OpenError::Io);
        };
        let status = backend
            .status(Caller::default(), HandleRef::Dir(handle))
            .map_err(file_status_to_open_error)?;
        let child = self
            .upper
            .mkdir_at(
                self.upper.walking_dir_at(parent).map_err(OpenError::from)?,
                name,
                CreationMetadata {
                    mode: status.mode,
                    owner: status.owner,
                },
            )
            .map_err(|error| match error {
                MkdirError::PathError(error) => OpenError::PathError(error),
                MkdirError::AlreadyExists => OpenError::AlreadyExists,
                MkdirError::ReadOnlyFileSystem => OpenError::ReadOnlyFileSystem,
                MkdirError::NoWritePerms => OpenError::NoWritePerms,
                MkdirError::NoSpace => OpenError::NoSpace,
                MkdirError::Io => OpenError::Io,
                MkdirError::NotSupported => OpenError::NotSupported,
            })?;
        self.finish_copy_up(layer, parent, name, &status, None)?;
        Ok(child)
    }

    /// The backend of `layer` (`None` for the upper backend).
    fn layer_backend(&self, layer: Option<usize>) -> &dyn Backend {
        layer.map_or(self.upper.as_ref(), |layer| self.lowers[layer].as_ref())
    }

    /// The layer that owns `entry` in `dir`, its backend, and a walk of `dir` in that layer.
    fn entry_layer<'a>(
        &'a self,
        dir: &ResolvedDir,
        entry: &ResolvedEntry,
    ) -> Result<(Option<usize>, &'a dyn Backend, ScopedDir<'a>), WalkError> {
        let layer = if entry.upper {
            None
        } else {
            Some(entry.lower.ok_or(WalkError::Io)?)
        };
        let backend = self.layer_backend(layer);
        let parent = backend.walking_dir_at(dir.layer(layer).ok_or(WalkError::Io)?)?;
        Ok((layer, backend, parent))
    }

    /// The layer that owns a resolved directory, and its handle within that layer: the upper
    /// directory when there is one, the highest-precedence lower directory otherwise.
    fn owning_dir<'a, 'd>(
        &'a self,
        dir: &'d ResolvedDir,
    ) -> Option<(Option<usize>, &'a dyn Backend, &'d DirHandle)> {
        match &dir.upper {
            Some(handle) => Some((None, self.upper.as_ref(), handle)),
            None => dir.lowers.iter().zip(&self.lowers).enumerate().find_map(
                |(layer, (handle, lower))| {
                    handle
                        .as_ref()
                        .map(|handle| (Some(layer), lower.as_ref(), handle))
                },
            ),
        }
    }

    /// Runs `f` on the open directory `handle`, refreshed and with the namespace
    /// locked throughout.
    fn with_directory<R>(
        &self,
        handle: &DirHandle,
        f: impl FnOnce(&ResolvedDir, bool) -> R,
    ) -> Result<R, WalkError> {
        let locked = self.namespace.lock();
        let (layers, detached) = {
            let mut directory = handle.get_typed::<Self>().directory.lock();
            self.refresh_directory(&locked, &mut directory)
                .map_err(open_to_walk_error)?;
            (directory.layers.clone(), directory.path.is_err())
        };
        Ok(f(&layers, detached))
    }

    fn directory_status(
        &self,
        dir: &ResolvedDir,
        detached: bool,
        status: impl FnOnce(&dyn Backend, &DirHandle) -> Result<FileStatus, FileStatusError>,
    ) -> Result<FileStatus, FileStatusError> {
        let (layer, backend, handle) = self.owning_dir(dir).ok_or(FileStatusError::Io)?;
        let mut status = status(backend, handle)?;
        if detached {
            status.link_count = 0;
        } else {
            let mut lowers = dir.lowers.iter().flatten();
            let merged = match &dir.upper {
                Some(upper) => {
                    lowers.next().is_some()
                        && !self
                            .marker_present(upper, OPAQUE_MARKER)
                            .map_err(|_| FileStatusError::Io)?
                }
                None => lowers.nth(1).is_some(),
            };
            if merged {
                // Like overlayfs, avoid claiming a subdirectory count for a merged directory.
                status.link_count = 1;
            }
        }
        Ok(self.map_status(status, layer))
    }

    /// Publish a non-directory in the upper layer, rolling back on whiteout removal failure.
    fn create_non_dir<T, E: From<PathError>>(
        &self,
        dir: ScopedDir<'_>,
        name: &str,
        map_error: fn(OpenError) -> E,
        create: impl FnOnce(ScopedDir<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        if !valid(name) {
            return Err(PathError::InvalidPathname.into());
        }
        let OverlayWalkingDir {
            path,
            resolved,
            locked,
        } = dir.into_typed::<Self>();
        let path = linked_path_or_enoent(path)?;
        if self.entry(&resolved, name).map_err(map_error)?.is_some() {
            return Err(map_error(OpenError::AlreadyExists));
        }
        let upper = self.ensure_upper_dir(&locked, &path).map_err(map_error)?;
        let result = create(
            self.upper
                .walking_dir_at(&upper)
                .map_err(OpenError::from)
                .map_err(map_error)?,
        )?;
        if let Err(error) = self.remove_marker(&locked, &upper, &whiteout(name)) {
            let _rollback_result = self
                .upper
                .walking_dir_at(&upper)
                .map_err(walk_error_or(UnlinkError::Io))
                .and_then(|dir| self.upper.unlink_at(UserInfo::ROOT.user, dir, name));
            return Err(map_error(unlink_to_open_error(error)));
        }
        Ok(result)
    }

    fn with_file<R>(
        &self,
        file: &OverlayFile,
        f: impl FnOnce(Option<usize>, &dyn Backend, &FileHandle) -> R,
    ) -> R {
        if let Some(upper) = self.migrated(file) {
            return f(None, self.upper.as_ref(), &upper);
        }
        match &file.layer {
            OverlayFileLayer::Upper(handle) => f(None, self.upper.as_ref(), handle),
            OverlayFileLayer::Lower { layer, handle, .. } => {
                f(Some(*layer), self.lowers[*layer].as_ref(), handle)
            }
        }
    }

    /// The overlay-visible identity of `node` as owned by `layer`, allocated on first sight.
    fn map_node(
        &self,
        ids: &mut HashMap<LayerNode, NodeInfo>,
        layer: Option<usize>,
        node: NodeInfo,
    ) -> NodeInfo {
        let rdev = node.rdev;
        *ids.entry(layer_node(layer, node))
            .or_insert_with(|| NodeInfo {
                rdev,
                ..self.alloc.next()
            })
    }

    fn prepare_removal<'a, E: From<PathError>>(
        &self,
        caller_uid: u32,
        dir: ScopedDir<'a>,
        name: &str,
        map_error: fn(OpenError) -> E,
        not_owner: E,
    ) -> Result<Removal<'a, Platform>, E> {
        if !valid(name) {
            return Err(PathError::InvalidPathname.into());
        }
        let PermissionCheck::ByResolver(parent) = &dir.permissions else {
            return Err(map_error(OpenError::Io));
        };
        let (mode, uid) = (parent.mode, parent.owner.user);
        let OverlayWalkingDir {
            path,
            resolved,
            locked,
        } = dir.into_typed::<Self>();
        let path = linked_path_or_enoent(path)?;
        let entry = self
            .entry(&resolved, name)
            .map_err(map_error)?
            .ok_or(PathError::NoSuchFileOrDirectory)?;
        if !self
            .may_remove(caller_uid, &resolved, &entry, mode, uid)
            .map_err(map_error)?
        {
            return Err(not_owner);
        }
        Ok(Removal {
            path,
            resolved,
            entry,
            locked,
        })
    }

    fn may_rename_entry(
        &self,
        caller_uid: u32,
        dir: &ResolvedDir,
        entry: &ResolvedEntry,
    ) -> Result<bool, OpenError> {
        let (_, backend, handle) = self.owning_dir(dir).ok_or(OpenError::Io)?;
        let parent = backend
            .status(Caller::default(), HandleRef::Dir(handle))
            .map_err(file_status_to_open_error)?;
        self.may_remove(caller_uid, dir, entry, parent.mode, parent.owner.user)
    }

    // Check the visible entry before copy-up or whiteout creation. Internal marker
    // cleanup is not a guest removal and runs as the overlay's own root user.
    fn may_remove(
        &self,
        caller_uid: u32,
        dir: &ResolvedDir,
        entry: &ResolvedEntry,
        parent_mode: Mode,
        parent_uid: u32,
    ) -> Result<bool, OpenError> {
        if !super::backend::requires_entry_owner(caller_uid, parent_mode, parent_uid) {
            return Ok(true);
        }
        let (_, backend, parent) = self.entry_layer(dir, entry)?;
        let Resolution::Found(target) = backend
            .resolve(Caller::default(), parent, &[&entry.entry.name], &|_| Ok(()))
            .map_err(|error| error.error)?
        else {
            return Err(PathError::NoSuchFileOrDirectory.into());
        };
        if let Some(permissions) = target.resolver_permissions() {
            return Ok(permissions.owner.user == caller_uid);
        }
        let status = backend
            .resolved_status(Caller::default(), &target)
            .map_err(file_status_to_open_error)?;
        Ok(status.owner.user == caller_uid)
    }

    fn lower_link_to_hide(
        &self,
        dir: &ResolvedDir,
        entry: &ResolvedEntry,
    ) -> Result<Option<NodeInfo>, OpenError> {
        if entry.upper || entry.entry.file_type == FileType::Directory {
            return Ok(None);
        }
        if let Some(node) = entry.entry.ino_info {
            return Ok(Some(node));
        }
        let (layer, backend, parent) = self.entry_layer(dir, entry)?;
        let Resolution::Found(target @ ResolvedTarget::File(_)) = backend
            .resolve(Caller::default(), parent, &[&entry.entry.name], &|_| Ok(()))
            .map_err(|error| error.error)?
        else {
            return Err(OpenError::Io);
        };
        let status = backend
            .resolved_status(Caller::default(), &target)
            .map_err(file_status_to_open_error)?;
        Ok(Some(self.map_node(
            &mut self.state.lock().ids,
            layer,
            status.node_info,
        )))
    }

    fn hide_lower_link(&self, node: Option<NodeInfo>) {
        if let Some(node) = node {
            *self.state.lock().hidden_links.entry(node).or_default() += 1;
        }
    }

    /// Translate backing identity and account for names hidden by the overlay.
    fn map_status(&self, mut status: FileStatus, layer: Option<usize>) -> FileStatus {
        let mut state = self.state.lock();
        status.node_info = self.map_node(&mut state.ids, layer, status.node_info);
        if layer.is_some()
            && let Some(hidden) = state.hidden_links.get(&status.node_info)
        {
            status.link_count = status.link_count.saturating_sub(*hidden);
        }
        status
    }

    /// Give the freshly created `upper` node the overlay identity of the `lower` node it copies,
    /// which is what makes copy-up invisible: the object keeps its inode.
    fn bind_copy_up(
        &self,
        layer: usize,
        lower: NodeInfo,
        upper: NodeInfo,
        upper_file: Option<&FileHandle>,
    ) {
        let mut state = self.state.lock();
        let id = self.map_node(&mut state.ids, Some(layer), lower);
        state.ids.insert(layer_node(None, upper), id);
        // TODO: key `copied_up` by a stable backend identity (e.g., FUSE connection plus node ID)
        // rather than the backend-reported inode, which can collide and redirect a lower file's
        // reads, writes, truncates and syncs to another file's upper copy.
        // TODO: Track hard-link aliases across copy-up and unlink so held and freshly resolved
        // aliases report consistent link counts.
        // TODO: give each independent overlay open its own upper handle (shared by duplicates)
        // so that a writeback error is reported to every open description that `fsync`s, as on
        // Linux, rather than only to the first caller sharing this handle.
        if let Some(file) = upper_file {
            state.copied_up.insert(id, file.clone());
        }
    }

    /// The upper handle for `file`, if it has been copied up since it was opened.
    fn migrated(&self, file: &OverlayFile) -> Option<FileHandle> {
        let OverlayFileLayer::Lower { node, .. } = &file.layer else {
            return None;
        };
        self.state.lock().copied_up.get(node).cloned()
    }

    /// The overlay-visible entry `name` of `dir`, if any, merged across the layers that hold it.
    fn entry(&self, dir: &ResolvedDir, name: &str) -> Result<Option<ResolvedEntry>, OpenError> {
        if !valid(name) {
            return Ok(None);
        }

        let mut upper = None;
        let mut lowers = Vec::new();
        if let Some(handle) = &dir.upper {
            // Read the upper entry and the markers hiding its lower counterparts together.
            let whiteout = whiteout(name);
            let mut hidden = false;
            for entry in list_layer_dir(self.upper.as_ref(), handle).map_err(|_| OpenError::Io)? {
                if entry.name == name {
                    upper = Some(entry);
                } else if entry.name == whiteout || entry.name == OPAQUE_MARKER {
                    // Markers held by the upper directory say what it hides from the lowers.
                    hidden = true;
                }
            }
            if hidden {
                return Ok(self.merge_entry(upper, lowers));
            }
        }
        // Lower backends are immutable, so they can be looked up by name.
        for (layer, (backend, handle)) in self.lowers.iter().zip(&dir.lowers).enumerate() {
            if let Some(handle) = handle
                && let Some(entry) = lookup_layer_entry(backend.as_ref(), handle, name)?
            {
                lowers.push((layer, entry));
            }
        }
        Ok(self.merge_entry(upper, lowers))
    }

    /// Every overlay-visible entry of `dir`, sorted by name.
    fn entries(&self, dir: &ResolvedDir) -> Result<Vec<DirEntry>, OpenError> {
        fn list(backend: &dyn Backend, dir: &DirHandle) -> Result<Vec<DirEntry>, OpenError> {
            list_layer_dir(backend, dir).map_err(|_| OpenError::Io)
        }

        let mut names: BTreeMap<String, LayerEntries> = BTreeMap::new();
        // Markers held by the upper directory say what it hides from the lowers.
        let mut markers = BTreeSet::new();
        if let Some(handle) = &dir.upper {
            for entry in list(self.upper.as_ref(), handle)? {
                if valid(&entry.name) {
                    let name = entry.name.clone();
                    names.entry(name).or_default().0 = Some(entry);
                } else {
                    markers.insert(entry.name);
                }
            }
        }
        if !markers.contains(OPAQUE_MARKER) {
            for (layer, (backend, handle)) in self.lowers.iter().zip(&dir.lowers).enumerate() {
                let Some(handle) = handle else {
                    continue;
                };
                for entry in list(backend.as_ref(), handle)? {
                    if valid(&entry.name) && !markers.contains(&whiteout(&entry.name)) {
                        names
                            .entry(entry.name.clone())
                            .or_default()
                            .1
                            .push((layer, entry));
                    }
                }
            }
        }
        Ok(names
            .into_values()
            .filter_map(|(upper, lowers)| self.merge_entry(upper, lowers))
            .map(|merged| merged.entry)
            .collect())
    }

    /// Merge the entries of one name in one logical directory: `upper` from its upper directory,
    /// and `lowers` (in precedence order) from the lower directories it does not hide.
    fn merge_entry(
        &self,
        upper: Option<DirEntry>,
        lowers: Vec<(usize, DirEntry)>,
    ) -> Option<ResolvedEntry> {
        let mut merged: Option<ResolvedEntry> = None;
        // Whether lower entries can no longer be merged in: the entry is not a directory in every
        // layer that contributed to it.
        let mut blocked = false;
        if let Some(mut entry) = upper {
            blocked = entry.file_type != FileType::Directory;
            entry.ino_info = entry
                .ino_info
                .take()
                .map(|node| self.map_node(&mut self.state.lock().ids, None, node));
            merged = Some(ResolvedEntry {
                entry,
                upper: true,
                lower: None,
                lower_directories: vec![false; self.lowers.len()],
            });
        }

        for (layer, mut lower_entry) in lowers {
            let directory = lower_entry.file_type == FileType::Directory;
            let lower_node = lower_entry.ino_info.take();
            let entry = merged.get_or_insert_with(|| ResolvedEntry {
                entry: lower_entry,
                upper: false,
                lower: Some(layer),
                lower_directories: vec![false; self.lowers.len()],
            });
            entry.lower.get_or_insert(layer);
            if !entry.upper && entry.lower == Some(layer) {
                // This layer owns the entry, so its node is the one callers see.
                entry.entry.ino_info = lower_node
                    .map(|node| self.map_node(&mut self.state.lock().ids, Some(layer), node));
            }
            if blocked {
                continue;
            }
            if directory {
                entry.lower_directories[layer] = true;
                // Several layers describe one logical directory; the one already resolved above
                // owns the identity, and this layer's node adopts it.
                if let (Some(node), Some(id)) = (lower_node, entry.entry.ino_info) {
                    self.state
                        .lock()
                        .ids
                        .entry(layer_node(Some(layer), node))
                        .or_insert(id);
                }
            } else {
                blocked = true;
            }
        }
        merged
    }
}

/// The node `node` as owned by `layer`, which is `None` for the upper backend and `Some(index)`
/// for a lower one.
fn layer_node(layer: Option<usize>, node: NodeInfo) -> LayerNode {
    match layer {
        None => LayerNode::Upper(node),
        Some(layer) => LayerNode::Lower(layer, node),
    }
}

fn open_to_sync_error(error: OpenError) -> SyncError {
    litebox_util_log::debug!("overlay sync handle acquisition failed: {error}");
    match error {
        OpenError::AccessNotAllowed
        | OpenError::NoWritePerms
        | OpenError::PathError(PathError::NoSearchPerms) => SyncError::AccessNotAllowed,
        OpenError::ReadOnlyFileSystem => SyncError::ReadOnlyFileSystem,
        OpenError::NoSpace => SyncError::NoSpace,
        _ => SyncError::Io,
    }
}

/// Whether `name` may be visible through the overlay.
fn valid(name: &str) -> bool {
    !name.starts_with(MARKER_PREFIX)
}

/// The whiteout marker name that hides `name` in a directory.
fn whiteout(name: &str) -> String {
    let mut out = String::from(WHITEOUT_PREFIX);
    out.push_str(name);
    out
}

fn lookup_layer_entry(
    backend: &dyn Backend,
    dir: &DirHandle,
    name: &str,
) -> Result<Option<DirEntry>, WalkError> {
    let dir = backend.walking_dir_at(dir)?;
    backend.lookup_at(Caller::default(), &dir, name)
}

fn list_layer_dir(backend: &dyn Backend, dir: &DirHandle) -> Result<Vec<DirEntry>, ReadDirError> {
    // Traversal retains O_PATH handles. A server may require a private, read-opened fid for
    // readdir; never open the retained handle itself or bypass the server's checks.
    let dir = backend.walking_dir_at(dir).map_err(|_| ReadDirError::Io)?;
    let dir = backend
        .open_dir(dir, OFlags::RDONLY)
        .map_err(|_| ReadDirError::Io)?;
    backend.list_dir_at(Caller::default(), dir)
}

fn unlink_to_open_error(error: UnlinkError) -> OpenError {
    match error {
        UnlinkError::PathError(error) => OpenError::PathError(error),
        UnlinkError::ReadOnlyFileSystem => OpenError::ReadOnlyFileSystem,
        UnlinkError::NoWritePerms => OpenError::NoWritePerms,
        _ => OpenError::Io,
    }
}

fn file_status_to_open_error(error: FileStatusError) -> OpenError {
    match error {
        FileStatusError::PathError(error) => OpenError::PathError(error),
        _ => OpenError::Io,
    }
}

impl<Platform: RawSyncPrimitivesProvider> BackendHandles for Overlay<Platform> {
    type ResolvedDir<'a> = OverlayWalkingDir<'a, Platform>;
    type ResolvedFile<'a> = OverlayResolvedFile<'a, Platform>;
    type FileHandle = OverlayFile;
    type DirHandle = OverlayDir<Platform>;
}

impl<Platform: RawSyncPrimitivesProvider> Backend for Overlay<Platform> {
    fn root(&self, _caller: Caller<'_>) -> Result<ScopedDir<'_>, WalkError> {
        let locked = self.namespace.lock();
        let resolved = self.resolve_root().map_err(open_to_walk_error)?;
        self.scoped_dir(Ok(Vec::new()), resolved, locked)
            .map_err(open_to_walk_error)
    }

    fn resolve<'a>(
        &'a self,
        _caller: Caller<'_>,
        from: ScopedDir<'a>,
        components: &[&str],
        authorize_dir_lookup: &dyn Fn(&PermissionInfo) -> Result<(), WalkError>,
    ) -> Result<Resolution<'a>, ResolutionError> {
        let mut current = from;
        for (index, name) in components.iter().enumerate() {
            let fail = |error| ResolutionError {
                component: Some(index),
                error,
            };
            let PermissionCheck::ByResolver(permissions) = &current.permissions else {
                unreachable!()
            };
            authorize_dir_lookup(permissions).map_err(fail)?;
            if !valid(name) {
                return Err(fail(PathError::InvalidPathname.into()));
            }
            let OverlayWalkingDir {
                path,
                resolved,
                locked,
            } = current.into_typed::<Self>();
            let mut path = linked_path_or_enoent(path).map_err(|error| fail(error.into()))?;
            let Some(entry) = self
                .entry(&resolved, name)
                .map_err(open_to_walk_error)
                .map_err(fail)?
            else {
                if index + 1 == components.len() {
                    let parent = self
                        .scoped_dir(Ok(path), resolved, locked)
                        .map_err(open_to_walk_error)
                        .map_err(fail)?;
                    return Ok(Resolution::MissingFinal { parent });
                }
                return Err(fail(PathError::NoSuchFileOrDirectory.into()));
            };
            if entry.entry.file_type == FileType::Directory {
                let child = self
                    .resolve_child_dir(&resolved, name, &entry)
                    .map_err(open_to_walk_error)
                    .map_err(fail)?;
                path.push(String::from(*name));
                current = self
                    .scoped_dir(Ok(path), child, locked)
                    .map_err(open_to_walk_error)
                    .map_err(fail)?;
                continue;
            }
            if index + 1 != components.len() {
                return Err(ResolutionError {
                    component: Some(index + 1),
                    error: PathError::ComponentNotADirectory.into(),
                });
            }
            let (layer, backend, parent) = self.entry_layer(&resolved, &entry).map_err(fail)?;
            let Resolution::Found(ResolvedTarget::File(file)) = backend
                .resolve(Caller::default(), parent, &[name], &|_| Ok(()))
                .map_err(|mut error| {
                    error.component = error.component.map(|component| component + index);
                    error
                })?
            else {
                return Err(fail(WalkError::Io));
            };
            let file_type = file.file_type();
            let target = ResolvedTarget::File(file);
            let status = backend
                .resolved_status(Caller::default(), &target)
                .map_err(file_status_to_open_error)
                .map_err(open_to_walk_error)
                .map_err(fail)?;
            let permissions = PermissionCheck::ByResolver(PermissionInfo {
                mode: status.mode,
                owner: status.owner,
                on_read_only_fs: false,
            });
            let file = ResolvedFile::from_typed::<Self>(
                OverlayResolvedFile {
                    parent: path,
                    name: String::from(*name),
                    layer,
                    target,
                    locked,
                },
                permissions,
                file_type,
            );
            return Ok(Resolution::Found(ResolvedTarget::File(file)));
        }
        Ok(Resolution::Found(ResolvedTarget::Dir(current)))
    }

    fn read_link_at(
        &self,
        _caller: Caller<'_>,
        dir: &ScopedDir<'_>,
        name: &str,
    ) -> Result<String, WalkError> {
        let OverlayWalkingDir { resolved, .. } = dir.get_typed::<Self>();
        let entry = self
            .entry(resolved, name)
            .map_err(open_to_walk_error)?
            .ok_or(PathError::NoSuchFileOrDirectory)?;
        let (_, backend, parent) = self.entry_layer(resolved, &entry)?;
        backend.read_link_at(Caller::default(), &parent, name)
    }

    fn follow_link_at(
        &self,
        caller: Caller<'_>,
        dir: &ScopedDir<'_>,
        name: &str,
    ) -> Result<LinkTarget, WalkError> {
        // XXX: Layers are accessed with the default caller, so a magic-link backend (e.g., procfs) as
        // a layer is unsupported; this yields only path text.
        self.read_link_at(caller, dir, name).map(LinkTarget::Path)
    }

    fn open_dir(&self, dir: ScopedDir<'_>, flags: OFlags) -> Result<DirHandle, OpenError> {
        let OverlayWalkingDir {
            path,
            resolved,
            mut locked,
        } = dir.into_typed::<Self>();
        let (layer, backend, handle) = self.owning_dir(&resolved).ok_or(OpenError::Io)?;
        let handle = backend.open_dir(
            backend.walking_dir_at(handle).map_err(OpenError::from)?,
            flags,
        )?;
        let directory = match path {
            Ok(path) => locked.directory(path, resolved),
            Err(directory) => directory,
        };
        Ok(DirHandle::from_typed::<Self>(OverlayDir {
            directory,
            opened: Arc::new(Mutex::new(OpenDirectory {
                layer,
                handle,
                flags,
            })),
        }))
    }

    fn walking_dir_at<'a>(&'a self, dir: &DirHandle) -> Result<ScopedDir<'a>, WalkError> {
        Ok(self.held_walking_dir(dir, false)?.0)
    }

    fn walking_dir_with_path<'a>(
        &'a self,
        dir: &DirHandle,
    ) -> Result<(ScopedDir<'a>, DirPathResult), WalkError> {
        self.held_walking_dir(dir, true)
    }

    fn dir_path(
        &self,
        _caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<Vec<String>>, WalkError> {
        let _namespace = self.namespace.lock();
        Ok(Some(dir.get_typed::<Self>().linked_path()?))
    }

    fn file_path(
        &self,
        caller: Caller<'_>,
        file: &FileHandle,
    ) -> Result<Option<Vec<String>>, WalkError> {
        self.with_file(file.get_typed::<Self>(), |_, backend, handle| {
            backend.file_path(caller, handle)
        })
    }

    fn parent_dir(
        &self,
        _caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<DirHandle>, WalkError> {
        let locked = self.namespace.lock();
        let path = dir.get_typed::<Self>().directory.lock().path.clone();
        let mut path = match path {
            Ok(path) => path,
            Err(parent) => {
                let parent = self.walk_directory(parent, locked, false)?.0;
                return self
                    .open_dir(parent, OFlags::PATH)
                    .map(Some)
                    .map_err(open_to_walk_error);
            }
        };
        if path.pop().is_none() {
            return Ok(None);
        }
        let resolved = self.resolve_dir(&path).map_err(open_to_walk_error)?;
        let parent = self
            .scoped_dir(Ok(path), resolved, locked)
            .map_err(open_to_walk_error)?;
        self.open_dir(parent, OFlags::PATH)
            .map(Some)
            .map_err(open_to_walk_error)
    }

    fn lookup_at(
        &self,
        _caller: Caller<'_>,
        dir: &ScopedDir<'_>,
        name: &str,
    ) -> Result<Option<DirEntry>, WalkError> {
        let dir = dir.get_typed::<Self>();
        Ok(self
            .entry(&dir.resolved, name)
            .map_err(open_to_walk_error)?
            .map(|entry| entry.entry))
    }

    fn check_search_permission(&self, _dir: &ScopedDir<'_>) -> Result<(), WalkError> {
        // Merged directories report their permissions to the resolver.
        Ok(())
    }

    fn open_file(&self, file: ResolvedFile<'_>, flags: OFlags) -> Result<FileHandle, OpenError> {
        if flags.contains(OFlags::DIRECTORY) {
            return Err(PathError::ComponentNotADirectory.into());
        }
        let OverlayResolvedFile {
            parent,
            name,
            layer,
            target,
            locked,
        } = file.into_typed::<Self>();
        let layer = if let Some(layer) = layer {
            let status = self.lowers[layer]
                .resolved_status(Caller::default(), &target)
                .map_err(file_status_to_open_error)?;
            let ResolvedTarget::File(file) = target else {
                unreachable!()
            };
            // A FIFO write changes only the live pipe, not the lower layer.
            let writing = status.file_type != FileType::Fifo
                && !flags.contains(OFlags::PATH)
                && flags.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::APPEND | OFlags::TRUNC);
            let lower_flags = if writing {
                OFlags::RDONLY
            } else {
                flags - OFlags::CREAT
            };
            let file = self.lowers[layer].open_file(file, lower_flags)?;
            if writing {
                if status.file_type != FileType::RegularFile {
                    return Err(OpenError::ReadOnlyFileSystem);
                }
                let upper_dir = self.ensure_upper_dir(&locked, &parent)?;
                let upper = self.copy_up_file(
                    &locked,
                    &upper_dir,
                    &name,
                    (layer, &file),
                    &status,
                    flags.contains(OFlags::TRUNC),
                )?;
                OverlayFileLayer::Upper(upper)
            } else {
                let node = self.map_node(&mut self.state.lock().ids, Some(layer), status.node_info);
                OverlayFileLayer::Lower {
                    layer,
                    handle: file,
                    file_type: status.file_type,
                    node,
                }
            }
        } else {
            let ResolvedTarget::File(file) = target else {
                unreachable!()
            };
            OverlayFileLayer::Upper(self.upper.open_file(file, flags)?)
        };
        Ok(FileHandle::from_typed::<Self>(OverlayFile { layer }))
    }

    fn reopen_file(&self, file: FileHandle, flags: OFlags) -> Result<FileHandle, OpenError> {
        let _namespace = self.namespace.lock();
        let file = file.into_typed::<Self>();
        let layer = self.with_file(&file, |layer, backend, handle| {
            if let Some(layer) = layer {
                if flags.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::TRUNC)
                    && backend.fifo(handle).is_none()
                {
                    // XXX: Copying up a held lower file for writing needs its current overlay
                    // entry (if it still has one), not its open-time name.
                    return Err(OpenError::NotSupported);
                }
                let OverlayFileLayer::Lower {
                    node, file_type, ..
                } = file.layer
                else {
                    unreachable!()
                };
                Ok(OverlayFileLayer::Lower {
                    layer,
                    handle: backend.reopen_file(handle.clone(), flags - OFlags::APPEND)?,
                    file_type,
                    node,
                })
            } else {
                Ok(OverlayFileLayer::Upper(
                    backend.reopen_file(handle.clone(), flags)?,
                ))
            }
        })?;
        Ok(FileHandle::from_typed::<Self>(OverlayFile { layer }))
    }

    fn list_dir_at(
        &self,
        _caller: Caller<'_>,
        handle: DirHandle,
    ) -> Result<Vec<DirEntry>, ReadDirError> {
        let locked = self.namespace.lock();
        let resolved = {
            let mut directory = handle.get_typed::<Self>().directory.lock();
            if directory.path.is_err() {
                return Err(ReadDirError::Removed);
            }
            self.refresh_directory(&locked, &mut directory)
                .map_err(|error| {
                    litebox_util_log::debug!("overlay directory refresh failed: {error}");
                    ReadDirError::Io
                })?;
            directory.layers.clone()
        };
        self.entries(&resolved).map_err(|_| ReadDirError::Io)
    }

    fn read(
        &self,
        h: &FileHandle,
        buf: &mut dyn ReadBuffer,
        offset: usize,
    ) -> Result<usize, ReadError> {
        self.with_file(h.get_typed::<Self>(), |_, backend, handle| {
            backend.read(handle, buf, offset)
        })
    }

    fn get_static_backing_data(&self, h: &FileHandle) -> Option<&'static [u8]> {
        self.with_file(h.get_typed::<Self>(), |_, backend, handle| {
            backend.get_static_backing_data(handle)
        })
    }

    fn map_shared(&self, h: &FileHandle) -> Result<Arc<SharedFile>, MapSharedError> {
        self.with_file(h.get_typed::<Self>(), |_, backend, handle| {
            backend.map_shared(handle)
        })
    }

    fn write(
        &self,
        h: &FileHandle,
        buf: &dyn WriteBuffer,
        offset: usize,
    ) -> Result<usize, WriteError> {
        let file = h.get_typed::<Self>();
        if let Some(upper) = self.migrated(file) {
            return self.upper.write(&upper, buf, offset);
        }
        match &file.layer {
            OverlayFileLayer::Upper(handle) => self.upper.write(handle, buf, offset),
            // Opening a lower-layer regular file for writing copies it up first.
            OverlayFileLayer::Lower { .. } => Err(WriteError::NotForWriting),
        }
    }

    fn truncate(
        &self,
        h: &FileHandle,
        length: usize,
        size_limit: Option<u64>,
    ) -> Result<(), TruncateError> {
        let file = h.get_typed::<Self>();
        if let Some(upper) = self.migrated(file) {
            return self.upper.truncate(&upper, length, size_limit);
        }
        match &file.layer {
            OverlayFileLayer::Upper(handle) => self.upper.truncate(handle, length, size_limit),
            OverlayFileLayer::Lower { .. } => Err(TruncateError::NotForWriting),
        }
    }

    fn sync(&self, h: HandleRef<'_>, data_only: bool) -> Result<(), SyncError> {
        match h {
            HandleRef::File(handle) => {
                let file = handle.get_typed::<Self>();
                self.with_file(file, |layer, backend, handle| {
                    if layer.is_some()
                        && matches!(
                            file.layer,
                            OverlayFileLayer::Lower {
                                file_type: FileType::RegularFile,
                                ..
                            }
                        )
                    {
                        Ok(())
                    } else {
                        backend.sync(HandleRef::File(handle), data_only)
                    }
                })
            }
            HandleRef::Dir(handle) => {
                let dir = handle.get_typed::<Self>();
                // Once acquired, the upper handle is never replaced, so it can be used without the
                // namespace lock.
                let ready = {
                    let opened = dir.opened.lock();
                    opened.layer.is_none().then(|| opened.handle.clone())
                };
                let upper = if let Some(upper) = ready {
                    upper
                } else {
                    let locked = self.namespace.lock();
                    let mut directory = dir.directory.lock();
                    let mut opened = dir.opened.lock();
                    if opened.layer.is_some()
                        && let Some(upper) = &directory.removed_upper
                    {
                        opened.handle = upper.clone();
                        opened.layer = None;
                    }
                    if opened.layer.is_some() {
                        self.refresh_directory(&locked, &mut directory)
                            .map_err(open_to_sync_error)?;
                        let Some(upper) = directory.layers.upper.as_ref() else {
                            return Ok(());
                        };
                        let handle = self
                            .upper
                            .walking_dir_at(upper)
                            .map_err(OpenError::from)
                            .and_then(|dir| self.upper.open_dir(dir, opened.flags))
                            .map_err(open_to_sync_error)?;
                        opened.handle = handle;
                        opened.layer = None;
                    }
                    opened.handle.clone()
                };
                self.upper.sync(HandleRef::Dir(&upper), data_only)
            }
        }
    }

    fn seek_behavior(&self, h: &FileHandle) -> SeekBehavior {
        self.with_file(h.get_typed::<Self>(), |_, backend, handle| {
            backend.seek_behavior(handle)
        })
    }

    fn reposition(&self, h: &FileHandle, offset: usize) {
        self.with_file(h.get_typed::<Self>(), |_, backend, handle| {
            backend.reposition(handle, offset);
        });
    }

    fn terminal(&self, h: &FileHandle) -> Option<super::backend::FileTerminal> {
        self.with_file(h.get_typed::<Self>(), |_, backend, handle| {
            backend.terminal(handle)
        })
    }

    fn readiness_source(&self, h: &FileHandle) -> Option<Arc<dyn ReadinessSource>> {
        self.with_file(h.get_typed::<Self>(), |_, backend, handle| {
            backend.readiness_source(handle)
        })
    }

    fn fifo(&self, h: &FileHandle) -> Option<Arc<crate::pipe::Fifo>> {
        self.with_file(h.get_typed::<Self>(), |_, backend, handle| {
            backend.fifo(handle)
        })
    }

    fn status(&self, _caller: Caller<'_>, h: HandleRef<'_>) -> Result<FileStatus, FileStatusError> {
        match h {
            HandleRef::File(handle) => {
                self.with_file(handle.get_typed::<Self>(), |layer, backend, handle| {
                    let status = backend.status(Caller::default(), HandleRef::File(handle))?;
                    Ok(self.map_status(status, layer))
                })
            }
            HandleRef::Dir(handle) => self
                .with_directory(handle, |layers, detached| {
                    self.directory_status(layers, detached, |backend, handle| {
                        backend.status(Caller::default(), HandleRef::Dir(handle))
                    })
                })
                .map_err(walk_error_or(FileStatusError::Io))?,
        }
    }

    fn resolved_status(
        &self,
        _caller: Caller<'_>,
        target: &ResolvedTarget<'_>,
    ) -> Result<FileStatus, FileStatusError> {
        match target {
            ResolvedTarget::Dir(dir) => {
                let dir = dir.get_typed::<Self>();
                self.directory_status(&dir.resolved, dir.path.is_err(), |backend, handle| {
                    let target = backend
                        .walking_dir_at(handle)
                        .map_err(walk_error_or(FileStatusError::Io))?;
                    backend.resolved_status(Caller::default(), &ResolvedTarget::Dir(target))
                })
            }
            ResolvedTarget::File(file) => {
                let file = file.get_typed::<Self>();
                let backend = self.layer_backend(file.layer);
                Ok(self.map_status(
                    backend.resolved_status(Caller::default(), &file.target)?,
                    file.layer,
                ))
            }
        }
    }

    fn create_file_at(
        &self,
        dir: ScopedDir<'_>,
        name: &str,
        metadata: CreationMetadata,
    ) -> Result<FileHandle, OpenError> {
        let file = self.create_non_dir(dir, name, core::convert::identity, |dir| {
            self.upper.create_file_at(dir, name, metadata)
        })?;
        Ok(FileHandle::from_typed::<Self>(OverlayFile {
            layer: OverlayFileLayer::Upper(file),
        }))
    }

    fn symlink_at(
        &self,
        dir: ScopedDir<'_>,
        name: &str,
        target: &str,
        metadata: CreationMetadata,
    ) -> Result<(), SymlinkError> {
        fn open_to_symlink_error(error: OpenError) -> SymlinkError {
            match error {
                OpenError::PathError(error) => SymlinkError::PathError(error),
                OpenError::AlreadyExists => SymlinkError::AlreadyExists,
                OpenError::ReadOnlyFileSystem => SymlinkError::ReadOnlyFileSystem,
                OpenError::NoWritePerms => SymlinkError::NoWritePerms,
                _ => SymlinkError::Io,
            }
        }
        self.create_non_dir(dir, name, open_to_symlink_error, |dir| {
            self.upper.symlink_at(dir, name, target, metadata)
        })
    }

    fn mkfifo_at(
        &self,
        dir: ScopedDir<'_>,
        name: &str,
        metadata: CreationMetadata,
    ) -> Result<(), MkdirError> {
        self.create_non_dir(dir, name, open_to_mkdir_error, |dir| {
            self.upper.mkfifo_at(dir, name, metadata)
        })
    }

    fn mkdir_at(
        &self,
        dir: ScopedDir<'_>,
        name: &str,
        metadata: CreationMetadata,
    ) -> Result<DirHandle, MkdirError> {
        if !valid(name) {
            return Err(PathError::InvalidPathname.into());
        }
        let OverlayWalkingDir {
            path,
            resolved,
            mut locked,
        } = dir.into_typed::<Self>();
        let mut path = linked_path_or_enoent(path)?;
        if self
            .entry(&resolved, name)
            .map_err(open_to_mkdir_error)?
            .is_some()
        {
            return Err(MkdirError::AlreadyExists);
        }
        let upper = self
            .ensure_upper_dir(&locked, &path)
            .map_err(open_to_mkdir_error)?;
        let whiteout = whiteout(name);
        let recreated = self
            .marker_present(&upper, &whiteout)
            .map_err(|_| MkdirError::Io)?;
        let child = self.upper.mkdir_at(
            self.upper
                .walking_dir_at(&upper)
                .map_err(walk_error_or(MkdirError::Io))?,
            name,
            metadata,
        )?;

        // A directory recreated over a whiteout must not re-merge with its lower.
        let prepared = if recreated {
            self.create_marker(&locked, &child, OPAQUE_MARKER)
                .and_then(|()| {
                    self.remove_marker(&locked, &upper, &whiteout)
                        .map_err(unlink_to_open_error)
                })
                .map_err(open_to_mkdir_error)
        } else {
            Ok(())
        };
        if let Err(error) = prepared {
            let _rollback_marker = self.clear_markers(&locked, &child);
            let _rollback_dir = self
                .upper
                .walking_dir_at(&upper)
                .map_err(walk_error_or(RmdirError::Io))
                .and_then(|dir| self.upper.rmdir_at(UserInfo::ROOT.user, dir, name));
            return Err(error);
        }
        path.push(String::from(name));
        let directory = locked.directory(
            path,
            ResolvedDir {
                upper: Some(child.clone()),
                lowers: vec![None; self.lowers.len()],
            },
        );
        Ok(DirHandle::from_typed::<Self>(OverlayDir {
            directory,
            opened: Arc::new(Mutex::new(OpenDirectory {
                layer: None,
                handle: child,
                flags: OFlags::PATH,
            })),
        }))
    }

    fn unlink_at(
        &self,
        caller_uid: u32,
        dir: ScopedDir<'_>,
        name: &str,
    ) -> Result<(), UnlinkError> {
        fn open_to_unlink_error(error: OpenError) -> UnlinkError {
            match error {
                OpenError::PathError(error) => UnlinkError::PathError(error),
                OpenError::ReadOnlyFileSystem => UnlinkError::ReadOnlyFileSystem,
                OpenError::NoWritePerms => UnlinkError::NoWritePerms,
                _ => UnlinkError::Io,
            }
        }
        let Removal {
            path,
            resolved,
            entry,
            locked,
        } = self.prepare_removal(
            caller_uid,
            dir,
            name,
            open_to_unlink_error,
            UnlinkError::NotTheOwner,
        )?;
        if entry.entry.file_type == FileType::Directory {
            return Err(UnlinkError::IsADirectory);
        }
        let hidden = self
            .lower_link_to_hide(&resolved, &entry)
            .map_err(open_to_unlink_error)?;
        // The whiteout goes in before the upper entry comes out, so a failure part-way through can
        // never reveal the lower entry.
        let upper = match entry.lower {
            Some(_) => {
                let upper = self
                    .ensure_upper_dir(&locked, &path)
                    .map_err(open_to_unlink_error)?;
                self.create_marker(&locked, &upper, &whiteout(name))
                    .map_err(open_to_unlink_error)?;
                upper
            }
            None => resolved.upper.ok_or(UnlinkError::Io)?,
        };
        if entry.upper {
            self.upper.unlink_at(
                caller_uid,
                self.upper
                    .walking_dir_at(&upper)
                    .map_err(walk_error_or(UnlinkError::Io))?,
                name,
            )?;
        } else {
            self.hide_lower_link(hidden);
        }
        Ok(())
    }

    fn rmdir_at(&self, caller_uid: u32, dir: ScopedDir<'_>, name: &str) -> Result<(), RmdirError> {
        fn open_to_rmdir_error(error: OpenError) -> RmdirError {
            match error {
                OpenError::PathError(error) => RmdirError::PathError(error),
                OpenError::ReadOnlyFileSystem => RmdirError::ReadOnlyFileSystem,
                OpenError::NoWritePerms => RmdirError::NoWritePerms,
                _ => RmdirError::Io,
            }
        }
        let Removal {
            path,
            resolved,
            entry,
            mut locked,
        } = self.prepare_removal(
            caller_uid,
            dir,
            name,
            open_to_rmdir_error,
            RmdirError::NotTheOwner,
        )?;
        if entry.entry.file_type != FileType::Directory {
            return Err(RmdirError::NotADirectory);
        }
        let child = self
            .resolve_child_dir(&resolved, name, &entry)
            .map_err(open_to_rmdir_error)?;
        if !self
            .entries(&child)
            .map_err(open_to_rmdir_error)?
            .is_empty()
        {
            return Err(RmdirError::NotEmpty);
        }

        let parent = locked.directory(path.clone(), resolved.clone());
        let child_path = [path.as_slice(), &[String::from(name)]].concat();
        let held = locked.directories.get(&child_path).and_then(Weak::upgrade);
        // As in `unlink_at`, hide the lower directory before removing the upper one.
        let upper = match entry.lower {
            Some(_) => {
                let upper = self
                    .ensure_upper_dir(&locked, &path)
                    .map_err(open_to_rmdir_error)?;
                self.create_marker(&locked, &upper, &whiteout(name))
                    .map_err(open_to_rmdir_error)?;
                // The whiteout now hides the lowers from path lookups, so a held directory must
                // re-resolve its layers if the removal below fails.
                if let Some(directory) = &held {
                    directory.lock().needs_refresh = true;
                }
                upper
            }
            None => resolved.upper.ok_or(RmdirError::Io)?,
        };
        if let Some(child) = &child.upper {
            // Path-tracking backends (e.g., 9P servers such as diod) cannot reach a removed
            // directory through a walked handle, but can through an opened one.
            let removed_upper = held.as_ref().and_then(|_| {
                self.upper
                    .walking_dir_at(child)
                    .map_err(OpenError::from)
                    .and_then(|dir| self.upper.open_dir(dir, OFlags::RDONLY))
                    .inspect_err(|error| {
                        litebox_util_log::debug!("overlay rmdir could not open {name}: {error}");
                    })
                    .ok()
            });
            let cleared = self
                .clear_markers(&locked, child)
                .map_err(unlink_to_open_error)
                .map_err(open_to_rmdir_error)?;
            if let Err(error) = self.upper.rmdir_at(
                caller_uid,
                self.upper
                    .walking_dir_at(&upper)
                    .map_err(walk_error_or(RmdirError::Io))?,
                name,
            ) {
                for marker in cleared {
                    let _rollback_marker = self.create_marker(&locked, child, &marker);
                }
                return Err(error);
            }
            if let Some(directory) = &held {
                directory.lock().removed_upper = removed_upper;
            }
        }
        locked.relocate_or_detach_held_dirs(&child_path, None, &parent);
        Ok(())
    }

    fn rename_at(
        &self,
        caller_uid: u32,
        old_dir: DirHandle,
        old_name: &str,
        new_dir: DirHandle,
        new_name: &str,
    ) -> Result<(), RenameError> {
        fn open_to_rename_error(error: OpenError) -> RenameError {
            match error {
                OpenError::PathError(error) => RenameError::PathError(error),
                OpenError::ReadOnlyFileSystem => RenameError::ReadOnlyFileSystem,
                OpenError::NoWritePerms | OpenError::AccessNotAllowed => RenameError::NoWritePerms,
                _ => RenameError::Io,
            }
        }
        if [old_name, new_name].iter().any(|name| {
            !valid(name)
                || name.is_empty()
                || matches!(*name, "." | "..")
                || name.contains(['/', '\0'])
        }) {
            return Err(PathError::InvalidPathname.into());
        }
        let mut locked = self.namespace.lock();
        let (old_path, old_dir) = {
            let mut directory = old_dir.get_typed::<Self>().directory.lock();
            self.refresh_directory(&locked, &mut directory)
                .map_err(open_to_rename_error)?;
            (
                linked_path_or_enoent(directory.path.clone())?,
                directory.layers.clone(),
            )
        };
        let new_parent = new_dir.get_typed::<Self>();
        let new_path = new_parent.linked_path()?;
        let source = self
            .entry(&old_dir, old_name)
            .map_err(open_to_rename_error)?
            .ok_or(PathError::NoSuchFileOrDirectory)?;
        let directory = source.entry.file_type == FileType::Directory;
        if old_path == new_path && old_name == new_name {
            return Ok(());
        }
        let mut source_path = old_path.clone();
        source_path.push(String::from(old_name));
        if directory && new_path.starts_with(&source_path) {
            return Err(RenameError::InvalidArgument);
        }
        let mut destination_path = new_path.clone();
        destination_path.push(String::from(new_name));
        if old_path.starts_with(&destination_path) {
            return Err(RenameError::NotEmpty);
        }
        if !self
            .may_rename_entry(caller_uid, &old_dir, &source)
            .map_err(open_to_rename_error)?
        {
            return Err(RenameError::NotTheOwner);
        }
        let new_dir = {
            let mut directory = new_parent.directory.lock();
            self.refresh_directory(&locked, &mut directory)
                .map_err(open_to_rename_error)?;
            directory.layers.clone()
        };
        let destination = self
            .entry(&new_dir, new_name)
            .map_err(open_to_rename_error)?;
        if let Some(destination) = &destination {
            if !self
                .may_rename_entry(caller_uid, &new_dir, destination)
                .map_err(open_to_rename_error)?
            {
                return Err(RenameError::NotTheOwner);
            }
            match (
                directory,
                destination.entry.file_type == FileType::Directory,
            ) {
                (true, false) => return Err(RenameError::NotADirectory),
                (false, true) => return Err(RenameError::IsADirectory),
                (true, true) => {
                    let child = self
                        .resolve_child_dir(&new_dir, new_name, destination)
                        .map_err(open_to_rename_error)?;
                    if !self
                        .entries(&child)
                        .map_err(open_to_rename_error)?
                        .is_empty()
                    {
                        return Err(RenameError::NotEmpty);
                    }
                    // XXX(jayb): a logically empty destination can still hold hidden markers;
                    // handle this by clearing them (with rollback) as Linux overlayfs does.
                    if let Some(upper) = &child.upper
                        && self
                            .upper
                            .list_dir_at(Caller::default(), upper.clone())
                            .map_err(|_| RenameError::Io)?
                            .iter()
                            .any(|entry| !valid(&entry.name))
                    {
                        unimplemented!("rename over a directory with hidden overlay markers");
                    }
                }
                (false, false) => {}
            }
        }
        // Never emulate rename with copy/delete: lower-backed sources and directories with lower
        // contributions at either endpoint cannot be moved atomically.
        if !source.upper
            || (directory
                && (source.lower.is_some()
                    || destination
                        .as_ref()
                        .is_some_and(|entry| entry.lower.is_some())))
        {
            unimplemented!("rename of lower-backed overlay entries");
        }
        let hidden = match &destination {
            Some(entry) => self
                .lower_link_to_hide(&new_dir, entry)
                .map_err(open_to_rename_error)?,
            None => None,
        };
        let old_upper = old_dir.upper.ok_or(RenameError::Io)?;
        let new_upper = self
            .ensure_upper_dir(&locked, &new_path)
            .map_err(open_to_rename_error)?;
        if source.lower.is_some() {
            // XXX(jayb): hide the old lower entry before moving its upper replacement; not atomic,
            // so fix as part of broader atomicity fixups. Failure leaves the source visible
            // because an upper entry takes precedence over whiteouts. Keep any destination
            // whiteout so moving away cannot reveal its lower.
            self.create_marker(&locked, &old_upper, &whiteout(old_name))
                .map_err(open_to_rename_error)?;
        }
        self.upper
            .rename_at(caller_uid, old_upper, old_name, new_upper, new_name)?;
        if directory {
            locked.relocate_or_detach_held_dirs(
                &source_path,
                Some(&destination_path),
                &new_parent.directory,
            );
        } else {
            self.hide_lower_link(hidden);
        }
        Ok(())
    }

    fn set_times(
        &self,
        target: ResolvedTarget<'_>,
        times: &super::SetFileTimes,
    ) -> Result<(), super::errors::SetTimesError> {
        use super::{FileTimeUpdate, errors::SetTimesError};
        if matches!(
            (times.access, times.modify),
            (FileTimeUpdate::Omit, FileTimeUpdate::Omit)
        ) {
            return Ok(());
        }
        self.with_upper(target, |target| self.upper.set_times(target, times))
            .map_err(|error| match error {
                OpenError::PathError(error) => SetTimesError::PathError(error),
                OpenError::ReadOnlyFileSystem => SetTimesError::ReadOnlyFileSystem,
                _ => SetTimesError::Io,
            })?
    }

    /// Changes an upper file in place. A file still in a lower layer must be copied up first,
    /// which needs its name, as does a directory.
    fn try_chmod_handle(
        &self,
        h: HandleRef<'_>,
        mode: Mode,
        checked_user: Option<u32>,
    ) -> Result<bool, ChmodError> {
        let HandleRef::File(handle) = h else {
            return Ok(false);
        };
        self.with_file(handle.get_typed::<Self>(), |layer, backend, handle| {
            if layer.is_some() {
                return Ok(false);
            }
            backend.try_chmod_handle(HandleRef::File(handle), mode, checked_user)
        })
    }

    fn chmod(
        &self,
        h: ResolvedTarget<'_>,
        mode: Mode,
        checked_user: Option<u32>,
    ) -> Result<(), ChmodError> {
        if let ResolvedTarget::File(file) = &h
            && file.file_type() == FileType::SymbolicLink
        {
            return Err(ChmodError::IsSymlink);
        }
        self.with_upper(h, |target| self.upper.chmod(target, mode, checked_user))
            .map_err(|error| match error {
                OpenError::PathError(error) => ChmodError::PathError(error),
                OpenError::ReadOnlyFileSystem => ChmodError::ReadOnlyFileSystem,
                _ => ChmodError::Io,
            })?
    }

    /// Changes an upper object in place.
    /// An object still in a lower layer must be copied up first, which needs its name.
    fn try_chown_handle(
        &self,
        h: HandleRef<'_>,
        user: Option<u32>,
        group: Option<u32>,
        checked_owner: Option<UserInfo>,
    ) -> Result<bool, ChownError> {
        let in_upper = |layer: Option<usize>, backend: &dyn Backend, handle: HandleRef<'_>| {
            if layer.is_some() {
                return Ok(false);
            }
            backend.try_chown_handle(handle, user, group, checked_owner)
        };
        match h {
            HandleRef::File(handle) => self
                .with_file(handle.get_typed::<Self>(), |layer, backend, handle| {
                    in_upper(layer, backend, HandleRef::File(handle))
                }),
            HandleRef::Dir(handle) => self
                .with_directory(handle, |layers, _| {
                    let (layer, backend, handle) = self.owning_dir(layers).ok_or(ChownError::Io)?;
                    in_upper(layer, backend, HandleRef::Dir(handle))
                })
                .map_err(walk_error_or(ChownError::Io))?,
        }
    }

    fn chown(
        &self,
        h: ResolvedTarget<'_>,
        user: Option<u32>,
        group: Option<u32>,
        checked_owner: Option<UserInfo>,
    ) -> Result<(), ChownError> {
        self.with_upper(h, |target| {
            self.upper.chown(target, user, group, checked_owner)
        })
        .map_err(|error| match error {
            OpenError::PathError(error) => ChownError::PathError(error),
            OpenError::ReadOnlyFileSystem => ChownError::ReadOnlyFileSystem,
            OpenError::NotSupported => ChownError::NotSupported,
            _ => ChownError::Io,
        })?
    }
}
