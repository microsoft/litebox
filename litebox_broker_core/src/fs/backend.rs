// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! [`Backend`] for filesystems supported by [`super::resolver`]

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::any::{Any, TypeId};
use core::marker::PhantomData;

use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

use super::errors::{
    ChmodError, ChownError, FileStatusError, MapSharedError, MkdirError, OpenError, ReadDirError,
    ReadError, RenameError, ResolutionError, RmdirError, SetTimesError, SymlinkError, SyncError,
    TruncateError, UnlinkError, WalkError, WriteError,
};
use super::shared_storage::SharedFile;
use super::{DirEntry, FileStatus, FileType, Mode, OFlags, SetFileTimes, UserInfo};
use crate::readiness::ReadinessSource;
use crate::terminal::TerminalEndpoint;

// This duplicates the cloneable type-erasure support from `litebox::utilities::anymap` because
// broker core cannot depend on LiteBox. Keep it local unless broader reuse justifies a common home.
trait AnyCloneSendSync: Any + Send + Sync {
    fn clone_to_any(&self) -> Box<dyn AnyCloneSendSync>;
}

impl<T: Any + Clone + Send + Sync> AnyCloneSendSync for T {
    fn clone_to_any(&self) -> Box<dyn AnyCloneSendSync> {
        Box::new(self.clone())
    }
}

impl Clone for Box<dyn AnyCloneSendSync> {
    fn clone(&self) -> Self {
        (**self).clone_to_any()
    }
}

/// The terminal that an open file refers to.
#[derive(Clone)]
pub enum FileTerminal {
    /// A terminal that the file refers to whoever opens it.
    Fixed(Arc<dyn TerminalEndpoint>),
    /// The controlling terminal of the opener's session, which the resolver
    /// binds when the file is opened and through which the file's I/O then
    /// goes.
    OpenersControlling,
}

/// How a backend file handle participates in seek.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SeekBehavior {
    /// Seek should fail with `SeekError::NonSeekable`.
    NonSeekable,
    /// Seek should always succeed and report offset zero.
    ZeroPosition,
    /// Seek should be resolved against normal resolver-owned file position state.
    PositionBased,
    /// The file has a position but no fixed length for seeks relative to its end.
    PositionBasedNoEnd,
    /// Seek should fail, but reads and writes use resolver-owned file position state.
    PositionBasedNonSeekable,
}

/// The result of [`Backend::dir_path`].
pub type DirPathResult = Result<Option<Vec<String>>, WalkError>;

/// Names `dir` relative to its backend's root by walking up. `step` returns a directory's parent
/// and its name there, or `None` at the root.
pub(super) fn name_by_walking_up<D>(
    mut dir: D,
    mut step: impl FnMut(&D) -> Result<Option<(D, String)>, WalkError>,
) -> Result<Vec<String>, WalkError> {
    let mut path = Vec::new();
    while let Some((parent, name)) = step(&dir)? {
        path.push(name);
        dir = parent;
    }
    path.reverse();
    Ok(path)
}

/// Opaque identity of the process making a filesystem request. The default has no broker caller.
#[derive(Clone, Copy, Default)]
pub struct Caller<'a>(Option<&'a crate::BrokerProcess>);

impl<'a> Caller<'a> {
    pub(super) fn new(process: &'a crate::BrokerProcess) -> Self {
        Self(Some(process))
    }

    pub(super) const fn process(self) -> Option<&'a crate::BrokerProcess> {
        self.0
    }
}

pub fn check_truncate_limit(
    backend: &dyn Backend,
    h: &FileHandle,
    length: usize,
    size_limit: Option<u64>,
) -> Result<(), TruncateError> {
    // TODO: Use conditional resize for FUSE and 9P when the server can serialize external writers.
    if size_limit.is_some_and(|limit| length as u64 > limit) {
        let status = backend
            .status(Caller::default(), HandleRef::File(h))
            .map_err(|_| TruncateError::Io)?;
        if status.file_type == FileType::RegularFile && length as u64 > status.size {
            return Err(TruncateError::SizeLimitExceeded);
        }
    }
    Ok(())
}

/// A backend that can be used to support a (full or subset of) a LiteBox filesystem.
pub trait Backend: Send + Sync + Any {
    /// Resolve the root directory.
    fn root(&self, caller: Caller<'_>) -> Result<ResolvedDir<'_>, WalkError>;

    /// Resolve `components` without opening the target.
    ///
    /// Before looking up a child, backends reporting [`PermissionCheck::ByResolver`] must invoke
    /// `authorize_dir_lookup` on its parent directory. Callback failure stops resolution immediately,
    /// before inspecting the child. Self-enforcing backends omit the callback.
    ///
    /// The final component does not invoke `authorize_dir_lookup` upon itself, only its parent.
    /// An empty sequence resolves to the starting directory without checking its permissions.
    ///
    /// Backends never follow symlinks. A non-directory (including a symlink) before the final
    /// component fails with [`super::errors::PathError::ComponentNotADirectory`], with the error's
    /// component index naming the next child (`non_directory_index + 1`). Only a missing final name
    /// returns [`Resolution::MissingFinal`]; missing intermediate names are errors. An existing final
    /// name that must be neither opened nor created may fail with
    /// [`super::errors::PathError::NoSuchFileOrDirectory`] at its own index.
    fn resolve<'a>(
        &'a self,
        caller: Caller<'_>,
        from: ResolvedDir<'a>,
        components: &[&str],
        authorize_dir_lookup: &dyn Fn(&PermissionInfo) -> Result<(), WalkError>,
    ) -> Result<Resolution<'a>, ResolutionError>;

    /// Read the unexpanded target of the symlink `name` in `dir`.
    fn read_link_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<String, WalkError>;

    /// Follow the symlink `name` in `dir`. Unlike `read_link_at`, this can return an object
    /// directly rather than a pathname to walk.
    fn follow_link_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<LinkTarget, WalkError>;

    /// Open the already-resolved directory after resolver authorization, validating `flags`.
    fn open_dir(&self, dir: ResolvedDir<'_>, flags: OFlags) -> Result<DirHandle, OpenError>;

    /// Obtain a resolved directory from an existing owned directory handle, without opening it.
    ///
    /// Walk the directory the handle refers to, even if it has been renamed. If the backend
    /// can no longer walk that directory (for example, because a network handle is stale), fail
    /// with [`super::errors::PathError::NoSuchFileOrDirectory`]. Other failures report
    /// [`WalkError::Io`] or a more specific [`super::errors::PathError`] (such as missing search
    /// permission), which the resolver passes on.
    fn walking_dir_at<'a>(&'a self, dir: &DirHandle) -> Result<ResolvedDir<'a>, WalkError>;

    /// [`Self::walking_dir_at`] together with [`Self::dir_path`], both taken from one snapshot
    /// of the directory's location where the backend can provide that.
    fn walking_dir_with_path<'a>(
        &'a self,
        dir: &DirHandle,
    ) -> Result<(ResolvedDir<'a>, DirPathResult), WalkError> {
        let path = self.dir_path(Caller::default(), dir);
        Ok((self.walking_dir_at(dir)?, path))
    }

    /// Current physical name, as components relative to this backend's root (empty at root).
    ///
    /// A directory no longer linked into this namespace has no name and must return
    /// [`super::errors::PathError::NoSuchFileOrDirectory`]. So must a directory the backend can no
    /// longer walk (see [`Self::walking_dir_at`]), such as a moved directory on a backend that
    /// reaches directories by path. Returns `Ok(None)` if the backend cannot determine the current
    /// name of a live directory.
    fn dir_path(
        &self,
        caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<Vec<String>>, WalkError>;

    /// Name a file relative to this backend's root when its name depends on the caller.
    /// Otherwise use the recorded name under the current directory anchor.
    fn file_path(
        &self,
        _caller: Caller<'_>,
        _file: &FileHandle,
    ) -> Result<Option<Vec<String>>, WalkError> {
        Ok(None)
    }

    /// Walk up from an owned directory, returning `None` at this backend's root.
    /// Implementations must not follow `..` beyond their exported subtree.
    fn parent_dir(
        &self,
        caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<DirHandle>, WalkError>;

    /// Check search permission on `dir` with the backend's own credentials. The resolver calls
    /// this only for directories reporting [`PermissionCheck::ByBackend`].
    fn check_search_permission(&self, dir: &ResolvedDir<'_>) -> Result<(), WalkError>;

    /// Open the already-resolved file after resolver authorization, validating `flags`.
    fn open_file(&self, file: ResolvedFile<'_>, flags: OFlags) -> Result<FileHandle, OpenError>;

    /// Reopen the object addressed by `file` after resolver authorization. The backend must
    /// honor the new flags, including any access checks normally done by `open_file`, without
    /// looking the object up by name. Return [`OpenError::NotSupported`] if the backend cannot
    /// reopen this object.
    fn reopen_file(&self, file: FileHandle, flags: OFlags) -> Result<FileHandle, OpenError>;

    /// Read directory entries at `dir`.
    fn list_dir_at(
        &self,
        caller: Caller<'_>,
        handle: DirHandle,
    ) -> Result<Vec<DirEntry>, ReadDirError>;

    /// Look up one child without consuming `dir`, opening the child, or following symlinks.
    /// Return `None` for a missing entry and propagate lookup failures.
    ///
    /// For an open directory, use [`Self::walking_dir_at`] to borrow its current location.
    /// This is a backend metadata query, not a substitute for authorized path resolution.
    fn lookup_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<Option<DirEntry>, WalkError>;

    /// Read at `offset` into the start of `buf` (see [`crate::transfer`]), returning the number of
    /// bytes read.
    ///
    /// The resolver maintains the file position. A [`SeekBehavior::PositionBasedNoEnd`] backend
    /// may also keep an iterator that follows `offset` here and in [`Self::reposition`].
    /// For files without a position, such as `stdin`, the resolver passes zero and the backend
    /// should ignore the offset.
    fn read(
        &self,
        h: &FileHandle,
        buf: &mut dyn ReadBuffer,
        offset: usize,
    ) -> Result<usize, ReadError>;

    /// Optional performance hook: get static backing data for a file, if available and supported.
    ///
    /// This method returns the (entire) underlying static byte slice if the file's contents are
    /// backed by borrowed static data.
    ///
    /// Returns `None` if indicating no static backing data is available/supported.
    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn get_static_backing_data(&self, h: &FileHandle) -> Option<&'static [u8]> {
        None
    }

    /// Returns the host shared object that holds the file's contents.
    ///
    /// After this succeeds, the backend must keep the file's contents in that object, so that
    /// every mapping and every read, write, and truncation see the same bytes, and must return
    /// the same object for every later call on the same file.
    ///
    /// The default implementation returns [`MapSharedError::Unsupported`].
    #[expect(unused_variables, reason = "default body with unused parameter")]
    fn map_shared(&self, h: &FileHandle) -> Result<Arc<SharedFile>, MapSharedError> {
        Err(MapSharedError::Unsupported)
    }

    /// Write `buf` into the file, based on `offset` (see [`crate::transfer`]), returning the number
    /// of bytes written from its start.
    ///
    /// See [`Self::read`] on internal offset storage for backends.
    // XXX(jayb): I need to think more about how we set up some sort of "intend to write" flag that
    // we can use to obtain the ability to support writes to an `O_APPEND` file, but without making
    // it ugly on the interface side here. It would be very ugly for us to pass in extra flags, or
    // indeed even need to maintain/handle seeking on every backend; mostly we need some sort of
    // nicer locking discipline, but I don't want to block the MVP for this just yet.
    fn write(
        &self,
        h: &FileHandle,
        buf: &dyn WriteBuffer,
        offset: usize,
    ) -> Result<usize, WriteError>;

    /// Truncate the file to the specified length.
    ///
    /// If shorter than existing size, extra data is lost. If longer than existing size, resize by
    /// adding `\0`s.
    fn truncate(
        &self,
        h: &FileHandle,
        length: usize,
        size_limit: Option<u64>,
    ) -> Result<(), TruncateError>;

    /// Flush the open object's modified state to stable storage.
    ///
    /// With `data_only`, a backend may skip metadata not needed to read the data back.
    fn sync(&self, h: HandleRef<'_>, data_only: bool) -> Result<(), SyncError>;

    /// Describe seek behavior for an open file handle.
    fn seek_behavior(&self, h: &FileHandle) -> SeekBehavior;

    /// Reposition a `PositionBasedNoEnd` file's iterator on an explicit seek, even if
    /// no read follows before the next seek.
    fn reposition(&self, _h: &FileHandle, _offset: usize) {}

    /// Status of an open file or directory handle.
    fn status(&self, caller: Caller<'_>, h: HandleRef<'_>) -> Result<FileStatus, FileStatusError>;

    /// Query metadata without consuming or opening the resolved target.
    fn resolved_status(
        &self,
        caller: Caller<'_>,
        target: &ResolvedTarget<'_>,
    ) -> Result<FileStatus, FileStatusError>;

    /// The terminal that an open file handle refers to. A file is a terminal
    /// exactly when it refers to one.
    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn terminal(&self, h: &FileHandle) -> Option<FileTerminal> {
        None
    }

    /// Whom `flock`s on `h` contend with, if not the holders of its (device, inode) pair: those
    /// of the same key, which the backend makes unique, e.g., with the address of what it shares
    /// with backends of other devices that reach the same files. It names a Unix socket bound at
    /// `h` too.
    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn lock_key(&self, h: HandleRef<'_>) -> Option<(usize, u64)> {
        None
    }

    /// Readiness of an open file handle whose reads or writes can fail with `WouldBlock`, or
    /// `None` if they always make progress.
    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn readiness_source(&self, h: &FileHandle) -> Option<Arc<dyn ReadinessSource>> {
        None
    }

    /// Broker-local pipe state shared by all opens of this FIFO inode.
    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn fifo(&self, h: &FileHandle) -> Option<Arc<crate::pipe::Fifo>> {
        None
    }

    /// Create a FIFO inode without opening it.
    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn mkfifo_at(
        &self,
        parent: ResolvedDir<'_>,
        name: &str,
        metadata: CreationMetadata,
    ) -> Result<(), MkdirError> {
        Err(MkdirError::NotSupported)
    }

    /// Create a new file within `parent`.
    fn create_file_at(
        &self,
        parent: ResolvedDir<'_>,
        name: &str,
        metadata: CreationMetadata,
    ) -> Result<FileHandle, OpenError>;

    /// Create a symbolic link storing `target` verbatim at `dir` with the given `name` and metadata.
    fn symlink_at(
        &self,
        dir: ResolvedDir<'_>,
        name: &str,
        target: &str,
        metadata: CreationMetadata,
    ) -> Result<(), SymlinkError>;

    /// Create a new directory within `parent`.
    fn mkdir_at(
        &self,
        parent: ResolvedDir<'_>,
        name: &str,
        metadata: CreationMetadata,
    ) -> Result<DirHandle, MkdirError>;

    /// Remove the non-directory `name` from `parent` after the resolver authorizes search and
    /// write access to `parent`. If `name` is a directory, fail without removing it.
    /// For [`PermissionCheck::ByResolver`], check sticky ownership for `caller_uid`.
    fn unlink_at(
        &self,
        caller_uid: u32,
        parent: ResolvedDir<'_>,
        name: &str,
    ) -> Result<(), UnlinkError>;

    /// Remove the directory `name` at `parent`, checking sticky ownership as for unlink.
    // XXX(jayb): I don't like that unlink and rmdir exist separately, we should probably merge them.
    fn rmdir_at(
        &self,
        caller_uid: u32,
        parent: ResolvedDir<'_>,
        name: &str,
    ) -> Result<(), RmdirError>;

    /// Atomically move an entry, replacing a compatible destination without following final
    /// symbolic links. For [`PermissionCheck::ByResolver`], check sticky ownership for both
    /// the source and any replaced entry.
    /// Backends must reject directory cycles and preserve open file contents.
    /// Directory handles keep referring to the same directories across the rename (see
    /// [`Self::walking_dir_at`]).
    fn rename_at(
        &self,
        caller_uid: u32,
        old_dir: DirHandle,
        old_name: &str,
        new_dir: DirHandle,
        new_name: &str,
    ) -> Result<(), RenameError>;

    /// Update timestamps after resolver authorization, without following symbolic links.
    fn set_times(
        &self,
        target: ResolvedTarget<'_>,
        times: &SetFileTimes,
    ) -> Result<(), SetTimesError>;

    /// Apply an authorized permission change to a resolved target, failing with
    /// [`ChmodError::Stale`] if it is no longer owned by the `checked_user` it was authorized
    /// against.
    fn chmod(
        &self,
        h: ResolvedTarget<'_>,
        mode: Mode,
        checked_user: Option<u32>,
    ) -> Result<(), ChmodError>;

    /// Change permissions on the open object, even after rename or unlink, returning whether it
    /// did. A backend whose handle lacks what the change needs returns `false`, so the resolver
    /// walks to the object, verifying its identity, and changes it through [`Self::chmod`].
    #[must_use = "`false` means the mode was not changed and the object must be walked to"]
    fn try_chmod_handle(
        &self,
        h: HandleRef<'_>,
        mode: Mode,
        checked_user: Option<u32>,
    ) -> Result<bool, ChmodError>;

    /// Apply an authorized ownership change to a resolved target, failing with
    /// [`ChownError::Stale`] if it is no longer owned by the `checked_owner` it was authorized
    /// against.
    ///
    /// `user` and `group` are the new IDs, `None` leaving one unchanged.
    fn chown(
        &self,
        h: ResolvedTarget<'_>,
        user: Option<u32>,
        group: Option<u32>,
        checked_owner: Option<UserInfo>,
    ) -> Result<(), ChownError>;

    /// Change the owner/group of the open object, even after rename or unlink, returning whether
    /// it did. A backend whose handle lacks what the change needs returns `false`, so the resolver
    /// walks to the object, verifying its identity, and changes it through [`Self::chown`], whose
    /// arguments these are. One for which that walk would be unsafe fails with
    /// [`ChownError::NotSupported`] instead.
    #[must_use = "`false` means the owner was not changed and the object must be walked to"]
    fn try_chown_handle(
        &self,
        h: HandleRef<'_>,
        user: Option<u32>,
        group: Option<u32>,
        checked_owner: Option<UserInfo>,
    ) -> Result<bool, ChownError>;

    /// A new backend whose root is `dir`, a directory of this one, as a bind mount of it is, in a
    /// [`super::read_only::ReadOnly`] view if `read_only`. As on Linux, its files keep their
    /// device and inode numbers. Only for backends that serve host directories; others fail with
    /// [`OpenError::NotSupported`].
    fn subtree(&self, dir: &DirHandle, read_only: bool) -> Result<Box<dyn Backend>, OpenError> {
        let _ = (dir, read_only);
        Err(OpenError::NotSupported)
    }
}

/// Single-name lookup for backends that can cheaply duplicate a walking directory.
pub(super) fn lookup_by_resolution<'a>(
    backend: &'a dyn Backend,
    caller: Caller<'_>,
    parent: ResolvedDir<'a>,
    name: &str,
) -> Result<Option<DirEntry>, WalkError> {
    let Resolution::Found(target) = backend
        .resolve(caller, parent, &[name], &|_| Ok(()))
        .map_err(|e| e.error)?
    else {
        return Ok(None);
    };
    let status = backend
        .resolved_status(caller, &target)
        .map_err(|error| match error {
            FileStatusError::PathError(error) => WalkError::PathError(error),
            FileStatusError::ClosedFd | FileStatusError::Io => WalkError::Io,
        })?;
    Ok(Some(DirEntry {
        name: name.into(),
        file_type: status.file_type,
        ino_info: Some(status.node_info),
    }))
}

/// Concrete handle types used by a backend.
///
/// This trait is intentionally separate from [`Backend`]: the dyn-safe [`Backend`] interface keeps
/// using erased handle wrappers, while concrete backend implementations can use these associated
/// types at their own boundaries instead of spelling out manual erased-handle downcasts.
pub trait BackendHandles {
    /// Scoped state identifying an unopened directory.
    type ResolvedDir<'a>: 'a;
    /// Scoped state identifying an unopened non-directory target.
    type ResolvedFile<'a>: 'a;
    /// An owned handle to an open file
    type FileHandle: Clone + Send + Sync + 'static;
    /// An owned handle to an open directory
    type DirHandle: Clone + Send + Sync + 'static;
}

/// A resolved, unopened directory, including permission metadata for resolver authorization.
pub struct ResolvedDir<'a> {
    /// How permissions on this directory should be checked.
    pub permissions: PermissionCheck,
    raw: ErasedResolved<'a, DirKind>,
}

/// The destination of a followed symlink.
pub enum LinkTarget {
    /// A pathname to walk, relative to the link's parent unless absolute.
    Path(String),
    /// A held broker object, independent of any path that may name it.
    Object(super::service::HeldObject),
}

/// A resolved, unopened non-directory target, including permission metadata for authorization.
pub struct ResolvedFile<'a> {
    /// How permissions on this target should be checked.
    pub permissions: PermissionCheck,
    file_type: FileType,
    raw: ErasedResolved<'a, FileKind>,
}

/// A resolved target.
pub enum ResolvedTarget<'a> {
    /// A directory target.
    Dir(ResolvedDir<'a>),
    /// A non-directory target.
    File(ResolvedFile<'a>),
}

impl ResolvedTarget<'_> {
    /// The permissions the resolver checks on the target, or `None` if the backend checks them.
    #[must_use]
    pub(super) fn resolver_permissions(&self) -> Option<&PermissionInfo> {
        let permissions = match self {
            ResolvedTarget::Dir(dir) => &dir.permissions,
            ResolvedTarget::File(file) => &file.permissions,
        };
        match permissions {
            PermissionCheck::ByResolver(permissions) => Some(permissions),
            PermissionCheck::ByBackend => None,
        }
    }
}

/// An owned handle to an open file
#[derive(Clone)]
pub struct FileHandle {
    raw: Box<dyn AnyCloneSendSync>,
}

/// An owned handle to an open directory
#[derive(Clone)]
pub struct DirHandle {
    raw: Box<dyn AnyCloneSendSync>,
}

/// An owned handle to an open file or directory.
#[derive(Clone)]
pub enum Handle {
    /// A handle to an open file
    File(FileHandle),
    /// A handle to an open directory
    Dir(DirHandle),
}

impl Handle {
    /// Borrow this handle, for passing to the object-addressed [`Backend`] operations.
    #[must_use]
    pub fn as_ref(&self) -> HandleRef<'_> {
        match self {
            Handle::File(handle) => HandleRef::File(handle),
            Handle::Dir(handle) => HandleRef::Dir(handle),
        }
    }
}

/// A borrowed handle to an open file or directory.
#[derive(Clone, Copy)]
pub enum HandleRef<'a> {
    /// A handle to an open file
    File(&'a FileHandle),
    /// A handle to an open directory
    Dir(&'a DirHandle),
}

trait ErasedResolvedHandle {
    fn as_raw(&self) -> *const ();
    fn into_raw(self: Box<Self>) -> *mut ();
}

impl<H> ErasedResolvedHandle for H {
    fn as_raw(&self) -> *const () {
        core::ptr::from_ref(self).cast()
    }

    fn into_raw(self: Box<Self>) -> *mut () {
        Box::into_raw(self).cast()
    }
}

/// Selects which [`BackendHandles`] resolved type an [`ErasedResolved`] stores.
trait ResolvedKind {
    type Handle<'a, B: BackendHandles + 'static>: 'a;
}

struct DirKind;
impl ResolvedKind for DirKind {
    type Handle<'a, B: BackendHandles + 'static> = B::ResolvedDir<'a>;
}

struct FileKind;
impl ResolvedKind for FileKind {
    type Handle<'a, B: BackendHandles + 'static> = B::ResolvedFile<'a>;
}

/// A type-erased `K::Handle<'a, B>`, recoverable only with the same `B`.
struct ErasedResolved<'a, K: ResolvedKind> {
    backend_type: TypeId,
    raw: Box<dyn ErasedResolvedHandle + 'a>,
    _kind: PhantomData<K>,
    _invariant: PhantomData<fn(&'a ()) -> &'a ()>,
}

impl<'a, K: ResolvedKind> ErasedResolved<'a, K> {
    fn new<B: BackendHandles + 'static>(handle: K::Handle<'a, B>) -> Self {
        Self {
            backend_type: TypeId::of::<B>(),
            raw: Box::new(handle),
            _kind: PhantomData,
            _invariant: PhantomData,
        }
    }

    fn check<B: BackendHandles + 'static>(&self) {
        assert_eq!(
            self.backend_type,
            TypeId::of::<B>(),
            "backend resolved handle type mismatch"
        );
    }

    fn get<B: BackendHandles + 'static>(&self) -> &K::Handle<'a, B> {
        self.check::<B>();
        // SAFETY: `new::<B>` stored a `K::Handle<'a, B>`: `K` is fixed by this type, `B` is
        // checked above, and `'a` is invariant. The reference borrows `self`, which owns the box.
        unsafe { &*(*self.raw).as_raw().cast::<K::Handle<'a, B>>() }
    }

    fn into_inner<B: BackendHandles + 'static>(self) -> K::Handle<'a, B> {
        self.check::<B>();
        // SAFETY: as in `get`, the allocation holds a `K::Handle<'a, B>`.
        unsafe { *Box::from_raw(self.raw.into_raw().cast::<K::Handle<'a, B>>()) }
    }
}

impl<'a> ResolvedDir<'a> {
    /// Erase a concrete resolved directory and its permission metadata.
    pub fn from_typed<B: BackendHandles + 'static>(
        handle: B::ResolvedDir<'a>,
        permissions: PermissionCheck,
    ) -> Self {
        Self {
            permissions,
            raw: ErasedResolved::new::<B>(handle),
        }
    }

    /// Borrow the concrete resolved directory stored in this handle.
    ///
    /// # Panics
    ///
    /// Panics if `B` is not the backend type used to create this handle.
    pub fn get_typed<B: BackendHandles + 'static>(&self) -> &B::ResolvedDir<'a> {
        self.raw.get::<B>()
    }

    /// Recover scoped directory state passed back to the same backend.
    ///
    /// # Panics
    ///
    /// Panics if `B` is not the backend type used to create this handle.
    pub fn into_typed<B: BackendHandles + 'static>(self) -> B::ResolvedDir<'a> {
        self.raw.into_inner::<B>()
    }
}

impl<'a> ResolvedFile<'a> {
    /// Erase a concrete resolved file and its permission metadata and type.
    pub fn from_typed<B: BackendHandles + 'static>(
        handle: B::ResolvedFile<'a>,
        permissions: PermissionCheck,
        file_type: FileType,
    ) -> Self {
        Self {
            permissions,
            file_type,
            raw: ErasedResolved::new::<B>(handle),
        }
    }

    /// The file type reported to callers.
    #[must_use]
    pub fn file_type(&self) -> FileType {
        self.file_type
    }

    /// Borrow the concrete resolved file stored in this handle.
    ///
    /// # Panics
    ///
    /// Panics if `B` is not the backend type used to create this handle.
    pub fn get_typed<B: BackendHandles + 'static>(&self) -> &B::ResolvedFile<'a> {
        self.raw.get::<B>()
    }

    /// Recover scoped file state passed back to the same backend.
    ///
    /// # Panics
    ///
    /// Panics if `B` is not the backend type used to create this handle.
    pub fn into_typed<B: BackendHandles + 'static>(self) -> B::ResolvedFile<'a> {
        self.raw.into_inner::<B>()
    }
}

impl FileHandle {
    /// Erase the concrete type of the handle.
    pub fn from_typed<B: BackendHandles>(handle: B::FileHandle) -> Self {
        Self {
            raw: Box::new(handle),
        }
    }

    /// Borrow the concrete handle stored in this erased handle.
    ///
    /// Intended to be called by backend implementations as `handle.get_typed::<Self>()` on handles
    /// that the resolver passed back to the same backend.
    ///
    /// # Panics
    ///
    /// Panics if the stored handle's concrete type is not `B::FileHandle`.
    pub fn get_typed<B: BackendHandles>(&self) -> &B::FileHandle {
        (&*self.raw as &dyn Any)
            .downcast_ref::<B::FileHandle>()
            .expect("backend file handle type mismatch")
    }

    /// Recover the concrete handle stored in this erased handle.
    ///
    /// # Panics
    ///
    /// Panics if the stored handle's concrete type is not `B::FileHandle`.
    pub fn into_typed<B: BackendHandles>(self) -> B::FileHandle {
        let raw: Box<dyn Any> = self.raw;
        *raw.downcast::<B::FileHandle>()
            .expect("backend file handle type mismatch")
    }
}

impl DirHandle {
    /// Erase a concrete directory handle.
    pub fn from_typed<B: BackendHandles>(handle: B::DirHandle) -> Self {
        Self {
            raw: Box::new(handle),
        }
    }

    /// Borrow the concrete handle stored in this erased handle.
    ///
    /// Intended to be called by backend implementations as `handle.get_typed::<Self>()` on handles
    /// that the resolver passed back to the same backend.
    ///
    /// # Panics
    ///
    /// Panics if the stored handle's concrete type is not `B::DirHandle`.
    pub fn get_typed<B: BackendHandles>(&self) -> &B::DirHandle {
        (&*self.raw as &dyn Any)
            .downcast_ref::<B::DirHandle>()
            .expect("backend directory handle type mismatch")
    }

    /// Recover the concrete handle stored in this erased handle.
    ///
    /// Intended to be called by backend implementations as `handle.into_typed::<Self>()` on
    /// handles that the resolver passed back to the same backend.
    ///
    /// # Panics
    ///
    /// Panics if the stored handle's concrete type is not `B::DirHandle`.
    pub fn into_typed<B: BackendHandles>(self) -> B::DirHandle {
        let raw: Box<dyn Any> = self.raw;
        *raw.downcast::<B::DirHandle>()
            .expect("backend directory handle type mismatch")
    }
}

/// The result of [`Backend::resolve`]ing a component sequence.
#[must_use]
pub enum Resolution<'a> {
    /// The target exists, including when an empty sequence names the starting directory.
    Found(ResolvedTarget<'a>),
    /// Only the final component is missing. A missing parent results in a [`ResolutionError`].
    MissingFinal {
        /// The directory containing the missing name.
        parent: ResolvedDir<'a>,
    },
}

/// The metadata a backend stamps onto a newly created file or directory.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct CreationMetadata {
    /// Permission bits for the new node.
    pub mode: Mode,
    /// Owner of the new node.
    pub owner: UserInfo,
}

/// Whether a resolved component should be permission-checked by the resolver.
#[derive(Clone, Debug)]
#[must_use]
pub enum PermissionCheck {
    /// The backend is self-enforcing permissions for this item.
    ByBackend,
    /// The resolver should check this permission metadata.
    ByResolver(PermissionInfo),
}

/// Permission information for a particular component of the walk.
#[derive(Clone, Debug)]
pub struct PermissionInfo {
    /// Permission bits for the component.
    pub mode: Mode,
    /// Owner of the component.
    pub owner: UserInfo,
    /// Whether the filesystem rejects writes, so writable file opens and directory entry changes
    /// report EROFS whatever the mode; unlink, rmdir and rename report it before name lookup.
    /// Self-enforcing backends order their own errors through [`PermissionCheck::ByBackend`].
    // TODO(jayb): consider a top-level "is read-only fs" backend method instead of a per-node flag.
    pub on_read_only_fs: bool,
}

/// Whether removing an entry requires checking its owner as well as its parent's mode.
pub(super) fn requires_entry_owner(caller_uid: u32, mode: Mode, parent_uid: u32) -> bool {
    mode.contains(Mode::SVTX) && caller_uid != UserInfo::ROOT.user && caller_uid != parent_uid
}
