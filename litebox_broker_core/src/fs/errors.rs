// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Possible errors from the broker-core filesystem engine.

use litebox_platform::buffer::Fault;
use thiserror::Error;

use crate::BrokerError;

// XXX(jayb): We probably need to introduce a notion of `Stale` to many/most of these errors, in
// order to more correctly support network-attached file systems.

/// Possible errors from [`super::resolver::Resolver::open`]
#[derive(Error, Debug)]
pub enum OpenError {
    #[error("requested access to the file is not allowed")]
    AccessNotAllowed,
    #[error("the parent directory does not allow write permission")]
    NoWritePerms,
    #[error("write access requested for a file on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("file already exists")]
    AlreadyExists,
    #[error("cannot create a regular file at a directory path")]
    IsDirectory,
    #[error("error when truncating: {0}")]
    TruncateError(#[from] TruncateError),
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
    #[error("no such device or address")]
    NoSuchDevice,
    #[error("no space is left for a new object")]
    NoSpace,
    #[error("opening the held object is not supported")]
    NotSupported,
}

/// Possible errors from [`super::resolver::Resolver::read`]
#[derive(Error, Debug)]
pub enum ReadError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("file descriptor does not point to a file")]
    NotAFile,
    #[error("file not open for reading")]
    NotForReading,
    #[error("I/O error")]
    Io,
    #[error("no data is available yet")]
    WouldBlock,
    /// The peer of a paired endpoint, such as a pseudo-terminal's manager, has
    /// closed. New reads see end-of-file, but a read that was waiting for data
    /// when the peer closed fails with an I/O error.
    #[error("the peer has closed")]
    PeerClosed,
    /// The broker failed the read itself, such as when copying into the
    /// caller's buffer faulted or it ran out of memory.
    #[error(transparent)]
    Broker(#[from] BrokerError),
}

impl From<Fault> for ReadError {
    fn from(fault: Fault) -> Self {
        Self::Broker(fault.into())
    }
}

/// Possible errors from [`super::resolver::Resolver::write`]
#[derive(Error, Debug)]
pub enum WriteError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("file descriptor does not point to a file")]
    NotAFile,
    #[error("file not open for writing")]
    NotForWriting,
    #[error("I/O error")]
    Io,
    #[error("no space is available yet")]
    WouldBlock,
    #[error("no space is left in the file storage")]
    NoSpace,
    /// The write would start at or beyond the caller's file size limit.
    #[error("the file would exceed the caller's size limit")]
    SizeLimitExceeded,
    /// The broker failed the write itself, such as when copying from the
    /// caller's buffer faulted or it ran out of memory.
    #[error(transparent)]
    Broker(#[from] BrokerError),
}

impl From<Fault> for WriteError {
    fn from(fault: Fault) -> Self {
        Self::Broker(fault.into())
    }
}

/// Possible errors from [`super::resolver::Resolver::seek`]
#[derive(Error, Debug)]
pub enum SeekError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("invalid seek offset")]
    InvalidOffset,
    #[error("non-seekable file")]
    NonSeekable,
    #[error("file descriptor is not open for seeking")]
    NotOpenForSeeking,
    #[error("I/O error")]
    Io,
}

/// Possible errors from [`super::resolver::Resolver::truncate`]
#[derive(Error, Debug)]
pub enum TruncateError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("file descriptor points to a directory")]
    IsDirectory,
    #[error("file is not opened for writing")]
    NotForWriting,
    #[error("file descriptor is not open for writing")]
    NotOpenForWriting,
    #[error("file descriptor points to a terminal device")]
    IsTerminalDevice,
    #[error("only a regular file can be truncated")]
    NotRegularFile,
    #[error("the file cannot shrink while it is mapped")]
    Busy,
    #[error("no space is left in the file storage")]
    NoSpace,
    /// Growing the file would exceed the caller's file size limit.
    #[error("the file would exceed the caller's size limit")]
    SizeLimitExceeded,
    #[error("I/O error")]
    Io,
}

/// Possible errors from `Resolver::sync` and [`super::backend::Backend::sync`]
#[derive(Error, Debug)]
pub enum SyncError {
    #[error("requested access is not allowed")]
    AccessNotAllowed,
    #[error("the handle is open only for path-based operations")]
    PathOnly,
    #[error("the object does not support synchronization to storage")]
    NotSyncable,
    #[error("the backend does not support the requested sync operation")]
    OperationNotSupported,
    #[error("the operation was interrupted")]
    Interrupted,
    #[error("no space is left on the device")]
    NoSpace,
    #[error("disk quota exceeded")]
    QuotaExceeded,
    #[error("the file system is read-only")]
    ReadOnlyFileSystem,
    #[error("I/O error")]
    Io,
}

/// Possible errors from [`super::resolver::Resolver::map_shared`] and
/// [`super::backend::Backend::map_shared`]
#[derive(Error, Debug)]
pub enum MapSharedError {
    #[error("file descriptor points to a directory")]
    IsDirectory,
    #[error("file is not opened for reading")]
    NotForReading,
    #[error("file descriptor is not open for reading or writing")]
    PathOnly,
    #[error("the file system cannot share this file's pages")]
    Unsupported,
    #[error("out of host shared memory")]
    NoMemory,
    #[error("I/O error")]
    Io,
}

/// Possible errors from [`super::resolver::Resolver::chmod`] and
/// [`super::resolver::Resolver::chmod_handle`]
#[derive(Error, Debug)]
pub enum ChmodError {
    #[error("operation not supported")]
    NotSupported,
    #[error("the handle is path-only")]
    PathOnly,
    #[error(
        "the effective UID does not match the owner of the file, \
         and the process is not privileged"
    )]
    NotTheOwner,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("the named file is a symbolic link")]
    IsSymlink,
    /// The object's owning user changed after the change was authorized.
    #[error("the file's owner changed concurrently")]
    Stale,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`super::resolver::Resolver::set_times`].
#[derive(Error, Debug)]
pub enum SetTimesError {
    #[error("the caller does not own the file")]
    NotTheOwner,
    #[error("write access to the file is not allowed")]
    AccessNotAllowed,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("timestamp updates are not supported")]
    NotSupported,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`super::resolver::Resolver::chown`] and
/// [`super::resolver::Resolver::chown_handle`]
#[derive(Error, Debug)]
pub enum ChownError {
    #[error("operation not supported")]
    NotSupported,
    #[error(
        "the effective UID does not match the owner of the file, \
         and the process is not privileged"
    )]
    NotTheOwner,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    /// The object's owner changed after the change was authorized.
    #[error("the file's owner changed concurrently")]
    Stale,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`super::resolver::Resolver::unlink`]
#[derive(Error, Debug)]
pub enum UnlinkError {
    #[error("the caller is not allowed to remove this entry")]
    NotTheOwner,
    #[error("the parent directory does not allow write permission")]
    NoWritePerms,
    #[error("pathname is a directory")]
    IsADirectory,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`super::resolver::Resolver::symlink`]
#[derive(Error, Debug)]
pub enum SymlinkError {
    #[error("the parent directory does not allow write permission")]
    NoWritePerms,
    #[error("pathname already exists, not necessarily a directory")]
    AlreadyExists,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("symbolic link creation is not supported")]
    NotSupported,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`super::resolver::Resolver::rename`].
#[derive(Error, Debug)]
pub enum RenameError {
    #[error("the caller is not allowed to rename or replace this entry")]
    NotTheOwner,
    #[error("a parent directory does not allow write permission")]
    NoWritePerms,
    #[error("the path is a root, mount point, or otherwise busy")]
    Busy,
    #[error("the paths cannot be renamed across filesystems")]
    CrossDevice,
    #[error("a directory cannot be moved into itself or its descendants")]
    InvalidArgument,
    #[error("a non-directory cannot replace a directory")]
    IsADirectory,
    #[error("a directory cannot replace a non-directory")]
    NotADirectory,
    #[error("the destination directory is not empty")]
    NotEmpty,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`super::resolver::Resolver::mkdir`] and
/// [`super::resolver::Resolver::create_node`]
#[derive(Error, Debug)]
pub enum MkdirError {
    #[error("the parent directory does not allow write permission")]
    NoWritePerms,
    #[error("no space is left for a new object")]
    NoSpace,
    #[error("pathname already exists, not necessarily a directory")]
    AlreadyExists,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("I/O error")]
    Io,
    #[error("the requested node type cannot be created")]
    NotSupported,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Maps a node creation failure from an open-style backend call.
pub(super) fn open_to_mkdir_error(error: OpenError) -> MkdirError {
    match error {
        OpenError::PathError(error) => MkdirError::PathError(error),
        OpenError::AlreadyExists => MkdirError::AlreadyExists,
        OpenError::ReadOnlyFileSystem => MkdirError::ReadOnlyFileSystem,
        OpenError::AccessNotAllowed | OpenError::NoWritePerms => MkdirError::NoWritePerms,
        OpenError::NoSpace => MkdirError::NoSpace,
        _ => MkdirError::Io,
    }
}

#[test]
fn regular_node_creation_preserves_backend_failures() {
    assert!(matches!(
        open_to_mkdir_error(OpenError::AccessNotAllowed),
        MkdirError::NoWritePerms
    ));
    assert!(matches!(
        open_to_mkdir_error(OpenError::NoSpace),
        MkdirError::NoSpace
    ));
}

/// Possible errors from [`super::resolver::Resolver::rmdir`]
#[derive(Error, Debug)]
pub enum RmdirError {
    #[error("the caller is not allowed to remove this directory")]
    NotTheOwner,
    #[error("the parent directory does not allow write permission")]
    NoWritePerms,
    #[error(
        "currently in use by the system, or something prevents its removal (e.g., is the root directory)"
    )]
    Busy,
    #[error("pathname contains entries other than . and ..")]
    NotEmpty,
    #[error("pathname is not a directory")]
    NotADirectory,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`super::resolver::Resolver::read_dir`]
#[derive(Error, Debug)]
pub enum ReadDirError {
    #[error("directory has been removed")]
    Removed,
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("fd does not point to a directory")]
    NotADirectory,
    #[error("file descriptor is not open for reading")]
    NotOpenForReading,
    #[error("I/O error")]
    Io,
}

/// Possible errors from [`super::resolver::Resolver::file_status`]
#[derive(Error, Debug)]
pub enum FileStatusError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from a backend walk
#[derive(Error, Debug)]
pub enum WalkError {
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// A resolution failure optionally located relative to the component slice passed to a backend.
#[derive(Debug, Error)]
#[error("resolution failed (component: {component:?}): {error}")]
pub struct ResolutionError {
    /// Zero-based index of the child whose lookup failed; wrappers adjust indices for subslices.
    /// `None` covers failures such as transport errors with no known component location.
    pub component: Option<usize>,
    /// The underlying lookup or authorization failure.
    #[source]
    pub error: WalkError,
}

/// Possible errors in any file-system function due to path errors.
#[derive(Error, Debug)]
pub enum PathError {
    #[error("too many symbolic links encountered")]
    TooManySymlinks,
    #[error("no such file or directory")]
    NoSuchFileOrDirectory,
    #[error("one of the directories in pathname did not allow search permission")]
    NoSearchPerms,
    #[error("invalid characters, not permitted by underlying file system")]
    InvalidPathname,
    #[error("a directory component in pathname does not exist or is a dangling symbolic link")]
    MissingComponent,
    #[error("a component used as a directory in pathname is not, in fact, a directory")]
    ComponentNotADirectory,
    #[error("operation is not supported for this path target")]
    NotSupported,
}

/// Possible errors from a [`super::storage::FileStorage`].
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum StorageError {
    #[error("no space is left to grow the contents")]
    NoSpace,
    #[error("copying to or from the caller's buffer faulted")]
    Fault,
    #[error("the storage is busy")]
    Busy,
    #[error("I/O error")]
    Io,
}

impl From<Fault> for StorageError {
    fn from(_: Fault) -> Self {
        Self::Fault
    }
}

impl From<StorageError> for ReadError {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::Fault => Fault.into(),
            StorageError::NoSpace | StorageError::Busy | StorageError::Io => Self::Io,
        }
    }
}

impl From<StorageError> for WriteError {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::NoSpace => Self::NoSpace,
            StorageError::Fault => Fault.into(),
            StorageError::Busy | StorageError::Io => Self::Io,
        }
    }
}

impl From<StorageError> for TruncateError {
    fn from(error: StorageError) -> Self {
        match error {
            StorageError::NoSpace => Self::NoSpace,
            StorageError::Busy => Self::Busy,
            // Truncation copies nothing from a caller's buffer.
            StorageError::Fault | StorageError::Io => Self::Io,
        }
    }
}

impl From<StorageError> for FileStatusError {
    fn from(_: StorageError) -> Self {
        Self::Io
    }
}

impl From<WalkError> for OpenError {
    fn from(error: WalkError) -> Self {
        walk_error_or(Self::Io)(error)
    }
}

/// Error mapping for walking to the object an open handle holds: a handle whose name no longer
/// leads anywhere is stale, so it fails with `io` rather than a lookup error.
pub(super) fn open_object_walk_error<E: From<PathError>>(io: E) -> impl FnOnce(WalkError) -> E {
    move |error| match error {
        WalkError::Io
        | WalkError::PathError(PathError::NoSuchFileOrDirectory | PathError::MissingComponent) => {
            io
        }
        WalkError::PathError(error) => error.into(),
    }
}

/// Error mapping for an internal open performed as part of a walk.
pub(super) fn open_to_walk_error(error: OpenError) -> WalkError {
    match error {
        OpenError::PathError(error) => WalkError::PathError(error),
        _ => WalkError::Io,
    }
}

/// Keeps a walk's path error, reporting any other failure as `io`.
pub(super) fn walk_error_or<E: From<PathError>>(io: E) -> impl FnOnce(WalkError) -> E {
    move |error| match error {
        WalkError::PathError(error) => error.into(),
        WalkError::Io => io,
    }
}
