// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Errors from LiteBox file operations.

use thiserror::Error;

use crate::event::wait::WaitError;

// XXX(jayb): We probably need to introduce a notion of `Stale` to many/most of these errors, in
// order to more correctly support network-attached file systems.

/// Possible errors from [`crate::LiteBox::open_file`].
#[non_exhaustive]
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
    #[error("the descriptor table has reached its open-file limit")]
    TooManyOpenFiles,
}

/// Possible errors from [`super::File::read`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum ReadError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("file descriptor does not point to a file")]
    NotAFile,
    #[error("file not open for reading")]
    NotForReading,
    #[error("read would block")]
    WouldBlock,
    #[error("wait error: {0}")]
    WaitError(WaitError),
    #[error("I/O error")]
    Io,
    /// Copying into the buffer faulted; the bytes read are lost.
    #[error("copying into the buffer faulted")]
    Fault,
    #[error("invalid file offset")]
    InvalidOffset,
}

/// Possible errors from [`super::File::write`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum WriteError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("file descriptor does not point to a file")]
    NotAFile,
    #[error("file not open for writing")]
    NotForWriting,
    #[error("write would block")]
    WouldBlock,
    #[error("wait error: {0}")]
    WaitError(WaitError),
    #[error("I/O error")]
    Io,
    /// Copying from the buffer faulted before anything was written.
    #[error("copying from the buffer faulted")]
    Fault,
    /// The storage holding the file's contents cannot grow to hold the write.
    #[error("no space is left for the file's contents")]
    NoSpace,
    #[error("the write exceeds the caller's file size limit")]
    SizeLimitExceeded,
    #[error("invalid file offset")]
    InvalidOffset,
}

/// Possible errors from whole-file advisory locking.
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum LockError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("file descriptor is not open for locking")]
    NotForLocking,
    #[error("lock would block")]
    WouldBlock,
    #[error("I/O error")]
    Io,
}

/// Possible errors from [`super::File::seek`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum SeekError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("file descriptor does not point to a file")]
    NotAFile,
    #[error("file descriptor is not open for seeking")]
    NotForSeeking,
    #[error("invalid seek offset")]
    InvalidOffset,
    #[error("non-seekable file")]
    NonSeekable,
    #[error("file descriptor is not open for seeking")]
    NotOpenForSeeking,
    #[error("I/O error")]
    Io,
}

/// Possible errors when syncing a file.
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum SyncError {
    #[error("requested access is not allowed")]
    AccessNotAllowed,
    #[error("the descriptor is path-only")]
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

/// Possible errors when truncating a file.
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
    #[error("the file cannot shrink while it is mapped")]
    Busy,
    #[error("no space is left for the file's contents")]
    NoSpace,
    #[error("I/O error")]
    Io,
}

/// Possible errors when requesting a file's shared object.
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum SharedObjectError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("file descriptor only names a path")]
    PathOnly,
    #[error("mapping extends past the maximum file size")]
    Overflow,
    #[error("file descriptor points to a directory")]
    IsDirectory,
    #[error("file is not opened for reading")]
    NotForReading,
    #[error("this platform or file system cannot share the file's pages")]
    Unsupported,
    #[error("the descriptor does not name a file")]
    NotAFile,
    #[error("out of host shared memory")]
    NoMemory,
    #[error("I/O error")]
    Io,
}

impl From<crate::platform::page_mgmt::SharedObjectReceiveError> for SharedObjectError {
    fn from(error: crate::platform::page_mgmt::SharedObjectReceiveError) -> Self {
        use crate::platform::page_mgmt::SharedObjectReceiveError;

        match error {
            SharedObjectReceiveError::UnsupportedByPlatform => Self::Unsupported,
            SharedObjectReceiveError::OutOfMemory => Self::NoMemory,
            SharedObjectReceiveError::Io => Self::Io,
        }
    }
}

/// Possible errors when changing a file's permissions.
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum ChmodError {
    #[error("operation not supported")]
    NotSupported,
    #[error("the descriptor is path-only")]
    PathOnly,
    #[error("fd has been closed already")]
    ClosedFd,
    #[error(
        "the effective UID does not match the owner of the file, \
         and the process is not privileged"
    )]
    NotTheOwner,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`crate::LiteBox::chown_file`].
#[non_exhaustive]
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
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`super::File::set_times`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum SetTimesError {
    #[error("the caller does not own the file")]
    NotTheOwner,
    #[error("requested access to the file is not allowed")]
    AccessNotAllowed,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("setting file timestamps is not supported")]
    NotSupported,
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`crate::LiteBox::symlink_file`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum SymlinkError {
    #[error("the parent directory does not allow write permission")]
    NoWritePerms,
    #[error("pathname already exists")]
    AlreadyExists,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("symbolic links are not supported")]
    NotSupported,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`crate::LiteBox::unlink_file`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum UnlinkError {
    #[error("the sticky directory does not allow the caller to remove this entry")]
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

/// Possible errors from [`crate::LiteBox::rename_file`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum RenameError {
    #[error("the sticky directory does not allow the caller to remove this entry")]
    NotTheOwner,
    #[error("the parent directory does not allow write permission")]
    NoWritePerms,
    #[error("the path is in use by the system")]
    Busy,
    #[error("paths are on different filesystems")]
    CrossDevice,
    #[error("invalid rename argument")]
    InvalidArgument,
    #[error("the destination is a directory but the source is not")]
    IsADirectory,
    #[error("the source is a directory but the destination is not")]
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

/// Possible errors from [`crate::LiteBox::mkdir_file`] and [`crate::LiteBox::create_node_file`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum CreateNodeError {
    #[error("the parent directory does not allow write permission")]
    NoWritePerms,
    #[error("no space is left for a new object")]
    NoSpace,
    #[error("pathname already exists, not necessarily a directory")]
    AlreadyExists,
    #[error("the named file resides on a read-only filesystem")]
    ReadOnlyFileSystem,
    #[error("the filesystem cannot create this type of node")]
    NotSupported,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Directory-specific name for [`CreateNodeError`] retained for existing callers.
pub type MkdirError = CreateNodeError;

/// Possible errors from [`crate::LiteBox::rmdir_file`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum RmdirError {
    #[error("the sticky directory does not allow the caller to remove this entry")]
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

/// Possible errors from reading an open directory.
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum ReadDirError {
    #[error("directory has been removed")]
    Removed,
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("fd does not point to a directory")]
    NotADirectory,
    #[error("file descriptor is not open for reading")]
    NotForReading,
    #[error("file descriptor is not open for reading")]
    NotOpenForReading,
    #[error("guest buffer cannot hold the next directory record")]
    BufferTooSmall,
    #[error("I/O error")]
    Io,
}

/// Possible errors from [`crate::LiteBox::path_file_status`] and [`super::File::status`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum FileStatusError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`crate::LiteBox::read_link_file`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum WalkError {
    #[error("I/O error")]
    Io,
    #[error(transparent)]
    PathError(#[from] PathError),
}

/// Possible errors from [`super::File::path`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum FilePathError {
    #[error("directory has no name in this namespace")]
    NoSuchFileOrDirectory,
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("I/O error")]
    Io,
}

/// Possible errors from terminal control.
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum TerminalControlError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("fd is open only for path-based operations")]
    PathOnly,
    #[error("file descriptor does not point to a terminal")]
    NotATerminal,
    #[error("terminal control is invalid or unsupported")]
    InvalidControl,
    #[error("terminal control would block")]
    WouldBlock,
    #[error("wait error: {0}")]
    WaitError(WaitError),
    #[error("I/O error")]
    Io,
}

/// Possible errors from [`super::File::get_status_flags`] and
/// [`super::File::set_status_flags`].
#[non_exhaustive]
#[derive(Error, Debug)]
pub enum StatusFlagsError {
    #[error("fd has been closed already")]
    ClosedFd,
    #[error("fd is open only for path-based operations")]
    PathOnly,
    #[error("I/O error")]
    Io,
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
    #[error("invalid directory descriptor")]
    BadDescriptor,
}
