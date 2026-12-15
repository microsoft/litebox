// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Host `std::io::Error`s produced by LocalFs, and their conversions into LiteBox filesystem errors.

// TODO(jayb): Clean this up as part of the error handling cleanups.

#[cfg(unix)]
use litebox_broker_core::fs::errors::ChownError;
#[cfg(all(windows, target_arch = "x86_64"))]
use litebox_broker_core::fs::errors::SetTimesError;
#[cfg(target_os = "linux")]
use litebox_broker_core::fs::errors::SymlinkError;
use litebox_broker_core::fs::errors::{
    ChmodError, MkdirError, OpenError, PathError, RenameError, RmdirError, SyncError, UnlinkError,
    WalkError,
};

pub(super) fn invalid_path() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "path escapes or is unsupported by LocalFs",
    )
}

pub(super) fn unsupported_object() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        "LocalFs exposes only regular files and directories",
    )
}

fn unmapped<T: core::fmt::Debug>(error: &std::io::Error, fallback: T) -> T {
    litebox_util_log::debug!(
        error:? = error, mapped:? = fallback;
        "host error has no specific LiteBox mapping"
    );
    fallback
}

fn path_error(error: &std::io::Error) -> PathError {
    match error.kind() {
        std::io::ErrorKind::NotFound => PathError::NoSuchFileOrDirectory,
        std::io::ErrorKind::NotADirectory => PathError::ComponentNotADirectory,
        std::io::ErrorKind::PermissionDenied => PathError::NoSearchPerms,
        _ => PathError::InvalidPathname,
    }
}

/// Maps a failed check that a held directory or resolved file is still usable: a missing or
/// unsearchable object keeps its path error, and anything else becomes `io`.
pub(super) fn stale_handle_error<E: From<PathError> + core::fmt::Debug>(
    error: &std::io::Error,
    io: E,
) -> E {
    match error.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => {
            path_error(error).into()
        }
        _ => unmapped(error, io),
    }
}

pub(super) fn walk_error(error: std::io::Error) -> WalkError {
    match error.kind() {
        std::io::ErrorKind::NotFound
        | std::io::ErrorKind::NotADirectory
        | std::io::ErrorKind::PermissionDenied
        | std::io::ErrorKind::InvalidInput => path_error(&error).into(),
        _ => unmapped(&error, WalkError::Io),
    }
}

pub(super) fn open_error(error: std::io::Error) -> OpenError {
    match error.kind() {
        std::io::ErrorKind::AlreadyExists => OpenError::AlreadyExists,
        std::io::ErrorKind::PermissionDenied => OpenError::AccessNotAllowed,
        std::io::ErrorKind::ReadOnlyFilesystem => OpenError::ReadOnlyFileSystem,
        std::io::ErrorKind::NotFound
        | std::io::ErrorKind::NotADirectory
        | std::io::ErrorKind::InvalidInput => path_error(&error).into(),
        _ => unmapped(&error, OpenError::Io),
    }
}

pub(super) fn mkdir_error(error: std::io::Error) -> MkdirError {
    match error.kind() {
        std::io::ErrorKind::AlreadyExists => MkdirError::AlreadyExists,
        std::io::ErrorKind::PermissionDenied => MkdirError::NoWritePerms,
        std::io::ErrorKind::ReadOnlyFilesystem => MkdirError::ReadOnlyFileSystem,
        std::io::ErrorKind::NotFound
        | std::io::ErrorKind::NotADirectory
        | std::io::ErrorKind::InvalidInput => path_error(&error).into(),
        _ => unmapped(&error, MkdirError::Io),
    }
}

#[cfg(target_os = "linux")]
pub(super) fn symlink_error(error: std::io::Error) -> SymlinkError {
    // The file system cannot make symlinks; `PermissionDenied` would also be `EACCES`'s.
    if error.raw_os_error() == Some(libc::EPERM) {
        return SymlinkError::NotSupported;
    }
    match error.kind() {
        std::io::ErrorKind::AlreadyExists => SymlinkError::AlreadyExists,
        std::io::ErrorKind::PermissionDenied => SymlinkError::NoWritePerms,
        std::io::ErrorKind::ReadOnlyFilesystem => SymlinkError::ReadOnlyFileSystem,
        std::io::ErrorKind::Unsupported => SymlinkError::NotSupported,
        std::io::ErrorKind::NotFound
        | std::io::ErrorKind::NotADirectory
        | std::io::ErrorKind::InvalidInput => path_error(&error).into(),
        _ => unmapped(&error, SymlinkError::Io),
    }
}

pub(super) fn unlink_error(error: std::io::Error) -> UnlinkError {
    match error.kind() {
        std::io::ErrorKind::IsADirectory => UnlinkError::IsADirectory,
        std::io::ErrorKind::PermissionDenied => UnlinkError::NoWritePerms,
        std::io::ErrorKind::ReadOnlyFilesystem => UnlinkError::ReadOnlyFileSystem,
        std::io::ErrorKind::NotFound
        | std::io::ErrorKind::NotADirectory
        | std::io::ErrorKind::InvalidInput => path_error(&error).into(),
        _ => unmapped(&error, UnlinkError::Io),
    }
}

pub(super) fn rmdir_error(error: std::io::Error) -> RmdirError {
    match error.kind() {
        // POSIX permits EEXIST for a non-empty directory.
        std::io::ErrorKind::DirectoryNotEmpty | std::io::ErrorKind::AlreadyExists => {
            RmdirError::NotEmpty
        }
        std::io::ErrorKind::NotADirectory => RmdirError::NotADirectory,
        std::io::ErrorKind::PermissionDenied => RmdirError::NoWritePerms,
        std::io::ErrorKind::ReadOnlyFilesystem => RmdirError::ReadOnlyFileSystem,
        std::io::ErrorKind::ResourceBusy => RmdirError::Busy,
        std::io::ErrorKind::NotFound | std::io::ErrorKind::InvalidInput => {
            path_error(&error).into()
        }
        _ => unmapped(&error, RmdirError::Io),
    }
}

pub(super) fn rename_error(error: std::io::Error) -> RenameError {
    match error.kind() {
        std::io::ErrorKind::NotFound => PathError::NoSuchFileOrDirectory.into(),
        std::io::ErrorKind::PermissionDenied => RenameError::NoWritePerms,
        std::io::ErrorKind::ReadOnlyFilesystem => RenameError::ReadOnlyFileSystem,
        std::io::ErrorKind::CrossesDevices => RenameError::CrossDevice,
        std::io::ErrorKind::DirectoryNotEmpty | std::io::ErrorKind::AlreadyExists => {
            RenameError::NotEmpty
        }
        std::io::ErrorKind::IsADirectory => RenameError::IsADirectory,
        std::io::ErrorKind::NotADirectory => RenameError::NotADirectory,
        std::io::ErrorKind::InvalidInput => RenameError::InvalidArgument,
        std::io::ErrorKind::ResourceBusy => RenameError::Busy,
        _ => unmapped(&error, RenameError::Io),
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
pub(super) fn set_times_error(error: std::io::Error) -> SetTimesError {
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_PRIVILEGE_NOT_HELD,
        ERROR_WRITE_PROTECT,
    };

    match error.raw_os_error().map(i32::cast_unsigned) {
        Some(ERROR_PRIVILEGE_NOT_HELD) => SetTimesError::NotTheOwner,
        Some(ERROR_ACCESS_DENIED) => SetTimesError::AccessNotAllowed,
        Some(ERROR_WRITE_PROTECT) => SetTimesError::ReadOnlyFileSystem,
        Some(ERROR_NOT_SUPPORTED | ERROR_INVALID_FUNCTION) => SetTimesError::NotSupported,
        _ => match error.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => {
                SetTimesError::PathError(path_error(&error))
            }
            _ => unmapped(&error, SetTimesError::Io),
        },
    }
}

pub(super) fn chmod_error(error: std::io::Error) -> ChmodError {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => ChmodError::NotTheOwner,
        std::io::ErrorKind::ReadOnlyFilesystem => ChmodError::ReadOnlyFileSystem,
        _ => unmapped(&error, ChmodError::Io),
    }
}

pub(super) fn sync_error(error: std::io::Error) -> SyncError {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => SyncError::AccessNotAllowed,
        std::io::ErrorKind::Interrupted => SyncError::Interrupted,
        std::io::ErrorKind::Unsupported => SyncError::OperationNotSupported,
        std::io::ErrorKind::StorageFull => SyncError::NoSpace,
        std::io::ErrorKind::QuotaExceeded => SyncError::QuotaExceeded,
        std::io::ErrorKind::InvalidInput => SyncError::NotSyncable,
        std::io::ErrorKind::ReadOnlyFilesystem => SyncError::ReadOnlyFileSystem,
        _ => unmapped(&error, SyncError::Io),
    }
}

#[cfg(unix)]
pub(super) fn chown_error(error: std::io::Error) -> ChownError {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => ChownError::NotTheOwner,
        std::io::ErrorKind::ReadOnlyFilesystem => ChownError::ReadOnlyFileSystem,
        _ => unmapped(&error, ChownError::Io),
    }
}
