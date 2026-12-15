// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-authoritative file operations.

use alloc::{string::String, sync::Arc};
use core::any::Any;
use core::sync::atomic::AtomicUsize;

use litebox_broker_protocol::authority::{Principal, Subject};
use litebox_broker_protocol::fd::{
    FdFileOperation, FdIoTarget, FdResponse, FileAttributeOperation, FileTarget, GuestFd,
};
use litebox_broker_protocol::fs::{
    AccessMasks, DirectoryRecordBudget, DirectoryTransferError, FileAccessMode, FileError,
    FileLockOperation, FileMode, FileOpenFlags, FileSeekWhence, FileStatus, FileStatusFlags,
    MAX_FILE_TRANSFER_SIZE, PathAnchor, ReadDirectoryResponse, Rights, SecurityDescriptorChange,
    SetFileTimes, encode_directory_entries_chunk,
};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::terminal::{TerminalOperation, TerminalResponse};
use litebox_broker_protocol::{ObjectHandle, ProcessId};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use litebox_platform::sync::{RawSyncPrimitivesProvider, RwLock};

use super::OFlags;
use super::backend::Caller;
use super::errors::{
    FileStatusError, MapSharedError, MkdirError, OpenError, PathError, ReadDirError, ReadError,
    RenameError, RmdirError, SeekError, SetSecurityError, SetTimesError, SymlinkError, SyncError,
    TruncateError, UnlinkError, WalkError, WriteError,
};
use super::resolver::{Context, DirAnchor, PathOutcome, Resolver, ResolverEntry};
use super::shared_storage::{SharedFileMapping, SharedMapping};
use crate::descriptor::{Access, AccessError, SecurityChange, SecurityDescriptor};
use crate::object::{ObjectEntry, ObjectRights};
use crate::readiness::{ReadinessRegistration, ReadinessSink, ReadinessSource};
use crate::terminal::TerminalEndpoint;
use crate::{BrokerError, BrokerProcess, Result};

/// Guest-visible result of a broker file operation.
pub type FileResult<T> = core::result::Result<T, FileError>;
type ServiceResult<T> = Result<FileResult<T>>;

/// One broker-owned open file description, shared by all references to it.
#[derive(Clone)]
pub struct File {
    state: Arc<dyn OpenFile>,
    /// Readiness of a file whose reads or writes can fail with `WouldBlock`.
    readiness: Option<Arc<dyn ReadinessSource>>,
    terminal: Option<Arc<dyn TerminalEndpoint>>,
}

impl File {
    pub(crate) fn read(
        &self,
        output: &mut dyn ReadBuffer,
        offset: Option<u64>,
    ) -> ServiceResult<usize> {
        self.state.read(output, offset)
    }

    pub(crate) fn write(
        &self,
        input: &dyn WriteBuffer,
        offset: Option<u64>,
    ) -> ServiceResult<usize> {
        self.state.write(input, offset)
    }

    pub(crate) fn status(&self, process: &BrokerProcess) -> ServiceResult<FileStatus> {
        self.state.handle_status(Caller::new(process))
    }

    pub(crate) fn path(&self, process: &BrokerProcess) -> ServiceResult<String> {
        self.state.handle_path(Caller::new(process))
    }

    pub(crate) fn terminal_control(
        &self,
        operation: TerminalOperation,
    ) -> ServiceResult<TerminalResponse> {
        let Some(terminal) = &self.terminal else {
            return Ok(Err(
                if self.get_status_flags().flags.contains(FileOpenFlags::PATH) {
                    FileError::PathOnly
                } else {
                    FileError::NotTerminal
                },
            ));
        };
        terminal.control(operation)
    }

    pub(crate) fn terminal_access(&self) -> Result<Option<(Arc<dyn TerminalEndpoint>, bool)>> {
        let status = self.get_status_flags();
        if status.flags.contains(FileOpenFlags::PATH) {
            return Err(BrokerError::InvalidRights);
        }
        Ok(self
            .terminal
            .clone()
            .map(|terminal| (terminal, readable(status.access))))
    }

    pub(crate) fn get_status_flags(&self) -> FileStatusFlags {
        self.state.get_status_flags()
    }

    /// Fails with [`BrokerError::InvalidRights`] for a file opened only for path-based operations.
    pub(crate) fn set_status_flags(&self, mask: FileOpenFlags, flags: FileOpenFlags) -> Result<()> {
        self.state.set_status_flags(mask, flags)
    }

    /// Returns a registration that publishes this file's readiness changes through
    /// `readiness_sink` for `handle` until it drops, or `None` if its reads and writes always make
    /// progress.
    pub(crate) fn watch(
        &self,
        handle: ObjectHandle,
        readiness_sink: &Arc<dyn ReadinessSink>,
    ) -> Result<Option<ReadinessRegistration>> {
        let Some(source) = &self.readiness else {
            return Ok(None);
        };
        let registration = ReadinessRegistration::new(handle, Arc::clone(readiness_sink));
        source.watch(&registration)?;
        Ok(Some(registration))
    }

    /// Publishes this file's later readiness changes through `registration` until every clone of
    /// it drops, failing with `UnsupportedOperation` if its reads and writes always make progress.
    pub(crate) fn add_watcher(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.readiness
            .as_ref()
            .ok_or(BrokerError::UnsupportedOperation)?
            .watch(registration)
    }

    /// Returns this file's readiness, if its reads or writes can fail with `WouldBlock`.
    pub(crate) fn readiness(&self) -> Result<ReadinessFlags> {
        self.readiness
            .as_ref()
            .map(|source| source.readiness())
            .ok_or(BrokerError::InvalidRights)
    }
}

/// A file held with the rights of the reference it came from, if any. A file held directly by
/// pathname has no extra restriction. Reference rights are independent of the description's
/// access mode: an O_WRONLY open can still carry broker WAIT rights.
#[derive(Clone)]
pub struct HeldFile {
    pub(crate) file: File,
    pub(super) rights: ObjectRights,
}

/// An object retained while the resolver follows a procfs link.
pub struct HeldObject(Held);

enum Held {
    File(HeldFile),
    Other {
        object: Arc<spin::RwLock<ObjectEntry>>,
        rights: ObjectRights,
    },
}

impl HeldObject {
    pub(super) fn from_file(file: HeldFile) -> Self {
        Self(Held::File(file))
    }

    pub(super) fn from_object(
        object: Arc<spin::RwLock<ObjectEntry>>,
        rights: ObjectRights,
    ) -> Self {
        let file = object.read().as_file().ok().cloned();
        file.map_or_else(
            || Self(Held::Other { object, rights }),
            |file| Self::from_file(HeldFile { file, rights }),
        )
    }

    pub(super) fn directory(&self) -> Option<&HeldFile> {
        match &self.0 {
            Held::File(held) if held.file.state.is_directory() => Some(held),
            _ => None,
        }
    }

    pub(super) fn path(&self, caller: Caller<'_>) -> ServiceResult<String> {
        match &self.0 {
            Held::File(held) if held.rights.is_empty() => Err(BrokerError::InvalidRights),
            Held::File(held) => held.file.state.handle_path(caller),
            Held::Other { object, .. } => Ok(Ok(String::from(object.read().non_file_path()?))),
        }
    }

    /// The held object's status, with whether it is on a read-only filesystem.
    fn access_status(&self, caller: Caller<'_>) -> ServiceResult<(FileStatus, bool)> {
        match &self.0 {
            Held::File(held) if held.rights.is_empty() => Ok(Err(FileError::AccessNotAllowed)),
            Held::File(held) => Ok(held
                .file
                .state
                .handle_status(caller)?
                .map(|status| (status, held.file.state.read_only()))),
            Held::Other { object, .. } => Ok(Ok((non_file_status(&object.read(), caller)?, false))),
        }
    }

    fn reopen(
        &self,
        context: Context<'_>,
        flags: OFlags,
        required: ObjectRights,
        controlling_terminal: &dyn Fn() -> Option<Arc<dyn TerminalEndpoint>>,
    ) -> ServiceResult<HeldFile> {
        match &self.0 {
            Held::File(held) if !held.rights.contains(required) => {
                Ok(Err(FileError::AccessNotAllowed))
            }
            Held::File(held) => Ok(held
                .file
                .state
                .reopen(context, flags, controlling_terminal)?
                .map(|file| HeldFile {
                    file,
                    rights: held.rights,
                })),
            Held::Other { object, rights } => {
                if flags.contains(OFlags::PATH) && !rights.contains(required) {
                    return Ok(Err(FileError::AccessNotAllowed));
                }
                let object = object.read();
                let inode = PathOnlyObject {
                    status: non_file_status(&object, context.caller())?,
                    path: object.non_file_path()?,
                };
                Ok(inode.open(flags).map(|file| HeldFile {
                    file,
                    rights: *rights,
                }))
            }
        }
    }
}

fn non_file_status(object: &ObjectEntry, caller: Caller<'_>) -> Result<FileStatus> {
    let process = caller.process().ok_or(BrokerError::Internal)?;
    object.non_file_status(&process.core().file_service)
}

impl ObjectEntry {
    fn as_file(&self) -> Result<&File> {
        match self {
            Self::File(file) => Ok(file),
            _ => Err(BrokerError::InvalidRights),
        }
    }
}

#[derive(Clone, Copy)]
enum DirectoryReadMode {
    List(u64),
    Cursor(DirectoryRecordBudget),
}

trait OpenFile: Send + Sync {
    fn is_directory(&self) -> bool;
    fn reopen(
        &self,
        context: Context<'_>,
        flags: OFlags,
        controlling_terminal: &dyn Fn() -> Option<Arc<dyn TerminalEndpoint>>,
    ) -> ServiceResult<File>;
    fn read(&self, output: &mut dyn ReadBuffer, offset: Option<u64>) -> ServiceResult<usize>;
    fn write(&self, input: &dyn WriteBuffer, offset: Option<u64>) -> ServiceResult<usize>;
    fn seek(&self, offset: i64, whence: FileSeekWhence) -> ServiceResult<u64>;
    fn truncate(&self, length: u64) -> ServiceResult<()>;
    fn sync(&self, data_only: bool) -> ServiceResult<()>;
    fn map_shared(&self) -> ServiceResult<SharedMapping>;
    fn lock(self: Arc<Self>, operation: FileLockOperation) -> ServiceResult<()>;
    fn read_directory(
        &self,
        caller: Caller<'_>,
        output: &mut dyn ReadBuffer,
        mode: DirectoryReadMode,
    ) -> ServiceResult<ReadDirectoryResponse>;
    fn handle_status(&self, caller: Caller<'_>) -> ServiceResult<FileStatus>;
    /// Whether the open object is on a read-only filesystem.
    fn read_only(&self) -> bool;
    fn handle_path(&self, caller: Caller<'_>) -> ServiceResult<String>;
    fn get_status_flags(&self) -> FileStatusFlags;
    fn set_status_flags(&self, mask: FileOpenFlags, flags: FileOpenFlags) -> Result<()>;
    fn set_times(&self, context: Context<'_>, times: &SetFileTimes) -> ServiceResult<()>;
    fn set_security_handle(
        &self,
        context: Context<'_>,
        change: SecurityChange,
    ) -> ServiceResult<()>;
    fn as_any(&self) -> &dyn Any;
}

// Retain inode metadata rather than an I/O endpoint: an O_PATH descriptor must not keep a
// pipe end or socket open. Broker non-file inode metadata is currently immutable.
#[derive(Clone, Copy)]
struct PathOnlyObject {
    status: FileStatus,
    path: &'static str,
}

impl PathOnlyObject {
    fn open(self, flags: OFlags) -> FileResult<File> {
        if flags.contains(OFlags::DIRECTORY) {
            return Err(FileError::ComponentNotDirectory);
        }
        if !flags.contains(OFlags::PATH) {
            // XXX: Reopening pipes for I/O needs an independent endpoint description.
            // Linux does not reopen sockets or anonymous inodes for I/O either.
            return Err(FileError::NoSuchDevice);
        }
        Ok(File {
            state: Arc::new(self),
            readiness: None,
            terminal: None,
        })
    }
}

impl OpenFile for PathOnlyObject {
    fn is_directory(&self) -> bool {
        false
    }

    fn reopen(
        &self,
        _context: Context<'_>,
        flags: OFlags,
        _controlling_terminal: &dyn Fn() -> Option<Arc<dyn TerminalEndpoint>>,
    ) -> ServiceResult<File> {
        Ok(self.open(flags))
    }

    fn read(&self, _output: &mut dyn ReadBuffer, _offset: Option<u64>) -> ServiceResult<usize> {
        Ok(Err(FileError::AccessNotAllowed))
    }

    fn write(&self, _input: &dyn WriteBuffer, _offset: Option<u64>) -> ServiceResult<usize> {
        Ok(Err(FileError::AccessNotAllowed))
    }

    fn seek(&self, _offset: i64, _whence: FileSeekWhence) -> ServiceResult<u64> {
        Ok(Err(FileError::AccessNotAllowed))
    }

    fn truncate(&self, _length: u64) -> ServiceResult<()> {
        Ok(Err(FileError::AccessNotAllowed))
    }

    fn sync(&self, _data_only: bool) -> ServiceResult<()> {
        Ok(Err(FileError::PathOnly))
    }

    fn map_shared(&self) -> ServiceResult<SharedMapping> {
        Ok(Err(FileError::PathOnly))
    }

    fn lock(self: Arc<Self>, _operation: FileLockOperation) -> ServiceResult<()> {
        Ok(Err(FileError::PathOnly))
    }

    fn read_directory(
        &self,
        _caller: Caller<'_>,
        _output: &mut dyn ReadBuffer,
        _mode: DirectoryReadMode,
    ) -> ServiceResult<ReadDirectoryResponse> {
        Ok(Err(FileError::AccessNotAllowed))
    }

    fn handle_status(&self, _caller: Caller<'_>) -> ServiceResult<FileStatus> {
        Ok(Ok(self.status))
    }

    fn read_only(&self) -> bool {
        false
    }

    fn handle_path(&self, _caller: Caller<'_>) -> ServiceResult<String> {
        Ok(Ok(String::from(self.path)))
    }

    fn get_status_flags(&self) -> FileStatusFlags {
        FileStatusFlags {
            access: FileAccessMode::ReadOnly,
            flags: FileOpenFlags::PATH,
        }
    }

    fn set_status_flags(&self, _mask: FileOpenFlags, _flags: FileOpenFlags) -> Result<()> {
        Err(BrokerError::InvalidRights)
    }

    fn set_times(&self, _context: Context<'_>, _times: &SetFileTimes) -> ServiceResult<()> {
        Ok(Err(FileError::NotSupported))
    }

    fn set_security_handle(
        &self,
        _context: Context<'_>,
        change: SecurityChange,
    ) -> ServiceResult<()> {
        Ok(if change.access.is_some() {
            Err(FileError::PathOnly)
        } else {
            non_file_chown(change.owner, change.group)
        })
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

struct ResolverFile<Platform: RawSyncPrimitivesProvider, Backend: super::backend::Backend> {
    // Shared access lets status and other operations proceed during position-independent I/O.
    entry: RwLock<Platform, ResolverEntry<Backend>>,
    resolver: Arc<Resolver<Platform, Backend>>,
}

mod private {
    use super::{
        Any, Arc, AtomicUsize, BrokerError, Context, DirAnchor, File, FileAccessMode, FileMode,
        FileOpenFlags, FileStatus, HeldFile, SecurityChange, ServiceResult, String,
        TerminalEndpoint,
    };

    // `Any` lets an open file find whether the service of the process using it is a view of its own.
    pub trait Service: Any + Send + Sync {
        fn object_anchor(&self, _file: &File) -> super::Result<DirAnchor> {
            Err(BrokerError::InvalidRights)
        }

        /// Copy the mount layout without duplicating the filesystems or their locks.
        fn copy_mount_view(&self) -> crate::Result<Arc<dyn super::FileService>> {
            Err(BrokerError::UnsupportedOperation)
        }

        /// Opens `path`, binding a file that refers to the opener's controlling terminal to
        /// `controlling_terminal()`.
        #[expect(
            clippy::too_many_arguments,
            reason = "one parameter per open request field, plus the terminal binding"
        )]
        fn open(
            self: Arc<Self>,
            _directory: Option<&File>,
            _path: &str,
            _context: Context<'_>,
            _access: FileAccessMode,
            _flags: FileOpenFlags,
            _mode: FileMode,
            _controlling_terminal: &dyn Fn() -> Option<Arc<dyn TerminalEndpoint>>,
        ) -> ServiceResult<HeldFile> {
            Err(BrokerError::UnsupportedOperation)
        }

        /// The status of the object `path` names, with whether it is on a read-only filesystem.
        fn path_status(
            &self,
            _directory: Option<&File>,
            _path: &str,
            _context: Context<'_>,
            _follow_symlinks: bool,
        ) -> ServiceResult<(FileStatus, bool)> {
            Err(BrokerError::UnsupportedOperation)
        }

        fn read_link(
            &self,
            _directory: Option<&File>,
            _path: &str,
            _context: Context<'_>,
        ) -> ServiceResult<String> {
            Err(BrokerError::UnsupportedOperation)
        }

        fn set_security(
            &self,
            _directory: Option<&File>,
            _path: &str,
            _context: Context<'_>,
            _follow_symlinks: bool,
            _change: SecurityChange,
        ) -> ServiceResult<()> {
            Err(BrokerError::UnsupportedOperation)
        }

        fn unlink(
            &self,
            _directory: Option<&File>,
            _path: &str,
            _context: Context<'_>,
        ) -> ServiceResult<()> {
            Err(BrokerError::UnsupportedOperation)
        }

        fn rename(
            &self,
            _old_directory: Option<&File>,
            _old_path: &str,
            _new_directory: Option<&File>,
            _new_path: &str,
            _context: Context<'_>,
        ) -> ServiceResult<()> {
            Err(BrokerError::UnsupportedOperation)
        }

        fn mkdir(
            &self,
            _directory: Option<&File>,
            _path: &str,
            _context: Context<'_>,
            _mode: FileMode,
        ) -> ServiceResult<()> {
            Err(BrokerError::UnsupportedOperation)
        }

        fn mount_in_mem(&self, _path: &str, _context: Context<'_>) -> ServiceResult<()> {
            Err(BrokerError::UnsupportedOperation)
        }

        /// See `Resolver::bind_mount`.
        fn bind_mount(
            &self,
            _source: &str,
            _target: &str,
            _context: Context<'_>,
        ) -> ServiceResult<()> {
            Err(BrokerError::UnsupportedOperation)
        }

        /// See `Resolver::with_rerooted_view`.
        fn with_rerooted_view(
            &self,
            _source: &str,
            _target: &str,
            _context: Context<'_>,
            _install: &mut dyn FnMut(Arc<dyn super::FileService>) -> ServiceResult<()>,
        ) -> ServiceResult<()> {
            Err(BrokerError::UnsupportedOperation)
        }

        /// The processes whose mount view this is, if counted.
        fn members(&self) -> Option<&AtomicUsize> {
            None
        }

        fn symlink(
            &self,
            _target: &str,
            _directory: Option<&File>,
            _linkpath: &str,
            _context: Context<'_>,
        ) -> ServiceResult<()> {
            Err(BrokerError::UnsupportedOperation)
        }

        fn rmdir(
            &self,
            _directory: Option<&File>,
            _path: &str,
            _context: Context<'_>,
        ) -> ServiceResult<()> {
            Err(BrokerError::UnsupportedOperation)
        }
    }
}

/// Object-safe filesystem used for a broker process's path operations and opens.
///
/// Implementations are sealed so every broker-owned open state is created and interpreted by
/// broker core. Construct a [`Resolver`] for a real fs, or use
/// [`UnsupportedFileService`] when opens and path operations are intentionally unavailable.
pub trait FileService: private::Service {}

impl<Service: private::Service> FileService for Service {}

/// A file service that rejects opens and path operations.
///
/// This does not disable operations on open file handles transferred from another process;
/// they remain subject to the receiver's handle rights.
pub struct UnsupportedFileService;

impl private::Service for UnsupportedFileService {}

impl<Platform, Backend> Resolver<Platform, Backend>
where
    Backend: super::backend::Backend + 'static,
    Platform: RawSyncPrimitivesProvider,
{
    // Take an independent snapshot before looking up another anchor (possibly a dup of
    // the same file). No open-description lock is held during the pathname walk.
    fn directory_anchor(&self, directory: Option<&File>) -> Result<Option<DirAnchor>> {
        directory
            .map(|file| private::Service::object_anchor(self, file))
            .transpose()
    }

    fn opened_file(self: Arc<Self>, entry: ResolverEntry<Backend>) -> File {
        let readiness = self.readiness_source(&entry);
        let terminal = self.terminal(&entry);
        File {
            state: Arc::new(ResolverFile {
                entry: RwLock::new(entry),
                resolver: self,
            }),
            readiness,
            terminal,
        }
    }
}

impl<Platform, Backend> private::Service for Resolver<Platform, Backend>
where
    Backend: super::backend::Backend + 'static,
    Platform: RawSyncPrimitivesProvider,
{
    fn object_anchor(&self, file: &File) -> Result<DirAnchor> {
        if file.state.as_any().is::<PathOnlyObject>() {
            return Ok(DirAnchor::NON_DIRECTORY);
        }
        let state = file
            .state
            .as_any()
            .downcast_ref::<ResolverFile<Platform, Backend>>()
            .ok_or(BrokerError::InvalidRights)?;
        let entry = state.entry.read();
        // Later lookups use this view's mounts, but only if it shares the held object.
        if state.shares_object(self, &entry) {
            Ok(entry.anchor())
        } else {
            Err(BrokerError::InvalidRights)
        }
    }

    fn copy_mount_view(&self) -> Result<Arc<dyn FileService>> {
        let copy = Resolver::copy_mount_view(self).ok_or(BrokerError::UnsupportedOperation)?;
        Ok(Arc::new(copy))
    }

    fn open(
        self: Arc<Self>,
        directory: Option<&File>,
        path: &str,
        context: Context<'_>,
        access: FileAccessMode,
        flags: FileOpenFlags,
        mode: FileMode,
        controlling_terminal: &dyn Fn() -> Option<Arc<dyn TerminalEndpoint>>,
    ) -> ServiceResult<HeldFile> {
        let oflags = open_flags(access, flags)?;
        let context = context.with_service(&*self);
        match self.open_entry(
            context,
            self.directory_anchor(directory)?,
            path,
            oflags,
            mode & FileMode::SUPPORTED,
        ) {
            Ok(PathOutcome::Value(entry)) => Ok(self
                .bind_terminal(entry, controlling_terminal)
                .map(|entry| HeldFile {
                    file: self.opened_file(entry),
                    rights: ObjectRights::all(),
                })
                .map_err(file_open_error)),
            Ok(PathOutcome::Object(object)) => object.reopen(
                context,
                oflags,
                open_required_rights(access, flags)?,
                controlling_terminal,
            ),
            Err(error) => Ok(Err(file_open_error(error))),
        }
    }

    fn path_status(
        &self,
        directory: Option<&File>,
        path: &str,
        context: Context<'_>,
        follow_symlinks: bool,
    ) -> ServiceResult<(FileStatus, bool)> {
        let (mut status, read_only) = match self.status_or_held(
            context.with_service(self),
            self.directory_anchor(directory)?,
            path,
            follow_symlinks,
        ) {
            Ok(PathOutcome::Value(value)) => value,
            Ok(PathOutcome::Object(object)) => return object.access_status(context.caller()),
            Err(error) => return Ok(Err(file_status_error(error))),
        };
        mask_status_mode(&mut status);
        Ok(Ok((status, read_only)))
    }

    fn read_link(
        &self,
        directory: Option<&File>,
        path: &str,
        context: Context<'_>,
    ) -> ServiceResult<String> {
        Ok(Resolver::read_link(
            self,
            context.with_service(self),
            self.directory_anchor(directory)?,
            path,
        )
        .map_err(file_walk_error))
    }

    fn set_security(
        &self,
        directory: Option<&File>,
        path: &str,
        context: Context<'_>,
        follow_symlinks: bool,
        change: SecurityChange,
    ) -> ServiceResult<()> {
        Ok(Resolver::set_security(
            self,
            context.with_service(self),
            self.directory_anchor(directory)?,
            path,
            follow_symlinks,
            change,
        )
        .map_err(file_set_security_error))
    }

    fn unlink(
        &self,
        directory: Option<&File>,
        path: &str,
        context: Context<'_>,
    ) -> ServiceResult<()> {
        Ok(Resolver::unlink(
            self,
            context.with_service(self),
            self.directory_anchor(directory)?,
            path,
        )
        .map_err(file_unlink_error))
    }

    fn rename(
        &self,
        old_directory: Option<&File>,
        old_path: &str,
        new_directory: Option<&File>,
        new_path: &str,
        context: Context<'_>,
    ) -> ServiceResult<()> {
        Ok(Resolver::rename(
            self,
            context.with_service(self),
            self.directory_anchor(old_directory)?,
            old_path,
            self.directory_anchor(new_directory)?,
            new_path,
        )
        .map_err(file_rename_error))
    }

    fn mkdir(
        &self,
        directory: Option<&File>,
        path: &str,
        context: Context<'_>,
        mode: FileMode,
    ) -> ServiceResult<()> {
        Ok(Resolver::mkdir(
            self,
            context.with_service(self),
            self.directory_anchor(directory)?,
            path,
            mode & FileMode::SUPPORTED,
        )
        .map_err(file_mkdir_error))
    }

    fn mount_in_mem(&self, path: &str, context: Context<'_>) -> ServiceResult<()> {
        Ok(Resolver::mount_in_mem(
            self,
            context.with_service(self),
            path,
        ))
    }

    fn bind_mount(&self, source: &str, target: &str, context: Context<'_>) -> ServiceResult<()> {
        Ok(Resolver::bind_mount(
            self,
            context.with_service(self),
            source,
            target,
        ))
    }

    fn with_rerooted_view(
        &self,
        source: &str,
        target: &str,
        context: Context<'_>,
        install: &mut dyn FnMut(Arc<dyn FileService>) -> ServiceResult<()>,
    ) -> ServiceResult<()> {
        Resolver::with_rerooted_view(self, context.with_service(self), source, target, |view| {
            install(Arc::new(view))
        })
        .unwrap_or_else(|error| Ok(Err(error)))
    }

    fn members(&self) -> Option<&AtomicUsize> {
        Some(&self.members)
    }

    fn symlink(
        &self,
        target: &str,
        directory: Option<&File>,
        linkpath: &str,
        context: Context<'_>,
    ) -> ServiceResult<()> {
        Ok(Resolver::symlink(
            self,
            context.with_service(self),
            target,
            self.directory_anchor(directory)?,
            linkpath,
        )
        .map_err(file_symlink_error))
    }

    fn rmdir(
        &self,
        directory: Option<&File>,
        path: &str,
        context: Context<'_>,
    ) -> ServiceResult<()> {
        Ok(Resolver::rmdir(
            self,
            context.with_service(self),
            self.directory_anchor(directory)?,
            path,
        )
        .map_err(file_rmdir_error))
    }
}

impl<Platform, Backend> ResolverFile<Platform, Backend>
where
    Backend: super::backend::Backend,
    Platform: RawSyncPrimitivesProvider,
{
    fn shares_object(
        &self,
        view: &Resolver<Platform, Backend>,
        entry: &ResolverEntry<Backend>,
    ) -> bool {
        core::ptr::eq(Arc::as_ptr(&self.resolver), view)
            || view.shares_object(&self.resolver, entry)
    }

    /// The resolver whose mounts apply to an open entry for a process whose file service is
    /// `view`: that service if `shares` accepts it, so the results agree with its lookups (see
    /// `directory_anchor`), and otherwise the opener's.
    fn resolver_for<'a>(
        &'a self,
        view: Option<&'a dyn FileService>,
        shares: impl FnOnce(&Resolver<Platform, Backend>) -> bool,
    ) -> &'a Resolver<Platform, Backend> {
        view.and_then(|view| (view as &dyn Any).downcast_ref::<Resolver<Platform, Backend>>())
            .filter(|view| shares(view))
            .unwrap_or(&self.resolver)
    }

    /// Runs `change` on the open entry through the caller's resolver when it shares both the
    /// object and the anchor the entry was opened from, since changing metadata may walk to it.
    fn change_metadata<T>(
        &self,
        caller: Caller<'_>,
        change: impl FnOnce(&Resolver<Platform, Backend>, &ResolverEntry<Backend>) -> T,
    ) -> Result<T> {
        let view = caller_view(caller)?;
        let entry = self.entry.read();
        let resolver = self.resolver_for(view.as_deref(), |view| {
            view.shares_object(&self.resolver, &entry) && view.shares_anchor(&self.resolver, &entry)
        });
        Ok(change(resolver, &entry))
    }
}

/// The file service of the process `caller`, if any. Fails with [`BrokerError::PeerClosed`] if
/// that process has exited.
fn caller_view(caller: Caller<'_>) -> Result<Option<Arc<dyn FileService>>> {
    caller
        .process()
        .map(BrokerProcess::file_service)
        .transpose()
}

impl<Platform, Backend> OpenFile for ResolverFile<Platform, Backend>
where
    Backend: super::backend::Backend,
    Platform: RawSyncPrimitivesProvider,
{
    fn is_directory(&self) -> bool {
        self.entry.read().is_directory()
    }

    fn reopen(
        &self,
        context: Context<'_>,
        flags: OFlags,
        controlling_terminal: &dyn Fn() -> Option<Arc<dyn TerminalEndpoint>>,
    ) -> ServiceResult<File> {
        let reopened = self.resolver.reopen(context, &self.entry.read(), flags);
        Ok(reopened
            .and_then(|entry| self.resolver.bind_terminal(entry, controlling_terminal))
            .map(|entry| Arc::clone(&self.resolver).opened_file(entry))
            .map_err(file_open_error))
    }

    fn read(&self, output: &mut dyn ReadBuffer, offset: Option<u64>) -> ServiceResult<usize> {
        let Ok(offset) = checked_offset(offset, output.len()) else {
            return Ok(Err(FileError::InvalidOffset));
        };
        let entry = self.entry.read();
        let nonblocking = entry.is_nonblocking();
        let read = if offset.is_some() || !entry.uses_position() {
            if entry.is_path_only() {
                return Ok(Err(FileError::AccessNotAllowed));
            }
            self.resolver
                .read_without_position_update(&entry, output, offset)
                .map(|(read, _)| read)
        } else {
            drop(entry);
            let mut entry = self.entry.write();
            if entry.is_path_only() {
                return Ok(Err(FileError::AccessNotAllowed));
            }
            self.resolver.read(&mut entry, output, offset)
        };
        let read = match read {
            Ok(read) => read,
            Err(ReadError::WouldBlock) => return Err(BrokerError::would_block(nonblocking)),
            Err(ReadError::Broker(error)) => return Err(error),
            Err(error) => return Ok(Err(file_read_error(error))),
        };
        if read > output.len() {
            return Err(BrokerError::Internal);
        }
        Ok(Ok(read))
    }

    fn write(&self, input: &dyn WriteBuffer, offset: Option<u64>) -> ServiceResult<usize> {
        let Ok(offset) = checked_offset(offset, input.len()) else {
            return Ok(Err(FileError::InvalidOffset));
        };
        let entry = self.entry.read();
        let nonblocking = entry.is_nonblocking();
        let written = if offset.is_some() || !entry.uses_position() {
            if entry.is_path_only() {
                return Ok(Err(FileError::AccessNotAllowed));
            }
            self.resolver
                .write_without_position_update(&entry, input, offset)
                .map(|(written, _)| written)
        } else {
            drop(entry);
            let mut entry = self.entry.write();
            if entry.is_path_only() {
                return Ok(Err(FileError::AccessNotAllowed));
            }
            self.resolver.write(&mut entry, input, offset)
        };
        let written = match written {
            Ok(written) => written,
            Err(WriteError::WouldBlock) => return Err(BrokerError::would_block(nonblocking)),
            Err(WriteError::Broker(error)) => return Err(error),
            Err(error) => return Ok(Err(file_write_error(error))),
        };
        if written > input.len() {
            return Err(BrokerError::Internal);
        }
        Ok(Ok(written))
    }

    fn seek(&self, offset: i64, whence: FileSeekWhence) -> ServiceResult<u64> {
        let Ok(offset) = isize::try_from(offset) else {
            return Ok(Err(FileError::InvalidOffset));
        };
        let entry = self.entry.read();
        let seek = if entry.uses_position() || entry.is_directory() {
            drop(entry);
            let mut entry = self.entry.write();
            if entry.is_path_only() {
                return Ok(Err(FileError::AccessNotAllowed));
            }
            self.resolver.seek(&mut entry, offset, whence)
        } else {
            if entry.is_path_only() {
                return Ok(Err(FileError::AccessNotAllowed));
            }
            Resolver::<Platform, Backend>::seek_without_position_update(&entry)
        };
        let offset = match seek {
            Ok(offset) => offset,
            Err(error) => return Ok(Err(file_seek_error(error))),
        };
        Ok(Ok(u64::try_from(offset).map_err(|_| BrokerError::Internal)?))
    }

    fn truncate(&self, length: u64) -> ServiceResult<()> {
        let Ok(length) = usize::try_from(length) else {
            return Ok(Err(FileError::InvalidOffset));
        };
        let entry = self.entry.read();
        if entry.is_path_only() {
            return Ok(Err(FileError::AccessNotAllowed));
        }
        Ok(self
            .resolver
            .truncate_without_position_update(&entry, length)
            .map_err(file_truncate_error))
    }

    fn sync(&self, data_only: bool) -> ServiceResult<()> {
        let entry = self.entry.read();
        Ok(self
            .resolver
            .sync(&entry, data_only)
            .map_err(file_sync_error))
    }

    fn map_shared(&self) -> ServiceResult<SharedMapping> {
        let entry = self.entry.read();
        Ok(self
            .resolver
            .map_shared(&entry)
            .map_err(file_map_shared_error))
    }

    fn lock(self: Arc<Self>, operation: FileLockOperation) -> ServiceResult<()> {
        let entry = self.entry.read();
        if entry.is_path_only() {
            return Ok(Err(FileError::PathOnly));
        }
        let owner = Arc::downgrade(&self);
        Ok(self
            .resolver
            .lock(&entry, owner, operation)?
            .map_err(file_status_error))
    }

    fn read_directory(
        &self,
        caller: Caller<'_>,
        output: &mut dyn ReadBuffer,
        mode: DirectoryReadMode,
    ) -> ServiceResult<ReadDirectoryResponse> {
        // Cursor reads select, transfer, and advance under the same lock as seek and other
        // cursor reads; listings only need shared access.
        let view = caller_view(caller)?;
        let read_guard;
        let mut write_guard = None;
        let entry = match mode {
            DirectoryReadMode::List(_) => {
                read_guard = self.entry.read();
                &*read_guard
            }
            DirectoryReadMode::Cursor(_) => &**write_guard.insert(self.entry.write()),
        };
        if entry.is_path_only() {
            return Ok(Err(FileError::AccessNotAllowed));
        }
        if !entry.allows_read() {
            return Ok(Err(FileError::NotForReading));
        }
        let mut entries = match self
            .resolver_for(view.as_deref(), |view| {
                view.shares_object(&self.resolver, entry)
            })
            .read_dir(caller, entry)
        {
            Ok(entries) => entries,
            Err(error) => return Ok(Err(file_read_directory_error(error))),
        };
        let (start, end, first_index) = match mode {
            DirectoryReadMode::List(index) => {
                let Ok(start) = usize::try_from(index) else {
                    return Ok(Err(FileError::InvalidOffset));
                };
                (start.min(entries.len()), entries.len(), index)
            }
            DirectoryReadMode::Cursor(budget) => {
                // XXX: Page through the backend directly instead of sorting a fresh listing.
                entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));
                let start = entry.directory_after_name.as_ref().map_or_else(
                    || entry.position.min(entries.len()),
                    |last| entries.partition_point(|entry| entry.name <= *last),
                );
                let mut remaining = budget.capacity as usize;
                let count = entries[start..]
                    .iter()
                    .take_while(|entry| {
                        let Some(rest) = budget
                            .record_size(entry.name.len())
                            .and_then(|len| remaining.checked_sub(len))
                        else {
                            return false;
                        };
                        remaining = rest;
                        true
                    })
                    .count();
                if count == 0 && start != entries.len() {
                    return Ok(Err(FileError::InvalidArgument));
                }
                (start, start + count, entry.position as u64)
            }
        };
        let (payload, next_index) =
            match encode_directory_entries_chunk(&entries[..end], start, output.len()) {
                Ok(page) => page,
                Err(DirectoryTransferError::OutOfMemory) => return Err(BrokerError::OutOfMemory),
                Err(DirectoryTransferError::Payload(_)) => return Ok(Err(FileError::Io)),
                Err(_) => return Err(BrokerError::Internal),
            };
        let cursor = matches!(mode, DirectoryReadMode::Cursor(_));
        let transferred_end = next_index.map_or(end, |index| usize::try_from(index).unwrap());
        let advance = if cursor && transferred_end > start {
            let Some(position) = entry.position.checked_add(transferred_end - start) else {
                return Ok(Err(FileError::InvalidOffset));
            };
            Some(position)
        } else {
            None
        };
        output.copy_from_slice_at(0, &payload)?;
        if let Some(position) = advance {
            let entry = write_guard
                .as_mut()
                .expect("cursor reads hold the write lock");
            entry.position = position;
            entry.directory_after_name =
                Some(core::mem::take(&mut entries[transferred_end - 1].name));
        }
        Ok(Ok(ReadDirectoryResponse {
            length: u32::try_from(payload.len()).expect("bounded by the shared buffer"),
            first_index,
            next_index: if cursor { None } else { next_index },
        }))
    }

    fn handle_status(&self, caller: Caller<'_>) -> ServiceResult<FileStatus> {
        let entry = self.entry.read();
        let mut status = match self.resolver.handle_status(caller, &entry) {
            Ok(status) => status,
            Err(error) => return Ok(Err(file_status_error(error))),
        };
        mask_status_mode(&mut status);
        Ok(Ok(status))
    }

    fn read_only(&self) -> bool {
        self.entry.read().read_only()
    }

    fn handle_path(&self, caller: Caller<'_>) -> ServiceResult<String> {
        let view = caller_view(caller)?;
        let entry = self.entry.read();
        let anchor_view = self.resolver_for(view.as_deref(), |view| {
            view.shares_anchor(&self.resolver, &entry)
        });
        Ok(self
            .resolver_for(view.as_deref(), |view| self.shares_object(view, &entry))
            .handle_path(caller, &entry, anchor_view)
            .map_err(file_walk_error))
    }

    fn get_status_flags(&self) -> FileStatusFlags {
        let entry = self.entry.read();
        let access = match (entry.allows_read(), entry.allows_write()) {
            (true, true) => FileAccessMode::ReadWrite,
            (false, true) => FileAccessMode::WriteOnly,
            _ => FileAccessMode::ReadOnly,
        };
        let mut flags = FileOpenFlags::NONE;
        for (set, flag) in [
            (entry.is_nonblocking(), FileOpenFlags::NONBLOCKING),
            (entry.is_append(), FileOpenFlags::APPEND),
            (entry.is_path_only(), FileOpenFlags::PATH),
        ] {
            if set {
                flags = flags | flag;
            }
        }
        FileStatusFlags { access, flags }
    }

    fn set_status_flags(&self, mask: FileOpenFlags, flags: FileOpenFlags) -> Result<()> {
        let mut entry = self.entry.write();
        if entry.is_path_only() {
            return Err(BrokerError::InvalidRights);
        }
        if mask.contains(FileOpenFlags::NONBLOCKING) {
            entry.set_nonblocking(flags.contains(FileOpenFlags::NONBLOCKING));
        }
        if mask.contains(FileOpenFlags::APPEND) {
            entry.set_append(flags.contains(FileOpenFlags::APPEND));
        }
        Ok(())
    }

    fn set_times(&self, context: Context<'_>, times: &SetFileTimes) -> ServiceResult<()> {
        self.change_metadata(context.caller(), |resolver, entry| {
            resolver
                .set_times(context, entry, times)
                .map_err(file_set_times_error)
        })
    }

    fn set_security_handle(
        &self,
        context: Context<'_>,
        change: SecurityChange,
    ) -> ServiceResult<()> {
        self.change_metadata(context.caller(), |resolver, entry| {
            resolver
                .set_security_handle(context, entry, change)
                .map_err(file_set_security_error)
        })
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Opens a path and installs its broker-owned open state in `process`, resolving a relative
/// `path` from `directory`. `directory` must be given exactly when `path` is relative.
///
/// If reads or writes of the file can fail with [`BrokerError::WouldBlock`], the new reference
/// publishes the file's readiness through `readiness_sink`. A file that refers to the opener's
/// controlling terminal refers to the controlling terminal of `process`'s session. Unless `flags`
/// contain [`FileOpenFlags::NO_CONTROLLING_TERMINAL`], opening a terminal for reading makes it the
/// controlling terminal of the session that `process` leads, if that session has none and the
/// terminal controls no other session.
#[expect(
    clippy::too_many_arguments,
    reason = "one parameter per open request field, plus the readiness sink"
)]
pub fn open(
    process: &BrokerProcess,
    directory: impl Into<PathAnchor>,
    path: &str,
    subject: ObjectHandle,
    access: FileAccessMode,
    flags: FileOpenFlags,
    mode: FileMode,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> Result<FileResult<ObjectHandle>> {
    let rights = process.require_object_rights(open_required_rights(access, flags)?)?;
    let subject = process.subject(subject)?;
    with_path_anchor(process, directory, path, |directory| {
        let mut reference = process.reserve_object_reference(rights)?;
        let HeldFile { file, rights } = match process.file_service()?.open(
            directory,
            path,
            Context::new(&subject, Caller::new(process)),
            access,
            flags,
            mode,
            &|| crate::process_group::controlling_terminal(process),
        )? {
            Ok(file) => file,
            Err(error) => return Ok(Err(error)),
        };
        let readiness = file.watch(reference.handle(), readiness_sink)?;
        let terminal = file.terminal.clone().filter(|_| {
            !flags.contains(FileOpenFlags::NO_CONTROLLING_TERMINAL) && readable(access)
        });
        reference.restrict_rights(rights);
        let handle = reference.commit_with_readiness(ObjectEntry::File(file), readiness)?;
        if let Some(terminal) = terminal {
            // The open succeeds whether or not the session acquires the terminal.
            let _ = crate::process_group::acquire(process, &terminal);
        }
        Ok(Ok(handle))
    })
}

fn readable(access: FileAccessMode) -> bool {
    matches!(access, FileAccessMode::ReadOnly | FileAccessMode::ReadWrite)
}

/// Opens `path` for broker-internal use, returning the open file and its
/// status without installing a reference.
///
/// Requires the same rights as [`open`]. Dropping the file can reach the
/// backend, so callers drop it outside their locks.
pub(crate) fn open_without_reference(
    process: &BrokerProcess,
    anchor: PathAnchor,
    path: &str,
    subject: &Subject,
    access: FileAccessMode,
    flags: FileOpenFlags,
    mode: FileMode,
) -> ServiceResult<(File, FileStatus)> {
    Ok(
        open_held_without_reference(process, anchor, path, subject, access, flags, mode)?
            .map(|(held, status)| (held.file, status)),
    )
}

fn open_held_without_reference(
    process: &BrokerProcess,
    anchor: PathAnchor,
    path: &str,
    subject: &Subject,
    access: FileAccessMode,
    flags: FileOpenFlags,
    mode: FileMode,
) -> ServiceResult<(HeldFile, FileStatus)> {
    process.require_object_rights(open_required_rights(access, flags)?)?;
    with_path_anchor(process, anchor, path, |dir| {
        let caller = Caller::new(process);
        let held = match process.file_service()?.open(
            dir,
            path,
            Context::new(subject, caller),
            access,
            flags,
            mode,
            &|| crate::process_group::controlling_terminal(process),
        )? {
            Ok(file) => file,
            Err(error) => return Ok(Err(error)),
        };
        let status = match held.file.state.handle_status(caller)? {
            Ok(status) => status,
            Err(error) => return Ok(Err(error)),
        };
        Ok(Ok((held, status)))
    })
}

/// Reads bytes from a broker-owned open file.
///
/// Fails with [`BrokerError::WouldBlock`] while a file that publishes readiness has nothing to
/// read, or with [`BrokerError::NonBlockingWouldBlock`] if the file is also non-blocking.
pub fn read(
    process: &BrokerProcess,
    handle: ObjectHandle,
    output: &mut dyn ReadBuffer,
    offset: Option<u64>,
) -> Result<FileResult<usize>> {
    if output.len() > MAX_FILE_TRANSFER_SIZE as usize {
        return Err(BrokerError::ResourceExhausted);
    }
    let file = file(process, handle, ObjectRights::WAIT)?;
    file.read(output, offset)
}

/// Writes bytes to a broker-owned open file.
///
/// Fails with [`BrokerError::WouldBlock`] while a file that publishes readiness cannot accept
/// bytes, or with [`BrokerError::NonBlockingWouldBlock`] if the file is also non-blocking.
pub fn write(
    process: &BrokerProcess,
    handle: ObjectHandle,
    input: &dyn WriteBuffer,
    offset: Option<u64>,
) -> Result<FileResult<usize>> {
    if input.len() > MAX_FILE_TRANSFER_SIZE as usize {
        return Err(BrokerError::ResourceExhausted);
    }
    let file = file(process, handle, ObjectRights::WRITE)?;
    file.write(input, offset)
}

/// Repositions the shared offset of a broker-owned open file.
pub fn seek(
    process: &BrokerProcess,
    handle: ObjectHandle,
    offset: i64,
    whence: FileSeekWhence,
) -> Result<FileResult<u64>> {
    let file = file_with_any_rights(process, handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
    file.state.seek(offset, whence)
}

/// Performs an operation on the filesystem object installed at `fd`.
pub fn fd_operation(
    process: &BrokerProcess,
    fd: GuestFd,
    operation: FdFileOperation,
    output: Option<&mut dyn ReadBuffer>,
) -> Result<FdResponse> {
    let expected = match operation {
        FdFileOperation::Lock { expected, .. } => expected,
        _ => None,
    };
    let (file, rights, object) = process.fd_file_with_rights(fd, expected)?;
    let Some(file) = file else {
        return Ok(match operation {
            FdFileOperation::Lock { .. } => FdResponse::Done,
            FdFileOperation::RecordLock => return Err(BrokerError::InvalidRights),
            FdFileOperation::Seek { .. } => FdResponse::FileFailed(FileError::NonSeekable),
            FdFileOperation::Truncate(_) => FdResponse::FileFailed(FileError::InvalidArgument),
            FdFileOperation::Sync { .. } => FdResponse::FileFailed(FileError::NotSyncable),
            FdFileOperation::Directory { .. } => FdResponse::FileFailed(FileError::NotDirectory),
            _ => FdResponse::FileFailed(FileError::NotSupported),
        });
    };
    let response = match operation {
        FdFileOperation::Seek { offset, whence, .. } => {
            file.state.seek(offset, whence)?.map(FdResponse::Offset)
        }
        FdFileOperation::Truncate(length) => {
            if !rights.contains(ObjectRights::WRITE) {
                return Ok(FdResponse::FileFailed(
                    if file.get_status_flags().flags.contains(FileOpenFlags::PATH) {
                        FileError::PathOnly
                    } else {
                        FileError::NotForWriting
                    },
                ));
            }
            file.state.truncate(length)?.map(|()| FdResponse::Done)
        }
        FdFileOperation::Sync { data_only } => {
            file.state.sync(data_only)?.map(|()| FdResponse::Done)
        }
        FdFileOperation::Directory { budget, .. } => {
            if !rights.contains(ObjectRights::WAIT) {
                return Err(BrokerError::InvalidRights);
            }
            file.state
                .read_directory(
                    Caller::new(process),
                    output.ok_or(BrokerError::Internal)?,
                    DirectoryReadMode::Cursor(budget),
                )?
                .map(FdResponse::Directory)
        }
        FdFileOperation::Lock {
            operation, wait, ..
        } => match file.state.lock(operation) {
            Err(BrokerError::NonBlockingWouldBlock) if wait => Ok(FdResponse::LockBlocked(object)),
            result => result?.map(|()| FdResponse::Done),
        },
        // XXX: POSIX record locks are not tracked.
        FdFileOperation::RecordLock => Ok(FdResponse::Done),
        FdFileOperation::Chdir(_) | FdFileOperation::MapShared { .. } => {
            return Err(BrokerError::InvalidArgument);
        }
    };
    Ok(response.unwrap_or_else(FdResponse::FileFailed))
}

/// Changes the attributes of the filesystem object `target` names in `process`, acting as a
/// subject `caller` holds (`process` is `caller` or its pending child).
pub fn file_attribute_operation(
    process: &BrokerProcess,
    caller: &BrokerProcess,
    target: FileTarget,
    operation: FileAttributeOperation,
) -> Result<FdResponse> {
    // Whether a path-only target (an `O_PATH` fd or the working directory) is refused.
    let (subject, rejects_path_only) = match operation {
        FileAttributeOperation::SetTimes { subject, .. } => (subject, false),
        FileAttributeOperation::SetSecurityDescriptor {
            subject,
            change,
            allow_path,
        } => (subject, !allow_path || change.access.is_some()),
    };
    let subject = caller.subject(subject)?;
    let context = Context::new(&subject, Caller::new(process));
    let file = match target {
        FileTarget::Fd(fd) => {
            let Some(file) = process.fd_file(fd)? else {
                return Ok(match operation {
                    FileAttributeOperation::SetTimes { .. } => FdResponse::Done,
                    FileAttributeOperation::SetSecurityDescriptor {
                        change:
                            SecurityDescriptorChange {
                                owner,
                                group,
                                access: None,
                            },
                        ..
                    } => {
                        process.require_object_rights(ObjectRights::WRITE)?;
                        non_file_chown(owner, group)
                            .map_or_else(FdResponse::FileFailed, |()| FdResponse::Done)
                    }
                    FileAttributeOperation::SetSecurityDescriptor { .. } => {
                        FdResponse::FileFailed(FileError::NotSupported)
                    }
                });
            };
            if rejects_path_only && file.get_status_flags().flags.contains(FileOpenFlags::PATH) {
                return Ok(FdResponse::FileFailed(FileError::PathOnly));
            }
            process.require_object_rights(ObjectRights::WRITE)?;
            file
        }
        FileTarget::Cwd => {
            process.require_object_rights(ObjectRights::WRITE)?;
            if rejects_path_only {
                return Ok(FdResponse::FileFailed(FileError::PathOnly));
            }
            match cwd_or_root(process, &subject)? {
                Ok(held) => held.file,
                Err(error) => return Ok(FdResponse::FileFailed(error)),
            }
        }
    };
    let response = match operation {
        FileAttributeOperation::SetTimes { times, .. } => file.state.set_times(context, &times)?,
        FileAttributeOperation::SetSecurityDescriptor { change, .. } => file
            .state
            .set_security_handle(context, security_change(change))?,
    };
    Ok(response.map_or_else(FdResponse::FileFailed, |()| FdResponse::Done))
}

/// Handles an ownership change of an object other than a file. Its ownership is not tracked, so
/// only a change of neither the owner nor the group succeeds.
// TODO: Track the ownership of pipes, sockets, and other non-file objects.
fn non_file_chown(owner: Option<Principal>, group: Option<Principal>) -> FileResult<()> {
    if owner.is_none() && group.is_none() {
        Ok(())
    } else {
        Err(FileError::NotSupported)
    }
}

fn security_change(change: SecurityDescriptorChange) -> SecurityChange {
    SecurityChange {
        owner: change.owner,
        group: change.group,
        access: change
            .access
            .map(|mode| Access::Mode(mode & FileMode::SUPPORTED)),
    }
}

/// Checks whether the descriptor can be mapped shared and returns its host object if available.
pub fn fd_map_shared(
    process: &BrokerProcess,
    fd: GuestFd,
    end: u64,
    write: bool,
) -> Result<FileResult<SharedFileMapping>> {
    let opened = process.io_target(FdIoTarget::Number { fd, offset: None })?;
    opened.require(ObjectRights::WAIT | ObjectRights::WRITE)?;
    let file = match &*opened.object.read() {
        ObjectEntry::File(file) => Some(file.clone()),
        _ => None,
    };
    let Some(file) = file else {
        let status = crate::object::get_status_flags(&opened.object)?;
        return Ok(Err(
            if status.access == FileAccessMode::WriteOnly
                || (write && status.access != FileAccessMode::ReadWrite)
            {
                FileError::AccessNotAllowed
            } else {
                FileError::NotFile
            },
        ));
    };
    let status = file.get_status_flags();
    if status.flags.contains(FileOpenFlags::PATH) {
        return Ok(Err(FileError::PathOnly));
    }
    if end > isize::MAX as u64
        && matches!(file.status(process)?, Ok(status) if status.file_type == super::FileType::RegularFile)
    {
        return Ok(Err(FileError::InvalidOffset));
    }
    let writable =
        status.access == FileAccessMode::ReadWrite && opened.require(ObjectRights::WRITE).is_ok();
    if !readable(status.access)
        || opened.require(ObjectRights::WAIT).is_err()
        || (write && !writable)
    {
        return Ok(Err(FileError::AccessNotAllowed));
    }
    let SharedMapping {
        file: shared,
        writable: file_writable,
    } = match file.state.map_shared()? {
        Ok(mapping) => mapping,
        Err(error) => return Ok(Err(error)),
    };
    let writable = writable && file_writable;
    if write && !writable {
        return Ok(Err(FileError::AccessNotAllowed));
    }
    let memory_id = shared.memory_id(|| crate::shared_futex::issue_shared_memory_id(process))?;
    Ok(Ok(SharedFileMapping {
        memory_id,
        object: Arc::clone(shared.object()),
        writable,
    }))
}

/// Lists one page without changing the directory's cursor (for handle clients).
pub fn read_directory(
    process: &BrokerProcess,
    handle: ObjectHandle,
    output: &mut dyn ReadBuffer,
    start: u64,
) -> ServiceResult<ReadDirectoryResponse> {
    let file = file(process, handle, ObjectRights::WAIT)?;
    file.state
        .read_directory(Caller::new(process), output, DirectoryReadMode::List(start))
}

/// Returns status for a broker-owned open object.
pub fn handle_status(
    process: &BrokerProcess,
    handle: ObjectHandle,
) -> Result<FileResult<FileStatus>> {
    let file = file_with_any_rights(process, handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
    file.state.handle_status(Caller::new(process))
}

fn with_cwd_process<T>(
    caller: &BrokerProcess,
    pending_child: Option<ProcessId>,
    operation: impl FnOnce(&BrokerProcess) -> T,
) -> Result<T> {
    if let Some(pid) = pending_child {
        let child = caller.with_pending_child(pid, Arc::clone)?;
        Ok(operation(&child))
    } else {
        Ok(operation(caller))
    }
}

/// Resolves `path` and installs the directory without allocating an object reference.
pub fn chdir(
    process: &BrokerProcess,
    pending_child: Option<ProcessId>,
    anchor: PathAnchor,
    path: &str,
    subject: ObjectHandle,
) -> ServiceResult<()> {
    let subject = process.subject(subject)?;
    with_cwd_process(process, pending_child, |target| {
        let (dir, status) = match open_held_without_reference(
            process,
            anchor,
            path,
            &subject,
            FileAccessMode::ReadOnly,
            FileOpenFlags::PATH | FileOpenFlags::DIRECTORY,
            FileMode::empty(),
        )? {
            Ok(dir) => dir,
            Err(error) => return Ok(Err(error)),
        };
        enter_directory(target, pending_child.is_some(), dir, status, &subject)
    })?
}

/// Installs a directory from a reference owned by the caller.
pub fn fchdir(
    process: &BrokerProcess,
    pending_child: Option<ProcessId>,
    fd: GuestFd,
    subject: ObjectHandle,
) -> ServiceResult<()> {
    let subject = process.subject(subject)?;
    process.with_fd_target(pending_child, |target| {
        let (file, rights, _) = target.fd_file_with_rights(fd, None)?;
        let Some(file) = file else {
            return Ok(Err(FileError::ComponentNotDirectory));
        };
        target.file_service()?.object_anchor(&file)?;
        let status = match file.status(target)? {
            Ok(status) => status,
            Err(error) => return Ok(Err(error)),
        };
        let dir = HeldFile { file, rights };
        enter_directory(target, pending_child.is_some(), dir, status, &subject)
    })
}

fn enter_directory(
    target: &BrokerProcess,
    pending: bool,
    dir: HeldFile,
    status: FileStatus,
    subject: &Subject,
) -> ServiceResult<()> {
    if status.file_type != super::FileType::Directory {
        return Ok(Err(FileError::ComponentNotDirectory));
    }
    if SecurityDescriptor::from(&status)
        .check(subject, Rights::TRAVERSE, false)
        .is_err()
    {
        return Ok(Err(FileError::NoSearchPermissions));
    }
    target.replace_cwd(dir, pending)?;
    Ok(Ok(()))
}

/// Returns the current name of the caller's or its pending child's working directory.
pub fn getcwd(process: &BrokerProcess, pending_child: Option<ProcessId>) -> ServiceResult<String> {
    process.require_object_rights(ObjectRights::WAIT)?;
    with_cwd_process(process, pending_child, |target| {
        cwd_path(target, Caller::new(process))
    })?
}

/// Records the regular file a reference owned by the caller opens as the caller's executable.
pub fn set_process_executable(process: &BrokerProcess, handle: ObjectHandle) -> ServiceResult<()> {
    let file =
        held_file_with_any_rights(process, handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
    process.file_service()?.object_anchor(&file.file)?;
    match file.file.state.handle_status(Caller::new(process))? {
        Ok(status) if status.file_type == super::FileType::RegularFile => {}
        Ok(_) => return Ok(Err(FileError::NotFile)),
        Err(error) => return Ok(Err(error)),
    }
    process.replace_executable(file)?;
    Ok(Ok(()))
}

/// The name of `process`'s executable, which fails with
/// [`FileError::NoSuchFileOrDirectory`] if it has not loaded one.
pub(super) fn executable_path(
    process: &BrokerProcess,
    caller: Caller<'_>,
) -> ServiceResult<String> {
    held_file_path(&process.executable, caller).unwrap_or(Ok(Err(FileError::NoSuchFileOrDirectory)))
}

pub(super) fn cwd_path(process: &BrokerProcess, caller: Caller<'_>) -> ServiceResult<String> {
    held_file_path(&process.fs_state.cwd, caller).unwrap_or_else(|| Ok(Ok(String::from("/"))))
}

fn held_file_path(
    slot: &spin::Mutex<Option<HeldFile>>,
    caller: Caller<'_>,
) -> Option<ServiceResult<String>> {
    let held = slot.lock().clone();
    held.map(|held| held.file.state.handle_path(caller))
}

/// Reads the status of the object `target` names in `process`, including a removed working
/// directory.
///
/// `subject`, which `caller` holds, looks up `/` for a process without a working directory
/// (`process` is `caller` or its pending child).
pub fn stat(
    process: &BrokerProcess,
    caller: &BrokerProcess,
    target: FileTarget,
    subject: ObjectHandle,
) -> Result<FdResponse> {
    match target {
        FileTarget::Fd(fd) => process.fd_stat(fd),
        FileTarget::Cwd => {
            process.require_object_rights(ObjectRights::WAIT)?;
            let cwd = process.fs_state.cwd.lock().clone();
            let status = if let Some(held) = cwd {
                held.file.status(process)?
            } else {
                // Without a working directory, read `/` by path rather than opening it.
                let subject = caller.subject(subject)?;
                process
                    .file_service()?
                    .path_status(
                        None,
                        "/",
                        Context::new(&subject, Caller::new(process)),
                        true,
                    )?
                    .map(|(status, _)| status)
            };
            Ok(status.map_or_else(FdResponse::FileFailed, FdResponse::Stat))
        }
    }
}

/// Returns `process`'s working directory, or `/` if it has not set one.
fn cwd_or_root(process: &BrokerProcess, subject: &Subject) -> ServiceResult<HeldFile> {
    if let Some(held) = process.fs_state.cwd.lock().clone() {
        return Ok(Ok(held));
    }
    Ok(open_held_without_reference(
        process,
        PathAnchor::None,
        "/",
        subject,
        FileAccessMode::ReadOnly,
        FileOpenFlags::PATH | FileOpenFlags::DIRECTORY,
        FileMode::empty(),
    )?
    .map(|(held, _)| held))
}

/// Returns the name of an open file; see
/// [`HandleFilePathRequest`](litebox_broker_protocol::fs::HandleFilePathRequest).
pub fn handle_path(process: &BrokerProcess, handle: ObjectHandle) -> Result<FileResult<String>> {
    let file = file_with_any_rights(process, handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
    file.state.handle_path(Caller::new(process))
}

/// Returns the terminal that a broker-owned open object refers to, if any.
#[cfg(test)]
pub(crate) fn handle_terminal(
    process: &BrokerProcess,
    handle: ObjectHandle,
) -> Result<Option<Arc<dyn TerminalEndpoint>>> {
    let file = file_with_any_rights(process, handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
    Ok(file.terminal)
}

/// Returns the terminal that a broker-owned open object refers to, if any, and whether the object
/// is open for reading.
#[cfg(test)]
pub(crate) fn handle_terminal_access(
    process: &BrokerProcess,
    handle: ObjectHandle,
) -> Result<Option<(Arc<dyn TerminalEndpoint>, bool)>> {
    let file = file_with_any_rights(process, handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
    let Some(terminal) = file.terminal.clone() else {
        return Ok(None);
    };
    let readable = readable(file.get_status_flags().access);
    drop(file);
    Ok(Some((terminal, readable)))
}

/// Controls a shared terminal through any open file handle that refers to it.
///
/// Like Linux, every operation only requires an open handle, not a particular access mode;
/// stricter guest rules belong in the guest's shim. Reports [`FileError::PathOnly`] for a file
/// opened only for path-based operations and [`FileError::NotTerminal`] for any other file that is
/// not a terminal, so a caller can classify a handle with a single request.
#[cfg(test)]
pub(crate) fn terminal_control(
    process: &BrokerProcess,
    handle: ObjectHandle,
    operation: TerminalOperation,
) -> Result<FileResult<TerminalResponse>> {
    let file = file_with_any_rights(process, handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
    file.terminal_control(operation)
}

/// Returns status for a path, resolving a relative `path` from `directory`.
/// `directory` must be given exactly when `path` is relative.
pub fn path_status(
    process: &BrokerProcess,
    directory: impl Into<PathAnchor>,
    path: &str,
    subject: ObjectHandle,
    follow_symlinks: bool,
) -> Result<FileResult<FileStatus>> {
    process.require_object_rights(ObjectRights::WAIT)?;
    let subject = process.subject(subject)?;
    let directory = directory.into();
    with_path_anchor(process, directory, path, |dir| {
        if follow_symlinks
            && let Some(result) = with_proc_fd(process, directory, dir, path, |target, fd| {
                match target.fd_stat(fd)? {
                    FdResponse::Stat(status) => Ok(Ok(status)),
                    FdResponse::FileFailed(error) => Ok(Err(error)),
                    _ => Err(BrokerError::Internal),
                }
            })
        {
            return result;
        }
        Ok(process
            .file_service()?
            .path_status(
                dir,
                path,
                Context::new(&subject, Caller::new(process)),
                follow_symlinks,
            )?
            .map(|(status, _)| status))
    })
}

/// Checks whether `subject` holds the rights `masks` selects on the object `path` names,
/// resolving a relative `path` from `directory` with the same subject. An empty `path` names
/// `directory` itself (the working directory, or `/` without one, for
/// [`PathAnchor::Cwd`]), with no search check. An empty mask checks that the object exists;
/// a failure to read its status is reported in every case.
pub fn check_access(
    process: &BrokerProcess,
    directory: PathAnchor,
    path: &str,
    subject: ObjectHandle,
    follow_symlinks: bool,
    masks: AccessMasks,
) -> Result<FileResult<()>> {
    let subject = process.subject(subject)?;
    let status = if path.is_empty() {
        anchor_access_status(process, directory, &subject)?
    } else {
        process.require_object_rights(ObjectRights::WAIT)?;
        let context = Context::new(&subject, Caller::new(process));
        with_path_anchor(process, directory, path, |dir| {
            if follow_symlinks
                && let Some(result) = with_proc_fd(process, directory, dir, path, |target, fd| {
                    let (object, rights) = target.fd_object(fd)?;
                    HeldObject::from_object(object, rights).access_status(Caller::new(target))
                })
            {
                return result;
            }
            process
                .file_service()?
                .path_status(dir, path, context, follow_symlinks)
        })?
    };
    Ok(status.and_then(|(status, read_only)| {
        let rights = match status.file_type {
            super::FileType::RegularFile => masks.file,
            super::FileType::Directory => masks.directory,
            _ => masks.other,
        };
        // Like Linux, writing a device, FIFO or socket node's data does not write the filesystem,
        // so a read-only mount leaves only that right of such a node writable.
        let data = if matches!(
            status.file_type,
            super::FileType::RegularFile
                | super::FileType::Directory
                | super::FileType::SymbolicLink
        ) {
            Rights::empty()
        } else {
            rights & Rights::WRITE
        };
        let descriptor = SecurityDescriptor::from(&status);
        descriptor
            .check(&subject, rights - data, read_only)
            .and_then(|()| descriptor.check(&subject, data, false))
            .map_err(|error| match error {
                AccessError::ReadOnly => FileError::ReadOnlyFs,
                AccessError::Denied | AccessError::NotOwner => FileError::AccessNotAllowed,
            })
    }))
}

/// The status of the object `anchor` names itself, with whether it is on a read-only
/// filesystem; `subject` reads `/` for a process without a working directory.
fn anchor_access_status(
    process: &BrokerProcess,
    anchor: PathAnchor,
    subject: &Subject,
) -> ServiceResult<(FileStatus, bool)> {
    match anchor {
        PathAnchor::None | PathAnchor::PendingRoot(_) => Ok(Err(FileError::NoSuchFileOrDirectory)),
        PathAnchor::Object(handle) => {
            let (object, rights) = process.authorized_reference_with_any_rights(
                handle,
                ObjectRights::WAIT | ObjectRights::WRITE,
            )?;
            HeldObject::from_object(object, rights).access_status(Caller::new(process))
        }
        PathAnchor::Cwd { pending_child } => {
            // As for `stat`, the working directory is not a held reference with its own rights,
            // and it (or `/` without one) is read as the process whose working directory it is.
            process.require_object_rights(ObjectRights::WAIT)?;
            with_cwd_process(process, pending_child, |target| {
                let cwd = target.fs_state.cwd.lock().clone();
                match cwd {
                    Some(held) => HeldObject::from_file(held).access_status(Caller::new(target)),
                    None => target.file_service()?.path_status(
                        None,
                        "/",
                        Context::new(subject, Caller::new(target)),
                        true,
                    ),
                }
            })?
        }
        PathAnchor::Fd(fd) | PathAnchor::PendingFd { fd, .. } => {
            let pending_child = match anchor {
                PathAnchor::PendingFd { child, .. } => Some(child),
                _ => None,
            };
            // As for `stat`, a descriptor is read as the process whose table holds it.
            match process.with_fd_target(pending_child, |target| {
                let (object, rights) = target.fd_object(fd)?;
                HeldObject::from_object(object, rights).access_status(Caller::new(target))
            }) {
                Err(BrokerError::UnknownObject) => Ok(Err(FileError::BadDescriptor)),
                result => result,
            }
        }
    }
}

/// Reads the target of a symbolic link, resolving a relative `path` from `directory`.
/// `directory` must be given exactly when `path` is relative.
pub fn read_link(
    process: &BrokerProcess,
    directory: impl Into<PathAnchor>,
    path: &str,
    subject: ObjectHandle,
) -> Result<FileResult<String>> {
    process.require_object_rights(ObjectRights::WAIT)?;
    let subject = process.subject(subject)?;
    let directory = directory.into();
    with_path_anchor(process, directory, path, |dir| {
        if let Some(result) = with_proc_fd(process, directory, dir, path, BrokerProcess::fd_path) {
            return result;
        }
        process
            .file_service()?
            .read_link(dir, path, Context::new(&subject, Caller::new(process)))
    })
}

// Pending vfork children still resolve procfs as their parent. Use the child's descriptor
// table for direct stat, readlink and access-check lookups until procfs can resolve these as
// the child.
// XXX: Only exact `/proc/self/fd/<n>` names are redirected. `/proc/<child pid>/fd/<n>`, paths
// through a descriptor (`/proc/self/fd/<n>/...`), and other procfs lookups still see the parent.
fn with_proc_fd<T>(
    process: &BrokerProcess,
    anchor: PathAnchor,
    dir: Option<&File>,
    path: &str,
    operation: impl FnOnce(&BrokerProcess, GuestFd) -> ServiceResult<T>,
) -> Option<ServiceResult<T>> {
    let pending_child = match anchor {
        PathAnchor::Cwd { pending_child } => pending_child,
        PathAnchor::PendingFd { child, .. } | PathAnchor::PendingRoot(child) => Some(child),
        _ => None,
    }?;
    let relative;
    let name = if path.starts_with('/') {
        path.strip_prefix("/proc/self/fd/")?
    } else {
        let base = dir
            .map_or_else(|| Ok(Ok(String::from("/"))), |dir| dir.path(process))
            .ok()?
            .ok()?;
        relative = alloc::format!("{}/{path}", base.trim_end_matches('/'));
        relative.strip_prefix("/proc/self/fd/")?
    };
    // Leave the directory itself and anything below an entry to procfs.
    if name.is_empty() || !name.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let Ok(fd) = name.parse().map(GuestFd) else {
        return Some(Ok(Err(FileError::NoSuchFileOrDirectory)));
    };
    Some(
        match process.with_fd_target(Some(pending_child), |target| operation(target, fd)) {
            Err(BrokerError::UnknownObject) => Ok(Err(FileError::NoSuchFileOrDirectory)),
            result => result,
        },
    )
}

/// Changes timestamps through an open file or directory, regardless of its access mode.
pub fn set_times(
    process: &BrokerProcess,
    handle: ObjectHandle,
    subject: ObjectHandle,
    times: &SetFileTimes,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    let file = file_with_any_rights(process, handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
    file.state
        .set_times(Context::new(&subject, Caller::new(process)), times)
}

/// Updates timestamps through a path without installing an object reference.
pub fn set_path_times(
    process: &BrokerProcess,
    dir: PathAnchor,
    path: &str,
    subject: ObjectHandle,
    times: &SetFileTimes,
    follow: bool,
) -> ServiceResult<()> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    let flags = if follow {
        FileOpenFlags::PATH
    } else {
        FileOpenFlags::PATH | FileOpenFlags::NO_FOLLOW
    };
    let (file, _) = match open_without_reference(
        process,
        dir,
        path,
        &subject,
        FileAccessMode::ReadOnly,
        flags,
        FileMode::empty(),
    )? {
        Ok(file) => file,
        Err(error) => return Ok(Err(error)),
    };
    file.state
        .set_times(Context::new(&subject, Caller::new(process)), times)
}

/// Changes the owner, group and/or mode bits `change` gives, resolving a relative `path` from
/// `directory`. Unless `follow_symlinks`, a final symbolic link is changed itself. `directory`
/// must be given exactly when `path` is relative.
pub fn set_security(
    process: &BrokerProcess,
    directory: impl Into<PathAnchor>,
    path: &str,
    subject: ObjectHandle,
    follow_symlinks: bool,
    change: SecurityDescriptorChange,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    with_path_anchor(process, directory, path, |dir| {
        process.file_service()?.set_security(
            dir,
            path,
            Context::new(&subject, Caller::new(process)),
            follow_symlinks,
            security_change(change),
        )
    })
}

/// Removes a file, resolving a relative `path` from `directory`.
/// `directory` must be given exactly when `path` is relative.
pub fn unlink(
    process: &BrokerProcess,
    directory: impl Into<PathAnchor>,
    path: &str,
    subject: ObjectHandle,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    with_path_anchor(process, directory, path, |dir| {
        process
            .file_service()?
            .unlink(dir, path, Context::new(&subject, Caller::new(process)))
    })
}

/// Renames a file or directory. Each relative path resolves from its own directory; each path
/// must have a directory exactly when it is relative.
pub fn rename(
    process: &BrokerProcess,
    old_directory: impl Into<PathAnchor>,
    old_path: &str,
    new_directory: impl Into<PathAnchor>,
    new_path: &str,
    subject: ObjectHandle,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    with_path_anchor(process, old_directory, old_path, |old_dir| {
        with_path_anchor(process, new_directory, new_path, |new_dir| {
            process.file_service()?.rename(
                old_dir,
                old_path,
                new_dir,
                new_path,
                Context::new(&subject, Caller::new(process)),
            )
        })
    })
}

/// Creates a directory, resolving a relative `path` from `directory`.
/// `directory` must be given exactly when `path` is relative.
pub fn mkdir(
    process: &BrokerProcess,
    directory: impl Into<PathAnchor>,
    path: &str,
    subject: ObjectHandle,
    mode: FileMode,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    with_path_anchor(process, directory, path, |dir| {
        process.file_service()?.mkdir(
            dir,
            path,
            Context::new(&subject, Caller::new(process)),
            mode,
        )
    })
}

/// Mounts a fresh in-memory filesystem on an existing directory at an absolute path.
pub fn mount_in_mem(
    process: &BrokerProcess,
    path: &str,
    subject: ObjectHandle,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    if let Err(error) = validate_path(PathAnchor::None, path) {
        return Ok(Err(error));
    }
    process
        .file_service()?
        .mount_in_mem(path, Context::new(&subject, Caller::new(process)))
}

/// Mounts the directory at the absolute path `source` on the directory at the absolute path
/// `target`, as Linux's `mount(source, target, NULL, MS_BIND, NULL)`, if `source` is on a backend
/// of host directories; see `Resolver::bind_mount`.
///
/// Fails with `NotOwner` unless the subject holds `ACT_AS_OWNER` (and `CHANGE_ROOT` if `target`
/// resolves to the root), `NotDirectory` unless both are directories,
/// `NotSupported` if `source`'s backend has no subtrees, startup mounts lie below `source`, or
/// `target` is a held directory, `Busy` if a mount is at or below `target`, and `NoSpace` if the
/// runtime mount budget is spent.
pub fn bind_mount(
    process: &BrokerProcess,
    source: &str,
    target: &str,
    subject: ObjectHandle,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    for path in [source, target] {
        if let Err(error) = validate_path(PathAnchor::None, path) {
            return Ok(Err(error));
        }
    }
    process
        .file_service()?
        .bind_mount(source, target, Context::new(&subject, Caller::new(process)))
}

/// Moves the mount whose root the absolute path `source` names to the absolute path `target`, as
/// Linux's `mount(source, target, NULL, MS_MOVE, NULL)`. Only a move onto the root is supported,
/// for the caller only: it gets a view of that mount and the mounts below it, with the broker's
/// `/proc` and `/dev` mounted on the new root's directories of those names unless mounts are there
/// already, and the new root as its working directory.
///
/// In Linux, the moved mount only covers the old root, which stays each process's root until it
/// calls `chroot(".")`, and reachable until `pivot_root` and an unmount remove it. Here, a process's
/// root is its view's, so the old root is gone at once.
///
/// Fails with `NotOwner` unless the subject holds `CHANGE_ROOT`, `NotSupported` unless `target`
/// names the root,
/// `InvalidArgument` unless `source` names the root of a mount other than `/`, `Busy` if other
/// processes share the caller's view, `NoSpace` if the runtime mount budget lacks room for `/proc`
/// and `/dev`, and with a failed lookup's error if their directories cannot be looked up.
pub fn move_mount(
    process: &BrokerProcess,
    source: &str,
    target: &str,
    subject: ObjectHandle,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    for path in [source, target] {
        if let Err(error) = validate_path(PathAnchor::None, path) {
            return Ok(Err(error));
        }
    }
    let fs = process.file_service()?;
    fs.with_rerooted_view(
        source,
        target,
        Context::new(&subject, Caller::new(process)),
        &mut |view| process.replace_mount_view(&fs, view),
    )
}

/// Creates a symbolic link storing `target` without resolving it, resolving a relative
/// `linkpath` from `directory`. `directory` must be given exactly when `linkpath` is relative.
pub fn symlink(
    process: &BrokerProcess,
    target: &str,
    directory: impl Into<PathAnchor>,
    linkpath: &str,
    subject: ObjectHandle,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    with_path_anchor(process, directory, linkpath, |dir| {
        process.file_service()?.symlink(
            target,
            dir,
            linkpath,
            Context::new(&subject, Caller::new(process)),
        )
    })
}

/// Removes a directory, resolving a relative `path` from `directory`.
/// `directory` must be given exactly when `path` is relative.
pub fn rmdir(
    process: &BrokerProcess,
    directory: impl Into<PathAnchor>,
    path: &str,
    subject: ObjectHandle,
) -> Result<FileResult<()>> {
    process.require_object_rights(ObjectRights::WRITE)?;
    let subject = process.subject(subject)?;
    with_path_anchor(process, directory, path, |dir| {
        process
            .file_service()?
            .rmdir(dir, path, Context::new(&subject, Caller::new(process)))
    })
}

fn open_required_rights(access: FileAccessMode, flags: FileOpenFlags) -> Result<ObjectRights> {
    if flags.contains(FileOpenFlags::PATH) {
        return Ok(ObjectRights::WAIT);
    }
    let mut rights = match access {
        FileAccessMode::ReadOnly => ObjectRights::WAIT,
        FileAccessMode::WriteOnly => ObjectRights::WRITE,
        FileAccessMode::ReadWrite => ObjectRights::WAIT | ObjectRights::WRITE,
        _ => return Err(BrokerError::UnsupportedOperation),
    };
    // XXX: O_RDONLY | O_CREAT requires WRITE even when reopening a held file. Linux ignores
    // O_CREAT in this case because the target already exists.
    if flags.contains(FileOpenFlags::CREATE) || flags.contains(FileOpenFlags::TRUNCATE) {
        rights |= ObjectRights::WRITE;
    }
    Ok(rights)
}

fn validate_path(directory: PathAnchor, path: &str) -> FileResult<()> {
    if !path.is_empty()
        && path.starts_with('/')
            == matches!(directory, PathAnchor::None | PathAnchor::PendingRoot(_))
        && !path.as_bytes().contains(&0)
    {
        Ok(())
    } else {
        Err(FileError::InvalidPathname)
    }
}

/// Runs `operation` with the open directory a validated `path` is resolved from, if any.
fn with_path_anchor<T>(
    process: &BrokerProcess,
    directory: impl Into<PathAnchor>,
    path: &str,
    operation: impl FnOnce(Option<&File>) -> ServiceResult<T>,
) -> ServiceResult<T> {
    let directory = directory.into();
    if let Err(error) = validate_path(directory, path) {
        return Ok(Err(error));
    }
    let file = match directory {
        PathAnchor::None | PathAnchor::PendingRoot(_) => None,
        PathAnchor::Object(handle) => Some(file_with_any_rights(
            process,
            handle,
            ObjectRights::WAIT | ObjectRights::WRITE,
        )?),
        PathAnchor::Cwd { pending_child } => with_cwd_process(process, pending_child, |target| {
            target
                .fs_state
                .cwd
                .lock()
                .as_ref()
                .map(|held| held.file.clone())
        })?,
        PathAnchor::Fd(fd) | PathAnchor::PendingFd { fd, .. } => {
            let pending_child = match directory {
                PathAnchor::PendingFd { child, .. } => Some(child),
                _ => None,
            };
            match process.with_fd_target(pending_child, |target| target.fd_file(fd)) {
                Ok(Some(file)) => Some(file),
                Ok(None) => return Ok(Err(FileError::ComponentNotDirectory)),
                Err(BrokerError::UnknownObject) => return Ok(Err(FileError::BadDescriptor)),
                Err(error) => return Err(error),
            }
        }
    };
    operation(file.as_ref())
}

fn checked_offset(offset: Option<u64>, length: usize) -> FileResult<Option<usize>> {
    let Some(offset) = offset else {
        return Ok(None);
    };
    let offset = usize::try_from(offset).map_err(|_| FileError::InvalidOffset)?;
    offset.checked_add(length).ok_or(FileError::InvalidOffset)?;
    Ok(Some(offset))
}

fn file(
    process: &BrokerProcess,
    handle: ObjectHandle,
    required_rights: ObjectRights,
) -> Result<File> {
    let object = process.authorized_object(handle, required_rights)?;
    let object = object.read();
    object.as_file().cloned()
}

fn file_with_any_rights(
    process: &BrokerProcess,
    handle: ObjectHandle,
    allowed_rights: ObjectRights,
) -> Result<File> {
    let object = process.authorized_object_with_any_rights(handle, allowed_rights)?;
    object.read().as_file().cloned()
}

fn held_file_with_any_rights(
    process: &BrokerProcess,
    handle: ObjectHandle,
    allowed_rights: ObjectRights,
) -> Result<HeldFile> {
    let (object, rights) = process.authorized_reference_with_any_rights(handle, allowed_rights)?;
    let file = object.read().as_file()?.clone();
    Ok(HeldFile { file, rights })
}

fn open_flags(access: FileAccessMode, flags: FileOpenFlags) -> Result<OFlags> {
    let mut output = match access {
        FileAccessMode::ReadOnly => OFlags::RDONLY,
        FileAccessMode::WriteOnly => OFlags::WRONLY,
        FileAccessMode::ReadWrite => OFlags::RDWR,
        _ => return Err(BrokerError::UnsupportedOperation),
    };
    for (file_flag, engine_flag) in [
        (FileOpenFlags::CREATE, OFlags::CREAT),
        (FileOpenFlags::TRUNCATE, OFlags::TRUNC),
        (FileOpenFlags::NO_CONTROLLING_TERMINAL, OFlags::NOCTTY),
        (FileOpenFlags::EXCLUSIVE, OFlags::EXCL),
        (FileOpenFlags::DIRECTORY, OFlags::DIRECTORY),
        (FileOpenFlags::NONBLOCKING, OFlags::NONBLOCK),
        (FileOpenFlags::LARGE_FILE, OFlags::LARGEFILE),
        (FileOpenFlags::NO_FOLLOW, OFlags::NOFOLLOW),
        (FileOpenFlags::APPEND, OFlags::APPEND),
        (FileOpenFlags::PATH, OFlags::PATH),
    ] {
        if flags.contains(file_flag) {
            output |= engine_flag;
        }
    }
    Ok(output)
}

fn mask_status_mode(status: &mut FileStatus) {
    status.mode &= FileMode::SUPPORTED;
}

// TODO: Define canonical per-operation protocol errors so these engine-to-protocol conversions can
// be removed while retaining operation-specific error sets.
fn file_path_error(error: PathError) -> FileError {
    match error {
        PathError::TooManySymlinks => FileError::TooManySymlinks,
        PathError::NoSuchFileOrDirectory => FileError::NoSuchFileOrDirectory,
        PathError::NoSearchPerms => FileError::NoSearchPermissions,
        PathError::InvalidPathname => FileError::InvalidPathname,
        PathError::MissingComponent => FileError::MissingComponent,
        PathError::ComponentNotADirectory => FileError::ComponentNotDirectory,
        PathError::NotSupported => FileError::NotSupported,
    }
}

pub(super) fn file_open_error(error: OpenError) -> FileError {
    match error {
        OpenError::AccessNotAllowed => FileError::AccessNotAllowed,
        OpenError::NoWritePerms => FileError::NoWritePermissions,
        OpenError::ReadOnlyFileSystem => FileError::ReadOnlyFs,
        OpenError::AlreadyExists => FileError::AlreadyExists,
        OpenError::IsDirectory => FileError::IsDirectory,
        OpenError::TruncateError(error) => file_truncate_error(error),
        OpenError::PathError(error) => file_path_error(error),
        OpenError::Io => FileError::Io,
        OpenError::NoSuchDevice => FileError::NoSuchDevice,
        OpenError::NoSpace => FileError::NoSpace,
        OpenError::NotSupported => FileError::NotSupported,
    }
}

fn file_read_error(error: ReadError) -> FileError {
    match error {
        ReadError::NotAFile => FileError::NotFile,
        ReadError::NotForReading => FileError::NotForReading,
        ReadError::ClosedFd | ReadError::Io | ReadError::WouldBlock | ReadError::Broker(_) => {
            FileError::Io
        }
    }
}

fn file_write_error(error: WriteError) -> FileError {
    match error {
        WriteError::NotAFile => FileError::NotFile,
        WriteError::NotForWriting => FileError::NotForWriting,
        WriteError::NoSpace => FileError::NoSpace,
        WriteError::ClosedFd | WriteError::Io | WriteError::WouldBlock | WriteError::Broker(_) => {
            FileError::Io
        }
    }
}

fn file_seek_error(error: SeekError) -> FileError {
    match error {
        SeekError::InvalidOffset => FileError::InvalidOffset,
        SeekError::NonSeekable => FileError::NonSeekable,
        SeekError::NotOpenForSeeking => FileError::PathOnly,
        SeekError::ClosedFd | SeekError::Io => FileError::Io,
    }
}

fn file_truncate_error(error: TruncateError) -> FileError {
    match error {
        TruncateError::IsDirectory => FileError::IsDirectory,
        TruncateError::NotForWriting => FileError::NotForWriting,
        TruncateError::NotOpenForWriting => FileError::PathOnly,
        TruncateError::IsTerminalDevice => FileError::IsTerminalDevice,
        TruncateError::Busy => FileError::Busy,
        TruncateError::NoSpace => FileError::NoSpace,
        TruncateError::ClosedFd | TruncateError::Io => FileError::Io,
    }
}

fn file_set_times_error(error: SetTimesError) -> FileError {
    match error {
        SetTimesError::NotTheOwner => FileError::NotOwner,
        SetTimesError::AccessNotAllowed => FileError::AccessNotAllowed,
        SetTimesError::ReadOnlyFileSystem => FileError::ReadOnlyFs,
        SetTimesError::NotSupported => FileError::NotSupported,
        SetTimesError::Io => FileError::Io,
        SetTimesError::PathError(error) => file_path_error(error),
    }
}

fn file_map_shared_error(error: MapSharedError) -> FileError {
    match error {
        MapSharedError::IsDirectory => FileError::IsDirectory,
        MapSharedError::NotForReading => FileError::NotForReading,
        MapSharedError::PathOnly => FileError::PathOnly,
        MapSharedError::Unsupported => FileError::NoSuchDevice,
        MapSharedError::NoMemory => FileError::NoSpace,
        MapSharedError::Io => FileError::Io,
    }
}

fn file_sync_error(error: SyncError) -> FileError {
    match error {
        SyncError::AccessNotAllowed => FileError::AccessNotAllowed,
        SyncError::PathOnly => FileError::PathOnly,
        SyncError::NotSyncable => FileError::NotSyncable,
        SyncError::OperationNotSupported => FileError::NotSupported,
        SyncError::Interrupted => FileError::Interrupted,
        SyncError::NoSpace => FileError::NoSpace,
        SyncError::QuotaExceeded => FileError::QuotaExceeded,
        SyncError::ReadOnlyFileSystem => FileError::ReadOnlyFs,
        SyncError::Io => FileError::Io,
    }
}

fn file_set_security_error(error: SetSecurityError) -> FileError {
    match error {
        SetSecurityError::PathOnly => FileError::PathOnly,
        // A mode change of a symbolic link itself, which Linux does not support either.
        SetSecurityError::IsSymlink | SetSecurityError::NotSupported => FileError::NotSupported,
        SetSecurityError::NotTheOwner => FileError::NotOwner,
        SetSecurityError::ReadOnlyFileSystem => FileError::ReadOnlyFs,
        SetSecurityError::PathError(error) => file_path_error(error),
        // The resolver retries stale changes before failing with `Io`.
        SetSecurityError::Stale | SetSecurityError::Io => FileError::Io,
    }
}

fn file_unlink_error(error: UnlinkError) -> FileError {
    match error {
        UnlinkError::NoWritePerms => FileError::NoWritePermissions,
        UnlinkError::IsADirectory => FileError::IsDirectory,
        UnlinkError::NotTheOwner => FileError::NotOwner,
        UnlinkError::ReadOnlyFileSystem => FileError::ReadOnlyFs,
        UnlinkError::PathError(error) => file_path_error(error),
        UnlinkError::Io => FileError::Io,
    }
}

fn file_symlink_error(error: SymlinkError) -> FileError {
    match error {
        SymlinkError::NoWritePerms => FileError::NoWritePermissions,
        SymlinkError::AlreadyExists => FileError::AlreadyExists,
        SymlinkError::ReadOnlyFileSystem => FileError::ReadOnlyFs,
        SymlinkError::NotSupported => FileError::NotSupported,
        SymlinkError::PathError(error) => file_path_error(error),
        SymlinkError::Io => FileError::Io,
    }
}

fn file_rename_error(error: RenameError) -> FileError {
    match error {
        RenameError::NoWritePerms => FileError::NoWritePermissions,
        RenameError::Busy => FileError::Busy,
        RenameError::CrossDevice => FileError::CrossDevice,
        RenameError::InvalidArgument => FileError::InvalidArgument,
        RenameError::IsADirectory => FileError::IsDirectory,
        RenameError::NotADirectory => FileError::NotDirectory,
        RenameError::NotEmpty => FileError::NotEmpty,
        RenameError::NotTheOwner => FileError::NotOwner,
        RenameError::ReadOnlyFileSystem => FileError::ReadOnlyFs,
        RenameError::Io => FileError::Io,
        RenameError::PathError(error) => file_path_error(error),
    }
}

fn file_mkdir_error(error: MkdirError) -> FileError {
    match error {
        MkdirError::NoWritePerms => FileError::NoWritePermissions,
        MkdirError::AlreadyExists => FileError::AlreadyExists,
        MkdirError::ReadOnlyFileSystem => FileError::ReadOnlyFs,
        MkdirError::PathError(error) => file_path_error(error),
        MkdirError::Io => FileError::Io,
    }
}

fn file_rmdir_error(error: RmdirError) -> FileError {
    match error {
        RmdirError::NoWritePerms => FileError::NoWritePermissions,
        RmdirError::Busy => FileError::Busy,
        RmdirError::NotEmpty => FileError::NotEmpty,
        RmdirError::NotADirectory => FileError::NotDirectory,
        RmdirError::NotTheOwner => FileError::NotOwner,
        RmdirError::ReadOnlyFileSystem => FileError::ReadOnlyFs,
        RmdirError::PathError(error) => file_path_error(error),
        RmdirError::Io => FileError::Io,
    }
}

fn file_read_directory_error(error: ReadDirError) -> FileError {
    match error {
        ReadDirError::NotADirectory => FileError::NotDirectory,
        ReadDirError::Removed => FileError::NoSuchFileOrDirectory,
        ReadDirError::NotOpenForReading => FileError::PathOnly,
        ReadDirError::ClosedFd | ReadDirError::Io => FileError::Io,
    }
}

pub(super) fn file_status_error(error: FileStatusError) -> FileError {
    match error {
        FileStatusError::PathError(error) => file_path_error(error),
        FileStatusError::ClosedFd | FileStatusError::Io => FileError::Io,
    }
}

pub(super) fn file_walk_error(error: WalkError) -> FileError {
    match error {
        WalkError::PathError(error) => file_path_error(error),
        WalkError::Io => FileError::Io,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CallerCredential;
    use crate::fs::{in_mem::InMem, inode_allocator::InodeAllocators};
    use crate::test_platform::TestPlatform;
    use crate::test_support::{TestBroker, privileged_subject};
    use core::num::NonZeroU64;
    use litebox_broker_protocol::authority::Privileges;
    use litebox_broker_protocol::fd::FdKind;
    use litebox_broker_protocol::fs::{FileNodeInfo, FileType};

    fn install_file(
        process: &BrokerProcess,
        handle: ObjectHandle,
        sink: &Arc<dyn ReadinessSink>,
    ) -> GuestFd {
        let ([info], _) = process
            .reserve_fds::<1>(false)
            .unwrap()
            .install(process, process, [(handle, FdKind::File)], sink)
            .unwrap();
        info.number
    }

    /// A broker serving `fs` that grants unauthenticated processes `rights`, one such process,
    /// and a readiness sink for its opens.
    fn broker_with_rights(
        fs: Arc<dyn FileService>,
        rights: ObjectRights,
    ) -> (TestBroker, Arc<BrokerProcess>, Arc<dyn ReadinessSink>) {
        use crate::PolicyEngine;
        use crate::readiness::tests::TestReadinessSink;
        use crate::test_support::{TestBrokerBuilder, deployment_setting};

        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(rights),
            deployment_setting(),
        )
        .with_file_service(fs)
        .build()
        .unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let sink: Arc<dyn ReadinessSink> = Arc::new(TestReadinessSink::default());
        (broker, process, sink)
    }

    /// A broker serving `fs`, one of its processes holding `/` open with `O_PATH`, that handle,
    /// and a readiness sink for further opens.
    fn broker_with_root_anchor(
        fs: Arc<dyn FileService>,
    ) -> (
        TestBroker,
        Arc<BrokerProcess>,
        ObjectHandle,
        Arc<dyn ReadinessSink>,
    ) {
        let (broker, owner, sink) = broker_with_rights(fs, ObjectRights::all());
        let anchor = open(
            &owner,
            None,
            "/",
            privileged_subject(&owner),
            FileAccessMode::ReadOnly,
            FileOpenFlags::PATH,
            FileMode::default(),
            &sink,
        )
        .unwrap()
        .unwrap();
        (broker, owner, anchor, sink)
    }

    fn check_descriptor_chmod_policy(rights: ObjectRights, allowed: bool) {
        let resolver = Resolver::<TestPlatform, _>::new(InMem::<TestPlatform>::new(
            InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
        ));
        resolver
            .open(
                &crate::test_support::subject(0, 0, Privileges::all()),
                None,
                "/file",
                crate::fs::OFlags::CREAT | crate::fs::OFlags::RDWR,
                FileMode::RWXU,
            )
            .unwrap();
        let (_broker, process, sink) = broker_with_rights(Arc::new(resolver), rights);
        let user = privileged_subject(&process);
        let handle = open(
            &process,
            None,
            "/file",
            user,
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
            FileMode::empty(),
            &sink,
        )
        .unwrap()
        .unwrap();
        let fd = install_file(&process, handle, &sink);
        let chmod = file_attribute_operation(
            &process,
            &process,
            FileTarget::Fd(fd),
            FileAttributeOperation::SetSecurityDescriptor {
                subject: user,
                change: SecurityDescriptorChange {
                    owner: None,
                    group: None,
                    access: Some(FileMode::RUSR),
                },
                allow_path: false,
            },
        );
        if allowed {
            assert_eq!(chmod, Ok(FdResponse::Done));
        } else {
            assert_eq!(chmod, Err(BrokerError::PolicyDenied));
            assert_eq!(
                handle_status(&process, handle).unwrap().unwrap().mode,
                FileMode::RWXU
            );
        }
    }

    #[test]
    fn file_write_continuation_does_not_follow_a_reused_descriptor() {
        use litebox_broker_protocol::fd::{DupTarget, FdIoMode, FdIoTarget};

        let resolver = Resolver::<TestPlatform, _>::new(InMem::<TestPlatform>::new(
            InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
        ));
        let (_, process, sink) = broker_with_rights(Arc::new(resolver), ObjectRights::all());
        let user = privileged_subject(&process);
        let create = |path| {
            open(
                &process,
                None,
                path,
                user,
                FileAccessMode::ReadWrite,
                FileOpenFlags::CREATE,
                FileMode::RUSR | FileMode::WUSR,
                &sink,
            )
            .unwrap()
            .unwrap()
        };
        let handle = create("/file");
        let fd = install_file(&process, handle, &sink);
        let alias = process
            .duplicate_fd(fd, DupTarget::Lowest, false)
            .unwrap()
            .0;
        let first = FdIoTarget::Number {
            fd,
            offset: Some(1),
        };
        let mut a = *b"a";
        let mut b = *b"b";
        let FdResponse::Continue {
            retry,
            transferred: 1,
        } = process
            .fd_io(first, a.as_mut_slice(), FdIoMode::Write { valid: 1 }, true)
            .unwrap()
        else {
            panic!("expected a retained file write");
        };
        process.close_fd(fd).unwrap();
        let replacement = create("/replacement");
        assert_eq!(install_file(&process, replacement, &sink), fd);
        assert_eq!(
            process.fd_io(
                FdIoTarget::Retry(retry),
                b.as_mut_slice(),
                FdIoMode::Write { valid: 1 },
                false
            ),
            Ok(FdResponse::Io(1))
        );
        let mut contents = [0xff; 3];
        assert_eq!(
            process.fd_io(alias.into(), contents.as_mut_slice(), FdIoMode::Read, false),
            Ok(FdResponse::Io(3))
        );
        assert_eq!(&contents, b"\0ab");
        assert!(
            matches!(process.fd_stat(fd).unwrap(), FdResponse::Stat(status) if status.size == 0)
        );
    }

    #[test]
    fn descriptor_chmod_requires_process_write_authority() {
        check_descriptor_chmod_policy(ObjectRights::WAIT, false);
    }

    #[test]
    fn authorized_process_may_chmod_a_read_only_reference() {
        check_descriptor_chmod_policy(ObjectRights::all(), true);
    }

    #[test]
    fn chown_cwd_requires_write_authority_even_without_an_explicit_cwd() {
        let resolver = Arc::new(Resolver::<TestPlatform, _>::new(
            InMem::<TestPlatform>::new(
                InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
            ),
        ));
        let (_broker, process, _sink) = broker_with_rights(resolver, ObjectRights::WAIT);
        let user = privileged_subject(&process);
        assert_eq!(
            file_attribute_operation(
                &process,
                &process,
                FileTarget::Cwd,
                FileAttributeOperation::SetSecurityDescriptor {
                    subject: user,
                    change: SecurityDescriptorChange {
                        owner: Some(crate::test_support::IDENTITIES.owner(123)),
                        group: None,
                        access: None,
                    },
                    allow_path: true,
                },
            ),
            Err(BrokerError::PolicyDenied)
        );
        let Ok(FdResponse::Stat(status)) = stat(&process, &process, FileTarget::Cwd, user) else {
            panic!("cwd stat failed");
        };
        assert_eq!(status.owner, crate::test_support::FILE_SERVICE.system.owner);
    }

    #[test]
    fn procfs_reports_broker_owned_cwd() {
        use crate::fs::{composer::Composer, procfs::ProcFs};
        use litebox_broker_protocol::fs::decode_directory_entries;
        use litebox_broker_protocol::process::{CpuTime, ProcessExitStatus};

        let fs = Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
            .mount("/", InMem::<TestPlatform>::new)
            .mount("/proc", ProcFs::new)
            .build()
            .unwrap();
        let (broker, owner, root, sink) =
            broker_with_root_anchor(Arc::new(Resolver::<TestPlatform, _>::new(fs)));
        owner.complete_start().unwrap();
        let other = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let user = privileged_subject(&owner);
        assert_eq!(
            path_status(&owner, None, "/proc/self/cwd", user, true),
            handle_status(&owner, root),
            "the initial cwd is the namespace root"
        );
        let open_dir = |path| {
            open(
                &owner,
                None,
                path,
                user,
                FileAccessMode::ReadOnly,
                FileOpenFlags::DIRECTORY,
                FileMode::empty(),
                &sink,
            )
            .unwrap()
            .unwrap()
        };
        mkdir(&owner, None, "/old", user, FileMode::RWXU)
            .unwrap()
            .unwrap();
        let dir = open_dir("/old");
        let restricted = owner
            .duplicate_object_reference_to(dir, &owner, ObjectRights::WAIT)
            .unwrap();
        owner.close_object_reference(dir).unwrap();
        let cwd = install_file(&owner, restricted, &sink);
        assert_eq!(
            fchdir(&other, None, cwd, privileged_subject(&other)),
            Err(BrokerError::UnknownObject)
        );
        let regular = open(
            &owner,
            None,
            "/file",
            user,
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
            FileMode::RWXU,
            &sink,
        )
        .unwrap()
        .unwrap();
        let regular = install_file(&owner, regular, &sink);
        assert_eq!(
            fchdir(&owner, None, regular, user),
            Ok(Err(FileError::ComponentNotDirectory))
        );
        fchdir(&owner, None, cwd, user).unwrap().unwrap();
        owner.close_fd(cwd).unwrap();
        assert_eq!(
            fchdir(&owner, None, cwd, user),
            Err(BrokerError::UnknownObject)
        );

        let read_cwd = |path| read_link(&owner, None, path, user);
        let self_cwd = "/proc/self/cwd";
        let pid = alloc::format!("/proc/{}", owner.id().0);
        let pid_cwd = alloc::format!("{pid}/cwd");
        assert_eq!(read_cwd(self_cwd), Ok(Ok("/old".into())));
        assert_eq!(read_cwd(&pid_cwd), Ok(Ok("/old".into())));
        let reopened = open_dir(self_cwd);
        assert_eq!(
            owner.object_reference(reopened).unwrap().1,
            ObjectRights::WAIT
        );
        owner.close_object_reference(reopened).unwrap();
        assert_eq!(
            read_link(&other, None, &pid_cwd, privileged_subject(&other)),
            Ok(Err(FileError::NoSearchPermissions))
        );
        assert_eq!(
            path_status(&owner, PathAnchor::None, ".", user, true),
            Ok(Err(FileError::InvalidPathname))
        );
        assert_eq!(
            path_status(
                &owner,
                PathAnchor::Cwd {
                    pending_child: None
                },
                ".",
                user,
                true
            ),
            path_status(&owner, PathAnchor::None, "/old", user, true),
        );
        path_status(&owner, Some(root), "old", user, true)
            .unwrap()
            .unwrap();

        let link_status = || {
            path_status(&owner, None, self_cwd, user, false)
                .unwrap()
                .unwrap()
        };
        let link = link_status();
        assert_eq!(link.file_type, FileType::SymbolicLink);
        let mut bytes = [0; 128];
        let page = read_directory(&owner, open_dir(&pid), &mut bytes.as_mut_slice(), 0)
            .unwrap()
            .unwrap();
        let entries = decode_directory_entries(&bytes[..page.length as usize]).unwrap();
        assert!(entries.iter().any(|entry| entry.name == "cwd"
            && entry.file_type == FileType::SymbolicLink
            && entry.ino_info == Some(link.node_info)));

        rename(&owner, None, "/old", None, "/new", user)
            .unwrap()
            .unwrap();
        assert_eq!(read_cwd(self_cwd), Ok(Ok("/new".into())));
        assert_eq!(
            path_status(&owner, None, self_cwd, user, true),
            path_status(&owner, None, "/new", user, true)
        );
        rmdir(&owner, None, "/new", user).unwrap().unwrap();
        assert_eq!(
            read_cwd(self_cwd),
            Ok(Err(FileError::NoSuchFileOrDirectory))
        );

        assert_eq!(
            getcwd(&owner, None),
            Ok(Err(FileError::NoSuchFileOrDirectory))
        );
        chdir(&owner, None, PathAnchor::None, "/", user)
            .unwrap()
            .unwrap();
        assert_eq!(read_cwd(self_cwd), Ok(Ok("/".into())));
        assert_eq!(link_status().node_info, link.node_info);
        owner
            .complete_exit(ProcessExitStatus::Exited { code: 0 }, CpuTime::default())
            .unwrap();
        assert!(owner.fs_state.cwd.lock().is_none());
    }

    #[test]
    fn procfs_reports_broker_owned_executable() {
        use crate::fs::{composer::Composer, procfs::ProcFs};
        use litebox_broker_protocol::fs::decode_directory_entries;
        use litebox_broker_protocol::process::{CpuTime, ProcessExitStatus};

        let fs = Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
            .mount("/", InMem::<TestPlatform>::new)
            .mount("/proc", ProcFs::new)
            .build()
            .unwrap();
        let (broker, owner, root, sink) =
            broker_with_root_anchor(Arc::new(Resolver::<TestPlatform, _>::new(fs)));
        owner.complete_start().unwrap();
        let other = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let user = privileged_subject(&owner);
        let self_exe = "/proc/self/exe";
        let pid = alloc::format!("/proc/{}", owner.id().0);
        let pid_exe = alloc::format!("{pid}/exe");
        let read_exe = |process, path| read_link(process, None, path, privileged_subject(process));
        assert_eq!(
            read_exe(&owner, self_exe),
            Ok(Err(FileError::NoSuchFileOrDirectory))
        );

        mkdir(&owner, None, "/bin", user, FileMode::RWXU)
            .unwrap()
            .unwrap();
        let program = open(
            &owner,
            None,
            "/bin/program",
            user,
            FileAccessMode::ReadOnly,
            FileOpenFlags::CREATE,
            FileMode::RWXU,
            &sink,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            set_process_executable(&owner, root),
            Ok(Err(FileError::NotFile))
        );
        assert_eq!(
            set_process_executable(&other, program),
            Err(BrokerError::UnknownObject)
        );
        let executable = owner
            .duplicate_object_reference_to(program, &owner, ObjectRights::WAIT)
            .unwrap();
        set_process_executable(&owner, executable).unwrap().unwrap();
        let program_status = handle_status(&owner, executable).unwrap().unwrap();
        owner.close_object_reference(executable).unwrap();
        owner.close_object_reference(program).unwrap();
        assert_eq!(read_exe(&owner, self_exe), Ok(Ok("/bin/program".into())));
        assert_eq!(read_exe(&owner, &pid_exe), Ok(Ok("/bin/program".into())));

        // A child inherits the link until it loads its own, and the link survives the file's
        // removal.
        let child = owner.create_child(owner.pid_namespace(), false).unwrap();
        child.complete_start().unwrap();
        assert_eq!(read_exe(&child, self_exe), Ok(Ok("/bin/program".into())));
        assert_eq!(
            set_security(
                &child,
                None,
                self_exe,
                privileged_subject(&child),
                true,
                SecurityDescriptorChange {
                    owner: None,
                    group: None,
                    access: Some(FileMode::RUSR),
                },
            ),
            Ok(Err(FileError::NotSupported))
        );
        assert_eq!(
            set_security(
                &child,
                None,
                self_exe,
                privileged_subject(&child),
                true,
                SecurityDescriptorChange {
                    owner: None,
                    group: Some(crate::test_support::ownership(0, 1).group),
                    access: None,
                },
            ),
            Ok(Err(FileError::NotSupported))
        );
        assert_eq!(
            mkdir(
                &child,
                None,
                "/proc/self/exe/child",
                privileged_subject(&child),
                FileMode::RWXU
            ),
            Ok(Err(FileError::ComponentNotDirectory))
        );
        unlink(&owner, None, "/bin/program", user).unwrap().unwrap();
        assert!(matches!(read_exe(&child, self_exe), Ok(Ok(_))));
        assert_eq!(
            path_status(&child, None, self_exe, privileged_subject(&child), true),
            Ok(Ok(program_status))
        );
        let reopened = open(
            &child,
            None,
            self_exe,
            privileged_subject(&child),
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
            FileMode::empty(),
            &sink,
        )
        .unwrap()
        .unwrap();
        assert_eq!(handle_status(&child, reopened), Ok(Ok(program_status)));
        assert_eq!(
            child.object_reference(reopened).unwrap().1,
            ObjectRights::WAIT
        );

        let mut bytes = [0; 128];
        let dir = open(
            &owner,
            None,
            &pid,
            user,
            FileAccessMode::ReadOnly,
            FileOpenFlags::DIRECTORY,
            FileMode::empty(),
            &sink,
        )
        .unwrap()
        .unwrap();
        let page = read_directory(&owner, dir, &mut bytes.as_mut_slice(), 0)
            .unwrap()
            .unwrap();
        let entries = decode_directory_entries(&bytes[..page.length as usize]).unwrap();
        let [cwd, exe, root_link] = ["cwd", "exe", "root"].map(|name| {
            entries
                .iter()
                .find(|entry| entry.name == name)
                .and_then(|entry| entry.ino_info)
                .unwrap()
        });
        assert!(cwd != exe && exe != root_link && cwd != root_link);
        assert_eq!(read_exe(&owner, "/proc/self/root"), Ok(Ok("/".into())));
        assert_eq!(
            path_status(&owner, None, "/proc/self/root/bin", user, true),
            path_status(&owner, None, "/bin", user, true)
        );

        owner
            .complete_exit(ProcessExitStatus::Exited { code: 0 }, CpuTime::default())
            .unwrap();
        assert!(owner.executable.lock().is_none());
    }

    #[test]
    fn procfs_reopen_checks_the_file_mode_for_a_non_root_user() {
        use crate::fs::{composer::Composer, in_mem::InitialNode, procfs::ProcFs};
        use litebox_broker_protocol::fd::FdKind;

        let fs = Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
            .mount("/", |allocator| {
                InMem::<TestPlatform>::new_initialized(
                    [(
                        "/read-only",
                        InitialNode::File {
                            mode: FileMode::RUSR | FileMode::RGRP | FileMode::ROTH,
                            owner: crate::test_support::ownership(1000, 1000),
                            data: alloc::borrow::Cow::Borrowed(b""),
                        },
                    )],
                    allocator,
                )
            })
            .mount("/proc", ProcFs::new)
            .build()
            .unwrap();
        let (_broker, process, sink) = broker_with_rights(
            Arc::new(Resolver::<TestPlatform, _>::new(fs)),
            ObjectRights::all(),
        );
        process.complete_start().unwrap();
        let user = process
            .create_subject(crate::test_support::subject(
                1000,
                1000,
                Privileges::empty(),
            ))
            .unwrap();
        let open_as_user = |path, access| {
            open(
                &process,
                None,
                path,
                user,
                access,
                FileOpenFlags::NONE,
                FileMode::empty(),
                &sink,
            )
        };
        let handle = open_as_user("/read-only", FileAccessMode::ReadOnly)
            .unwrap()
            .unwrap();
        assert_eq!(
            process.object_reference(handle).unwrap().1,
            ObjectRights::all()
        );
        let ([fd], _) = process
            .reserve_fds::<1>(false)
            .unwrap()
            .install(&process, &process, [(handle, FdKind::File)], &sink)
            .unwrap();
        let path = alloc::format!("/proc/self/fd/{}", fd.number.0);
        assert!(
            open_as_user(&path, FileAccessMode::ReadOnly)
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            open_as_user(&path, FileAccessMode::ReadWrite),
            Ok(Err(FileError::AccessNotAllowed))
        );
    }

    #[test]
    fn procfs_reopens_a_file_from_another_resolver() {
        use crate::fs::{composer::Composer, procfs::ProcFs};
        use litebox_broker_protocol::fd::FdKind;

        let fs = Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
            .mount("/", InMem::<TestPlatform>::new)
            .mount("/proc", ProcFs::new)
            .build()
            .unwrap();
        let (broker, owner, _, sink) =
            broker_with_root_anchor(Arc::new(Resolver::<TestPlatform, _>::new(fs)));
        owner.complete_start().unwrap();
        let other_fs: Arc<dyn FileService> = Arc::new(Resolver::<TestPlatform, _>::new(InMem::<
            TestPlatform,
        >::new(
            InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
        )));
        let other = broker
            .core
            .create_process(
                CallerCredential::Unauthenticated,
                &broker.pid_namespace,
                &other_fs,
                &broker.job,
                broker.host_names.clone(),
                None,
            )
            .unwrap();
        let user = privileged_subject(&owner);
        let handle = open(
            &other,
            None,
            "/external",
            privileged_subject(&other),
            FileAccessMode::WriteOnly,
            FileOpenFlags::CREATE,
            FileMode::RWXU,
            &sink,
        )
        .unwrap()
        .unwrap();
        write(&other, handle, &&b"other"[..], None)
            .unwrap()
            .unwrap();
        let status = handle_status(&other, handle).unwrap().unwrap();
        let imported = other
            .duplicate_object_reference_to(handle, &owner, ObjectRights::WAIT)
            .unwrap();
        let ([fd], _) = owner
            .reserve_fds::<1>(false)
            .unwrap()
            .install(&owner, &owner, [(imported, FdKind::File)], &sink)
            .unwrap();
        let path = alloc::format!("/proc/self/fd/{}", fd.number.0);
        assert_eq!(path_status(&owner, None, &path, user, true), Ok(Ok(status)));
        assert_eq!(
            open(
                &owner,
                None,
                &path,
                user,
                FileAccessMode::WriteOnly,
                FileOpenFlags::NONE,
                FileMode::empty(),
                &sink
            ),
            Ok(Err(FileError::AccessNotAllowed))
        );
        let reopened = open(
            &owner,
            None,
            &path,
            user,
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
            FileMode::empty(),
            &sink,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            owner.object_reference(reopened).unwrap().1,
            ObjectRights::WAIT
        );
        let mut bytes = [0; 5];
        assert_eq!(
            read(&owner, reopened, &mut bytes.as_mut_slice(), None),
            Ok(Ok(5))
        );
        assert_eq!(&bytes, b"other");
    }

    #[test]
    fn relative_directory_handles_are_process_scoped() {
        let fs = InMem::<TestPlatform>::new(
            InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
        );
        let (broker, owner, anchor, sink) =
            broker_with_root_anchor(Arc::new(Resolver::<TestPlatform, _>::new(fs)));
        let other = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let user = privileged_subject(&owner);
        assert_eq!(
            mkdir(
                &other,
                Some(anchor),
                "old",
                privileged_subject(&other),
                FileMode::RWXU
            ),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            mkdir(&owner, Some(anchor), "old", user, FileMode::RWXU),
            Ok(Ok(()))
        );
        assert_eq!(
            rename(&owner, Some(anchor), "old", Some(anchor), "new", user),
            Ok(Ok(()))
        );
        assert_eq!(
            path_status(&owner, Some(anchor), "new", user, true)
                .unwrap()
                .unwrap()
                .node_info,
            path_status(&owner, None, "/new", user, true)
                .unwrap()
                .unwrap()
                .node_info
        );
        let regular = open(
            &owner,
            Some(anchor),
            "file",
            user,
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
            FileMode::RWXU,
            &sink,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            path_status(&owner, Some(regular), ".", user, true),
            Ok(Err(FileError::ComponentNotDirectory))
        );
        owner.close_object_reference(regular).unwrap();

        for (dir, path) in [
            (Some(anchor), "/new"),
            (None, "new"),
            (Some(anchor), ""),
            (Some(anchor), "bad\0path"),
        ] {
            assert_eq!(
                path_status(&owner, dir, path, user, true),
                Ok(Err(FileError::InvalidPathname))
            );
            // Each side of a rename is checked against its own directory.
            assert_eq!(
                rename(&owner, Some(anchor), "new", dir, path, user),
                Ok(Err(FileError::InvalidPathname))
            );
        }
        owner.close_object_reference(anchor).unwrap();
        assert_eq!(
            path_status(&owner, Some(anchor), "new", user, true),
            Err(BrokerError::UnknownObject)
        );
    }

    #[test]
    fn relative_directory_handles_are_file_system_scoped() {
        use crate::fs::read_only::ReadOnly;

        let allocators = InodeAllocators::new(crate::test_support::FILE_SERVICE);
        let in_mem = || InMem::<TestPlatform>::new(allocators.next());
        let (broker, owner, anchor, _sink) =
            broker_with_root_anchor(Arc::new(Resolver::<TestPlatform, _>::new(in_mem())));
        let user = privileged_subject(&owner);

        // Another resolver of the same type fails the identity check; one over another backend
        // fails the downcast.
        let other_file_systems: [Arc<dyn FileService>; 2] = [
            Arc::new(Resolver::<TestPlatform, _>::new(in_mem())),
            Arc::new(Resolver::<TestPlatform, _>::new(ReadOnly::new(in_mem()))),
        ];
        for fs in &other_file_systems {
            let other = broker
                .core
                .create_process(
                    CallerCredential::Unauthenticated,
                    &broker.pid_namespace,
                    fs,
                    &broker.job,
                    broker.host_names.clone(),
                    None,
                )
                .unwrap();
            let transferred = owner
                .duplicate_object_reference_to(anchor, &other, ObjectRights::WAIT)
                .unwrap();
            assert_eq!(
                mkdir(
                    &other,
                    Some(transferred),
                    "x",
                    privileged_subject(&other),
                    FileMode::RWXU
                ),
                Err(BrokerError::InvalidRights)
            );
            assert_eq!(
                path_status(
                    &other,
                    Some(transferred),
                    ".",
                    privileged_subject(&other),
                    true
                ),
                Err(BrokerError::InvalidRights)
            );
            assert_eq!(
                path_status(&other, None, "/x", privileged_subject(&other), true),
                Ok(Err(FileError::NoSuchFileOrDirectory))
            );
        }
        assert_eq!(
            path_status(&owner, None, "/x", user, true),
            Ok(Err(FileError::NoSuchFileOrDirectory))
        );
    }

    #[test]
    fn a_mount_moved_onto_the_root_is_all_its_mover_sees() {
        let fs: Arc<dyn FileService> = Arc::new(Resolver::<TestPlatform, _>::new(
            crate::fs::composer::Composer::<TestPlatform>::builder(
                crate::test_support::FILE_SERVICE,
            )
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap(),
        ));
        let (broker, owner, _, sink) = broker_with_root_anchor(Arc::clone(&fs));
        let user = privileged_subject(&owner);
        for path in ["/c", "/c/inner"] {
            assert_eq!(mkdir(&owner, None, path, user, FileMode::RWXU), Ok(Ok(())));
            assert_eq!(mount_in_mem(&owner, path, user), Ok(Ok(())));
        }
        assert_eq!(
            mkdir(&owner, None, "/c/plain", user, FileMode::RWXU),
            Ok(Ok(()))
        );
        let move_to_root = move_mount;
        let _sharer = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        assert_eq!(
            move_to_root(&owner, "/c", "/", user),
            Ok(Err(FileError::Busy)),
            "another process shares the mount namespace"
        );

        let alone = || {
            broker
                .core
                .create_process(
                    CallerCredential::Unauthenticated,
                    &broker.pid_namespace,
                    &fs.copy_mount_view().unwrap(),
                    &broker.job,
                    broker.host_names.clone(),
                    None,
                )
                .unwrap()
        };
        let mover = alone();
        let mover_user = privileged_subject(&mover);
        let old_root = open(
            &mover,
            None,
            "/",
            mover_user,
            FileAccessMode::ReadOnly,
            FileOpenFlags::PATH,
            FileMode::default(),
            &sink,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            chdir(&mover, None, PathAnchor::None, "/c/inner", mover_user),
            Ok(Ok(()))
        );
        let other = mover
            .create_subject(crate::test_support::subject(
                1000,
                1000,
                Privileges::empty(),
            ))
            .unwrap();
        for (source, target, user, error) in [
            ("/c", "/", other, FileError::NotOwner),
            ("/c", "/c/inner", mover_user, FileError::NotSupported),
            (
                "/c",
                "/missing",
                mover_user,
                FileError::NoSuchFileOrDirectory,
            ),
            (
                "/c/missing",
                "/",
                mover_user,
                FileError::NoSuchFileOrDirectory,
            ),
            ("/", "/", mover_user, FileError::InvalidArgument),
            ("/c/plain", "/", mover_user, FileError::InvalidArgument),
            ("c", "/", mover_user, FileError::InvalidPathname),
        ] {
            assert_eq!(
                move_to_root(&mover, source, target, user),
                Ok(Err(error)),
                "{source} onto {target}"
            );
        }
        // The endpoints are the directories the paths resolve to.
        assert_eq!(
            move_to_root(&mover, "/c/inner/..", "/c/inner/../..", mover_user),
            Ok(Ok(()))
        );

        assert_eq!(getcwd(&mover, None), Ok(Ok("/".into())));
        let status =
            |path| path_status(&mover, None, path, mover_user, true).map(|r| r.map(|_| ()));
        assert_eq!(status("/inner"), Ok(Ok(())));
        assert_eq!(status("/c"), Ok(Err(FileError::NoSuchFileOrDirectory)));
        assert_eq!(status("/.."), Ok(Ok(())));
        assert_eq!(status("/../inner"), Ok(Ok(())));
        assert_eq!(
            path_status(&mover, Some(old_root), "c", mover_user, true).map(|r| r.map(|_| ())),
            Err(BrokerError::InvalidRights),
            "a handle from the old root names nothing in the new one"
        );
        assert_eq!(
            path_status(&owner, None, "/c/inner", user, true).map(|r| r.map(|_| ())),
            Ok(Ok(())),
            "other mount namespaces are unchanged"
        );
    }

    #[test]
    fn a_process_joining_a_mount_view_starts_at_its_root() {
        use litebox_broker_protocol::fd::FdResponse;
        use litebox_broker_protocol::process::OpenProcessHandleRequest;

        let fs: Arc<dyn FileService> = Arc::new(Resolver::<TestPlatform, _>::new(
            crate::fs::composer::Composer::<TestPlatform>::builder(
                crate::test_support::FILE_SERVICE,
            )
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap(),
        ));
        let (broker, owner, _, sink) = broker_with_root_anchor(Arc::clone(&fs));
        let user = privileged_subject(&owner);
        assert_eq!(mkdir(&owner, None, "/c", user, FileMode::RWXU), Ok(Ok(())));
        assert_eq!(mount_in_mem(&owner, "/c", user), Ok(Ok(())));
        for path in ["/c/inner", "/c/other"] {
            assert_eq!(mkdir(&owner, None, path, user, FileMode::RWXU), Ok(Ok(())));
        }
        let alone = || {
            let process = broker
                .core
                .create_process(
                    CallerCredential::Unauthenticated,
                    &broker.pid_namespace,
                    &fs.copy_mount_view().unwrap(),
                    &broker.job,
                    broker.host_names.clone(),
                    None,
                )
                .unwrap();
            process.complete_start().unwrap();
            process
        };
        let source = alone();
        assert_eq!(
            move_mount(&source, "/c", "/", privileged_subject(&source)),
            Ok(Ok(()))
        );
        let join = |process: &BrokerProcess| {
            let FdResponse::Installed { first, .. } = process
                .create_pidfd(
                    process,
                    OpenProcessHandleRequest {
                        process_id: source.id(),
                        flags: FileOpenFlags::NONE,
                    },
                    true,
                    &sink,
                )
                .unwrap()
            else {
                panic!("expected a pidfd")
            };
            process.join_pidfd_namespaces(process, first.number, false, true)
        };

        let joiner = alone();
        assert_eq!(
            chdir(
                &joiner,
                None,
                PathAnchor::None,
                "/c/inner",
                privileged_subject(&joiner)
            ),
            Ok(Ok(()))
        );
        join(&joiner).unwrap();
        assert_eq!(getcwd(&joiner, None), Ok(Ok("/".into())));
        let status = |path| {
            path_status(&joiner, None, path, privileged_subject(&joiner), true)
                .map(|r| r.map(|_| ()))
        };
        assert_eq!(status("/inner"), Ok(Ok(())));
        assert_eq!(status("/c"), Ok(Err(FileError::NoSuchFileOrDirectory)));
        // The two share the view now, so neither can move its root.
        assert_eq!(
            mount_in_mem(&joiner, "/other", privileged_subject(&joiner)),
            Ok(Ok(()))
        );
        assert_eq!(
            move_mount(&source, "/other", "/", privileged_subject(&source)),
            Ok(Err(FileError::Busy))
        );
    }

    #[test]
    fn inherited_handles_use_the_receivers_mount_view() {
        use litebox_broker_protocol::fs::{
            FileTimeUpdate, FileTimestamp, decode_directory_entries,
        };

        let fs: Arc<dyn FileService> = Arc::new(Resolver::<TestPlatform, _>::new(
            crate::fs::composer::Composer::<TestPlatform>::builder(
                crate::test_support::FILE_SERVICE,
            )
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap(),
        ));
        let (broker, owner, root, sink) = broker_with_root_anchor(Arc::clone(&fs));
        let user = privileged_subject(&owner);
        assert_eq!(
            mkdir(&owner, None, "/work", user, FileMode::RWXU),
            Ok(Ok(()))
        );
        assert_eq!(mount_in_mem(&owner, "/work", user), Ok(Ok(())));
        assert_eq!(
            mkdir(&owner, None, "/work/m", user, FileMode::RWXU),
            Ok(Ok(()))
        );
        let work = open(
            &owner,
            None,
            "/work",
            user,
            FileAccessMode::ReadOnly,
            FileOpenFlags::PATH,
            FileMode::default(),
            &sink,
        )
        .unwrap()
        .unwrap();
        let file = open(
            &owner,
            None,
            "/work/file",
            user,
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
            FileMode::RWXU,
            &sink,
        )
        .unwrap()
        .unwrap();
        let [d, sub] = ["/work/d", "/work/d/sub"].map(|path| {
            assert_eq!(mkdir(&owner, None, path, user, FileMode::RWXU), Ok(Ok(())));
            open(
                &owner,
                None,
                path,
                user,
                FileAccessMode::ReadOnly,
                FileOpenFlags::DIRECTORY,
                FileMode::default(),
                &sink,
            )
            .unwrap()
            .unwrap()
        });
        assert_eq!(
            mkdir(&owner, None, "/work/d/s", user, FileMode::RWXU),
            Ok(Ok(()))
        );
        assert_eq!(mount_in_mem(&owner, "/work/d/s", user), Ok(Ok(())));
        let d_file = open(
            &owner,
            None,
            "/work/d/f",
            user,
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
            FileMode::RWXU,
            &sink,
        )
        .unwrap()
        .unwrap();
        let child = broker
            .core
            .create_process(
                CallerCredential::Unauthenticated,
                &broker.pid_namespace,
                &fs.copy_mount_view().unwrap(),
                &broker.job,
                broker.host_names.clone(),
                None,
            )
            .unwrap();
        let [
            child_root,
            child_work,
            child_file,
            child_d,
            child_sub,
            child_d_file,
        ] = [root, work, file, d, sub, d_file].map(|handle| {
            owner
                .duplicate_object_reference_to(handle, &child, ObjectRights::WAIT)
                .unwrap()
        });
        let child_user = privileged_subject(&child);
        assert_eq!(mount_in_mem(&child, "/work/m", child_user), Ok(Ok(())));
        let node = |process: &BrokerProcess, directory, path| {
            path_status(process, directory, path, privileged_subject(process), true)
                .unwrap()
                .unwrap()
                .node_info
        };

        // Lookups through inherited handles see the receiver's later mount, not the sender's.
        let private_mount = node(&child, None, "/work/m");
        assert_ne!(node(&owner, Some(work), "m"), private_mount);
        for (directory, path) in [
            (child_work, "m"),
            (child_work, "../work/m"),
            (child_root, "work/m"),
        ] {
            assert_eq!(node(&child, Some(directory), path), private_mount);
        }
        let created = open(
            &child,
            Some(child_work),
            "m/f",
            child_user,
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
            FileMode::RWXU,
            &sink,
        )
        .unwrap()
        .unwrap();
        child.close_object_reference(created).unwrap();
        assert!(matches!(
            path_status(&child, None, "/work/m/f", child_user, true),
            Ok(Ok(_))
        ));
        assert_eq!(
            path_status(&owner, None, "/work/m/f", user, true),
            Ok(Err(FileError::NoSuchFileOrDirectory))
        );

        // The shared mount itself is one filesystem in both views.
        assert_eq!(
            mkdir(&child, Some(child_work), "both", child_user, FileMode::RWXU),
            Ok(Ok(()))
        );
        assert_eq!(
            node(&owner, None, "/work/both"),
            node(&child, None, "/work/both")
        );
        assert_eq!(
            path_status(&child, Some(child_file), ".", child_user, true),
            Ok(Err(FileError::ComponentNotDirectory))
        );

        // Listing and naming inherited directories use the receiver's mounts too: the sender's
        // later mounts over and below `/work/d` neither appear in it nor hide its renamed child.
        assert_eq!(mount_in_mem(&owner, "/work/d", user), Ok(Ok(())));
        assert_eq!(
            mkdir(&owner, None, "/work/d/p", user, FileMode::RWXU),
            Ok(Ok(()))
        );
        assert_eq!(mount_in_mem(&owner, "/work/d/p", user), Ok(Ok(())));
        assert_eq!(
            rename(
                &child,
                None,
                "/work/d/sub",
                None,
                "/work/d/moved",
                child_user
            ),
            Ok(Ok(()))
        );
        let mut bytes = [0; 256];
        let page = read_directory(&child, child_d, &mut bytes.as_mut_slice(), 0)
            .unwrap()
            .unwrap();
        let mut names: alloc::vec::Vec<_> =
            decode_directory_entries(&bytes[..page.length as usize])
                .unwrap()
                .into_iter()
                .map(|entry| entry.name)
                .collect();
        names.sort_unstable();
        assert_eq!(names, [".", "..", "f", "moved", "s"]);
        assert_eq!(
            handle_path(&child, child_sub),
            Ok(Ok("/work/d/moved".into()))
        );
        let mtime = FileTimestamp {
            seconds: 123,
            nanoseconds: 456,
        };
        let times = SetFileTimes {
            access: FileTimeUpdate::Omit,
            modify: FileTimeUpdate::Set(mtime),
        };
        let modified = |handle| {
            handle_status(&owner, handle)
                .unwrap()
                .unwrap()
                .times
                .map(|times| times.modified)
        };
        assert_eq!(
            set_times(&child, child_d_file, child_user, &times),
            Ok(Ok(()))
        );
        assert_eq!(modified(d_file), Some(mtime));

        // A shared directory opened from one of the sender's private ones is a lookup anchor too.
        let open_path = |directory, path| {
            open(
                &owner,
                directory,
                path,
                user,
                FileAccessMode::ReadOnly,
                FileOpenFlags::PATH,
                FileMode::default(),
                &sink,
            )
            .unwrap()
            .unwrap()
        };
        let owner_d = open_path(None, "/work/d");
        let owner_s = open_path(Some(owner_d), "s");
        let child_s = owner
            .duplicate_object_reference_to(owner_s, &child, ObjectRights::WAIT)
            .unwrap();
        assert_eq!(
            node(&child, Some(child_s), "."),
            node(&child, None, "/work/d/s")
        );

        // It and a file the sender opens below it in a private mount are named through the
        // receiver's mounts, which see a rename the sender's later mount over its parent hides.
        for path in ["/work/d/s/x", "/work/d/s/x/old"] {
            assert_eq!(mkdir(&owner, None, path, user, FileMode::RWXU), Ok(Ok(())));
        }
        let owner_old = open_path(Some(owner_d), "s/x/old");
        assert_eq!(
            rename(
                &child,
                None,
                "/work/d/s/x/old",
                None,
                "/work/d/s/x/new",
                child_user
            ),
            Ok(Ok(()))
        );
        assert_eq!(
            mkdir(&owner, None, "/work/d/s/x/new/m", user, FileMode::RWXU),
            Ok(Ok(()))
        );
        assert_eq!(mount_in_mem(&owner, "/work/d/s/x/new/m", user), Ok(Ok(())));
        let owner_f = open(
            &owner,
            Some(owner_old),
            "m/f",
            user,
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
            FileMode::RWXU,
            &sink,
        )
        .unwrap()
        .unwrap();
        assert_eq!(mount_in_mem(&owner, "/work/d/s/x", user), Ok(Ok(())));
        for (handle, path) in [
            (owner_old, "/work/d/s/x/new"),
            (owner_f, "/work/d/s/x/new/m/f"),
        ] {
            let shared = owner
                .duplicate_object_reference_to(handle, &child, ObjectRights::WAIT)
                .unwrap();
            assert_eq!(handle_path(&child, shared), Ok(Ok(path.into())));
            // A view lacking the file is never asked to update it.
            assert_eq!(set_times(&child, shared, child_user, &times), Ok(Ok(())));
            assert_eq!(modified(handle), Some(mtime));
        }
    }

    #[test]
    fn file_status_excludes_object_type_mode_bits() {
        let mut status = FileStatus {
            file_type: FileType::RegularFile,
            mode: FileMode::from_bits_retain(0o100644),
            size: u64::MAX,
            owner: crate::test_support::ownership(0, 0).owner,
            group: crate::test_support::ownership(0, 0).group,
            node_info: FileNodeInfo {
                dev: u64::MAX,
                ino: u64::MAX - 1,
                rdev: NonZeroU64::new(u64::MAX),
            },
            blksize: u64::MAX,
            times: None,
        };
        let mut expected = status;
        expected.mode = FileMode::from_bits(0o644).unwrap();

        mask_status_mode(&mut status);

        assert_eq!(status, expected);
    }

    /// A read-only mount refuses write access to every subject for files, directories and
    /// symbolic links, and to everything but a device's data; privileges override search, but not
    /// a regular file's missing execute bits.
    #[test]
    fn check_access_reports_read_only_mounts_and_privileges() {
        use crate::fs::composer::Composer;
        use crate::fs::devices::Devices;
        use crate::fs::in_mem::InitialNode;
        use crate::fs::read_only::ReadOnly;
        use crate::random::TestRandomProvider;
        use crate::test_support::{FILE_SERVICE, TestStdioProvider, ownership, subject};

        let owner = ownership(0, 0);
        let rw = FileMode::RUSR | FileMode::WUSR | FileMode::RGRP;
        let rw = rw | FileMode::WGRP | FileMode::ROTH | FileMode::WOTH;
        let all = FileMode::RWXU | FileMode::RWXG | FileMode::RWXO;
        let nodes = || {
            [
                ("/dir", InitialNode::Directory { mode: all, owner }),
                (
                    "/file",
                    InitialNode::File {
                        mode: rw,
                        owner,
                        data: alloc::borrow::Cow::default(),
                    },
                ),
                (
                    "/link",
                    InitialNode::Symlink {
                        mode: all,
                        owner,
                        target: "file".into(),
                    },
                ),
                (
                    "/locked",
                    InitialNode::Directory {
                        mode: FileMode::empty(),
                        owner,
                    },
                ),
            ]
        };
        let fs = Composer::<TestPlatform>::builder(FILE_SERVICE)
            .mount("/", |allocator| {
                InMem::<TestPlatform>::new_initialized(nodes(), allocator)
            })
            .mount("/ro", |allocator| {
                ReadOnly::new(InMem::<TestPlatform>::new_initialized(nodes(), allocator))
            })
            .mount("/ro/dev", |allocator| {
                ReadOnly::new(Devices::new(
                    allocator,
                    Arc::new(TestStdioProvider::default()),
                    Arc::new(TestRandomProvider),
                ))
            })
            .build()
            .unwrap();
        let (_broker, process, _sink) = broker_with_rights(
            Arc::new(Resolver::<TestPlatform, _>::new(fs)),
            ObjectRights::all(),
        );
        let root = privileged_subject(&process);
        let user = process
            .create_subject(subject(1000, 1000, Privileges::empty()))
            .unwrap();
        let check = |path: &str, subject, file, directory| {
            let masks = AccessMasks {
                file,
                directory,
                other: file,
            };
            check_access(&process, PathAnchor::None, path, subject, false, masks).unwrap()
        };
        for subject in [root, user] {
            for path in ["/file", "/dir", "/link"] {
                assert_eq!(
                    check(path, subject, Rights::WRITE, Rights::ADD_ENTRY),
                    Ok(())
                );
                assert_eq!(
                    check(
                        &alloc::format!("/ro{path}"),
                        subject,
                        Rights::WRITE,
                        Rights::ADD_ENTRY
                    ),
                    Err(FileError::ReadOnlyFs),
                    "{path}"
                );
            }
            assert_eq!(
                check("/ro/dev/null", subject, Rights::WRITE, Rights::ADD_ENTRY),
                Ok(())
            );
            // Changing such a node's metadata does write the filesystem.
            for rights in [Rights::WRITE_SECURITY, Rights::WRITE | Rights::TOUCH] {
                assert_eq!(
                    check("/ro/dev/null", subject, rights, Rights::empty()),
                    Err(FileError::ReadOnlyFs)
                );
            }
        }
        assert_eq!(
            check("/locked", root, Rights::empty(), Rights::TRAVERSE),
            Ok(())
        );
        assert_eq!(
            check("/locked", user, Rights::empty(), Rights::TRAVERSE),
            Err(FileError::AccessNotAllowed)
        );
        assert_eq!(
            check("/file", root, Rights::EXECUTE, Rights::empty()),
            Err(FileError::AccessNotAllowed)
        );
    }

    /// A pending vfork child's `/proc/self/fd/<n>` names its own descriptor, which keeps its
    /// mount's read-only state.
    #[test]
    fn check_access_reads_a_pending_childs_proc_fd() {
        use crate::fs::{composer::Composer, procfs::ProcFs, read_only::ReadOnly};
        use litebox_broker_protocol::process::AllocateChildRequest;

        let fs = Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
            .mount("/", InMem::<TestPlatform>::new)
            .mount("/proc", ProcFs::new)
            .mount("/ro", |allocator| {
                ReadOnly::new(InMem::<TestPlatform>::new_initialized(
                    [(
                        "/file",
                        crate::fs::in_mem::InitialNode::File {
                            mode: FileMode::RUSR | FileMode::WUSR,
                            owner: crate::test_support::ownership(0, 0),
                            data: alloc::borrow::Cow::Borrowed(b""),
                        },
                    )],
                    allocator,
                ))
            })
            .build()
            .unwrap();
        let broker = crate::test_support::TestBrokerBuilder::new(
            crate::PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
            crate::test_support::deployment_setting(),
        )
        .with_file_service(Arc::new(Resolver::<TestPlatform, _>::new(fs)))
        .build()
        .unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let sink: Arc<dyn ReadinessSink> =
            Arc::new(crate::readiness::tests::TestReadinessSink::default());
        process.complete_start().unwrap();
        let root = privileged_subject(&process);
        let child = process
            .allocate_child_process(AllocateChildRequest::default())
            .unwrap()
            .process_id;
        let handle = open(
            &process,
            None,
            "/ro/file",
            root,
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
            FileMode::empty(),
            &sink,
        )
        .unwrap()
        .unwrap();
        let ([fd], _) = process
            .with_fd_target(Some(child), |target| {
                target.reserve_fds::<1>(false)?.install(
                    &process,
                    target,
                    [(handle, FdKind::File)],
                    &sink,
                )
            })
            .unwrap();
        let path = alloc::format!("/proc/self/fd/{}", fd.number.0);
        let check = |anchor, rights| {
            let masks = AccessMasks {
                file: rights,
                directory: rights,
                other: rights,
            };
            check_access(&process, anchor, &path, root, true, masks).unwrap()
        };
        assert_eq!(
            check(PathAnchor::None, Rights::READ),
            Err(FileError::NoSuchFileOrDirectory)
        );
        assert_eq!(check(PathAnchor::PendingRoot(child), Rights::READ), Ok(()));
        assert_eq!(
            check(PathAnchor::PendingRoot(child), Rights::WRITE),
            Err(FileError::ReadOnlyFs)
        );
    }

    /// Like `stat`, an access check reads a pending child's descriptor as the child: the
    /// parent's `/proc/<parent>/fd/<n>` link, installed in the child, is not the child's own.
    #[test]
    fn check_access_reads_a_pending_childs_fd_as_the_child() {
        use crate::fs::{composer::Composer, procfs::ProcFs};
        use litebox_broker_protocol::process::AllocateChildRequest;

        let fs = Composer::<TestPlatform>::builder(crate::test_support::FILE_SERVICE)
            .mount("/", InMem::<TestPlatform>::new)
            .mount("/proc", ProcFs::new)
            .build()
            .unwrap();
        let broker = crate::test_support::TestBrokerBuilder::new(
            crate::PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
            crate::test_support::deployment_setting(),
        )
        .with_file_service(Arc::new(Resolver::<TestPlatform, _>::new(fs)))
        .build()
        .unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let sink: Arc<dyn ReadinessSink> =
            Arc::new(crate::readiness::tests::TestReadinessSink::default());
        process.complete_start().unwrap();
        let root = privileged_subject(&process);
        let child = process
            .allocate_child_process(AllocateChildRequest::default())
            .unwrap()
            .process_id;
        let open_path = |path: &str, flags| {
            open(
                &process,
                None,
                path,
                root,
                FileAccessMode::ReadOnly,
                FileOpenFlags::PATH | flags,
                FileMode::empty(),
                &sink,
            )
            .unwrap()
            .unwrap()
        };
        let install = |pending_child, handle| {
            let ([fd], _) = process
                .with_fd_target(pending_child, |target| {
                    target.reserve_fds::<1>(false)?.install(
                        &process,
                        target,
                        [(handle, FdKind::File)],
                        &sink,
                    )
                })
                .unwrap();
            fd.number
        };
        let fd = install(None, open_path("/", FileOpenFlags::DIRECTORY));
        let link = open_path(
            &alloc::format!("/proc/self/fd/{}", fd.0),
            FileOpenFlags::NO_FOLLOW,
        );
        let fd = install(Some(child), link);
        let FdResponse::FileFailed(error) = process
            .with_fd_target(Some(child), |target| {
                stat(target, &process, FileTarget::Fd(fd), root)
            })
            .unwrap()
        else {
            panic!("the child read the parent's descriptor link");
        };
        assert_eq!(
            check_access(
                &process,
                PathAnchor::PendingFd { child, fd },
                "",
                root,
                false,
                AccessMasks::default(),
            )
            .unwrap(),
            Err(error)
        );
    }
}
