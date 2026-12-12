// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Anonymous memory files, like Linux's `memfd_create`.
//!
//! A memory file is an unnamed regular file whose contents live in host shared
//! memory from the deployment's [`SharedFileMemoryProvider`], the same memory
//! that backs keyed shared segments, so every process that maps it shared sees
//! the same pages. Its page-rounded length is charged to the segment byte
//! budgets of its creator's job and the broker, and the number of memory files
//! is bounded like that of other files in host shared memory.
//!
//! Seals prohibit changes to the file for good, as Linux's `F_SEAL_*` do.

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::any::Any;
use core::sync::atomic::{AtomicU64, Ordering};

use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fs::{
    FileAccessMode, FileError, FileLockOperation, FileMode, FileNodeInfo, FileOpenFlags, FileSeals,
    FileSeekWhence, FileStatus, FileStatusFlags, FileType, FileUser, ReadDirectoryResponse,
    SetFileTimes,
};
use litebox_platform::buffer::{Buffer, ReadBuffer, WriteBuffer};
use spin::{Mutex, RwLock};

use super::super::OFlags;
use super::super::backend::Caller;
use super::super::errors::StorageError;
use super::super::resolver::Context;
use super::super::shared_storage::{
    CreateSharedMemoryError, SharedFile, SharedFileMemory, SharedMapping,
};
use super::super::storage::FileStorageMut;
use super::{DirectoryReadMode, File, OpenFile, ServiceResult};
use crate::object::{ObjectEntry, ObjectRights};
use crate::segment::MemoryFileCharge;
use crate::terminal::TerminalEndpoint;
use crate::{BrokerError, BrokerProcess, Result};

/// The device number memory files report, which no backend uses.
const MEMORY_FILE_DEVICE: u64 = u64::MAX - 1;

/// Seals that prohibit writing the contents.
const WRITE_SEALS: FileSeals = FileSeals::WRITE.union(FileSeals::FUTURE_WRITE);

/// The execute permission bits, which [`FileSeals::EXEC`] freezes.
const EXECUTE_BITS: FileMode = FileMode::XUSR.union(FileMode::XGRP).union(FileMode::XOTH);

/// Inode numbers of memory files, unique for the broker's lifetime.
static NEXT_INODE: AtomicU64 = AtomicU64::new(1);

/// Creates a memory file named `name` for `process` acting as `user`, open for
/// reading and writing, and returns a reference to it.
///
/// The file starts empty with `seals`, and is executable if `executable` is
/// set. Fails with `NotSupported` if the deployment has no host shared memory,
/// and with `NoSpace` if too many files are in host shared memory.
pub fn create_memory_file(
    process: &BrokerProcess,
    name: &str,
    user: FileUser,
    seals: FileSeals,
    executable: bool,
) -> Result<core::result::Result<ObjectHandle, FileError>> {
    let rights = process.require_object_rights(ObjectRights::WAIT | ObjectRights::WRITE)?;
    let Some((provider, limit)) = process.core.segments.memory_file_backing() else {
        return Ok(Err(FileError::NotSupported));
    };
    let Some(slot) = limit.reserve() else {
        return Ok(Err(FileError::NoSpace));
    };
    let reference = process.reserve_object_reference(rights)?;
    // Without any lock held: creating the memory calls into the host.
    let SharedFileMemory { storage, object } = match provider.create() {
        Ok(memory) => memory,
        Err(CreateSharedMemoryError::OutOfMemory) => return Err(BrokerError::OutOfMemory),
        Err(CreateSharedMemoryError::NoSpace) => return Ok(Err(FileError::NoSpace)),
        Err(CreateSharedMemoryError::Io) => return Ok(Err(FileError::Io)),
        Err(CreateSharedMemoryError::Unsupported) => return Ok(Err(FileError::NotSupported)),
    };
    let mut mode = FileMode::RUSR
        | FileMode::WUSR
        | FileMode::RGRP
        | FileMode::WGRP
        | FileMode::ROTH
        | FileMode::WOTH;
    if executable {
        mode |= EXECUTE_BITS;
    }
    let node = Arc::new(MemoryFileNode {
        name: String::from(name),
        ino: NEXT_INODE.fetch_add(1, Ordering::Relaxed),
        metadata: Mutex::new(Metadata { mode, owner: user }),
        contents: RwLock::new(Contents {
            storage,
            seals,
            mapped_writable: false,
            charge: MemoryFileCharge::new(process),
        }),
        shared: Arc::new(SharedFile::new(object, slot)),
    });
    let file = MemoryFile::open(node, FileAccessMode::ReadWrite, FileOpenFlags::NONE);
    reference
        .commit_with_readiness(ObjectEntry::File(file), None)
        .map(Ok)
}

/// Adds `seals` to the memory file `file`, which `rights` give access to.
///
/// Fails with `InvalidArgument` if `file` is not a memory file, `Sealed` if
/// it is sealed against more seals or not open for writing, as Linux reports
/// `EPERM`, and `Busy` if adding [`FileSeals::WRITE`] while the file was
/// ever mapped writable.
pub(super) fn add_seals(
    file: &File,
    rights: ObjectRights,
    seals: FileSeals,
) -> core::result::Result<(), FileError> {
    let file = MemoryFile::of(file)?;
    if !rights.contains(ObjectRights::WRITE) || !file.description.lock().access.writable() {
        return Err(FileError::Sealed);
    }
    let mut contents = file.node.contents.write();
    if contents.seals.contains(FileSeals::SEAL) {
        return Err(FileError::Sealed);
    }
    // XXX: Linux refuses only while writable shared mappings exist. Runners do
    // not report unmapping, so any writable mapping ever delivered counts.
    if seals.contains(FileSeals::WRITE)
        && !contents.seals.contains(FileSeals::WRITE)
        && contents.mapped_writable
    {
        return Err(FileError::Busy);
    }
    contents.seals |= seals;
    Ok(())
}

/// Returns the seals of the memory file `file`, failing with
/// `InvalidArgument` if it is not one.
pub(super) fn seals(file: &File) -> core::result::Result<FileSeals, FileError> {
    Ok(MemoryFile::of(file)?.node.contents.read().seals)
}

/// Fails with `Sealed` if `file` is a memory file whose seals prohibit
/// mapping it writable.
pub(super) fn check_writable_mapping(file: &File) -> core::result::Result<(), FileError> {
    match MemoryFile::of(file) {
        Ok(file) if file.node.contents.read().seals.intersects(WRITE_SEALS) => {
            Err(FileError::Sealed)
        }
        _ => Ok(()),
    }
}

/// The file itself, which every open description of it shares.
struct MemoryFileNode {
    name: String,
    ino: u64,
    metadata: Mutex<Metadata>,
    contents: RwLock<Contents>,
    /// The host object mapped by every process that maps the file shared.
    shared: Arc<SharedFile>,
}

struct Metadata {
    mode: FileMode,
    owner: FileUser,
}

struct Contents {
    storage: Box<dyn FileStorageMut>,
    seals: FileSeals,
    /// Whether a writable mapping of the file was ever delivered.
    mapped_writable: bool,
    charge: MemoryFileCharge,
}

impl Contents {
    fn len(&self) -> core::result::Result<usize, FileError> {
        self.storage.len().map_err(storage_error)
    }

    /// Changes the length to `length`, which `seals` must allow.
    fn resize(&mut self, length: usize) -> core::result::Result<(), FileError> {
        let current = self.len()?;
        if (length < current && self.seals.contains(FileSeals::SHRINK))
            || (length > current && self.seals.contains(FileSeals::GROW))
        {
            return Err(FileError::Sealed);
        }
        if !self.charge.resize(length as u64) {
            return Err(FileError::NoSpace);
        }
        if let Err(error) = self.storage.set_len(length) {
            self.recharge();
            return Err(storage_error(error));
        }
        Ok(())
    }

    /// Makes the charge follow the current length after a change that may
    /// have stopped partway.
    fn recharge(&mut self) {
        if let Ok(length) = self.storage.len() {
            // Shrinking always fits, and the length never exceeds the charge.
            let _ = self.charge.resize(length as u64);
        }
    }
}

/// One open description of a memory file.
struct MemoryFile {
    node: Arc<MemoryFileNode>,
    description: Mutex<Description>,
}

struct Description {
    position: usize,
    access: FileAccessMode,
    /// [`FileOpenFlags::NONBLOCKING`] and [`FileOpenFlags::APPEND`].
    flags: FileOpenFlags,
}

trait Access {
    fn readable(self) -> bool;
    fn writable(self) -> bool;
}

impl Access for FileAccessMode {
    fn readable(self) -> bool {
        matches!(self, Self::ReadOnly | Self::ReadWrite)
    }

    fn writable(self) -> bool {
        matches!(self, Self::WriteOnly | Self::ReadWrite)
    }
}

impl MemoryFile {
    fn open(node: Arc<MemoryFileNode>, access: FileAccessMode, flags: FileOpenFlags) -> File {
        File {
            state: Arc::new(Self {
                node,
                description: Mutex::new(Description {
                    position: 0,
                    access,
                    flags: description_flags(flags),
                }),
            }),
            readiness: None,
            terminal: None,
        }
    }

    fn of(file: &File) -> core::result::Result<&Self, FileError> {
        file.state
            .as_any()
            .downcast_ref::<Self>()
            .ok_or(FileError::InvalidArgument)
    }
}

/// The flags of `flags` that a description keeps.
fn description_flags(flags: FileOpenFlags) -> FileOpenFlags {
    let mut kept = FileOpenFlags::NONE;
    for flag in [FileOpenFlags::NONBLOCKING, FileOpenFlags::APPEND] {
        if flags.contains(flag) {
            kept = kept | flag;
        }
    }
    kept
}

fn storage_error(error: StorageError) -> FileError {
    match error {
        StorageError::NoSpace => FileError::NoSpace,
        StorageError::Fault | StorageError::Busy | StorageError::Io => FileError::Io,
    }
}

/// The offset `offset` selects, or the description's position, as a `usize`.
fn start(offset: Option<u64>, position: usize) -> core::result::Result<usize, FileError> {
    offset.map_or(Ok(position), |offset| {
        usize::try_from(offset)
            .ok()
            .filter(|offset| isize::try_from(*offset).is_ok())
            .ok_or(FileError::InvalidOffset)
    })
}

impl OpenFile for MemoryFile {
    fn is_directory(&self) -> bool {
        false
    }

    fn reopen(
        &self,
        _context: Context<'_>,
        flags: OFlags,
        _controlling_terminal: &dyn Fn() -> Option<Arc<dyn TerminalEndpoint>>,
    ) -> ServiceResult<File> {
        if flags.contains(OFlags::PATH) {
            // XXX: Opening a memory file only by path is not supported.
            return Ok(Err(FileError::NotSupported));
        }
        let access = if flags.contains(OFlags::RDWR) {
            FileAccessMode::ReadWrite
        } else if flags.contains(OFlags::WRONLY) {
            FileAccessMode::WriteOnly
        } else {
            FileAccessMode::ReadOnly
        };
        if flags.contains(OFlags::TRUNC) && access.writable() {
            let mut contents = self.node.contents.write();
            if contents.seals.intersects(WRITE_SEALS) {
                return Ok(Err(FileError::Sealed));
            }
            if let Err(error) = contents.resize(0) {
                return Ok(Err(error));
            }
        }
        let mut status = FileOpenFlags::NONE;
        if flags.contains(OFlags::NONBLOCK) {
            status = status | FileOpenFlags::NONBLOCKING;
        }
        if flags.contains(OFlags::APPEND) {
            status = status | FileOpenFlags::APPEND;
        }
        Ok(Ok(Self::open(Arc::clone(&self.node), access, status)))
    }

    fn read(&self, output: &mut dyn ReadBuffer, offset: Option<u64>) -> ServiceResult<usize> {
        let mut description = self.description.lock();
        if !description.access.readable() {
            return Ok(Err(FileError::NotForReading));
        }
        let start = match start(offset, description.position) {
            Ok(start) => start,
            Err(error) => return Ok(Err(error)),
        };
        let contents = self.node.contents.read();
        let length = match contents.len() {
            Ok(length) => length,
            Err(error) => return Ok(Err(error)),
        };
        let count = output.len().min(length.saturating_sub(start));
        if count == 0 {
            return Ok(Ok(0));
        }
        let read = match contents
            .storage
            .read_at(start, &mut Buffer::sub_buffer(output, 0, count))
        {
            Ok(read) => read,
            Err(StorageError::Fault) => return Err(BrokerError::Internal),
            Err(error) => return Ok(Err(storage_error(error))),
        };
        if offset.is_none() {
            description.position = start + read;
        }
        Ok(Ok(read))
    }

    fn write(&self, input: &dyn WriteBuffer, offset: Option<u64>) -> ServiceResult<usize> {
        let mut description = self.description.lock();
        if !description.access.writable() {
            return Ok(Err(FileError::NotForWriting));
        }
        let mut contents = self.node.contents.write();
        if contents.seals.intersects(WRITE_SEALS) {
            return Ok(Err(FileError::Sealed));
        }
        let length = match contents.len() {
            Ok(length) => length,
            Err(error) => return Ok(Err(error)),
        };
        // Like Linux, an append write ignores the offset.
        let start = if description.flags.contains(FileOpenFlags::APPEND) {
            length
        } else {
            match start(offset, description.position) {
                Ok(start) => start,
                Err(error) => return Ok(Err(error)),
            }
        };
        if input.is_empty() {
            return Ok(Ok(0));
        }
        let Some(end) = start
            .checked_add(input.len())
            .filter(|end| isize::try_from(*end).is_ok())
        else {
            return Ok(Err(FileError::InvalidOffset));
        };
        if end > length {
            if contents.seals.contains(FileSeals::GROW) {
                return Ok(Err(FileError::Sealed));
            }
            if !contents.charge.resize(end as u64) {
                return Ok(Err(FileError::NoSpace));
            }
        }
        let written = contents.storage.write_at(start, input);
        if end > length {
            contents.recharge();
        }
        let written = match written {
            Ok(written) => written,
            Err(StorageError::Fault) => return Err(BrokerError::Internal),
            Err(error) => return Ok(Err(storage_error(error))),
        };
        if offset.is_none() || description.flags.contains(FileOpenFlags::APPEND) {
            description.position = start + written;
        }
        Ok(Ok(written))
    }

    fn seek(&self, offset: i64, whence: FileSeekWhence) -> ServiceResult<u64> {
        let mut description = self.description.lock();
        let base = match whence {
            FileSeekWhence::RelativeToBeginning => 0,
            FileSeekWhence::RelativeToCurrentOffset => description.position,
            FileSeekWhence::RelativeToEnd => match self.node.contents.read().len() {
                Ok(length) => length,
                Err(error) => return Ok(Err(error)),
            },
        };
        let Some(position) = i64::try_from(base)
            .ok()
            .and_then(|base| base.checked_add(offset))
            .and_then(|position| usize::try_from(position).ok())
        else {
            return Ok(Err(FileError::InvalidOffset));
        };
        description.position = position;
        Ok(Ok(position as u64))
    }

    fn truncate(&self, length: u64) -> ServiceResult<()> {
        if !self.description.lock().access.writable() {
            return Ok(Err(FileError::NotForWriting));
        }
        let Some(length) = usize::try_from(length)
            .ok()
            .filter(|length| isize::try_from(*length).is_ok())
        else {
            return Ok(Err(FileError::InvalidArgument));
        };
        Ok(self.node.contents.write().resize(length))
    }

    fn sync(&self, _data_only: bool) -> ServiceResult<()> {
        Ok(Ok(()))
    }

    fn map_shared(&self) -> ServiceResult<SharedMapping> {
        // Locks are taken description first, then contents.
        let access = self.description.lock().access;
        let mut contents = self.node.contents.write();
        let writable = !contents.seals.intersects(WRITE_SEALS) && access.writable();
        contents.mapped_writable |= writable;
        Ok(Ok(SharedMapping {
            file: Arc::clone(&self.node.shared),
            writable,
        }))
    }

    fn lock(self: Arc<Self>, _operation: FileLockOperation) -> ServiceResult<()> {
        // XXX: Advisory locks on memory files are not supported.
        Ok(Err(FileError::NotSupported))
    }

    fn read_directory(
        &self,
        _caller: Caller<'_>,
        _output: &mut dyn ReadBuffer,
        _mode: DirectoryReadMode,
    ) -> ServiceResult<ReadDirectoryResponse> {
        Ok(Err(FileError::NotDirectory))
    }

    fn handle_status(&self, _caller: Caller<'_>) -> ServiceResult<FileStatus> {
        // Locks are taken contents first, then metadata.
        let size = match self.node.contents.read().len() {
            Ok(length) => length as u64,
            Err(error) => return Ok(Err(error)),
        };
        let metadata = self.node.metadata.lock();
        Ok(Ok(FileStatus {
            file_type: FileType::RegularFile,
            mode: metadata.mode,
            size,
            owner: metadata.owner,
            node_info: FileNodeInfo {
                dev: MEMORY_FILE_DEVICE,
                ino: self.node.ino,
                rdev: None,
            },
            blksize: 4096,
            times: None,
        }))
    }

    fn handle_path(&self, _caller: Caller<'_>) -> ServiceResult<String> {
        Ok(Ok(format!("/memfd:{} (deleted)", self.node.name)))
    }

    fn get_status_flags(&self) -> FileStatusFlags {
        let description = self.description.lock();
        FileStatusFlags {
            access: description.access,
            flags: description.flags,
        }
    }

    fn set_status_flags(&self, mask: FileOpenFlags, flags: FileOpenFlags) -> Result<()> {
        let mut description = self.description.lock();
        let mut kept = FileOpenFlags::NONE;
        for flag in [FileOpenFlags::NONBLOCKING, FileOpenFlags::APPEND] {
            let source = if mask.contains(flag) {
                flags
            } else {
                description.flags
            };
            if source.contains(flag) {
                kept = kept | flag;
            }
        }
        description.flags = kept;
        Ok(())
    }

    fn set_times(&self, _context: Context<'_>, _times: &SetFileTimes) -> ServiceResult<()> {
        // Memory files keep no timestamps.
        Ok(Ok(()))
    }

    fn chmod_handle(&self, context: Context<'_>, mode: FileMode) -> ServiceResult<()> {
        let user = context.acting_user();
        // Locks are taken contents first, then metadata.
        let sealed = self.node.contents.read().seals.contains(FileSeals::EXEC);
        let mut metadata = self.node.metadata.lock();
        if user.user != 0 && user.user != metadata.owner.user {
            return Ok(Err(FileError::NotOwner));
        }
        let mode = mode & FileMode::SUPPORTED;
        if sealed && (mode & EXECUTE_BITS) != (metadata.mode & EXECUTE_BITS) {
            return Ok(Err(FileError::Sealed));
        }
        metadata.mode = mode;
        Ok(Ok(()))
    }

    fn chown_handle(
        &self,
        context: Context<'_>,
        owner: Option<u16>,
        group: Option<u16>,
    ) -> ServiceResult<()> {
        if context.acting_user().user != 0 {
            return Ok(Err(FileError::NotOwner));
        }
        let mut metadata = self.node.metadata.lock();
        if let Some(owner) = owner {
            metadata.owner.user = owner;
        }
        if let Some(group) = group {
            metadata.owner.group = group;
        }
        Ok(Ok(()))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::shared_storage::test_memory::VecMemoryProvider;
    use crate::test_support::TestBrokerBuilder;
    use crate::{BrokerCoreLimits, CallerCredential, PolicyEngine};

    const PAGE: usize = 4096;
    const USER: FileUser = FileUser {
        user: 1000,
        group: 1000,
    };

    /// Returns a process whose job may hold `job_pages` pages of segments and
    /// memory files, with host shared memory unless `provider` is `None`.
    fn process(job_pages: u64, provider: Option<Arc<VecMemoryProvider>>) -> Arc<BrokerProcess> {
        let limits = BrokerCoreLimits::DEFAULT.with_segment_limits(
            (16, 16),
            (u64::MAX, job_pages * PAGE as u64),
            u64::MAX,
        );
        let mut builder = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .with_limits(limits);
        if let Some(provider) = provider {
            builder = builder.with_segment_memory_provider(provider);
        }
        builder
            .build()
            .unwrap()
            .create_process(CallerCredential::Unauthenticated)
            .unwrap()
    }

    fn create(process: &BrokerProcess, seals: FileSeals) -> (ObjectHandle, File) {
        let handle = create_memory_file(process, "test", USER, seals, true)
            .unwrap()
            .unwrap();
        let file = super::super::file(process, handle, ObjectRights::WAIT).unwrap();
        (handle, file)
    }

    fn charged(process: &BrokerProcess) -> u64 {
        process.job.segment_bytes.load(Ordering::Relaxed)
    }

    #[test]
    fn contents_are_charged_to_the_segment_budget() {
        let process = process(2, Some(Arc::new(VecMemoryProvider::new(false))));
        let (handle, file) = create(&process, FileSeals::empty());
        assert_eq!(charged(&process), 0);

        assert_eq!(file.write(&&b"x"[..], Some(PAGE as u64)).unwrap(), Ok(1));
        assert_eq!(charged(&process), 2 * PAGE as u64);
        // Growing past the job's budget fails and charges nothing more.
        assert_eq!(
            file.write(&&b"x"[..], Some(2 * PAGE as u64)).unwrap(),
            Err(FileError::NoSpace)
        );
        assert_eq!(
            file.state.truncate(3 * PAGE as u64).unwrap(),
            Err(FileError::NoSpace)
        );
        assert_eq!(charged(&process), 2 * PAGE as u64);

        // Shrinking refunds, and so does closing the last reference.
        assert_eq!(file.state.truncate(1).unwrap(), Ok(()));
        assert_eq!(charged(&process), PAGE as u64);
        drop(file);
        process.close_object_reference(handle).unwrap();
        assert_eq!(charged(&process), 0);
    }

    #[test]
    fn seals_prohibit_changes() {
        let process = process(16, Some(Arc::new(VecMemoryProvider::new(false))));
        let (_, file) = create(&process, FileSeals::empty());
        let rights = ObjectRights::WAIT | ObjectRights::WRITE;
        assert_eq!(file.write(&&b"data"[..], None).unwrap(), Ok(4));

        add_seals(&file, rights, FileSeals::GROW | FileSeals::SHRINK).unwrap();
        assert_eq!(
            file.write(&&b"more"[..], Some(2)).unwrap(),
            Err(FileError::Sealed)
        );
        assert_eq!(file.write(&&b"DA"[..], Some(0)).unwrap(), Ok(2));
        assert_eq!(file.state.truncate(2).unwrap(), Err(FileError::Sealed));
        assert_eq!(file.state.truncate(4).unwrap(), Ok(()));
        // Adding seals needs a writable reference.
        assert_eq!(
            add_seals(&file, ObjectRights::WAIT, FileSeals::WRITE),
            Err(FileError::Sealed)
        );

        add_seals(&file, rights, FileSeals::WRITE | FileSeals::SEAL).unwrap();
        assert_eq!(
            file.write(&&b"x"[..], Some(0)).unwrap(),
            Err(FileError::Sealed)
        );
        assert_eq!(check_writable_mapping(&file), Err(FileError::Sealed));
        let mapping = file.state.map_shared().unwrap().unwrap();
        assert!(!mapping.writable);
        assert_eq!(
            add_seals(&file, rights, FileSeals::EXEC),
            Err(FileError::Sealed)
        );
        assert_eq!(
            seals(&file),
            Ok(FileSeals::GROW | FileSeals::SHRINK | FileSeals::WRITE | FileSeals::SEAL)
        );

        let mut contents = [0; 8];
        let mut buffer = &mut contents[..];
        assert_eq!(file.read(&mut buffer, Some(0)).unwrap(), Ok(4));
        assert_eq!(&contents[..4], b"DAta");
    }

    #[test]
    fn writable_mappings_block_the_write_seal() {
        let process = process(16, Some(Arc::new(VecMemoryProvider::new(false))));
        let (_, file) = create(&process, FileSeals::empty());
        let rights = ObjectRights::WAIT | ObjectRights::WRITE;
        assert!(file.state.map_shared().unwrap().unwrap().writable);
        assert_eq!(
            add_seals(&file, rights, FileSeals::WRITE),
            Err(FileError::Busy)
        );
        // Only the write seal is refused.
        add_seals(&file, rights, FileSeals::FUTURE_WRITE).unwrap();
        assert!(!file.state.map_shared().unwrap().unwrap().writable);
    }

    #[test]
    fn files_need_host_shared_memory() {
        let process = process(16, None);
        assert_eq!(
            create_memory_file(&process, "test", USER, FileSeals::empty(), true).unwrap(),
            Err(FileError::NotSupported)
        );
    }

    #[test]
    fn other_files_have_no_seals() {
        let process = process(16, Some(Arc::new(VecMemoryProvider::new(false))));
        let (_, file) = create(&process, FileSeals::SEAL);
        assert_eq!(seals(&file), Ok(FileSeals::SEAL));
        assert_eq!(seals(&other_file()), Err(FileError::InvalidArgument));
    }

    /// Returns a file of another kind, open only by path.
    fn other_file() -> File {
        super::super::PathOnlyObject {
            status: FileStatus {
                file_type: FileType::RegularFile,
                mode: FileMode::empty(),
                size: 0,
                owner: USER,
                node_info: FileNodeInfo {
                    dev: 0,
                    ino: 0,
                    rdev: None,
                },
                blksize: 4096,
                times: None,
            },
            path: "/other",
        }
        .open(OFlags::PATH)
        .unwrap()
    }
}
