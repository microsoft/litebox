// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Per-process descriptor numbers and descriptor flags.

mod socket;

use alloc::{
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicUsize, Ordering};

use hashbrown::hash_map::Entry;
use litebox_broker_protocol::fd::{
    DupTarget, EpollControl, FdIoMode, FdIoTarget, FdKind, FdPollEvent, FdPollState, FdResponse,
    GuestFd, MAX_FD_IO_SIZE, MappingTarget, PidfdWaitTarget, SignalMaskOperation,
};
use litebox_broker_protocol::fs::{
    FileError, FileOpenFlags, FileSeekWhence, FileType, MAX_FILE_TRANSFER_SIZE,
};
use litebox_broker_protocol::process::{ChildWaitMode, OpenProcessHandleRequest, ResourceKind};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::readiness_queue::ReadyEvent;
use litebox_broker_protocol::terminal::TerminalOperation;
use litebox_broker_protocol::timer::TimerSetting;
use litebox_broker_protocol::{ObjectHandle, ThreadId};
use litebox_platform::buffer::{Buffer, ReadBuffer, WriteBuffer};
use spin::{Mutex, RwLock};

use crate::object::{self, ObjectEntry, ObjectGrant, ObjectRights};
use crate::readiness::{ReadinessRegistration, ReadinessSink};
use crate::{BrokerCore, BrokerError, BrokerProcess, Result, process::BrokerTask};

/// A fresh `Slot::id`, unique across the broker so that any procfs mount can use it.
fn fresh_slot_id(process: &BrokerProcess) -> u64 {
    process
        .core()
        .next_procfs_id
        .fetch_add(1, Ordering::Relaxed)
}

/// One descriptor number in a process's table: either an installed file or a reservation.
#[derive(Clone)]
struct Slot {
    /// Descriptor number; `Table::slots` is kept sorted by it.
    number: GuestFd,
    /// `None` while the number is only reserved by a `PendingFds`.
    file: Option<(Arc<FdReference>, FdKind)>,
    /// Close-on-exec flag (`FD_CLOEXEC`).
    cloexec: bool,
    /// Copyout rollback token, shared by slots installed in the same request. Zero marks
    /// reservations, duplicates, and inherited slots that cannot be rolled back.
    installed: u64,
    /// Identifies this installation of a file at `number`, for procfs inode numbers; a new file
    /// at the same number gets a new id. 0 while only reserved.
    id: u64,
}

/// A reference owned by descriptor slots, not by an association.
pub(crate) struct FdReference {
    pub(crate) handle: ObjectHandle,
    pub(crate) core: Weak<BrokerCore>,
    pub(crate) charged: Arc<AtomicUsize>,
}

impl Drop for FdReference {
    fn drop(&mut self) {
        if let Some(core) = self.core.upgrade() {
            let reference = core.references.write().remove(&self.handle);
            drop(reference);
        }
        self.charged.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A descriptor table shared by one or more tasks.
///
/// Entries are sparse so that dup2 to a large fd costs a single slot. A reservation
/// counts for allocation but is invisible to all other operations, including fork.
#[derive(Default)]
pub(crate) struct FdTable(Mutex<Table>);

/// The lock-protected contents of an `FdTable`.
#[derive(Default)]
struct Table {
    /// Installed and reserved descriptors, sorted by number.
    slots: Vec<Slot>,
}

/// Outstanding I/O belongs to the calling task, not to the shared descriptor table.
#[derive(Default)]
pub(crate) struct FdRetries {
    next_retry: u64,
    blocked: Vec<(ThreadId, u64, OpenFile)>,
}

pub(crate) struct OpenFile {
    pub(crate) object: ObjectGrant,
    pub(crate) identity: ObjectHandle,
    pub(crate) offset: Option<u64>,
    read_progress: bool,
    // A blocked pipe write must finish its current window before starting a new one.
    pipe_write_remaining: Option<u32>,
    // A blocked SCM_RIGHTS send pins the original objects, even if their fd numbers are reused.
    pub(crate) unix_send: Option<crate::unix_socket::Carrying>,
    // Keep readiness live even after the last descriptor has been closed.
    _readiness: Option<ReadinessRegistration>,
}

impl OpenFile {
    pub(crate) fn require(&self, rights: ObjectRights) -> Result<()> {
        if self.object.rights.intersects(rights) {
            Ok(())
        } else {
            Err(BrokerError::InvalidRights)
        }
    }
}

impl FdRetries {
    fn index(&self, thread: ThreadId, retry: u64) -> Result<usize> {
        self.blocked
            .iter()
            .position(|(owner, id, _)| (*owner, *id) == (thread, retry))
            .ok_or(BrokerError::UnknownObject)
    }

    pub(crate) fn remove_thread(&mut self, thread: ThreadId) -> Vec<OpenFile> {
        self.blocked
            .extract_if(.., |(owner, _, _)| *owner == thread)
            .map(|(_, _, file)| file)
            .collect()
    }
}

impl Table {
    fn retired_handle(&self, removed: &Slot) -> Option<ObjectHandle> {
        let (reference, _) = removed.file.as_ref()?;
        (!self.slots.iter().any(|slot| {
            slot.file
                .as_ref()
                .is_some_and(|(other, _)| Arc::ptr_eq(reference, other))
        }))
        .then_some(reference.handle)
    }

    fn index(&self, number: GuestFd) -> core::result::Result<usize, usize> {
        self.slots.binary_search_by_key(&number, |slot| slot.number)
    }

    fn installed(&self, number: GuestFd) -> Result<usize> {
        self.index(number)
            .ok()
            .filter(|&i| self.slots[i].file.is_some())
            .ok_or(BrokerError::UnknownObject)
    }

    fn lowest(&self, minimum: GuestFd, limit: u64) -> Result<(usize, GuestFd)> {
        let mut i = self.slots.partition_point(|slot| slot.number < minimum);
        let mut number = minimum;
        while self.slots.get(i).is_some_and(|slot| slot.number == number) {
            number.0 += 1;
            i += 1;
        }
        if u64::from(number.0) >= limit {
            return Err(BrokerError::TooManyOpenFiles);
        }
        Ok((i, number))
    }

    fn reserve(&mut self, count: usize) -> Result<()> {
        self.slots
            .try_reserve(count)
            .map_err(|_| BrokerError::OutOfMemory)
    }
}

/// Space for a create operation, reclaimed on any failure before installation.
pub struct PendingFds<const N: usize> {
    /// The table holding the reservations.
    table: Arc<FdTable>,
    /// The reserved descriptor numbers, in reservation order.
    numbers: [GuestFd; N],
    /// How many of `numbers` are still reserved and must be released on drop; 0 once
    /// installed.
    reserved: usize,
}

pub(crate) struct PendingOpen {
    target: crate::process::ProcessKey,
    reservation: PendingFds<1>,
    pipe: Arc<crate::pipe::PipeObject>,
}

impl PendingOpen {
    pub(crate) fn targets(&self, process: &BrokerProcess) -> bool {
        self.target == process.key()
    }

    pub(crate) fn cancel(self) {
        self.pipe.cancel_open();
    }
}

impl<const N: usize> Drop for PendingFds<N> {
    fn drop(&mut self) {
        if self.reserved != 0 {
            let mut table = self.table.0.lock();
            for &number in &self.numbers[..self.reserved] {
                let i = table.index(number).expect("reservation disappeared");
                table.slots.remove(i);
            }
        }
    }
}

impl PendingFds<1> {
    pub fn install_one(
        self,
        caller: &BrokerProcess,
        target: &BrokerTask<'_>,
        handle: ObjectHandle,
        kind: FdKind,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        let ([first], installed) = self.install(caller, target, [(handle, kind)], readiness)?;
        Ok(FdResponse::Installed {
            first,
            second: None,
            installed,
            peer: None,
        })
    }
}

impl<const N: usize> PendingFds<N> {
    /// Installs the created handles. For a vfork child, move them off the calling association.
    pub fn install(
        mut self,
        caller: &BrokerProcess,
        target: &BrokerProcess,
        mut objects: [(ObjectHandle, FdKind); N],
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<([GuestFd; N], u64)> {
        if caller.key() != target.key() {
            let duplicates =
                caller.duplicate_object_references_to(&objects.map(|(handle, _)| handle), target);
            for (handle, _) in objects {
                let _ = caller.close_object_reference(handle);
            }
            for (object, handle) in objects.iter_mut().zip(duplicates?) {
                object.0 = handle;
            }
        }
        let handles = objects.map(|(handle, _)| handle);
        if let Err(error) = target.register_fd_readiness(&handles, readiness) {
            for handle in handles {
                let _ = target.close_object_reference(handle);
            }
            return Err(error);
        }
        let references = match target.take_fd_handles(handles) {
            Ok(references) => references,
            Err(error) => {
                for handle in handles {
                    let _ = target.close_object_reference(handle);
                }
                return Err(error);
            }
        };
        let mut table = self.table.0.lock();
        let installed = fresh_slot_id(target);
        for (i, ((number, (_, kind)), reference)) in self
            .numbers
            .into_iter()
            .zip(objects)
            .zip(references)
            .enumerate()
        {
            let index = table.index(number).expect("reservation disappeared");
            table.slots[index].file = Some((reference, kind));
            table.slots[index].installed = installed;
            table.slots[index].id = if i == 0 {
                installed
            } else {
                fresh_slot_id(target)
            };
        }
        self.reserved = 0;
        Ok((self.numbers, installed))
    }
}

impl BrokerProcess {
    /// Installs a newly opened file, retaining the reserved number privately if the
    /// endpoint must rendezvous with a peer first.
    pub fn install_open_file(
        &self,
        target: &BrokerTask<'_>,
        handle: ObjectHandle,
        pending: PendingFds<1>,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        if let Some(pipe) = self.fifo_endpoint(handle)?
            && pipe.begin_open_wait()
        {
            let mut opens = self.pending_opens.lock();
            // A concurrent close may already have removed the reference.
            if let Err(error) = self.object_reference(handle) {
                drop(opens);
                pipe.cancel_open();
                return Err(error);
            }
            if opens.try_reserve(1).is_err() {
                drop(opens);
                pipe.cancel_open();
                self.close_object_reference(handle)?;
                return Err(BrokerError::OutOfMemory);
            }
            opens.insert(
                handle,
                PendingOpen {
                    target: target.key(),
                    reservation: pending,
                    pipe,
                },
            );
            return Ok(FdResponse::OpenPending(handle));
        }
        pending.install_one(self, target, handle, FdKind::File, readiness)
    }

    /// Retries a pending open, canceling it only if still pending on the final attempt.
    pub fn resume_open(
        &self,
        target: &BrokerTask<'_>,
        handle: ObjectHandle,
        final_attempt: bool,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        let (met_peer, pending) = {
            let mut opens = self.pending_opens.lock();
            let Entry::Occupied(entry) = opens.entry(handle) else {
                return Err(BrokerError::UnknownObject);
            };
            if !entry.get().targets(target)
                || !Arc::ptr_eq(&entry.get().reservation.table, &target.files)
            {
                return Err(BrokerError::UnknownObject);
            }
            let met_peer = entry.get().pipe.resume_open(final_attempt);
            if !met_peer && !final_attempt {
                return Ok(FdResponse::OpenPending(handle));
            }
            (met_peer, entry.remove().reservation)
        };
        if !met_peer {
            drop(pending);
            self.close_object_reference(handle)?;
            return Ok(FdResponse::Done);
        }
        pending.install_one(self, target, handle, FdKind::File, readiness)
    }

    /// The pipe endpoint of the FIFO a reference opens, if it opens one.
    fn fifo_endpoint(&self, handle: ObjectHandle) -> Result<Option<Arc<crate::pipe::PipeObject>>> {
        let object = self
            .authorized_object_with_any_rights(handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
        let object = object.read();
        Ok(match &*object {
            ObjectEntry::File(file) => file.pipe().cloned(),
            _ => None,
        })
    }
}

impl BrokerTask<'_> {
    fn fd_limit(&self) -> Result<u64> {
        Ok(self
            .get_resource_limit(self.id(), ResourceKind::OpenFiles)?
            .soft())
    }

    /// Reserves descriptor numbers before performing a potentially side-effecting create.
    pub fn reserve_fds<const N: usize>(&self, cloexec: bool) -> Result<PendingFds<N>> {
        let mut pending = PendingFds {
            table: self.files.clone(),
            numbers: [GuestFd(0); N],
            reserved: 0,
        };
        let mut table = self.files.0.lock();
        let limit = self.fd_limit()?;
        table.reserve(N)?;
        let mut minimum = GuestFd(0);
        for number in &mut pending.numbers {
            let (i, next) = table.lowest(minimum, limit)?;
            table.slots.insert(
                i,
                Slot {
                    number: next,
                    file: None,
                    cloexec,
                    installed: 0,
                    id: 0,
                },
            );
            *number = next;
            pending.reserved += 1;
            minimum = GuestFd(next.0 + 1);
        }
        drop(table);
        Ok(pending)
    }

    /// Finds the broker's object handle behind a descriptor.
    pub fn fd_handle(&self, number: GuestFd) -> Result<ObjectHandle> {
        let table = self.files.0.lock();
        table.slots[table.installed(number)?]
            .file
            .as_ref()
            .map(|(reference, _)| reference.handle)
            .ok_or(BrokerError::Internal)
    }

    /// Finds the kind of an installed descriptor for broker test instrumentation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fd_kind(&self, number: GuestFd) -> Result<FdKind> {
        let table = self.files.0.lock();
        table.slots[table.installed(number)?]
            .file
            .as_ref()
            .map(|(_, kind)| *kind)
            .ok_or(BrokerError::Internal)
    }

    pub(crate) fn watch_files(&self, sink: &Arc<dyn ReadinessSink>) -> Result<()> {
        let table = self.files.0.lock();
        for (reference, _) in table.slots.iter().filter_map(|slot| slot.file.as_ref()) {
            self.watch_fd(reference.handle, sink)?;
        }
        Ok(())
    }

    /// Installed descriptor numbers with their slot ids.
    pub(crate) fn open_fds(&self) -> Vec<(GuestFd, u64)> {
        let table = self.files.0.lock();
        table
            .slots
            .iter()
            .filter(|slot| slot.file.is_some())
            .map(|slot| (slot.number, slot.id))
            .collect()
    }

    pub(crate) fn fd_slot_id(&self, number: GuestFd) -> Result<u64> {
        let table = self.files.0.lock();
        Ok(table.slots[table.installed(number)?].id)
    }

    /// Copies installed slots, not in-flight reservations or I/O retries. For a new process,
    /// give its references distinct handles so vfork access can be revoked at handoff.
    pub(crate) fn copy_files(&self, child: Option<&BrokerProcess>) -> Result<Arc<FdTable>> {
        let mut slots = {
            let table = self.files.0.lock();
            let mut slots = Vec::new();
            slots
                .try_reserve_exact(table.slots.len())
                .map_err(|_| BrokerError::OutOfMemory)?;
            slots.extend(
                table
                    .slots
                    .iter()
                    .filter(|slot| slot.file.is_some())
                    .cloned(),
            );
            slots
        };
        let mut duplicates = hashbrown::HashMap::new();
        if child.is_some() {
            duplicates
                .try_reserve(slots.len())
                .map_err(|_| BrokerError::OutOfMemory)?;
        }
        for slot in &mut slots {
            if let Some(child) = child {
                let (reference, _) = slot.file.as_mut().unwrap();
                let duplicate = match duplicates.entry(reference.handle) {
                    hashbrown::hash_map::Entry::Occupied(entry) => entry.into_mut(),
                    hashbrown::hash_map::Entry::Vacant(entry) => {
                        let source = {
                            let references = self.core.references.read();
                            let original = references
                                .get(&reference.handle)
                                .ok_or(BrokerError::Internal)?;
                            original.object.clone()
                        };
                        let handle = child.duplicate_open_reference(source)?;
                        let [duplicate] = child.take_fd_handles([handle])?;
                        entry.insert(duplicate)
                    }
                };
                *reference = Arc::clone(duplicate);
            }
            slot.installed = 0;
            slot.id = fresh_slot_id(self);
        }
        Ok(Arc::new(FdTable(Mutex::new(Table { slots }))))
    }

    /// Installs a duplicate or atomically replaces the requested descriptor.
    pub fn duplicate_fd(
        &self,
        fd: GuestFd,
        target: DupTarget,
        cloexec: bool,
    ) -> Result<(GuestFd, Option<ObjectHandle>)> {
        let mut table = self.files.0.lock();
        let limit = self.fd_limit()?;
        if matches!(target, DupTarget::Exact { number, distinct: true } if fd == number) {
            return Err(BrokerError::InvalidArgument);
        }
        let source = &table.slots[table.installed(fd)?];
        let (number, index, replace) = match target {
            DupTarget::Exact { number, .. } => {
                if number == fd {
                    return Ok((number, None));
                }
                if u64::from(number.0) >= limit {
                    return Err(BrokerError::UnknownObject);
                }
                match table.index(number) {
                    Ok(i) if table.slots[i].file.is_none() => {
                        return Err(BrokerError::DescriptorBusy);
                    }
                    Ok(i) => (number, i, true),
                    Err(i) => (number, i, false),
                }
            }
            DupTarget::AtLeast(min) if u64::from(min.0) >= limit => {
                return Err(BrokerError::InvalidArgument);
            }
            DupTarget::AtLeast(_) | DupTarget::Lowest => {
                let min = if let DupTarget::AtLeast(min) = target {
                    min
                } else {
                    GuestFd(0)
                };
                let (i, number) = table.lowest(min, limit)?;
                (number, i, false)
            }
        };
        let slot = Slot {
            number,
            file: source.file.clone(),
            cloexec,
            installed: 0,
            id: fresh_slot_id(self),
        };
        let released = if replace {
            Some(core::mem::replace(&mut table.slots[index], slot))
        } else {
            table.reserve(1)?;
            table.slots.insert(index, slot);
            None
        };
        let retired = released
            .as_ref()
            .and_then(|slot| table.retired_handle(slot));
        drop(table);
        drop(released);
        Ok((number, retired))
    }

    /// Closes one descriptor, returning the open file's identity if its last fd was closed.
    // XXX: Unlike I/O retries, poll and epoll waits do not retain the open file between
    // broker calls. Closing the last fd can retire readiness while they still watch it.
    pub fn close_fd(&self, number: GuestFd) -> Result<Option<ObjectHandle>> {
        let mut table = self.files.0.lock();
        let i = table.installed(number)?;
        let released = table.slots.remove(i);
        let retired = table.retired_handle(&released);
        drop(table);
        drop(released);
        Ok(retired)
    }

    /// Rolls back only the slots installed by the failed syscall.
    pub fn rollback_fds(
        &self,
        first: GuestFd,
        second: Option<GuestFd>,
        installed: u64,
    ) -> Result<()> {
        if installed == 0 {
            return Err(BrokerError::InvalidArgument);
        }
        let mut table = self.files.0.lock();
        let released = [Some(first), second].map(|number| {
            let i = table.installed(number?).ok()?;
            (table.slots[i].installed == installed).then(|| table.slots.remove(i))
        });
        drop(table);
        drop(released);
        Ok(())
    }

    /// Reads the close-on-exec flag, or sets it and returns its new value.
    pub fn fd_cloexec(&self, fd: GuestFd, set: Option<bool>) -> Result<bool> {
        let mut table = self.files.0.lock();
        let i = table.installed(fd)?;
        let slot = &mut table.slots[i];
        if let Some(cloexec) = set {
            slot.cloexec = cloexec;
        }
        Ok(slot.cloexec)
    }

    /// Closes only the descriptors marked close-on-exec.
    pub fn close_on_exec(&self) -> Result<()> {
        self.sweep_fds(GuestFd(0), GuestFd(u32::MAX), false, true)
    }

    /// Closes or marks a range. At exec commit only marked descriptors are closed.
    pub fn sweep_fds(&self, first: GuestFd, last: GuestFd, mark: bool, exec: bool) -> Result<()> {
        if first > last {
            return Err(BrokerError::InvalidArgument);
        }
        let mut table = self.files.0.lock();
        let selected = |slot: &Slot| {
            slot.file.is_some() && (first..=last).contains(&slot.number) && (!exec || slot.cloexec)
        };
        if mark {
            for slot in table.slots.iter_mut().filter(|slot| selected(slot)) {
                slot.cloexec = true;
            }
            return Ok(());
        }
        let mut dropped = Vec::new();
        dropped
            .try_reserve_exact(table.slots.iter().filter(|slot| selected(slot)).count())
            .map_err(|_| BrokerError::OutOfMemory)?;
        dropped.extend(table.slots.extract_if(.., |slot| selected(slot)));
        drop(table);
        drop(dropped);
        Ok(())
    }

    fn open_fd_locked(&self, table: &Table, fd: GuestFd) -> Result<OpenFile> {
        let identity = table.slots[table.installed(fd)?]
            .file
            .as_ref()
            .unwrap()
            .0
            .handle;
        let readiness = self
            .readiness
            .map(|sink| self.watch_fd(identity, sink))
            .transpose()?
            .flatten();
        let references = self.core.references.read();
        let reference = references
            .get(&identity)
            .ok_or(BrokerError::UnknownObject)?;
        Ok(OpenFile {
            object: reference.object.clone(),
            identity,
            offset: None,
            read_progress: false,
            pipe_write_remaining: None,
            unix_send: None,
            _readiness: readiness.or_else(|| reference.readiness.clone()),
        })
    }

    pub(crate) fn fd_file(&self, fd: GuestFd) -> Result<Option<crate::fs::File>> {
        self.fd_file_with_rights(fd, None).map(|(file, _, _)| file)
    }

    pub(crate) fn fd_file_with_rights(
        &self,
        fd: GuestFd,
        expected: Option<ObjectHandle>,
    ) -> Result<(Option<crate::fs::File>, ObjectRights, ObjectHandle)> {
        let file = self.open_fd_locked(&self.files.0.lock(), fd)?;
        if expected.is_some_and(|handle| handle != file.identity) {
            return Err(BrokerError::UnknownObject);
        }
        file.require(ObjectRights::WAIT | ObjectRights::WRITE)?;
        let fs_file = match &*file.object.read() {
            ObjectEntry::File(file) => Some(file.clone()),
            _ => None,
        };
        Ok((fs_file, file.object.rights, file.identity))
    }

    pub(crate) fn fd_seek(
        &self,
        fd: GuestFd,
        offset: i64,
        whence: FileSeekWhence,
    ) -> Result<FdResponse> {
        let file = self.open_fd_locked(&self.files.0.lock(), fd)?;
        file.require(ObjectRights::WAIT | ObjectRights::WRITE)?;
        let fs_file = match &*file.object.read() {
            ObjectEntry::File(file) => file.clone(),
            // Linux's signalfd seek is a no-op.
            ObjectEntry::SignalFile(_) => return Ok(FdResponse::Offset(0)),
            _ => return Ok(FdResponse::FileFailed(FileError::NonSeekable)),
        };
        Ok(fs_file
            .seek(offset, whence)?
            .map_or_else(FdResponse::FileFailed, FdResponse::Offset))
    }

    pub(crate) fn io_target(&self, target: FdIoTarget) -> Result<OpenFile> {
        let (fd, offset) = match target {
            FdIoTarget::Number { fd, offset } => (fd, offset),
            FdIoTarget::Retry(retry) => return self.take_retry(retry),
        };
        let mut file = self.open_fd_locked(&self.files.0.lock(), fd)?;
        file.offset = offset;
        Ok(file)
    }

    pub(crate) fn retain_io(&self, file: OpenFile) -> Result<u64> {
        let mut retries = self.fd_retries.lock();
        if retries.blocked.len() >= self.core.limits.max_references_per_process {
            return Err(BrokerError::ResourceExhausted);
        }
        retries
            .blocked
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
        let retry = retries
            .next_retry
            .checked_add(1)
            .ok_or(BrokerError::ResourceExhausted)?;
        retries.next_retry = retry;
        retries.blocked.push((self.thread, retry, file));
        Ok(retry)
    }

    fn take_retry(&self, retry: u64) -> Result<OpenFile> {
        // TODO: Reserve the slot across the retry so another operation cannot take it
        // before `retain_io` if the file blocks again.
        let mut retries = self.fd_retries.lock();
        let index = retries.index(self.thread, retry)?;
        Ok(retries.blocked.swap_remove(index).2)
    }

    /// Attempts fd I/O or resumes I/O on the retained open file.
    pub fn fd_io(
        &self,
        target: FdIoTarget,
        mut buffer: &mut (impl ReadBuffer + WriteBuffer + ?Sized),
        mode: FdIoMode,
        has_more: bool,
    ) -> Result<FdResponse> {
        const WORD_SIZE: u32 = u64::BITS / 8;
        let single_file = matches!(mode, FdIoMode::File { .. });
        if single_file && (has_more || !matches!(target, FdIoTarget::Number { .. })) {
            return Err(BrokerError::InvalidArgument);
        }
        let mut file = self.io_target(target)?;
        let mode = if let FdIoMode::ReadNext { object, mapping } = mode {
            if object != file.identity {
                return Err(BrokerError::UnknownObject);
            }
            file.read_progress = true;
            if mapping {
                FdIoMode::Map(MappingTarget::Current)
            } else {
                FdIoMode::Read
            }
        } else {
            mode
        };
        let mapping = matches!(mode, FdIoMode::Map(_));
        if let FdIoMode::Map(MappingTarget::Expected(object)) = mode
            && object != file.identity
        {
            return Err(BrokerError::UnknownObject);
        }
        let inspect = mode == FdIoMode::Map(MappingTarget::InspectRegular);
        if inspect {
            if file.offset.is_none() {
                return Err(BrokerError::InvalidArgument);
            }
            file.read_progress = true;
        }
        let len = u32::try_from(buffer.len()).map_err(|_| BrokerError::InvalidArgument)?;
        if let FdIoMode::Sendfile { out } = mode {
            self.open_fd_locked(&self.files.0.lock(), out)?;
            if len == 0 {
                return Ok(FdResponse::Io(0));
            }
        }
        let valid = match mode {
            FdIoMode::Write { valid } | FdIoMode::WriteVector { valid } => valid,
            _ => len,
        };
        if valid > len || len > MAX_FILE_TRANSFER_SIZE || (has_more && len == 0) {
            return Err(BrokerError::InvalidArgument);
        }
        let write = matches!(
            mode,
            FdIoMode::Write { .. }
                | FdIoMode::WriteVector { .. }
                | FdIoMode::EventWords { .. }
                | FdIoMode::File { write: true }
        );
        let (kind, fs_file, pipe_write) = {
            let object = file.object.read();
            let kind = object.transferred_fd_kind();
            match &*object {
                // FIFOs retain their file kind but share anonymous pipe write retries.
                ObjectEntry::File(file) if file.pipe().is_some() => (kind, None, write),
                ObjectEntry::File(file) => (kind, Some(file.clone()), false),
                _ => (kind, None, write && kind == Some(FdKind::PipeWrite)),
            }
        };
        if let FdIoMode::EmptyVector { write } = mode {
            return if fs_file.is_none() && file.offset.is_some() {
                Ok(FdResponse::FileFailed(FileError::NonSeekable))
            } else if write && kind == Some(FdKind::SignalFile) {
                Err(BrokerError::InvalidArgument)
            } else {
                Ok(FdResponse::Io(0))
            };
        }
        if matches!(mode, FdIoMode::EventWords { .. }) && kind != Some(FdKind::Event) {
            return Err(BrokerError::InvalidArgument);
        }
        let mut transferred = 0;
        if let Some(fs_file) = fs_file {
            file.require(if write {
                ObjectRights::WRITE
            } else {
                ObjectRights::WAIT
            })?;
            if write && valid < len {
                return Ok(FdResponse::Fault);
            }
            let size = if inspect {
                match fs_file.status(self)? {
                    Ok(status) if status.file_type == FileType::RegularFile => Some(status.size),
                    Ok(status) if status.file_type == FileType::Directory => {
                        return Ok(FdResponse::FileFailed(FileError::NotFile));
                    }
                    Ok(_) => return Ok(FdResponse::FileFailed(FileError::NotSupported)),
                    Err(error) => return Ok(FdResponse::FileFailed(error)),
                }
            } else {
                None
            };
            match if write {
                fs_file.write(&&*buffer, file.offset, self.file_size_limit())
            } else {
                match fs_file.read(&mut buffer, file.offset) {
                    // A pseudo-terminal hangup aborts a pending read, but new reads see EOF.
                    Err(BrokerError::PeerClosed) if fs_file.is_terminal() => match target {
                        FdIoTarget::Retry(_) => Ok(Err(FileError::Io)),
                        FdIoTarget::Number { .. } => Ok(Ok(0)),
                    },
                    result => result,
                }
            } {
                Ok(Ok(count)) => {
                    transferred = u32::try_from(count).map_err(|_| BrokerError::Internal)?;
                    if !write {
                        let continue_read = count != 0 && has_more && transferred == len;
                        return Ok(if continue_read || mapping {
                            FdResponse::FileRead {
                                count: transferred,
                                object: file.identity,
                                more: continue_read,
                                size,
                            }
                        } else {
                            FdResponse::Io(transferred)
                        });
                    }
                    if single_file || count == 0 || !has_more && transferred == len {
                        return Ok(FdResponse::Io(transferred));
                    }
                    file.offset = file
                        .offset
                        .map(|offset| offset.saturating_add(u64::from(transferred)));
                    return Ok(self
                        .retain_io(file)
                        .map_or(FdResponse::Io(transferred), |retry| {
                            if transferred < len {
                                FdResponse::WriteRemainder { retry, transferred }
                            } else {
                                FdResponse::Continue { retry, transferred }
                            }
                        }));
                }
                Ok(Err(error)) => return Ok(FdResponse::FileFailed(error)),
                Err(BrokerError::WouldBlock) if single_file => {
                    return Ok(FdResponse::FileBlocked(file.identity));
                }
                Err(BrokerError::WouldBlock) if file.read_progress => {
                    return Err(BrokerError::NonBlockingWouldBlock);
                }
                Err(BrokerError::WouldBlock) => {
                    let object = file.identity;
                    let retry = self.retain_io(file)?;
                    return Ok(FdResponse::WouldBlock {
                        object,
                        retry,
                        transferred,
                    });
                }
                Err(error) => return Err(error),
            }
        }
        if single_file {
            return Ok(FdResponse::FileFailed(FileError::NotFile));
        }
        if mapping {
            return Ok(FdResponse::FileFailed(FileError::NoSuchDevice));
        }
        if file.offset.is_some() {
            return Ok(FdResponse::FileFailed(FileError::NonSeekable));
        }
        let Some(kind) = kind else {
            return Err(BrokerError::InvalidArgument);
        };
        if matches!(mode, FdIoMode::Sendfile { .. })
            || matches!(kind, FdKind::Epoll | FdKind::Pidfd)
        {
            return Err(BrokerError::InvalidArgument);
        }
        match kind {
            FdKind::Inet(socket_type) => {
                return self.fd_inet_plain_io(file, socket_type, buffer, write, has_more, valid);
            }
            FdKind::Unix(socket_type) => {
                return self.fd_unix_plain_io(file, socket_type, buffer, write, has_more, valid);
            }
            FdKind::Vsock => return self.fd_vsock_plain_io(file, buffer, write, has_more, valid),
            FdKind::SignalFile => return self.fd_signal_file_plain_io(file, mode),
            _ => (),
        }
        let limit = match kind {
            FdKind::PipeRead if write => return Err(BrokerError::InvalidRights),
            FdKind::PipeWrite if !write => return Err(BrokerError::InvalidRights),
            _ if pipe_write => file.pipe_write_remaining.take().unwrap_or(MAX_FD_IO_SIZE),
            FdKind::Timer if write => return Err(BrokerError::InvalidArgument),
            FdKind::Event if matches!(mode, FdIoMode::WriteVector { .. }) => {
                file.require(ObjectRights::WRITE)?;
                // Eventfd writev retries with one staged word per iovec so per-iovec and fault
                // boundaries match Linux; pin before applying any word.
                return Ok(FdResponse::EventWords(self.retain_io(file)?));
            }
            FdKind::Event if matches!(mode, FdIoMode::EventWords { .. }) => MAX_FD_IO_SIZE,
            FdKind::Event | FdKind::Timer => WORD_SIZE,
            _ => MAX_FD_IO_SIZE,
        };
        let pipe_continues = has_more || len > limit;
        let len = len.min(limit);
        if matches!(kind, FdKind::Event | FdKind::Timer) && limit == WORD_SIZE && len < WORD_SIZE {
            return Err(BrokerError::InvalidArgument);
        }
        if len > valid {
            return Ok(FdResponse::Fault);
        }
        if matches!(mode, FdIoMode::EventWords { fault: true }) && len == 0 {
            return Ok(FdResponse::Fault);
        }
        let result = (|| {
            let mut object = file.object.write();
            let pipe = match &*object {
                ObjectEntry::Pipe(pipe) => Some(pipe),
                ObjectEntry::File(file) => file.pipe().map(|pipe| &**pipe),
                _ => None,
            };
            if let Some(pipe) = pipe {
                file.require(if write {
                    ObjectRights::WRITE
                } else {
                    ObjectRights::WAIT
                })?;
                if write {
                    transferred =
                        u32::try_from(pipe.write(&(&*buffer).sub_buffer(0, len as usize))?)
                            .map_err(|_| BrokerError::InvalidArgument)?;
                    if !pipe.nonblocking() {
                        if transferred < len {
                            return Err(BrokerError::WouldBlock);
                        }
                        return Ok(pipe_continues);
                    }
                } else {
                    transferred =
                        u32::try_from(pipe.read(&mut (&mut *buffer).sub_buffer(0, len as usize))?)
                            .map_err(|_| BrokerError::InvalidArgument)?;
                }
                return Ok(false);
            }
            if write {
                let event = match &mut *object {
                    ObjectEntry::Event(event) => event,
                    ObjectEntry::Timer(_) => return Err(BrokerError::InvalidArgument),
                    _ => return Err(BrokerError::UnsupportedOperation),
                };
                file.require(ObjectRights::WRITE)?;
                if len == 0 || !len.is_multiple_of(WORD_SIZE) {
                    return Err(BrokerError::InvalidArgument);
                }
                while transferred < len {
                    let mut word = [0; WORD_SIZE as usize];
                    buffer.copy_to_slice_at(transferred as usize, &mut word)?;
                    event.add(u64::from_ne_bytes(word))?;
                    transferred += WORD_SIZE;
                }
            } else {
                if len < WORD_SIZE {
                    return Err(BrokerError::InvalidArgument);
                }
                file.require(ObjectRights::WAIT)?;
                let value = match &mut *object {
                    ObjectEntry::Event(event) => event.consume()?,
                    ObjectEntry::Timer(timer) => timer.read()?,
                    _ => return Err(BrokerError::UnsupportedOperation),
                };
                drop(object);
                buffer.copy_from_slice_at(0, &value.to_ne_bytes())?;
                transferred = WORD_SIZE;
            }
            Ok(false)
        })();
        let result = match result {
            Ok(true) | Err(BrokerError::WouldBlock) => (|| {
                let object = file.identity;
                if pipe_write && result == Err(BrokerError::WouldBlock) {
                    file.pipe_write_remaining = Some(len - transferred);
                }
                let retry = self.retain_io(file)?;
                Ok(if result == Ok(true) {
                    FdResponse::Continue { retry, transferred }
                } else {
                    FdResponse::WouldBlock {
                        object,
                        retry,
                        transferred,
                    }
                })
            })(),
            Err(BrokerError::PeerClosed) if pipe_write => Ok(FdResponse::WriteClosed),
            result => result.map(|_| FdResponse::Io(transferred)),
        };
        // Report bytes already transferred even if the attempt cannot continue.
        match result {
            Err(_) if transferred != 0 => Ok(FdResponse::Io(transferred)),
            result => result,
        }
    }

    /// Changes close-on-exec via ioctl, which refuses path-only descriptors.
    pub fn fd_ioctl_cloexec(&self, fd: GuestFd, cloexec: bool) -> Result<FdResponse> {
        let mut table = self.files.0.lock();
        let file = self.open_fd_locked(&table, fd)?;
        if object::get_status_flags(&file.object)?
            .flags
            .contains(FileOpenFlags::PATH)
        {
            return Ok(FdResponse::FileFailed(FileError::PathOnly));
        }
        let index = table.installed(fd)?;
        table.slots[index].cloexec = cloexec;
        Ok(FdResponse::Done)
    }

    /// Releases an interrupted fd I/O operation.
    pub fn cancel_fd_io(&self, retry: u64) -> Result<()> {
        let file = self.take_retry(retry)?;
        drop(file);
        Ok(())
    }

    /// Captures the object in a descriptor slot before it can be closed or replaced.
    pub(crate) fn fd_object(
        &self,
        fd: GuestFd,
    ) -> Result<(Arc<RwLock<ObjectEntry>>, ObjectRights)> {
        let (object, rights, _hold) = self.fd_open_file(fd)?.object.into_parts();
        Ok((object, rights))
    }

    /// Opens the file in a descriptor slot, which holds its object as the slot does.
    pub(crate) fn fd_open_file(&self, fd: GuestFd) -> Result<OpenFile> {
        self.open_fd_locked(&self.files.0.lock(), fd)
    }

    /// Attempts terminal control or resumes it on the retained file.
    pub fn fd_terminal(
        &self,
        target: FdIoTarget,
        operation: TerminalOperation,
    ) -> Result<FdResponse> {
        let file = self.io_target(target)?;
        file.require(ObjectRights::WAIT | ObjectRights::WRITE)?;
        let terminal = match &*file.object.read() {
            ObjectEntry::File(file) => file.clone(),
            _ => return Ok(FdResponse::FileFailed(FileError::NotTerminal)),
        };
        match terminal.terminal_control(operation) {
            Ok(Ok(response)) => Ok(FdResponse::Terminal(response)),
            Ok(Err(error)) => Ok(FdResponse::FileFailed(error)),
            Err(BrokerError::WouldBlock) => {
                let object = file.identity;
                let retry = self.retain_io(file)?;
                Ok(FdResponse::WouldBlock {
                    object,
                    retry,
                    transferred: 0,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// Opens and installs a pidfd in this table.
    pub fn create_pidfd(
        &self,
        caller: &BrokerProcess,
        request: OpenProcessHandleRequest,
        cloexec: bool,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        let pending = self.reserve_fds::<1>(cloexec)?;
        let handle = match caller.open_process_handle(request.process_id, request.flags, readiness)
        {
            Err(BrokerError::UnknownObject) => {
                let thread = caller.thread_info(ThreadId(request.process_id.0)).is_ok();
                return Ok(FdResponse::PidfdMissing { thread });
            }
            result => result?,
        };
        let ([first], installed) =
            pending.install(caller, self, [(handle, FdKind::Pidfd)], readiness)?;
        Ok(FdResponse::Installed {
            first,
            second: None,
            installed,
            peer: None,
        })
    }

    /// Waits for a child's exit by pidfd, retaining the pidfd across blocking attempts.
    pub fn fd_pidfd_wait(
        &self,
        caller: &BrokerProcess,
        target: PidfdWaitTarget,
        nohang: bool,
        mode: ChildWaitMode,
    ) -> Result<FdResponse> {
        let file = match target {
            PidfdWaitTarget::Number(fd) => self.open_fd_locked(&self.files.0.lock(), fd)?,
            PidfdWaitTarget::Retry(retry) => self.take_retry(retry)?,
        };
        file.require(ObjectRights::WAIT)?;
        let (child, nonblocking) = {
            let object = file.object.read();
            let process = object.as_process()?;
            let nonblocking = matches!(target, PidfdWaitTarget::Number(_))
                && process
                    .get_status_flags()
                    .flags
                    .contains(FileOpenFlags::NONBLOCKING);
            (process.target.clone(), nonblocking)
        };
        match caller.try_wait_pidfd(&child, mode) {
            Ok(exit) => Ok(FdResponse::ChildExit(exit)),
            Err(BrokerError::UnknownObject) => Ok(FdResponse::PidfdMissing { thread: false }),
            Err(BrokerError::WouldBlock) if nohang => Ok(FdResponse::Done),
            Err(BrokerError::WouldBlock) if nonblocking => Err(BrokerError::NonBlockingWouldBlock),
            Err(BrokerError::WouldBlock) => {
                let object = file.identity;
                let retry = self.retain_io(file)?;
                Ok(FdResponse::WouldBlock {
                    object,
                    retry,
                    transferred: 0,
                })
            }
            Err(error) => Err(error),
        }
    }

    /// Returns metadata for an open file or synthesized metadata for other descriptor kinds.
    pub fn fd_stat(&self, fd: GuestFd, expected: Option<ObjectHandle>) -> Result<FdResponse> {
        let file = self.open_fd_locked(&self.files.0.lock(), fd)?;
        if expected.is_some_and(|object| object != file.identity) {
            return Err(BrokerError::UnknownObject);
        }
        let object = file.object.read();
        if let ObjectEntry::File(fs_file) = &*object {
            let fs_file = fs_file.clone();
            drop(object);
            file.require(ObjectRights::WAIT | ObjectRights::WRITE)?;
            Ok(fs_file
                .status(self)?
                .map_or_else(FdResponse::FileFailed, FdResponse::Stat))
        } else {
            Ok(FdResponse::Stat(object.non_file_status()?))
        }
    }

    /// Returns a descriptor's guest path, optionally requiring it to name a directory.
    pub fn fd_guest_path(
        &self,
        fd: GuestFd,
        directory: bool,
    ) -> Result<crate::fs::FileResult<Option<alloc::string::String>>> {
        match self.fd_file(fd)? {
            Some(file) => file.guest_path(self, directory),
            None if directory => Ok(Err(FileError::NotDirectory)),
            None => Ok(Ok(None)),
        }
    }

    /// Queries or changes the open file's status flags.
    pub fn fd_status(
        &self,
        fd: GuestFd,
        set: Option<(FileOpenFlags, FileOpenFlags, bool)>,
    ) -> Result<FdResponse> {
        let file = self.open_fd_locked(&self.files.0.lock(), fd)?;
        file.require(ObjectRights::WAIT | ObjectRights::WRITE)?;
        if let Some((mask, flags, vnode_only)) = set {
            if vnode_only {
                let fs_file = match &*file.object.read() {
                    ObjectEntry::File(fs_file) => fs_file.clone(),
                    _ => return Ok(FdResponse::FileFailed(FileError::NotSupported)),
                };
                match fs_file.status(self)? {
                    Ok(status)
                        if matches!(
                            status.file_type,
                            crate::fs::FileType::RegularFile | crate::fs::FileType::Directory
                        ) => {}
                    Ok(_) => return Ok(FdResponse::FileFailed(FileError::NotSupported)),
                    Err(error) => return Ok(FdResponse::FileFailed(error)),
                }
            }
            if !FileOpenFlags::STATUS.contains(mask) {
                return Err(BrokerError::UnsupportedOperation);
            }
            object::set_status_flags(&file.object, mask, flags)?;
            Ok(FdResponse::Done)
        } else {
            Ok(FdResponse::Status(object::get_status_flags(&file.object)?))
        }
    }

    /// Resolves both descriptors before changing the broker-owned interest list.
    pub fn fd_epoll_ctl(
        &self,
        queue: GuestFd,
        target: GuestFd,
        control: EpollControl,
    ) -> Result<FdResponse> {
        if queue == target {
            return Err(BrokerError::InvalidArgument);
        }
        let (queue, file) = {
            let table = self.files.0.lock();
            let queue = self.open_fd_locked(&table, queue)?;
            queue.require(ObjectRights::WRITE)?;
            let queue = crate::readiness_queue::queue_from_object(&queue.object)?;
            (queue, self.open_fd_locked(&table, target)?)
        };
        if file.require(ObjectRights::WAIT).is_err()
            || matches!(*file.object.read(), ObjectEntry::ReadinessQueue(_))
        {
            return Err(BrokerError::UnsupportedOperation);
        }
        // XXX: Linux keys registrations by (fd, open file) and removes them when the
        // last descriptor for that file closes. Keep the queue's existing weak entry lifetime.
        let key = u64::from(target.0);
        let object = file.object.as_arc();
        let result = match control {
            EpollControl::Add(interest) => queue.add(self, object, key, interest)?,
            EpollControl::Modify(interest) => queue.modify(object, key, interest),
            EpollControl::Delete => queue.remove(object, key),
        };
        Ok(result.map_or_else(FdResponse::EpollCtlFailed, |()| FdResponse::Done))
    }

    /// Takes ready events from the addressed queue, or returns its identity for a local wait.
    pub fn fd_epoll_take(
        &self,
        fd: GuestFd,
        expected: Option<ObjectHandle>,
        count: usize,
    ) -> Result<(ObjectHandle, Vec<ReadyEvent>)> {
        let file = self.open_fd_locked(&self.files.0.lock(), fd)?;
        if expected.is_some_and(|object| object != file.identity) {
            return Err(BrokerError::UnknownObject);
        }
        file.require(ObjectRights::WAIT)?;
        let queue = crate::readiness_queue::queue_from_object(&file.object)?;
        Ok((file.identity, queue.take_ready(count)?))
    }

    /// Captures the requested installed descriptors and samples their readiness.
    pub fn fd_poll(&self, nfds: u32, bitmap: &[u8]) -> Result<Vec<FdPollEvent>> {
        if u64::from(nfds) > self.fd_limit()?
            || bitmap
                .iter()
                .map(|byte| u64::from(byte.count_ones()))
                .sum::<u64>()
                > u64::from(nfds)
        {
            return Err(BrokerError::InvalidArgument);
        }
        let mut files = Vec::new();
        if !bitmap.is_empty() {
            let table = self.files.0.lock();
            for slot in &table.slots {
                let number = slot.number.0 as usize;
                let Some(byte) = bitmap.get(number / 8) else {
                    break;
                };
                if slot.file.is_some() && byte & (1 << (number % 8)) != 0 {
                    files.try_reserve(1).map_err(|_| BrokerError::OutOfMemory)?;
                    files.push((slot.number, self.open_fd_locked(&table, slot.number)?));
                }
            }
        }
        let mut events = Vec::new();
        events
            .try_reserve_exact(files.len())
            .map_err(|_| BrokerError::OutOfMemory)?;
        for (fd, file) in files {
            let state = self.fd_poll_state(&file).unwrap_or(FdPollState::Ready {
                object: file.identity,
                flags: ReadinessFlags::ERROR,
            });
            events.push(FdPollEvent { fd, state });
        }
        Ok(events)
    }

    fn fd_poll_state(&self, file: &OpenFile) -> Result<FdPollState> {
        let fs_file = match &*file.object.read() {
            ObjectEntry::SignalFile(signal_file) => {
                file.require(ObjectRights::WAIT)?;
                return Ok(FdPollState::SignalMask(signal_file.mask()));
            }
            ObjectEntry::File(fs_file) => Some(fs_file.clone()),
            _ => None,
        };
        let flags = if let Some(fs_file) = fs_file {
            match fs_file.status(self)? {
                Ok(status) if status.file_type == FileType::RegularFile => {
                    ReadinessFlags::READ | ReadinessFlags::WRITE
                }
                Ok(_) => fs_file.readiness().unwrap_or(ReadinessFlags::WRITE),
                Err(_) => ReadinessFlags::ERROR,
            }
        } else {
            file.require(ObjectRights::WAIT)?;
            crate::socket::refresh_readiness(&file.object);
            object::readiness(&file.object)?
        };
        Ok(FdPollState::Ready {
            object: file.identity,
            flags,
        })
    }

    fn fd_signal_file_plain_io(&self, file: OpenFile, mode: FdIoMode) -> Result<FdResponse> {
        if mode != FdIoMode::Read {
            return Err(BrokerError::InvalidArgument);
        }
        file.require(ObjectRights::WAIT)?;
        let (mask, flags) = Self::signal_file_status(&file.object)?;
        let retry = if flags.contains(FileOpenFlags::NONBLOCKING) {
            None
        } else {
            Some(self.retain_io(file)?)
        };
        Ok(FdResponse::SignalMask { mask, retry })
    }

    fn signal_file_status(object: &RwLock<ObjectEntry>) -> Result<(u64, FileOpenFlags)> {
        let ObjectEntry::SignalFile(file) = &*object.read() else {
            return Err(BrokerError::InvalidArgument);
        };
        Ok((file.mask(), file.get_status_flags().flags))
    }

    /// Queries or replaces a signal mask without consuming a retained read.
    pub fn fd_signal_mask(
        &self,
        target: FdIoTarget,
        operation: SignalMaskOperation,
    ) -> Result<FdResponse> {
        let mask = match (target, operation) {
            (FdIoTarget::Retry(retry), SignalMaskOperation::Query) => {
                let object = {
                    let retries = self.fd_retries.lock();
                    let (_, _, file) = &retries.blocked[retries.index(self.thread, retry)?];
                    file.require(ObjectRights::WAIT)?;
                    file.object.clone()
                };
                Self::signal_file_status(&object)?.0
            }
            (FdIoTarget::Number { fd, offset: None }, SignalMaskOperation::Set(mask)) => {
                let file = self.open_fd_locked(&self.files.0.lock(), fd)?;
                match &mut *file.object.write() {
                    ObjectEntry::SignalFile(signal_file) => {
                        file.require(ObjectRights::WRITE)?;
                        signal_file.set_mask(mask);
                    }
                    ObjectEntry::File(file)
                        if file.get_status_flags().flags.contains(FileOpenFlags::PATH) =>
                    {
                        return Err(BrokerError::InvalidRights);
                    }
                    _ => return Err(BrokerError::InvalidArgument),
                }
                mask
            }
            _ => return Err(BrokerError::InvalidArgument),
        };
        Ok(FdResponse::SignalMask { mask, retry: None })
    }

    /// Gets a timer schedule or replaces it and returns the previous one.
    pub fn fd_timer(&self, fd: GuestFd, setting: Option<TimerSetting>) -> Result<FdResponse> {
        let file = self.open_fd_locked(&self.files.0.lock(), fd)?;
        let mut object = file.object.write();
        let ObjectEntry::Timer(timer) = &mut *object else {
            return Err(BrokerError::InvalidArgument);
        };
        Ok(FdResponse::Timer(if let Some(setting) = setting {
            file.require(ObjectRights::WRITE)?;
            timer.set(setting)
        } else {
            file.require(ObjectRights::WAIT)?;
            timer.get()
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::{self, in_mem::InMem, inode_allocator::InodeAllocators, resolver::Resolver};
    use crate::readiness::tests::TestReadinessSink;
    use crate::test_platform::TestPlatform;
    use crate::test_support::TestBrokerBuilder;
    use crate::{CallerCredential, PolicyEngine};
    use litebox_broker_protocol::fs::{FileAccessMode, FileMode, FileUser, PathAnchor};
    use litebox_broker_protocol::process::{
        AllocateChildRequest, ProcessExitStatus, ResourceLimit,
    };

    fn fifo_process() -> Arc<BrokerProcess> {
        let fs = Resolver::<TestPlatform, _>::new(InMem::<TestPlatform>::new(
            InodeAllocators::new().next(),
        ));
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_file_service(Arc::new(fs))
        .build()
        .unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        process.complete_start().unwrap();
        fs::create_node(
            &process,
            PathAnchor::None,
            "/fifo",
            FileUser::ROOT,
            FileMode::RWXU,
            FileType::Fifo,
        )
        .unwrap()
        .unwrap();
        process
    }

    fn open_fifo(
        process: &BrokerProcess,
        access: FileAccessMode,
        flags: FileOpenFlags,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> core::result::Result<ObjectHandle, FileError> {
        fs::open(
            process,
            PathAnchor::None,
            "/fifo",
            FileUser::ROOT,
            access,
            flags,
            FileMode::empty(),
            readiness,
        )
        .unwrap()
    }

    fn pending_fifo_open(
        process: &BrokerProcess,
        target: &BrokerTask<'_>,
        access: FileAccessMode,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> ObjectHandle {
        let pending = target.reserve_fds::<1>(false).unwrap();
        let handle = open_fifo(process, access, FileOpenFlags::NONE, readiness).unwrap();
        assert_eq!(
            process.install_open_file(target, handle, pending, readiness),
            Ok(FdResponse::OpenPending(handle))
        );
        handle
    }

    #[test]
    fn fifo_pending_close_releases_descriptor_and_reader() {
        let process = fifo_process();
        let readiness: Arc<dyn ReadinessSink> = Arc::new(TestReadinessSink::default());
        process
            .set_resource_limit(
                process.id(),
                ResourceKind::OpenFiles,
                ResourceLimit::new(1, 1).unwrap(),
            )
            .unwrap();
        let task = process.initial_task().unwrap();
        let reader = pending_fifo_open(&process, &task, FileAccessMode::ReadOnly, &readiness);
        let _held = process.fifo_endpoint(reader).unwrap().unwrap();
        process.close_object_reference(reader).unwrap();
        let _next = task.reserve_fds::<1>(false).unwrap();
        assert_eq!(
            process.resume_open(&task, reader, false, &readiness),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            open_fifo(
                &process,
                FileAccessMode::WriteOnly,
                FileOpenFlags::NONBLOCKING,
                &readiness
            ),
            Err(FileError::NoSuchDevice)
        );
    }

    #[test]
    fn fifo_pending_child_open_blocks_handoff_but_not_teardown() {
        let process = fifo_process();
        let readiness: Arc<dyn ReadinessSink> = Arc::new(TestReadinessSink::default());
        for cancel in [true, false] {
            let child = process
                .allocate_child_process(AllocateChildRequest {
                    vfork: true,
                    ..AllocateChildRequest::default()
                })
                .unwrap()
                .process_id;
            let reader = process
                .with_fd_target(
                    litebox_broker_protocol::fd::IoTarget::PendingChild(child),
                    |target| {
                        Ok::<_, BrokerError>(pending_fifo_open(
                            &process,
                            &target,
                            FileAccessMode::ReadOnly,
                            &readiness,
                        ))
                    },
                )
                .unwrap();
            assert!(matches!(
                process.take_child_process(child),
                Err(BrokerError::WouldBlock)
            ));
            assert!(matches!(
                process.take_child_process_with_connection::<()>(child),
                Err(BrokerError::WouldBlock)
            ));
            let task = process.initial_task().unwrap();
            let other = pending_fifo_open(&process, &task, FileAccessMode::ReadOnly, &readiness);
            if cancel {
                process.cancel_child_process(child).unwrap();
            } else {
                process
                    .exit_child_process(child, ProcessExitStatus::Exited { code: 0 })
                    .unwrap();
            }
            assert_eq!(
                process.check_readiness(reader),
                Err(BrokerError::UnknownObject)
            );
            assert_eq!(
                process.resume_open(&task, other, true, &readiness),
                Ok(FdResponse::Done)
            );
            assert_eq!(
                open_fifo(
                    &process,
                    FileAccessMode::WriteOnly,
                    FileOpenFlags::NONBLOCKING,
                    &readiness
                ),
                Err(FileError::NoSuchDevice)
            );
        }
    }

    #[test]
    fn fifo_pending_open_rendezvous() {
        let process = fifo_process();
        let sink = Arc::new(TestReadinessSink::default());
        let readiness: Arc<dyn ReadinessSink> = sink.clone();
        let task = process.initial_task().unwrap();
        let open = |access, flags| open_fifo(&process, access, flags, &readiness);
        let writer = || open(FileAccessMode::WriteOnly, FileOpenFlags::NONBLOCKING);
        let resume = |handle, final_attempt| {
            process
                .resume_open(&task, handle, final_attempt, &readiness)
                .unwrap()
        };
        let pending_open = |access| {
            let handle = pending_fifo_open(&process, &task, access, &readiness);
            assert_eq!(resume(handle, false), FdResponse::OpenPending(handle));
            assert_eq!(task.open_fds(), []);
            handle
        };

        let pending_writer = pending_open(FileAccessMode::WriteOnly);
        let held_writer = process.fifo_endpoint(pending_writer).unwrap().unwrap();
        assert_eq!(resume(pending_writer, true), FdResponse::Done);
        let reader = pending_open(FileAccessMode::ReadOnly);
        drop(held_writer);
        let retained = process.fifo_endpoint(reader).unwrap().unwrap();
        assert_eq!(resume(reader, true), FdResponse::Done);
        assert_eq!(writer(), Err(FileError::NoSuchDevice));
        drop(retained);

        for final_attempt in [false, true] {
            let reader = pending_open(FileAccessMode::ReadOnly);
            let peer = writer().unwrap();
            assert!(
                sink.republished
                    .lock()
                    .unwrap()
                    .contains(&(reader, ReadinessFlags::READ))
            );
            process.close_object_reference(peer).unwrap();
            let response = resume(reader, final_attempt);
            let FdResponse::Installed { first, .. } = response else {
                panic!("expected installed reader, got {response:?}");
            };
            assert_eq!(first, GuestFd(0));
            assert_eq!(process.fd_handle(first).unwrap(), reader);
            task.close_fd(first).unwrap();
        }

        let reader = open(FileAccessMode::ReadOnly, FileOpenFlags::NONE).unwrap();
        let endpoint = process.fifo_endpoint(reader).unwrap().unwrap();
        assert!(endpoint.begin_open_wait());
        let peer = writer().unwrap();
        endpoint.cancel_open();
        assert_eq!(writer(), Err(FileError::NoSuchDevice));
        process.close_object_reference(peer).unwrap();
        process.close_object_reference(reader).unwrap();
    }
}
