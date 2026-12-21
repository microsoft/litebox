// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned byte pipe operations.

use alloc::{
    collections::VecDeque,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fd::{
    DEFAULT_PIPE_ATOMIC_WRITE_SIZE, DEFAULT_PIPE_CAPACITY, MAX_FD_IO_SIZE,
};
use litebox_broker_protocol::fs::{FileAccessMode, FileError, FileOpenFlags, FileStatusFlags};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use spin::rwlock::RwLock;

#[cfg(test)]
use crate::object::ObjectRights;
use crate::object::{ObjectEntry, StatusFlags};
use crate::readiness::{ReadinessRegistration, ReadinessSource, ReadinessWatchers};
use crate::transfer::{append_to_queue, take_from_queue};
use crate::{BrokerError, BrokerProcess, Result};

/// Maximum capacity accepted by the control-path pipe prototype.
pub const MAX_PIPE_CAPACITY: usize = 1024 * 1024;

/// Creates a broker-owned pipe and returns its read and write endpoint handles.
///
/// Both endpoints start with the status flags `flags`, which must be within
/// [`FileOpenFlags::STATUS`].
pub fn create(
    process: &BrokerProcess,
    capacity: u64,
    atomic_write_size: u64,
    flags: FileOpenFlags,
) -> Result<(ObjectHandle, ObjectHandle)> {
    let status = StatusFlags::new(flags)?;
    let capacity = usize::try_from(capacity).map_err(|_| BrokerError::ResourceExhausted)?;
    let atomic_write_size =
        usize::try_from(atomic_write_size).map_err(|_| BrokerError::ResourceExhausted)?;
    if capacity == 0
        || capacity > MAX_PIPE_CAPACITY
        || atomic_write_size > capacity
        || atomic_write_size > MAX_FD_IO_SIZE as usize
    {
        return Err(BrokerError::ResourceExhausted);
    }

    let state = PipeState::new(process, capacity, atomic_write_size)?;
    let read = PipeObject::new(&state, FileAccessMode::ReadOnly, status)?;
    let write = PipeObject::new(&state, FileAccessMode::WriteOnly, status)?;
    process.create_object_reference_pair(ObjectEntry::Pipe(read), ObjectEntry::Pipe(write))
}

/// The inode holds a weak reference so the shared pipe is freed on last close.
#[derive(Default, Debug)]
pub struct Fifo(spin::Mutex<Weak<RwLock<PipeState>>>);

impl Fifo {
    pub(crate) fn open(
        &self,
        process: &BrokerProcess,
        flags: FileStatusFlags,
    ) -> Result<crate::fs::FileResult<Arc<PipeObject>>> {
        let status = StatusFlags::new(flags.flags)?;
        // A nonblocking writer needs an existing reader.
        let needs_reader = flags.access == FileAccessMode::WriteOnly && status.nonblocking();
        let mut slot = self.0.lock();
        let state = match slot.upgrade() {
            Some(state) => state,
            None if needs_reader => return Ok(Err(FileError::NoSuchDevice)),
            None => {
                let state = PipeState::new(
                    process,
                    DEFAULT_PIPE_CAPACITY,
                    DEFAULT_PIPE_ATOMIC_WRITE_SIZE,
                )?;
                *slot = Arc::downgrade(&state);
                state
            }
        };
        drop(slot);
        let mut inner = state.write();
        if needs_reader && inner.readers == 0 {
            return Ok(Err(FileError::NoSuchDevice));
        }
        let peer_opens = match flags.access {
            FileAccessMode::ReadOnly if inner.writers == 0 => Some(inner.writer_opens),
            FileAccessMode::WriteOnly if inner.readers == 0 => Some(inner.reader_opens),
            _ => None,
        };
        let pipe = PipeObject::attach(&state, &mut inner, flags.access, status, peer_opens)?;
        drop(inner);
        Ok(Ok(Arc::new(pipe)))
    }
}

/// Reads bytes from a broker-owned pipe into the start of `output`, and
/// returns how many it read.
#[cfg(test)]
pub(crate) fn read(
    process: &BrokerProcess,
    handle: ObjectHandle,
    output: &mut dyn ReadBuffer,
) -> Result<usize> {
    let object = process.authorized_object(handle, ObjectRights::WAIT)?;
    let object = object.read();
    object.as_pipe()?.read(output)
}

/// Writes bytes from the start of `data` to a broker-owned pipe, and returns
/// how many it wrote.
#[cfg(test)]
pub(crate) fn write(
    process: &BrokerProcess,
    handle: ObjectHandle,
    data: &dyn WriteBuffer,
) -> Result<usize> {
    let object = process.authorized_object(handle, ObjectRights::WRITE)?;
    let object = object.read();
    object.as_pipe()?.write(data)
}

#[cfg(test)]
impl ObjectEntry {
    fn as_pipe(&self) -> Result<&PipeObject> {
        match self {
            Self::Pipe(pipe) => Ok(pipe),
            _ => Err(BrokerError::InvalidRights),
        }
    }
}

/// One endpoint of a pipe, whose references share its status flags.
pub(crate) struct PipeObject {
    state: Arc<RwLock<PipeState>>,
    endpoint: Arc<Endpoint>,
    status: RwLock<StatusFlags>,
}

impl PipeObject {
    fn new(
        state: &Arc<RwLock<PipeState>>,
        access: FileAccessMode,
        status: StatusFlags,
    ) -> Result<Self> {
        Self::attach(state, &mut state.write(), access, status, None)
    }

    /// Adds an endpoint to `state`, whose lock `inner` is held.
    fn attach(
        state: &Arc<RwLock<PipeState>>,
        inner: &mut PipeState,
        access: FileAccessMode,
        status: StatusFlags,
        peer_opens: Option<u64>,
    ) -> Result<Self> {
        inner
            .endpoints
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
        if access != FileAccessMode::WriteOnly {
            inner.readers += 1;
            inner.reader_opens += 1;
        }
        if access != FileAccessMode::ReadOnly {
            inner.writers += 1;
            inner.writer_opens += 1;
        }
        let endpoint = Arc::new(Endpoint {
            access,
            peer_opens,
            watchers: spin::Mutex::default(),
            opening: AtomicBool::new(false),
        });
        inner.publish(access);
        inner.endpoints.push(Arc::clone(&endpoint));
        Ok(Self {
            state: Arc::clone(state),
            endpoint,
            status: RwLock::new(status),
        })
    }

    /// Starts a blocking open's wait for a peer, returning `false` if it need not wait. Until
    /// [`Self::resume_open`] completes it, the endpoint reports readable once a peer has opened.
    pub(crate) fn begin_open_wait(&self) -> bool {
        // Under the state lock, so a peer arriving later publishes the open's readiness.
        let state = self.state.read();
        let waiting = !self.nonblocking() && self.endpoint.awaiting_first_peer(&state);
        self.endpoint.opening.store(waiting, Ordering::Relaxed);
        waiting
    }

    /// Returns whether a peer has opened. On the final attempt, detach an unmatched
    /// endpoint under the same lock as peer attachment.
    pub(crate) fn resume_open(&self, final_attempt: bool) -> bool {
        let mut state = self.state.write();
        let waiting = self.endpoint.awaiting_first_peer(&state);
        if !waiting || final_attempt {
            self.endpoint.opening.store(false, Ordering::Relaxed);
        }
        if waiting && final_attempt {
            state.detach(&self.endpoint);
        }
        !waiting
    }

    /// Withdraw an endpoint without installing a descriptor, even if a peer arrived.
    pub(crate) fn cancel_open(&self) {
        let mut state = self.state.write();
        self.endpoint.opening.store(false, Ordering::Relaxed);
        state.detach(&self.endpoint);
    }

    /// Returns whether this is the read end.
    pub(crate) fn is_read_end(&self) -> bool {
        self.endpoint.access == FileAccessMode::ReadOnly
    }

    /// A new description for the same end, with independent status flags.
    pub(crate) fn reopen(
        &self,
        access: FileAccessMode,
        flags: FileOpenFlags,
    ) -> Result<crate::fs::FileResult<Self>> {
        // Reopening must not grant access to the opposite endpoint.
        if access != self.endpoint.access {
            return Ok(Err(FileError::AccessNotAllowed));
        }
        Self::new(&self.state, access, StatusFlags::new(flags)?).map(Ok)
    }

    /// Returns the endpoint's access mode and status flags.
    pub(crate) fn get_status_flags(&self) -> FileStatusFlags {
        self.status.read().get(self.endpoint.access)
    }

    /// Changes the status flags in `mask` to their values in `flags`.
    pub(crate) fn set_status_flags(&self, mask: FileOpenFlags, flags: FileOpenFlags) {
        self.status.write().set(mask, flags);
    }

    /// Publishes this endpoint's readiness changes through `registration`
    /// until every clone of `registration` drops.
    pub(crate) fn watch(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.endpoint.watchers.lock().watch(registration)
    }

    pub(crate) fn read(&self, output: &mut (impl ReadBuffer + ?Sized)) -> Result<usize> {
        if self.endpoint.access == FileAccessMode::WriteOnly {
            return Err(BrokerError::InvalidRights);
        }
        if output.is_empty() {
            return Ok(0);
        }

        let mut state = self.state.write();
        if state.data.is_empty() {
            return if state.writers != 0 {
                Err(BrokerError::would_block(self.nonblocking()))
            } else {
                Ok(0)
            };
        }

        let read_len = output.len().min(state.data.len());
        take_from_queue(&mut state.data, read_len, output)?;
        state.publish(FileAccessMode::ReadOnly);
        Ok(read_len)
    }

    pub(crate) fn nonblocking(&self) -> bool {
        self.status.read().nonblocking()
    }

    pub(crate) fn write(&self, data: &(impl WriteBuffer + ?Sized)) -> Result<usize> {
        if self.endpoint.access == FileAccessMode::ReadOnly {
            return Err(BrokerError::InvalidRights);
        }
        if data.is_empty() {
            return Ok(0);
        }
        let mut state = self.state.write();
        if state.readers == 0 {
            return Err(BrokerError::PeerClosed);
        }

        let available = state.capacity - state.data.len();
        if available == 0 || (data.len() <= state.atomic_write_size && available < data.len()) {
            return Err(BrokerError::would_block(self.nonblocking()));
        }

        let write_len = available.min(data.len());
        append_to_queue(&mut state.data, write_len, data)?;
        state.publish(FileAccessMode::WriteOnly);
        Ok(write_len)
    }

    pub(crate) fn readiness(&self) -> ReadinessFlags {
        self.endpoint.readiness(&self.state.read())
    }
}

impl ReadinessSource for PipeObject {
    fn watch(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.watch(registration)
    }

    fn readiness(&self) -> ReadinessFlags {
        self.readiness()
    }
}

impl Drop for PipeObject {
    fn drop(&mut self) {
        self.state.write().detach(&self.endpoint);
    }
}

struct Endpoint {
    access: FileAccessMode,
    /// The opposite direction's open count for a FIFO opened without a peer.
    peer_opens: Option<u64>,
    watchers: spin::Mutex<ReadinessWatchers>,
    /// Set while a blocking open waits for its first peer.
    opening: AtomicBool,
}

impl Endpoint {
    fn awaiting_first_peer(&self, state: &PipeState) -> bool {
        self.peer_opens
            .is_some_and(|opens| state.peer_opens(self.access) == opens)
    }

    fn readiness(&self, state: &PipeState) -> ReadinessFlags {
        let waiting = self.awaiting_first_peer(state);
        // A pending descriptor waits for the open, not for data in the queue.
        if self.opening.load(Ordering::Relaxed) && !waiting {
            return ReadinessFlags::READ;
        }
        let mut flags = ReadinessFlags::default();
        if self.access != FileAccessMode::WriteOnly {
            if !state.data.is_empty() {
                flags = flags | ReadinessFlags::READ;
            }
            if state.writers == 0 && !waiting {
                flags = flags | ReadinessFlags::CLOSED;
            }
        }
        if self.access != FileAccessMode::ReadOnly {
            if state.data.len() < state.capacity {
                flags = flags | ReadinessFlags::WRITE;
            }
            if state.readers == 0 {
                flags = flags | ReadinessFlags::ERROR;
            }
        }
        flags
    }
}

struct PipeCapacityReservation {
    global_counter: Arc<AtomicUsize>,
    session_counter: Arc<AtomicUsize>,
    capacity: usize,
}

impl PipeCapacityReservation {
    fn new(process: &BrokerProcess, capacity: usize) -> Result<Self> {
        let global_counter = Arc::clone(&process.core.reserved_pipe_capacity);
        global_counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |reserved| {
                reserved
                    .checked_add(capacity)
                    .filter(|total| *total <= process.core.limits.max_total_pipe_capacity)
            })
            .map_err(|_| BrokerError::ResourceExhausted)?;

        let session_counter = Arc::clone(&process.reserved_pipe_capacity);
        if session_counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |reserved| {
                reserved
                    .checked_add(capacity)
                    .filter(|total| *total <= process.core.limits.max_pipe_capacity_per_process)
            })
            .is_err()
        {
            global_counter
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |reserved| {
                    reserved.checked_sub(capacity)
                })
                .expect("reserved broker pipe capacity must include the pending pipe");
            return Err(BrokerError::ResourceExhausted);
        }
        Ok(Self {
            global_counter,
            session_counter,
            capacity,
        })
    }
}

impl Drop for PipeCapacityReservation {
    fn drop(&mut self) {
        self.session_counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |reserved| {
                reserved.checked_sub(self.capacity)
            })
            .expect("reserved process pipe capacity must include every live pipe");
        self.global_counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |reserved| {
                reserved.checked_sub(self.capacity)
            })
            .expect("reserved broker pipe capacity must include every live pipe");
    }
}

struct PipeState {
    data: VecDeque<u8>,
    capacity: usize,
    atomic_write_size: usize,
    readers: usize,
    writers: usize,
    /// How many read and write endpoints have ever opened.
    reader_opens: u64,
    writer_opens: u64,
    endpoints: Vec<Arc<Endpoint>>,
    _capacity_reservation: PipeCapacityReservation,
}

impl PipeState {
    fn detach(&mut self, endpoint: &Arc<Endpoint>) {
        let Some(index) = self
            .endpoints
            .iter()
            .position(|entry| Arc::ptr_eq(entry, endpoint))
        else {
            // A canceled open detached before its last reference was dropped.
            return;
        };
        self.endpoints.swap_remove(index);
        if endpoint.access != FileAccessMode::WriteOnly {
            self.readers -= 1;
        }
        if endpoint.access != FileAccessMode::ReadOnly {
            self.writers -= 1;
        }
        if self.readers == 0 && self.writers == 0 {
            self.data.clear();
        }
        self.publish(endpoint.access);
    }

    fn new(
        process: &BrokerProcess,
        capacity: usize,
        atomic_write_size: usize,
    ) -> Result<Arc<RwLock<Self>>> {
        let reservation = PipeCapacityReservation::new(process, capacity)?;
        let mut data = VecDeque::new();
        data.try_reserve_exact(capacity)
            .map_err(|_| BrokerError::OutOfMemory)?;
        Ok(Arc::new(RwLock::new(Self {
            data,
            capacity,
            atomic_write_size,
            readers: 0,
            writers: 0,
            reader_opens: 0,
            writer_opens: 0,
            endpoints: Vec::new(),
            _capacity_reservation: reservation,
        })))
    }

    /// How many endpoints of the direction opposite `access` have ever opened.
    fn peer_opens(&self, access: FileAccessMode) -> u64 {
        match access {
            FileAccessMode::ReadOnly => self.writer_opens,
            FileAccessMode::WriteOnly => self.reader_opens,
            // A duplex endpoint is its own peer.
            _ => 0,
        }
    }

    /// Wake only the opposite direction, including duplex endpoints.
    fn publish(&self, changed: FileAccessMode) {
        for endpoint in &self.endpoints {
            if endpoint.access == changed && changed != FileAccessMode::ReadWrite {
                continue;
            }
            endpoint.watchers.lock().publish(endpoint.readiness(self));
        }
    }
}
