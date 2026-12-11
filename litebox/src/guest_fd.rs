// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! I/O on descriptors without a typed shim view.

use alloc::{sync::Arc, vec::Vec};
use hashbrown::HashMap;
use litebox_broker_protocol::{
    ObjectHandle, ProcessId,
    error::ErrorCode,
    fd::{
        FdInfo, FdIoTarget, FdKind, FdOperation, FdPollEvent, FdRequest, FdResponse, GuestFd,
        MAX_FD_IO_SIZE, ReceivedFd, UnixIoTarget, UnixOperation,
    },
    fs::{FileError, FileUser, MAX_FILE_TRANSFER_SIZE},
    readiness::ReadinessFlags,
    readiness_queue::{
        GuestEntry, MAX_READINESS_QUEUE_EVENTS, ReadinessQueueEntryFlags, ReadyEvent,
    },
    shared_buffer::SharedBufferSequence,
    socket::{MAX_SOCKET_TRANSFER_SIZE, SocketError, SocketType},
    terminal::{TerminalOperation, TerminalResponse},
    unix_socket::{
        MAX_UNIX_SOCKET_OBJECTS, MAX_UNIX_SOCKET_TRANSFER_SIZE, ReceiveOptions,
        UNIX_SOCKET_BUFFER_SIZE, UNIX_SOCKET_NAME_SLOT, UnixSocketError, UnixSocketName,
    },
};
use litebox_platform::{
    buffer::{Buffer, ReadBuffer, WriteBuffer},
    time::TimeProvider,
};

use crate::{
    LiteBox,
    broker::{BrokerControl, BrokerPollableRegistry, FdPollable, error::BrokerControlError},
    event::{
        Events,
        polling::PolleeObserver,
        wait::{WaitContext, WaitError},
    },
    sync::RawSyncPrimitivesProvider,
};

pub use crate::broker::readiness_events;

/// Failure of descriptor I/O or its interruptible wait.
#[derive(Debug, thiserror::Error)]
pub enum FdIoError {
    #[error(transparent)]
    Broker(#[from] ErrorCode),
    #[error(transparent)]
    File(#[from] FileError),
    #[error("socket error: {0:?}")]
    Socket(SocketError),
    #[error(transparent)]
    Unix(#[from] UnixSocketError),
    #[error("interrupted while waiting with a socket timeout")]
    TimedSocketInterrupted,
    #[error(transparent)]
    Wait(#[from] WaitError),
    #[error("guest buffer access faulted")]
    Fault,
}

/// Watches the identities returned by fd operations, without subscribing at the broker.
pub struct FdReadinessWait<P: RawSyncPrimitivesProvider + TimeProvider> {
    registry: Arc<BrokerPollableRegistry<P>>,
    observer: Arc<PolleeObserver<P>>,
    watches: HashMap<ObjectHandle, FdWatch<P>>,
}

struct FdWatch<P: RawSyncPrimitivesProvider> {
    pollable: FdPollable<P>,
    mask: Events,
    next_mask: Events,
    changed: bool,
}

impl<P: RawSyncPrimitivesProvider + TimeProvider> FdReadinessWait<P> {
    /// Records the notification sequence before taking a broker readiness snapshot.
    pub fn begin_scan(&self) -> usize {
        self.observer.reset();
        self.registry.readiness_sequence()
    }

    /// Keeps existing observers and arms new ones. A concurrent notification for a newly
    /// watched identity requires a rescan even if it arrived before the observer was attached.
    pub fn wait(
        &mut self,
        cx: &WaitContext<'_, P>,
        sequence: usize,
        interests: impl IntoIterator<Item = (ObjectHandle, Events)>,
    ) -> Result<(), FdIoError> {
        self.wait_or(cx, sequence, interests, || false)
    }

    /// Like [`Self::wait`], but also ends the wait once `retry` returns true, which it checks
    /// each time the thread wakes, even for a wakeup, such as an interruption, that ends no wait.
    pub fn wait_or(
        &mut self,
        cx: &WaitContext<'_, P>,
        sequence: usize,
        interests: impl IntoIterator<Item = (ObjectHandle, Events)>,
        mut retry: impl FnMut() -> bool,
    ) -> Result<(), FdIoError> {
        if cx.deadline().is_some() && cx.remaining_timeout().is_none() {
            return Err(WaitError::TimedOut.into());
        }
        for (object, mask) in interests {
            let watch = if let Some(watch) = self.watches.get_mut(&object) {
                watch
            } else {
                self.watches
                    .try_reserve(1)
                    .map_err(|_| ErrorCode::OutOfMemory)?;
                self.watches.entry(object).or_insert_with(|| FdWatch {
                    pollable: self.registry.temporary_pollable(object),
                    mask: Events::empty(),
                    next_mask: Events::empty(),
                    changed: false,
                })
            };
            watch.next_mask |= mask | Events::ALWAYS_POLLED;
        }
        let observer = Arc::downgrade(&self.observer);
        let mut changed = false;
        self.watches.retain(|_, watch| {
            let mask = core::mem::replace(&mut watch.next_mask, Events::empty());
            if mask.is_empty() {
                watch
                    .pollable
                    .pollee()
                    .unregister_observer(observer.clone());
                return false;
            }
            watch.changed = !watch.mask.contains(mask);
            changed |= watch.changed;
            if mask != watch.mask {
                watch
                    .pollable
                    .pollee()
                    .register_observer(observer.clone(), mask);
                watch.mask = mask;
            }
            true
        });
        let missed = changed
            && self.registry.notified_since(sequence, |object| {
                self.watches.get(&object).is_some_and(|watch| watch.changed)
            });
        cx.wait_until(|| missed || self.observer.is_ready() || retry())?;
        Ok(())
    }
}

impl<P: RawSyncPrimitivesProvider + TimeProvider> Drop for FdReadinessWait<P> {
    fn drop(&mut self) {
        let observer = Arc::downgrade(&self.observer);
        for watch in self.watches.values() {
            watch
                .pollable
                .pollee()
                .unregister_observer(observer.clone());
        }
    }
}

/// Asked by epoll waits and polls about the entries whose readiness the guest decides that the
/// calling process added, such as those watching a signal mask.
pub trait GuestReadiness {
    /// Starts a scan of the entries, before which the guest state they depend on may have
    /// changed.
    fn begin_scan(&mut self) {}

    /// Returns which events an entry whose target's guest state is `state` has now, with an
    /// edge: a value that changes once the entry may be ready again, which an edge-triggered
    /// entry is reported once for.
    ///
    /// Waits and polls call this whenever they check an entry, so it must not consume the
    /// readiness.
    fn check(&mut self, state: u64) -> (Events, u64);
}

/// How many guest entries a poll lists at a time, not knowing how many there are.
const GUEST_POLL_PAGE: usize = 64;

/// Returns `entry`'s ready readiness and edge if `guest` finds it ready to report.
fn guest_ready(
    guest: &mut dyn GuestReadiness,
    entry: &GuestEntry,
) -> Option<(ReadinessFlags, u64)> {
    let (events, edge) = guest.check(entry.state);
    let readiness = events_readiness(events) & entry.interest.readiness;
    let edge_triggered = entry
        .interest
        .flags
        .contains(ReadinessQueueEntryFlags::EDGE_TRIGGERED);
    if readiness == ReadinessFlags::default()
        || (edge_triggered && entry.claimed_edge == Some(edge))
    {
        return None;
    }
    Some((readiness, edge))
}

fn events_readiness(events: Events) -> ReadinessFlags {
    let mut readiness = ReadinessFlags::default();
    for (event, flag) in [
        (Events::IN, ReadinessFlags::READ),
        (Events::OUT, ReadinessFlags::WRITE),
        (Events::RDHUP, ReadinessFlags::HANGUP),
        (Events::HUP, ReadinessFlags::CLOSED),
        (Events::ERR, ReadinessFlags::ERROR),
    ] {
        if events.contains(event) {
            readiness = readiness | flag;
        }
    }
    readiness
}

/// Lists the queue's enabled guest entries this process added, starting after the one last
/// claimed, in pages of up to `page` entries staged in `listed`, calling `visit` on each until it
/// returns false.
fn for_each_guest_entry(
    broker: &dyn BrokerControl,
    pending_child: Option<ProcessId>,
    queue: GuestFd,
    expected: Option<ObjectHandle>,
    page: usize,
    listed: &mut Vec<GuestEntry>,
    mut visit: impl FnMut(&GuestEntry) -> Result<bool, FdIoError>,
) -> Result<(), FdIoError> {
    let page = page.clamp(1, MAX_READINESS_QUEUE_EVENTS as usize);
    if listed.len() != page {
        listed.clear();
        listed
            .try_reserve_exact(page)
            .map_err(|_| ErrorCode::OutOfMemory)?;
        listed.resize(page, GuestEntry::default());
    }
    // Each page continues after the last entry listed, wrapping around, so positions relative to
    // the first entry listed rise until the listing returns to entries already visited.
    let mut first = None;
    let mut last: Option<(u64, u64)> = None;
    loop {
        let count = broker
            .fd_epoll_list_guest(
                pending_child,
                queue,
                expected,
                last.map(|(id, _)| id),
                listed,
            )
            .map_err(ErrorCode::from)?
            .min(page);
        for entry in &listed[..count] {
            let origin = *first.get_or_insert(entry.id);
            let position = entry.id.wrapping_sub(origin);
            if last.is_some_and(|(_, last)| position <= last) {
                return Ok(());
            }
            last = Some((entry.id, position));
            if !visit(entry)? {
                return Ok(());
            }
        }
        if count < page {
            return Ok(());
        }
    }
}

/// Data and installed descriptors returned by one Unix socket receive.
pub struct UnixReceived {
    pub data: Vec<u8>,
    pub length: usize,
    pub source: Option<UnixSocketName>,
    pub fds: Vec<ReceivedFd>,
    pub truncated: bool,
}

impl<P: RawSyncPrimitivesProvider + TimeProvider> LiteBox<P> {
    /// Creates a local waiter for broker fd readiness notifications.
    pub fn fd_readiness_wait(&self, cx: &WaitContext<'_, P>) -> FdReadinessWait<P> {
        FdReadinessWait {
            registry: self.broker_pollable_registry(),
            observer: Arc::new(PolleeObserver::new(cx.waker().clone())),
            watches: HashMap::new(),
        }
    }

    /// Performs one poll/select scan, including the soft open-file limit check.
    pub fn poll_fds(
        &self,
        pending_child: Option<ProcessId>,
        nfds: u32,
        bitmap: &[u8],
        distinct: usize,
        events: &mut Vec<FdPollEvent>,
    ) -> Result<(), ErrorCode> {
        Ok(self.broker_control().ok_or(ErrorCode::Internal)?.poll_fds(
            pending_child,
            nfds,
            bitmap,
            distinct,
            events,
        )?)
    }

    /// Takes ready epoll events, waiting locally between attempts on the original identity,
    /// including the entries whose readiness the guest decides that `guest` finds ready.
    ///
    /// Since nothing publishes guest entries' readiness, the wait lists and checks them again
    /// each time the thread wakes, such as when a signal interrupts it, so the caller must wake
    /// it when their readiness may have changed. Each reported entry is claimed from the broker
    /// first, so concurrent waits report a one-shot entry, or an edge-triggered entry's edge,
    /// only once.
    pub fn fd_epoll_wait(
        &self,
        pending_child: Option<ProcessId>,
        queue: GuestFd,
        cx: &WaitContext<'_, P>,
        max_events: usize,
        guest: &mut dyn GuestReadiness,
    ) -> Result<Vec<ReadyEvent>, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let broker = &*broker;
        let capacity = max_events.min(MAX_READINESS_QUEUE_EVENTS as usize);
        let mut events = Vec::new();
        events
            .try_reserve_exact(capacity)
            .map_err(|_| ErrorCode::OutOfMemory)?;
        events.resize(capacity, ReadyEvent::default());
        let mut listed = Vec::new();
        let mut wait = self.fd_readiness_wait(cx);
        let mut expected = None;
        loop {
            let sequence = wait.begin_scan();
            let taken = broker
                .fd_epoll_take(pending_child, queue, expected, &mut events)
                .map_err(ErrorCode::from)?;
            // XXX: Linux pins the epoll file across close/dup2 during a wait; we instead fail
            // the retry if the fd now names a different queue.
            expected = Some(taken.object);
            let mut count = taken.count;
            // How many enabled guest entries the queue had at the last take; the broker wakes
            // waiters when it gains or modifies one.
            let mut guest_entries = taken.guest_entries;
            // Whether the last take left the broker's ready entries for the guest's turn, which
            // no wakeup would report.
            let mut deferred = taken.guest_turn;
            if guest_entries > 0 && count < capacity {
                guest.begin_scan();
                let reported = for_each_guest_entry(
                    broker,
                    pending_child,
                    queue,
                    expected,
                    guest_entries,
                    &mut listed,
                    |entry| {
                        if let Some((ready, edge)) = guest_ready(guest, entry) {
                            let claimed = broker
                                .fd_epoll_claim_guest(
                                    pending_child,
                                    queue,
                                    expected,
                                    entry.id,
                                    entry.revision,
                                    edge,
                                )
                                .map_err(ErrorCode::from)?;
                            if claimed {
                                events[count] = ReadyEvent {
                                    token: entry.interest.token,
                                    readiness: ready,
                                };
                                count += 1;
                            }
                        }
                        Ok(count < capacity)
                    },
                );
                // Like taken events, report claimed entries despite a failure.
                if let Err(error) = reported {
                    if count == 0 {
                        return Err(error);
                    }
                    events.truncate(count);
                    return Ok(events);
                }
            }
            // The broker's ready entries waited for the guest's turn, even if the guest's
            // entries were removed meanwhile.
            if deferred && count < capacity {
                match broker.fd_epoll_take(pending_child, queue, expected, &mut events[count..]) {
                    Ok(more) => {
                        count += more.count;
                        guest_entries = more.guest_entries;
                        deferred = more.guest_turn;
                    }
                    Err(error) if count == 0 => return Err(ErrorCode::from(error).into()),
                    Err(_) => {}
                }
            }
            if count != 0 {
                events.truncate(count);
                return Ok(events);
            }
            // Each check lists the guest entries again rather than reusing those the take
            // listed, whose states, such as a signal mask, may have changed before the wait
            // began, while a wakeup could not end it.
            let retry = || {
                // A concurrent take may have given the guest another turn.
                if deferred {
                    return true;
                }
                if guest_entries == 0 {
                    return false;
                }
                guest.begin_scan();
                let mut found = false;
                // A failure takes again, which reports it.
                let result = for_each_guest_entry(
                    broker,
                    pending_child,
                    queue,
                    expected,
                    guest_entries,
                    &mut listed,
                    |entry| {
                        found = guest_ready(guest, entry).is_some();
                        Ok(!found)
                    },
                );
                found || result.is_err()
            };
            match wait.wait_or(cx, sequence, [(taken.object, Events::IN)], retry) {
                Ok(()) => {}
                Err(FdIoError::Wait(WaitError::TimedOut)) => return Ok(Vec::new()),
                Err(error) => return Err(error),
            }
        }
    }

    /// Returns whether `guest` finds any of the epoll queue's entries whose readiness the guest
    /// decides ready to report, without claiming any.
    pub fn fd_epoll_guest_ready(
        &self,
        pending_child: Option<ProcessId>,
        queue: GuestFd,
        expected: Option<ObjectHandle>,
        guest: &mut dyn GuestReadiness,
    ) -> Result<bool, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        guest.begin_scan();
        let mut found = false;
        let mut listed = Vec::new();
        for_each_guest_entry(
            &*broker,
            pending_child,
            queue,
            expected,
            GUEST_POLL_PAGE,
            &mut listed,
            |entry| {
                found = guest_ready(guest, entry).is_some();
                Ok(!found)
            },
        )?;
        Ok(found)
    }

    fn observe_fd(&self, object: ObjectHandle) -> FdPollable<P> {
        self.broker_pollable_registry().temporary_pollable(object)
    }

    /// Reads from `fd`, waiting on the same open file even if the fd number is closed.
    pub fn fd_read(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        mut buffer: impl ReadBuffer,
        offset: Option<usize>,
    ) -> Result<usize, FdIoError> {
        let limit = match fd.kind {
            FdKind::File => MAX_FILE_TRANSFER_SIZE as usize,
            FdKind::Event | FdKind::Timer => size_of::<u64>(),
            _ => MAX_FD_IO_SIZE as usize,
        };
        with_staging(buffer.len().min(limit), |staging| {
            let mut copied = 0;
            loop {
                let len = (buffer.len() - copied).min(staging.len());
                let offset = offset.map(|offset| (offset as u64).saturating_add(copied as u64));
                let result = self.fd_io(
                    pending_child,
                    fd,
                    cx,
                    &mut staging[..len],
                    offset,
                    false,
                    None,
                    copied == 0,
                    None,
                );
                let count = match result {
                    Ok(count) => count,
                    Err(_) if copied != 0 => return Ok(copied),
                    Err(error) => return Err(error),
                };
                // XXX: A guest copy fault loses the data the broker already consumed.
                if buffer
                    .copy_from_slice_at(copied, &staging[..count])
                    .is_err()
                {
                    return if copied == 0 {
                        Err(FdIoError::Fault)
                    } else {
                        Ok(copied)
                    };
                }
                copied += count;
                if fd.kind != FdKind::File || count < len || copied == buffer.len() {
                    return Ok(copied);
                }
            }
        })
    }

    /// Writes one staged window at a time, retaining the open file even if the fd is closed.
    pub fn fd_write(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        buffer: impl WriteBuffer,
        offset: Option<usize>,
    ) -> Result<usize, FdIoError> {
        let limit = if fd.kind == FdKind::File {
            MAX_FILE_TRANSFER_SIZE
        } else {
            MAX_FD_IO_SIZE
        };
        with_staging(buffer.len().min(limit as usize), |staging| {
            self.fd_io(
                pending_child,
                fd,
                cx,
                staging,
                offset.map(|offset| offset as u64),
                true,
                Some(&buffer),
                true,
                None,
            )
        })
    }

    /// Writes a caller-staged buffer of at most one slot, keeping its bytes across retries.
    pub fn fd_write_staged(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        bytes: &mut [u8],
    ) -> Result<usize, FdIoError> {
        if bytes.len() > MAX_FD_IO_SIZE as usize {
            return Err(ErrorCode::InvalidArgument.into());
        }
        self.fd_io(pending_child, fd, cx, bytes, None, true, None, true, None)
    }

    /// Receives one window from a vsock stream.
    pub fn fd_vsock_receive(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        mut buffer: impl ReadBuffer,
        nonblocking: bool,
    ) -> Result<usize, FdIoError> {
        with_staging(
            buffer.len().min(MAX_SOCKET_TRANSFER_SIZE as usize),
            |staging| {
                let count = self.fd_io(
                    pending_child,
                    fd,
                    cx,
                    staging,
                    None,
                    false,
                    None,
                    true,
                    Some(nonblocking),
                )?;
                if count != 0 {
                    buffer
                        .copy_from_slice_at(0, &staging[..count])
                        .map_err(|_| FdIoError::Fault)?;
                }
                Ok(count)
            },
        )
    }

    /// Sends stream windows on the same open socket, returning any progress before an error.
    pub fn fd_vsock_send(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        buffer: impl WriteBuffer,
        nonblocking: bool,
    ) -> Result<usize, FdIoError> {
        with_staging(
            buffer.len().min(MAX_SOCKET_TRANSFER_SIZE as usize),
            |staging| {
                self.fd_io(
                    pending_child,
                    fd,
                    cx,
                    staging,
                    None,
                    true,
                    Some(&buffer),
                    true,
                    Some(nonblocking),
                )
            },
        )
    }

    /// Sends a Unix message. Streams may continue across windows; only the first
    /// successful window carries descriptors.
    #[expect(clippy::too_many_arguments, reason = "Unix send request fields")]
    pub fn fd_unix_send(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        data: impl WriteBuffer,
        address: Option<UnixSocketName>,
        fds: &[GuestFd],
        user: FileUser,
        nonblocking: bool,
    ) -> Result<usize, FdIoError> {
        let stream = fd.kind == FdKind::Unix(SocketType::Stream);
        let count = u8::try_from(fds.len()).map_err(|_| ErrorCode::InvalidArgument)?;
        if u32::from(count) > MAX_UNIX_SOCKET_OBJECTS {
            return Err(ErrorCode::InvalidArgument.into());
        }
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let mut address_bytes = [0; UNIX_SOCKET_NAME_SLOT];
        let address_length = match address {
            Some(address) => address
                .encode(&mut address_bytes)
                .ok_or(UnixSocketError::InvalidArgument)?,
            None => 0,
        };
        let address_bytes = &address_bytes[..usize::from(address_length)];
        let overhead = address_bytes.len() + core::mem::size_of_val(fds);
        let limit = if stream {
            UNIX_SOCKET_BUFFER_SIZE as usize
        } else {
            if data.len() > MAX_UNIX_SOCKET_TRANSFER_SIZE as usize - overhead {
                return Err(UnixSocketError::MessageTooLarge.into());
            }
            data.len()
        };
        let mut sent = 0;
        let mut target = fd.into();
        with_staging(data.len().min(limit) + overhead, |staging| {
            loop {
                let length = (data.len() - sent).min(limit);
                let fds = if sent == 0 { fds } else { &[] };
                let prefix = address_bytes.len() + core::mem::size_of_val(fds);
                let bytes = &mut staging[..prefix + length];
                bytes[..address_bytes.len()].copy_from_slice(address_bytes);
                let (numbers, _) =
                    bytes[address_bytes.len()..prefix].as_chunks_mut::<{ size_of::<u32>() }>();
                for (number, encoded) in fds.iter().zip(numbers) {
                    *encoded = number.0.to_le_bytes();
                }
                if data.copy_to_slice_at(sent, &mut bytes[prefix..]).is_err() {
                    if let FdIoTarget::Retry(retry) = target {
                        let _ = broker.fd_request(FdRequest {
                            pending_child,
                            operation: FdOperation::CancelIo(retry),
                        });
                    }
                    return if sent == 0 {
                        Err(FdIoError::Fault)
                    } else {
                        Ok(sent)
                    };
                }
                let result = self.wait_fd_attempt(
                    pending_child,
                    fd,
                    target,
                    cx,
                    Events::IN | Events::OUT,
                    |socket| {
                        let socket =
                            UnixIoTarget::try_from(socket).map_err(BrokerControlError::Broker)?;
                        broker.fd_unix_io(
                            pending_child,
                            &|buffer| FdOperation::Unix {
                                socket,
                                operation: UnixOperation::Send {
                                    buffer,
                                    fds: if sent == 0 { count } else { 0 },
                                    address_length,
                                    user,
                                    nonblocking,
                                    more: sent + length < data.len(),
                                },
                            },
                            bytes,
                        )
                    },
                    None,
                );
                match result {
                    Ok(FdResponse::Io(count)) => return Ok(sent + count as usize),
                    Ok(FdResponse::Continue { retry, transferred }) => {
                        target = FdIoTarget::Retry(retry);
                        sent += transferred as usize;
                    }
                    _ if sent != 0 => return Ok(sent),
                    Ok(FdResponse::UnixFailed(error)) => return Err(error.into()),
                    Ok(_) => return Err(ErrorCode::Internal.into()),
                    Err(error) => return Err(error),
                }
            }
        })
    }

    /// Receives a Unix message and its already-installed descriptors in one operation.
    pub fn fd_unix_receive(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        capacity: usize,
        options: ReceiveOptions,
    ) -> Result<UnixReceived, FdIoError> {
        let capacity = capacity.min(UNIX_SOCKET_BUFFER_SIZE as usize);
        if options.max_fds > MAX_UNIX_SOCKET_OBJECTS {
            return Err(ErrorCode::InvalidArgument.into());
        }
        let mut data = Vec::new();
        let mut fds = Vec::new();
        let fd_offset = capacity + usize::from(options.source) * UNIX_SOCKET_NAME_SLOT;
        let staged_len = fd_offset + options.max_fds as usize * ReceivedFd::STRIDE;
        data.try_reserve_exact(staged_len)
            .map_err(|_| ErrorCode::OutOfMemory)?;
        fds.try_reserve_exact(options.max_fds as usize)
            .map_err(|_| ErrorCode::OutOfMemory)?;
        data.resize(staged_len, 0);
        let capacity_field = u32::try_from(capacity).map_err(|_| ErrorCode::Internal)?;
        let response =
            self.fd_unix_buffered(pending_child, fd, cx, &mut data, |socket, buffer| {
                FdOperation::Unix {
                    socket,
                    operation: UnixOperation::Receive {
                        buffer,
                        capacity: capacity_field,
                        options,
                    },
                }
            })?;
        match response {
            FdResponse::UnixReceived {
                received,
                length,
                source_length,
                fds: count,
                truncated,
            } => {
                let end = fd_offset + count as usize * ReceivedFd::STRIDE;
                for record in data[fd_offset..end].as_chunks::<{ ReceivedFd::STRIDE }>().0 {
                    fds.push(ReceivedFd::decode(record).map_err(|_| ErrorCode::Internal)?);
                }
                let source = if source_length == 0 {
                    None
                } else {
                    Some(
                        UnixSocketName::decode(
                            &data[capacity..capacity + usize::from(source_length)],
                        )
                        .ok_or(ErrorCode::Internal)?,
                    )
                };
                data.truncate(received as usize);
                Ok(UnixReceived {
                    data,
                    length: length as usize,
                    source,
                    fds,
                    truncated,
                })
            }
            FdResponse::UnixFailed(error) => Err(error.into()),
            _ => Err(ErrorCode::Internal.into()),
        }
    }

    /// Submits a Unix fd operation with staged data, preserving the target across waits.
    pub fn fd_unix_buffered(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        bytes: &mut [u8],
        operation: impl Fn(UnixIoTarget, SharedBufferSequence) -> FdOperation,
    ) -> Result<FdResponse, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        self.wait_fd_attempt(
            pending_child,
            fd,
            fd.into(),
            cx,
            Events::IN | Events::OUT,
            |socket| {
                let socket = UnixIoTarget::try_from(socket).map_err(BrokerControlError::Broker)?;
                broker.fd_unix_io(pending_child, &|buffer| operation(socket, buffer), bytes)
            },
            None,
        )
    }

    /// Controls a terminal, retaining its open file while waiting for it to drain.
    pub fn fd_terminal(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        operation: TerminalOperation,
    ) -> Result<TerminalResponse, FdIoError> {
        match self.wait_fd(
            pending_child,
            fd,
            cx,
            Events::OUT,
            |file| FdOperation::Terminal { file, operation },
            None,
        )? {
            FdResponse::Terminal(response) => Ok(response),
            FdResponse::FileFailed(error) => Err(error.into()),
            _ => Err(ErrorCode::Internal.into()),
        }
    }

    /// Retries a descriptor operation after readiness notifications for its open file.
    /// An optional cancellation operation can report how the interrupted operation ended.
    pub fn wait_fd(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        events: Events,
        mut operation: impl FnMut(FdIoTarget) -> FdOperation,
        cancel: Option<fn(FdIoTarget) -> FdOperation>,
    ) -> Result<FdResponse, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        self.wait_fd_attempt(
            pending_child,
            fd,
            fd.into(),
            cx,
            events,
            |file| {
                broker.fd_request(FdRequest {
                    pending_child,
                    operation: operation(file),
                })
            },
            cancel,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "shared wait for buffered and unbuffered fd operations"
    )]
    fn wait_fd_attempt(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        mut file: FdIoTarget,
        cx: &WaitContext<'_, P>,
        events: Events,
        mut attempt: impl FnMut(FdIoTarget) -> Result<FdResponse, BrokerControlError>,
        cancel: Option<fn(FdIoTarget) -> FdOperation>,
    ) -> Result<FdResponse, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let pollable = self.observe_fd(fd.handle);
        let observer = Arc::new(PolleeObserver::new(cx.waker().clone()));
        pollable
            .pollee()
            .register_observer(Arc::downgrade(&observer) as _, events);
        let request = |operation| {
            broker.fd_request(FdRequest {
                pending_child,
                operation,
            })
        };
        let broker_error = |error| match error {
            BrokerControlError::Broker(error) => FdIoError::Broker(error),
            _ => ErrorCode::Internal.into(),
        };
        let mut timeout = None;
        let mut bounded_cx = None;
        loop {
            observer.reset();
            let (object, retry) = match attempt(file) {
                Ok(FdResponse::WouldBlock { object, retry, .. }) => (object, retry),
                Ok(FdResponse::UnixWouldBlock {
                    object,
                    retry,
                    timeout: socket_timeout,
                }) => {
                    if bounded_cx.is_none() {
                        timeout = socket_timeout;
                        bounded_cx = Some(cx.with_timeout(timeout));
                    }
                    (object, retry)
                }
                Ok(response) => return Ok(response),
                Err(BrokerControlError::Broker(error)) => return Err(error.into()),
                Err(error) => {
                    if let FdIoTarget::Retry(retry) = file {
                        let _ = request(FdOperation::CancelIo(retry));
                    }
                    return Err(broker_error(error));
                }
            };
            debug_assert_eq!(object, fd.handle);
            file = FdIoTarget::Retry(retry);
            if let Err(error) = bounded_cx
                .as_ref()
                .unwrap_or(cx)
                .wait_until(|| observer.is_ready())
            {
                if let Some(cancel) = cancel {
                    return request(cancel(file)).map_err(broker_error);
                }
                let _ = request(FdOperation::CancelIo(retry));
                return Err(
                    if matches!(error, WaitError::Interrupted) && timeout.is_some() {
                        FdIoError::TimedSocketInterrupted
                    } else {
                        error.into()
                    },
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fd_io(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        staging: &mut [u8],
        offset: Option<u64>,
        write: bool,
        source: Option<&dyn WriteBuffer>,
        wait: bool,
        vsock_nonblocking: Option<bool>,
    ) -> Result<usize, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let mut file = match offset {
            None => FdIoTarget::Number {
                fd: fd.number,
                handle: fd.handle,
            },
            Some(offset) => FdIoTarget::Positioned {
                fd: fd.number,
                handle: fd.handle,
                offset,
            },
        };
        let pollable = self.observe_fd(fd.handle);
        let observer = Arc::new(PolleeObserver::new(cx.waker().clone()));
        let events = if vsock_nonblocking.is_some() {
            Events::IN | Events::OUT
        } else if write {
            Events::OUT
        } else {
            Events::IN
        };
        pollable
            .pollee()
            .register_observer(Arc::downgrade(&observer) as _, events);
        let total = source.map_or(staging.len(), Buffer::len);
        let mut remaining = 0..if source.is_some() { 0 } else { staging.len() };
        let mut transferred = 0;
        let cancel = |file| {
            if let FdIoTarget::Retry(retry) = file {
                let _ = broker.fd_request(FdRequest {
                    pending_child,
                    operation: FdOperation::CancelIo(retry),
                });
            }
        };
        let error = loop {
            if let Some(source) = source
                && remaining.is_empty()
            {
                let len = (total - transferred).min(staging.len());
                // XXX: Preserve a valid prefix on a guest copy fault where PIPE_BUF atomicity allows it.
                if len != 0
                    && source
                        .copy_to_slice_at(transferred, &mut staging[..len])
                        .is_err()
                {
                    cancel(file);
                    break FdIoError::Fault;
                }
                remaining = 0..len;
            }
            let more = !wait || total - transferred > remaining.len();
            observer.reset();
            let window = &mut staging[remaining.clone()];
            let result = if let Some(nonblocking) = vsock_nonblocking {
                broker.fd_vsock_io(pending_child, file, write, more, nonblocking, window)
            } else {
                broker.fd_io(pending_child, file, write, more, window)
            };
            match result {
                Ok(FdResponse::Io(count)) => return Ok(transferred + count as usize),
                Ok(FdResponse::Continue {
                    retry,
                    transferred: count,
                }) => {
                    file = FdIoTarget::Retry(retry);
                    transferred += count as usize;
                    if vsock_nonblocking.is_some() {
                        // The next stream attempt can send a full window again after a short write.
                        remaining = 0..0;
                    } else {
                        remaining.start += count as usize;
                    }
                    continue;
                }
                Ok(FdResponse::WouldBlock {
                    object,
                    retry,
                    transferred: count,
                }) => {
                    debug_assert_eq!(object, fd.handle);
                    file = FdIoTarget::Retry(retry);
                    transferred += count as usize;
                    remaining.start += count as usize;
                }
                Ok(FdResponse::FileFailed(error)) => break error.into(),
                Ok(FdResponse::SocketFailed(error)) => break FdIoError::Socket(error),
                // Broker operation errors consume the retry. Only a local failure can leave it pending.
                Err(BrokerControlError::Broker(error)) => break FdIoError::from(error),
                _ => {
                    cancel(file);
                    break FdIoError::from(ErrorCode::Internal);
                }
            }
            if let Err(error) = cx.wait_until(|| observer.is_ready()) {
                cancel(file);
                break FdIoError::from(error);
            }
        };
        if transferred == 0 {
            Err(error)
        } else {
            Ok(transferred)
        }
    }
}

fn with_staging<T>(
    len: usize,
    f: impl FnOnce(&mut [u8]) -> Result<T, FdIoError>,
) -> Result<T, FdIoError> {
    let mut small = [0; size_of::<u64>()];
    if len <= small.len() {
        return f(&mut small[..len]);
    }
    let mut staging = Vec::new();
    staging
        .try_reserve_exact(len)
        .map_err(|_| ErrorCode::OutOfMemory)?;
    staging.resize(len, 0);
    f(&mut staging)
}
