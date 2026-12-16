// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! I/O on descriptors without a typed shim view.

use alloc::{sync::Arc, vec::Vec};
use core::net::SocketAddrV4;
use hashbrown::HashMap;
use litebox_broker_protocol::{
    ObjectHandle, ProcessId,
    error::ErrorCode,
    fd::{
        FdIoMode, FdIoTarget, FdOperation, FdPollEvent, FdRequest, FdResponse, FdSocketOperation,
        GuestFd, ReceivedFd, SignalMaskOperation, SocketBuffer, SocketDestination, SocketReceive,
        SocketSend, SocketTarget,
    },
    fs::{FileError, MAX_FILE_TRANSFER_SIZE},
    readiness::ReadinessFlags,
    readiness_queue::{
        GuestEntry, MAX_READINESS_QUEUE_EVENTS, ReadinessQueueEntryFlags, ReadyEvent,
    },
    shared_buffer::SharedBufferSequence,
    socket::{MAX_SOCKET_PEEK_SIZE, SocketError},
    terminal::{TerminalOperation, TerminalResponse},
    unix_socket::{
        MAX_UNIX_SOCKET_OBJECTS, MAX_UNIX_SOCKET_TRANSFER_SIZE, ReceiveOptions,
        UNIX_SOCKET_BUFFER_SIZE, UNIX_SOCKET_NAME_SLOT, UnixSocketError, UnixSocketName,
    },
};
use litebox_platform::{
    buffer::{ReadBuffer, WriteBuffer},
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

/// A completed byte transfer or a signal read for the caller to finish.
pub enum FdReadResult {
    Bytes(usize),
    SignalMask(SignalMaskReader),
}

/// A signal mask sampled at the start of a read. Blocking reads retain the original
/// open file across descriptor replacement until the reader is dropped.
pub struct SignalMaskReader {
    broker: Arc<dyn BrokerControl>,
    pending_child: Option<ProcessId>,
    retry: Option<u64>,
    pub initial_mask: u64,
}

impl SignalMaskReader {
    /// Whether this read can wait for matching signals.
    pub fn is_blocking(&self) -> bool {
        self.retry.is_some()
    }

    /// Samples the retained file's current mask, or returns the initial nonblocking snapshot.
    pub fn refresh(&self) -> Result<u64, ErrorCode> {
        let Some(retry) = self.retry else {
            return Ok(self.initial_mask);
        };
        match self.broker.fd_request(FdRequest {
            pending_child: self.pending_child,
            operation: FdOperation::SignalMask {
                file: FdIoTarget::Retry(retry),
                operation: SignalMaskOperation::Query,
            },
        })? {
            FdResponse::SignalMask { mask, retry: None } => Ok(mask),
            _ => Err(ErrorCode::Internal),
        }
    }
}

impl Drop for SignalMaskReader {
    fn drop(&mut self) {
        if let Some(retry) = self.retry {
            let _ = self.broker.fd_request(FdRequest {
                pending_child: self.pending_child,
                operation: FdOperation::CancelIo(retry),
            });
        }
    }
}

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
    #[error("peer closed the write direction")]
    WriteClosed,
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
        let missed = self.arm(sequence, interests)?;
        cx.wait_until(|| missed || self.is_notified())?;
        Ok(())
    }

    /// Whether a watched descriptor has notified this waiter since `begin_scan`.
    pub fn is_notified(&self) -> bool {
        self.observer.is_ready()
    }

    /// Updates watches after a scan. Returns true if a notification may have been
    /// missed before a watch was armed and the caller must rescan before sleeping.
    pub fn arm(
        &mut self,
        sequence: usize,
        interests: impl IntoIterator<Item = (ObjectHandle, Events)>,
    ) -> Result<bool, ErrorCode> {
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
        Ok(changed
            && self.registry.notified_since(sequence, |object| {
                self.watches.get(&object).is_some_and(|watch| watch.changed)
            }))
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
/// claimed, stopping at the take's snapshot count if known or when `visit` returns false.
fn for_each_guest_entry(
    broker: &dyn BrokerControl,
    pending_child: Option<ProcessId>,
    queue: GuestFd,
    expected: Option<ObjectHandle>,
    snapshot_count: Option<usize>,
    listed: &mut Vec<GuestEntry>,
    mut visit: impl FnMut(&GuestEntry) -> Result<bool, ErrorCode>,
) -> Result<(), ErrorCode> {
    let page = snapshot_count
        .unwrap_or(GUEST_POLL_PAGE)
        .clamp(1, MAX_READINESS_QUEUE_EVENTS as usize);
    let mut remaining = snapshot_count.unwrap_or(usize::MAX);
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
        if count < page || count >= remaining {
            return Ok(());
        }
        remaining -= count;
    }
}

fn guest_entries_ready(
    broker: &dyn BrokerControl,
    pending_child: Option<ProcessId>,
    queue: GuestFd,
    expected: Option<ObjectHandle>,
    snapshot_count: Option<usize>,
    listed: &mut Vec<GuestEntry>,
    guest: &mut dyn GuestReadiness,
) -> Result<bool, ErrorCode> {
    loop {
        guest.begin_scan();
        let mut found = false;
        let mut stale = false;
        for_each_guest_entry(
            broker,
            pending_child,
            queue,
            expected,
            snapshot_count,
            listed,
            |entry| {
                if guest_ready(guest, entry).is_some() {
                    // A wait revalidates when claiming. A poll reports directly.
                    found = snapshot_count.is_some()
                        || broker.fd_epoll_claim_guest(
                            pending_child,
                            queue,
                            expected,
                            entry.id,
                            entry.revision,
                            None,
                        )?;
                    stale |= !found;
                }
                Ok(!found)
            },
        )?;
        if found || !stale {
            return Ok(found);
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

/// Data or a Unix message returned by a socket receive.
pub enum SocketReceived {
    Bytes {
        copied: usize,
        length: usize,
        source: Option<SocketAddrV4>,
    },
    Unix(UnixReceived),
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
                let mut stale = false;
                let reported = for_each_guest_entry(
                    broker,
                    pending_child,
                    queue,
                    expected,
                    Some(guest_entries),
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
                                    Some(edge),
                                )
                                .map_err(ErrorCode::from)?;
                            if claimed {
                                events[count] = ReadyEvent {
                                    token: entry.interest.token,
                                    readiness: ready,
                                };
                                count += 1;
                            } else {
                                stale = true;
                            }
                        }
                        Ok(count < capacity)
                    },
                );
                // Like taken events, report claimed entries despite a failure.
                if let Err(error) = reported {
                    if count == 0 {
                        return Err(error.into());
                    }
                    events.truncate(count);
                    return Ok(events);
                }
                if stale && count == 0 {
                    continue;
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
            let mut check = Ok(false);
            let missed = wait.arm(sequence, [(taken.object, Events::IN)])?;
            let waited = cx.wait_until(|| {
                if missed || wait.is_notified() || deferred {
                    return true;
                }
                if guest_entries == 0 {
                    return false;
                }
                check = guest_entries_ready(
                    broker,
                    pending_child,
                    queue,
                    expected,
                    Some(guest_entries),
                    &mut listed,
                    guest,
                );
                !matches!(check, Ok(false))
            });
            check?;
            match waited {
                Ok(()) => {}
                Err(WaitError::TimedOut) => return Ok(Vec::new()),
                Err(error) => return Err(error.into()),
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
    ) -> Result<bool, ErrorCode> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        guest_entries_ready(
            &*broker,
            pending_child,
            queue,
            expected,
            None,
            &mut Vec::new(),
            guest,
        )
    }

    /// Reads from `fd`, waiting on the same open file even if the fd number is closed.
    #[expect(
        clippy::too_many_arguments,
        reason = "private file mappings verify the identity returned with their data"
    )]
    pub fn fd_read(
        &self,
        pending_child: Option<ProcessId>,
        fd: GuestFd,
        cx: &WaitContext<'_, P>,
        mut buffer: impl ReadBuffer,
        offset: Option<usize>,
        mode: FdIoMode,
        mapping_key: Option<ObjectHandle>,
    ) -> Result<FdReadResult, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let mut mode = mode;
        with_staging(
            buffer.len().min(MAX_FILE_TRANSFER_SIZE as usize),
            |staging| {
                let mut copied = 0;
                loop {
                    let left = buffer.len() - copied;
                    let len = left.min(staging.len());
                    let target = FdIoTarget::Number {
                        fd,
                        offset: offset.map(|offset| (offset as u64).saturating_add(copied as u64)),
                    };
                    let response = self.wait_fd_attempt(
                        pending_child,
                        target,
                        cx,
                        Events::IN,
                        |file, _| {
                            broker.fd_io(pending_child, file, mode, left > len, &mut staging[..len])
                        },
                        None,
                    );
                    let response = match response {
                        Ok(FdResponse::SignalMask { mask, retry }) => {
                            return Ok(FdReadResult::SignalMask(SignalMaskReader {
                                broker,
                                pending_child,
                                retry,
                                initial_mask: mask,
                            }));
                        }
                        Ok(FdResponse::FileRead {
                            count,
                            object,
                            more,
                        }) => {
                            if mapping_key.is_none_or(|key| key == object) {
                                Ok((count as usize, more.then_some(object)))
                            } else {
                                Err(ErrorCode::UnknownObject.into())
                            }
                        }
                        Ok(response) => io_response(response).map(|(count, _)| (count, None)),
                        Err(error) => Err(error),
                    };
                    let (count, next) = match response {
                        Ok(result) => result,
                        Err(_) if copied != 0 => return Ok(FdReadResult::Bytes(copied)),
                        Err(error) => return Err(error),
                    };
                    // XXX: A guest copy fault loses the data the broker already consumed.
                    if count != 0
                        && buffer
                            .copy_from_slice_at(copied, &staging[..count])
                            .is_err()
                    {
                        return if copied == 0 {
                            Err(FdIoError::Fault)
                        } else {
                            Ok(FdReadResult::Bytes(copied))
                        };
                    }
                    copied += count;
                    let Some(object) = next else {
                        return Ok(FdReadResult::Bytes(copied));
                    };
                    mode = FdIoMode::ReadNext {
                        object,
                        mapping: mapping_key.is_some(),
                    };
                }
            },
        )
    }

    /// Writes staged windows, retaining the open file across blocking attempts or windows.
    /// A vector write supplies an eventfd staging callback, used only after the broker pins an eventfd.
    ///
    /// # Panics
    /// Panics if the staging limit does not fit in the protocol's `u32` transfer size.
    pub fn fd_write(
        &self,
        pending_child: Option<ProcessId>,
        fd: GuestFd,
        cx: &WaitContext<'_, P>,
        buffer: impl WriteBuffer,
        offset: Option<usize>,
        event_words: Option<&dyn Fn() -> Result<Vec<u8>, FdIoError>>,
    ) -> Result<usize, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let mut target = FdIoTarget::Number {
            fd,
            offset: offset.map(|offset| offset as u64),
        };
        let mut wait = self.fd_readiness_wait(cx);
        let cancel = |target| {
            if let FdIoTarget::Retry(retry) = target {
                let _ = broker.fd_request(FdRequest {
                    pending_child,
                    operation: FdOperation::CancelIo(retry),
                });
            }
        };
        let mut done = 0;
        let mut timeout = None;
        let mut words = None;
        let mut event_fault = false;
        let mut staged = 0..0;
        let mut valid = 0;
        let mut refill = true;
        with_staging(
            buffer.len().min(MAX_FILE_TRANSFER_SIZE as usize),
            |staging| {
                let result = loop {
                    let (window, transfer, more) = if let Some(words) = words.as_mut() {
                        let words: &mut Vec<u8> = words;
                        (
                            &mut words[done..],
                            FdIoMode::EventWords { fault: event_fault },
                            false,
                        )
                    } else {
                        if refill || staged.is_empty() {
                            let len = (buffer.len() - done).min(staging.len());
                            (staged, valid) = stage_write_window(
                                &buffer,
                                done,
                                staging,
                                0,
                                len,
                                staged.start..valid.max(staged.start),
                            );
                            refill = false;
                        }
                        let valid = u32::try_from(valid.saturating_sub(staged.start))
                            .expect("bounded staging buffer");
                        let transfer = if event_words.is_some() {
                            FdIoMode::WriteVector { valid }
                        } else {
                            FdIoMode::Write { valid }
                        };
                        let more = buffer.len() - done > staged.len();
                        (&mut staging[staged.clone()], transfer, more)
                    };
                    let sequence = wait.begin_scan();
                    let (object, wait_timeout, events) =
                        match broker.fd_io(pending_child, target, transfer, more, window) {
                            Ok(FdResponse::EventWords(retry)) if done == 0 && words.is_none() => {
                                target = FdIoTarget::Retry(retry);
                                let Some(stage_words) = event_words else {
                                    cancel(target);
                                    break Err(ErrorCode::Internal.into());
                                };
                                match stage_words() {
                                    Ok(encoded) => words = Some(encoded),
                                    Err(FdIoError::Fault) => {
                                        words = Some(Vec::new());
                                        event_fault = true;
                                    }
                                    Err(error) => {
                                        cancel(target);
                                        break Err(error);
                                    }
                                }
                                continue;
                            }
                            Ok(FdResponse::Continue { retry, transferred }) => {
                                target = FdIoTarget::Retry(retry);
                                done += transferred as usize;
                                staged.start += transferred as usize;
                                refill = true;
                                continue;
                            }
                            Ok(FdResponse::WriteRemainder { retry, transferred }) => {
                                target = FdIoTarget::Retry(retry);
                                done += transferred as usize;
                                staged.start += transferred as usize;
                                continue;
                            }
                            Ok(FdResponse::WouldBlock {
                                object,
                                retry,
                                transferred,
                            }) => {
                                target = FdIoTarget::Retry(retry);
                                done += transferred as usize;
                                staged.start += transferred as usize;
                                (object, None, Events::OUT)
                            }
                            Ok(FdResponse::InetWouldBlock {
                                object,
                                retry,
                                timeout,
                                ..
                            }) => {
                                target = FdIoTarget::Retry(retry);
                                (object, timeout, Events::OUT)
                            }
                            Ok(FdResponse::SocketWouldBlock {
                                object,
                                retry,
                                timeout,
                                interest,
                            }) => {
                                target = FdIoTarget::Retry(retry);
                                (object, timeout, readiness_events(interest))
                            }
                            Ok(response) => {
                                break io_response(response).map(|(count, _)| done + count);
                            }
                            Err(BrokerControlError::Broker(error)) => break Err(error.into()),
                            Err(_) => {
                                cancel(target);
                                break Err(ErrorCode::Internal.into());
                            }
                        };
                    let (bounded, timed) = timeout.get_or_insert_with(|| {
                        (cx.with_timeout(wait_timeout), wait_timeout.is_some())
                    });
                    if let Err(error) = wait.wait(bounded, sequence, [(object, events)]) {
                        cancel(target);
                        break Err(
                            if *timed && matches!(error, FdIoError::Wait(WaitError::Interrupted)) {
                                FdIoError::TimedSocketInterrupted
                            } else {
                                error
                            },
                        );
                    }
                };
                result.or_else(|error| if done != 0 { Ok(done) } else { Err(error) })
            },
        )
    }

    /// Controls a terminal, retaining its open file while waiting for it to drain.
    pub fn fd_terminal(
        &self,
        pending_child: Option<ProcessId>,
        fd: GuestFd,
        cx: &WaitContext<'_, P>,
        operation: TerminalOperation,
    ) -> Result<TerminalResponse, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        match self.wait_fd_attempt(
            pending_child,
            FdIoTarget::Number { fd, offset: None },
            cx,
            Events::OUT,
            |file, _| {
                broker.fd_request(FdRequest {
                    pending_child,
                    operation: FdOperation::Terminal { file, operation },
                })
            },
            None,
        )? {
            FdResponse::Terminal(response) => Ok(response),
            FdResponse::FileFailed(error) => Err(error.into()),
            _ => Err(ErrorCode::Internal.into()),
        }
    }

    /// Sends bytes, with optional address and ancillary data already encoded in `prefix`.
    ///
    /// # Panics
    /// Panics if the shared-buffer pool cannot encode the bounded socket transfer.
    pub fn fd_socket_send(
        &self,
        pending_child: Option<ProcessId>,
        fd: GuestFd,
        cx: &WaitContext<'_, P>,
        data: impl WriteBuffer,
        prefix: &[u8],
        mut send: SocketSend,
    ) -> Result<usize, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let mut wait = SocketWait::new(self, &*broker, pending_child, fd, cx, Events::OUT);
        let mut done = 0;
        let limit = MAX_UNIX_SOCKET_TRANSFER_SIZE as usize;
        if prefix.len() > limit {
            return Err(ErrorCode::InvalidArgument.into());
        }
        with_staging(
            limit.min(data.len().saturating_add(prefix.len())),
            |staging| {
                let mut retained = 0..0;
                loop {
                    let prefix = if done == 0 {
                        prefix
                    } else {
                        send.fds = 0;
                        send.destination = SocketDestination::None;
                        &[]
                    };
                    let len = (data.len() - done).min(staging.len() - prefix.len());
                    let (payload, valid) =
                        stage_write_window(&data, done, staging, prefix.len(), len, retained);
                    let window = &mut staging[payload.start - prefix.len()..payload.end];
                    window[..prefix.len()].copy_from_slice(prefix);
                    send.valid =
                        u32::try_from(valid - payload.start).expect("bounded socket transfer");
                    send.more = data.len() - done > len;
                    let result = wait
                        .run(|socket| {
                            broker.fd_socket_io(
                                pending_child,
                                &|buffer| FdOperation::Socket {
                                    socket,
                                    operation: FdSocketOperation::Send {
                                        buffer: SocketBuffer::new(buffer)
                                            .expect("bounded socket transfer"),
                                        send,
                                    },
                                },
                                window,
                            )
                        })
                        .and_then(io_response);
                    match result {
                        Ok((count, None)) => return Ok(done + count),
                        Ok((count, Some(_))) if (1..=len).contains(&count) => {
                            done += count;
                            let start = payload.start + count;
                            retained = start..valid.max(start);
                        }
                        Ok((_, Some(_))) | Err(_) if done != 0 => return Ok(done),
                        Ok((_, Some(_))) => return Err(ErrorCode::Internal.into()),
                        Err(error) => return Err(error),
                    }
                }
            },
        )
    }

    /// Receives from a socket by fd. Unix descriptors are returned with the data so the
    /// shim can publish them only after a successful guest copy.
    ///
    /// # Panics
    /// Panics if the shared-buffer pool cannot encode the bounded socket transfer.
    pub fn fd_socket_receive(
        &self,
        pending_child: Option<ProcessId>,
        fd: GuestFd,
        cx: &WaitContext<'_, P>,
        mut output: impl ReadBuffer,
        mut receive: SocketReceive,
    ) -> Result<SocketReceived, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        if receive.options.max_fds > MAX_UNIX_SOCKET_OBJECTS {
            return Err(ErrorCode::InvalidArgument.into());
        }
        let name_size = usize::from(receive.options.source) * UNIX_SOCKET_NAME_SLOT;
        let max_fds = receive.options.max_fds as usize;
        let limit = if receive.options.peek {
            MAX_SOCKET_PEEK_SIZE
        } else {
            UNIX_SOCKET_BUFFER_SIZE
        };
        let capacity = output.len().min(limit as usize);
        let mut data = Vec::new();
        let mut fds = Vec::new();
        let staged = capacity + name_size + max_fds * ReceivedFd::STRIDE;
        data.try_reserve_exact(staged)
            .map_err(|_| ErrorCode::OutOfMemory)?;
        fds.try_reserve_exact(max_fds)
            .map_err(|_| ErrorCode::OutOfMemory)?;
        data.resize(staged, 0);
        let writable = receive.writable as usize;
        let mut done = 0;
        let mut wait = SocketWait::new(self, &*broker, pending_child, fd, cx, Events::IN);
        loop {
            let left = output.len() - done;
            let capacity = left.min(capacity);
            let fd_offset = capacity + name_size;
            let window = &mut data[..fd_offset + max_fds * ReceivedFd::STRIDE];
            receive.capacity = u32::try_from(capacity).expect("bounded socket transfer");
            receive.writable = u32::try_from(writable.saturating_sub(done).min(capacity))
                .expect("bounded socket transfer");
            receive.more =
                left > capacity && (receive.truncate || writable.saturating_sub(done) > capacity);
            receive.preserve_error |= done != 0;
            let mut attempt = |receive| {
                wait.run(|socket| {
                    broker.fd_socket_io(
                        pending_child,
                        &|buffer| FdOperation::Socket {
                            socket,
                            operation: FdSocketOperation::Receive {
                                buffer: SocketBuffer::new(buffer).expect("bounded socket transfer"),
                                receive,
                            },
                        },
                        window,
                    )
                })
            };
            let mut response = attempt(receive);
            if receive.options.peek
                && receive.wait_all
                && matches!(
                    response,
                    Err(FdIoError::Wait(_) | FdIoError::TimedSocketInterrupted)
                )
            {
                let fallback = attempt(SocketReceive {
                    wait_all: false,
                    options: ReceiveOptions {
                        nonblocking: true,
                        ..receive.options
                    },
                    ..receive
                });
                if !matches!(
                    fallback,
                    Err(FdIoError::Broker(ErrorCode::NonBlockingWouldBlock))
                ) {
                    response = fallback;
                }
            }
            let (copied, length, source, discard, more) = match response {
                Ok(FdResponse::UnixReceived {
                    received,
                    length,
                    source_length,
                    fds: count,
                    truncated,
                }) => {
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
                    return Ok(SocketReceived::Unix(UnixReceived {
                        data,
                        length: length as usize,
                        source,
                        fds,
                        truncated,
                    }));
                }
                Ok(FdResponse::InetDatagram(data)) => (
                    data.received,
                    data.datagram_length,
                    Some(data.source_address),
                    false,
                    false,
                ),
                Ok(FdResponse::Discarded(n)) => (n, n, None, true, false),
                Ok(FdResponse::ContinueDiscarded { transferred, .. }) => {
                    (transferred, transferred, None, true, true)
                }
                response => match response.and_then(io_response) {
                    Ok((n, retry)) => {
                        let n = u32::try_from(n).expect("counts come from the broker");
                        (n, n, None, false, retry.is_some())
                    }
                    Err(_) if done != 0 => {
                        return Ok(SocketReceived::Bytes {
                            copied: done,
                            length: done,
                            source: None,
                        });
                    }
                    Err(error) => return Err(error),
                },
            };
            let copied = copied as usize;
            if !discard && copied != 0 && output.copy_from_slice_at(done, &data[..copied]).is_err()
            {
                return if done == 0 {
                    Err(FdIoError::Fault)
                } else {
                    Ok(SocketReceived::Bytes {
                        copied: done,
                        length: done,
                        source: None,
                    })
                };
            }
            if !more {
                return Ok(SocketReceived::Bytes {
                    copied: done + copied,
                    length: done + length as usize,
                    source,
                });
            }
            done += copied;
        }
    }

    /// Attempts a socket operation by fd, using broker-supplied identity for retries.
    pub fn fd_socket_control(
        &self,
        pending_child: Option<ProcessId>,
        fd: GuestFd,
        cx: &WaitContext<'_, P>,
        bytes: Option<&mut [u8]>,
        operation: impl Fn(Option<SharedBufferSequence>, bool) -> FdSocketOperation,
        connect: bool,
    ) -> Result<FdResponse, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let mut bytes = bytes;
        self.wait_fd_attempt(
            pending_child,
            SocketTarget::Number(fd).into(),
            cx,
            if connect {
                Events::IN | Events::OUT
            } else {
                Events::IN
            },
            |target, restart| {
                let socket = match target {
                    FdIoTarget::Number { fd, .. } => SocketTarget::Number(fd),
                    FdIoTarget::Retry(retry) => SocketTarget::Retry(retry),
                };
                let make = |buffer| FdOperation::Socket {
                    socket,
                    operation: operation(buffer, restart),
                };
                if let Some(bytes) = bytes.as_deref_mut() {
                    broker.fd_socket_io(pending_child, &|buffer| make(Some(buffer)), bytes)
                } else {
                    broker.fd_request(FdRequest {
                        pending_child,
                        operation: make(None),
                    })
                }
            },
            connect.then_some(|target| {
                let FdIoTarget::Retry(retry) = target else {
                    unreachable!("cancel a pending connect")
                };
                FdOperation::Socket {
                    socket: SocketTarget::Retry(retry),
                    operation: FdSocketOperation::CancelConnect,
                }
            }),
        )
    }

    fn wait_fd_attempt(
        &self,
        pending_child: Option<ProcessId>,
        mut file: FdIoTarget,
        cx: &WaitContext<'_, P>,
        events: Events,
        mut attempt: impl FnMut(FdIoTarget, bool) -> Result<FdResponse, BrokerControlError>,
        cancel: Option<fn(FdIoTarget) -> FdOperation>,
    ) -> Result<FdResponse, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let mut wait = self.fd_readiness_wait(cx);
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
        let mut already_connecting = false;
        loop {
            let sequence = wait.begin_scan();
            let (object, retry, inet, plain, events) = match attempt(file, already_connecting) {
                Ok(FdResponse::WouldBlock { object, retry, .. }) => {
                    (object, retry, false, true, events)
                }
                Ok(FdResponse::SocketWouldBlock {
                    object,
                    retry,
                    timeout: socket_timeout,
                    interest,
                }) => {
                    if bounded_cx.is_none() {
                        timeout = socket_timeout;
                        bounded_cx = Some(cx.with_timeout(timeout));
                    }
                    (object, retry, false, false, readiness_events(interest))
                }
                Ok(FdResponse::InetWouldBlock {
                    object,
                    retry,
                    timeout: socket_timeout,
                    already_connecting: connecting,
                }) => {
                    if bounded_cx.is_none() {
                        timeout = socket_timeout;
                        bounded_cx = Some(cx.with_timeout(timeout));
                    }
                    already_connecting = connecting;
                    (object, retry, true, false, events)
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
            file = FdIoTarget::Retry(retry);
            if let Err(error) = wait.wait(
                bounded_cx.as_ref().unwrap_or(cx),
                sequence,
                [(object, events)],
            ) {
                if plain && let Some(cancel) = cancel {
                    return request(cancel(file)).map_err(broker_error);
                }
                let _ = request(FdOperation::CancelIo(retry));
                if inet && cancel.is_some() && matches!(error, FdIoError::Wait(WaitError::TimedOut))
                {
                    return Ok(if already_connecting {
                        FdResponse::SocketFailed(SocketError::AlreadyInProgress)
                    } else {
                        FdResponse::Connecting
                    });
                }
                return Err(
                    if matches!(error, FdIoError::Wait(WaitError::Interrupted)) && timeout.is_some()
                    {
                        FdIoError::TimedSocketInterrupted
                    } else {
                        error
                    },
                );
            }
        }
    }
}

struct SocketWait<'a, P: RawSyncPrimitivesProvider + TimeProvider> {
    broker: &'a dyn BrokerControl,
    pending_child: Option<ProcessId>,
    fd: GuestFd,
    retry: Option<u64>,
    cx: WaitContext<'a, P>,
    events: Events,
    wait: FdReadinessWait<P>,
    bounded: bool,
    timed: bool,
}

impl<'a, P: RawSyncPrimitivesProvider + TimeProvider> SocketWait<'a, P> {
    fn new(
        litebox: &LiteBox<P>,
        broker: &'a dyn BrokerControl,
        pending_child: Option<ProcessId>,
        fd: GuestFd,
        cx: &WaitContext<'a, P>,
        events: Events,
    ) -> Self {
        Self {
            broker,
            pending_child,
            fd,
            retry: None,
            cx: cx.with_timeout(None),
            events,
            wait: litebox.fd_readiness_wait(cx),
            bounded: false,
            timed: false,
        }
    }

    fn run(
        &mut self,
        mut attempt: impl FnMut(SocketTarget) -> Result<FdResponse, BrokerControlError>,
    ) -> Result<FdResponse, FdIoError> {
        loop {
            let sequence = self.wait.begin_scan();
            let target = self
                .retry
                .map_or(SocketTarget::Number(self.fd), SocketTarget::Retry);
            let (object, retry, timeout, events) = match attempt(target) {
                Ok(FdResponse::InetWouldBlock {
                    object,
                    retry,
                    timeout,
                    ..
                }) => (object, retry, timeout, self.events),
                Ok(FdResponse::SocketWouldBlock {
                    object,
                    retry,
                    timeout,
                    interest,
                }) => (object, retry, timeout, readiness_events(interest)),
                Ok(
                    response @ (FdResponse::Continue { retry, .. }
                    | FdResponse::ContinueDiscarded { retry, .. }),
                ) => {
                    self.retry = Some(retry);
                    return Ok(response);
                }
                Ok(response) => {
                    self.retry = None;
                    return Ok(response);
                }
                Err(BrokerControlError::Broker(error)) => {
                    self.retry = None;
                    return Err(error.into());
                }
                Err(_) => return Err(ErrorCode::Internal.into()),
            };
            if !self.bounded {
                self.timed = timeout.is_some();
                self.cx = self.cx.with_timeout(timeout);
                self.bounded = true;
            }
            self.retry = Some(retry);
            if let Err(error) = self.wait.wait(&self.cx, sequence, [(object, events)]) {
                return Err(
                    if self.timed && matches!(error, FdIoError::Wait(WaitError::Interrupted)) {
                        FdIoError::TimedSocketInterrupted
                    } else {
                        error
                    },
                );
            }
        }
    }
}

impl<P: RawSyncPrimitivesProvider + TimeProvider> Drop for SocketWait<'_, P> {
    fn drop(&mut self) {
        if let Some(retry) = self.retry.take() {
            let _ = self.broker.fd_request(FdRequest {
                pending_child: self.pending_child,
                operation: FdOperation::CancelIo(retry),
            });
        }
    }
}

fn io_response(response: FdResponse) -> Result<(usize, Option<u64>), FdIoError> {
    match response {
        FdResponse::Io(count) => Ok((count as usize, None)),
        FdResponse::Continue { retry, transferred } => Ok((transferred as usize, Some(retry))),
        FdResponse::FileFailed(error) => Err(error.into()),
        FdResponse::UnixFailed(error) => Err(error.into()),
        FdResponse::SocketFailed(error) => Err(FdIoError::Socket(error)),
        FdResponse::Fault => Err(FdIoError::Fault),
        FdResponse::WriteClosed => Err(FdIoError::WriteClosed),
        _ => Err(ErrorCode::Internal.into()),
    }
}

/// Reuses the still-valid staged tail and copies only unstaged guest bytes; the broker
/// decides how much of the window to consume (an eventfd, for example, needs one word).
// XXX: Shrinking the shared transfer also needs to preserve the requested length independently.
fn stage_write_window(
    source: &impl WriteBuffer,
    offset: usize,
    staging: &mut [u8],
    prefix_len: usize,
    len: usize,
    retained: core::ops::Range<usize>,
) -> (core::ops::Range<usize>, usize) {
    let kept = retained.len().min(len);
    let start = if retained.start >= prefix_len && retained.start <= staging.len() - len {
        retained.start
    } else {
        staging.copy_within(retained.start..retained.start + kept, prefix_len);
        prefix_len
    };
    let end = start + len;
    let valid = start + kept;
    let added = if valid == end {
        0
    } else {
        stage_write_prefix(source, offset + kept, &mut staging[valid..end])
    };
    (start..end, valid + added)
}

fn stage_write_prefix(source: &impl WriteBuffer, offset: usize, staging: &mut [u8]) -> usize {
    let mut valid = 0;
    let mut end = staging.len();
    loop {
        if source
            .copy_to_slice_at(offset + valid, &mut staging[valid..end])
            .is_ok()
        {
            valid = end;
            end = staging.len();
        }
        if end - valid <= 1 {
            return valid;
        }
        end = valid + (end - valid).div_ceil(2);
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

#[cfg(test)]
mod tests {
    use core::cell::Cell;
    use litebox_platform::buffer::{Buffer, Fault, RawBytes, WriteBuffer};

    use super::stage_write_window;

    #[test]
    fn write_continuations_only_copy_unstaged_guest_bytes() {
        struct Once<'a> {
            bytes: &'a [u8],
            copied: Cell<usize>,
        }

        impl Buffer for Once<'_> {
            fn len(&self) -> usize {
                self.bytes.len()
            }
        }

        impl WriteBuffer for Once<'_> {
            fn copy_to_slice_at(&self, offset: usize, dest: &mut [u8]) -> Result<(), Fault> {
                assert_eq!(
                    offset,
                    self.copied.get(),
                    "guest bytes copied twice or skipped"
                );
                self.bytes.copy_to_slice_at(offset, dest)?;
                self.copied.set(offset + dest.len());
                Ok(())
            }

            fn copy_to_raw_at(&self, _: usize, _: RawBytes<'_>) -> Result<(), Fault> {
                unreachable!("write staging copies into slices")
            }
        }

        let source = Once {
            bytes: b"abcdefghijklmn",
            copied: Cell::new(0),
        };
        let mut staging = [0; 8];
        let mut retained = 0..0;
        for (offset, prefix_len, len, consumed) in
            [(0, 2, 6, 3), (3, 0, 8, 4), (7, 0, 7, 4), (11, 0, 3, 3)]
        {
            let (window, valid) =
                stage_write_window(&source, offset, &mut staging, prefix_len, len, retained);
            assert_eq!(window.end, valid);
            assert_eq!(staging[window.clone()], source.bytes[offset..offset + len]);
            retained = window.start + consumed..valid;
        }
        assert_eq!(source.copied.get(), source.len());
    }
}
