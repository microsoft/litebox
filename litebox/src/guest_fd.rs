// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! I/O on descriptors without a typed shim view.

use alloc::{sync::Arc, vec::Vec};
use core::{net::SocketAddrV4, time::Duration};
use hashbrown::HashMap;
use litebox_broker_protocol::{
    ObjectHandle, ProcessId,
    error::ErrorCode,
    fd::{
        FdInfo, FdIoTarget, FdKind, FdOperation, FdPollEvent, FdRequest, FdResponse, GuestFd,
        InetTarget, InetTransfer, MAX_FD_IO_SIZE, ReceivedFd, UnixIoTarget, UnixOperation,
    },
    fs::{FileError, FileUser, MAX_FILE_TRANSFER_SIZE},
    readiness_queue::{MAX_READINESS_QUEUE_EVENTS, ReadyEvent},
    shared_buffer::SharedBufferSequence,
    socket::{
        MAX_SOCKET_PEEK_SIZE, MAX_SOCKET_TRANSFER_SIZE, MAX_UDP_DATAGRAM_SIZE, ReceiveFlags,
        SocketError, SocketType,
    },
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
        cx.wait_until(|| missed || self.observer.is_ready())?;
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

    /// Takes ready epoll events, waiting locally between attempts on the original identity.
    pub fn fd_epoll_wait(
        &self,
        pending_child: Option<ProcessId>,
        queue: GuestFd,
        cx: &WaitContext<'_, P>,
        max_events: usize,
    ) -> Result<Vec<ReadyEvent>, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let capacity = max_events.min(MAX_READINESS_QUEUE_EVENTS as usize);
        let mut events = Vec::new();
        events
            .try_reserve_exact(capacity)
            .map_err(|_| ErrorCode::OutOfMemory)?;
        events.resize(capacity, ReadyEvent::default());
        let mut wait = self.fd_readiness_wait(cx);
        let mut expected = None;
        loop {
            let sequence = wait.begin_scan();
            let (object, count) = broker
                .fd_epoll_take(pending_child, queue, expected, &mut events)
                .map_err(ErrorCode::from)?;
            if count != 0 {
                events.truncate(count);
                return Ok(events);
            }
            // XXX: Linux pins the epoll file across close/dup2 during a wait; we instead fail
            // the retry if the fd now names a different queue.
            expected = Some(object);
            match wait.wait(cx, sequence, [(object, Events::IN)]) {
                Ok(()) => {}
                Err(FdIoError::Wait(WaitError::TimedOut)) => return Ok(Vec::new()),
                Err(error) => return Err(error),
            }
        }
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

    /// Waits and retries an inet accept or connect by open file identity.
    /// The request builder also learns whether connect is waiting on a previous attempt.
    pub fn wait_inet_fd(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        connect: bool,
        operation: impl Fn(InetTarget, bool) -> FdOperation,
    ) -> Result<FdResponse, (FdIoError, Option<Duration>)> {
        let events = if connect {
            Events::IN | Events::OUT
        } else {
            Events::IN
        };
        let mut wait = InetWait::new(self, pending_child, fd, cx, events).map_err(|e| (e, None))?;
        match wait.run(|broker, target, already_connecting| {
            broker.fd_request(FdRequest {
                pending_child,
                operation: operation(target, already_connecting),
            })
        }) {
            // Like Linux, a connect whose wait times out reports that it is still in progress.
            Err(FdIoError::Wait(WaitError::TimedOut)) if connect => {
                Ok(if wait.already_connecting {
                    FdResponse::SocketFailed(SocketError::AlreadyInProgress)
                } else {
                    FdResponse::Connecting
                })
            }
            result => result.map_err(|error| (error, wait.timeout)),
        }
    }

    /// Sends up to [`MAX_SOCKET_TRANSFER_SIZE`] bytes on TCP, or one complete UDP datagram.
    ///
    /// TCP ignores `destination`; UDP uses its connected peer if `destination` is `None`.
    /// A guest copy fault occurs before any data is sent.
    pub fn fd_inet_send(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        buffer: impl WriteBuffer,
        destination: Option<SocketAddrV4>,
        nonblocking: bool,
    ) -> Result<usize, (FdIoError, Option<Duration>)> {
        let mut wait =
            InetWait::new(self, pending_child, fd, cx, Events::OUT).map_err(|e| (e, None))?;
        let len = if fd.kind == FdKind::Inet(SocketType::Stream) {
            buffer.len().min(MAX_SOCKET_TRANSFER_SIZE as usize)
        } else {
            buffer.len()
        };
        let transfer = InetTransfer::Send {
            destination,
            nonblocking,
        };
        with_staging(len, |staging| {
            buffer
                .copy_to_slice_at(0, staging)
                .map_err(|_| FdIoError::Fault)?;
            match wait.run(|broker, target, _| {
                broker.fd_inet_io(pending_child, target, transfer, staging)
            })? {
                FdResponse::Io(sent) => Ok(sent as usize),
                FdResponse::SocketFailed(error) => Err(FdIoError::Socket(error)),
                _ => Err(ErrorCode::Internal.into()),
            }
        })
        .map_err(|error| (error, wait.timeout))
    }

    /// Receives a datagram or a TCP stream prefix.
    ///
    /// For UDP, returns the full datagram length (which may exceed `buffer.len()`) and its
    /// sender's address. A TCP peek reads up to [`MAX_SOCKET_PEEK_SIZE`] bytes in one transfer.
    /// A consuming `WAITALL` read retains the same open socket and deadline across windows
    /// and returns any progress made before a fault or other failure.
    ///
    /// `discard` skips copying into the guest buffer without changing whether the socket
    /// consumes the data. A copy fault cannot put consumed bytes back, but peeking does not
    /// consume them in the first place.
    #[expect(
        clippy::too_many_arguments,
        reason = "socket receive and guest copy fields"
    )]
    pub fn fd_inet_receive(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        mut buffer: impl ReadBuffer,
        flags: ReceiveFlags,
        nonblocking: bool,
        discard: bool,
        preserve_error: bool,
    ) -> Result<(usize, Option<SocketAddrV4>), (FdIoError, Option<Duration>)> {
        let mut wait =
            InetWait::new(self, pending_child, fd, cx, Events::IN).map_err(|e| (e, None))?;
        let stream = fd.kind == FdKind::Inet(SocketType::Stream);
        let peek = flags.contains(ReceiveFlags::PEEK);
        let wait_all = stream && flags.contains(ReceiveFlags::WAITALL) && !nonblocking;
        let limit = if !stream {
            MAX_UDP_DATAGRAM_SIZE
        } else if peek {
            MAX_SOCKET_PEEK_SIZE
        } else {
            MAX_SOCKET_TRANSFER_SIZE
        };
        with_staging(buffer.len().min(limit as usize), |staging| {
            let mut received = 0;
            loop {
                let left = buffer.len() - received;
                let len = left.min(staging.len());
                let window = &mut staging[..len];
                let mut receive = |flags, nonblocking| {
                    let transfer = InetTransfer::Receive {
                        flags,
                        more: wait_all && !peek && left > window.len(),
                        nonblocking,
                        preserve_error: preserve_error || received != 0,
                    };
                    wait.run(|broker, target, _| {
                        broker.fd_inet_io(pending_child, target, transfer, window)
                    })
                };
                let mut response = receive(flags, nonblocking);
                if peek && wait_all && matches!(response, Err(FdIoError::Wait(_))) {
                    // On timeout or interruption, return whatever is queued on the retained socket.
                    let fallback = receive(ReceiveFlags::PEEK, true);
                    if !matches!(
                        fallback,
                        Err(FdIoError::Broker(ErrorCode::NonBlockingWouldBlock))
                    ) {
                        response = fallback;
                    }
                }
                let (copied, length, source, more) = match response {
                    Ok(FdResponse::Io(count)) => (count as usize, count as usize, None, false),
                    Ok(FdResponse::Continue { transferred, .. }) => {
                        (transferred as usize, transferred as usize, None, true)
                    }
                    Ok(FdResponse::InetDatagram(data)) => (
                        data.received as usize,
                        data.datagram_length as usize,
                        Some(data.source_address),
                        false,
                    ),
                    _ if received != 0 => return Ok((received, None)),
                    Ok(FdResponse::SocketFailed(error)) => return Err(FdIoError::Socket(error)),
                    Ok(_) => return Err(ErrorCode::Internal.into()),
                    Err(error) => return Err(error),
                };
                // XXX: A guest copy fault loses the data the broker already consumed.
                if !discard
                    && copied != 0
                    && buffer
                        .copy_from_slice_at(received, &window[..copied])
                        .is_err()
                {
                    return if received != 0 {
                        Ok((received, None))
                    } else {
                        Err(FdIoError::Fault)
                    };
                }
                received += length;
                if !more {
                    return Ok((received, source));
                }
            }
        })
        .map_err(|error| (error, wait.timeout))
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

struct InetWait<'a, P: RawSyncPrimitivesProvider + TimeProvider> {
    broker: Arc<dyn BrokerControl>,
    pending_child: Option<ProcessId>,
    cx: WaitContext<'a, P>,
    observer: Arc<PolleeObserver<P>>,
    fd: FdInfo,
    retry: Option<u64>,
    // Keeping the pollable alive also keeps the registered observer attached to the object.
    _pollable: FdPollable<P>,
    timeout: Option<Duration>,
    waited: bool,
    already_connecting: bool,
}

impl<'a, P: RawSyncPrimitivesProvider + TimeProvider> InetWait<'a, P> {
    fn new(
        litebox: &LiteBox<P>,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'a, P>,
        events: Events,
    ) -> Result<Self, FdIoError> {
        let broker = litebox.broker_control().ok_or(ErrorCode::Internal)?;
        let pollable = litebox.observe_fd(fd.handle);
        let observer = Arc::new(PolleeObserver::new(cx.waker().clone()));
        pollable
            .pollee()
            .register_observer(Arc::downgrade(&observer) as _, events);
        Ok(Self {
            broker,
            pending_child,
            cx: cx.with_timeout(None),
            observer,
            fd,
            retry: None,
            _pollable: pollable,
            timeout: None,
            waited: false,
            already_connecting: false,
        })
    }

    /// Retries on readiness without resolving the descriptor number again.
    /// The first blocked reply supplies the socket timeout for the whole call.
    fn run(
        &mut self,
        mut attempt: impl FnMut(
            &dyn BrokerControl,
            InetTarget,
            bool,
        ) -> Result<FdResponse, BrokerControlError>,
    ) -> Result<FdResponse, FdIoError> {
        loop {
            self.observer.reset();
            let target = self.retry.map_or_else(|| self.fd.into(), InetTarget::Retry);
            match attempt(&*self.broker, target, self.already_connecting) {
                Ok(FdResponse::InetWouldBlock {
                    object,
                    retry,
                    timeout,
                    already_connecting,
                }) => {
                    debug_assert_eq!(object, self.fd.handle);
                    self.already_connecting = already_connecting;
                    if !self.waited {
                        self.timeout = timeout;
                        self.cx = self.cx.with_timeout(timeout);
                        self.waited = true;
                    }
                    self.retry = Some(retry);
                    self.cx.wait_until(|| self.observer.is_ready())?;
                }
                Ok(response @ FdResponse::Continue { retry, .. }) => {
                    self.retry = Some(retry);
                    return Ok(response);
                }
                Ok(response) => {
                    self.retry = None;
                    return Ok(response);
                }
                Err(BrokerControlError::Broker(error)) => {
                    // A broker-side operation error already consumed the retry.
                    self.retry = None;
                    return Err(error.into());
                }
                Err(_) => return Err(ErrorCode::Internal.into()),
            }
        }
    }
}

impl<P: RawSyncPrimitivesProvider + TimeProvider> Drop for InetWait<'_, P> {
    fn drop(&mut self) {
        if let Some(retry) = self.retry.take() {
            let _ = self.broker.fd_request(FdRequest {
                pending_child: self.pending_child,
                operation: FdOperation::CancelIo(retry),
            });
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
