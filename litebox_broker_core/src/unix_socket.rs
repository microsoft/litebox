// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned Unix sockets.
//!
//! Every socket has its own locks, so operations on different sockets, and on
//! the two directions of one connection, proceed in parallel. A socket's
//! state lock guards its name and connection, and its incoming channel holds
//! the data queued for it to receive. Connected sockets refer to each other
//! weakly. A socket is torn down explicitly once its last reference closes,
//! or once its listener closes without accepting it.
//!
//! Locks are taken only in this order:
//!
//! 0. the broker's registry of carried sockets, which also serializes the
//!    collector;
//! 1. one socket's readiness watchers, which serialize its publications;
//! 2. one socket's state, or two in address order while one connects to the
//!    other;
//! 3. the broker's registry of names;
//! 4. one socket's incoming channel;
//! 5. the broker's charge for queued data.
//!
//! Sockets are published, and waiting senders woken, only once every other
//! lock is released. Operations call the file service, and drop files and
//! carried objects, without holding any lock.
//!
//! Readiness reaches every reference's registration from the moment the
//! reference exists, since another process can change a socket through a
//! connection without sharing a reference to it.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use hashbrown::HashMap;
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fd::{FdKind, FdPeer, FdResponse, GuestFd, ReceivedFd};
use litebox_broker_protocol::fs::{
    FileAccessMode, FileError, FileMode, FileOpenFlags, FileStatus, FileStatusFlags, FileUser,
    PathAnchor,
};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::socket::{
    ShutdownMode, SocketOptionName, SocketOptionValue, SocketType,
};
use litebox_broker_protocol::unix_socket::{
    MAX_UNIX_SOCKET_BACKLOG, MAX_UNIX_SOCKET_OBJECTS, MAX_UNIX_SOCKET_TRANSFER_SIZE,
    ReceiveOptions, UNIX_SOCKET_BUFFER_SIZE, UNIX_SOCKET_NAME_SLOT, UnixSocketError,
    UnixSocketName,
};
use litebox_platform::buffer::{Buffer, ReadBuffer, WriteBuffer};
use spin::{Mutex, MutexGuard, rwlock::RwLock};

use crate::channel::{Channel, ChannelState, Waiter, Wakeups};
use crate::fd::OpenFile;
use crate::fs::File;
use crate::object::{ObjectEntry, ObjectRights, StatusFlags};
use crate::readiness::{ReadinessRegistration, ReadinessSink, ReadinessWatchers};
use crate::socket::SocketOptions;
use crate::transfer::{append_to_queue, copy_from_queue, take_from_queue};
use crate::{BrokerCoreLimits, BrokerError, BrokerProcess, BrokerTask, Result};

/// Guest-visible result of a Unix socket operation.
type UnixSocketResult<T> = core::result::Result<T, UnixSocketError>;

/// Bytes a socket queues before senders to it wait.
const CAPACITY: usize = UNIX_SOCKET_BUFFER_SIZE as usize;

/// Bytes charged for each queued datagram beyond its data, so empty
/// datagrams still consume queue space and quota.
const DATAGRAM_OVERHEAD: usize = 256;

/// Bytes charged to a listener for each connection waiting in its backlog,
/// which holds no reference until accepted.
const CONNECTION_OVERHEAD: usize = 256;

/// Bytes charged for each object reference a queued message carries.
const OBJECT_OVERHEAD: usize = 256;

/// Creates an unconnected Unix socket.
///
/// The socket starts with the status flags `flags`, which must be within
/// [`FileOpenFlags::STATUS`]. Its reference publishes readiness through
/// `readiness_sink`.
pub fn create(
    process: &BrokerProcess,
    socket_type: SocketType,
    flags: FileOpenFlags,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> Result<ObjectHandle> {
    let (rights, status) = creation_rights(process, flags)?;
    let reference = process.reserve_object_reference(rights)?;
    let registration = ReadinessRegistration::new(reference.handle(), Arc::clone(readiness_sink));
    let object = UnixSocketObject::new(process, socket_type, status)?;
    object.watch(&registration)?;
    reference.commit_with_readiness(ObjectEntry::UnixSocket(object), Some(registration))
}

/// Creates a pair of Unix sockets connected to each other.
///
/// Both sockets start with the status flags `flags`, which must be within
/// [`FileOpenFlags::STATUS`]. Their references publish readiness through
/// `readiness_sink`.
pub fn create_pair(
    process: &BrokerProcess,
    socket_type: SocketType,
    flags: FileOpenFlags,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> Result<(ObjectHandle, ObjectHandle)> {
    let (rights, status) = creation_rights(process, flags)?;
    let first_reference = process.reserve_object_reference(rights)?;
    let second_reference = process.reserve_object_reference(rights)?;
    let first_registration =
        ReadinessRegistration::new(first_reference.handle(), Arc::clone(readiness_sink));
    let second_registration =
        ReadinessRegistration::new(second_reference.handle(), Arc::clone(readiness_sink));
    let first = UnixSocketObject::new(process, socket_type, status)?;
    let second = UnixSocketObject::new(process, socket_type, status)?;
    for (socket, peer) in [
        (&first.socket, &second.socket),
        (&second.socket, &first.socket),
    ] {
        socket.state.lock().connection = Connection::Connected {
            peer: Arc::downgrade(peer),
            peer_name: UnixSocketName::Unnamed,
        };
    }
    first.watch(&first_registration)?;
    second.watch(&second_registration)?;
    let first = first_reference
        .commit_with_readiness(ObjectEntry::UnixSocket(first), Some(first_registration))?;
    match second_reference
        .commit_with_readiness(ObjectEntry::UnixSocket(second), Some(second_registration))
    {
        Ok(second) => Ok((first, second)),
        Err(error) => {
            process.close_object_reference(first)?;
            Err(error)
        }
    }
}

pub(crate) enum UnixOperation {
    Bind {
        user: FileUser,
        mode: FileMode,
    },
    Listen(u32),
    Connect {
        user: FileUser,
    },
    Shutdown(ShutdownMode),
    Name {
        peer: bool,
    },
    SetOption(SocketOptionValue),
    GetOption(SocketOptionName),
    Send {
        fds: u8,
        address_length: u8,
        user: FileUser,
        nonblocking: bool,
        more: bool,
    },
}

impl BrokerTask<'_> {
    /// Accepts on the retained listener and installs the connection in this table.
    pub(crate) fn accept_unix_fd(
        &self,
        file: OpenFile,
        flags: FileOpenFlags,
        peer: Option<&mut dyn ReadBuffer>,
        cloexec: bool,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        let lease = Lease::new(&file, ObjectRights::WAIT)?;
        let pending = self.reserve_fds::<1>(cloexec)?;
        if peer
            .as_ref()
            .is_some_and(|peer| peer.len() != UNIX_SOCKET_NAME_SLOT)
        {
            return Err(BrokerError::InvalidArgument);
        }
        let interest = if peer.is_some() {
            ReadinessFlags::READ | ReadinessFlags::WRITE
        } else {
            ReadinessFlags::READ
        };
        match accept(self, &lease, flags, peer, readiness) {
            Ok(Ok((handle, peer))) => {
                let kind = FdKind::Unix(lease.socket.kind);
                let ([first], installed) =
                    pending.install(self, self, [(handle, kind)], readiness)?;
                Ok(FdResponse::Installed {
                    first,
                    installed,
                    second: None,
                    peer,
                })
            }
            Ok(Err(error)) => Ok(FdResponse::UnixFailed(error)),
            Err(BrokerError::WouldBlock) => {
                self.unix_would_block(file, &lease, SocketOptionName::ReceiveTimeout, interest)
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) fn unix_fd(
        &self,
        mut file: OpenFile,
        operation: UnixOperation,
        buffer: Option<&mut (impl ReadBuffer + WriteBuffer)>,
    ) -> Result<FdResponse> {
        use UnixOperation as Op;
        let rights = match operation {
            Op::Name { .. } | Op::GetOption(_) => ObjectRights::WAIT | ObjectRights::WRITE,
            _ => ObjectRights::WRITE,
        };
        let lease = Lease::new(&file, rights)?;
        let socket = &lease.socket;
        let done = |result: UnixSocketResult<()>| {
            result.map_or_else(FdResponse::UnixFailed, |()| FdResponse::Done)
        };
        Ok(match operation {
            Op::Bind { user, mode, .. } => {
                let buffer = buffer.ok_or(BrokerError::InvalidArgument)?;
                match read_name(buffer, buffer.len())? {
                    Ok(address) => done(bind(self, socket, address, user, mode)?),
                    Err(error) => FdResponse::UnixFailed(error),
                }
            }
            Op::Listen(backlog) => done(listen(socket, backlog)),
            Op::Connect { user, .. } => {
                let buffer = buffer.ok_or(BrokerError::InvalidArgument)?;
                let address = match read_name(buffer, buffer.len())? {
                    Ok(address) => address,
                    Err(error) => return Ok(FdResponse::UnixFailed(error)),
                };
                match connect(self, &lease, &address, user) {
                    Err(BrokerError::WouldBlock) => {
                        return self.unix_would_block(
                            file,
                            &lease,
                            SocketOptionName::SendTimeout,
                            ReadinessFlags::READ | ReadinessFlags::WRITE,
                        );
                    }
                    result => done(result?),
                }
            }
            Op::Shutdown(mode) => {
                shutdown(socket, mode)?;
                FdResponse::Done
            }
            Op::Name { peer, .. } => {
                let buffer = buffer.ok_or(BrokerError::InvalidArgument)?;
                if buffer.len() != UNIX_SOCKET_NAME_SLOT {
                    return Err(BrokerError::InvalidArgument);
                }
                match name(socket, peer) {
                    Ok(name) => FdResponse::UnixName(write_name(buffer, 0, &name)?),
                    Err(error) => FdResponse::UnixFailed(error),
                }
            }
            Op::SetOption(value) => {
                socket.state.lock().options.set(value)?;
                FdResponse::Done
            }
            Op::GetOption(name) => FdResponse::UnixOption(socket.state.lock().options.get(name)?),
            Op::Send {
                fds,
                address_length,
                user,
                nonblocking,
                more,
                ..
            } => {
                let buffer = buffer.ok_or(BrokerError::InvalidArgument)?;
                if u32::from(fds) > MAX_UNIX_SOCKET_OBJECTS {
                    return Err(BrokerError::InvalidArgument);
                }
                let fds = usize::from(fds);
                let address_length = usize::from(address_length);
                let offset = address_length + fds * size_of::<u32>();
                let requested = buffer
                    .len()
                    .checked_sub(offset)
                    .ok_or(BrokerError::InvalidArgument)?;
                let length = if socket.kind == SocketType::Stream {
                    requested.min(CAPACITY)
                } else {
                    requested
                };
                let more = more || length < requested;
                if more && (length == 0 || socket.kind != SocketType::Stream) {
                    return Err(BrokerError::InvalidArgument);
                }
                // Declared before the operations take any lock, so the objects a failed
                // send leaves drop after every lock is released.
                let mut carrying = if let Some(carrying) = file.unix_send.take() {
                    carrying
                } else {
                    let mut numbers = [GuestFd(0); MAX_UNIX_SOCKET_OBJECTS as usize];
                    for (index, number) in numbers[..fds].iter_mut().enumerate() {
                        let mut bytes = [0; size_of::<u32>()];
                        buffer
                            .copy_to_slice_at(address_length + index * bytes.len(), &mut bytes)?;
                        *number = GuestFd(u32::from_le_bytes(bytes));
                    }
                    match Carrying::new(self, &numbers[..fds])? {
                        Ok(carrying) => carrying,
                        Err(error) => return Ok(FdResponse::UnixFailed(error)),
                    }
                };
                let address = if address_length == 0 || socket.kind == SocketType::SeqPacket {
                    None
                } else {
                    match read_name(buffer, address_length)? {
                        Ok(address) => Some(address),
                        Err(error) => return Ok(FdResponse::UnixFailed(error)),
                    }
                };
                let data = (&*buffer).sub_buffer(offset, length);
                let result = send(
                    self,
                    &lease,
                    address.as_ref(),
                    &mut carrying,
                    &data,
                    user,
                    nonblocking,
                );
                let may_continue =
                    socket.kind == SocketType::Stream && !nonblocking && !lease.nonblocking;
                return self.finish_unix_send(
                    file,
                    &lease,
                    carrying,
                    result,
                    may_continue.then_some(if more { usize::MAX } else { length }),
                );
            }
        })
    }

    pub(crate) fn receive_unix_fd(
        &self,
        file: OpenFile,
        buffer: &mut (impl ReadBuffer + WriteBuffer),
        capacity: u32,
        writable: u32,
        mut options: ReceiveOptions,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        let lease = Lease::new(&file, ObjectRights::WAIT)?;
        let capacity = capacity as usize;
        let max_fds = options.max_fds as usize;
        let fd_offset = capacity
            .checked_add(usize::from(options.source) * UNIX_SOCKET_NAME_SLOT)
            .ok_or(BrokerError::InvalidArgument)?;
        if max_fds > MAX_UNIX_SOCKET_OBJECTS as usize
            || fd_offset
                .checked_add(max_fds * ReceivedFd::STRIDE)
                .is_none_or(|len| len > buffer.len())
        {
            return Err(BrokerError::InvalidArgument);
        }
        let stream = lease.socket.kind == SocketType::Stream;
        options.source &= !stream;
        let len = capacity.min(CAPACITY);
        let probe = stream && len != 0 && writable == 0;
        let mut probe_buffer = [0];
        let mut data = (&mut *buffer).sub_buffer(
            0,
            if stream {
                len.min(writable as usize)
            } else {
                len
            },
        );
        // Looked up before taking any data, which a failure must not lose.
        let allowed = self
            .core
            .policy
            .principal_object_rights(self.caller_credential)?;
        let result = if probe {
            receive(
                &lease,
                &mut probe_buffer,
                ReceiveOptions {
                    peek: true,
                    source: false,
                    max_fds: 0,
                    ..options
                },
            )
        } else {
            receive(&lease, &mut data, options)
        };
        Ok(match result {
            Ok(Ok((received, _))) if probe => {
                if received.received == 0 {
                    FdResponse::Io(0)
                } else {
                    FdResponse::Fault
                }
            }
            Ok(Ok((received, delivery))) => {
                let source_length = if let Some(source) = received.source {
                    match write_name(buffer, capacity, &source) {
                        Ok(length) => length,
                        Err(error) => {
                            delivery.abandon(&self.core.unix_sockets);
                            return Err(error);
                        }
                    }
                } else {
                    0
                };
                let (fds, truncated) = delivery.install(self, options, allowed, readiness);
                for (index, fd) in fds.iter().enumerate() {
                    buffer
                        .copy_from_slice_at(fd_offset + index * ReceivedFd::STRIDE, &fd.encode())?;
                }
                FdResponse::UnixReceived {
                    received: bounded_count(received.received),
                    length: bounded_count(received.length),
                    source_length,
                    fds: bounded_count(fds.len()),
                    truncated,
                }
            }
            Ok(Err(error)) => FdResponse::UnixFailed(error),
            Err(BrokerError::WouldBlock) => {
                return self.unix_would_block(
                    file,
                    &lease,
                    SocketOptionName::ReceiveTimeout,
                    ReadinessFlags::READ | ReadinessFlags::WRITE,
                );
            }
            Err(error) => return Err(error),
        })
    }

    pub(crate) fn unix_peer_credentials(file: &OpenFile) -> Result<FdResponse> {
        let lease = Lease::new(file, ObjectRights::WAIT | ObjectRights::WRITE)?;
        Ok(
            if lease.socket.kind == SocketType::Datagram || name(&lease.socket, true).is_ok() {
                FdResponse::UnixFailed(UnixSocketError::Unsupported)
            } else {
                FdResponse::NoPeerCredentials
            },
        )
    }

    pub(crate) fn fd_unix_plain_io(
        &self,
        file: OpenFile,
        socket_type: SocketType,
        buffer: &mut (impl ReadBuffer + WriteBuffer + ?Sized),
        write: bool,
        more: bool,
        valid: u32,
    ) -> Result<FdResponse> {
        let stream = socket_type == SocketType::Stream;
        let limit = if write && !stream {
            MAX_UNIX_SOCKET_TRANSFER_SIZE
        } else {
            UNIX_SOCKET_BUFFER_SIZE
        } as usize;
        if write && !stream && (more || buffer.len() > limit) {
            return Ok(FdResponse::UnixFailed(UnixSocketError::MessageTooLarge));
        }
        let len = buffer.len().min(limit);
        if len > valid as usize {
            return Ok(FdResponse::Fault);
        }
        let lease = Lease::new(
            &file,
            if write {
                ObjectRights::WRITE
            } else {
                ObjectRights::WAIT
            },
        )?;
        if write {
            let mut carrying = Carrying::default();
            // With no destination, send does not resolve a path using this user.
            let result = send(
                self,
                &lease,
                None,
                &mut carrying,
                &(&*buffer).sub_buffer(0, len),
                FileUser::ROOT,
                false,
            );
            let more = more || len < buffer.len();
            Ok(
                match self.finish_unix_send(
                    file,
                    &lease,
                    carrying,
                    result,
                    (stream && !lease.nonblocking).then_some(if more { usize::MAX } else { len }),
                )? {
                    FdResponse::UnixFailed(UnixSocketError::BrokenPipe) if stream => {
                        FdResponse::WriteClosed
                    }
                    response => response,
                },
            )
        } else {
            let options = ReceiveOptions {
                peek: false,
                source: false,
                nonblocking: false,
                cloexec: false,
                max_fds: 0,
            };
            match receive(&lease, &mut (&mut *buffer).sub_buffer(0, len), options) {
                Ok(Ok((result, delivery))) => {
                    delivery.abandon(&self.core.unix_sockets);
                    Ok(FdResponse::Io(bounded_count(result.received)))
                }
                Ok(Err(error)) => Ok(FdResponse::UnixFailed(error)),
                Err(BrokerError::WouldBlock) => self.unix_would_block(
                    file,
                    &lease,
                    SocketOptionName::ReceiveTimeout,
                    ReadinessFlags::READ | ReadinessFlags::WRITE,
                ),
                Err(error) => Err(error),
            }
        }
    }

    fn finish_unix_send(
        &self,
        mut file: OpenFile,
        lease: &Lease,
        carrying: Carrying,
        result: Result<UnixSocketResult<usize>>,
        continue_below: Option<usize>,
    ) -> Result<FdResponse> {
        Ok(match result {
            Ok(Ok(count)) => {
                let transferred = bounded_count(count);
                if count != 0 && continue_below.is_some_and(|length| count < length) {
                    self.retain_io(file)
                        .map_or(FdResponse::Io(transferred), |retry| FdResponse::Continue {
                            retry,
                            transferred,
                        })
                } else {
                    FdResponse::Io(transferred)
                }
            }
            Ok(Err(error)) => FdResponse::UnixFailed(error),
            Err(BrokerError::WouldBlock) => {
                if !carrying.is_empty() {
                    file.unix_send = Some(carrying);
                }
                return self.unix_would_block(
                    file,
                    lease,
                    SocketOptionName::SendTimeout,
                    ReadinessFlags::READ | ReadinessFlags::WRITE,
                );
            }
            Err(error) => return Err(error),
        })
    }

    fn unix_would_block(
        &self,
        file: OpenFile,
        lease: &Lease,
        option: SocketOptionName,
        interest: ReadinessFlags,
    ) -> Result<FdResponse> {
        let (SocketOptionValue::ReceiveTimeout(timeout) | SocketOptionValue::SendTimeout(timeout)) =
            lease.socket.state.lock().options.get(option)?
        else {
            return Err(BrokerError::Internal);
        };
        let object = file.identity;
        let retry = self.retain_io(file)?;
        Ok(FdResponse::SocketWouldBlock {
            object,
            retry,
            timeout,
            interest,
        })
    }
}

fn read_name(buffer: &dyn WriteBuffer, length: usize) -> Result<UnixSocketResult<UnixSocketName>> {
    let mut bytes = [0; UNIX_SOCKET_NAME_SLOT];
    let Some(bytes) = bytes.get_mut(..length) else {
        return Ok(Err(UnixSocketError::InvalidArgument));
    };
    buffer.copy_to_slice_at(0, bytes)?;
    Ok(UnixSocketName::decode(bytes).ok_or(UnixSocketError::InvalidArgument))
}

fn write_name(buffer: &mut dyn ReadBuffer, offset: usize, name: &UnixSocketName) -> Result<u8> {
    let mut bytes = [0; UNIX_SOCKET_NAME_SLOT];
    let length = name.encode(&mut bytes).ok_or(BrokerError::Internal)?;
    buffer.copy_from_slice_at(offset, &bytes[..usize::from(length)])?;
    Ok(length)
}

fn bounded_count(count: usize) -> u32 {
    u32::try_from(count).expect("Unix socket transfers fit in u32")
}

/// Binds a Unix socket to `address`.
///
/// Binding to a path creates a file there with `mode` as `user`, which fails
/// with [`UnixSocketError::AddressInUse`] if the path already exists.
fn bind(
    process: &BrokerTask<'_>,
    socket: &Arc<Socket>,
    address: UnixSocketName,
    user: FileUser,
    mode: FileMode,
) -> Result<UnixSocketResult<()>> {
    let path = {
        let mut state = socket.state.lock();
        if state.binding || state.name != UnixSocketName::Unnamed {
            return Ok(Err(UnixSocketError::InvalidArgument));
        }
        match &address {
            UnixSocketName::Abstract(bytes) => {
                let key = NameKey::Abstract(socket.kind, bytes.clone());
                return socket.register_name(&mut state, key, address);
            }
            UnixSocketName::Path(path) => {
                let Ok(path) = core::str::from_utf8(path) else {
                    return Ok(Err(UnixSocketError::InvalidArgument));
                };
                state.binding = true;
                path
            }
            UnixSocketName::Unnamed => return Ok(Err(UnixSocketError::InvalidArgument)),
        }
    };

    let created = crate::fs::open_without_reference(
        process,
        if path.starts_with('/') {
            PathAnchor::None
        } else {
            PathAnchor::Cwd(process.selector())
        },
        path,
        user,
        FileAccessMode::WriteOnly,
        FileOpenFlags::CREATE | FileOpenFlags::EXCLUSIVE,
        mode,
    );
    let created = created.map(|result| {
        result.map(|(file, status)| (NameKey::of_node(&file, status.node_info), file))
    });
    // Declared before the state guard, so a marker the socket does not keep
    // drops after the lock.
    let mut marker;
    let mut state = socket.state.lock();
    state.binding = false;
    let key = match created? {
        Ok((key, file)) => {
            marker = Some(file);
            key
        }
        Err(FileError::AlreadyExists | FileError::IsDirectory) => {
            return Ok(Err(UnixSocketError::AddressInUse));
        }
        Err(error) => return Ok(Err(UnixSocketError::File(error))),
    };
    let registered = socket.register_name(&mut state, key, address)?;
    if registered.is_ok() {
        state.marker = marker.take();
    }
    Ok(registered)
}

/// Starts accepting connections on a bound stream or sequenced-packet socket,
/// or changes the backlog limit of a listening one.
fn listen(socket: &Arc<Socket>, backlog: u32) -> UnixSocketResult<()> {
    if !socket.is_connection_oriented() {
        return Err(UnixSocketError::Unsupported);
    }
    let limit = backlog.min(MAX_UNIX_SOCKET_BACKLOG) as usize;
    let wakeups = {
        let mut state = socket.state.lock();
        if state.name == UnixSocketName::Unnamed {
            return Err(UnixSocketError::InvalidArgument);
        }
        match &mut state.connection {
            Connection::None => {
                state.connection = Connection::Listening {
                    backlog: VecDeque::new(),
                    limit,
                };
            }
            Connection::Listening { limit: current, .. } => *current = limit,
            Connection::Connected { .. } => return Err(UnixSocketError::InvalidArgument),
        }
        // Sockets waiting for room in the backlog retry.
        socket.incoming.lock().wake()
    };
    wakeups.wake();
    socket.publish();
    Ok(())
}

/// Connects a Unix socket to the socket bound to `address`.
///
/// A stream or sequenced-packet socket queues a new connection on the
/// listening socket there, failing with [`BrokerError::WouldBlock`] while its
/// backlog is full. A datagram socket sets its default destination.
fn connect(
    process: &BrokerTask<'_>,
    lease: &Lease,
    address: &UnixSocketName,
    user: FileUser,
) -> Result<UnixSocketResult<()>> {
    let socket = &lease.socket;
    // The node stays open until the connect finishes, so its identity cannot
    // be reused meanwhile.
    let (target, _node) = match find_bound(process, &socket.sockets, address, user, socket.kind)? {
        Ok(found) => found,
        Err(error) => return Ok(Err(error)),
    };
    match socket.kind {
        SocketType::Stream | SocketType::SeqPacket => {
            socket.connect_to_listener(&target, lease.nonblocking)
        }
        SocketType::Datagram => Ok(socket.connect_datagram(&target)),
        _ => Err(BrokerError::Internal),
    }
}

/// Accepts the oldest queued connection of a listening stream or
/// sequenced-packet socket.
///
/// The accepted socket starts with the status flags `flags`, which must be
/// within [`FileOpenFlags::STATUS`], and its reference publishes readiness
/// through `readiness_sink`. Fails with [`BrokerError::WouldBlock`] while no
/// connection is queued.
fn accept(
    process: &BrokerProcess,
    lease: &Lease,
    flags: FileOpenFlags,
    peer: Option<&mut dyn ReadBuffer>,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> Result<UnixSocketResult<(ObjectHandle, Option<FdPeer>)>> {
    let (rights, status) = creation_rights(process, flags)?;
    let listener = &lease.socket;
    if !listener.is_connection_oriented() {
        return Ok(Err(UnixSocketError::Unsupported));
    }
    let reference = process.reserve_object_reference(rights)?;
    let registration = ReadinessRegistration::new(reference.handle(), Arc::clone(readiness_sink));
    let (accepted, wakeups) = {
        let mut state = listener.state.lock();
        let Connection::Listening { backlog, .. } = &mut state.connection else {
            return Ok(Err(UnixSocketError::InvalidArgument));
        };
        let mut channel = listener.incoming.lock();
        let Some(accepted) = backlog.pop_front() else {
            // Linux reports a shut-down listener as invalid only to callers
            // that would otherwise wait.
            return if channel.is_shut() && !lease.nonblocking {
                Ok(Err(UnixSocketError::InvalidArgument))
            } else {
                Err(BrokerError::would_block(lease.nonblocking))
            };
        };
        accepted.unaccepted.store(false, Ordering::SeqCst);
        listener
            .sockets
            .refund(&listener.quota, CONNECTION_OVERHEAD);
        // Sockets waiting for room in the backlog retry.
        (accepted, channel.wake())
    };
    wakeups.wake();
    let object = UnixSocketObject::from_socket(accepted, status);
    let peer = if let Some(peer) = peer {
        let name = name(&object.socket, true).map_err(|_| BrokerError::Internal)?;
        Some(FdPeer::Unix(write_name(peer, 0, &name)?))
    } else {
        None
    };
    object.watch(&registration)?;
    let handle =
        reference.commit_with_readiness(ObjectEntry::UnixSocket(object), Some(registration))?;
    Ok(Ok((handle, peer)))
}

/// Sends bytes from the start of `data` from a Unix socket, to `address` if
/// given or otherwise to its connected peer, and returns how many were sent.
///
/// A stream socket sends as many bytes as its peer has room for. A datagram
/// socket sends `data` as one datagram. A sequenced-packet socket sends
/// `data` as one record to its peer, ignoring `address` like Linux. Fails
/// with [`BrokerError::WouldBlock`] while the receiving socket is full.
///
/// The sent data carries the objects in `carrying`, which keeps those not
/// yet sent.
fn send(
    process: &BrokerTask<'_>,
    lease: &Lease,
    address: Option<&UnixSocketName>,
    carrying: &mut Carrying,
    data: &dyn WriteBuffer,
    user: FileUser,
    nonblocking: bool,
) -> Result<UnixSocketResult<usize>> {
    let nonblocking = nonblocking || lease.nonblocking;
    let socket = &lease.socket;
    let result = match socket.kind {
        SocketType::Stream => socket.send_stream(address.is_some(), data, carrying, nonblocking),
        SocketType::Datagram => {
            // The node stays open until the send finishes, as for `connect`.
            let (target, _node) = match address {
                Some(address) => {
                    match find_bound(process, &socket.sockets, address, user, socket.kind)? {
                        Ok((target, node)) => (Some(target), node),
                        Err(error) => return Ok(Err(error)),
                    }
                }
                None => (None, None),
            };
            socket.send_datagram(target, data, carrying, nonblocking)
        }
        SocketType::SeqPacket => socket.send_record(data, carrying, nonblocking),
        _ => Err(BrokerError::Internal),
    };
    socket.sockets.collect_after_queuing();
    result
}

/// What a receive from a Unix socket got.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct UnixSocketReceive {
    /// Number of bytes received into the start of the caller's buffer.
    pub received: usize,
    /// Length of the whole datagram or record, or `received` for a stream
    /// socket.
    pub length: usize,
    /// Name of the sending socket, if requested.
    pub source: Option<UnixSocketName>,
}

/// Receives bytes from a Unix socket into the start of `output`, leaving them
/// queued if `options.peek` is set and returning the sender's name if
/// `options.source` is set.
///
/// A stream socket receives queued bytes. A datagram or sequenced-packet
/// socket receives one datagram or record, discarding the bytes beyond
/// `output`'s length unless peeking. Receiving no bytes with zero length into
/// a nonempty `output` means an empty datagram or record arrived, or no more
/// data can arrive. Fails with [`BrokerError::WouldBlock`] while nothing is
/// queued.
///
/// If `options.nonblocking` is set, the receive acts as for a non-blocking
/// socket: it fails with [`BrokerError::NonBlockingWouldBlock`], and, as in
/// Linux, a datagram socket whose receive direction is shut down fails
/// instead of reporting the end of data, while a sequenced-packet socket
/// still reports it.
///
/// The objects the received data carried come back as a [`Delivery`] for the
/// caller to install.
fn receive(
    lease: &Lease,
    output: &mut dyn ReadBuffer,
    options: ReceiveOptions,
) -> Result<UnixSocketResult<(UnixSocketReceive, Delivery)>> {
    let socket = &lease.socket;
    let ReceiveOptions {
        peek,
        source,
        nonblocking,
        ..
    } = options;
    let nonblocking = nonblocking || lease.nonblocking;
    match socket.kind {
        SocketType::Stream => socket.receive_stream(output, peek, source, nonblocking),
        SocketType::Datagram => socket.receive_datagram(output, peek, source, nonblocking),
        SocketType::SeqPacket => socket.receive_record(output, peek, source, nonblocking),
        _ => Err(BrokerError::Internal),
    }
}

/// Shuts down one or both directions of a Unix socket.
///
/// Shutting down a direction of a connected stream or sequenced-packet
/// socket also shuts down the opposite direction of its peer.
fn shutdown(socket: &Arc<Socket>, mode: ShutdownMode) -> Result<()> {
    let (read, write) = match mode {
        ShutdownMode::Read => (true, false),
        ShutdownMode::Write => (false, true),
        ShutdownMode::Both => (true, true),
        _ => return Err(BrokerError::UnsupportedOperation),
    };
    let (peer, wakeups) = socket.shut_down(read, write);
    wakeups.wake();
    socket.publish();
    if let Some(peer) = peer {
        let (_, wakeups) = peer.shut_down(write, read);
        wakeups.wake();
        peer.publish();
    }
    Ok(())
}

fn name(socket: &Socket, peer: bool) -> UnixSocketResult<UnixSocketName> {
    let state = socket.state.lock();
    if !peer {
        return Ok(state.name.clone());
    }
    match &state.connection {
        Connection::Connected { peer_name, .. } => Ok(peer_name.clone()),
        Connection::None | Connection::Listening { .. } => Err(UnixSocketError::NotConnected),
    }
}

/// Returns the rights and status flags of a new socket with the status flags
/// `flags`.
fn creation_rights(
    process: &BrokerProcess,
    flags: FileOpenFlags,
) -> Result<(ObjectRights, StatusFlags)> {
    let status = StatusFlags::new(flags)?;
    let rights = process
        .core
        .policy
        .principal_object_rights(process.caller_credential)?;
    Ok((rights, status))
}

/// Finds the `socket_type` socket bound to `address`, checking `user`'s write
/// permission on its path first, as Linux does, unless the backend checks
/// permissions itself. The path's node is returned open, as by [`lookup`].
fn find_bound(
    process: &BrokerTask<'_>,
    sockets: &UnixSockets,
    address: &UnixSocketName,
    user: FileUser,
    socket_type: SocketType,
) -> Result<UnixSocketResult<(Arc<Socket>, Option<File>)>> {
    let (key, node) = match lookup(process, address, user, socket_type)? {
        Ok(found) => found,
        Err(error) => return Ok(Err(error)),
    };
    // `lookup`'s path-only open copies no node up an overlay, but checks
    // nothing, so write permission is checked against the status here.
    if let Some((file, status)) = &node
        && !file.permissions_by_backend()
    {
        let write = if user.user == status.owner.user {
            FileMode::WUSR
        } else if user.group == status.owner.group {
            FileMode::WGRP
        } else {
            FileMode::WOTH
        };
        if !status.mode.contains(write) {
            return Ok(Err(UnixSocketError::File(FileError::AccessNotAllowed)));
        }
    }
    let Some(target) = sockets.holder(&key) else {
        return Ok(Err(UnixSocketError::ConnectionRefused));
    };
    if target.kind != socket_type {
        return Ok(Err(UnixSocketError::WrongType));
    }
    Ok(Ok((target, node.map(|(file, _)| file))))
}

/// A path's node, held open, and its status.
type PathNode = (File, FileStatus);

/// Resolves `address` to the key of the name a `socket_type` socket bound to
/// it holds.
///
/// A path resolves to its node, which is returned open, with its status, so
/// callers keep its key from naming another node while they use it.
fn lookup(
    process: &BrokerTask<'_>,
    address: &UnixSocketName,
    user: FileUser,
    socket_type: SocketType,
) -> Result<UnixSocketResult<(NameKey, Option<PathNode>)>> {
    let path = match address {
        UnixSocketName::Path(path) => match core::str::from_utf8(path) {
            Ok(path) => path,
            Err(_) => return Ok(Err(UnixSocketError::InvalidArgument)),
        },
        UnixSocketName::Abstract(bytes) => {
            return Ok(Ok((NameKey::Abstract(socket_type, bytes.clone()), None)));
        }
        UnixSocketName::Unnamed => return Ok(Err(UnixSocketError::InvalidArgument)),
    };
    let (file, status) = match crate::fs::open_without_reference(
        process,
        if path.starts_with('/') {
            PathAnchor::None
        } else {
            PathAnchor::Cwd(process.selector())
        },
        path,
        user,
        FileAccessMode::ReadOnly,
        FileOpenFlags::PATH,
        FileMode::empty(),
    )? {
        Ok(opened) => opened,
        Err(error) => return Ok(Err(UnixSocketError::File(error))),
    };
    let key = NameKey::of_node(&file, status.node_info);
    Ok(Ok((key, Some((file, status)))))
}

impl ObjectEntry {
    fn as_unix_socket(&self) -> Result<&UnixSocketObject> {
        match self {
            Self::UnixSocket(socket) => Ok(socket),
            _ => Err(BrokerError::InvalidRights),
        }
    }
}

/// One Unix socket's open state, which its references share.
pub(crate) struct UnixSocketObject {
    socket: Arc<Socket>,
    status: StatusFlags,
}

impl UnixSocketObject {
    /// Creates a new unnamed, unconnected `socket_type` socket.
    fn new(process: &BrokerProcess, socket_type: SocketType, status: StatusFlags) -> Result<Self> {
        if !matches!(
            socket_type,
            SocketType::Stream | SocketType::Datagram | SocketType::SeqPacket
        ) {
            return Err(BrokerError::UnsupportedOperation);
        }
        let socket = Socket::new(
            socket_type,
            Arc::clone(&process.core.unix_sockets),
            Arc::clone(&process.unix_socket_bytes),
            UnixSocketName::Unnamed,
            Connection::None,
        );
        Ok(Self::from_socket(Arc::new(socket), status))
    }

    /// Takes ownership of `socket`, which closes once the object drops.
    fn from_socket(socket: Arc<Socket>, status: StatusFlags) -> Self {
        Self { socket, status }
    }

    /// Publishes this socket's readiness changes through `registration`
    /// until every clone of `registration` drops.
    pub(crate) fn watch(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.socket.watchers.lock().watch(registration)
    }

    pub(crate) fn readiness(&self) -> ReadinessFlags {
        self.socket.readiness()
    }

    /// Returns the socket's type.
    pub(crate) fn socket_type(&self) -> SocketType {
        self.socket.kind
    }

    /// Returns the socket's access mode and status flags.
    pub(crate) fn get_status_flags(&self) -> FileStatusFlags {
        self.status.get(FileAccessMode::ReadWrite)
    }

    /// Changes the status flags in `mask` to their values in `flags`.
    pub(crate) fn set_status_flags(&mut self, mask: FileOpenFlags, flags: FileOpenFlags) {
        self.status.set(mask, flags);
    }
}

impl Drop for UnixSocketObject {
    fn drop(&mut self) {
        self.socket.close();
    }
}

/// A socket selected by an open file, with its status sampled for this attempt.
struct Lease {
    socket: Arc<Socket>,
    nonblocking: bool,
}

impl Lease {
    fn new(file: &OpenFile, rights: ObjectRights) -> Result<Self> {
        file.require(rights)?;
        if file.offset.is_some() {
            return Err(BrokerError::InvalidArgument);
        }
        let entry = file.object.read();
        let socket = entry.as_unix_socket()?;
        Ok(Self {
            socket: Arc::clone(&socket.socket),
            nonblocking: socket.status.nonblocking(),
        })
    }
}

/// A process's hold on a Unix socket, through a reference or an open file,
/// which keeps the socket from being garbage while it lasts.
///
/// Other clones of a socket's object, such as those a readiness check takes,
/// do not hold it, so the collector disregards them.
pub(crate) struct SocketHold(Arc<Socket>);

impl SocketHold {
    /// Holds the socket `entry` is, if it is one.
    pub(crate) fn new(entry: &ObjectEntry) -> Option<Self> {
        match entry {
            ObjectEntry::UnixSocket(socket) => Some(Self::of(&socket.socket)),
            _ => None,
        }
    }

    fn of(socket: &Arc<Socket>) -> Self {
        socket.holders.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(socket))
    }

    /// Returns another hold on the same socket.
    pub(crate) fn duplicate(&self) -> Self {
        Self::of(&self.0)
    }
}

impl Drop for SocketHold {
    fn drop(&mut self) {
        // The last hold on a carried socket leaves it reached only by
        // messages, which may be garbage.
        if self.0.holders.fetch_sub(1, Ordering::SeqCst) == 1
            && self.0.carried.load(Ordering::SeqCst) != 0
        {
            self.0.sockets.collect_possible_garbage();
        }
    }
}

/// The Unix sockets of a broker: the names they hold, the charge for the
/// data queued in them, and the sockets messages carry.
pub(crate) struct UnixSockets {
    /// Socket holding each bound name.
    names: RwLock<HashMap<NameKey, Weak<Socket>>>,
    /// Sockets that messages carry, whether queued, being sent, or being
    /// received. Every carried socket joins and leaves flight under this
    /// lock, which the collector holds throughout.
    in_flight: Mutex<InFlight>,
    /// Nonzero while messages queued for carried sockets may carry sockets
    /// themselves, which garbage needs. Each such queuing changes it, so a
    /// collection that found none clears it only if none raced it.
    cyclic: AtomicUsize,
    /// Whether a queuing moved a socket that nothing holds into a carried
    /// socket's queue, after which a sender must collect.
    recheck: AtomicBool,
    /// Bytes charged for data queued in every socket. Processes' charges
    /// change only under this lock too, so a charge commits both or neither.
    queued: Mutex<usize>,
    max_queued: usize,
    max_queued_per_process: usize,
    /// Number of references that queued messages carry.
    references: AtomicUsize,
    max_references: usize,
    max_references_per_process: usize,
}

impl UnixSockets {
    pub(crate) fn new(limits: &BrokerCoreLimits) -> Self {
        Self {
            names: RwLock::new(HashMap::new()),
            in_flight: Mutex::new(InFlight::default()),
            cyclic: AtomicUsize::new(0),
            recheck: AtomicBool::new(false),
            queued: Mutex::new(0),
            max_queued: limits.max_total_unix_socket_bytes,
            max_queued_per_process: limits.max_unix_socket_bytes_per_process,
            references: AtomicUsize::new(0),
            max_references: limits.max_references,
            max_references_per_process: limits.max_references_per_process,
        }
    }

    /// Returns the socket holding the name `key`, if any.
    fn holder(&self, key: &NameKey) -> Option<Arc<Socket>> {
        self.names.read().get(key).and_then(Weak::upgrade)
    }

    /// Releases the name `key` if `socket` still holds it.
    fn unregister(&self, key: &NameKey, socket: &Socket) {
        let mut names = self.names.write();
        if names
            .get(key)
            .is_some_and(|holder| core::ptr::eq(holder.as_ptr(), socket))
        {
            names.remove(key);
        }
    }

    /// Charges `bytes` of newly queued data, to the process quota `quota`
    /// among others.
    fn charge(&self, quota: &AtomicUsize, bytes: usize) -> Result<()> {
        let mut queued = self.queued.lock();
        let total = queued
            .checked_add(bytes)
            .filter(|total| *total <= self.max_queued)
            .ok_or(BrokerError::ResourceExhausted)?;
        let charged = quota
            .load(Ordering::Relaxed)
            .checked_add(bytes)
            .filter(|charged| *charged <= self.max_queued_per_process)
            .ok_or(BrokerError::ResourceExhausted)?;
        quota.store(charged, Ordering::Relaxed);
        *queued = total;
        Ok(())
    }

    /// Waits for a running collection to finish.
    fn synchronize_with_collector(&self) {
        drop(self.in_flight.lock());
    }

    /// Notes that messages carrying `objects` were queued for `receiver`,
    /// which may close a cycle of carried sockets if the messages carry a
    /// socket and `receiver` is carried itself or reached only through its
    /// listener's backlog.
    ///
    /// Called with `receiver`'s incoming channel locked, so a collection
    /// either sees the queued messages or ran before the check here.
    fn note_queued(&self, receiver: &Socket, objects: &[InFlightObject]) {
        if objects.iter().any(InFlightObject::is_socket)
            && (receiver.carried.load(Ordering::SeqCst) != 0
                || receiver.unaccepted.load(Ordering::SeqCst))
        {
            self.cyclic.fetch_add(1, Ordering::SeqCst);
            // A socket whose last hold went while the send carried it was
            // live then only through the send.
            if objects.iter().any(|object| {
                object
                    .socket
                    .as_ref()
                    .is_some_and(|socket| socket.holders.load(Ordering::SeqCst) == 0)
            }) {
                self.recheck.store(true, Ordering::SeqCst);
            }
        }
    }

    /// Collects the garbage a queuing may have left, once the sender holds no
    /// lock.
    fn collect_after_queuing(&self) {
        if self.recheck.swap(false, Ordering::SeqCst) {
            self.collect_possible_garbage();
        }
    }

    /// Reclaims garbage even if none was noted since the last collection,
    /// while queued messages may carry sockets in a cycle.
    pub(crate) fn collect_possible_garbage(&self) {
        if self.cyclic.load(Ordering::SeqCst) != 0 {
            self.in_flight.lock().maybe_garbage = true;
            self.collect_garbage();
        }
    }

    /// Reclaims the carried sockets that only messages queued in such sockets
    /// reach, discarding the messages queued for them, if garbage may have
    /// been left since the last collection and queued messages may carry
    /// sockets in a cycle.
    ///
    /// Like Linux's collector, this finds the carried sockets that no process
    /// holds, and keeps those that messages queued in other sockets reach,
    /// directly or through such sockets. The rest are garbage: no process can
    /// receive from them, since receiving needs a hold that only a receive
    /// from one of them could give. Discarding their messages drops the
    /// carried references that keep them alive.
    ///
    /// Carried sockets join and leave flight only under the registry lock,
    /// held throughout. A receive takes a carried reference out of a queue
    /// before it stops counting it, so the reference keeps its socket live
    /// meanwhile, and a peek that gives a process a reference to a carried
    /// socket first waits for the lock. The sockets this finds thus stay
    /// unreachable while it runs.
    fn collect_garbage(&self) {
        let generation = self.cyclic.load(Ordering::SeqCst);
        if generation == 0 {
            return;
        }
        // Declared before the lock, so they drop after it is released, since
        // dropping them may close sockets.
        let mut candidates = HashMap::new();
        let mut discarded = Vec::new();
        let mut held = Vec::new();
        let mut wakeups = Vec::new();
        {
            let mut in_flight = self.in_flight.lock();
            if !core::mem::take(&mut in_flight.maybe_garbage) {
                return;
            }
            match purge_garbage(
                &in_flight,
                &mut candidates,
                &mut discarded,
                &mut wakeups,
                &mut held,
            ) {
                Ok(true) => {}
                Ok(false) => {
                    // A queuing that raced the search changed the generation,
                    // so it keeps its cycle noted.
                    let _ = self.cyclic.compare_exchange(
                        generation,
                        0,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }
                // A later collection retries what this one could not finish.
                Err(_) => in_flight.maybe_garbage = true,
            }
        }
        for wakeups in wakeups {
            wakeups.wake();
        }
        let mut teardown = Teardown::default();
        for queue in discarded {
            teardown.discard(queue);
        }
        let _ = teardown.run();
        drop(candidates);
        drop(held);
    }

    /// Releases the charge for `bytes` of dequeued data.
    fn refund(&self, quota: &AtomicUsize, bytes: usize) {
        let mut queued = self.queued.lock();
        let charged = quota
            .load(Ordering::Relaxed)
            .checked_sub(bytes)
            .expect("a process's Unix socket charge must cover its sockets'");
        quota.store(charged, Ordering::Relaxed);
        *queued = queued
            .checked_sub(bytes)
            .expect("the broker's Unix socket charge must cover every socket's");
    }
}

/// Purges the garbage among the carried sockets of `in_flight`, examining
/// them as `candidates`, adding the discarded data to `discarded`, the
/// senders to wake to `wakeups`, and the backlogs examined to `held`, and
/// returns whether any carried socket's messages carry a socket.
fn purge_garbage(
    in_flight: &InFlight,
    candidates: &mut HashMap<usize, Candidate>,
    discarded: &mut Vec<Queue>,
    wakeups: &mut Vec<Wakeups<Socket>>,
    held: &mut Vec<Arc<Socket>>,
) -> Result<bool> {
    candidates
        .try_reserve(in_flight.sockets.len())
        .map_err(|_| BrokerError::OutOfMemory)?;
    for (&key, carried) in &in_flight.sockets {
        let count = carried.socket.carried.load(Ordering::SeqCst);
        if carried.socket.holders.load(Ordering::SeqCst) == 0 {
            candidates.insert(
                key,
                Candidate {
                    socket: Arc::clone(&carried.socket),
                    carried: count,
                    internal: 0,
                    children: Vec::new(),
                    live: false,
                },
            );
        }
    }
    let mut nested = false;
    for (key, carried) in &in_flight.sockets {
        let candidate = candidates.contains_key(key);
        if !candidate && nested {
            continue;
        }
        let mut children = Vec::new();
        carried.socket.carried_socket_keys(&mut children, held)?;
        nested |= !children.is_empty();
        if !candidate {
            continue;
        }
        for child in &children {
            if let Some(child) = candidates.get_mut(child) {
                child.internal += 1;
            }
        }
        if let Some(candidate) = candidates.get_mut(key) {
            candidate.children = children;
        }
    }
    // Sockets that a message queued elsewhere carries are live, and so is
    // every socket a live socket's messages carry. Each socket joins `live`
    // at most once, so it never reallocates.
    let mut live = Vec::new();
    live.try_reserve_exact(candidates.len())
        .map_err(|_| BrokerError::OutOfMemory)?;
    for (key, candidate) in candidates.iter_mut() {
        if candidate.internal < candidate.carried {
            candidate.live = true;
            live.push(*key);
        }
    }
    while let Some(key) = live.pop() {
        let Some(candidate) = candidates.get_mut(&key) else {
            continue;
        };
        for child in core::mem::take(&mut candidate.children) {
            if let Some(child_candidate) = candidates.get_mut(&child)
                && !child_candidate.live
            {
                child_candidate.live = true;
                live.push(child);
            }
        }
    }
    for candidate in candidates.values().filter(|candidate| !candidate.live) {
        candidate.socket.purge_all(discarded, wakeups, held)?;
    }
    Ok(nested)
}

/// The sockets that messages carry, keyed by their objects'
/// addresses.
#[derive(Default)]
struct InFlight {
    sockets: HashMap<usize, CarriedSocket>,
    /// Whether garbage may have been left since the last collection.
    maybe_garbage: bool,
}

/// A socket that messages carry, as many times as its
/// [`Socket::carried`] counts.
struct CarriedSocket {
    /// The socket's object, kept allocated so its key stays unique.
    _object: Weak<RwLock<ObjectEntry>>,
    socket: Arc<Socket>,
}

/// A carried socket the collector examines.
struct Candidate {
    socket: Arc<Socket>,
    /// Number of carried references to it.
    carried: usize,
    /// Number of those that candidates' messages, including its own, hold.
    internal: usize,
    /// Keys of the carried sockets this socket's messages carry.
    children: Vec<usize>,
    live: bool,
}

struct InFlightObject {
    object: Arc<RwLock<ObjectEntry>>,
    rights: ObjectRights,
    /// The socket the object is, counted in flight, if it is a Unix socket.
    socket: Option<Arc<Socket>>,
    _charge: InFlightCharge,
}

impl InFlightObject {
    /// Puts a reference with `rights` to `object` in flight under `charge`,
    /// counting it as carrying `socket` if it is that Unix socket.
    fn new(
        object: Arc<RwLock<ObjectEntry>>,
        rights: ObjectRights,
        socket: Option<Arc<Socket>>,
        charge: InFlightCharge,
    ) -> Result<Self> {
        if let Some(socket) = &socket {
            let mut in_flight = socket.sockets.in_flight.lock();
            in_flight
                .sockets
                .try_reserve(1)
                .map_err(|_| BrokerError::OutOfMemory)?;
            in_flight
                .sockets
                .entry(key_of(&object))
                .or_insert_with(|| CarriedSocket {
                    _object: Arc::downgrade(&object),
                    socket: Arc::clone(socket),
                });
            socket.carried.fetch_add(1, Ordering::SeqCst);
        }
        Ok(Self {
            object,
            rights,
            socket,
            _charge: charge,
        })
    }

    fn is_socket(&self) -> bool {
        self.socket.is_some()
    }

    fn socket_key(&self) -> Option<usize> {
        self.is_socket().then(|| key_of(&self.object))
    }

    /// Returns another reference to the object, which stays in flight.
    fn duplicate(&self) -> (Arc<RwLock<ObjectEntry>>, ObjectRights) {
        (Arc::clone(&self.object), self.rights)
    }

    /// Takes the reference out of flight once its receiver holds its own,
    /// returning whether that hold went first, leaving possible garbage.
    fn land(mut self) -> bool {
        self.stop_counting(false)
    }

    /// Takes the reference out of flight to discard it.
    fn discard(mut self) -> Arc<RwLock<ObjectEntry>> {
        let _ = self.stop_counting(true);
        Arc::clone(&self.object)
    }

    /// Stops counting the reference in flight, noting that the carried socket
    /// may have become garbage if `discarded` or if nothing holds it while
    /// other messages still carry it, and returns whether it noted that.
    fn stop_counting(&mut self, discarded: bool) -> bool {
        let Some(socket) = self.socket.take() else {
            return false;
        };
        let mut in_flight = socket.sockets.in_flight.lock();
        let remaining = socket.carried.fetch_sub(1, Ordering::SeqCst) - 1;
        let removed = (remaining == 0).then(|| {
            in_flight
                .sockets
                .remove(&key_of(&self.object))
                .expect("a carried socket stays registered while in flight")
        });
        let maybe_garbage =
            discarded || (remaining != 0 && socket.holders.load(Ordering::SeqCst) == 0);
        in_flight.maybe_garbage |= maybe_garbage;
        drop(in_flight);
        drop(removed);
        maybe_garbage
    }
}

impl Drop for InFlightObject {
    fn drop(&mut self) {
        let _ = self.stop_counting(true);
    }
}

/// Returns the key of the carried socket whose object is `object`.
fn key_of(object: &Arc<RwLock<ObjectEntry>>) -> usize {
    Arc::as_ptr(object).addr()
}

/// One reference in flight, counted against the broker's and its sender's
/// limits until this drops.
struct InFlightCharge {
    registry: Arc<UnixSockets>,
    sender: Arc<AtomicUsize>,
}

impl InFlightCharge {
    /// Counts one more reference in flight from the process whose count is
    /// `sender`, or returns `None` if that exceeds either limit.
    fn new(registry: &Arc<UnixSockets>, sender: &Arc<AtomicUsize>) -> Option<Self> {
        let count = |counter: &AtomicUsize, limit: usize| {
            counter
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                    count.checked_add(1).filter(|count| *count <= limit)
                })
                .is_ok()
        };
        if !count(&registry.references, registry.max_references) {
            return None;
        }
        if !count(sender, registry.max_references_per_process) {
            registry.references.fetch_sub(1, Ordering::Relaxed);
            return None;
        }
        Some(Self {
            registry: Arc::clone(registry),
            sender: Arc::clone(sender),
        })
    }
}

impl Drop for InFlightCharge {
    fn drop(&mut self) {
        self.registry.references.fetch_sub(1, Ordering::Relaxed);
        self.sender.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The objects a send carries.
#[derive(Default)]
pub(crate) struct Carrying {
    objects: Vec<InFlightObject>,
}

impl Carrying {
    /// Puts the objects `fds` refer to in flight, or fails with
    /// [`UnixSocketError::TooManyReferences`] if that exceeds the references
    /// in flight `process` may send.
    fn new(process: &BrokerTask<'_>, fds: &[GuestFd]) -> Result<UnixSocketResult<Self>> {
        let mut carrying = Self::default();
        carrying
            .objects
            .try_reserve_exact(fds.len())
            .map_err(|_| BrokerError::OutOfMemory)?;
        let mut collected = false;
        for &fd in fds {
            // The open file holds a socket until it is counted in flight.
            let file = process.fd_open_file(fd)?;
            let (object, rights) = (Arc::clone(&file.object), file.rights());
            let socket = {
                let entry = object.read();
                if !entry.is_duplicable() {
                    return Err(BrokerError::UnsupportedOperation);
                }
                match &*entry {
                    ObjectEntry::UnixSocket(socket) => Some(Arc::clone(&socket.socket)),
                    _ => None,
                }
            };
            let registry = &process.core.unix_sockets;
            let sender = &process.unix_socket_references;
            let charge = match InFlightCharge::new(registry, sender) {
                Some(charge) => charge,
                None if !collected => {
                    // Garbage may hold the references the limits count.
                    collected = true;
                    registry.collect_possible_garbage();
                    match InFlightCharge::new(registry, sender) {
                        Some(charge) => charge,
                        None => return Ok(Err(UnixSocketError::TooManyReferences)),
                    }
                }
                None => return Ok(Err(UnixSocketError::TooManyReferences)),
            };
            carrying
                .objects
                .push(InFlightObject::new(object, rights, socket, charge)?);
            drop(file);
        }
        Ok(Ok(carrying))
    }

    fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Returns the bytes charged for queuing the objects.
    fn charge(&self) -> usize {
        self.objects.len() * OBJECT_OVERHEAD
    }

    fn take(&mut self) -> Vec<InFlightObject> {
        core::mem::take(&mut self.objects)
    }
}

impl Drop for Carrying {
    fn drop(&mut self) {
        // A send that failed or was abandoned released the sockets it
        // carried, which may have been all that reached them.
        let registry = self.objects.iter().find_map(|object| {
            object
                .socket
                .as_ref()
                .map(|socket| Arc::clone(&socket.sockets))
        });
        self.objects.clear();
        if let Some(registry) = registry {
            registry.collect_garbage();
        }
    }
}

#[derive(Default)]
struct Teardown {
    sockets: Vec<Arc<Socket>>,
    objects: Vec<Arc<RwLock<ObjectEntry>>>,
    /// Whether a discarded message carried a socket.
    discarded_sockets: bool,
}

impl Teardown {
    /// Releases the objects the messages of `queue`, which no socket holds
    /// any more, carry.
    fn discard(&mut self, queue: Queue) {
        for object in queue.into_objects() {
            self.discarded_sockets |= object.is_socket();
            self.objects.push(object.discard());
        }
    }

    /// Tears down the sockets and releases the objects, returning whether a
    /// discarded message carried a socket.
    fn run(mut self) -> bool {
        loop {
            if let Some(socket) = self.sockets.pop() {
                socket.close_into(&mut self);
            } else if let Some(object) = self.objects.pop() {
                if let Ok(object) = Arc::try_unwrap(object)
                    && let ObjectEntry::UnixSocket(socket) = object.into_inner()
                {
                    // Its drop then finds it closed.
                    socket.socket.close_into(&mut self);
                }
            } else {
                return self.discarded_sockets;
            }
        }
    }
}

#[derive(Default)]
enum Delivery {
    #[default]
    None,
    /// Objects taken from the queue.
    Taken(Vec<InFlightObject>),
    /// Objects left in the queue by a peek, and whether any is a socket.
    Peeked(Vec<(Arc<RwLock<ObjectEntry>>, ObjectRights)>, bool),
}

impl Delivery {
    /// Delivers references to `objects`, which a peek leaves queued.
    fn peek(objects: &[InFlightObject]) -> Self {
        if objects.is_empty() {
            Self::None
        } else {
            Self::Peeked(
                objects.iter().map(InFlightObject::duplicate).collect(),
                objects.iter().any(InFlightObject::is_socket),
            )
        }
    }

    /// Delivers `objects`, taken from the queue.
    fn take(objects: Vec<InFlightObject>) -> Self {
        if objects.is_empty() {
            Self::None
        } else {
            Self::Taken(objects)
        }
    }

    /// Installs directly into the receiver's table. Once one descriptor cannot be
    /// installed, Linux discards the rest and reports truncation.
    fn install(
        self,
        process: &BrokerTask<'_>,
        options: ReceiveOptions,
        allowed: ObjectRights,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> (Vec<ReceivedFd>, bool) {
        let give = |object: Arc<RwLock<ObjectEntry>>, rights: ObjectRights| {
            let rights = rights & allowed;
            if rights.is_empty() {
                return None;
            }
            let kind = object.read().transferred_fd_kind()?;
            let pending = process.reserve_fds::<1>(options.cloexec).ok()?;
            let handle = process
                .create_object_reference_with_rights(object, rights)
                .ok()?;
            let ([fd], installed) = pending
                .install(process, process, [(handle, kind)], readiness)
                .ok()?;
            Some(ReceivedFd { fd, installed })
        };
        let mut installed = Vec::new();
        let count = match &self {
            Self::None => 0,
            Self::Taken(objects) => objects.len(),
            Self::Peeked(objects, _) => objects.len(),
        };
        let taken = matches!(self, Self::Taken(_));
        let mut landed_garbage = false;
        let max = count.min(options.max_fds as usize);
        if installed.try_reserve_exact(max).is_ok() {
            match self {
                Self::None => (),
                Self::Taken(objects) => {
                    installed.extend(objects.into_iter().take(max).map_while(|entry| {
                        // `InFlightObject` stops counting a carried socket
                        // when it drops, so it hands out a duplicate and then
                        // lands.
                        let (object, rights) = entry.duplicate();
                        let given = give(object, rights)?;
                        landed_garbage |= entry.land();
                        Some(given)
                    }));
                }
                Self::Peeked(objects, sockets) => {
                    if sockets {
                        process.core.unix_sockets.synchronize_with_collector();
                    }
                    installed.extend(
                        objects
                            .into_iter()
                            .take(max)
                            .map_while(|(object, rights)| give(object, rights)),
                    );
                }
            }
        } else {
            drop(self);
        }
        let truncated = installed.len() < count;
        if (truncated && taken) || landed_garbage {
            // The references discarded on the way, or a hold closed before
            // its reference landed, may have left garbage, as noted.
            process.core.unix_sockets.collect_garbage();
        }
        (installed, truncated)
    }

    /// Releases objects that a plain read or failed receive cannot install.
    fn abandon(self, registry: &UnixSockets) {
        let taken = matches!(self, Self::Taken(_));
        drop(self);
        if taken {
            // The discarded references may have been all that reached a
            // carried socket, as their release noted.
            registry.collect_garbage();
        }
    }
}

/// Identity of a bound name.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum NameKey {
    /// The filesystem node a path name created.
    Node { dev: u64, ino: u64 },
    /// The node a path name created, by its backend's key for it (see
    /// `Backend::lock_key`).
    Backend(usize, u64),
    /// An abstract name, which sockets of each type hold separately like
    /// Linux.
    Abstract(SocketType, Vec<u8>),
}

impl NameKey {
    /// The name of `file`'s node, keyed as its `flock`s are: a backend's
    /// (device, inode) pairs may repeat across the host file systems it
    /// reaches, and one file may show under several devices, as through two
    /// mounts of its directory.
    fn of_node(file: &File, node: crate::fs::NodeInfo) -> Self {
        match file.lock_key() {
            Some((space, id)) => Self::Backend(space, id),
            None => Self::Node {
                dev: node.dev,
                ino: node.ino,
            },
        }
    }
}

/// One Unix socket.
///
/// Dropping a socket tears nothing down: [`Socket::close`] does once nothing
/// reaches the socket through a reference or a backlog, so temporary handles
/// to it may drop anywhere.
struct Socket {
    kind: SocketType,
    sockets: Arc<UnixSockets>,
    /// Quota of the process that created the socket, charged for the data
    /// queued for it and for its backlog.
    quota: Arc<AtomicUsize>,
    state: Mutex<State>,
    /// Data queued for the socket to receive. Its waiters are the sockets
    /// waiting for room in it, or in the socket's backlog.
    incoming: Channel<Queue, Socket>,
    /// Registrations that receive the socket's readiness. Their lock
    /// serializes publications, so the last one reflects the latest state.
    watchers: Mutex<ReadinessWatchers>,
    /// Number of references to the socket that messages carry, whether
    /// queued, being sent, or being received, which changes only under the
    /// registry lock.
    carried: AtomicUsize,
    /// Number of [`SocketHold`]s on the socket.
    holders: AtomicUsize,
    /// Whether the socket is a connection waiting in a listener's backlog,
    /// whose messages only that listener reaches.
    unaccepted: AtomicBool,
}

struct State {
    name: UnixSocketName,
    /// Whether a bind is creating the socket's path without holding the lock.
    binding: bool,
    name_key: Option<NameKey>,
    /// File created by binding to a path, held open so the node that
    /// identifies the name stays allocated.
    marker: Option<File>,
    options: SocketOptions,
    /// Whether the socket stopped sending. Its incoming channel is shut once
    /// it stops receiving.
    write_shut: bool,
    /// Whether the socket was torn down.
    closed: bool,
    connection: Connection,
}

enum Connection {
    None,
    Listening {
        /// Connected sockets not yet accepted.
        backlog: VecDeque<Arc<Socket>>,
        /// Backlog length beyond which connecting waits.
        limit: usize,
    },
    Connected {
        /// The peer, which a connection-oriented socket forgets once the peer
        /// closes.
        peer: Weak<Socket>,
        /// Name the peer had when the connection formed.
        peer_name: UnixSocketName,
    },
}

/// Data queued for a socket to receive.
#[derive(Default)]
struct Queue {
    /// Bytes queued for a stream socket.
    bytes: VecDeque<u8>,
    /// Stream position of the first byte of `bytes`.
    head: u64,
    /// Objects carried by the sends whose bytes `bytes` holds, in order, none
    /// of which has started being received.
    carried: VecDeque<StreamObjects>,
    /// Datagrams queued for a datagram socket, or records for a
    /// sequenced-packet socket.
    datagrams: VecDeque<Datagram>,
}

impl Queue {
    fn is_empty(&self) -> bool {
        self.bytes.is_empty() && self.datagrams.is_empty()
    }

    /// Returns the objects the queued messages carry.
    fn into_objects(self) -> impl Iterator<Item = InFlightObject> {
        let carried = self.carried.into_iter().flat_map(|carried| carried.objects);
        let datagrams = self
            .datagrams
            .into_iter()
            .flat_map(|datagram| datagram.objects);
        carried.chain(datagrams)
    }

    /// Calls `f` with every object the queued messages carry.
    fn for_each_object(&self, mut f: impl FnMut(&InFlightObject)) {
        let carried = self.carried.iter().flat_map(|carried| &carried.objects);
        let datagrams = self.datagrams.iter().flat_map(|datagram| &datagram.objects);
        carried.chain(datagrams).for_each(&mut f);
    }
}

/// The objects one stream send carried, with the stream positions of the
/// bytes it sent.
struct StreamObjects {
    start: u64,
    end: u64,
    objects: Vec<InFlightObject>,
}

struct Datagram {
    data: Vec<u8>,
    source: UnixSocketName,
    objects: Vec<InFlightObject>,
}

impl Datagram {
    /// Copies `data` into a datagram sent by the socket named `source`, which
    /// carries the objects of `carrying`.
    fn new(
        data: &dyn WriteBuffer,
        source: UnixSocketName,
        carrying: &mut Carrying,
    ) -> Result<Self> {
        let mut copy = Vec::new();
        copy.try_reserve_exact(data.len())
            .map_err(|_| BrokerError::OutOfMemory)?;
        copy.resize(data.len(), 0);
        data.copy_to_slice_at(0, &mut copy)?;
        Ok(Self {
            data: copy,
            source,
            objects: carrying.take(),
        })
    }

    fn charge(&self) -> usize {
        self.data.len() + DATAGRAM_OVERHEAD + self.objects.len() * OBJECT_OVERHEAD
    }
}

/// Returns whether `weak` refers to `socket`.
///
/// A weak reference keeps its allocation, so no other socket can take its
/// address while it exists.
fn refers_to(weak: &Weak<Socket>, socket: &Arc<Socket>) -> bool {
    core::ptr::eq(weak.as_ptr(), Arc::as_ptr(socket))
}

/// Locks the states of two different sockets in address order, so connects
/// in opposite directions cannot deadlock.
fn lock_both<'a>(
    first: &'a Socket,
    second: &'a Socket,
) -> (MutexGuard<'a, State>, MutexGuard<'a, State>) {
    if core::ptr::from_ref(first) < core::ptr::from_ref(second) {
        let first = first.state.lock();
        (first, second.state.lock())
    } else {
        let second = second.state.lock();
        (first.state.lock(), second)
    }
}

impl Waiter for Socket {
    fn wake(self: Arc<Self>) {
        self.publish();
    }
}

impl Socket {
    fn new(
        kind: SocketType,
        sockets: Arc<UnixSockets>,
        quota: Arc<AtomicUsize>,
        name: UnixSocketName,
        connection: Connection,
    ) -> Self {
        Self {
            kind,
            sockets,
            quota,
            state: Mutex::new(State {
                name,
                binding: false,
                name_key: None,
                marker: None,
                options: SocketOptions::default(),
                write_shut: false,
                closed: false,
                connection,
            }),
            incoming: Channel::new(Queue::default(), CAPACITY),
            watchers: Mutex::new(ReadinessWatchers::default()),
            carried: AtomicUsize::new(0),
            holders: AtomicUsize::new(0),
            unaccepted: AtomicBool::new(false),
        }
    }

    /// Publishes the socket's readiness after a change that may affect it.
    fn publish(self: &Arc<Self>) {
        let watchers = self.watchers.lock();
        watchers.publish(self.readiness());
    }

    /// Returns whether the socket must be connected to exchange data, as
    /// stream and sequenced-packet sockets must.
    fn is_connection_oriented(&self) -> bool {
        matches!(self.kind, SocketType::Stream | SocketType::SeqPacket)
    }

    /// Returns the readiness of the socket.
    ///
    /// A socket that cannot send because its peer is full starts waiting for
    /// the peer to drain, as Linux does when polled. If it cannot wait, it
    /// reports itself writable, so a send retries and reports the failure
    /// rather than waiting for a wakeup that never comes.
    fn readiness(self: &Arc<Self>) -> ReadinessFlags {
        let (write_shut, connection) = {
            let state = self.state.lock();
            let connection = match &state.connection {
                Connection::None => None,
                Connection::Listening { backlog, .. } => Some(Err(!backlog.is_empty())),
                Connection::Connected { peer, .. } => Some(Ok(peer.clone())),
            };
            (state.write_shut, connection)
        };
        let mut readiness = ReadinessFlags::default();
        {
            let channel = self.incoming.lock();
            if channel.is_shut() {
                readiness = readiness | ReadinessFlags::READ | ReadinessFlags::HANGUP;
                if write_shut {
                    readiness = readiness | ReadinessFlags::CLOSED;
                }
            }
            if !channel.queue.is_empty() {
                readiness = readiness | ReadinessFlags::READ;
            }
        }
        let peer = match connection {
            None => {
                if self.is_connection_oriented() {
                    readiness = readiness | ReadinessFlags::CLOSED;
                }
                None
            }
            Some(Err(pending)) => {
                if pending {
                    readiness = readiness | ReadinessFlags::READ;
                }
                return readiness;
            }
            Some(Ok(peer)) => peer.upgrade(),
        };
        if let Some(peer) = peer {
            let mut channel = peer.incoming.lock();
            if !channel.is_shut() && channel.room() == 0 && channel.wait(self).is_ok() {
                return readiness;
            }
        }
        readiness | ReadinessFlags::WRITE
    }

    /// Records that the socket holds the name `name` identified by `key`.
    fn register_name(
        self: &Arc<Self>,
        state: &mut State,
        key: NameKey,
        name: UnixSocketName,
    ) -> Result<UnixSocketResult<()>> {
        let mut names = self.sockets.names.write();
        if names.contains_key(&key) {
            return Ok(Err(UnixSocketError::AddressInUse));
        }
        names.try_reserve(1).map_err(|_| BrokerError::OutOfMemory)?;
        names.insert(key.clone(), Arc::downgrade(self));
        state.name = name;
        state.name_key = Some(key);
        Ok(Ok(()))
    }

    /// Queues a connection to `listener`, which accepts it as a new socket of
    /// this socket's type.
    fn connect_to_listener(
        self: &Arc<Self>,
        listener: &Arc<Socket>,
        nonblocking: bool,
    ) -> Result<UnixSocketResult<()>> {
        if Arc::ptr_eq(self, listener) {
            // A socket never listens while connecting.
            return Ok(Err(match self.state.lock().connection {
                Connection::None => UnixSocketError::ConnectionRefused,
                Connection::Connected { .. } => UnixSocketError::AlreadyConnected,
                Connection::Listening { .. } => UnixSocketError::InvalidArgument,
            }));
        }
        {
            let (mut state, mut listening) = lock_both(self, listener);
            // A closed listener is gone, as if its name were never found.
            if listening.closed {
                return Ok(Err(UnixSocketError::ConnectionRefused));
            }
            match state.connection {
                Connection::None => {}
                Connection::Connected { .. } => return Ok(Err(UnixSocketError::AlreadyConnected)),
                Connection::Listening { .. } => return Ok(Err(UnixSocketError::InvalidArgument)),
            }
            let listener_name = listening.name.clone();
            let Connection::Listening { backlog, limit } = &mut listening.connection else {
                return Ok(Err(UnixSocketError::ConnectionRefused));
            };
            {
                let mut channel = listener.incoming.lock();
                if channel.is_shut() {
                    return Ok(Err(UnixSocketError::ConnectionRefused));
                }
                if backlog.len() > *limit {
                    channel.wait(self)?;
                    return Err(BrokerError::would_block(nonblocking));
                }
            }
            backlog
                .try_reserve(1)
                .map_err(|_| BrokerError::OutOfMemory)?;
            self.sockets.charge(&listener.quota, CONNECTION_OVERHEAD)?;
            let server = Arc::new(Socket::new(
                self.kind,
                Arc::clone(&listener.sockets),
                Arc::clone(&listener.quota),
                listener_name.clone(),
                Connection::Connected {
                    peer: Arc::downgrade(self),
                    peer_name: state.name.clone(),
                },
            ));
            server.unaccepted.store(true, Ordering::SeqCst);
            state.connection = Connection::Connected {
                peer: Arc::downgrade(&server),
                peer_name: listener_name,
            };
            backlog.push_back(server);
        }
        listener.publish();
        self.publish();
        Ok(Ok(()))
    }

    fn connect_datagram(self: &Arc<Self>, target: &Arc<Socket>) -> UnixSocketResult<()> {
        // Both states stay locked from the check to the connection, like
        // Linux, so neither socket connects elsewhere meanwhile.
        let (wakeups, discarded) = if Arc::ptr_eq(self, target) {
            let mut state = self.state.lock();
            let peer_name = self.accept_peer(&state)?;
            self.set_datagram_peer(&mut state, target, peer_name)
        } else {
            let (mut state, target_state) = lock_both(self, target);
            let peer_name = self.accept_peer(&target_state)?;
            self.set_datagram_peer(&mut state, target, peer_name)
        };
        drop(discarded);
        self.sockets.collect_garbage();
        wakeups.wake();
        self.publish();
        Ok(())
    }

    /// Returns the name of the datagram socket whose state is `target` if it
    /// lets this socket connect to it.
    fn accept_peer(self: &Arc<Self>, target: &State) -> UnixSocketResult<UnixSocketName> {
        if target.closed {
            return Err(UnixSocketError::ConnectionRefused);
        }
        if let Connection::Connected { peer, .. } = &target.connection
            && !refers_to(peer, self)
        {
            return Err(UnixSocketError::NotPermitted);
        }
        Ok(target.name.clone())
    }

    /// Connects this datagram socket, whose state is `state`, to `target`
    /// named `peer_name`, returning the datagrams it discarded.
    fn set_datagram_peer(
        &self,
        state: &mut State,
        target: &Arc<Socket>,
        peer_name: UnixSocketName,
    ) -> (Wakeups<Socket>, Queue) {
        let previous = core::mem::replace(
            &mut state.connection,
            Connection::Connected {
                peer: Arc::downgrade(target),
                peer_name,
            },
        );
        let mut channel = self.incoming.lock();
        // Like Linux, connecting to another peer discards the queued
        // datagrams.
        let discarded = if matches!(
            &previous,
            Connection::Connected { peer, .. } if !refers_to(peer, target)
        ) {
            self.purge(&mut channel)
        } else {
            Queue::default()
        };
        // Senders waiting on this socket recheck whether it still accepts
        // their datagrams.
        (channel.wake(), discarded)
    }

    fn send_stream(
        self: &Arc<Self>,
        addressed: bool,
        data: &dyn WriteBuffer,
        carrying: &mut Carrying,
        nonblocking: bool,
    ) -> Result<UnixSocketResult<usize>> {
        let peer = {
            let state = self.state.lock();
            let Connection::Connected { peer, .. } = &state.connection else {
                return Ok(Err(if addressed {
                    UnixSocketError::Unsupported
                } else {
                    UnixSocketError::NotConnected
                }));
            };
            if addressed {
                return Ok(Err(UnixSocketError::AlreadyConnected));
            }
            if state.write_shut {
                return Ok(Err(UnixSocketError::BrokenPipe));
            }
            peer.clone()
        };
        if data.is_empty() {
            return Ok(Ok(0));
        }
        let Some(peer) = peer.upgrade() else {
            return Ok(Err(UnixSocketError::BrokenPipe));
        };
        let length = {
            let mut channel = peer.incoming.lock();
            if channel.is_shut() {
                return Ok(Err(UnixSocketError::BrokenPipe));
            }
            let room = channel.room();
            if room == 0 {
                channel.wait(self)?;
                return Err(BrokerError::would_block(nonblocking));
            }
            let length = room.min(data.len());
            let charge = length + carrying.charge();
            // Charging first keeps a rejected send from growing the queue.
            self.sockets.charge(&peer.quota, charge)?;
            if !carrying.is_empty() && channel.queue.carried.try_reserve(1).is_err() {
                self.sockets.refund(&peer.quota, charge);
                return Err(BrokerError::OutOfMemory);
            }
            if let Err(error) = append_to_queue(&mut channel.queue.bytes, length, data) {
                self.sockets.refund(&peer.quota, charge);
                return Err(error);
            }
            if !carrying.is_empty() {
                let end = channel.queue.head + channel.queue.bytes.len() as u64;
                let objects = carrying.take();
                self.sockets.note_queued(&peer, &objects);
                channel.queue.carried.push_back(StreamObjects {
                    start: end - length as u64,
                    end,
                    objects,
                });
            }
            channel.add(charge);
            length
        };
        peer.publish();
        Ok(Ok(length))
    }

    /// Sends `data` as one datagram to `target`, or to the connected peer if
    /// `target` is `None`.
    fn send_datagram(
        self: &Arc<Self>,
        target: Option<Arc<Socket>>,
        data: &dyn WriteBuffer,
        carrying: &mut Carrying,
        nonblocking: bool,
    ) -> Result<UnixSocketResult<usize>> {
        let (peer, write_shut, source) = {
            let state = self.state.lock();
            let peer = match &state.connection {
                Connection::Connected { peer, .. } => Some(peer.clone()),
                Connection::None | Connection::Listening { .. } => None,
            };
            (peer, state.write_shut, state.name.clone())
        };
        let (target, connected) = if let Some(target) = target {
            (target, false)
        } else {
            let Some(peer) = peer else {
                return Ok(Err(UnixSocketError::NotConnected));
            };
            // A closed peer may outlive its close while an operation holds
            // it.
            match peer.upgrade() {
                Some(peer) if !peer.state.lock().closed => (peer, true),
                _ => return Ok(self.disconnect_from(peer.as_ptr())),
            }
        };
        if data.len() > CAPACITY {
            return Ok(Err(UnixSocketError::MessageTooLarge));
        }
        if write_shut {
            return Ok(Err(UnixSocketError::BrokenPipe));
        }
        // Declared before the locks, so a datagram left unqueued drops after
        // them.
        let mut datagram = Some(Datagram::new(data, source, carrying)?);
        // The receiver's state stays locked while the datagram is queued, so
        // connecting it rejects other senders from then on, as in Linux.
        let closed = {
            let state = target.state.lock();
            if let Connection::Connected { peer, .. } = &state.connection
                && !refers_to(peer, self)
            {
                return Ok(Err(UnixSocketError::NotPermitted));
            }
            if state.closed {
                true
            } else {
                let mut channel = target.incoming.lock();
                if let Err(error) =
                    self.queue_datagram(&target, &mut channel, &mut datagram, nonblocking)?
                {
                    return Ok(Err(error));
                }
                false
            }
        };
        if closed {
            return Ok(if connected {
                self.disconnect_from(Arc::as_ptr(&target))
            } else {
                Err(UnixSocketError::ConnectionRefused)
            });
        }
        target.publish();
        Ok(Ok(data.len()))
    }

    /// Sends `data` as one record to the connected peer.
    fn send_record(
        self: &Arc<Self>,
        data: &dyn WriteBuffer,
        carrying: &mut Carrying,
        nonblocking: bool,
    ) -> Result<UnixSocketResult<usize>> {
        let (peer, write_shut, source) = {
            let state = self.state.lock();
            let Connection::Connected { peer, .. } = &state.connection else {
                return Ok(Err(UnixSocketError::NotConnected));
            };
            (peer.clone(), state.write_shut, state.name.clone())
        };
        if data.len() > CAPACITY {
            return Ok(Err(UnixSocketError::MessageTooLarge));
        }
        let Some(peer) = peer.upgrade().filter(|_| !write_shut) else {
            return Ok(Err(UnixSocketError::BrokenPipe));
        };
        // Declared before the lock, so a record left unqueued drops after it.
        let mut record = Some(Datagram::new(data, source, carrying)?);
        {
            let mut channel = peer.incoming.lock();
            if let Err(error) =
                self.queue_datagram(&peer, &mut channel, &mut record, nonblocking)?
            {
                return Ok(Err(error));
            }
        }
        peer.publish();
        Ok(Ok(data.len()))
    }

    /// Queues `datagram` in `channel`, the incoming channel of `receiver`,
    /// taking it only if queued, so callers drop it after their locks.
    ///
    /// A datagram may overrun the capacity, so a receiver that is not full
    /// accepts any datagram, as its readiness reports.
    fn queue_datagram(
        self: &Arc<Self>,
        receiver: &Socket,
        channel: &mut ChannelState<Queue, Socket>,
        datagram: &mut Option<Datagram>,
        nonblocking: bool,
    ) -> Result<UnixSocketResult<()>> {
        if channel.is_shut() {
            return Ok(Err(UnixSocketError::BrokenPipe));
        }
        if channel.room() == 0 {
            channel.wait(self)?;
            return Err(BrokerError::would_block(nonblocking));
        }
        let charge = datagram.as_ref().ok_or(BrokerError::Internal)?.charge();
        self.sockets.charge(&receiver.quota, charge)?;
        if channel.queue.datagrams.try_reserve(1).is_err() {
            self.sockets.refund(&receiver.quota, charge);
            return Err(BrokerError::OutOfMemory);
        }
        let datagram = datagram.take().ok_or(BrokerError::Internal)?;
        self.sockets.note_queued(receiver, &datagram.objects);
        channel.queue.datagrams.push_back(datagram);
        channel.add(charge);
        Ok(Ok(()))
    }

    /// Disconnects this datagram socket from `peer`, which closed, and
    /// refuses the send that found it closed. Like Linux, a send that raced
    /// a change of connection fails with a reset instead.
    fn disconnect_from(self: &Arc<Self>, peer: *const Socket) -> UnixSocketResult<usize> {
        let (wakeups, discarded) = {
            let mut state = self.state.lock();
            match &state.connection {
                Connection::Connected { peer: current, .. }
                    if core::ptr::eq(current.as_ptr(), peer) => {}
                _ => return Err(UnixSocketError::ConnectionReset),
            }
            state.connection = Connection::None;
            let mut channel = self.incoming.lock();
            // Like Linux, disconnecting from the closed peer discards the
            // queued datagrams.
            let discarded = self.purge(&mut channel);
            // Senders it rejected while connected retry.
            (channel.wake(), discarded)
        };
        drop(discarded);
        self.sockets.collect_garbage();
        wakeups.wake();
        self.publish();
        Err(UnixSocketError::ConnectionRefused)
    }

    fn receive_stream(
        &self,
        output: &mut dyn ReadBuffer,
        peek: bool,
        source: bool,
        nonblocking: bool,
    ) -> Result<UnixSocketResult<(UnixSocketReceive, Delivery)>> {
        let source = match &self.state.lock().connection {
            Connection::Connected { peer_name, .. } => source.then(|| peer_name.clone()),
            Connection::None | Connection::Listening { .. } => {
                return Ok(Err(UnixSocketError::InvalidArgument));
            }
        };
        let nothing = |source| {
            Ok(Ok((
                UnixSocketReceive {
                    source,
                    ..UnixSocketReceive::default()
                },
                Delivery::None,
            )))
        };
        if output.is_empty() {
            return nothing(source);
        }
        let (length, wakeups, delivery) = {
            let mut channel = self.incoming.lock();
            let queue = &mut channel.queue;
            if queue.bytes.is_empty() {
                return if channel.is_shut() {
                    nothing(source)
                } else {
                    Err(BrokerError::would_block(nonblocking))
                };
            }
            let mut length = output.len().min(queue.bytes.len());
            // Like Linux, a receive that reaches bytes sent with objects gets
            // the objects and stops after those bytes.
            let carried = queue
                .carried
                .front()
                .filter(|carried| carried.start < queue.head + length as u64);
            if let Some(carried) = carried {
                length =
                    length.min(usize::try_from(carried.end - queue.head).unwrap_or(usize::MAX));
            }
            let reaches_objects = carried.is_some();
            if peek {
                copy_from_queue(&queue.bytes, 0..length, output)?;
                let delivery = match queue.carried.front().filter(|_| reaches_objects) {
                    Some(carried) => Delivery::peek(&carried.objects),
                    None => Delivery::None,
                };
                (length, Wakeups::default(), delivery)
            } else {
                take_from_queue(&mut queue.bytes, length, output)?;
                queue.head += length as u64;
                let mut removed = length;
                let delivery = match queue.carried.pop_front_if(|_| reaches_objects) {
                    Some(carried) => {
                        removed += carried.objects.len() * OBJECT_OVERHEAD;
                        Delivery::take(carried.objects)
                    }
                    None => Delivery::None,
                };
                if queue.bytes.is_empty() {
                    queue.bytes = VecDeque::new();
                }
                channel.remove(removed);
                self.sockets.refund(&self.quota, removed);
                // Senders waiting for room retry.
                (length, channel.wake(), delivery)
            }
        };
        wakeups.wake();
        Ok(Ok((
            UnixSocketReceive {
                received: length,
                length,
                source,
            },
            delivery,
        )))
    }

    fn receive_datagram(
        &self,
        output: &mut dyn ReadBuffer,
        peek: bool,
        source: bool,
        nonblocking: bool,
    ) -> Result<UnixSocketResult<(UnixSocketReceive, Delivery)>> {
        let (received, wakeups, delivery) = {
            let mut channel = self.incoming.lock();
            let Some(datagram) = channel.queue.datagrams.front() else {
                // Like Linux, a sequenced-packet socket reports the end of
                // data even to a receive that would not wait; a datagram
                // socket does not.
                return if channel.is_shut() && (!nonblocking || self.kind == SocketType::SeqPacket)
                {
                    Ok(Ok((
                        UnixSocketReceive {
                            source: source.then_some(UnixSocketName::Unnamed),
                            ..UnixSocketReceive::default()
                        },
                        Delivery::None,
                    )))
                } else {
                    Err(BrokerError::would_block(nonblocking))
                };
            };
            let length = datagram.data.len();
            let received = output.len().min(length);
            output.copy_from_slice_at(0, &datagram.data[..received])?;
            if peek {
                let received = UnixSocketReceive {
                    received,
                    length,
                    source: source.then(|| datagram.source.clone()),
                };
                (
                    received,
                    Wakeups::default(),
                    Delivery::peek(&datagram.objects),
                )
            } else {
                let datagram = channel
                    .queue
                    .datagrams
                    .pop_front()
                    .ok_or(BrokerError::Internal)?;
                channel.remove(datagram.charge());
                self.sockets.refund(&self.quota, datagram.charge());
                let received = UnixSocketReceive {
                    received,
                    length,
                    source: source.then_some(datagram.source),
                };
                // Senders waiting for room retry.
                (received, channel.wake(), Delivery::take(datagram.objects))
            }
        };
        wakeups.wake();
        Ok(Ok((received, delivery)))
    }

    /// Receives one record from the connected peer.
    fn receive_record(
        &self,
        output: &mut dyn ReadBuffer,
        peek: bool,
        source: bool,
        nonblocking: bool,
    ) -> Result<UnixSocketResult<(UnixSocketReceive, Delivery)>> {
        if !matches!(self.state.lock().connection, Connection::Connected { .. }) {
            return Ok(Err(UnixSocketError::NotConnected));
        }
        self.receive_datagram(output, peek, source, nonblocking)
    }

    /// Stops the socket from receiving if `read` is set, and from sending if
    /// `write` is set, returning its connected peer if the peer shares the
    /// shutdown.
    fn shut_down(&self, read: bool, write: bool) -> (Option<Arc<Socket>>, Wakeups<Socket>) {
        let mut state = self.state.lock();
        state.write_shut |= write;
        let peer = match &state.connection {
            Connection::Connected { peer, .. } if self.is_connection_oriented() => peer.upgrade(),
            _ => None,
        };
        if !read {
            return (peer, Wakeups::default());
        }
        let mut channel = self.incoming.lock();
        channel.shut();
        // Senders waiting for room now fail.
        (peer, channel.wake())
    }

    /// Ends this connection-oriented socket's connection after its peer
    /// closed.
    fn hang_up(self: &Arc<Self>) {
        let wakeups = {
            let mut state = self.state.lock();
            state.write_shut = true;
            if let Connection::Connected { peer, .. } = &mut state.connection {
                *peer = Weak::new();
            }
            let mut channel = self.incoming.lock();
            channel.shut();
            channel.wake()
        };
        wakeups.wake();
        self.publish();
    }

    /// Discards the data queued for the socket, returning it for the caller
    /// to drop once it releases every lock.
    fn purge(&self, channel: &mut ChannelState<Queue, Socket>) -> Queue {
        let discarded = core::mem::take(&mut channel.queue);
        let queued = channel.queued();
        channel.remove(queued);
        self.sockets.refund(&self.quota, queued);
        discarded
    }

    /// Adds the keys of the carried sockets that the messages queued for
    /// this socket, or for the connections in its backlog, carry to `keys`,
    /// and the backlog to `held` for the caller to drop once it releases
    /// every lock.
    fn carried_socket_keys(
        &self,
        keys: &mut Vec<usize>,
        held: &mut Vec<Arc<Socket>>,
    ) -> Result<()> {
        self.for_each_with_backlog(held, |socket| {
            let mut result = Ok(());
            socket.incoming.lock().queue.for_each_object(|object| {
                if let Some(key) = object.socket_key()
                    && result.is_ok()
                {
                    result = keys
                        .try_reserve(1)
                        .map(|()| keys.push(key))
                        .map_err(|_| BrokerError::OutOfMemory);
                }
            });
            result
        })
    }

    /// Discards the data queued for this garbage socket and the connections
    /// in its backlog, adding it to `discarded`, the senders to wake to
    /// `wakeups`, and the backlog to `held` for the caller to handle once it
    /// releases every lock.
    fn purge_all(
        &self,
        discarded: &mut Vec<Queue>,
        wakeups: &mut Vec<Wakeups<Socket>>,
        held: &mut Vec<Arc<Socket>>,
    ) -> Result<()> {
        self.for_each_with_backlog(held, |socket| {
            // Reserved first, so no discarded data drops under the lock.
            discarded
                .try_reserve(1)
                .and_then(|()| wakeups.try_reserve(1))
                .map_err(|_| BrokerError::OutOfMemory)?;
            let mut channel = socket.incoming.lock();
            discarded.push(socket.purge(&mut channel));
            wakeups.push(channel.wake());
            Ok(())
        })
    }

    /// Calls `f` with this socket, then with each connection waiting in its
    /// backlog, adding those to `held` for the caller to drop once it
    /// releases every lock.
    fn for_each_with_backlog(
        &self,
        held: &mut Vec<Arc<Socket>>,
        mut f: impl FnMut(&Socket) -> Result<()>,
    ) -> Result<()> {
        let mut backlog = Vec::new();
        if let Connection::Listening {
            backlog: waiting, ..
        } = &self.state.lock().connection
        {
            backlog
                .try_reserve_exact(waiting.len())
                .map_err(|_| BrokerError::OutOfMemory)?;
            backlog.extend(waiting.iter().cloned());
        }
        held.try_reserve(backlog.len())
            .map_err(|_| BrokerError::OutOfMemory)?;
        let result = core::iter::once(self)
            .chain(backlog.iter().map(|socket| &**socket))
            .try_for_each(&mut f);
        held.extend(backlog);
        result
    }

    /// Tears the socket down once nothing reaches it through a reference or a
    /// backlog.
    fn close(&self) {
        let mut teardown = Teardown::default();
        self.close_into(&mut teardown);
        if teardown.run() {
            // The discarded messages may have held the last references from
            // outside a cycle.
            self.sockets.collect_garbage();
        }
    }

    /// Tears the socket down, leaving the sockets and objects that releases to
    /// `teardown`.
    fn close_into(&self, teardown: &mut Teardown) {
        let (connection, marker, wakeups, discarded) = {
            let mut state = self.state.lock();
            if core::mem::replace(&mut state.closed, true) {
                return;
            }
            // The name is released along with the close, so a socket that
            // finds it closed can bind the name, as in Linux.
            if let Some(key) = state.name_key.take() {
                self.sockets.unregister(&key, self);
            }
            let mut channel = self.incoming.lock();
            channel.shut();
            let discarded = self.purge(&mut channel);
            (
                core::mem::replace(&mut state.connection, Connection::None),
                state.marker.take(),
                channel.wake(),
                discarded,
            )
        };
        drop(marker);
        teardown.discard(discarded);
        match connection {
            Connection::Listening { backlog, .. } => {
                self.sockets
                    .refund(&self.quota, backlog.len() * CONNECTION_OVERHEAD);
                // Unaccepted sockets have no references, so they close with
                // their listener.
                teardown.sockets.extend(backlog);
            }
            Connection::Connected { peer, .. } if self.is_connection_oriented() => {
                if let Some(peer) = peer.upgrade() {
                    peer.hang_up();
                }
            }
            Connection::None | Connection::Connected { .. } => {}
        }
        wakeups.wake();
    }
}

#[cfg(test)]
mod tests;
