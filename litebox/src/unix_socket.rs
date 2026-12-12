// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned Unix sockets, which connect processes through names in the
//! filesystem or in an abstract namespace.
//!
//! The broker owns each socket's state, including its name, connection,
//! queued data, and options, so processes that share a socket through
//! inheritance see one socket.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use litebox_broker_protocol::{
    ObjectHandle, ObjectKind,
    error::ErrorCode,
    fs::{FileMode, FileOpenFlags, FileStatusFlags, FileUser},
    socket::{ShutdownMode, SocketOptionName, SocketOptionValue, SocketType},
    unix_socket::{
        ReceiveOptions, UNIX_SOCKET_BUFFER_SIZE, UnixSocketAddress,
        UnixSocketError as ProtocolError, UnixSocketName, UnixSocketPeerCredential,
    },
};
use litebox_platform::time::TimeProvider;

use crate::{
    LiteBox,
    broker::{
        BrokerControl, BrokerPollableRegistry,
        error::{BrokerControlError, BrokerObjectError},
        readiness_events,
    },
    event::{
        Events, IOPollable,
        observer::Observer,
        polling::{Pollee, TryOpError},
        wait::{WaitContext, WaitError},
    },
    fs::errors::StatusFlagsError,
    process::ProcessError,
    sync::RawSyncPrimitivesProvider,
};
use litebox_platform::buffer::{Buffer, ReadBuffer, WriteBuffer};

use errors::UnixSocketError;

/// Data a [`UnixSocket::receive`] copied into its buffer.
#[derive(Debug)]
pub struct Received {
    /// Number of bytes copied into the buffer.
    pub received: usize,
    /// Length of the whole datagram or record, or `received` for a stream
    /// socket.
    pub length: usize,
    /// Name of the sending socket, if requested.
    pub source: Option<UnixSocketName>,
    /// References to the objects the received data carried.
    pub objects: Vec<ReceivedObject>,
    /// Whether the received data carried objects beyond `objects`, which
    /// were discarded unless peeking.
    pub objects_truncated: bool,
}

/// A reference to an object that received Unix socket data carried, which
/// closes when dropped unless [adopted](Self::into_handle).
pub struct ReceivedObject {
    broker: Arc<dyn BrokerControl>,
    handle: ObjectHandle,
    kind: ObjectKind,
    /// Whether the caller took the handle.
    adopted: bool,
}

impl ReceivedObject {
    /// What the reference refers to, as the broker reports.
    pub fn kind(&self) -> ObjectKind {
        self.kind
    }

    /// Borrows the reference's handle until this object is dropped.
    pub fn handle(&self) -> ObjectHandle {
        self.handle
    }

    /// Gives up ownership of the reference's handle.
    pub fn into_handle(mut self) -> ObjectHandle {
        self.adopted = true;
        self.handle
    }
}

impl core::fmt::Debug for ReceivedObject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReceivedObject")
            .field("handle", &self.handle)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Drop for ReceivedObject {
    fn drop(&mut self) {
        if !self.adopted {
            let _ = self.broker.close_object(self.handle);
        }
    }
}

/// A reference to a broker-owned Unix socket, which closes its handle when
/// dropped.
pub struct UnixSocket<Platform: RawSyncPrimitivesProvider + TimeProvider> {
    broker: Arc<dyn BrokerControl>,
    handle: ObjectHandle,
    owns_handle: bool,
    socket_type: SocketType,
    pollable_registry: Arc<BrokerPollableRegistry<Platform>>,
    pollee: Arc<Pollee<Platform>>,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> LiteBox<Platform> {
    /// Creates an unnamed, unconnected Unix socket.
    ///
    /// `socket_type` must be [`SocketType::Stream`],
    /// [`SocketType::Datagram`], or [`SocketType::SeqPacket`], and `flags`
    /// must be within [`FileOpenFlags::STATUS`].
    pub fn create_unix_socket(
        &self,
        socket_type: SocketType,
        flags: FileOpenFlags,
    ) -> Result<UnixSocket<Platform>, UnixSocketError> {
        let broker = self.broker_control().ok_or(UnixSocketError::Io)?;
        let handle = broker
            .create_unix_socket(socket_type, flags)
            .map_err(UnixSocketError::from)?;
        Ok(UnixSocket::new(self, broker, handle, socket_type))
    }

    /// Creates a pair of unnamed Unix sockets connected to each other, each
    /// reporting this process acting as `user` as its peer.
    ///
    /// The other arguments are as for [`Self::create_unix_socket`].
    pub fn create_unix_socket_pair(
        &self,
        socket_type: SocketType,
        flags: FileOpenFlags,
        user: FileUser,
    ) -> Result<(UnixSocket<Platform>, UnixSocket<Platform>), UnixSocketError> {
        let broker = self.broker_control().ok_or(UnixSocketError::Io)?;
        let response = broker
            .create_unix_socket_pair(socket_type, flags, user)
            .map_err(UnixSocketError::from)?;
        Ok((
            UnixSocket::new(self, Arc::clone(&broker), response.first, socket_type),
            UnixSocket::new(self, broker, response.second, socket_type),
        ))
    }

    /// Borrows a descriptor-table Unix socket.
    pub fn borrow_fd_unix_socket(
        &self,
        handle: ObjectHandle,
        socket_type: SocketType,
    ) -> Result<UnixSocket<Platform>, ProcessError> {
        let broker = self.broker_control().ok_or(ProcessError::Unavailable)?;
        let mut socket = UnixSocket::new(self, broker, handle, socket_type);
        socket.owns_handle = false;
        Ok(socket)
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> UnixSocket<Platform> {
    fn new(
        litebox: &LiteBox<Platform>,
        broker: Arc<dyn BrokerControl>,
        handle: ObjectHandle,
        socket_type: SocketType,
    ) -> Self {
        let pollable_registry = litebox.broker_pollable_registry();
        let pollee = Arc::new(Pollee::new());
        pollable_registry.register_pollable(handle, &pollee);
        Self {
            broker,
            handle,
            owns_handle: true,
            socket_type,
            pollable_registry,
            pollee,
        }
    }

    /// The broker handle for operations on this socket.
    pub fn handle(&self) -> ObjectHandle {
        self.handle
    }

    /// The socket's type.
    pub fn socket_type(&self) -> SocketType {
        self.socket_type
    }

    /// Binds the socket to `address`.
    ///
    /// A path address creates a filesystem node with `mode` on behalf of
    /// `user`, failing if the path exists.
    pub fn bind(
        &self,
        address: &UnixSocketAddress,
        user: FileUser,
        mode: FileMode,
    ) -> Result<(), UnixSocketError> {
        flatten(
            self.broker
                .bind_unix_socket(self.handle, address, user, mode),
        )
    }

    /// Makes a bound stream or sequenced-packet socket accept connections,
    /// with up to `backlog` connections waiting beyond the first.
    ///
    /// Sockets that connect report this process acting as `user` as their
    /// peer.
    pub fn listen(&self, backlog: u32, user: FileUser) -> Result<(), UnixSocketError> {
        flatten(self.broker.listen_unix_socket(self.handle, backlog, user))
    }

    /// Connects a stream or sequenced-packet socket to the listener at
    /// `address`, or sets the default destination of a datagram socket.
    ///
    /// A connection waits while the listener's backlog is full, unless
    /// `nonblock` is set or the socket is non-blocking, for at most the
    /// socket's send timeout.
    pub fn connect(
        &self,
        cx: &WaitContext<'_, Platform>,
        address: &UnixSocketAddress,
        user: FileUser,
        nonblock: bool,
    ) -> Result<(), UnixSocketError> {
        self.wait(cx, nonblock, SocketOptionName::SendTimeout, || {
            self.broker.connect_unix_socket(self.handle, address, user)
        })
    }

    /// Accepts a connection from a listening socket as a new socket of the
    /// same type, giving it the status flags `flags`.
    ///
    /// Waits while no connection is pending, unless `nonblock` is set or the
    /// socket is non-blocking, for at most the socket's receive timeout.
    pub fn accept(
        &self,
        cx: &WaitContext<'_, Platform>,
        flags: FileOpenFlags,
        nonblock: bool,
    ) -> Result<Self, UnixSocketError> {
        let handle = self.wait(cx, nonblock, SocketOptionName::ReceiveTimeout, || {
            self.broker.accept_unix_socket(self.handle, flags)
        })?;
        let pollee = Arc::new(Pollee::new());
        self.pollable_registry.register_pollable(handle, &pollee);
        Ok(Self {
            broker: Arc::clone(&self.broker),
            handle,
            owns_handle: true,
            socket_type: self.socket_type,
            pollable_registry: Arc::clone(&self.pollable_registry),
            pollee,
        })
    }

    /// Sends `data` to `address`, or to the connected peer if `address` is
    /// `None`, returning the number of bytes sent.
    ///
    /// A datagram socket sends `data` as one datagram. A sequenced-packet
    /// socket sends it as one record to its connected peer, ignoring
    /// `address`. A stream socket sends all of `data`. Each waits while the
    /// receiver is full, unless `nonblock` is set or the socket is
    /// non-blocking, for at most the socket's send timeout each time. A
    /// stream socket that stops early after sending some bytes returns their
    /// count instead of failing.
    ///
    /// The data carries `objects`, at most
    /// [`MAX_UNIX_SOCKET_OBJECTS`](litebox_broker_protocol::unix_socket::MAX_UNIX_SOCKET_OBJECTS),
    /// so its receiver gets its own references to them with the first byte.
    pub fn send(
        &self,
        cx: &WaitContext<'_, Platform>,
        address: Option<&UnixSocketAddress>,
        data: impl WriteBuffer,
        objects: &[ObjectHandle],
        user: FileUser,
        nonblock: bool,
    ) -> Result<usize, UnixSocketError> {
        if self.socket_type != SocketType::Stream {
            return self.wait(cx, nonblock, SocketOptionName::SendTimeout, || {
                self.broker
                    .send_unix_socket(self.handle, address, objects, &data, user)
            });
        }
        let mut sent: usize = 0;
        loop {
            let length = (data.len() - sent).min(UNIX_SOCKET_BUFFER_SIZE as usize);
            let chunk = &(&data).sub_buffer(sent, length);
            let objects = if sent == 0 { objects } else { &[] };
            let result = self.wait(cx, nonblock, SocketOptionName::SendTimeout, || {
                self.broker
                    .send_unix_socket(self.handle, address, objects, chunk, user)
            });
            match result {
                Ok(written) => sent += written,
                Err(_) if sent != 0 => return Ok(sent),
                Err(error) => return Err(error),
            }
            if sent == data.len() {
                return Ok(sent);
            }
        }
    }

    /// Receives into `buffer`, leaving the data queued if `options.peek` is
    /// set and returning the sender's name if `options.source` is set, and
    /// references to at most `options.max_objects` of the objects the data
    /// carried.
    ///
    /// If copying into `buffer` faults, the operation fails with
    /// [`UnixSocketError::Fault`] and, unless peeking, the bytes received are
    /// lost.
    ///
    /// A stream socket receives queued bytes. A datagram or sequenced-packet
    /// socket receives one datagram or record, discarding the bytes that do
    /// not fit unless peeking. Waits while no data is queued, unless
    /// `options.nonblocking` is set or the socket is non-blocking, for at most the
    /// socket's receive timeout. Receiving zero bytes into a nonempty buffer
    /// means an empty datagram or record arrived, or no more data can arrive;
    /// a datagram socket that would not wait fails with
    /// [`UnixSocketError::WouldBlock`] instead of reporting the end of data.
    ///
    /// Unless peeking, the carried objects beyond `options.max_objects` are
    /// discarded. A stream socket stops receiving after the bytes sent with
    /// the objects it receives, so one receive gets the objects of at most
    /// one send.
    pub fn receive(
        &self,
        cx: &WaitContext<'_, Platform>,
        mut buffer: impl ReadBuffer,
        options: ReceiveOptions,
    ) -> Result<Received, UnixSocketError> {
        self.wait(
            cx,
            options.nonblocking,
            SocketOptionName::ReceiveTimeout,
            || {
                self.broker
                    .receive_unix_socket(self.handle, &mut buffer, options)
                    .map(|result| {
                        result.map(|(response, source, objects)| Received {
                            received: response.received as usize,
                            length: response.length as usize,
                            source,
                            objects: objects
                                .into_iter()
                                .map(|object| ReceivedObject {
                                    broker: Arc::clone(&self.broker),
                                    handle: object.handle,
                                    kind: object.kind,
                                    adopted: false,
                                })
                                .collect(),
                            objects_truncated: response.objects_truncated,
                        })
                    })
            },
        )
    }

    /// Shuts down one or both directions of the socket.
    pub fn shutdown(&self, mode: ShutdownMode) -> Result<(), UnixSocketError> {
        flatten(self.broker.shutdown_unix_socket(self.handle, mode))
    }

    /// Returns the socket's name, or its peer's name if `peer` is set.
    pub fn name(&self, peer: bool) -> Result<UnixSocketName, UnixSocketError> {
        flatten(self.broker.unix_socket_name(self.handle, peer))
    }

    /// Returns the credentials of the socket's peer, recorded when the
    /// connection formed, or `None` if it never had a peer.
    pub fn peer_credential(&self) -> Result<Option<UnixSocketPeerCredential>, UnixSocketError> {
        Ok(self.broker.unix_socket_peer_credential(self.handle)?)
    }

    /// Stores one option, which every reference to the socket shares.
    pub fn set_option(&self, value: SocketOptionValue) -> Result<(), UnixSocketError> {
        Ok(self.broker.set_unix_socket_option(self.handle, value)?)
    }

    /// Returns the stored value of the option `name`.
    pub fn get_option(&self, name: SocketOptionName) -> Result<SocketOptionValue, UnixSocketError> {
        Ok(self.broker.get_unix_socket_option(self.handle, name)?)
    }

    /// Returns the socket's access mode and status flags.
    pub fn get_status_flags(&self) -> Result<FileStatusFlags, StatusFlagsError> {
        Ok(self.broker.get_status_flags(self.handle)?)
    }

    /// Changes the status flags in `mask`, within [`FileOpenFlags::STATUS`],
    /// to their values in `flags`.
    ///
    /// Every reference to the socket sees the change.
    pub fn set_status_flags(
        &self,
        mask: FileOpenFlags,
        flags: FileOpenFlags,
    ) -> Result<(), StatusFlagsError> {
        Ok(self.broker.set_status_flags(self.handle, mask, flags)?)
    }

    /// Runs `op`, waiting while the broker reports it would block, unless
    /// `nonblock` is set, for at most the stored timeout `timeout` names
    /// ([`SocketOptionName::ReceiveTimeout`] or
    /// [`SocketOptionName::SendTimeout`]).
    ///
    /// The broker publishes a blocked socket's readiness when the operation
    /// may succeed, so any readiness notification retries it. The timeout is
    /// read only once `op` would block, so operations that need not wait cost
    /// one request.
    fn wait<R>(
        &self,
        cx: &WaitContext<'_, Platform>,
        nonblock: bool,
        timeout: SocketOptionName,
        mut op: impl FnMut() -> Result<Result<R, ProtocolError>, BrokerControlError>,
    ) -> Result<R, UnixSocketError> {
        let mut attempt = || match op() {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(error)) => Err(TryOpError::Other(UnixSocketError::Socket(error))),
            Err(BrokerControlError::Broker(ErrorCode::NonBlockingWouldBlock)) => {
                Err(TryOpError::Other(UnixSocketError::WouldBlock))
            }
            Err(error) => match BrokerObjectError::from(error) {
                BrokerObjectError::WouldBlock => Err(TryOpError::TryAgain),
                error => Err(TryOpError::Other(error.into())),
            },
        };
        match attempt() {
            Ok(value) => return Ok(value),
            Err(TryOpError::TryAgain) if !nonblock => {}
            Err(TryOpError::TryAgain) => return Err(UnixSocketError::WouldBlock),
            Err(TryOpError::Other(error)) => return Err(error),
            Err(TryOpError::WaitError(error)) => return Err(UnixSocketError::WaitError(error)),
        }
        let timeout = match self.get_option(timeout)? {
            SocketOptionValue::ReceiveTimeout(timeout)
            | SocketOptionValue::SendTimeout(timeout) => timeout,
            value => unreachable!("{value:?} is not a wait timeout"),
        };
        self.pollee
            .wait(
                &cx.with_timeout(timeout),
                false,
                Events::IN | Events::OUT,
                attempt,
            )
            .map_err(|error| match error {
                TryOpError::TryAgain | TryOpError::WaitError(WaitError::TimedOut) => {
                    UnixSocketError::WouldBlock
                }
                TryOpError::WaitError(WaitError::Interrupted) if timeout.is_some() => {
                    UnixSocketError::Interrupted
                }
                TryOpError::WaitError(error) => UnixSocketError::WaitError(error),
                TryOpError::Other(error) => error,
            })
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> IOPollable for UnixSocket<Platform> {
    fn register_observer(&self, observer: Weak<dyn Observer<Events>>, filter: Events) {
        self.pollee.register_observer(observer, filter);
    }

    fn check_io_events(&self) -> Events {
        self.broker
            .check_readiness(self.handle)
            .map_or(Events::ERR, readiness_events)
    }
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> Drop for UnixSocket<Platform> {
    fn drop(&mut self) {
        self.pollable_registry
            .unregister_pollable(self.handle, &self.pollee);
        if self.owns_handle {
            let _ = self.broker.close_object(self.handle);
        }
    }
}

fn flatten<R>(
    result: Result<Result<R, ProtocolError>, BrokerControlError>,
) -> Result<R, UnixSocketError> {
    result?.map_err(UnixSocketError::Socket)
}

impl From<BrokerControlError> for UnixSocketError {
    fn from(error: BrokerControlError) -> Self {
        BrokerObjectError::from(error).into()
    }
}

impl From<BrokerObjectError> for UnixSocketError {
    fn from(error: BrokerObjectError) -> Self {
        match error {
            BrokerObjectError::ResourceExhausted => Self::ResourceExhausted,
            BrokerObjectError::OutOfMemory => Self::OutOfMemory,
            BrokerObjectError::PermissionDenied => Self::PermissionDenied,
            BrokerObjectError::UnsupportedOperation => Self::Unsupported,
            BrokerObjectError::Fault => Self::Fault,
            BrokerObjectError::InvalidObject => Self::Closed,
            BrokerObjectError::Control
            | BrokerObjectError::WouldBlock
            | BrokerObjectError::PeerClosed => Self::Io,
        }
    }
}

pub mod errors {
    use thiserror::Error;

    use crate::event::wait::WaitError;

    /// Possible errors from Unix socket operations.
    #[non_exhaustive]
    #[derive(Error, Debug)]
    pub enum UnixSocketError {
        /// The socket operation failed in a way meaningful to the guest.
        #[error(transparent)]
        Socket(litebox_broker_protocol::unix_socket::UnixSocketError),
        /// The operation would block and must not wait, or its socket's
        /// timeout expired.
        #[error("Unix socket operation would block")]
        WouldBlock,
        #[error("wait error")]
        WaitError(WaitError),
        /// A wait bounded by the socket's timeout was interrupted, so the
        /// operation cannot restart without restarting the timeout.
        #[error("Unix socket wait with a timeout was interrupted")]
        Interrupted,
        #[error("Unix socket resource exhausted")]
        ResourceExhausted,
        #[error("Unix socket memory allocation failed")]
        OutOfMemory,
        #[error("Unix socket permission denied")]
        PermissionDenied,
        #[error("Unix socket type or flags are unsupported")]
        Unsupported,
        #[error("Unix socket broker I/O failed")]
        Io,
        /// The socket handle was closed.
        #[error("Unix socket handle is closed")]
        Closed,
        /// Copying to or from the caller's buffer faulted.
        #[error("copying the transferred bytes faulted")]
        Fault,
    }
}
