// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::sync::Arc;
use litebox_broker_protocol::{
    fd::{FdKind, FdPeer, FdResponse, InetOperation, InetTarget, InetTransfer},
    fs::FileOpenFlags,
    socket::{
        MAX_SOCKET_PEEK_SIZE, MAX_SOCKET_TRANSFER_SIZE, MAX_TCP_LISTEN_BACKLOG,
        MAX_UDP_DATAGRAM_SIZE, ReceiveFlags, ReceiveFromFlags, ReceiveFromSocketResponse,
        SendFlags, ShutdownMode, SocketConnectionStatus, SocketError, SocketOutcome, SocketType,
    },
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

use super::{
    PlatformStreamReceive, accept_socket, check_connect_stream, connect_socket, is_tcp,
    read_socket, receive_datagram, receive_stream, send_datagram, send_stream, set_socket_option,
    shutdown_datagram, shutdown_stream, socket_name, socket_option, sync_readiness,
    take_socket_error, transport_bind, transport_listen, write_socket,
};
use crate::{
    BrokerError, BrokerProcess, Result, fd::OpenFile, object::ObjectRights,
    readiness::ReadinessSink,
};

impl BrokerProcess {
    /// Accepts one pending TCP connection and installs its descriptor in the selected table.
    /// The installed response includes the peer's address.
    pub fn fd_accept_inet(
        &self,
        caller: &Self,
        listener: InetTarget,
        flags: FileOpenFlags,
        cloexec: bool,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        let file = self.io_target(listener.into())?;
        let stream = file.inet(ObjectRights::WAIT)?;
        if !stream {
            return Ok(FdResponse::SocketFailed(SocketError::UnsupportedOperation));
        }
        let pending = self.reserve_fds::<1>(cloexec)?;
        match accept_socket(caller, &file.object, flags, readiness.clone()) {
            Ok(SocketOutcome::Completed(accepted)) => {
                let ([first], revision) = pending.install(
                    caller,
                    self,
                    [(accepted.handle, FdKind::Inet(SocketType::Stream))],
                    readiness,
                )?;
                Ok(FdResponse::Installed {
                    first,
                    second: None,
                    revision,
                    peer: Some(FdPeer::Inet(accepted.remote_address)),
                })
            }
            Ok(SocketOutcome::Failed(error)) => Ok(FdResponse::SocketFailed(error)),
            Err(BrokerError::WouldBlock) => self.inet_wait(file, false, false, false),
            Err(error) => Err(error),
        }
    }

    /// Operates on a guest IPv4 descriptor, retaining its open file during blocking I/O.
    pub fn fd_inet(
        &self,
        target: InetTarget,
        operation: InetOperation,
        buffer: Option<&mut (impl ReadBuffer + WriteBuffer)>,
    ) -> Result<FdResponse> {
        use InetOperation as Op;
        let file = self.io_target(target.into())?;
        let stream = file.inet(match operation {
            Op::Io {
                transfer: InetTransfer::Receive { .. },
                ..
            } => ObjectRights::WAIT,
            Op::Name { .. } | Op::GetOption(_) | Op::TakeError | Op::ReceiveErrors(None) => {
                ObjectRights::WAIT | ObjectRights::WRITE
            }
            _ => ObjectRights::WRITE,
        })?;
        let object = file.object.clone();
        let done = |_| FdResponse::Done;
        let response = (|| {
            Ok(match operation {
                Op::Bind(address) => outcome(transport_bind(self, &object, address)?, done),
                Op::Listen(_) if !stream => {
                    FdResponse::SocketFailed(SocketError::UnsupportedOperation)
                }
                Op::Listen(backlog) if backlog <= MAX_TCP_LISTEN_BACKLOG => {
                    outcome(transport_listen(self, &object, backlog)?, done)
                }
                Op::Listen(_) => return Err(BrokerError::InvalidArgument),
                Op::Connect { address, restart } => {
                    use SocketConnectionStatus::{Connected, Connecting, Unconnected};
                    let (status, already_connecting) =
                        if stream && matches!(target, InetTarget::Retry(_)) {
                            match check_connect_stream(&object)? {
                                SocketOutcome::Completed(Unconnected) if restart => {
                                    (connect_socket(self, &object, address)?, false)
                                }
                                SocketOutcome::Completed(Unconnected) => {
                                    (SocketOutcome::Failed(SocketError::ConnectionRefused), false)
                                }
                                status => (status, restart),
                            }
                        } else {
                            (connect_socket(self, &object, address)?, false)
                        };
                    match status {
                        SocketOutcome::Completed(Connecting)
                        | SocketOutcome::Failed(SocketError::AlreadyInProgress) => {
                            let already_connecting = already_connecting
                                || status == SocketOutcome::Failed(SocketError::AlreadyInProgress);
                            return match self.inet_wait(file, true, false, already_connecting) {
                                Err(BrokerError::NonBlockingWouldBlock) if already_connecting => {
                                    Ok(FdResponse::SocketFailed(SocketError::AlreadyInProgress))
                                }
                                Err(BrokerError::NonBlockingWouldBlock) => {
                                    Ok(FdResponse::Connecting)
                                }
                                result => result,
                            };
                        }
                        SocketOutcome::Completed(Connected) => FdResponse::Done,
                        // Failed connection attempts are reported as socket errors, not states.
                        SocketOutcome::Failed(error) => FdResponse::SocketFailed(error),
                        SocketOutcome::Completed(_) => return Err(BrokerError::Internal),
                    }
                }
                Op::Name { peer } => FdResponse::InetName(socket_name(&object, peer)?),
                Op::Shutdown(mode) => {
                    if !matches!(
                        mode,
                        ShutdownMode::Read | ShutdownMode::Write | ShutdownMode::Both
                    ) {
                        return Err(BrokerError::InvalidArgument);
                    }
                    let result = if stream {
                        match shutdown_stream(&object, mode)? {
                            SocketOutcome::Failed(SocketError::Listening)
                                if mode == ShutdownMode::Write =>
                            {
                                SocketOutcome::Completed(())
                            }
                            SocketOutcome::Failed(SocketError::Listening) => {
                                shutdown_stream(&object, ShutdownMode::StopListening)?
                            }
                            result => result,
                        }
                    } else {
                        shutdown_datagram(&object, mode)?
                    };
                    outcome(result, |()| FdResponse::Done)
                }
                Op::GetOption(name) => FdResponse::InetOption(socket_option(&object, name)?),
                Op::SetOption(value) => {
                    set_socket_option(&object, value)?;
                    FdResponse::Done
                }
                Op::TakeError => FdResponse::SocketError(take_socket_error(&object)?),
                Op::ReceiveErrors(_) if stream => {
                    FdResponse::SocketFailed(SocketError::UnsupportedOperation)
                }
                Op::ReceiveErrors(Some(enabled)) => {
                    write_socket(&object, |socket| socket.receive_errors = enabled)?;
                    FdResponse::Done
                }
                Op::ReceiveErrors(None) => {
                    FdResponse::InetReceiveErrors(read_socket(&object, |socket| {
                        socket.receive_errors
                    })?)
                }
                Op::Io { transfer, .. } => {
                    let buffer = buffer.ok_or(BrokerError::InvalidArgument)?;
                    return self.inet_io(file, stream, transfer, buffer);
                }
            })
        })();
        sync_readiness(&object);
        response
    }

    fn inet_io(
        &self,
        file: OpenFile,
        stream: bool,
        transfer: InetTransfer,
        buffer: &mut (impl ReadBuffer + WriteBuffer),
    ) -> Result<FdResponse> {
        let object = &*file.object;
        let len = buffer.len();
        match transfer {
            InetTransfer::Send {
                destination,
                nonblocking,
            } => {
                let result = if stream && len <= MAX_SOCKET_TRANSFER_SIZE as usize {
                    send_stream(object, buffer, SendFlags::NONE)
                } else if !stream && len <= MAX_UDP_DATAGRAM_SIZE as usize {
                    send_datagram(self, object, buffer, SendFlags::NONE, destination)
                } else {
                    return Err(BrokerError::InvalidArgument);
                };
                match result {
                    Ok(SocketOutcome::Completed(sent)) => Ok(FdResponse::Io(count(sent)?)),
                    // Like Linux, consume a pending error (such as a reset) in place of EPIPE.
                    Ok(SocketOutcome::Failed(
                        SocketError::Shutdown | SocketError::NotConnected,
                    )) if stream => Ok(FdResponse::SocketFailed(
                        take_socket_error(object)?.unwrap_or(SocketError::Shutdown),
                    )),
                    Ok(SocketOutcome::Failed(error)) => Ok(FdResponse::SocketFailed(error)),
                    Err(BrokerError::WouldBlock | BrokerError::NonBlockingWouldBlock)
                        if stream && len == 0 =>
                    {
                        Ok(FdResponse::Io(0))
                    }
                    Err(BrokerError::WouldBlock) => self.inet_wait(file, true, nonblocking, false),
                    Err(error) => Err(error),
                }
            }
            InetTransfer::Receive {
                flags,
                more,
                nonblocking,
                preserve_error,
            } => {
                let peek = flags.contains(ReceiveFlags::PEEK);
                let wait_all = stream && flags.contains(ReceiveFlags::WAITALL) && !nonblocking;
                let limit = if !stream {
                    MAX_UDP_DATAGRAM_SIZE
                } else if peek {
                    MAX_SOCKET_PEEK_SIZE
                } else {
                    MAX_SOCKET_TRANSFER_SIZE
                };
                if flags.has_unsupported_bits()
                    || len > limit as usize
                    || (more && (!stream || peek || len == 0))
                {
                    return Err(BrokerError::InvalidArgument);
                }
                let result = if stream && len == 0 {
                    Ok(FdResponse::Io(0))
                } else if stream {
                    let flags = if peek {
                        ReceiveFlags(
                            ReceiveFlags::PEEK.0
                                | if wait_all { ReceiveFlags::WAITALL.0 } else { 0 },
                        )
                    } else {
                        ReceiveFlags::NONE
                    };
                    match receive_stream(
                        object,
                        file.identity,
                        buffer,
                        flags,
                        0,
                        if peek { count(len)? } else { 0 },
                    ) {
                        Ok(SocketOutcome::Completed(PlatformStreamReceive::Received(bytes))) => {
                            let transferred = count(bytes)?;
                            if wait_all
                                && !peek
                                && (more || bytes < len)
                                && !read_socket(object, |socket| socket.status.nonblocking())?
                            {
                                return Ok(self
                                    .retain_io(file)
                                    .map_or(FdResponse::Io(transferred), |retry| {
                                        FdResponse::Continue { retry, transferred }
                                    }));
                            }
                            Ok(FdResponse::Io(transferred))
                        }
                        Ok(SocketOutcome::Completed(PlatformStreamReceive::EndOfStream)) => {
                            Ok(take_socket_error(object)?
                                .map_or(FdResponse::Io(0), FdResponse::SocketFailed))
                        }
                        // Report a pending error, such as a reset during connect, first.
                        Ok(SocketOutcome::Failed(SocketError::NotConnected)) => {
                            Ok(FdResponse::SocketFailed(
                                take_socket_error(object)?.unwrap_or(SocketError::NotConnected),
                            ))
                        }
                        Ok(SocketOutcome::Failed(SocketError::Shutdown)) => Ok(FdResponse::Io(0)),
                        Ok(SocketOutcome::Failed(error)) => Ok(FdResponse::SocketFailed(error)),
                        Err(error) => Err(error),
                    }
                } else {
                    let flags = if peek {
                        ReceiveFromFlags::PEEK
                    } else {
                        ReceiveFromFlags::NONE
                    };
                    match receive_datagram(object, buffer, flags) {
                        Ok(SocketOutcome::Completed(data)) => {
                            Ok(FdResponse::InetDatagram(ReceiveFromSocketResponse {
                                received: count(data.received)?,
                                datagram_length: count(data.datagram_length)?,
                                source_address: data.source_address,
                            }))
                        }
                        // After read shutdown a datagram receive never waits for more data.
                        Ok(SocketOutcome::Failed(SocketError::Shutdown)) => {
                            if nonblocking
                                || read_socket(object, |socket| socket.status.nonblocking())?
                            {
                                Err(BrokerError::NonBlockingWouldBlock)
                            } else {
                                Ok(FdResponse::Io(0))
                            }
                        }
                        Ok(SocketOutcome::Failed(error)) => Ok(FdResponse::SocketFailed(error)),
                        Err(error) => Err(error),
                    }
                };
                // Leave a suppressed transport error pending after partial progress.
                // Shutdown and disconnection persist without requeuing an error.
                if let Ok(FdResponse::SocketFailed(error)) = result
                    && preserve_error
                    && !matches!(error, SocketError::NotConnected | SocketError::Shutdown)
                {
                    write_socket(object, |socket| socket.errors.prepend(error))?;
                }
                match result {
                    Err(BrokerError::WouldBlock) => self.inet_wait(file, false, nonblocking, false),
                    result => result,
                }
            }
        }
    }

    fn inet_wait(
        &self,
        file: OpenFile,
        write: bool,
        dontwait: bool,
        already_connecting: bool,
    ) -> Result<FdResponse> {
        let (nonblocking, timeout) = read_socket(&file.object, |socket| {
            (
                socket.status.nonblocking(),
                if write {
                    socket.options.send_timeout
                } else {
                    socket.options.receive_timeout
                },
            )
        })?;
        if nonblocking || dontwait {
            return Err(BrokerError::NonBlockingWouldBlock);
        }
        let object = file.identity;
        let retry = self.retain_io(file)?;
        Ok(FdResponse::InetWouldBlock {
            object,
            retry,
            timeout,
            already_connecting,
        })
    }
}

impl OpenFile {
    fn inet(&self, rights: ObjectRights) -> Result<bool> {
        self.require(rights)?;
        if self.offset.is_some() {
            return Err(BrokerError::InvalidArgument);
        }
        read_socket(&self.object, |socket| is_tcp(socket.create_request))
    }
}

fn outcome<T>(result: SocketOutcome<T>, completed: impl FnOnce(T) -> FdResponse) -> FdResponse {
    match result {
        SocketOutcome::Completed(value) => completed(value),
        SocketOutcome::Failed(error) => FdResponse::SocketFailed(error),
    }
}

fn count(count: usize) -> Result<u32> {
    u32::try_from(count).map_err(|_| BrokerError::Internal)
}
