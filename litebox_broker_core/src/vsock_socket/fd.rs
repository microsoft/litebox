// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::sync::Arc;
use litebox_broker_protocol::{
    fd::{FdIoTarget, FdKind, FdPeer, FdResponse, VsockOperation},
    fs::FileOpenFlags,
    readiness::ReadinessFlags,
    socket::{SocketConnectionStatus, SocketError, SocketOutcome},
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

use super::{
    VsockSocketResource, accept_socket, bind_socket, check_socket_connect, connect_socket,
    listen_socket, receive_socket, send_socket, shutdown_socket, socket_name, vsock_from_object,
};
use crate::{
    BrokerError, BrokerProcess, Result,
    fd::OpenFile,
    object::{ObjectRights, ProvidedReadiness},
    readiness::ReadinessSink,
    socket::PlatformStreamReceive,
};

fn outcome<T>(result: SocketOutcome<T>, completed: impl FnOnce(T) -> FdResponse) -> FdResponse {
    match result {
        SocketOutcome::Completed(value) => completed(value),
        SocketOutcome::Failed(error) => FdResponse::SocketFailed(error),
    }
}

impl BrokerProcess {
    /// Accepts on the selected descriptor table, installing the new socket in that table.
    pub fn fd_accept_vsock(
        &self,
        caller: &Self,
        listener: FdIoTarget,
        flags: FileOpenFlags,
        cloexec: bool,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        let file = self.io_target(listener)?;
        let (listener, nonblocking) = file.vsock(ObjectRights::WAIT)?;
        let pending = self.reserve_fds::<1>(cloexec)?;
        match accept_socket(caller, &listener, flags, readiness.clone()) {
            Ok(SocketOutcome::Completed(accepted)) => {
                let ([first], revision) =
                    pending.install(caller, self, [(accepted.handle, FdKind::Vsock)], readiness)?;
                Ok(FdResponse::Installed {
                    first,
                    second: None,
                    revision,
                    peer: Some(FdPeer::Vsock(accepted.remote_address)),
                })
            }
            Ok(SocketOutcome::Failed(error)) => Ok(FdResponse::SocketFailed(error)),
            Err(BrokerError::WouldBlock) => self.vsock_would_block(file, nonblocking),
            Err(error) => Err(error),
        }
    }

    /// Operates on a vsock descriptor, retaining its open file while an operation waits.
    pub fn fd_vsock(
        &self,
        target: FdIoTarget,
        operation: VsockOperation,
        buffer: Option<&mut (impl ReadBuffer + WriteBuffer)>,
    ) -> Result<FdResponse> {
        use SocketConnectionStatus::{Connected, Connecting, Unconnected};
        use VsockOperation as Op;
        let file = self.io_target(target)?;
        let rights = match operation {
            Op::Io { write: false, .. } | Op::Probe { .. } => ObjectRights::WAIT,
            Op::Name { .. } | Op::TakeError => ObjectRights::WAIT | ObjectRights::WRITE,
            _ => ObjectRights::WRITE,
        };
        let (socket, nonblocking) = file.vsock(rights)?;
        let done = |()| FdResponse::Done;
        Ok(match operation {
            Op::Bind(address) => outcome(bind_socket(&socket, address)?, done),
            Op::Listen(backlog) => outcome(listen_socket(self, &socket, backlog)?, done),
            Op::Connect(address) => match connect_socket(self, &socket, address)? {
                SocketOutcome::Completed(Connecting) if nonblocking => FdResponse::Connecting,
                SocketOutcome::Completed(Connecting) => {
                    // If retaining the wait fails, don't leave a newly started connect behind.
                    return self.vsock_would_block(file, false).inspect_err(|_| {
                        let _ = socket.socket.cancel_connect();
                    });
                }
                SocketOutcome::Failed(SocketError::AlreadyInProgress) if !nonblocking => {
                    return self.vsock_would_block(file, false);
                }
                SocketOutcome::Completed(Connected) => FdResponse::Done,
                SocketOutcome::Failed(error) => FdResponse::SocketFailed(error),
                SocketOutcome::Completed(_) => return Err(BrokerError::Internal),
            },
            Op::CheckConnect => match check_socket_connect(&socket)? {
                SocketOutcome::Completed(Connected) => FdResponse::Done,
                SocketOutcome::Completed(Connecting) => return self.vsock_would_block(file, false),
                SocketOutcome::Completed(Unconnected) => {
                    FdResponse::SocketFailed(SocketError::TimedOut)
                }
                SocketOutcome::Failed(error) => FdResponse::SocketFailed(error),
                SocketOutcome::Completed(_) => return Err(BrokerError::Internal),
            },
            Op::CancelConnect => match socket.socket.cancel_connect()? {
                SocketOutcome::Completed(()) => FdResponse::ConnectInterrupted,
                SocketOutcome::Failed(SocketError::AlreadyConnected) => FdResponse::Done,
                SocketOutcome::Failed(error) => FdResponse::SocketFailed(error),
            },
            Op::TakeError => FdResponse::SocketError(socket.socket.take_error()),
            Op::Name { peer } => FdResponse::VsockName(socket_name(&socket, peer)),
            Op::Shutdown(mode) => outcome(shutdown_socket(&socket, mode)?, done),
            Op::Probe {
                nonblocking: dontwait,
            } => {
                let mut empty = &mut [][..];
                match receive_socket(&socket, &mut empty) {
                    Ok(SocketOutcome::Completed(PlatformStreamReceive::EndOfStream)) => {
                        FdResponse::Io(0)
                    }
                    Ok(SocketOutcome::Failed(error)) => FdResponse::SocketFailed(error),
                    Ok(SocketOutcome::Completed(PlatformStreamReceive::Received(_)))
                        if socket.readiness().contains(ReadinessFlags::READ) =>
                    {
                        FdResponse::Io(1)
                    }
                    Ok(_) | Err(BrokerError::WouldBlock) => {
                        return self.vsock_would_block(file, nonblocking || dontwait);
                    }
                    Err(error) => return Err(error),
                }
            }
            Op::Io {
                write,
                more,
                nonblocking: dontwait,
                ..
            } => {
                let buffer = buffer.ok_or(BrokerError::InvalidArgument)?;
                if more && (!write || buffer.len() == 0) {
                    return Err(BrokerError::InvalidArgument);
                }
                let result = if write {
                    send_socket(&socket, buffer)
                } else {
                    match receive_socket(&socket, buffer) {
                        Ok(SocketOutcome::Completed(received)) => {
                            Ok(SocketOutcome::Completed(match received {
                                PlatformStreamReceive::Received(count) => count,
                                PlatformStreamReceive::EndOfStream => 0,
                            }))
                        }
                        Ok(SocketOutcome::Failed(error)) => Ok(SocketOutcome::Failed(error)),
                        Err(error) => Err(error),
                    }
                };
                match result {
                    Ok(SocketOutcome::Completed(count)) => {
                        let transferred =
                            u32::try_from(count).map_err(|_| BrokerError::Internal)?;
                        if write && (more || count < buffer.len()) {
                            self.retain_io(file)
                                .map_or(FdResponse::Io(transferred), |retry| FdResponse::Continue {
                                    retry,
                                    transferred,
                                })
                        } else {
                            FdResponse::Io(transferred)
                        }
                    }
                    Ok(SocketOutcome::Failed(error)) => FdResponse::SocketFailed(error),
                    Err(BrokerError::WouldBlock) => {
                        return self.vsock_would_block(file, nonblocking || dontwait);
                    }
                    Err(error) => return Err(error),
                }
            }
        })
    }

    fn vsock_would_block(&self, file: OpenFile, nonblocking: bool) -> Result<FdResponse> {
        if nonblocking {
            return Err(BrokerError::NonBlockingWouldBlock);
        }
        let object = file.identity;
        let retry = self.retain_io(file)?;
        Ok(FdResponse::WouldBlock {
            object,
            retry,
            transferred: 0,
        })
    }
}

impl OpenFile {
    fn vsock(&self, rights: ObjectRights) -> Result<(Arc<VsockSocketResource>, bool)> {
        self.require(rights)?;
        if self.offset.is_some() {
            return Err(BrokerError::InvalidArgument);
        }
        vsock_from_object(&self.object.read())
    }
}
