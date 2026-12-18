// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::sync::Arc;
use core::ops::Range;
use litebox_broker_protocol::{
    fd::{FdKind, FdPeer, FdResponse},
    fs::FileOpenFlags,
    readiness::ReadinessFlags,
    socket::{
        MAX_SOCKET_TRANSFER_SIZE, ShutdownMode, SocketConnectionStatus, SocketError, SocketOutcome,
    },
    vsock_socket::VsockAddress,
};
use litebox_platform::buffer::{Buffer, ReadBuffer, WriteBuffer};

use super::{
    VsockSocketResource, accept_socket, bind_socket, check_socket_connect, connect_socket,
    listen_socket, receive_socket, send_socket, shutdown_socket, socket_name, vsock_from_object,
};
use crate::{
    BrokerError, BrokerProcess, BrokerTask, Result,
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

pub(crate) enum VsockOperation {
    Bind(VsockAddress),
    Listen(u32),
    Connect(VsockAddress),
    CheckConnect,
    CancelConnect,
    TakeError,
    Name { peer: bool },
    Shutdown(ShutdownMode),
    Probe { nonblocking: bool },
}

impl BrokerTask<'_> {
    /// Accepts on the selected descriptor table, installing the new socket in that table.
    pub(crate) fn accept_vsock_fd(
        &self,
        caller: &BrokerProcess,
        file: OpenFile,
        flags: FileOpenFlags,
        cloexec: bool,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        let (listener, nonblocking) = file.vsock(ObjectRights::WAIT)?;
        let pending = self.reserve_fds::<1>(cloexec)?;
        match accept_socket(caller, &listener, flags, readiness.clone()) {
            Ok(SocketOutcome::Completed(accepted)) => {
                let ([first], installed) =
                    pending.install(caller, self, [(accepted.handle, FdKind::Vsock)], readiness)?;
                Ok(FdResponse::Installed {
                    first,
                    second: None,
                    installed,
                    peer: Some(FdPeer::Vsock(accepted.remote_address)),
                })
            }
            Ok(SocketOutcome::Failed(error)) => Ok(FdResponse::SocketFailed(error)),
            Err(BrokerError::WouldBlock) => self.vsock_would_block(file, nonblocking, None),
            Err(error) => Err(error),
        }
    }

    pub(crate) fn vsock_fd(&self, file: OpenFile, operation: VsockOperation) -> Result<FdResponse> {
        use SocketConnectionStatus::{Connected, Connecting, Unconnected};
        use VsockOperation as Op;
        let rights = match operation {
            Op::Probe { .. } => ObjectRights::WAIT,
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
                    return self.vsock_would_block(file, false, None).inspect_err(|_| {
                        let _ = socket.socket.cancel_connect();
                    });
                }
                SocketOutcome::Failed(SocketError::AlreadyInProgress) if !nonblocking => {
                    return self.vsock_would_block(file, false, None);
                }
                SocketOutcome::Completed(Connected) => FdResponse::Done,
                SocketOutcome::Failed(error) => FdResponse::SocketFailed(error),
                SocketOutcome::Completed(_) => return Err(BrokerError::Internal),
            },
            Op::CheckConnect => match check_socket_connect(&socket)? {
                SocketOutcome::Completed(Connected) => FdResponse::Done,
                SocketOutcome::Completed(Connecting) => {
                    return self.vsock_would_block(file, false, None);
                }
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
                        return self.vsock_would_block(
                            file,
                            nonblocking || dontwait,
                            Some(ReadinessFlags::READ),
                        );
                    }
                    Err(error) => return Err(error),
                }
            }
        })
    }

    pub(crate) fn fd_vsock_plain_io(
        &self,
        file: OpenFile,
        buffer: &mut (impl ReadBuffer + WriteBuffer + ?Sized),
        write: bool,
        more: bool,
        valid: u32,
    ) -> Result<FdResponse> {
        let len = buffer.len().min(MAX_SOCKET_TRANSFER_SIZE as usize);
        if len > valid as usize {
            return Ok(FdResponse::Fault);
        }
        if !write && len == 0 {
            return Ok(FdResponse::Io(0));
        }
        let more = write && (more || len < buffer.len());
        Ok(
            match self.vsock_io(file, buffer, write, more, false, 0..len)? {
                FdResponse::SocketFailed(SocketError::Shutdown) if write => FdResponse::WriteClosed,
                response => response,
            },
        )
    }

    pub(crate) fn vsock_io(
        &self,
        file: OpenFile,
        buffer: &mut (impl ReadBuffer + WriteBuffer + ?Sized),
        write: bool,
        more: bool,
        dontwait: bool,
        range: Range<usize>,
    ) -> Result<FdResponse> {
        let (socket, nonblocking) = file.vsock(if write {
            ObjectRights::WRITE
        } else {
            ObjectRights::WAIT
        })?;
        let len = range.len();
        let result = if write {
            send_socket(&socket, &(&*buffer).sub_buffer(range.start, len))
        } else {
            match receive_socket(&socket, &mut (&mut *buffer).sub_buffer(range.start, len)) {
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
        Ok(match result {
            Ok(SocketOutcome::Completed(count)) => {
                let transferred = u32::try_from(count).map_err(|_| BrokerError::Internal)?;
                if write && (more || count < len) {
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
                return self.vsock_would_block(
                    file,
                    nonblocking || dontwait,
                    Some(ReadinessFlags::READ | ReadinessFlags::WRITE),
                );
            }
            Err(error) => return Err(error),
        })
    }

    fn vsock_would_block(
        &self,
        file: OpenFile,
        nonblocking: bool,
        interest: Option<ReadinessFlags>,
    ) -> Result<FdResponse> {
        if nonblocking {
            return Err(BrokerError::NonBlockingWouldBlock);
        }
        let object = file.identity;
        let retry = self.retain_io(file)?;
        Ok(if let Some(interest) = interest {
            FdResponse::SocketWouldBlock {
                object,
                retry,
                timeout: None,
                interest,
            }
        } else {
            FdResponse::WouldBlock {
                object,
                retry,
                transferred: 0,
            }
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
