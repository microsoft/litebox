// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::sync::Arc;

use litebox_broker_protocol::{
    fd::{
        FdKind, FdResponse, FdSocketAddress, FdSocketOperation, FdSocketQuery as Query,
        FdSocketSetting as Setting, SocketDestination, SocketFamily, SocketReceive, SocketSend,
        SocketTarget,
    },
    socket::{
        MAX_SOCKET_PEEK_SIZE, MAX_SOCKET_TRANSFER_SIZE, MAX_TCP_LISTEN_BACKLOG,
        MAX_UDP_DATAGRAM_SIZE, ReceiveFlags, SocketError, SocketOptionName, SocketOptionValue,
        SocketType,
    },
    unix_socket::{UNIX_SOCKET_BUFFER_SIZE, UnixSocketError},
    vsock_socket::{MAX_VSOCK_LISTEN_BACKLOG, VsockAddress, VsockCid, VsockPort},
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

use super::OpenFile;
use crate::{
    BrokerError, BrokerProcess, BrokerTask, Result,
    object::ObjectRights,
    readiness::ReadinessSink,
    socket::{InetOperation, InetTransfer, sync_readiness},
    unix_socket::UnixOperation,
    vsock_socket::VsockOperation,
};

impl BrokerTask<'_> {
    /// Resolve a descriptor once, then dispatch the socket operation on the retained open file.
    pub fn fd_socket(
        &self,
        caller: &BrokerProcess,
        target: SocketTarget,
        operation: FdSocketOperation,
        buffer: Option<&mut (impl ReadBuffer + WriteBuffer)>,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        use FdSocketOperation as Op;
        let mut file = self.io_target(target.into())?;
        let kind = file.object.read().transferred_fd_kind();
        let retry = matches!(target, SocketTarget::Retry(_));
        let Some(kind @ (FdKind::Inet(_) | FdKind::Unix(_) | FdKind::Vsock)) = kind else {
            return Ok(FdResponse::SocketFailed(SocketError::NotSocket));
        };
        match operation {
            Op::Reject => return Ok(FdResponse::Done),
            Op::Send { send, .. } => {
                return self.send_socket_fd(
                    file,
                    kind,
                    buffer.ok_or(BrokerError::InvalidArgument)?,
                    send,
                );
            }
            Op::Receive { receive, .. } => {
                return self.receive_socket_fd(
                    file,
                    kind,
                    buffer.ok_or(BrokerError::InvalidArgument)?,
                    receive,
                    readiness,
                );
            }
            _ => (),
        }
        let wrong_family = Ok(FdResponse::SocketFailed(SocketError::WrongFamily));
        let unsupported = Ok(FdResponse::SocketFailed(SocketError::UnsupportedOperation));
        let no_option = Ok(FdResponse::SocketFailed(SocketError::NoOption));
        let unknown_option = Ok(FdResponse::SocketFailed(SocketError::InvalidArgument));
        let argument_error = |fault| {
            if fault {
                Ok(FdResponse::Fault)
            } else {
                Ok(FdResponse::SocketFailed(SocketError::InvalidArgument))
            }
        };
        let done = Ok(FdResponse::Done);
        match kind {
            FdKind::Inet(socket_type) => {
                let stream = socket_type == SocketType::Stream;
                let op = match operation {
                    Op::Bind {
                        address: FdSocketAddress::Inet(address),
                        ..
                    } => InetOperation::Bind(address),
                    Op::Connect {
                        address: Some(FdSocketAddress::Inet(address)),
                        restart,
                        ..
                    } => InetOperation::Connect { address, restart },
                    Op::Bind { .. } | Op::Connect { .. } => return wrong_family,
                    Op::Accept { flags, cloexec, .. } => {
                        return self.accept_inet_fd(caller, file, flags, cloexec, readiness);
                    }
                    Op::Listen(backlog) => {
                        InetOperation::Listen(backlog.min(MAX_TCP_LISTEN_BACKLOG))
                    }
                    Op::Name { peer, .. } => InetOperation::Name { peer },
                    Op::Shutdown(mode) => InetOperation::Shutdown(mode),
                    Op::GetOption(query) => match query {
                        Query::Value(
                            SocketOptionName::NoDelay | SocketOptionName::OriginalDestination,
                        )
                        | Query::UnsupportedTcp { stream_only: true }
                            if !stream =>
                        {
                            return no_option;
                        }
                        Query::Value(name) => InetOperation::GetOption(name),
                        Query::Error => InetOperation::TakeError,
                        Query::Type => return Ok(FdResponse::SocketType(socket_type)),
                        Query::BufferSize => return Ok(FdResponse::SocketValue(256 * 1024)),
                        Query::PeerCredentials => return no_option,
                        Query::ReceiveErrors if !stream => InetOperation::ReceiveErrors(None),
                        Query::ReceiveErrors
                        | Query::UnsupportedIp
                        | Query::UnsupportedTcp { .. } => return unsupported,
                        Query::Domain => return Ok(FdResponse::SocketFamily(SocketFamily::Inet)),
                        Query::Protocol | Query::Unknown => return unknown_option,
                    },
                    Op::SetOption(setting) => match setting {
                        Setting::Value(SocketOptionValue::NoDelay(_)) if !stream => {
                            return no_option;
                        }
                        Setting::Value(SocketOptionValue::Linger(Some(_))) if stream => {
                            return unsupported;
                        }
                        Setting::Value(SocketOptionValue::Broadcast(false)) => return unsupported,
                        Setting::Value(value) => InetOperation::SetOption(value),
                        Setting::ReceiveErrors(_) if stream => return unsupported,
                        Setting::ReceiveErrors(value) => InetOperation::ReceiveErrors(Some(value)),
                        Setting::Tcp {
                            stream_only: true, ..
                        }
                        | Setting::InvalidValue {
                            stream_only: true, ..
                        } if !stream => return no_option,
                        Setting::Tcp { accepted: true, .. }
                        | Setting::TrafficClass
                        | Setting::BufferSize => return done,
                        Setting::Tcp { .. } | Setting::UnsupportedIp => return unsupported,
                        Setting::InvalidValue {
                            datagram_only: true,
                            ..
                        } if stream => return unsupported,
                        Setting::InvalidValue { fault, .. } => return argument_error(fault),
                        Setting::UnsupportedSocket | Setting::ReadOnlyIp => return no_option,
                        Setting::Unknown => return unknown_option,
                    },
                    Op::CancelConnect => return done,
                    Op::Send { .. } | Op::Receive { .. } | Op::Reject => unreachable!(),
                };
                self.inet_fd(file, op, retry)
            }
            FdKind::Unix(socket_type) => {
                let op = match operation {
                    Op::Bind {
                        address: FdSocketAddress::Unix(_),
                        user,
                        mode,
                    } => UnixOperation::Bind { user, mode },
                    Op::Connect {
                        address: Some(FdSocketAddress::Unix(_)),
                        user,
                        ..
                    } => UnixOperation::Connect { user },
                    Op::Bind { .. } | Op::Connect { .. } => return wrong_family,
                    Op::Accept {
                        flags,
                        cloexec,
                        name,
                    } => {
                        let name = if name.is_some() {
                            buffer.map(|buffer| buffer as &mut dyn ReadBuffer)
                        } else {
                            None
                        };
                        return self.accept_unix_fd(file, flags, name, cloexec, readiness);
                    }
                    Op::Listen(backlog) => UnixOperation::Listen(backlog),
                    Op::Name { peer, .. } => UnixOperation::Name { peer },
                    Op::Shutdown(mode) => UnixOperation::Shutdown(mode),
                    Op::GetOption(query) => match query {
                        Query::Value(
                            SocketOptionName::NoDelay | SocketOptionName::OriginalDestination,
                        ) => return unsupported,
                        Query::Value(name) => UnixOperation::GetOption(name),
                        Query::Error => return Ok(FdResponse::SocketValue(0)),
                        Query::Type => return Ok(FdResponse::SocketType(socket_type)),
                        Query::BufferSize => {
                            return Ok(FdResponse::SocketValue(UNIX_SOCKET_BUFFER_SIZE));
                        }
                        Query::PeerCredentials => return Self::unix_peer_credentials(&mut file),
                        Query::Domain => return Ok(FdResponse::SocketFamily(SocketFamily::Unix)),
                        Query::Protocol | Query::Unknown => return unknown_option,
                        _ => return unsupported,
                    },
                    Op::SetOption(setting) => match setting {
                        Setting::Value(SocketOptionValue::NoDelay(_)) => return unsupported,
                        Setting::Value(value) => UnixOperation::SetOption(value),
                        Setting::BufferSize => return done,
                        Setting::InvalidValue {
                            fault,
                            internet_only: false,
                            ..
                        } => return argument_error(fault),
                        Setting::UnsupportedSocket => return no_option,
                        Setting::Unknown => return unknown_option,
                        _ => return unsupported,
                    },
                    Op::CancelConnect => return done,
                    Op::Send { .. } | Op::Receive { .. } | Op::Reject => unreachable!(),
                };
                self.unix_fd(file, op, buffer)
            }
            FdKind::Vsock => {
                let (op, invalid) = match operation {
                    Op::Bind {
                        address: FdSocketAddress::Vsock(address),
                        ..
                    } => (VsockOperation::Bind(address), false),
                    Op::Bind { .. } => {
                        return Ok(FdResponse::SocketFailed(SocketError::InvalidArgument));
                    }
                    Op::Connect { .. } if retry => (VsockOperation::CheckConnect, false),
                    Op::Connect {
                        address: Some(FdSocketAddress::Vsock(address)),
                        ..
                    } => (VsockOperation::Connect(address), false),
                    // The resource checks its connect state before rejecting the address.
                    Op::Connect { .. } => (
                        VsockOperation::Connect(VsockAddress {
                            cid: VsockCid::ANY,
                            port: VsockPort::ANY,
                        }),
                        true,
                    ),
                    Op::CancelConnect => (VsockOperation::CancelConnect, false),
                    Op::Accept { flags, cloexec, .. } => {
                        return self.accept_vsock_fd(caller, file, flags, cloexec, readiness);
                    }
                    Op::Listen(backlog) => (
                        VsockOperation::Listen(backlog.min(MAX_VSOCK_LISTEN_BACKLOG)),
                        false,
                    ),
                    Op::Name { peer, .. } => (VsockOperation::Name { peer }, false),
                    Op::Shutdown(mode) => (VsockOperation::Shutdown(mode), false),
                    Op::GetOption(query) => match query {
                        Query::Error => (VsockOperation::TakeError, false),
                        Query::Type => return Ok(FdResponse::SocketType(SocketType::Stream)),
                        Query::Domain => return Ok(FdResponse::SocketFamily(SocketFamily::Vsock)),
                        Query::Protocol => return Ok(FdResponse::SocketValue(0)),
                        _ => return no_option,
                    },
                    Op::SetOption(_) => return no_option,
                    Op::Send { .. } | Op::Receive { .. } | Op::Reject => unreachable!(),
                };
                Ok(match self.vsock_fd(file, op)? {
                    FdResponse::SocketFailed(SocketError::NetworkUnreachable) if invalid => {
                        FdResponse::SocketFailed(SocketError::InvalidArgument)
                    }
                    response => response,
                })
            }
            _ => unreachable!("resolved socket"),
        }
    }

    fn send_socket_fd(
        &self,
        file: OpenFile,
        kind: FdKind,
        buffer: &mut (impl ReadBuffer + WriteBuffer),
        send: SocketSend,
    ) -> Result<FdResponse> {
        let SocketSend {
            destination,
            user,
            fds,
            unix_control,
            inet_control,
            udp_control,
            inet_unsupported,
            unix_unsupported,
            out_of_band,
            nonblocking,
            valid,
            more,
        } = send;
        let address_length = if let SocketDestination::Unix(len) = destination {
            len
        } else {
            0
        };
        let offset = usize::from(address_length) + usize::from(fds) * size_of::<u32>();
        let requested = buffer
            .len()
            .checked_sub(offset)
            .ok_or(BrokerError::InvalidArgument)?;
        let fault = Ok(FdResponse::Fault);
        let unsupported = Ok(FdResponse::SocketFailed(SocketError::UnsupportedOperation));
        let wrong_family = Ok(FdResponse::SocketFailed(SocketError::WrongFamily));
        let invalid = Ok(FdResponse::SocketFailed(SocketError::InvalidArgument));
        match kind {
            FdKind::Inet(socket_type) => {
                let stream = socket_type == SocketType::Stream;
                let destination = match destination {
                    SocketDestination::None => None,
                    SocketDestination::Inet(address)
                        if address.port() != 0 && !address.ip().is_unspecified() =>
                    {
                        Some(address)
                    }
                    SocketDestination::Inet(_) => return invalid,
                    _ => return wrong_family,
                };
                if inet_control || (!stream && udp_control) {
                    return invalid;
                }
                if !stream && (more || requested > MAX_UDP_DATAGRAM_SIZE as usize) {
                    return Ok(FdResponse::SocketFailed(SocketError::MessageTooLarge));
                }
                if inet_unsupported {
                    return unsupported;
                }
                let len = if stream {
                    requested.min(MAX_SOCKET_TRANSFER_SIZE as usize)
                } else {
                    requested
                };
                if len > valid as usize {
                    return fault;
                }
                file.require(ObjectRights::WRITE)?;
                let object = file.object.clone();
                let response = self.inet_io(
                    file,
                    stream,
                    InetTransfer::Send {
                        destination,
                        nonblocking,
                    },
                    buffer,
                    offset..offset + len,
                );
                sync_readiness(&object);
                Ok(match response? {
                    FdResponse::SocketFailed(SocketError::Shutdown) if stream => {
                        FdResponse::WriteClosed
                    }
                    response => response,
                })
            }
            FdKind::Unix(socket_type) => {
                if let Some(error) = unix_control {
                    return Ok(FdResponse::UnixFailed(error));
                }
                if !(matches!(
                    destination,
                    SocketDestination::None | SocketDestination::Unix(_)
                ) || socket_type == SocketType::SeqPacket
                    && destination == SocketDestination::InvalidUnix)
                {
                    return wrong_family;
                }
                if unix_unsupported {
                    return invalid;
                }
                let stream = socket_type == SocketType::Stream;
                if !stream && more {
                    return Ok(FdResponse::UnixFailed(UnixSocketError::MessageTooLarge));
                }
                let len = if stream {
                    requested.min(UNIX_SOCKET_BUFFER_SIZE as usize)
                } else {
                    requested
                };
                if len > valid as usize {
                    return fault;
                }
                let operation = UnixOperation::Send {
                    fds,
                    address_length,
                    user,
                    nonblocking,
                    more,
                };
                Ok(match self.unix_fd(file, operation, Some(buffer))? {
                    FdResponse::UnixFailed(UnixSocketError::BrokenPipe) if stream => {
                        FdResponse::WriteClosed
                    }
                    response => response,
                })
            }
            FdKind::Vsock => {
                if out_of_band {
                    return unsupported;
                }
                if destination != SocketDestination::None {
                    return match self.vsock_io(file, buffer, true, false, true, offset..offset)? {
                        FdResponse::Io(_) | FdResponse::SocketFailed(SocketError::Shutdown) => {
                            Ok(FdResponse::SocketFailed(SocketError::AlreadyConnected))
                        }
                        FdResponse::SocketFailed(SocketError::NotConnected) => unsupported,
                        response => Ok(response),
                    };
                }
                let len = requested.min(MAX_SOCKET_TRANSFER_SIZE as usize);
                if len > valid as usize {
                    return fault;
                }
                Ok(
                    match self.vsock_io(
                        file,
                        buffer,
                        true,
                        more || len < requested,
                        nonblocking,
                        offset..offset + len,
                    )? {
                        FdResponse::SocketFailed(SocketError::Shutdown) => FdResponse::WriteClosed,
                        response => response,
                    },
                )
            }
            _ => unreachable!("resolved socket"),
        }
    }

    fn receive_socket_fd(
        &self,
        file: OpenFile,
        kind: FdKind,
        buffer: &mut (impl ReadBuffer + WriteBuffer),
        receive: SocketReceive,
        readiness: &Arc<dyn ReadinessSink>,
    ) -> Result<FdResponse> {
        let SocketReceive {
            capacity,
            writable,
            options,
            more,
            wait_all,
            truncate,
            unix_unsupported,
            vsock_unsupported,
            preserve_error,
        } = receive;
        let requested = capacity as usize;
        if requested > buffer.len() {
            return Err(BrokerError::InvalidArgument);
        }
        match kind {
            FdKind::Inet(socket_type) => {
                file.require(ObjectRights::WAIT)?;
                let stream = socket_type == SocketType::Stream;
                let limit = if !stream {
                    MAX_UDP_DATAGRAM_SIZE
                } else if options.peek {
                    MAX_SOCKET_PEEK_SIZE
                } else {
                    MAX_SOCKET_TRANSFER_SIZE
                };
                let len = requested.min(limit as usize);
                let check = stream && !truncate;
                let probe = check && writable == 0 && len != 0;
                let len = if probe {
                    1
                } else if check {
                    len.min(writable as usize)
                } else {
                    len
                };
                let mut flags = ReceiveFlags::NONE;
                if options.peek || probe {
                    flags.0 |= ReceiveFlags::PEEK.0;
                }
                if wait_all && !probe {
                    flags.0 |= ReceiveFlags::WAITALL.0;
                }
                let transfer = InetTransfer::Receive {
                    flags,
                    more: stream
                        && !options.peek
                        && !probe
                        && wait_all
                        && !options.nonblocking
                        && (more || (requested > len && (!check || writable as usize > len))),
                    nonblocking: options.nonblocking,
                    preserve_error,
                };
                let object = file.object.clone();
                let response = self.inet_io(file, stream, transfer, buffer, 0..len);
                sync_readiness(&object);
                Ok(match response? {
                    FdResponse::Io(n) if probe && n != 0 => FdResponse::Fault,
                    FdResponse::Io(n) if stream && truncate => FdResponse::Discarded(n),
                    FdResponse::Continue { retry, transferred } if stream && truncate => {
                        FdResponse::ContinueDiscarded { retry, transferred }
                    }
                    response => response,
                })
            }
            FdKind::Unix(_) => {
                if unix_unsupported {
                    return Ok(FdResponse::UnixFailed(UnixSocketError::InvalidArgument));
                }
                self.receive_unix_fd(file, buffer, capacity, writable, options, readiness)
            }
            FdKind::Vsock => {
                if vsock_unsupported {
                    return Ok(FdResponse::SocketFailed(SocketError::UnsupportedOperation));
                }
                let len = requested.min(MAX_SOCKET_TRANSFER_SIZE as usize);
                if len != 0 && writable == 0 {
                    return Ok(
                        match self.vsock_fd(
                            file,
                            VsockOperation::Probe {
                                nonblocking: options.nonblocking,
                            },
                        )? {
                            FdResponse::Io(n) if n != 0 => FdResponse::Fault,
                            response => response,
                        },
                    );
                }
                self.vsock_io(
                    file,
                    buffer,
                    false,
                    false,
                    options.nonblocking,
                    0..len.min(writable as usize),
                )
            }
            _ => unreachable!("resolved socket"),
        }
    }
}
