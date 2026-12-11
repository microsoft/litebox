// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;
use litebox_broker_core::BrokerError;
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fd::{
    FD_LIST_BUFFER_SIZE, FD_LIST_STRIDE, FD_POLL_BITMAP_SIZE, FdCreate, FdFileOperation, FdKind,
    FdOperation, FdPeer, FdPollEvent, FdRequest, FdResponse, GuestFd, UnixOperation,
    VsockOperation,
};
use litebox_broker_protocol::fs::{
    FileAccessMode, FileOpenFlags, FileType, MAX_FILE_TRANSFER_SIZE,
};
use litebox_broker_protocol::readiness_queue::{
    GUEST_ENTRY_SIZE, MAX_READINESS_QUEUE_EVENTS, READY_EVENT_SIZE,
};
use litebox_broker_protocol::socket::{MAX_SOCKET_TRANSFER_SIZE, SocketType};
use litebox_broker_protocol::unix_socket::{MAX_UNIX_SOCKET_TRANSFER_SIZE, UNIX_SOCKET_NAME_SLOT};
use litebox_platform::buffer::ReadBuffer;
use litebox_platform::buffer::WriteBuffer as _;

use super::{
    Arc, BrokerOperation, BrokerProcess, BrokerResult, FileError, FileRequest, FileResponse,
    ReadinessSink, RequestResult, SharedBufferPool, SharedBufferSequence, SharedMemory,
    SocketRequest, SocketResponse, handle_request, write_shared_buffer,
};

pub(super) fn handle<Memory: SharedMemory>(
    process: &BrokerProcess,
    request: FdRequest,
    buffers: &SharedBufferPool<Memory>,
    readiness: &Arc<dyn ReadinessSink>,
) -> RequestResult<FdResponse> {
    if let FdOperation::File {
        fd,
        operation: FdFileOperation::Chdir(user),
    } = request.operation
    {
        return Ok(
            litebox_broker_core::fs::fchdir(process, request.pending_child, fd, user)?
                .map_or_else(FdResponse::FileFailed, |()| FdResponse::Done),
        );
    }
    process.with_fd_target(request.pending_child, |target| {
        Ok(match request.operation {
            FdOperation::Create { object, cloexec } => {
                create(process, target, object, cloexec, buffers, readiness)?
            }
            FdOperation::Vsock { socket, operation } => match operation {
                VsockOperation::Io { buffer, .. } => {
                    let mut buffer =
                        super::shared_buffer(buffers, buffer, MAX_SOCKET_TRANSFER_SIZE)?;
                    target.fd_vsock(socket, operation, Some(&mut buffer))?
                }
                VsockOperation::Listen(backlog)
                    if backlog
                        > litebox_broker_protocol::vsock_socket::MAX_VSOCK_LISTEN_BACKLOG =>
                {
                    return Err(super::RequestFailure::Abort(
                        super::ErrorCode::MalformedRequest,
                    ));
                }
                _ => target.fd_vsock(socket, operation, None::<&mut super::SharedBuffer<'_>>)?,
            },
            FdOperation::Unix { socket, operation } => {
                let mut staged = match operation {
                    UnixOperation::Send { buffer, .. } | UnixOperation::Receive { buffer, .. } => {
                        Some(super::shared_buffer(
                            buffers,
                            buffer,
                            MAX_UNIX_SOCKET_TRANSFER_SIZE,
                        )?)
                    }
                    UnixOperation::Bind { buffer, .. }
                    | UnixOperation::Connect { buffer, .. }
                    | UnixOperation::Name { buffer, .. } => Some(super::shared_buffer(
                        buffers,
                        buffer,
                        u32::try_from(UNIX_SOCKET_NAME_SLOT).unwrap(),
                    )?),
                    _ => None,
                };
                target.fd_unix(socket.into(), operation, staged.as_mut(), readiness)?
            }
            FdOperation::Close(fd) => FdResponse::Changed(target.close_fd(fd)?),
            FdOperation::Rollback {
                first,
                second,
                installed,
            } => {
                let (revision, first, second) = target.rollback_fds(first, second, installed)?;
                FdResponse::RolledBack {
                    revision,
                    first,
                    second,
                }
            }
            FdOperation::CloseRange {
                first,
                last,
                cloexec,
            } => FdResponse::Changed(target.sweep_fds(first, last, cloexec, false)?),
            FdOperation::Duplicate {
                fd,
                target: placement,
                cloexec,
            } => {
                let (first, revision) = target.duplicate_fd(fd, placement, cloexec)?;
                FdResponse::Installed {
                    first,
                    revision,
                    second: None,
                    peer: None,
                }
            }
            FdOperation::GetCloexec(fd) => FdResponse::Cloexec(target.fd_cloexec(fd, None)?),
            FdOperation::SetCloexec { fd, cloexec } => {
                FdResponse::Cloexec(target.fd_cloexec(fd, Some(cloexec))?)
            }
            FdOperation::Exec(None) => {
                FdResponse::Changed(target.sweep_fds(GuestFd(0), GuestFd(u32::MAX), false, true)?)
            }
            FdOperation::Exec(Some(buffer)) => {
                target.sweep_fds(GuestFd(0), GuestFd(u32::MAX), false, true)?;
                list(target, buffer, buffers)?
            }
            FdOperation::List(buffer) => {
                if request.pending_child.is_some() {
                    target.register_readiness(readiness)?;
                }
                list(target, buffer, buffers)?
            }
            FdOperation::Io {
                file,
                buffer,
                write,
                more,
            } => {
                let mut buffer = super::shared_buffer(buffers, buffer, MAX_FILE_TRANSFER_SIZE)?;
                target.fd_io(file, &mut buffer, write, more)?
            }
            FdOperation::CancelIo(retry) => {
                target.cancel_fd_io(retry)?;
                FdResponse::Done
            }
            FdOperation::Stat(file) => litebox_broker_core::fs::stat(target, file)?,
            FdOperation::GetStatus(fd) => target.fd_status(fd, None)?,
            FdOperation::SetStatus { fd, mask, flags } => {
                target.fd_status(fd, Some((mask, flags)))?
            }
            FdOperation::TimerGet(fd) => target.fd_timer(fd, None)?,
            FdOperation::TimerSet { fd, setting } => target.fd_timer(fd, Some(setting))?,
            FdOperation::Poll {
                nfds,
                bitmap_len,
                buffer,
            } => {
                let bitmap_len = bitmap_len as usize;
                if bitmap_len > FD_POLL_BITMAP_SIZE || bitmap_len > buffer.length() as usize {
                    return Err(super::RequestFailure::Abort(
                        super::ErrorCode::MalformedRequest,
                    ));
                }
                let input = super::shared_buffer(buffers, buffer, FD_LIST_BUFFER_SIZE)?;
                let mut bitmap = super::allocate_zeroed(bitmap_len)?;
                input
                    .copy_to_slice_at(0, &mut bitmap)
                    .map_err(|_| BrokerError::Internal)?;
                let events = target.fd_poll(nfds, &bitmap)?;
                let length = events.len() * FdPollEvent::SIZE;
                if length > buffer.length() as usize {
                    return Err(BrokerError::InvalidArgument.into());
                }
                let mut bytes = Vec::new();
                bytes
                    .try_reserve_exact(length)
                    .map_err(|_| BrokerError::OutOfMemory)?;
                for event in &events {
                    bytes.extend_from_slice(&event.encode());
                }
                write_shared_buffer(buffers, buffer, &bytes, FD_LIST_BUFFER_SIZE)?;
                FdResponse::Polled(u32::try_from(events.len()).expect("bounded fd table"))
            }
            FdOperation::EpollCtl {
                queue,
                target: fd,
                control,
            } => target.fd_epoll_ctl(queue, fd, control)?,
            FdOperation::EpollTake {
                queue,
                expected,
                buffer,
            } => {
                const MAX_LENGTH: u32 = MAX_READINESS_QUEUE_EVENTS * READY_EVENT_SIZE;
                let length = buffer.length();
                if length == 0 || length % READY_EVENT_SIZE != 0 {
                    return Err(super::RequestFailure::Abort(
                        super::ErrorCode::MalformedRequest,
                    ));
                }
                super::validate_shared_buffer(buffer, MAX_LENGTH)?;
                // Allocate before taking events, since a failure afterwards would lose them.
                let mut encoded = Vec::new();
                encoded
                    .try_reserve_exact(length as usize)
                    .map_err(|_| BrokerError::OutOfMemory)?;
                let (object, taken) =
                    target.fd_epoll_take(queue, expected, (length / READY_EVENT_SIZE) as usize)?;
                for event in &taken.events {
                    encoded.extend_from_slice(&event.encode());
                }
                write_shared_buffer(buffers, buffer, &encoded, MAX_LENGTH)?;
                FdResponse::EpollReady {
                    object,
                    count: u32::try_from(taken.events.len()).expect("bounded epoll events"),
                    guest_entries: u32::try_from(taken.guest_entries).unwrap_or(u32::MAX),
                    guest_turn: taken.guest_turn,
                }
            }
            FdOperation::EpollListGuest {
                queue,
                expected,
                after,
                buffer,
            } => {
                const MAX_LENGTH: u32 = MAX_READINESS_QUEUE_EVENTS * GUEST_ENTRY_SIZE;
                let length = buffer.length();
                if length == 0 || length % GUEST_ENTRY_SIZE != 0 {
                    return Err(super::RequestFailure::Abort(
                        super::ErrorCode::MalformedRequest,
                    ));
                }
                super::validate_shared_buffer(buffer, MAX_LENGTH)?;
                let entries = target.fd_epoll_list_guest(
                    queue,
                    expected,
                    after,
                    (length / GUEST_ENTRY_SIZE) as usize,
                )?;
                let mut encoded = Vec::new();
                encoded
                    .try_reserve_exact(entries.len() * GUEST_ENTRY_SIZE as usize)
                    .map_err(|_| BrokerError::OutOfMemory)?;
                for entry in &entries {
                    encoded.extend_from_slice(&entry.encode());
                }
                write_shared_buffer(buffers, buffer, &encoded, MAX_LENGTH)?;
                FdResponse::EpollGuestEntries(
                    u32::try_from(entries.len()).expect("bounded guest entries"),
                )
            }
            FdOperation::EpollClaimGuest {
                queue,
                expected,
                id,
                revision,
                edge,
            } => FdResponse::EpollClaimed(
                target.fd_epoll_claim_guest(queue, expected, id, revision, edge)?,
            ),
            FdOperation::SignalMask { file, mask, retain } => {
                target.fd_signal_mask(file, mask, retain)?
            }
            FdOperation::File {
                fd,
                operation: FdFileOperation::MapShared { end, write },
            } => FdResponse::FileFailed(
                litebox_broker_core::fs::fd_map_shared(target, fd, end, write)?
                    .err()
                    .unwrap_or(FileError::NoSuchDevice),
            ),
            FdOperation::File { fd, operation } => {
                if let FdFileOperation::Directory { buffer, .. } = operation {
                    let mut output = super::shared_buffer(buffers, buffer, MAX_FILE_TRANSFER_SIZE)?;
                    litebox_broker_core::fs::fd_operation(target, fd, operation, Some(&mut output))?
                } else {
                    litebox_broker_core::fs::fd_operation(target, fd, operation, None)?
                }
            }
            FdOperation::FileAttribute {
                target: file,
                operation,
            } => litebox_broker_core::fs::file_attribute_operation(target, file, operation)?,
            FdOperation::Terminal { file, operation } => target.fd_terminal(file, operation)?,
            FdOperation::SetIoctlCloexec { fd, cloexec } => target.fd_ioctl_cloexec(fd, cloexec)?,
            FdOperation::PidfdSignal { fd, signal } => {
                match litebox_broker_core::signal::send_pidfd(target, fd, signal) {
                    Ok(()) => FdResponse::Done,
                    Err(BrokerError::PeerClosed) => FdResponse::PidfdMissing { thread: false },
                    Err(error) => return Err(error.into()),
                }
            }
            FdOperation::PidfdWait {
                target: wait,
                nohang,
            } => target.fd_pidfd_wait(process, wait, nohang)?,
            FdOperation::PidfdJoin {
                fd,
                children_pid_namespace,
                mount_view,
            } => {
                match process.join_pidfd_namespaces(target, fd, children_pid_namespace, mount_view)
                {
                    Ok(joined) => FdResponse::JoinedNamespaces(joined),
                    Err(BrokerError::PeerClosed) => FdResponse::PidfdMissing { thread: false },
                    Err(error) => return Err(error.into()),
                }
            }
        })
    })
}

fn list<Memory: SharedMemory>(
    target: &BrokerProcess,
    buffer: SharedBufferSequence,
    buffers: &SharedBufferPool<Memory>,
) -> RequestResult<FdResponse> {
    let (revision, bytes) = target.list_fds(buffer.length() as usize)?;
    write_shared_buffer(buffers, buffer, &bytes, FD_LIST_BUFFER_SIZE)?;
    Ok(FdResponse::Listed {
        revision,
        entries: u32::try_from(bytes.len() / FD_LIST_STRIDE).expect("bounded snapshot size"),
    })
}

/// Reserves one descriptor, then creates its object with `create` and installs it.
fn install_one(
    process: &BrokerProcess,
    target: &BrokerProcess,
    cloexec: bool,
    kind: FdKind,
    readiness: &Arc<dyn ReadinessSink>,
    create: impl FnOnce() -> litebox_broker_core::Result<ObjectHandle>,
) -> RequestResult<FdResponse> {
    let pending = target.reserve_fds::<1>(cloexec)?;
    let handle = create()?;
    let ([first], revision) = pending.install(process, target, [(handle, kind)], readiness)?;
    Ok(FdResponse::Installed {
        revision,
        first,
        second: None,
        peer: None,
    })
}

fn create<Memory: SharedMemory>(
    process: &BrokerProcess,
    target: &BrokerProcess,
    object: FdCreate,
    cloexec: bool,
    buffers: &SharedBufferPool<Memory>,
    readiness: &Arc<dyn ReadinessSink>,
) -> RequestResult<FdResponse> {
    let (operation, kind) = match object {
        FdCreate::Open(request) => (
            BrokerOperation::File(FileRequest::Open(request)),
            FdKind::File,
        ),
        FdCreate::Pipe {
            capacity,
            atomic_write_size,
            flags,
        } => {
            let pending = target.reserve_fds::<2>(cloexec)?;
            let (read, write) =
                litebox_broker_core::pipe::create(process, capacity, atomic_write_size, flags)?;
            let ([first, second], revision) = pending.install(
                process,
                target,
                [(read, FdKind::PipeRead), (write, FdKind::PipeWrite)],
                readiness,
            )?;
            return Ok(FdResponse::Installed {
                first,
                second: Some(second),
                revision,
                peer: None,
            });
        }
        FdCreate::UnixPair(request) => {
            let pending = target.reserve_fds::<2>(cloexec)?;
            let kind = FdKind::Unix(request.socket_type);
            let (first, second) = litebox_broker_core::unix_socket::create_pair(
                target,
                request.socket_type,
                request.flags,
                readiness,
            )?;
            let ([first, second], revision) =
                pending.install(target, target, [(first, kind), (second, kind)], readiness)?;
            return Ok(FdResponse::Installed {
                first,
                second: Some(second),
                revision,
                peer: None,
            });
        }
        FdCreate::Inet(request) => (
            BrokerOperation::Socket(SocketRequest::Create(request)),
            FdKind::Inet(request.socket_type),
        ),
        FdCreate::Unix(request) => {
            let pending = target.reserve_fds::<1>(cloexec)?;
            let handle = litebox_broker_core::unix_socket::create(
                target,
                request.socket_type,
                request.flags,
                readiness,
            )?;
            let kind = FdKind::Unix(request.socket_type);
            let ([first], revision) =
                pending.install(target, target, [(handle, kind)], readiness)?;
            return Ok(FdResponse::Installed {
                first,
                revision,
                second: None,
                peer: None,
            });
        }
        FdCreate::Vsock(request) => {
            let pending = target.reserve_fds::<1>(cloexec)?;
            let handle =
                litebox_broker_core::vsock_socket::create(process, request, readiness.clone())?;
            let ([first], revision) =
                pending.install(process, target, [(handle, FdKind::Vsock)], readiness)?;
            return Ok(FdResponse::Installed {
                first,
                revision,
                second: None,
                peer: None,
            });
        }
        FdCreate::AcceptInet(request) => (
            BrokerOperation::Socket(SocketRequest::Accept(request)),
            FdKind::Inet(SocketType::Stream),
        ),
        FdCreate::AcceptUnix {
            listener,
            flags,
            name,
        } => {
            let mut staged = name
                .map(|buffer| {
                    super::shared_buffer(
                        buffers,
                        buffer,
                        u32::try_from(UNIX_SOCKET_NAME_SLOT).unwrap(),
                    )
                })
                .transpose()?;
            return Ok(target.fd_accept_unix(
                listener.into(),
                flags,
                staged.as_mut().map(|buffer| buffer as &mut dyn ReadBuffer),
                cloexec,
                readiness,
            )?);
        }
        FdCreate::AcceptVsock { listener, flags } => {
            return Ok(target.fd_accept_vsock(process, listener, flags, cloexec, readiness)?);
        }
        FdCreate::Event {
            initial_count,
            flags,
            semaphore,
        } => {
            return install_one(process, target, cloexec, FdKind::Event, readiness, || {
                litebox_broker_core::event::create_with_mode(
                    process,
                    initial_count,
                    flags,
                    semaphore,
                )
            });
        }
        FdCreate::Timer(request) => {
            return install_one(process, target, cloexec, FdKind::Timer, readiness, || {
                litebox_broker_core::timer::create(process, readiness, request.flags, request.clock)
            });
        }
        FdCreate::SignalMask { mask, flags } => {
            return install_one(
                process,
                target,
                cloexec,
                FdKind::SignalMask,
                readiness,
                || litebox_broker_core::signal_mask::create(process, mask, flags),
            );
        }
        FdCreate::Epoll => {
            let pending = target.reserve_fds::<1>(cloexec)?;
            let handle = litebox_broker_core::readiness_queue::create(process, readiness)?;
            let ([first], revision) =
                pending.install(process, target, [(handle, FdKind::Epoll)], readiness)?;
            return Ok(FdResponse::Installed {
                revision,
                first,
                second: None,
                peer: None,
            });
        }
        FdCreate::Pidfd(request) => {
            return Ok(target.create_pidfd(process, request, cloexec, readiness)?);
        }
    };
    let pending = target.reserve_fds::<1>(cloexec)?;
    let write_file = matches!(&operation, BrokerOperation::File(FileRequest::Open(request))
        if !request.flags.contains(FileOpenFlags::PATH) && matches!(request.access, FileAccessMode::WriteOnly | FileAccessMode::ReadWrite));
    let result = handle_request(process, operation, buffers, readiness)?;
    let (handle, peer) = match result {
        BrokerResult::File(FileResponse::Open(response)) => {
            if write_file {
                let result = litebox_broker_core::fs::handle_status(process, response.handle);
                let error = match result {
                    Ok(Ok(status)) if status.file_type == FileType::Directory => {
                        Some(FileError::IsDirectory)
                    }
                    Ok(Ok(_)) => None,
                    Ok(Err(error)) => Some(error),
                    Err(error) => {
                        let _ = process.close_object_reference(response.handle);
                        return Err(error.into());
                    }
                };
                if let Some(error) = error {
                    process.close_object_reference(response.handle)?;
                    return Ok(FdResponse::FileFailed(error));
                }
            }
            (response.handle, None)
        }
        BrokerResult::Socket(SocketResponse::Create(response)) => (response.handle, None),
        BrokerResult::Socket(SocketResponse::Accept(response)) => {
            (response.handle, Some(FdPeer::Inet(response.remote_address)))
        }
        BrokerResult::File(FileResponse::Failed(error)) => {
            return Ok(FdResponse::FileFailed(error));
        }
        BrokerResult::Socket(SocketResponse::Failed(error)) => {
            return Ok(FdResponse::SocketFailed(error));
        }
        _ => unreachable!(),
    };
    let ([first], revision) = pending.install(process, target, [(handle, kind)], readiness)?;
    Ok(FdResponse::Installed {
        first,
        second: None,
        revision,
        peer,
    })
}
