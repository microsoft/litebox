// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;

use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::FdPeer;
use litebox_broker_protocol::fd::{
    FD_LIST_STRIDE, FdCreate, FdInfo, FdIoTarget, FdOperation, FdPollEvent, FdRequest, FdResponse,
    GuestFd, InetOperation, InetTarget, InetTransfer, ReceivedFd, UnixOperation, VsockOperation,
};
use litebox_broker_protocol::fs::OpenFileRequest;
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::readiness_queue::{READY_EVENT_SIZE, ReadyEvent};
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence};
use litebox_broker_protocol::unix_socket::UNIX_SOCKET_NAME_SLOT;
use litebox_broker_protocol::{ObjectHandle, ProcessId};
use litebox_broker_transport::channel::LocalCallChannel;

use crate::{BrokerLocal, BrokerLocalError, Result};

impl<Channel: LocalCallChannel> BrokerLocal<Channel> {
    /// Sends a descriptor-table operation.
    ///
    /// # Panics
    /// Panics if the response is not a descriptor-table response.
    pub fn fd_request(&self, request: FdRequest) -> Result<FdResponse, Channel::Error> {
        match self.request(BrokerOperation::Fd(request))? {
            BrokerResult::Fd(response) => Ok(response),
            response => panic!("unexpected broker fd response: {response:?}"),
        }
    }

    /// Samples all requested descriptors, overwriting `events` with the installed ones.
    pub fn poll_fds(
        &self,
        pending_child: Option<ProcessId>,
        nfds: u32,
        buffer: SharedBufferSequence,
        bitmap: &[u8],
        events: &mut Vec<FdPollEvent>,
    ) -> Result<(), Channel::Error> {
        let bitmap_len = u32::try_from(bitmap.len())
            .map_err(|_| BrokerLocalError::Broker(ErrorCode::InvalidArgument))?;
        self.write_shared_buffer_at(buffer, 0, bitmap);
        let FdResponse::Polled(count) = self.fd_request(FdRequest {
            pending_child,
            operation: FdOperation::Poll {
                nfds,
                bitmap_len,
                buffer,
            },
        })?
        else {
            return Err(BrokerLocalError::Broker(ErrorCode::Internal));
        };
        let count = count as usize;
        if count > buffer.length() as usize / FdPollEvent::SIZE {
            return Err(BrokerLocalError::Broker(ErrorCode::Internal));
        }
        events.clear();
        events
            .try_reserve_exact(count)
            .map_err(|_| BrokerLocalError::Broker(ErrorCode::OutOfMemory))?;
        let mut record = [0; FdPollEvent::SIZE];
        for index in 0..count {
            self.read_shared_buffer_at(buffer, index * record.len(), &mut record);
            events.push(FdPollEvent::decode(&record));
        }
        Ok(())
    }

    /// Takes ready events or returns the queue's identity for an interruptible local wait.
    pub fn fd_epoll_take(
        &self,
        pending_child: Option<ProcessId>,
        queue: GuestFd,
        expected: Option<ObjectHandle>,
        buffer: SharedBufferSequence,
        events: &mut [ReadyEvent],
    ) -> Result<(ObjectHandle, usize), Channel::Error> {
        let FdResponse::EpollReady { object, count } = self.fd_request(FdRequest {
            pending_child,
            operation: FdOperation::EpollTake {
                queue,
                expected,
                buffer,
            },
        })?
        else {
            return Err(BrokerLocalError::Broker(ErrorCode::Internal));
        };
        let count = count as usize;
        if count > buffer.length() as usize / READY_EVENT_SIZE as usize
            || expected.is_some_and(|expected| expected != object)
        {
            return Err(BrokerLocalError::Broker(ErrorCode::Internal));
        }
        let events = events
            .get_mut(..count)
            .ok_or(BrokerLocalError::Broker(ErrorCode::Internal))?;
        let mut record = [0; READY_EVENT_SIZE as usize];
        for (index, event) in events.iter_mut().enumerate() {
            self.read_shared_buffer_at(buffer, index * record.len(), &mut record);
            *event = ReadyEvent::decode(&record);
        }
        Ok((object, count))
    }

    /// Attempts fd I/O, staging write data or copying back any bytes read.
    pub fn fd_io(
        &self,
        pending_child: Option<ProcessId>,
        file: FdIoTarget,
        buffer: SharedBufferSequence,
        write: bool,
        more: bool,
        bytes: &mut [u8],
    ) -> Result<FdResponse, Channel::Error> {
        self.transfer_fd(
            pending_child,
            buffer,
            bytes,
            write,
            more,
            FdOperation::Io {
                file,
                buffer,
                write,
                more,
            },
        )
    }

    /// Stages one vsock stream transfer.
    #[expect(clippy::too_many_arguments, reason = "vsock I/O request fields")]
    pub fn fd_vsock_io(
        &self,
        pending_child: Option<ProcessId>,
        socket: FdIoTarget,
        buffer: SharedBufferSequence,
        write: bool,
        more: bool,
        nonblocking: bool,
        bytes: &mut [u8],
    ) -> Result<FdResponse, Channel::Error> {
        self.transfer_fd(
            pending_child,
            buffer,
            bytes,
            write,
            more,
            FdOperation::Vsock {
                socket,
                operation: VsockOperation::Io {
                    buffer,
                    write,
                    more,
                    nonblocking,
                },
            },
        )
    }

    /// Stages one IPv4 socket transfer, copying send data in or received data back out.
    ///
    /// The caller must retain exclusive ownership of the shared-buffer sequence's slots
    /// until this method returns. The sequence must cover exactly `bytes.len()` bytes.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response outside the fd response family, or if a
    /// nonempty send's data does not match the sequence length.
    pub fn fd_inet_io(
        &self,
        pending_child: Option<ProcessId>,
        socket: InetTarget,
        buffer: SharedBufferSequence,
        transfer: InetTransfer,
        bytes: &mut [u8],
    ) -> Result<FdResponse, Channel::Error> {
        self.transfer_fd(
            pending_child,
            buffer,
            bytes,
            matches!(transfer, InetTransfer::Send { .. }),
            false,
            FdOperation::Inet {
                socket,
                operation: InetOperation::Io { buffer, transfer },
            },
        )
    }

    /// Stages Unix socket data and descriptor records for one I/O attempt.
    pub fn fd_unix_io(
        &self,
        pending_child: Option<ProcessId>,
        operation: FdOperation,
        bytes: &mut [u8],
    ) -> Result<FdResponse, Channel::Error> {
        let invalid = BrokerLocalError::Broker(ErrorCode::InvalidArgument);
        let (buffer, input, capacity, names, max_fds) = match &operation {
            FdOperation::Unix { operation, .. } => match *operation {
                UnixOperation::Send { buffer, .. }
                | UnixOperation::Bind { buffer, .. }
                | UnixOperation::Connect { buffer, .. } => (buffer, true, 0, false, 0),
                UnixOperation::Receive {
                    buffer,
                    capacity,
                    options,
                } => (
                    buffer,
                    false,
                    capacity as usize,
                    options.source,
                    options.max_fds,
                ),
                UnixOperation::Name { buffer, .. } => (buffer, false, 0, true, 0),
                _ => return Err(invalid),
            },
            FdOperation::Create {
                object:
                    FdCreate::AcceptUnix {
                        name: Some(buffer), ..
                    },
                ..
            } => (*buffer, false, 0, true, 0),
            _ => return Err(invalid),
        };
        if bytes.len() != buffer.length() as usize {
            return Err(invalid);
        }
        if input {
            self.write_shared_buffer(buffer, bytes);
        }
        let response = self.fd_request(FdRequest {
            pending_child,
            operation,
        })?;
        let error = BrokerLocalError::Broker(ErrorCode::Internal);
        match response {
            FdResponse::UnixReceived {
                received,
                fds,
                source_length,
                ..
            } => {
                let received = received as usize;
                let name_len = usize::from(source_length);
                let name_size = usize::from(names) * UNIX_SOCKET_NAME_SLOT;
                if input || received > capacity || fds > max_fds || name_len > name_size {
                    return Err(error);
                }
                let fd_offset = capacity + name_size;
                let end = fd_offset + fds as usize * ReceivedFd::STRIDE;
                let (data, tail) = bytes.get_mut(..end).ok_or(error)?.split_at_mut(capacity);
                self.read_shared_buffer(buffer, &mut data[..received]);
                self.read_shared_buffer_at(buffer, capacity, &mut tail[..name_len]);
                self.read_shared_buffer_at(buffer, fd_offset, &mut tail[name_size..]);
            }
            FdResponse::UnixName(len)
            | FdResponse::Installed {
                peer: Some(FdPeer::Unix(len)),
                ..
            } => {
                if !names || len == 0 {
                    return Err(error);
                }
                self.read_shared_buffer(buffer, bytes.get_mut(..usize::from(len)).ok_or(error)?);
            }
            _ => (),
        }
        Ok(response)
    }

    fn transfer_fd(
        &self,
        pending_child: Option<ProcessId>,
        buffer: SharedBufferSequence,
        bytes: &mut [u8],
        write: bool,
        more: bool,
        operation: FdOperation,
    ) -> Result<FdResponse, Channel::Error> {
        if write && !bytes.is_empty() {
            self.write_shared_buffer(buffer, bytes);
        }
        let inet = matches!(operation, FdOperation::Inet { .. });
        let response = self.fd_request(FdRequest {
            pending_child,
            operation,
        })?;
        let count = match response {
            FdResponse::Io(count) => count as usize,
            FdResponse::WouldBlock { transferred, .. }
                if !inet && (transferred as usize) < bytes.len().max(1) =>
            {
                transferred as usize
            }
            FdResponse::InetDatagram(data)
                if inet
                    && !write
                    && data.received as usize
                        == (data.datagram_length as usize).min(bytes.len()) =>
            {
                data.received as usize
            }
            FdResponse::FileFailed(_) | FdResponse::SocketFailed(_) => return Ok(response),
            FdResponse::InetWouldBlock { .. } if inet => return Ok(response),
            FdResponse::Continue { transferred, .. }
                if transferred != 0
                    && if write {
                        more || (transferred as usize) < bytes.len()
                    } else {
                        inet
                    } =>
            {
                transferred as usize
            }
            _ => return Err(BrokerLocalError::Broker(ErrorCode::Internal)),
        };
        if count > bytes.len() {
            return Err(BrokerLocalError::Broker(ErrorCode::Internal));
        }
        if !write && count != 0 {
            self.read_shared_buffer(buffer, &mut bytes[..count]);
        }
        Ok(response)
    }

    /// Stages an open path and asks the broker to open and install it.
    pub fn open_fd(
        &self,
        pending_child: Option<ProcessId>,
        request: OpenFileRequest,
        path: &str,
        cloexec: bool,
    ) -> Result<FdResponse, Channel::Error> {
        self.write_file_buffer(request.path, path.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        self.fd_request(FdRequest {
            pending_child,
            operation: FdOperation::Create {
                object: FdCreate::Open(request),
                cloexec,
            },
        })
    }

    /// Lists the selected table, optionally sweeping CLOEXEC first.
    ///
    /// # Panics
    /// Panics if the broker returns a malformed snapshot.
    pub fn list_fds(
        &self,
        pending_child: Option<ProcessId>,
        buffer: SharedBufferSequence,
        exec: bool,
    ) -> Result<(u64, Vec<FdInfo>), Channel::Error> {
        let operation = if exec {
            FdOperation::Exec(Some(buffer))
        } else {
            FdOperation::List(buffer)
        };
        let response = self.fd_request(FdRequest {
            pending_child,
            operation,
        })?;
        let FdResponse::Listed { revision, entries } = response else {
            panic!("unexpected broker fd list response: {response:?}");
        };
        let count = entries as usize;
        assert!(
            count <= buffer.length() as usize / FD_LIST_STRIDE,
            "oversized fd snapshot"
        );
        let mut fds = Vec::new();
        fds.try_reserve_exact(count)
            .map_err(|_| BrokerLocalError::Broker(ErrorCode::OutOfMemory))?;
        for index in 0..count {
            let mut record = [0; FD_LIST_STRIDE];
            self.read_shared_buffer_at(buffer, index * FD_LIST_STRIDE, &mut record);
            fds.push(FdInfo::read(&record).expect("invalid fd snapshot record"));
        }
        Ok((revision, fds))
    }
}
