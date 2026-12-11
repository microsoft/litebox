// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;

use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::FdPeer;
use litebox_broker_protocol::fd::{
    FD_LIST_STRIDE, FdCreate, FdInfo, FdIoMode, FdIoTarget, FdOperation, FdPollEvent, FdRequest,
    FdResponse, FdSocketOperation, GuestFd, ReceivedFd,
};
use litebox_broker_protocol::fs::OpenFileRequest;
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::readiness_queue::{
    GUEST_ENTRY_SIZE, GuestEntry, READY_EVENT_SIZE, ReadyEvent,
};
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence};
use litebox_broker_protocol::unix_socket::UNIX_SOCKET_NAME_SLOT;
use litebox_broker_protocol::{ObjectHandle, ProcessId};
use litebox_broker_transport::channel::LocalCallChannel;

use crate::{BrokerLocal, BrokerLocalError, Result};

/// What an epoll take returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EpollTaken {
    /// The queue's identity, to wait on if no events were taken.
    pub object: ObjectHandle,
    /// How many ready events were stored.
    pub count: usize,
    /// How many enabled entries whose readiness the guest decides this process added.
    pub guest_entries: usize,
    /// Whether the take left the queue's ready entries for a later take, so that the caller
    /// reports the entries whose readiness the guest decides first.
    pub guest_turn: bool,
}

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
            events.push(
                FdPollEvent::decode(&record)
                    .map_err(|_| BrokerLocalError::Broker(ErrorCode::Internal))?,
            );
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
    ) -> Result<EpollTaken, Channel::Error> {
        let FdResponse::EpollReady {
            object,
            count,
            guest_entries,
            guest_turn,
        } = self.fd_request(FdRequest {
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
        Ok(EpollTaken {
            object,
            count,
            guest_entries: guest_entries as usize,
            guest_turn,
        })
    }

    /// Lists up to `entries.len()` of the queue's enabled entries whose readiness the guest
    /// decides that this process added, from the first after `after`, or if `None`, after the
    /// one last claimed, returning how many it stored.
    pub fn fd_epoll_list_guest(
        &self,
        pending_child: Option<ProcessId>,
        queue: GuestFd,
        expected: Option<ObjectHandle>,
        after: Option<u64>,
        buffer: SharedBufferSequence,
        entries: &mut [GuestEntry],
    ) -> Result<usize, Channel::Error> {
        let FdResponse::EpollGuestEntries(count) = self.fd_request(FdRequest {
            pending_child,
            operation: FdOperation::EpollListGuest {
                queue,
                expected,
                after,
                buffer,
            },
        })?
        else {
            return Err(BrokerLocalError::Broker(ErrorCode::Internal));
        };
        let count = count as usize;
        if count > buffer.length() as usize / GUEST_ENTRY_SIZE as usize {
            return Err(BrokerLocalError::Broker(ErrorCode::Internal));
        }
        let entries = entries
            .get_mut(..count)
            .ok_or(BrokerLocalError::Broker(ErrorCode::Internal))?;
        let mut record = [0; GUEST_ENTRY_SIZE as usize];
        for (index, entry) in entries.iter_mut().enumerate() {
            self.read_shared_buffer_at(buffer, index * record.len(), &mut record);
            *entry = GuestEntry::decode(&record);
        }
        Ok(count)
    }

    /// Claims the report of the queue's entry `id`, whose readiness the guest decides, as listed
    /// at `revision`, with the guest's `edge`, returning whether it did.
    pub fn fd_epoll_claim_guest(
        &self,
        pending_child: Option<ProcessId>,
        queue: GuestFd,
        expected: Option<ObjectHandle>,
        id: u64,
        revision: u32,
        edge: u64,
    ) -> Result<bool, Channel::Error> {
        match self.fd_request(FdRequest {
            pending_child,
            operation: FdOperation::EpollClaimGuest {
                queue,
                expected,
                id,
                revision,
                edge,
            },
        })? {
            FdResponse::EpollClaimed(claimed) => Ok(claimed),
            _ => Err(BrokerLocalError::Broker(ErrorCode::Internal)),
        }
    }

    /// Attempts fd I/O, staging write data or copying back any bytes read.
    pub fn fd_io(
        &self,
        pending_child: Option<ProcessId>,
        file: FdIoTarget,
        buffer: SharedBufferSequence,
        transfer: FdIoMode,
        more: bool,
        bytes: &mut [u8],
    ) -> Result<FdResponse, Channel::Error> {
        let write = matches!(
            transfer,
            FdIoMode::Write { .. } | FdIoMode::WriteVector { .. } | FdIoMode::EventWords { .. }
        );
        if write && !bytes.is_empty() {
            self.write_shared_buffer(buffer, bytes);
        }
        let response = self.fd_request(FdRequest {
            pending_child,
            operation: FdOperation::Io {
                file,
                buffer,
                mode: transfer,
                more,
            },
        })?;
        let count = match response {
            FdResponse::Io(count) => count as usize,
            FdResponse::FileRead {
                count, more: again, ..
            } if matches!(
                transfer,
                FdIoMode::Read | FdIoMode::ReadNext { .. } | FdIoMode::Map
            ) && (!again || (more && count != 0 && count as usize == bytes.len())) =>
            {
                count as usize
            }
            FdResponse::WouldBlock { transferred, .. }
                if (transferred as usize) < bytes.len().max(1) =>
            {
                transferred as usize
            }
            FdResponse::WriteRemainder { transferred, .. }
                if write && (1..bytes.len()).contains(&(transferred as usize)) =>
            {
                transferred as usize
            }
            FdResponse::Continue { transferred, .. }
                if transferred != 0
                    && (more || (write && (transferred as usize) < bytes.len())) =>
            {
                transferred as usize
            }
            FdResponse::SignalMask { .. } if transfer == FdIoMode::Read => return Ok(response),
            FdResponse::FileFailed(_)
            | FdResponse::SocketFailed(_)
            | FdResponse::UnixFailed(_)
            | FdResponse::EventWords(_)
            | FdResponse::Fault
            | FdResponse::WriteClosed
            | FdResponse::InetWouldBlock { .. }
            | FdResponse::SocketWouldBlock { .. } => return Ok(response),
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

    /// Stages socket data, names and descriptor records for one I/O attempt.
    pub fn fd_socket_io(
        &self,
        pending_child: Option<ProcessId>,
        operation: FdOperation,
        bytes: &mut [u8],
    ) -> Result<FdResponse, Channel::Error> {
        let invalid = BrokerLocalError::Broker(ErrorCode::InvalidArgument);
        let (buffer, input, capacity, names, max_fds) = match &operation {
            FdOperation::Socket { operation, .. } => {
                let buffer = operation
                    .buffer()
                    .ok_or(BrokerLocalError::Broker(ErrorCode::InvalidArgument))?;
                match operation {
                    FdSocketOperation::Bind { .. }
                    | FdSocketOperation::Connect { .. }
                    | FdSocketOperation::Send { .. } => (buffer, true, 0, false, 0),
                    FdSocketOperation::Receive { receive, .. } => (
                        buffer,
                        false,
                        receive.capacity as usize,
                        receive.options.source,
                        receive.options.max_fds,
                    ),
                    FdSocketOperation::Name { .. } | FdSocketOperation::Accept { .. } => {
                        (buffer, false, 0, true, 0)
                    }
                    _ => return Err(invalid),
                }
            }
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
            FdResponse::Io(received)
            | FdResponse::Continue {
                transferred: received,
                ..
            } if !input => {
                let received = received as usize;
                if received > capacity {
                    return Err(error);
                }
                self.read_shared_buffer(buffer, bytes.get_mut(..received).ok_or(error)?);
            }
            FdResponse::Discarded(received)
            | FdResponse::ContinueDiscarded {
                transferred: received,
                ..
            } if !input => {
                if received as usize > capacity {
                    return Err(error);
                }
            }
            FdResponse::InetDatagram(data) if !input => {
                let received = data.received as usize;
                if received > capacity || data.received > data.datagram_length {
                    return Err(error);
                }
                self.read_shared_buffer(buffer, bytes.get_mut(..received).ok_or(error)?);
            }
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
