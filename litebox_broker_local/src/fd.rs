// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;

use litebox_broker_protocol::ProcessId;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    FD_LIST_STRIDE, FdCreate, FdInfo, FdIoTarget, FdOperation, FdRequest, FdResponse,
    VsockOperation,
};
use litebox_broker_protocol::fs::{CreateMemoryFileRequest, OpenFileRequest};
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence};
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
        let response = self.fd_request(FdRequest {
            pending_child,
            operation,
        })?;
        let count = match response {
            FdResponse::Io(count) => count as usize,
            FdResponse::WouldBlock { transferred, .. }
                if (transferred as usize) < bytes.len().max(1) =>
            {
                transferred as usize
            }
            FdResponse::FileFailed(_) | FdResponse::SocketFailed(_) => return Ok(response),
            FdResponse::Continue { transferred, .. }
                if write && transferred != 0 && (more || (transferred as usize) < bytes.len()) =>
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

    /// Creates a memory file and installs it in the selected descriptor table,
    /// staging its `name` in `request.name`.
    pub fn create_memory_file_fd(
        &self,
        pending_child: Option<ProcessId>,
        request: CreateMemoryFileRequest,
        name: &str,
        cloexec: bool,
    ) -> Result<FdResponse, Channel::Error> {
        self.write_file_buffer(request.name, name.as_bytes(), SHARED_BUFFER_SLOT_SIZE)?;
        self.fd_request(FdRequest {
            pending_child,
            operation: FdOperation::Create {
                object: FdCreate::MemoryFile(request),
                cloexec,
            },
        })
    }

    /// Copies the Unix peer name staged by an fd accept operation.
    pub fn fd_unix_peer(
        &self,
        buffer: SharedBufferSequence,
        len: u8,
    ) -> Result<litebox_broker_protocol::unix_socket::UnixSocketName, Channel::Error> {
        let mut bytes =
            [0; litebox_broker_protocol::unix_socket::MAX_ENCODED_UNIX_SOCKET_NAME_SIZE as usize];
        let bytes = bytes
            .get_mut(..usize::from(len))
            .ok_or(BrokerLocalError::Broker(ErrorCode::Internal))?;
        self.read_shared_buffer(buffer, bytes);
        litebox_broker_protocol::unix_socket::UnixSocketName::decode(bytes)
            .map_err(|_| BrokerLocalError::Broker(ErrorCode::Internal))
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
