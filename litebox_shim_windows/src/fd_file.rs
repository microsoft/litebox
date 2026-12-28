// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Owned filesystem descriptors in the broker's fd table.

use alloc::{sync::Arc, vec::Vec};
use litebox::{
    LiteBox,
    event::{Events, wait::WaitContext},
    fs::errors::{FileStatusError, ReadDirError, ReadError, SeekError, WriteError},
    guest_fd::{FdIoError, FdReadinessWait},
};
use litebox_broker_protocol::{
    error::ErrorCode,
    fd::{
        DirectoryReadMode, DupTarget, FdFileOperation, FdOperation, FdRequest, FdResponse,
        FileTarget, GuestFd, IoTarget,
    },
    fs::{FileDirectoryEntry, FileError, FileSeekWhence, FileStatus, MAX_FILE_TRANSFER_SIZE},
};

use crate::ShimPlatform;

/// Owns an installed filesystem descriptor. The number cannot be reused until this owner
/// drops it; callers must not also close or replace the descriptor by number.
pub(crate) struct FdFile<P: ShimPlatform> {
    litebox: Arc<LiteBox<P>>,
    fd: GuestFd,
}

impl<P: ShimPlatform> FdFile<P> {
    /// Takes ownership of a filesystem descriptor just opened on `litebox`.
    pub(crate) fn from_open(litebox: Arc<LiteBox<P>>, fd: GuestFd) -> Self {
        Self { litebox, fd }
    }

    /// The installed number in the broker's descriptor table.
    #[must_use]
    pub(crate) fn number(&self) -> GuestFd {
        self.fd
    }

    /// Opens a new descriptor for the same open file description.
    pub(crate) fn duplicate(&self, cloexec: bool) -> Result<Self, ErrorCode> {
        match self.request(FdOperation::Duplicate {
            fd: self.fd,
            target: DupTarget::AtLeast(GuestFd(0)),
            cloexec,
        })? {
            FdResponse::Duplicated { fd, .. } => Ok(Self::from_open(self.litebox.clone(), fd)),
            _ => Err(ErrorCode::Internal),
        }
    }

    /// Reports status of this open file.
    pub(crate) fn status(&self) -> Result<FileStatus, FileStatusError> {
        match self.request(FdOperation::Stat {
            target: FileTarget::Fd(self.fd),
            expected: None,
        }) {
            Ok(FdResponse::Stat(status)) => Ok(status),
            Ok(FdResponse::FileFailed(error)) => Err(error.into()),
            Err(ErrorCode::UnknownObject) => Err(FileStatusError::ClosedFd),
            _ => Err(FileStatusError::Io),
        }
    }

    /// Repositions the shared file offset.
    pub(crate) fn seek(&self, offset: isize, whence: FileSeekWhence) -> Result<usize, SeekError> {
        match self.request(FdOperation::File {
            fd: self.fd,
            operation: FdFileOperation::Seek {
                offset: offset as i64,
                whence,
            },
        }) {
            Ok(FdResponse::Offset(pos)) => {
                usize::try_from(pos).map_err(|_| SeekError::InvalidOffset)
            }
            Ok(FdResponse::FileFailed(error)) => Err(error.into()),
            Err(ErrorCode::UnknownObject) => Err(SeekError::ClosedFd),
            Err(ErrorCode::InvalidRights) => Err(SeekError::NotForSeeking),
            _ => Err(SeekError::Io),
        }
    }

    /// Lists the entries without changing the open directory's cursor.
    pub(crate) fn list_directory(&self) -> Result<Vec<FileDirectoryEntry>, ReadDirError> {
        let mut entries = Vec::new();
        let mut index = 0;
        loop {
            let (response, mut page) = self.litebox.fd_directory_page(
                IoTarget::Caller,
                self.fd,
                DirectoryReadMode::List(index),
            )?;
            entries
                .try_reserve(page.len())
                .map_err(|_| ReadDirError::Io)?;
            entries.append(&mut page);
            let Some(next) = response.next_index else {
                return Ok(entries);
            };
            index = next;
        }
    }

    /// Reads into `buf` at `offset` or the shared offset. Only the first window can wait.
    pub(crate) fn read(
        &self,
        buf: &mut [u8],
        offset: Option<usize>,
        wait: Option<&WaitContext<'_, P>>,
    ) -> Result<usize, ReadError> {
        let mut done = 0;
        loop {
            let len = (buf.len() - done).min(MAX_FILE_TRANSFER_SIZE as usize);
            let position = offset.map(|offset| (offset as u64).saturating_add(done as u64));
            match self.transfer(
                &mut buf[done..done + len],
                position,
                false,
                wait.filter(|_| done == 0),
            ) {
                Ok(count) => {
                    done += count;
                    if count < len || done == buf.len() {
                        return Ok(done);
                    }
                }
                Err(_) if done != 0 => return Ok(done),
                Err(error) => {
                    return Err(match error {
                        FdIoError::File(error) => error.into(),
                        FdIoError::Broker(ErrorCode::UnknownObject) => ReadError::ClosedFd,
                        FdIoError::Broker(ErrorCode::InvalidRights) => ReadError::NotForReading,
                        FdIoError::Broker(ErrorCode::NonBlockingWouldBlock) => {
                            ReadError::WouldBlock
                        }
                        FdIoError::Wait(error) => ReadError::WaitError(error),
                        FdIoError::Fault => ReadError::Fault,
                        _ => ReadError::Io,
                    });
                }
            }
        }
    }

    /// Writes `buf` at `offset` or the shared offset.
    pub(crate) fn write(
        &self,
        buf: &[u8],
        offset: Option<usize>,
        wait: Option<&WaitContext<'_, P>>,
    ) -> Result<usize, WriteError> {
        let mut staging = Vec::new();
        let capacity = buf.len().min(MAX_FILE_TRANSFER_SIZE as usize);
        staging
            .try_reserve_exact(capacity)
            .map_err(|_| WriteError::Io)?;
        staging.resize(capacity, 0);
        let mut done = 0;
        loop {
            let len = (buf.len() - done).min(capacity);
            let window = &mut staging[..len];
            window.copy_from_slice(&buf[done..done + len]);
            let position = offset.map(|offset| (offset as u64).saturating_add(done as u64));
            match self.transfer(window, position, true, wait) {
                Ok(count) => {
                    done += count;
                    if count == 0 || done == buf.len() || (wait.is_none() && count < len) {
                        return Ok(done);
                    }
                }
                Err(_) if done != 0 => return Ok(done),
                Err(error) => {
                    return Err(match error {
                        FdIoError::File(error) => error.into(),
                        FdIoError::Broker(ErrorCode::UnknownObject) => WriteError::ClosedFd,
                        FdIoError::Broker(ErrorCode::InvalidRights) => WriteError::NotForWriting,
                        FdIoError::Broker(ErrorCode::NonBlockingWouldBlock) => {
                            WriteError::WouldBlock
                        }
                        FdIoError::Wait(error) => WriteError::WaitError(error),
                        FdIoError::Fault => WriteError::Fault,
                        _ => WriteError::Io,
                    });
                }
            }
        }
    }

    fn transfer(
        &self,
        buf: &mut [u8],
        offset: Option<u64>,
        write: bool,
        cx: Option<&WaitContext<'_, P>>,
    ) -> Result<usize, FdIoError> {
        let mut wait = cx.map(|cx| self.litebox.fd_readiness_wait(cx));
        loop {
            let sequence = wait.as_ref().map(FdReadinessWait::begin_scan);
            match self
                .litebox
                .fd_file_io_attempt(IoTarget::Caller, self.fd, offset, write, buf)?
            {
                FdResponse::Io(count) => return Ok(count as usize),
                // Reads from a hung-up terminal see end-of-file.
                FdResponse::FileFailed(FileError::PeerClosed) if !write => return Ok(0),
                FdResponse::FileFailed(error) => return Err(error.into()),
                FdResponse::FileBlocked(object) => {
                    let (Some(cx), Some(wait), Some(sequence)) = (cx, wait.as_mut(), sequence)
                    else {
                        return Err(ErrorCode::NonBlockingWouldBlock.into());
                    };
                    let events = if write { Events::OUT } else { Events::IN };
                    wait.wait(cx, sequence, [(object, events)])?;
                }
                _ => return Err(ErrorCode::Internal.into()),
            }
        }
    }

    fn request(&self, operation: FdOperation) -> Result<FdResponse, ErrorCode> {
        self.litebox.fd_request(FdRequest {
            io: IoTarget::Caller,
            operation,
        })
    }
}

impl<P: ShimPlatform> Drop for FdFile<P> {
    fn drop(&mut self) {
        let _ = self.request(FdOperation::Close(self.fd));
    }
}
