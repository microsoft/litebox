// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! I/O on descriptors without a typed shim view.

use alloc::{sync::Arc, vec::Vec};
use litebox_broker_protocol::{
    ObjectHandle, ProcessId,
    error::ErrorCode,
    fd::{FdInfo, FdIoTarget, FdKind, FdOperation, FdRequest, FdResponse, MAX_FD_IO_SIZE},
    fs::{FileError, MAX_FILE_TRANSFER_SIZE},
    terminal::{TerminalOperation, TerminalResponse},
};
use litebox_platform::{
    buffer::{Buffer, ReadBuffer, WriteBuffer},
    time::TimeProvider,
};

use crate::{
    LiteBox,
    broker::error::BrokerControlError,
    event::{
        Events,
        polling::PolleeObserver,
        wait::{WaitContext, WaitError},
    },
    sync::RawSyncPrimitivesProvider,
};

pub use crate::broker::{FdPollable, readiness_events};

/// Failure of descriptor I/O or its interruptible wait.
#[derive(Debug, thiserror::Error)]
pub enum FdIoError {
    #[error(transparent)]
    Broker(#[from] ErrorCode),
    #[error(transparent)]
    File(#[from] FileError),
    #[error(transparent)]
    Wait(#[from] WaitError),
    #[error("guest buffer access faulted")]
    Fault,
}

impl<P: RawSyncPrimitivesProvider + TimeProvider> LiteBox<P> {
    /// Attaches a local pollable for a descriptor that has no typed shim view.
    #[must_use]
    pub fn observe_fd(&self, object: ObjectHandle) -> FdPollable<P> {
        self.broker_pollable_registry().temporary_pollable(object)
    }

    /// Reads from `fd`, waiting on the same open file even if the fd number is closed.
    pub fn fd_read(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        mut buffer: impl ReadBuffer,
        offset: Option<usize>,
    ) -> Result<usize, FdIoError> {
        let limit = match fd.kind {
            FdKind::File => MAX_FILE_TRANSFER_SIZE as usize,
            FdKind::Event | FdKind::Timer => size_of::<u64>(),
            _ => MAX_FD_IO_SIZE as usize,
        };
        with_staging(buffer.len().min(limit), |staging| {
            let mut copied = 0;
            loop {
                let len = (buffer.len() - copied).min(staging.len());
                let offset = offset.map(|offset| (offset as u64).saturating_add(copied as u64));
                let result = self.fd_io(
                    pending_child,
                    fd,
                    cx,
                    &mut staging[..len],
                    offset,
                    false,
                    None,
                    copied == 0,
                );
                let count = match result {
                    Ok(count) => count,
                    Err(_) if copied != 0 => return Ok(copied),
                    Err(error) => return Err(error),
                };
                // XXX: A guest copy fault loses the data the broker already consumed.
                if buffer
                    .copy_from_slice_at(copied, &staging[..count])
                    .is_err()
                {
                    return if copied == 0 {
                        Err(FdIoError::Fault)
                    } else {
                        Ok(copied)
                    };
                }
                copied += count;
                if fd.kind != FdKind::File || count < len || copied == buffer.len() {
                    return Ok(copied);
                }
            }
        })
    }

    /// Writes one staged window at a time, retaining the open file even if the fd is closed.
    pub fn fd_write(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        buffer: impl WriteBuffer,
        offset: Option<usize>,
    ) -> Result<usize, FdIoError> {
        let limit = if fd.kind == FdKind::File {
            MAX_FILE_TRANSFER_SIZE
        } else {
            MAX_FD_IO_SIZE
        };
        with_staging(buffer.len().min(limit as usize), |staging| {
            self.fd_io(
                pending_child,
                fd,
                cx,
                staging,
                offset.map(|offset| offset as u64),
                true,
                Some(&buffer),
                true,
            )
        })
    }

    /// Writes a caller-staged buffer of at most one slot, keeping its bytes across retries.
    pub fn fd_write_staged(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        bytes: &mut [u8],
    ) -> Result<usize, FdIoError> {
        if bytes.len() > MAX_FD_IO_SIZE as usize {
            return Err(ErrorCode::InvalidArgument.into());
        }
        self.fd_io(pending_child, fd, cx, bytes, None, true, None, true)
    }

    /// Controls a terminal, retaining its open file while waiting for it to drain.
    pub fn fd_terminal(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        operation: TerminalOperation,
    ) -> Result<TerminalResponse, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let pollable = self.observe_fd(fd.handle);
        let observer = Arc::new(PolleeObserver::new(cx.waker().clone()));
        pollable
            .pollee()
            .register_observer(Arc::downgrade(&observer) as _, Events::OUT);
        let mut file = FdIoTarget::Number {
            fd: fd.number,
            handle: fd.handle,
        };
        loop {
            observer.reset();
            match broker.fd_request(FdRequest {
                pending_child,
                operation: FdOperation::Terminal { file, operation },
            }) {
                Ok(FdResponse::Terminal(response)) => return Ok(response),
                Ok(FdResponse::FileFailed(error)) => return Err(error.into()),
                Ok(FdResponse::WouldBlock { object, retry, .. }) => {
                    debug_assert_eq!(object, fd.handle);
                    file = FdIoTarget::Retry(retry);
                    if let Err(error) = cx.wait_until(|| observer.is_ready()) {
                        let _ = broker.fd_request(FdRequest {
                            pending_child,
                            operation: FdOperation::CancelIo(retry),
                        });
                        return Err(error.into());
                    }
                }
                Err(BrokerControlError::Broker(error)) => return Err(error.into()),
                _ => {
                    if let FdIoTarget::Retry(retry) = file {
                        let _ = broker.fd_request(FdRequest {
                            pending_child,
                            operation: FdOperation::CancelIo(retry),
                        });
                    }
                    return Err(ErrorCode::Internal.into());
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fd_io(
        &self,
        pending_child: Option<ProcessId>,
        fd: FdInfo,
        cx: &WaitContext<'_, P>,
        staging: &mut [u8],
        offset: Option<u64>,
        write: bool,
        source: Option<&dyn WriteBuffer>,
        wait: bool,
    ) -> Result<usize, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::Internal)?;
        let mut file = match offset {
            None => FdIoTarget::Number {
                fd: fd.number,
                handle: fd.handle,
            },
            Some(offset) => FdIoTarget::Positioned {
                fd: fd.number,
                handle: fd.handle,
                offset,
            },
        };
        let pollable = self.observe_fd(fd.handle);
        let observer = Arc::new(PolleeObserver::new(cx.waker().clone()));
        let events = if write { Events::OUT } else { Events::IN };
        pollable
            .pollee()
            .register_observer(Arc::downgrade(&observer) as _, events);
        let total = source.map_or(staging.len(), Buffer::len);
        let mut remaining = 0..if source.is_some() { 0 } else { staging.len() };
        let mut transferred = 0;
        let cancel = |file| {
            if let FdIoTarget::Retry(retry) = file {
                let _ = broker.fd_request(FdRequest {
                    pending_child,
                    operation: FdOperation::CancelIo(retry),
                });
            }
        };
        let error = loop {
            if let Some(source) = source
                && remaining.is_empty()
            {
                let len = (total - transferred).min(staging.len());
                // XXX: Preserve a valid prefix on a guest copy fault where PIPE_BUF atomicity allows it.
                if len != 0
                    && source
                        .copy_to_slice_at(transferred, &mut staging[..len])
                        .is_err()
                {
                    cancel(file);
                    break FdIoError::Fault;
                }
                remaining = 0..len;
            }
            let more = !wait || total - transferred > remaining.len();
            observer.reset();
            match broker.fd_io(
                pending_child,
                file,
                write,
                more,
                &mut staging[remaining.clone()],
            ) {
                Ok(FdResponse::Io(count)) => return Ok(transferred + count as usize),
                Ok(FdResponse::Continue {
                    retry,
                    transferred: count,
                }) => {
                    file = FdIoTarget::Retry(retry);
                    transferred += count as usize;
                    remaining.start += count as usize;
                    continue;
                }
                Ok(FdResponse::WouldBlock {
                    object,
                    retry,
                    transferred: count,
                }) => {
                    debug_assert_eq!(object, fd.handle);
                    file = FdIoTarget::Retry(retry);
                    transferred += count as usize;
                    remaining.start += count as usize;
                }
                Ok(FdResponse::FileFailed(error)) => break error.into(),
                // Broker operation errors consume the retry. Only a local failure can leave it pending.
                Err(BrokerControlError::Broker(error)) => break FdIoError::from(error),
                _ => {
                    cancel(file);
                    break FdIoError::from(ErrorCode::Internal);
                }
            }
            if let Err(error) = cx.wait_until(|| observer.is_ready()) {
                cancel(file);
                break FdIoError::from(error);
            }
        };
        if transferred == 0 {
            Err(error)
        } else {
            Ok(transferred)
        }
    }
}

fn with_staging<T>(
    len: usize,
    f: impl FnOnce(&mut [u8]) -> Result<T, FdIoError>,
) -> Result<T, FdIoError> {
    let mut small = [0; size_of::<u64>()];
    if len <= small.len() {
        return f(&mut small[..len]);
    }
    let mut staging = Vec::new();
    staging
        .try_reserve_exact(len)
        .map_err(|_| ErrorCode::OutOfMemory)?;
    staging.resize(len, 0);
    f(&mut staging)
}
