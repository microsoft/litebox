// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! I/O on descriptors without a typed shim view.

use alloc::sync::Arc;
use litebox_broker_protocol::{
    ObjectHandle, ProcessId,
    error::ErrorCode,
    fd::{FdIoTarget, FdOperation, FdRequest, FdResponse},
};
use litebox_platform::{buffer::ReadBuffer, time::TimeProvider};

use crate::{
    LiteBox,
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
        fd: u32,
        cx: &WaitContext<'_, P>,
        mut buffer: impl ReadBuffer,
    ) -> Result<usize, FdIoError> {
        let mut staging = [0; size_of::<u64>()];
        let len = staging.len().min(buffer.len());
        let count = self.fd_io(pending_child, fd, cx, &mut staging[..len], false)?;
        // XXX: A guest copy fault loses the data the broker already consumed.
        buffer
            .copy_from_slice_at(0, &staging[..count])
            .map_err(|_| FdIoError::Fault)?;
        Ok(count)
    }

    /// Writes staged bytes, waiting on the same open file even if the fd number is closed.
    pub fn fd_write(
        &self,
        pending_child: Option<ProcessId>,
        fd: u32,
        cx: &WaitContext<'_, P>,
        bytes: &mut [u8],
    ) -> Result<usize, FdIoError> {
        self.fd_io(pending_child, fd, cx, bytes, true)
    }

    fn fd_io(
        &self,
        pending_child: Option<ProcessId>,
        fd: u32,
        cx: &WaitContext<'_, P>,
        staging: &mut [u8],
        write: bool,
    ) -> Result<usize, FdIoError> {
        let broker = self.broker_control().ok_or(ErrorCode::PeerClosed)?;
        let registry = self.broker_pollable_registry();
        let mut file = FdIoTarget::Number(fd);
        let mut waiter: Option<(FdPollable<P>, Arc<PolleeObserver<P>>)> = None;
        let mut transferred = 0;
        let cancel = |retry| {
            let _ = broker.fd_request(FdRequest {
                pending_child,
                operation: FdOperation::CancelIo(retry),
            });
        };
        let error = loop {
            let epoch = if let Some((_, observer)) = &waiter {
                observer.reset();
                None
            } else {
                Some(registry.epoch())
            };
            let (object, retry) =
                match broker.fd_io(pending_child, file, write, &mut staging[transferred..]) {
                    Ok(FdResponse::Io(count)) => return Ok(transferred + count as usize),
                    Ok(FdResponse::WouldBlock {
                        object,
                        retry,
                        transferred: count,
                    }) => {
                        transferred += count as usize;
                        (object, retry)
                    }
                    // A failure before the request reaches the broker leaves the retry pending;
                    // otherwise the broker already consumed it and the cancel is a no-op.
                    response => {
                        if let FdIoTarget::Retry(retry) = file {
                            cancel(retry);
                        }
                        let error = response.err().map_or(ErrorCode::Internal, ErrorCode::from);
                        break FdIoError::from(error);
                    }
                };
            let (_, observer) = waiter.get_or_insert_with(|| {
                let lease = registry.temporary_pollable(object);
                let observer = Arc::new(PolleeObserver::new(cx.waker().clone()));
                let events = if write { Events::OUT } else { Events::IN };
                lease
                    .pollee()
                    .register_observer(Arc::downgrade(&observer) as _, events);
                (lease, observer)
            });
            // The epoch catches a publication before the observer was attached.
            // XXX: Under load, unrelated publications cause spurious retries.
            if let Err(error) = cx.wait_until(|| {
                observer.is_ready() || epoch.is_some_and(|epoch| registry.epoch() != epoch)
            }) {
                cancel(retry);
                break FdIoError::from(error);
            }
            file = FdIoTarget::Retry(retry);
        };
        if transferred == 0 {
            Err(error)
        } else {
            Ok(transferred)
        }
    }
}
