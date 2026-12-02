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

/// Failure of a descriptor read or its interruptible wait.
#[derive(Debug, thiserror::Error)]
pub enum FdReadError {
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
    ) -> Result<usize, FdReadError> {
        let broker = self.broker_control().ok_or(ErrorCode::PeerClosed)?;
        let registry = self.broker_pollable_registry();
        let mut file = FdIoTarget::Number(fd);
        let mut waiter: Option<(FdPollable<P>, Arc<PolleeObserver<P>>)> = None;
        // Timerfds are currently the only objects served by fd I/O.
        let mut staging = [0; size_of::<u64>()];
        let len = staging.len().min(buffer.len());
        let mut transferred = 0;
        let cancel = |retry| {
            let _ = broker.fd_request(FdRequest {
                pending_child,
                operation: FdOperation::CancelIo(retry),
            });
        };
        let result = loop {
            let epoch = if let Some((_, observer)) = &waiter {
                observer.reset();
                None
            } else {
                Some(registry.epoch())
            };
            let bytes = &mut staging[transferred..len];
            let response = broker.fd_io(pending_child, file, false, bytes);
            let (count, blocked) = match response {
                Ok(FdResponse::Io(count)) => (count, None),
                Ok(FdResponse::WouldBlock {
                    object,
                    retry,
                    transferred,
                }) => (transferred, Some((object, retry))),
                response => {
                    if let FdIoTarget::Retry(retry) = file {
                        cancel(retry);
                    }
                    let error = response.err().map_or(ErrorCode::Internal, ErrorCode::from);
                    break Err(error.into());
                }
            };
            // XXX: A guest copy fault loses the data the broker already consumed.
            if count != 0
                && buffer
                    .copy_from_slice_at(transferred, &bytes[..count as usize])
                    .is_err()
            {
                if let Some((_, retry)) = blocked {
                    cancel(retry);
                }
                break Err(FdReadError::Fault);
            }
            transferred += count as usize;
            let Some((object, retry)) = blocked else {
                break Ok(());
            };
            let (_, observer) = waiter.get_or_insert_with(|| {
                let lease = registry.temporary_pollable(object);
                let observer = Arc::new(PolleeObserver::new(cx.waker().clone()));
                lease
                    .pollee()
                    .register_observer(Arc::downgrade(&observer) as _, Events::IN);
                (lease, observer)
            });
            // The epoch catches a publication before the observer was attached.
            // XXX: Under load, unrelated publications cause spurious retries.
            if let Err(error) = cx.wait_until(|| {
                observer.is_ready() || epoch.is_some_and(|epoch| registry.epoch() != epoch)
            }) {
                cancel(retry);
                break Err(error.into());
            }
            file = FdIoTarget::Retry(retry);
        };
        if transferred == 0 {
            result?;
        }
        Ok(transferred)
    }

    /// Asks the broker to write a broker fd. Timerfds reject writes without reading guest data.
    pub fn fd_write(&self, pending_child: Option<ProcessId>, fd: u32) -> Result<usize, ErrorCode> {
        let broker = self.broker_control().ok_or(ErrorCode::PeerClosed)?;
        match broker.fd_io(pending_child, FdIoTarget::Number(fd), true, &mut [])? {
            FdResponse::Io(count) => Ok(count as usize),
            _ => Err(ErrorCode::Internal),
        }
    }
}
