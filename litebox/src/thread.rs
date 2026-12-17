// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Local thread lifecycle.

use alloc::sync::Arc;

use litebox_broker_protocol::{ThreadId, error::ErrorCode, process::CloneIo};

use crate::{
    LiteBox,
    broker::{BrokerControl, error::BrokerControlError},
    sync::RawSyncPrimitivesProvider,
};

/// Error returned while creating a thread.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum CreateError {
    /// Thread creation is unavailable.
    #[error("thread creation is unavailable")]
    Unavailable,
    /// The thread service is no longer usable.
    #[error("thread service failed")]
    ServiceFailed,
    /// Another thread cannot be created.
    #[error("thread capacity is exhausted")]
    ResourceExhausted,
    /// The requested arguments are invalid.
    #[error("invalid thread creation arguments")]
    InvalidArgument,
}

/// Error returned while exiting a thread.
#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq)]
pub enum ExitError {
    /// The thread service is no longer usable.
    #[error("thread service failed")]
    ServiceFailed,
    /// The thread is not owned by this process.
    #[error("unknown thread")]
    UnknownThread,
}

/// One thread belonging to this LiteBox process.
///
/// The shim owns this value for the lifetime of its local task. Normal task
/// teardown must call [`Self::exit`] after guest and local thread cleanup.
/// Dropping it without exiting leaves ownership in place until process teardown.
#[must_use = "normal thread teardown must call Thread::exit"]
pub struct Thread {
    id: ThreadId,
    broker: Arc<dyn BrokerControl>,
}

impl Thread {
    pub(crate) fn from_broker(id: ThreadId, broker: Arc<dyn BrokerControl>) -> Self {
        Self { id, broker }
    }

    /// Returns the assigned thread ID.
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id.0
    }

    /// Records normal thread exit after local teardown completes.
    ///
    /// # Panics
    ///
    /// Panics if the thread service returns an error that is invalid for thread
    /// teardown.
    pub fn exit(self) -> Result<(), ExitError> {
        self.broker.exit_thread(self.id).map_err(ExitError::from)
    }

    /// Records that this thread, which is not the process's initial thread,
    /// goes on under the initial thread's ID, and records this thread's exit.
    ///
    /// The initial thread takes this thread's credential, replacing its own,
    /// and the pending children either thread created are discarded.
    ///
    /// # Panics
    ///
    /// Panics if this is the initial thread, or if the thread service returns
    /// an error that is invalid for thread teardown.
    pub fn take_over_initial(self) -> Result<(), ExitError> {
        self.broker
            .take_over_initial_thread(self.id)
            .map_err(ExitError::from)
    }
}

impl<Platform: RawSyncPrimitivesProvider> LiteBox<Platform> {
    /// Creates a thread holding the credential of `creator`, the thread of
    /// this process that creates it, and sharing the initial thread's I/O
    /// state.
    pub fn create_thread(&self, creator: u32) -> Result<Thread, CreateError> {
        self.create_thread_with_io(creator, CloneIo::SHARE)
    }

    /// Creates a thread belonging to this LiteBox process, holding the
    /// credential of `creator`, the thread of this process that creates it,
    /// with I/O state chosen by `io`.
    ///
    /// # Panics
    ///
    /// Panics if the thread service returns an error that is invalid for thread
    /// creation, such as for a `creator` that is not a thread of this process.
    pub fn create_thread_with_io(&self, creator: u32, io: CloneIo) -> Result<Thread, CreateError> {
        let broker = self.broker_control().ok_or(CreateError::Unavailable)?;
        let id = broker
            .create_thread(ThreadId(creator), io)
            .map_err(CreateError::from)?;
        Ok(Thread { id, broker })
    }
}

impl From<BrokerControlError> for CreateError {
    fn from(error: BrokerControlError) -> Self {
        match error {
            BrokerControlError::Broker(ErrorCode::ResourceExhausted | ErrorCode::OutOfMemory) => {
                Self::ResourceExhausted
            }
            BrokerControlError::Broker(ErrorCode::InvalidArgument) => Self::InvalidArgument,
            BrokerControlError::AssociationFailed
            | BrokerControlError::Broker(ErrorCode::UnknownObject | ErrorCode::PeerClosed) => {
                Self::ServiceFailed
            }
            BrokerControlError::Broker(error) => {
                panic!("thread service returned unexpected create-thread error: {error}")
            }
            BrokerControlError::Fault => unreachable!("thread requests copy no bytes"),
        }
    }
}

impl From<BrokerControlError> for ExitError {
    fn from(error: BrokerControlError) -> Self {
        match error {
            BrokerControlError::AssociationFailed => Self::ServiceFailed,
            BrokerControlError::Broker(ErrorCode::UnknownObject) => Self::UnknownThread,
            BrokerControlError::Broker(error) => {
                panic!("thread service returned unexpected exit-thread error: {error}")
            }
            BrokerControlError::Fault => unreachable!("thread requests copy no bytes"),
        }
    }
}
