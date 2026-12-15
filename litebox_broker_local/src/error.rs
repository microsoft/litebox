// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_protocol::RequestId;
use litebox_broker_protocol::error::ErrorCode;
use litebox_platform::buffer::Fault;
use thiserror::Error;

/// Errors returned by active broker-local control requests.
#[derive(Debug, Error)]
pub enum BrokerLocalError<E> {
    #[error("broker channel failed: {0}")]
    Channel(#[source] E),
    #[error("broker closed the channel")]
    ChannelClosed,
    #[error("broker request identifiers are exhausted")]
    RequestIdExhausted,
    #[error("broker returned response ID {actual:?} for request {expected:?}")]
    UnexpectedResponseId {
        /// Request identifier sent by the local endpoint.
        expected: RequestId,
        /// Request identifier returned by the broker.
        actual: RequestId,
    },
    #[error("broker rejected request: {0}")]
    Broker(#[source] ErrorCode),
    /// The caller must retire the association before releasing the affected slots.
    #[error("failed to wipe a shared key buffer")]
    KeyBufferWipeFailed,
    #[error("copying the transferred bytes faulted")]
    Fault,
}

impl<E> From<Fault> for BrokerLocalError<E> {
    fn from(Fault: Fault) -> Self {
        Self::Fault
    }
}

/// Broker-local control adapter result type.
pub type Result<T, E> = core::result::Result<T, BrokerLocalError<E>>;
