// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use thiserror::Error;
use vstd::prelude::*;

use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::security::SecurityError;
use litebox_platform::buffer::Fault;

/// Broker authority error category.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[verus_verify]
pub enum BrokerError {
    #[error("broker policy denied the operation")]
    PolicyDenied,
    #[error("unknown broker object")]
    UnknownObject,
    #[error("invalid broker rights")]
    InvalidRights,
    #[error("broker resource exhausted")]
    ResourceExhausted,
    #[error("broker core already exists")]
    BrokerCoreAlreadyExists,
    #[error("broker operation would block")]
    WouldBlock,
    #[error("broker operation would block a non-blocking object")]
    NonBlockingWouldBlock,
    #[error("broker authority state is inconsistent")]
    Internal,
    #[error("broker object peer is closed")]
    PeerClosed,
    #[error("broker memory allocation failed")]
    OutOfMemory,
    #[error("unsupported broker operation")]
    UnsupportedOperation,
    #[error("descriptor table is full")]
    TooManyOpenFiles,
    #[error("invalid argument")]
    InvalidArgument,
    #[error("descriptor is being installed")]
    DescriptorBusy,
    /// The model refuses a root process's initial security.
    #[error("invalid root security: {0}")]
    InvalidRootSecurity(SecurityError),
}

impl BrokerError {
    /// Returns the error for an operation that would block on an object whose
    /// [`FileOpenFlags::NONBLOCKING`] status flag is `nonblocking`.
    ///
    /// [`FileOpenFlags::NONBLOCKING`]: litebox_broker_protocol::fs::FileOpenFlags::NONBLOCKING
    pub(crate) const fn would_block(nonblocking: bool) -> Self {
        if nonblocking {
            Self::NonBlockingWouldBlock
        } else {
            Self::WouldBlock
        }
    }
}

/// A copy to or from a caller's buffer faulted, which fails the operation.
impl From<Fault> for BrokerError {
    fn from(Fault: Fault) -> Self {
        Self::Internal
    }
}

impl From<BrokerError> for ErrorCode {
    fn from(error: BrokerError) -> Self {
        match error {
            BrokerError::PolicyDenied => Self::PolicyDenied,
            BrokerError::UnknownObject => Self::UnknownObject,
            BrokerError::InvalidRights => Self::InvalidRights,
            BrokerError::ResourceExhausted => Self::ResourceExhausted,
            BrokerError::BrokerCoreAlreadyExists | BrokerError::Internal => Self::Internal,
            BrokerError::WouldBlock => Self::WouldBlock,
            BrokerError::NonBlockingWouldBlock => Self::NonBlockingWouldBlock,
            BrokerError::PeerClosed => Self::PeerClosed,
            BrokerError::OutOfMemory => Self::OutOfMemory,
            BrokerError::UnsupportedOperation => Self::UnsupportedOperation,
            BrokerError::TooManyOpenFiles => Self::TooManyOpenFiles,
            BrokerError::InvalidArgument | BrokerError::InvalidRootSecurity(_) => {
                Self::InvalidArgument
            }
            BrokerError::DescriptorBusy => Self::DescriptorBusy,
        }
    }
}
