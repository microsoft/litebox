// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use thiserror::Error;

wire_enum! {
    /// ABI-neutral broker error category.
    #[derive(Clone, Copy, Debug, Error, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum ErrorCode {
        #[error("unsupported broker protocol version")]
        UnsupportedVersion,
        #[error("malformed broker request")]
        MalformedRequest,
        #[error("broker protocol state violation")]
        ProtocolState,
        #[error("unsupported broker operation")]
        UnsupportedOperation,
        #[error("internal broker error")]
        Internal,
        #[error("broker policy denied the operation")]
        PolicyDenied,
        #[error("unknown broker object")]
        UnknownObject,
        #[error("invalid broker rights")]
        InvalidRights,
        #[error("broker resource exhausted")]
        ResourceExhausted,
        #[error("broker operation would block")]
        WouldBlock,
        /// The operation would block, and the object's
        /// [`FileOpenFlags::NONBLOCKING`](crate::fs::FileOpenFlags::NONBLOCKING) status flag makes it
        /// fail instead of waiting like [`Self::WouldBlock`].
        #[error("broker operation would block a non-blocking object")]
        NonBlockingWouldBlock,
        #[error("broker object peer is closed")]
        PeerClosed,
        #[error("broker memory allocation failed")]
        OutOfMemory,
        #[error("descriptor table is full")]
        TooManyOpenFiles,
        #[error("invalid argument")]
        InvalidArgument,
        #[error("descriptor is being installed")]
        DescriptorBusy,
        /// The caller's authority no longer admits the registered subject the
        /// request names.
        #[error("registered subject is no longer admitted")]
        StaleSubject,
    }
}
