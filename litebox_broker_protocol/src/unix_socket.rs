// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned Unix sockets.
//!
//! A Unix socket connects processes on the same broker without host
//! networking. It is named by either a filesystem path, identified by the node
//! the path resolves to, or a byte string in an abstract namespace. Data moves
//! through broker-owned queues, so every reference to a socket, including
//! references in other processes, shares its state.

use alloc::vec::Vec;
use thiserror::Error;

use crate::fd::ReceivedFd;
use crate::fs::{FileError, FileOpenFlags};
use crate::shared_buffer::{MAX_SHARED_BUFFER_SEQUENCE_SLOTS, SHARED_BUFFER_SLOT_SIZE};
use crate::socket::SocketType;

/// Maximum length of a Unix socket name, in bytes.
pub const MAX_UNIX_SOCKET_NAME_SIZE: usize = 108;
/// Size of a name slot in a shared buffer.
pub const UNIX_SOCKET_NAME_SLOT: usize = 1 + MAX_UNIX_SOCKET_NAME_SIZE;

/// Bytes each direction of a connection may queue, which also bounds one datagram.
pub const UNIX_SOCKET_BUFFER_SIZE: u32 = 212_992;

/// Maximum staged bytes per Unix socket operation, including ancillary data.
pub const MAX_UNIX_SOCKET_TRANSFER_SIZE: u32 = 4 * SHARED_BUFFER_SLOT_SIZE;

/// Largest accepted listen backlog; larger requests are clamped.
pub const MAX_UNIX_SOCKET_BACKLOG: u32 = 4096;

/// Most descriptors one message can carry, as Linux's `SCM_MAX_FD`.
pub const MAX_UNIX_SOCKET_OBJECTS: u32 = 253;

// The send count is one byte so the request fits in a control-ring slot.
const _: () = assert!(MAX_UNIX_SOCKET_OBJECTS <= u8::MAX as u32);
const _: () = assert!(
    UNIX_SOCKET_BUFFER_SIZE as usize
        + UNIX_SOCKET_NAME_SLOT
        + MAX_UNIX_SOCKET_OBJECTS as usize * ReceivedFd::STRIDE
        <= MAX_UNIX_SOCKET_TRANSFER_SIZE as usize
);
const _: () = assert!(
    MAX_UNIX_SOCKET_TRANSFER_SIZE.div_ceil(SHARED_BUFFER_SLOT_SIZE) as usize
        <= MAX_SHARED_BUFFER_SEQUENCE_SLOTS
);

/// A Unix socket address. Filesystem names resolve relative to the caller's cwd.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum UnixSocketName {
    /// The socket has no name.
    #[default]
    Unnamed,
    /// A filesystem name, holding the path bytes the socket was bound with.
    Path(Vec<u8>),
    /// A name in the abstract namespace.
    Abstract(Vec<u8>),
}

impl UnixSocketName {
    /// Encodes the name into a shared-buffer slot, returning the bytes used.
    pub fn encode(&self, output: &mut [u8; UNIX_SOCKET_NAME_SLOT]) -> Option<u8> {
        let (tag, name): (u8, &[u8]) = match self {
            Self::Unnamed => (0, &[]),
            Self::Path(name) => (1, name),
            Self::Abstract(name) => (2, name),
        };
        output.get_mut(1..1 + name.len())?.copy_from_slice(name);
        output[0] = tag;
        u8::try_from(1 + name.len()).ok()
    }

    /// Decodes the used bytes in a shared-buffer name slot.
    #[must_use]
    pub fn decode(encoded: &[u8]) -> Option<Self> {
        let (&tag, name) = encoded.split_first()?;
        if name.len() > MAX_UNIX_SOCKET_NAME_SIZE {
            return None;
        }
        match tag {
            0 if name.is_empty() => Some(Self::Unnamed),
            1 => Some(Self::Path(name.into())),
            2 => Some(Self::Abstract(name.into())),
            _ => None,
        }
    }
}

wire_enum! {
    /// Unix socket operation failure that is meaningful to the guest ABI.
    #[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum UnixSocketError {
        #[error("address is already in use")]
        AddressInUse,
        #[error("no socket accepts connections at the address")]
        ConnectionRefused,
        #[error("socket at the address has a different type")]
        WrongType,
        #[error("invalid argument for the socket's state")]
        InvalidArgument,
        #[error("socket is already connected")]
        AlreadyConnected,
        #[error("socket is not connected")]
        NotConnected,
        #[error("operation is not supported by the socket type")]
        Unsupported,
        #[error("message is too large")]
        MessageTooLarge,
        #[error("sending side is shut down")]
        BrokenPipe,
        #[error("receiving socket is connected to another socket")]
        NotPermitted,
        #[error("connection was reset")]
        ConnectionReset,
        #[error("address lookup failed: {0}")]
        File(FileError),
        /// The sender has as many references in flight in queued messages as
        /// it may.
        #[error("too many references are in flight")]
        TooManyReferences,
    }
}

wire_struct! {
    /// Request to create one Unix socket or a connected pair.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CreateUnixSocketRequest {
        /// Socket type.
        pub socket_type: SocketType,
        /// Initial status flags, within [`FileOpenFlags::STATUS`].
        pub flags: FileOpenFlags,
    }
}

wire_struct! {
    /// Options for a receive from a Unix socket.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ReceiveOptions {
        /// Whether to leave the data queued.
        pub peek: bool,
        /// Whether to return the sender's name.
        pub source: bool,
        /// Whether the caller will not wait for data, as if the socket were
        /// non-blocking.
        ///
        /// A datagram socket whose receive direction is shut down then reports
        /// that the receive would block instead of the end of data.
        pub nonblocking: bool,
        /// Whether received descriptors are installed close-on-exec.
        pub cloexec: bool,
        /// Maximum number of descriptors the caller has control space for.
        pub max_fds: u32,
    }
}
