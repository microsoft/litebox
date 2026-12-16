// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Typed values for broker-mediated network sockets.
//!
//! These describe what a local endpoint may ask the broker to do with a socket,
//! never how the broker does it: no descriptor, poll registration, or platform
//! error appears here. Every value is a closed set rather than a passthrough
//! integer, so a local endpoint cannot name an address family, type, protocol,
//! or flag the broker has not agreed to support.

use core::net::SocketAddrV4;
use core::time::Duration;

use crate::fs::FileOpenFlags;
use crate::shared_buffer::SHARED_BUFFER_SLOT_SIZE;
use thiserror::Error;

/// Maximum TCP bytes transferred by one request, except for a peek.
///
/// This remains independent of slot capacity so increasing the shared-buffer
/// layout does not change existing TCP behavior.
pub const MAX_SOCKET_TRANSFER_SIZE: u32 = 32 * 1024;

const _: () = assert!(MAX_SOCKET_TRANSFER_SIZE <= SHARED_BUFFER_SLOT_SIZE);

/// Maximum bytes carried by one IPv4 UDP datagram.
///
/// A complete datagram fits in one association shared-buffer slot, preserving
/// datagram atomicity across the broker boundary.
pub const MAX_UDP_DATAGRAM_SIZE: u32 = 65_507;

const _: () = assert!(MAX_UDP_DATAGRAM_SIZE <= SHARED_BUFFER_SLOT_SIZE);

/// Maximum TCP stream prefix addressable by a peek, including offset-based peeks.
pub const MAX_SOCKET_PEEK_SIZE: u32 = 0x80_000;
/// Maximum TCP listen backlog accepted by the broker protocol.
pub const MAX_TCP_LISTEN_BACKLOG: u32 = 4096;

wire_enum! {
    /// Address family of a broker socket.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum AddressFamily {
        /// IPv4.
        Ipv4,
    }
}

wire_enum! {
    /// Communication semantics of a broker socket.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum SocketType {
        /// Reliable ordered byte stream.
        Stream,
        /// Message-oriented datagrams.
        Datagram,
        /// Reliable ordered records over a connection, which keep their
        /// boundaries.
        SeqPacket,
    }
}

wire_enum! {
    /// IP protocol carried by a broker socket.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum IpProtocol {
        /// TCP.
        Tcp,
        /// UDP.
        Udp,
    }
}

wire_enum! {
    /// How to stop I/O on a socket.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum ShutdownMode {
        /// Disables further receives.
        Read,
        /// Disables further sends.
        Write,
        /// Both directions.
        Both,
        /// The final TCP close discards queued data and resets the connection.
        Abort,
        /// Stops accepting new TCP connections while retaining the socket object.
        StopListening,
    }
}

wire_enum! {
    /// Socket option name, shared by internet and Unix sockets.
    ///
    /// Every reference to a socket shares its options.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SocketOptionName {
        /// Longest time a blocking receive or accept waits.
        ReceiveTimeout,
        /// Longest time a blocking send or connect waits.
        SendTimeout,
        /// Linger time on close.
        Linger,
        /// Whether address reuse was requested.
        ReuseAddress,
        /// Whether keepalive was requested, which enables keepalive probes on a
        /// TCP socket.
        KeepAlive,
        /// Whether broadcast was requested.
        Broadcast,
        /// Whether Nagle's algorithm is disabled, which only TCP sockets support.
        NoDelay,
        /// `SO_ORIGINAL_DST` of a TCP connection that the broker diverted. Read-only.
        OriginalDestination,
    }
}

wire_enum! {
    /// Socket option value.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum SocketOptionValue {
        /// [`SocketOptionName::ReceiveTimeout`], or `None` to wait indefinitely.
        ReceiveTimeout(Option<Duration>),
        /// [`SocketOptionName::SendTimeout`], or `None` to wait indefinitely.
        SendTimeout(Option<Duration>),
        /// [`SocketOptionName::Linger`], or `None` to close in the background.
        Linger(Option<Duration>),
        /// [`SocketOptionName::ReuseAddress`].
        ReuseAddress(bool),
        /// [`SocketOptionName::KeepAlive`].
        KeepAlive(bool),
        /// [`SocketOptionName::Broadcast`].
        Broadcast(bool),
        /// [`SocketOptionName::NoDelay`].
        NoDelay(bool),
        /// [`SocketOptionName::OriginalDestination`], `None` if not diverted.
        OriginalDestination(Option<SocketAddrV4>),
    }
}

impl SocketOptionValue {
    /// Returns the name of the option this value sets.
    pub fn name(self) -> SocketOptionName {
        match self {
            Self::ReceiveTimeout(_) => SocketOptionName::ReceiveTimeout,
            Self::SendTimeout(_) => SocketOptionName::SendTimeout,
            Self::Linger(_) => SocketOptionName::Linger,
            Self::ReuseAddress(_) => SocketOptionName::ReuseAddress,
            Self::KeepAlive(_) => SocketOptionName::KeepAlive,
            Self::Broadcast(_) => SocketOptionName::Broadcast,
            Self::NoDelay(_) => SocketOptionName::NoDelay,
            Self::OriginalDestination(_) => SocketOptionName::OriginalDestination,
        }
    }
}

/// IPv4 address in network byte order.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ipv4Address(pub [u8; 4]);

/// Transport port in host byte order.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port(pub u16);

/// Flags for a send operation.
///
/// Send and receive flags are separate types because their underlying flag sets
/// are disjoint: a receive-only flag such as [`ReceiveFlags::PEEK`] is
/// meaningless on a send, and one shared type would let a local endpoint name it
/// there.
///
/// Like [`ReceiveFlags`] and unlike [`ReadinessFlags`], which preserves bits a
/// peer may not understand, this is bounded: flags are forwarded to a host
/// socket operation, so a bit the broker does not recognize must never reach
/// one. [`Self::SUPPORTED`] defines the bound as part of the ABI, and the broker
/// rejects anything outside it rather than masking it away, which would silently
/// perform an operation the caller did not ask for.
///
/// No send flag is supported yet, so any nonzero value is rejected.
///
/// [`ReadinessFlags`]: crate::readiness::ReadinessFlags
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendFlags(pub u32);

impl SendFlags {
    /// No flags.
    pub const NONE: Self = Self(0);

    /// Every send flag this protocol version defines.
    pub const SUPPORTED: Self = Self(0);

    /// Returns whether any bit outside [`Self::SUPPORTED`] is set.
    #[must_use]
    pub const fn has_unsupported_bits(self) -> bool {
        self.0 & !Self::SUPPORTED.0 != 0
    }
}

/// Flags for a receive operation.
///
/// See [`SendFlags`] for why the two directions are separate types and why both
/// are bounded rather than passthrough.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiveFlags(pub u32);

impl ReceiveFlags {
    /// No flags.
    pub const NONE: Self = Self(0);
    /// Return data without consuming it.
    pub const PEEK: Self = Self(1 << 0);
    /// Wait for the requested amount of stream data when the operation may block.
    pub const WAITALL: Self = Self(1 << 1);

    /// Every receive flag this protocol version defines.
    pub const SUPPORTED: Self = Self(Self::PEEK.0 | Self::WAITALL.0);

    /// Returns whether any bit outside [`Self::SUPPORTED`] is set.
    #[must_use]
    pub const fn has_unsupported_bits(self) -> bool {
        self.0 & !Self::SUPPORTED.0 != 0
    }

    /// Returns whether every flag in `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

/// Flags for receiving one datagram.
///
/// Stream-only flags such as [`ReceiveFlags::WAITALL`] are intentionally not
/// representable on this operation.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiveFromFlags(pub u32);

impl ReceiveFromFlags {
    /// No flags.
    pub const NONE: Self = Self(0);
    /// Return the next datagram without consuming it.
    pub const PEEK: Self = Self(1 << 0);

    /// Every datagram receive flag this protocol version defines.
    pub const SUPPORTED: Self = Self(Self::PEEK.0);

    /// Returns whether any bit outside [`Self::SUPPORTED`] is set.
    #[must_use]
    pub const fn has_unsupported_bits(self) -> bool {
        self.0 & !Self::SUPPORTED.0 != 0
    }

    /// Returns whether every flag in `other` is set.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

wire_enum! {
    /// Reason a socket operation failed.
    ///
    /// This is a bounded restatement of the network failures a host stack reports,
    /// kept separate from [`ErrorCode`] because those describe how the broker
    /// handled a request, not what a remote peer or network did. Keeping them apart
    /// also means adding a network failure never widens the error type every broker
    /// operation can return.
    ///
    /// [`ErrorCode`]: crate::error::ErrorCode
    #[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum SocketError {
        /// The peer refused the connection.
        #[error("connection refused")]
        ConnectionRefused,
        /// The connection was reset by the peer.
        #[error("connection reset")]
        ConnectionReset,
        /// The connection was aborted before it completed.
        #[error("connection aborted")]
        ConnectionAborted,
        /// No route to the network.
        #[error("network unreachable")]
        NetworkUnreachable,
        /// No route to the host.
        #[error("host unreachable")]
        HostUnreachable,
        /// The connection attempt timed out.
        #[error("connection timed out")]
        TimedOut,
        /// The address is already in use.
        #[error("address already in use")]
        AddressInUse,
        /// The address is not available on this host.
        #[error("address not available")]
        AddressNotAvailable,
        /// The operation requires a connected socket.
        #[error("socket is not connected")]
        NotConnected,
        /// An argument or socket state is invalid for the operation.
        #[error("invalid socket operation argument")]
        InvalidArgument,
        /// The policy engine refused the destination.
        #[error("socket policy denied the operation")]
        PolicyDenied,
        /// The host stack failed in a way this protocol does not distinguish.
        #[error("other socket error")]
        Other,
        /// The socket is already connected.
        #[error("socket is already connected")]
        AlreadyConnected,
        /// A connection attempt is already in progress.
        #[error("connection already in progress")]
        AlreadyInProgress,
        /// The direction the operation needs has been shut down.
        #[error("socket direction is shut down")]
        Shutdown,
        /// A datagram send on an unconnected socket named no destination.
        #[error("destination address required")]
        DestinationAddressRequired,
        /// The operation is not valid on a listening socket.
        #[error("socket is listening")]
        Listening,
        /// Socket resources are exhausted.
        #[error("socket resources exhausted")]
        ResourceExhausted,
        /// The socket does not support the operation.
        #[error("socket operation unsupported")]
        UnsupportedOperation,
        #[error("message is too large for the socket")]
        MessageTooLarge,
        #[error("file descriptor is not a socket")]
        NotSocket,
        #[error("address uses the wrong socket family")]
        WrongFamily,
        #[error("socket option unavailable")]
        NoOption,
    }
}

/// Result of a socket operation that can fail with an ordinary network outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum SocketOutcome<T> {
    /// The operation completed successfully.
    Completed(T),
    /// The host network stack reported an ordinary socket failure.
    Failed(SocketError),
}

wire_struct! {
    /// Request to create a broker-owned socket.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CreateSocketRequest {
        /// Address family.
        pub address_family: AddressFamily,
        /// Communication semantics.
        pub socket_type: SocketType,
        /// Transport protocol.
        pub protocol: IpProtocol,
        /// Initial status flags, within [`FileOpenFlags::STATUS`].
        pub flags: FileOpenFlags,
    }
}

/// Broker-authoritative socket connection state.
///
/// The broker does not wait for a connection attempt: a TCP connect that cannot
/// complete immediately enters [`Self::Connecting`]. The caller can wait for
/// write readiness and then check the attempt's progress. Datagram connects
/// complete immediately and may replace an existing peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SocketConnectionStatus {
    /// No connection attempt has started.
    Unconnected,
    /// The connection is still being established.
    Connecting,
    /// The connection is established.
    Connected,
    /// The connection attempt failed.
    Failed(SocketError),
}

wire_struct! {
    /// Response describing one received datagram.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReceiveFromSocketResponse {
        /// Number of bytes copied into the shared-buffer region.
        pub received: u32,
        /// Original datagram length before any truncation.
        pub datagram_length: u32,
        /// Source address of the datagram.
        pub source_address: SocketAddrV4,
    }
}
