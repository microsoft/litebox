// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Typed values for broker-owned vsock sockets.

use crate::fs::FileOpenFlags;
use crate::socket::SocketType;

/// Vsock context ID, naming a VM or the host.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VsockCid(pub u32);

impl VsockCid {
    /// `VMADDR_CID_ANY`: binds to any of the guest's CIDs.
    pub const ANY: Self = Self(u32::MAX);
    /// `VMADDR_CID_HOST`: the host's CID.
    pub const HOST: Self = Self(2);
}

/// Vsock port.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VsockPort(pub u32);

impl VsockPort {
    /// `VMADDR_PORT_ANY`: binding to it binds an unused ephemeral port.
    pub const ANY: Self = Self(u32::MAX);
}

/// Maximum listen backlog accepted by the broker protocol.
pub const MAX_VSOCK_LISTEN_BACKLOG: u32 = 4096;

wire_struct! {
    /// A vsock address.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct VsockAddress {
        /// Context ID.
        pub cid: VsockCid,
        /// Port.
        pub port: VsockPort,
    }
}

wire_struct! {
    /// Request to create an unbound, unconnected vsock socket.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CreateVsockSocketRequest {
        /// Socket type.
        pub socket_type: SocketType,
        /// Initial status flags, within [`FileOpenFlags::STATUS`].
        pub flags: FileOpenFlags,
    }
}
