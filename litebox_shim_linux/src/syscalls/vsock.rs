// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! `AF_VSOCK` stream sockets backed by the broker's vsock provider.
//!
//! As in Linux, addresses are copied first, then a bind checks its address, a connect the
//! socket's state before its address, and a send never parses its destination, which fails it.

use alloc::boxed::Box;
use litebox_broker_protocol::{
    socket::SocketType,
    vsock_socket::{CreateVsockSocketRequest, VsockAddress, VsockCid, VsockPort},
};
use litebox_common_linux::{
    AddressFamily, PF_VSOCK, SockAddrVm, SockFlags, SockType, VMADDR_FLAG_TO_HOST, errno::Errno,
};
use zerocopy::{FromBytes as _, IntoBytes as _};

use crate::{ShimPlatform, UserPtr, UserPtrMut, syscalls::net::open_flags};

/// Parses a `sockaddr_vm` of `bytes.len()` bytes as Linux does: the whole structure, of family
/// `AF_VSOCK`, with no flags but `VMADDR_FLAG_TO_HOST`. Like Linux, the reserved and zero bytes
/// are not checked.
fn parse_sockaddr(bytes: &[u8]) -> Result<VsockAddress, Errno> {
    let (addr, _) = SockAddrVm::read_from_prefix(bytes).map_err(|_| Errno::EINVAL)?;
    if u32::from(addr.svm_family) != AddressFamily::VSOCK as u32
        || addr.svm_flags & !VMADDR_FLAG_TO_HOST != 0
    {
        return Err(Errno::EINVAL);
    }
    Ok(VsockAddress {
        cid: VsockCid(addr.svm_cid),
        port: VsockPort(addr.svm_port),
    })
}

/// `sizeof(struct sockaddr_storage)`, the longest address Linux copies.
const SOCKADDR_STORAGE_LEN: usize = 128;

/// Copies the address of `addrlen` bytes at `sockaddr` as Linux's `move_addr_to_kernel` does:
/// above [`SOCKADDR_STORAGE_LEN`] bytes fails with `EINVAL`, a fault with `EFAULT`, and 0 bytes
/// copies nothing.
fn copy_sockaddr<Platform: ShimPlatform>(
    sockaddr: UserPtr<u8>,
    addrlen: usize,
) -> Result<Box<[u8]>, Errno> {
    if addrlen > SOCKADDR_STORAGE_LEN {
        return Err(Errno::EINVAL);
    }
    sockaddr
        .to_owned_slice::<Platform>(addrlen)
        .ok_or(Errno::EFAULT)
}

/// Copies a `sendto`'s destination, never parsing it, and returns whether there is one: a
/// non-null `addr` of non-zero `addrlen`.
pub(super) fn copy_destination<Platform: ShimPlatform>(
    addr: Option<UserPtr<u8>>,
    addrlen: usize,
) -> Result<bool, Errno> {
    let Some(addr) = addr.filter(|addr| !addr.is_null()) else {
        return Ok(false);
    };
    copy_sockaddr::<Platform>(addr, addrlen)?;
    Ok(addrlen != 0)
}

/// As [`copy_destination`], for a `sendmsg`, which clamps a length above
/// [`SOCKADDR_STORAGE_LEN`] bytes (but fails for a negative one).
pub(super) fn copy_msg_destination<Platform: ShimPlatform>(
    name: UserPtr<u8>,
    namelen: u32,
) -> Result<bool, Errno> {
    if name.is_null() {
        return Ok(false);
    }
    if i32::try_from(namelen).is_err() {
        return Err(Errno::EINVAL);
    }
    copy_destination::<Platform>(Some(name), (namelen as usize).min(SOCKADDR_STORAGE_LEN))
}

/// Reads the vsock address of `addrlen` bytes at `sockaddr`: `EINVAL` unless they hold a whole
/// `sockaddr_vm`.
pub(super) fn read_sockaddr<Platform: ShimPlatform>(
    sockaddr: UserPtr<u8>,
    addrlen: usize,
) -> Result<VsockAddress, Errno> {
    parse_sockaddr(&copy_sockaddr::<Platform>(sockaddr, addrlen)?)
}

/// Writes `addr`, truncated to `capacity` bytes, to `dst`, returning its full length.
pub(super) fn write_sockaddr<Platform: ShimPlatform>(
    addr: VsockAddress,
    dst: UserPtrMut<u8>,
    capacity: usize,
) -> Result<usize, Errno> {
    let addr = SockAddrVm {
        svm_family: AddressFamily::VSOCK as u16,
        svm_port: addr.port.0,
        svm_cid: addr.cid.0,
        ..SockAddrVm::default()
    };
    let bytes = addr.as_bytes();
    let copied = bytes.len().min(capacity);
    if copied != 0 {
        dst.write_slice_at_offset::<Platform>(0, &bytes[..copied])
            .ok_or(Errno::EFAULT)?;
    }
    Ok(bytes.len())
}

pub(super) fn create_request(
    ty: SockType,
    protocol: u8,
    flags: SockFlags,
) -> Result<CreateVsockSocketRequest, Errno> {
    if protocol != 0 && protocol != PF_VSOCK {
        return Err(Errno::EPROTONOSUPPORT);
    }
    let SockType::Stream = ty else {
        log_unsupported!("vsock socket type {ty:?}");
        return Err(Errno::ESOCKTNOSUPPORT);
    };
    Ok(CreateVsockSocketRequest {
        socket_type: SocketType::Stream,
        flags: open_flags(flags),
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use litebox_broker_protocol::vsock_socket::{VsockAddress, VsockCid, VsockPort};
    use litebox_common_linux::{AddressFamily, errno::Errno};

    use super::parse_sockaddr;

    fn sockaddr(cid: u32, port: u32) -> Vec<u8> {
        let mut bytes = (AddressFamily::VSOCK as u16).to_ne_bytes().to_vec();
        bytes.extend_from_slice(&[0, 0]);
        bytes.extend_from_slice(&port.to_ne_bytes());
        bytes.extend_from_slice(&cid.to_ne_bytes());
        bytes.extend_from_slice(&[0; 4]);
        bytes
    }

    #[test]
    fn sockaddrs_parse_as_linux_validates_them() {
        let addr = VsockAddress {
            cid: VsockCid(3),
            port: VsockPort(1024),
        };
        assert_eq!(parse_sockaddr(&sockaddr(3, 1024)), Ok(addr));
        let mut long = sockaddr(3, 1024);
        long.extend_from_slice(&[0xff; 16]);
        assert_eq!(parse_sockaddr(&long), Ok(addr));
        assert_eq!(parse_sockaddr(&sockaddr(3, 1024)[..15]), Err(Errno::EINVAL));
        // Reserved and zero bytes are ignored, `VMADDR_FLAG_TO_HOST` is allowed, no other flag.
        let mut reserved = sockaddr(3, 1024);
        reserved[2] = 0xff;
        reserved[13..].fill(0xff);
        assert_eq!(parse_sockaddr(&reserved), Ok(addr));
        let mut to_host = sockaddr(3, 1024);
        to_host[12] = 1;
        assert_eq!(parse_sockaddr(&to_host), Ok(addr));
        let mut flags = sockaddr(3, 1024);
        flags[12] = 2;
        assert_eq!(parse_sockaddr(&flags), Err(Errno::EINVAL));
        let mut inet = sockaddr(3, 1024);
        inet[..2].copy_from_slice(&(AddressFamily::INET as u16).to_ne_bytes());
        assert_eq!(parse_sockaddr(&inet), Err(Errno::EINVAL));
    }
}
