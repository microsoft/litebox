// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! `AF_VSOCK` stream sockets backed by the broker's vsock provider.
//!
//! As in Linux, addresses are copied first, then a bind checks its address, a connect the
//! socket's state before its address, and a send never parses its destination, which fails it.

use alloc::boxed::Box;
use litebox::{
    event::{
        Events,
        wait::{WaitContext, WaitError},
    },
    guest_fd::FdIoError,
};
use litebox_broker_protocol::{
    fd::{FdInfo, FdIoTarget, FdOperation, FdResponse, VsockOperation},
    socket::{SocketError, SocketType},
    vsock_socket::{CreateVsockSocketRequest, VsockAddress, VsockCid, VsockPort},
};
use litebox_common_linux::{
    AddressFamily, PF_VSOCK, ReceiveFlags, SendFlags, SockAddrVm, SockFlags, SockType,
    SocketOption, SocketOptionLevel, VMADDR_FLAG_TO_HOST, errno::Errno,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use zerocopy::{FromBytes as _, IntoBytes as _};

use crate::{ShimPlatform, Task, UserPtr, UserPtrMut, syscalls::net::open_flags};

// TODO: add `SO_PROTOCOL` and `SO_DOMAIN` to `SocketOption`, answered for every family as on
// Linux, and drop these.
/// `SO_PROTOCOL`, which [`SocketOption`] does not have.
const SO_PROTOCOL: u32 = 38;
/// `SO_DOMAIN`, which [`SocketOption`] does not have.
const SO_DOMAIN: u32 = 39;

const ANY_ADDRESS: VsockAddress = VsockAddress {
    cid: VsockCid::ANY,
    port: VsockPort::ANY,
};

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

/// Copies a bind's address, which must be a vsock address (else `EINVAL`).
pub(super) fn read_bind_address<Platform: ShimPlatform>(
    sockaddr: UserPtr<u8>,
    addrlen: usize,
) -> Result<VsockAddress, Errno> {
    parse_sockaddr(&copy_sockaddr::<Platform>(sockaddr, addrlen)?)
}

/// Copies a connect's address, returning it if it is a vsock address; see
/// [`Task::vsock_connect`] for an invalid one.
pub(super) fn read_connect_address<Platform: ShimPlatform>(
    sockaddr: UserPtr<u8>,
    addrlen: usize,
) -> Result<Option<VsockAddress>, Errno> {
    Ok(parse_sockaddr(&copy_sockaddr::<Platform>(sockaddr, addrlen)?).ok())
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
    let addr = super::read_from_user::<SockAddrVm, Platform>(sockaddr, addrlen)?;
    parse_sockaddr(addr.as_bytes())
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

fn receive_nonblocking(flags: ReceiveFlags) -> Result<bool, Errno> {
    let unsupported =
        ReceiveFlags::OOB | ReceiveFlags::ERRQUEUE | ReceiveFlags::PEEK | ReceiveFlags::WAITALL;
    if flags.intersects(unsupported) {
        log_unsupported!("vsock receive flags {flags:?}");
        return Err(Errno::EOPNOTSUPP);
    }
    Ok(flags.contains(ReceiveFlags::DONTWAIT))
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

pub(super) fn socket_errno(error: SocketError) -> Errno {
    match error {
        SocketError::Listening => Errno::EINVAL,
        SocketError::AlreadyConnected => Errno::EISCONN,
        SocketError::AlreadyInProgress => Errno::EALREADY,
        SocketError::Shutdown => Errno::EPIPE,
        SocketError::DestinationAddressRequired => Errno::EDESTADDRREQ,
        error => litebox::inet_socket::errors::SocketAsyncError::from(error).into(),
    }
}

pub(super) fn io_errno(error: FdIoError) -> Errno {
    match error {
        FdIoError::Socket(error) => socket_errno(error),
        FdIoError::Broker(error) => super::fd_cache::fd_errno(error, Errno::ENOBUFS),
        FdIoError::Wait(WaitError::Interrupted) => Errno::ERESTARTSYS,
        FdIoError::Wait(WaitError::TimedOut) => Errno::ETIMEDOUT,
        FdIoError::Fault => Errno::EFAULT,
        FdIoError::File(_) | FdIoError::Unix(_) | FdIoError::TimedSocketInterrupted => Errno::EIO,
    }
}

impl<Platform: ShimPlatform> Task<Platform> {
    fn vsock_request(&self, fd: FdInfo, operation: VsockOperation) -> Result<FdResponse, Errno> {
        match self.fd_request(FdOperation::Vsock {
            socket: fd.into(),
            operation,
        })? {
            FdResponse::SocketFailed(error) => Err(socket_errno(error)),
            response => Ok(response),
        }
    }

    pub(super) fn vsock_control(&self, fd: FdInfo, operation: VsockOperation) -> Result<(), Errno> {
        match self.vsock_request(fd, operation)? {
            FdResponse::Done => Ok(()),
            _ => Err(Errno::EIO),
        }
    }

    /// Accepts on a vsock listener; an interrupted accept is not restarted.
    pub(super) fn vsock_accept(
        &self,
        fd: FdInfo,
        flags: litebox_broker_protocol::fs::FileOpenFlags,
        cloexec: bool,
    ) -> Result<FdResponse, Errno> {
        let response = self
            .global
            .litebox
            .wait_fd(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                Events::IN,
                |listener| FdOperation::Create {
                    object: litebox_broker_protocol::fd::FdCreate::AcceptVsock { listener, flags },
                    cloexec,
                },
                None,
            )
            .map_err(|error| match error {
                FdIoError::Wait(WaitError::Interrupted) => Errno::EINTR,
                error => io_errno(error),
            })?;
        match response {
            FdResponse::SocketFailed(error) => Err(socket_errno(error)),
            response => Ok(response),
        }
    }

    pub(super) fn vsock_connect(
        &self,
        fd: FdInfo,
        address: Option<VsockAddress>,
    ) -> Result<(), Errno> {
        // The broker uses ANY to check socket state before rejecting an invalid address.
        let response = self
            .global
            .litebox
            .wait_fd(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                Events::IN | Events::OUT,
                |socket| FdOperation::Vsock {
                    socket,
                    operation: if matches!(socket, FdIoTarget::Retry(_)) {
                        VsockOperation::CheckConnect
                    } else {
                        VsockOperation::Connect(address.unwrap_or(ANY_ADDRESS))
                    },
                },
                Some(|socket| FdOperation::Vsock {
                    socket,
                    operation: VsockOperation::CancelConnect,
                }),
            )
            .map_err(io_errno)?;
        match response {
            FdResponse::Done => Ok(()),
            FdResponse::Connecting => Err(Errno::EINPROGRESS),
            FdResponse::ConnectInterrupted => Err(Errno::EINTR),
            FdResponse::SocketFailed(SocketError::NetworkUnreachable) if address.is_none() => {
                Err(Errno::EINVAL)
            }
            FdResponse::SocketFailed(error) => Err(socket_errno(error)),
            _ => Err(Errno::EIO),
        }
    }

    pub(super) fn vsock_send(
        &self,
        fd: FdInfo,
        buf: impl WriteBuffer,
        flags: SendFlags,
        destination: bool,
    ) -> Result<usize, Errno> {
        if flags.contains(SendFlags::OOB) {
            return Err(Errno::EOPNOTSUPP);
        }
        let send = |buf: &dyn WriteBuffer, nonblocking| {
            self.global.litebox.fd_vsock_send(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                buf,
                nonblocking,
            )
        };
        if destination {
            // An empty send checks the state only.
            return Err(match send(&&[][..], true) {
                Ok(_) | Err(FdIoError::Socket(SocketError::Shutdown)) => Errno::EISCONN,
                Err(FdIoError::Socket(SocketError::NotConnected)) => Errno::EOPNOTSUPP,
                Err(error) => io_errno(error),
            });
        }
        send(&buf, flags.contains(SendFlags::DONTWAIT)).map_err(io_errno)
    }

    pub(super) fn vsock_receive(
        &self,
        fd: FdInfo,
        cx: &WaitContext<'_, Platform>,
        buf: impl ReadBuffer,
        flags: ReceiveFlags,
    ) -> Result<usize, Errno> {
        self.global
            .litebox
            .fd_vsock_receive(
                self.pending_fd_child(),
                fd,
                cx,
                buf,
                receive_nonblocking(flags)?,
            )
            .map_err(io_errno)
    }

    /// Checks the socket state before reporting a receive fault, without consuming data.
    pub(super) fn vsock_probe(
        &self,
        fd: FdInfo,
        cx: &WaitContext<'_, Platform>,
        flags: ReceiveFlags,
    ) -> Result<bool, Errno> {
        let nonblocking = receive_nonblocking(flags)?;
        match self
            .global
            .litebox
            .wait_fd(
                self.pending_fd_child(),
                fd,
                cx,
                Events::IN,
                |socket| FdOperation::Vsock {
                    socket,
                    operation: VsockOperation::Probe { nonblocking },
                },
                None,
            )
            .map_err(io_errno)?
        {
            FdResponse::Io(count) => Ok(count != 0),
            FdResponse::SocketFailed(error) => Err(socket_errno(error)),
            _ => Err(Errno::EIO),
        }
    }

    pub(super) fn vsock_name(&self, fd: FdInfo, peer: bool) -> Result<VsockAddress, Errno> {
        match self.vsock_request(fd, VsockOperation::Name { peer })? {
            FdResponse::VsockName(Some(address)) => Ok(address),
            FdResponse::VsockName(None) if peer => Err(Errno::ENOTCONN),
            FdResponse::VsockName(None) => Ok(ANY_ADDRESS),
            _ => Err(Errno::EIO),
        }
    }

    pub(super) fn vsock_getsockopt(
        &self,
        fd: FdInfo,
        level: u32,
        optname: u32,
        optval: UserPtrMut<u8>,
        len: u32,
    ) -> Result<usize, Errno> {
        if level != SocketOptionLevel::SOCKET as u32 {
            return Err(Errno::ENOPROTOOPT);
        }
        let value: u32 = match optname {
            SO_DOMAIN => AddressFamily::VSOCK as u32,
            SO_PROTOCOL => 0,
            _ => match SocketOption::try_from(optname) {
                Ok(SocketOption::TYPE) => SockType::Stream as u32,
                Ok(SocketOption::ERROR) => {
                    match self.vsock_request(fd, VsockOperation::TakeError)? {
                        FdResponse::VsockError(error) => {
                            error.map_or(0, |error| i32::from(socket_errno(error)).cast_unsigned())
                        }
                        _ => return Err(Errno::EIO),
                    }
                }
                _ => {
                    log_unsupported!("vsock getsockopt(optname = {optname})");
                    return Err(Errno::ENOPROTOOPT);
                }
            },
        };
        super::write_to_user::<_, Platform>(value, optval, len)
    }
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
