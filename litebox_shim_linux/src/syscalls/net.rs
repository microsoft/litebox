// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Socket-related syscalls, e.g., socket, bind, listen, etc.
//!
//! The broker dispatches operations by descriptor number. The family modules translate Linux
//! addresses, socket creation arguments and control messages.

use core::{
    mem::{offset_of, size_of},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
};

use litebox::{
    event::wait::WaitError,
    guest_fd::{FdIoError, SocketReceived},
    platform::page_mgmt::MemoryRegionPermissions,
    utils::TruncateExt as _,
};
use litebox_broker_protocol::{
    fd::{
        FdCreate, FdPeer, FdResponse, FdSocketAddress, FdSocketOperation, FdSocketQuery as Query,
        FdSocketSetting as Setting, GuestFd, SocketDestination, SocketFamily, SocketReceive,
        SocketSend,
    },
    fs::{FileMode, FileOpenFlags},
    shared_buffer::SharedBufferSequence,
    socket::{self, MAX_SOCKET_PEEK_SIZE, ShutdownMode, SocketType},
    unix_socket::{
        ReceiveOptions, UNIX_SOCKET_BUFFER_SIZE, UNIX_SOCKET_NAME_SLOT, UnixSocketError,
        UnixSocketName,
    },
    vsock_socket::{VsockAddress, VsockCid, VsockPort},
};
use litebox_common_linux::{
    AddressFamily, CmsgHdr, IoReadVec, IoWriteVec, IpOption, ReceiveFlags, SendFlags, ShutdownHow,
    SockFlags, SockType, SocketControlMessageName, SocketOption, SocketOptionLevel,
    SocketOptionName, TcpOption, UserMmsgHdr, UserMsgHdr, errno::Errno,
};
use litebox_common_linux::{PAGE_SIZE, mm::VmemManager};
use litebox_platform::buffer::{Buffer, ReadBuffer, WriteBuffer};
use litebox_platform::time::Instant as _;
use zerocopy::FromBytes as _;

use crate::guest_buffer::{GuestReadBuffer, GuestWriteBuffer};
use crate::syscalls::{
    inet,
    unix::{self, UnixSocketAddr},
    vsock,
};
use crate::{GlobalState, ShimPlatform, Task};
use crate::{UserPtr, UserPtrMut};

/// Linux's hard cap on the number of iovecs per `*msg`-style call, and on the
/// number of entries per `sendmmsg`. See `UIO_MAXIOV` in `<uapi/linux/uio.h>`.
const UIO_MAXIOV: usize = 1024;

/// Socket address structure for different address families.
/// Currently only supports IPv4 (AF_INET).
#[non_exhaustive]
#[derive(Clone, PartialEq, Debug)]
pub(crate) enum SocketAddress {
    Inet(SocketAddr),
    Unix(UnixSocketAddr),
    Vsock(VsockAddress),
}

impl Default for SocketAddress {
    fn default() -> Self {
        SocketAddress::Inet(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
    }
}

/// Returns the status flags a new socket gets from the `SOCK_NONBLOCK` flag of `flags`.
pub(super) fn open_flags(flags: SockFlags) -> FileOpenFlags {
    if flags.contains(SockFlags::NONBLOCK) {
        FileOpenFlags::NONBLOCKING
    } else {
        FileOpenFlags::NONE
    }
}

pub(super) fn shutdown_mode(how: ShutdownHow) -> ShutdownMode {
    match how {
        ShutdownHow::Read => ShutdownMode::Read,
        ShutdownHow::Write => ShutdownMode::Write,
        ShutdownHow::Both => ShutdownMode::Both,
    }
}

fn copy_send_control<Platform: ShimPlatform>(
    control: UserPtr<u8>,
    length: usize,
) -> Result<alloc::boxed::Box<[u8]>, Errno> {
    /// Linux's default `optmem_max`, which the control bytes it copies stay below.
    const MAX_CONTROL_LENGTH: usize = 128 * 1024;

    if length == 0 {
        return Ok(alloc::boxed::Box::default());
    }
    if length >= MAX_CONTROL_LENGTH {
        return Err(Errno::ENOBUFS);
    }
    control
        .to_owned_slice::<Platform>(length)
        .ok_or(Errno::EFAULT)
}

/// A control message that `sendmsg` passes.
pub(super) struct ControlMessage<'a> {
    /// The message's level and type, or `None` for a level with no control messages LiteBox
    /// knows, which every socket ignores.
    pub(super) name: Option<SocketControlMessageName>,
    /// The message's data.
    pub(super) data: &'a [u8],
}

/// Returns the control messages in `control` in order, as Linux's `for_each_cmsghdr` walks them.
pub(super) fn control_messages(
    control: &[u8],
) -> impl Iterator<Item = Result<ControlMessage<'_>, Errno>> {
    let mut next = Some(0);
    core::iter::from_fn(move || {
        let offset = next.filter(|&offset| control.len() - offset >= CmsgHdr::LEN)?;
        next = None;
        let header = CmsgHdr::read_from_prefix(&control[offset..])
            .ok()
            .map(|(header, _)| header)
            .filter(|header| (CmsgHdr::LEN..=control.len() - offset).contains(&header.cmsg_len));
        let Some(header) = header else {
            return Some(Err(Errno::EINVAL));
        };
        let name = match SocketControlMessageName::try_from(header.cmsg_level, header.cmsg_type) {
            Ok(name) => name,
            Err(errno) => return Some(Err(errno)),
        };
        next = offset
            .checked_add(CmsgHdr::align(header.cmsg_len))
            .filter(|&next| next <= control.len());
        Some(Ok(ControlMessage {
            name,
            data: &control[offset + CmsgHdr::LEN..offset + header.cmsg_len],
        }))
    })
}

impl<Platform: ShimPlatform> GlobalState<Platform> {
    /// Common implementation of `setsockopt` for the socket-level options every socket stores:
    /// RCVTIMEO, SNDTIMEO, LINGER, REUSEADDR, KEEPALIVE, and BROADCAST.
    ///
    /// Reads the value of `optname` from user memory and passes it to `set_option`, or fails
    /// with `ENOPROTOOPT` for any other option.
    pub(super) fn setsockopt_common(
        &self,
        optname: SocketOptionName,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<socket::SocketOptionValue, Errno> {
        let SocketOptionName::Socket(sopt) = optname else {
            return Err(Errno::ENOPROTOOPT);
        };
        let value = match sopt {
            SocketOption::RCVTIMEO | SocketOption::SNDTIMEO => {
                let timeval = super::read_from_user::<litebox_common_linux::TimeVal, Platform>(
                    optval, optlen,
                )?;
                let duration = core::time::Duration::try_from(timeval)?;
                // A zero timeout waits indefinitely.
                let timeout = (!duration.is_zero()).then_some(duration);
                if matches!(sopt, SocketOption::RCVTIMEO) {
                    socket::SocketOptionValue::ReceiveTimeout(timeout)
                } else {
                    socket::SocketOptionValue::SendTimeout(timeout)
                }
            }
            SocketOption::LINGER => {
                let linger: litebox_common_linux::Linger =
                    super::read_from_user::<_, Platform>(optval, optlen)?;
                socket::SocketOptionValue::Linger(
                    (linger.onoff != 0)
                        .then(|| core::time::Duration::from_secs(u64::from(linger.linger))),
                )
            }
            SocketOption::REUSEADDR | SocketOption::BROADCAST | SocketOption::KEEPALIVE => {
                let enabled = super::read_from_user::<u32, Platform>(optval, optlen)? != 0;
                match sopt {
                    SocketOption::REUSEADDR => socket::SocketOptionValue::ReuseAddress(enabled),
                    SocketOption::BROADCAST => socket::SocketOptionValue::Broadcast(enabled),
                    _ => socket::SocketOptionValue::KeepAlive(enabled),
                }
            }
            _ => return Err(Errno::ENOPROTOOPT),
        };
        Ok(value)
    }

    /// Common implementation of `getsockopt` for the socket-level options every socket stores:
    /// RCVTIMEO, SNDTIMEO, LINGER, REUSEADDR, KEEPALIVE, and BROADCAST.
    ///
    /// Writes the value `get_option` returns for `optname` to user memory, returning its length,
    /// or fails with `ENOPROTOOPT` for any other option.
    pub(super) fn getsockopt_common(
        &self,
        optname: SocketOptionName,
        optval: UserPtrMut<u8>,
        len: u32,
        get_option: impl FnOnce(socket::SocketOptionName) -> Result<socket::SocketOptionValue, Errno>,
    ) -> Result<usize, Errno> {
        let name = match optname {
            SocketOptionName::Socket(SocketOption::RCVTIMEO) => {
                socket::SocketOptionName::ReceiveTimeout
            }
            SocketOptionName::Socket(SocketOption::SNDTIMEO) => {
                socket::SocketOptionName::SendTimeout
            }
            SocketOptionName::Socket(SocketOption::LINGER) => socket::SocketOptionName::Linger,
            SocketOptionName::Socket(SocketOption::REUSEADDR) => {
                socket::SocketOptionName::ReuseAddress
            }
            SocketOptionName::Socket(SocketOption::KEEPALIVE) => {
                socket::SocketOptionName::KeepAlive
            }
            SocketOptionName::Socket(SocketOption::BROADCAST) => {
                socket::SocketOptionName::Broadcast
            }
            _ => return Err(Errno::ENOPROTOOPT),
        };
        match get_option(name)? {
            socket::SocketOptionValue::ReceiveTimeout(timeout)
            | socket::SocketOptionValue::SendTimeout(timeout)
            | socket::SocketOptionValue::Linger(timeout) => {
                let tv = timeout.map_or_else(
                    litebox_common_linux::TimeVal::default,
                    litebox_common_linux::TimeVal::from,
                );
                super::write_to_user::<_, Platform>(tv, optval, len)
            }
            socket::SocketOptionValue::ReuseAddress(enabled)
            | socket::SocketOptionValue::KeepAlive(enabled)
            | socket::SocketOptionValue::Broadcast(enabled) => {
                super::write_to_user::<_, Platform>(u32::from(enabled), optval, len)
            }
            value @ (socket::SocketOptionValue::NoDelay(_)
            | socket::SocketOptionValue::OriginalDestination(_)) => {
                unreachable!("{value:?} is not a socket-level option")
            }
        }
    }
}

fn parse_type_and_flags(type_and_flags: u32) -> Result<(SockType, SockFlags), Errno> {
    let ty = type_and_flags & 0x0f;
    let flags = type_and_flags & !0x0f;
    let ty = SockType::try_from(ty).map_err(|_| {
        log_unsupported!("socket(type = {ty})");
        Errno::EINVAL
    })?;
    let flags = SockFlags::from_bits_truncate(flags);
    Ok((ty, flags))
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscall `socket`
    pub(crate) fn sys_socket(
        &self,
        domain: u32,
        type_and_flags: u32,
        protocol: u8,
    ) -> Result<u32, Errno> {
        let (ty, flags) = parse_type_and_flags(type_and_flags)?;
        let domain = AddressFamily::try_from(domain).map_err(|_| {
            log_unsupported!("socket(domain = {domain})");
            Errno::EINVAL
        })?;
        self.do_socket(domain, ty, flags, protocol).map(|fd| fd.0)
    }
    pub(super) fn do_socket(
        &self,
        domain: AddressFamily,
        ty: SockType,
        flags: SockFlags,
        protocol: u8,
    ) -> Result<GuestFd, Errno> {
        let object = match domain {
            AddressFamily::INET => FdCreate::Inet(inet::create_request(ty, protocol, flags)?),
            AddressFamily::UNIX => FdCreate::Unix(
                litebox_broker_protocol::unix_socket::CreateUnixSocketRequest {
                    socket_type: unix::socket_type(ty, protocol)?,
                    flags: open_flags(flags),
                },
            ),
            AddressFamily::VSOCK => FdCreate::Vsock(vsock::create_request(ty, protocol, flags)?),
            _ => {
                log_unsupported!("socket(domain = {domain:?})");
                return Err(Errno::EAFNOSUPPORT);
            }
        };
        self.create_fds(object, flags.contains(SockFlags::CLOEXEC), Errno::ENOBUFS)
            .map(|(fd, _, _)| fd.number)
            .map_err(|error| {
                if matches!(domain, AddressFamily::VSOCK) && error == Errno::EOPNOTSUPP {
                    Errno::EAFNOSUPPORT
                } else {
                    error
                }
            })
    }

    pub(crate) fn sys_socketpair(
        &self,
        domain: u32,
        type_and_flags: u32,
        protocol: u8,
        sockvec: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let (ty, flags) = parse_type_and_flags(type_and_flags)?;
        let domain = AddressFamily::try_from(domain).map_err(|_| {
            log_unsupported!("socket(domain = {domain})");
            Errno::EINVAL
        })?;
        self.do_socketpair(domain, ty, flags, protocol, |fd1, fd2| {
            sockvec
                .write_slice_at_offset::<Platform>(0, &[fd1.0, fd2.0])
                .ok_or(Errno::EFAULT)
        })?;
        Ok(())
    }

    /// Creates a connected socket pair, returning its descriptors once `publish` has stored them.
    pub(super) fn do_socketpair(
        &self,
        domain: AddressFamily,
        ty: SockType,
        flags: SockFlags,
        protocol: u8,
        publish: impl FnOnce(GuestFd, GuestFd) -> Result<(), Errno>,
    ) -> Result<(GuestFd, GuestFd), Errno> {
        match domain {
            AddressFamily::UNIX => {
                let request = litebox_broker_protocol::unix_socket::CreateUnixSocketRequest {
                    socket_type: unix::socket_type(ty, protocol)?,
                    flags: open_flags(flags),
                };
                self.create_fd_pair(
                    FdCreate::UnixPair(request),
                    flags.contains(SockFlags::CLOEXEC),
                    Errno::ENOBUFS,
                    publish,
                )
            }
            AddressFamily::INET
            | AddressFamily::INET6
            | AddressFamily::NETLINK
            | AddressFamily::VSOCK => Err(Errno::EOPNOTSUPP),
            _ => {
                log_unsupported!("socketpair(domain = {domain:?})");
                Err(Errno::EAFNOSUPPORT)
            }
        }
    }
}
pub(crate) fn read_sockaddr_from_user<Platform: ShimPlatform>(
    sockaddr: UserPtr<u8>,
    addrlen: usize,
) -> Result<SocketAddress, Errno> {
    if addrlen < 2 {
        return Err(Errno::EINVAL);
    }

    let ptr: UserPtr<u16> = UserPtr::from_usize(sockaddr.as_usize());
    let family = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
    let family = AddressFamily::try_from(u32::from(family)).map_err(|_| Errno::EAFNOSUPPORT)?;
    match family {
        AddressFamily::INET => Ok(SocketAddress::Inet(inet::read_sockaddr::<Platform>(
            sockaddr, addrlen,
        )?)),
        AddressFamily::UNIX => Ok(SocketAddress::Unix(unix::read_sockaddr::<Platform>(
            sockaddr, addrlen,
        )?)),
        AddressFamily::VSOCK => Ok(SocketAddress::Vsock(vsock::read_sockaddr::<Platform>(
            sockaddr, addrlen,
        )?)),
        _ => {
            log_unsupported!("socket address family {family:?}");
            Err(Errno::EAFNOSUPPORT)
        }
    }
}

pub(crate) fn write_sockaddr_to_user<Platform: ShimPlatform>(
    sock_addr: SocketAddress,
    addr: UserPtrMut<u8>,
    addrlen: UserPtrMut<u32>,
) -> Result<(), Errno> {
    let addrlen_val = addrlen.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
    if addrlen_val >= i32::MAX as u32 {
        return Err(Errno::EINVAL);
    }
    let capacity = addrlen_val as usize;
    let len: u32 = match sock_addr {
        SocketAddress::Inet(addr_v) => inet::write_sockaddr::<Platform>(addr_v, addr, capacity)?,
        SocketAddress::Unix(addr_v) => unix::write_sockaddr::<Platform>(addr_v, addr, capacity)?,
        SocketAddress::Vsock(addr_v) => vsock::write_sockaddr::<Platform>(addr_v, addr, capacity)?,
    }
    .trunc();
    addrlen
        .write_at_offset::<Platform>(0, len)
        .ok_or(Errno::EFAULT)
}

fn user_write_prefix<Platform: ShimPlatform>(
    page_manager: &VmemManager<Platform, PAGE_SIZE>,
    ptr: UserPtrMut<u8>,
    offset: usize,
    len: usize,
) -> Result<usize, Errno> {
    let start = ptr.as_usize().checked_add(offset).ok_or(Errno::EFAULT)?;
    let end = start.checked_add(len).ok_or(Errno::EFAULT)?;
    Ok(page_manager.range_prefix_with_permissions(start..end, MemoryRegionPermissions::WRITE))
}

fn iov_write_prefix<Platform: ShimPlatform>(
    page_manager: &VmemManager<Platform, PAGE_SIZE>,
    iovs: &[litebox_common_linux::IoVec],
    mut skip: usize,
    mut len: usize,
) -> Result<usize, Errno> {
    let requested = len;
    for iov in iovs {
        if skip >= iov.iov_len {
            skip -= iov.iov_len;
            continue;
        }
        let range_len = len.min(iov.iov_len - skip);
        let prefix = match user_write_prefix(page_manager, iov.iov_base, skip, range_len) {
            Ok(prefix) => prefix,
            Err(_) if len != requested => return Ok(requested - len),
            Err(error) => return Err(error),
        };
        len -= prefix;
        if prefix != range_len || len == 0 {
            return Ok(requested - len);
        }
        skip = 0;
    }
    Ok(requested - len)
}

#[cfg_attr(
    test,
    expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "socket syscall test helpers take references to their test descriptors"
    )
)]
impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscall `accept`
    pub(crate) fn sys_accept(
        &self,
        sockfd: i32,
        addr: Option<UserPtrMut<u8>>,
        addrlen: Option<UserPtrMut<u32>>,
        flags: SockFlags,
    ) -> Result<u32, Errno> {
        let socket = GuestFd::try_from(sockfd).map_err(|_| Errno::EBADF)?;
        self.accept_and_publish(socket, flags, addr.is_some(), |peer| {
            if let (Some(addr), Some(peer)) = (addr, peer) {
                write_sockaddr_to_user::<Platform>(peer, addr, addrlen.ok_or(Errno::EFAULT)?)?;
            }
            Ok(())
        })
        .map(|fd| fd.0)
    }
    #[cfg(test)]
    pub(super) fn do_accept(
        &self,
        socket: &GuestFd,
        peer: Option<&mut SocketAddress>,
        flags: SockFlags,
    ) -> Result<GuestFd, Errno> {
        self.accept_and_publish(*socket, flags, peer.is_some(), |address| {
            if let (Some(peer), Some(address)) = (peer, address) {
                *peer = address;
            }
            Ok(())
        })
    }

    fn accept_and_publish(
        &self,
        socket: GuestFd,
        flags: SockFlags,
        want_peer: bool,
        publish: impl FnOnce(Option<SocketAddress>) -> Result<(), Errno>,
    ) -> Result<GuestFd, Errno> {
        let status = open_flags(flags);
        let cloexec = flags.contains(SockFlags::CLOEXEC);
        let files = self.files.borrow().clone();
        let mutation = files.mutation();
        let mut bytes = [0; UNIX_SOCKET_NAME_SLOT];
        let response = self
            .socket_control(
                socket,
                want_peer.then_some(bytes.as_mut_slice()),
                |name, _| FdSocketOperation::Accept {
                    flags: status,
                    cloexec,
                    name,
                },
                false,
            )
            .map_err(|error| {
                if error == Errno::ENOTCONN {
                    Errno::EINVAL
                } else {
                    error
                }
            })?;
        let FdResponse::Installed {
            first,
            peer,
            revision,
            ..
        } = response
        else {
            return self
                .cache_installed(&mutation, response)
                .and(Err(Errno::EIO));
        };
        let copied = (|| {
            let address = if want_peer {
                Some(match peer {
                    Some(FdPeer::Inet(peer)) => SocketAddress::Inet(SocketAddr::V4(peer)),
                    Some(FdPeer::Vsock(peer)) => SocketAddress::Vsock(peer),
                    Some(FdPeer::Unix(len)) => SocketAddress::Unix(decode_unix_name(&bytes, len)?),
                    None => return Err(Errno::EIO),
                })
            } else {
                None
            };
            publish(address)
        })();
        if let Err(error) = copied {
            self.rollback_fds(&mutation, first.number, None, revision);
            return Err(error);
        }
        self.cache_installed(&mutation, response)?;
        Ok(first.number)
    }

    /// Handle syscall `connect`
    pub(crate) fn sys_connect(
        &self,
        fd: i32,
        sockaddr: UserPtr<u8>,
        addrlen: usize,
    ) -> Result<(), Errno> {
        let fd = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        self.address_operation(
            fd,
            read_sockaddr_from_user::<Platform>(sockaddr, addrlen),
            true,
        )
    }

    #[cfg(test)]
    pub(super) fn do_connect(
        &self,
        socket: &GuestFd,
        sockaddr: SocketAddress,
    ) -> Result<(), Errno> {
        self.address_operation(*socket, Ok(sockaddr), true)
    }

    /// Handle syscall `bind`
    pub(crate) fn sys_bind(
        &self,
        sockfd: i32,
        sockaddr: UserPtr<u8>,
        addrlen: usize,
    ) -> Result<(), Errno> {
        let fd = GuestFd::try_from(sockfd).map_err(|_| Errno::EBADF)?;
        self.address_operation(
            fd,
            read_sockaddr_from_user::<Platform>(sockaddr, addrlen),
            false,
        )
    }

    #[cfg(test)]
    pub(super) fn do_bind(&self, socket: &GuestFd, sockaddr: SocketAddress) -> Result<(), Errno> {
        self.address_operation(*socket, Ok(sockaddr), false)
    }

    fn socket_control(
        &self,
        fd: GuestFd,
        bytes: Option<&mut [u8]>,
        operation: impl Fn(Option<SharedBufferSequence>, bool) -> FdSocketOperation,
        connect: bool,
    ) -> Result<FdResponse, Errno> {
        let response = self
            .global
            .litebox
            .fd_socket_control(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                bytes,
                operation,
                connect,
            )
            .map_err(socket_io_errno)?;
        match response {
            FdResponse::SocketFailed(error) => Err(error.into()),
            FdResponse::UnixFailed(error) => Err(error.into()),
            FdResponse::Fault => Err(Errno::EFAULT),
            response => Ok(response),
        }
    }

    fn reject_socket_argument<T>(&self, fd: GuestFd, error: Errno) -> Result<T, Errno> {
        self.socket_control(fd, None, |_, _| FdSocketOperation::Reject, false)?;
        Err(error)
    }

    fn address_operation(
        &self,
        fd: GuestFd,
        address: Result<SocketAddress, Errno>,
        connect: bool,
    ) -> Result<(), Errno> {
        let user = unix::acting_user(self);
        let mode = (FileMode::RWXU | FileMode::RWXG | FileMode::RWXO) & !self.fs.borrow().umask();
        let mut name = [0; UNIX_SOCKET_NAME_SLOT];
        let (address, bytes, parse_error) = match address {
            Ok(SocketAddress::Inet(address)) => (
                Some(FdSocketAddress::Inet(inet::ipv4(address)?)),
                None,
                None,
            ),
            Ok(SocketAddress::Vsock(address)) => {
                (Some(FdSocketAddress::Vsock(address)), None, None)
            }
            Ok(SocketAddress::Unix(address)) => {
                let len = match UnixSocketName::try_from(address)
                    .and_then(|name_value| name_value.encode(&mut name).ok_or(Errno::EINVAL))
                {
                    Ok(len) => len,
                    Err(error) => return self.reject_socket_argument(fd, error),
                };
                (None, Some(&mut name[..usize::from(len)]), None)
            }
            Err(error) if connect && error != Errno::EFAULT => (None, None, Some(error)),
            Err(Errno::EAFNOSUPPORT) => (Some(FdSocketAddress::Other), None, None),
            Err(error) => return self.reject_socket_argument(fd, error),
        };
        match self.socket_control(
            fd,
            bytes,
            |buffer, restart| {
                let address = address.or(buffer.map(FdSocketAddress::Unix));
                if connect {
                    FdSocketOperation::Connect {
                        address,
                        user,
                        restart,
                    }
                } else {
                    FdSocketOperation::Bind {
                        address: address.expect("validated bind address"),
                        user,
                        mode,
                    }
                }
            },
            connect,
        ) {
            Ok(FdResponse::Done) => Ok(()),
            Ok(FdResponse::Connecting) => Err(Errno::EINPROGRESS),
            Ok(FdResponse::ConnectInterrupted) => Err(Errno::EINTR),
            Ok(_) => Err(Errno::EIO),
            Err(Errno::EAFNOSUPPORT) => Err(parse_error.unwrap_or(Errno::EAFNOSUPPORT)),
            Err(error) => Err(error),
        }
    }

    /// Handle syscall `listen`
    pub(crate) fn sys_listen(&self, sockfd: i32, backlog: u16) -> Result<(), Errno> {
        let fd = GuestFd::try_from(sockfd).map_err(|_| Errno::EBADF)?;
        self.socket_control(
            fd,
            None,
            |_, _| FdSocketOperation::Listen(u32::from(backlog)),
            false,
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn do_listen(&self, socket: &GuestFd, backlog: u16) -> Result<(), Errno> {
        self.sys_listen(socket.0.cast_signed(), backlog)
    }

    /// Handle syscall `sendto`
    pub(crate) fn sys_sendto(
        &self,
        fd: i32,
        buf: UserPtr<u8>,
        len: usize,
        flags: SendFlags,
        addr: Option<UserPtr<u8>>,
        addrlen: u32,
    ) -> Result<usize, Errno> {
        let fd = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        let iov = IoWriteVec {
            iov_base: buf,
            iov_len: len,
        };
        let has_destination = match vsock::copy_destination::<Platform>(addr, addrlen as usize) {
            Ok(present) => present,
            Err(error) => return self.reject_socket_argument(fd, error),
        };
        let address = addr
            .filter(|_| has_destination)
            .map(|addr| read_sockaddr_from_user::<Platform>(addr, addrlen as usize))
            .transpose();
        self.socket_send(
            fd,
            GuestWriteBuffer::<Platform>::single(&iov),
            flags,
            address,
            &[],
        )
    }
    #[cfg(test)]
    pub(super) fn do_sendto(
        &self,
        socket: &GuestFd,
        buf: impl WriteBuffer,
        flags: SendFlags,
        sockaddr: Option<SocketAddress>,
    ) -> Result<usize, Errno> {
        self.socket_send(*socket, buf, flags, Ok(sockaddr), &[])
    }

    fn socket_send(
        &self,
        fd: GuestFd,
        buf: impl WriteBuffer,
        flags: SendFlags,
        sockaddr: Result<Option<SocketAddress>, Errno>,
        control: &[u8],
    ) -> Result<usize, Errno> {
        let mut prefix = alloc::vec::Vec::new();
        let mut parse_error = None;
        let destination = match sockaddr {
            Ok(Some(SocketAddress::Inet(address))) => SocketDestination::Inet(inet::ipv4(address)?),
            Ok(Some(SocketAddress::Unix(address))) => {
                let mut name = [0; UNIX_SOCKET_NAME_SLOT];
                match UnixSocketName::try_from(address)
                    .and_then(|value| value.encode(&mut name).ok_or(Errno::EINVAL))
                {
                    Ok(len) => {
                        prefix.extend_from_slice(&name[..usize::from(len)]);
                        SocketDestination::Unix(len)
                    }
                    Err(error) => {
                        parse_error = Some(error);
                        SocketDestination::InvalidUnix
                    }
                }
            }
            Ok(Some(SocketAddress::Vsock(_))) => SocketDestination::Other,
            Ok(None) => SocketDestination::None,
            Err(error) => {
                parse_error = Some(error);
                SocketDestination::Invalid
            }
        };
        let (fds, unix_control) = match unix::passed_fds(control) {
            Ok(fds) => {
                let count = u8::try_from(fds.len()).expect("bounded SCM_RIGHTS");
                for fd in fds {
                    prefix.extend_from_slice(&fd.0.to_le_bytes());
                }
                (count, None)
            }
            Err(Errno::EBADF) => (
                0,
                Some(UnixSocketError::File(
                    litebox_broker_protocol::fs::FileError::BadDescriptor,
                )),
            ),
            Err(_) => (0, Some(UnixSocketError::InvalidArgument)),
        };
        let send = SocketSend {
            destination,
            user: unix::acting_user(self),
            fds,
            unix_control,
            inet_control: inet::check_send_control(control, SocketType::Stream).is_err(),
            udp_control: inet::check_send_control(control, SocketType::Datagram).is_err(),
            inet_unsupported: flags.intersects(
                SendFlags::CONFIRM
                    | SendFlags::DONTROUTE
                    | SendFlags::EOR
                    | SendFlags::MORE
                    | SendFlags::OOB,
            ),
            unix_unsupported: flags.intersects(
                (SendFlags::DONTWAIT | SendFlags::NOSIGNAL | SendFlags::EOR).complement(),
            ),
            out_of_band: flags.contains(SendFlags::OOB),
            nonblocking: flags.contains(SendFlags::DONTWAIT),
            valid: 0,
            more: false,
        };
        let result = self.global.litebox.fd_socket_send(
            self.pending_fd_child(),
            fd,
            &self.wait_cx(),
            buf,
            &prefix,
            send,
        );
        let sigpipe = matches!(result, Err(FdIoError::WriteClosed));
        let result = result.map_err(|error| match socket_io_errno(error) {
            Errno::EAFNOSUPPORT => parse_error.unwrap_or(Errno::EAFNOSUPPORT),
            error => error,
        });
        self.send_sigpipe_on_epipe(&result, !sigpipe, flags);
        result
    }

    /// Handle syscall `sendmsg`
    pub(crate) fn sys_sendmsg(
        &self,
        fd: i32,
        msg: UserPtr<litebox_common_linux::UserMsgHdr>,
        flags: SendFlags,
    ) -> Result<usize, Errno> {
        let fd = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        let Some(msg) = msg.read_at_offset::<Platform>(0) else {
            return self.reject_socket_argument(fd, Errno::EFAULT);
        };
        self.do_sendmsg(fd, &msg, flags)
    }

    pub(super) fn do_sendmsg(
        &self,
        fd: GuestFd,
        msg: &litebox_common_linux::UserMsgHdr,
        flags: SendFlags,
    ) -> Result<usize, Errno> {
        let read = || {
            let name = msg.msg_name;
            let name = UserPtr::from_usize(name.as_usize());
            let copied = vsock::copy_msg_destination::<Platform>(name, msg.msg_namelen)?;
            if msg.msg_iovlen > UIO_MAXIOV {
                return Err(Errno::EMSGSIZE);
            }
            let iovs = (msg.msg_iovlen != 0)
                .then(|| {
                    msg.msg_iov
                        .cast::<IoWriteVec>()
                        .to_owned_slice::<Platform>(msg.msg_iovlen)
                        .ok_or(Errno::EFAULT)
                })
                .transpose()?;
            let control = copy_send_control::<Platform>(msg.msg_control, msg.msg_controllen)?;
            let address = copied
                .then(|| read_sockaddr_from_user::<Platform>(name, msg.msg_namelen as usize))
                .transpose();
            Ok((iovs, control, address))
        };
        let (iovs, control, address) = match read() {
            Ok(args) => args,
            Err(error) => return self.reject_socket_argument(fd, error),
        };
        match GuestWriteBuffer::<Platform>::new(iovs.as_deref().unwrap_or_default()) {
            Ok(data) => self.socket_send(fd, data, flags, address, &control),
            Err(error) => self.reject_socket_argument(fd, error),
        }
    }

    /// Handle syscall `sendmmsg`
    pub(crate) fn sys_sendmmsg(
        &self,
        fd: i32,
        msgvec: UserPtrMut<litebox_common_linux::UserMmsgHdr>,
        vlen: u32,
        flags: SendFlags,
    ) -> Result<usize, Errno> {
        let vlen = (vlen as usize).min(UIO_MAXIOV);

        let socket = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        if vlen == 0 {
            self.socket_control(socket, None, |_, _| FdSocketOperation::Reject, false)?;
            return Ok(0);
        }

        let stride = core::mem::size_of::<litebox_common_linux::UserMmsgHdr>();
        let msg_len_off = core::mem::offset_of!(litebox_common_linux::UserMmsgHdr, msg_len);

        let mut sent: usize = 0;
        for i in 0..vlen {
            let bail = |e: Errno| if sent > 0 { Ok(sent) } else { Err(e) };
            let Some(mmh) = msgvec.read_at_offset::<Platform>(isize::try_from(i).unwrap()) else {
                return if sent == 0 {
                    self.reject_socket_argument(socket, Errno::EFAULT)
                } else {
                    Ok(sent)
                };
            };
            let inner = mmh.msg_hdr;
            let n = match self.do_sendmsg(socket, &inner, flags) {
                Ok(n) => n,
                Err(e) => return bail(e),
            };
            let msg_len_ptr =
                UserPtrMut::<u32>::from_usize(msgvec.as_usize() + i * stride + msg_len_off);
            if msg_len_ptr
                .write_at_offset::<Platform>(0, n.trunc())
                .is_none()
            {
                return bail(Errno::EFAULT);
            }
            sent += 1;
        }
        Ok(sent)
    }

    /// Handle syscall `recvfrom`
    pub(crate) fn sys_recvfrom(
        &self,
        fd: i32,
        buf: UserPtrMut<u8>,
        len: usize,
        flags: ReceiveFlags,
        addr: Option<UserPtrMut<u8>>,
        addrlen: UserPtrMut<u32>,
    ) -> Result<usize, Errno> {
        let fd = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        let requested = receive_prefix_limit(len, flags);
        let writable = user_write_prefix(&self.global.mm, buf, 0, requested).unwrap_or(0);
        let iov = IoReadVec {
            iov_base: buf,
            iov_len: len,
        };
        let mut source_addr = None;
        let (copied, reported) = self.socket_receive(
            fd,
            GuestReadBuffer::<Platform>::single(&iov),
            flags,
            writable,
            false,
            addr.is_some().then_some(&mut source_addr),
            None,
        )?;
        if let Some(src_addr) = source_addr
            && let Some(sock_ptr) = addr
        {
            write_sockaddr_to_user::<Platform>(src_addr, sock_ptr, addrlen)?;
        }

        if flags.contains(ReceiveFlags::TRUNC) {
            // the actual message size
            Ok(reported)
        } else {
            // the number of bytes copied
            Ok(copied)
        }
    }

    /// Receive data from a socket.
    ///
    /// `source_addr` can be provided to receive the source address if available.
    ///
    /// On success, returns the number of bytes received. Note that for datagram sockets,
    /// this may be larger than the provided buffer length as the excessive data will be truncated.
    #[cfg(test)]
    pub(super) fn do_recvfrom(
        &self,
        socket: &GuestFd,
        buf: impl ReadBuffer,
        flags: ReceiveFlags,
        source_addr: Option<&mut Option<SocketAddress>>,
    ) -> Result<usize, Errno> {
        let writable = buf.len();
        self.socket_receive(*socket, buf, flags, writable, false, source_addr, None)
            .map(|(_, length)| length)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "socket receive and output fields"
    )]
    fn socket_receive(
        &self,
        fd: GuestFd,
        mut output: impl ReadBuffer,
        flags: ReceiveFlags,
        writable: usize,
        preserve_error: bool,
        source: Option<&mut Option<SocketAddress>>,
        fds: Option<&mut unix::ReceivedFds>,
    ) -> Result<(usize, usize), Errno> {
        let options = ReceiveOptions {
            peek: flags.contains(ReceiveFlags::PEEK),
            nonblocking: flags.contains(ReceiveFlags::DONTWAIT),
            cloexec: flags.contains(ReceiveFlags::CMSG_CLOEXEC),
            source: source.is_some(),
            max_fds: fds
                .as_ref()
                .map_or(0, |fds| u32::try_from(fds.limit).expect("bounded fd count")),
        };
        let files = (options.max_fds != 0).then(|| self.files.borrow().clone());
        let mutation = files.as_ref().map(|files| files.mutation());
        let request = SocketReceive {
            options,
            capacity: 0,
            writable: u32::try_from(writable).unwrap_or(u32::MAX),
            more: false,
            wait_all: flags.contains(ReceiveFlags::WAITALL),
            truncate: flags.contains(ReceiveFlags::TRUNC),
            unix_unsupported: flags.intersects(
                (ReceiveFlags::DONTWAIT
                    | ReceiveFlags::PEEK
                    | ReceiveFlags::TRUNC
                    | ReceiveFlags::CMSG_CLOEXEC)
                    .complement(),
            ),
            vsock_unsupported: flags.intersects(
                ReceiveFlags::OOB
                    | ReceiveFlags::ERRQUEUE
                    | ReceiveFlags::PEEK
                    | ReceiveFlags::WAITALL,
            ),
            preserve_error,
        };
        match self
            .global
            .litebox
            .fd_socket_receive(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                &mut output,
                request,
            )
            .map_err(socket_io_errno)?
        {
            SocketReceived::Bytes {
                copied,
                length,
                source: address,
            } => {
                if let Some(source) = source {
                    *source = address.map(|address| SocketAddress::Inet(address.into()));
                }
                Ok((copied, length))
            }
            SocketReceived::Unix(received) => {
                if !received.data.is_empty()
                    && output.copy_from_slice_at(0, &received.data).is_err()
                {
                    self.rollback_received_fds(&received.fds);
                    return Err(Errno::EFAULT);
                }
                if let Some(fds) = fds {
                    fds.truncated = received.truncated;
                    for fd in &received.fds {
                        let Some(mutation) = &mutation else {
                            self.rollback_received_fds(&received.fds);
                            return Err(Errno::EIO);
                        };
                        mutation.install(fd.revision, fd.info);
                    }
                    fds.installed = received.fds;
                }
                if let Some(source) = source {
                    *source = received.source.map(|name| SocketAddress::Unix(name.into()));
                }
                Ok((received.data.len(), received.length))
            }
        }
    }

    /// Handle syscall `recvmsg`
    pub(crate) fn sys_recvmsg(
        &self,
        fd: i32,
        msg_ptr: UserPtrMut<litebox_common_linux::UserMsgHdr>,
        flags: ReceiveFlags,
    ) -> Result<usize, Errno> {
        let fd = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        let supported_flags = ReceiveFlags::DONTWAIT
            | ReceiveFlags::PEEK
            | ReceiveFlags::TRUNC
            | ReceiveFlags::WAITALL
            | ReceiveFlags::CMSG_CLOEXEC;
        if flags.intersects(supported_flags.complement()) {
            return self.reject_socket_argument(fd, Errno::EINVAL);
        }
        self.do_recvmsg(fd, msg_ptr, flags, false)
    }

    fn do_recvmsg(
        &self,
        fd: GuestFd,
        msg_ptr: UserPtrMut<litebox_common_linux::UserMsgHdr>,
        flags: ReceiveFlags,
        preserve_error: bool,
    ) -> Result<usize, Errno> {
        let reject = |error| {
            if preserve_error {
                Err(error)
            } else {
                self.reject_socket_argument(fd, error)
            }
        };
        let Some(msg) = msg_ptr.read_at_offset::<Platform>(0) else {
            return reject(Errno::EFAULT);
        };

        // Copy fields out of the packed struct to avoid unaligned references.
        let msg_name = msg.msg_name;
        let msg_iov = msg.msg_iov;
        let msg_iovlen = msg.msg_iovlen;
        let msg_control = msg.msg_control;
        let msg_controllen = msg.msg_controllen;

        let control = UserPtrMut::from_usize(msg_control.as_usize());
        let max = unix::max_received_fds(msg_controllen);
        // Probe only the bytes that would receive SCM_RIGHTS, not CMSG alignment padding.
        let writable = if max == 0 {
            0
        } else {
            user_write_prefix(
                &self.global.mm,
                control,
                0,
                CmsgHdr::LEN + max * size_of::<i32>(),
            )
            .unwrap_or(0)
        };
        let mut fds = unix::ReceivedFds {
            limit: unix::max_received_fds(writable),
            ..Default::default()
        };
        if msg_iovlen > UIO_MAXIOV {
            return reject(Errno::EMSGSIZE);
        }
        let Some(iovs) = msg_iov.to_owned_slice::<Platform>(msg_iovlen) else {
            return reject(Errno::EFAULT);
        };
        let guest = match GuestReadBuffer::<Platform>::new(&iovs) {
            Ok(guest) => guest,
            Err(error) => return reject(error),
        };
        let want_source = msg_name.as_usize() != 0;
        let mut source_addr = None;
        let mut ret_flags = flags & ReceiveFlags::CMSG_CLOEXEC;
        let requested = receive_prefix_limit(guest.len(), flags);
        let writable = iov_write_prefix(&self.global.mm, &iovs, 0, requested).unwrap_or(0);
        let (copied, reported) = self.socket_receive(
            fd,
            guest,
            flags,
            writable,
            preserve_error,
            want_source.then_some(&mut source_addr),
            Some(&mut fds),
        )?;
        if reported > copied {
            ret_flags.insert(ReceiveFlags::TRUNC);
        }
        let total_received = if flags.contains(ReceiveFlags::TRUNC) {
            reported
        } else {
            copied
        };

        // Write back source address if requested.
        if want_source {
            let addrlen_ptr = UserPtrMut::<u32>::from_usize(
                msg_ptr.as_usize()
                    + core::mem::offset_of!(litebox_common_linux::UserMsgHdr, msg_namelen),
            );
            if let Some(src_addr) = source_addr {
                write_sockaddr_to_user::<Platform>(src_addr, msg_name, addrlen_ptr)?;
            } else {
                // No source address (e.g. connected stream socket) — zero out msg_namelen.
                addrlen_ptr
                    .write_at_offset::<Platform>(0, 0u32)
                    .ok_or(Errno::EFAULT)?;
            }
        }

        let (control_used, truncated) =
            unix::write_received_fds(self, fds, control, msg_controllen);
        if truncated {
            ret_flags.insert(ReceiveFlags::CTRUNC);
        }
        let controllen_offset =
            core::mem::offset_of!(litebox_common_linux::UserMsgHdr, msg_controllen);
        let controllen_ptr =
            UserPtrMut::<usize>::from_usize(msg_ptr.as_usize() + controllen_offset);
        controllen_ptr
            .write_at_offset::<Platform>(0, control_used)
            .ok_or(Errno::EFAULT)?;

        // Write back msg_flags with any status flags (e.g. MSG_TRUNC).
        let flags_offset = core::mem::offset_of!(litebox_common_linux::UserMsgHdr, msg_flags);
        let flags_ptr = UserPtrMut::<ReceiveFlags>::from_usize(msg_ptr.as_usize() + flags_offset);
        flags_ptr
            .write_at_offset::<Platform>(0, ret_flags)
            .ok_or(Errno::EFAULT)?;

        Ok(total_received)
    }

    /// Handle syscall `recvmmsg`
    pub(crate) fn sys_recvmmsg(
        &self,
        fd: i32,
        msgvec: UserPtrMut<litebox_common_linux::UserMmsgHdr>,
        vlen: u32,
        flags: ReceiveFlags,
        timeout: litebox_common_linux::TimeParam,
    ) -> Result<usize, Errno> {
        let supported_flags = ReceiveFlags::DONTWAIT
            | ReceiveFlags::PEEK
            | ReceiveFlags::TRUNC
            | ReceiveFlags::WAITALL
            | ReceiveFlags::WAITFORONE
            | ReceiveFlags::CMSG_CLOEXEC;
        if flags.intersects(supported_flags.complement()) {
            log_unsupported!("Unsupported recvmmsg flags: {:?}", flags);
            return Err(Errno::EINVAL);
        }

        // Linux's `do_recvmmsg` validates the timespec before looking up the fd,
        // so a bad timeout takes precedence over EBADF.
        let timeout_duration = timeout.read::<Platform>()?;

        let vlen = vlen as usize;

        let socket = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        if vlen == 0 {
            self.socket_control(socket, None, |_, _| FdSocketOperation::Reject, false)?;
            return Ok(0);
        }

        // A `None` deadline means either no user-supplied timeout or a saturating overflow
        // — both are treated as "no deadline".
        let deadline = timeout_duration.and_then(|d| self.global.platform.now().checked_add(d));
        let stride = size_of::<UserMmsgHdr>();
        let msg_len_off = offset_of!(UserMmsgHdr, msg_len);
        let msgvec_base = msgvec.as_usize();
        if vlen
            .checked_mul(stride)
            .and_then(|len| msgvec_base.checked_add(len))
            .is_none()
        {
            return self.reject_socket_argument(socket, Errno::EFAULT);
        }

        // WAITFORONE is mmsg-only; the inner recvmsg doesn't recognize it.
        let waitforone = flags.contains(ReceiveFlags::WAITFORONE);
        let mut iter_flags = flags.difference(ReceiveFlags::WAITFORONE);
        let mut received: usize = 0;
        let mut last_err: Option<Errno> = None;
        for i in 0..vlen {
            let base = msgvec_base + i * stride;
            let inner_ptr = UserPtrMut::<UserMsgHdr>::from_usize(base);
            let n = match self.do_recvmsg(socket, inner_ptr, iter_flags, received != 0) {
                Ok(n) => n,
                Err(e) => {
                    last_err = Some(e);
                    break;
                }
            };
            let msg_len_ptr = UserPtrMut::<u32>::from_usize(base + msg_len_off);
            if msg_len_ptr
                .write_at_offset::<Platform>(0, n.trunc())
                .is_none()
            {
                last_err = Some(Errno::EFAULT);
                break;
            }
            received += 1;
            if waitforone {
                iter_flags.insert(ReceiveFlags::DONTWAIT);
            }

            // Per the man page, the timeout is checked only after the receipt of each datagram.
            if let Some(deadline) = deadline
                && self.global.platform.now() >= deadline
            {
                break;
            }
        }

        if received == 0 {
            // The only way to exit the loop with received=0 is via an inner
            // recvmsg error; EAGAIN is the conservative fallback for the
            // structurally unreachable case.
            return Err(last_err.unwrap_or(Errno::EAGAIN));
        }

        // Match Linux's `__sys_recvmmsg`: the remaining timespec is only
        // written back when at least one datagram was received. A write
        // EFAULT here overrides the success return, mirroring Linux.
        let remaining = deadline
            .and_then(|d| d.checked_duration_since(&self.global.platform.now()))
            .unwrap_or(core::time::Duration::ZERO);
        timeout.write::<Platform>(remaining)?;

        Ok(received)
    }

    pub(crate) fn sys_setsockopt(
        &self,
        sockfd: i32,
        level: u32,
        optname: u32,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<(), Errno> {
        let fd = GuestFd::try_from(sockfd).map_err(|_| Errno::EBADF)?;
        self.set_socket_option(
            fd,
            SocketOptionName::try_from(level, optname),
            optval,
            optlen,
        )
    }

    #[cfg(test)]
    pub(super) fn do_setsockopt(
        &self,
        socket: &GuestFd,
        optname: SocketOptionName,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<(), Errno> {
        self.set_socket_option(*socket, Some(optname), optval, optlen)
    }

    fn set_socket_option(
        &self,
        fd: GuestFd,
        name: Option<SocketOptionName>,
        value: UserPtr<u8>,
        len: usize,
    ) -> Result<(), Errno> {
        let request = |setting| {
            self.socket_control(
                fd,
                None,
                |_, _| FdSocketOperation::SetOption(setting),
                false,
            )
            .map(|_| ())
        };
        let parse = || -> Result<Setting, Errno> {
            let integer = || super::read_from_user::<u32, Platform>(value, len);
            let Some(name) = name else {
                return Ok(Setting::Unknown);
            };
            Ok(match name {
                SocketOptionName::Socket(SocketOption::RCVBUF | SocketOption::SNDBUF) => {
                    Setting::BufferSize
                }
                SocketOptionName::Socket(_) => {
                    return self
                        .global
                        .setsockopt_common(name, value, len)
                        .map(Setting::Value)
                        .or_else(|error| {
                            if error == Errno::ENOPROTOOPT {
                                Ok(Setting::UnsupportedSocket)
                            } else {
                                Err(error)
                            }
                        });
                }
                SocketOptionName::IP(IpOption::TOS) => Setting::TrafficClass,
                SocketOptionName::IP(IpOption::RECVERR) => Setting::ReceiveErrors(integer()? != 0),
                SocketOptionName::IP(IpOption::ORIGINAL_DST) => Setting::ReadOnlyIp,
                SocketOptionName::IP(_) => Setting::UnsupportedIp,
                SocketOptionName::TCP(TcpOption::NODELAY) => {
                    Setting::Value(socket::SocketOptionValue::NoDelay(integer()? != 0))
                }
                SocketOptionName::TCP(TcpOption::CORK) => {
                    integer()?;
                    Setting::Tcp {
                        stream_only: true,
                        accepted: false,
                    }
                }
                SocketOptionName::TCP(TcpOption::CONGESTION) => {
                    let bytes = value
                        .to_owned_slice::<Platform>(len.min(16))
                        .ok_or(Errno::EFAULT)?;
                    if !matches!(&*bytes, b"reno" | b"cubic" | b"none") {
                        return Err(Errno::EINVAL);
                    }
                    Setting::Tcp {
                        stream_only: true,
                        accepted: false,
                    }
                }
                SocketOptionName::TCP(TcpOption::KEEPINTVL) => {
                    let value = super::read_from_user::<u32, Platform>(value, size_of::<u32>())?;
                    if !(1..=32767).contains(&value) {
                        return Err(Errno::EINVAL);
                    }
                    Setting::Tcp {
                        stream_only: true,
                        accepted: true,
                    }
                }
                SocketOptionName::TCP(TcpOption::KEEPCNT | TcpOption::KEEPIDLE) => Setting::Tcp {
                    stream_only: false,
                    accepted: true,
                },
                SocketOptionName::TCP(TcpOption::INFO) => Setting::Tcp {
                    stream_only: false,
                    accepted: false,
                },
            })
        };
        match parse() {
            Ok(setting) => request(setting),
            Err(error) => request(Setting::InvalidValue {
                fault: error == Errno::EFAULT,
                internet_only: matches!(
                    name,
                    Some(SocketOptionName::TCP(_) | SocketOptionName::IP(_))
                ),
                stream_only: matches!(
                    name,
                    Some(SocketOptionName::TCP(TcpOption::NODELAY | TcpOption::CORK))
                ),
                datagram_only: matches!(name, Some(SocketOptionName::IP(IpOption::RECVERR))),
            }),
        }
    }

    /// Handle syscall `getsockopt`
    pub(crate) fn sys_getsockopt(
        &self,
        sockfd: i32,
        level: u32,
        optname: u32,
        optval: UserPtrMut<u8>,
        optlen: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let fd = GuestFd::try_from(sockfd).map_err(|_| Errno::EBADF)?;
        let Some(len) = optlen.read_at_offset::<Platform>(0) else {
            return self.reject_socket_argument(fd, Errno::EFAULT);
        };
        if len > i32::MAX as u32 {
            return self.reject_socket_argument(fd, Errno::EINVAL);
        }
        let other = if level == SocketOptionLevel::SOCKET as u32 {
            match optname {
                38 => Query::Protocol,
                39 => Query::Domain,
                _ => Query::Unknown,
            }
        } else {
            Query::Unknown
        };
        let new_len = self.get_socket_option(
            fd,
            SocketOptionName::try_from(level, optname),
            optval,
            len,
            other,
        )?;
        optlen
            .write_at_offset::<Platform>(0, new_len.trunc())
            .ok_or(Errno::EFAULT)?;
        Ok(())
    }
    #[cfg(all(test, any(target_os = "linux", all(windows, target_arch = "x86_64"))))]
    pub(super) fn do_getsockopt(
        &self,
        socket: &GuestFd,
        optname: SocketOptionName,
        optval: UserPtrMut<u8>,
        len: u32,
    ) -> Result<usize, Errno> {
        self.get_socket_option(*socket, Some(optname), optval, len, Query::Unknown)
    }

    fn get_socket_option(
        &self,
        fd: GuestFd,
        name: Option<SocketOptionName>,
        optval: UserPtrMut<u8>,
        len: u32,
        other: Query,
    ) -> Result<usize, Errno> {
        let get = |query| {
            self.socket_control(fd, None, |_, _| FdSocketOperation::GetOption(query), false)
        };
        let query = match name {
            Some(
                name @ SocketOptionName::Socket(
                    SocketOption::RCVTIMEO
                    | SocketOption::SNDTIMEO
                    | SocketOption::LINGER
                    | SocketOption::REUSEADDR
                    | SocketOption::BROADCAST
                    | SocketOption::KEEPALIVE,
                ),
            ) => {
                return self.global.getsockopt_common(name, optval, len, |name| {
                    match get(Query::Value(name))? {
                        FdResponse::InetOption(value) | FdResponse::UnixOption(value) => Ok(value),
                        _ => Err(Errno::EIO),
                    }
                });
            }
            Some(SocketOptionName::Socket(SocketOption::ERROR)) => Query::Error,
            Some(SocketOptionName::Socket(SocketOption::TYPE)) => Query::Type,
            Some(SocketOptionName::Socket(SocketOption::PEERCRED)) => Query::PeerCredentials,
            Some(SocketOptionName::Socket(SocketOption::RCVBUF | SocketOption::SNDBUF)) => {
                Query::BufferSize
            }
            Some(SocketOptionName::IP(IpOption::RECVERR)) => Query::ReceiveErrors,
            Some(SocketOptionName::IP(IpOption::ORIGINAL_DST)) => {
                match get(Query::Value(socket::SocketOptionName::OriginalDestination))? {
                    FdResponse::InetOption(socket::SocketOptionValue::OriginalDestination(
                        original,
                    )) => {
                        if (len as usize) < size_of::<super::inet::CSockInetAddr>() {
                            return Err(Errno::EINVAL);
                        }
                        // The broker records original destinations only for diverted connections.
                        let original = original.ok_or(Errno::ENOENT)?;
                        let original = super::inet::CSockInetAddr::from(original);
                        // Linux leaves `optlen` as it was.
                        super::write_to_user::<_, Platform>(original, optval, len)?;
                        return Ok(len as usize);
                    }
                    _ => return Err(Errno::EIO),
                }
            }
            Some(SocketOptionName::IP(_)) => Query::UnsupportedIp,
            Some(SocketOptionName::TCP(TcpOption::NODELAY)) => {
                Query::Value(socket::SocketOptionName::NoDelay)
            }
            Some(SocketOptionName::TCP(to)) => Query::UnsupportedTcp {
                stream_only: matches!(
                    to,
                    TcpOption::CONGESTION | TcpOption::KEEPINTVL | TcpOption::CORK
                ),
            },
            None => other,
        };
        let value = match get(query)? {
            FdResponse::SocketValue(value) => value,
            FdResponse::SocketType(ty) => match ty {
                SocketType::Stream => SockType::Stream as u32,
                SocketType::Datagram => SockType::Datagram as u32,
                SocketType::SeqPacket => SockType::SeqPacket as u32,
                _ => return Err(Errno::EIO),
            },
            FdResponse::SocketFamily(family) => match family {
                SocketFamily::Inet => AddressFamily::INET as u32,
                SocketFamily::Unix => AddressFamily::UNIX as u32,
                SocketFamily::Vsock => AddressFamily::VSOCK as u32,
            },
            FdResponse::SocketError(error) => {
                error.map_or(0, |error| i32::from(Errno::from(error)).cast_unsigned())
            }
            FdResponse::InetOption(socket::SocketOptionValue::NoDelay(enabled))
            | FdResponse::InetReceiveErrors(enabled) => u32::from(enabled),
            FdResponse::NoPeerCredentials => {
                return super::write_to_user::<_, Platform>(
                    litebox_common_linux::Ucred {
                        pid: 0,
                        uid: u32::MAX,
                        gid: u32::MAX,
                    },
                    optval,
                    len,
                );
            }
            _ => return Err(Errno::EIO),
        };
        super::write_to_user::<_, Platform>(value, optval, len)
    }

    /// Handle syscall `getsockname`
    pub(crate) fn sys_getsockname(
        &self,
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let fd = GuestFd::try_from(sockfd).map_err(|_| Errno::EBADF)?;
        write_sockaddr_to_user::<Platform>(self.socket_name(fd, false)?, addr, addrlen)
    }

    #[cfg(test)]
    pub(super) fn do_getsockname(&self, socket: &GuestFd) -> Result<SocketAddress, Errno> {
        self.socket_name(*socket, false)
    }

    /// Handle syscall `getpeername`
    pub(crate) fn sys_getpeername(
        &self,
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let fd = GuestFd::try_from(sockfd).map_err(|_| Errno::EBADF)?;
        write_sockaddr_to_user::<Platform>(self.socket_name(fd, true)?, addr, addrlen)
    }

    #[cfg(test)]
    pub(super) fn do_getpeername(&self, socket: &GuestFd) -> Result<SocketAddress, Errno> {
        self.socket_name(*socket, true)
    }

    fn socket_name(&self, fd: GuestFd, peer: bool) -> Result<SocketAddress, Errno> {
        let mut name = [0; UNIX_SOCKET_NAME_SLOT];
        match self.socket_control(
            fd,
            Some(&mut name),
            |buffer, _| FdSocketOperation::Name {
                peer,
                buffer: buffer.expect("name storage"),
            },
            false,
        )? {
            FdResponse::UnixName(len) => Ok(SocketAddress::Unix(decode_unix_name(&name, len)?)),
            FdResponse::InetName(Some(address)) => Ok(SocketAddress::Inet(address.into())),
            FdResponse::InetName(None) if !peer => Ok(SocketAddress::default()),
            FdResponse::VsockName(Some(address)) => Ok(SocketAddress::Vsock(address)),
            FdResponse::VsockName(None) if !peer => Ok(SocketAddress::Vsock(VsockAddress {
                cid: VsockCid::ANY,
                port: VsockPort::ANY,
            })),
            FdResponse::InetName(None) | FdResponse::VsockName(None) => Err(Errno::ENOTCONN),
            _ => Err(Errno::EIO),
        }
    }

    /// Handle syscall `shutdown`
    pub(crate) fn sys_shutdown(&self, sockfd: i32, how: i32) -> Result<(), Errno> {
        let fd = GuestFd::try_from(sockfd).map_err(|_| Errno::EBADF)?;
        let Ok(how) = ShutdownHow::try_from(how) else {
            return self.reject_socket_argument(fd, Errno::EINVAL);
        };
        self.socket_control(
            fd,
            None,
            |_, _| FdSocketOperation::Shutdown(shutdown_mode(how)),
            false,
        )?;
        Ok(())
    }
}

fn receive_prefix_limit(len: usize, flags: ReceiveFlags) -> usize {
    if flags.contains(ReceiveFlags::PEEK) {
        len.min(MAX_SOCKET_PEEK_SIZE as usize)
    } else if flags.contains(ReceiveFlags::WAITALL) && !flags.contains(ReceiveFlags::DONTWAIT) {
        len
    } else {
        len.min(UNIX_SOCKET_BUFFER_SIZE as usize)
    }
}

fn socket_io_errno(error: FdIoError) -> Errno {
    match error {
        FdIoError::Broker(error) => super::fd_cache::fd_errno(error, Errno::ENOBUFS),
        FdIoError::Wait(WaitError::Interrupted) => Errno::ERESTARTSYS,
        FdIoError::Wait(WaitError::TimedOut) => Errno::EAGAIN,
        FdIoError::TimedSocketInterrupted => Errno::EINTR,
        FdIoError::Socket(error) => error.into(),
        FdIoError::Unix(error) => error.into(),
        FdIoError::Fault => Errno::EFAULT,
        FdIoError::WriteClosed => Errno::EPIPE,
        FdIoError::File(_) => Errno::EIO,
    }
}

fn decode_unix_name(bytes: &[u8], len: u8) -> Result<UnixSocketAddr, Errno> {
    bytes
        .get(..usize::from(len))
        .and_then(UnixSocketName::decode)
        .map(Into::into)
        .ok_or(Errno::EIO)
}

#[cfg(test)]
mod tests {
    use litebox_broker_protocol::fd::GuestFd;
    use litebox_common_linux::{AddressFamily, ReceiveFlags, SendFlags, SockFlags, SockType};

    use crate::syscalls::tests::init_platform;

    type TestTask = crate::Task<crate::syscalls::tests::TestPlatform>;

    // Compile-time layout check: UserMsgHdr must match Linux's struct user_msghdr.
    #[cfg(target_os = "linux")]
    const _USER_MSG_HDR_SIZE: () = assert!(
        core::mem::size_of::<litebox_common_linux::UserMsgHdr>()
            == core::mem::size_of::<libc::msghdr>()
    );

    fn close_socket(task: &TestTask, fd: GuestFd) {
        task.sys_close(i32::try_from(fd.0).unwrap())
            .expect("close socket failed");
    }

    #[test]
    fn receive_by_number_follows_dup2_replacement() {
        let task = init_platform();
        let (old_sender, old_receiver) = task
            .do_socketpair(
                AddressFamily::UNIX,
                SockType::Stream,
                SockFlags::empty(),
                0,
                |_, _| Ok(()),
            )
            .unwrap();
        let (new_sender, new_receiver) = task
            .do_socketpair(
                AddressFamily::UNIX,
                SockType::Stream,
                SockFlags::empty(),
                0,
                |_, _| Ok(()),
            )
            .unwrap();
        task.do_sendto(&old_sender, b"old", SendFlags::empty(), None)
            .unwrap();
        task.do_sendto(&new_sender, b"new", SendFlags::empty(), None)
            .unwrap();
        assert_eq!(
            task.sys_dup(
                new_receiver.0.try_into().unwrap(),
                Some(old_receiver.0.try_into().unwrap()),
                None,
            )
            .unwrap(),
            old_receiver.0
        );

        let mut new = [0; 3];
        let received = task
            .do_recvfrom(&old_receiver, &mut new, ReceiveFlags::empty(), None)
            .unwrap();
        assert_eq!(received, new.len());
        assert_eq!(&new, b"new");

        close_socket(&task, old_sender);
        close_socket(&task, old_receiver);
        close_socket(&task, new_sender);
        close_socket(&task, new_receiver);
    }
}
