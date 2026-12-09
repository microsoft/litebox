// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Socket-related syscalls, e.g., socket, bind, listen, etc.
//!
//! This module implements the parts of the socket calls that every address family shares, and
//! dispatches the rest to the family: [`super::inet`] for internet sockets, [`super::unix`]
//! for Unix domain sockets, and [`super::vsock`] for vsock sockets.

use core::{
    mem::{offset_of, size_of},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use alloc::sync::Arc;
use litebox::{
    event::{
        Events, IOPollable,
        polling::TryOpError,
        wait::{WaitContext, WaitError},
    },
    inet_socket::SOCKET_RECEIVE_OPERATION_SIZE,
    platform::page_mgmt::MemoryRegionPermissions,
    utils::TruncateExt as _,
};
use litebox_broker_protocol::{
    error::ErrorCode,
    fd::{FdCreate, FdOperation, FdPeer, FdRequest, FdResponse, GuestFd},
    fs::FileOpenFlags,
    socket::{self, ShutdownMode},
    vsock_socket::VsockAddress,
};
use litebox_common_linux::{
    AddressFamily, CmsgHdr, IoReadVec, IoWriteVec, ReceiveFlags, SendFlags, ShutdownHow, SockFlags,
    SockType, SocketControlMessageName, SocketOption, SocketOptionName, UserMmsgHdr, UserMsgHdr,
    errno::Errno,
};
use litebox_common_linux::{PAGE_SIZE, mm::VmemManager};
use litebox_platform::buffer::{Buffer, ReadBuffer, WriteBuffer};
use litebox_platform::time::Instant as _;
use zerocopy::FromBytes as _;

use crate::guest_buffer::{GuestReadBuffer, GuestWriteBuffer};
use crate::syscalls::{
    file::AnyTypedFd,
    inet::{self, InetSocket},
    unix::{self, UnixSocket, UnixSocketAddr},
    vsock::{self, VsockSocket},
};
use crate::{GlobalState, ShimPlatform, Task};
use crate::{UserPtr, UserPtrMut};

/// Linux's hard cap on the number of iovecs per `*msg`-style call, and on the
/// number of entries per `sendmmsg`. See `UIO_MAXIOV` in `<uapi/linux/uio.h>`.
const UIO_MAXIOV: usize = 1024;

enum ReceiveSocket<Platform: ShimPlatform> {
    Inet(Arc<InetSocket<Platform>>),
    Unix(Arc<UnixSocket<Platform>>),
    Vsock(Arc<VsockSocket<Platform>>),
}

/// How a receive call receives from its socket, which the socket's family decides.
pub(super) struct ReceivePlan {
    /// Whether the socket is a stream socket.
    pub(super) is_stream: bool,
    /// Whether the call receives until it fills its buffer (`MSG_WAITALL`).
    pub(super) wait_all: bool,
    /// The receive timeout that every receive of the call shares, or `None` for each receive to
    /// wait as long as the socket allows.
    pub(super) timeout: Option<Duration>,
    /// Whether the call copies the received data to the caller.
    pub(super) copies_data: bool,
}

impl<Platform: ShimPlatform> ReceiveSocket<Platform> {
    fn from_typed(socket: &AnyTypedFd<Platform>) -> Result<Self, Errno> {
        match socket {
            AnyTypedFd::Inet(fd) => Ok(Self::Inet(fd.clone())),
            AnyTypedFd::Unix(fd) => Ok(Self::Unix(fd.clone())),
            AnyTypedFd::Vsock(fd) => Ok(Self::Vsock(fd.clone())),
            AnyTypedFd::Epoll(_) => Err(Errno::ENOTSOCK),
        }
    }

    /// Plans a receive call with `flags`.
    fn plan(&self, flags: ReceiveFlags) -> Result<ReceivePlan, Errno> {
        match self {
            ReceiveSocket::Inet(socket) => socket.receive_plan(flags),
            ReceiveSocket::Unix(socket) => Ok(socket.receive_plan()),
            // Vsock sockets don't support `MSG_WAITALL`.
            ReceiveSocket::Vsock(_) => Ok(ReceivePlan {
                is_stream: true,
                wait_all: false,
                timeout: None,
                copies_data: true,
            }),
        }
    }

    /// Receives into `buf`, returning the length of the received data, which for a
    /// message-oriented socket may exceed `buf`.
    ///
    /// `has_prior_progress` tells whether the call already received data, which a failure
    /// then ends instead of being reported.
    ///
    /// A message-oriented socket stores its sender's address in `source_addr` if requested.
    ///
    /// A Unix socket stores the objects the received data carried in `objects`, and discards them
    /// without it unless peeking.
    fn receive(
        &self,
        cx: &WaitContext<'_, Platform>,
        buf: impl ReadBuffer,
        flags: ReceiveFlags,
        has_prior_progress: bool,
        source_addr: Option<&mut Option<SocketAddress>>,
        objects: Option<&mut unix::ReceivedObjects>,
    ) -> Result<usize, Errno> {
        let want_source = source_addr.is_some();
        let (size, addr) = match self {
            ReceiveSocket::Inet(socket) => {
                let mut addr = None;
                let size = socket.receive(
                    cx,
                    buf,
                    flags,
                    has_prior_progress,
                    want_source.then_some(&mut addr),
                )?;
                (size, addr.map(SocketAddress::Inet))
            }
            ReceiveSocket::Unix(socket) => {
                let mut addr = None;
                let size =
                    socket.recvfrom(cx, buf, flags, want_source.then_some(&mut addr), objects)?;
                (size, addr.map(SocketAddress::Unix))
            }
            ReceiveSocket::Vsock(socket) => (socket.receive(cx, buf, flags)?, None),
        };
        if let (Some(source_addr), Some(addr)) = (source_addr, addr) {
            *source_addr = Some(addr);
        }
        Ok(size)
    }

    /// Peeks at the socket's data, returning whether it has any.
    fn probe(
        &self,
        cx: &WaitContext<'_, Platform>,
        flags: ReceiveFlags,
        has_prior_progress: bool,
    ) -> Result<bool, Errno> {
        // Vsock sockets cannot peek, but probe without taking data.
        if let ReceiveSocket::Vsock(socket) = self {
            return socket.probe(cx, flags);
        }
        let mut probe = [0];
        self.receive(
            cx,
            &mut probe,
            flags | ReceiveFlags::PEEK,
            has_prior_progress,
            None,
            None,
        )
        .map(|size| size != 0)
    }
}

impl<Platform: ShimPlatform> super::file::FilesState<Platform> {
    pub(super) fn socket_from_raw(&self, sockfd: i32) -> Result<AnyTypedFd<Platform>, Errno> {
        let fd = self
            .fd(GuestFd::try_from(sockfd).map_err(|_| Errno::EBADF)?)?
            .into_typed()
            .ok_or(Errno::ENOTSOCK)?;
        match fd {
            AnyTypedFd::Inet(_) | AnyTypedFd::Unix(_) | AnyTypedFd::Vsock(_) => Ok(fd),
            AnyTypedFd::Epoll(_) => Err(Errno::ENOTSOCK),
        }
    }

    fn with_typed_socket<R>(
        &self,
        global: &GlobalState<Platform>,
        socket: &AnyTypedFd<Platform>,
        inet_op: impl FnOnce(&InetSocket<Platform>) -> Result<R, Errno>,
        unix_op: impl FnOnce(&UnixSocket<Platform>) -> Result<R, Errno>,
        vsock_op: impl FnOnce(&VsockSocket<Platform>) -> Result<R, Errno>,
    ) -> Result<R, Errno> {
        match socket {
            AnyTypedFd::Inet(fd) => global.with_inet_socket(fd, inet_op),
            AnyTypedFd::Unix(fd) => global.with_unix_socket(fd, unix_op),
            AnyTypedFd::Vsock(fd) => global.with_vsock_socket(fd, vsock_op),
            AnyTypedFd::Epoll(_) => Err(Errno::ENOTSOCK),
        }
    }
}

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

impl SocketAddress {
    pub(crate) fn inet(self) -> Option<SocketAddr> {
        match self {
            SocketAddress::Inet(addr) => Some(addr),
            _ => None,
        }
    }

    pub(crate) fn unix(self) -> Option<UnixSocketAddr> {
        match self {
            SocketAddress::Unix(addr) => Some(addr),
            _ => None,
        }
    }

    pub(crate) fn vsock(self) -> Option<VsockAddress> {
        match self {
            SocketAddress::Vsock(addr) => Some(addr),
            _ => None,
        }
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
        set_option: impl FnOnce(socket::SocketOptionValue) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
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
        set_option(value)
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
            value @ socket::SocketOptionValue::NoDelay(_) => {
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

impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscall `accept`
    pub(crate) fn sys_accept(
        &self,
        sockfd: i32,
        addr: Option<UserPtrMut<u8>>,
        addrlen: Option<UserPtrMut<u32>>,
        flags: SockFlags,
    ) -> Result<u32, Errno> {
        let socket = self.files.borrow().socket_from_raw(sockfd)?;
        self.accept_and_publish(&socket, flags, addr.is_some(), |peer| {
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
        socket: &AnyTypedFd<Platform>,
        peer: Option<&mut SocketAddress>,
        flags: SockFlags,
    ) -> Result<GuestFd, Errno> {
        self.accept_and_publish(socket, flags, peer.is_some(), |address| {
            if let (Some(peer), Some(address)) = (peer, address) {
                *peer = address;
            }
            Ok(())
        })
    }

    fn accept_and_publish(
        &self,
        socket: &AnyTypedFd<Platform>,
        flags: SockFlags,
        want_peer: bool,
        publish: impl FnOnce(Option<SocketAddress>) -> Result<(), Errno>,
    ) -> Result<GuestFd, Errno> {
        use litebox_broker_protocol::socket::{
            AcceptSocketRequest, SocketOptionName as OptionName, SocketOptionValue,
        };
        use litebox_broker_protocol::unix_socket::AcceptUnixSocketRequest;
        let status = open_flags(flags);
        let (object, listener): (_, &dyn IOPollable) = match socket {
            AnyTypedFd::Inet(fd) if fd.is_stream() => (
                FdCreate::AcceptInet(AcceptSocketRequest {
                    handle: fd.inet_socket().handle(),
                    flags: status,
                }),
                &**fd,
            ),
            AnyTypedFd::Inet(_) => return Err(Errno::EOPNOTSUPP),
            AnyTypedFd::Unix(fd) => {
                let unix = fd.unix_socket();
                (
                    FdCreate::AcceptUnix {
                        request: AcceptUnixSocketRequest {
                            handle: unix.handle(),
                            flags: status,
                        },
                        kind: unix.socket_type(),
                        name: None,
                    },
                    &**fd,
                )
            }
            AnyTypedFd::Vsock(fd) => (
                FdCreate::AcceptVsock {
                    handle: fd.vsock_socket().handle(),
                    flags: status,
                },
                &**fd,
            ),
            AnyTypedFd::Epoll(_) => return Err(Errno::ENOTSOCK),
        };
        let files = self.files.borrow().clone();
        let mutation = files.mutation();
        let mut attempt = || {
            let request = FdRequest {
                pending_child: self.pending_fd_child(),
                operation: FdOperation::Create {
                    object: object.clone(),
                    cloexec: flags.contains(SockFlags::CLOEXEC),
                },
            };
            let result = if want_peer && matches!(socket, AnyTypedFd::Unix(_)) {
                self.global.litebox.accept_unix_fd(request)
            } else {
                self.global
                    .litebox
                    .fd_request(request)
                    .map(|response| (response, None))
            };
            match result {
                Err(ErrorCode::WouldBlock) => Err(TryOpError::TryAgain),
                Err(error) => Err(TryOpError::Other(super::fd_cache::fd_errno(
                    error,
                    Errno::ENOBUFS,
                ))),
                Ok((FdResponse::SocketFailed(socket::SocketError::NotConnected), _))
                    if matches!(socket, AnyTypedFd::Inet(_)) =>
                {
                    Err(TryOpError::Other(Errno::EINVAL))
                }
                Ok((FdResponse::SocketFailed(error), _))
                    if matches!(socket, AnyTypedFd::Vsock(_)) =>
                {
                    Err(TryOpError::Other(
                        litebox::vsock_socket::errors::VsockSocketError::Socket(error).into(),
                    ))
                }
                Ok(result) => Ok(result),
            }
        };
        let (response, unix_peer) = match attempt() {
            Err(TryOpError::TryAgain) => {
                let timeout = match socket {
                    AnyTypedFd::Inet(fd) => fd.receive_timeout()?,
                    AnyTypedFd::Unix(fd) => {
                        match fd.unix_socket().get_option(OptionName::ReceiveTimeout)? {
                            SocketOptionValue::ReceiveTimeout(timeout) => timeout,
                            _ => return Err(Errno::EIO),
                        }
                    }
                    _ => None,
                };
                self.wait_cx()
                    .with_timeout(timeout)
                    .wait_on_events(
                        false,
                        Events::IN,
                        |observer, filter| {
                            listener.register_observer(observer, filter);
                            Ok(())
                        },
                        &mut attempt,
                    )
                    .map_err(|error| match error {
                        TryOpError::TryAgain | TryOpError::WaitError(WaitError::TimedOut) => {
                            Errno::EAGAIN
                        }
                        TryOpError::WaitError(WaitError::Interrupted)
                            if timeout.is_none() && !matches!(socket, AnyTypedFd::Vsock(_)) =>
                        {
                            Errno::ERESTARTSYS
                        }
                        TryOpError::WaitError(WaitError::Interrupted) => Errno::EINTR,
                        TryOpError::Other(error) => error,
                    })?
            }
            Err(TryOpError::Other(error)) => return Err(error),
            Err(TryOpError::WaitError(_)) => unreachable!(),
            Ok(response) => response,
        };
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
                    Some(FdPeer::Unix(_)) => {
                        SocketAddress::Unix(unix_peer.ok_or(Errno::EIO)?.into())
                    }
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
        let socket = self.files.borrow().socket_from_raw(fd)?;
        // A vsock socket's state decides before its address is parsed.
        if let AnyTypedFd::Vsock(fd) = &socket {
            let address = vsock::read_connect_address::<Platform>(sockaddr, addrlen)?;
            return self
                .global
                .with_vsock_socket(fd, |socket| socket.connect(&self.wait_cx(), address));
        }
        let sockaddr = read_sockaddr_from_user::<Platform>(sockaddr, addrlen)?;
        self.do_connect(&socket, sockaddr)
    }
    pub(super) fn do_connect(
        &self,
        socket: &AnyTypedFd<Platform>,
        sockaddr: SocketAddress,
    ) -> Result<(), Errno> {
        self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| {
                let addr = sockaddr.clone().inet().ok_or(Errno::EAFNOSUPPORT)?;
                socket.connect(&self.wait_cx(), addr)
            },
            |file| {
                let addr = sockaddr.clone().unix().ok_or(Errno::EAFNOSUPPORT)?;
                file.connect(self, addr)
            },
            |socket| socket.connect(&self.wait_cx(), sockaddr.clone().vsock()),
        )
    }

    /// Handle syscall `bind`
    pub(crate) fn sys_bind(
        &self,
        sockfd: i32,
        sockaddr: UserPtr<u8>,
        addrlen: usize,
    ) -> Result<(), Errno> {
        let socket = self.files.borrow().socket_from_raw(sockfd)?;
        let sockaddr = if let AnyTypedFd::Vsock(_) = socket {
            SocketAddress::Vsock(vsock::read_bind_address::<Platform>(sockaddr, addrlen)?)
        } else {
            read_sockaddr_from_user::<Platform>(sockaddr, addrlen)?
        };
        self.do_bind(&socket, sockaddr)
    }
    pub(super) fn do_bind(
        &self,
        socket: &AnyTypedFd<Platform>,
        sockaddr: SocketAddress,
    ) -> Result<(), Errno> {
        self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| {
                let addr = sockaddr.clone().inet().ok_or(Errno::EAFNOSUPPORT)?;
                socket.bind(addr)
            },
            |file| {
                let addr = sockaddr.clone().unix().ok_or(Errno::EAFNOSUPPORT)?;
                file.bind(self, addr)
            },
            |socket| socket.bind(sockaddr.clone()),
        )
    }

    /// Handle syscall `listen`
    pub(crate) fn sys_listen(&self, sockfd: i32, backlog: u16) -> Result<(), Errno> {
        let socket = self.files.borrow().socket_from_raw(sockfd)?;
        self.do_listen(&socket, backlog)
    }
    pub(super) fn do_listen(
        &self,
        socket: &AnyTypedFd<Platform>,
        backlog: u16,
    ) -> Result<(), Errno> {
        self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| socket.listen(backlog),
            |file| file.listen(backlog),
            |socket| socket.listen(backlog),
        )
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
        let socket = self.files.borrow().socket_from_raw(fd)?;
        let iov = IoWriteVec {
            iov_base: buf,
            iov_len: len,
        };
        let sockaddr = if let AnyTypedFd::Vsock(fd) = &socket {
            // A vsock socket's destination is never parsed, and fails the send (before `EPIPE`).
            if vsock::copy_destination::<Platform>(addr, addrlen as usize)? {
                let buf = GuestWriteBuffer::<Platform>::single(&iov);
                return self.global.with_vsock_socket(fd, |socket| {
                    socket.sendto(&self.wait_cx(), buf, flags, true)
                });
            }
            None
        } else {
            addr.map(|addr| read_sockaddr_from_user::<Platform>(addr, addrlen as usize))
                .transpose()?
        };
        self.do_sendto(
            &socket,
            GuestWriteBuffer::<Platform>::single(&iov),
            flags,
            sockaddr,
        )
    }
    pub(super) fn do_sendto(
        &self,
        socket: &AnyTypedFd<Platform>,
        buf: impl WriteBuffer,
        flags: SendFlags,
        sockaddr: Option<SocketAddress>,
    ) -> Result<usize, Errno> {
        let is_message_oriented = core::cell::Cell::new(false);
        let res = self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| {
                is_message_oriented.set(!socket.is_stream());
                let sockaddr = sockaddr
                    .clone()
                    .map(|addr| addr.inet().ok_or(Errno::EAFNOSUPPORT))
                    .transpose()?;
                socket.sendto(&self.wait_cx(), &buf, flags, sockaddr)
            },
            |file| {
                let addr = sockaddr
                    .clone()
                    .map(|addr| addr.unix().ok_or(Errno::EAFNOSUPPORT))
                    .transpose()?;
                is_message_oriented.set(!file.is_stream());
                file.sendto(self, &buf, flags, addr, &[])
            },
            |socket| socket.sendto(&self.wait_cx(), &buf, flags, sockaddr.is_some()),
        );
        self.send_sigpipe_on_epipe(&res, is_message_oriented.get(), flags);
        res
    }

    /// Handle syscall `sendmsg`
    pub(crate) fn sys_sendmsg(
        &self,
        fd: i32,
        msg: UserPtr<litebox_common_linux::UserMsgHdr>,
        flags: SendFlags,
    ) -> Result<usize, Errno> {
        let socket = self.files.borrow().socket_from_raw(fd)?;
        let msg = msg.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        self.do_sendmsg(&socket, &msg, flags)
    }

    pub(super) fn do_sendmsg(
        &self,
        socket: &AnyTypedFd<Platform>,
        msg: &litebox_common_linux::UserMsgHdr,
        flags: SendFlags,
    ) -> Result<usize, Errno> {
        let msg_name = msg.msg_name;
        let read_destination = || {
            read_sockaddr_from_user::<Platform>(
                UserPtr::from_usize(msg_name.as_usize()),
                msg.msg_namelen as usize,
            )
        };
        // Like Linux, every socket copies the destination first. An inet or Unix socket parses it
        // when sending, a Unix socket only after its control messages. A vsock socket's
        // destination is never parsed, and fails the send.
        let copied_destination = vsock::copy_msg_destination::<Platform>(
            UserPtr::from_usize(msg_name.as_usize()),
            msg.msg_namelen,
        )?;
        if msg.msg_iovlen > UIO_MAXIOV {
            return Err(Errno::EMSGSIZE);
        }
        let iovs = if msg.msg_iovlen == 0 {
            None
        } else {
            Some(
                msg.msg_iov
                    .cast::<IoWriteVec>()
                    .to_owned_slice::<Platform>(msg.msg_iovlen)
                    .ok_or(Errno::EFAULT)?,
            )
        };
        let data = GuestWriteBuffer::<Platform>::new(iovs.as_deref().unwrap_or_default())?;
        // Like Linux, every socket copies the control bytes, then parses them its own way: a vsock
        // socket ignores them.
        let control = copy_send_control::<Platform>(msg.msg_control, msg.msg_controllen)?;
        let is_message_oriented = core::cell::Cell::new(false);
        let res = self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| {
                is_message_oriented.set(!socket.is_stream());
                let sock_addr = if copied_destination {
                    Some(read_destination()?.inet().ok_or(Errno::EAFNOSUPPORT)?)
                } else {
                    None
                };
                // Linux parses the messages only after checking a UDP datagram's size and
                // destination and a TCP socket's connection, which come later here; that only
                // changes which error a send failing both ways reports.
                inet::check_send_control(&control, socket.inet_socket().socket_type())?;
                socket.sendto(&self.wait_cx(), &data, flags, sock_addr)
            },
            |file| {
                let objects = self.passed_objects(&control)?;
                let unix_addr = if copied_destination {
                    Some(read_destination()?.unix().ok_or(Errno::EAFNOSUPPORT)?)
                } else {
                    None
                };
                is_message_oriented.set(!file.is_stream());
                file.sendto(self, &data, flags, unix_addr, &objects)
            },
            |socket| socket.sendto(&self.wait_cx(), &data, flags, copied_destination),
        );
        self.send_sigpipe_on_epipe(&res, is_message_oriented.get(), flags);
        res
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

        // Linux looks up the fd before touching vlen/msgvec, so a bogus fd
        // takes priority over a bogus msgvec pointer or vlen == 0.
        let socket = self.files.borrow().socket_from_raw(fd)?;

        if vlen == 0 {
            return Ok(0);
        }

        let stride = core::mem::size_of::<litebox_common_linux::UserMmsgHdr>();
        let msg_len_off = core::mem::offset_of!(litebox_common_linux::UserMmsgHdr, msg_len);

        let mut sent: usize = 0;
        for i in 0..vlen {
            let bail = |e: Errno| if sent > 0 { Ok(sent) } else { Err(e) };
            let Some(mmh) = msgvec.read_at_offset::<Platform>(isize::try_from(i).unwrap()) else {
                return bail(Errno::EFAULT);
            };
            let inner = mmh.msg_hdr;
            let n = match self.do_sendmsg(&socket, &inner, flags) {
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
        let typed_socket = self.files.borrow().socket_from_raw(fd)?;
        let socket = ReceiveSocket::from_typed(&typed_socket)?;
        let plan = socket.plan(flags)?;
        let cx = self.wait_cx().with_timeout(plan.timeout);
        let mut source_addr = None;
        let iov = IoReadVec {
            iov_base: buf,
            iov_len: len,
        };
        let mut guest = GuestReadBuffer::<Platform>::single(&iov);
        let mut received = 0;
        let reported = loop {
            let requested_chunk_len = (len - received).min(SOCKET_RECEIVE_OPERATION_SIZE);
            let write_prefix = (plan.is_stream && plan.copies_data && requested_chunk_len != 0)
                .then(|| user_write_prefix(&self.global.mm, buf, received, requested_chunk_len));
            let needs_probe = write_prefix.as_ref().is_some_and(
                |prefix| !matches!(prefix, Ok(prefix) if *prefix == requested_chunk_len),
            );
            let data_available = if needs_probe {
                socket.probe(&cx, flags, received != 0)?
            } else {
                true
            };
            if !data_available {
                break received;
            }
            let chunk_len = match write_prefix {
                None => requested_chunk_len,
                Some(prefix) => {
                    let prefix = prefix?;
                    if prefix == 0 && requested_chunk_len != 0 {
                        return if received == 0 {
                            Err(Errno::EFAULT)
                        } else {
                            Ok(received)
                        };
                    }
                    prefix
                }
            };
            let size = match socket.receive(
                &cx,
                (&mut guest).sub_buffer(received, chunk_len),
                flags,
                received != 0,
                if addr.is_some() {
                    Some(&mut source_addr)
                } else {
                    None
                },
                None,
            ) {
                Ok(size) => size,
                // A fault after progress ends the call with that progress.
                Err(Errno::EFAULT) if received != 0 => return Ok(received),
                Err(error) => return Err(error),
            };
            let copied = size.min(chunk_len);
            received += copied;
            let reported = if plan.wait_all { received } else { size };
            if !plan.wait_all || copied < chunk_len || received == len {
                break reported;
            }
        };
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
            Ok(received)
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
        socket: &AnyTypedFd<Platform>,
        buf: impl ReadBuffer,
        flags: ReceiveFlags,
        source_addr: Option<&mut Option<SocketAddress>>,
    ) -> Result<usize, Errno> {
        let socket = ReceiveSocket::from_typed(socket)?;
        socket.receive(&self.wait_cx(), buf, flags, false, source_addr, None)
    }

    /// Handle syscall `recvmsg`
    pub(crate) fn sys_recvmsg(
        &self,
        fd: i32,
        msg_ptr: UserPtrMut<litebox_common_linux::UserMsgHdr>,
        flags: ReceiveFlags,
    ) -> Result<usize, Errno> {
        let supported_flags = ReceiveFlags::DONTWAIT
            | ReceiveFlags::PEEK
            | ReceiveFlags::TRUNC
            | ReceiveFlags::WAITALL
            | ReceiveFlags::CMSG_CLOEXEC;
        if flags.intersects(supported_flags.complement()) {
            log_unsupported!("Unsupported recvmsg flags: {:?}", flags);
            return Err(Errno::EINVAL);
        }

        let typed_socket = self.files.borrow().socket_from_raw(fd)?;
        let socket = ReceiveSocket::from_typed(&typed_socket)?;
        self.do_recvmsg(&socket, msg_ptr, flags)
    }

    fn do_recvmsg(
        &self,
        socket: &ReceiveSocket<Platform>,
        msg_ptr: UserPtrMut<litebox_common_linux::UserMsgHdr>,
        flags: ReceiveFlags,
    ) -> Result<usize, Errno> {
        let msg = msg_ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;

        // Copy fields out of the packed struct to avoid unaligned references.
        let msg_name = msg.msg_name;
        let msg_iov = msg.msg_iov;
        let msg_iovlen = msg.msg_iovlen;
        let msg_control = msg.msg_control;
        let msg_controllen = msg.msg_controllen;

        // A Unix socket passes descriptors in control messages; other ancillary data is
        // unsupported.
        let mut objects = if let ReceiveSocket::Unix(_) = socket {
            Some(unix::ReceivedObjects {
                limit: unix::max_received_fds(msg_controllen),
                ..Default::default()
            })
        } else {
            if msg_controllen != 0 {
                log_unsupported!("ancillary data is not supported");
            }
            None
        };
        if msg_iovlen > UIO_MAXIOV {
            return Err(Errno::EMSGSIZE);
        }

        let iovs = msg_iov
            .to_owned_slice::<Platform>(msg_iovlen)
            .ok_or(Errno::EFAULT)?;

        let mut guest = GuestReadBuffer::<Platform>::new(&iovs)?;
        let total_iov_capacity = guest.len();

        let want_source = msg_name.as_usize() != 0;
        let mut source_addr = None;
        // Like Linux, which reports `MSG_CMSG_CLOEXEC` back.
        let mut ret_flags = flags & ReceiveFlags::CMSG_CLOEXEC;
        let plan = socket.plan(flags)?;
        let cx = self.wait_cx().with_timeout(plan.timeout);

        let mut total_received = 0;
        let reported = 'receive: loop {
            let requested_chunk_len =
                (total_iov_capacity - total_received).min(SOCKET_RECEIVE_OPERATION_SIZE);
            let write_prefix = (plan.is_stream && plan.copies_data && requested_chunk_len != 0)
                .then(|| {
                    iov_write_prefix(&self.global.mm, &iovs, total_received, requested_chunk_len)
                });
            let needs_probe = write_prefix.as_ref().is_some_and(
                |prefix| !matches!(prefix, Ok(prefix) if *prefix == requested_chunk_len),
            );
            let data_available = if needs_probe {
                socket.probe(&cx, flags, total_received != 0)?
            } else {
                true
            };
            if !data_available {
                break 'receive total_received;
            }
            let chunk_len = match write_prefix {
                None => requested_chunk_len,
                Some(prefix) => {
                    let prefix = prefix?;
                    if prefix == 0 && requested_chunk_len != 0 {
                        if total_received == 0 {
                            return Err(Errno::EFAULT);
                        }
                        break 'receive total_received;
                    }
                    prefix
                }
            };
            let size = match socket.receive(
                &cx,
                (&mut guest).sub_buffer(total_received, chunk_len),
                flags,
                total_received != 0,
                if want_source {
                    Some(&mut source_addr)
                } else {
                    None
                },
                objects.as_mut(),
            ) {
                Ok(size) => size,
                // A fault after progress ends the call with that progress.
                Err(Errno::EFAULT) if total_received != 0 => break 'receive total_received,
                Err(error) => return Err(error),
            };
            if size > chunk_len {
                ret_flags.insert(ReceiveFlags::TRUNC);
            }
            let copied = size.min(chunk_len);
            total_received += copied;
            let reported = if plan.wait_all { total_received } else { size };
            if !plan.wait_all || copied < chunk_len || total_received == total_iov_capacity {
                break reported;
            }
        };
        if flags.contains(ReceiveFlags::TRUNC) {
            total_received = reported;
        }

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

        let control_used = match objects {
            Some(objects) => {
                let (used, truncated) = self.install_received_objects(
                    objects,
                    UserPtrMut::from_usize(msg_control.as_usize()),
                    msg_controllen,
                    flags.contains(ReceiveFlags::CMSG_CLOEXEC),
                );
                if truncated {
                    ret_flags.insert(ReceiveFlags::CTRUNC);
                }
                used
            }
            None => 0,
        };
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

        // Linux looks up the fd before touching vlen/msgvec, so a bogus fd
        // takes priority over a bogus msgvec pointer or vlen == 0.
        let typed_socket = self.files.borrow().socket_from_raw(fd)?;
        let socket = ReceiveSocket::from_typed(&typed_socket)?;

        if vlen == 0 {
            return Ok(0);
        }

        // A `None` deadline means either no user-supplied timeout or a saturating overflow
        // — both are treated as "no deadline".
        let deadline = timeout_duration.and_then(|d| self.global.platform.now().checked_add(d));
        let stride = size_of::<UserMmsgHdr>();
        let msg_len_off = offset_of!(UserMmsgHdr, msg_len);
        let msgvec_base = msgvec.as_usize();
        let msgvec_len = vlen.checked_mul(stride).ok_or(Errno::EFAULT)?;
        if msgvec_base.checked_add(msgvec_len).is_none() {
            return Err(Errno::EFAULT);
        }

        // WAITFORONE is mmsg-only; the inner recvmsg doesn't recognize it.
        let waitforone = flags.contains(ReceiveFlags::WAITFORONE);
        let mut iter_flags = flags.difference(ReceiveFlags::WAITFORONE);
        let mut received: usize = 0;
        let mut last_err: Option<Errno> = None;
        let mut async_error_to_restore = None;
        for i in 0..vlen {
            let base = msgvec_base + i * stride;
            let inner_ptr = UserPtrMut::<UserMsgHdr>::from_usize(base);
            let n = match self.do_recvmsg(&socket, inner_ptr, iter_flags) {
                Ok(n) => n,
                Err(e) => {
                    if received > 0 {
                        async_error_to_restore = Some(e);
                    }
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

        // Stash the suppressed socket error back onto the socket; Unix sockets don't track
        // asynchronous errors.
        if let (Some(async_error), ReceiveSocket::Inet(handle)) = (async_error_to_restore, &socket)
        {
            handle.set_async_error(async_error);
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
        let socket = self.files.borrow().socket_from_raw(sockfd)?;
        // A vsock socket has no option to set, so, as Linux for options it does not know, it fails
        // with `ENOPROTOOPT`, at any level.
        if let AnyTypedFd::Vsock(_) = socket {
            log_unsupported!("vsock setsockopt(level = {level}, optname = {optname})");
            return Err(Errno::ENOPROTOOPT);
        }
        let optname = SocketOptionName::try_from(level, optname).ok_or_else(|| {
            log_unsupported!("setsockopt(level = {level}, optname = {optname})");
            Errno::EINVAL
        })?;
        self.do_setsockopt(&socket, optname, optval, optlen)
    }
    pub(super) fn do_setsockopt(
        &self,
        socket: &AnyTypedFd<Platform>,
        optname: SocketOptionName,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<(), Errno> {
        self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| socket.setsockopt(&self.global, optname, optval, optlen),
            |file| file.setsockopt(&self.global, optname, optval, optlen),
            // `sys_setsockopt` handles vsock sockets.
            |_| Err(Errno::ENOPROTOOPT),
        )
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
        let socket = self.files.borrow().socket_from_raw(sockfd)?;
        let read_len = || {
            let len = optlen.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
            if len > i32::MAX as u32 {
                return Err(Errno::EINVAL);
            }
            Ok(len)
        };
        let new_len = if let AnyTypedFd::Vsock(fd) = &socket {
            // A vsock socket's options are not all `SocketOptionName`s (e.g., `SO_DOMAIN`), and,
            // like Linux, it fails with `ENOPROTOOPT` for those it does not know, at any level.
            let len = read_len()?;
            self.global
                .with_vsock_socket(fd, |socket| socket.getsockopt(level, optname, optval, len))?
        } else {
            let optname = SocketOptionName::try_from(level, optname).ok_or_else(|| {
                log_unsupported!("setsockopt(level = {level}, optname = {optname})");
                Errno::EINVAL
            })?;
            self.do_getsockopt(&socket, optname, optval, read_len()?)?
        };
        optlen
            .write_at_offset::<Platform>(0, new_len.trunc())
            .ok_or(Errno::EFAULT)?;
        Ok(())
    }
    /// Actual implementation of `getsockopt`
    ///
    /// Returns the length of the option value written to `optval` on success.
    pub(super) fn do_getsockopt(
        &self,
        socket: &AnyTypedFd<Platform>,
        optname: SocketOptionName,
        optval: UserPtrMut<u8>,
        len: u32,
    ) -> Result<usize, Errno> {
        self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| socket.getsockopt(&self.global, optname, optval, len),
            |file| file.getsockopt(&self.global, optname, optval, len),
            // `sys_getsockopt` handles vsock sockets.
            |_| Err(Errno::ENOPROTOOPT),
        )
    }

    /// Handle syscall `getsockname`
    pub(crate) fn sys_getsockname(
        &self,
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let socket = self.files.borrow().socket_from_raw(sockfd)?;
        let sockaddr = self.do_getsockname(&socket)?;
        write_sockaddr_to_user::<Platform>(sockaddr, addr, addrlen)
    }
    pub(super) fn do_getsockname(
        &self,
        socket: &AnyTypedFd<Platform>,
    ) -> Result<SocketAddress, Errno> {
        self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| Ok(SocketAddress::Inet(socket.get_local_addr())),
            |unix| unix.get_local_addr().map(SocketAddress::Unix),
            |socket| socket.get_local_addr().map(SocketAddress::Vsock),
        )
    }

    /// Handle syscall `getpeername`
    pub(crate) fn sys_getpeername(
        &self,
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    ) -> Result<(), Errno> {
        let socket = self.files.borrow().socket_from_raw(sockfd)?;
        let sockaddr = self.do_getpeername(&socket)?;
        write_sockaddr_to_user::<Platform>(sockaddr, addr, addrlen)
    }
    pub(super) fn do_getpeername(
        &self,
        socket: &AnyTypedFd<Platform>,
    ) -> Result<SocketAddress, Errno> {
        self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| socket.get_peer_addr().map(SocketAddress::Inet),
            |file| file.get_peer_addr().map(SocketAddress::Unix),
            |socket| socket.get_peer_addr().map(SocketAddress::Vsock),
        )
    }

    /// Handle syscall `shutdown`
    pub(crate) fn sys_shutdown(&self, sockfd: i32, how: i32) -> Result<(), Errno> {
        let socket = self.files.borrow().socket_from_raw(sockfd)?;
        self.do_shutdown(&socket, how)
    }
    fn do_shutdown(&self, socket: &AnyTypedFd<Platform>, how: i32) -> Result<(), Errno> {
        // Linux validates the fd (EBADF, ENOTSOCK) before `how` (EINVAL),
        // so resolve the socket first and validate `how`
        // only inside the matching branch.
        self.files.borrow().with_typed_socket(
            &self.global,
            socket,
            |socket| {
                let how = ShutdownHow::try_from(how).map_err(|_| Errno::EINVAL)?;
                socket.shutdown(how)
            },
            |file| {
                let how = ShutdownHow::try_from(how).map_err(|_| Errno::EINVAL)?;
                file.shutdown(how)
            },
            |socket| {
                let how = ShutdownHow::try_from(how).map_err(|_| Errno::EINVAL)?;
                socket.shutdown(how)
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use litebox_broker_protocol::fd::GuestFd;
    use litebox_common_linux::{
        AddressFamily, ReceiveFlags, SendFlags, SockFlags, SockType, errno::Errno,
    };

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

    fn typed_socket(
        task: &TestTask,
        fd: GuestFd,
    ) -> crate::syscalls::file::AnyTypedFd<crate::syscalls::tests::TestPlatform> {
        task.files
            .borrow()
            .socket_from_raw(i32::try_from(fd.0).unwrap())
            .unwrap()
    }

    #[test]
    fn pinned_receive_does_not_follow_dup2_replacement() {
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
        let old_sender_typed = typed_socket(&task, old_sender);
        let old_receiver_typed = typed_socket(&task, old_receiver);
        let new_sender_typed = typed_socket(&task, new_sender);
        task.do_sendto(&old_sender_typed, b"old", SendFlags::empty(), None)
            .unwrap();
        task.do_sendto(&new_sender_typed, b"new", SendFlags::empty(), None)
            .unwrap();

        let socket = super::ReceiveSocket::from_typed(&old_receiver_typed).unwrap();
        assert_eq!(
            task.sys_dup(
                new_receiver.0.try_into().unwrap(),
                Some(old_receiver.0.try_into().unwrap()),
                None,
            )
            .unwrap(),
            old_receiver.0
        );

        let mut old = [0; 3];
        // The borrowed handle can be retired, but must never address the replacement.
        assert_eq!(
            socket.receive(
                &task.wait_cx(),
                &mut old,
                ReceiveFlags::empty(),
                false,
                None,
                None,
            ),
            Err(Errno::EBADF)
        );

        let mut new = [0; 3];
        let replacement = typed_socket(&task, old_receiver);
        let received = task
            .do_recvfrom(&replacement, &mut new, ReceiveFlags::empty(), None)
            .unwrap();
        assert_eq!(received, new.len());
        assert_eq!(&new, b"new");

        drop(socket);
        close_socket(&task, old_sender);
        close_socket(&task, old_receiver);
        close_socket(&task, new_sender);
        close_socket(&task, new_receiver);
    }
}
