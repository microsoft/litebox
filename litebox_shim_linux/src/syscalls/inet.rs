// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Internet (IPv4 TCP and UDP) sockets for the Linux shim layer.
//!
//! Translates Linux socket calls to broker operations on guest descriptors.

use core::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    time::Duration,
};

use litebox::{
    event::wait::{WaitContext, WaitError},
    guest_fd::FdIoError,
};
use litebox_broker_protocol::{
    fd::{FdCreate, FdInfo, FdKind, FdOperation, FdResponse, InetOperation},
    fs::FileOpenFlags,
    socket::{self, SocketError, SocketType},
};
use litebox_common_linux::{
    AddressFamily, IPProtocol, IpOption, ReceiveFlags, SendFlags, SockFlags, SockType,
    SocketControlMessageName, SocketOption, SocketOptionName, TcpOption, errno::Errno,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use zerocopy::{FromBytes, Immutable, IntoBytes};

use super::net::{control_messages, open_flags};
use crate::{ShimPlatform, Task, UserPtr, UserPtrMut, wait::wait_errno};

pub(super) fn is_stream(fd: FdInfo) -> bool {
    fd.kind == FdKind::Inet(SocketType::Stream)
}

pub(super) fn ipv4(address: SocketAddr) -> Result<SocketAddrV4, Errno> {
    match address {
        SocketAddr::V4(address) => Ok(address),
        SocketAddr::V6(_) => Err(Errno::EAFNOSUPPORT),
    }
}

fn io_errno((error, timeout): (FdIoError, Option<Duration>)) -> Errno {
    match error {
        FdIoError::Socket(error) => error.into(),
        FdIoError::Broker(error) => super::fd_cache::fd_errno(error, Errno::ENOBUFS),
        FdIoError::Wait(WaitError::Interrupted) => wait_errno(timeout, Errno::ERESTARTSYS),
        FdIoError::Wait(WaitError::TimedOut) => Errno::EAGAIN,
        FdIoError::Fault => Errno::EFAULT,
        FdIoError::TimedSocketInterrupted => Errno::EINTR,
        FdIoError::File(_) | FdIoError::Unix(_) => Errno::EIO,
    }
}

/// Linux's `struct sockaddr_in`.
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C, packed)]
struct CSockInetAddr {
    family: i16,
    port: u16,
    addr: [u8; 4],
    __pad: u64,
}

impl From<CSockInetAddr> for SocketAddrV4 {
    fn from(c_addr: CSockInetAddr) -> Self {
        SocketAddrV4::new(Ipv4Addr::from(c_addr.addr), u16::from_be(c_addr.port))
    }
}

impl From<SocketAddrV4> for CSockInetAddr {
    fn from(addr: SocketAddrV4) -> Self {
        CSockInetAddr {
            family: AddressFamily::INET as i16,
            port: addr.port().to_be(),
            addr: addr.ip().octets(),
            __pad: 0,
        }
    }
}

/// Reads the internet socket address of `addrlen` bytes at `sockaddr`.
pub(super) fn read_sockaddr<Platform: ShimPlatform>(
    sockaddr: UserPtr<u8>,
    addrlen: usize,
) -> Result<SocketAddr, Errno> {
    if addrlen < size_of::<CSockInetAddr>() {
        return Err(Errno::EINVAL);
    }
    let ptr: UserPtr<CSockInetAddr> = UserPtr::from_usize(sockaddr.as_usize());
    // Note it reads the first 2 bytes (i.e., sa_family) again, but it is not used.
    // SocketAddrV4 only needs the port and addr.
    let inet_addr = ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
    Ok(SocketAddr::V4(SocketAddrV4::from(inet_addr)))
}

/// Writes `addr`, truncated to `capacity` bytes, to `dst`, returning its full length.
pub(super) fn write_sockaddr<Platform: ShimPlatform>(
    addr: SocketAddr,
    dst: UserPtrMut<u8>,
    capacity: usize,
) -> Result<usize, Errno> {
    let SocketAddr::V4(addr) = addr else {
        log_unsupported!("writing an IPv6 socket address");
        return Err(Errno::EAFNOSUPPORT);
    };
    let c_addr = CSockInetAddr::from(addr);
    let bytes = c_addr.as_bytes();
    dst.write_slice_at_offset::<Platform>(0, &bytes[..capacity.min(bytes.len())])
        .ok_or(Errno::EFAULT)?;
    Ok(bytes.len())
}

/// Checks the `control` messages that `sendmsg` passes to an inet socket of `socket_type`, as
/// Linux's `sock_cmsg_send` and, for UDP, `udp_cmsg_send` and `ip_cmsg_send` do.
pub(super) fn check_send_control(control: &[u8], socket_type: SocketType) -> Result<(), Errno> {
    for message in control_messages(control) {
        let message = message?;
        // Every known `SOL_SOCKET` type passes descriptors or credentials, which only Unix
        // sockets act on.
        let parsed = matches!(
            message.name,
            Some(SocketControlMessageName::IP(_) | SocketControlMessageName::UDP(_))
        ) && socket_type == SocketType::Datagram;
        if parsed {
            log_unsupported!("control message {:?}", message.name);
            return Err(Errno::EINVAL);
        }
    }
    Ok(())
}

pub(super) fn create_request(
    ty: SockType,
    protocol: u8,
    flags: SockFlags,
) -> Result<socket::CreateSocketRequest, Errno> {
    let protocol = IPProtocol::try_from(protocol).map_err(|_| {
        log_unsupported!("protocol = {protocol}");
        Errno::EPROTONOSUPPORT
    })?;
    let socket_type = match ty {
        SockType::Stream => {
            if !matches!(protocol, IPProtocol::Default | IPProtocol::TCP) {
                return Err(Errno::EINVAL);
            }
            SocketType::Stream
        }
        SockType::Datagram => {
            if !matches!(protocol, IPProtocol::Default | IPProtocol::UDP) {
                return Err(Errno::EINVAL);
            }
            SocketType::Datagram
        }
        _ => {
            log_unsupported!("inet socket type {ty:?}");
            return Err(Errno::ESOCKTNOSUPPORT);
        }
    };
    Ok(socket::CreateSocketRequest {
        address_family: socket::AddressFamily::Ipv4,
        socket_type,
        protocol: if socket_type == SocketType::Stream {
            socket::IpProtocol::Tcp
        } else {
            socket::IpProtocol::Udp
        },
        flags: open_flags(flags),
    })
}

impl<Platform: ShimPlatform> Task<Platform> {
    fn inet_request(&self, fd: FdInfo, operation: InetOperation) -> Result<FdResponse, Errno> {
        match self.fd_request(FdOperation::Inet {
            socket: fd.into(),
            operation,
        })? {
            FdResponse::SocketFailed(error) => Err(error.into()),
            response => Ok(response),
        }
    }

    pub(super) fn inet_control(&self, fd: FdInfo, operation: InetOperation) -> Result<(), Errno> {
        match self.inet_request(fd, operation)? {
            FdResponse::Done => Ok(()),
            _ => Err(Errno::EIO),
        }
    }

    pub(super) fn inet_accept(
        &self,
        fd: FdInfo,
        flags: FileOpenFlags,
        cloexec: bool,
    ) -> Result<FdResponse, Errno> {
        if !is_stream(fd) {
            return Err(Errno::EOPNOTSUPP);
        }
        match self
            .global
            .litebox
            .wait_inet_fd(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                false,
                |listener, _| FdOperation::Create {
                    object: FdCreate::AcceptInet { listener, flags },
                    cloexec,
                },
            )
            .map_err(io_errno)?
        {
            FdResponse::SocketFailed(SocketError::NotConnected) => Err(Errno::EINVAL),
            FdResponse::SocketFailed(error) => Err(error.into()),
            response => Ok(response),
        }
    }

    pub(super) fn inet_connect(&self, fd: FdInfo, address: SocketAddrV4) -> Result<(), Errno> {
        match self
            .global
            .litebox
            .wait_inet_fd(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                true,
                |socket, restart| FdOperation::Inet {
                    socket,
                    operation: InetOperation::Connect { address, restart },
                },
            )
            .map_err(io_errno)?
        {
            FdResponse::Done => Ok(()),
            FdResponse::Connecting => Err(Errno::EINPROGRESS),
            FdResponse::SocketFailed(error) => Err(error.into()),
            _ => Err(Errno::EIO),
        }
    }

    /// Returns the bound address (unspecified on an unbound socket), or the connected
    /// peer's address if `peer` is set.
    pub(super) fn inet_name(&self, fd: FdInfo, peer: bool) -> Result<SocketAddr, Errno> {
        match self.inet_request(fd, InetOperation::Name { peer })? {
            FdResponse::InetName(Some(address)) => Ok(address.into()),
            FdResponse::InetName(None) if peer => Err(Errno::ENOTCONN),
            FdResponse::InetName(None) => Ok(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0).into()),
            _ => Err(Errno::EIO),
        }
    }

    /// Sends stream bytes or a datagram. The caller handles `MSG_NOSIGNAL`.
    pub(super) fn inet_send(
        &self,
        fd: FdInfo,
        buffer: impl WriteBuffer,
        flags: SendFlags,
        destination: Option<SocketAddr>,
    ) -> Result<usize, Errno> {
        // Like Linux, reject an oversized datagram before reading its bytes.
        if !is_stream(fd) && buffer.len() > socket::MAX_UDP_DATAGRAM_SIZE as usize {
            return Err(Errno::EMSGSIZE);
        }
        if flags.intersects(
            SendFlags::CONFIRM
                | SendFlags::DONTROUTE
                | SendFlags::EOR
                | SendFlags::MORE
                | SendFlags::OOB,
        ) {
            return Err(Errno::EOPNOTSUPP);
        }
        let destination = destination.map(ipv4).transpose()?;
        if destination.is_some_and(|addr| addr.port() == 0 || addr.ip().is_unspecified()) {
            return Err(Errno::EINVAL);
        }
        self.global
            .litebox
            .fd_inet_send(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                buffer,
                destination,
                flags.contains(SendFlags::DONTWAIT),
            )
            .map_err(io_errno)
    }

    pub(super) fn inet_receive(
        &self,
        fd: FdInfo,
        cx: &WaitContext<'_, Platform>,
        buffer: impl ReadBuffer,
        flags: ReceiveFlags,
        preserve_error: bool,
    ) -> Result<(usize, Option<SocketAddr>), Errno> {
        if is_stream(fd) && buffer.is_empty() {
            return Ok((0, None));
        }
        let mut receive = socket::ReceiveFlags::NONE;
        if flags.contains(ReceiveFlags::PEEK) {
            receive.0 |= socket::ReceiveFlags::PEEK.0;
        }
        if flags.contains(ReceiveFlags::WAITALL) {
            receive.0 |= socket::ReceiveFlags::WAITALL.0;
        }
        // `MSG_TRUNC` reports a datagram's full length, but skips copyout for stream data.
        self.global
            .litebox
            .fd_inet_receive(
                self.pending_fd_child(),
                fd,
                cx,
                buffer,
                receive,
                flags.contains(ReceiveFlags::DONTWAIT),
                is_stream(fd) && flags.contains(ReceiveFlags::TRUNC),
                preserve_error,
            )
            .map(|(count, address)| (count, address.map(SocketAddr::V4)))
            .map_err(io_errno)
    }

    fn inet_option(
        &self,
        fd: FdInfo,
        name: socket::SocketOptionName,
    ) -> Result<socket::SocketOptionValue, Errno> {
        match self.inet_request(fd, InetOperation::GetOption(name))? {
            FdResponse::InetOption(value) if value.name() == name => Ok(value),
            _ => Err(Errno::EIO),
        }
    }

    pub(super) fn inet_setsockopt(
        &self,
        fd: FdInfo,
        optname: SocketOptionName,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<(), Errno> {
        let stream = is_stream(fd);
        match self
            .global
            .setsockopt_common(optname, optval, optlen, |value| match value {
                socket::SocketOptionValue::Linger(Some(_)) if stream => Err(Errno::EOPNOTSUPP),
                socket::SocketOptionValue::Broadcast(false) => {
                    log_unsupported!("disabling SO_BROADCAST");
                    Err(Errno::EOPNOTSUPP)
                }
                value => self.inet_control(fd, InetOperation::SetOption(value)),
            }) {
            Err(Errno::ENOPROTOOPT) => {} // fall through to handle other options
            other => return other,
        }

        match optname {
            SocketOptionName::IP(ip) => match ip {
                // IP_TOS is an advisory traffic-class hint. Accept it (we don't
                // propagate the bit anywhere) instead of returning EOPNOTSUPP,
                // which Node's Socket.setTypeOfService treats as fatal and
                // cascades into tearing down the connection. Log at debug so the
                // accepted-but-ignored option stays visible.
                IpOption::TOS => {
                    litebox_util_log::debug!("accepting and ignoring setsockopt(IP_TOS)");
                    Ok(())
                }
                IpOption::RECVERR => {
                    if stream {
                        return Err(Errno::EOPNOTSUPP);
                    }
                    let enabled = super::read_from_user::<u32, Platform>(optval, optlen)? != 0;
                    self.inet_control(fd, InetOperation::ReceiveErrors(Some(enabled)))
                }
                _ => Err(Errno::EOPNOTSUPP),
            },
            SocketOptionName::Socket(so) => match so {
                // handled by `setsockopt_common`
                SocketOption::RCVTIMEO
                | SocketOption::SNDTIMEO
                | SocketOption::LINGER
                | SocketOption::REUSEADDR
                | SocketOption::BROADCAST
                | SocketOption::KEEPALIVE => unreachable!(),
                // SO_RCVBUF / SO_SNDBUF are advisory hints. Accept them and keep
                // the fixed internal buffer size that getsockopt reports, instead
                // of returning EOPNOTSUPP (which Node's TLS socket path treats as
                // fatal). Log at debug so the accepted-but-ignored option stays
                // visible.
                SocketOption::RCVBUF | SocketOption::SNDBUF => {
                    litebox_util_log::debug!(
                        "accepting and ignoring setsockopt(SO_RCVBUF/SO_SNDBUF); using fixed buffer size"
                    );
                    Ok(())
                }
                // Socket does not support these options
                SocketOption::TYPE | SocketOption::PEERCRED | SocketOption::ERROR => {
                    Err(Errno::ENOPROTOOPT)
                }
            },
            SocketOptionName::TCP(to) => match to {
                TcpOption::CONGESTION => {
                    const TCP_CONGESTION_NAME_MAX: usize = 16;
                    let data = optval
                        .to_owned_slice::<Platform>(TCP_CONGESTION_NAME_MAX.min(optlen))
                        .ok_or(Errno::EFAULT)?;
                    let name = core::str::from_utf8(&data).map_err(|_| Errno::EINVAL)?;
                    if !matches!(name, "reno" | "cubic" | "none") {
                        return Err(Errno::EINVAL);
                    }
                    Err(if stream {
                        Errno::EOPNOTSUPP
                    } else {
                        Errno::ENOPROTOOPT
                    })
                }
                TcpOption::KEEPCNT | TcpOption::KEEPIDLE => {
                    litebox_util_log::debug!(
                        "TCP_{to:?} is not implemented yet; ignoring and returning success"
                    );
                    Ok(())
                }
                TcpOption::INFO => Err(Errno::EOPNOTSUPP),
                TcpOption::NODELAY | TcpOption::CORK => {
                    if !stream {
                        return Err(Errno::ENOPROTOOPT);
                    }
                    let val: u32 = super::read_from_user::<_, Platform>(optval, optlen)?;
                    if matches!(to, TcpOption::CORK) {
                        return Err(Errno::EOPNOTSUPP);
                    }
                    self.inet_control(
                        fd,
                        InetOperation::SetOption(socket::SocketOptionValue::NoDelay(val != 0)),
                    )
                }
                TcpOption::KEEPINTVL => {
                    const MAX_TCP_KEEPINTVL: u32 = 32767;
                    let val: u32 = super::read_from_user::<_, Platform>(optval, size_of::<u32>())?;
                    if !(1..=MAX_TCP_KEEPINTVL).contains(&val) {
                        return Err(Errno::EINVAL);
                    }
                    if !stream {
                        return Err(Errno::ENOPROTOOPT);
                    }
                    litebox_util_log::debug!(
                        "TCP_{to:?} is not implemented yet; ignoring and returning success"
                    );
                    Ok(())
                }
            },
        }
    }

    pub(super) fn inet_getsockopt(
        &self,
        fd: FdInfo,
        optname: SocketOptionName,
        optval: UserPtrMut<u8>,
        len: u32,
    ) -> Result<usize, Errno> {
        let stream = is_stream(fd);
        match self
            .global
            .getsockopt_common(optname, optval, len, |name| self.inet_option(fd, name))
        {
            Err(Errno::ENOPROTOOPT) => {} // fall through to handle other options
            other => return other,
        }

        let val: u32 = match optname {
            SocketOptionName::IP(ip) => match ip {
                IpOption::RECVERR if !stream => {
                    match self.inet_request(fd, InetOperation::ReceiveErrors(None))? {
                        FdResponse::InetReceiveErrors(enabled) => u32::from(enabled),
                        _ => return Err(Errno::EIO),
                    }
                }
                _ => return Err(Errno::EOPNOTSUPP),
            },
            SocketOptionName::Socket(so) => match so {
                // handled by `getsockopt_common`
                SocketOption::RCVTIMEO
                | SocketOption::SNDTIMEO
                | SocketOption::LINGER
                | SocketOption::REUSEADDR
                | SocketOption::KEEPALIVE
                | SocketOption::BROADCAST => unreachable!(),
                // SO_ERROR is self-clearing: atomically read and reset to 0.
                SocketOption::ERROR => match self.inet_request(fd, InetOperation::TakeError)? {
                    FdResponse::SocketError(error) => {
                        error.map_or(0, |error| i32::from(Errno::from(error)).cast_unsigned())
                    }
                    _ => return Err(Errno::EIO),
                },
                SocketOption::TYPE => {
                    if stream {
                        SockType::Stream as u32
                    } else {
                        SockType::Datagram as u32
                    }
                }
                // Fixed sizes reported through socket options, not transfer limits.
                SocketOption::RCVBUF | SocketOption::SNDBUF => 256 * 1024,
                SocketOption::PEERCRED => return Err(Errno::ENOPROTOOPT),
            },
            SocketOptionName::TCP(to) => match to {
                TcpOption::KEEPCNT | TcpOption::KEEPIDLE | TcpOption::INFO => {
                    return Err(Errno::EOPNOTSUPP);
                }
                _ if !stream => return Err(Errno::ENOPROTOOPT),
                TcpOption::CONGESTION | TcpOption::KEEPINTVL | TcpOption::CORK => {
                    return Err(Errno::EOPNOTSUPP);
                }
                TcpOption::NODELAY => {
                    match self.inet_option(fd, socket::SocketOptionName::NoDelay)? {
                        socket::SocketOptionValue::NoDelay(enabled) => u32::from(enabled),
                        value => unreachable!("{value:?} is not TCP_NODELAY"),
                    }
                }
            },
        };
        super::write_to_user::<_, Platform>(val, optval, len)
    }
}

#[cfg(any(target_os = "linux", all(windows, target_arch = "x86_64")))]
#[cfg(test)]
mod tests {
    use core::{net::SocketAddr, time::Duration};

    type TestTask = crate::Task<crate::syscalls::tests::TestPlatform>;

    use alloc::string::ToString as _;
    use litebox::utils::TruncateExt as _;
    use litebox_broker_protocol::fd::GuestFd;
    use litebox_common_linux::{
        AddressFamily, FcntlArg, MapFlags, OFlags, ProtFlags, ReceiveFlags, SendFlags, SockFlags,
        SockType, SocketOption, SocketOptionName, errno::Errno,
    };
    use zerocopy::FromZeros as _;

    use super::CSockInetAddr;
    use crate::{
        UserPtr, UserPtrMut,
        syscalls::{
            net::{SocketAddress, read_sockaddr_from_user},
            tests::init_platform,
        },
    };

    extern crate alloc;
    extern crate std;

    const LOOPBACK_IP_ADDR: [u8; 4] = [127, 0, 0, 1];
    /// Each test process has its own guest network, so no guest socket uses this port.
    const UNUSED_GUEST_PORT: u16 = 9;

    fn loopback_addr(port: u16) -> SocketAddress {
        SocketAddress::Inet(SocketAddr::V4(core::net::SocketAddrV4::new(
            core::net::Ipv4Addr::from(LOOPBACK_IP_ADDR),
            port,
        )))
    }

    fn close_socket(task: &TestTask, fd: GuestFd) {
        task.sys_close(i32::try_from(fd.0).unwrap())
            .expect("close socket failed");
    }

    #[test]
    fn inet_socket_returns_emfile_at_raw_fd_limit() {
        let task = init_platform();
        let fd = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .unwrap();
        task.do_prlimit(
            litebox_common_linux::RlimitResource::NOFILE,
            Some(litebox_common_linux::Rlimit {
                rlim_cur: fd.0 as usize,
                rlim_max: fd.0 as usize,
            }),
        )
        .unwrap();
        assert_eq!(
            task.do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0),
            Err(Errno::EMFILE)
        );
        close_socket(&task, fd);
    }

    #[test]
    fn inet_accept_timeout_returns_eagain() {
        let task = init_platform();
        let raw_server = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .unwrap();
        let server = typed_socket(&task, raw_server);
        task.do_bind(&server, loopback_addr(0)).unwrap();
        task.do_listen(&server, 1).unwrap();
        let timeout = Duration::from_millis(200);
        let tv = litebox_common_linux::TimeVal::from(timeout);
        task.do_setsockopt(
            &server,
            SocketOptionName::Socket(SocketOption::RCVTIMEO),
            UserPtr::from_usize((&raw const tv).cast::<u8>() as usize),
            core::mem::size_of::<litebox_common_linux::TimeVal>(),
        )
        .unwrap();
        let start = std::time::Instant::now();
        // Linux returns EAGAIN (not ETIMEDOUT) when SO_RCVTIMEO expires on a blocking accept.
        assert_eq!(
            task.do_accept(&server, None, SockFlags::empty()),
            Err(Errno::EAGAIN)
        );
        assert!(start.elapsed() + Duration::from_millis(5) >= timeout);
        close_socket(&task, raw_server);
    }

    fn typed_socket(task: &TestTask, fd: GuestFd) -> crate::syscalls::net::SocketFd {
        task.files
            .borrow()
            .socket_from_raw(i32::try_from(fd.0).unwrap())
            .unwrap()
    }

    /// Helper to read SO_ERROR from a socket via getsockopt.
    /// Returns the errno integer value (0 means no error).
    fn get_so_error(task: &TestTask, sockfd: &crate::syscalls::net::SocketFd) -> u32 {
        let mut optval: u32 = 0xDEAD;
        let len = task
            .do_getsockopt(
                sockfd,
                SocketOptionName::Socket(SocketOption::ERROR),
                UserPtrMut::from_usize((&raw mut optval).cast::<u8>() as usize),
                core::mem::size_of::<u32>().trunc(),
            )
            .expect("getsockopt SO_ERROR failed");
        assert_eq!(len, core::mem::size_of::<u32>());
        optval
    }

    fn epoll_add(task: &TestTask, epfd: i32, target_fd: GuestFd, events: litebox::event::Events) {
        let ev = litebox_common_linux::EpollEvent::new(events.bits(), u64::from(target_fd.0));
        let ev_ptr = (&raw const ev).cast::<litebox_common_linux::EpollEvent>();
        let ev_const = UserPtr::from_usize(ev_ptr as usize);
        task.sys_epoll_ctl(
            epfd,
            litebox_common_linux::EpollOp::EpollCtlAdd,
            i32::try_from(target_fd.0).unwrap(),
            ev_const,
        )
        .expect("epoll_ctl add server failed");
    }

    fn epoll_wait(
        task: &TestTask,
        epfd: i32,
        events: &mut [litebox_common_linux::EpollEvent],
    ) -> usize {
        let events_ptr = UserPtrMut::from_usize(events.as_mut_ptr() as usize);
        task.sys_epoll_pwait(epfd, events_ptr, events.len().trunc(), -1, None, 0)
            .expect("epoll_wait failed")
    }

    fn test_tcp_socket_as_server(
        task: &TestTask,
        is_nonblocking: bool,
        test_trunc: bool,
        option: &'static str,
    ) {
        let raw_server = task
            .do_socket(
                AddressFamily::INET,
                SockType::Stream,
                if is_nonblocking {
                    SockFlags::NONBLOCK
                } else {
                    SockFlags::empty()
                },
                0,
            )
            .unwrap();
        let server = typed_socket(task, raw_server);
        task.do_bind(&server, loopback_addr(0))
            .expect("Failed to bind socket");
        let server_sockaddr = task.do_getsockname(&server).unwrap();
        task.do_listen(&server, 1)
            .expect("Failed to listen on socket");

        // Create an epoll instance and register the server fd for EPOLLIN
        let epfd = task
            .sys_epoll_create(litebox_common_linux::EpollCreateFlags::empty())
            .expect("failed to create epoll");
        let epfd = i32::try_from(epfd).unwrap();
        epoll_add(task, epfd, raw_server, litebox::event::Events::IN);

        let buf = "Hello, world!";
        let client_server_addr = server_sockaddr.clone();
        let client_handle = task.spawn_clone_for_test(move |task| {
            let raw_fd = task
                .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
                .expect("failed to create client socket");
            let fd = typed_socket(&task, raw_fd);
            task.do_connect(&fd, client_server_addr)
                .expect("failed to connect to server");
            let local_addr = task.do_getsockname(&fd).unwrap();
            let mut received = alloc::vec::Vec::new();
            match option {
                "sendto" | "sendmsg" => {
                    let mut chunk = [0u8; 64];
                    loop {
                        let n = task
                            .do_recvfrom(&fd, &mut chunk, ReceiveFlags::empty(), None)
                            .expect("client recvfrom failed");
                        if n == 0 {
                            break;
                        }
                        received.extend_from_slice(&chunk[..n]);
                    }
                }
                "recvfrom" | "recvmsg" => {
                    let n = task
                        .do_sendto(&fd, buf.as_bytes(), SendFlags::empty(), None)
                        .expect("client sendto failed");
                    assert_eq!(n, buf.len());
                }
                _ => panic!("Unknown option"),
            }
            close_socket(&task, raw_fd);
            (local_addr, received)
        });

        if is_nonblocking {
            // wait on epoll for server to be readable (incoming connection)
            let mut events = [litebox_common_linux::EpollEvent::new(0, 0); 2];
            let n = epoll_wait(task, epfd, &mut events);
            assert_eq!(n, 1);
            for ev in &events[..n] {
                let events = ev.events;
                assert!(events & litebox::event::Events::IN.bits() != 0);
            }
        }

        let mut remote_addr = SocketAddress::default();
        let raw_client_fd = task
            .do_accept(
                &server,
                Some(&mut remote_addr),
                if is_nonblocking {
                    SockFlags::NONBLOCK
                } else {
                    SockFlags::empty()
                },
            )
            .expect("Failed to accept connection");
        let client_fd = typed_socket(task, raw_client_fd);
        assert_eq!(server_sockaddr, task.do_getsockname(&client_fd).unwrap());
        assert_eq!(remote_addr, task.do_getpeername(&client_fd).unwrap());
        let SocketAddress::Inet(SocketAddr::V4(remote_v4)) = remote_addr.clone() else {
            panic!("Expected IPv4 address");
        };
        assert_eq!(remote_v4.ip().octets(), LOOPBACK_IP_ADDR);
        assert_ne!(remote_v4.port(), 0);

        let expected_by_client = match option {
            "sendto" => {
                let n = task
                    .do_sendto(&client_fd, buf.as_bytes(), SendFlags::empty(), None)
                    .expect("Failed to send data");
                assert_eq!(n, buf.len());
                buf.to_string()
            }
            "sendmsg" => {
                let buf1 = "Hello,";
                let buf2 = " world!\n";
                let iovec = [
                    litebox_common_linux::IoVec {
                        iov_base: UserPtrMut::from_usize(buf1.as_ptr().expose_provenance()),
                        iov_len: buf1.len(),
                    },
                    litebox_common_linux::IoVec {
                        iov_base: UserPtrMut::from_usize(buf2.as_ptr().expose_provenance()),
                        iov_len: buf2.len(),
                    },
                ];
                let hdr = {
                    let mut h = litebox_common_linux::UserMsgHdr::new_zeroed();
                    h.msg_iov = UserPtr::from_usize(iovec.as_ptr() as usize);
                    h.msg_iovlen = iovec.len();
                    h
                };
                assert_eq!(
                    task.do_sendmsg(&client_fd, &hdr, SendFlags::empty())
                        .expect("Failed to sendmsg"),
                    buf1.len() + buf2.len()
                );
                alloc::format!("{buf1}{buf2}")
            }
            "recvfrom" | "recvmsg" => {
                if is_nonblocking {
                    epoll_add(task, epfd, raw_client_fd, litebox::event::Events::IN);
                    let mut events = [litebox_common_linux::EpollEvent::new(0, 0); 2];
                    let n = epoll_wait(task, epfd, &mut events);
                    for ev in &events[..n] {
                        assert!(ev.events & litebox::event::Events::IN.bits() != 0);
                        let fd = GuestFd(u32::try_from(ev.data).unwrap());
                        assert_eq!(fd, raw_client_fd);
                    }
                }
                let mut recv_buf = [0u8; 48];
                let flags = if test_trunc {
                    ReceiveFlags::TRUNC
                } else {
                    ReceiveFlags::empty()
                };
                let n = match option {
                    "recvfrom" => task
                        .do_recvfrom(&client_fd, &mut recv_buf, flags, None)
                        .expect("Failed to receive data"),
                    "recvmsg" => {
                        let mapped_buf = task
                            .sys_mmap(
                                0,
                                recv_buf.len(),
                                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                                MapFlags::MAP_ANON | MapFlags::MAP_PRIVATE,
                                -1,
                                0,
                            )
                            .expect("failed to map recvmsg buffer");
                        let iovec = [litebox_common_linux::IoVec {
                            iov_base: mapped_buf,
                            iov_len: recv_buf.len(),
                        }];
                        let mut msg_hdr = litebox_common_linux::UserMsgHdr::new_zeroed();
                        msg_hdr.msg_iov = UserPtr::from_usize(iovec.as_ptr() as usize);
                        msg_hdr.msg_iovlen = iovec.len();
                        let msg_ptr = UserPtrMut::from_usize(&raw mut msg_hdr as usize);
                        let received = task
                            .sys_recvmsg(i32::try_from(raw_client_fd.0).unwrap(), msg_ptr, flags)
                            .expect("failed to recvmsg");
                        let received_buf = mapped_buf
                            .to_owned_slice::<crate::syscalls::tests::TestPlatform>(recv_buf.len())
                            .expect("failed to read recvmsg buffer");
                        recv_buf.copy_from_slice(&received_buf);
                        task.sys_munmap(mapped_buf, recv_buf.len())
                            .expect("failed to unmap recvmsg buffer");
                        received
                    }
                    _ => unreachable!(),
                };
                if test_trunc {
                    assert!(recv_buf.iter().all(|&b| b == 0)); // buf remains unchanged
                } else {
                    assert_eq!(recv_buf[..n], buf.as_bytes()[..n]);
                }
                assert_eq!(n, buf.len()); // even with truncation, it returns the actual length
                alloc::string::String::new()
            }
            _ => panic!("Unknown option"),
        };

        close_socket(task, raw_client_fd);
        close_socket(task, raw_server);
        let (client_addr, received) = client_handle.join().expect("client thread panicked");
        assert_eq!(remote_addr, client_addr);
        assert_eq!(received, expected_by_client.as_bytes());
    }

    fn test_tcp_socket_receive(is_nonblocking: bool, test_trunc: bool) {
        let task = init_platform();
        test_tcp_socket_as_server(&task, is_nonblocking, test_trunc, "recvfrom");
        test_tcp_socket_as_server(&task, is_nonblocking, test_trunc, "recvmsg");
    }

    fn test_tcp_socket_send(is_nonblocking: bool, test_trunc: bool) {
        let task = init_platform();
        test_tcp_socket_as_server(&task, is_nonblocking, test_trunc, "sendto");
        test_tcp_socket_as_server(&task, is_nonblocking, test_trunc, "sendmsg");
    }

    #[test]
    fn test_blocking_send_tcp_socket() {
        test_tcp_socket_send(false, false);
    }

    #[test]
    fn test_nonblocking_send_tcp_socket() {
        test_tcp_socket_send(true, false);
    }

    #[test]
    fn test_blocking_recvfrom_tcp_socket() {
        test_tcp_socket_receive(false, false);
    }

    #[test]
    fn test_nonblocking_recvfrom_tcp_socket() {
        test_tcp_socket_receive(true, false);
    }

    #[test]
    fn test_blocking_recvfrom_tcp_socket_with_truncation() {
        test_tcp_socket_receive(false, true);
    }

    #[test]
    fn test_tcp_connection_refused() {
        let task = init_platform();
        let raw_socket_fd = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .expect("failed to create socket");
        let raw_socket_fd2 = task
            .sys_dup(i32::try_from(raw_socket_fd.0).unwrap(), None, None)
            .unwrap();
        let socket_fd2 = typed_socket(&task, GuestFd(raw_socket_fd2));

        close_socket(&task, raw_socket_fd);
        let err = task
            .do_connect(&socket_fd2, loopback_addr(UNUSED_GUEST_PORT))
            .unwrap_err();
        assert_eq!(err, litebox_common_linux::errno::Errno::ECONNREFUSED);

        // A failed blocking connect consumes the error, as on Linux.
        assert_eq!(get_so_error(&task, &socket_fd2), 0);
    }

    /// A `MSG_PEEK | MSG_WAITALL` peek that retries after its socket became nonblocking peeks
    /// what is queued rather than failing with `EAGAIN`.
    #[test]
    fn waitall_peek_made_nonblocking_while_waiting_peeks_what_is_queued() {
        let task = init_platform();
        let raw_server = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .unwrap();
        let server = typed_socket(&task, raw_server);
        task.do_bind(&server, loopback_addr(0)).unwrap();
        task.do_listen(&server, 1).unwrap();
        let raw_client = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .unwrap();
        let client = typed_socket(&task, raw_client);
        task.do_connect(&client, task.do_getsockname(&server).unwrap())
            .unwrap();
        let raw_accepted = task.do_accept(&server, None, SockFlags::empty()).unwrap();
        let accepted = typed_socket(&task, raw_accepted);
        assert_eq!(
            task.do_sendto(&client, b"a", SendFlags::empty(), None),
            Ok(1)
        );

        let peeker = task.spawn_clone_for_test(move |task| {
            let accepted = typed_socket(&task, raw_accepted);
            let mut buf = [0; 4];
            task.do_recvfrom(
                &accepted,
                &mut buf,
                ReceiveFlags::PEEK | ReceiveFlags::WAITALL,
                None,
            )
        });
        std::thread::sleep(Duration::from_millis(100));
        task.sys_fcntl(
            i32::try_from(raw_accepted.0).unwrap(),
            FcntlArg::SETFL(OFlags::NONBLOCK),
        )
        .unwrap();
        // Another peek ends the broker's wait for the waiting peek's data and wakes that peek,
        // which retries on the now nonblocking socket.
        let mut buf = [0; 4];
        assert_eq!(
            task.do_recvfrom(&accepted, &mut buf, ReceiveFlags::PEEK, None),
            Ok(1)
        );
        assert_eq!(peeker.join().unwrap(), Ok(1));

        close_socket(&task, raw_accepted);
        close_socket(&task, raw_client);
        close_socket(&task, raw_server);
    }

    #[test]
    fn test_tcp_socket_as_client() {
        let task = init_platform();
        let host_listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .expect("failed to bind host listener");
        let port = host_listener.local_addr().unwrap().port();
        let host_server = std::thread::spawn(move || {
            use std::io::Read as _;
            let (mut stream, _) = host_listener.accept().expect("host accept failed");
            let mut received = alloc::vec::Vec::new();
            stream.read_to_end(&mut received).expect("host read failed");
            received
        });

        // Client socket
        let raw_client_fd = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .expect("failed to create client socket");
        let client_fd = typed_socket(&task, raw_client_fd);

        // Guests reach host-loopback services through the gateway address.
        let server_addr = SocketAddress::Inet(SocketAddr::V4(core::net::SocketAddrV4::new(
            litebox_broker_core::socket::HOST_GATEWAY_IPV4_ADDRESS,
            port,
        )));
        task.do_connect(&client_fd, server_addr)
            .expect("failed to connect to server");
        let so_error = get_so_error(&task, &client_fd);
        assert_eq!(
            so_error, 0,
            "SO_ERROR should be 0 after successful connect, got {so_error}"
        );

        let buf = "Hello, world!";
        let n = task
            .do_sendto(&client_fd, buf.as_bytes(), SendFlags::empty(), None)
            .unwrap();
        assert_eq!(n, buf.len());

        close_socket(&task, raw_client_fd);

        let received = host_server.join().expect("host server panicked");
        assert_eq!(received, buf.as_bytes());
    }

    fn blocking_udp_server_socket(
        task: &TestTask,
        test_trunc: bool,
        set_trunc_flag: bool,
        is_nonblocking: bool,
        op: &str,
    ) {
        // Server socket and bind
        let raw_server_fd = task
            .do_socket(
                AddressFamily::INET,
                SockType::Datagram,
                if is_nonblocking {
                    SockFlags::NONBLOCK
                } else {
                    SockFlags::empty()
                },
                litebox_common_linux::IPProtocol::UDP as u8,
            )
            .expect("failed to create server socket");
        let server_fd = typed_socket(task, raw_server_fd);
        task.do_bind(&server_fd, loopback_addr(0))
            .expect("failed to bind server");
        let server_addr = task.do_getsockname(&server_fd).expect("getsockname failed");

        // Create an epoll instance and register the server fd for EPOLLIN
        let epfd = task
            .sys_epoll_create(litebox_common_linux::EpollCreateFlags::empty())
            .expect("failed to create epoll");
        let epfd = i32::try_from(epfd).unwrap();
        epoll_add(task, epfd, raw_server_fd, litebox::event::Events::IN);

        let msg = "Hello from client";
        let raw_client_fd = task
            .do_socket(
                AddressFamily::INET,
                SockType::Datagram,
                SockFlags::empty(),
                litebox_common_linux::IPProtocol::UDP as u8,
            )
            .expect("failed to create client socket");
        let client_fd = typed_socket(task, raw_client_fd);
        task.do_bind(&client_fd, loopback_addr(0))
            .expect("failed to bind client");
        let client_addr = task.do_getsockname(&client_fd).expect("getsockname failed");
        let n = task
            .do_sendto(
                &client_fd,
                msg.as_bytes(),
                SendFlags::empty(),
                Some(server_addr),
            )
            .expect("client sendto failed");
        assert_eq!(n, msg.len());

        // Server receives and inspects sender addr
        let mut recv_buf = [0u8; 48];
        let mut recv_flags = ReceiveFlags::empty();
        if test_trunc && set_trunc_flag {
            recv_flags.insert(ReceiveFlags::TRUNC);
        }
        if is_nonblocking {
            let mut events = [litebox_common_linux::EpollEvent::new(0, 0); 2];
            let n = epoll_wait(task, epfd, &mut events);
            assert_eq!(n, 1);
            for ev in &events[..n] {
                assert!(ev.events & litebox::event::Events::IN.bits() != 0);
                let fd = GuestFd(u32::try_from(ev.data).unwrap());
                assert_eq!(fd, raw_server_fd);
            }
        }
        let recv_len = if test_trunc {
            8 // intentionally small size to test truncation
        } else {
            recv_buf.len()
        };
        let source_addr = [0u8; core::mem::size_of::<CSockInetAddr>()];
        let n = match op {
            "recvfrom" => {
                let mut addrlen = core::mem::size_of::<CSockInetAddr>();
                task.sys_recvfrom(
                    i32::try_from(raw_server_fd.0).unwrap(),
                    UserPtrMut::from_usize(recv_buf.as_mut_ptr() as usize),
                    recv_len,
                    recv_flags,
                    Some(UserPtrMut::from_usize(source_addr.as_ptr() as usize)),
                    UserPtrMut::from_usize(&raw mut addrlen as usize),
                )
                .expect("recvfrom failed")
            }
            "recvmsg" => {
                let iovec = [litebox_common_linux::IoVec {
                    iov_base: UserPtrMut::from_usize(recv_buf.as_mut_ptr() as usize),
                    iov_len: recv_len,
                }];
                let mut msg_hdr = litebox_common_linux::UserMsgHdr::new_zeroed();
                msg_hdr.msg_iov = UserPtr::from_usize(iovec.as_ptr() as usize);
                msg_hdr.msg_iovlen = iovec.len();
                msg_hdr.msg_name = UserPtrMut::from_usize(source_addr.as_ptr() as usize);
                msg_hdr.msg_namelen = source_addr.len().trunc();
                let msg_ptr = UserPtrMut::from_usize(&raw mut msg_hdr as usize);
                let n = task
                    .sys_recvmsg(i32::try_from(raw_server_fd.0).unwrap(), msg_ptr, recv_flags)
                    .expect("recvmsg failed");
                if test_trunc {
                    let flags = msg_hdr.msg_flags;
                    assert!(flags.contains(ReceiveFlags::TRUNC));
                }
                n
            }
            _ => panic!("Unknown operation"),
        };
        let sender_addr = read_sockaddr_from_user::<crate::syscalls::tests::TestPlatform>(
            UserPtr::from_usize(source_addr.as_ptr() as usize),
            source_addr.len(),
        )
        .ok();
        if test_trunc && set_trunc_flag {
            assert_eq!(n, msg.len()); // return the actual length of the datagram rather than the received length
            assert_eq!(recv_buf[..8], msg.as_bytes()[..8]); // only part of the message is received
        }
        if test_trunc && !set_trunc_flag {
            assert_eq!(n, 8); // returns the size of the copied data, not the actual message length
            assert_eq!(recv_buf[..n], msg.as_bytes()[..n]);
        }
        if !test_trunc {
            assert_eq!(n, msg.len());
            assert_eq!(recv_buf[..n], msg.as_bytes()[..n]);
        }
        assert_eq!(sender_addr, Some(client_addr));

        close_socket(task, raw_client_fd);
        close_socket(task, raw_server_fd);
    }

    #[test]
    fn test_blocking_udp_server_socket() {
        let task = init_platform();
        blocking_udp_server_socket(&task, false, false, false, "recvfrom");
        blocking_udp_server_socket(&task, false, false, false, "recvmsg");
    }

    #[test]
    fn test_nonblocking_udp_server_socket() {
        let task = init_platform();
        blocking_udp_server_socket(&task, false, false, true, "recvfrom");
        blocking_udp_server_socket(&task, false, false, true, "recvmsg");
    }

    #[test]
    fn test_blocking_udp_server_socket_with_truncation() {
        let task = init_platform();
        blocking_udp_server_socket(&task, true, true, false, "recvfrom");
        blocking_udp_server_socket(&task, true, true, false, "recvmsg");
        blocking_udp_server_socket(&task, true, false, false, "recvmsg");
    }

    #[test]
    fn test_udp_client_socket_without_server() {
        let task = init_platform();

        // Client socket and explicit bind
        let raw_client_fd = task
            .do_socket(
                AddressFamily::INET,
                SockType::Datagram,
                SockFlags::empty(),
                litebox_common_linux::IPProtocol::UDP as u8,
            )
            .expect("failed to create client socket");
        let client_fd = typed_socket(&task, raw_client_fd);

        let server_addr = loopback_addr(UNUSED_GUEST_PORT);

        // Send from client to server
        let msg = "Hello without connect()";
        task.do_sendto(
            &client_fd,
            msg.as_bytes(),
            SendFlags::empty(),
            Some(server_addr.clone()),
        )
        .expect("failed to sendto");

        // Client implicitly bound to an ephemeral port via sendto
        let SocketAddress::Inet(client_addr) =
            task.do_getsockname(&client_fd).expect("getsockname failed")
        else {
            panic!("Expected Inet socket address");
        };
        assert_ne!(client_addr.port(), 0);

        // Client connects to server address
        task.do_connect(&client_fd, server_addr.clone())
            .expect("failed to connect");

        // Now client can send without specifying addr
        let msg = "Hello with connect()";
        task.do_sendto(&client_fd, msg.as_bytes(), SendFlags::empty(), None)
            .expect("failed to sendto");

        // The connected client learns that the port is unreachable on its
        // next send, as on Linux.
        assert_eq!(
            task.do_sendto(&client_fd, msg.as_bytes(), SendFlags::empty(), None),
            Err(Errno::ECONNREFUSED)
        );

        close_socket(&task, raw_client_fd);
    }

    #[test]
    fn test_tcp_keepalive_sockopt() {
        let task = init_platform();
        let raw_sockfd = task
            .do_socket(AddressFamily::INET, SockType::Stream, SockFlags::empty(), 0)
            .expect("failed to create socket");
        let sockfd = typed_socket(&task, raw_sockfd);

        let val: u32 = 1;
        let optval = UserPtr::from_usize((&raw const val).cast::<u8>() as usize);
        task.do_setsockopt(
            &sockfd,
            SocketOptionName::Socket(SocketOption::KEEPALIVE),
            optval,
            core::mem::size_of::<u32>(),
        )
        .expect("failed to set SO_KEEPALIVE");

        // Verify SO_KEEPALIVE is enabled
        let mut result: u32 = 0;
        let optval_out = UserPtrMut::from_usize((&raw mut result).cast::<u8>() as usize);
        let len = task
            .do_getsockopt(
                &sockfd,
                SocketOptionName::Socket(SocketOption::KEEPALIVE),
                optval_out,
                core::mem::size_of::<u32>().trunc(),
            )
            .expect("failed to get SO_KEEPALIVE");
        assert_eq!(len, core::mem::size_of::<u32>());
        assert_eq!(result, 1);
        close_socket(&task, raw_sockfd);
    }

    #[test]
    fn test_socket_dup_and_close() {
        let task = init_platform();
        let socket_fd = task
            .do_socket(
                litebox_common_linux::AddressFamily::INET,
                litebox_common_linux::SockType::Stream,
                litebox_common_linux::SockFlags::empty(),
                0,
            )
            .unwrap();
        let socket_fd2 = task
            .sys_dup(i32::try_from(socket_fd.0).unwrap(), None, None)
            .unwrap();
        close_socket(&task, socket_fd);
        close_socket(&task, GuestFd(socket_fd2));
    }
}
