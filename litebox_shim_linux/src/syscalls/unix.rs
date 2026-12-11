// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Unix domain sockets for the Linux shim layer.
//!
use alloc::{string::String, vec::Vec};
use core::mem::{offset_of, size_of};
use litebox::{
    event::{
        Events,
        wait::{WaitContext, WaitError},
    },
    guest_fd::FdIoError,
};
use litebox_broker_protocol::{
    fd::{
        FdCreate, FdInfo, FdKind, FdOperation, FdPeer, FdResponse, GuestFd, ReceivedFd,
        UnixOperation,
    },
    fs::{FileMode as Mode, FileOpenFlags, FileUser},
    shared_buffer::SharedBufferSequence,
    socket::SocketType,
    unix_socket::{
        MAX_UNIX_SOCKET_OBJECTS, ReceiveOptions, UNIX_SOCKET_BUFFER_SIZE, UNIX_SOCKET_NAME_SLOT,
        UnixSocketName,
    },
};
use litebox_common_linux::{
    AddressFamily, CmsgHdr, ReceiveFlags, SCM_MAX_FD, SendFlags, SockType,
    SocketControlMessageName, SocketControlMessageType, SocketOption, SocketOptionLevel,
    SocketOptionName, UnixProtocol, errno::Errno,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use zerocopy::IntoBytes as _;

use super::{fd_cache::fd_errno, net::control_messages};
use crate::{ShimPlatform, Task, UserPtr, UserPtrMut};

/// C-compatible structure for Unix socket addresses.
const UNIX_PATH_MAX: usize = 108;
#[repr(C)]
struct CSockUnixAddr {
    /// Address family (AF_UNIX)
    family: i16,
    /// Socket path or abstract address
    path: [u8; UNIX_PATH_MAX],
}

/// Reads the Unix socket address of `addrlen` bytes, at least its family, at `sockaddr`.
pub(super) fn read_sockaddr<Platform: ShimPlatform>(
    sockaddr: UserPtr<u8>,
    addrlen: usize,
) -> Result<UnixSocketAddr, Errno> {
    if addrlen > size_of::<CSockUnixAddr>() {
        return Err(Errno::EINVAL);
    }
    let path = sockaddr
        .to_owned_slice::<Platform>(addrlen)
        .ok_or(Errno::EFAULT)?;
    // skip the first two bytes (sa_family)
    let path = &path[offset_of!(CSockUnixAddr, path)..];
    if path.is_empty() {
        return Ok(UnixSocketAddr::Unnamed);
    }
    if path[0] == 0 {
        return Ok(UnixSocketAddr::Abstract(path[1..].to_vec()));
    }
    // Like Linux, accept a path without a NUL terminator (e.g., `addrlen = SUN_LEN(addr)`).
    let end = path.iter().position(|&b| b == 0).unwrap_or(path.len());
    Ok(UnixSocketAddr::Path(
        String::from_utf8_lossy(&path[..end]).into_owned(),
    ))
}

/// Writes `addr`, truncated to `capacity` bytes, to `dst`, returning its full length.
pub(super) fn write_sockaddr<Platform: ShimPlatform>(
    addr: UnixSocketAddr,
    dst: UserPtrMut<u8>,
    capacity: usize,
) -> Result<usize, Errno> {
    // Like Linux, copy the full address truncated to the caller's buffer, which may be
    // too small even for the family.
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&(AddressFamily::UNIX as u16).to_ne_bytes());
    match addr {
        UnixSocketAddr::Unnamed => {}
        UnixSocketAddr::Abstract(name) => {
            bytes.push(0);
            bytes.extend_from_slice(&name);
        }
        UnixSocketAddr::Path(path) => {
            bytes.extend_from_slice(path.as_bytes());
            bytes.push(0);
        }
    }
    let copied = bytes.len().min(capacity);
    if copied != 0 {
        dst.write_slice_at_offset::<Platform>(0, &bytes[..copied])
            .ok_or(Errno::EFAULT)?;
    }
    Ok(bytes.len())
}

/// Represents a Unix socket address.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum UnixSocketAddr {
    /// Unnamed socket (not bound to any address)
    Unnamed,
    /// Filesystem path-based socket
    Path(String),
    /// Abstract namespace socket (not backed by filesystem)
    Abstract(Vec<u8>),
}

impl TryFrom<UnixSocketAddr> for UnixSocketName {
    type Error = Errno;

    fn try_from(address: UnixSocketAddr) -> Result<Self, Errno> {
        match address {
            UnixSocketAddr::Unnamed => Err(Errno::EINVAL),
            UnixSocketAddr::Abstract(bytes) => Ok(Self::Abstract(bytes)),
            UnixSocketAddr::Path(path) => Ok(Self::Path(path.into_bytes())),
        }
    }
}

impl From<UnixSocketName> for UnixSocketAddr {
    fn from(name: UnixSocketName) -> Self {
        match name {
            UnixSocketName::Unnamed => Self::Unnamed,
            UnixSocketName::Abstract(bytes) => Self::Abstract(bytes),
            UnixSocketName::Path(path) => Self::Path(String::from_utf8_lossy(&path).into_owned()),
        }
    }
}

fn io_errno(error: FdIoError) -> Errno {
    match error {
        FdIoError::Unix(error) => error.into(),
        FdIoError::Wait(WaitError::Interrupted) => Errno::ERESTARTSYS,
        FdIoError::Wait(WaitError::TimedOut) => Errno::EAGAIN,
        FdIoError::TimedSocketInterrupted => Errno::EINTR,
        FdIoError::Fault => Errno::EFAULT,
        FdIoError::Broker(error) => fd_errno(error, Errno::ENOBUFS),
        _ => Errno::EIO,
    }
}

/// Descriptors that data received from a Unix socket carried, which the broker installed.
#[derive(Default)]
pub(super) struct ReceivedFds {
    /// Most descriptors to receive.
    pub(super) limit: usize,
    /// The installed descriptors.
    pub(super) installed: Vec<ReceivedFd>,
    /// Whether the data carried descriptors beyond `installed`.
    pub(super) truncated: bool,
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Removes received descriptors the guest will not learn of. Rolling back by install
    /// revision leaves alone a number another thread has since reused.
    fn rollback_received_fds(&self, fds: &[ReceivedFd]) {
        if fds.is_empty() {
            return;
        }
        let files = self.files.borrow().clone();
        let mutation = files.mutation();
        for fd in fds {
            self.rollback_fds(&mutation, fd.info.number, None, fd.revision);
        }
    }

    fn unix_request(&self, fd: FdInfo, operation: UnixOperation) -> Result<FdResponse, Errno> {
        match self.fd_request(FdOperation::Unix {
            socket: fd.into(),
            operation,
        })? {
            FdResponse::UnixFailed(error) => Err(error.into()),
            response => Ok(response),
        }
    }

    pub(super) fn unix_control(&self, fd: FdInfo, operation: UnixOperation) -> Result<(), Errno> {
        match self.unix_request(fd, operation)? {
            FdResponse::Done => Ok(()),
            _ => Err(Errno::EIO),
        }
    }

    /// Binds the socket to `address`, applying the task's umask to any filesystem node created.
    pub(super) fn unix_bind(&self, fd: FdInfo, address: UnixSocketAddr) -> Result<(), Errno> {
        let mode = (Mode::RWXU | Mode::RWXG | Mode::RWXO) & !self.fs.borrow().umask();
        let user = acting_user(self);
        self.unix_address(fd, address, |buffer| UnixOperation::Bind {
            buffer,
            user,
            mode,
        })
    }

    pub(super) fn unix_connect(&self, fd: FdInfo, address: UnixSocketAddr) -> Result<(), Errno> {
        let user = acting_user(self);
        self.unix_address(fd, address, |buffer| UnixOperation::Connect {
            buffer,
            user,
        })
    }

    fn unix_address(
        &self,
        fd: FdInfo,
        address: UnixSocketAddr,
        operation: impl Fn(SharedBufferSequence) -> UnixOperation,
    ) -> Result<(), Errno> {
        let mut bytes = [0; UNIX_SOCKET_NAME_SLOT];
        let length = UnixSocketName::try_from(address)?
            .encode(&mut bytes)
            .ok_or(Errno::EINVAL)?;
        match self
            .global
            .litebox
            .fd_unix_buffered(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                &mut bytes[..usize::from(length)],
                |socket, buffer| FdOperation::Unix {
                    socket,
                    operation: operation(buffer),
                },
            )
            .map_err(io_errno)?
        {
            FdResponse::Done => Ok(()),
            FdResponse::UnixFailed(error) => Err(error.into()),
            _ => Err(Errno::EIO),
        }
    }

    pub(super) fn unix_accept(
        &self,
        fd: FdInfo,
        flags: FileOpenFlags,
        cloexec: bool,
        peer: bool,
    ) -> Result<(FdResponse, Option<UnixSocketAddr>), Errno> {
        let pending = self.pending_fd_child();
        let cx = self.wait_cx();
        let mut bytes = [0; UNIX_SOCKET_NAME_SLOT];
        let response = if peer {
            self.global.litebox.fd_unix_buffered(
                pending,
                fd,
                &cx,
                &mut bytes,
                |listener, buffer| FdOperation::Create {
                    object: FdCreate::AcceptUnix {
                        listener,
                        flags,
                        name: Some(buffer),
                    },
                    cloexec,
                },
            )
        } else {
            self.global.litebox.wait_fd(
                pending,
                fd,
                &cx,
                Events::IN,
                |listener| FdOperation::Create {
                    object: FdCreate::AcceptUnix {
                        listener: listener.try_into().expect("unpositioned accept"),
                        flags,
                        name: None,
                    },
                    cloexec,
                },
                None,
            )
        }
        .map_err(io_errno)?;
        let peer = if let FdResponse::Installed {
            peer: Some(FdPeer::Unix(length)),
            ..
        } = response
        {
            Some(
                UnixSocketName::decode(bytes.get(..usize::from(length)).ok_or(Errno::EIO)?)
                    .ok_or(Errno::EIO)?
                    .into(),
            )
        } else {
            None
        };
        Ok((response, peer))
    }

    pub(super) fn unix_send(
        &self,
        fd: FdInfo,
        buf: impl WriteBuffer,
        flags: SendFlags,
        addr: Option<UnixSocketAddr>,
        fds: &[GuestFd],
    ) -> Result<usize, Errno> {
        // MSG_EOR is redundant for sequenced packets; Linux ignores their destination.
        let supported = SendFlags::DONTWAIT | SendFlags::NOSIGNAL | SendFlags::EOR;
        if flags.intersects(supported.complement()) {
            log_unsupported!("Unsupported sendto flags: {:?}", flags);
            return Err(Errno::EINVAL);
        }
        let address = if fd.kind == FdKind::Unix(SocketType::SeqPacket) {
            None
        } else {
            addr.map(UnixSocketName::try_from).transpose()?
        };
        self.global
            .litebox
            .fd_unix_send(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                buf,
                address,
                fds,
                acting_user(self),
                flags.contains(SendFlags::DONTWAIT),
            )
            .map_err(io_errno)
    }

    /// Receives into `buf`, returning the full message length for datagrams and sequenced
    /// packets, even if it exceeds the buffer size. The caller handles `MSG_TRUNC`.
    ///
    /// LiteBox bounds the receive by the socket's receive timeout. This path does not support
    /// `MSG_WAITALL`.
    ///
    /// For datagrams and sequenced packets, `source` can receive the sender's name. Carried
    /// descriptors are stored in `fds` up to its limit; unreported descriptors are discarded
    /// unless peeking.
    pub(super) fn unix_receive(
        &self,
        fd: FdInfo,
        cx: &WaitContext<'_, Platform>,
        mut buf: impl ReadBuffer,
        flags: ReceiveFlags,
        source: Option<&mut Option<UnixSocketAddr>>,
        fds: Option<&mut ReceivedFds>,
    ) -> Result<usize, Errno> {
        let supported = ReceiveFlags::DONTWAIT
            | ReceiveFlags::PEEK
            | ReceiveFlags::TRUNC
            | ReceiveFlags::CMSG_CLOEXEC;
        if flags.intersects(supported.complement()) {
            log_unsupported!("Unsupported recvfrom flags: {:?}", flags);
            return Err(Errno::EINVAL);
        }
        let options = ReceiveOptions {
            peek: flags.contains(ReceiveFlags::PEEK),
            nonblocking: flags.contains(ReceiveFlags::DONTWAIT),
            cloexec: flags.contains(ReceiveFlags::CMSG_CLOEXEC),
            source: source.is_some() && fd.kind != FdKind::Unix(SocketType::Stream),
            max_fds: fds
                .as_ref()
                .map_or(0, |fds| u32::try_from(fds.limit).expect("bounded fd count")),
        };
        let files = (options.max_fds != 0).then(|| self.files.borrow().clone());
        let mutation = files.as_ref().map(|files| files.mutation());
        let received = self
            .global
            .litebox
            .fd_unix_receive(self.pending_fd_child(), fd, cx, buf.len(), options)
            .map_err(io_errno)?;
        // Like Linux, which discards carried descriptors when the data copy faults.
        if !received.data.is_empty() && buf.copy_from_slice_at(0, &received.data).is_err() {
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
                self.finalize_closed(mutation.install(fd.revision, fd.info));
            }
            fds.installed = received.fds;
        }
        if let (Some(source), Some(received)) = (source, received.source) {
            *source = Some(received.into());
        }
        Ok(received.length)
    }

    pub(super) fn unix_name(&self, fd: FdInfo, peer: bool) -> Result<UnixSocketAddr, Errno> {
        let mut bytes = [0; UNIX_SOCKET_NAME_SLOT];
        match self
            .global
            .litebox
            .fd_unix_buffered(
                self.pending_fd_child(),
                fd,
                &self.wait_cx(),
                &mut bytes,
                |socket, buffer| FdOperation::Unix {
                    socket,
                    operation: UnixOperation::Name { buffer, peer },
                },
            )
            .map_err(io_errno)?
        {
            FdResponse::UnixName(length) => UnixSocketName::decode(&bytes[..usize::from(length)])
                .map(Into::into)
                .ok_or(Errno::EIO),
            FdResponse::UnixFailed(error) => Err(error.into()),
            _ => Err(Errno::EIO),
        }
    }

    pub(super) fn unix_setsockopt(
        &self,
        fd: FdInfo,
        optname: SocketOptionName,
        optval: UserPtr<u8>,
        optlen: usize,
    ) -> Result<(), Errno> {
        match self
            .global
            .setsockopt_common(optname, optval, optlen, |value| {
                self.unix_control(fd, UnixOperation::SetOption(value))
            }) {
            Err(Errno::ENOPROTOOPT) => {}
            other => return other,
        }
        match optname {
            SocketOptionName::Socket(SocketOption::RCVBUF | SocketOption::SNDBUF) => {
                // These advisory hints do not change the fixed queue capacity.
                Ok(())
            }
            SocketOptionName::Socket(_) => Err(Errno::ENOPROTOOPT),
            _ => Err(Errno::EOPNOTSUPP),
        }
    }

    pub(super) fn unix_getsockopt(
        &self,
        fd: FdInfo,
        optname: SocketOptionName,
        optval: UserPtrMut<u8>,
        len: u32,
    ) -> Result<usize, Errno> {
        match self.global.getsockopt_common(optname, optval, len, |name| {
            match self.unix_request(fd, UnixOperation::GetOption(name))? {
                FdResponse::UnixOption(value) => Ok(value),
                _ => Err(Errno::EIO),
            }
        }) {
            Err(Errno::ENOPROTOOPT) => {}
            other => return other,
        }
        let value = match optname {
            SocketOptionName::Socket(SocketOption::ERROR) => 0,
            SocketOptionName::Socket(SocketOption::TYPE) => match fd.kind {
                FdKind::Unix(SocketType::Stream) => SockType::Stream as u32,
                FdKind::Unix(SocketType::SeqPacket) => SockType::SeqPacket as u32,
                _ => SockType::Datagram as u32,
            },
            SocketOptionName::Socket(SocketOption::RCVBUF | SocketOption::SNDBUF) => {
                UNIX_SOCKET_BUFFER_SIZE
            }
            SocketOptionName::Socket(SocketOption::PEERCRED) => {
                if fd.kind == FdKind::Unix(SocketType::Datagram) {
                    return Err(Errno::EOPNOTSUPP);
                }
                match self.unix_name(fd, true) {
                    Err(Errno::ENOTCONN) => {}
                    Err(error) => return Err(error),
                    Ok(_) => return Err(Errno::EOPNOTSUPP),
                }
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
            _ => return Err(Errno::EOPNOTSUPP),
        };
        super::write_to_user::<_, Platform>(value, optval, len)
    }
}

const _: () = assert!(SCM_MAX_FD <= MAX_UNIX_SOCKET_OBJECTS as usize);

/// Returns the most descriptors an `SCM_RIGHTS` message fits in `capacity` control bytes, as
/// Linux's `scm_max_fds`.
pub(super) fn max_received_fds(capacity: usize) -> usize {
    (capacity.saturating_sub(CmsgHdr::LEN) / size_of::<i32>()).min(SCM_MAX_FD)
}

/// Returns the descriptors that the `SCM_RIGHTS` messages among a Unix socket's `control`
/// messages pass, as Linux's `__scm_send`.
pub(super) fn passed_fds(control: &[u8]) -> Result<Vec<GuestFd>, Errno> {
    let mut numbers = Vec::new();
    for message in control_messages(control) {
        let message = message?;
        let Some(SocketControlMessageName::Socket(kind)) = message.name else {
            continue;
        };
        match kind {
            SocketControlMessageType::Rights => {
                let (fds, _) = message.data.as_chunks::<{ size_of::<i32>() }>();
                if numbers.len() + fds.len() > SCM_MAX_FD {
                    return Err(Errno::EINVAL);
                }
                for &fd in fds {
                    numbers
                        .push(GuestFd::try_from(i32::from_ne_bytes(fd)).map_err(|_| Errno::EBADF)?);
                }
            }
            SocketControlMessageType::Credentials => {
                log_unsupported!("SCM_CREDENTIALS control messages");
                return Err(Errno::EINVAL);
            }
        }
    }
    Ok(numbers)
}

/// Writes the `SCM_RIGHTS` message listing `received`'s descriptors to the `capacity` control
/// bytes at `control`, as Linux's `scm_detach_fds`.
///
/// Returns the control bytes used, and whether any descriptors were discarded (`MSG_CTRUNC`).
pub(super) fn write_received_fds<Platform: ShimPlatform>(
    task: &Task<Platform>,
    received: ReceivedFds,
    control: UserPtrMut<u8>,
    capacity: usize,
) -> (usize, bool) {
    // Like Linux, a descriptor whose number cannot be reported is not left installed.
    let close_from = |start: usize| task.rollback_received_fds(&received.installed[start..]);
    let written = received
        .installed
        .iter()
        .enumerate()
        .take_while(|&(index, fd)| {
            let offset = isize::try_from(CmsgHdr::LEN + index * size_of::<i32>())
                .expect("bounded control offset");
            let number = i32::try_from(fd.info.number.0).expect("descriptor numbers fit in i32");
            control
                .write_slice_at_offset::<Platform>(offset, &number.to_ne_bytes())
                .is_some()
        })
        .count();
    let truncated = received.truncated || written < received.installed.len();
    close_from(written);
    if written == 0 {
        return (0, truncated);
    }
    let length = CmsgHdr::LEN + written * size_of::<i32>();
    let header = CmsgHdr {
        cmsg_len: length,
        cmsg_level: SocketOptionLevel::SOCKET as i32,
        cmsg_type: SocketControlMessageType::Rights.into(),
    };
    if control
        .write_slice_at_offset::<Platform>(0, header.as_bytes())
        .is_none()
    {
        close_from(0);
        return (0, true);
    }
    (CmsgHdr::align(length).min(capacity), truncated)
}

/// The socket type of a Unix socket of type `sock_type` for `protocol`.
pub(super) fn socket_type(sock_type: SockType, protocol: u8) -> Result<SocketType, Errno> {
    UnixProtocol::try_from(protocol).map_err(|_| Errno::EPROTONOSUPPORT)?;
    match sock_type {
        SockType::Stream => Ok(SocketType::Stream),
        SockType::Datagram => Ok(SocketType::Datagram),
        SockType::SeqPacket => Ok(SocketType::SeqPacket),
        e => {
            log_unsupported!("Unsupported unix socket type: {:?}", e);
            Err(Errno::ESOCKTNOSUPPORT)
        }
    }
}

fn acting_user<Platform: ShimPlatform>(task: &Task<Platform>) -> FileUser {
    task.fs.borrow().context.read().acting_user()
}

#[cfg(test)]
mod tests {
    use core::time::Duration;

    type TestTask = crate::Task<crate::syscalls::tests::TestPlatform>;

    use alloc::{string::ToString, vec::Vec};
    use litebox::event::Events;
    use litebox_broker_protocol::fd::GuestFd;
    use litebox_common_linux::{
        AddressFamily, AtFlags, ReceiveFlags, SendFlags, SockFlags, SockType, SocketOption,
        SocketOptionName, TimeParam, errno::Errno,
    };

    use super::UnixSocketAddr;
    use crate::{
        UserPtr, UserPtrMut,
        syscalls::{
            net::{SocketAddress, read_sockaddr_from_user},
            tests::init_platform,
        },
    };

    extern crate std;

    fn create_unix_socket(task: &TestTask, ty: SockType, flags: SockFlags) -> GuestFd {
        task.do_socket(AddressFamily::UNIX, ty, flags, 0).unwrap()
    }

    fn create_unix_server_socket(
        task: &TestTask,
        addr: UnixSocketAddr,
        flags: SockFlags,
    ) -> Result<GuestFd, Errno> {
        let raw_server_fd = create_unix_socket(task, SockType::Stream, flags);
        let server_fd = typed_socket(task, raw_server_fd);
        if let Err(error) = task.do_bind(&server_fd, SocketAddress::Unix(addr)) {
            close_socket(task, raw_server_fd);
            return Err(error);
        }
        if let Err(error) = task.do_listen(&server_fd, 1) {
            close_socket(task, raw_server_fd);
            return Err(error);
        }
        Ok(raw_server_fd)
    }

    fn close_socket(task: &TestTask, fd: GuestFd) {
        task.sys_close(i32::try_from(fd.0).unwrap())
            .expect("close socket failed");
    }

    fn typed_socket(task: &TestTask, fd: GuestFd) -> crate::syscalls::net::SocketFd {
        task.files
            .borrow()
            .socket_from_raw(i32::try_from(fd.0).unwrap())
            .unwrap()
    }

    fn ppoll(task: &TestTask, fd: GuestFd, events: Events) {
        let fd = i32::try_from(fd.0).unwrap();
        let mut pollfd = [litebox_common_linux::Pollfd {
            fd,
            events: i16::try_from(events.bits()).unwrap(),
            revents: 0,
        }];

        let n = task
            .sys_ppoll(
                UserPtrMut::from_usize(pollfd.as_mut_ptr() as usize),
                1,
                TimeParam::None,
                None,
                0,
            )
            .expect("ppoll");
        assert!(n != 0);
        assert!(pollfd[0].revents != 0);
    }

    #[test]
    fn test_unix_datagram_socket() {
        let task = init_platform();

        for _ in 0..10 {
            let raw_server_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            let raw_client_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            let server_fd = typed_socket(&task, raw_server_fd);
            let client_fd = typed_socket(&task, raw_client_fd);
            let server_addr =
                SocketAddress::Unix(UnixSocketAddr::Abstract(b"datagram-server".to_vec()));
            let client_addr =
                SocketAddress::Unix(UnixSocketAddr::Abstract(b"datagram-client".to_vec()));
            task.do_bind(&server_fd, server_addr.clone())
                .expect("server bind failed");
            task.do_bind(&client_fd, client_addr.clone())
                .expect("client bind failed");

            // send message from server to client
            let msg1 = "Hello from server";
            let n = task
                .do_sendto(
                    &server_fd,
                    msg1.as_bytes(),
                    SendFlags::empty(),
                    Some(client_addr.clone()),
                )
                .expect("sendto failed");
            assert_eq!(n, msg1.len());

            let mut buf = [0u8; 64];
            let mut source = None;
            let n = task
                .do_recvfrom(
                    &client_fd,
                    &mut buf,
                    ReceiveFlags::empty(),
                    Some(&mut source),
                )
                .expect("recvfrom failed");
            assert_eq!(n, msg1.len());
            assert_eq!(&buf[..n], b"Hello from server");
            assert_eq!(source, Some(server_addr.clone()));

            // send message from client to server
            let msg2 = "Hello from client";
            let n = task
                .do_sendto(
                    &client_fd,
                    msg2.as_bytes(),
                    SendFlags::empty(),
                    Some(server_addr),
                )
                .expect("sendto failed");
            assert_eq!(n, msg2.len());

            let mut buf = [0u8; 64];
            let mut source = None;
            let n = task
                .do_recvfrom(
                    &server_fd,
                    &mut buf,
                    ReceiveFlags::empty(),
                    Some(&mut source),
                )
                .expect("recvfrom failed");
            assert_eq!(n, msg2.len());
            assert_eq!(&buf[..n], b"Hello from client");
            assert_eq!(source, Some(client_addr));

            close_socket(&task, raw_server_fd);
            close_socket(&task, raw_client_fd);
        }
    }

    #[test]
    fn test_unix_stream_socket() {
        let task = init_platform();

        for _ in 0..10 {
            let addr = UnixSocketAddr::Abstract(b"stream-socket".to_vec());
            let raw_server_fd =
                create_unix_server_socket(&task, addr.clone(), SockFlags::empty()).unwrap();
            let raw_client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
            let server_fd = typed_socket(&task, raw_server_fd);
            let client_fd = typed_socket(&task, raw_client_fd);
            task.do_connect(&client_fd, SocketAddress::Unix(addr))
                .unwrap();

            let mut peer_addr = SocketAddress::default();
            let raw_server_conn = task
                .do_accept(&server_fd, Some(&mut peer_addr), SockFlags::empty())
                .unwrap();
            let server_conn = typed_socket(&task, raw_server_conn);
            assert!(matches!(
                peer_addr,
                SocketAddress::Unix(UnixSocketAddr::Unnamed)
            ));
            assert_eq!(
                task.do_sendto(&server_conn, b"", SendFlags::empty(), None)
                    .expect("zero-length sendto failed"),
                0
            );
            let msg1 = "Hello, ";
            let n = task
                .do_sendto(&server_conn, msg1.as_bytes(), SendFlags::empty(), None)
                .expect("sendto failed");
            assert_eq!(n, msg1.len());
            let msg2 = "world!";
            let n = task
                .do_sendto(&server_conn, msg2.as_bytes(), SendFlags::empty(), None)
                .expect("sendto failed");
            assert_eq!(n, msg2.len());

            let mut buf = [0u8; 64];
            let n = task
                .do_recvfrom(&client_fd, &mut buf, ReceiveFlags::PEEK, None)
                .expect("peek failed");
            assert_eq!(n, msg1.len() + msg2.len());
            assert_eq!(&buf[..n], b"Hello, world!");
            let n = task
                .do_recvfrom(&client_fd, &mut buf, ReceiveFlags::empty(), None)
                .expect("recvfrom failed");
            assert_eq!(n, msg1.len() + msg2.len());
            assert_eq!(&buf[..n], b"Hello, world!");

            close_socket(&task, raw_server_fd);
            close_socket(&task, raw_client_fd);
            close_socket(&task, raw_server_conn);
        }
    }

    #[test]
    fn test_unix_stream_socket_refused() {
        let task = init_platform();
        let raw_client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
        let client_fd = typed_socket(&task, raw_client_fd);
        let addr = "/unix_stream_socket_refused.sock";
        let result = task.do_connect(
            &client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        );
        assert_eq!(result.unwrap_err(), Errno::ENOENT);
        close_socket(&task, raw_client_fd);

        let raw_server_fd = create_unix_server_socket(
            &task,
            UnixSocketAddr::Path(addr.to_string()),
            SockFlags::empty(),
        )
        .unwrap();
        let raw_client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
        let client_fd = typed_socket(&task, raw_client_fd);
        let result = task.do_connect(
            &client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        );
        assert!(result.is_ok());

        // close the server socket
        close_socket(&task, raw_server_fd);

        let raw_another_client = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
        let another_client = typed_socket(&task, raw_another_client);
        let result = task.do_connect(
            &another_client,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        );
        assert_eq!(result.unwrap_err(), Errno::ECONNREFUSED);

        close_socket(&task, raw_another_client);
        close_socket(&task, raw_client_fd);

        let addr = "/unix_stream_socket_refused2.sock";
        let raw_server_fd = create_unix_server_socket(
            &task,
            UnixSocketAddr::Path(addr.to_string()),
            SockFlags::empty(),
        )
        .unwrap();
        let raw_client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
        let client_fd = typed_socket(&task, raw_client_fd);

        // remove the sock file
        task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
        let result = task.do_connect(
            &client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
        );
        assert_eq!(result.unwrap_err(), Errno::ENOENT);

        close_socket(&task, raw_server_fd);
        close_socket(&task, raw_client_fd);
        task.sys_unlinkat(-1, "/unix_stream_socket_refused.sock", AtFlags::empty())
            .unwrap();
    }

    fn test_multiple_unix_stream_connections(is_nonblocking: bool) {
        let task = init_platform();
        let addr = UnixSocketAddr::Abstract(b"multi-stream-socket".to_vec());
        let raw_server_fd = create_unix_server_socket(
            &task,
            addr.clone(),
            if is_nonblocking {
                SockFlags::NONBLOCK
            } else {
                SockFlags::empty()
            },
        )
        .unwrap();
        let server_fd = typed_socket(&task, raw_server_fd);

        let client_addr = addr.clone();
        let client = task.spawn_clone_for_test(move |task| {
            let mut client_fds = Vec::new();
            for _ in 0..10 {
                let raw_client_fd = create_unix_socket(
                    &task,
                    SockType::Stream,
                    if is_nonblocking {
                        SockFlags::NONBLOCK
                    } else {
                        SockFlags::empty()
                    },
                );
                let client_fd = typed_socket(&task, raw_client_fd);
                // A listener never polls writable, so a non-blocking connect
                // retries while the backlog is full.
                loop {
                    match task.do_connect(&client_fd, SocketAddress::Unix(client_addr.clone())) {
                        Ok(()) => break,
                        Err(Errno::EAGAIN) if is_nonblocking => std::thread::yield_now(),
                        Err(error) => panic!("connect failed: {error:?}"),
                    }
                }
                client_fds.push((raw_client_fd, client_fd));
            }

            for (i, (_, client_fd)) in client_fds.iter().enumerate() {
                let msg = alloc::format!("message from connection {i}");
                let n = task
                    .do_sendto(client_fd, msg.as_bytes(), SendFlags::empty(), None)
                    .expect("sendto failed");
                assert_eq!(n, msg.len());
            }

            for (raw_client_fd, _) in client_fds {
                close_socket(&task, raw_client_fd);
            }
        });

        let mut raw_server_conn_fds = Vec::new();
        for _ in 0..10 {
            if is_nonblocking {
                ppoll(&task, raw_server_fd, Events::IN);
            }
            let raw_server_conn_fd = task
                .do_accept(
                    &server_fd,
                    None,
                    if is_nonblocking {
                        SockFlags::NONBLOCK
                    } else {
                        SockFlags::empty()
                    },
                )
                .unwrap();
            raw_server_conn_fds.push(raw_server_conn_fd);
        }

        for (i, raw_server_conn_fd) in raw_server_conn_fds.iter().enumerate() {
            let msg = alloc::format!("message from connection {i}");
            let mut buf = [0u8; 64];
            if is_nonblocking {
                ppoll(&task, *raw_server_conn_fd, Events::IN);
            }
            let server_conn_fd = typed_socket(&task, *raw_server_conn_fd);
            let n = task
                .do_recvfrom(&server_conn_fd, &mut buf, ReceiveFlags::empty(), None)
                .expect("recvfrom failed");
            assert_eq!(n, msg.len());
            assert_eq!(&buf[..n], msg.as_bytes());
        }

        for raw_server_conn_fd in raw_server_conn_fds {
            close_socket(&task, raw_server_conn_fd);
        }
        close_socket(&task, raw_server_fd);
        client.join().unwrap();
    }

    #[test]
    fn test_multiple_blocking_unix_stream_connections() {
        test_multiple_unix_stream_connections(false);
    }

    #[test]
    fn test_multiple_non_blocking_unix_stream_connections() {
        test_multiple_unix_stream_connections(true);
    }

    #[test]
    fn test_unix_stream_socket_on_same_addr() {
        let task = init_platform();
        for _ in 0..10 {
            let addr = "/unix_stream_socket_server.sock";

            let raw_server1_fd = create_unix_server_socket(
                &task,
                UnixSocketAddr::Path(addr.to_string()),
                SockFlags::NONBLOCK,
            )
            .unwrap();
            let server1_fd = typed_socket(&task, raw_server1_fd);
            let err = create_unix_server_socket(
                &task,
                UnixSocketAddr::Path(addr.to_string()),
                SockFlags::empty(),
            )
            .unwrap_err();
            assert_eq!(err, Errno::EADDRINUSE);

            // remove the socket file to allow another server to bind to the same address
            task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
            let raw_server2_fd = create_unix_server_socket(
                &task,
                UnixSocketAddr::Path(addr.to_string()),
                SockFlags::NONBLOCK,
            )
            .unwrap();
            let server2_fd = typed_socket(&task, raw_server2_fd);
            let raw_client1_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
            let client1_fd = typed_socket(&task, raw_client1_fd);
            task.do_connect(
                &client1_fd,
                SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
            )
            .unwrap();

            // server one is still alive but cannot accept connections
            let err = task
                .do_accept(&server1_fd, None, SockFlags::empty())
                .unwrap_err();
            assert_eq!(err, Errno::EAGAIN);

            let conn_fd = task
                .do_accept(&server2_fd, None, SockFlags::empty())
                .unwrap();
            close_socket(&task, conn_fd);
            close_socket(&task, raw_client1_fd);

            // close server one and connect again
            close_socket(&task, raw_server1_fd);
            let raw_client2_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
            let client2_fd = typed_socket(&task, raw_client2_fd);
            task.do_connect(
                &client2_fd,
                SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
            )
            .unwrap();
            close_socket(&task, raw_client2_fd);
            close_socket(&task, raw_server2_fd);

            // still fail after we close the server
            let err = create_unix_server_socket(
                &task,
                UnixSocketAddr::Path(addr.to_string()),
                SockFlags::empty(),
            )
            .unwrap_err();
            assert_eq!(err, Errno::EADDRINUSE);

            task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
        }
    }

    #[test]
    fn test_unix_datagram_socket_on_same_addr() {
        let task = init_platform();
        for _ in 0..10 {
            let addr = "/unix_datagram_socket_server.sock";
            let raw_server_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            let server_fd = typed_socket(&task, raw_server_fd);
            task.do_bind(
                &server_fd,
                SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
            )
            .unwrap();

            let raw_server_fd2 = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            let server_fd2 = typed_socket(&task, raw_server_fd2);
            let err = task
                .do_bind(
                    &server_fd2,
                    SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
                )
                .unwrap_err();
            assert_eq!(err, Errno::EADDRINUSE);
            close_socket(&task, raw_server_fd2);

            task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
            let raw_server_fd2 = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
            let server_fd2 = typed_socket(&task, raw_server_fd2);
            task.do_bind(
                &server_fd2,
                SocketAddress::Unix(UnixSocketAddr::Path(addr.to_string())),
            )
            .unwrap();

            close_socket(&task, raw_server_fd);
            close_socket(&task, raw_server_fd2);
            task.sys_unlinkat(-1, addr, AtFlags::empty()).unwrap();
        }
    }

    fn unix_socketpair_bidirectional(ty: SockType, is_nonblocking: bool) {
        let task = init_platform();
        let mut sv_ptr = alloc::vec![0u32; 2];
        let sv_mut_ptr = UserPtrMut::from_usize(sv_ptr.as_mut_ptr() as usize);

        let ty_and_flags = if is_nonblocking {
            SockFlags::NONBLOCK.bits()
        } else {
            0
        } | ty as u32;
        task.sys_socketpair(AddressFamily::UNIX as u32, ty_and_flags, 0, sv_mut_ptr)
            .unwrap();

        let raw_sock1 = GuestFd(sv_ptr[0]);
        let raw_sock2 = GuestFd(sv_ptr[1]);
        let sock1 = typed_socket(&task, raw_sock1);
        let sock2 = typed_socket(&task, raw_sock2);

        // Receive on sock2 (from sock1)
        let receiver2 = task.spawn_clone_for_test(move |task| {
            let mut buf = [0u8; 64];
            if is_nonblocking {
                ppoll(&task, raw_sock2, Events::IN);
            }
            let sock2 = typed_socket(&task, raw_sock2);
            let n = task
                .do_recvfrom(&sock2, &mut buf, ReceiveFlags::empty(), None)
                .expect("recvfrom failed");
            assert_eq!(&buf[..n], b"Message from sock1");
        });

        std::thread::sleep(core::time::Duration::from_millis(100));
        // Send from sock1 to sock2
        let msg1 = "Message from sock1";
        task.do_sendto(&sock1, msg1.as_bytes(), SendFlags::empty(), None)
            .expect("sendto failed");

        let receiver1 = task.spawn_clone_for_test(move |task| {
            // Receive on sock1 (from sock2)
            let mut buf = [0u8; 64];
            if is_nonblocking {
                ppoll(&task, raw_sock1, Events::IN);
            }
            let sock1 = typed_socket(&task, raw_sock1);
            let n = task
                .do_recvfrom(&sock1, &mut buf, ReceiveFlags::empty(), None)
                .expect("recvfrom failed");
            assert_eq!(&buf[..n], b"Message from sock2");
        });

        std::thread::sleep(core::time::Duration::from_millis(100));
        // Send from sock2 to sock1
        let msg2 = "Message from sock2";
        task.do_sendto(&sock2, msg2.as_bytes(), SendFlags::empty(), None)
            .expect("sendto failed");

        receiver2.join().unwrap();
        receiver1.join().unwrap();
        close_socket(&task, raw_sock1);
        close_socket(&task, raw_sock2);
    }

    #[test]
    fn test_unix_socketpair_bidirectional() {
        unix_socketpair_bidirectional(SockType::Stream, false);
        unix_socketpair_bidirectional(SockType::Datagram, false);
        unix_socketpair_bidirectional(SockType::SeqPacket, false);

        unix_socketpair_bidirectional(SockType::Stream, true);
        unix_socketpair_bidirectional(SockType::Datagram, true);
        unix_socketpair_bidirectional(SockType::SeqPacket, true);
    }

    #[test]
    fn unix_paths_may_omit_the_nul_terminator() {
        let parse = |name: &[u8]| {
            let mut address = (AddressFamily::UNIX as u16).to_ne_bytes().to_vec();
            address.extend_from_slice(name);
            read_sockaddr_from_user::<crate::syscalls::tests::TestPlatform>(
                UserPtr::from_ptr(address.as_ptr()),
                address.len(),
            )
        };
        let path = |name: &str| Ok(SocketAddress::Unix(UnixSocketAddr::Path(name.to_string())));
        // `addrlen = SUN_LEN(addr)` excludes the NUL, so the path ends at `addrlen`.
        assert_eq!(parse(b"/sun_len.sock"), path("/sun_len.sock"));
        assert_eq!(parse(b"/sun_len.sock\0ignored"), path("/sun_len.sock"));
        // Linux's `sizeof(((struct sockaddr_un *)0)->sun_path)`.
        let path_max = 108;
        let longest = "a".repeat(path_max);
        assert_eq!(parse(longest.as_bytes()), path(&longest));
        let too_long = "a".repeat(path_max + 1);
        assert_eq!(parse(too_long.as_bytes()), Err(Errno::EINVAL));
    }

    #[test]
    fn unix_datagram_reads_and_vectors_keep_boundaries() {
        use litebox_common_linux::{IoReadVec, IoWriteVec};

        let task = init_platform();
        // Non-blocking, so a split `readv` fails rather than waiting for another datagram.
        let (sender, receiver) = task
            .do_socketpair(
                AddressFamily::UNIX,
                SockType::Datagram,
                SockFlags::NONBLOCK,
                0,
                |_, _| Ok(()),
            )
            .unwrap();
        let sender_fd = i32::try_from(sender.0).unwrap();
        let receiver_fd = i32::try_from(receiver.0).unwrap();

        let (first, second) = (b"ab", b"cdef");
        let write_iovs = [
            IoWriteVec {
                iov_base: UserPtr::from_usize(first.as_ptr().expose_provenance()),
                iov_len: first.len(),
            },
            IoWriteVec {
                iov_base: UserPtr::from_usize(second.as_ptr().expose_provenance()),
                iov_len: second.len(),
            },
        ];
        let write_iovs_ptr = UserPtr::from_usize(write_iovs.as_ptr().expose_provenance());
        assert_eq!(task.sys_writev(sender_fd, write_iovs_ptr, 2), Ok(6));
        assert_eq!(task.sys_writev(sender_fd, write_iovs_ptr, 2), Ok(6));

        let mut short = [0; 3];
        assert_eq!(task.sys_read(receiver_fd, &mut short, None), Ok(3));
        assert_eq!(&short, b"abc");

        let (mut head, mut tail) = ([0; 1], [0; 8]);
        let read_iovs = [
            IoReadVec {
                iov_base: UserPtrMut::from_usize(head.as_mut_ptr().expose_provenance()),
                iov_len: head.len(),
            },
            IoReadVec {
                iov_base: UserPtrMut::from_usize(tail.as_mut_ptr().expose_provenance()),
                iov_len: tail.len(),
            },
        ];
        let read_iovs_ptr = UserPtr::from_usize(read_iovs.as_ptr().expose_provenance());
        assert_eq!(task.sys_readv(receiver_fd, read_iovs_ptr, 2), Ok(6));
        assert_eq!(&head, b"a");
        assert_eq!(&tail[..5], b"bcdef");

        let receiver_typed = typed_socket(&task, receiver);
        assert_eq!(
            task.do_recvfrom(&receiver_typed, &mut short, ReceiveFlags::DONTWAIT, None),
            Err(Errno::EAGAIN)
        );
        close_socket(&task, sender);
        close_socket(&task, receiver);
    }

    #[test]
    fn test_socketpair_race_with_concurrent_close() {
        let task = init_platform();
        task.do_prlimit(
            litebox_common_linux::RlimitResource::NOFILE,
            Some(litebox_common_linux::Rlimit {
                rlim_cur: 4,
                rlim_max: 4,
            }),
        )
        .unwrap();

        let stop = alloc::sync::Arc::new(core::sync::atomic::AtomicBool::new(false));
        let stop_closer = stop.clone();
        let closer = task.spawn_clone_for_test(move |task| {
            while !stop_closer.load(core::sync::atomic::Ordering::Relaxed) {
                let _ = task.sys_close(3);
            }
        });

        for iter in 0..50_000 {
            assert_eq!(
                task.do_socketpair(
                    AddressFamily::UNIX,
                    SockType::Stream,
                    SockFlags::empty(),
                    0,
                    |_, _| Ok(())
                ),
                Err(Errno::EMFILE),
                "failed at iteration {iter}"
            );
        }

        stop.store(true, core::sync::atomic::Ordering::Relaxed);
        closer.join().unwrap();
    }

    fn unix_socket_recv_timeout(ty: SockType) {
        let task = init_platform();
        let (raw_sock1, _raw_sock2) = task
            .do_socketpair(
                AddressFamily::UNIX,
                ty,
                SockFlags::empty(),
                0,
                |_, _| Ok(()),
            )
            .expect("socketpair failed");
        let sock1 = typed_socket(&task, raw_sock1);
        let timeout = Duration::from_millis(200);
        let tv = litebox_common_linux::TimeVal::from(timeout);
        let optval = UserPtr::from_usize((&raw const tv).cast::<u8>() as usize);
        task.do_setsockopt(
            &sock1,
            SocketOptionName::Socket(SocketOption::RCVTIMEO),
            optval,
            core::mem::size_of::<litebox_common_linux::TimeVal>(),
        )
        .expect("Failed to set SO_RCVTIMEO");
        let mut buf = [0u8; 16];
        let start = std::time::Instant::now();
        let err = task
            .do_recvfrom(&sock1, &mut buf, ReceiveFlags::empty(), None)
            .unwrap_err();
        let elapsed = start.elapsed();
        // Linux returns EAGAIN (not ETIMEDOUT) when SO_RCVTIMEO expires on a blocking recv.
        assert_eq!(err, Errno::EAGAIN);
        // Allow a small tolerance (5ms) for timing imprecision
        let tolerance = Duration::from_millis(5);
        assert!(
            elapsed + tolerance >= timeout,
            "elapsed: {elapsed:?} < timeout: {timeout:?} (with {tolerance:?} tolerance)"
        );
    }
    #[test]
    fn test_unix_socket_recv_timeout() {
        unix_socket_recv_timeout(SockType::Stream);
        unix_socket_recv_timeout(SockType::Datagram);
        unix_socket_recv_timeout(SockType::SeqPacket);
    }

    #[test]
    fn unix_message_epipe_does_not_raise_sigpipe() {
        use litebox_common_linux::signal::Signal;

        let task = init_platform();
        // A raised SIGPIPE stays pending, so the stream socket comes last.
        for (ty, raises) in [
            (SockType::Datagram, false),
            (SockType::SeqPacket, false),
            (SockType::Stream, true),
        ] {
            let (sender, receiver) = task
                .do_socketpair(
                    AddressFamily::UNIX,
                    ty,
                    SockFlags::empty(),
                    0,
                    |_, _| Ok(()),
                )
                .unwrap();
            let sender_fd = i32::try_from(sender.0).unwrap();
            task.sys_shutdown(sender_fd, litebox_common_linux::ShutdownHow::Write as i32)
                .unwrap();
            assert_eq!(task.sys_write(sender_fd, b"x", None), Err(Errno::EPIPE));
            let data = b"y";
            assert_eq!(
                task.sys_sendto(
                    sender_fd,
                    UserPtr::from_usize(data.as_ptr().expose_provenance()),
                    data.len(),
                    SendFlags::empty(),
                    None,
                    0,
                ),
                Err(Errno::EPIPE)
            );
            assert_eq!(
                task.pending_signal_set().contains(Signal::SIGPIPE),
                raises,
                "{ty:?}"
            );
            close_socket(&task, sender);
            close_socket(&task, receiver);
        }
    }

    #[test]
    fn unix_addresses_are_truncated_to_the_callers_buffer() {
        let task = init_platform();
        let path = "/unix_truncated_name.sock";
        let raw_fd = create_unix_server_socket(
            &task,
            UnixSocketAddr::Path(path.to_string()),
            SockFlags::empty(),
        )
        .unwrap();
        let fd = i32::try_from(raw_fd.0).unwrap();
        let mut expected = (AddressFamily::UNIX as u16).to_ne_bytes().to_vec();
        expected.extend_from_slice(path.as_bytes());
        expected.push(0);
        let full_length = u32::try_from(expected.len()).unwrap();
        for capacity in [0, 1, 3, full_length] {
            let mut buffer = [0xff_u8; 64];
            let mut length = capacity;
            task.sys_getsockname(
                fd,
                UserPtrMut::from_ptr(buffer.as_mut_ptr()),
                UserPtrMut::from_ptr(&raw mut length),
            )
            .unwrap();
            assert_eq!(length, full_length);
            let copied = capacity as usize;
            assert_eq!(&buffer[..copied], &expected[..copied]);
            assert!(buffer[copied..].iter().all(|&byte| byte == 0xff));
        }
        close_socket(&task, raw_fd);
        task.sys_unlinkat(-1, path, AtFlags::empty()).unwrap();
    }

    #[test]
    fn test_unix_stream_addr() {
        let task = init_platform();
        let server_path = "/unix_stream_sockname.sock";
        let raw_server_fd = create_unix_server_socket(
            &task,
            UnixSocketAddr::Path(server_path.to_string()),
            SockFlags::empty(),
        )
        .unwrap();
        let server_fd = typed_socket(&task, raw_server_fd);

        // Server socket should have its bound address
        let server_addr = task.do_getsockname(&server_fd).unwrap();
        assert_eq!(
            server_addr,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );

        // Create client and connect
        let raw_client_fd = create_unix_socket(&task, SockType::Stream, SockFlags::empty());
        let client_fd = typed_socket(&task, raw_client_fd);

        // Before connect, client should have unnamed address
        let client_addr = task.do_getsockname(&client_fd).unwrap();
        assert!(matches!(
            client_addr,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));
        // Connect client to server
        // Connect client to server
        task.do_connect(
            &client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string())),
        )
        .unwrap();

        // After connect, client's getsockname should still be unnamed
        let client_local_addr = task.do_getsockname(&client_fd).unwrap();
        assert!(matches!(
            client_local_addr,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));

        // Client's getpeername should return server's address
        let client_peer_addr = task.do_getpeername(&client_fd).unwrap();
        assert_eq!(
            client_peer_addr,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );

        // Accept connection on server
        let raw_server_conn = task
            .do_accept(&server_fd, None, SockFlags::empty())
            .unwrap();
        let server_conn = typed_socket(&task, raw_server_conn);

        // Server connection's local address should be the server's bound address
        let server_conn_local = task.do_getsockname(&server_conn).unwrap();
        assert_eq!(
            server_conn_local,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );

        // Server connection's peer address should be unnamed (client didn't bind)
        let server_conn_peer = task.do_getpeername(&server_conn).unwrap();
        assert!(matches!(
            server_conn_peer,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));

        close_socket(&task, raw_client_fd);
        close_socket(&task, raw_server_conn);
        close_socket(&task, raw_server_fd);
        task.sys_unlinkat(-1, server_path, AtFlags::empty())
            .unwrap();
    }

    #[test]
    fn test_unix_datagram_addr() {
        let task = init_platform();
        let server_path = "/unix_datagram_sockname_server.sock";
        let client_path = "/unix_datagram_sockname_client.sock";

        let raw_server_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
        let raw_client_fd = create_unix_socket(&task, SockType::Datagram, SockFlags::empty());
        let server_fd = typed_socket(&task, raw_server_fd);
        let client_fd = typed_socket(&task, raw_client_fd);

        // Before bind, both should have unnamed addresses
        let server_addr = task.do_getsockname(&server_fd).unwrap();
        assert!(matches!(
            server_addr,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));

        let client_addr = task.do_getsockname(&client_fd).unwrap();
        assert!(matches!(
            client_addr,
            SocketAddress::Unix(UnixSocketAddr::Unnamed)
        ));
        // Bind server
        // Bind server
        task.do_bind(
            &server_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string())),
        )
        .unwrap();

        // After bind, server should have its bound address
        let server_local = task.do_getsockname(&server_fd).unwrap();
        assert_eq!(
            server_local,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );
        // Bind client
        // Bind client
        task.do_bind(
            &client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(client_path.to_string())),
        )
        .unwrap();

        // After bind, client should have its bound address
        let client_local = task.do_getsockname(&client_fd).unwrap();
        assert_eq!(
            client_local,
            SocketAddress::Unix(UnixSocketAddr::Path(client_path.to_string()))
        );
        // Connect client to server
        // Connect client to server
        task.do_connect(
            &client_fd,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string())),
        )
        .unwrap();

        // After connect, getsockname should still return client's bound address
        let client_local_after_connect = task.do_getsockname(&client_fd).unwrap();
        assert_eq!(
            client_local_after_connect,
            SocketAddress::Unix(UnixSocketAddr::Path(client_path.to_string()))
        );

        // getpeername should return server's address
        let client_peer = task.do_getpeername(&client_fd).unwrap();
        assert_eq!(
            client_peer,
            SocketAddress::Unix(UnixSocketAddr::Path(server_path.to_string()))
        );

        // Server hasn't connected, so getpeername should fail with ENOTCONN
        let server_peer_result = task.do_getpeername(&server_fd);
        assert_eq!(server_peer_result.unwrap_err(), Errno::ENOTCONN);

        close_socket(&task, raw_server_fd);
        close_socket(&task, raw_client_fd);
        task.sys_unlinkat(-1, server_path, AtFlags::empty())
            .unwrap();
        task.sys_unlinkat(-1, client_path, AtFlags::empty())
            .unwrap();
    }
}
