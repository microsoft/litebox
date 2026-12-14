// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The Windows host: sockets through socket2 and Winsock, and events from
//! mio, which polls sockets through AFD and wakes through its completion
//! port. Where Winsock falls short of the host contract, the code that makes
//! up the difference says how.

use std::cell::Cell;
use std::ffi::c_void;
use std::fmt;
use std::io::{Error, ErrorKind, Result as IoResult};
use std::mem::offset_of;
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4};
use std::os::windows::io::AsRawSocket;
use std::process::{Child, Command};
use std::ptr::{self, NonNull};
use std::sync::{Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Duration;

use litebox_broker_core::BrokerError;
use litebox_broker_protocol::socket::MAX_UDP_DATAGRAM_SIZE;
use mio::net::{TcpListener, TcpStream, UdpSocket};
use mio::{Poll, Registry, Token, Waker};
use socket2::{Domain, Protocol, SockAddr, SockRef, Type};
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, HANDLE, HANDLE_FLAG_INHERIT, NO_ERROR, SetHandleInformation,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_TIME_WAIT,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, CMSGHDR, FIONREAD, IN_ADDR, IN_ADDR_0, IN_PKTINFO, IP_PKTINFO, IPPROTO_IP,
    LPFN_WSARECVMSG, MSG_BCAST, MSG_MCAST, MSG_PEEK, POLLERR, POLLRDNORM, POLLWRNORM,
    SIO_GET_EXTENSION_FUNCTION_POINTER, SIO_TCP_INFO, SIO_UDP_CONNRESET, SIO_UDP_NETRESET,
    SO_CONNECT_TIME, SO_EXCLUSIVEADDRUSE, SOCKADDR_IN, SOCKET, SOCKET_ERROR, SOL_SOCKET,
    TCP_INFO_v0, TCPSTATE_CLOSED, TCPSTATE_CLOSING, TCPSTATE_LAST_ACK, TCPSTATE_TIME_WAIT,
    WSA_NOT_ENOUGH_MEMORY, WSABUF, WSAEACCES, WSAEADDRINUSE, WSAEADDRNOTAVAIL, WSAEAFNOSUPPORT,
    WSAEALREADY, WSAECONNABORTED, WSAECONNREFUSED, WSAECONNRESET, WSAEHOSTUNREACH, WSAEINPROGRESS,
    WSAEINTR, WSAEINVAL, WSAEISCONN, WSAEMFILE, WSAEMSGSIZE, WSAENETRESET, WSAENETUNREACH,
    WSAENOBUFS, WSAENOTCONN, WSAEOPNOTSUPP, WSAESHUTDOWN, WSAETIMEDOUT, WSAEWOULDBLOCK,
    WSAGetLastError, WSAID_WSARECVMSG, WSAIoctl, WSAMSG, WSAPOLLFD, WSAPoll, WSARecv, WSARecvFrom,
    WSASend, WSASendMsg, WSASendTo, getsockopt, ioctlsocket, setsockopt,
};
use windows_sys::core::GUID;

use super::guest_bind_table::{BindId, GuestBindTable, Transport, overlap};
use super::{
    Host, HostErrno, HostEventBuffer, HostPoller, HostSocket, HostWaiter, Interest, LISTEN_BACKLOG,
    ReceiveMode, SocketEvents, WAKE_TOKEN,
};
use crate::fine_timer::FineTimer;
use crate::socket::direct::{MAX_RAW_PARTS, RawParts};

/// The Windows host.
pub(crate) enum Windows {}

impl Host for Windows {
    type Errno = Errno;
    type Socket = Socket;
    type Poller = Poller;
    type Waiter = Waiter;
    type EventBuffer = EventBuffer;

    fn spawn(command: &mut Command) -> IoResult<Child> {
        let _no_accept = INHERITABLE.write().unwrap_or_else(PoisonError::into_inner);
        command.spawn()
    }
}

/// Held shared from an accept until the accepted socket is non-inheritable (`accept` cannot create
/// it so), and exclusively to start a runner, which would inherit the socket meanwhile.
static INHERITABLE: RwLock<()> = RwLock::new(());

/// The binds of guest sockets, which Winsock alone would not hold to Linux's rules. A thread that
/// holds it must not drop a [`Socket`], whose drop takes it.
static GUEST_BIND_TABLE: Mutex<GuestBindTable> = Mutex::new(GuestBindTable::new());

fn guest_bind_table() -> MutexGuard<'static, GuestBindTable> {
    GUEST_BIND_TABLE
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

/// The length of the longest datagram a UDP socket receives.
const MAX_DATAGRAM_LENGTH: usize = MAX_UDP_DATAGRAM_SIZE as usize;

/// The most errors of sends past a connected socket's peer that a receive
/// drops before it fails with `AGAIN`. Tests use a bound they can exceed
/// within Windows's global limit of about 100 ICMP errors per quarter second.
const MAX_DROPPED_DATAGRAM_ERRORS: usize = if cfg!(test) { 4 } else { 64 };

/// A Winsock error code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Errno(i32);

impl HostErrno for Errno {
    const INTR: Self = Self(WSAEINTR);
    const AGAIN: Self = Self(WSAEWOULDBLOCK);
    /// A TCP connect started, which Winsock reports as [`Self::AGAIN`].
    const INPROGRESS: Self = Self(WSAEINPROGRESS);
    const ALREADY: Self = Self(WSAEALREADY);
    const ISCONN: Self = Self(WSAEISCONN);
    const NOTCONN: Self = Self(WSAENOTCONN);
    const PIPE: Self = Self(WSAESHUTDOWN);
    const ADDRINUSE: Self = Self(WSAEADDRINUSE);
    const ADDRNOTAVAIL: Self = Self(WSAEADDRNOTAVAIL);
    const CONNREFUSED: Self = Self(WSAECONNREFUSED);
    const CONNRESET: Self = Self(WSAECONNRESET);
    const CONNABORTED: Self = Self(WSAECONNABORTED);
    const NETUNREACH: Self = Self(WSAENETUNREACH);
    const HOSTUNREACH: Self = Self(WSAEHOSTUNREACH);
    const TIMEDOUT: Self = Self(WSAETIMEDOUT);
    const INVAL: Self = Self(WSAEINVAL);
    const OPNOTSUPP: Self = Self(WSAEOPNOTSUPP);

    fn broker_resource_error(self) -> Option<BrokerError> {
        match self {
            Self::NOMEM | Self::OUTOFMEMORY => Some(BrokerError::OutOfMemory),
            Self::MFILE | Self::NOBUFS => Some(BrokerError::ResourceExhausted),
            _ => None,
        }
    }

    fn is_denial(self) -> bool {
        self.0 == WSAEACCES
    }
}

impl Errno {
    const NOMEM: Self = Self(WSA_NOT_ENOUGH_MEMORY);
    const NOBUFS: Self = Self(WSAENOBUFS);
    const AFNOSUPPORT: Self = Self(WSAEAFNOSUPPORT);
    const NETRESET: Self = Self(WSAENETRESET);
    /// A datagram is longer than a receive's output.
    const MSGSIZE: Self = Self(WSAEMSGSIZE);
    const MFILE: Self = Self(WSAEMFILE);
    /// `ERROR_OUTOFMEMORY`, which some calls report instead of
    /// [`Self::NOMEM`].
    const OUTOFMEMORY: Self = Self(14);

    /// Returns the error of the calling thread's last failed Winsock call.
    fn last() -> Self {
        // SAFETY: `WSAGetLastError` takes no arguments and only reads the
        // calling thread's last error.
        Self(unsafe { WSAGetLastError() })
    }
}

impl From<Error> for Errno {
    fn from(error: Error) -> Self {
        if let Some(code) = error.raw_os_error() {
            return Self(code);
        }
        match error.kind() {
            ErrorKind::WouldBlock => Self::AGAIN,
            ErrorKind::Interrupted => Self::INTR,
            ErrorKind::OutOfMemory => Self::NOMEM,
            _ => Self::INVAL,
        }
    }
}

impl From<Errno> for Error {
    fn from(error: Errno) -> Self {
        Self::from_raw_os_error(error.0)
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&Error::from_raw_os_error(self.0), formatter)
    }
}

/// A nonblocking, non-inheritable IPv4 host socket.
pub(crate) struct Socket {
    source: Source,
    /// The socket's place among the guest sockets. Dropped after `source`, so that a bind leaves
    /// [`GUEST_BIND_TABLE`] only once Winsock has released its port.
    guest: GuestState,
    /// Whether the poller watches the socket.
    registered: bool,
    /// The read side is shut down. Winsock is not told, because it resets a
    /// connection that receives data after a read shutdown, at once if data
    /// is queued, discarding it.
    read_shutdown: Cell<bool>,
    /// A TCP connect started without completing at once.
    connecting: Cell<bool>,
    /// The peer of a UDP socket's last connect that succeeded. Winsock
    /// reports the destination of a failed reconnect as the peer, though the
    /// socket keeps its old one.
    udp_peer: Cell<Option<SocketAddrV4>>,
    /// Winsock's `WSARecvMsg`, once [`HostSocket::report_destinations`] looked it up.
    receive_message: Cell<LPFN_WSARECVMSG>,
    /// The `SO_REUSEADDR` that [`HostSocket::set_reuse_address`] last set. [`GuestBindTable`] holds
    /// a guest socket to it, while Winsock's own stays on: see [`HostSocket::bind_as_guest`].
    reuse_address: Cell<bool>,
    /// The address of the socket's bind at an explicit port, which [`HostSocket::disconnect`]
    /// makes again.
    explicit_bind: Cell<Option<SocketAddrV4>>,
    /// Whether the guest socket's bind is only its connection's: one that a connect made at a port
    /// the host chose, or an accepted connection's. [`HostSocket::release_connection_port`]
    /// releases it as the connection ends.
    connection_holds_port: Cell<bool>,
}

/// A socket's place among the guest sockets, which [`GUEST_BIND_TABLE`] holds to Linux's
/// rules.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Guest {
    /// Not a guest socket.
    #[default]
    No,
    /// A guest socket with no bind in [`GUEST_BIND_TABLE`].
    Unbound,
    /// A guest socket with the bind `BindId`.
    Bound(BindId),
}

/// A socket's [`Guest`] place, whose bind leaves [`GUEST_BIND_TABLE`] as the socket drops.
#[derive(Default)]
struct GuestState(Cell<Guest>);

impl Drop for GuestState {
    fn drop(&mut self) {
        if let Guest::Bound(id) = self.0.get() {
            guest_bind_table().remove(id);
        }
    }
}

enum Source {
    Tcp(TcpStream),
    Udp(UdpSocket),
    Listener(TcpListener),
}

impl Socket {
    fn new(source: Source) -> Self {
        Self {
            source,
            guest: GuestState::default(),
            registered: false,
            read_shutdown: Cell::new(false),
            connecting: Cell::new(false),
            udp_peer: Cell::new(None),
            receive_message: Cell::new(None),
            reuse_address: Cell::new(false),
            explicit_bind: Cell::new(None),
            connection_holds_port: Cell::new(false),
        }
    }

    /// Binds the socket at `address`, and records a bind at an explicit port.
    fn bind_at(&self, address: SocketAddrV4) -> Result<(), Errno> {
        self.socket().bind(&SockAddr::from(address))?;
        if address.port() != 0 {
            self.explicit_bind.set(Some(address));
        }
        Ok(())
    }

    /// Lets a guest socket bind wherever [`GuestBindTable`] allows, with Winsock's `SO_REUSEADDR`
    /// whether or not the guest shares its address: see [`HostSocket::bind_as_guest`].
    fn share_with_guests(&self) -> Result<(), Errno> {
        Ok(self.socket().set_reuse_address(true)?)
    }

    /// Records where the host bound a guest socket as it connected: at the port it chose for an
    /// unbound socket, and at the source address for one bound at the wildcard address.
    fn record_connect(&self, binds: &mut GuestBindTable) {
        // Best effort: if Winsock does not report the local address, other guest sockets may bind
        // an unbound socket's port, and a bound socket stays at the wildcard address.
        let Ok(local) = self.local_address() else {
            return;
        };
        match self.guest.0.get() {
            Guest::Unbound if local.port() != 0 => {
                let id = binds.insert(self.transport(), local, self.reuse_address.get());
                self.guest.0.set(Guest::Bound(id));
                self.connection_holds_port.set(true);
            }
            // Like Linux, a bound socket keeps the first source address that a connect chose,
            // though Winsock may send from another after a UDP socket connects again.
            Guest::Bound(id) => {
                let bind = binds.get_mut(id);
                if bind.ip.is_unspecified() {
                    bind.ip = *local.ip();
                }
            }
            Guest::No | Guest::Unbound => {}
        }
    }

    fn transport(&self) -> Transport {
        match self.source {
            Source::Tcp(_) | Source::Listener(_) => Transport::Tcp,
            Source::Udp(_) => Transport::Udp,
        }
    }

    fn raw(&self) -> SOCKET {
        match &self.source {
            Source::Tcp(socket) => raw_socket(socket),
            Source::Udp(socket) => raw_socket(socket),
            Source::Listener(socket) => raw_socket(socket),
        }
    }

    fn socket(&self) -> SockRef<'_> {
        match &self.source {
            Source::Tcp(socket) => SockRef::from(socket),
            Source::Udp(socket) => SockRef::from(socket),
            Source::Listener(socket) => SockRef::from(socket),
        }
    }

    fn source_mut(&mut self) -> &mut dyn mio::event::Source {
        match &mut self.source {
            Source::Tcp(socket) => socket,
            Source::Udp(socket) => socket,
            Source::Listener(socket) => socket,
        }
    }

    fn is_tcp(&self) -> bool {
        matches!(self.source, Source::Tcp(_))
    }

    /// Reports whether an ICMP error that Winsock reports from `source`
    /// concerns a destination other than a connected socket's peer, as one
    /// that a send past the peer causes does.
    fn reports_another_destination(&self, source: Option<SocketAddrV4>) -> bool {
        matches!((self.udp_peer(), source), (Some(peer), Some(source)) if peer != source)
    }

    /// Returns a UDP socket's peer, which, unlike Winsock, keeps the one
    /// that a failed reconnect keeps.
    fn udp_peer(&self) -> Option<SocketAddrV4> {
        self.udp_peer.get()
    }

    /// Takes the datagram or ICMP error at the head of a UDP socket.
    fn take_head(&self) -> Result<usize, Errno> {
        let buffers = [WSABUF {
            len: 0,
            buf: NonNull::dangling().as_ptr(),
        }];
        receive_into(self.raw(), &buffers, false, None)
    }

    /// Receives a datagram, returning Winsock's error, and sets `source` to
    /// its source, or an ICMP error's, if IPv4.
    fn receive_datagram_once(
        &self,
        output: RawParts<'_>,
        peek: bool,
        source: &mut Option<SocketAddrV4>,
    ) -> Result<usize, Errno> {
        if output.len() >= MAX_DATAGRAM_LENGTH {
            let (buffers, count) = wsabufs(output)?;
            return receive_into(self.raw(), &buffers[..count], peek, Some(source));
        }
        // Winsock fails a receive into a shorter output rather than
        // truncating the datagram and reporting its length.
        let mut staging = Vec::new();
        staging
            .try_reserve_exact(MAX_DATAGRAM_LENGTH)
            .map_err(|_| Errno::NOMEM)?;
        staging.resize(MAX_DATAGRAM_LENGTH, 0);
        let buffers = [wsabuf(staging.as_mut_ptr(), staging.len())?];
        let received = receive_into(self.raw(), &buffers, peek, Some(source))?;
        output.copy_from_slice(&staging[..received.min(output.len())]);
        Ok(received)
    }

    /// Reports whether Winsock reports a TCP connection failed.
    fn error_polled(&self) -> Result<bool, Errno> {
        // Winsock reports a failed connect only to a poll for data.
        let mut sockets = [WSAPOLLFD {
            fd: self.raw(),
            events: POLLRDNORM | POLLWRNORM,
            revents: 0,
        }];
        // SAFETY: `sockets` outlives the call, which polls without waiting
        // and writes only the entries' `revents`.
        if unsafe { WSAPoll(sockets.as_mut_ptr(), 1, 0) } == SOCKET_ERROR {
            return Err(Errno::last());
        }
        Ok(sockets[0].revents & POLLERR != 0)
    }

    /// Returns the error of a failed TCP connection.
    fn connection_error(&self) -> Result<Errno, Errno> {
        if let Some(error) = self.socket().take_error()? {
            return Ok(stream_error_code(error.into()));
        }
        // Winsock reports a reset to receives rather than in `SO_ERROR`.
        let (buffers, count) = wsabufs(RawParts::EMPTY)?;
        match receive_into(self.raw(), &buffers[..count], true, None) {
            Err(error) if error != Errno::AGAIN => Ok(stream_error_code(error)),
            _ => Ok(Errno::CONNRESET),
        }
    }

    /// Maps the error of a TCP call to the result the host contract has it
    /// report; a receive ends the stream where the contract has it.
    fn stream_error(&self, error: Errno, receiving: bool) -> Result<usize, Errno> {
        match error {
            // A read shutdown ends the stream once the queued data is read.
            Errno::AGAIN if receiving && self.read_shutdown.get() => Ok(0),
            Errno::AGAIN => {
                self.rearm();
                Err(Errno::AGAIN)
            }
            // Winsock fails calls on a pending or failed connect, where the
            // contract has them block or report the failure.
            Errno::NOTCONN if self.connecting.get() => {
                Err(self.take_error()?.unwrap_or(Errno::AGAIN))
            }
            error => Err(stream_error_code(error)),
        }
    }

    /// Has mio report the stream's readiness again, so that the provider
    /// learns of each arrival that follows a read emptying the receive
    /// queue, and of the readiness of a call that would block.
    fn rearm(&self) {
        if let Source::Tcp(stream) = &self.source {
            // `try_io` rearms the socket when its closure would block. Failing
            // to rearm loses events, which the next call that would block
            // rearms again.
            let _ = stream.try_io(|| Err::<(), _>(Error::from(ErrorKind::WouldBlock)));
        }
    }
}

impl HostSocket for Socket {
    type Errno = Errno;

    fn tcp() -> Result<Self, Errno> {
        let socket = open(Type::STREAM, Protocol::TCP)?;
        Ok(Self::new(Source::Tcp(TcpStream::from_std(socket.into()))))
    }

    fn udp() -> Result<Self, Errno> {
        let socket = open(Type::DGRAM, Protocol::UDP)?;
        // The socket reports ICMP errors only while connected, and never a
        // time exceeded, which Winsock would report as a network reset
        // whether connected or not.
        report_icmp_errors(raw_socket(&socket), SIO_UDP_CONNRESET, false)?;
        report_icmp_errors(raw_socket(&socket), SIO_UDP_NETRESET, false)?;
        Ok(Self::new(Source::Udp(UdpSocket::from_std(socket.into()))))
    }

    /// With `SO_EXCLUSIVEADDRUSE`, without which a socket bound to a specific address could share
    /// a wildcard one's port. Connections accepted on the port keep it from being bound again
    /// until they end.
    fn tcp_listening(address: SocketAddrV4) -> Result<Self, Errno> {
        let socket = open(Type::STREAM, Protocol::TCP)?;
        let listener = Self::new(Source::Listener(TcpListener::from_std(socket.into())));
        listener.bind_exclusively(address)?;
        listener.listen(LISTEN_BACKLOG)?;
        Ok(listener)
    }

    /// Winsock keeps a listener's first backlog: listening again succeeds without changing it.
    ///
    /// A stream that listens stays a mio stream, because making it a mio listener would drop its
    /// watch. mio reports a connection to accept on a watched stream as readable, as it does on a
    /// listener, and [`Self::accept`] accepts on either.
    ///
    /// A guest socket starts to listen only where [`GuestBindTable`] allows, and where it conflicts
    /// with no other program's socket ([`conflicts_with_other_programs`]), not even one that bound
    /// the port after the guest socket did. A socket that already listens is not checked again, as
    /// on Linux, where listening again only sets the backlog.
    fn listen(&self, backlog: u32) -> Result<(), Errno> {
        let listen = || {
            Ok(self
                .socket()
                .listen(i32::try_from(backlog).unwrap_or(i32::MAX))?)
        };
        let Guest::Bound(id) = self.guest.0.get() else {
            return listen();
        };
        let mut binds = guest_bind_table();
        if binds.get(id).listening {
            return listen();
        }
        if !binds.admits_listen(id)
            || conflicts_with_other_programs(Transport::Tcp, binds.address(id))?
        {
            return Err(Errno::ADDRINUSE);
        }
        listen()?;
        binds.get_mut(id).listening = true;
        Ok(())
    }

    /// mio's accept rearms the listener when it would block, and `try_io` does the same for a
    /// stream that listens. Unlike `socket`, `accept` cannot make a socket non-inheritable, so
    /// runners would get it if it stayed so.
    ///
    /// The accepted socket takes the listener's [`Self::reuse_address`] as it is accepted, rather
    /// than as the host established the connection. A guest listener's accepted socket is a guest
    /// socket too.
    fn accept(&self) -> Result<(Self, SocketAddrV4), Errno> {
        let accepting = INHERITABLE.read().unwrap_or_else(PoisonError::into_inner);
        let (stream, peer) = match &self.source {
            Source::Listener(listener) => listener.accept()?,
            Source::Tcp(stream) => {
                // Winsock gives the accepted socket the listener's nonblocking mode. mio's own
                // accept relies on this too.
                let (socket, peer) = stream.try_io(|| SockRef::from(stream).accept())?;
                let peer = peer.as_socket().ok_or(Errno::AFNOSUPPORT)?;
                (TcpStream::from_std(socket.into()), peer)
            }
            Source::Udp(_) => return Err(Errno::INVAL),
        };
        let SocketAddr::V4(peer) = peer else {
            return Err(Errno::INVAL);
        };
        let handle = raw_socket(&stream) as HANDLE;
        // SAFETY: The call changes only the flags of the handle that `stream` owns.
        if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) } == 0 {
            return Err(Error::last_os_error().into());
        }
        drop(accepting);
        let accepted = Self::new(Source::Tcp(stream));
        accepted.reuse_address.set(self.reuse_address.get());
        if self.guest.0.get() != Guest::No {
            // Like a connect, an accepted socket keeps its port from other guest sockets until its
            // connection ends, if Winsock reports its local address. A Linux socket does not hold
            // it longer, even for a listener bound at an explicit port.
            let guest = match accepted.local_address() {
                Ok(local) => {
                    accepted.connection_holds_port.set(true);
                    Guest::Bound(guest_bind_table().insert(
                        Transport::Tcp,
                        local,
                        accepted.reuse_address.get(),
                    ))
                }
                Err(_) => Guest::Unbound,
            };
            accepted.guest.0.set(guest);
        }
        Ok((accepted, peer))
    }

    fn bind(&self, address: SocketAddrV4) -> Result<(), Errno> {
        self.bind_at(address)
    }

    fn bind_exclusively(&self, address: SocketAddrV4) -> Result<(), Errno> {
        use_exclusively(self.raw())?;
        self.bind_at(address)
    }

    const SUPPORTS_HOST_ADDRESSING: bool = true;

    /// Winsock alone would not hold guest sockets to Linux's rules: a socket with `SO_REUSEADDR`
    /// may bind a port that another one listens at, and a bind at an exact address may share the
    /// port of one at the wildcard address. So before a guest socket binds or listens,
    /// [`GuestBindTable`] checks it against the other guest sockets, and
    /// [`conflicts_with_other_programs`] against other programs' sockets. The socket then binds
    /// with Winsock's `SO_REUSEADDR`, whether or not it shares its address, so that Winsock allows
    /// whatever the rules allow among guest sockets, even after they change `SO_REUSEADDR`. Other
    /// programs that bind later follow Winsock's rules alone: one that sets `SO_REUSEADDR` can
    /// share a guest socket's port, and so can one that binds at an exact address where a guest
    /// socket is bound at the wildcard address.
    ///
    /// As on Linux, which checks the address first, a bind at an address that the host does not
    /// own fails with [`HostErrno::ADDRNOTAVAIL`] even where the rules refuse it too. Winsock
    /// reports some binds as access denied, though no privilege would allow them: binds that
    /// conflict with a host program's, and binds at ports the host reserves (e.g., for Hyper-V).
    /// Those report [`HostErrno::ADDRINUSE`].
    fn bind_as_guest(&self, address: SocketAddrV4, reuse_address: bool) -> Result<(), Errno> {
        self.reuse_address.set(reuse_address);
        let transport = self.transport();
        let admits = |binds: &GuestBindTable, address| {
            Ok::<_, Errno>(
                binds.admits(transport, address, reuse_address, None)
                    && !conflicts_with_other_programs(transport, address)?,
            )
        };
        let mut binds = guest_bind_table();
        if address.port() != 0 && !admits(&binds, address)? {
            drop(binds);
            let ip = *address.ip();
            if !ip.is_unspecified() && !Self::owns_address(ip)? {
                return Err(Errno::ADDRNOTAVAIL);
            }
            return Err(Errno::ADDRINUSE);
        }
        self.share_with_guests()?;
        match self.bind_at(address) {
            Err(error) if error.is_denial() => return Err(Errno::ADDRINUSE),
            result => result?,
        }
        let bound = self.local_address()?;
        if address.port() == 0 && !admits(&binds, bound)? {
            return Err(Errno::ADDRINUSE);
        }
        let id = binds.insert(transport, bound, reuse_address);
        self.guest.0.set(Guest::Bound(id));
        Ok(())
    }

    /// Sets Winsock's `SO_REUSEADDR` as [`Self::bind_as_guest`] does. The connect then records the
    /// port it binds among the guest sockets.
    fn prepare_guest_connect(&self, reuse_address: bool) -> Result<(), Errno> {
        self.reuse_address.set(reuse_address);
        self.share_with_guests()?;
        self.guest.0.set(Guest::Unbound);
        Ok(())
    }

    /// Winsock binds a socket only at one of the host's own addresses, which include all of
    /// `127.0.0.0/8`.
    fn owns_address(address: Ipv4Addr) -> Result<bool, Errno> {
        if address.is_unspecified() || address.is_multicast() || address.is_broadcast() {
            return Ok(false);
        }
        let probe = open(Type::DGRAM, Protocol::UDP)?;
        match probe.bind(&SockAddr::from(SocketAddrV4::new(address, 0))) {
            Ok(()) => Ok(true),
            Err(error) => match Errno::from(error) {
                Errno::ADDRNOTAVAIL => Ok(false),
                error => Err(error),
            },
        }
    }

    /// Winsock retries a refused TCP connect for about 2 seconds before it
    /// fails, and refuses a connection request once the listener's accept
    /// queue is full.
    fn connect(&self, address: SocketAddrV4) -> Result<(), Errno> {
        if !self.is_tcp() {
            report_icmp_errors(self.raw(), SIO_UDP_CONNRESET, true)?;
        }
        // Held from the connect until the socket's bind is recorded.
        let mut binds = (self.guest.0.get() != Guest::No).then(guest_bind_table);
        match self.socket().connect(&SockAddr::from(address)) {
            Ok(()) => {
                if !self.is_tcp() {
                    self.udp_peer.set(Some(address));
                }
                if let Some(binds) = &mut binds {
                    self.record_connect(binds);
                }
                Ok(())
            }
            Err(error) => match Errno::from(error) {
                Errno::AGAIN if self.is_tcp() => {
                    self.connecting.set(true);
                    if let Some(binds) = &mut binds {
                        self.record_connect(binds);
                    }
                    Err(Errno::INPROGRESS)
                }
                error => {
                    if !self.is_tcp() && self.udp_peer().is_none() {
                        // An unconnected socket reports no ICMP errors, and
                        // a failed connect leaves it unconnected. Best effort:
                        // failing only reports them, and the same call just
                        // succeeded.
                        let _ = report_icmp_errors(self.raw(), SIO_UDP_CONNRESET, false);
                    }
                    Err(error)
                }
            },
        }
    }

    fn local_address(&self) -> Result<SocketAddrV4, Errno> {
        match self.socket().local_addr() {
            Ok(address) => address.as_socket_ipv4().ok_or(Errno::AFNOSUPPORT),
            // Winsock fails on an unbound socket, whose local address is the
            // wildcard.
            Err(error) => match Errno::from(error) {
                Errno::INVAL => Ok(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)),
                error => Err(error),
            },
        }
    }

    fn shutdown(&self, how: Shutdown) -> Result<(), Errno> {
        let socket = self.socket();
        socket.peer_addr()?;
        if how != Shutdown::Read {
            socket.shutdown(Shutdown::Write)?;
        }
        if how != Shutdown::Write {
            self.read_shutdown.set(true);
        }
        Ok(())
    }

    /// Winsock cannot disconnect a socket in place, so this closes the socket and binds a new one
    /// where it was bound at an explicit port, as [`Self::bind_as_guest`] would. The old socket
    /// closes abortively: a connected socket resets its connection, and a listener resets the
    /// connections it did not accept. The new socket keeps only the old one's
    /// [`Self::reuse_address`]; the provider sets the other options again as it connects or
    /// accepts. A guest socket keeps its place among the guest sockets meanwhile.
    ///
    /// A host program may take the port before the new socket binds it.
    fn disconnect(&mut self) -> Result<(), Errno> {
        if self.registered || matches!(self.source, Source::Udp(_)) {
            return Err(Errno::INVAL);
        }
        let socket = open(Type::STREAM, Protocol::TCP)?;
        self.set_linger_zero()?;
        let guest = self.guest.0.get();
        let mut binds = (guest != Guest::No).then(guest_bind_table);
        // Dropping the old socket closes it, which frees its port for the new one.
        self.source = Source::Tcp(TcpStream::from_std(socket.into()));
        self.read_shutdown.set(false);
        self.connecting.set(false);
        self.connection_holds_port.set(false);
        let Some(address) = self.explicit_bind.take() else {
            if let (Guest::Bound(id), Some(binds)) = (guest, &mut binds) {
                binds.remove(id);
                self.guest.0.set(Guest::Unbound);
            }
            return Ok(());
        };
        if let (Guest::Bound(id), Some(binds)) = (guest, &mut binds) {
            let bind = binds.get_mut(id);
            bind.ip = *address.ip();
            bind.listening = false;
        }
        let rebound = self
            .share_with_guests()
            .and_then(|()| self.bind_at(address));
        if rebound.is_err()
            && let (Guest::Bound(id), Some(binds)) = (guest, &mut binds)
        {
            binds.remove(id);
            self.guest.0.set(Guest::Unbound);
        }
        rebound
    }

    /// A UDP send reports an ICMP error only once the event thread has taken
    /// it, so a send right after one arrives can still succeed.
    fn send(&self, data: RawParts<'_>, destination: Option<SocketAddrV4>) -> Result<usize, Errno> {
        let result = send_parts(self.raw(), data, destination);
        if self.is_tcp() {
            result.or_else(|error| self.stream_error(error, false))
        } else {
            result.map_err(datagram_error)
        }
    }

    /// Winsock selects even a connected socket's source for each destination.
    fn send_as_unconnected(
        &self,
        data: RawParts<'_>,
        destination: SocketAddrV4,
    ) -> Result<usize, Errno> {
        self.send(data, Some(destination))
    }

    fn send_from(
        &self,
        data: RawParts<'_>,
        destination: SocketAddrV4,
        source: Ipv4Addr,
    ) -> Result<usize, Errno> {
        if source.is_unspecified() {
            return self.send(data, Some(destination));
        }
        let (mut buffers, count) = wsabufs(data)?;
        let mut address = sockaddr_in(destination);
        let mut control = PacketInfo::new(source);
        let message = WSAMSG {
            name: ptr::from_mut(&mut address).cast(),
            namelen: SOCKADDR_IN_LENGTH,
            lpBuffers: buffers.as_mut_ptr(),
            dwBufferCount: u32::try_from(count).map_err(|_| Errno::INVAL)?,
            Control: wsabuf(ptr::from_mut(&mut control).cast(), size_of::<PacketInfo>())?,
            dwFlags: 0,
        };
        let mut sent = 0_u32;
        // SAFETY: The message refers to `address`, `buffers` and `control`, which outlive the
        // call, as does `sent`; the call is not overlapped. Each of the first `count` buffers
        // covers raw bytes that are readable for the call and that Winsock reads without Rust
        // references to them.
        let result = unsafe {
            WSASendMsg(
                self.raw(),
                &raw const message,
                0,
                &raw mut sent,
                ptr::null_mut(),
                None,
            )
        };
        if result == SOCKET_ERROR {
            return Err(datagram_error(Errno::last()));
        }
        usize::try_from(sent).map_err(|_| Errno::INVAL)
    }

    fn report_destinations(&self) -> Result<(), Errno> {
        let on = 1_u32;
        // SAFETY: `on` outlives the call, which reads only it.
        let set = unsafe {
            setsockopt(
                self.raw(),
                IPPROTO_IP,
                IP_PKTINFO,
                (&raw const on).cast(),
                U32_LENGTH,
            )
        };
        if set == SOCKET_ERROR {
            return Err(Errno::last());
        }
        self.receive_message
            .set(receive_message_function(self.raw()));
        Ok(())
    }

    /// Winsock reports the address a datagram was sent to, from which a reply cannot leave if it
    /// is a broadcast or multicast one.
    fn peek_destination(&self) -> Ipv4Addr {
        let Some(receive_message) = self.receive_message.get() else {
            return Ipv4Addr::UNSPECIFIED;
        };
        let mut byte = 0_u8;
        let mut buffer = WSABUF {
            len: 1,
            buf: &raw mut byte,
        };
        let mut control = PacketInfo::new(Ipv4Addr::UNSPECIFIED);
        let mut message = WSAMSG {
            name: ptr::null_mut(),
            namelen: 0,
            lpBuffers: &raw mut buffer,
            dwBufferCount: 1,
            Control: WSABUF {
                len: PACKET_INFO_LENGTH,
                buf: ptr::from_mut(&mut control).cast(),
            },
            dwFlags: PEEK,
        };
        let mut received = 0_u32;
        // SAFETY: The message refers to `buffer`, which covers `byte`, and to `control`, which
        // outlive the call, as does `received`; the call is not overlapped.
        let result = unsafe {
            receive_message(
                self.raw(),
                &raw mut message,
                &raw mut received,
                ptr::null_mut(),
                None,
            )
        };
        // A datagram longer than the byte fails the peek, which still reports its control data.
        let reported = (result != SOCKET_ERROR || Errno::last() == Errno::MSGSIZE)
            && message.Control.len != 0
            && (control.header.cmsg_level, control.header.cmsg_type) == (IPPROTO_IP, IP_PKTINFO);
        // SAFETY: Every field of the address union is plain bytes, so any value of it is a valid
        // `S_addr`.
        let address = Ipv4Addr::from(unsafe { control.info.ipi_addr.S_un.S_addr }.to_ne_bytes());
        // Not a broadcast's, even to a subnet, or a multicast's.
        if !reported || message.dwFlags & (MSG_BCAST | MSG_MCAST) != 0 || address.is_multicast() {
            return Ipv4Addr::UNSPECIFIED;
        }
        address
    }

    fn receive(&self, output: RawParts<'_>, mode: ReceiveMode) -> Result<usize, Errno> {
        let (buffers, count) = wsabufs(output)?;
        match receive_into(self.raw(), &buffers[..count], mode.is_peek(), None) {
            Ok(received) => {
                if mode == ReceiveMode::Read && received != 0 && self.queued_bytes() == Ok(0) {
                    self.rearm();
                }
                Ok(received)
            }
            Err(error) => self.stream_error(error, true),
        }
    }

    /// An ICMP error it reports, it takes, even with `peek`. Fails with
    /// `AGAIN`, possibly with entries still queued, once it drops
    /// [`MAX_DROPPED_DATAGRAM_ERRORS`] errors of sends past a connected
    /// socket's peer; [`Self::discard_datagram`] empties a queue.
    fn receive_datagram(
        &self,
        output: RawParts<'_>,
        peek: bool,
    ) -> Result<(usize, Option<SocketAddrV4>), Errno> {
        // Bound the work that a flood of ICMP errors causes.
        for _ in 0..MAX_DROPPED_DATAGRAM_ERRORS {
            let mut source = None;
            match self.receive_datagram_once(output, peek, &mut source) {
                Ok(received) => return Ok((received, source)),
                Err(Errno::CONNRESET) => {
                    // A receive takes the error it reports, even a peek.
                    if peek {
                        let _ = self.take_head();
                    }
                    if !self.reports_another_destination(source) {
                        return Err(datagram_error(Errno::CONNRESET));
                    }
                }
                Err(error) => return Err(datagram_error(error)),
            }
        }
        Err(Errno::AGAIN)
    }

    /// Unlike [`Self::receive_datagram`], it discards the errors of sends
    /// past a connected socket's peer one at a time.
    fn discard_datagram(&self) -> Result<(), Errno> {
        match self.take_head() {
            // A receive that does not peek discards a datagram longer than
            // its output.
            Ok(_) | Err(Errno::MSGSIZE) => Ok(()),
            Err(error) => Err(datagram_error(error)),
        }
    }

    fn queued_bytes(&self) -> Result<usize, Errno> {
        let mut queued = 0_u32;
        // SAFETY: `queued` outlives the call, which writes only it.
        if unsafe { ioctlsocket(self.raw(), FIONREAD, &raw mut queued) } == SOCKET_ERROR {
            return Err(Errno::last());
        }
        usize::try_from(queued).map_err(|_| Errno::INVAL)
    }

    fn stream_readable(&self) -> Result<bool, Errno> {
        let mut sockets = [WSAPOLLFD {
            fd: self.raw(),
            events: POLLRDNORM,
            revents: 0,
        }];
        // SAFETY: `sockets` outlives the call, which polls without waiting
        // and writes only the entries' `revents`.
        if unsafe { WSAPoll(sockets.as_mut_ptr(), 1, 0) } == SOCKET_ERROR {
            return Err(Errno::last());
        }
        Ok(sockets[0].revents & POLLRDNORM != 0)
    }

    #[cfg(test)]
    fn head_datagram_length(&self) -> Result<usize, Errno> {
        // On a datagram socket, `FIONREAD` reports every queued datagram.
        match self.receive_datagram_once(RawParts::EMPTY, true, &mut None) {
            Ok(length) => Ok(length),
            Err(Errno::AGAIN) => Ok(0),
            Err(error) => Err(datagram_error(error)),
        }
    }

    /// A failed TCP connection reports its error every time, and Winsock
    /// discards the data not yet received when it resets one.
    fn take_error(&self) -> Result<Option<Errno>, Errno> {
        if !self.is_tcp() {
            return Ok(self
                .socket()
                .take_error()?
                .map(|error| datagram_error(error.into())));
        }
        if !self.error_polled()? {
            return Ok(None);
        }
        self.connection_error().map(Some)
    }

    fn error_pending(&self) -> Result<bool, Errno> {
        if !self.is_tcp() {
            // Winsock queues a UDP socket's ICMP errors among its datagrams,
            // for receives to report, so the poller reports them as readable
            // rather than as an error; see `REPORTS_UNWATCHED_ERRORS`.
            return Ok(false);
        }
        self.error_polled()
    }

    fn connect_pending(&self) -> Result<bool, Errno> {
        if !self.connecting.get() || self.error_pending()? {
            return Ok(false);
        }
        // Winsock reports the peer of a pending connect, so this asks how
        // long the socket has been connected, which is all ones until then.
        let mut seconds = 0_u32;
        let mut length = U32_LENGTH;
        // SAFETY: `seconds` and `length` outlive the call, which writes at
        // most `length` bytes to `seconds` and then writes only `length`.
        let result = unsafe {
            getsockopt(
                self.raw(),
                SOL_SOCKET,
                SO_CONNECT_TIME,
                (&raw mut seconds).cast(),
                &raw mut length,
            )
        };
        if result == SOCKET_ERROR {
            return Err(Errno::last());
        }
        Ok(seconds == u32::MAX)
    }

    /// Winsock reports the connection's state through `SIO_TCP_INFO`, from Windows 10 version 1703
    /// on. It may instead fail the query on a connection that ended.
    ///
    /// The connection ends once both sides have closed it, without waiting for the last
    /// acknowledgment: Winsock raises no event when that arrives.
    fn connection_ended(&self) -> Result<bool, Errno> {
        let version = 0_u32;
        let mut info = TCP_INFO_v0::default();
        let mut returned = 0_u32;
        // SAFETY: `version`, `info`, and `returned` outlive the call, which reads only `version`
        // and writes only `info` and `returned`, and the call is not overlapped.
        let result = unsafe {
            WSAIoctl(
                self.raw(),
                SIO_TCP_INFO,
                ptr::from_ref(&version).cast(),
                VERSION_LENGTH,
                ptr::from_mut(&mut info).cast(),
                TCP_INFO_LENGTH,
                &raw mut returned,
                ptr::null_mut(),
                None,
            )
        };
        if result == SOCKET_ERROR {
            return match Errno::last() {
                Errno::NOTCONN | Errno::CONNRESET | Errno::CONNABORTED => Ok(true),
                error => Err(error),
            };
        }
        Ok(matches!(
            info.State,
            TCPSTATE_CLOSING | TCPSTATE_LAST_ACK | TCPSTATE_TIME_WAIT | TCPSTATE_CLOSED
        ))
    }

    fn release_connection_port(&self) {
        if self.connection_holds_port.take()
            && let Guest::Bound(id) = self.guest.0.get()
        {
            guest_bind_table().remove(id);
            self.guest.0.set(Guest::Unbound);
        }
    }

    fn set_no_delay(&self, value: bool) -> Result<(), Errno> {
        Ok(self.socket().set_tcp_nodelay(value)?)
    }

    #[cfg(test)]
    fn no_delay(&self) -> Result<bool, Errno> {
        Ok(self.socket().tcp_nodelay()?)
    }

    fn set_keep_alive(&self, value: bool) -> Result<(), Errno> {
        Ok(self.socket().set_keepalive(value)?)
    }

    #[cfg(test)]
    fn keep_alive(&self) -> Result<bool, Errno> {
        Ok(self.socket().keepalive()?)
    }

    fn set_linger_zero(&self) -> Result<(), Errno> {
        Ok(self.socket().set_linger(Some(Duration::ZERO))?)
    }

    /// Winsock's own `SO_REUSEADDR` stays on for a guest socket, and [`GuestBindTable`] applies a
    /// change at once among the guest sockets.
    fn set_reuse_address(&self, value: bool) -> Result<(), Errno> {
        self.reuse_address.set(value);
        if let Guest::Bound(id) = self.guest.0.get() {
            guest_bind_table().get_mut(id).reuse_address = value;
        }
        Ok(())
    }

    fn reuse_address(&self) -> Result<bool, Errno> {
        Ok(self.reuse_address.get())
    }

    fn set_receive_buffer_size(&self, size: usize) -> Result<(), Errno> {
        Ok(self.socket().set_recv_buffer_size(size)?)
    }

    fn receive_buffer_size(&self) -> Result<usize, Errno> {
        Ok(self.socket().recv_buffer_size()?)
    }
}

/// Opens a nonblocking, non-inheritable IPv4 socket.
fn open(socket_type: Type, protocol: Protocol) -> Result<socket2::Socket, Errno> {
    let socket = socket2::Socket::new(Domain::IPV4, socket_type, Some(protocol))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

#[allow(clippy::cast_possible_truncation)]
fn raw_socket(socket: &impl AsRawSocket) -> SOCKET {
    // A `SOCKET` is pointer-sized, which on x86_64 holds every raw socket.
    socket.as_raw_socket() as SOCKET
}

/// Keeps every other socket off `socket`'s port, whichever address either binds.
fn use_exclusively(socket: SOCKET) -> Result<(), Errno> {
    let on = 1_u32;
    // SAFETY: `on` outlives the call, which reads only it.
    let set = unsafe {
        setsockopt(
            socket,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&raw const on).cast(),
            U32_LENGTH,
        )
    };
    if set == SOCKET_ERROR {
        return Err(Errno::last());
    }
    Ok(())
}

/// Whether a guest socket's bind or listen at `address` conflicts, by Linux's rules, with another
/// program's IPv4 socket of `transport`: one at `address`'s port, at an overlapping address (an
/// equal one, or the wildcard address if either is). That socket counts as not sharing its address,
/// since the host does not say whether it does. As among guest sockets, a TCP connection in
/// `TIME_WAIT`, or one being deleted, does not hold its port.
///
/// The broker's own sockets are left out: they are guest sockets, which [`GuestBindTable`] covers,
/// and short-lived probes. So are other programs' IPv6 sockets, even dual-stack ones that take IPv4
/// traffic too; their TCP sockets that are bound but neither listen nor connect, which the host's
/// tables do not list; and sockets that they bind or close while the check runs.
fn conflicts_with_other_programs(
    transport: Transport,
    address: SocketAddrV4,
) -> Result<bool, Errno> {
    let broker = std::process::id();
    // A table gives each address in network byte order, and each port in network byte order in
    // the low 16 bits.
    let holds = |ip: u32, port: u32, pid: u32| {
        let [port_high, port_low, ..] = port.to_le_bytes();
        pid != broker
            && u16::from_be_bytes([port_high, port_low]) == address.port()
            && overlap(Ipv4Addr::from(ip.to_ne_bytes()), *address.ip())
    };
    match transport {
        Transport::Tcp => {
            let get = |buffer: &mut [u32]| {
                let (table, mut size) = table_buffer(buffer);
                // SAFETY: `table` is null or points to `size` writable bytes of `buffer`.
                let result = unsafe {
                    GetExtendedTcpTable(
                        table,
                        &raw mut size,
                        0,
                        AF_INET.into(),
                        TCP_TABLE_OWNER_PID_ALL,
                        0,
                    )
                };
                (result, size)
            };
            let holds_row = |row: &[u32]| {
                let field = |offset| table_field(row, offset);
                let ended = matches!(
                    i32::try_from(field(offset_of!(MIB_TCPROW_OWNER_PID, dwState))),
                    Ok(MIB_TCP_STATE_TIME_WAIT | MIB_TCP_STATE_DELETE_TCB)
                );
                !ended
                    && holds(
                        field(offset_of!(MIB_TCPROW_OWNER_PID, dwLocalAddr)),
                        field(offset_of!(MIB_TCPROW_OWNER_PID, dwLocalPort)),
                        field(offset_of!(MIB_TCPROW_OWNER_PID, dwOwningPid)),
                    )
            };
            any_table_row::<MIB_TCPROW_OWNER_PID>(
                get,
                offset_of!(MIB_TCPTABLE_OWNER_PID, table),
                holds_row,
            )
        }
        Transport::Udp => {
            let get = |buffer: &mut [u32]| {
                let (table, mut size) = table_buffer(buffer);
                // SAFETY: As for the TCP table.
                let result = unsafe {
                    GetExtendedUdpTable(
                        table,
                        &raw mut size,
                        0,
                        AF_INET.into(),
                        UDP_TABLE_OWNER_PID,
                        0,
                    )
                };
                (result, size)
            };
            let holds_row = |row: &[u32]| {
                let field = |offset| table_field(row, offset);
                holds(
                    field(offset_of!(MIB_UDPROW_OWNER_PID, dwLocalAddr)),
                    field(offset_of!(MIB_UDPROW_OWNER_PID, dwLocalPort)),
                    field(offset_of!(MIB_UDPROW_OWNER_PID, dwOwningPid)),
                )
            };
            any_table_row::<MIB_UDPROW_OWNER_PID>(
                get,
                offset_of!(MIB_UDPTABLE_OWNER_PID, table),
                holds_row,
            )
        }
    }
}

/// Whether any row of one of the host's socket tables `matches`. `get` copies the table into the
/// buffer it is given, through a function such as `GetExtendedTcpTable`, and returns that
/// function's result and the size it reports. The table counts its rows in its first `u32` and
/// holds them from `rows_offset`. Each row is a `Row`, all of whose fields are `u32`s, and
/// `matches` gets them in order, for [`table_field`] to read.
fn any_table_row<Row>(
    get: impl Fn(&mut [u32]) -> (u32, u32),
    rows_offset: usize,
    matches: impl FnMut(&[u32]) -> bool,
) -> Result<bool, Errno> {
    const {
        assert!(size_of::<Row>() > 0 && size_of::<Row>().is_multiple_of(size_of::<u32>()));
    };
    let mut buffer = Vec::<u32>::new();
    loop {
        match get(&mut buffer) {
            (NO_ERROR, _) => break,
            (ERROR_INSUFFICIENT_BUFFER, size) => {
                // Leaves room for the table to grow before the next call, which would otherwise
                // ask for more again.
                let size = size as usize;
                let len = size.saturating_add(size / 4).div_ceil(size_of::<u32>());
                buffer.clear();
                buffer.try_reserve_exact(len).map_err(|_| Errno::NOMEM)?;
                buffer.resize(len, 0);
            }
            (error, _) => return Err(Errno(i32::try_from(error).unwrap_or(i32::MAX))),
        }
    }
    let Some(&count) = buffer.first() else {
        return Ok(false);
    };
    let count = count as usize;
    let row_length = size_of::<Row>() / size_of::<u32>();
    let rows = buffer
        .get(rows_offset / size_of::<u32>()..)
        .unwrap_or_default();
    if rows.len() / row_length < count {
        return Err(Errno::INVAL);
    }
    Ok(rows.chunks_exact(row_length).take(count).any(matches))
}

/// `buffer` as the table pointer and size in bytes that a function such as `GetExtendedTcpTable`
/// takes: null for an empty buffer.
fn table_buffer(buffer: &mut [u32]) -> (*mut c_void, u32) {
    let size = u32::try_from(size_of_val(buffer)).unwrap_or(u32::MAX);
    let table = if buffer.is_empty() {
        ptr::null_mut()
    } else {
        buffer.as_mut_ptr().cast()
    };
    (table, size)
}

/// The field of a table row at `offset`, as `offset_of!` gives it for the row's type, all of whose
/// fields are `u32`s.
fn table_field(row: &[u32], offset: usize) -> u32 {
    row[offset / size_of::<u32>()]
}

/// Sets whether a UDP socket reports the ICMP errors its datagrams cause
/// that `control` covers: [`SIO_UDP_CONNRESET`] covers port unreachable
/// messages, and [`SIO_UDP_NETRESET`] time exceeded messages.
fn report_icmp_errors(socket: SOCKET, control: u32, report: bool) -> Result<(), Errno> {
    let value = i32::from(report);
    let mut returned = 0_u32;
    // SAFETY: `value` and `returned` outlive the call, which reads only
    // `value` and writes only `returned`, and the call is not overlapped.
    let result = unsafe {
        WSAIoctl(
            socket,
            control,
            ptr::from_ref(&value).cast(),
            I32_LENGTH,
            ptr::null_mut(),
            0,
            &raw mut returned,
            ptr::null_mut(),
            None,
        )
    };
    if result == SOCKET_ERROR {
        return Err(Errno::last());
    }
    Ok(())
}

/// Maps a TCP call's error code to the one the host contract has it report.
const fn stream_error_code(error: Errno) -> Errno {
    match error {
        // Winsock reports a keep-alive failure this way only to a call in
        // progress, which a nonblocking call never is. Later calls see it,
        // and a retransmission timeout, as a reset, which nothing tells
        // apart from one reliably: `SIO_TCP_INFO` counts the timeouts of the
        // connection's whole life, including those it recovered from.
        Errno::NETRESET => Errno::TIMEDOUT,
        // Winsock reports some resets, such as one that follows the peer's
        // end of stream, as an abort.
        Errno::CONNABORTED => Errno::CONNRESET,
        error => error,
    }
}

/// Maps a UDP call's error code to the one the host contract has it report.
const fn datagram_error(error: Errno) -> Errno {
    match error {
        // Winsock reports an ICMP port unreachable as a reset.
        Errno::CONNRESET => Errno::CONNREFUSED,
        error => error,
    }
}

/// Watches host sockets with mio; a [`Waiter`] collects their events.
pub(crate) struct Poller {
    registry: Registry,
    /// Wakes the waiter under [`WAKE_TOKEN`].
    waker: Waker,
}

/// Collects a [`Poller`]'s events on the event thread.
pub(crate) struct Waiter {
    poll: Poll,
    fine_timer: FineTimer,
}

impl HostPoller for Poller {
    type Errno = Errno;
    type Socket = Socket;
    type Waiter = Waiter;

    /// mio reports each kind of readiness once until the socket is rearmed,
    /// so it does not report data that arrives while earlier data is queued.
    const REPORTS_EVERY_ARRIVAL: bool = false;

    /// Winsock queues a UDP socket's ICMP errors among its datagrams, so
    /// only a socket watched for reads reports them.
    const REPORTS_UNWATCHED_ERRORS: bool = false;

    fn new() -> IoResult<(Self, Waiter)> {
        let poll = Poll::new()?;
        let registry = poll.registry().try_clone()?;
        let waker = Waker::new(&registry, Token(token(WAKE_TOKEN)?))?;
        let waiter = Waiter {
            poll,
            fine_timer: FineTimer::new(),
        };
        Ok((Self { registry, waker }, waiter))
    }

    fn add(&self, socket: &mut Socket, token: u64, interest: Interest) -> Result<(), Errno> {
        self.watch(socket, token, interest)
    }

    fn modify(&self, socket: &mut Socket, token: u64, interest: Interest) -> Result<(), Errno> {
        self.watch(socket, token, interest)
    }

    fn delete(&self, socket: &mut Socket) {
        if socket.registered {
            let _ = self.registry.deregister(socket.source_mut());
            socket.registered = false;
        }
    }

    fn wake(&self) -> IoResult<()> {
        self.waker.wake()
    }
}

impl Poller {
    fn watch(&self, socket: &mut Socket, token: u64, interest: Interest) -> Result<(), Errno> {
        let token = Token(self::token(token)?);
        let interest = match interest {
            Interest::Stream
            | Interest::Oneshot {
                read: true,
                write: true,
            } => Some(mio::Interest::READABLE | mio::Interest::WRITABLE),
            Interest::Oneshot { read: true, .. } => Some(mio::Interest::READABLE),
            Interest::Oneshot { write: true, .. } => Some(mio::Interest::WRITABLE),
            // mio cannot watch a socket for nothing, and not watching it
            // keeps errors from raising events, which `Interest::Oneshot`
            // allows.
            Interest::Oneshot { .. } => None,
        };
        let registered = socket.registered;
        let source = socket.source_mut();
        match (interest, registered) {
            (Some(interest), false) => self.registry.register(source, token, interest)?,
            (Some(interest), true) => self.registry.reregister(source, token, interest)?,
            (None, true) => self.registry.deregister(source)?,
            (None, false) => {}
        }
        socket.registered = interest.is_some();
        Ok(())
    }
}

impl HostWaiter for Waiter {
    type Errno = Errno;
    type EventBuffer = EventBuffer;

    /// Each wake is a completion that reporting [`WAKE_TOKEN`] dequeues.
    ///
    /// A [`FineTimer`] keeps the provider's quick retries from stretching to
    /// the default timer resolution.
    fn wait(&mut self, events: &mut EventBuffer, timeout: Duration) -> Result<(), Errno> {
        self.fine_timer.adjust(Some(timeout));
        Ok(self.poll.poll(&mut events.0, Some(timeout))?)
    }
}

/// Room for the events one wait reports.
pub(crate) struct EventBuffer(mio::Events);

impl HostEventBuffer for EventBuffer {
    /// mio aborts if the allocation fails, so this never returns `None`.
    fn with_capacity(capacity: usize) -> Option<Self> {
        Some(Self(mio::Events::with_capacity(capacity)))
    }

    fn iter(&self) -> impl Iterator<Item = (u64, SocketEvents)> + '_ {
        self.0
            .iter()
            .map(|event| (event.token().0 as u64, host_events(event)))
    }
}

fn host_events(event: &mio::event::Event) -> SocketEvents {
    let mut events = SocketEvents::empty();
    if event.is_readable() {
        events |= SocketEvents::READABLE;
    }
    if event.is_writable() {
        events |= SocketEvents::WRITABLE;
    }
    if event.is_read_closed() {
        events |= SocketEvents::READ_CLOSED;
    }
    // mio reports a reset or a failed connect as closing the write side,
    // which the provider takes as a hang-up with an error.
    if event.is_write_closed() {
        events |= SocketEvents::HANGUP | SocketEvents::ERROR;
    }
    if event.is_error() {
        events |= SocketEvents::ERROR;
    }
    events
}

fn token(token: u64) -> Result<usize, Errno> {
    usize::try_from(token).map_err(|_| Errno::INVAL)
}

/// Sends `data` on `socket` with one system call, to `destination` if set,
/// and returns how many bytes it sent.
fn send_parts(
    socket: SOCKET,
    data: RawParts<'_>,
    destination: Option<SocketAddrV4>,
) -> Result<usize, Errno> {
    let (buffers, count) = wsabufs(data)?;
    let count = u32::try_from(count).map_err(|_| Errno::INVAL)?;
    let mut sent = 0_u32;
    let result = if let Some(destination) = destination {
        let address = sockaddr_in(destination);
        // SAFETY: `buffers`, `sent` and `address` outlive the call, which is
        // not overlapped. Each of the first `count` buffers covers raw bytes
        // that are readable for the call and that Winsock reads without Rust
        // references to them.
        unsafe {
            WSASendTo(
                socket,
                buffers.as_ptr(),
                count,
                &raw mut sent,
                0,
                ptr::from_ref(&address).cast(),
                SOCKADDR_IN_LENGTH,
                ptr::null_mut(),
                None,
            )
        }
    } else {
        // SAFETY: `buffers` and `sent` outlive the call, which is not
        // overlapped. Each of the first `count` buffers covers raw bytes that
        // are readable for the call and that Winsock reads without Rust
        // references to them.
        unsafe {
            WSASend(
                socket,
                buffers.as_ptr(),
                count,
                &raw mut sent,
                0,
                ptr::null_mut(),
                None,
            )
        }
    };
    if result == SOCKET_ERROR {
        return Err(Errno::last());
    }
    usize::try_from(sent).map_err(|_| Errno::INVAL)
}

/// Receives into `buffers` from `socket` with one system call, leaving the
/// data queued with `peek`, and returns how many bytes it received.
///
/// With `source`, it also sets that to the source address, if IPv4, which
/// Winsock reports for an ICMP error too.
fn receive_into(
    socket: SOCKET,
    buffers: &[WSABUF],
    peek: bool,
    source: Option<&mut Option<SocketAddrV4>>,
) -> Result<usize, Errno> {
    let count = u32::try_from(buffers.len()).map_err(|_| Errno::INVAL)?;
    let mut flags = if peek { PEEK } else { 0 };
    let mut received = 0_u32;
    let mut address = SOCKADDR_IN {
        sin_family: 0,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 { S_addr: 0 },
        },
        sin_zero: [0; 8],
    };
    let mut address_length = SOCKADDR_IN_LENGTH;
    let result = if source.is_some() {
        // SAFETY: `buffers`, `received`, `flags`, `address` and
        // `address_length` outlive the call, which is not overlapped and
        // writes at most `address_length` bytes of `address`. Each buffer
        // covers raw bytes that are writable for the call and that Winsock
        // fills without Rust references to them.
        unsafe {
            WSARecvFrom(
                socket,
                buffers.as_ptr(),
                count,
                &raw mut received,
                &raw mut flags,
                ptr::from_mut(&mut address).cast(),
                &raw mut address_length,
                ptr::null_mut(),
                None,
            )
        }
    } else {
        // SAFETY: `buffers`, `received` and `flags` outlive the call, which
        // is not overlapped. Each buffer covers raw bytes that are writable
        // for the call and that Winsock fills without Rust references to
        // them.
        unsafe {
            WSARecv(
                socket,
                buffers.as_ptr(),
                count,
                &raw mut received,
                &raw mut flags,
                ptr::null_mut(),
                None,
            )
        }
    };
    let result = if result == SOCKET_ERROR {
        Err(Errno::last())
    } else {
        usize::try_from(received).map_err(|_| Errno::INVAL)
    };
    if let Some(source) = source {
        *source =
            (address_length == SOCKADDR_IN_LENGTH && address.sin_family == AF_INET).then(|| {
                // SAFETY: Every field of the address union is plain bytes, so
                // any value of it is a valid `S_addr`.
                let host = unsafe { address.sin_addr.S_un.S_addr };
                SocketAddrV4::new(
                    Ipv4Addr::from(host.to_ne_bytes()),
                    u16::from_be(address.sin_port),
                )
            });
    }
    result
}

/// An `IP_PKTINFO` control message. Sent, it sets a datagram's source address;
/// received, it reports the address the datagram was sent to.
#[repr(C)]
struct PacketInfo {
    header: CMSGHDR,
    info: IN_PKTINFO,
}

// Winsock finds a control message's data at the aligned end of its header.
const _: () = assert!(
    core::mem::offset_of!(PacketInfo, info)
        == size_of::<CMSGHDR>().next_multiple_of(size_of::<usize>())
);

impl PacketInfo {
    fn new(address: Ipv4Addr) -> Self {
        Self {
            header: CMSGHDR {
                cmsg_len: size_of::<Self>(),
                cmsg_level: IPPROTO_IP,
                cmsg_type: IP_PKTINFO,
            },
            info: IN_PKTINFO {
                ipi_addr: sockaddr_in(SocketAddrV4::new(address, 0)).sin_addr,
                ipi_ifindex: 0,
            },
        }
    }
}

/// Returns Winsock's `WSARecvMsg` for `socket`, which only `WSAIoctl` provides.
fn receive_message_function(socket: SOCKET) -> LPFN_WSARECVMSG {
    let (guid, mut function, mut returned) = (WSAID_WSARECVMSG, None, 0_u32);
    // SAFETY: `guid`, `function` and `returned` outlive the call, which is not overlapped and
    // writes only `function` and `returned`.
    let result = unsafe {
        WSAIoctl(
            socket,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast(),
            GUID_LENGTH,
            (&raw mut function).cast(),
            FUNCTION_LENGTH,
            &raw mut returned,
            ptr::null_mut(),
            None,
        )
    };
    (result != SOCKET_ERROR).then_some(function).flatten()
}

/// Returns a buffer for each of `parts`, or one empty buffer if there are
/// none, followed by empty ones, and how many it filled in.
fn wsabufs(parts: RawParts<'_>) -> Result<([WSABUF; MAX_RAW_PARTS], usize), Errno> {
    let mut buffers = [wsabuf(NonNull::dangling().as_ptr(), 0)?; MAX_RAW_PARTS];
    for (buffer, part) in buffers.iter_mut().zip(parts.parts()) {
        *buffer = wsabuf(part.as_ptr(), part.len())?;
    }
    Ok((buffers, parts.parts().len().max(1)))
}

fn wsabuf(bytes: *mut u8, length: usize) -> Result<WSABUF, Errno> {
    Ok(WSABUF {
        len: u32::try_from(length).map_err(|_| Errno::INVAL)?,
        buf: bytes,
    })
}

#[allow(clippy::cast_sign_loss)]
const PEEK: u32 = MSG_PEEK as u32;

#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
const SOCKADDR_IN_LENGTH: i32 = size_of::<SOCKADDR_IN>() as i32;

#[allow(clippy::cast_possible_truncation)]
const I32_LENGTH: u32 = size_of::<i32>() as u32;

#[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
const U32_LENGTH: i32 = size_of::<u32>() as i32;

/// The length of the version that `SIO_TCP_INFO` takes.
#[allow(clippy::cast_possible_truncation)]
const VERSION_LENGTH: u32 = size_of::<u32>() as u32;

#[allow(clippy::cast_possible_truncation)]
const TCP_INFO_LENGTH: u32 = size_of::<TCP_INFO_v0>() as u32;

#[allow(clippy::cast_possible_truncation)]
const PACKET_INFO_LENGTH: u32 = size_of::<PacketInfo>() as u32;

#[allow(clippy::cast_possible_truncation)]
const GUID_LENGTH: u32 = size_of::<GUID>() as u32;

#[allow(clippy::cast_possible_truncation)]
const FUNCTION_LENGTH: u32 = size_of::<LPFN_WSARECVMSG>() as u32;

fn sockaddr_in(address: SocketAddrV4) -> SOCKADDR_IN {
    SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: address.port().to_be(),
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(address.ip().octets()),
            },
        },
        sin_zero: [0; 8],
    }
}

#[cfg(test)]
mod tests {
    use std::io::{ErrorKind, Read as _, Write as _};
    use std::net::{Ipv4Addr, Shutdown, SocketAddrV4};
    use std::time::{Duration, Instant};

    use socket2::SockRef;

    use super::{
        Errno, EventBuffer, Host as _, HostErrno as _, HostEventBuffer as _, HostPoller as _,
        HostSocket as _, HostWaiter as _, Interest, Poller, ReceiveMode, Socket, Windows,
    };
    use crate::fine_timer::DEFAULT_TIMER_PERIOD;
    use crate::socket::direct::RawParts;
    use dev_test_support::net::refusing_udp_address;
    use litebox_broker_core::BrokerError;
    use litebox_platform::buffer::RawBytes;

    #[test]
    fn resource_errors_map_to_broker_errors() {
        let cases = [
            (Errno::NOMEM, Some(BrokerError::OutOfMemory)),
            (Errno::OUTOFMEMORY, Some(BrokerError::OutOfMemory)),
            (Errno::NOBUFS, Some(BrokerError::ResourceExhausted)),
            (Errno::MFILE, Some(BrokerError::ResourceExhausted)),
            (Errno::CONNRESET, None),
        ];
        for (error, expected) in cases {
            assert_eq!(error.broker_resource_error(), expected, "{error}");
        }
    }

    /// Winsock reports a reset that follows the peer's end of stream, which
    /// discards the data not yet read, as an abort, which is reported as a
    /// reset to whichever call sees it first.
    #[test]
    fn a_reset_after_the_peers_end_of_stream_is_reported_as_a_reset() {
        /// The call that sees the reset first.
        #[derive(Clone, Copy, Debug)]
        enum First {
            Peek,
            Read,
            Send,
            TakeError,
            /// A call that failed as on a pending connect just before the
            /// connection completed and was reset.
            CallBeforeConnect,
        }
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let std::net::SocketAddr::V4(address) = listener.local_addr().unwrap() else {
            unreachable!()
        };
        let mut byte = [0_u8; 1];
        let byte = [RawBytes::from(&mut byte[..])];
        let byte = RawParts::from(&byte);
        let mut data = [0_u8; 8];
        let data = [RawBytes::from(&mut data[..])];
        let data = RawParts::from(&data);
        // Returns a socket whose peer sent 4 bytes, which the socket did not
        // read, and ended its stream, and then reset the connection when the
        // socket sent to it.
        let reset_after_end = || {
            let socket = Socket::tcp().unwrap();
            assert_eq!(socket.connect(address), Err(Errno::INPROGRESS));
            let mut peer = listener.accept().unwrap().0;
            peer.write_all(b"data").unwrap();
            drop(peer);
            let deadline = Instant::now() + Duration::from_secs(5);
            // A zero-length receive returns 0 once data is queued.
            loop {
                match socket.receive(RawParts::EMPTY, ReceiveMode::Read) {
                    Ok(0) => break,
                    Err(Errno::AGAIN) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    result => panic!("{result:?}"),
                }
            }
            loop {
                match socket.send(byte, None) {
                    Ok(1) => break,
                    Err(Errno::AGAIN) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    result => panic!("{result:?}"),
                }
            }
            while socket.error_pending() != Ok(true) {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(1));
            }
            socket
        };

        for first in [
            First::Peek,
            First::Read,
            First::Send,
            First::TakeError,
            First::CallBeforeConnect,
        ] {
            let socket = reset_after_end();
            let reported = match first {
                First::Peek => socket.receive(data, ReceiveMode::Peek).err(),
                First::Read => socket.receive(data, ReceiveMode::Read).err(),
                First::Send => socket.send(byte, None).err(),
                First::TakeError => socket.take_error().unwrap(),
                First::CallBeforeConnect => socket.stream_error(Errno::NOTCONN, false).err(),
            };
            assert_eq!(reported, Some(Errno::CONNRESET), "{first:?}");
        }
    }

    /// A failed reconnect leaves a UDP socket with its peer, whose ICMP
    /// errors it keeps reporting, though Winsock then reports the failed
    /// destination as the peer.
    #[test]
    fn a_failed_reconnect_keeps_the_peers_icmp_errors() {
        let (_refusing, peer) = refusing_udp_address();
        let socket = Socket::udp().unwrap();
        socket.connect(peer).unwrap();
        let unconnectable = std::net::SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 9);
        assert!(socket.connect(unconnectable).is_err());
        assert_eq!(socket.send(RawParts::EMPTY, None), Ok(0));
        let deadline = Instant::now() + Duration::from_secs(30);
        let received = loop {
            match socket.receive_datagram(RawParts::EMPTY, false) {
                Err(Errno::AGAIN) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                received => break received,
            }
        };
        assert_eq!(received, Err(Errno::CONNREFUSED));
    }

    #[test]
    fn timed_waits_end_soon_after_their_timeout() {
        const WAITS: u32 = 20;
        let (_poller, mut waiter) = Poller::new().unwrap();
        let mut events = EventBuffer::with_capacity(1).unwrap();
        let start = Instant::now();
        for _ in 0..WAITS {
            waiter.wait(&mut events, Duration::from_millis(1)).unwrap();
        }
        // At the default timer resolution, each wait takes 15.6ms.
        let elapsed = start.elapsed();
        assert!(elapsed < WAITS * Duration::from_millis(8), "{elapsed:?}");
    }

    /// A wait the default timer resolution barely stretches restores the
    /// resolution a shorter wait raised.
    #[test]
    fn a_long_wait_restores_the_default_timer_resolution() {
        let (_poller, mut waiter) = Poller::new().unwrap();
        let mut events = EventBuffer::with_capacity(1).unwrap();
        waiter.wait(&mut events, Duration::from_millis(1)).unwrap();
        assert!(waiter.fine_timer.is_raised());
        waiter.wait(&mut events, DEFAULT_TIMER_PERIOD).unwrap();
        assert!(!waiter.fine_timer.is_raised());
    }

    fn v4(address: std::net::SocketAddr) -> SocketAddrV4 {
        let std::net::SocketAddr::V4(address) = address else {
            unreachable!()
        };
        address
    }

    /// Returns a port that no socket uses at `ip` now.
    fn unused_port(ip: Ipv4Addr) -> u16 {
        let probe = Socket::tcp().unwrap();
        probe.bind(SocketAddrV4::new(ip, 0)).unwrap();
        probe.local_address().unwrap().port()
    }

    fn wait_until(mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !done() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Returns a socket connected to a peer, and the peer.
    fn connected_pair() -> (Socket, std::net::TcpStream) {
        let server = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let socket = Socket::tcp().unwrap();
        assert_eq!(
            socket.connect(v4(server.local_addr().unwrap())),
            Err(Errno::INPROGRESS)
        );
        let peer = server.accept().unwrap().0;
        wait_until(|| socket.connect_pending() == Ok(false));
        (socket, peer)
    }

    fn assert_reset(peer: &mut std::net::TcpStream) {
        peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let error = peer.read(&mut [0_u8; 1]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionReset, "{error}");
    }

    /// Another program, which holds a TCP listener or a UDP socket at each address it is given
    /// until it drops. Each socket sets `SO_REUSEADDR`, so that Winsock alone would let guest
    /// sockets share its port. The broker leaves its own sockets out of its check of other
    /// programs' sockets, so the program is the test itself, run again in another process, where
    /// [`Self::serve`] holds the sockets.
    struct OtherProgram {
        child: std::process::Child,
        /// Where its sockets are bound, TCP listeners first.
        holds: Vec<SocketAddrV4>,
        /// Kept open so that the program can still report its outcome.
        _output: std::process::ChildStdout,
    }

    impl OtherProgram {
        const SOCKETS_ENV: &str = "LITEBOX_TEST_OTHER_PROGRAM_SOCKETS";
        /// Precedes the addresses the program holds in its output, which may follow the test
        /// harness's own output on the same line.
        const HOLDS: &str = "other program holds:";

        /// Runs the test at the full `path` again as another program, which binds a TCP listener
        /// at each of `tcp` and a UDP socket at each of `udp`, and returns once it holds them.
        fn start(path: &str, tcp: &[SocketAddrV4], udp: &[SocketAddrV4]) -> Self {
            use std::io::BufRead as _;
            use std::process::{Command, Stdio};

            let sockets = tcp
                .iter()
                .map(|address| format!("tcp={address}"))
                .chain(udp.iter().map(|address| format!("udp={address}")))
                .collect::<Vec<_>>()
                .join(" ");
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", path, "--nocapture"])
                .env(Self::SOCKETS_ENV, sockets)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped());
            let mut child = Windows::spawn(&mut command).unwrap();
            let mut output = std::io::BufReader::new(child.stdout.take().unwrap());
            let holds = output.by_ref().lines().find_map(|line| {
                let line = line.unwrap();
                let (_, holds) = line.split_once(Self::HOLDS)?;
                let holds = holds
                    .split_whitespace()
                    .map(|address| address.parse().unwrap());
                Some(holds.collect::<Vec<_>>())
            });
            let mut program = Self {
                child,
                holds: Vec::new(),
                _output: output.into_inner(),
            };
            program.holds =
                holds.unwrap_or_else(|| panic!("{path} ended before it held its sockets"));
            program
        }

        /// Whether the test runs as another program. If so, holds the sockets that
        /// [`Self::start`] asked for until its input closes.
        fn serve() -> bool {
            let Some(sockets) = std::env::var_os(Self::SOCKETS_ENV) else {
                return false;
            };
            let sockets = sockets
                .to_str()
                .unwrap()
                .split_whitespace()
                .map(|socket| {
                    let (transport, address) = socket.split_once('=').unwrap();
                    let address = address.parse::<SocketAddrV4>().unwrap();
                    let socket_type = match transport {
                        "tcp" => socket2::Type::STREAM,
                        "udp" => socket2::Type::DGRAM,
                        _ => unreachable!(),
                    };
                    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket_type, None);
                    let socket = socket.unwrap();
                    socket.set_reuse_address(true).unwrap();
                    socket.bind(&address.into()).unwrap();
                    if socket_type == socket2::Type::STREAM {
                        socket.listen(1).unwrap();
                    }
                    socket
                })
                .collect::<Vec<_>>();
            let holds = sockets
                .iter()
                .map(|socket| {
                    socket
                        .local_addr()
                        .unwrap()
                        .as_socket_ipv4()
                        .unwrap()
                        .to_string()
                })
                .collect::<Vec<_>>();
            println!("\n{} {}", Self::HOLDS, holds.join(" "));
            std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
            drop(sockets);
            true
        }
    }

    impl Drop for OtherProgram {
        fn drop(&mut self) {
            drop(self.child.stdin.take());
            let status = self.child.wait();
            if !std::thread::panicking() {
                assert!(status.unwrap().success(), "the other program failed");
            }
        }
    }

    /// Accepts a connection, waiting for one.
    fn accept(listener: &Socket) -> Socket {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match listener.accept() {
                Err(Errno::AGAIN) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                accepted => break accepted.unwrap().0,
            }
        }
    }

    /// A disconnect resets the connection and binds the socket again where it was bound, keeping
    /// its place among the guest sockets, once the poller stops watching it.
    #[test]
    fn a_disconnect_resets_the_connection_and_keeps_the_bind() {
        let address = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, unused_port(Ipv4Addr::UNSPECIFIED));
        let server = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut socket = Socket::tcp().unwrap();
        socket.bind_as_guest(address, true).unwrap();
        assert_eq!(
            socket.connect(v4(server.local_addr().unwrap())),
            Err(Errno::INPROGRESS)
        );
        let mut peer = server.accept().unwrap().0;
        let (poller, mut waiter) = Poller::new().unwrap();
        let interest = Interest::Oneshot {
            read: true,
            write: false,
        };
        poller.add(&mut socket, 1, interest).unwrap();
        let mut events = EventBuffer::with_capacity(1).unwrap();
        waiter.wait(&mut events, Duration::from_millis(1)).unwrap();
        assert_eq!(socket.disconnect(), Err(Errno::INVAL));
        poller.delete(&mut socket);

        socket.disconnect().unwrap();
        assert_reset(&mut peer);
        assert_eq!(socket.local_address(), Ok(address));
        assert_eq!(socket.reuse_address(), Ok(true));
        assert_eq!(socket.take_error(), Ok(None));
        let other = Socket::tcp().unwrap();
        let loopback = SocketAddrV4::new(Ipv4Addr::LOCALHOST, address.port());
        assert_eq!(other.bind_as_guest(loopback, false), Err(Errno::ADDRINUSE));
    }

    /// A disconnect stops a connect in progress, leaving no error, and releases the port the host
    /// chose for it.
    #[test]
    fn a_disconnect_stops_a_connect_and_releases_the_port_the_host_chose() {
        // A bound socket that does not listen refuses connections, which Winsock retries for
        // about 2 seconds.
        let refusing = Socket::tcp().unwrap();
        refusing
            .bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .unwrap();
        let mut socket = Socket::tcp().unwrap();
        socket.prepare_guest_connect(false).unwrap();
        assert_eq!(
            socket.connect(refusing.local_address().unwrap()),
            Err(Errno::INPROGRESS)
        );
        let chosen = socket.local_address().unwrap();
        let bind = || Socket::tcp().unwrap().bind_as_guest(chosen, false);
        assert_eq!(bind(), Err(Errno::ADDRINUSE));
        socket.disconnect().unwrap();
        assert_eq!(
            socket.local_address(),
            Ok(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
        );
        assert_eq!(socket.connect_pending(), Ok(false));
        assert_eq!(socket.take_error(), Ok(None));
        bind().unwrap();
    }

    /// A disconnect stops a listener, resetting the clients it did not accept, and binds its port
    /// again, keeping its place among the guest sockets, even while connections it accepted stay
    /// open. Closing the accepted socket frees its hold on the port at once, though its connection
    /// is still closing, which Linux would not do yet.
    #[test]
    fn a_disconnect_resets_a_listeners_unaccepted_clients() {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, unused_port(Ipv4Addr::LOCALHOST));
        let mut socket = Socket::tcp().unwrap();
        socket.bind_as_guest(address, false).unwrap();
        socket.listen(1).unwrap();
        let _accepted_client = std::net::TcpStream::connect(address).unwrap();
        let accepted = accept(&socket);
        let mut client = std::net::TcpStream::connect(address).unwrap();
        socket.disconnect().unwrap();
        assert_reset(&mut client);
        assert_eq!(socket.local_address(), Ok(address));
        drop(accepted);
        let bind = || Socket::tcp().unwrap().bind_as_guest(address, true);
        assert_eq!(bind(), Err(Errno::ADDRINUSE));
        socket.set_reuse_address(true).unwrap();
        bind().unwrap();
    }

    /// Guest sockets share a port as they would on Linux, where Winsock alone would let them share
    /// it with a listener, or with a socket that stopped sharing it, and would keep them from
    /// sharing it with a socket that started sharing it after it bound.
    #[test]
    fn guest_sockets_share_a_port_as_on_linux() {
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, unused_port(Ipv4Addr::UNSPECIFIED));
        let wildcard = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, address.port());
        let first = Socket::tcp().unwrap();
        first.bind_as_guest(wildcard, true).unwrap();
        let second = Socket::tcp().unwrap();
        second.bind_as_guest(address, true).unwrap();
        let bind = |reuse_address| Socket::tcp().unwrap().bind_as_guest(address, reuse_address);
        assert_eq!(bind(false), Err(Errno::ADDRINUSE));

        first.listen(1).unwrap();
        assert_eq!(second.listen(1), Err(Errno::ADDRINUSE));
        assert_eq!(bind(true), Err(Errno::ADDRINUSE));
        drop(first);

        second.set_reuse_address(false).unwrap();
        assert_eq!(bind(true), Err(Errno::ADDRINUSE));
        second.set_reuse_address(true).unwrap();
        bind(true).unwrap();
        drop(second);

        let first = Socket::tcp().unwrap();
        first.bind_as_guest(address, false).unwrap();
        assert_eq!(bind(true), Err(Errno::ADDRINUSE));
        first.set_reuse_address(true).unwrap();
        bind(true).unwrap();
    }

    /// As on Linux, a guest socket cannot bind where another program's listener holds the port at
    /// an overlapping address, even if both set `SO_REUSEADDR`, though Winsock alone would let it.
    /// Nor can it bind where another program's UDP socket does, which counts as not sharing its
    /// address even though it sets `SO_REUSEADDR`, since Windows does not say whether it does. It
    /// can bind the port at another exact address.
    #[test]
    fn a_guest_socket_cannot_bind_over_another_program_s_socket() {
        if OtherProgram::serve() {
            return;
        }
        let program = OtherProgram::start(
            "socket::host::windows::tests::a_guest_socket_cannot_bind_over_another_program_s_socket",
            &[
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            ],
            &[SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)],
        );
        let [exact, wildcard, udp] = program.holds[..] else {
            unreachable!()
        };
        let tcp = |ip, port| {
            Socket::tcp()
                .unwrap()
                .bind_as_guest(SocketAddrV4::new(ip, port), true)
        };
        assert_eq!(
            tcp(Ipv4Addr::UNSPECIFIED, exact.port()),
            Err(Errno::ADDRINUSE)
        );
        assert_eq!(
            tcp(Ipv4Addr::LOCALHOST, wildcard.port()),
            Err(Errno::ADDRINUSE)
        );
        tcp(Ipv4Addr::new(127, 0, 0, 2), exact.port()).unwrap();
        let socket = Socket::udp().unwrap();
        let address = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, udp.port());
        assert_eq!(socket.bind_as_guest(address, true), Err(Errno::ADDRINUSE));
    }

    /// As on Linux, a guest socket cannot listen where another program's socket holds the port at
    /// an overlapping address, even one that bound it after the guest socket did, which Winsock
    /// allows.
    #[test]
    fn a_guest_socket_cannot_listen_over_another_program_s_socket() {
        if OtherProgram::serve() {
            return;
        }
        let socket = Socket::tcp().unwrap();
        socket
            .bind_as_guest(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), true)
            .unwrap();
        let port = socket.local_address().unwrap().port();
        let program = OtherProgram::start(
            "socket::host::windows::tests::a_guest_socket_cannot_listen_over_another_program_s_socket",
            &[SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)],
            &[],
        );
        assert_eq!(socket.listen(1), Err(Errno::ADDRINUSE));
        drop(program);
        socket.listen(1).unwrap();
    }

    /// As on Linux, a bind at an address that the host does not own fails with `ADDRNOTAVAIL`,
    /// even if it conflicts with another guest socket's bind too.
    #[test]
    fn a_bind_at_an_address_the_host_does_not_own_fails_as_such() {
        let port = unused_port(Ipv4Addr::UNSPECIFIED);
        let socket = Socket::tcp().unwrap();
        socket
            .bind_as_guest(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port), false)
            .unwrap();
        let other = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), port);
        assert_eq!(
            Socket::tcp().unwrap().bind_as_guest(other, false),
            Err(Errno::ADDRNOTAVAIL)
        );
    }

    /// An accepted socket takes its listener's `SO_REUSEADDR`. As on Linux, it keeps the port from
    /// guest sockets that do not share it after the listener closes, until its connection ends.
    #[test]
    fn an_accepted_socket_is_a_guest_socket_like_its_listener() {
        let listener = Socket::tcp().unwrap();
        listener
            .bind_as_guest(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0), true)
            .unwrap();
        let address = listener.local_address().unwrap();
        listener.listen(1).unwrap();
        let client = std::net::TcpStream::connect(address).unwrap();
        let accepted = accept(&listener);
        assert_eq!(accepted.reuse_address(), Ok(true));
        drop(listener);
        let bind = || Socket::tcp().unwrap().bind_as_guest(address, false);
        assert_eq!(bind(), Err(Errno::ADDRINUSE));

        SockRef::from(&client)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(client);
        wait_until(|| accepted.connection_ended() == Ok(true));
        accepted.release_connection_port();
        bind().unwrap();
    }

    /// As on Linux, a guest socket keeps the port that the host chose for its connect from guest
    /// sockets until the connection ends, but keeps a port it was bound at until it closes.
    #[test]
    fn a_connect_keeps_the_port_the_host_chose_until_the_connection_ends() {
        let server = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let chosen = Socket::tcp().unwrap();
        chosen.prepare_guest_connect(false).unwrap();
        let named = Socket::tcp().unwrap();
        let port = unused_port(Ipv4Addr::UNSPECIFIED);
        named
            .bind_as_guest(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port), false)
            .unwrap();
        let mut peers = Vec::new();
        for socket in [&chosen, &named] {
            assert_eq!(
                socket.connect(v4(server.local_addr().unwrap())),
                Err(Errno::INPROGRESS)
            );
            peers.push(server.accept().unwrap().0);
            wait_until(|| socket.connect_pending() == Ok(false));
        }
        let locals = [
            chosen.local_address().unwrap(),
            named.local_address().unwrap(),
        ];
        let bind = |address| Socket::tcp().unwrap().bind_as_guest(address, false);
        for local in locals {
            assert_eq!(bind(local), Err(Errno::ADDRINUSE));
        }

        for peer in peers {
            SockRef::from(&peer)
                .set_linger(Some(Duration::ZERO))
                .unwrap();
        }
        for socket in [&chosen, &named] {
            wait_until(|| socket.connection_ended() == Ok(true));
            socket.release_connection_port();
        }
        bind(locals[0]).unwrap();
        assert_eq!(bind(locals[1]), Err(Errno::ADDRINUSE));
    }

    #[test]
    fn the_host_owns_its_unicast_addresses() {
        let cases = [
            (Ipv4Addr::LOCALHOST, true),
            (Ipv4Addr::new(127, 0, 0, 2), true),
            (Ipv4Addr::new(192, 0, 2, 1), false),
            (Ipv4Addr::UNSPECIFIED, false),
            (Ipv4Addr::BROADCAST, false),
            (Ipv4Addr::new(224, 0, 0, 1), false),
        ];
        for (address, owned) in cases {
            assert_eq!(Socket::owns_address(address), Ok(owned), "{address}");
        }
    }

    #[test]
    fn a_connection_ends_once_it_closes_both_ways_or_resets() {
        let (socket, peer) = connected_pair();
        assert_eq!(socket.connection_ended(), Ok(false));
        peer.shutdown(Shutdown::Write).unwrap();
        let mut byte = [0_u8; 1];
        let byte = [RawBytes::from(&mut byte[..])];
        wait_until(|| socket.receive(RawParts::from(&byte), ReceiveMode::Peek) == Ok(0));
        assert_eq!(socket.connection_ended(), Ok(false));
        socket.shutdown(Shutdown::Write).unwrap();
        assert_eq!(socket.connection_ended(), Ok(true));

        let (socket, peer) = connected_pair();
        SockRef::from(&peer)
            .set_linger(Some(Duration::ZERO))
            .unwrap();
        drop(peer);
        wait_until(|| socket.connection_ended() == Ok(true));
    }
}
