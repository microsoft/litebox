// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The host network stack under the socket provider.
//!
//! The provider uses a host only through the traits here, which state what
//! it relies on:
//! - [`Host`], a host's family of types;
//! - [`HostErrno`], the host's error codes;
//! - [`HostSocket`], a nonblocking IPv4 TCP or UDP socket;
//! - [`HostPoller`], which watches host sockets for [`Interest`]s, and
//!   [`HostWaiter`] and [`HostEventBuffer`], with which the event thread
//!   collects the [`SocketEvents`] they raise and the poller's wakes.
//!
//! Each host module implements them for its own types, and [`Native`] is the
//! host this build runs on, whose types the provider names through the
//! aliases here. The provider's logic is thus the same on every host. Where
//! a host's own sockets fall short of the contract, its module makes up the
//! difference and documents how.
//!
//! Hosts may differ where the contract is silent, for instance in the error
//! that ends a connection, in how long a refused connect takes to fail, in
//! what data a read shutdown lets arrive, in which ICMP errors a UDP socket
//! reports and whether it merges those that arrive before one is taken, or
//! in whether a UDP socket keeps its source address when it reconnects.
//! The shims above the broker present the guest's own semantics.

use core::fmt;
use core::ops::{BitOr, BitOrAssign};
use std::io::Result as IoResult;
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4};
use std::process::{Child, Command};
use std::time::Duration;

use litebox_broker_core::BrokerError;

use super::direct::RawParts;

#[cfg(any(all(windows, target_arch = "x86_64"), test))]
mod guest_bind_table;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(all(windows, target_arch = "x86_64"))]
mod windows;

/// The host this build runs on.
#[cfg(target_os = "linux")]
pub(crate) type Native = linux::Linux;
/// The host this build runs on.
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) type Native = windows::Windows;

/// The [`Native`] host's error code.
pub(crate) type Errno = <Native as Host>::Errno;
/// The [`Native`] host's socket.
pub(crate) type Socket = <Native as Host>::Socket;
/// The [`Native`] host's poller.
pub(crate) type Poller = <Native as Host>::Poller;
/// The [`Native`] host's waiter.
pub(crate) type Waiter = <Native as Host>::Waiter;
/// The [`Native`] host's event buffer.
pub(crate) type EventBuffer = <Native as Host>::EventBuffer;

/// A host network stack: the types through which the provider uses it.
pub(crate) trait Host {
    type Errno: HostErrno;
    type Socket: HostSocket<Errno = Self::Errno>;
    type Poller: HostPoller<Errno = Self::Errno, Socket = Self::Socket, Waiter = Self::Waiter>;
    type Waiter: HostWaiter<Errno = Self::Errno, EventBuffer = Self::EventBuffer>;
    type EventBuffer: HostEventBuffer;

    /// Starts `command`, a runner, which must inherit no socket that a published port accepts.
    fn spawn(command: &mut Command) -> IoResult<Child>;
}

/// A host error code. Hosts name their errors after POSIX's; these are the
/// ones the provider tells apart.
pub(crate) trait HostErrno:
    Copy + Eq + fmt::Debug + fmt::Display + Send + Sync + 'static
{
    const INTR: Self;
    const AGAIN: Self;
    /// A TCP connect started.
    const INPROGRESS: Self;
    const ALREADY: Self;
    const ISCONN: Self;
    const NOTCONN: Self;
    /// The stream can no longer send. Only a send reports it; elsewhere a
    /// reset is reported as [`Self::CONNRESET`].
    const PIPE: Self;
    const ADDRINUSE: Self;
    const ADDRNOTAVAIL: Self;
    const CONNREFUSED: Self;
    const CONNRESET: Self;
    const CONNABORTED: Self;
    const NETUNREACH: Self;
    const HOSTUNREACH: Self;
    const TIMEDOUT: Self;
    const INVAL: Self;
    /// The host does not support the operation.
    const OPNOTSUPP: Self;

    /// Maps an error that reports the host out of a resource to the broker's.
    fn broker_resource_error(self) -> Option<BrokerError>;

    /// Whether the error reports that the host denied the call: the broker lacks a privilege for
    /// it, or the host's configuration forbids it (e.g., a route that forbids the destination, a
    /// security module, or a filter on the broker's socket calls).
    fn is_denial(self) -> bool;
}

/// A nonblocking IPv4 TCP or UDP host socket.
///
/// # TCP errors
///
/// A receive or send on a pending connect fails with [`HostErrno::AGAIN`],
/// as one that would block does, and one on a connect that failed, with its
/// error not yet taken, reports that error. Neither reports
/// [`HostErrno::PIPE`] or [`HostErrno::CONNRESET`]. Those report, whether to
/// a call or to [`Self::take_error`], the reset of a connection that the
/// peer took part in, which the provider counts as established even if, as
/// in a simultaneous open, it was reset before it was.
///
/// A failed connection reports its error to a call or to
/// [`Self::take_error`], possibly to more than one. The provider records the
/// first report, ends receives after it, and aborts a pending connect that
/// the guest shuts down.
///
/// # UDP errors
///
/// A UDP socket reports ICMP errors only while connected, and only those its
/// datagrams to its peer cause, a port unreachable as
/// [`HostErrno::CONNREFUSED`]. It reports each at most once: a receive that
/// reports one, even a peek, takes it, and so may a send. The rule is the
/// broker's own, whether or not a host's sockets follow it natively. An
/// error that the poller reports on a UDP socket as [`SocketEvents::ERROR`]
/// stays until a call or [`Self::take_error`] takes it, and
/// [`Self::error_pending`] reports it until then.
pub(crate) trait HostSocket: Sized + Send {
    type Errno: HostErrno;

    /// Opens a TCP socket.
    fn tcp() -> Result<Self, Self::Errno>;

    /// Opens a UDP socket.
    fn udp() -> Result<Self, Self::Errno>;

    /// Opens a TCP socket that listens at `address`, asking for room for [`LISTEN_BACKLOG`]
    /// pending connections. While it listens, no later bind at an address that overlaps
    /// `address` takes its port.
    fn tcp_listening(address: SocketAddrV4) -> Result<Self, Self::Errno>;

    /// Listens, asking for room for `backlog` pending connections. The host may cap the backlog.
    /// If the socket already listens, the host may keep the backlog of its first listen.
    ///
    /// A TCP socket that the poller watches stays watched under the same token. If it is watched
    /// for reading, it reports a connection to accept as [`SocketEvents::READABLE`].
    fn listen(&self, backlog: u32) -> Result<(), Self::Errno>;

    /// Accepts a listener's connection and its peer, or fails with [`HostErrno::AGAIN`].
    fn accept(&self) -> Result<(Self, SocketAddrV4), Self::Errno>;

    /// Another descriptor of this socket, sharing its state, such as a listener's queue.
    #[cfg(target_os = "linux")]
    fn duplicate(&self) -> Result<Self, Self::Errno>;

    fn bind(&self, address: SocketAddrV4) -> Result<(), Self::Errno>;

    /// Binds the socket so that no other socket binds its port at an overlapping address: the same
    /// address, or the wildcard address on either side. The socket must not be set to share its
    /// address ([`Self::set_reuse_address`]).
    fn bind_exclusively(&self, address: SocketAddrV4) -> Result<(), Self::Errno>;

    /// Whether this host supports host addressing.
    ///
    /// A host without it keeps the default implementations of the methods that only host
    /// addressing calls: [`Self::bind_as_guest`], [`Self::prepare_guest_connect`],
    /// [`Self::owns_address`], [`Self::disconnect`], [`Self::set_reuse_address`], and
    /// [`Self::reuse_address`] fail with [`HostErrno::OPNOTSUPP`], [`Self::connection_ended`]
    /// reports `false`, and [`Self::release_connection_port`] does nothing.
    const SUPPORTS_HOST_ADDRESSING: bool = false;

    /// Binds a TCP or UDP socket at `address` for a host-addressed guest socket.
    ///
    /// With `reuse_address`, the socket shares the address with other sockets that share theirs.
    /// Among guest sockets, every host applies Linux's rules, natively or not: two binds at the
    /// same port overlap if their addresses are equal or either is the wildcard address. A bind or
    /// a listen conflicts with another socket's overlapping bind unless both sockets share their
    /// addresses and the other one does not listen. Guest sockets are the sockets bound here or
    /// [prepared to connect](Self::prepare_guest_connect), and the connections their listeners
    /// accept. Against other programs' sockets, the host's own rules apply too. A guest socket's
    /// bind or listen also conflicts, by Linux's rules, with another program's socket already
    /// there that the host lists; one whose sharing the host does not report counts as not
    /// sharing its address.
    ///
    /// The bind fails with [`HostErrno::ADDRINUSE`] if it conflicts with another socket's bind. It
    /// fails with [`HostErrno::ADDRNOTAVAIL`] at an exact address that is not the host's own
    /// ([`Self::owns_address`]), even if the host itself would accept the bind. It fails with a
    /// denial ([`HostErrno::is_denial`]) only if the host denies the broker something the bind
    /// needs, such as the privilege to bind at a privileged port.
    ///
    /// Drop a socket that fails to bind: it may be bound even so.
    fn bind_as_guest(
        &self,
        _address: SocketAddrV4,
        _reuse_address: bool,
    ) -> Result<(), Self::Errno> {
        Err(<Self::Errno as HostErrno>::OPNOTSUPP)
    }

    /// Prepares an unbound TCP socket to connect for a host-addressed guest socket. The port that
    /// the connect binds is shared as `reuse_address` in [`Self::bind_as_guest`] says, though the
    /// host may also share it with connections to other destinations either way.
    fn prepare_guest_connect(&self, _reuse_address: bool) -> Result<(), Self::Errno> {
        Err(<Self::Errno as HostErrno>::OPNOTSUPP)
    }

    /// Gets the source address that the host would send to `destination` from, without sending
    /// any traffic. Over a route without a source address of its own, this is the unspecified
    /// address, which the host's own TCP connect over that route uses too.
    ///
    /// Gets `None` if the probe cannot tell, e.g., if no UDP port is free for it. Fails only with
    /// an error that [`HostErrno::broker_resource_error`] maps.
    ///
    /// This is a hint, not an ownership check: policy routing can allow TCP while denying the UDP
    /// route used here.
    fn preferred_source_for(destination: SocketAddrV4) -> Result<Option<Ipv4Addr>, Self::Errno> {
        let hint = || {
            let socket = Self::udp()?;
            loop {
                match socket.connect(destination) {
                    Err(error) if error == <Self::Errno as HostErrno>::INTR => continue,
                    result => result?,
                }
                return socket.local_address();
            }
        };
        match hint() {
            Ok(source) => Ok(Some(*source.ip())),
            Err(error) if error.broker_resource_error().is_some() => Err(error),
            Err(error) => {
                // Without a hint, the caller uses another valid source for an in-memory stream,
                // and never treats a connect as one from the socket to its own address.
                litebox_util_log::debug!("No UDP source hint for {destination}: {error}");
                Ok(None)
            }
        }
    }

    /// Whether `address` is one of the host's own unicast addresses, whatever the host's routes
    /// for a particular flow say.
    fn owns_address(_address: Ipv4Addr) -> Result<bool, Self::Errno> {
        Err(<Self::Errno as HostErrno>::OPNOTSUPP)
    }

    /// Connects to `address`, or starts connecting a TCP socket, which fails
    /// with [`HostErrno::INPROGRESS`].
    fn connect(&self, address: SocketAddrV4) -> Result<(), Self::Errno>;

    /// Returns the socket's local address, which for an unbound socket is
    /// the wildcard address.
    fn local_address(&self) -> Result<SocketAddrV4, Self::Errno>;

    /// Shuts the socket down in the directions `how` names.
    ///
    /// Fails only on a socket that is not connected or whose connection
    /// failed, and then leaves the failure's error to be reported. A read
    /// shutdown discards no queued data: receives return it before they end
    /// the stream.
    fn shutdown(&self, how: Shutdown) -> Result<(), Self::Errno>;

    /// Disconnects a TCP socket, keeping it open, whatever its state. The poller must not watch
    /// the socket.
    ///
    /// A listener stops listening and resets the connections it has not accepted. A connect in
    /// progress stops, without a reset if nothing has come from the peer yet. No error stays
    /// pending.
    ///
    /// A socket that was listening, connecting, or connected releases a port the host chose, but
    /// keeps a port it was bound at explicitly. Its address returns to the one it was bound at: a
    /// socket bound at the wildcard address is at the wildcard again, even if a connect chose an
    /// exact address.
    ///
    /// A host that cannot disconnect a socket in place may close it and bind a new one at the
    /// same address instead. If the host then refuses the bind, e.g. because another socket took
    /// the port meanwhile, the disconnect fails and leaves the socket unbound.
    fn disconnect(&mut self) -> Result<(), Self::Errno> {
        Err(<Self::Errno as HostErrno>::OPNOTSUPP)
    }

    /// Sends `data` with one system call, to `destination` if set, and
    /// returns how many bytes it sent.
    fn send(
        &self,
        data: RawParts<'_>,
        destination: Option<SocketAddrV4>,
    ) -> Result<usize, Self::Errno>;

    /// Sends the datagram `data` to `destination` with one system call from
    /// the source address an unconnected socket would use, and returns how
    /// many bytes it sent.
    fn send_as_unconnected(
        &self,
        data: RawParts<'_>,
        destination: SocketAddrV4,
    ) -> Result<usize, Self::Errno>;

    /// Sends the datagram `data` to `destination` from the local address `source`, or with the
    /// unspecified one from the address the route selects.
    fn send_from(
        &self,
        data: RawParts<'_>,
        destination: SocketAddrV4,
        source: Ipv4Addr,
    ) -> Result<usize, Self::Errno>;

    /// Makes [`Self::peek_destination`] report datagrams that arrive from now on.
    fn report_destinations(&self) -> Result<(), Self::Errno>;

    /// The local address to reply to the head datagram from, usually the one it was sent to; the
    /// unspecified one, for the route to choose, if unknown.
    fn peek_destination(&self) -> Ipv4Addr;

    /// Receives stream data into `output` with one system call.
    ///
    /// A reset that discarded data not yet received is reported as an
    /// error, never as the end of the stream.
    fn receive(&self, output: RawParts<'_>, mode: ReceiveMode) -> Result<usize, Self::Errno>;

    /// Receives the datagram at the head of the socket into `output`,
    /// leaving it queued with `peek`.
    ///
    /// Returns the datagram's full length, even if `output` is shorter, and
    /// its source, if IPv4. May fail with [`HostErrno::AGAIN`] while
    /// datagrams are still queued, which the poller then reports; see
    /// [`Interest::Oneshot`].
    fn receive_datagram(
        &self,
        output: RawParts<'_>,
        peek: bool,
    ) -> Result<(usize, Option<SocketAddrV4>), Self::Errno>;

    /// Discards the datagram or error at the head of a UDP socket.
    ///
    /// Fails with the error it discards, or with [`HostErrno::AGAIN`] if
    /// neither is queued.
    fn discard_datagram(&self) -> Result<(), Self::Errno>;

    /// Returns how many bytes a stream receive could take now.
    fn queued_bytes(&self) -> Result<usize, Self::Errno>;

    /// Reports whether a stream receive would return data or the end of the
    /// stream now, as a poll for ordinary data does; on a listener, whether a
    /// connection is waiting.
    ///
    /// Unlike [`Self::queued_bytes`], which may stop at the urgent mark,
    /// this also sees the ordinary data behind urgent data, which a receive
    /// returns by skipping the urgent byte.
    fn stream_readable(&self) -> Result<bool, Self::Errno>;

    /// Returns the length of the datagram at the head of a UDP socket, or 0
    /// if none is queued.
    #[cfg(test)]
    fn head_datagram_length(&self) -> Result<usize, Self::Errno>;

    /// Takes the socket's pending error, if any. A TCP socket's error is
    /// taken only while [`Self::error_pending`] reports it, so not one the
    /// host records without raising it.
    fn take_error(&self) -> Result<Option<Self::Errno>, Self::Errno>;

    /// Reports whether the socket has a pending error, without taking it. A
    /// failed TCP connection's error is pending while a call or
    /// [`Self::take_error`] would report it.
    fn error_pending(&self) -> Result<bool, Self::Errno>;

    /// Reports whether a TCP connect is still in progress. Once it reports `false`, a connect that
    /// failed has its error pending.
    fn connect_pending(&self) -> Result<bool, Self::Errno>;

    /// Reports whether a TCP socket's established connection is known to have ended, by closing
    /// both ways or by a reset. An ended connection no longer keeps the guest's other connections
    /// off its pair of addresses, though the host may hold the pair until the last acknowledgment
    /// arrives or `TIME_WAIT` ends. A host may also report a connect still in progress as ended. A
    /// host that cannot tell reports `false`.
    fn connection_ended(&self) -> Result<bool, Self::Errno> {
        Ok(false)
    }

    /// Tells the host that a TCP socket's connection ended, by closing both ways, by a reset, or
    /// by another error, while the socket stays open. As on Linux, the socket then stops holding a
    /// port that only the connection held: one that the host chose for the connect, or an accepted
    /// connection's. The connection may still hold the port until it finishes closing. A host that
    /// frees the port by itself does nothing.
    fn release_connection_port(&self) {}

    /// Sets whether a TCP socket sends small segments without delay.
    ///
    /// A new TCP socket takes this option, but a host may refuse it while a
    /// connect is pending or after a connection failed; the provider gives
    /// it to the socket again once it connects.
    fn set_no_delay(&self, value: bool) -> Result<(), Self::Errno>;

    #[cfg(test)]
    fn no_delay(&self) -> Result<bool, Self::Errno>;

    /// Sets whether a TCP socket probes an idle connection.
    ///
    /// A new TCP socket takes this option, but a host may refuse it while a
    /// connect is pending or after a connection failed; the provider gives
    /// it to the socket again once it connects.
    fn set_keep_alive(&self, value: bool) -> Result<(), Self::Errno>;

    #[cfg(test)]
    fn keep_alive(&self) -> Result<bool, Self::Errno>;

    /// Makes closing the socket reset its connection instead of finishing
    /// it.
    fn set_linger_zero(&self) -> Result<(), Self::Errno>;

    /// Sets whether a TCP or UDP socket shares its address with other sockets that share theirs,
    /// with the same meaning as `reuse_address` in [`Self::bind_as_guest`].
    ///
    /// The change applies to the socket's own next bind or listen, and to other guest sockets'
    /// later binds and listens. A host may still let a sharing bind take the port if every socket
    /// there shared it when it bound, even after one of them stopped sharing it.
    fn set_reuse_address(&self, _value: bool) -> Result<(), Self::Errno> {
        Err(<Self::Errno as HostErrno>::OPNOTSUPP)
    }

    /// Reports whether a TCP or UDP socket shares its address, as [`Self::set_reuse_address`] last
    /// set it. A connection that a listener accepted starts with the setting that the listener had
    /// when the host established the connection, or, on some hosts, when the listener accepted it.
    fn reuse_address(&self) -> Result<bool, Self::Errno> {
        Err(<Self::Errno as HostErrno>::OPNOTSUPP)
    }

    fn set_receive_buffer_size(&self, size: usize) -> Result<(), Self::Errno>;

    fn receive_buffer_size(&self) -> Result<usize, Self::Errno>;
}

/// Watches host sockets for [`Interest`]s; its [`HostWaiter`] collects the
/// [`SocketEvents`] they raise.
///
/// A TCP connect in progress is reported [`SocketEvents::WRITABLE`] once it
/// completes, and a TCP socket's only pending error, which the poller
/// reports as [`SocketEvents::ERROR`], is the failure of its connection.
pub(crate) trait HostPoller: Sized + Send + Sync {
    type Errno;
    type Socket;
    type Waiter;

    /// Whether a stream socket watched for [`Interest::Stream`] reports each
    /// arrival of data, even while earlier data is queued. Otherwise it
    /// reports only the first, and the provider polls for the data a peek
    /// waits for.
    const REPORTS_EVERY_ARRIVAL: bool;

    /// Whether a UDP socket watched for neither event reports its errors.
    /// Otherwise the provider watches a UDP socket shut for reading for
    /// reads, discarding what arrives, to see its errors.
    const REPORTS_UNWATCHED_ERRORS: bool;

    /// Creates a poller and the waiter that collects its events.
    fn new() -> IoResult<(Self, Self::Waiter)>;

    /// Watches `socket` for `interest`, reporting its events under `token`.
    fn add(
        &self,
        socket: &mut Self::Socket,
        token: u64,
        interest: Interest,
    ) -> Result<(), Self::Errno>;

    /// Replaces the interest a watched `socket` is watched for.
    fn modify(
        &self,
        socket: &mut Self::Socket,
        token: u64,
        interest: Interest,
    ) -> Result<(), Self::Errno>;

    /// Stops watching `socket` before it closes.
    fn delete(&self, socket: &mut Self::Socket);

    /// Wakes the waiter, which reports an event under [`WAKE_TOKEN`].
    fn wake(&self) -> IoResult<()>;
}

/// Collects a [`HostPoller`]'s events on the event thread.
pub(crate) trait HostWaiter: Send {
    type Errno;
    type EventBuffer;

    /// Waits at most `timeout` for events, and replaces `events` with them.
    ///
    /// A wait consumes the wakes it reports, so each wake after it is
    /// reported by a later wait.
    fn wait(
        &mut self,
        events: &mut Self::EventBuffer,
        timeout: Duration,
    ) -> Result<(), Self::Errno>;
}

/// Room for the events one [`HostWaiter::wait`] reports.
///
/// It need not be `Send`, so the event thread allocates its own.
pub(crate) trait HostEventBuffer: Sized {
    /// Allocates room for `capacity` events, or returns `None` if the
    /// allocation fails.
    fn with_capacity(capacity: usize) -> Option<Self>;

    /// Returns the token and events of each event the last wait reported.
    fn iter(&self) -> impl Iterator<Item = (u64, SocketEvents)> + '_;
}

/// The backlog that [`HostSocket::tcp_listening`] asks for when it opens a listener. The host may
/// cap it, and may keep it whatever backlog the guest's listen later asks for (see
/// [`HostSocket::listen`]).
pub(crate) const LISTEN_BACKLOG: u32 = 128;

/// Poller token reserved for the poller's own wakes.
pub(crate) const WAKE_TOKEN: u64 = 0;

/// The events a host socket raised.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SocketEvents(u8);

impl SocketEvents {
    /// A receive would not block.
    pub(crate) const READABLE: Self = Self(1 << 0);
    /// A send would not block.
    pub(crate) const WRITABLE: Self = Self(1 << 1);
    /// The peer finished sending.
    pub(crate) const READ_CLOSED: Self = Self(1 << 2);
    /// The connection is closed in both directions.
    pub(crate) const HANGUP: Self = Self(1 << 3);
    /// The socket has a pending error.
    pub(crate) const ERROR: Self = Self(1 << 4);

    pub(crate) const fn empty() -> Self {
        Self(0)
    }

    /// Whether every event in `other` is set.
    pub(crate) const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether any event in `other` is set.
    pub(crate) const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    pub(crate) fn remove(&mut self, other: Self) {
        self.0 &= !other.0;
    }
}

impl BitOr for SocketEvents {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitOrAssign for SocketEvents {
    fn bitor_assign(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

/// The events a poller reports for a host socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Interest {
    /// Every change in a stream's readiness, once per change.
    Stream,
    /// Each requested event once present. After reporting one, the socket
    /// need report nothing more until its interest is set again, though it
    /// may still report the other. Setting the interest reports an event
    /// already present as well as one that follows. Errors may be reported
    /// even if neither event is requested.
    Oneshot { read: bool, write: bool },
}

/// How a stream receive treats the data it receives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiveMode {
    /// Dequeue the data.
    Read,
    /// Leave the data queued.
    Peek,
    /// Leave the data queued, asking the host for the whole output.
    PeekAll,
}

impl ReceiveMode {
    /// Whether the data stays queued.
    pub(crate) const fn is_peek(self) -> bool {
        matches!(self, Self::Peek | Self::PeekAll)
    }
}
