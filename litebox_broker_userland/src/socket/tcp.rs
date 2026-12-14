// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! TCP socket state and transport-specific helpers.

use std::collections::{HashMap, VecDeque};
use std::io::{Error, Result as IoResult};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use litebox_broker_core::socket::GUEST_IPV4_ADDRESS;
use litebox_broker_core::socket::stream::{StreamEnd, StreamError, stream_pair};
use litebox_broker_core::socket::{
    GuestSocketBinding, GuestSourceLease, PlatformConnectError, PlatformSocketStatus,
    SocketAddressing, SocketEgressVerdict, host_socket_destination, is_internal_socket_address,
    normalize_socket_destination,
};
use litebox_broker_core::{BrokerError, ProcessKey, Result as BrokerResult};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::socket::{
    MAX_SOCKET_PEEK_SIZE, MAX_SOCKET_TRANSFER_SIZE, ReceiveFlags, ShutdownMode,
    SocketConnectionStatus, SocketError, SocketOptionName, SocketOptionValue, SocketOutcome,
};
use litebox_platform::buffer::RawBytes;

use crate::publish::{Protocol, Publish};

use super::direct::RawParts;
use super::host::{
    Errno, HostErrno as _, HostPoller as _, HostSocket as _, Interest, Poller, ReceiveMode, Socket,
    SocketEvents,
};
use super::{
    HookPoint, SocketEntry, SocketInbox, SocketKind, SocketState, SocketTransportState, Topology,
    UserlandSocket, broker_error_from_errno, host_addressed_error_from_errno, lock,
    rejected_from_errno, republish_own_readiness, reserve_published, set_own_readiness,
    socket_error_from_errno, socket_operation_error_from_errno, zeroed_vec,
};

pub(super) struct AcceptedEndpoints {
    pub(super) local_address: SocketAddrV4,
    pub(super) guest_source_lease: GuestSourceLease,
    pub(super) original_destination: Option<SocketAddrV4>,
}

pub(super) enum ReceiveOutcome {
    /// Bytes received into the start of the output.
    Received(usize),
    EndOfStream,
    Failed(SocketError),
}

impl ReceiveOutcome {
    /// Returns how many bytes the receive copied into its output.
    pub(super) fn received(&self) -> usize {
        match self {
            Self::Received(received) => *received,
            Self::EndOfStream | Self::Failed(_) => 0,
        }
    }
}

/// Bytes a multi-window peek read at offset zero, served to its later windows.
struct PeekCache {
    requested_length: usize,
    data: Vec<u8>,
}

/// How long the data of a `MSG_PEEK | MSG_WAITALL` peek is watched for after
/// the peek last waited. Its waiters are then woken, and a peek still waiting
/// retries, so only a peek that no one waits for any longer, such as one
/// whose guest thread exited, stops being watched.
pub(super) const PEEK_WAITALL_INTEREST: Duration = Duration::from_secs(1);

/// Marks the event tokens of published ports' host sockets that no guest listener holds; the
/// rest of the token is the rule's index. Socket IDs stay below it.
pub(super) const PUBLISHED_EVENT_TOKEN_FLAG: u64 = 1 << 62;

/// The bit that marks the event token of a host-addressed listener's host socket. The rest of the
/// token is the socket's ID, which is always below this bit.
///
/// The host socket is watched before it listens, so that a failed watch leaves no listener to
/// undo. As a result, the poller can report events from before the listen, such as a hang-up. If
/// the listen fails, it can even deliver them after the socket has gone on to connect. The marked
/// token lets event handling recognize these stale events and ignore them.
pub(super) const LISTENER_EVENT_TOKEN_FLAG: u64 = 1 << 61;

/// Most clients that one accept or one event of an idle host socket resets or finds reset.
const MAX_RESETS_AT_ONCE: usize = 64;

/// How many times a host-addressed bind at port 0 retries with a new port that the host chooses.
/// It retries when another socket takes the chosen port before the bind does.
const MAX_PORT_CHOICES: usize = 8;

/// The data that waiting `MSG_PEEK | MSG_WAITALL` peeks need.
#[derive(Clone, Copy)]
pub(super) struct PeekWaitAll {
    /// The queued bytes the peeks need before their waiters are woken.
    length: usize,
    /// When a peek last waited.
    since: Instant,
}

/// Retains an error's source so a guest reset remains distinguishable from an
/// independent socket `ConnectionReset` even though both have the same public value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TcpPendingError {
    Socket(SocketError),
    GuestReset,
}

impl TcpPendingError {
    pub(super) fn error(self) -> SocketError {
        match self {
            Self::Socket(error) => error,
            Self::GuestReset => SocketError::ConnectionReset,
        }
    }
}

#[derive(Default)]
pub(super) struct TcpPendingErrors {
    current: Option<TcpPendingError>,
    next: Option<TcpPendingError>,
}

impl TcpPendingErrors {
    pub(super) fn append(&mut self, error: TcpPendingError) {
        if error == TcpPendingError::GuestReset && self.contains_guest_reset() {
            return;
        }
        if self.current.is_none() {
            self.current = Some(error);
        } else if self.next.is_none() {
            self.next = Some(error);
        }
    }

    pub(super) fn take(&mut self) -> Option<TcpPendingError> {
        let error = self.current.take();
        self.current = self.next.take();
        error
    }

    pub(super) fn contains_guest_reset(&self) -> bool {
        matches!(self.current, Some(TcpPendingError::GuestReset))
            || matches!(self.next, Some(TcpPendingError::GuestReset))
    }

    pub(super) fn remove_guest_reset(&mut self) {
        if matches!(self.next, Some(TcpPendingError::GuestReset)) {
            self.next = None;
        } else if matches!(self.current, Some(TcpPendingError::GuestReset)) {
            self.take();
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.current.is_none()
    }
}

/// TCP descriptor and transport-specific state guarded by the socket's `state`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "socket lifecycle latches are independent"
)]
pub(super) struct TcpSocketState {
    pub(super) descriptor: TcpDescriptor,
    /// The socket is a listener; its queue lives in [`TcpTopology`].
    listening: bool,
    pub(super) guest_endpoint: Option<GuestTcpEndpoint>,
    /// The data that waiting `MSG_PEEK | MSG_WAITALL` peeks need. Cleared
    /// once it is queued, once another receive shows the guest stopped
    /// waiting, or once [`PEEK_WAITALL_INTEREST`] passes.
    pub(super) peek_waitall: Option<PeekWaitAll>,
    /// The reader whose peek the next request past offset zero may continue,
    /// as [`continue_peek`] describes.
    peek_reader: Option<ObjectHandle>,
    peek_cache: Option<PeekCache>,
    pub(super) pending_errors: TcpPendingErrors,
    pub(super) abortive_close: bool,
    /// An established external connection's failure was reported, after
    /// which receives end the stream and sends fail as not connected,
    /// whatever the host socket still reports.
    pub(super) connection_failed: bool,
    options: TcpOptions,
    /// Whether a host-addressed socket is bound at a port the guest named, rather than one the
    /// host chose.
    ///
    /// As with a native socket, a named port stays bound when the socket stops listening or
    /// connecting.
    named_port: bool,
    /// A host-addressed socket's share of the [`HostPortReservation`] of the port that its
    /// in-memory connections use. For a connector, this is its own port. For a listener and the
    /// connections it accepts, this is the listener's port.
    port_share: Option<PortShare>,
    /// Keeps a host-addressed socket's connection through the host recorded in
    /// [`HostAddressedTcpPairs`]. Dropping it ends this socket's record of the connection.
    host_connection: Option<Arc<HostConnection>>,
    /// Whether this is a redirected inbound connection, whose host socket holds the application
    /// listener's port, which its `SO_REUSEADDR` must leave alone.
    redirected: bool,
}

/// Reserves the host port that a host-addressed socket's in-memory connections use as their local
/// port.
///
/// An in-memory connection has no host socket of its own, so the host would not see its port in
/// use. The reservation keeps a host socket bound at the port instead, neither listening nor
/// connected, until the last guest socket that uses the port closes. A connector's port is also
/// kept until the connector's peer closes. The host instead keeps a connection's port until TCP
/// finishes closing the connection, so the reservation can release the port sooner or later than
/// the host would. On Linux, as with a host connection's port, another host socket can take a
/// reserved port only by sharing it, with `SO_REUSEADDR`.
///
/// The reservation takes a connector's host socket when it connects in memory, and a listener's
/// when it stops listening. As a result, a stopped listener at the wildcard address keeps its port
/// bound at every host address for the connections it accepted in memory. Native connections
/// would each keep the port bound only at their own local address.
///
/// Each guest socket that uses the port, other than a connection the host accepted, holds a
/// [`PortShare`]. The lease that names a connector to its peer holds the reservation directly,
/// without a share, and so does a listener's [`TcpListener`] entry while it listens. The
/// reservation closes its host socket once its last holder drops it.
///
/// `state` is a leaf lock. Dropping a [`HostPortReservation`] takes only the host's innermost
/// locks, so its last holder may drop it under any lock.
struct HostPortReservation {
    state: Mutex<HostPortReservationState>,
}

struct HostPortReservationState {
    /// The host socket that keeps the port bound, once the reservation owns it.
    ///
    /// A connector's reservation owns the connector's host socket from the start, as an in-memory
    /// connect leaves the guest socket no use for it. A listener's reservation starts empty,
    /// because the listener's own listening host socket keeps the port bound. It takes that host
    /// socket once the listener stops listening, so that the port stays bound for the connections
    /// the listener accepted in memory.
    socket: Option<Socket>,
    /// How many of the guest sockets that hold a [`PortShare`] have `SO_REUSEADDR` off.
    ///
    /// On Linux, each of these guest sockets would have its own host socket bound at the port,
    /// and any of them with `SO_REUSEADDR` off could keep another socket from binding the port.
    /// The reservation's one host socket stands in for all of them, so it has `SO_REUSEADDR` on
    /// only while this count is 0.
    ///
    /// A guest socket stops counting when it closes, and a listener at a port the host chose stops
    /// once it stops listening. A connector counts until the reservation is released. On the host,
    /// a connector's connection keeps the port bound after the connector closes, with the
    /// `SO_REUSEADDR` its socket last set, until TCP finishes closing the connection. The
    /// reservation instead keeps the port until the peer closes, which can be sooner or later than
    /// the host would release it.
    exclusive: usize,
}

impl HostPortReservation {
    /// Takes a stopped listener's host socket and keeps it bound at the port.
    ///
    /// Here the host socket's `SO_REUSEADDR` is set on only if `exclusive` is 0. The host socket
    /// then stops listening, which resets the host clients it did not accept. If either step
    /// fails, the host socket is closed instead. That releases the port early, rather than leaving
    /// a listener that no guest serves.
    fn hold_listener(&self, mut listener: Socket) {
        let mut state = lock(&self.state);
        let stopped = listener
            .set_reuse_address(state.exclusive == 0)
            .and_then(|()| listener.disconnect());
        if stopped.is_ok() {
            state.socket = Some(listener);
        }
    }

    /// Creates a reservation that already counts one guest socket's [`PortShare`], whose
    /// `SO_REUSEADDR` is `reuse_address`. `socket`, if any, keeps the port bound, and its
    /// `SO_REUSEADDR` must already be `reuse_address`.
    fn new(socket: Option<Socket>, reuse_address: bool) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(HostPortReservationState {
                socket,
                exclusive: usize::from(!reuse_address),
            }),
        })
    }
}

/// A guest socket's share of a [`HostPortReservation`]. While the socket's `SO_REUSEADDR` is off,
/// the share counts toward the reservation's `exclusive` count. It counts until it is dropped. A
/// share that `lingers` counts until the reservation is released.
///
/// Dropping a share takes the reservation's leaf lock, so it must not happen under another leaf
/// lock.
struct PortShare {
    port: Arc<HostPortReservation>,
    reuse_address: bool,
    lingers: bool,
}

impl PortShare {
    /// Creates a new [`HostPortReservation`] for a listener, and the listener's share of it.
    /// `reuse_address` is the listener's `SO_REUSEADDR`.
    fn first(reuse_address: bool) -> Self {
        Self {
            port: HostPortReservation::new(None, reuse_address),
            reuse_address,
            lingers: false,
        }
    }

    /// Creates a connector's lingering share of its new `port`. [`HostPortReservation::new`]
    /// already counted this share, with `reuse_address` as the connector's `SO_REUSEADDR`.
    fn connector(port: Arc<HostPortReservation>, reuse_address: bool) -> Self {
        Self {
            port,
            reuse_address,
            lingers: true,
        }
    }

    /// Shares `port` with a socket whose `SO_REUSEADDR` is `reuse_address`.
    fn new(port: &Arc<HostPortReservation>, reuse_address: bool) -> BrokerResult<Self> {
        let mut state = lock(&port.state);
        let exclusive = state.exclusive + usize::from(!reuse_address);
        if let Some(socket) = &state.socket {
            socket
                .set_reuse_address(exclusive == 0)
                .map_err(broker_error_from_errno)?;
        }
        state.exclusive = exclusive;
        drop(state);
        Ok(Self {
            port: Arc::clone(port),
            reuse_address,
            lingers: false,
        })
    }

    /// Changes the socket's `SO_REUSEADDR` to `reuse_address`.
    fn set_reuse_address(&mut self, reuse_address: bool) -> BrokerResult<()> {
        if reuse_address == self.reuse_address {
            return Ok(());
        }
        let mut state = lock(&self.port.state);
        let exclusive = if reuse_address {
            state.exclusive - 1
        } else {
            state.exclusive + 1
        };
        if let Some(socket) = &state.socket {
            socket
                .set_reuse_address(exclusive == 0)
                .map_err(broker_error_from_errno)?;
        }
        state.exclusive = exclusive;
        drop(state);
        self.reuse_address = reuse_address;
        Ok(())
    }
}

impl Drop for PortShare {
    /// Removes the share from the `exclusive` count, if it counts and does not linger. Once the
    /// count reaches 0, the reservation's host socket turns `SO_REUSEADDR` on. If that fails, the
    /// port stays exclusive.
    fn drop(&mut self) {
        if self.reuse_address || self.lingers {
            return;
        }
        let mut state = lock(&self.port.state);
        state.exclusive -= 1;
        if state.exclusive == 0
            && let Some(socket) = &state.socket
        {
            let _ = socket.set_reuse_address(true);
        }
    }
}

/// Socket options the broker applies to a TCP socket's host descriptor.
#[derive(Clone, Copy, Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "socket options are independent"
)]
struct TcpOptions {
    no_delay: bool,
    keep_alive: bool,
    /// A host-addressed socket's `SO_REUSEADDR`. The provider keeps it, rather than core, so that a
    /// change and a bind reach the socket's host sockets in the order the guest made them.
    reuse_address: bool,
    /// The host socket refused the options, so it gets them if it connects.
    deferred: bool,
}

pub(super) enum TcpDescriptor {
    Unrealized,
    /// A host-addressed socket's host socket, bound but neither listening nor connected. After a
    /// rejected connect, it can briefly hold an unbound host socket, until the connect drops it.
    Bound(Socket),
    ExternalInet(Socket),
    /// This socket's end of an internal connection.
    Internal(StreamEnd),
    /// A host socket, listening while the socket listens. With [`SocketAddressing::Host`], it is
    /// the socket's own. Otherwise, it is a published or mirrored port's.
    Listener(Socket),
}

impl TcpDescriptor {
    /// Returns an external connection's host socket.
    pub(super) fn socket(&self) -> BrokerResult<&Socket> {
        match self {
            Self::ExternalInet(socket) => Ok(socket),
            Self::Internal(_) | Self::Unrealized | Self::Bound(_) | Self::Listener(_) => {
                Err(BrokerError::Internal)
            }
        }
    }

    /// Returns an external connection's host socket for the poller.
    fn socket_mut(&mut self) -> BrokerResult<&mut Socket> {
        match self {
            Self::ExternalInet(socket) => Ok(socket),
            Self::Internal(_) | Self::Unrealized | Self::Bound(_) | Self::Listener(_) => {
                Err(BrokerError::Internal)
            }
        }
    }

    pub(super) fn is_external(&self) -> bool {
        matches!(self, Self::ExternalInet(_))
    }

    fn is_internal(&self) -> bool {
        matches!(self, Self::Internal(_))
    }

    /// Returns how many bytes a receive could take now.
    pub(super) fn queued_bytes(&self) -> BrokerResult<usize> {
        match self {
            Self::ExternalInet(socket) => socket.queued_bytes().map_err(broker_error_from_errno),
            Self::Internal(end) => Ok(end.available()),
            Self::Unrealized | Self::Bound(_) | Self::Listener(_) => Err(BrokerError::Internal),
        }
    }

    /// Reports whether a receive would return data or the end of the stream
    /// now.
    pub(super) fn readable(&self) -> BrokerResult<bool> {
        match self {
            Self::ExternalInet(socket) => socket.stream_readable().map_err(broker_error_from_errno),
            Self::Internal(end) => Ok(end.readiness().readable),
            Self::Unrealized | Self::Bound(_) | Self::Listener(_) => Err(BrokerError::Internal),
        }
    }

    /// Sends `data` without blocking.
    ///
    /// An internal endpoint fails the way an `AF_UNIX` socket would, so both
    /// kinds of connection share their error handling.
    fn send(&self, data: RawParts<'_>) -> BrokerResult<Result<usize, Errno>> {
        match self {
            Self::ExternalInet(socket) => Ok(socket.send(data, None)),
            Self::Internal(end) => errno_from_stream(end.write(data.parts())),
            Self::Unrealized | Self::Bound(_) | Self::Listener(_) => Err(BrokerError::Internal),
        }
    }

    /// Receives into `output` without blocking, keeping the data if `mode`
    /// peeks.
    fn receive(
        &self,
        output: RawParts<'_>,
        mode: ReceiveMode,
    ) -> BrokerResult<Result<usize, Errno>> {
        match self {
            Self::ExternalInet(socket) => Ok(socket.receive(output, mode)),
            Self::Internal(end) if mode.is_peek() => errno_from_stream(end.peek(output.parts())),
            Self::Internal(end) => errno_from_stream(end.read(output.parts())),
            Self::Unrealized | Self::Bound(_) | Self::Listener(_) => Err(BrokerError::Internal),
        }
    }
}

/// The event token of the idle host socket of the rule at `index`.
fn idle_token(index: usize) -> u64 {
    PUBLISHED_EVENT_TOKEN_FLAG | index as u64
}

/// The event token of the host socket of the host-addressed listener `id`.
fn listener_token(id: u64) -> u64 {
    LISTENER_EVENT_TOKEN_FLAG | id
}

/// Binds a new TCP socket at `address`, whose port is 0, so that the host chooses the port. The
/// socket's `SO_REUSEADDR` is `reuse_address`. Returns the bound address and the socket, or the
/// host's error from creating or binding the socket. Fails if the host then cannot report the
/// bound address.
fn host_chosen_port(
    address: SocketAddrV4,
    reuse_address: bool,
) -> BrokerResult<Result<(SocketAddrV4, Socket), Errno>> {
    let probe = match Socket::tcp() {
        Ok(probe) => probe,
        Err(error) => return Ok(Err(error)),
    };
    if let Err(error) = probe.bind_as_guest(address, reuse_address) {
        return Ok(Err(error));
    }
    let address = probe.local_address().map_err(broker_error_from_errno)?;
    Ok(Ok((address, probe)))
}

/// Opens each rule's host socket; a TCP one listening, watched under its idle token.
pub(super) fn listen_published(
    poller: &Poller,
    rules: Vec<Publish>,
) -> IoResult<Vec<(Publish, Option<Socket>)>> {
    let listen = |(index, rule): (usize, Publish)| {
        let opened = reserve_published(rule.protocol, rule.host).and_then(|mut socket| {
            if rule.protocol == Protocol::Tcp {
                poller.add(&mut socket, idle_token(index), Interest::Stream)?;
            }
            Ok(socket)
        });
        match opened {
            Ok(socket) => Ok((rule, Some(socket))),
            Err(error) => Err(Error::other(format!("cannot publish {rule}: {error}"))),
        }
    };
    rules.into_iter().enumerate().map(listen).collect()
}

impl super::ProviderCore {
    /// Takes the idle host socket of the rule publishing `guest_port`, unwatched; without a rule,
    /// opens one at `guest_port` of the mirroring IP, if any and free.
    pub(super) fn take_published(&self, protocol: Protocol, guest_port: u16) -> Option<Socket> {
        let mut published = lock(&self.published);
        if let Some((_, socket)) = published
            .iter_mut()
            .find(|(rule, _)| (rule.protocol, rule.guest_port) == (protocol, guest_port))
        {
            let mut socket = socket.take()?;
            self.unwatch_host_socket(&mut socket);
            return Some(socket);
        }
        drop(published);
        let address = SocketAddrV4::new(self.published_listener_ip?, guest_port);
        match reserve_published(protocol, address) {
            Ok(socket) => Some(socket),
            Err(error) => {
                // A guest can listen or bind again and again.
                if lock(&self.unmirrored).insert((protocol, guest_port)) {
                    std::eprintln!("broker cannot mirror {protocol:?} port {address}: {error}");
                }
                None
            }
        }
    }

    /// Unwatches a guest socket's host socket and gives a rule's back: a TCP one resets its
    /// clients while no guest listens, a UDP one holds its port; a mirror's closes.
    pub(super) fn release_published(
        &self,
        protocol: Protocol,
        guest_port: u16,
        mut socket: Socket,
    ) {
        self.unwatch_host_socket(&mut socket);
        if protocol == Protocol::Udp {
            // Idle, it queues few datagrams for the next bind to discard.
            let _ = socket.set_receive_buffer_size(1);
        }
        let mut published = lock(&self.published);
        if let Some(index) = published
            .iter()
            .position(|(rule, _)| (rule.protocol, rule.guest_port) == (protocol, guest_port))
        {
            if protocol == Protocol::Tcp {
                // If the watch fails, the next guest listener watches it again.
                let _ = self.watch_host_socket(&mut socket, idle_token(index), Interest::Stream);
            }
            published[index].1 = Some(socket);
        }
    }

    /// Resets the clients waiting on the idle host socket of the rule that `token` names, and
    /// returns whether more may wait.
    pub(super) fn reset_idle_clients(&self, token: u64) -> bool {
        let published = lock(&self.published);
        let index = usize::try_from(token & !PUBLISHED_EVENT_TOKEN_FLAG);
        let Some((_, Some(socket))) = index.ok().and_then(|index| published.get(index)) else {
            return false;
        };
        for _ in 0..MAX_RESETS_AT_ONCE {
            match socket.accept() {
                Ok((client, _)) => {
                    let _ = client.set_linger_zero();
                }
                Err(Errno::INTR | Errno::CONNABORTED | Errno::CONNRESET) => {}
                // Freed resources raise no event, so the clients wait for a retry.
                Err(error) if error.broker_resource_error().is_some() => return true,
                Err(_) => return false,
            }
        }
        true
    }
}

/// Maps a stream result to the `errno` an `AF_UNIX` socket reports.
fn errno_from_stream(result: Result<usize, StreamError>) -> BrokerResult<Result<usize, Errno>> {
    match result {
        Ok(count) => Ok(Ok(count)),
        Err(StreamError::WouldBlock) => Ok(Err(Errno::AGAIN)),
        Err(StreamError::Closed) => Ok(Err(Errno::PIPE)),
        Err(StreamError::OutOfMemory) => Err(BrokerError::OutOfMemory),
    }
}

/// Synthesizes the host events an internal endpoint's stream would raise.
fn stream_events(end: &StreamEnd) -> SocketEvents {
    let readiness = end.readiness();
    let mut events = SocketEvents::empty();
    if readiness.readable {
        events |= SocketEvents::READABLE;
    }
    if readiness.writable {
        events |= SocketEvents::WRITABLE;
    }
    if readiness.peer_finished {
        events |= SocketEvents::READ_CLOSED;
    }
    if readiness.peer_closed {
        events |= SocketEvents::HANGUP;
    }
    events
}

/// A guest listener's backlog and the internal connections queued on it.
struct TcpListener {
    inbox: Arc<SocketInbox>,
    backlog: usize,
    queue: VecDeque<QueuedGuestTcpConnection>,
    /// A host-addressed listener's port. Each in-memory connection takes a share of it when it is
    /// queued.
    port: Option<ListenerPort>,
    /// The last accept took a queued connection, so the next one takes a host client first if one
    /// waits.
    host_next: bool,
    /// For a listener whose host clients an inbound proxy takes, a duplicate of its host socket,
    /// which the proxy accepts from without this listener's state.
    inbound: Option<Socket>,
    /// For the inbound proxy, where its next accept starts among its own host socket and the
    /// sources, so that a busy one starves none of the others.
    inbound_next: usize,
}

/// A host-addressed listener's [`HostPortReservation`], with the `SO_REUSEADDR` the listener last
/// set.
///
/// Each connection queued on the listener takes this `SO_REUSEADDR` when it is queued, and keeps
/// it. A later change to the listener's option does not reach it, even before the guest accepts
/// it. On Linux, too, a connection takes its listener's `SO_REUSEADDR` when the host connects
/// it.
struct ListenerPort {
    port: Arc<HostPortReservation>,
    reuse_address: bool,
}

struct QueuedGuestTcpConnection {
    socket: StreamEnd,
    connector_socket_id: u64,
    connector_process_key: ProcessKey,
    local_address: SocketAddrV4,
    guest_source_lease: GuestSourceLease,
    /// The connection's share of its host-addressed listener's port, with the `SO_REUSEADDR` it
    /// took when it was queued.
    port_share: Option<PortShare>,
    original_destination: Option<SocketAddrV4>,
}

/// One end of an internal connection, identified by its connector's socket ID.
pub(super) struct GuestTcpEndpoint {
    connector_socket_id: u64,
    reset_state: GuestTcpResetState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GuestTcpResetState {
    None,
    Pending,
    Reported,
}

/// The live ends of an internal connection, keyed in [`TcpTopology`] by its
/// connector's socket ID, so whichever end closes can reach the other.
struct TcpLink {
    connector: Arc<SocketInbox>,
    peer: TcpLinkPeer,
    /// The connection's pair of addresses.
    pair: TcpPair,
    /// For a diverted connection, the pair its connector sees, which it holds too.
    original_pair: Option<TcpPair>,
}

/// The pairs of addresses of the host-addressed sockets' live connections, in memory or through
/// the host.
///
/// The host keeps its connections' pairs distinct, and the broker does the same for these sockets.
/// While one of their connections lives, no other uses its pair, in either direction.
///
/// A socket's connection through the host is recorded once its connect starts or the host accepts
/// it. The record is keyed by the pair as seen from the socket's end. It lasts until the
/// connection fails or closes both ways, or until its socket aborts or closes. The broker leaves
/// it to the host to keep two connections through the host from sharing a pair.
///
/// Ended pairs are swept only once their map is full, so that sweeping costs constant time per
/// connection on average.
#[derive(Default)]
struct HostAddressedTcpPairs {
    /// Each in-memory connection's pair. An entry lives as long as the connector's
    /// [`HostPortReservation`]. The connector holds the reservation, and so does the lease that
    /// names the connector to its peer. So the entry ends once both drop it, and no close needs
    /// `topology` to end it. A reset ends it earlier, through [`Self::end_memory_pair`]. Once both
    /// ends shut down writing, the host's TCP can finish closing a connection and free its pair,
    /// but the entry keeps the pair until both ends close.
    memory: HashMap<TcpPair, Weak<HostPortReservation>>,
    /// Each socket's connection through the host, keyed by the socket's address and then its
    /// peer's. An entry lives as long as the socket's [`TcpSocketState::host_connection`].
    ///
    /// It ends earlier if the host gives another socket a connection at the same addresses, which
    /// shows that the first one ended. An entry for a connection that a listener accepted also
    /// ends once a listener accepts another connection there.
    host: HashMap<(SocketAddrV4, SocketAddrV4), Weak<HostConnection>>,
    /// Each redirected inbound connection's pair as its socket shows it, at the proxy, which the
    /// host knows nothing of. Unlike `host`'s, a connection through the host never replaces one.
    redirected: HashMap<(SocketAddrV4, SocketAddrV4), Weak<HostConnection>>,
}

/// The two ends of a connection, sorted, so that a connection has the same pair whichever end
/// connected.
type TcpPair = (SocketAddrV4, SocketAddrV4);

fn tcp_pair(one: SocketAddrV4, other: SocketAddrV4) -> TcpPair {
    (one.min(other), one.max(other))
}

/// Keeps a host-addressed socket's connection through the host recorded in
/// [`HostAddressedTcpPairs`] while the socket holds it.
struct HostConnection {
    /// Whether a listener accepted the connection, rather than the socket connecting it.
    accepted: bool,
    /// For a redirected connection, its key in [`HostAddressedTcpPairs::redirected`].
    shown: Option<(SocketAddrV4, SocketAddrV4)>,
}

impl HostAddressedTcpPairs {
    /// Whether a live in-memory connection connects `one` and `other`.
    fn memory_pair_in_use(&self, one: SocketAddrV4, other: SocketAddrV4) -> bool {
        self.memory
            .get(&tcp_pair(one, other))
            .is_some_and(|reservation| reservation.strong_count() > 0)
    }

    /// Whether a socket's live connection through the host connects `one` and `other`, as the
    /// host or its socket sees it. Both ends may be the provider's own sockets, each with its own
    /// record, so both directions are checked.
    fn host_pair_in_use(&self, one: SocketAddrV4, other: SocketAddrV4) -> bool {
        live_pair(&self.host, one, other) || self.redirected_pair_in_use(one, other)
    }

    fn redirected_pair_in_use(&self, one: SocketAddrV4, other: SocketAddrV4) -> bool {
        live_pair(&self.redirected, one, other)
    }

    /// Makes room for `count` more in-memory pairs, so that inserting them next cannot fail.
    ///
    /// If the map is too full, this first sweeps the pairs whose connections ended. It then
    /// reserves room for as many new pairs as remain, so that the next sweep is at least that many
    /// inserts away.
    fn try_reserve_memory_pairs(&mut self, count: usize) -> BrokerResult<()> {
        if self.memory.len() + count <= self.memory.capacity() {
            return Ok(());
        }
        self.memory.retain(|_, port| port.strong_count() > 0);
        self.memory
            .try_reserve(self.memory.len().max(count))
            .map_err(|_| BrokerError::OutOfMemory)
    }

    /// Makes room for one more host pair, and a redirected one if `redirected`, as
    /// [`Self::try_reserve_memory_pairs`] does.
    fn try_reserve_host_pair(&mut self, redirected: bool) -> BrokerResult<()> {
        let reserve = |map: &mut HashMap<(SocketAddrV4, SocketAddrV4), Weak<HostConnection>>| {
            if map.len() < map.capacity() {
                return Ok(());
            }
            map.retain(|_, connection| connection.strong_count() > 0);
            map.try_reserve(map.len().max(1))
                .map_err(|_| BrokerError::OutOfMemory)
        };
        reserve(&mut self.host)?;
        if redirected {
            reserve(&mut self.redirected)?;
        }
        Ok(())
    }

    /// Records an in-memory connection from `source` to `destination`. The record lasts until
    /// `reservation` drops or [`Self::end_memory_pair`] ends it.
    ///
    /// Call this only after [`Self::try_reserve_memory_pairs`] made room for it, and neither
    /// [`Self::memory_pair_in_use`] nor [`Self::host_pair_in_use`] found its pair in use.
    fn insert_memory_pair(
        &mut self,
        source: SocketAddrV4,
        destination: SocketAddrV4,
        reservation: &Arc<HostPortReservation>,
    ) {
        self.memory
            .insert(tcp_pair(source, destination), Arc::downgrade(reservation));
    }

    /// Ends the record of the in-memory connection at `pair`, after a reset ended the connection.
    /// A reset host connection no longer holds its pair either. Ending the record releases neither
    /// end's port.
    fn end_memory_pair(&mut self, pair: TcpPair) {
        self.memory.remove(&pair);
    }

    fn end_memory_pairs(&mut self, pair: TcpPair, original_pair: Option<TcpPair>) {
        self.end_memory_pair(pair);
        if let Some(pair) = original_pair {
            self.end_memory_pair(pair);
        }
    }

    /// Records a socket's connection through the host from `local` to `peer`, and, for a
    /// redirected one, the pair its socket `shown`, and returns the handle that keeps them
    /// recorded. Call this only after [`Self::try_reserve_host_pair`] made room for them.
    ///
    /// The record replaces another socket's at the same addresses. The host reused the pair, which
    /// shows that the other connection ended, even if its socket has yet to see that.
    fn insert_host_pair(
        &mut self,
        local: SocketAddrV4,
        shown: Option<(SocketAddrV4, SocketAddrV4)>,
        peer: SocketAddrV4,
        accepted: bool,
    ) -> Arc<HostConnection> {
        let connection = Arc::new(HostConnection { accepted, shown });
        self.host.insert((local, peer), Arc::downgrade(&connection));
        if let Some(shown) = shown {
            self.redirected.insert(shown, Arc::downgrade(&connection));
        }
        connection
    }

    /// `source`, or else, if its pair with `peer` is taken, another port at its IP whose pair is
    /// free, if any. As NAT does, a translated connection whose pair clashes with another's gets
    /// another port rather than failing.
    fn free_source(&self, source: SocketAddrV4, peer: SocketAddrV4) -> Option<SocketAddrV4> {
        let free = |port| {
            let candidate = SocketAddrV4::new(*source.ip(), port);
            (!self.memory_pair_in_use(candidate, peer) && !self.host_pair_in_use(candidate, peer))
                .then_some(candidate)
        };
        free(source.port()).or_else(|| {
            (1..=u16::MAX)
                .map(|step| source.port().wrapping_add(step))
                .filter(|port| *port != 0)
                .find_map(free)
        })
    }

    /// Ends the record of a connection that a listener accepted at `local` from `peer`, if any.
    /// Call this once a listener accepts another connection there that has already ended.
    ///
    /// The host queues a listener's connections in order. It gives a pair to a new connection only
    /// once the previous one at that pair has ended. So the recorded accepted connection has ended
    /// too. A record of a connection that a socket connected at that pair stays. The host may have
    /// given that connection the pair since.
    fn end_accepted_host_pair(&mut self, local: SocketAddrV4, peer: SocketAddrV4) {
        let Some(connection) = (self.host.get(&(local, peer)))
            .and_then(Weak::upgrade)
            .filter(|connection| connection.accepted)
        else {
            return;
        };
        self.host.remove(&(local, peer));
        if let Some(shown) = connection.shown
            && (self.redirected.get(&shown))
                .is_some_and(|alias| alias.as_ptr() == Arc::as_ptr(&connection))
        {
            self.redirected.remove(&shown);
        }
    }
}

fn live_pair(
    map: &HashMap<(SocketAddrV4, SocketAddrV4), Weak<HostConnection>>,
    one: SocketAddrV4,
    other: SocketAddrV4,
) -> bool {
    let live = |ends| {
        map.get(&ends)
            .is_some_and(|connection| connection.strong_count() > 0)
    };
    live((one, other)) || live((other, one))
}

enum TcpLinkPeer {
    /// The peer end is still queued on this listener, not yet accepted.
    Queued {
        listener_id: u64,
    },
    Accepted(Arc<SocketInbox>),
}

impl SocketState {
    pub(super) fn tcp_state(&self) -> BrokerResult<&TcpSocketState> {
        match &self.transport {
            SocketTransportState::Tcp(tcp) => Ok(tcp),
            SocketTransportState::Udp(_) => Err(BrokerError::Internal),
        }
    }

    pub(super) fn tcp_state_mut(&mut self) -> BrokerResult<&mut TcpSocketState> {
        match &mut self.transport {
            SocketTransportState::Tcp(tcp) => Ok(tcp),
            SocketTransportState::Udp(_) => Err(BrokerError::Internal),
        }
    }
}

fn tcp_socket_state(
    descriptor: TcpDescriptor,
    guest_endpoint: Option<GuestTcpEndpoint>,
    options: TcpOptions,
) -> TcpSocketState {
    TcpSocketState {
        descriptor,
        listening: false,
        guest_endpoint,
        peek_waitall: None,
        peek_reader: None,
        peek_cache: None,
        pending_errors: TcpPendingErrors::default(),
        abortive_close: false,
        connection_failed: false,
        options,
        named_port: false,
        port_share: None,
        host_connection: None,
        redirected: false,
    }
}

pub(super) fn create_tcp_transport() -> SocketTransportState {
    SocketTransportState::Tcp(tcp_socket_state(
        TcpDescriptor::Unrealized,
        None,
        TcpOptions::default(),
    ))
}

/// Guest TCP bindings, listener queues, and internal connection links.
#[derive(Default)]
pub(super) struct TcpTopology {
    bindings: TcpBindings,
    listeners: HashMap<u64, TcpListener>,
    links: HashMap<u64, TcpLink>,
    host_addressed_pairs: HostAddressedTcpPairs,
    pub(super) queued_guest_connection_count: usize,
    /// See [`crate::publish::InboundInterception`]: the first listener that qualifies, while it
    /// listens.
    inbound_proxy: Option<u64>,
}

impl TcpTopology {
    /// Also returns the listeners that need an event (see [`post_inbound_sources`]) to see the
    /// host clients that wait: those whose clients `id` took, if it was the proxy, or else the
    /// proxy, if `id` was one of them.
    fn remove_listener(&mut self, id: u64) -> (Option<TcpListener>, Vec<u64>) {
        let listener = self.listeners.remove(&id);
        let was_source = (listener.as_ref()).is_some_and(|listener| listener.inbound.is_some());
        let posted = match self.inbound_proxy {
            Some(proxy) if proxy == id => {
                self.inbound_proxy = None;
                self.inbound_sources()
            }
            Some(proxy) if was_source => vec![proxy],
            _ => Vec::new(),
        };
        (listener, posted)
    }

    /// In a stable order, for [`TcpListener::inbound_next`].
    fn inbound_sources(&self) -> Vec<u64> {
        let mut sources: Vec<u64> = (self.listeners.iter())
            .filter(|(_, listener)| listener.inbound.is_some())
            .map(|(id, _)| *id)
            .collect();
        sources.sort_unstable();
        sources
    }

    fn inbound_role(&self, id: u64) -> InboundRole {
        match self.inbound_proxy {
            Some(proxy) if proxy == id => InboundRole::Proxy,
            Some(proxy)
                if (self.listeners.get(&id)).is_some_and(|listener| listener.inbound.is_some()) =>
            {
                InboundRole::Diverted(proxy)
            }
            _ => InboundRole::None,
        }
    }
}

/// The host clients an accept takes from: its listener's own host socket, then, for the inbound
/// proxy, `sources`, from `start` on, of which `tried` gave none.
struct HostClients {
    sources: Vec<u64>,
    start: usize,
    tried: usize,
    /// A source's error other than `EAGAIN`, which the accept reports once no client is left, as
    /// `accept` reports pending network errors, for the caller to try again.
    failure: Option<Errno>,
}

fn post_inbound_sources(core: &super::ProviderCore, sources: &[u64]) {
    for source in sources {
        core.posted.post(listener_token(*source));
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InboundRole {
    None,
    Proxy,
    /// Its host clients go to this listener, the proxy.
    Diverted(u64),
}

#[derive(Default)]
struct TcpBindings {
    wildcard: HashMap<u16, TcpBinding>,
    exact: HashMap<SocketAddrV4, TcpBinding>,
}

impl TcpBindings {
    fn values(&self) -> impl Iterator<Item = &TcpBinding> {
        self.wildcard.values().chain(self.exact.values())
    }
}

fn readiness_from_events(socket: &SocketEntry<'_>, events: SocketEvents) -> ReadinessFlags {
    // `own` changes only under the socket's `state`, which the caller holds.
    let previous = socket.own();
    let mut readiness = ReadinessFlags::default();
    // A receive may already have taken the data an edge reports: the edge can
    // wait in the poller's batch, or be deferred while a call holds the socket.
    // READ for drained data would make a guest that trusts `select` or `poll`
    // block in its next read, so an edge raises READ only while a receive may
    // still return something. READ already set stays, and the end of the
    // stream raises it below.
    if events.contains(SocketEvents::READABLE)
        && !previous.contains(ReadinessFlags::READ)
        && !nothing_to_receive(socket)
    {
        readiness = readiness | ReadinessFlags::READ;
    }
    if events.contains(SocketEvents::WRITABLE) && !socket.write_shutdown {
        readiness = readiness | ReadinessFlags::WRITE;
    }
    if !socket.read_shutdown && events.intersects(SocketEvents::READ_CLOSED | SocketEvents::HANGUP)
    {
        readiness = readiness | ReadinessFlags::READ | ReadinessFlags::HANGUP;
    }
    // A host hang-up closes both directions of an external connection, but on
    // an internal endpoint it only reports that the peer closed.
    if events.contains(SocketEvents::HANGUP)
        && socket
            .tcp_state()
            .is_ok_and(|tcp| tcp.descriptor.is_external())
    {
        readiness = readiness | ReadinessFlags::CLOSED;
    }
    if events.contains(SocketEvents::ERROR) {
        readiness = readiness | ReadinessFlags::ERROR;
    }
    with_tcp_closed(socket, ReadinessFlags(readiness.0 | previous.0))
}

/// Whether the host reports that a receive would return nothing: neither data
/// nor the end of the stream.
///
/// This asks the host rather than counting queued bytes, as Linux counts only
/// the bytes before urgent data, though a receive skips the urgent byte and
/// returns the data behind it. An unknown answer counts as receivable: a
/// needless READ only costs a receive that finds nothing and clears it, but a
/// missing one leaves a reader waiting.
fn nothing_to_receive(socket: &SocketEntry<'_>) -> bool {
    socket.tcp_state().and_then(|tcp| tcp.descriptor.readable()) == Ok(false)
}

/// Adds [`ReadinessFlags::CLOSED`] once both directions of a TCP socket are shut down.
fn with_tcp_closed(socket: &SocketEntry<'_>, readiness: ReadinessFlags) -> ReadinessFlags {
    if socket.write_shutdown && (socket.read_shutdown || readiness.contains(ReadinessFlags::HANGUP))
    {
        readiness | ReadinessFlags::CLOSED
    } else {
        readiness
    }
}

pub(super) const fn can_consume_synchronous_error(status: SocketConnectionStatus) -> bool {
    matches!(status, SocketConnectionStatus::Connected)
}

fn add_readiness(socket: &SocketEntry<'_>, readiness: ReadinessFlags) {
    let current = socket.own();
    set_own_readiness(socket, ReadinessFlags(current.0 | readiness.0));
}

fn clear_readiness(socket: &SocketEntry<'_>, readiness: ReadinessFlags) {
    let current = socket.own();
    set_own_readiness(socket, ReadinessFlags(current.0 & !readiness.0));
}

/// Clears the ERROR readiness of a connected socket once a call reported its
/// error, unless another error is pending.
fn consume_synchronous_error(socket: &mut SocketEntry<'_>) -> BrokerResult<()> {
    if !can_consume_synchronous_error(socket.connection_status) {
        return Ok(());
    }
    let current = socket.own();
    let readiness = if socket.tcp_state()?.pending_errors.is_empty() {
        ReadinessFlags(current.0 & !ReadinessFlags::ERROR.0)
    } else {
        current | ReadinessFlags::ERROR
    };
    set_own_readiness(socket, readiness);
    Ok(())
}

#[derive(Clone)]
struct TcpBinding {
    socket_id: u64,
    address: TcpBindingAddress,
}

/// Where a [`TcpBinding`] binds.
#[derive(Clone)]
enum TcpBindingAddress {
    /// The guest address that core reserved for an isolated socket.
    Guest(GuestSocketBinding),
    /// The host address at which a host-addressed socket listens. Only listeners are recorded. The
    /// host lets sockets that do not listen share an address, and only a listener serves one.
    Host(SocketAddrV4),
}

impl TcpBinding {
    fn local_address(&self) -> SocketAddrV4 {
        match &self.address {
            TcpBindingAddress::Guest(binding) => binding.local_address(),
            TcpBindingAddress::Host(address) => *address,
        }
    }

    fn is_wildcard(&self) -> bool {
        match &self.address {
            TcpBindingAddress::Guest(binding) => binding.is_wildcard(),
            TcpBindingAddress::Host(address) => address.ip().is_unspecified(),
        }
    }

    fn is_valid(&self) -> bool {
        match &self.address {
            TcpBindingAddress::Guest(binding) => binding.is_valid(),
            TcpBindingAddress::Host(address) => address.port() != 0,
        }
    }

    /// Returns an isolated socket's guest binding.
    fn guest(&self) -> Option<&GuestSocketBinding> {
        match &self.address {
            TcpBindingAddress::Guest(binding) => Some(binding),
            TcpBindingAddress::Host(_) => None,
        }
    }
}

enum ResolvedTcpDestination {
    Internal {
        listener_id: u64,
        concrete_address: SocketAddrV4,
    },
    External(SocketAddrV4),
}

impl TcpTopology {
    fn insert_binding(&mut self, binding: TcpBinding) -> BrokerResult<()> {
        if !self.admits_binding(&binding) {
            return Err(BrokerError::Internal);
        }
        self.reserve_binding(&binding)?;
        self.insert_reserved_binding(binding);
        Ok(())
    }

    /// Whether `binding` is valid and overlaps no other.
    fn admits_binding(&self, binding: &TcpBinding) -> bool {
        let local_address = binding.local_address();
        binding.is_valid()
            && if binding.is_wildcard() {
                !self.bindings.wildcard.contains_key(&local_address.port())
                    && !self
                        .bindings
                        .exact
                        .keys()
                        .any(|address| address.port() == local_address.port())
            } else {
                !self.bindings.wildcard.contains_key(&local_address.port())
                    && !self.bindings.exact.contains_key(&local_address)
            }
    }

    /// Makes room for `binding`, so that inserting it next cannot fail.
    fn reserve_binding(&mut self, binding: &TcpBinding) -> BrokerResult<()> {
        if binding.is_wildcard() {
            self.bindings.wildcard.try_reserve(1)
        } else {
            self.bindings.exact.try_reserve(1)
        }
        .map_err(|_| BrokerError::OutOfMemory)
    }

    /// Inserts `binding`. Call this only after [`Self::admits_binding`] admitted it and
    /// [`Self::reserve_binding`] made room for it.
    fn insert_reserved_binding(&mut self, binding: TcpBinding) {
        let local_address = binding.local_address();
        if binding.is_wildcard() {
            self.bindings.wildcard.insert(local_address.port(), binding);
        } else {
            self.bindings.exact.insert(local_address, binding);
        }
    }

    fn remove_binding(&mut self, port: u16, socket_id: u64) {
        if self
            .bindings
            .wildcard
            .get(&port)
            .is_some_and(|binding| binding.socket_id == socket_id)
        {
            self.bindings.wildcard.remove(&port);
            return;
        }
        if let Some(address) = self.bindings.exact.iter().find_map(|(address, binding)| {
            (address.port() == port && binding.socket_id == socket_id).then_some(*address)
        }) {
            self.bindings.exact.remove(&address);
        }
    }

    fn guest_binding(&self, address: SocketAddrV4) -> Option<TcpBinding> {
        self.bindings
            .exact
            .get(&address)
            .or_else(|| self.bindings.wildcard.get(&address.port()))
            .filter(|binding| binding.guest().is_some_and(|guest| guest.covers(address)))
            .cloned()
    }

    fn binding_for_socket(&self, socket_id: u64) -> Option<TcpBinding> {
        self.bindings
            .values()
            .find(|binding| binding.socket_id == socket_id)
            .cloned()
    }

    fn resolve_destination(
        &self,
        requested_destination: SocketAddrV4,
    ) -> SocketOutcome<ResolvedTcpDestination> {
        let destination = match normalize_socket_destination(requested_destination) {
            Ok(destination) => destination,
            Err(error) => return SocketOutcome::Failed(error),
        };
        if !is_internal_socket_address(destination) {
            return SocketOutcome::Completed(ResolvedTcpDestination::External(destination));
        }
        let Some(binding) = self.guest_binding(destination) else {
            return SocketOutcome::Failed(SocketError::ConnectionRefused);
        };
        if !self.listeners.contains_key(&binding.socket_id) {
            return SocketOutcome::Failed(SocketError::ConnectionRefused);
        }
        SocketOutcome::Completed(ResolvedTcpDestination::Internal {
            listener_id: binding.socket_id,
            concrete_address: destination,
        })
    }

    /// Decides where a host-addressed socket's connect to `destination` goes.
    ///
    /// `owns_destination` says whether `destination` is one of the host's own addresses, if known.
    /// Only such a destination reaches one of the provider's own listeners in memory. A listener at
    /// the wildcard address serves each of the host's addresses at its port. A listener at an exact
    /// address serves only that address. If the host has since dropped that address, the connect
    /// follows the host's routes instead.
    ///
    /// A destination that no listener serves goes to the host if `egress` permits it. Otherwise, a
    /// connect to one of the host's own addresses is refused, as if nothing listened there, even
    /// if a host program does. Policy denies a connect to any other address.
    ///
    /// Returns `None` if the answer depends on whether `destination` is the host's own, and
    /// `owns_destination` does not say.
    fn resolve_host_addressed(
        &self,
        destination: SocketAddrV4,
        egress: SocketEgressVerdict,
        owns_destination: Option<bool>,
    ) -> Option<HostAddressedTcpDestination> {
        let listening = |binding: &TcpBinding| {
            self.listeners
                .contains_key(&binding.socket_id)
                .then_some(binding.socket_id)
        };
        if let Some(listener_id) = self
            .bindings
            .exact
            .get(&destination)
            .and_then(listening)
            .or_else(|| {
                self.bindings
                    .wildcard
                    .get(&destination.port())
                    .and_then(listening)
            })
            && owns_destination != Some(false)
        {
            return owns_destination.map(|_| HostAddressedTcpDestination::Internal(listener_id));
        }
        Some(match egress {
            SocketEgressVerdict::Permitted => HostAddressedTcpDestination::External,
            SocketEgressVerdict::ServedOnly if owns_destination? => {
                HostAddressedTcpDestination::Refused
            }
            SocketEgressVerdict::ServedOnly => HostAddressedTcpDestination::Denied,
        })
    }
}

/// Where a host-addressed socket's connect goes.
enum HostAddressedTcpDestination {
    /// In memory, to the provider's own listener with this ID.
    Internal(u64),
    /// To the host, from the socket's host socket.
    External,
    /// Nowhere: the connect is refused, as if nothing listened at the local destination.
    Refused,
    /// Nowhere: policy denies it.
    Denied,
}

/// A lookup of host state that [`SocketEntry::start_host_addressed_connect`] may need. Each lookup
/// is named after the host call that answers it.
enum HostLookup {
    /// Whether the destination is one of the host's own addresses.
    OwnsDestination,
    /// Which source address the host's route to the destination selects.
    PreferredSource,
    /// Whether the exact address the socket is bound to is one of the host's own.
    OwnsSource,
}

impl Topology {
    /// Checks that `process_key` may queue one more internal
    /// connection, which counts against the socket quotas until it is
    /// accepted or discarded.
    fn check_queued_connection(
        &self,
        process_key: ProcessKey,
        max_sockets: usize,
        max_sockets_per_process: usize,
    ) -> BrokerResult<()> {
        let combined_count = self
            .tcp
            .queued_guest_connection_count
            .checked_add(1)
            .and_then(|count| count.checked_add(self.socket_count))
            .ok_or(BrokerError::ResourceExhausted)?;
        let process = self
            .processes
            .get(&process_key)
            .ok_or(BrokerError::Internal)?;
        let process_count = process
            .pending_guest_connection_count
            .checked_add(1)
            .and_then(|count| count.checked_add(process.live_socket_count))
            .ok_or(BrokerError::ResourceExhausted)?;
        if combined_count > max_sockets || process_count > max_sockets_per_process {
            return Err(BrokerError::ResourceExhausted);
        }
        Ok(())
    }

    fn charge_queued_connection(&mut self, process_key: ProcessKey) {
        self.tcp.queued_guest_connection_count += 1;
        self.process_mut(process_key).pending_guest_connection_count += 1;
    }

    fn release_queued_connections(&mut self, process_key: ProcessKey, count: usize) {
        self.tcp.queued_guest_connection_count = self
            .tcp
            .queued_guest_connection_count
            .checked_sub(count)
            .expect("queued guest connection count underflow");
        let process = self.process_mut(process_key);
        process.pending_guest_connection_count = process
            .pending_guest_connection_count
            .checked_sub(count)
            .expect("process queued guest connection count underflow");
    }

    /// Turns a connection queued by `connector_process_key` into a
    /// socket accepted by `listener_process_key`, if the listener's
    /// process quota allows it.
    ///
    /// The global count is unchanged: one queued connection becomes one
    /// socket.
    fn accept_queued_connection(
        &mut self,
        connector_process_key: ProcessKey,
        listener_process_key: ProcessKey,
        max_sockets_per_process: usize,
    ) -> BrokerResult<()> {
        let listener_process = self
            .processes
            .get(&listener_process_key)
            .ok_or(BrokerError::Internal)?;
        let transferred_pending = usize::from(connector_process_key == listener_process_key);
        let next_listener_total = listener_process
            .live_socket_count
            .checked_add(1)
            .ok_or(BrokerError::ResourceExhausted)?
            .checked_add(listener_process.pending_guest_connection_count)
            .and_then(|count| count.checked_sub(transferred_pending))
            .ok_or(BrokerError::Internal)?;
        if next_listener_total > max_sockets_per_process {
            return Err(BrokerError::ResourceExhausted);
        }
        self.release_queued_connections(connector_process_key, 1);
        self.process_mut(listener_process_key).live_socket_count += 1;
        self.socket_count += 1;
        Ok(())
    }

    /// Removes a connector's queued connection from its listener without
    /// resetting the connector.
    fn remove_queued_connection(&mut self, listener_id: u64, connector_socket_id: u64) {
        let Some(listener) = self.tcp.listeners.get_mut(&listener_id) else {
            return;
        };
        let Some(connection) = listener
            .queue
            .iter()
            .position(|connection| connection.connector_socket_id == connector_socket_id)
            .and_then(|index| listener.queue.remove(index))
        else {
            return;
        };
        publish_listener_queue(listener);
        self.release_queued_connections(connection.connector_process_key, 1);
    }

    /// Discards a closed listener's queue, resetting each live connector.
    fn discard_listener_queue(&mut self, queue: VecDeque<QueuedGuestTcpConnection>) {
        for connection in queue {
            self.release_queued_connections(connection.connector_process_key, 1);
            if let Some(link) = self.tcp.links.remove(&connection.connector_socket_id) {
                post_guest_reset(&link.connector);
                (self.tcp.host_addressed_pairs).end_memory_pairs(link.pair, link.original_pair);
            }
            // Dropping `connection` closes the connector's peer end only
            // after its reset is posted.
        }
    }

    /// Removes every connection `process_key` queued, after all of its
    /// sockets retired.
    pub(super) fn purge_connector_process_queues(&mut self, process_key: ProcessKey) {
        let mut purged = 0;
        for listener in self.tcp.listeners.values_mut() {
            let queued = listener.queue.len();
            listener
                .queue
                .retain(|connection| connection.connector_process_key != process_key);
            if listener.queue.len() != queued {
                purged += queued - listener.queue.len();
                publish_listener_queue(listener);
            }
        }
        if purged != 0 {
            self.release_queued_connections(process_key, purged);
        }
    }
}

/// Recomputes a listener's READ from its queue, waking waiters while
/// connections remain queued.
///
/// A listener's queue and its READ change together under `topology`.
fn publish_listener_queue(listener: &TcpListener) {
    let mut inbox = listener.inbox.lock();
    inbox.queue_ready = !listener.queue.is_empty();
    if inbox.queue_ready {
        inbox.republish();
    } else {
        inbox.publish();
    }
}

/// Posts a guest reset to an internal endpoint, which applies it on its next
/// call or event.
fn post_guest_reset(inbox: &SocketInbox) {
    let mut inbox = inbox.lock();
    inbox.reset_posted = true;
    inbox.republish();
}

fn confirm_tcp_connected(socket: &mut SocketEntry<'_>) {
    if socket.connection_status != SocketConnectionStatus::Connecting {
        return;
    }
    socket.connection_status = SocketConnectionStatus::Connected;
    apply_deferred_tcp_options(socket);
}

/// Gives a newly connected host socket the options it refused earlier.
fn apply_deferred_tcp_options(socket: &mut SocketEntry<'_>) {
    if !socket.tcp_state().is_ok_and(|tcp| tcp.options.deferred) {
        return;
    }
    // The guest's set already succeeded, so a host that still refuses the
    // options only keeps its earlier ones.
    let taken = socket
        .tcp_state()
        .is_ok_and(|tcp| give_host_tcp_options(socket, tcp.options).unwrap_or(false));
    if let Ok(tcp) = socket.tcp_state_mut() {
        tcp.options.deferred = !taken;
    }
}

/// Gives the guest's `TCP_NODELAY` and `SO_KEEPALIVE` from `options` to the
/// host socket of a connection through the host, and reports whether it took
/// them. Any other socket reports that it took them: its host socket, if any,
/// gets them once it connects, and a listener's connections get them as they
/// are accepted. A host may refuse them only while a connect is pending or
/// after a connection failed; any other failure is an error. A connect counts
/// as pending until the provider sees it complete, which gives the options
/// again, even if the host completed it since it refused them.
fn give_host_tcp_options(socket: &SocketEntry<'_>, options: TcpOptions) -> BrokerResult<bool> {
    let tcp = socket.tcp_state()?;
    let TcpDescriptor::ExternalInet(host) = &tcp.descriptor else {
        return Ok(true);
    };
    let Err(error) = apply_tcp_options(host, options) else {
        return Ok(true);
    };
    if let Some(error) = error.broker_resource_error() {
        return Err(error);
    }
    socket.core().hook(HookPoint::OptionsRefused(socket.id()));
    let may_refuse = matches!(
        socket.connection_status,
        SocketConnectionStatus::Connecting | SocketConnectionStatus::Failed(_)
    ) || tcp.connection_failed
        || host.error_pending().map_err(broker_error_from_errno)?;
    if may_refuse {
        Ok(false)
    } else {
        Err(broker_error_from_errno(error))
    }
}

/// Records the failure that an external operation reported: a pending
/// connect fails with `error`, and an established external connection is
/// marked failed, as [`TcpSocketState::connection_failed`] describes, and
/// can neither receive nor send, whatever events its host raises.
///
/// A host-addressed socket whose connect fails closes its host socket if the guest did not name
/// its port. This releases the port, as the host releases a port it chose for a native socket.
/// The socket still reports its local address.
fn fail_connection(socket: &mut SocketEntry<'_>, error: SocketError) {
    match socket.connection_status {
        SocketConnectionStatus::Connecting => {
            socket.connection_status = SocketConnectionStatus::Failed(error);
            let core = socket.core();
            if let Ok(tcp) = socket.tcp_state_mut() {
                // A failed connect no longer holds its pair of addresses.
                tcp.host_connection = None;
                if core.host_addressed()
                    && !tcp.named_port
                    && tcp.descriptor.is_external()
                    && let TcpDescriptor::ExternalInet(mut host) =
                        core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized)
                {
                    core.unwatch_host_socket(&mut host);
                }
            }
            let readiness = socket.own() | ReadinessFlags::ERROR;
            set_own_readiness(socket, readiness);
        }
        SocketConnectionStatus::Connected => {
            let Ok(tcp) = socket.tcp_state_mut() else {
                return;
            };
            if !tcp.descriptor.is_external() {
                return;
            }
            tcp.connection_failed = true;
            // As on the host, a connection that failed no longer holds its pair of addresses.
            end_host_connection(tcp);
            let readiness = readiness_from_events(socket, SocketEvents::HANGUP);
            set_own_readiness(socket, readiness);
        }
        _ => {}
    }
}

/// Whether a host error shows that its connection counts as established:
/// as the host contract states, a reset, or a stream that can no longer
/// send, is reported only of a connection that the peer took part in. So a
/// pending connect that reports one completed, even if no event has shown
/// it yet. A simultaneous open that the peer resets before it completes
/// counts too, as its socket then behaves as any reset connection's does. A
/// guest's abort of its own pending connect also resets, but the shutdown
/// that aborts it fails the connect first.
const fn shows_established(error: Errno) -> bool {
    matches!(error, Errno::CONNRESET | Errno::PIPE)
}

/// Records the failure that a host call reported with `error`, as
/// [`fail_connection`] describes, and returns the error the call reports.
fn fail_with_call_error(socket: &mut SocketEntry<'_>, error: Errno) -> BrokerResult<SocketError> {
    let reported = socket_operation_error_from_errno(error)?;
    if shows_established(error) {
        confirm_tcp_connected(socket);
    }
    fail_connection(socket, reported);
    Ok(reported)
}

/// Records the failure whose `error` the host socket's `take_error` took, as
/// [`fail_connection`] describes. An established connection keeps the error
/// for the guest's next error report.
fn fail_with_taken_error(socket: &mut SocketEntry<'_>, error: Errno) -> BrokerResult<()> {
    if shows_established(error) {
        confirm_tcp_connected(socket);
    }
    let error = socket_error_from_errno(error);
    fail_connection(socket, error);
    if socket.connection_status == SocketConnectionStatus::Connected {
        socket
            .tcp_state_mut()?
            .pending_errors
            .append(TcpPendingError::Socket(error));
        add_readiness(socket, ReadinessFlags::ERROR);
    }
    Ok(())
}

/// Aborts a pending connect through the host, when the guest shuts the socket down. The connect
/// fails with a reset.
///
/// The host socket is closed abortively, so the peer gets a reset if the host completed the
/// connection first. A host-addressed socket bound at a port the guest named keeps its host socket
/// instead, disconnected, so the port stays bound until the socket closes. If the host cannot
/// disconnect it, it is closed after all.
fn abort_pending_connect(socket: &mut SocketEntry<'_>) -> BrokerResult<()> {
    let core = socket.core();
    let tcp = socket.tcp_state_mut()?;
    // Like a native socket, a host-addressed socket keeps a port the guest named until it closes.
    let keep_port = core.host_addressed() && tcp.named_port;
    if !keep_port {
        tcp.descriptor
            .socket()?
            .set_linger_zero()
            .map_err(broker_error_from_errno)?;
    }
    if let TcpDescriptor::ExternalInet(mut host_socket) =
        core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized)
    {
        core.unwatch_host_socket(&mut host_socket);
        if keep_port {
            // If the host cannot stop the connect, the host socket closes, releasing the port.
            match host_socket.disconnect() {
                Ok(()) => tcp.descriptor = TcpDescriptor::Bound(host_socket),
                Err(_) => {
                    let _ = host_socket.set_linger_zero();
                }
            }
        }
    }
    // The aborted connect no longer holds its pair of addresses.
    tcp.host_connection = None;
    socket.connection_status = SocketConnectionStatus::Failed(SocketError::ConnectionReset);
    set_own_readiness(socket, ReadinessFlags::ERROR);
    Ok(())
}

/// Records the receive by `reader` for the peek continuation check, failing
/// with `WouldBlock` if it is a request past offset zero that does not
/// continue `reader`'s peek.
///
/// A peek longer than one transfer takes one request at each offset. A
/// receive by another reader between them may consume bytes the earlier
/// requests returned, so the rest of the peek would not follow them. The
/// interrupted reader then returns the bytes it already has.
fn continue_peek(
    tcp: &mut TcpSocketState,
    reader: ObjectHandle,
    flags: ReceiveFlags,
    peek_offset: usize,
) -> BrokerResult<()> {
    if !flags.contains(ReceiveFlags::PEEK) {
        tcp.peek_reader = None;
    } else if peek_offset == 0 {
        tcp.peek_reader = Some(reader);
    } else if tcp.peek_reader != Some(reader) {
        return Err(BrokerError::WouldBlock);
    }
    Ok(())
}

fn validate_peek_window(
    length: usize,
    peek_offset: usize,
    peek_length: usize,
) -> BrokerResult<usize> {
    let peek_end = peek_offset
        .checked_add(length)
        .ok_or(BrokerError::UnsupportedOperation)?;
    let canonical_length = peek_length
        .checked_sub(peek_offset)
        .map(|remaining| remaining.min(MAX_SOCKET_TRANSFER_SIZE as usize));
    if peek_length > MAX_SOCKET_PEEK_SIZE as usize
        || (!single_window_peek(length, peek_offset, peek_length)
            && (!peek_offset.is_multiple_of(MAX_SOCKET_TRANSFER_SIZE as usize)
                || canonical_length != Some(length)))
    {
        return Err(BrokerError::UnsupportedOperation);
    }
    Ok(peek_end)
}

/// Returns whether a peek is one window, which reads straight into its
/// output, rather than one of several served from the peek cache.
fn single_window_peek(length: usize, peek_offset: usize, peek_length: usize) -> bool {
    peek_offset == 0 && peek_length == length
}

/// Allocates the peek cache a multi-window peek at offset zero reads into,
/// before its socket is locked, so the lock is not held while zeroing a
/// large peek window.
///
/// Any other receive reads straight into its output or is served from the
/// cache, and gets an empty buffer. So does an invalid peek window, whose
/// receive reports the error after its other checks.
pub(super) fn tcp_peek_buffer(
    length: usize,
    flags: ReceiveFlags,
    peek_offset: usize,
    peek_length: usize,
) -> BrokerResult<Vec<u8>> {
    if !flags.contains(ReceiveFlags::PEEK)
        || peek_offset != 0
        || single_window_peek(length, peek_offset, peek_length)
        || validate_peek_window(length, peek_offset, peek_length).is_err()
    {
        return Ok(Vec::new());
    }
    zeroed_vec(peek_length)
}

fn receive_socket(
    socket: &mut SocketEntry<'_>,
    output: RawParts<'_>,
    peek_buffer: Vec<u8>,
    flags: ReceiveFlags,
    peek_offset: usize,
    peek_length: usize,
) -> BrokerResult<ReceiveOutcome> {
    let length = output.len();
    if socket.kind() != SocketKind::Tcp {
        return Ok(ReceiveOutcome::Failed(SocketError::InvalidArgument));
    }
    if guest_reset_pending(socket)? && socket.tcp_state()?.descriptor.queued_bytes()? == 0 {
        if !consume_pending_guest_reset(socket, true)? {
            return Err(BrokerError::Internal);
        }
        return Ok(ReceiveOutcome::Failed(SocketError::ConnectionReset));
    }
    match socket.connection_status {
        SocketConnectionStatus::Unconnected => {
            return Ok(ReceiveOutcome::Failed(SocketError::NotConnected));
        }
        SocketConnectionStatus::Failed(error) => {
            return Ok(ReceiveOutcome::Failed(error));
        }
        _ => {}
    }
    let peek = flags.contains(ReceiveFlags::PEEK);
    if !peek {
        if peek_offset != 0 || peek_length != 0 {
            return Err(BrokerError::UnsupportedOperation);
        }
        socket.tcp_state_mut()?.peek_cache = None;
        return receive_socket_once(socket, output, ReceiveMode::Read);
    }

    let peek_end = validate_peek_window(length, peek_offset, peek_length)?;
    if flags.contains(ReceiveFlags::WAITALL)
        && !receive_closed(socket)
        && socket.tcp_state()?.descriptor.queued_bytes()? < peek_length
    {
        let tcp = socket.tcp_state_mut()?;
        tcp.peek_waitall = Some(PeekWaitAll {
            length: tcp
                .peek_waitall
                .map_or(peek_length, |wait| wait.length.min(peek_length)),
            since: Instant::now(),
        });
        // The host reports no arrival while data is queued, so the event
        // thread polls until the peek's data arrives.
        if !Poller::REPORTS_EVERY_ARRIVAL && tcp.descriptor.is_external() {
            socket.core().posted.post(socket.id());
        }
        return Err(BrokerError::WouldBlock);
    }
    let peek_mode = if flags.contains(ReceiveFlags::WAITALL) {
        ReceiveMode::PeekAll
    } else {
        ReceiveMode::Peek
    };
    if single_window_peek(length, peek_offset, peek_length) {
        socket.tcp_state_mut()?.peek_cache = None;
        return receive_socket_once(socket, output, peek_mode);
    }

    let refresh_exhausted_cache = match socket.tcp_state()?.peek_cache.as_ref() {
        Some(cache) if cache.requested_length == peek_length && cache.data.len() <= peek_offset => {
            socket.tcp_state()?.descriptor.queued_bytes()? > cache.data.len()
        }
        _ => false,
    };
    let refresh = peek_offset == 0
        || socket
            .tcp_state()?
            .peek_cache
            .as_ref()
            .is_none_or(|cache| cache.requested_length != peek_length)
        || refresh_exhausted_cache;
    if refresh {
        socket.tcp_state_mut()?.peek_cache = None;
        let mut data = if peek_buffer.len() == peek_length {
            peek_buffer
        } else {
            zeroed_vec(peek_length)?
        };
        let part = [RawBytes::from(data.as_mut_slice())];
        match receive_socket_once(socket, RawParts::from(&part), peek_mode)? {
            ReceiveOutcome::Received(received) => {
                data.truncate(received);
                socket.tcp_state_mut()?.peek_cache = Some(PeekCache {
                    requested_length: peek_length,
                    data,
                });
            }
            outcome => return Ok(outcome),
        }
    }

    let exhausted = socket
        .tcp_state()?
        .peek_cache
        .as_ref()
        .ok_or(BrokerError::Internal)?
        .data
        .len()
        <= peek_offset;
    if exhausted {
        socket.tcp_state_mut()?.peek_cache = None;
        return if receive_closed(socket) {
            // The stream ended earlier, and the whole connection may have ended since.
            release_ended_host_connection(socket, SocketEvents::HANGUP)?;
            Ok(ReceiveOutcome::EndOfStream)
        } else {
            Err(BrokerError::WouldBlock)
        };
    }
    let tcp = socket.tcp_state_mut()?;
    let cache = tcp.peek_cache.as_ref().ok_or(BrokerError::Internal)?;
    let end = peek_end.min(cache.data.len());
    output.copy_from_slice(&cache.data[peek_offset..end]);
    if end < peek_end || end == peek_length {
        tcp.peek_cache = None;
    }
    Ok(ReceiveOutcome::Received(end - peek_offset))
}

fn receive_socket_once(
    socket: &mut SocketEntry<'_>,
    output: RawParts<'_>,
    mode: ReceiveMode,
) -> BrokerResult<ReceiveOutcome> {
    socket.core().hook(HookPoint::Receiving(socket.id()));
    loop {
        let received = match socket.tcp_state()?.descriptor.receive(output, mode)? {
            Ok(received) => received,
            Err(Errno::INTR) => continue,
            Err(Errno::AGAIN) => {
                socket.core().hook(HookPoint::Eagain(socket.id()));
                clear_readiness(socket, ReadinessFlags::READ);
                return Err(BrokerError::WouldBlock);
            }
            Err(error) => {
                if take_late_guest_reset(socket)? {
                    return Ok(ReceiveOutcome::Failed(SocketError::ConnectionReset));
                }
                // A connection's failure, once reported, ends the stream.
                if !socket.tcp_state()?.connection_failed {
                    let error = fail_with_call_error(socket, error)?;
                    let _ = consume_synchronous_error(socket);
                    return Ok(ReceiveOutcome::Failed(error));
                }
                socket_operation_error_from_errno(error)?;
                0
            }
        };
        if received == 0 {
            if take_late_guest_reset(socket)? {
                return Ok(ReceiveOutcome::Failed(SocketError::ConnectionReset));
            }
            confirm_tcp_connected(socket);
            // The stream can end before the host's event that the connection closed arrives.
            release_ended_host_connection(socket, SocketEvents::HANGUP)?;
            let readiness = if socket.read_shutdown {
                ReadinessFlags::READ
            } else {
                ReadinessFlags::READ | ReadinessFlags::HANGUP
            };
            add_readiness(socket, readiness);
            return Ok(ReceiveOutcome::EndOfStream);
        }
        confirm_tcp_connected(socket);
        let terminal_readable =
            socket.read_shutdown || socket.own().contains(ReadinessFlags::HANGUP);
        if !mode.is_peek() && !terminal_readable && nothing_to_receive(socket) {
            clear_readiness(socket, ReadinessFlags::READ);
        }
        return Ok(ReceiveOutcome::Received(received));
    }
}

fn apply_tcp_options(socket: &Socket, options: TcpOptions) -> Result<(), Errno> {
    socket.set_no_delay(options.no_delay)?;
    socket.set_keep_alive(options.keep_alive)
}

fn shutdown_tcp_stream(
    socket: &mut SocketEntry<'_>,
    mode: ShutdownMode,
) -> BrokerResult<SocketOutcome<()>> {
    if mode == ShutdownMode::Abort {
        if socket.tcp_state()?.descriptor.is_external() {
            socket
                .tcp_state()?
                .descriptor
                .socket()?
                .set_linger_zero()
                .map_err(broker_error_from_errno)?;
        }
        socket.tcp_state_mut()?.abortive_close = true;
        return Ok(SocketOutcome::Completed(()));
    }
    if socket.tcp_state()?.listening {
        return Ok(SocketOutcome::Failed(SocketError::NotConnected));
    }
    // A failed socket has no connection to shut down.
    if matches!(
        socket.tcp_state()?.descriptor,
        TcpDescriptor::Unrealized | TcpDescriptor::Bound(_) | TcpDescriptor::Listener(_)
    ) || matches!(socket.connection_status, SocketConnectionStatus::Failed(_))
    {
        return Ok(SocketOutcome::Failed(SocketError::NotConnected));
    }
    let (add, clear, shuts_down_read, shuts_down_write) = match mode {
        ShutdownMode::Read => (
            ReadinessFlags::READ | ReadinessFlags::HANGUP,
            ReadinessFlags::default(),
            true,
            false,
        ),
        ShutdownMode::Write => (
            ReadinessFlags::default(),
            ReadinessFlags::WRITE,
            false,
            true,
        ),
        ShutdownMode::Both => (
            ReadinessFlags::READ | ReadinessFlags::HANGUP,
            ReadinessFlags::WRITE,
            true,
            true,
        ),
        _ => return Err(BrokerError::UnsupportedOperation),
    };
    if let TcpDescriptor::Internal(end) = &socket.tcp_state()?.descriptor {
        // A stream keeps the data queued before a read shutdown readable and
        // discards later data. This is the broker's choice for its own
        // streams; hosts differ in what data a read shutdown lets arrive.
        if shuts_down_read {
            end.shutdown_read();
        }
        if shuts_down_write {
            end.finish();
        }
    } else {
        if socket.connection_status == SocketConnectionStatus::Connecting {
            let host = socket.tcp_state()?.descriptor.socket()?;
            if host.connect_pending().map_err(broker_error_from_errno)? {
                abort_pending_connect(socket)?;
                return Ok(SocketOutcome::Completed(()));
            }
            // The connect has ended. If it failed, or completed and then its
            // connection failed, its error is pending, and there is nothing
            // to shut down. Checking only now catches a connect that fails
            // just before the check above.
            if let Some(error) = host.take_error().map_err(broker_error_from_errno)? {
                fail_with_taken_error(socket, error)?;
                return Ok(SocketOutcome::Failed(SocketError::NotConnected));
            }
        }
        // A failed connection has nothing to shut down, and an error not yet
        // reported stays pending.
        if socket.tcp_state()?.connection_failed
            || socket
                .tcp_state()?
                .descriptor
                .socket()?
                .error_pending()
                .map_err(broker_error_from_errno)?
        {
            release_ended_host_connection(socket, SocketEvents::HANGUP)?;
            return Ok(SocketOutcome::Failed(SocketError::NotConnected));
        }
        let host_shutdown = match (shuts_down_read, shuts_down_write) {
            (true, true) => Shutdown::Both,
            (true, false) => Shutdown::Read,
            (false, _) => Shutdown::Write,
        };
        loop {
            match socket
                .tcp_state()?
                .descriptor
                .socket()?
                .shutdown(host_shutdown)
            {
                Ok(()) => break,
                Err(Errno::INTR) => {}
                // The connection failed or is not yet connected, which an
                // event or a later call reports, whatever error the shutdown
                // fails with.
                Err(error) => {
                    socket_operation_error_from_errno(error)?;
                    release_ended_host_connection(socket, SocketEvents::HANGUP)?;
                    return Ok(SocketOutcome::Failed(SocketError::NotConnected));
                }
            }
        }
        // If the peer already closed its end, it may acknowledge the socket's shutdown at once.
        // That ends the connection before any event shows that it closed.
        release_ended_host_connection(socket, SocketEvents::HANGUP)?;
    }
    socket.read_shutdown |= shuts_down_read;
    socket.write_shutdown |= shuts_down_write;
    let republish_readiness =
        shuts_down_read && socket.tcp_state_mut()?.peek_waitall.take().is_some();
    let current = socket.own();
    let readiness = with_tcp_closed(socket, ReadinessFlags((current.0 & !clear.0) | add.0));
    if republish_readiness {
        republish_own_readiness(socket, readiness);
    } else {
        set_own_readiness(socket, readiness);
    }
    Ok(SocketOutcome::Completed(()))
}

/// Applies host `events`, raised under `token`, to the socket.
///
/// Returns whether the event thread should apply an empty event soon,
/// because a peek waits for more data than the socket holds and its host
/// does not report each arrival.
pub(super) fn handle_socket_event(
    socket: &mut SocketEntry<'_>,
    token: u64,
    events: SocketEvents,
) -> BrokerResult<bool> {
    let listener_event = token & LISTENER_EVENT_TOKEN_FLAG != 0;
    // An internal endpoint's wakeups carry no events; its stream's state is
    // the source of truth.
    let (mut events, polled) = match &socket.tcp_state()?.descriptor {
        // A host listener's event may mean a connection to accept, or an error the accept reports.
        // An accept may have taken the connection since, so an edge counts only while one waits.
        // A host-addressed listener's host socket was watched before it listened, and polled as
        // hung up then. So a hang-up under its listener token means nothing.
        TcpDescriptor::Listener(listener) => {
            let failed = events.contains(SocketEvents::ERROR)
                || (!listener_event && events.contains(SocketEvents::HANGUP));
            let readable = events.contains(SocketEvents::READABLE);
            // Inbound interception posts an event without flags to look again.
            let posted = listener_event && events == SocketEvents::empty();
            let role = socket.inbound_role();
            if let InboundRole::Diverted(proxy) = role {
                // Its in-memory connections keep their readiness, which is the queue's.
                clear_readiness(socket, ReadinessFlags::READ);
                if readable {
                    socket.core().posted.post(listener_token(proxy));
                }
                return Ok(false);
            }
            let waits = ((readable || posted) && listener.stream_readable() != Ok(false))
                || (role == InboundRole::Proxy && socket.inbound_clients_wait());
            // Such as after a source listener closed, resetting the clients that waited there.
            if posted && !failed && !waits {
                clear_readiness(socket, ReadinessFlags::READ);
            }
            // A host that reports readiness once until rearmed may report a client an accept took
            // after that accept rearmed the listener. Reporting it disarms the listener again, so
            // rearm it.
            if failed
                || waits
                || (readable && !Poller::REPORTS_EVERY_ARRIVAL && socket.refresh_host_read()?)
            {
                add_readiness(socket, ReadinessFlags::READ);
            }
            return Ok(false);
        }
        // A stale event from when the host socket was watched as a listener, such as before a
        // listen that failed.
        _ if listener_event => return Ok(false),
        TcpDescriptor::Internal(end) => (stream_events(end), false),
        TcpDescriptor::ExternalInet(_) => (events, !Poller::REPORTS_EVERY_ARRIVAL),
        TcpDescriptor::Unrealized | TcpDescriptor::Bound(_) => (events, false),
    };
    // A connection's failure, once reported, raises no more errors.
    if socket.tcp_state()?.connection_failed {
        events.remove(SocketEvents::ERROR);
    }
    let (republish_readiness, wait_pending) = if (polled || events.contains(SocketEvents::READABLE))
        && let Some(wait) = socket.tcp_state().ok().and_then(|tcp| tcp.peek_waitall)
    {
        let wait_ended = wait.since.elapsed() >= PEEK_WAITALL_INTEREST
            || socket
                .tcp_state()
                .and_then(|tcp| tcp.descriptor.queued_bytes())
                .ok()
                .is_none_or(|available| available >= wait.length);
        if wait_ended {
            socket.tcp_state_mut()?.peek_waitall = None;
        }
        (wait_ended, !wait_ended)
    } else {
        (false, false)
    };
    match socket.connection_status {
        SocketConnectionStatus::Connecting => {
            complete_connect(socket, events)?;
        }
        SocketConnectionStatus::Connected => {
            release_ended_host_connection(socket, events)?;
            set_own_readiness(socket, readiness_from_events(socket, events));
        }
        SocketConnectionStatus::Failed(SocketError::NotConnected) if socket.read_shutdown => {
            set_own_readiness(socket, ReadinessFlags::WRITE | ReadinessFlags::HANGUP);
        }
        SocketConnectionStatus::Failed(_) => {
            set_own_readiness(socket, ReadinessFlags::ERROR);
        }
        // A stale event of a host listener that a failed listen closed.
        SocketConnectionStatus::Unconnected => {}
        _ => return Err(BrokerError::Internal),
    }
    if republish_readiness {
        socket.inbox().republish();
    }
    Ok(polled && wait_pending && !peek_waitall_ended(socket))
}

/// Whether a socket's peek waiting for data can no longer receive more.
fn peek_waitall_ended(socket: &SocketEntry<'_>) -> bool {
    socket.connection_status != SocketConnectionStatus::Connected || receive_closed(socket)
}

/// Whether the socket's receive side is closed, so no data will arrive
/// beyond what it already holds.
fn receive_closed(socket: &SocketEntry<'_>) -> bool {
    let readiness = socket.own();
    socket.read_shutdown
        || readiness.contains(ReadinessFlags::HANGUP)
        || readiness.contains(ReadinessFlags::ERROR)
        || socket.tcp_state().is_ok_and(|tcp| tcp.connection_failed)
}

/// Releases a connected socket's pair of addresses once its host connection has ended, either with
/// an error or by closing both ways. The host reports an error only once the connection has ended.
///
/// The pair must be free by the time the guest can see that the connection ended. Recording a
/// failure that the host reported frees it through [`fail_connection`]. This runs on every other
/// path that can show the guest the end:
/// - the readiness that `events` bring;
/// - a receive that finds the end of the stream, even in data it peeked at;
/// - a shutdown, which may end the connection or find it ended.
fn release_ended_host_connection(
    socket: &mut SocketEntry<'_>,
    events: SocketEvents,
) -> BrokerResult<()> {
    let tcp = socket.tcp_state_mut()?;
    // `readiness_from_events` shows the guest a hang-up for either `READ_CLOSED` or `HANGUP`. An
    // event polled before the connection closed both ways may report only its read side closed,
    // so ask the host whether the connection ended.
    if events.contains(SocketEvents::ERROR)
        || (events.intersects(SocketEvents::READ_CLOSED | SocketEvents::HANGUP)
            && tcp.host_connection.is_some()
            && tcp
                .descriptor
                .socket()
                .is_ok_and(|host| matches!(host.connection_ended(), Ok(true))))
    {
        end_host_connection(tcp);
    }
    Ok(())
}

/// Records that a TCP socket's connection through the host ended while the socket stays open. As
/// on Linux, the connection no longer holds its pair of addresses, and the socket stops holding a
/// port that only the connection held.
fn end_host_connection(tcp: &mut TcpSocketState) {
    tcp.host_connection = None;
    if let Ok(host) = tcp.descriptor.socket() {
        host.release_connection_port();
    }
}

fn complete_connect(socket: &mut SocketEntry<'_>, events: SocketEvents) -> BrokerResult<()> {
    if !socket.tcp_state()?.descriptor.is_external() {
        return Err(BrokerError::Internal);
    }
    match socket.tcp_state()?.descriptor.socket()?.take_error() {
        Ok(Some(error)) => {
            fail_with_taken_error(socket, error)?;
            // A connection that the host established applies the event as
            // any established connection's does.
            if socket.connection_status == SocketConnectionStatus::Connected {
                set_own_readiness(socket, readiness_from_events(socket, events));
            }
            Ok(())
        }
        Ok(None) if events.contains(SocketEvents::WRITABLE) => {
            confirm_tcp_connected(socket);
            // The connection may have ended already, if the guest shut it down before the
            // provider saw it complete.
            release_ended_host_connection(socket, events)?;
            set_own_readiness(socket, readiness_from_events(socket, events));
            Ok(())
        }
        Ok(None) => {
            set_own_readiness(socket, ReadinessFlags::default());
            Ok(())
        }
        Err(error) => Err(broker_error_from_errno(error)),
    }
}

impl SocketEntry<'_> {
    /// Applies a guest reset another socket posted to this socket's inbox.
    pub(super) fn drain_guest_reset(&mut self) -> BrokerResult<()> {
        let mut inbox = self.inbox();
        if !inbox.reset_posted {
            return Ok(());
        }
        inbox.reset_posted = false;
        let tcp = self.tcp_state_mut()?;
        if let Some(endpoint) = tcp.guest_endpoint.as_mut()
            && endpoint.reset_state == GuestTcpResetState::None
        {
            endpoint.reset_state = GuestTcpResetState::Pending;
            tcp.pending_errors.append(TcpPendingError::GuestReset);
            inbox.own = inbox.own
                | ReadinessFlags::READ
                | ReadinessFlags::ERROR
                | ReadinessFlags::HANGUP
                | ReadinessFlags::CLOSED;
        }
        inbox.publish();
        Ok(())
    }

    pub(super) fn send_tcp_socket(
        &mut self,
        data: RawParts<'_>,
    ) -> BrokerResult<SocketOutcome<usize>> {
        if self.kind() != SocketKind::Tcp {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        }
        if self.write_shutdown {
            return Ok(SocketOutcome::Failed(SocketError::Shutdown));
        }
        if guest_reset_pending(self)? {
            if !consume_pending_guest_reset(self, true)? {
                return Err(BrokerError::Internal);
            }
            return Ok(SocketOutcome::Failed(SocketError::ConnectionReset));
        }
        match self.connection_status {
            SocketConnectionStatus::Unconnected => {
                return Ok(SocketOutcome::Failed(SocketError::NotConnected));
            }
            SocketConnectionStatus::Failed(error) => return Ok(SocketOutcome::Failed(error)),
            _ => {}
        }
        if self.tcp_state()?.connection_failed {
            return Ok(SocketOutcome::Failed(SocketError::NotConnected));
        }
        loop {
            match self.tcp_state()?.descriptor.send(data)? {
                Ok(sent) => {
                    if sent != 0 {
                        confirm_tcp_connected(self);
                    }
                    return Ok(SocketOutcome::Completed(sent));
                }
                Err(Errno::INTR) => {}
                Err(Errno::AGAIN) => {
                    clear_readiness(self, ReadinessFlags::WRITE);
                    return Err(BrokerError::WouldBlock);
                }
                Err(error) => {
                    if take_late_guest_reset(self)? {
                        return Ok(SocketOutcome::Failed(SocketError::ConnectionReset));
                    }
                    let error = fail_with_call_error(self, error)?;
                    let _ = consume_synchronous_error(self);
                    return Ok(SocketOutcome::Failed(error));
                }
            }
        }
    }

    /// Receives into `output`; a multi-window peek at offset zero reads into
    /// `peek_buffer`, which [`tcp_peek_buffer`] allocated for this request.
    pub(super) fn receive_tcp_socket(
        &mut self,
        reader: ObjectHandle,
        output: RawParts<'_>,
        peek_buffer: Vec<u8>,
        flags: ReceiveFlags,
        peek_offset: usize,
        peek_length: usize,
    ) -> BrokerResult<ReceiveOutcome> {
        let mut ended_peek_wait = false;
        if self.kind() == SocketKind::Tcp {
            let tcp = self.tcp_state_mut()?;
            continue_peek(tcp, reader, flags, peek_offset)?;
            // Any other receive may mean the guest stopped waiting for a
            // `MSG_PEEK | MSG_WAITALL` peek's data, so stop watching for it.
            // Republishing readiness lets a peek another thread still waits
            // in retry, which watches for its data again.
            if !(flags.contains(ReceiveFlags::PEEK) && flags.contains(ReceiveFlags::WAITALL)) {
                ended_peek_wait = tcp.peek_waitall.take().is_some();
            }
        }
        let outcome = receive_socket(self, output, peek_buffer, flags, peek_offset, peek_length);
        if ended_peek_wait {
            self.inbox().republish();
        }
        outcome
    }

    pub(super) fn set_tcp_socket_option(&mut self, value: SocketOptionValue) -> BrokerResult<()> {
        if self.kind() != SocketKind::Tcp {
            return Err(BrokerError::UnsupportedOperation);
        }
        if let SocketOptionValue::ReuseAddress(value) = value {
            return self.set_host_addressed_reuse_address(value);
        }
        let mut options = self.tcp_state()?.options;
        match value {
            SocketOptionValue::NoDelay(value) => options.no_delay = value,
            SocketOptionValue::KeepAlive(value) => options.keep_alive = value,
            _ => return Err(BrokerError::UnsupportedOperation),
        }
        // A host socket that refuses the options gets them if it connects.
        options.deferred = !give_host_tcp_options(self, options)?;
        self.tcp_state_mut()?.options = options;
        Ok(())
    }

    pub(super) fn get_tcp_socket_option(
        &self,
        name: SocketOptionName,
    ) -> BrokerResult<SocketOptionValue> {
        if self.kind() != SocketKind::Tcp {
            return Err(BrokerError::UnsupportedOperation);
        }
        // A connection's host socket gets `TCP_NODELAY` and `SO_KEEPALIVE` when
        // it connects or is accepted, on each later set, and once a connect
        // completes after it refused them. So these options are answered from
        // the guest's settings, which a host socket may not have yet.
        let options = self.tcp_state()?.options;
        match name {
            SocketOptionName::NoDelay => Ok(SocketOptionValue::NoDelay(options.no_delay)),
            SocketOptionName::KeepAlive => Ok(SocketOptionValue::KeepAlive(options.keep_alive)),
            SocketOptionName::ReuseAddress if self.core().host_addressed() => {
                Ok(SocketOptionValue::ReuseAddress(options.reuse_address))
            }
            _ => Err(BrokerError::UnsupportedOperation),
        }
    }

    /// Sets a host-addressed socket's `SO_REUSEADDR`.
    ///
    /// The value goes to the socket's host socket, if any, for its later binds and listens and for
    /// the connections it accepts. It also goes to the socket's share of a [`HostPortReservation`],
    /// if any. For a listener, the connections queued on it from now on take it too.
    fn set_host_addressed_reuse_address(&mut self, value: bool) -> BrokerResult<()> {
        if !self.core().host_addressed() {
            return Err(BrokerError::UnsupportedOperation);
        }
        // Hold `topology`, so that a listener's host socket and its in-memory connects take the
        // change together. Then no in-memory connect misses a change that a connection the host
        // accepted already took.
        let mut topology = self.topology();
        let id = self.id();
        let tcp = self.tcp_state_mut()?;
        let host = match &tcp.descriptor {
            TcpDescriptor::ExternalInet(_) if tcp.redirected => None,
            TcpDescriptor::Bound(host)
            | TcpDescriptor::ExternalInet(host)
            | TcpDescriptor::Listener(host) => Some(host),
            TcpDescriptor::Unrealized | TcpDescriptor::Internal(_) => None,
        };
        if let Some(host) = host {
            host.set_reuse_address(value)
                .map_err(broker_error_from_errno)?;
        }
        if let Some(share) = &mut tcp.port_share
            && let Err(error) = share.set_reuse_address(value)
        {
            if let Some(host) = host {
                // Best effort: restore the host socket's previous value.
                let _ = host.set_reuse_address(tcp.options.reuse_address);
            }
            return Err(error);
        }
        tcp.options.reuse_address = value;
        if tcp.listening
            && let Some(port) = topology
                .tcp
                .listeners
                .get_mut(&id)
                .and_then(|listener| listener.port.as_mut())
        {
            // The connections queued on the listener from now on take the option.
            port.reuse_address = value;
        }
        Ok(())
    }

    pub(super) fn shutdown_tcp_socket(
        &mut self,
        mode: ShutdownMode,
    ) -> BrokerResult<SocketOutcome<()>> {
        if self.kind() != SocketKind::Tcp {
            return Err(BrokerError::Internal);
        }
        self.tcp_state_mut()?.peek_cache = None;
        if mode != ShutdownMode::StopListening {
            return shutdown_tcp_stream(self, mode);
        }
        if !self.tcp_state()?.listening {
            return Ok(SocketOutcome::Failed(SocketError::NotConnected));
        }
        let mut topology = self.topology();
        let (listener, sources) = topology.tcp.remove_listener(self.id());
        let listener = listener.ok_or(BrokerError::Internal)?;
        post_inbound_sources(self.core(), &sources);
        if self.core().host_addressed()
            && let Some(address) = self.guest_local_address
        {
            topology.tcp.remove_binding(address.port(), self.id());
            // The socket keeps a port the guest named until it closes, as a native socket does.
            let named_port = self.tcp_state()?.named_port;
            self.stop_host_addressed_listener(named_port);
        }
        let tcp = self.tcp_state_mut()?;
        tcp.listening = false;
        tcp.peek_waitall = None;
        self.read_shutdown = true;
        self.connection_status = SocketConnectionStatus::Failed(SocketError::NotConnected);
        {
            let mut inbox = listener.inbox.lock();
            inbox.queue_ready = false;
            inbox.set_own(ReadinessFlags::WRITE | ReadinessFlags::HANGUP);
        }
        topology.discard_listener_queue(listener.queue);
        drop(topology);
        self.close_host_listener();
        Ok(SocketOutcome::Completed(()))
    }

    /// Stops a host-addressed listener's host socket. Runs under `topology`, once the listener's
    /// binding is removed from it, so no guest socket's connect reaches the listener from then on,
    /// in memory or through the host.
    ///
    /// The host socket stops listening, which resets the host clients it did not accept. It stays
    /// bound, kept in the listener's [`HostPortReservation`], for the connections the listener
    /// accepted in memory. If the host fails to stop it, it is closed instead, as
    /// [`HostPortReservation::hold_listener`] describes. If `keep_port`, the listener also keeps
    /// its share of the port, so the port stays bound for the listener too.
    fn stop_host_addressed_listener(&mut self, keep_port: bool) {
        let core = self.core();
        let Ok(tcp) = self.tcp_state_mut() else {
            return;
        };
        if let TcpDescriptor::Listener(_) = tcp.descriptor
            && let TcpDescriptor::Listener(mut host) =
                core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized)
        {
            core.unwatch_host_socket(&mut host);
            if let Some(share) = &tcp.port_share {
                share.port.hold_listener(host);
            }
        }
        if !keep_port {
            tcp.port_share = None;
        }
    }

    /// Hands back a listener's host socket, if any: a rule's resets its clients until a guest
    /// listens again, and a mirror's closes.
    fn close_host_listener(&mut self) {
        let core = self.core();
        let port = self.guest_local_address.map_or(0, |address| address.port());
        if let Ok(tcp) = self.tcp_state_mut()
            && matches!(tcp.descriptor, TcpDescriptor::Listener(_))
            && let TcpDescriptor::Listener(host) =
                core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized)
        {
            core.release_published(Protocol::Tcp, port, host);
        }
    }

    pub(super) fn bind_tcp_socket(
        &mut self,
        binding: GuestSocketBinding,
        already_bound: bool,
    ) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        if already_bound {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        }
        let guest_address = binding.local_address();
        self.topology().tcp.insert_binding(TcpBinding {
            socket_id: self.id(),
            address: TcpBindingAddress::Guest(binding),
        })?;
        self.guest_local_address = Some(guest_address);
        Ok(SocketOutcome::Completed(guest_address))
    }

    /// Binds a host-addressed socket's host socket at `requested`, with the socket's
    /// `SO_REUSEADDR`. Returns the address the host bound. A failed bind leaves the socket as it
    /// was.
    ///
    /// For port 0, the host chooses the port, as it would for its own socket with the same
    /// `SO_REUSEADDR`. The host socket then binds that port explicitly, as if the guest had named
    /// it. The host keeps an explicitly bound port bound when the socket stops listening, but
    /// releases a port it chose. The connections that the socket accepted in memory need the port
    /// kept. So once the socket stops listening, its host socket keeps the port bound only for
    /// them, as [`Self::stop_host_addressed_listener`] describes. Wherever else the host would
    /// release a port it chose, the broker closes the host socket instead. That happens when the
    /// guest aborts a connect, and when a connect fails other than by a rejection that allows
    /// another attempt. After a connection through the host ends, though, the port stays bound
    /// until the socket closes, while the host would release it on a reset. Closing the host
    /// socket then would discard data the guest has yet to read.
    ///
    /// To choose the port, the broker binds a probe socket at port 0, and the host picks its port.
    /// With `SO_REUSEADDR`, the probe keeps the port until the host socket has bound it too, as two
    /// sockets that do not listen can share it. Meanwhile, another bind at port 0 can choose the
    /// port only where it could once the socket holds it. Without `SO_REUSEADDR`, the probe closes
    /// before the host socket binds. If another socket takes the port in between, the bind fails
    /// and the host chooses again, up to `MAX_PORT_CHOICES` times.
    pub(super) fn bind_host_addressed_tcp(
        &mut self,
        requested: SocketAddrV4,
    ) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        if self.guest_local_address.is_some()
            || !matches!(self.tcp_state()?.descriptor, TcpDescriptor::Unrealized)
        {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        }
        // Read under the socket's `state`, where a change of the option is made too, so that the
        // bind uses the latest value.
        let reuse_address = self.tcp_state()?.options.reuse_address;
        let named_port = requested.port() != 0;
        let mut choices = 0;
        let bound = loop {
            let (address, chooser) = if named_port {
                (requested, None)
            } else {
                match host_chosen_port(requested, reuse_address)? {
                    Ok((address, chooser)) => (address, reuse_address.then_some(chooser)),
                    Err(error) => break Err(error),
                }
            };
            let host = match Socket::tcp() {
                Ok(host) => host,
                Err(error) => break Err(error),
            };
            // Bind with the socket's `SO_REUSEADDR` even at a port the host chose, so that later
            // binds find the port shared as the host's own socket would share it.
            let result = host.bind_as_guest(address, reuse_address);
            drop(chooser);
            match result {
                Ok(()) => break Ok(host),
                Err(Errno::ADDRINUSE) if !named_port && choices < MAX_PORT_CHOICES => choices += 1,
                Err(error) => break Err(error),
            }
        };
        let host = match bound {
            Ok(host) => host,
            Err(error) => {
                return host_addressed_error_from_errno(error).map(SocketOutcome::Failed);
            }
        };
        let local_address = host.local_address().map_err(broker_error_from_errno)?;
        let tcp = self.tcp_state_mut()?;
        tcp.descriptor = TcpDescriptor::Bound(host);
        tcp.named_port = named_port;
        self.guest_local_address = Some(local_address);
        Ok(SocketOutcome::Completed(local_address))
    }

    /// Undoes the bind that a [`Self::connect_host_addressed_tcp`] made for a socket that was
    /// unbound, after the connect started no connection. The socket is unbound again. This
    /// matches the host, which releases a port it chose for a connect that fails.
    fn undo_implicit_bind(&mut self) -> BrokerResult<()> {
        let core = self.core();
        let tcp = self.tcp_state_mut()?;
        if tcp.named_port {
            return Err(BrokerError::Internal);
        }
        // A bound non-listener has no topology entry, and only a host socket that tried to
        // connect has a poller watch.
        match core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized) {
            TcpDescriptor::Bound(host) => drop(host),
            TcpDescriptor::ExternalInet(mut host) => core.unwatch_host_socket(&mut host),
            TcpDescriptor::Unrealized => {}
            descriptor => {
                tcp.descriptor = descriptor;
                return Err(BrokerError::Internal);
            }
        }
        self.guest_local_address = None;
        Ok(())
    }

    pub(super) fn connect_tcp_destination(
        &mut self,
        requested_destination: SocketAddrV4,
        guest_source_lease: Option<GuestSourceLease>,
        egress: SocketEgressVerdict,
        original_destination: Option<SocketAddrV4>,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        if self.core().host_addressed() {
            // The provider chooses a host-addressed socket's port itself, so core's lease is not
            // needed.
            drop(guest_source_lease);
            return self.connect_host_addressed_tcp(
                requested_destination,
                egress,
                original_destination,
            );
        }
        debug_assert_eq!(egress, SocketEgressVerdict::Permitted);
        if self.guest_local_address.is_none() {
            return Err(PlatformConnectError::PeerUnchanged(BrokerError::Internal));
        }
        let mut topology = self.topology();
        let binding = topology
            .tcp
            .binding_for_socket(self.id())
            .ok_or(PlatformConnectError::PeerUnchanged(BrokerError::Internal))?;
        let destination = match topology.tcp.resolve_destination(requested_destination) {
            SocketOutcome::Completed(destination) => destination,
            SocketOutcome::Failed(error) => {
                drop(topology);
                drop(guest_source_lease);
                let status = SocketConnectionStatus::Failed(error);
                self.connection_status = status;
                set_own_readiness(self, ReadinessFlags::ERROR);
                return Ok(status);
            }
        };
        match destination {
            ResolvedTcpDestination::Internal {
                listener_id,
                concrete_address,
            } => {
                let routed = original_destination.unwrap_or(concrete_address);
                let source_address = binding
                    .guest()
                    .and_then(|guest| guest.source_address_for_destination(routed))
                    .ok_or(PlatformConnectError::PeerUnchanged(BrokerError::Internal))?;
                let guest_source_lease = guest_source_lease
                    .filter(|lease| lease.source_address() == source_address)
                    .ok_or(PlatformConnectError::PeerUnchanged(BrokerError::Internal))?;
                self.connect_internal_tcp(
                    &mut topology,
                    listener_id,
                    concrete_address,
                    guest_source_lease,
                    source_address,
                    original_destination,
                )
            }
            ResolvedTcpDestination::External(external_destination) => {
                drop(topology);
                drop(guest_source_lease);
                let guest_local_address = binding
                    .guest()
                    .and_then(|guest| guest.source_address_for_destination(external_destination))
                    .ok_or(PlatformConnectError::PeerUnchanged(BrokerError::Internal))?;
                self.connect_external_tcp_socket(
                    host_socket_destination(external_destination),
                    guest_local_address,
                    None,
                )
            }
        }
    }

    /// Connects a host-addressed socket to `requested_destination` through
    /// [`Self::start_host_addressed_connect`].
    ///
    /// If the connect starts no connection, a socket that was unbound before it is unbound again.
    /// The host releases a port it chose for a failed connect the same way. A socket that was
    /// already bound at a port the host chose keeps the port if the connect is only rejected, so
    /// that it can try again. If the connect fails, that socket closes its host socket, but like a
    /// native socket it still reports its address.
    fn connect_host_addressed_tcp(
        &mut self,
        requested_destination: SocketAddrV4,
        egress: SocketEgressVerdict,
        original_destination: Option<SocketAddrV4>,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        let binds_implicitly = self.guest_local_address.is_none();
        let result =
            self.start_host_addressed_connect(requested_destination, egress, original_destination);
        match result {
            Ok(SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected)
            | Err(PlatformConnectError::PeerIndeterminate(_)) => result,
            _ if binds_implicitly => match self.undo_implicit_bind() {
                Ok(()) => result,
                Err(error) => Err(PlatformConnectError::PeerIndeterminate(error)),
            },
            Ok(SocketConnectionStatus::Failed(_)) => {
                if let Ok(tcp) = self.tcp_state_mut()
                    && !tcp.named_port
                    && matches!(tcp.descriptor, TcpDescriptor::Bound(_))
                {
                    tcp.descriptor = TcpDescriptor::Unrealized;
                }
                result
            }
            _ => result,
        }
    }

    /// Starts a host-addressed socket's connect to `requested_destination`. The connect goes in
    /// memory if one of the provider's own listeners serves the destination. Otherwise it goes
    /// through the socket's host socket, if `egress` permits.
    ///
    /// A self-connect, to the socket's own local address, goes through the host socket even if a
    /// listener serves the destination, as long as `egress` permits it. A native socket's connect
    /// does the same. For a socket bound at the wildcard address, the source that the host's route
    /// reports decides whether the connect is a self-connect, though the host's TCP may choose
    /// another source.
    ///
    /// An unbound socket that connects in memory first binds a host socket at its source address
    /// and a port the host chooses. That host socket holds the port the connection uses. An
    /// unbound socket that connects through the host uses a new host socket, which the host binds
    /// as it connects.
    ///
    /// The socket stays as it was, apart from that bind, if policy denies the connect, if another
    /// connection uses its pair of addresses, or if the provider cannot learn what it needs from
    /// the host. The guest can then try again. But if the host started the connect and cannot stop
    /// it, the socket's connect fails instead.
    fn start_host_addressed_connect(
        &mut self,
        requested_destination: SocketAddrV4,
        egress: SocketEgressVerdict,
        original_destination: Option<SocketAddrV4>,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        let local_address = self.guest_local_address;
        let descriptor = &self
            .tcp_state()
            .map_err(PlatformConnectError::PeerUnchanged)?
            .descriptor;
        let ready = match local_address {
            Some(_) => matches!(descriptor, TcpDescriptor::Bound(_)),
            None => matches!(descriptor, TcpDescriptor::Unrealized),
        };
        if self.connection_status != SocketConnectionStatus::Unconnected || !ready {
            return Err(PlatformConnectError::PeerUnchanged(BrokerError::Internal));
        }
        let destination = match SocketAddressing::Host.normalize_destination(requested_destination)
        {
            Ok(destination) => destination,
            // Fail as the host fails a connect it cannot start, leaving the socket unchanged.
            Err(error) => return Err(PlatformConnectError::Rejected(error)),
        };
        // The connect may need these lookups of host state:
        // - whether the destination is one of the host's own addresses;
        // - for a socket that is unbound or bound to the wildcard address, which source address
        //   the host's route to the destination selects;
        // - for a socket bound to an exact address, whether that address is still the host's
        //   own. The host has no route from an address it has since dropped.
        // A lookup takes system calls, so it happens outside `topology`, and only once its answer
        // matters. The answers do not depend on the provider's sockets. Whether a listener serves
        // the destination, and which pairs of addresses their connections hold, do depend on
        // them. So those are decided under `topology`, which stays held through the bind and
        // connect that follow. Meanwhile no listener starts or stops serving the destination, and
        // no other connection takes a pair. The last two lookups apply to different sockets, so a
        // socket makes at most two. Each pass but the last makes one lookup, so there are at most
        // three passes.
        let bound_ip = local_address.map_or(Ipv4Addr::UNSPECIFIED, |address| *address.ip());
        let mut owns_destination = None;
        // The source address that the host's route selects, once asked. `Some(None)` if the host
        // could not tell.
        let mut preferred_source = None;
        let mut owns_source = None;
        let (mut topology, resolved) = loop {
            let topology = self.topology();
            let tcp = &topology.tcp;
            let resolved = tcp.resolve_host_addressed(destination, egress, owns_destination);
            let source_unknown = bound_ip.is_unspecified() && preferred_source.is_none();
            // Whether the socket connects to its own local address, judged by the source that the
            // host says it sends from.
            let self_connect = local_address.is_some_and(|address| {
                let source_ip = match preferred_source {
                    Some(source) => source,
                    None => (!bound_ip.is_unspecified()).then_some(bound_ip),
                };
                source_ip.is_some_and(|ip| SocketAddrV4::new(ip, address.port()) == destination)
            });
            let lookup = match resolved {
                None => HostLookup::OwnsDestination,
                Some(HostAddressedTcpDestination::Internal(_)) if source_unknown => {
                    HostLookup::PreferredSource
                }
                // On the host, a socket that connects to its own local address reaches itself
                // before any listener. So if policy permits the destination, the host socket
                // connects, as a native socket would. For a socket bound at the wildcard address,
                // this relies on the source that the route reports. If TCP then chooses another
                // source, the connect still goes only to a destination that policy permits. A
                // self-connect needs that permission too, because the host's packet filter may
                // send even it elsewhere.
                Some(HostAddressedTcpDestination::Internal(_))
                    if self_connect && egress == SocketEgressVerdict::Permitted =>
                {
                    break (topology, HostAddressedTcpDestination::External);
                }
                Some(HostAddressedTcpDestination::Internal(_))
                    if !bound_ip.is_unspecified() && owns_source.is_none() =>
                {
                    HostLookup::OwnsSource
                }
                Some(resolved) => break (topology, resolved),
            };
            drop(topology);
            match lookup {
                HostLookup::OwnsDestination => {
                    let owned = Socket::owns_address(*destination.ip());
                    owns_destination = Some(owned.map_err(rejected_from_errno)?);
                }
                // A diverted connection keeps the source it would have had.
                HostLookup::PreferredSource => {
                    let routed = original_destination.unwrap_or(destination);
                    preferred_source =
                        Some(Socket::preferred_source_for(routed).map_err(rejected_from_errno)?);
                }
                HostLookup::OwnsSource => {
                    owns_source = Some(match owns_destination {
                        Some(owned) if bound_ip == *destination.ip() => owned,
                        _ => Socket::owns_address(bound_ip).map_err(rejected_from_errno)?,
                    });
                }
            }
        };
        match resolved {
            HostAddressedTcpDestination::Internal(listener_id) => {
                // Fail as the host fails a connect from a bound address it no longer owns, leaving
                // the socket unchanged.
                if owns_source == Some(false) {
                    return Err(PlatformConnectError::Rejected(
                        SocketError::NetworkUnreachable,
                    ));
                }
                // If the probe can't tell the route's source, use the destination's IP, which is
                // one of the host's own. That IP is a valid source, as the connection never
                // leaves the provider's memory. A route without a source address of its own
                // gives the unspecified address, which is kept, as the host's own connect does.
                let source_ip = match preferred_source {
                    Some(source) => source.unwrap_or(*destination.ip()),
                    None => bound_ip,
                };
                let source = match local_address {
                    Some(address) => SocketAddrV4::new(source_ip, address.port()),
                    // Bind a host socket at the source IP and a port the host chooses. It holds the
                    // local address of the connection. The host's own connect can reuse a port for
                    // connections to different destinations, which a bind usually does not. So
                    // these connections can run out of ports sooner.
                    None => match self.bind_host_addressed_tcp(SocketAddrV4::new(source_ip, 0)) {
                        Ok(SocketOutcome::Completed(address)) => address,
                        // Fail as the host fails a connect when it finds no free port.
                        Ok(SocketOutcome::Failed(SocketError::AddressInUse)) => {
                            return Err(PlatformConnectError::Rejected(
                                SocketError::AddressNotAvailable,
                            ));
                        }
                        Ok(SocketOutcome::Failed(error)) => {
                            return Err(PlatformConnectError::Rejected(error));
                        }
                        Err(error) => return Err(PlatformConnectError::PeerUnchanged(error)),
                    },
                };
                self.connect_host_addressed_internal(
                    &mut topology,
                    listener_id,
                    source,
                    destination,
                    original_destination,
                )
            }
            // The connect starts under `topology`. So meanwhile, none of the provider's own
            // listeners can start listening at the destination and take the connect as a host
            // client. Nor can an in-memory connection take its pair. If an in-memory connection
            // already holds the pair, the connect fails, as it would on the host. The host itself
            // checks the pairs of connections through the host.
            HostAddressedTcpDestination::External => {
                let pairs = &mut topology.tcp.host_addressed_pairs;
                // Only an exact bind fixes the source address before TCP connects. For a wildcard
                // bind, or none, `connect_external_tcp_socket` checks the actual pair once the
                // host chooses it, still under `topology`.
                if let Some(local_address) = local_address
                    && !bound_ip.is_unspecified()
                    && (pairs.memory_pair_in_use(local_address, destination)
                        || pairs.redirected_pair_in_use(local_address, destination))
                {
                    return Err(PlatformConnectError::Rejected(
                        SocketError::AddressNotAvailable,
                    ));
                }
                pairs
                    .try_reserve_host_pair(false)
                    .map_err(PlatformConnectError::PeerUnchanged)?;
                // An unbound socket's new host socket is bound by the host as it connects, as a
                // native socket's is.
                let local_address =
                    local_address.unwrap_or(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0));
                let status =
                    self.connect_external_tcp_socket(destination, local_address, Some(topology))?;
                adopt_host_local_address(self);
                Ok(status)
            }
            HostAddressedTcpDestination::Refused => {
                drop(topology);
                Ok(self.fail_host_addressed_connect(SocketError::ConnectionRefused))
            }
            // A denial leaves the socket as it was, for another attempt.
            HostAddressedTcpDestination::Denied => {
                Err(PlatformConnectError::Rejected(SocketError::PolicyDenied))
            }
        }
    }

    /// Fails a host-addressed socket's connect with `error`.
    fn fail_host_addressed_connect(&mut self, error: SocketError) -> SocketConnectionStatus {
        let status = SocketConnectionStatus::Failed(error);
        self.connection_status = status;
        set_own_readiness(self, ReadinessFlags::ERROR);
        status
    }

    /// Rejects a host-addressed socket's connect through its host socket, as the host rejects a
    /// connect it cannot start. The socket stays unconnected, for another attempt.
    ///
    /// `error` is the socket error to report, or a broker error to return instead.
    ///
    /// If the host `started` the connect, it is stopped first. A host socket that the provider
    /// bound before the connect keeps its port, because the provider binds at an explicit port. A
    /// new host socket, which the host bound only as it connected, keeps no port. It is held as
    /// [`TcpDescriptor::Bound`] only until [`Self::connect_host_addressed_tcp`] drops it, which
    /// unbinds the socket. If the host cannot stop the connect, the host socket is closed and the
    /// socket's connect fails.
    fn reject_host_addressed_connect(
        &mut self,
        started: bool,
        error: BrokerResult<SocketError>,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        let tcp = self
            .tcp_state_mut()
            .map_err(PlatformConnectError::PeerIndeterminate)?;
        let TcpDescriptor::ExternalInet(mut host) =
            core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized)
        else {
            return Err(PlatformConnectError::PeerIndeterminate(
                BrokerError::Internal,
            ));
        };
        if !started || host.disconnect().is_ok() {
            tcp.descriptor = TcpDescriptor::Bound(host);
            self.connection_status = SocketConnectionStatus::Unconnected;
            return Err(match error {
                Ok(error) => PlatformConnectError::Rejected(error),
                Err(error) => PlatformConnectError::PeerUnchanged(error),
            });
        }
        let _ = host.set_linger_zero();
        drop(host);
        match error {
            Ok(error) => Ok(self.fail_host_addressed_connect(error)),
            Err(error) => {
                self.fail_host_addressed_connect(SocketError::Other);
                Err(PlatformConnectError::PeerIndeterminate(error))
            }
        }
    }

    /// Connects a host-addressed socket in memory to `destination`, where the provider's own
    /// listener `listener_id` listens. The connection's local address is `source_address`, which
    /// is the socket's bound port at the source IP that the connect chose.
    ///
    /// The socket's bound host socket moves into a [`HostPortReservation`], which keeps the port
    /// until both ends of the connection close. So another host socket can take the connector's
    /// port only where it could share the port of a host connection. A socket bound at the
    /// wildcard address keeps the port bound at every address, though. The host would narrow a
    /// connected socket's bind to its source address. The provider cannot rebind the host socket
    /// there without a window in which another socket could take the port.
    fn connect_host_addressed_internal(
        &mut self,
        topology: &mut Topology,
        listener_id: u64,
        source_address: SocketAddrV4,
        destination: SocketAddrV4,
        original_destination: Option<SocketAddrV4>,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        // Sockets that share a port by `SO_REUSEADDR` could otherwise connect the same pair of
        // addresses, in either direction. As on the host, the later connect finds the pair taken.
        // A diverted connection holds both the pair its connector sees and the proxy's, from
        // another port if connections from its source to other destinations hold that.
        let seen = original_destination.unwrap_or(destination);
        let pairs = &mut topology.tcp.host_addressed_pairs;
        let proxy_facing = if pairs.memory_pair_in_use(source_address, seen)
            || pairs.host_pair_in_use(source_address, seen)
        {
            None
        } else if original_destination.is_some() {
            pairs.free_source(source_address, destination)
        } else {
            Some(source_address)
        };
        let Some(proxy_facing) = proxy_facing else {
            return Err(PlatformConnectError::Rejected(
                SocketError::AddressNotAvailable,
            ));
        };
        pairs
            .try_reserve_memory_pairs(1 + usize::from(original_destination.is_some()))
            .map_err(PlatformConnectError::PeerUnchanged)?;
        let tcp = self
            .tcp_state_mut()
            .map_err(PlatformConnectError::PeerUnchanged)?;
        let reuse_address = tcp.options.reuse_address;
        let TcpDescriptor::Bound(host) =
            core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized)
        else {
            return Err(PlatformConnectError::PeerIndeterminate(
                BrokerError::Internal,
            ));
        };
        let port = HostPortReservation::new(Some(host), reuse_address);
        let guest_source_lease =
            GuestSourceLease::with_port_owner(proxy_facing, Arc::clone(&port) as _);
        let result = self.connect_internal_tcp(
            topology,
            listener_id,
            destination,
            guest_source_lease,
            source_address,
            original_destination,
        );
        let tcp = self
            .tcp_state_mut()
            .map_err(PlatformConnectError::PeerIndeterminate)?;
        if matches!(result, Ok(SocketConnectionStatus::Connected)) {
            let pairs = &mut topology.tcp.host_addressed_pairs;
            pairs.insert_memory_pair(proxy_facing, destination, &port);
            if let Some(original) = original_destination {
                pairs.insert_memory_pair(source_address, original, &port);
            }
            tcp.port_share = Some(PortShare::connector(port, reuse_address));
        } else if let Ok(port) = Arc::try_unwrap(port)
            && let Ok(HostPortReservationState {
                socket: Some(host), ..
            }) = port.state.into_inner()
            && matches!(tcp.descriptor, TcpDescriptor::Unrealized)
        {
            // The connect failed and dropped its lease, so the socket takes back its host socket
            // and stays bound.
            tcp.descriptor = TcpDescriptor::Bound(host);
        }
        result
    }

    /// Connects the socket to `address` from its bound host socket, or else from a new one. If the
    /// connect starts, the socket's local address becomes `guest_local_address`.
    ///
    /// `topology`, if given, marks a host-addressed connect. It is held until the connect has
    /// started and its pair of addresses is recorded, or until the provider has stopped the
    /// connect. So no in-memory connect can take the pair meanwhile.
    fn connect_external_tcp_socket(
        &mut self,
        address: SocketAddrV4,
        guest_local_address: SocketAddrV4,
        topology: Option<MutexGuard<'_, Topology>>,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        if self.connection_status != SocketConnectionStatus::Unconnected {
            return Err(PlatformConnectError::PeerUnchanged(BrokerError::Internal));
        }
        let (options, bound) = {
            let tcp = self
                .tcp_state()
                .map_err(PlatformConnectError::PeerUnchanged)?;
            let bound = match tcp.descriptor {
                TcpDescriptor::Unrealized => false,
                TcpDescriptor::Bound(_) => true,
                _ => return Err(PlatformConnectError::PeerUnchanged(BrokerError::Internal)),
            };
            (tcp.options, bound)
        };
        // A socket connects from the host socket it bound, if any, and otherwise from a new one,
        // which the host binds as it connects.
        let external_socket = if bound {
            let tcp = self
                .tcp_state_mut()
                .map_err(PlatformConnectError::PeerUnchanged)?;
            let TcpDescriptor::Bound(socket) =
                core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized)
            else {
                return Err(PlatformConnectError::PeerIndeterminate(
                    BrokerError::Internal,
                ));
            };
            socket
        } else {
            let socket = Socket::tcp().map_err(|error| {
                if topology.is_some() {
                    rejected_from_errno(error)
                } else {
                    PlatformConnectError::PeerUnchanged(broker_error_from_errno(error))
                }
            })?;
            // Prepare a host-addressed socket's new host socket, so that its `SO_REUSEADDR`
            // applies to the port the host binds during the connect.
            if self.core().host_addressed() {
                socket
                    .prepare_guest_connect(options.reuse_address)
                    .map_err(|error| {
                        PlatformConnectError::PeerUnchanged(broker_error_from_errno(error))
                    })?;
            }
            socket
        };
        if let Err(error) = apply_tcp_options(&external_socket, options) {
            if bound {
                self.tcp_state_mut()
                    .map_err(PlatformConnectError::PeerIndeterminate)?
                    .descriptor = TcpDescriptor::Bound(external_socket);
            }
            return Err(PlatformConnectError::PeerUnchanged(
                broker_error_from_errno(error),
            ));
        }
        self.tcp_state_mut()
            .map_err(PlatformConnectError::PeerUnchanged)?
            .descriptor = TcpDescriptor::ExternalInet(external_socket);
        self.connection_status = SocketConnectionStatus::Connecting;
        let host = self
            .tcp_state()
            .and_then(|tcp| tcp.descriptor.socket())
            .map_err(PlatformConnectError::PeerIndeterminate)?;
        let status = loop {
            match host.connect(address) {
                Ok(()) | Err(Errno::ISCONN) => break Ok(SocketConnectionStatus::Connected),
                Err(Errno::INTR) => {}
                Err(Errno::INPROGRESS | Errno::ALREADY) => {
                    break Ok(SocketConnectionStatus::Connecting);
                }
                Err(error) => {
                    let reported = if topology.is_some() {
                        host_addressed_error_from_errno(error)
                    } else {
                        socket_operation_error_from_errno(error)
                    };
                    // The host fails a connect it cannot start, for lack of a route, a free port, a
                    // free pair of addresses, or another resource. The host lets a native socket
                    // try again after such a failure, so a host-addressed socket may too.
                    if topology.is_some() {
                        drop(topology);
                        return self.reject_host_addressed_connect(false, reported);
                    }
                    break reported.map(SocketConnectionStatus::Failed);
                }
            }
        };
        // Record a host-addressed connection's pair of addresses, as the host chose them, before
        // any in-memory connect can take the pair. A socket that is unbound or bound to the
        // wildcard address learns its concrete source only here. If a live in-memory connection
        // holds the pair, stop the connect instead of recording the pair.
        let mut host_connection = None;
        let status = match (status, topology) {
            (
                Ok(
                    status @ (SocketConnectionStatus::Connected
                    | SocketConnectionStatus::Connecting),
                ),
                Some(mut topology),
            ) => match host.local_address() {
                Ok(local_address) => {
                    let pairs = &mut topology.tcp.host_addressed_pairs;
                    if pairs.memory_pair_in_use(local_address, address)
                        || pairs.redirected_pair_in_use(local_address, address)
                    {
                        let rejected = self.reject_host_addressed_connect(
                            true,
                            Ok(SocketError::AddressNotAvailable),
                        );
                        drop(topology);
                        return rejected;
                    }
                    host_connection =
                        Some(pairs.insert_host_pair(local_address, None, address, false));
                    Ok(status)
                }
                Err(error) => {
                    let error = Err(broker_error_from_errno(error));
                    let rejected = self.reject_host_addressed_connect(true, error);
                    drop(topology);
                    return rejected;
                }
            },
            (status, _) => status,
        };
        let status = match status {
            Ok(status) => status,
            Err(error) => {
                self.connection_status = SocketConnectionStatus::Failed(SocketError::Other);
                set_own_readiness(self, ReadinessFlags::ERROR);
                return Err(PlatformConnectError::PeerIndeterminate(error));
            }
        };
        if host_connection.is_some() {
            self.tcp_state_mut()
                .map_err(PlatformConnectError::PeerIndeterminate)?
                .host_connection = host_connection;
        }
        self.connection_status = status;
        let readiness = match status {
            SocketConnectionStatus::Connected => ReadinessFlags::WRITE,
            SocketConnectionStatus::Connecting => ReadinessFlags::default(),
            SocketConnectionStatus::Failed(_) => ReadinessFlags::ERROR,
            _ => {
                return Err(PlatformConnectError::PeerIndeterminate(
                    BrokerError::Internal,
                ));
            }
        };
        if matches!(
            status,
            SocketConnectionStatus::Connecting | SocketConnectionStatus::Connected
        ) {
            self.guest_local_address = Some(guest_local_address);
        }
        set_own_readiness(self, readiness);
        // Watching the socket only after `connect()` and the initial
        // publication means every event describes it after the connect: a
        // fresh socket polls as writable and hung up, which would otherwise
        // mark a pending handshake connected.
        let core = self.core();
        let id = self.id();
        core.watch_host_socket(
            self.tcp_state_mut()
                .and_then(|tcp| tcp.descriptor.socket_mut())
                .map_err(PlatformConnectError::PeerIndeterminate)?,
            id,
            Interest::Stream,
        )
        .map_err(PlatformConnectError::PeerIndeterminate)?;
        Ok(status)
    }

    fn connect_internal_tcp(
        &mut self,
        topology: &mut Topology,
        listener_id: u64,
        local_address: SocketAddrV4,
        guest_source_lease: GuestSourceLease,
        connector_address: SocketAddrV4,
        original_destination: Option<SocketAddrV4>,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        // The connector's address as the listener sees it, which only a diverted connection's
        // translation can make differ from its own, `connector_address`.
        let source_address = guest_source_lease.source_address();
        let core = self.core();
        topology
            .check_queued_connection(
                self.process_key(),
                core.max_sockets,
                core.max_sockets_per_process,
            )
            .map_err(PlatformConnectError::PeerUnchanged)?;
        if self.connection_status != SocketConnectionStatus::Unconnected
            || !matches!(
                self.tcp_state()
                    .map_err(PlatformConnectError::PeerUnchanged)?
                    .descriptor,
                TcpDescriptor::Unrealized
            )
        {
            return Err(PlatformConnectError::PeerUnchanged(BrokerError::Internal));
        }
        let listener = topology
            .tcp
            .listeners
            .get_mut(&listener_id)
            .ok_or(PlatformConnectError::PeerUnchanged(BrokerError::Internal))?;
        if listener.queue.len() >= listener.backlog {
            drop(guest_source_lease);
            let status = SocketConnectionStatus::Failed(SocketError::ConnectionRefused);
            self.connection_status = status;
            set_own_readiness(self, ReadinessFlags::ERROR);
            return Ok(status);
        }
        listener
            .queue
            .try_reserve(1)
            .map_err(|_| PlatformConnectError::PeerUnchanged(BrokerError::OutOfMemory))?;
        // A connection to a host-addressed listener shares the listener's
        // `HostPortReservation`, with the listener's current `SO_REUSEADDR`.
        let port_share = listener
            .port
            .as_ref()
            .map(|port| PortShare::new(&port.port, port.reuse_address))
            .transpose()
            .map_err(PlatformConnectError::PeerUnchanged)?;
        topology
            .tcp
            .links
            .try_reserve(1)
            .map_err(|_| PlatformConnectError::PeerUnchanged(BrokerError::OutOfMemory))?;
        let (connector_end, accepted_end) = stream_pair();
        let connector_socket_id = self.id();
        connector_end.set_waker(Some(core.stream_waker(connector_socket_id)));

        let tcp = self
            .tcp_state_mut()
            .map_err(PlatformConnectError::PeerIndeterminate)?;
        tcp.descriptor = TcpDescriptor::Internal(connector_end);
        tcp.guest_endpoint = Some(GuestTcpEndpoint {
            connector_socket_id,
            reset_state: GuestTcpResetState::None,
        });
        self.guest_local_address = Some(connector_address);
        self.connection_status = SocketConnectionStatus::Connected;
        set_own_readiness(self, ReadinessFlags::WRITE);

        let listener = topology
            .tcp
            .listeners
            .get_mut(&listener_id)
            .expect("validated guest listener missing");
        listener.queue.push_back(QueuedGuestTcpConnection {
            socket: accepted_end,
            connector_socket_id,
            connector_process_key: self.process_key(),
            local_address,
            guest_source_lease,
            port_share,
            original_destination,
        });
        publish_listener_queue(listener);
        topology.charge_queued_connection(self.process_key());
        topology.tcp.links.insert(
            connector_socket_id,
            TcpLink {
                connector: Arc::clone(&self.socket.inbox),
                peer: TcpLinkPeer::Queued { listener_id },
                pair: tcp_pair(source_address, local_address),
                original_pair: original_destination
                    .map(|original| tcp_pair(connector_address, original)),
            },
        );
        core.watch_internal(connector_socket_id);
        Ok(SocketConnectionStatus::Connected)
    }

    pub(super) fn listen_socket(
        &mut self,
        backlog: u32,
    ) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        if self.kind() != SocketKind::Tcp {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        }
        let guest_address = self.guest_local_address.ok_or(BrokerError::Internal)?;
        if self.core().host_addressed() && !self.tcp_state()?.listening {
            return self.listen_host_addressed(guest_address, backlog);
        }
        let mut topology = self.topology();
        // A listen again passes the new backlog to the host listener, which Linux applies and
        // Winsock ignores. It runs under `topology`, so the in-memory queue takes the new backlog
        // at the same time.
        if let TcpDescriptor::Listener(host) = &self.tcp_state()?.descriptor
            && let Err(error) = host.listen(backlog)
        {
            let reported = if self.core().host_addressed() {
                host_addressed_error_from_errno(error)
            } else {
                socket_operation_error_from_errno(error)
            };
            return reported.map(SocketOutcome::Failed);
        }
        let binding = topology
            .tcp
            .binding_for_socket(self.id())
            .filter(|binding| binding.local_address() == guest_address)
            .ok_or(BrokerError::Internal)?;
        let host_backlog = backlog;
        let backlog = usize::try_from(backlog)
            .map_err(|_| BrokerError::UnsupportedOperation)?
            .max(1);
        let descriptor = &self.tcp_state()?.descriptor;
        if self.connection_status != SocketConnectionStatus::Unconnected
            || descriptor.is_external()
            || descriptor.is_internal()
        {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        }
        if let Some(listener) = topology.tcp.listeners.get_mut(&self.id()) {
            listener.backlog = backlog;
        } else {
            let core = self.core();
            let port = guest_address.port();
            if binding
                .guest()
                .is_some_and(|guest| guest.covers(SocketAddrV4::new(GUEST_IPV4_ADDRESS, port)))
            {
                // Host calls run outside `topology`; a failure fails the listen.
                drop(topology);
                if let Some(mut host) = core.take_published(Protocol::Tcp, port) {
                    if let Err(error) = host.listen(host_backlog) {
                        core.release_published(Protocol::Tcp, port, host);
                        return socket_operation_error_from_errno(error).map(SocketOutcome::Failed);
                    }
                    if let Err(error) =
                        core.watch_host_socket(&mut host, self.id(), Interest::Stream)
                    {
                        core.release_published(Protocol::Tcp, port, host);
                        return Err(error);
                    }
                    self.tcp_state_mut()?.descriptor = TcpDescriptor::Listener(host);
                }
                topology = self.topology();
            }
            if topology.tcp.listeners.try_reserve(1).is_err() {
                drop(topology);
                self.close_host_listener();
                return Err(BrokerError::OutOfMemory);
            }
            topology.tcp.listeners.insert(
                self.id(),
                TcpListener {
                    inbox: Arc::clone(&self.socket.inbox),
                    backlog,
                    queue: VecDeque::new(),
                    port: None,
                    host_next: false,
                    inbound: None,
                    inbound_next: 0,
                },
            );
        }
        self.tcp_state_mut()?.listening = true;
        Ok(SocketOutcome::Completed(guest_address))
    }

    /// Makes a host-addressed socket's bound host socket, at `local_address`, listen. Both host
    /// clients and the provider's own sockets can then reach it.
    ///
    /// Once the host socket listens, it admits host clients, and undoing the listen would reset
    /// them. So it listens last, after every other step that can fail. A listen that fails leaves
    /// the socket bound and unwatched.
    ///
    /// Because the listen comes last, the poller watches the host socket before it listens, while
    /// it still polls as writable and hung up. So the watch uses its own token, from
    /// [`listener_token`]. The token tells [`handle_socket_event`] which events came from the
    /// listener's watch, so that they do not complete a later connect early.
    fn listen_host_addressed(
        &mut self,
        local_address: SocketAddrV4,
        backlog: u32,
    ) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        let queue_backlog = usize::try_from(backlog)
            .map_err(|_| BrokerError::UnsupportedOperation)?
            .max(1);
        if self.connection_status != SocketConnectionStatus::Unconnected
            || !matches!(self.tcp_state()?.descriptor, TcpDescriptor::Bound(_))
        {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        }
        let (core, id) = (self.core(), self.id());
        let inbox = Arc::clone(&self.socket.inbox);
        let binding = TcpBinding {
            socket_id: id,
            address: TcpBindingAddress::Host(local_address),
        };
        // Neither the watch nor `listen` blocks, so both run under `topology`. The provider's own
        // sockets then find the listener as soon as host clients can.
        let mut topology = self.topology();
        if !topology.tcp.admits_binding(&binding) {
            // Another of the provider's listeners listens at an overlapping address, so the host
            // would refuse this one.
            return Ok(SocketOutcome::Failed(SocketError::AddressInUse));
        }
        topology
            .tcp
            .listeners
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
        topology.tcp.reserve_binding(&binding)?;
        let tcp = self.tcp_state_mut()?;
        let TcpDescriptor::Bound(host) = &mut tcp.descriptor else {
            return Err(BrokerError::Internal);
        };
        let interception = core.inbound_interception.as_ref();
        #[cfg(target_os = "linux")]
        let inbound = match interception.filter(|inbound| inbound.diverts(local_address)) {
            Some(_) => Some(host.duplicate().map_err(broker_error_from_errno)?),
            None => None,
        };
        #[cfg(not(target_os = "linux"))]
        let inbound = None;
        let proxy = topology.tcp.inbound_proxy.is_none()
            && interception.is_some_and(|inbound| inbound.is_proxy(local_address));
        core.watch_host_socket(host, listener_token(id), Interest::Stream)?;
        if let Err(error) = host.listen(backlog) {
            core.unwatch_host_socket(host);
            return host_addressed_error_from_errno(error).map(SocketOutcome::Failed);
        }
        topology.tcp.insert_reserved_binding(binding);
        // A new reservation of the listener's port, shared with its in-memory connections.
        let port_share = PortShare::first(tcp.options.reuse_address);
        topology.tcp.listeners.insert(
            id,
            TcpListener {
                inbox,
                backlog: queue_backlog,
                queue: VecDeque::new(),
                port: Some(ListenerPort {
                    port: Arc::clone(&port_share.port),
                    reuse_address: port_share.reuse_address,
                }),
                host_next: false,
                inbound,
                inbound_next: 0,
            },
        );
        if proxy {
            topology.tcp.inbound_proxy = Some(id);
            // The proxy looks for the host clients that already wait, and the sources drop the
            // readiness they had for them.
            core.posted.post(listener_token(id));
            post_inbound_sources(core, &topology.tcp.inbound_sources());
        }
        drop(topology);
        if let TcpDescriptor::Bound(host) =
            core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized)
        {
            tcp.descriptor = TcpDescriptor::Listener(host);
        }
        tcp.listening = true;
        tcp.port_share = Some(port_share);
        Ok(SocketOutcome::Completed(local_address))
    }

    /// Accepts a waiting connection into `accepted`, a new closed socket: the first queued
    /// connection, or a host client.
    ///
    /// When both wait, accepts alternate between them, so neither starves the other. If a host
    /// client cannot be taken on its turn, the accept takes the queued connection instead.
    ///
    /// No other thread can reach `accepted` before it is registered, so
    /// holding its `state` along with the listener's cannot deadlock.
    pub(super) fn accept_socket(
        &mut self,
        accepted: &Arc<UserlandSocket>,
    ) -> BrokerResult<SocketOutcome<AcceptedEndpoints>> {
        if !self.tcp_state()?.listening {
            return Ok(SocketOutcome::Failed(SocketError::NotConnected));
        }
        let options = self.tcp_state()?.options;
        let mut state = lock(&accepted.state);
        let mut topology = self.topology();
        let mut resets = 0;
        let connector_process_key = loop {
            let listener = topology
                .tcp
                .listeners
                .get_mut(&self.id())
                .ok_or(BrokerError::Internal)?;
            let queued = listener
                .queue
                .front()
                .map(|connection| connection.connector_process_key);
            // READ of the listener's own readiness means a host client waits.
            let host_turn = listener.host_next && self.own().contains(ReadinessFlags::READ);
            if let Some(connector_process_key) = queued
                && !host_turn
            {
                break connector_process_key;
            }
            listener.host_next = false;
            if queued.is_none() {
                publish_listener_queue(listener);
            }
            drop(topology);
            // With `host_next` cleared, the next pass takes a queued connection. If the queue
            // empties meanwhile, it tries the host again, so the accept reports the host's outcome.
            match self.accept_host_connection(
                accepted,
                &mut state,
                options,
                queued.is_some(),
                &mut resets,
            ) {
                Err(BrokerError::WouldBlock) if queued.is_some() => topology = self.topology(),
                result => return result,
            }
        };
        let core = self.core();
        core.register(accepted)?;
        if let Err(error) = topology.accept_queued_connection(
            connector_process_key,
            self.process_key(),
            core.max_sockets_per_process,
        ) {
            core.unregister(accepted.id);
            return Err(error);
        }
        let listener = topology
            .tcp
            .listeners
            .get_mut(&self.id())
            .ok_or(BrokerError::Internal)?;
        let QueuedGuestTcpConnection {
            socket,
            connector_socket_id,
            local_address,
            guest_source_lease,
            port_share,
            original_destination,
            ..
        } = listener.queue.pop_front().ok_or(BrokerError::Internal)?;
        listener.host_next = true;
        publish_listener_queue(listener);
        if let Some(link) = topology.tcp.links.get_mut(&connector_socket_id) {
            link.peer = TcpLinkPeer::Accepted(Arc::clone(&accepted.inbox));
        }
        drop(topology);
        socket.set_waker(Some(core.stream_waker(accepted.id)));
        // A host-addressed connection keeps the `SO_REUSEADDR` value it took when it was queued.
        let reuse_address = port_share
            .as_ref()
            .map_or(options.reuse_address, |share| share.reuse_address);
        let mut tcp = tcp_socket_state(
            TcpDescriptor::Internal(socket),
            Some(GuestTcpEndpoint {
                connector_socket_id,
                reset_state: GuestTcpResetState::None,
            }),
            TcpOptions {
                reuse_address,
                ..options
            },
        );
        tcp.port_share = port_share;
        *state = SocketState {
            closed: false,
            transport: SocketTransportState::Tcp(tcp),
            connection_status: SocketConnectionStatus::Connected,
            read_shutdown: false,
            write_shutdown: false,
            guest_local_address: Some(local_address),
        };
        let accepted = SocketEntry {
            socket: accepted,
            state,
        };
        set_own_readiness(&accepted, ReadinessFlags::WRITE);
        // Data sent before the accept is already queued, so have the event
        // thread report it once this entry is released.
        core.watch_internal(accepted.id());
        Ok(SocketOutcome::Completed(AcceptedEndpoints {
            local_address,
            guest_source_lease,
            original_destination,
        }))
    }

    /// Accepts a host connection from a published, mirrored or host-addressed listener into
    /// `accepted`. The new socket is charged to the listener's process.
    ///
    /// If `queued`, the caller can take a queued connection instead, so an attempt that ends without
    /// admitting a host client returns `WouldBlock`. That includes a failed charge: a queued
    /// connection already counts against the quotas and may still fit.
    ///
    /// `resets` counts the host clients the accept has reset or found reset, across its attempts.
    fn accept_host_connection(
        &mut self,
        accepted: &Arc<UserlandSocket>,
        state: &mut SocketState,
        options: TcpOptions,
        queued: bool,
        resets: &mut usize,
    ) -> BrokerResult<SocketOutcome<AcceptedEndpoints>> {
        if !matches!(self.tcp_state()?.descriptor, TcpDescriptor::Listener(_)) {
            return Err(BrokerError::WouldBlock);
        }
        let mut clients = {
            let topology = self.topology();
            let tcp = &topology.tcp;
            let (sources, start) = match tcp.inbound_role(self.id()) {
                InboundRole::Proxy => (
                    tcp.inbound_sources(),
                    (tcp.listeners.get(&self.id())).map_or(0, |listener| listener.inbound_next),
                ),
                InboundRole::Diverted(_) | InboundRole::None => (Vec::new(), 0),
            };
            HostClients {
                sources,
                start,
                tried: 0,
                failure: None,
            }
        };
        let (core, process_key) = (self.core(), self.process_key());
        let listener_address = self.guest_local_address.ok_or(BrokerError::Internal)?;
        let port = listener_address.port();
        // As `iptables` `REDIRECT` shows a redirected inbound connection: at the proxy.
        let redirected = |local: SocketAddrV4| {
            if listener_address.ip().is_unspecified() {
                SocketAddrV4::new(*local.ip(), port)
            } else {
                listener_address
            }
        };
        // A host-addressed connection's local address and `SO_REUSEADDR` are its host socket's,
        // which took `SO_REUSEADDR` from the listener when the host connected it, or, on some
        // hosts, when the listener accepted it. So later changes to the listener's option do not
        // reach it. A published connection's local address is the guest's own.
        let local_address_of = |host: &Socket| {
            if core.host_addressed() {
                host.local_address()
            } else {
                Ok(SocketAddrV4::new(GUEST_IPV4_ADDRESS, port))
            }
        };
        let reuse_address_of = |host: &Socket| {
            if core.host_addressed() {
                host.reuse_address()
            } else {
                Ok(options.reuse_address)
            }
        };
        if let Err(error) = core.charge_socket(process_key) {
            return Err(if queued {
                BrokerError::WouldBlock
            } else {
                error
            });
        }
        // Passes over a client without showing it to the guest: resets it unless it already reset,
        // and counts it in `resets`.
        let skip = |host: Option<&Socket>, resets: &mut usize| {
            if let Some(host) = host {
                let _ = host.set_linger_zero();
            }
            *resets += 1;
        };
        let admitted = loop {
            // An accept that stops early announces READ again for the clients it left.
            if *resets >= MAX_RESETS_AT_ONCE {
                break None;
            }
            let error = match self.accept_next_host_client(&mut clients) {
                // A client from outside the allowed sources is refused.
                Ok((host, peer, ..)) if !core.admits(&core.tcp_sources, peer) => {
                    skip(Some(&host), resets);
                    continue;
                }
                Ok((host, peer, inbound)) => {
                    let accepted = apply_tcp_options(&host, options)
                        .and_then(|()| local_address_of(&host))
                        .and_then(|local_address| Ok((local_address, reuse_address_of(&host)?)));
                    match accepted {
                        Ok((local_address, reuse_address)) if !core.host_addressed() => {
                            break Some((host, peer, local_address, reuse_address, None, None));
                        }
                        // Record a host-addressed connection's pair of addresses before the guest
                        // can use it. If an in-memory connection already holds the pair, refuse
                        // the client. The host knows nothing of in-memory connections, so a client
                        // whose host socket shares the port of one end can connect the same pair
                        // again. The client is refused even if it connected first: until this
                        // accept records its pair, an in-memory connect can take the pair.
                        //
                        // If the connection has already ended, do not record it. The host may
                        // since have given its pair to a connect, which recorded the pair first.
                        // Still, a new connection at this pair shows that any connection accepted
                        // earlier at the same pair has ended.
                        // A redirected connection holds the pair its socket shows too, from
                        // another peer port if a connection from the same client to another
                        // listener holds that.
                        Ok((local_address, reuse_address)) => {
                            let mut topology = self.topology();
                            let pairs = &mut topology.tcp.host_addressed_pairs;
                            // The host reused the pair, so a connection accepted at it before has
                            // ended, even if its socket has yet to see that. Its redirected pair
                            // goes with it.
                            pairs.end_accepted_host_pair(local_address, peer);
                            let shown = inbound.then(|| {
                                let shown = redirected(local_address);
                                pairs.free_source(peer, shown).map(|peer| (shown, peer))
                            });
                            let taken = match shown {
                                Some(shown) => shown.is_none(),
                                None => pairs.redirected_pair_in_use(local_address, peer),
                            };
                            let shown = shown.flatten();
                            if taken || pairs.memory_pair_in_use(local_address, peer) {
                                drop(topology);
                                skip(Some(&host), resets);
                                continue;
                            }
                            let connection = if matches!(host.connection_ended(), Ok(true)) {
                                host.release_connection_port();
                                None
                            } else if let Err(error) = pairs.try_reserve_host_pair(inbound) {
                                drop(topology);
                                skip(Some(&host), resets);
                                core.release_socket_charge(process_key);
                                self.refresh_host_read()?;
                                return Err(if queued {
                                    BrokerError::WouldBlock
                                } else {
                                    error
                                });
                            } else {
                                Some(pairs.insert_host_pair(local_address, shown, peer, true))
                            };
                            drop(topology);
                            break Some((
                                host,
                                peer,
                                local_address,
                                reuse_address,
                                connection,
                                shown,
                            ));
                        }
                        // The client reset since the accept (Windows reports it here).
                        Err(Errno::NOTCONN | Errno::CONNRESET | Errno::CONNABORTED) => {
                            skip(None, resets);
                            continue;
                        }
                        Err(error) => error,
                    }
                }
                // Windows reports a client that reset before the accept to it.
                Err(Errno::INTR | Errno::CONNABORTED | Errno::CONNRESET) => {
                    skip(None, resets);
                    continue;
                }
                Err(error) => error,
            };
            core.release_socket_charge(process_key);
            if error == Errno::AGAIN {
                clear_readiness(self, ReadinessFlags::READ);
                return Err(BrokerError::WouldBlock);
            }
            // The error may have come after the accept took the last client.
            self.refresh_host_read()?;
            // Take the queued connection instead. The guest never saw this host client, and a
            // lasting error recurs when a later accept tries the host.
            if queued {
                return Err(BrokerError::WouldBlock);
            }
            let reported = if core.host_addressed() {
                host_addressed_error_from_errno(error)
            } else {
                socket_operation_error_from_errno(error)
            };
            return reported.map(SocketOutcome::Failed);
        };
        let Some((host, peer, local_address, reuse_address, host_connection, shown)) = admitted
        else {
            core.release_socket_charge(process_key);
            if self.refresh_host_read()? {
                super::republish_own_readiness(self, self.own() | ReadinessFlags::READ);
            }
            return Err(BrokerError::WouldBlock);
        };
        self.refresh_host_read()?;
        let (local_address, peer, original_destination) = match shown {
            Some((shown, shown_peer)) => (shown, shown_peer, Some(local_address)),
            None => (local_address, peer, None),
        };
        state.closed = false;
        state.connection_status = SocketConnectionStatus::Connected;
        state.guest_local_address = Some(local_address);
        let tcp = state.tcp_state_mut()?;
        tcp.descriptor = TcpDescriptor::ExternalInet(host);
        tcp.options = TcpOptions {
            reuse_address,
            ..options
        };
        tcp.host_connection = host_connection;
        tcp.redirected = shown.is_some();
        core.register(accepted)?;
        accepted.inbox.lock().set_own(ReadinessFlags::WRITE);
        // Adding the socket to the poller reports the data that arrived before.
        let host = state.tcp_state_mut()?.descriptor.socket_mut()?;
        core.watch_host_socket(host, accepted.id, Interest::Stream)?;
        Ok(SocketOutcome::Completed(AcceptedEndpoints {
            local_address,
            guest_source_lease: GuestSourceLease::external(core.guest_client(peer)),
            original_destination,
        }))
    }

    fn inbound_role(&self) -> InboundRole {
        if self.core().inbound_interception.is_none() {
            return InboundRole::None;
        }
        self.topology().tcp.inbound_role(self.id())
    }

    /// For the inbound proxy, whether a host client waits at a listener whose clients it takes.
    fn inbound_clients_wait(&self) -> bool {
        let topology = self.topology();
        (topology.tcp.listeners.values())
            .filter_map(|listener| listener.inbound.as_ref())
            .any(|source| source.stream_readable() == Ok(true))
    }

    fn accept_next_host_client(
        &self,
        clients: &mut HostClients,
    ) -> Result<(Socket, SocketAddrV4, bool), Errno> {
        let count = 1 + clients.sources.len();
        while clients.tried < count {
            let index = (clients.start + clients.tried) % count;
            let accepted = if index == 0 {
                self.accept_own_host_client()
            } else {
                let topology = self.topology();
                (topology.tcp.listeners.get(&clients.sources[index - 1]))
                    .and_then(|listener| listener.inbound.as_ref())
                    .map_or(Err(Errno::AGAIN), Socket::accept)
            };
            match accepted {
                Ok((host, peer)) => {
                    if count > 1
                        && let Some(listener) = self.topology().tcp.listeners.get_mut(&self.id())
                    {
                        listener.inbound_next = index + 1;
                    }
                    return Ok((host, peer, index != 0));
                }
                // The caller passes over the client and tries again.
                Err(error @ (Errno::INTR | Errno::CONNABORTED | Errno::CONNRESET)) => {
                    return Err(error);
                }
                Err(error) if index == 0 && error != Errno::AGAIN => return Err(error),
                Err(error) => {
                    if error != Errno::AGAIN {
                        clients.failure.get_or_insert(error);
                    }
                    clients.tried += 1;
                }
            }
        }
        Err(clients.failure.unwrap_or(Errno::AGAIN))
    }

    /// Accepts a host client from this listener's own host socket, unless an inbound proxy takes
    /// them. The two are decided under `topology`, so that no proxy starts in between.
    fn accept_own_host_client(&self) -> Result<(Socket, SocketAddrV4), Errno> {
        let TcpDescriptor::Listener(listener) =
            &self.tcp_state().map_err(|_| Errno::AGAIN)?.descriptor
        else {
            return Err(Errno::AGAIN);
        };
        if self.core().inbound_interception.is_none() {
            return listener.accept();
        }
        let topology = self.topology();
        if matches!(
            topology.tcp.inbound_role(self.id()),
            InboundRole::Diverted(_)
        ) {
            return Err(Errno::AGAIN);
        }
        listener.accept()
    }

    /// Clears the listener's READ once no host client waits, and returns whether READ stays.
    ///
    /// Windows reports the next client only once the listener is watched again, as an accept that
    /// would block does.
    fn refresh_host_read(&mut self) -> BrokerResult<bool> {
        match self.inbound_role() {
            InboundRole::Diverted(_) => {
                clear_readiness(self, ReadinessFlags::READ);
                return Ok(false);
            }
            InboundRole::Proxy if self.inbound_clients_wait() => return Ok(true),
            InboundRole::Proxy | InboundRole::None => {}
        }
        let core = self.core();
        let token = if core.host_addressed() {
            listener_token(self.id())
        } else {
            self.id()
        };
        if let TcpDescriptor::Listener(listener) = &mut self.tcp_state_mut()?.descriptor
            && listener.stream_readable() == Ok(false)
            && core
                .poller
                .modify(listener, token, Interest::Stream)
                .is_ok()
        {
            clear_readiness(self, ReadinessFlags::READ);
            return Ok(false);
        }
        Ok(true)
    }

    /// Unbinds and unlinks a retiring TCP socket, then closes its descriptor.
    pub(super) fn retire_tcp(&mut self) {
        let id = self.id();
        {
            let mut topology = self.topology();
            if let Some(address) = self.guest_local_address {
                topology.tcp.remove_binding(address.port(), id);
            }
            let (listener, sources) = topology.tcp.remove_listener(id);
            post_inbound_sources(self.core(), &sources);
            // Like a native listener, a host-addressed listener stops accepting host clients before
            // its queued connectors see their resets. So no new client reaches it after them.
            if self.core().host_addressed() {
                self.stop_host_addressed_listener(false);
            }
            if let Some(listener) = listener {
                topology.discard_listener_queue(listener.queue);
            }
            self.unlink_guest_endpoint(&mut topology);
            topology.release_socket(self.process_key());
        }
        let core = self.core();
        core.hook(HookPoint::Unlinked(id));
        core.unregister(id);
        let port = self.guest_local_address.map_or(0, |address| address.port());
        let Ok(tcp) = self.tcp_state_mut() else {
            return;
        };
        match core::mem::replace(&mut tcp.descriptor, TcpDescriptor::Unrealized) {
            TcpDescriptor::Listener(socket) => {
                core.release_published(Protocol::Tcp, port, socket);
            }
            TcpDescriptor::ExternalInet(mut socket) => {
                if tcp.abortive_close {
                    // Abort may be requested before lazy external realization,
                    // so enforce it again at close.
                    let _ = socket.set_linger_zero();
                }
                core.unwatch_host_socket(&mut socket);
            }
            TcpDescriptor::Internal(end) => {
                drop(end);
                core.hook(HookPoint::EndpointClosed(id));
            }
            TcpDescriptor::Bound(socket) => drop(socket),
            TcpDescriptor::Unrealized => {}
        }
        // The socket's `HostPortReservation` stays while other shares or leases hold it.
        tcp.port_share = None;
        tcp.host_connection = None;
    }

    /// Detaches a retiring internal endpoint from its connection, posting a
    /// reset to the other end if this close loses data. A reset also removes
    /// the record of the connection's pair of addresses.
    ///
    /// A gracefully closed connector that is still queued stays queued, so
    /// its listener can accept the data it sent; an abortive one is removed.
    fn unlink_guest_endpoint(&mut self, topology: &mut Topology) {
        let Ok(tcp) = self.tcp_state() else {
            return;
        };
        let Some(connector_socket_id) = tcp
            .guest_endpoint
            .as_ref()
            .map(|endpoint| endpoint.connector_socket_id)
        else {
            return;
        };
        let Some(link) = topology.tcp.links.remove(&connector_socket_id) else {
            return;
        };
        let pairs = (link.pair, link.original_pair);
        let peer = if connector_socket_id == self.id() {
            match link.peer {
                TcpLinkPeer::Queued { listener_id } => {
                    if tcp.abortive_close {
                        topology.remove_queued_connection(listener_id, connector_socket_id);
                    } else if let TcpDescriptor::Internal(end) = &tcp.descriptor {
                        // The listener can accept before this end closes, so
                        // fail its writes now, as they fail once it closes.
                        end.stop_receiving();
                    }
                    return;
                }
                TcpLinkPeer::Accepted(peer) => peer,
            }
        } else {
            debug_assert!(matches!(link.peer, TcpLinkPeer::Accepted(_)));
            link.connector
        };
        let mut inbox = peer.lock();
        // Stop the peer's writes first, so no data arrives after the check;
        // the peer then finds the reset when its write fails.
        let unread = match &tcp.descriptor {
            TcpDescriptor::Internal(end) => end.stop_receiving(),
            _ => false,
        };
        if tcp.abortive_close || unread {
            inbox.reset_posted = true;
            inbox.republish();
            (topology.tcp.host_addressed_pairs).end_memory_pairs(pairs.0, pairs.1);
        }
    }
}

/// Reports whether a guest reset is pending, applying a newly posted one
/// first.
pub(super) fn status_tcp_socket(
    socket: &mut SocketEntry<'_>,
) -> BrokerResult<PlatformSocketStatus> {
    // A connection's failure is reported once, after which the host socket's
    // error is no longer the guest's.
    let query_socket_error = socket.connection_status == SocketConnectionStatus::Connected
        && socket.own().contains(ReadinessFlags::ERROR)
        && !socket.tcp_state()?.connection_failed;
    if query_socket_error && let Some(error) = take_socket_error(socket)? {
        fail_with_taken_error(socket, error)?;
    }
    adopt_host_local_address(socket);
    let pending_guest_reset = guest_reset_pending(socket)?;
    let status = socket.connection_status;
    let local_address = socket.guest_local_address;
    if pending_guest_reset && !socket.tcp_state()?.pending_errors.contains_guest_reset() {
        socket
            .tcp_state_mut()?
            .pending_errors
            .append(TcpPendingError::GuestReset);
    }
    let pending_error = socket.tcp_state_mut()?.pending_errors.take();
    let mut readiness = socket.own();
    if pending_error.is_some() && socket.tcp_state()?.pending_errors.is_empty() {
        readiness = ReadinessFlags(readiness.0 & !ReadinessFlags::ERROR.0);
        socket.inbox().own = readiness;
    }
    let response = PlatformSocketStatus {
        status,
        local_address,
        pending_error: pending_error.map(TcpPendingError::error),
    };
    let republish_error = !socket.tcp_state()?.pending_errors.is_empty();
    if pending_guest_reset
        && matches!(pending_error, Some(TcpPendingError::GuestReset))
        && !consume_pending_guest_reset(socket, false)?
    {
        return Err(BrokerError::Internal);
    }
    if republish_error {
        socket.inbox().republish();
    } else if response.pending_error.is_some() {
        socket.inbox().publish();
    }
    Ok(response)
}

/// Updates the local address of a host-addressed socket that connected while unbound or bound to
/// the wildcard address. The new address is the one its host socket connected from.
///
/// The update waits until the host reports a port. If the reported IP is still unspecified, as on
/// a host with no source address for the route, later calls check again.
fn adopt_host_local_address(socket: &mut SocketEntry<'_>) {
    if !socket.core().host_addressed()
        || !socket
            .guest_local_address
            .is_some_and(|address| address.ip().is_unspecified())
    {
        return;
    }
    let observed = socket
        .tcp_state()
        .and_then(|tcp| tcp.descriptor.socket())
        .map(Socket::local_address);
    if let Ok(Ok(address)) = observed
        && address.port() != 0
    {
        socket.guest_local_address = Some(address);
    }
}

fn take_socket_error(socket: &SocketEntry<'_>) -> BrokerResult<Option<Errno>> {
    let tcp = socket.tcp_state()?;
    if !tcp.descriptor.is_external() {
        return Ok(None);
    }
    tcp.descriptor
        .socket()?
        .take_error()
        .map_err(broker_error_from_errno)
}

fn guest_reset_pending(socket: &mut SocketEntry<'_>) -> BrokerResult<bool> {
    socket.drain_guest_reset()?;
    Ok(socket
        .tcp_state()?
        .guest_endpoint
        .as_ref()
        .is_some_and(|endpoint| endpoint.reset_state == GuestTcpResetState::Pending))
}

fn consume_pending_guest_reset(
    socket: &mut SocketEntry<'_>,
    remove_queued_error: bool,
) -> BrokerResult<bool> {
    let tcp = socket.tcp_state_mut()?;
    let Some(endpoint) = tcp.guest_endpoint.as_mut() else {
        return Ok(false);
    };
    if endpoint.reset_state != GuestTcpResetState::Pending {
        return Ok(false);
    }
    endpoint.reset_state = GuestTcpResetState::Reported;
    if remove_queued_error {
        tcp.pending_errors.remove_guest_reset();
    }
    if tcp.pending_errors.is_empty() {
        let mut inbox = socket.inbox();
        if inbox.own.contains(ReadinessFlags::ERROR) {
            inbox.own = ReadinessFlags(inbox.own.0 & !ReadinessFlags::ERROR.0);
            // The synchronous operation reports the reset even if its
            // readiness notification cannot be delivered.
            inbox.publish();
        }
    }
    Ok(true)
}

/// Reports a guest reset in place of the end of stream or error that the
/// peer's close caused during this call.
///
/// The peer posts its reset before dropping its stream end, so a terminal
/// result that the close caused always finds the reset.
fn take_late_guest_reset(socket: &mut SocketEntry<'_>) -> BrokerResult<bool> {
    if !socket.tcp_state()?.descriptor.is_internal() || !guest_reset_pending(socket)? {
        return Ok(false);
    }
    if !consume_pending_guest_reset(socket, true)? {
        return Err(BrokerError::Internal);
    }
    Ok(true)
}

#[cfg(test)]
impl super::ProviderCore {
    pub(super) fn queued_guest_connection_count(&self) -> usize {
        lock(&self.topology).tcp.queued_guest_connection_count
    }

    /// Counts live TCP sockets as (unrealized, external, internal).
    pub(super) fn tcp_descriptor_counts(&self) -> (usize, usize, usize) {
        let sockets: Vec<_> = super::read_lock(&self.registry)
            .sockets
            .values()
            .filter_map(std::sync::Weak::upgrade)
            .collect();
        let mut counts = (0, 0, 0);
        for socket in &sockets {
            let descriptor = socket.call(|socket| {
                Ok(match socket.tcp_state()?.descriptor {
                    TcpDescriptor::Unrealized => &mut counts.0,
                    TcpDescriptor::Bound(_)
                    | TcpDescriptor::ExternalInet(_)
                    | TcpDescriptor::Listener(_) => &mut counts.1,
                    TcpDescriptor::Internal(_) => &mut counts.2,
                })
            });
            if let Ok(count) = descriptor {
                *count += 1;
            }
        }
        counts
    }

    /// Applies host `events` to a TCP socket that is not a host-addressed listener, as the event
    /// thread does. Unlike the event thread, it does not drop an `ERROR` that is stale.
    pub(super) fn apply_tcp_events(&self, id: u64, events: SocketEvents) {
        let socket = super::read_lock(&self.registry)
            .sockets
            .get(&id)
            .and_then(std::sync::Weak::upgrade)
            .unwrap();
        socket
            .call(|socket| handle_socket_event(socket, id, events))
            .unwrap();
    }

    /// Reads a TCP socket's options from its host socket, as (no delay,
    /// keep alive).
    pub(super) fn host_tcp_options(&self, id: u64) -> (bool, bool) {
        let socket = super::read_lock(&self.registry)
            .sockets
            .get(&id)
            .and_then(std::sync::Weak::upgrade)
            .unwrap();
        socket
            .call(|socket| {
                let host = socket.tcp_state()?.descriptor.socket()?;
                Ok((host.no_delay().unwrap(), host.keep_alive().unwrap()))
            })
            .unwrap()
    }

    /// Reports whether a TCP socket's host socket has a pending error.
    pub(super) fn host_error_pending(&self, id: u64) -> bool {
        let socket = super::read_lock(&self.registry)
            .sockets
            .get(&id)
            .and_then(std::sync::Weak::upgrade)
            .unwrap();
        socket
            .call(|socket| {
                Ok(socket
                    .tcp_state()?
                    .descriptor
                    .socket()?
                    .error_pending()
                    .unwrap())
            })
            .unwrap()
    }
}
