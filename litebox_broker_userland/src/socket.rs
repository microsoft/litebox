// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned sockets on the host's network stack, with per-socket locking.
//!
//! Calls run on the caller's thread under the socket's own `state` lock, so
//! calls on different sockets run in parallel and none waits for network
//! readiness. One event thread turns the host's socket events into cached
//! readiness under the same lock. It serves every process's sockets, so
//! until it fails, which fails every socket, it never waits for a socket's
//! lock, which a guest could hold with call after call; it defers the events
//! of a socket a call holds, and retries them after the rest of its batch. The host's sockets and events are behind
//! the `host` module, so the rest of the provider is the same on every host.
//! State shared between sockets (bindings,
//! listener queues, peer links, and quotas) lives in the provider-wide
//! `topology` lock, and a socket reaches another socket only through that
//! socket's `inbox`.
//!
//! Locks are taken in this order: a socket's `state`, then `topology`, then
//! one leaf (`registry`, `udp_ports`, `published`, `unmirrored`, a host port
//! reservation's `state`, or any socket's `inbox`). A thread holds at most
//! one socket's `state`, except that accept also holds the new socket's. It
//! never takes a `state` while holding `topology` or a leaf, and never holds
//! two leaves at once. On Windows, the host takes two locks of its own under
//! any of these: an accept takes `INHERITABLE`, and a guest socket's host
//! socket takes `GUEST_BIND_TABLE` to bind, listen, connect, accept,
//! disconnect, close, release a connection's port, or change
//! `SO_REUSEADDR`. Both are innermost: nothing is taken while holding
//! either. Every readiness publication goes through the socket's `inbox`,
//! so the published value always combines the socket's own readiness with
//! what other sockets posted.
//!
//! An internal connection between guest sockets is an in-memory
//! [`stream`](litebox_broker_core::socket::stream) rather than a host
//! socket. Each end's waker posts its socket's token for the event thread,
//! which applies it like a host event. A stream's lock and the posted-token
//! lock are innermost: a thread may take them under any other lock, but takes
//! nothing while holding them, and wakers run only after the stream's lock is
//! released.
//!
//! With [`SocketAddressing::Host`], each guest TCP socket that binds, listens,
//! or connects has a host socket of its own. The host socket is bound at the
//! address the guest names, or at a port the host chooses. A guest listener
//! listens on its host socket, so host clients reach it there.
//!
//! A connect to an address where one of these guest listeners listens makes
//! an in-memory stream, not a host connection. The one exception is a socket
//! that connects to its own address where policy permits that destination.
//! That connect, like any permitted connect to an address that no guest
//! listener serves, goes out through the socket's host socket, as a native
//! socket's would.
//!
//! The ports that in-memory streams name stay bound on the host, as host
//! connections' ports would. A connector's host socket stays bound at its
//! port while either end of its stream is open. A listener that stops
//! listening keeps its host socket bound while any connection it accepted in
//! memory is open; for a wildcard listener, that holds the port at every host
//! address. A socket bound at a port the guest named keeps that port until it
//! closes, as a native socket does.
//!
//! Each guest UDP socket, too, has a host socket of its own, bound where the
//! guest asks. A guest datagram sent to an address where guest sockets would
//! receive it stays in memory: it is queued in the inbox of the guest socket
//! that Linux would pick among them. Because it never reaches the host, a
//! host program's socket bound at the same address, as `SO_REUSEADDR`
//! allows, never receives it, even where the host would pick that socket.
//! Any other datagram goes out through the sender's host socket where policy
//! permits its destination, or where the socket replies to a sender it
//! accepted.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io::{Error, ErrorKind, Result as IoResult};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::mpsc::sync_channel;
use std::sync::{
    Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard, TryLockError, Weak,
};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use litebox_broker_core::readiness::ReadinessRegistration;
use litebox_broker_core::socket::stream::StreamWaker;
use litebox_broker_core::socket::{
    AcceptedPlatformSocket, GuestIpv4, GuestSourceLease, HOST_GATEWAY_IPV4_ADDRESS,
    PlatformConnectError, PlatformDatagramReceive, PlatformSocket, PlatformSocketStatus,
    PlatformStreamReceive, SocketAddressing, SocketBindRequest, SocketEgressVerdict,
    SocketProvider,
};
use litebox_broker_core::{BrokerError, Ipv4Cidr, ProcessKey, Result as BrokerResult};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::socket::{
    AddressFamily, CreateSocketRequest, IpProtocol, MAX_UDP_DATAGRAM_SIZE, ReceiveFlags,
    ReceiveFromFlags, SendFlags, ShutdownMode, SocketConnectionStatus, SocketError,
    SocketOptionName, SocketOptionValue, SocketOutcome, SocketType,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

use crate::publish::{Protocol, Publish, Publishing};

mod direct;
mod host;
mod tcp;
mod udp;

use direct::{RawParts, receive_into, send_from};
use host::{
    Errno, EventBuffer, HostErrno as _, HostEventBuffer as _, HostPoller as _, HostSocket as _,
    HostWaiter as _, Interest, Poller, Socket, SocketEvents, WAKE_TOKEN, Waiter,
};
use tcp::{
    AcceptedEndpoints, LISTENER_EVENT_TOKEN_FLAG, PUBLISHED_EVENT_TOKEN_FLAG, ReceiveOutcome,
    TcpSocketState, TcpTopology, create_tcp_transport, handle_socket_event, listen_published,
    status_tcp_socket, tcp_peek_buffer,
};
use udp::{
    ProcessCounters, QueueCounter, UDP_EVENT_TOKEN_FLAG, UdpInbox, UdpPeer, UdpPorts,
    UdpReceiveOrigin, UdpSocketState, UdpTopology,
};

/// Most host events the event thread collects per wait.
const MAX_HOST_EVENTS: usize = 64;
/// Longest the event thread waits before retrying events for busy sockets.
const DEFERRED_EVENT_RETRY: Duration = Duration::from_millis(1);
/// Longest the event thread waits otherwise, so it takes the events posted
/// with a wake that failed.
const IDLE_EVENT_WAIT: Duration = Duration::from_millis(100);

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().expect("socket provider lock poisoned")
}

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().expect("socket provider lock poisoned")
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().expect("socket provider lock poisoned")
}

/// Userland socket provider on the host's network stack.
///
/// Calls run on the broker's request workers under each socket's own lock and
/// never wait for network readiness. One event thread turns the host's socket
/// events into cached readiness.
pub struct UserlandSocketProvider {
    core: Arc<ProviderCore>,
}

impl UserlandSocketProvider {
    /// Starts a provider with global and per-process socket limits.
    pub fn new(max_sockets: usize, max_sockets_per_process: usize) -> IoResult<Self> {
        Self::with_publishing(max_sockets, max_sockets_per_process, Publishing::default())
    }

    /// Starts a provider that holds and serves the ports `publishing` publishes, and mirrors
    /// other guest servers at its listener IP; fails if a port is taken or published twice.
    pub fn with_publishing(
        max_sockets: usize,
        max_sockets_per_process: usize,
        publishing: Publishing,
    ) -> IoResult<Self> {
        Self::with_addressing(
            max_sockets,
            max_sockets_per_process,
            SocketAddressing::Isolated,
            publishing,
        )
    }

    /// Starts a provider that addresses guest sockets as `addressing` says. Otherwise, it starts as
    /// [`Self::with_publishing`] does.
    ///
    /// With [`SocketAddressing::Host`], guest TCP and UDP sockets bind, listen, and connect through
    /// host sockets, at the host's own addresses and ports. The guest sees the network as if the
    /// broker ran in a network namespace of the guest's own: the host's addresses, loopback
    /// included, are the guest's. This mode needs a Linux or Windows host, and fails on any other.
    ///
    /// The broker's guest sockets bind, listen at, and share ports among themselves by Linux's
    /// rules on every host; on Windows, the broker holds them to these rules itself. A few
    /// differences remain there:
    ///
    /// - A socket accepted from a host client takes its listener's `SO_REUSEADDR` when it is
    ///   accepted, not when the client connects.
    /// - Once a socket stops sharing its port, later binds cannot share it, though Linux may still
    ///   allow them.
    /// - A TCP connection's port may be bound again once its socket closes, or once the connection
    ///   ends if only the connection held the port. Linux may refuse that until the connection
    ///   finishes closing, `TIME_WAIT` included.
    /// - A UDP socket bound at the wildcard address keeps reporting the source address that its
    ///   first connect chose, as on Linux, but may send from another after it connects again.
    ///
    /// A guest socket also binds and listens by Linux's rules against other programs' sockets
    /// already there, including another broker's guest sockets. On Windows, the broker sees only
    /// their IPv4 sockets, and not TCP sockets that are bound but neither listen nor connect. It
    /// ignores their connections in `TIME_WAIT` or being deleted, and counts the other sockets it
    /// sees as not sharing their addresses, since Windows does not say whether they do. Programs
    /// that bind later follow the host's own rules: on Windows, one that sets `SO_REUSEADDR` can
    /// share any guest socket's port, even a listener's, and so can one that binds at an exact
    /// address where a guest socket is bound at the wildcard address.
    ///
    /// In this mode, `publishing` may set only `tcp_sources`, `udp_sources` and, on Linux,
    /// `inbound_interception`: the networks whose host clients the guest's TCP listeners admit,
    /// and whose host datagrams the guest's UDP sockets accept, by the senders' own addresses, and
    /// where those listeners' host clients go instead. An unconnected UDP socket also accepts
    /// datagrams from the destinations it sent to most recently through its host socket, up to a
    /// fixed number. A connected one accepts only its peer's, as on the host. If policy lets it
    /// send to the peer, it accepts them from the connect on, before it sends anything.
    ///
    /// Datagrams that one of the guest's UDP sockets would receive stay in memory. Several of these
    /// sockets can share an address if each sets `SO_REUSEADDR`, as on Linux. A datagram sent
    /// in memory then goes to the most recently bound of them that is connected to the sender, or
    /// else to the most recently bound that is not connected to another peer. These datagrams
    /// never reach the host, so a host program's socket at the same address never receives them.
    ///
    /// Connections to guest listeners at one of the host's own addresses stay in memory, even if
    /// the host's routing would send a native connection elsewhere. Their ports stay taken on the
    /// host while they are open, more conservatively than native connections' ports. A listener
    /// that stops listening keeps its host socket bound, but not listening, at least until the last
    /// socket it accepted in memory closes. A wildcard listener thus holds its port on every host
    /// address while its accepted sockets drain. Meanwhile, another guest socket can bind the port
    /// only if it and every socket still sharing the port set `SO_REUSEADDR`.
    pub fn with_addressing(
        max_sockets: usize,
        max_sockets_per_process: usize,
        addressing: SocketAddressing,
        publishing: Publishing,
    ) -> IoResult<Self> {
        Self::configured(
            max_sockets,
            max_sockets_per_process,
            addressing,
            None,
            publishing,
        )
    }

    pub(crate) fn configured(
        max_sockets: usize,
        max_sockets_per_process: usize,
        addressing: SocketAddressing,
        guest_ipv4: Option<Ipv4Addr>,
        publishing: Publishing,
    ) -> IoResult<Self> {
        let guest = match guest_ipv4 {
            None => GuestIpv4::default(),
            Some(_) if addressing == SocketAddressing::Host => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "host addressing has no separate guest IPv4 address",
                ));
            }
            Some(ip) => {
                if ip == HOST_GATEWAY_IPV4_ADDRESS || matches!(ip.octets()[0], 0 | 127 | 224..=255)
                {
                    return Err(Error::new(
                        ErrorKind::InvalidInput,
                        format!(
                            "invalid guest IPv4 address {ip}: expected a non-loopback unicast address other than {HOST_GATEWAY_IPV4_ADDRESS}"
                        ),
                    ));
                }
                GuestIpv4(ip)
            }
        };
        if let Some(twice) = crate::publish::duplicate(&publishing.rules) {
            let error = format!("a host endpoint or guest port overlaps an earlier one: {twice}");
            return Err(Error::new(ErrorKind::InvalidInput, error));
        }
        if addressing == SocketAddressing::Host {
            if !Socket::SUPPORTS_HOST_ADDRESSING {
                return Err(Error::new(
                    ErrorKind::Unsupported,
                    "this host does not support host addressing",
                ));
            }
            if !publishing.rules.is_empty() || publishing.listener_ip.is_some() {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "host addressing publishes no ports",
                ));
            }
        }
        if publishing.inbound_interception.is_some()
            && (addressing != SocketAddressing::Host || cfg!(not(target_os = "linux")))
        {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "only host addressing on Linux intercepts inbound connections",
            ));
        }
        Ok(Self {
            core: ProviderCore::start(
                max_sockets,
                max_sockets_per_process,
                addressing,
                guest,
                publishing,
            )?,
        })
    }
}

impl SocketProvider for UserlandSocketProvider {
    fn create(
        &self,
        process_key: ProcessKey,
        request: CreateSocketRequest,
        readiness: ReadinessRegistration,
    ) -> BrokerResult<Arc<dyn PlatformSocket>> {
        let kind = socket_kind(request).ok_or(BrokerError::UnsupportedOperation)?;
        let socket = UserlandSocket::new(&self.core, process_key, kind, readiness)?;
        let mut state = lock(&socket.state);
        self.core.charge_socket(process_key)?;
        if kind == SocketKind::Udp {
            socket.inbox.lock().set_own(ReadinessFlags::WRITE);
        }
        if let Err(error) = self.core.register(&socket) {
            self.core.release_socket_charge(process_key);
            return Err(error);
        }
        state.closed = false;
        drop(state);
        Ok(socket)
    }

    fn close_process(&self, process_key: ProcessKey) {
        self.core.close_process(process_key);
    }

    fn addressing(&self) -> SocketAddressing {
        self.core.addressing
    }

    fn guest_ipv4(&self) -> GuestIpv4 {
        self.core.guest
    }
}

/// Provider-wide state shared by every socket and the event thread.
struct ProviderCore {
    /// Watches host sockets for the event thread.
    poller: Arc<Poller>,
    /// Tokens of internal endpoints whose streams changed.
    posted: Arc<PostedEvents>,
    next_socket_id: AtomicU64,
    next_udp_event_token: AtomicU64,
    max_sockets: usize,
    max_sockets_per_process: usize,
    /// How guest sockets are addressed.
    addressing: SocketAddressing,
    guest: GuestIpv4,
    /// Each published port's rule, and its host socket while no guest socket holds it.
    published: Mutex<Vec<(Publish, Option<Socket>)>>,
    /// Where other guest servers are mirrored, at their own ports, while they serve them.
    published_listener_ip: Option<Ipv4Addr>,
    /// The networks whose clients published and mirrored TCP ports admit, as the guest sees them.
    /// With [`SocketAddressing::Host`], the networks whose clients the guest's TCP listeners admit,
    /// by the clients' own addresses.
    tcp_sources: Vec<Ipv4Cidr>,
    /// The networks whose senders published and mirrored UDP ports admit, as the guest sees them.
    /// With [`SocketAddressing::Host`], the networks whose senders the guest's UDP sockets accept,
    /// by the senders' own addresses.
    udp_sources: Vec<Ipv4Cidr>,
    inbound_interception: Option<crate::publish::InboundInterception>,
    /// Ports that failed to be mirrored, each reported once.
    unmirrored: Mutex<HashSet<(Protocol, u16)>>,
    /// Bindings, listener queues, peer links, and quota accounting.
    topology: Mutex<Topology>,
    /// Maps event tokens to sockets for the event thread.
    registry: RwLock<Registry>,
    /// Host UDP ports the broker owns or sends to.
    udp_ports: RwLock<UdpPorts>,
    /// Datagrams and bytes queued between guest UDP sockets broker-wide.
    udp_queued: Arc<QueueCounter>,
    /// Set under the `registry` write lock once the event thread fails.
    failed: AtomicBool,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Test callback run at every [`HookPoint`].
    #[cfg(test)]
    hook: RwLock<Option<Hook>>,
}

/// Socket counts, guest bindings, and peer links shared between sockets.
#[derive(Default)]
struct Topology {
    socket_count: usize,
    processes: HashMap<ProcessKey, ProcessAccount>,
    tcp: TcpTopology,
    udp: UdpTopology,
}

/// Socket quota and UDP accounting for one process instance.
///
/// Processes are ownership domains, not guest network namespaces.
struct ProcessAccount {
    live_socket_count: usize,
    pending_guest_connection_count: usize,
    udp_external_peer_count: usize,
    udp_local_peer_count: usize,
    udp_counters: Arc<ProcessCounters>,
}

/// Live sockets by ID and native UDP endpoints by event token.
#[derive(Default)]
struct Registry {
    sockets: HashMap<u64, Weak<UserlandSocket>>,
    udp_tokens: HashMap<u64, u64>,
}

/// Fatal failure that stops the event thread.
#[derive(Debug)]
enum EventFailure {
    Io(Errno),
    Broker(BrokerError),
}

impl fmt::Display for EventFailure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "I/O error: {error}"),
            Self::Broker(error) => write!(formatter, "broker error: {error:?}"),
        }
    }
}

/// What the event thread did with one event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dispatch {
    Applied,
    /// The socket was busy; the event is retried after the batch.
    Deferred,
    /// The socket waits for data its host does not report, or an idle
    /// published port's clients wait to be reset; an empty event is retried
    /// after the batch.
    Polled,
    /// The socket is gone or closed.
    Dropped,
}

/// Points where tests can observe or pause provider threads.
///
/// Socket calls and the event thread can work on one socket at once, so some
/// races have windows too narrow for stress tests to hit reliably. Tests
/// install a hook that runs at each point, so a test can hold one thread at a
/// point while another acts, which makes each race happen on every run.
/// Outside tests the hook is a no-op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HookPoint {
    /// A call on the socket released its `state`.
    Unlocked(u64),
    /// A TCP receive holds the socket's `state` and is about to receive.
    Receiving(u64),
    /// A TCP receive would block and is about to clear READ.
    Eagain(u64),
    /// A socket's host socket refused the guest's TCP options, and the
    /// socket is about to check whether it may.
    OptionsRefused(u64),
    /// A host socket was added to the poller, or an internal endpoint began
    /// posting events, with this token.
    Watched(u64),
    /// Retiring the socket detached it from the guest topology and is about
    /// to close its descriptor.
    Unlinked(u64),
    /// Retiring the socket closed its internal endpoint.
    EndpointClosed(u64),
    /// The event thread received a new host or posted event for this token.
    Received(u64),
    /// The event thread finished an event for this token.
    Handled(u64, Dispatch),
    /// The event thread finished a batch of events and is about to wait for
    /// the next.
    Waiting,
}

#[cfg(test)]
type Hook = Arc<dyn Fn(HookPoint) + Send + Sync>;

/// Tokens that internal stream ends posted for the event thread, which they
/// wake through the poller.
struct PostedEvents {
    /// Holds room for every socket, so posting does not allocate.
    tokens: Mutex<HashSet<u64>>,
    /// A post failed to allocate, so its event was lost.
    overflowed: AtomicBool,
    /// A wake failed, so posted tokens may wait with no wake to report them.
    wake_failed: AtomicBool,
    poller: Arc<Poller>,
    /// Makes every wake fail, for tests.
    #[cfg(test)]
    fail_wakes: AtomicBool,
}

impl PostedEvents {
    /// Posts an event for `token`, waking the event thread unless an earlier
    /// post it has not yet taken already did.
    ///
    /// A wake fails only when the host is short of resources, such as when
    /// Windows cannot queue a completion. The event thread then takes the
    /// tokens at its next batch, by the end of its idle wait.
    fn post(&self, token: u64) {
        let mut tokens = lock(&self.tokens);
        let first = tokens.is_empty();
        if tokens.try_reserve(1).is_ok() {
            tokens.insert(token);
        } else {
            self.overflowed.store(true, Ordering::Release);
        }
        drop(tokens);
        if first && self.wake().is_err() {
            self.wake_failed.store(true, Ordering::Release);
        }
    }

    /// Wakes the event thread.
    fn wake(&self) -> IoResult<()> {
        #[cfg(test)]
        if self.fail_wakes.load(Ordering::Relaxed) {
            return Err(Error::other("test wake failure"));
        }
        self.poller.wake()
    }

    /// Returns whether a wake failed since the last call.
    fn take_wake_failure(&self) -> bool {
        self.wake_failed.load(Ordering::Acquire) && self.wake_failed.swap(false, Ordering::AcqRel)
    }

    /// Swaps the posted tokens with `tokens`, which must be empty, so both
    /// sets keep their room.
    fn take_into(&self, tokens: &mut HashSet<u64>) -> Result<(), EventFailure> {
        core::mem::swap(&mut *lock(&self.tokens), tokens);
        if self.overflowed.load(Ordering::Acquire) {
            return Err(EventFailure::Broker(BrokerError::OutOfMemory));
        }
        Ok(())
    }
}

/// Allocates an empty token set with room for `capacity` tokens.
fn token_set(capacity: usize) -> IoResult<HashSet<u64>> {
    let mut tokens = HashSet::new();
    tokens
        .try_reserve(capacity)
        .map_err(|_| Error::new(ErrorKind::OutOfMemory, "posted event allocation failed"))?;
    Ok(tokens)
}

impl ProviderCore {
    /// Whether guest sockets bind, listen, and connect through host sockets, at the host's own
    /// addresses and ports ([`SocketAddressing::Host`]).
    fn host_addressed(&self) -> bool {
        self.addressing == SocketAddressing::Host
    }

    fn guest_address(&self, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(self.guest.0, port)
    }

    /// A published port's client appears as the gateway if the guest would take its IP for its own.
    fn guest_client(&self, client: SocketAddrV4) -> SocketAddrV4 {
        if !self.host_addressed() && self.guest.is_internal(client) {
            SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, client.port())
        } else {
            client
        }
    }

    /// Whether one of `sources` contains a host client, at the address that
    /// [`Self::guest_client`] shows the guest.
    fn admits(&self, sources: &[Ipv4Cidr], client: SocketAddrV4) -> bool {
        let client = u32::from(*self.guest_client(client).ip());
        sources.iter().any(|source| {
            let host_bits = u32::MAX.checked_shr(source.prefix_length().into());
            client & !host_bits.unwrap_or(0) == u32::from_be_bytes(source.network().0)
        })
    }

    fn start(
        max_sockets: usize,
        max_sockets_per_process: usize,
        addressing: SocketAddressing,
        guest: GuestIpv4,
        publishing: Publishing,
    ) -> IoResult<Arc<Self>> {
        let (poller, waiter) = Poller::new()?;
        let published = listen_published(&poller, publishing.rules)?;
        let poller = Arc::new(poller);
        let mut registry = Registry::default();
        registry
            .sockets
            .try_reserve(max_sockets)
            .map_err(|_| Error::new(ErrorKind::OutOfMemory, "socket table allocation failed"))?;
        let posted = Arc::new(PostedEvents {
            tokens: Mutex::new(token_set(max_sockets)?),
            overflowed: AtomicBool::new(false),
            wake_failed: AtomicBool::new(false),
            poller: Arc::clone(&poller),
            #[cfg(test)]
            fail_wakes: AtomicBool::new(false),
        });
        let taken = token_set(max_sockets)?;
        let core = Arc::new(Self {
            poller,
            posted,
            next_socket_id: AtomicU64::new(1),
            next_udp_event_token: AtomicU64::new(1),
            max_sockets,
            max_sockets_per_process,
            addressing,
            guest,
            published: Mutex::new(published),
            published_listener_ip: publishing.listener_ip,
            tcp_sources: publishing.tcp_sources,
            udp_sources: publishing.udp_sources,
            inbound_interception: publishing.inbound_interception,
            unmirrored: Mutex::new(HashSet::new()),
            topology: Mutex::new(Topology::default()),
            registry: RwLock::new(registry),
            udp_ports: RwLock::new(UdpPorts::default()),
            udp_queued: Arc::new(QueueCounter::default()),
            failed: AtomicBool::new(false),
            thread: Mutex::new(None),
            #[cfg(test)]
            hook: RwLock::new(None),
        });
        let weak = Arc::downgrade(&core);
        let (started, startup) = sync_channel(1);
        let thread = thread::Builder::new()
            .name("litebox-broker-socket-events".into())
            .spawn(move || {
                // Host events need not be `Send`, so the thread allocates its
                // own event buffer.
                let events = EventBuffer::with_capacity(MAX_HOST_EVENTS);
                let allocated = events.is_some();
                if started.send(allocated).is_ok()
                    && let Some(events) = events
                {
                    run_event_thread(&weak, waiter, events, taken);
                }
            })?;
        match startup.recv() {
            Ok(true) => {}
            Ok(false) => {
                let _ = thread.join();
                return Err(Error::new(
                    ErrorKind::OutOfMemory,
                    "socket event allocation failed",
                ));
            }
            Err(_) => {
                let _ = thread.join();
                return Err(Error::other("socket event thread failed during startup"));
            }
        }
        *lock(&core.thread) = Some(thread);
        Ok(core)
    }

    #[cfg(test)]
    fn hook(&self, point: HookPoint) {
        let hook = read_lock(&self.hook).clone();
        if let Some(hook) = hook {
            hook(point);
        }
    }

    #[cfg(not(test))]
    #[inline]
    #[allow(clippy::unused_self)]
    fn hook(&self, _point: HookPoint) {}

    fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }

    fn allocate_socket_id(&self) -> BrokerResult<u64> {
        self.next_socket_id
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
                (id < LISTENER_EVENT_TOKEN_FLAG - 1).then_some(id + 1)
            })
            .map_err(|_| BrokerError::ResourceExhausted)
    }

    /// Watches `socket` for `interest` under `token`.
    fn watch_host_socket(
        &self,
        socket: &mut Socket,
        token: u64,
        interest: Interest,
    ) -> BrokerResult<()> {
        self.poller
            .add(socket, token, interest)
            .map_err(poller_error_from_errno)?;
        self.hook(HookPoint::Watched(token));
        Ok(())
    }

    /// Stops watching `socket` before it closes.
    fn unwatch_host_socket(&self, socket: &mut Socket) {
        self.poller.delete(socket);
    }

    /// Returns a stream waker that posts an event for `token`.
    fn stream_waker(&self, token: u64) -> StreamWaker {
        let posted = Arc::clone(&self.posted);
        Arc::new(move || posted.post(token))
    }

    /// Posts the first event for an internal endpoint, whose stream posts the
    /// later ones, so the event thread applies its current state.
    fn watch_internal(&self, token: u64) {
        self.posted.post(token);
        self.hook(HookPoint::Watched(token));
    }

    fn charge_socket(&self, process_key: ProcessKey) -> BrokerResult<()> {
        lock(&self.topology).charge_socket(
            process_key,
            self.max_sockets,
            self.max_sockets_per_process,
        )
    }

    fn release_socket_charge(&self, process_key: ProcessKey) {
        lock(&self.topology).release_socket(process_key);
    }

    /// Makes `socket` reachable by the event thread.
    ///
    /// Fails once the provider has failed, so every socket is either
    /// collected by [`Self::fail`] or never opened.
    fn register(&self, socket: &Arc<UserlandSocket>) -> BrokerResult<()> {
        let mut registry = write_lock(&self.registry);
        if self.failed() {
            return Err(BrokerError::Internal);
        }
        registry
            .sockets
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
        registry.sockets.insert(socket.id, Arc::downgrade(socket));
        Ok(())
    }

    fn unregister(&self, id: u64) {
        write_lock(&self.registry).sockets.remove(&id);
    }

    fn close_process(&self, process_key: ProcessKey) {
        let mut topology = lock(&self.topology);
        topology.purge_connector_process_queues(process_key);
        if let Some(process) = topology.processes.remove(&process_key) {
            debug_assert_eq!(process.live_socket_count, 0);
            debug_assert_eq!(process.pending_guest_connection_count, 0);
            debug_assert_eq!(process.udp_external_peer_count, 0);
            debug_assert_eq!(process.udp_local_peer_count, 0);
        }
    }

    /// Fails every socket after the event thread fails.
    ///
    /// Each socket publishes ERROR as its last readiness, and later calls
    /// return `Internal`.
    fn fail(&self) {
        // Take the map rather than copying it, so failing cannot itself fail
        // to allocate.
        let sockets = {
            let mut registry = write_lock(&self.registry);
            self.failed.store(true, Ordering::Release);
            core::mem::take(&mut registry.sockets)
        };
        for socket in sockets.into_values() {
            if let Some(socket) = socket.upgrade() {
                socket.close(true);
            }
        }
    }

    /// Applies one batch of host events, and the events internal endpoints
    /// posted, then retries deferred ones.
    fn handle_events(
        &self,
        events: &EventBuffer,
        deferred: &mut HashMap<u64, SocketEvents>,
        posted: &mut HashSet<u64>,
    ) -> Result<(), EventFailure> {
        for (token, flags) in events.iter() {
            if token == WAKE_TOKEN {
                // The wait consumed the wake, so a post after the take wakes
                // again.
                self.take_posted(deferred, posted)?;
                continue;
            }
            self.hook(HookPoint::Received(token));
            self.dispatch(token, flags, deferred)?;
        }
        // A failed wake left posted tokens that no wake reports.
        if self.posted.take_wake_failure() {
            self.take_posted(deferred, posted)?;
        }
        for (token, flags) in core::mem::take(deferred) {
            self.dispatch(token, flags, deferred)?;
        }
        Ok(())
    }

    /// Dispatches an event for each token internal endpoints posted.
    fn take_posted(
        &self,
        deferred: &mut HashMap<u64, SocketEvents>,
        posted: &mut HashSet<u64>,
    ) -> Result<(), EventFailure> {
        self.posted.take_into(posted)?;
        for token in posted.drain() {
            self.hook(HookPoint::Received(token));
            self.dispatch(token, SocketEvents::empty(), deferred)?;
        }
        Ok(())
    }

    /// Applies an event for `token`, merged with any deferred one, or defers
    /// it again.
    fn dispatch(
        &self,
        token: u64,
        flags: SocketEvents,
        deferred: &mut HashMap<u64, SocketEvents>,
    ) -> Result<(), EventFailure> {
        if token & (UDP_EVENT_TOKEN_FLAG | PUBLISHED_EVENT_TOKEN_FLAG) == PUBLISHED_EVENT_TOKEN_FLAG
        {
            // A flood of clients holds the thread for one batch at a time.
            let outcome = if self.reset_idle_clients(token) {
                deferred
                    .try_reserve(1)
                    .map_err(|_| EventFailure::Broker(BrokerError::OutOfMemory))?;
                deferred.insert(token, SocketEvents::empty());
                Dispatch::Polled
            } else {
                Dispatch::Applied
            };
            self.hook(HookPoint::Handled(token, outcome));
            return Ok(());
        }
        // Host events are edge-triggered, so a new event must not drop the
        // flags of one still deferred. A retry finds nothing to merge: the
        // batch's retries were taken out of `deferred`, each token once.
        let flags = flags | deferred.remove(&token).unwrap_or_default();
        let socket = {
            let registry = read_lock(&self.registry);
            let id = if token & UDP_EVENT_TOKEN_FLAG == 0 {
                Some(token & !LISTENER_EVENT_TOKEN_FLAG)
            } else {
                registry.udp_tokens.get(&token).copied()
            };
            id.and_then(|id| registry.sockets.get(&id))
                .and_then(Weak::upgrade)
        };
        // Drop the socket only after its lock is released: dropping the last
        // reference retires it.
        let outcome = match &socket {
            Some(socket) => socket.handle_event(token, flags),
            None => Ok(Dispatch::Dropped),
        };
        drop(socket);
        let outcome = outcome.map_err(EventFailure::Broker)?;
        let retry = match outcome {
            Dispatch::Deferred => Some(flags),
            Dispatch::Polled => Some(SocketEvents::empty()),
            Dispatch::Applied | Dispatch::Dropped => None,
        };
        if let Some(flags) = retry {
            deferred
                .try_reserve(1)
                .map_err(|_| EventFailure::Broker(BrokerError::OutOfMemory))?;
            deferred.insert(token, flags);
        }
        self.hook(HookPoint::Handled(token, outcome));
        Ok(())
    }
}

impl Drop for ProviderCore {
    fn drop(&mut self) {
        // Wake the event thread so it observes that the provider is gone. A
        // thread that fails to wake observes it when its idle wait ends.
        let _ = self.posted.wake();
        let thread = self
            .thread
            .get_mut()
            .expect("socket provider lock poisoned")
            .take();
        // The event thread drops the last reference only when it retires the
        // last socket, and then exits on its own.
        if let Some(thread) = thread
            && thread.thread().id() != thread::current().id()
            && thread.join().is_err()
        {
            std::eprintln!("broker socket event thread panicked");
        }
    }
}

impl Topology {
    /// Charges a socket to `process_key` if the global and per-process
    /// quotas allow it.
    fn charge_socket(
        &mut self,
        process_key: ProcessKey,
        max_sockets: usize,
        max_sockets_per_process: usize,
    ) -> BrokerResult<()> {
        if self
            .socket_count
            .checked_add(self.tcp.queued_guest_connection_count)
            .is_none_or(|count| count >= max_sockets)
        {
            return Err(BrokerError::ResourceExhausted);
        }
        let process = self.processes.get(&process_key);
        let next_live_socket_count = process
            .map_or(0, |process| process.live_socket_count)
            .checked_add(1)
            .ok_or(BrokerError::ResourceExhausted)?;
        if next_live_socket_count
            .checked_add(process.map_or(0, |process| process.pending_guest_connection_count))
            .is_none_or(|count| count > max_sockets_per_process)
        {
            return Err(BrokerError::ResourceExhausted);
        }
        if process.is_none() {
            self.processes
                .try_reserve(1)
                .map_err(|_| BrokerError::OutOfMemory)?;
            self.processes.insert(
                process_key,
                ProcessAccount {
                    live_socket_count: 0,
                    pending_guest_connection_count: 0,
                    udp_external_peer_count: 0,
                    udp_local_peer_count: 0,
                    udp_counters: Arc::new(ProcessCounters::default()),
                },
            );
        }
        self.process_mut(process_key).live_socket_count = next_live_socket_count;
        self.socket_count += 1;
        Ok(())
    }

    fn release_socket(&mut self, process_key: ProcessKey) {
        let process = self.process_mut(process_key);
        process.live_socket_count = process
            .live_socket_count
            .checked_sub(1)
            .expect("process socket count underflow");
        self.socket_count = self
            .socket_count
            .checked_sub(1)
            .expect("socket count underflow");
    }

    fn process_mut(&mut self, process_key: ProcessKey) -> &mut ProcessAccount {
        self.processes
            .get_mut(&process_key)
            .expect("socket process account missing")
    }
}

fn run_event_thread(
    core: &Weak<ProviderCore>,
    mut waiter: Waiter,
    mut events: EventBuffer,
    mut posted: HashSet<u64>,
) {
    let mut deferred = HashMap::new();
    loop {
        let timeout = if deferred.is_empty() {
            IDLE_EVENT_WAIT
        } else {
            DEFERRED_EVENT_RETRY
        };
        let wait_result = waiter.wait(&mut events, timeout);
        let Some(core) = core.upgrade() else {
            return;
        };
        let result = match wait_result {
            Ok(()) => core.handle_events(&events, &mut deferred, &mut posted),
            Err(Errno::INTR) => Ok(()),
            Err(error) => Err(EventFailure::Io(error)),
        };
        if let Err(error) = result {
            std::eprintln!("broker socket event thread failed: {error}");
            core.fail();
            return;
        }
        core.hook(HookPoint::Waiting);
    }
}

/// Broker-core-facing handle for one socket.
struct UserlandSocket {
    id: u64,
    process_key: ProcessKey,
    core: Arc<ProviderCore>,
    state: Mutex<SocketState>,
    inbox: Arc<SocketInbox>,
}

impl UserlandSocket {
    /// Allocates a closed socket; its creator opens it after charging and
    /// registering it.
    fn new(
        core: &Arc<ProviderCore>,
        process_key: ProcessKey,
        kind: SocketKind,
        readiness: ReadinessRegistration,
    ) -> BrokerResult<Arc<Self>> {
        let id = core.allocate_socket_id()?;
        let transport = match kind {
            SocketKind::Tcp => create_tcp_transport(),
            SocketKind::Udp => SocketTransportState::Udp(UdpSocketState::default()),
        };
        Ok(Arc::new(Self {
            id,
            process_key,
            core: Arc::clone(core),
            state: Mutex::new(SocketState {
                closed: true,
                transport,
                connection_status: SocketConnectionStatus::Unconnected,
                read_shutdown: false,
                write_shutdown: false,
                guest_local_address: None,
            }),
            inbox: Arc::new(SocketInbox::new(readiness)),
        }))
    }

    /// Locks an open socket for a call and applies what other sockets posted.
    fn enter(&self) -> BrokerResult<SocketEntry<'_>> {
        let state = lock(&self.state);
        if state.closed || self.core.failed() {
            return Err(BrokerError::Internal);
        }
        let mut socket = SocketEntry {
            socket: self,
            state,
        };
        socket.drain_inbox()?;
        Ok(socket)
    }

    fn call<T>(
        &self,
        operation: impl FnOnce(&mut SocketEntry<'_>) -> BrokerResult<T>,
    ) -> BrokerResult<T> {
        let mut socket = self.enter()?;
        let result = operation(&mut socket);
        drop(socket);
        self.core.hook(HookPoint::Unlocked(self.id));
        result
    }

    /// Applies a host event for `token` unless a call holds the socket, in
    /// which case the event thread retries it rather than wait for the call;
    /// see the module docs.
    fn handle_event(&self, token: u64, flags: SocketEvents) -> BrokerResult<Dispatch> {
        let state = match self.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::WouldBlock) => return Ok(Dispatch::Deferred),
            Err(TryLockError::Poisoned(_)) => panic!("socket provider lock poisoned"),
        };
        if state.closed {
            return Ok(Dispatch::Dropped);
        }
        let mut socket = SocketEntry {
            socket: self,
            state,
        };
        socket.drain_inbox()?;
        let mut flags = flags;
        // An ERROR event may be stale by the time the event thread applies it,
        // because a call can consume the error first.
        if flags.contains(SocketEvents::ERROR)
            && let Some(descriptor) = socket.event_descriptor(token)
            && !descriptor
                .error_pending()
                .map_err(broker_error_from_errno)?
        {
            flags.remove(SocketEvents::ERROR);
        }
        if token & UDP_EVENT_TOKEN_FLAG == 0 {
            if handle_socket_event(&mut socket, token, flags)? {
                return Ok(Dispatch::Polled);
            }
        } else {
            socket.handle_udp_endpoint_event(token, flags)?;
        }
        Ok(Dispatch::Applied)
    }

    /// Locks the socket and retires it unless it already is.
    fn close(&self, failure: bool) {
        let state = lock(&self.state);
        if state.closed {
            return;
        }
        SocketEntry {
            socket: self,
            state,
        }
        .retire(failure);
    }
}

impl PlatformSocket for UserlandSocket {
    fn bind(&self, request: SocketBindRequest) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        self.call(|socket| socket.bind_socket(request))
    }

    fn local_address(&self) -> BrokerResult<Option<SocketAddrV4>> {
        self.call(|socket| Ok(socket.guest_local_address))
    }

    fn listen(&self, backlog: u32) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        self.call(|socket| socket.listen_socket(backlog))
    }

    fn accept(
        &self,
        readiness: ReadinessRegistration,
    ) -> BrokerResult<SocketOutcome<AcceptedPlatformSocket>> {
        let accepted =
            UserlandSocket::new(&self.core, self.process_key, SocketKind::Tcp, readiness)?;
        // Dropping `accepted` once the listener unlocks retires it if a failed accept opened it.
        match self.call(|listener| listener.accept_socket(&accepted))? {
            SocketOutcome::Completed(AcceptedEndpoints {
                local_address,
                guest_source_lease,
                original_destination,
            }) => Ok(SocketOutcome::Completed(AcceptedPlatformSocket {
                socket: accepted,
                local_address,
                guest_source_lease,
                original_destination,
            })),
            SocketOutcome::Failed(error) => Ok(SocketOutcome::Failed(error)),
        }
    }

    fn connect(
        &self,
        address: SocketAddrV4,
        guest_source_lease: Option<GuestSourceLease>,
        egress: SocketEgressVerdict,
        original_destination: Option<SocketAddrV4>,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        self.call(|socket| {
            Ok(match socket.kind() {
                SocketKind::Udp => socket.connect_udp_socket(address, egress),
                SocketKind::Tcp => socket.connect_tcp_destination(
                    address,
                    guest_source_lease,
                    egress,
                    original_destination,
                ),
            })
        })
        .map_err(PlatformConnectError::PeerIndeterminate)?
    }

    fn send(
        &self,
        data: &dyn WriteBuffer,
        _flags: SendFlags,
    ) -> BrokerResult<SocketOutcome<usize>> {
        send_from(data, |data| {
            self.call(|socket| socket.send_tcp_socket(data))
        })
    }

    fn send_to(
        &self,
        data: &dyn WriteBuffer,
        _flags: SendFlags,
        destination: Option<SocketAddrV4>,
        egress: SocketEgressVerdict,
    ) -> BrokerResult<SocketOutcome<usize>> {
        send_from(data, |data| {
            self.call(|socket| socket.send_to_socket(data, destination, egress))
        })
    }

    fn receive(
        &self,
        reader: ObjectHandle,
        output: &mut dyn ReadBuffer,
        flags: ReceiveFlags,
        peek_offset: u32,
        peek_length: u32,
    ) -> BrokerResult<SocketOutcome<PlatformStreamReceive>> {
        let length = output.len();
        let peek_offset =
            usize::try_from(peek_offset).map_err(|_| BrokerError::UnsupportedOperation)?;
        let peek_length =
            usize::try_from(peek_length).map_err(|_| BrokerError::UnsupportedOperation)?;
        let peek_buffer = tcp_peek_buffer(length, flags, peek_offset, peek_length)?;
        match receive_into(output, ReceiveOutcome::received, |output| {
            self.call(|socket| {
                socket.receive_tcp_socket(
                    reader,
                    output,
                    peek_buffer,
                    flags,
                    peek_offset,
                    peek_length,
                )
            })
        })? {
            ReceiveOutcome::Received(received) => Ok(SocketOutcome::Completed(
                PlatformStreamReceive::Received(received),
            )),
            ReceiveOutcome::EndOfStream => {
                Ok(SocketOutcome::Completed(PlatformStreamReceive::EndOfStream))
            }
            ReceiveOutcome::Failed(error) => Ok(SocketOutcome::Failed(error)),
        }
    }

    fn receive_from(
        &self,
        output: &mut dyn ReadBuffer,
        flags: ReceiveFromFlags,
    ) -> BrokerResult<SocketOutcome<PlatformDatagramReceive>> {
        match receive_into(output, ReceiveFromOutcome::received, |output| {
            self.call(|socket| socket.receive_from_socket(output, flags))
        })? {
            ReceiveFromOutcome::Received {
                received,
                datagram_length,
                source_address,
            } => Ok(SocketOutcome::Completed(PlatformDatagramReceive {
                received,
                datagram_length,
                source_address,
            })),
            ReceiveFromOutcome::Failed(error) => Ok(SocketOutcome::Failed(error)),
        }
    }

    fn shutdown(&self, mode: ShutdownMode) -> BrokerResult<SocketOutcome<()>> {
        self.call(|socket| socket.shutdown_socket(mode))
    }

    fn set_transport_option(&self, value: SocketOptionValue) -> BrokerResult<()> {
        self.call(|socket| match socket.kind() {
            SocketKind::Tcp => socket.set_tcp_socket_option(value),
            SocketKind::Udp => socket.set_udp_socket_option(value),
        })
    }

    fn get_transport_option(&self, name: SocketOptionName) -> BrokerResult<SocketOptionValue> {
        self.call(|socket| match socket.kind() {
            SocketKind::Tcp => socket.get_tcp_socket_option(name),
            SocketKind::Udp => socket.get_udp_socket_option(name),
        })
    }

    fn status(&self) -> BrokerResult<PlatformSocketStatus> {
        self.call(status_socket)
    }

    fn retire(&self) {
        self.close(false);
    }

    fn readiness(&self) -> ReadinessFlags {
        self.inbox.readiness()
    }
}

impl Drop for UserlandSocket {
    fn drop(&mut self) {
        self.close(false);
    }
}

enum ReceiveFromOutcome {
    Received {
        /// Bytes received into the start of the output.
        received: usize,
        datagram_length: usize,
        source_address: SocketAddrV4,
    },
    Failed(SocketError),
}

impl ReceiveFromOutcome {
    /// Returns how many bytes the receive copied into its output.
    fn received(&self) -> usize {
        match self {
            Self::Received { received, .. } => *received,
            Self::Failed(_) => 0,
        }
    }
}

/// Exactly one transport-specific payload for a socket.
enum SocketTransportState {
    Tcp(TcpSocketState),
    Udp(UdpSocketState),
}

/// Socket state guarded by the socket's `state` lock.
struct SocketState {
    /// True until the socket opens, and again once it retires.
    closed: bool,
    transport: SocketTransportState,
    connection_status: SocketConnectionStatus,
    read_shutdown: bool,
    write_shutdown: bool,
    guest_local_address: Option<SocketAddrV4>,
}

impl SocketState {
    fn kind(&self) -> SocketKind {
        match &self.transport {
            SocketTransportState::Tcp(_) => SocketKind::Tcp,
            SocketTransportState::Udp(_) => SocketKind::Udp,
        }
    }

    fn udp_state(&self) -> BrokerResult<&UdpSocketState> {
        match &self.transport {
            SocketTransportState::Udp(udp) => Ok(udp),
            SocketTransportState::Tcp(_) => Err(BrokerError::Internal),
        }
    }

    fn udp_state_mut(&mut self) -> BrokerResult<&mut UdpSocketState> {
        match &mut self.transport {
            SocketTransportState::Udp(udp) => Ok(udp),
            SocketTransportState::Tcp(_) => Err(BrokerError::Internal),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SocketKind {
    Tcp,
    Udp,
}

/// A socket whose `state` lock is held.
struct SocketEntry<'a> {
    socket: &'a UserlandSocket,
    state: MutexGuard<'a, SocketState>,
}

impl Deref for SocketEntry<'_> {
    type Target = SocketState;

    fn deref(&self) -> &SocketState {
        &self.state
    }
}

impl DerefMut for SocketEntry<'_> {
    fn deref_mut(&mut self) -> &mut SocketState {
        &mut self.state
    }
}

impl<'a> SocketEntry<'a> {
    fn id(&self) -> u64 {
        self.socket.id
    }

    fn process_key(&self) -> ProcessKey {
        self.socket.process_key
    }

    fn core(&self) -> &'a ProviderCore {
        &self.socket.core
    }

    fn topology(&self) -> MutexGuard<'a, Topology> {
        lock(&self.socket.core.topology)
    }

    fn inbox(&self) -> InboxGuard<'a> {
        self.socket.inbox.lock()
    }

    /// The readiness this socket derived from its own descriptor and state.
    fn own(&self) -> ReadinessFlags {
        self.inbox().own
    }

    fn drain_inbox(&mut self) -> BrokerResult<()> {
        match self.kind() {
            SocketKind::Tcp => self.drain_guest_reset(),
            SocketKind::Udp => Ok(()),
        }
    }

    /// The host socket an event `token` of this socket refers to.
    fn event_descriptor(&self, token: u64) -> Option<&Socket> {
        match &self.transport {
            // A listener's token never names a connection's host socket. After a failed listen,
            // the socket may have connected its host socket, which a stale listener event must not
            // be checked against.
            SocketTransportState::Tcp(tcp) => tcp
                .descriptor
                .socket()
                .ok()
                .filter(|_| token & LISTENER_EVENT_TOKEN_FLAG == 0),
            SocketTransportState::Udp(udp) => udp
                .native_endpoint
                .as_ref()
                .filter(|endpoint| endpoint.event_token == token)
                .map(|endpoint| &endpoint.socket),
        }
    }

    /// Retires the socket; with `failure`, ERROR is its last readiness.
    fn retire(&mut self, failure: bool) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.inbox().close(failure);
        match self.kind() {
            SocketKind::Tcp => self.retire_tcp(),
            SocketKind::Udp => self.retire_udp(),
        }
    }

    /// Binds the socket as `request` asks: at the address core reserved for it, or, for a
    /// host-addressed socket, through a host socket of its own at the requested address.
    fn bind_socket(
        &mut self,
        request: SocketBindRequest,
    ) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        let kind = self.kind();
        let already_bound = self.guest_local_address.is_some();
        let binding = match request {
            SocketBindRequest::Isolated(binding) if !self.core().host_addressed() => binding,
            SocketBindRequest::Host(request) if self.core().host_addressed() => {
                return match kind {
                    SocketKind::Tcp => self.bind_host_addressed_tcp(request.address()),
                    SocketKind::Udp => self.bind_host_addressed_udp(request.address()),
                };
            }
            _ => return Err(BrokerError::Internal),
        };
        let binding_kind = if binding.is_tcp() {
            SocketKind::Tcp
        } else {
            SocketKind::Udp
        };
        if !binding.is_valid() || binding_kind != kind {
            return Err(BrokerError::Internal);
        }
        if kind == SocketKind::Udp {
            return self.bind_udp_socket(binding, already_bound);
        }
        self.bind_tcp_socket(binding, already_bound)
    }

    /// Sends a datagram to `destination`, or to the connected peer if `None`.
    ///
    /// Without host addressing, [`SocketEgressVerdict::ServedOnly`] means the socket may only
    /// reply: the destination must be a sender that its published endpoint recorded.
    fn send_to_socket(
        &mut self,
        data: RawParts<'_>,
        destination: Option<SocketAddrV4>,
        egress: SocketEgressVerdict,
    ) -> BrokerResult<SocketOutcome<usize>> {
        let host_addressed = self.core().host_addressed();
        if !host_addressed && egress == SocketEgressVerdict::ServedOnly {
            // Check under the socket's lock, so the reply leaves through the endpoint that
            // received the sender's datagram.
            let inbound = self.udp_state()?.inbound();
            if destination.is_none_or(|destination| {
                inbound.is_none_or(|peers| peers.sent_to(destination).is_none())
            }) {
                return Ok(SocketOutcome::Failed(SocketError::PolicyDenied));
            }
        }
        if self.kind() != SocketKind::Udp || data.len() > MAX_UDP_DATAGRAM_SIZE as usize {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        }
        if let Some(error) = self.take_udp_cached_error() {
            return Ok(SocketOutcome::Failed(error));
        }
        if self.write_shutdown {
            return Ok(SocketOutcome::Failed(SocketError::Shutdown));
        }
        if host_addressed {
            return self.send_host_addressed_udp(data, destination, egress);
        }
        let connected_peer = self.udp_state()?.peer;
        let (peer, authorize_external_reply) = match destination {
            Some(address) => match self.resolve_udp_destination(address) {
                SocketOutcome::Completed(peer) => (peer, connected_peer.is_none()),
                SocketOutcome::Failed(error) => return Ok(SocketOutcome::Failed(error)),
            },
            None => match connected_peer {
                Some(peer) => (peer, false),
                None => return Ok(SocketOutcome::Failed(SocketError::NotConnected)),
            },
        };
        match peer {
            UdpPeer::Internal(destination) => {
                // As a send through the host socket would, report its pending error first.
                if let Some(error) = self.take_udp_endpoint_error()? {
                    return Ok(SocketOutcome::Failed(error));
                }
                self.send_internal_udp(destination, data)
            }
            UdpPeer::External(destination) => {
                self.send_to_external_udp(data, destination, authorize_external_reply)
            }
        }
    }

    fn shutdown_socket(&mut self, mode: ShutdownMode) -> BrokerResult<SocketOutcome<()>> {
        if self.kind() == SocketKind::Tcp {
            return self.shutdown_tcp_socket(mode);
        }
        let (shut_read, shut_write) = match mode {
            ShutdownMode::Read => (true, false),
            ShutdownMode::Write => (false, true),
            ShutdownMode::Both => (true, true),
            ShutdownMode::Abort | ShutdownMode::StopListening => {
                return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
            }
            _ => return Err(BrokerError::UnsupportedOperation),
        };
        if shut_read {
            let peer = self.udp_state()?.connected_peer();
            self.reset_udp_receive_queue(peer, true);
        }
        self.read_shutdown |= shut_read;
        self.write_shutdown |= shut_write;
        if shut_read && let Some(endpoint) = self.udp_state_mut()?.native_endpoint.as_mut() {
            endpoint.readable = false;
        }
        if shut_read {
            // Queue discard and shutdown state are already committed.
            let _ = self.rearm_udp_endpoint_if_needed();
        }
        // Shutdown is already committed; ignore a failure to recompute
        // readiness.
        let _ = self.publish_udp_readiness();
        Ok(SocketOutcome::Completed(()))
    }

    fn receive_from_socket(
        &mut self,
        output: RawParts<'_>,
        flags: ReceiveFromFlags,
    ) -> BrokerResult<ReceiveFromOutcome> {
        if let Some(error) = self.take_udp_cached_error() {
            return Ok(ReceiveFromOutcome::Failed(error));
        }
        if self.read_shutdown {
            return Ok(ReceiveFromOutcome::Failed(SocketError::Shutdown));
        }
        // A host socket reports a pending error before any queued datagram, so report it before
        // any in-memory datagram too. A datagram that an earlier peek returned stays queued.
        if self.core().host_addressed()
            && let Some(error) = self.take_udp_endpoint_error()?
        {
            return Ok(ReceiveFromOutcome::Failed(error));
        }
        let pinned = self.udp_state()?.peeked_origin;
        let next = self.udp_state()?.next_receive_origin;
        let first = pinned.unwrap_or(next);
        let second = match first {
            UdpReceiveOrigin::Internal => UdpReceiveOrigin::External,
            UdpReceiveOrigin::External => UdpReceiveOrigin::Internal,
        };
        for origin in [first, second] {
            let outcome = match origin {
                UdpReceiveOrigin::Internal => self.receive_internal_udp(output, flags)?,
                UdpReceiveOrigin::External => self.receive_external_udp(output, flags)?,
            };
            if let Some(outcome) = outcome {
                return Ok(outcome);
            }
            // A peeked datagram that is still queued must come next; one that was discarded no
            // longer holds back the other queue.
            if self.udp_state()?.peeked_origin.is_some() {
                break;
            }
        }
        self.publish_udp_readiness()?;
        Err(BrokerError::WouldBlock)
    }
}

/// The part of a socket that other sockets may post to without holding its
/// `state`.
struct SocketInbox {
    /// Last published readiness, readable without a lock.
    snapshot: AtomicU32,
    inner: Mutex<InboxState>,
}

/// Readiness inputs and cross-socket deliveries for one socket.
struct InboxState {
    registration: ReadinessRegistration,
    /// Readiness derived from the socket's own descriptor and state.
    own: ReadinessFlags,
    /// A listener's connection queue is non-empty.
    queue_ready: bool,
    /// The guest peer of an internal TCP endpoint reset the connection; the
    /// socket's next call or event applies it.
    reset_posted: bool,
    /// The socket retired: nothing is delivered or published.
    closed: bool,
    udp: UdpInbox,
}

/// A locked inbox.
struct InboxGuard<'a> {
    snapshot: &'a AtomicU32,
    inbox: MutexGuard<'a, InboxState>,
}

impl SocketInbox {
    fn new(registration: ReadinessRegistration) -> Self {
        Self {
            snapshot: AtomicU32::new(0),
            inner: Mutex::new(InboxState {
                registration,
                own: ReadinessFlags::default(),
                queue_ready: false,
                reset_posted: false,
                closed: false,
                udp: UdpInbox::default(),
            }),
        }
    }

    fn lock(&self) -> InboxGuard<'_> {
        InboxGuard {
            snapshot: &self.snapshot,
            inbox: lock(&self.inner),
        }
    }

    fn readiness(&self) -> ReadinessFlags {
        ReadinessFlags(self.snapshot.load(Ordering::Relaxed))
    }
}

impl InboxState {
    fn value(&self) -> ReadinessFlags {
        let mut readiness = self.own;
        if self.queue_ready || self.udp.has_queued_datagrams() {
            readiness = readiness | ReadinessFlags::READ;
        }
        if self.reset_posted {
            readiness = readiness
                | ReadinessFlags::READ
                | ReadinessFlags::ERROR
                | ReadinessFlags::HANGUP
                | ReadinessFlags::CLOSED;
        }
        readiness
    }
}

impl Deref for InboxGuard<'_> {
    type Target = InboxState;

    fn deref(&self) -> &InboxState {
        &self.inbox
    }
}

impl DerefMut for InboxGuard<'_> {
    fn deref_mut(&mut self) -> &mut InboxState {
        &mut self.inbox
    }
}

impl InboxGuard<'_> {
    /// Publishes the combined readiness if it changed.
    fn publish(&mut self) {
        if self.closed {
            return;
        }
        let readiness = self.value();
        if ReadinessFlags(self.snapshot.swap(readiness.0, Ordering::Relaxed)) != readiness {
            self.registration.publish(readiness);
        }
    }

    /// Publishes the combined readiness and wakes waiters even if unchanged.
    fn republish(&mut self) {
        if self.closed {
            return;
        }
        let readiness = self.value();
        if ReadinessFlags(self.snapshot.swap(readiness.0, Ordering::Relaxed)) == readiness {
            self.registration.republish(readiness);
        } else {
            self.registration.publish(readiness);
        }
    }

    fn set_own(&mut self, readiness: ReadinessFlags) {
        self.own = readiness;
        self.publish();
    }

    /// Stops deliveries and publications, dropping queued datagrams; with
    /// `failure`, first publishes ERROR as the socket's last readiness.
    fn close(&mut self, failure: bool) {
        if failure && !self.closed {
            self.own = ReadinessFlags::ERROR;
            self.snapshot
                .store(ReadinessFlags::ERROR.0, Ordering::Relaxed);
            self.registration.publish(ReadinessFlags::ERROR);
        }
        self.closed = true;
        self.udp.clear();
    }
}

/// Starts `command`, a runner, so that it inherits no socket that a published port accepts.
pub(crate) fn spawn_runner(command: &mut std::process::Command) -> IoResult<std::process::Child> {
    <host::Native as host::Host>::spawn(command)
}

/// Opens a published port's host socket: TCP listening; UDP bound exclusively, its buffer
/// smallest so that a bind discards few.
fn reserve_published(protocol: Protocol, address: SocketAddrV4) -> Result<Socket, Errno> {
    match protocol {
        Protocol::Tcp => Socket::tcp_listening(address),
        Protocol::Udp => {
            let socket = Socket::udp()?;
            socket.set_receive_buffer_size(1)?;
            socket.report_destinations()?;
            socket.bind_exclusively(address)?;
            Ok(socket)
        }
    }
}

fn zeroed_vec(length: usize) -> BrokerResult<Vec<u8>> {
    let mut data = Vec::new();
    data.try_reserve_exact(length)
        .map_err(|_| BrokerError::OutOfMemory)?;
    data.resize(length, 0);
    Ok(data)
}

fn local_socket_address(socket: &Socket) -> BrokerResult<SocketAddrV4> {
    socket.local_address().map_err(broker_error_from_errno)
}

const fn socket_kind(request: CreateSocketRequest) -> Option<SocketKind> {
    match (
        request.address_family,
        request.socket_type,
        request.protocol,
    ) {
        (AddressFamily::Ipv4, SocketType::Stream, IpProtocol::Tcp) => Some(SocketKind::Tcp),
        (AddressFamily::Ipv4, SocketType::Datagram, IpProtocol::Udp) => Some(SocketKind::Udp),
        _ => None,
    }
}

fn status_socket(socket: &mut SocketEntry<'_>) -> BrokerResult<PlatformSocketStatus> {
    match socket.kind() {
        SocketKind::Udp => socket.status_udp_socket(),
        SocketKind::Tcp => status_tcp_socket(socket),
    }
}

/// Sets the socket's own readiness, publishing if the combined value changed.
fn set_own_readiness(socket: &SocketEntry<'_>, readiness: ReadinessFlags) {
    socket.inbox().set_own(readiness);
}

/// Sets the socket's own readiness and wakes waiters even if unchanged.
fn republish_own_readiness(socket: &SocketEntry<'_>, readiness: ReadinessFlags) {
    let mut inbox = socket.inbox();
    inbox.own = readiness;
    inbox.republish();
}

/// Maps a host error to the broker's [`SocketError`]. Hosts name their
/// errors after POSIX's, so one mapping serves every host.
/// [`PIPE`](host::HostErrno::PIPE), which only a send reports, means that the
/// stream can no longer send.
const fn socket_error_from_errno(error: Errno) -> SocketError {
    match error {
        Errno::CONNREFUSED => SocketError::ConnectionRefused,
        Errno::CONNRESET => SocketError::ConnectionReset,
        Errno::CONNABORTED => SocketError::ConnectionAborted,
        Errno::NETUNREACH => SocketError::NetworkUnreachable,
        Errno::HOSTUNREACH => SocketError::HostUnreachable,
        Errno::TIMEDOUT => SocketError::TimedOut,
        Errno::ADDRINUSE => SocketError::AddressInUse,
        Errno::ADDRNOTAVAIL => SocketError::AddressNotAvailable,
        Errno::NOTCONN | Errno::PIPE => SocketError::NotConnected,
        Errno::INVAL => SocketError::InvalidArgument,
        _ => SocketError::Other,
    }
}

fn socket_operation_error_from_errno(error: Errno) -> BrokerResult<SocketError> {
    match error.broker_resource_error() {
        Some(error) => Err(error),
        None => Ok(socket_error_from_errno(error)),
    }
}

/// Maps the error of a host call that a host-addressed socket makes for one of the guest's own
/// socket operations. A host denial ([`host::HostErrno::is_denial`]) denies the guest's operation,
/// so it maps to `SocketError::PolicyDenied`, the only socket error that reports a denial.
fn host_addressed_error_from_errno(error: Errno) -> BrokerResult<SocketError> {
    if error.is_denial() {
        Ok(SocketError::PolicyDenied)
    } else {
        socket_operation_error_from_errno(error)
    }
}

/// Converts the error of a host call that fails before a host-addressed connect starts into the
/// connect's failure. Such a failure leaves the socket as it was.
fn rejected_from_errno(error: Errno) -> PlatformConnectError {
    match host_addressed_error_from_errno(error) {
        Ok(error) => PlatformConnectError::Rejected(error),
        Err(error) => PlatformConnectError::PeerUnchanged(error),
    }
}

/// Maps the error of a host socket call that no socket error reports. A host denial
/// ([`host::HostErrno::is_denial`]) maps to [`BrokerError::PolicyDenied`]: it reflects the host's
/// policy, not an internal error of the broker.
fn broker_error_from_errno(error: Errno) -> BrokerError {
    if error.is_denial() {
        return BrokerError::PolicyDenied;
    }
    error
        .broker_resource_error()
        .unwrap_or(BrokerError::Internal)
}

/// Maps the error of a poller call. Unlike [`broker_error_from_errno`], it never reports a denial:
/// the poller only watches the broker's own sockets, so its errors do not come from host policy.
fn poller_error_from_errno(error: Errno) -> BrokerError {
    error
        .broker_resource_error()
        .unwrap_or(BrokerError::Internal)
}

#[cfg(test)]
impl ProviderCore {
    fn process_state_count(&self) -> usize {
        lock(&self.topology).processes.len()
    }

    /// Runs `hook` at every [`HookPoint`], replacing any previous hook.
    fn set_hook(&self, hook: Option<Hook>) {
        *write_lock(&self.hook) = hook;
    }

    /// The IDs of the live sockets in creation order.
    fn socket_ids(&self) -> Vec<u64> {
        let mut ids: Vec<_> = read_lock(&self.registry).sockets.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// Whether every live socket's readiness reflects its state: the
    /// published readiness is current, TCP data queued for the socket is
    /// readable, and a TCP socket is readable only if a receive would return
    /// something, or its stream failed or was shut down for reading.
    fn readiness_is_settled(&self) -> bool {
        let sockets: Vec<_> = read_lock(&self.registry)
            .sockets
            .values()
            .filter_map(Weak::upgrade)
            .collect();
        sockets.iter().all(|socket| {
            socket
                .call(|socket| {
                    let queued = socket
                        .tcp_state()
                        .and_then(|tcp| tcp.descriptor.queued_bytes());
                    let receivable = socket.tcp_state().and_then(|tcp| tcp.descriptor.readable());
                    let failed = socket.tcp_state().is_ok_and(|tcp| tcp.connection_failed);
                    let inbox = socket.inbox();
                    let published = ReadinessFlags(inbox.snapshot.load(Ordering::Relaxed));
                    let readable = published.contains(ReadinessFlags::READ);
                    let ended = socket.read_shutdown
                        || failed
                        || published.contains(ReadinessFlags::HANGUP)
                        || published.contains(ReadinessFlags::ERROR)
                        || published.contains(ReadinessFlags::CLOSED);
                    Ok(published == inbox.value()
                        && (readable || !queued.is_ok_and(|queued| queued > 0))
                        && (!readable || ended || receivable != Ok(false)))
                })
                .unwrap_or(true)
        })
    }
}

#[cfg(test)]
mod tests;
