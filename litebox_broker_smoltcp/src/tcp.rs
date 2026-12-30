// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! TCP sockets: a guest socket is unrealized until it listens or connects.
//! As on the userland broker, a listener keeps a queue of guest
//! connections, up to its backlog, each a socket pair (see
//! [`super::socket_pair`]) whose connector is connected at once; accepting
//! one takes it, with the source lease its connector's connect brought.
//! Unlike there, a queued connection outlives its connecting process, as
//! on Linux (see [`Tcp::release_queued`]); the userland broker discards it
//! when the process ends. A connection beyond the guest is one smoltcp
//! socket on the Ethernet interface.
//!
//! A listener on a published port (see [`super::Publishing`]) also has a
//! smoltcp socket listening for the device's clients (see
//! [`Stack::serve_published`]). A client not of the sources is reset, as on
//! the userland broker; a SYN beyond the backlog or the memory budget is
//! dropped, as Linux drops it, as is a retransmitted one that the listening
//! socket takes ahead of its client's socket. A completed handshake makes
//! the client eligible for accept; a failed handshake drops it. A listener on a port
//! the broker chose can be published too. Unlike Linux, a connection in TIME-WAIT that smoltcp puts
//! ahead of the listening socket drops a new SYN from its client's port
//! until TIME-WAIT ends.
//!
//! Inbound interception changes who can accept a client, not where it waits.
//! While the proxy listens, it accepts external clients on intercepted ports
//! and the application accepts guest connections. Each intercepted listener
//! applies its backlog limit separately to the two groups so external clients
//! cannot fill the slots the proxy needs to connect to the application.

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::SocketAddrV4;
use core::sync::atomic::AtomicU32;
use core::time::Duration;
use litebox_broker_core::readiness::ReadinessRegistration;
use litebox_broker_core::socket::{
    GuestSocketBinding, GuestSourceLease, PlatformConnectError, PlatformSocketStatus,
    PlatformStreamReceive, normalize_socket_destination,
};
use litebox_broker_core::{BrokerError, ProcessKey, Result as BrokerResult};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::socket::{
    ReceiveFlags, ShutdownMode, SocketConnectionStatus, SocketError, SocketOptionName,
    SocketOptionValue, SocketOutcome,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use smoltcp::iface::SocketHandle;
use smoltcp::socket::AnySocket as _;
use smoltcp::socket::tcp::{self, State};
use smoltcp::storage::RingBuffer;
use smoltcp::wire::IpListenEndpoint;

use super::{
    CLOSE_TIMEOUT, CONNECT_TIMEOUT, Closing, Entry, Kind, Run, Sockets, Stack, admits,
    socket_address, zeroed,
};

/// The receive buffer, as Linux's default (`tcp_rmem`).
const RECEIVE_BUFFER_SIZE: usize = 128 * 1024;
const SEND_BUFFER_SIZE: usize = 64 * 1024;
const SOCKET_BUFFERS: usize = RECEIVE_BUFFER_SIZE + SEND_BUFFER_SIZE;

const KEEP_ALIVE_INTERVAL: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(75);

/// How long sent data may go unacknowledged before the connection is
/// aborted: Linux's default (`tcp_retries2` = 15). Set only while data or
/// a FIN waits to be acknowledged, or keep-alive is on (see
/// [`Tcp::arm_timeout`]): smoltcp counts it from the last packet received,
/// so it would also end an idle connection, which Linux keeps open.
const UNACKNOWLEDGED_TIMEOUT: Duration = Duration::from_millis(924_600);

/// While data waits to be sent, e.g., to a peer whose window is closed, a
/// probe (smoltcp's keep-alive, which the peer acknowledges with its
/// window) at least this often: as Linux's persist timer, a peer that
/// answers keeps the connection, however long its window stays closed.
/// Linux's backs off to this.
const ZERO_WINDOW_PROBE_INTERVAL: smoltcp::time::Duration = smoltcp::time::Duration::from_secs(120);

#[expect(
    clippy::struct_excessive_bools,
    reason = "the directions' and connection's states are independent"
)]
pub(super) struct Tcp {
    binding: Option<GuestSocketBinding>,
    phase: Phase,
    status: SocketConnectionStatus,
    /// The guest-visible local address, once listening or connecting.
    local: Option<SocketAddrV4>,
    no_delay: bool,
    keep_alive: bool,
    /// Retiring resets the connection.
    abort_on_close: bool,
    /// Unread data held apart, which reads then take: after a read
    /// shutdown, what was received before it; for an external connection
    /// in TIME-WAIT, what is left (smoltcp clears its buffers as TIME-WAIT
    /// ends; Linux keeps it). In the stack's memory budget until all read
    /// (see [`Tcp::save`]).
    saved: Option<Vec<u8>>,
    /// After a read shutdown, later data is discarded.
    read_shutdown: bool,
    /// Data was discarded after a read shutdown: unread data (Linux queues
    /// it), which a close resets the connection for.
    discarded: bool,
    write_shutdown: bool,
    /// The peer closed its write side.
    peer_closed: bool,
    /// The connection ended other than by both sides closing (e.g., a
    /// reset, or a timeout).
    reset: bool,
    pending_error: Option<SocketError>,
    /// A peek with `WAITALL` waits for this much data; its waiters are
    /// woken once it arrives or the stream ends.
    waitall: Option<usize>,
    /// The reader whose peek started at offset zero, unless a receive came
    /// after it (see [`Tcp::continue_peek`]).
    peek_reader: Option<ObjectHandle>,
    /// Data waits to be sent, so the socket probes (see
    /// [`ZERO_WINDOW_PROBE_INTERVAL`]).
    probing: bool,
    /// Data or a FIN waits to be acknowledged, so the connection times out
    /// (see [`UNACKNOWLEDGED_TIMEOUT`]).
    unacknowledged: bool,
    /// When smoltcp last heard from the peer, as far as the stack saw.
    heard: Duration,
    /// Since when the timeout is armed (see [`Tcp::arm_timeout`]).
    armed: Option<Duration>,
}

enum Phase {
    Unrealized,
    Listening(Listener),
    /// A guest connection: a socket pair, and the end of it.
    Internal(u64, usize),
    /// A connection beyond the guest.
    External(SocketHandle),
}

struct Listener {
    backlog: usize,
    /// Connections not yet accepted, oldest first.
    queue: VecDeque<Queued>,
    /// On a published port, the smoltcp socket listening for the device's
    /// clients: without buffers while the memory budget has no room for them,
    /// so that it takes a SYN only to drop it.
    external: Option<SocketHandle>,
}

/// A connection waiting at its listener.
pub(super) struct Queued {
    pending: Pending,
    /// The connecting process, which it counts against until accepted, or
    /// until the process ends (see [`Tcp::release_queued`]); none for a
    /// client.
    pub(super) process: Option<ProcessKey>,
    /// The destination it connected to: the accepted socket's address.
    local: SocketAddrV4,
    original_destination: Option<SocketAddrV4>,
    lease: GuestSourceLease,
}

enum Pending {
    /// A guest connection's socket pair, whose end 1 the accepted socket
    /// takes.
    Guest(u64),
    /// A client of a published port: its smoltcp socket, whether its
    /// handshake completed, and when the stack last heard from it (see
    /// [`Tcp::heard`]).
    Client {
        handle: SocketHandle,
        connected: bool,
        heard: Duration,
    },
}

impl super::InboundInterception {
    fn diverts(&self, port: u16) -> bool {
        port != self.port && !self.excluded_ports.contains(&port)
    }
}

impl Queued {
    /// Guest connections, including the proxy's connections back to the application, stay local.
    fn diverted(&self, inbound: Option<&super::InboundInterception>) -> bool {
        matches!(self.pending, Pending::Client { .. })
            && inbound.is_some_and(|proxy| proxy.diverts(self.local.port()))
    }

    /// Whether it may be accepted.
    fn connected(&self) -> bool {
        !matches!(
            self.pending,
            Pending::Client {
                connected: false,
                ..
            }
        )
    }
}

/// While a proxy takes external clients, each acceptor needs its own backlog:
/// neither can drain the other's queue. Half-open clients count against the proxy's.
enum Backlog {
    Shared,
    Guest,
    External,
}

impl Listener {
    fn reserve(&mut self, backlog: Backlog) -> bool {
        let waiting = self.queue.iter().filter(|queued| match backlog {
            Backlog::Shared => true,
            Backlog::Guest => matches!(queued.pending, Pending::Guest(_)),
            Backlog::External => matches!(queued.pending, Pending::Client { .. }),
        });
        let room = self.queue.len() < self.backlog
            || (!matches!(backlog, Backlog::Shared) && waiting.count() < self.backlog);
        room && self.queue.try_reserve(1).is_ok()
    }

    fn next_local(&self, inbound: Option<&super::InboundInterception>) -> Option<usize> {
        self.queue
            .iter()
            .position(|q| q.connected() && !q.diverted(inbound))
    }

    /// Follows its clients' handshakes: one that completed may be accepted;
    /// one that failed (reset, which makes smoltcp's socket listen again, or
    /// timed out) is dropped. Returns whether one was, freeing its buffers.
    fn settle(&mut self, sockets: &mut Sockets) -> bool {
        let mut dropped = false;
        self.queue.retain_mut(|queued| {
            let Pending::Client {
                handle, connected, ..
            } = &mut queued.pending
            else {
                return true;
            };
            if *connected {
                return true;
            }
            let socket = sockets.tcp(*handle);
            match socket.state() {
                State::SynReceived => {}
                State::Listen | State::Closed => {
                    sockets.set.remove(*handle);
                    dropped = true;
                    return false;
                }
                _ => {
                    *connected = true;
                    // The handshake's timeout, until the accept arms the connection's.
                    socket.set_timeout(None);
                }
            }
            true
        });
        dropped
    }
}

/// Fails if the stack's memory budget (see `MAX_BUFFER_BYTES`), with `room`
/// left, or memory, has no room for its buffers.
fn new_socket(room: usize, no_delay: bool, keep_alive: bool) -> BrokerResult<tcp::Socket<'static>> {
    if room < SOCKET_BUFFERS {
        return Err(BrokerError::OutOfMemory);
    }
    let mut socket = tcp::Socket::new(
        RingBuffer::new(zeroed(RECEIVE_BUFFER_SIZE)?),
        RingBuffer::new(zeroed(SEND_BUFFER_SIZE)?),
    );
    apply_options(&mut socket, no_delay, keep_alive, false);
    Ok(socket)
}

fn take_received(socket: &mut tcp::Socket) -> BrokerResult<Vec<u8>> {
    let mut data = zeroed(socket.recv_queue())?;
    let copied = socket.recv_slice(&mut data).unwrap_or(0);
    data.truncate(copied);
    Ok(data)
}

/// The guest's options, and probing (see [`ZERO_WINDOW_PROBE_INTERVAL`]).
fn apply_options(socket: &mut tcp::Socket, no_delay: bool, keep_alive: bool, probing: bool) {
    socket.set_nagle_enabled(!no_delay);
    let keep_alive = keep_alive.then_some(KEEP_ALIVE_INTERVAL);
    socket.set_keep_alive(if probing {
        Some(keep_alive.map_or(ZERO_WINDOW_PROBE_INTERVAL, |interval| {
            interval.min(ZERO_WINDOW_PROBE_INTERVAL)
        }))
    } else {
        keep_alive
    });
}

/// Whether the guest may write, as Linux's `sk_stream_is_writeable`: the
/// send buffer's free space is at least half of what it holds, so a writer
/// woken by acknowledgments writes in bulk, not a few bytes at a time.
fn writable(socket: &tcp::Socket) -> bool {
    let queued = socket.send_queue();
    socket.can_send() && socket.send_capacity() - queued >= queued / 2
}

impl Tcp {
    pub(super) fn new() -> Self {
        Self {
            binding: None,
            phase: Phase::Unrealized,
            status: SocketConnectionStatus::Unconnected,
            local: None,
            no_delay: false,
            keep_alive: false,
            abort_on_close: false,
            saved: None,
            read_shutdown: false,
            discarded: false,
            write_shutdown: false,
            peer_closed: false,
            reset: false,
            pending_error: None,
            waitall: None,
            peek_reader: None,
            probing: false,
            unacknowledged: false,
            heard: Duration::ZERO,
            armed: None,
        }
    }

    pub(super) fn bind(&mut self, binding: GuestSocketBinding) -> SocketOutcome<SocketAddrV4> {
        if self.binding.is_some() || !binding.is_tcp() {
            return SocketOutcome::Failed(SocketError::InvalidArgument);
        }
        let address = binding.local_address();
        self.binding = Some(binding);
        SocketOutcome::Completed(address)
    }

    pub(super) fn listen(&mut self, backlog: u32) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        let address = self
            .binding
            .as_ref()
            .ok_or(BrokerError::Internal)?
            .local_address();
        if self.status != SocketConnectionStatus::Unconnected {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        }
        let backlog = usize::try_from(backlog)
            .map_err(|_| BrokerError::UnsupportedOperation)?
            .max(1);
        match &mut self.phase {
            Phase::Listening(listener) => listener.backlog = backlog,
            Phase::Unrealized => {
                self.phase = Phase::Listening(Listener {
                    backlog,
                    queue: VecDeque::new(),
                    external: None,
                });
            }
            Phase::Internal(..) | Phase::External(_) => {
                return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
            }
        }
        self.local = Some(address);
        Ok(SocketOutcome::Completed(address))
    }

    /// For a listener: whether it takes connections to `destination`.
    fn listens_at(&self, destination: SocketAddrV4) -> bool {
        matches!(self.phase, Phase::Listening(_))
            && self
                .binding
                .as_ref()
                .is_some_and(|binding| binding.covers(destination))
    }

    /// For a listener: the connections waiting to be accepted, mid-handshake
    /// clients too.
    pub(super) fn queued(&self) -> impl Iterator<Item = &Queued> {
        match &self.phase {
            Phase::Listening(listener) => Some(listener.queue.iter()),
            _ => None,
        }
        .into_iter()
        .flatten()
    }

    /// For a listener: keeps the queued connections that `process` (now
    /// ended) made until accepted or the listener closes, as Linux does,
    /// charged to no process since its accounts are gone. The listener's
    /// backlog and the stack's socket limit still bound them.
    pub(super) fn release_queued(&mut self, process: ProcessKey) {
        if let Phase::Listening(listener) = &mut self.phase {
            for queued in &mut listener.queue {
                if queued.process == Some(process) {
                    queued.process = None;
                }
            }
        }
    }

    /// For a listener: drops queued connection `pair`, which its connector
    /// aborted, without resetting the connector.
    pub(super) fn discard_queued(&mut self, sockets: &mut Sockets, pair: u64) {
        if let Phase::Listening(listener) = &mut self.phase {
            listener.queue.retain(|queued| {
                let dropped = matches!(queued.pending, Pending::Guest(id) if id == pair);
                if dropped {
                    sockets.close_pair(pair, 1, false);
                }
                !dropped
            });
        }
    }

    /// Follows the connection's progress; returns the readiness, and whether
    /// to republish it (a `WAITALL` peek may now complete).
    pub(super) fn update(&mut self, sockets: &mut Sockets, run: &Run) -> (ReadinessFlags, bool) {
        match &mut self.phase {
            Phase::Unrealized => {
                let flags = if matches!(self.status, SocketConnectionStatus::Failed(_)) {
                    ReadinessFlags::ERROR
                } else {
                    ReadinessFlags::default()
                };
                (flags, false)
            }
            Phase::Listening(listener) => {
                for queued in &mut listener.queue {
                    if let Pending::Client { handle, heard, .. } = &mut queued.pending
                        && let socket = sockets.tcp(*handle)
                        && let (Some(local), Some(remote)) =
                            (socket.local_endpoint(), socket.remote_endpoint())
                        && (run.heard)
                            .binary_search(&(socket_address(local), socket_address(remote)))
                            .is_ok()
                    {
                        *heard = run.now;
                    }
                }
                let flags = if listener.next_local(run.inbound_interception).is_some() {
                    ReadinessFlags::READ
                } else {
                    ReadinessFlags::default()
                };
                (flags, false)
            }
            &mut Phase::Internal(id, end) => {
                let Ok(pair) = sockets.pair(id) else {
                    return (ReadinessFlags::default(), false);
                };
                self.observe(pair, end);
                let writable = pair.writable(end, run.room) || pair.peer_closed(end);
                if self.read_shutdown && sockets.discard_pair(id, end) != 0 {
                    self.discarded = true;
                }
                let available = self.available(sockets);
                self.readiness(available, writable)
            }
            &mut Phase::External(handle) => self.update_external(sockets, handle, run),
        }
    }

    /// For a guest connection's `end`: takes in a reset, or the end of the
    /// stream, from its peer.
    fn observe(&mut self, pair: &mut super::socket_pair::SocketPair, end: usize) {
        if pair.take_reset(end) && !self.reset {
            self.reset = true;
            self.pending_error = Some(SocketError::ConnectionReset);
        }
        if pair.peer_finished(end) {
            self.peer_closed = true;
        }
    }

    fn update_external(
        &mut self,
        sockets: &mut Sockets,
        handle: SocketHandle,
        run: &Run,
    ) -> (ReadinessFlags, bool) {
        let timed_out = run.timed_out.contains(&handle);
        let socket = sockets.tcp(handle);
        let state = socket.state();
        if self.status == SocketConnectionStatus::Connecting {
            match state {
                State::SynSent | State::SynReceived => {}
                // A reset (refusal) ends the attempt early; else a timeout.
                State::Closed => {
                    self.status = SocketConnectionStatus::Failed(if timed_out {
                        SocketError::TimedOut
                    } else {
                        SocketError::ConnectionRefused
                    });
                }
                _ => {
                    self.status = SocketConnectionStatus::Connected;
                    self.heard = run.now;
                }
            }
        }
        match self.status {
            SocketConnectionStatus::Connected => {}
            SocketConnectionStatus::Failed(_) => return (ReadinessFlags::ERROR, false),
            _ => return (ReadinessFlags::default(), false),
        }
        if matches!(
            state,
            State::CloseWait | State::LastAck | State::Closing | State::TimeWait
        ) {
            self.peer_closed = true;
        }
        if state == State::TimeWait
            && self.saved.is_none()
            && let Ok(data) = take_received(socket)
        {
            self.save(sockets, data);
        }
        let socket = sockets.tcp(handle);
        if let (Some(local), Some(remote)) = (socket.local_endpoint(), socket.remote_endpoint())
            && run
                .heard
                .binary_search(&(socket_address(local), socket_address(remote)))
                .is_ok()
        {
            self.heard = run.now;
        }
        let probing = socket.send_queue() != 0 && state != State::Closed;
        if probing && !self.probing {
            // smoltcp starts counting anew as data is queued to send.
            self.heard = run.now;
        }
        if probing != self.probing {
            self.probing = probing;
            apply_options(socket, self.no_delay, self.keep_alive, probing);
        }
        // As Linux retransmits a FIN as data, within the same timeout.
        let unacknowledged =
            probing || matches!(state, State::FinWait1 | State::Closing | State::LastAck);
        self.unacknowledged = unacknowledged;
        self.arm_timeout(socket, run.now);
        if state == State::Closed && !self.reset {
            // smoltcp timed it out, or the peer reset it, unless both sides
            // closed: smoltcp ends that only with all sent acknowledged, so
            // unacknowledged data means a reset (that of only the FIN looks
            // as an end).
            if timed_out {
                self.reset = true;
                self.pending_error = Some(SocketError::TimedOut);
            } else if !(self.peer_closed && self.write_shutdown) || socket.send_queue() != 0 {
                self.reset = true;
                self.pending_error = Some(SocketError::ConnectionReset);
            }
        }
        if self.read_shutdown && socket.recv_queue() != 0 {
            if matches!(state, State::FinWait1 | State::FinWait2) {
                // Data after both directions' shutdowns: as Linux (per
                // RFC 1122), a reset.
                socket.abort();
                self.reset = true;
                self.pending_error = Some(SocketError::ConnectionReset);
            }
            while socket.recv_queue() != 0 && socket.recv(|data| (data.len(), ())).is_ok() {}
            self.discarded = true;
        }
        let writable = writable(socket);
        let available = self.available(sockets);
        self.readiness(available, writable)
    }

    /// Holds `data` apart (see [`Self::saved`]), in the stack's memory
    /// budget.
    fn save(&mut self, sockets: &mut Sockets, data: Vec<u8>) {
        sockets.queued += data.capacity();
        self.saved = Some(data);
    }

    /// Frees what is held apart, once all read.
    fn release_saved(&mut self, sockets: &mut Sockets) {
        if let Some(saved) = &mut self.saved
            && saved.is_empty()
        {
            sockets.queued -= saved.capacity();
            *saved = Vec::new();
        }
    }

    /// What a receive would take now.
    fn available(&self, sockets: &mut Sockets) -> usize {
        if let Some(saved) = &self.saved {
            return saved.len();
        }
        match self.phase {
            Phase::Internal(id, end) => sockets.pair(id).map_or(0, |pair| pair.available(end)),
            Phase::External(handle) => sockets.tcp(handle).recv_queue(),
            _ => 0,
        }
    }

    /// A connection's readiness, with `available` to read and, if
    /// `writable`, room to write; and whether a `WAITALL` peek may now
    /// complete.
    fn readiness(&mut self, available: usize, writable: bool) -> (ReadinessFlags, bool) {
        let ended = self.read_shutdown || self.peer_closed || self.reset;
        let mut flags = ReadinessFlags::default();
        if available != 0 || ended {
            flags = flags | ReadinessFlags::READ;
        }
        if (self.peer_closed || self.reset) && !self.read_shutdown {
            flags = flags | ReadinessFlags::HANGUP;
        }
        if !self.write_shutdown && (writable || self.reset) {
            flags = flags | ReadinessFlags::WRITE;
        }
        // As Linux's `tcp_done`.
        if self.reset {
            flags = flags | ReadinessFlags::CLOSED;
        }
        if self.pending_error.is_some() {
            flags = flags | ReadinessFlags::ERROR;
        }
        let waited = self
            .waitall
            .is_some_and(|threshold| available >= threshold || ended);
        if waited {
            self.waitall = None;
        }
        (flags, waited)
    }

    /// For a connection: the timeout while data or a FIN waits to be
    /// acknowledged, or keep-alive is on, as Linux aborts then; none
    /// otherwise. smoltcp counts it from when it last heard from the peer,
    /// which, on a connection idle until it is armed, may be long before;
    /// Linux counts from then (its retransmissions, or keep-alive probes).
    /// So it is extended by the silence before.
    fn arm_timeout(&mut self, socket: &mut tcp::Socket, now: Duration) {
        let armed = (self.unacknowledged || self.keep_alive).then(|| self.armed.unwrap_or(now));
        self.armed = armed;
        socket.set_timeout(
            armed.map(|armed| (UNACKNOWLEDGED_TIMEOUT + armed.saturating_sub(self.heard)).into()),
        );
    }

    /// The stream's end: a reset reports itself once, then the end.
    fn end_of_stream(&mut self) -> SocketOutcome<PlatformStreamReceive> {
        if self.reset
            && let Some(error) = self.pending_error.take()
        {
            return SocketOutcome::Failed(error);
        }
        SocketOutcome::Completed(PlatformStreamReceive::EndOfStream)
    }

    /// A peek's later chunk continues only the same reader's peek, with no
    /// receive since: otherwise its bytes might not follow those returned.
    fn continue_peek(
        &mut self,
        reader: ObjectHandle,
        flags: ReceiveFlags,
        peek_offset: u32,
    ) -> BrokerResult<()> {
        if !flags.contains(ReceiveFlags::PEEK) {
            self.peek_reader = None;
        } else if peek_offset == 0 {
            self.peek_reader = Some(reader);
        } else if self.peek_reader != Some(reader) {
            return Err(BrokerError::WouldBlock);
        }
        Ok(())
    }

    /// The broker core validated the peek window.
    pub(super) fn receive(
        &mut self,
        sockets: &mut Sockets,
        reader: ObjectHandle,
        output: &mut dyn ReadBuffer,
        flags: ReceiveFlags,
        peek_offset: u32,
        peek_length: u32,
    ) -> BrokerResult<SocketOutcome<PlatformStreamReceive>> {
        let length = output.len();
        self.continue_peek(reader, flags, peek_offset)?;
        if !matches!(self.phase, Phase::Internal(..) | Phase::External(_)) {
            return Ok(SocketOutcome::Failed(SocketError::NotConnected));
        }
        match self.status {
            SocketConnectionStatus::Connected => {}
            SocketConnectionStatus::Connecting => return Err(BrokerError::WouldBlock),
            SocketConnectionStatus::Failed(error) => return Ok(SocketOutcome::Failed(error)),
            _ => return Ok(SocketOutcome::Failed(SocketError::NotConnected)),
        }
        let mut ended = self.read_shutdown || self.reset;
        match self.phase {
            Phase::Internal(id, end) => {
                let pair = sockets.pair(id)?;
                self.observe(pair, end);
                ended |= self.reset || self.peer_closed;
            }
            Phase::External(handle) => {
                ended |= self.peer_closed || !sockets.tcp(handle).may_recv();
            }
            _ => {}
        }
        let available = self.available(sockets);
        let peek = flags.contains(ReceiveFlags::PEEK);
        let (start, end) = if peek {
            let peek_offset =
                usize::try_from(peek_offset).map_err(|_| BrokerError::UnsupportedOperation)?;
            let peek_length =
                usize::try_from(peek_length).map_err(|_| BrokerError::UnsupportedOperation)?;
            // As on Linux TCP, a peek beyond what the receive buffer holds
            // waits for the end of the stream: peeking frees no room.
            if flags.contains(ReceiveFlags::WAITALL) && !ended && available < peek_length {
                self.waitall = Some(
                    self.waitall
                        .map_or(peek_length, |threshold| threshold.min(peek_length)),
                );
                return Err(BrokerError::WouldBlock);
            }
            (peek_offset, (peek_offset + length).min(available))
        } else {
            (0, length.min(available))
        };
        if start >= end {
            return if !ended {
                Err(BrokerError::WouldBlock)
            } else if start != 0 {
                // A peek's later chunk: the earlier ones took data, after
                // which Linux leaves an error pending.
                Ok(SocketOutcome::Completed(PlatformStreamReceive::EndOfStream))
            } else {
                Ok(self.end_of_stream())
            };
        }
        let received = match (&mut self.saved, &self.phase) {
            (Some(saved), _) if peek => {
                output.copy_from_slice_at(0, &saved[start..end])?;
                end - start
            }
            (Some(saved), _) => {
                output.copy_from_slice_at(0, &saved[..end])?;
                saved.drain(..end);
                self.release_saved(sockets);
                end
            }
            (None, &Phase::Internal(id, pair_end)) => {
                sockets.read_pair(id, pair_end, start, end, peek, output)?;
                end - start
            }
            (None, &Phase::External(handle)) if peek => {
                // smoltcp peeks past the first contiguous part of its receive
                // buffer only into a slice, so a peek stages the bytes.
                let mut data = zeroed(end)?;
                let copied = sockets
                    .tcp(handle)
                    .peek_slice(&mut data)
                    .map_err(|_| BrokerError::Internal)?;
                let peeked = data.get(start..copied).ok_or(BrokerError::Internal)?;
                output.copy_from_slice_at(0, peeked)?;
                peeked.len()
            }
            (None, &Phase::External(handle)) => {
                let socket = sockets.tcp(handle);
                let mut received = 0;
                // smoltcp passes its receive buffer's bytes one contiguous part
                // at a time, and there are two parts at most. Once the peer has
                // closed, a drained socket fails to pass any more.
                for _ in 0..2 {
                    if received == end {
                        break;
                    }
                    received += socket
                        .recv(|part| {
                            let len = part.len().min(end - received);
                            match output.copy_from_slice_at(received, &part[..len]) {
                                Ok(()) => (len, Ok(len)),
                                Err(fault) => (0, Err(fault)),
                            }
                        })
                        .map_err(|_| BrokerError::Internal)??;
                }
                received
            }
            (None, _) => return Err(BrokerError::Internal),
        };
        if received == 0 {
            return Err(BrokerError::Internal);
        }
        Ok(SocketOutcome::Completed(PlatformStreamReceive::Received(
            received,
        )))
    }

    pub(super) fn send(
        &mut self,
        sockets: &mut Sockets,
        data: &dyn WriteBuffer,
    ) -> BrokerResult<SocketOutcome<usize>> {
        if self.write_shutdown {
            return Ok(SocketOutcome::Failed(SocketError::Shutdown));
        }
        if !matches!(self.phase, Phase::Internal(..) | Phase::External(_)) {
            return Ok(SocketOutcome::Failed(SocketError::NotConnected));
        }
        match self.status {
            SocketConnectionStatus::Connected => {}
            SocketConnectionStatus::Connecting => return Err(BrokerError::WouldBlock),
            SocketConnectionStatus::Failed(error) => return Ok(SocketOutcome::Failed(error)),
            _ => return Ok(SocketOutcome::Failed(SocketError::NotConnected)),
        }
        if let Phase::Internal(id, end) = self.phase {
            let pair = sockets.pair(id)?;
            self.observe(pair, end);
        }
        if self.reset {
            // Reported once, then `EPIPE`.
            let error = self.pending_error.take().unwrap_or(SocketError::Shutdown);
            return Ok(SocketOutcome::Failed(error));
        }
        let sent = match self.phase {
            Phase::Internal(id, end) => {
                // As on the userland broker, whose socket pair fails the write
                // (`EPIPE`), which it reports as a reset.
                if sockets.pair(id)?.peer_closed(end) {
                    return Ok(SocketOutcome::Failed(SocketError::ConnectionReset));
                }
                sockets.write_pair(id, end, data)?
            }
            Phase::External(handle) => {
                let socket = sockets.tcp(handle);
                if !socket.may_send() {
                    return Ok(SocketOutcome::Failed(SocketError::NotConnected));
                }
                // smoltcp queues its send buffer's room a contiguous part at a
                // time and cannot take a part back, so the bytes that fit are
                // staged first: none are sent if their copy faults.
                let room = socket.send_capacity() - socket.send_queue();
                let mut staged = zeroed(data.len().min(room))?;
                data.copy_to_slice_at(0, &mut staged)?;
                match socket.send_slice(&staged) {
                    Ok(sent) => sent,
                    Err(_) => return Ok(SocketOutcome::Failed(SocketError::NotConnected)),
                }
            }
            _ => return Err(BrokerError::Internal),
        };
        if sent == 0 {
            return Err(BrokerError::WouldBlock);
        }
        Ok(SocketOutcome::Completed(sent))
    }

    pub(super) fn set_option(
        &mut self,
        sockets: &mut Sockets,
        value: SocketOptionValue,
    ) -> BrokerResult<()> {
        match value {
            SocketOptionValue::NoDelay(enabled) => self.no_delay = enabled,
            SocketOptionValue::KeepAlive(enabled) => self.keep_alive = enabled,
            _ => return Err(BrokerError::UnsupportedOperation),
        }
        if let Phase::External(handle) = self.phase {
            let socket = sockets.tcp(handle);
            // The timeout follows as the stack runs, after the operation.
            apply_options(socket, self.no_delay, self.keep_alive, self.probing);
        }
        Ok(())
    }

    pub(super) fn option(&self, name: SocketOptionName) -> BrokerResult<SocketOptionValue> {
        match name {
            SocketOptionName::NoDelay => Ok(SocketOptionValue::NoDelay(self.no_delay)),
            SocketOptionName::KeepAlive => Ok(SocketOptionValue::KeepAlive(self.keep_alive)),
            _ => Err(BrokerError::UnsupportedOperation),
        }
    }

    pub(super) fn status(&mut self) -> PlatformSocketStatus {
        PlatformSocketStatus {
            status: self.status,
            local_address: self.local,
            pending_error: self.pending_error.take(),
        }
    }

    /// Ends the socket. A listener resets its queued connections. A
    /// connection closes gracefully unless aborted, still connecting, or
    /// with unread data (which, as on Linux and the userland broker, resets
    /// it).
    pub(super) fn retire(self, stack: &mut Stack) {
        let unread = self.discarded || self.saved.as_ref().is_some_and(|saved| !saved.is_empty());
        if let Some(saved) = &self.saved {
            stack.sockets.queued -= saved.capacity();
        }
        match self.phase {
            Phase::Unrealized => {}
            Phase::Listening(listener) => stack.close_listener(listener),
            Phase::Internal(id, end) => {
                let Ok(pair) = stack.sockets.pair(id) else {
                    return;
                };
                let reset = self.abort_on_close || unread || pair.available(end) != 0;
                // As on the userland broker: aborting a connection its
                // listener has not accepted withdraws it.
                if let Some(listener) = pair.queued_at.filter(|_| self.abort_on_close)
                    && let Some(Entry {
                        kind: Kind::Tcp(listener),
                        ..
                    }) = stack.entries.get_mut(&listener)
                {
                    listener.discard_queued(&mut stack.sockets, id);
                }
                stack.sockets.close_pair(id, end, reset);
            }
            Phase::External(handle) => {
                let unread = unread || stack.sockets.tcp(handle).recv_queue() != 0;
                let abort = self.abort_on_close
                    || self.status == SocketConnectionStatus::Connecting
                    || unread;
                stack.close_tcp(handle, abort);
            }
        }
    }
}

/// An accepted connection, for the provider to wrap.
pub(super) struct Accepted {
    pub(super) id: u64,
    pub(super) snapshot: Arc<AtomicU32>,
    pub(super) local_address: SocketAddrV4,
    pub(super) original_destination: Option<SocketAddrV4>,
    pub(super) guest_source_lease: GuestSourceLease,
}

impl Stack {
    fn tcp_entry(&mut self, id: u64) -> Option<&mut Tcp> {
        match &mut self.entries.get_mut(&id)?.kind {
            Kind::Tcp(tcp) => Some(tcp),
            Kind::Udp(_) => None,
        }
    }

    /// Connects: to a guest listener, at once (or is refused, as on the
    /// userland broker), else on the Ethernet interface.
    pub(super) fn connect_tcp(
        &mut self,
        id: u64,
        address: SocketAddrV4,
        lease: Option<GuestSourceLease>,
        original_destination: Option<SocketAddrV4>,
    ) -> Result<SocketConnectionStatus, PlatformConnectError> {
        let unchanged = PlatformConnectError::PeerUnchanged(BrokerError::Internal);
        let process = self.entries.get(&id).ok_or(unchanged)?.process;
        let tcp = self.tcp_entry(id).ok_or(unchanged)?;
        if !matches!(tcp.phase, Phase::Unrealized)
            || tcp.status != SocketConnectionStatus::Unconnected
        {
            return Err(unchanged);
        }
        let binding = tcp.binding.clone().ok_or(unchanged)?;
        let destination = match normalize_socket_destination(address) {
            Ok(destination) => destination,
            Err(error) => {
                tcp.status = SocketConnectionStatus::Failed(error);
                return Ok(tcp.status);
            }
        };
        // The source lease follows the original route, not the proxy's loopback address.
        let source = binding
            .source_address_for_destination(original_destination.unwrap_or(destination))
            .ok_or(unchanged)?;
        let result = if self.ipv4.guest().is_internal(destination) {
            let lease = lease
                .filter(|lease| lease.source_address() == source)
                .ok_or(unchanged)?;
            self.connect_internal(process, destination, lease, original_destination)?
        } else {
            drop(lease);
            self.connect_external(id, source, destination)?
        };
        let tcp = self.tcp_entry(id).ok_or(unchanged)?;
        tcp.status = match result {
            Ok(phase) => {
                let connected = matches!(phase, Phase::Internal(..));
                tcp.phase = phase;
                tcp.local = Some(source);
                if connected {
                    SocketConnectionStatus::Connected
                } else {
                    SocketConnectionStatus::Connecting
                }
            }
            Err(error) => SocketConnectionStatus::Failed(error),
        };
        Ok(tcp.status)
    }

    /// Queues a connection at the listener for `destination`; refused if
    /// there is none, or its backlog is full.
    fn connect_internal(
        &mut self,
        process: ProcessKey,
        destination: SocketAddrV4,
        lease: GuestSourceLease,
        original_destination: Option<SocketAddrV4>,
    ) -> Result<Result<Phase, SocketError>, PlatformConnectError> {
        // Until accepted, the connection is the connecting process's: the
        // listener's side of it costs a socket.
        let (process_sockets, sockets) = self.socket_counts(process);
        if process_sockets >= self.max_sockets_per_process || sockets >= self.max_sockets {
            return Err(PlatformConnectError::PeerUnchanged(
                BrokerError::ResourceExhausted,
            ));
        }
        let inbound = self
            .inbound_proxy()
            .and(self.publishing.inbound_interception.as_ref());
        let backlog = if inbound.is_some_and(|p| p.diverts(destination.port())) {
            Backlog::Guest
        } else {
            Backlog::Shared
        };
        let listener = self
            .entries
            .iter_mut()
            .find_map(|(&id, entry)| match &mut entry.kind {
                Kind::Tcp(tcp) if tcp.listens_at(destination) => Some((id, &mut tcp.phase)),
                _ => None,
            });
        let Some((id, Phase::Listening(queue))) = listener else {
            return Ok(Err(SocketError::ConnectionRefused));
        };
        if !queue.reserve(backlog) {
            return Ok(Err(SocketError::ConnectionRefused));
        }
        let pair = self.sockets.open_pair(id);
        queue.queue.push_back(Queued {
            pending: Pending::Guest(pair),
            process: Some(process),
            local: destination,
            original_destination,
            lease,
        });
        Ok(Ok(Phase::Internal(pair, 0)))
    }

    fn connect_external(
        &mut self,
        id: u64,
        source: SocketAddrV4,
        destination: SocketAddrV4,
    ) -> Result<Result<Phase, SocketError>, PlatformConnectError> {
        let unchanged = PlatformConnectError::PeerUnchanged(BrokerError::Internal);
        // As Linux: no route, and no TCP to a broadcast address
        // (`tcp_v4_connect`).
        if !self.has_network() || self.ipv4.is_broadcast(*destination.ip()) {
            return Ok(Err(SocketError::NetworkUnreachable));
        }
        // As Linux, which lets the port be bound again (with `SO_REUSEADDR`),
        // but not the connection be made twice.
        if self.connection_exists(source, destination) {
            return Ok(Err(SocketError::AddressNotAvailable));
        }
        let tcp = self.tcp_entry(id).ok_or(unchanged)?;
        let (no_delay, keep_alive) = (tcp.no_delay, tcp.keep_alive);
        let mut socket = new_socket(self.sockets.room(), no_delay, keep_alive)
            .map_err(PlatformConnectError::PeerUnchanged)?;
        socket.set_timeout(Some(CONNECT_TIMEOUT.into()));
        let (interface, _) = self.ethernet.as_mut().ok_or(unchanged)?;
        if let Err(error) = socket.connect(interface.context(), destination, source) {
            log::debug!("tcp connect to {destination} from {source}: {error:?}");
            return Err(unchanged);
        }
        Ok(Ok(Phase::External(self.sockets.set.add(socket))))
    }

    /// Resets a listener's queued connections.
    fn close_listener(&mut self, listener: Listener) {
        for queued in listener.queue {
            match queued.pending {
                Pending::Guest(pair) => self.sockets.close_pair(pair, 1, true),
                Pending::Client { handle, .. } => self.close_tcp(handle, true),
            }
        }
        if let Some(handle) = listener.external {
            self.sockets.set.remove(handle);
        }
    }

    /// For each listener on a published port: settles its clients'
    /// handshakes (see [`Listener::settle`]), queues the client its smoltcp
    /// socket took, if any, unless refused (see the module's docs), and
    /// listens anew, as the memory budget allows. Returns whether it dropped
    /// a handshake.
    pub(super) fn serve_published(&mut self) -> bool {
        if !self.has_network()
            || self.publishing.tcp_sources.is_empty()
            || matches!(&self.publishing.tcp, super::Served::Ports(ports) if ports.is_empty())
        {
            return false;
        }
        let (mut dropped, mut handshaking) = (false, false);
        // Those whose smoltcp socket took a client or lacks buffers, or that have none yet.
        let mut unserved = Vec::new();
        let Self {
            entries,
            sockets,
            publishing,
            ..
        } = self;
        for (&id, entry) in entries.iter_mut() {
            let Kind::Tcp(tcp) = &mut entry.kind else {
                continue;
            };
            let Phase::Listening(listener) = &mut tcp.phase else {
                continue;
            };
            // A reset handshake's socket listens again: out of the queue before it takes a client.
            dropped |= listener.settle(sockets);
            handshaking |= !listener.queue.iter().all(Queued::connected);
            if let Some(local) = tcp.binding.as_ref().map(GuestSocketBinding::local_address)
                && !local.ip().is_loopback()
                && publishing.tcp.contains(local.port())
                && listener.external.is_none_or(|handle| {
                    let socket = sockets.tcp(handle);
                    socket.state() != State::Listen || socket.recv_capacity() == 0
                })
            {
                unserved.push((id, local.port()));
            }
        }
        self.handshaking = handshaking;
        if unserved.is_empty() {
            return dropped;
        }
        let now = self.now();
        let proxy = self.inbound_proxy();
        let mut count = self.entries.len()
            + (self.entries.values())
                .map(|entry| match &entry.kind {
                    Kind::Tcp(tcp) => tcp.queued().count(),
                    Kind::Udp(_) => 0,
                })
                .sum::<usize>();
        let Self {
            entries,
            sockets,
            closing,
            publishing,
            max_sockets,
            handshaking,
            ..
        } = self;
        let inbound = proxy.and(publishing.inbound_interception.as_ref());
        // What the pass takes of the memory budget; what it frees counts at the next.
        let mut room = sockets.room();
        for (id, port) in unserved {
            let Some(Entry {
                kind: Kind::Tcp(tcp),
                ..
            }) = entries.get_mut(&id)
            else {
                continue;
            };
            let Phase::Listening(listener) = &mut tcp.phase else {
                continue;
            };
            let local = SocketAddrV4::new(self.ipv4.cidr.address(), port);
            let endpoint = IpListenEndpoint {
                addr: Some((*local.ip()).into()),
                port,
            };
            if let Some(handle) = listener.external
                && sockets.tcp(handle).state() == State::Listen
            {
                // One without buffers gets them once the budget has room.
                if sockets.tcp(handle).recv_capacity() != 0 || room < SOCKET_BUFFERS {
                    continue;
                }
                sockets.set.remove(handle);
            } else if let Some(handle) = listener.external {
                let socket = sockets.tcp(handle);
                let tuple = (socket.local_endpoint(), socket.remote_endpoint());
                // smoltcp gives a segment to the first socket that takes it, which may be the
                // listening socket, ahead of the client's own.
                let retransmitted = (sockets.set.iter()).any(|(other, socket)| {
                    other != handle
                        && tcp::Socket::downcast(socket).is_some_and(|socket| {
                            !matches!(socket.state(), State::Closed | State::TimeWait)
                                && (socket.local_endpoint(), socket.remote_endpoint()) == tuple
                        })
                });
                let socket = sockets.tcp(handle);
                let client = (socket.remote_endpoint().map(socket_address))
                    .filter(|&client| admits(&publishing.tcp_sources, client));
                let backlog = if inbound.is_some_and(|p| p.diverts(port)) {
                    Backlog::External
                } else {
                    Backlog::Shared
                };
                let takes_client = socket.recv_capacity() != 0
                    && count < *max_sockets
                    && listener.reserve(backlog);
                match client {
                    Some(client) if takes_client && !retransmitted => {
                        listener.queue.push_back(Queued {
                            pending: Pending::Client {
                                handle,
                                connected: false,
                                heard: now,
                            },
                            process: None,
                            local,
                            original_destination: None,
                            lease: GuestSourceLease::external(client),
                        });
                        count += 1;
                        // Its reset may come before the run ends.
                        *handshaking = true;
                    }
                    // Dropped before it answers: the socket listens again, keeping its buffers
                    // (a closed socket's listen forgets its connection).
                    Some(_) => {
                        socket.abort();
                        socket
                            .listen(endpoint)
                            .expect("a closed socket listens on a nonzero port");
                        continue;
                    }
                    None => {
                        socket.abort();
                        let deadline = now.saturating_add(CLOSE_TIMEOUT);
                        closing.push(Closing {
                            handle,
                            deadline,
                            refusal: true,
                        });
                    }
                }
            }
            // Beyond the memory budget, a socket without buffers takes a SYN only to drop it.
            let mut socket = match new_socket(room, tcp.no_delay, tcp.keep_alive) {
                Ok(socket) => {
                    room -= SOCKET_BUFFERS;
                    socket
                }
                Err(_) => {
                    tcp::Socket::new(RingBuffer::new(Vec::new()), RingBuffer::new(Vec::new()))
                }
            };
            // As Linux gives up on a handshake.
            socket.set_timeout(Some(CONNECT_TIMEOUT.into()));
            socket
                .listen(endpoint)
                .expect("a new socket listens on a nonzero port");
            listener.external = Some(sockets.set.add(socket));
        }
        dropped
    }

    pub(super) fn inbound_proxy(&self) -> Option<u64> {
        let port = self.publishing.inbound_interception.as_ref()?.port;
        let address = SocketAddrV4::new(self.ipv4.cidr.address(), port);
        self.entries
            .iter()
            .find_map(|(&id, entry)| match &entry.kind {
                Kind::Tcp(tcp) if tcp.listens_at(address) => Some(id),
                _ => None,
            })
    }

    pub(super) fn next_proxy_client(&self, proxy: u64) -> Option<(u64, usize)> {
        self.entries
            .range(self.next_inbound..)
            .chain(self.entries.range(..self.next_inbound))
            .find_map(|(&id, entry)| {
                let Kind::Tcp(tcp) = &entry.kind else {
                    return None;
                };
                let index = tcp.queued().position(|q| {
                    q.connected()
                        && (id == proxy
                            || q.diverted(self.publishing.inbound_interception.as_ref()))
                })?;
                Some((id, index))
            })
    }

    /// Accept from listener `id`'s queue. The inbound proxy rotates among its own
    /// queue and intercepted listeners' queues, subject to the accepting process's quota.
    pub(super) fn accept_tcp(
        &mut self,
        id: u64,
        registration: ReadinessRegistration,
    ) -> BrokerResult<SocketOutcome<Accepted>> {
        let entry = self.entries.get(&id).ok_or(BrokerError::Internal)?;
        let Kind::Tcp(listener) = &entry.kind else {
            return Err(BrokerError::Internal);
        };
        let Phase::Listening(own_queue) = &listener.phase else {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        };
        let process = entry.process;
        let listener_port = listener.local.ok_or(BrokerError::Internal)?.port();
        let (no_delay, keep_alive) = (listener.no_delay, listener.keep_alive);
        let proxy = self.inbound_proxy();
        let (source, index) = if proxy == Some(id) {
            self.next_proxy_client(id).ok_or(BrokerError::WouldBlock)?
        } else {
            let inbound = proxy.and(self.publishing.inbound_interception.as_ref());
            (
                id,
                own_queue
                    .next_local(inbound)
                    .ok_or(BrokerError::WouldBlock)?,
            )
        };
        let (process_sockets, _) = self.socket_counts(process);
        // A guest connection made by this process already counts against its quota.
        // At quota, don't let a diverted client hide one waiting on the proxy itself.
        let (source, index) = if process_sockets < self.max_sockets_per_process
            || (source == id && own_queue.queue[index].process == Some(process))
        {
            (source, index)
        } else if proxy == Some(id) {
            let own = own_queue
                .queue
                .iter()
                .position(|q| q.process == Some(process));
            (id, own.ok_or(BrokerError::ResourceExhausted)?)
        } else {
            return Err(BrokerError::ResourceExhausted);
        };
        let Some(Phase::Listening(queue)) = self.tcp_entry(source).map(|tcp| &mut tcp.phase) else {
            return Err(BrokerError::Internal);
        };
        let mut queued = queue.queue.remove(index).ok_or(BrokerError::Internal)?;
        if proxy == Some(id) {
            self.next_inbound = source.wrapping_add(1);
        }
        if source != id {
            // Only the guest-visible endpoint changes. smoltcp keeps the wire tuple.
            queued.original_destination = Some(queued.local);
            queued.local.set_port(listener_port);
        }
        let mut tcp = Tcp::new();
        tcp.phase = match queued.pending {
            Pending::Guest(pair) => {
                self.sockets.pair(pair)?.queued_at = None;
                Phase::Internal(pair, 1)
            }
            Pending::Client { handle, heard, .. } => {
                apply_options(self.sockets.tcp(handle), no_delay, keep_alive, false);
                tcp.heard = heard;
                Phase::External(handle)
            }
        };
        tcp.status = SocketConnectionStatus::Connected;
        tcp.local = Some(queued.local);
        tcp.no_delay = no_delay;
        tcp.keep_alive = keep_alive;
        let (id, snapshot) = self.insert(
            Entry::new(process, registration, Kind::Tcp(tcp)),
            ReadinessFlags::default(),
        );
        Ok(SocketOutcome::Completed(Accepted {
            id,
            snapshot,
            local_address: queued.local,
            original_destination: queued.original_destination,
            guest_source_lease: queued.lease,
        }))
    }

    pub(super) fn shutdown_tcp(
        &mut self,
        id: u64,
        mode: ShutdownMode,
    ) -> BrokerResult<SocketOutcome<()>> {
        let Some(Entry {
            kind: Kind::Tcp(tcp),
            ..
        }) = self.entries.get_mut(&id)
        else {
            return Err(BrokerError::Internal);
        };
        let (read, write) = match mode {
            ShutdownMode::Abort => {
                tcp.abort_on_close = true;
                return Ok(SocketOutcome::Completed(()));
            }
            ShutdownMode::StopListening => {
                if !matches!(tcp.phase, Phase::Listening(_)) {
                    return Ok(SocketOutcome::Failed(SocketError::NotConnected));
                }
                let Phase::Listening(listener) =
                    core::mem::replace(&mut tcp.phase, Phase::Unrealized)
                else {
                    unreachable!("checked above");
                };
                self.close_listener(listener);
                return Ok(SocketOutcome::Completed(()));
            }
            ShutdownMode::Read => (true, false),
            ShutdownMode::Write => (false, true),
            ShutdownMode::Both => (true, true),
            _ => return Err(BrokerError::UnsupportedOperation),
        };
        if let (Phase::External(handle), SocketConnectionStatus::Connecting) =
            (&tcp.phase, tcp.status)
        {
            // As Linux's `tcp_disconnect`: the attempt ends, without a reset,
            // and reports one. Linux's socket may connect again; as on the
            // userland broker, the broker core's has failed.
            self.sockets.set.remove(*handle);
            tcp.phase = Phase::Unrealized;
            tcp.status = SocketConnectionStatus::Failed(SocketError::ConnectionReset);
            tcp.pending_error = Some(SocketError::ConnectionReset);
            return Ok(SocketOutcome::Completed(()));
        }
        if !matches!(tcp.phase, Phase::Internal(..) | Phase::External(_))
            || tcp.status != SocketConnectionStatus::Connected
            // As Linux's, closed (`ENOTCONN`), its error left pending.
            || tcp.reset
        {
            return Ok(SocketOutcome::Failed(SocketError::NotConnected));
        }
        if read && !tcp.read_shutdown {
            if tcp.saved.is_none() {
                let data = match tcp.phase {
                    Phase::Internal(pair, end) => {
                        let available = self.sockets.pair(pair)?.available(end);
                        let mut data = zeroed(available)?;
                        self.sockets
                            .read_pair(pair, end, 0, available, false, &mut data)?;
                        data
                    }
                    Phase::External(handle) => take_received(self.sockets.tcp(handle))?,
                    _ => return Err(BrokerError::Internal),
                };
                tcp.save(&mut self.sockets, data);
            }
            tcp.read_shutdown = true;
        }
        if write && !tcp.write_shutdown {
            match tcp.phase {
                Phase::Internal(pair, end) => self.sockets.pair(pair)?.finish(end),
                Phase::External(handle) => self.sockets.tcp(handle).close(),
                _ => return Err(BrokerError::Internal),
            }
            tcp.write_shutdown = true;
        }
        Ok(SocketOutcome::Completed(()))
    }
}
