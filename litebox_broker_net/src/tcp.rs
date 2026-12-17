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

use super::channels::{End, STREAM_BYTES};
use super::{Entry, Kind, Sockets, Stack, zeroed};
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::SocketAddrV4;
use core::sync::atomic::AtomicU32;
use litebox_broker_core::readiness::ReadinessRegistration;
use litebox_broker_core::socket::{
    GuestSocketBinding, GuestSourceLease, PlatformConnectError, PlatformSocketStatus,
    PlatformStreamReceive, is_internal_socket_address, normalize_socket_destination,
};
use litebox_broker_core::{BrokerError, ProcessKey, Result as BrokerResult};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::socket::{
    ReceiveFlags, ShutdownMode, SocketConnectionStatus, SocketError, SocketOptionName,
    SocketOptionValue, SocketOutcome,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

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
    /// Bytes held across read shutdown, charged until consumed.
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
}

enum Phase {
    Unrealized,
    Listening(Listener),
    /// A guest connection: a socket pair, and the end of it.
    Internal(u64, usize),
    /// A connection beyond the guest.
    Channel(u64),
}

struct Listener {
    backlog: usize,
    /// Guest connections not yet accepted, oldest first.
    queue: VecDeque<Queued>,
}

/// A guest connection waiting at its listener.
pub(super) struct Queued {
    pair: u64,
    /// The connecting process, which it counts against until accepted, or
    /// until the process ends (see [`Tcp::release_queued`]).
    pub(super) process: Option<ProcessKey>,
    /// The destination it connected to: the accepted socket's address.
    local: SocketAddrV4,
    lease: GuestSourceLease,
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
                });
            }
            _ => {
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

    /// For a listener: the guest connections waiting to be accepted.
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
                let dropped = queued.pair == pair;
                if dropped {
                    sockets.close_pair(pair, 1, false);
                }
                !dropped
            });
        }
    }

    /// Follows the connection's progress; returns the readiness, and whether
    /// to republish it (a `WAITALL` peek may now complete).
    pub(super) fn update(&mut self, sockets: &mut Sockets, room: usize) -> (ReadinessFlags, bool) {
        match &self.phase {
            Phase::Unrealized => {
                let flags = if matches!(self.status, SocketConnectionStatus::Failed(_)) {
                    ReadinessFlags::ERROR
                } else {
                    ReadinessFlags::default()
                };
                (flags, false)
            }
            Phase::Listening(listener) => {
                let flags = if listener.queue.is_empty() {
                    ReadinessFlags::default()
                } else {
                    ReadinessFlags::READ
                };
                (flags, false)
            }
            &Phase::Internal(id, end) => {
                let Ok(pair) = sockets.pair(id) else {
                    return (ReadinessFlags::default(), false);
                };
                self.observe(pair, end);
                let writable = pair.writable(end, room) || pair.peer_closed(end);
                if self.read_shutdown && sockets.discard_pair(id, end) != 0 {
                    self.discarded = true;
                }
                let available = self.available(sockets);
                self.readiness(available, writable)
            }
            &Phase::Channel(id) => {
                let Some(s) = sockets.channels.stream(id) else {
                    return (ReadinessFlags::ERROR, false);
                };
                if self.status == SocketConnectionStatus::Connecting {
                    if s.connected {
                        self.status = SocketConnectionStatus::Connected;
                    } else if let Some(end) = s.end {
                        self.status = SocketConnectionStatus::Failed(if end == End::TimedOut {
                            SocketError::TimedOut
                        } else {
                            SocketError::ConnectionRefused
                        });
                    } else {
                        return (ReadinessFlags::default(), false);
                    }
                }
                if matches!(self.status, SocketConnectionStatus::Failed(_)) {
                    return (ReadinessFlags::ERROR, false);
                }
                self.peer_closed |= s.eof;
                if let Some(end) = s.end
                    && !self.reset
                    && end != End::Finished
                {
                    self.reset = true;
                    self.pending_error = Some(if end == End::TimedOut {
                        SocketError::TimedOut
                    } else {
                        SocketError::ConnectionReset
                    });
                }
                if self.read_shutdown && !s.rx.is_empty() {
                    if self.write_shutdown {
                        s.abort = true;
                    }
                    self.discarded = true;
                    s.rx.clear();
                }
                self.readiness(
                    self.saved.as_ref().map_or(s.rx.len(), Vec::len),
                    s.writable(),
                )
            }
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
            Phase::Channel(id) => sockets.channels.stream(id).map_or(0, |s| s.rx.len()),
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
        if matches!(self.phase, Phase::Unrealized | Phase::Listening(_)) {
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
            Phase::Channel(_) => ended |= self.peer_closed,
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
            (None, &Phase::Channel(id)) => {
                let s = sockets.channels.stream(id).ok_or(BrokerError::Internal)?;
                litebox_broker_core::transfer::copy_from_queue(&s.rx, start..end, output)?;
                if !peek {
                    let full = s.full();
                    s.rx.drain(..end);
                    if full {
                        sockets.channels.consumed();
                    }
                }
                end - start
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
        if matches!(self.phase, Phase::Unrealized | Phase::Listening(_)) {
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
            Phase::Channel(id) => sockets
                .channels
                .stream(id)
                .ok_or(BrokerError::Internal)?
                .send(data)?,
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
        if let Phase::Channel(id) = self.phase {
            sockets
                .channels
                .stream(id)
                .ok_or(BrokerError::Internal)?
                .options = Some((self.no_delay, self.keep_alive));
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
            Phase::Listening(listener) => {
                for queued in listener.queue {
                    stack.sockets.close_pair(queued.pair, 1, true);
                }
            }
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
                    }) = stack.entries.get_mut(listener)
                {
                    listener.discard_queued(&mut stack.sockets, id);
                }
                stack.sockets.close_pair(id, end, reset);
            }
            Phase::Channel(id) => {
                let unread = unread
                    || stack
                        .sockets
                        .channels
                        .stream(id)
                        .is_some_and(|s| !s.rx.is_empty());
                stack.sockets.channels.close(
                    id,
                    self.abort_on_close
                        || unread
                        || self.status == SocketConnectionStatus::Connecting,
                    stack.now(),
                );
            }
        }
    }
}

/// An accepted connection, for the provider to wrap.
pub(super) struct Accepted {
    pub(super) id: u64,
    pub(super) snapshot: Arc<AtomicU32>,
    pub(super) local_address: SocketAddrV4,
    pub(super) guest_source_lease: GuestSourceLease,
}

impl Stack {
    fn tcp_entry(&mut self, id: u64) -> Option<&mut Tcp> {
        match &mut self.entries.get_mut(id)?.kind {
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
    ) -> Result<SocketConnectionStatus, PlatformConnectError> {
        let unchanged = PlatformConnectError::PeerUnchanged(BrokerError::Internal);
        let process = self.entries.get(id).ok_or(unchanged)?.process;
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
        let source = binding
            .source_address_for_destination(destination)
            .ok_or(unchanged)?;
        let result = if is_internal_socket_address(destination) {
            let lease = lease
                .filter(|lease| lease.source_address() == source)
                .ok_or(unchanged)?;
            self.connect_internal(process, destination, lease)?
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
    ) -> Result<Result<Phase, SocketError>, PlatformConnectError> {
        // Until accepted, the connection is the connecting process's: the
        // listener's side of it costs a socket.
        let (process_sockets, sockets) = self.socket_counts(process);
        if process_sockets >= self.max_sockets_per_process || sockets >= self.max_sockets {
            return Err(PlatformConnectError::PeerUnchanged(
                BrokerError::ResourceExhausted,
            ));
        }
        let listener = self
            .entries
            .iter()
            .find_map(|(&listener, entry)| match &entry.kind {
                Kind::Tcp(tcp) if tcp.listens_at(destination) => Some(listener),
                _ => None,
            });
        let Some(listener) = listener else {
            return Ok(Err(SocketError::ConnectionRefused));
        };
        let pair = self
            .sockets
            .open_pair(listener)
            .map_err(PlatformConnectError::PeerUnchanged)?;
        let Some(Phase::Listening(queue)) = self.tcp_entry(listener).map(|tcp| &mut tcp.phase)
        else {
            return Err(PlatformConnectError::PeerUnchanged(BrokerError::Internal));
        };
        if queue.queue.len() >= queue.backlog || queue.queue.try_reserve(1).is_err() {
            self.sockets.close_pair(pair, 0, false);
            self.sockets.close_pair(pair, 1, false);
            return Ok(Err(SocketError::ConnectionRefused));
        }
        queue.queue.push_back(Queued {
            pair,
            process: Some(process),
            local: destination,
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
        if !self.has_network() || super::is_broadcast(*destination.ip()) {
            return Ok(Err(SocketError::NetworkUnreachable));
        }
        let tcp = self.tcp_entry(id).ok_or(unchanged)?;
        let (no_delay, keep_alive) = (tcp.no_delay, tcp.keep_alive);
        if self.sockets.room() < STREAM_BYTES {
            return Err(PlatformConnectError::PeerUnchanged(
                BrokerError::OutOfMemory,
            ));
        }
        Ok(
            if self
                .sockets
                .channels
                .connect(id, source, destination, (no_delay, keep_alive))
            {
                Ok(Phase::Channel(id))
            } else {
                Err(SocketError::AddressNotAvailable)
            },
        )
    }

    /// The oldest guest connection queued at listener `id`, as a new socket
    /// with `registration`.
    pub(super) fn accept_tcp(
        &mut self,
        id: u64,
        registration: ReadinessRegistration,
    ) -> BrokerResult<SocketOutcome<Accepted>> {
        let process = self.entries.get(id).ok_or(BrokerError::Internal)?.process;
        let (process_sockets, _) = self.socket_counts(process);
        let max_sockets_per_process = self.max_sockets_per_process;
        let listener = self.tcp_entry(id).ok_or(BrokerError::Internal)?;
        let (no_delay, keep_alive) = (listener.no_delay, listener.keep_alive);
        let Phase::Listening(queue) = &mut listener.phase else {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        };
        let front = queue.queue.front().ok_or(BrokerError::WouldBlock)?;
        // As on the userland broker: the accepted socket counts against the
        // listener's process, where the connection, if the process made it,
        // no longer counts as pending.
        let own = usize::from(front.process == Some(process));
        if process_sockets + 1 - own > max_sockets_per_process {
            return Err(BrokerError::ResourceExhausted);
        }
        // Reserve before taking the queued lease. Growth can move the
        // listener, so look it up by its stable ID again afterwards.
        self.entries.reserve()?;
        let Phase::Listening(queue) = &mut self.tcp_entry(id).ok_or(BrokerError::Internal)?.phase
        else {
            return Err(BrokerError::Internal);
        };
        let queued = queue.queue.pop_front().ok_or(BrokerError::Internal)?;
        self.sockets.pair(queued.pair)?.queued_at = None;
        let mut tcp = Tcp::new();
        tcp.phase = Phase::Internal(queued.pair, 1);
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
        }) = self.entries.get_mut(id)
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
                for queued in listener.queue {
                    self.sockets.close_pair(queued.pair, 1, true);
                }
                return Ok(SocketOutcome::Completed(()));
            }
            ShutdownMode::Read => (true, false),
            ShutdownMode::Write => (false, true),
            ShutdownMode::Both => (true, true),
            _ => return Err(BrokerError::UnsupportedOperation),
        };
        if let (Phase::Channel(id), SocketConnectionStatus::Connecting) = (&tcp.phase, tcp.status) {
            self.sockets.channels.remove(*id);
            tcp.phase = Phase::Unrealized;
            tcp.status = SocketConnectionStatus::Failed(SocketError::ConnectionReset);
            tcp.pending_error = Some(SocketError::ConnectionReset);
            return Ok(SocketOutcome::Completed(()));
        }
        if matches!(tcp.phase, Phase::Unrealized | Phase::Listening(_))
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
                    Phase::Channel(id) => self
                        .sockets
                        .channels
                        .stream(id)
                        .ok_or(BrokerError::Internal)?
                        .rx
                        .drain(..)
                        .collect(),
                    _ => return Err(BrokerError::Internal),
                };
                tcp.save(&mut self.sockets, data);
            }
            tcp.read_shutdown = true;
        }
        if write && !tcp.write_shutdown {
            match tcp.phase {
                Phase::Internal(pair, end) => self.sockets.pair(pair)?.finish(end),
                Phase::Channel(id) => self
                    .sockets
                    .channels
                    .stream(id)
                    .ok_or(BrokerError::Internal)?
                    .finish(),
                _ => return Err(BrokerError::Internal),
            }
            tcp.write_shutdown = true;
        }
        Ok(SocketOutcome::Completed(()))
    }
}
