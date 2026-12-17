// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! UDP sockets. Between guest sockets, the broker delivers a datagram to
//! the socket bound to its destination, directly, as the userland broker
//! does: one with no socket bound there fails (`ECONNREFUSED`); one the
//! socket would not take (from other than its peer, after its read
//! shutdown, or beyond its queue's bounds) is dropped. Beyond the guest, a
//! bound socket whose binding can reach it (not to a loopback address) has
//! a smoltcp socket on the Ethernet interface; unconnected, it takes
//! datagrams from there only from the destinations it sent to, as the
//! userland broker's.
//!
//! ICMP errors about datagrams to the peer (e.g., port unreachable) become
//! the socket's pending error, as on Linux.

use super::{Kind, Sockets, Stack, is_broadcast, zeroed};
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::net::SocketAddrV4;
use litebox_broker_core::socket::{
    GUEST_IPV4_ADDRESS, GuestSocketBinding, PlatformConnectError, PlatformDatagramReceive,
    PlatformSocketStatus, is_internal_socket_address, normalize_socket_destination,
};
use litebox_broker_core::{BrokerError, ProcessKey, Result as BrokerResult};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::socket::{
    MAX_UDP_DATAGRAM_SIZE, ReceiveFromFlags, ShutdownMode, SocketConnectionStatus, SocketError,
    SocketOutcome,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

/// Outstanding send tickets per external socket, including empty datagrams.
pub(super) const PACKETS: usize = 32;

/// The smoltcp socket's payload buffers, per direction: room for the
/// largest datagram.
pub(super) const EXTERNAL_PAYLOAD: usize = 64 * 1024;
const _: () = assert!(EXTERNAL_PAYLOAD >= MAX_UDP_DATAGRAM_SIZE as usize);
/// The socket's receive queue's bounds, as the userland broker's: in all,
/// and from any one guest process.
const MAX_RECEIVED: usize = 64;
const MAX_RECEIVED_BYTES: usize = 4 * MAX_UDP_DATAGRAM_SIZE as usize;
const MAX_RECEIVED_FROM_PROCESS: usize = 16;
const MAX_RECEIVED_BYTES_FROM_PROCESS: usize = 2 * MAX_UDP_DATAGRAM_SIZE as usize;

/// An unconnected socket takes datagrams from beyond the guest from at most
/// this many destinations it sent to, as the userland broker's unconnected
/// sockets' peers: a send to another evicts the one sent to least recently.
pub(super) const MAX_UDP_CONTACTED: usize = 64;

struct Datagram {
    data: Vec<u8>,
    source: SocketAddrV4,
    /// The guest process that sent it, if any.
    process: Option<ProcessKey>,
}

pub(super) struct Udp {
    binding: Option<GuestSocketBinding>,
    /// A wildcard bind reserves its budget without allocating packet buffers.
    reserved: Option<SocketAddrV4>,
    channel: Option<u64>,
    peer: Option<SocketAddrV4>,
    /// A send found no room in the channel for a datagram of this size:
    /// not writable until there is room.
    blocked: Option<usize>,
    /// Datagrams to receive, oldest first, and their total size.
    received: VecDeque<Datagram>,
    received_bytes: usize,
    /// From an ICMP error about a datagram to the peer.
    pending_error: Option<SocketError>,
    read_shutdown: bool,
    write_shutdown: bool,
    /// While unconnected, the destinations beyond the guest it sent to, whose
    /// datagrams it takes, least recently sent to first; at most
    /// [`MAX_UDP_CONTACTED`].
    contacted: Vec<SocketAddrV4>,
}

impl Udp {
    pub(super) fn new() -> Self {
        Self {
            binding: None,
            reserved: None,
            channel: None,
            peer: None,
            blocked: None,
            received: VecDeque::new(),
            received_bytes: 0,
            pending_error: None,
            read_shutdown: false,
            write_shutdown: false,
            contacted: Vec::new(),
        }
    }

    /// Reserve space within the stack's memory budget at bind time.
    pub(super) fn bind(
        &mut self,
        sockets: &mut Sockets,
        has_network: bool,
        binding: GuestSocketBinding,
    ) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        if self.binding.is_some() || binding.is_tcp() {
            return Ok(SocketOutcome::Failed(SocketError::InvalidArgument));
        }
        let address = binding.local_address();
        if has_network && (binding.is_wildcard() || *address.ip() == GUEST_IPV4_ADDRESS) {
            // Retired senders don't own a binding. Cancel any remaining
            // work on this port before reserving it for the new socket.
            sockets.channels.reuse_udp_port(address.port());
            if sockets.room() < 2 * EXTERNAL_PAYLOAD {
                return Err(BrokerError::OutOfMemory);
            }
            sockets.queued += 2 * EXTERNAL_PAYLOAD;
            self.reserved = Some(address);
        }
        self.binding = Some(binding);
        Ok(SocketOutcome::Completed(address))
    }

    fn activate(&mut self, sockets: &mut Sockets, id: u64) -> BrokerResult<()> {
        if let Some(endpoint) = self.reserved
            && self.channel.is_none()
        {
            sockets
                .channels
                .bind(id, SocketAddrV4::new(GUEST_IPV4_ADDRESS, endpoint.port()))?;
            self.channel = Some(id);
        }
        Ok(())
    }

    /// Whether the guest datagrams sent to `destination` are this socket's.
    fn bound_to(&self, destination: SocketAddrV4) -> bool {
        self.binding
            .as_ref()
            .is_some_and(|binding| binding.covers(destination))
    }

    /// Keeps the datagrams that `process` (now ended) sent until received,
    /// charged to no process since its accounts are gone (see
    /// [`Udp::has_room`]).
    pub(super) fn release_received(&mut self, process: ProcessKey) {
        for datagram in &mut self.received {
            if datagram.process == Some(process) {
                datagram.process = None;
            }
        }
    }

    /// The sending process of each datagram to receive, oldest first.
    #[cfg(test)]
    pub(super) fn senders(&self) -> impl Iterator<Item = Option<ProcessKey>> + '_ {
        self.received.iter().map(|datagram| datagram.process)
    }

    /// Whether the socket has room for `len` more bytes from `process`.
    fn has_room(&self, len: usize, process: Option<ProcessKey>) -> bool {
        let (from_process, bytes_from_process) = self
            .received
            .iter()
            .filter(|datagram| process.is_some() && datagram.process == process)
            .fold((0, 0), |(count, bytes), datagram| {
                (count + 1, bytes + datagram.data.len())
            });
        self.received.len() < MAX_RECEIVED
            && self.received_bytes + len <= MAX_RECEIVED_BYTES
            && (process.is_none()
                || from_process < MAX_RECEIVED_FROM_PROCESS
                    && bytes_from_process + len <= MAX_RECEIVED_BYTES_FROM_PROCESS)
    }

    /// Queues `data`, if the socket takes it (see the module's docs), and
    /// the stack's memory budget has room.
    fn deliver(
        &mut self,
        sockets: &mut Sockets,
        data: &dyn WriteBuffer,
        source: SocketAddrV4,
        process: Option<ProcessKey>,
    ) -> BrokerResult<()> {
        let wanted = !self.read_shutdown
            && self.peer.is_none_or(|peer| peer == source)
            && self.has_room(data.len(), process)
            && data.len() <= sockets.room();
        if !wanted {
            return Ok(());
        }
        let mut copy = zeroed(data.len())?;
        data.copy_to_slice_at(0, &mut copy)?;
        self.received
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
        sockets.queued += copy.len();
        self.received_bytes += copy.len();
        self.received.push_back(Datagram {
            data: copy,
            source,
            process,
        });
        Ok(())
    }

    /// Where a datagram to `destination` goes from: its source, or why it
    /// cannot be sent.
    fn source_for(&self, destination: SocketAddrV4) -> Result<SocketAddrV4, SocketError> {
        let source = self
            .binding
            .as_ref()
            .and_then(|binding| binding.source_address_for_destination(destination))
            .ok_or(SocketError::InvalidArgument)?;
        if !is_internal_socket_address(destination) {
            if self.reserved.is_none() {
                return Err(SocketError::NetworkUnreachable);
            }
            // As Linux without `SO_BROADCAST`: EACCES.
            if is_broadcast(*destination.ip()) {
                return Err(SocketError::PolicyDenied);
            }
        }
        Ok(source)
    }

    fn send_external(
        &mut self,
        sockets: &mut Sockets,
        data: &dyn WriteBuffer,
        destination: SocketAddrV4,
    ) -> BrokerResult<SocketOutcome<usize>> {
        if let Some(id) = self.channel {
            let mut payload = zeroed(data.len())?;
            data.copy_to_slice_at(0, &mut payload)?;
            let result = sockets.channels.send_datagram(id, destination, payload);
            self.blocked = matches!(result, Err(BrokerError::WouldBlock)).then_some(data.len());
            return result.map(|()| SocketOutcome::Completed(data.len()));
        }
        Err(BrokerError::Internal)
    }

    /// The oldest datagram received (which a peek leaves for the next
    /// receive), or the pending error, which this consumes.
    ///
    /// The last broker poll filtered external messages by peer.
    pub(super) fn receive_from(
        &mut self,
        sockets: &mut Sockets,
        output: &mut dyn ReadBuffer,
        flags: ReceiveFromFlags,
    ) -> BrokerResult<SocketOutcome<PlatformDatagramReceive>> {
        if let Some(error) = self.pending_error.take() {
            return Ok(SocketOutcome::Failed(error));
        }
        if self.read_shutdown {
            return Ok(SocketOutcome::Failed(SocketError::Shutdown));
        }
        let datagram = self.received.front().ok_or(BrokerError::WouldBlock)?;
        let received = datagram.data.len().min(output.len());
        output.copy_from_slice_at(0, &datagram.data[..received])?;
        let received = PlatformDatagramReceive {
            received,
            datagram_length: datagram.data.len(),
            source_address: datagram.source,
        };
        if !flags.contains(ReceiveFromFlags::PEEK) {
            self.received_bytes -= datagram.data.len();
            sockets.queued -= datagram.data.len();
            self.received.pop_front();
        }
        Ok(SocketOutcome::Completed(received))
    }

    pub(super) fn shutdown(
        &mut self,
        sockets: &mut Sockets,
        mode: ShutdownMode,
    ) -> SocketOutcome<()> {
        match mode {
            ShutdownMode::Read => self.read_shutdown = true,
            ShutdownMode::Write => self.write_shutdown = true,
            ShutdownMode::Both => (self.read_shutdown, self.write_shutdown) = (true, true),
            _ => return SocketOutcome::Failed(SocketError::InvalidArgument),
        }
        if self.read_shutdown {
            self.received = VecDeque::new();
            sockets.queued -= core::mem::take(&mut self.received_bytes);
        }
        SocketOutcome::Completed(())
    }

    pub(super) fn status(&mut self) -> PlatformSocketStatus {
        let local_address = self.binding.as_ref().map(|binding| {
            self.peer
                .and_then(|peer| binding.source_address_for_destination(peer))
                .unwrap_or_else(|| binding.local_address())
        });
        PlatformSocketStatus {
            status: if self.peer.is_some() {
                SocketConnectionStatus::Connected
            } else {
                SocketConnectionStatus::Unconnected
            },
            local_address,
            pending_error: self.pending_error.take(),
        }
    }

    pub(super) fn readiness(&mut self, sockets: &mut Sockets) -> ReadinessFlags {
        if let Some(id) = self.channel
            && let Some(u) = sockets.channels.udp(id)
        {
            for (peer, code) in u.errors.drain(..) {
                if self.peer == Some(peer)
                    && !is_internal_socket_address(peer)
                    && let Some(error) = super::udp_errno(code)
                {
                    self.pending_error = Some(error);
                }
            }
            if core::mem::take(&mut u.failure_pending) {
                self.blocked = None;
                self.pending_error = Some(SocketError::NetworkUnreachable);
            }
            if self.blocked.is_some_and(|n| u.room(n)) {
                self.blocked = None;
            }
            if let Some((source, data)) = u.rx.pop_front()
                && !is_internal_socket_address(source)
                && normalize_socket_destination(source) == Ok(source)
                && self
                    .peer
                    .map_or(self.contacted.contains(&source), |peer| peer == source)
                && !self.read_shutdown
                && self.has_room(data.len(), None)
                && data.len() <= sockets.room()
            {
                self.received_bytes += data.len();
                sockets.queued += data.len();
                self.received.push_back(Datagram {
                    data,
                    source,
                    process: None,
                });
            }
        }
        let mut flags = ReadinessFlags::default();
        if self.read_shutdown || !self.received.is_empty() {
            flags = flags | ReadinessFlags::READ;
        }
        if self.pending_error.is_some() {
            flags = flags | ReadinessFlags::ERROR;
        }
        if !self.write_shutdown && self.blocked.is_none() {
            flags = flags | ReadinessFlags::WRITE;
        }
        flags
    }

    pub(super) fn retire(self, stack: &mut Stack) {
        stack.sockets.queued -= self.received_bytes;
        if let Some(id) = self.channel {
            stack.sockets.channels.close(id, false, stack.now());
        }
        if self.reserved.is_some() {
            stack.sockets.queued -= 2 * EXTERNAL_PAYLOAD;
        }
    }
}

impl Stack {
    fn udp_entry(&mut self, id: u64) -> BrokerResult<&mut Udp> {
        match &mut self.entries.get_mut(id).ok_or(BrokerError::Internal)?.kind {
            Kind::Udp(udp) => Ok(udp),
            Kind::Tcp(_) => Err(BrokerError::Internal),
        }
    }

    /// The socket a guest datagram to `destination` goes to, if any.
    fn udp_bound_to(&self, destination: SocketAddrV4) -> Option<u64> {
        self.entries
            .iter()
            .find_map(|(&id, entry)| match &entry.kind {
                Kind::Udp(udp) if udp.bound_to(destination) => Some(id),
                _ => None,
            })
    }

    pub(super) fn bind_udp(
        &mut self,
        id: u64,
        binding: GuestSocketBinding,
    ) -> BrokerResult<SocketOutcome<SocketAddrV4>> {
        let has_network = self.has_network();
        let Some(super::Entry {
            kind: Kind::Udp(udp),
            ..
        }) = self.entries.get_mut(id)
        else {
            return Err(BrokerError::Internal);
        };
        udp.bind(&mut self.sockets, has_network, binding)
    }

    /// Sets the peer; the broker core keeps the previous one on failure. As
    /// on the userland broker, a guest peer must have a socket bound.
    pub(super) fn connect_udp(
        &mut self,
        id: u64,
        address: SocketAddrV4,
    ) -> Result<SocketConnectionStatus, PlatformConnectError> {
        let destination = match normalize_socket_destination(address) {
            Ok(destination) => destination,
            Err(error) => return Ok(SocketConnectionStatus::Failed(error)),
        };
        if is_internal_socket_address(destination) && self.udp_bound_to(destination).is_none() {
            return Ok(SocketConnectionStatus::Failed(
                SocketError::ConnectionRefused,
            ));
        }
        let (Kind::Udp(udp), sockets) = self
            .parts(id)
            .map_err(PlatformConnectError::PeerUnchanged)?
        else {
            return Err(PlatformConnectError::PeerUnchanged(BrokerError::Internal));
        };
        if udp.binding.is_none() {
            return Err(PlatformConnectError::PeerUnchanged(BrokerError::Internal));
        }
        if let Err(error) = udp.source_for(destination) {
            return Ok(SocketConnectionStatus::Failed(error));
        }
        let external = !is_internal_socket_address(destination);
        if external {
            if sockets.channels.failed {
                return Ok(SocketConnectionStatus::Failed(
                    SocketError::NetworkUnreachable,
                ));
            }
            udp.activate(sockets, id)
                .map_err(PlatformConnectError::PeerUnchanged)?;
        }
        udp.peer = Some(destination);
        udp.contacted.clear();
        Ok(SocketConnectionStatus::Connected)
    }

    pub(super) fn send_udp(
        &mut self,
        id: u64,
        data: &dyn WriteBuffer,
        destination: Option<SocketAddrV4>,
    ) -> BrokerResult<SocketOutcome<usize>> {
        let process = self.entries.get(id).ok_or(BrokerError::Internal)?.process;
        let udp = self.udp_entry(id)?;
        let Some(destination) = destination.or(udp.peer) else {
            return Ok(SocketOutcome::Failed(SocketError::NotConnected));
        };
        let destination = match normalize_socket_destination(destination) {
            Ok(destination) => destination,
            Err(error) => return Ok(SocketOutcome::Failed(error)),
        };
        if udp.write_shutdown {
            return Ok(SocketOutcome::Failed(SocketError::Shutdown));
        }
        let source = match udp.source_for(destination) {
            Ok(source) => source,
            Err(error) => return Ok(SocketOutcome::Failed(error)),
        };
        // As Linux, where allocating the datagram reports it.
        if let Some(error) = udp.pending_error.take() {
            return Ok(SocketOutcome::Failed(error));
        }
        if !is_internal_socket_address(destination) {
            if self.sockets.channels.failed {
                return Ok(SocketOutcome::Failed(SocketError::NetworkUnreachable));
            }
            let Some(super::Entry {
                kind: Kind::Udp(udp),
                ..
            }) = self.entries.get_mut(id)
            else {
                return Err(BrokerError::Internal);
            };
            udp.activate(&mut self.sockets, id)?;
            // An unconnected socket takes the replies of those it sent to most recently. One it
            // evicts stays evicted even if the send fails.
            let mut added = false;
            if udp.peer.is_none() {
                if let Some(index) = udp.contacted.iter().position(|&c| c == destination) {
                    udp.contacted[index..].rotate_left(1);
                } else {
                    if udp.contacted.len() >= MAX_UDP_CONTACTED {
                        udp.contacted.remove(0);
                    } else {
                        udp.contacted
                            .try_reserve(1)
                            .map_err(|_| BrokerError::OutOfMemory)?;
                    }
                    udp.contacted.push(destination);
                    added = true;
                }
            }
            let sent = udp.send_external(&mut self.sockets, data, destination);
            if added && !matches!(sent, Ok(SocketOutcome::Completed(_))) {
                udp.contacted.pop();
            }
            return sent;
        }
        let Some(receiver) = self.udp_bound_to(destination) else {
            return Ok(SocketOutcome::Failed(SocketError::ConnectionRefused));
        };
        let Some(super::Entry {
            kind: Kind::Udp(receiver),
            ..
        }) = self.entries.get_mut(receiver)
        else {
            return Err(BrokerError::Internal);
        };
        receiver.deliver(&mut self.sockets, data, source, Some(process))?;
        Ok(SocketOutcome::Completed(data.len()))
    }
}
