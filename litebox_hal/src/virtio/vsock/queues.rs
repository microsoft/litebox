// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Kernel half of the mediated transport. The broker never waits for a driver
//! reply: it appends to bounded per-connection queues and reads cached status.
//! Keep an ID until the batch acknowledging FORGET returns, so that commands
//! from an earlier incarnation cannot touch a new connection's bytes.

use super::{
    ABSENT, ACCEPT, BUFFER_SIZE, Batch, CONNECT, CONNECTING, ConnectionId, DELIVER, DROP, EOF,
    FORGET, GONE, HEADER_SIZE, HOST_CID, Hardware, KEEP, LIVE, MAX_CONNECTIONS, MAX_PAYLOAD,
    MAX_USER_CONNECTIONS, REQUEST, REQUESTED, RX_BUFFERS, RX_WINDOW, Row, SEND_ENDED,
    SHUTDOWN_BOTH, SHUTDOWN_RCV, SHUTDOWN_SEND, TX_CAPACITY, TYPE_STREAM, make_room, op,
    read_buffer,
};
use crate::devices::{ConnectState, ConnectionStatus};
use crate::dma::Hal;
use crate::interrupt::InterruptTarget;
use crate::virtio::{Discovery, Error};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

#[cfg(test)]
mod tests;
use zerocopy::IntoBytes as _;

/// Remaining authority for one retained grant row, consumed as we check
/// the reply. Indexed by grant order, never by the current socket table.
#[derive(Clone, Copy, Default)]
struct Allowance {
    rx_room: usize,
    tx_remaining: u32,
    /// At most one REQUEST (outbound) or RESPONSE (inbound) may precede data.
    opening: Option<u16>,
}

#[derive(Default)]
struct Socket {
    outbound: bool,
    /// The broker authorized an opening packet, not yet posted.
    opening: bool,
    command: u16,
    shutdown: u16,
    consumed: u32,
    state: u16,
    ends: u16,
    credit: usize,
    rx: VecDeque<u8>,
    tx: VecDeque<u8>,
}

impl Socket {
    fn closed(&self) -> bool {
        matches!(self.state, GONE | ABSENT)
    }

    fn space(&self) -> Option<usize> {
        if self.closed()
            || self.ends & SEND_ENDED != 0
            || u32::from(self.shutdown) & SHUTDOWN_SEND != 0
        {
            return None;
        }
        Some(self.credit.saturating_sub(self.tx.len()))
    }
}

/// At most 32 entries. Keep the old port-pair ordering for grants, but
/// allocate only on first use. A grant names IDs, never vector indices:
/// a broker connect can move entries while ring 3 processes the batch.
#[derive(Default)]
struct Sockets {
    entries: Vec<(ConnectionId, Socket)>,
}

impl Sockets {
    fn find(&self, id: ConnectionId) -> Result<usize, usize> {
        self.entries.binary_search_by_key(&id, |(key, _)| *key)
    }

    fn get(&self, id: ConnectionId) -> Option<&Socket> {
        Some(&self.entries[self.find(id).ok()?].1)
    }

    fn get_mut(&mut self, id: ConnectionId) -> Option<&mut Socket> {
        let at = self.find(id).ok()?;
        Some(&mut self.entries[at].1)
    }

    fn insert(&mut self, id: ConnectionId, socket: Socket) -> bool {
        let Err(at) = self.find(id) else {
            return false;
        };
        if self.entries.len() == MAX_CONNECTIONS || self.entries.try_reserve(1).is_err() {
            return false;
        }
        self.entries.insert(at, (id, socket));
        true
    }

    fn remove(&mut self, id: ConnectionId) {
        if let Ok(at) = self.find(id) {
            self.entries.remove(at);
        }
    }
}

/// A single-owner device with one outstanding driver request. RX slots are
/// retained until the driver classifies them; TX bytes remain private even
/// while their lengths are on loan. No slot can be referenced by the driver
/// outside this batch.
pub struct VsockDevice {
    device: Box<Hardware>,
    sockets: Sockets,
    requests: VecDeque<ConnectionId>,
    granted: Option<Batch>,
    deferred_resets: Vec<ConnectionId>,
    slots: [u16; RX_BUFFERS as usize],
    dirty: bool,
}

impl VsockDevice {
    /// Bring up just the hardware queues for an isolated stream driver.
    ///
    /// # Errors
    /// The device cannot be driven.
    pub fn probe(
        hal: &'static dyn Hal,
        interrupt: InterruptTarget,
        discovery: &mut Discovery,
    ) -> Result<Option<Self>, Error> {
        let Some(transport) = discovery.transport(super::DEVICE_TYPE, hal, interrupt)? else {
            return Ok(None);
        };
        Ok(Some(Self::new(Hardware::bring_up(hal, transport)?)))
    }

    fn new(device: Hardware) -> Self {
        Self {
            device: Box::new(device),
            sockets: Sockets::default(),
            requests: VecDeque::new(),
            granted: None,
            deferred_resets: Vec::with_capacity(super::MAX_QUEUED_RESETS),
            slots: [0; RX_BUFFERS as usize],
            // The first real grant carries the CID; polling an idle
            // transport must not start the stream driver.
            dirty: false,
        }
    }

    pub fn guest_cid(&self) -> u64 {
        self.device.guest_cid
    }

    /// Work not covered by an in-flight request or a future interrupt.
    pub fn pending(&self) -> bool {
        self.dirty || self.device.pending()
    }

    pub fn interrupts(&self) -> bool {
        self.device.transport.interrupts()
    }

    pub fn take_request(&mut self) -> Option<ConnectionId> {
        self.requests.pop_front()
    }

    pub fn has_requests(&self) -> bool {
        !self.requests.is_empty()
    }

    pub fn accept(&mut self, id: ConnectionId) -> bool {
        let Some(socket) = self.sockets.get_mut(id) else {
            return false;
        };
        if socket.state != REQUESTED || socket.command != KEEP {
            return false;
        }
        socket.state = LIVE;
        socket.ends = 0;
        socket.credit = 0;
        socket.command = ACCEPT;
        self.dirty = true;
        true
    }

    pub fn connect(&mut self, id: ConnectionId) -> bool {
        // Reserve space for host requests the driver may announce while the
        // broker is opening another connection. Do not reuse their ports.
        let mut reserved = 0;
        if let Some(grant) = &self.granted {
            for rx in grant.received() {
                if rx.header.op == op::REQUEST && rx.valid_for(grant.cid) {
                    if rx.header.connection() == id {
                        return false;
                    }
                    reserved += 1;
                }
            }
        }
        if self.sockets.entries.len() + reserved >= MAX_CONNECTIONS
            || self
                .sockets
                .entries
                .iter()
                .filter(|(_, s)| s.outbound)
                .count()
                >= MAX_USER_CONNECTIONS
        {
            return false;
        }
        if !self.sockets.insert(
            id,
            Socket {
                outbound: true,
                command: CONNECT,
                state: CONNECTING,
                ..Socket::default()
            },
        ) {
            return false;
        }
        self.dirty = true;
        true
    }

    pub fn connect_state(&self, id: ConnectionId) -> ConnectState {
        match self.sockets.get(id).filter(|s| s.outbound).map(|s| s.state) {
            Some(CONNECTING) => ConnectState::Connecting,
            Some(LIVE | GONE) => ConnectState::Established,
            _ => ConnectState::Failed,
        }
    }

    pub fn read(&mut self, id: ConnectionId, output: &mut [u8]) -> Option<usize> {
        let socket = self.sockets.get_mut(id)?;
        if socket.rx.is_empty() {
            let ended = socket.closed()
                || socket.ends & EOF != 0
                || u32::from(socket.shutdown) & SHUTDOWN_RCV != 0;
            return (!ended).then_some(0);
        }
        let n = read_buffer(&mut socket.rx, output);
        #[expect(clippy::cast_possible_truncation, reason = "at most RX_WINDOW bytes")]
        let consumed = n as u32;
        socket.consumed += consumed;
        self.dirty = true;
        Some(n)
    }

    pub fn write(&mut self, id: ConnectionId, bytes: &[u8]) -> Option<usize> {
        let socket = self.sockets.get_mut(id)?;
        let n = socket.space()?.min(bytes.len());
        if n != 0 {
            if !make_room(&mut socket.tx, n, TX_CAPACITY) {
                return None;
            }
            socket.tx.extend(&bytes[..n]);
            self.dirty = true;
        }
        Some(n)
    }

    pub fn status(&self, id: ConnectionId) -> ConnectionStatus {
        let socket = self.sockets.get(id);
        ConnectionStatus {
            readable: socket.is_some_and(|s| !s.rx.is_empty()),
            host_sending_ended: socket.is_none_or(|s| s.closed() || s.ends & EOF != 0),
            writable: socket.and_then(Socket::space) != Some(0),
        }
    }

    pub fn shutdown_sending(&mut self, id: ConnectionId) {
        self.shutdown(id, SHUTDOWN_SEND);
    }

    pub fn shutdown_receiving(&mut self, id: ConnectionId) {
        self.shutdown(id, SHUTDOWN_RCV);
    }

    pub fn close(&mut self, id: ConnectionId) {
        self.shutdown(id, SHUTDOWN_BOTH);
    }

    fn shutdown(&mut self, id: ConnectionId, flags: u32) {
        if let Some(s) = self.sockets.get_mut(id) {
            s.shutdown |= u16::try_from(flags).expect("two shutdown flags");
            self.dirty = true;
        }
    }

    pub fn is_closed(&self, id: ConnectionId) -> bool {
        self.sockets
            .get(id)
            .is_none_or(|s| s.closed() && s.rx.is_empty())
    }

    pub fn forget(&mut self, id: ConnectionId) {
        if let Some(socket) = self.sockets.get_mut(id) {
            socket.command = FORGET;
            self.dirty = true;
        }
    }

    /// Collect one queue's worth of completions and snapshot broker commands.
    /// Only the header of each completed slot is read here, exactly once.
    pub fn grant(&mut self) -> Option<&Batch> {
        if self.granted.is_some() || !self.pending() {
            return None;
        }
        self.dirty = false;
        let device = &mut self.device;
        let reset = device.collect_events();
        if reset {
            self.deferred_resets.clear();
            // Never authorize a previous transport's bytes on the new CID.
            for (_, s) in &mut self.sockets.entries {
                s.tx.clear();
                s.credit = 0;
                s.opening = false;
            }
        }
        device.reclaim_tx();
        let mut batch = Batch {
            cid: device.guest_cid,
            reset: u8::from(reset),
            transmit: u16::try_from(device.tx_buffers.free.len()).unwrap_or(0),
            ..Batch::default()
        };
        for (packet, slot) in batch.rx.iter_mut().zip(&mut self.slots) {
            let Some((buffer, written)) = device.rx_buffers.take_used(&mut device.rx) else {
                break;
            };
            *slot = buffer;
            packet.written = u16::try_from(written).unwrap_or(0);
            if written >= HEADER_SIZE {
                let src = device.rx_buffers.ptr(buffer, 0, HEADER_SIZE);
                // Safety: the returned slot holds a full header, copied to
                // private plain bytes. No references into DMA memory.
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        src,
                        packet.header.as_mut_bytes().as_mut_ptr(),
                        HEADER_SIZE,
                    );
                }
            }
            batch.received += 1;
        }
        for (row, (id, s)) in batch.rows.iter_mut().zip(&mut self.sockets.entries) {
            if s.command == FORGET {
                s.tx.clear();
                s.opening = false;
            } else if matches!(s.command, CONNECT | ACCEPT) {
                s.opening = true;
            }
            *row = Row {
                guest_port: id.guest_port,
                host_port: id.host_port,
                command: core::mem::take(&mut s.command),
                shutdown: s.shutdown,
                consumed: core::mem::take(&mut s.consumed),
                staged: u32::try_from(s.tx.len()).unwrap_or(0),
                ..Row::default()
            };
            batch.count += 1;
        }
        Some(self.granted.insert(batch))
    }

    /// Validate against the retained grant, never against IDs, lengths or
    /// available slots echoed back by the driver. In particular neither a
    /// later broker write nor a different connection can fund a data header.
    fn valid(&self, grant: &Batch, reply: &Batch) -> bool {
        if grant.count != reply.count
            || grant.received != reply.received
            || reply.transmit > grant.transmit
        {
            return false;
        }
        let mut allowances = [Allowance::default(); MAX_CONNECTIONS];
        for (i, (row, answer)) in grant.rows().iter().zip(reply.rows()).enumerate() {
            if answer.state > GONE
                || answer.ends & !(EOF | SEND_ENDED) != 0
                || answer.credit > TX_CAPACITY
            {
                return false;
            }
            let Some(socket) = self.sockets.get(row.id()) else {
                return false;
            };
            let allowance = &mut allowances[i];
            if row.command != FORGET && socket.state != REQUESTED && !socket.closed() {
                allowance.rx_room = RX_WINDOW as usize - socket.rx.len();
            }
            allowance.tx_remaining = row.staged;
            if socket.opening {
                allowance.opening = Some(if socket.outbound {
                    op::REQUEST
                } else {
                    op::RESPONSE
                });
            }
        }
        for (rx, answer) in grant.received().iter().zip(reply.received()) {
            if answer.action == DROP {
                continue;
            }
            let header = rx.header;
            if !rx.valid_for(grant.cid) {
                return false;
            }
            let id = header.connection();
            match answer.action {
                REQUEST if header.op == op::REQUEST => {}
                DELIVER if header.op == op::RW => {
                    let Some(i) = grant.rows().iter().position(|r| r.id() == id) else {
                        return false;
                    };
                    let room = &mut allowances[i].rx_room;
                    let Some(left) = room.checked_sub(header.len.get() as usize) else {
                        return false;
                    };
                    *room = left;
                }
                _ => return false,
            }
        }
        self.valid_transmit(grant, reply, &mut allowances)
    }

    fn valid_transmit(
        &self,
        grant: &Batch,
        reply: &Batch,
        allowances: &mut [Allowance; MAX_CONNECTIONS],
    ) -> bool {
        // RSTs can also answer unknown connections. Only a packet received
        // from the host, a broker connection or a previously deferred reset
        // authorizes its ports; an arbitrary port pair in a reply does not.
        let may_reset = |id| {
            self.deferred_resets.contains(&id)
                || grant.rows().iter().any(|row| row.id() == id)
                || grant
                    .received()
                    .iter()
                    .any(|rx| rx.valid_for(grant.cid) && rx.header.connection() == id)
        };
        if !reply.deferred().all(may_reset) {
            return false;
        }
        for header in reply.submitted() {
            if header.src_cid != grant.cid || header.dst_cid != HOST_CID || header.ty != TYPE_STREAM
            {
                return false;
            }
            let id = super::destination(*header);
            let len = header.len.get();
            let op = header.op.get();
            if op != op::RW && len != 0 {
                return false;
            }
            if op != op::SHUTDOWN && header.flags != 0 {
                return false;
            }
            if op == op::RST {
                if !may_reset(id) {
                    return false;
                }
                continue;
            }
            let Some(i) = grant.rows().iter().position(|r| r.id() == id) else {
                return false;
            };
            let allowance = &mut allowances[i];
            if grant.rows[i].command == FORGET {
                return false;
            }
            match op {
                op::REQUEST | op::RESPONSE if allowance.opening == Some(op) => {
                    allowance.opening = None;
                }
                op::RW
                    if allowance.opening.is_none()
                        && len != 0
                        && len as usize <= MAX_PAYLOAD
                        && len <= allowance.tx_remaining =>
                {
                    allowance.tx_remaining -= len;
                }
                op::CREDIT_UPDATE => {}
                op::SHUTDOWN if header.flags.get() & !u32::from(grant.rows[i].shutdown) == 0 => {
                    // A peer may have stopped receiving with staged data left,
                    // but no RW may follow our send shutdown in this batch.
                    if header.flags.get() & SHUTDOWN_SEND != 0 {
                        allowance.tx_remaining = 0;
                    }
                }
                _ => return false,
            }
        }
        true
    }

    /// Apply at most one reply per grant. On failure the endpoint must stop;
    /// the kernel keeps the device and all outstanding DMA slots alive.
    pub fn submit(&mut self, reply: &Batch) -> bool {
        let Some(grant) = self.granted.take() else {
            return false;
        };
        // A reset that arrived while ring 3 held the grant invalidates
        // every row, even if the device chose the same CID. Fail closed
        // rather than publishing old bytes on the new transport.
        if self.device.event.has_used() && self.device.collect_events() {
            return false;
        }
        if !self.valid(&grant, reply) {
            return false;
        }
        // Allocate only for an authorized batch and before committing any
        // RX or TX effects. Failure stops the endpoint without a partial batch.
        if !reply.submitted().is_empty() && self.device.tx_buffers.prepare().is_err() {
            return false;
        }
        self.deferred_resets.clear();
        self.deferred_resets.extend(reply.deferred());
        self.receive_slots(&grant, reply) && self.post_headers(reply) && self.publish(&grant, reply)
    }

    fn receive_slots(&mut self, grant: &Batch, reply: &Batch) -> bool {
        let device = &mut self.device;
        for (i, (packet, action)) in grant.received().iter().zip(reply.received()).enumerate() {
            let buffer = self.slots[i];
            // Local receive shutdown can race an outstanding grant. Repost
            // the slot as usual, but never make new data readable after EOF.
            if action.action == DELIVER
                && let Some(socket) = self.sockets.get_mut(packet.header.connection())
                && u32::from(socket.shutdown) & SHUTDOWN_RCV == 0
            {
                let n = packet.header.len.get() as usize;
                if !make_room(&mut socket.rx, n, RX_WINDOW) {
                    return false;
                }
                let src = device.rx_buffers.ptr(buffer, HEADER_SIZE, n);
                // Safety: `valid` bounded the payload by the clamped slot
                // length, and scratch is one buffer long. Never reread it.
                unsafe { core::ptr::copy_nonoverlapping(src, device.scratch.as_mut_ptr(), n) };
                socket.rx.extend(&device.scratch[..n]);
            }
            // Safety: this is our completed DMA slot. Clear its header before
            // reposting so an unwritten buffer cannot replay a packet.
            unsafe {
                device
                    .rx_buffers
                    .ptr(buffer, 0, HEADER_SIZE)
                    .write_bytes(0, HEADER_SIZE);
            }
            device
                .rx_buffers
                .post(&mut device.rx, buffer, BUFFER_SIZE, true);
        }
        if grant.received != 0 {
            device.transport.notify(&device.rx);
        }
        true
    }

    fn post_headers(&mut self, reply: &Batch) -> bool {
        let device = &mut self.device;
        for &header in reply.submitted() {
            let Some(buffer) = device.tx_buffers.free.pop() else {
                return false;
            };
            let id = super::destination(header);
            if header.op == op::RW {
                let Some(socket) = self.sockets.get_mut(id) else {
                    return false;
                };
                let n = header.len.get() as usize;
                let Some(payload) = socket.tx.make_contiguous().get(..n) else {
                    return false;
                };
                device.post(buffer, header, payload);
                socket.tx.drain(..n);
            } else {
                if matches!(header.op.get(), op::REQUEST | op::RESPONSE) {
                    let Some(socket) = self.sockets.get_mut(id) else {
                        return false;
                    };
                    socket.opening = false;
                } else if header.op == op::SHUTDOWN && header.flags.get() & SHUTDOWN_SEND != 0 {
                    let Some(socket) = self.sockets.get_mut(id) else {
                        return false;
                    };
                    // No later grant can authorize data after send shutdown.
                    socket.tx.clear();
                }
                device.post(buffer, header, &[]);
            }
        }
        if reply.transmit != 0 {
            device.transport.notify(&device.tx);
        }
        true
    }

    /// A broker decision made after the grant takes precedence over the
    /// corresponding stale status. Process retirements before new requests.
    fn publish(&mut self, grant: &Batch, reply: &Batch) -> bool {
        for (row, result) in grant.rows().iter().zip(reply.rows()) {
            let id = row.id();
            let Some(s) = self.sockets.get_mut(id) else {
                return false;
            };
            if row.command == FORGET || (s.state == REQUESTED && result.state == ABSENT) {
                self.sockets.remove(id);
                self.requests.retain(|&other| other != id);
            } else if s.command == KEEP && s.state != REQUESTED && !s.closed() {
                // Only the kernel creates a pending host request. An old ID
                // that the host requests again before the broker forgets it
                // cannot silently change ownership.
                s.state = if result.state == REQUESTED {
                    ABSENT
                } else {
                    result.state
                };
                s.ends = result.ends;
                s.credit = if s.opening { 0 } else { result.credit as usize };
                // A terminal connection keeps no authority to transmit.
                if s.closed() {
                    s.tx.clear();
                    s.opening = false;
                }
            }
        }
        for (packet, action) in grant.received().iter().zip(reply.received()) {
            if action.action == REQUEST {
                let id = packet.header.connection();
                if self.sockets.get(id).is_some() {
                    continue;
                }
                if !self.sockets.insert(
                    id,
                    Socket {
                        state: REQUESTED,
                        ..Socket::default()
                    },
                ) {
                    return false;
                }
                self.requests.push_back(id);
            }
        }
        true
    }
}
