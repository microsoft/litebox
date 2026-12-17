// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Virtio socket device (device type 19): QEMU's `vhost-vsock-pci`, e.g.:
//!
//! ```text
//! -device vhost-vsock-pci,guest-cid=3,disable-legacy=on
//! ```
//!
//! or Cloud Hypervisor's `--vsock cid=3,socket=<path>`.
//!
//! The kernel owns the three hardware queues and all payloads. The ring-3
//! driver tracks stream state and credit using only [`Batch`] snapshots.
//! The broker accepts incoming requests, opens connections, and owns timeouts.

pub mod queues;

use super::Error;
use super::buffers::Buffers;
use super::pci::PciTransport;
use super::queue::VirtQueue;
use crate::devices::{ConnectionId, ConnectionStatus};
use crate::dma::Hal;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;
use zerocopy::byteorder::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, FromZeros as _, Immutable, IntoBytes, KnownLayout, Unaligned};

const DEVICE_TYPE: u16 = 19;
const RX_QUEUE: u16 = 0;
const TX_QUEUE: u16 = 1;
const EVENT_QUEUE: u16 = 2;

/// `virtio_vsock_hdr`.
const HEADER_SIZE: usize = 44;
/// The most payload a buffer holds; vhost splits longer host writes.
const MAX_PAYLOAD: usize = 4096;
const BUFFER_SIZE: usize = HEADER_SIZE + MAX_PAYLOAD;
const RX_BUFFERS: u16 = 16;
const TX_BUFFERS: u16 = 16;
/// `virtio_vsock_event`: `le32 id`.
const EVENT_SIZE: usize = 4;
const EVENT_BUFFERS: u16 = 4;

/// `VMADDR_CID_HOST`: the only peer.
const HOST_CID: u64 = 2;
/// `VIRTIO_VSOCK_TYPE_STREAM`.
const TYPE_STREAM: u16 = 1;
/// `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET`.
const EVENT_TRANSPORT_RESET: u32 = 0;
/// Reads of the guest CID, each within one configuration generation, before
/// giving up.
const CONFIG_READS: usize = 8;

/// Connections, requested by either end, live, or gone but not yet
/// forgotten, at once:
/// what bounds the memory the host can make the driver hold (each has up to
/// one receive window of unread data).
pub const MAX_CONNECTIONS: usize = 32;

/// Of [`MAX_CONNECTIONS`], those the user asked for (connecting, live, or
/// gone but not yet forgotten), at once: the rest are kept for the host's
/// requests.
pub const MAX_USER_CONNECTIONS: usize = MAX_CONNECTIONS / 2;

/// `VIRTIO_VSOCK_OP_*`.
mod op {
    pub const REQUEST: u16 = 1;
    pub const RESPONSE: u16 = 2;
    pub const RST: u16 = 3;
    pub const SHUTDOWN: u16 = 4;
    pub const RW: u16 = 5;
    pub const CREDIT_UPDATE: u16 = 6;
    pub const CREDIT_REQUEST: u16 = 7;
}

/// `VIRTIO_VSOCK_SHUTDOWN_RCV`: the sender will receive no more.
const SHUTDOWN_RCV: u32 = 1;
/// `VIRTIO_VSOCK_SHUTDOWN_SEND`: the sender will send no more.
const SHUTDOWN_SEND: u32 = 2;
const SHUTDOWN_BOTH: u32 = SHUTDOWN_RCV | SHUTDOWN_SEND;

/// RSTs for packets on no connection (and refused requests beyond
/// [`MAX_CONNECTIONS`]) waiting for a transmit buffer; more are dropped.
const MAX_RESETS: usize = 8;
/// RSTs waiting for a transmit buffer in all: those of connections the
/// driver ends, beyond [`MAX_RESETS`]; past it, the oldest is dropped.
const MAX_QUEUED_RESETS: usize = MAX_RESETS + MAX_CONNECTIONS;

/// `virtio_vsock_hdr`, laid out as in a packet: little-endian, unpadded.
#[repr(C)]
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    FromBytes,
    IntoBytes,
    Immutable,
    KnownLayout,
    Unaligned,
)]
struct Header {
    src_cid: U64,
    dst_cid: U64,
    src_port: U32,
    dst_port: U32,
    /// The payload's length.
    len: U32,
    ty: U16,
    op: U16,
    flags: U32,
    /// The sender's receive buffer.
    buf_alloc: U32,
    /// The bytes the sender's reader consumed, ever (wrapping).
    fwd_cnt: U32,
}

const _: () = assert!(size_of::<Header>() == HEADER_SIZE);

impl Header {
    /// The connection a packet from the host is on.
    fn connection(&self) -> ConnectionId {
        ConnectionId {
            guest_port: self.dst_port.get(),
            host_port: self.src_port.get(),
        }
    }
}

/// The host's end of a connection.
struct Peer {
    buf_alloc: u32,
    fwd_cnt: u32,
    /// `SHUTDOWN_*` flags it sent.
    shutdown: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Requested by the host; the user has yet to accept or refuse it.
    Requested,
    /// Requested by the user; the host has yet to answer.
    Connecting,
    Live,
    /// Reset by either end, shut down both ways, or lost to a transport
    /// reset: nothing more is sent or received on it. Its data can still be
    /// read until the user forgets it.
    Gone,
}

/// Control packets for a connection, waiting for a transmit buffer.
#[derive(Default)]
struct Pending {
    /// The packet that opens the connection: a `REQUEST` if it is
    /// connecting, else a `RESPONSE`.
    opening: bool,
    credit_update: bool,
    /// A `SHUTDOWN` with [`Connection::shutdown`]'s flags.
    shutdown: bool,
}

struct Connection {
    phase: Phase,
    /// The user asked for it (it began [`Phase::Connecting`]).
    by_user: bool,
    peer: Peer,
    /// `SHUTDOWN_*` flags this end sent, or is to send.
    shutdown: u32,
    // Protocol tests emulate the kernel's payload storage.
    #[cfg(test)]
    rx: VecDeque<u8>,
    /// Bytes delivered to the kernel but not yet consumed.
    unread: usize,
    /// Bytes read, ever (wrapping).
    fwd_cnt: u32,
    /// The `fwd_cnt` the peer last got.
    reported_fwd_cnt: u32,
    /// Bytes sent, ever (wrapping).
    tx_cnt: u32,
    pending: Pending,
}

impl Connection {
    fn new(phase: Phase, peer: Peer, pending: Pending) -> Self {
        Self {
            phase,
            by_user: phase == Phase::Connecting,
            peer,
            shutdown: 0,
            #[cfg(test)]
            rx: VecDeque::new(),
            unread: 0,
            fwd_cnt: 0,
            reported_fwd_cnt: 0,
            tx_cnt: 0,
            pending,
        }
    }
}

/// Grow a byte queue geometrically without exceeding its direction's limit.
fn make_room(queue: &mut VecDeque<u8>, len: usize, limit: u32) -> bool {
    let max = limit as usize;
    let needed = queue.len() + len;
    needed <= max
        && (needed <= queue.capacity()
            || queue
                .try_reserve_exact(needed.max(2 * queue.capacity()).min(max) - queue.len())
                .is_ok())
}

/// Copy a prefix in at most two slices, without rotating a wrapped queue.
fn read_buffer(rx: &mut VecDeque<u8>, output: &mut [u8]) -> usize {
    let len = output.len().min(rx.len());
    let (front, back) = rx.as_slices();
    let split = front.len().min(len);
    output[..split].copy_from_slice(&front[..split]);
    output[split..len].copy_from_slice(&back[..len - split]);
    rx.drain(..len);
    len
}

/// The connections' protocol: packets in, packets out. Its user accepts or
/// refuses requests, connects to the host, reads and writes stream data, and
/// ends connections; the transport sends what [`Self::next_control`] and
/// [`Self::data_header`] give it.
struct Stream {
    guest_cid: u64,
    /// At most [`MAX_CONNECTIONS`].
    connections: BTreeMap<ConnectionId, Connection>,
    /// Requested connections the user has not taken, oldest first.
    requests: VecDeque<ConnectionId>,
    /// RSTs waiting for a transmit buffer, oldest first; at most
    /// [`MAX_QUEUED_RESETS`].
    resets: VecDeque<Header>,
}

impl Stream {
    fn new(guest_cid: u64) -> Self {
        Self {
            guest_cid,
            connections: BTreeMap::new(),
            requests: VecDeque::new(),
            resets: VecDeque::new(),
        }
    }

    fn header(&self, op: u16, id: ConnectionId) -> Header {
        Header {
            src_cid: self.guest_cid.into(),
            dst_cid: HOST_CID.into(),
            src_port: id.guest_port.into(),
            dst_port: id.host_port.into(),
            ty: TYPE_STREAM.into(),
            op: op.into(),
            buf_alloc: RX_WINDOW.into(),
            ..Header::default()
        }
    }

    /// The live connection `id`, if any.
    fn live(&mut self, id: ConnectionId) -> Option<&mut Connection> {
        self.connections
            .get_mut(&id)
            .filter(|connection| connection.phase == Phase::Live)
    }

    /// Whether the kernel should deliver the payload from this RX slot.
    fn receive_header(&mut self, header: Header, available: usize) -> bool {
        if header.ty != TYPE_STREAM
            || header.dst_cid != self.guest_cid
            || header.src_cid != HOST_CID
        {
            return false;
        }
        let id = header.connection();
        let phase = self.connections.get(&id).map(|connection| connection.phase);
        let payload = usize::try_from(header.len.get())
            .ok()
            .filter(|&len| len <= available);
        match (phase, payload) {
            (Some(Phase::Live), Some(len)) => return self.receive_on_connection(id, &header, len),
            // Never answered, even if malformed.
            (Some(Phase::Live | Phase::Requested | Phase::Connecting), _)
                if header.op == op::RST =>
            {
                self.lose(id);
            }
            (Some(Phase::Connecting), Some(_)) => self.receive_answer(id, &header),
            // Malformed, or out of order (before the response, the host
            // sends nothing but an RST).
            (Some(Phase::Live | Phase::Requested | Phase::Connecting), _) => self.reset(id),
            (None | Some(Phase::Gone), Some(_)) => self.receive_other(&header),
            (None | Some(Phase::Gone), None) => {}
        }
        false
    }

    fn receive_on_connection(&mut self, id: ConnectionId, header: &Header, len: usize) -> bool {
        let Some(connection) = self.live(id) else {
            return false;
        };
        let peer = &mut connection.peer;
        peer.buf_alloc = header.buf_alloc.get();
        peer.fwd_cnt = header.fwd_cnt.get();
        match header.op.get() {
            op::RW => {
                // Data after this end shut down receiving (or closed) was
                // sent before the peer knew: dropped, not a violation.
                if peer.shutdown & SHUTDOWN_SEND != 0 {
                    self.reset(id);
                } else if connection.shutdown & SHUTDOWN_RCV == 0 {
                    if len <= RX_WINDOW as usize - connection.unread {
                        connection.unread += len;
                        return true;
                    } else {
                        self.reset(id);
                    }
                }
            }
            op::CREDIT_UPDATE => {}
            op::CREDIT_REQUEST => connection.pending.credit_update = true,
            op::SHUTDOWN => {
                peer.shutdown |= header.flags.get() & SHUTDOWN_BOTH;
                // As Linux does, so the host's close completes promptly.
                if peer.shutdown == SHUTDOWN_BOTH {
                    self.reset(id);
                }
            }
            op::RST => self.lose(id),
            // A repeated request, a response to a request never sent, or an
            // unknown operation.
            _ => self.reset(id),
        }
        false
    }

    /// The host's answer to connection `id`, which the user requested: its
    /// response makes it live, and its RST refuses it; anything else, or a
    /// response to a request not yet sent, resets it, as Linux does.
    fn receive_answer(&mut self, id: ConnectionId, header: &Header) {
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        match header.op.get() {
            op::RESPONSE if !connection.pending.opening => {
                connection.phase = Phase::Live;
                connection.peer.buf_alloc = header.buf_alloc.get();
                connection.peer.fwd_cnt = header.fwd_cnt.get();
            }
            op::RST => self.lose(id),
            _ => self.reset(id),
        }
    }

    /// A packet on no connection, or a gone one.
    fn receive_other(&mut self, header: &Header) {
        let id = header.connection();
        match header.op.get() {
            op::RST => {}
            op::REQUEST
                if !self.connections.contains_key(&id)
                    && self.connections.len() < MAX_CONNECTIONS =>
            {
                let peer = Peer {
                    buf_alloc: header.buf_alloc.get(),
                    fwd_cnt: header.fwd_cnt.get(),
                    shutdown: 0,
                };
                // The host gave up on an earlier connection with these ports:
                // an RST still queued for it would end this one.
                self.resets.retain(|reset| {
                    (reset.src_port.get(), reset.dst_port.get()) != (id.guest_port, id.host_port)
                });
                self.connections.insert(
                    id,
                    Connection::new(Phase::Requested, peer, Pending::default()),
                );
                self.requests.push_back(id);
            }
            _ => {
                if self.resets.len() < MAX_RESETS {
                    self.resets.push_back(self.header(op::RST, id));
                }
            }
        }
    }

    /// The connection is gone without an RST from this end; one not yet live
    /// is forgotten.
    fn lose(&mut self, id: ConnectionId) {
        let Some(connection) = self.connections.get_mut(&id) else {
            return;
        };
        match connection.phase {
            Phase::Requested | Phase::Connecting => self.remove(id),
            Phase::Live => {
                connection.phase = Phase::Gone;
                connection.pending = Pending::default();
            }
            Phase::Gone => {}
        }
    }

    /// Removes connection `id`, and the request for it, if any.
    fn remove(&mut self, id: ConnectionId) {
        self.connections.remove(&id);
        self.requests.retain(|request| *request != id);
    }

    /// Resets the connection, unless it is gone: data already received can
    /// still be read.
    fn reset(&mut self, id: ConnectionId) {
        let Some(connection) = self.connections.get(&id) else {
            return;
        };
        if connection.phase == Phase::Gone {
            return;
        }
        self.lose(id);
        if self.resets.len() >= MAX_QUEUED_RESETS {
            self.resets.pop_front();
        }
        self.resets.push_back(self.header(op::RST, id));
    }

    /// The device reset its transport: every connection is gone, and the
    /// guest's CID may have changed.
    fn transport_reset(&mut self, guest_cid: u64) {
        self.guest_cid = guest_cid;
        let ids: Vec<_> = self.connections.keys().copied().collect();
        for id in ids {
            self.lose(id);
        }
        self.resets.clear();
    }

    /// The next requested connection for the user to [`Self::accept`] or
    /// refuse by forgetting it.
    fn take_request(&mut self) -> Option<ConnectionId> {
        self.requests.pop_front()
    }

    /// Accepts a requested connection; false if it is not one (e.g., the
    /// host gave up on it).
    fn accept(&mut self, id: ConnectionId) -> bool {
        let Some(connection) = self
            .connections
            .get_mut(&id)
            .filter(|connection| connection.phase == Phase::Requested)
        else {
            return false;
        };
        connection.phase = Phase::Live;
        connection.pending.opening = true;
        self.requests.retain(|request| *request != id);
        true
    }

    /// Asks the host for connection `id`; false if it is in use, or
    /// [`MAX_CONNECTIONS`] exist, or [`MAX_USER_CONNECTIONS`] the user asked
    /// for.
    fn connect(&mut self, id: ConnectionId) -> bool {
        let by_user = self
            .connections
            .values()
            .filter(|connection| connection.by_user)
            .count();
        if self.connections.contains_key(&id)
            || self.connections.len() >= MAX_CONNECTIONS
            || by_user >= MAX_USER_CONNECTIONS
        {
            return false;
        }
        // The host's credit comes with its response.
        let peer = Peer {
            buf_alloc: 0,
            fwd_cnt: 0,
            shutdown: 0,
        };
        let pending = Pending {
            opening: true,
            ..Pending::default()
        };
        self.connections
            .insert(id, Connection::new(Phase::Connecting, peer, pending));
        true
    }

    /// A packet on connection `id`, live or connecting, carrying the reader's
    /// progress.
    fn connection_header(&mut self, id: ConnectionId, op: u16, len: u32) -> Option<Header> {
        let header = self.header(op, id);
        let connection = self
            .connections
            .get_mut(&id)
            .filter(|connection| matches!(connection.phase, Phase::Live | Phase::Connecting))?;
        connection.reported_fwd_cnt = connection.fwd_cnt;
        connection.pending.credit_update = false;
        Some(Header {
            len: len.into(),
            fwd_cnt: connection.fwd_cnt.into(),
            ..header
        })
    }

    /// The next control packet to send, if any.
    fn next_control(&mut self) -> Option<Header> {
        // RSTs first: their connections are no longer in the table.
        if let Some(reset) = self.resets.pop_front() {
            return Some(reset);
        }
        let (id, op, flags) = self.connections.iter_mut().find_map(|(id, connection)| {
            if !matches!(connection.phase, Phase::Live | Phase::Connecting) {
                return None;
            }
            let pending = &mut connection.pending;
            // The opening packet first: nothing else may precede it.
            if core::mem::take(&mut pending.opening) {
                let op = if connection.phase == Phase::Connecting {
                    op::REQUEST
                } else {
                    op::RESPONSE
                };
                Some((*id, op, 0))
            } else if pending.credit_update {
                Some((*id, op::CREDIT_UPDATE, 0))
            } else if core::mem::take(&mut pending.shutdown) {
                Some((*id, op::SHUTDOWN, connection.shutdown))
            } else {
                None
            }
        })?;
        let header = self.connection_header(id, op, 0)?;
        Some(Header {
            flags: flags.into(),
            ..header
        })
    }

    /// How much data the peer takes now on connection `id`; `None` if it
    /// takes no more (no live connection, the peer receives no more, or this
    /// end shut down sending).
    fn send_budget(&self, id: ConnectionId) -> Option<usize> {
        let connection = self
            .connections
            .get(&id)
            .filter(|connection| connection.phase == Phase::Live)?;
        if connection.peer.shutdown & SHUTDOWN_RCV != 0 || connection.shutdown & SHUTDOWN_SEND != 0
        {
            return None;
        }
        if connection.pending.opening {
            // Data must follow the response.
            return Some(0);
        }
        // Zero if the peer's numbers are bogus.
        let in_flight = connection.tx_cnt.wrapping_sub(connection.peer.fwd_cnt);
        Some(connection.peer.buf_alloc.saturating_sub(in_flight) as usize)
    }

    /// The header of `len` bytes of data on connection `id`, which
    /// [`Self::send_budget`] allowed.
    fn data_header(&mut self, id: ConnectionId, len: usize) -> Option<Header> {
        if self.send_budget(id)? < len {
            return None;
        }
        let len = u32::try_from(len).ok()?;
        let header = self.connection_header(id, op::RW, len)?;
        let connection = self.live(id)?;
        connection.tx_cnt = connection.tx_cnt.wrapping_add(len);
        Some(header)
    }

    fn consume(connection: &mut Connection, len: usize) {
        connection.unread -= len;
        #[expect(clippy::cast_possible_truncation, reason = "at most RX_WINDOW bytes")]
        let consumed = len as u32;
        connection.fwd_cnt = connection.fwd_cnt.wrapping_add(consumed);
        let unreported = connection.fwd_cnt.wrapping_sub(connection.reported_fwd_cnt);
        // Also once emptied, as Linux does (`SO_RCVLOWAT`): a sender may cap
        // what it has in flight below `RX_WINDOW` (Linux caps it at its own
        // buffer size, e.g., `SO_VM_SOCKETS_BUFFER_SIZE`), and then waits
        // for an update before half of it is read.
        if connection.phase == Phase::Live
            && (unreported >= RX_WINDOW / 2 || (connection.unread == 0 && unreported != 0))
        {
            connection.pending.credit_update = true;
        }
    }

    /// What reads and writes on connection `id` would do now; `tx_free` is
    /// whether a transmit buffer is free.
    fn status(&self, id: ConnectionId, tx_free: bool) -> ConnectionStatus {
        let writable = self
            .send_budget(id)
            .is_none_or(|budget| budget > 0 && tx_free);
        let Some(connection) = self.connections.get(&id) else {
            return ConnectionStatus {
                readable: false,
                host_sending_ended: true,
                writable,
            };
        };
        ConnectionStatus {
            readable: connection.unread != 0,
            host_sending_ended: connection.phase == Phase::Gone
                || connection.peer.shutdown & SHUTDOWN_SEND != 0,
            writable,
        }
    }

    /// Shuts down this end's `flags` (`SHUTDOWN_*`) of live connection `id`,
    /// with a `SHUTDOWN` after what was sent.
    fn shut_down(&mut self, id: ConnectionId, flags: u32) {
        if let Some(connection) = self.live(id)
            && connection.shutdown | flags != connection.shutdown
        {
            connection.shutdown |= flags;
            connection.pending.shutdown = true;
        }
    }

    /// Ends connection `id`: resets it unless it is gone, or the host never
    /// heard of it (its `REQUEST` is still to be sent), and forgets it.
    fn forget(&mut self, id: ConnectionId) {
        let unheard = self.connections.get(&id).is_some_and(|connection| {
            connection.phase == Phase::Connecting && connection.pending.opening
        });
        if !unheard {
            self.reset(id);
        }
        self.remove(id);
    }
}

struct Hardware {
    guest_cid: u64,
    transport: PciTransport,
    rx: ManuallyDrop<VirtQueue>,
    rx_buffers: ManuallyDrop<Buffers>,
    tx: ManuallyDrop<VirtQueue>,
    tx_buffers: ManuallyDrop<Buffers>,
    event: ManuallyDrop<VirtQueue>,
    event_buffers: ManuallyDrop<Buffers>,
    /// A received packet, copied out of DMA memory.
    scratch: Vec<u8>,
}

impl Hardware {
    fn bring_up(hal: &'static dyn Hal, transport: PciTransport) -> Result<Self, Error> {
        transport.init(0)?;
        let setup = || -> Result<_, Error> {
            let guest_cid = guest_cid(&transport)?;
            let rx = transport.setup_queue(hal, RX_QUEUE, RX_BUFFERS)?;
            let tx = transport.setup_queue(hal, TX_QUEUE, TX_BUFFERS)?;
            let event = transport.setup_queue(hal, EVENT_QUEUE, EVENT_BUFFERS)?;
            let rx_buffers = Buffers::new(hal, &rx, RX_BUFFERS, BUFFER_SIZE)?;
            let tx_buffers = Buffers::deferred(hal, &tx, TX_BUFFERS, BUFFER_SIZE);
            let event_buffers = Buffers::new(hal, &event, EVENT_BUFFERS, EVENT_SIZE)?;
            Ok((
                guest_cid,
                rx,
                rx_buffers,
                tx,
                tx_buffers,
                event,
                event_buffers,
            ))
        };
        let (guest_cid, mut rx, mut rx_buffers, tx, tx_buffers, mut event, mut event_buffers) =
            setup().inspect_err(|_| transport.fail())?;
        while let Some(buffer) = rx_buffers.free.pop() {
            rx_buffers.post(&mut rx, buffer, BUFFER_SIZE, true);
        }
        while let Some(buffer) = event_buffers.free.pop() {
            event_buffers.post(&mut event, buffer, EVENT_SIZE, true);
        }
        transport.start();
        transport.notify(&rx);
        transport.notify(&event);
        Ok(Self {
            transport,
            rx: ManuallyDrop::new(rx),
            rx_buffers: ManuallyDrop::new(rx_buffers),
            tx: ManuallyDrop::new(tx),
            tx_buffers: ManuallyDrop::new(tx_buffers),
            event: ManuallyDrop::new(event),
            event_buffers: ManuallyDrop::new(event_buffers),
            guest_cid,
            scratch: vec![0; BUFFER_SIZE],
        })
    }

    fn pending(&self) -> bool {
        self.rx.has_used() || self.tx.has_used() || self.event.has_used()
    }

    fn reclaim_tx(&mut self) {
        while let Some((buffer, _)) = self.tx_buffers.take_used(&mut self.tx) {
            self.tx_buffers.free.push(buffer);
        }
    }

    /// Collect event buffers and report a reset even if the CID did not change.
    fn collect_events(&mut self) -> bool {
        let mut transport_reset = false;
        let taken = self.event_buffers.recycle_used(
            &mut self.event,
            usize::from(EVENT_BUFFERS),
            EVENT_SIZE,
            |buffers, buffer, len| {
                if len < EVENT_SIZE {
                    return;
                }
                let mut id = [0u8; EVENT_SIZE];
                let source = buffers.ptr(buffer, 0, EVENT_SIZE);
                // Safety: the device returned the buffer; `EVENT_SIZE` bytes
                // are in it, copied into a local.
                unsafe { core::ptr::copy_nonoverlapping(source, id.as_mut_ptr(), EVENT_SIZE) };
                transport_reset |= u32::from_le_bytes(id) == EVENT_TRANSPORT_RESET;
            },
        );
        if taken != 0 {
            self.transport.notify(&self.event);
        }
        // Once however many the device reported.
        if transport_reset {
            if let Ok(cid) = guest_cid(&self.transport) {
                self.guest_cid = cid;
            } else {
                litebox_util_log::warn!("vsock transport reset to an invalid guest CID");
            }
        }
        transport_reset
    }

    /// Lends a free transmit buffer, holding `header` and `payload`, to the
    /// device.
    fn post(&mut self, buffer: u16, header: Header, payload: &[u8]) {
        let len = HEADER_SIZE + payload.len();
        let destination = self.tx_buffers.ptr(buffer, 0, len);
        // Safety: a free buffer, which the device does not access; `len`
        // bytes of it.
        unsafe {
            core::ptr::copy_nonoverlapping(header.as_bytes().as_ptr(), destination, HEADER_SIZE);
            core::ptr::copy_nonoverlapping(
                payload.as_ptr(),
                destination.add(HEADER_SIZE),
                payload.len(),
            );
        }
        self.tx_buffers.post(&mut self.tx, buffer, len, false);
    }
}

impl Drop for Hardware {
    fn drop(&mut self) {
        if self.transport.reset().is_err() {
            return;
        }
        // Safety: dropped once, here; after the reset, the device accesses
        // none of them.
        unsafe {
            ManuallyDrop::drop(&mut self.rx);
            ManuallyDrop::drop(&mut self.rx_buffers);
            ManuallyDrop::drop(&mut self.tx);
            ManuallyDrop::drop(&mut self.tx_buffers);
            ManuallyDrop::drop(&mut self.event);
            ManuallyDrop::drop(&mut self.event_buffers);
        }
    }
}

/// The device configuration: `le64 guest_cid`, which must be a guest's
/// (3 through `u32::MAX - 1`), read within one configuration generation; an
/// error if no read in [`CONFIG_READS`] is.
fn guest_cid(transport: &PciTransport) -> Result<u64, Error> {
    let bad = Error::BadStructure("device");
    let config = transport.device_config().ok_or(bad)?;
    if config.len() < 8 {
        return Err(bad);
    }
    let cid = (0..CONFIG_READS)
        .find_map(|_| {
            let generation = transport.config_generation();
            let cid = u64::from(config.read_u32(0)) | u64::from(config.read_u32(4)) << 32;
            (transport.config_generation() == generation).then_some(cid)
        })
        .ok_or(bad)?;
    if (3..u64::from(u32::MAX)).contains(&cid) {
        Ok(cid)
    } else {
        Err(bad)
    }
}

/// Allow two full batches in flight while the driver returns RX credit.
const RX_WINDOW: u32 = 128 * 1024;
/// Independent per-connection cap on broker writes awaiting TX submission.
const TX_CAPACITY: u32 = 64 * 1024;

// Wire values. Only the kernel issues commands, the driver returns states.
const KEEP: u16 = 0;
const CONNECT: u16 = 1;
const ACCEPT: u16 = 2;
const FORGET: u16 = 3;

const ABSENT: u16 = 0;
const REQUESTED: u16 = 1;
const CONNECTING: u16 = 2;
const LIVE: u16 = 3;
const GONE: u16 = 4;
const EOF: u16 = 1;
const SEND_ENDED: u16 = 2;

const DROP: u16 = 0;
const REQUEST: u16 = 1;
const DELIVER: u16 = 2;

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, KnownLayout, Immutable)]
#[repr(C)]
struct Incoming {
    header: Header,
    written: u16,
    action: u16,
}

impl Incoming {
    fn valid_for(&self, cid: u64) -> bool {
        self.header.src_cid == HOST_CID
            && self.header.dst_cid == cid
            && self.header.ty == TYPE_STREAM
            && usize::from(self.written)
                .checked_sub(HEADER_SIZE)
                .is_some_and(|room| self.header.len.get() as usize <= room)
    }
}

fn destination(header: Header) -> ConnectionId {
    ConnectionId {
        guest_port: header.src_port.get(),
        host_port: header.dst_port.get(),
    }
}

#[derive(Clone, Copy, Default, FromBytes, IntoBytes, KnownLayout, Immutable)]
#[repr(C)]
struct Row {
    guest_port: u32,
    host_port: u32,
    command: u16,
    shutdown: u16,
    consumed: u32,
    staged: u32,
    // Driver's answer. Credit is the remaining send budget, before
    // subtracting any staged data that wasn't posted in this exchange.
    state: u16,
    ends: u16,
    credit: u32,
}

impl Row {
    fn id(&self) -> ConnectionId {
        ConnectionId {
            guest_port: self.guest_port,
            host_port: self.host_port,
        }
    }
}

/// One fixed-size request or reply. The kernel retains its original copy;
/// only the actions, statuses and submitted TX headers are taken from a reply.
#[derive(Clone, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct Batch {
    cid: u64,
    reset: u8,
    deferred: u8,
    count: u16,
    received: u16,
    /// Available descriptors in a grant; headers submitted in a reply.
    transmit: u16,
    rows: [Row; MAX_CONNECTIONS],
    rx: [Incoming; RX_BUFFERS as usize],
    tx: [Header; TX_BUFFERS as usize],
    // A reset may outlive the connection or packet that authorized it
    // while the transmit queue is full. Carry only those port pairs forward.
    resets: [[u32; 2]; MAX_QUEUED_RESETS],
}

impl Default for Batch {
    fn default() -> Self {
        Self::new_zeroed()
    }
}

impl Batch {
    /// Decode a private snapshot before indexing any array.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let batch = Self::read_from_bytes(bytes).ok()?;
        (usize::from(batch.count) <= batch.rows.len()
            && usize::from(batch.received) <= batch.rx.len()
            && usize::from(batch.transmit) <= batch.tx.len()
            && usize::from(batch.deferred) <= batch.resets.len())
        .then_some(batch)
    }

    pub fn bytes(&self) -> &[u8] {
        self.as_bytes()
    }

    fn rows(&self) -> &[Row] {
        &self.rows[..usize::from(self.count)]
    }

    fn received(&self) -> &[Incoming] {
        &self.rx[..usize::from(self.received)]
    }

    fn deferred(&self) -> impl Iterator<Item = ConnectionId> + '_ {
        self.resets
            .iter()
            .take(usize::from(self.deferred))
            .map(|&[guest_port, host_port]| ConnectionId {
                guest_port,
                host_port,
            })
    }

    fn submitted(&self) -> &[Header] {
        &self.tx[..usize::from(self.transmit)]
    }
}

/// The ring-3 stream driver. Receive credit counts bytes held in the kernel.
#[derive(Default)]
pub struct Driver {
    stream: Option<Stream>,
    /// Next row to offer TX space, so a busy writer cannot starve the rest.
    next: usize,
}

impl Driver {
    /// Process a kernel grant in place. Control packets precede new writes;
    /// a send shutdown must follow *all* bytes already accepted by the broker.
    pub fn process(&mut self, batch: &mut Batch) {
        let stream = self.stream.get_or_insert_with(|| Stream::new(batch.cid));
        if batch.reset != 0 {
            stream.transport_reset(batch.cid);
        }
        // The kernel retains refused connections until FORGET, even after
        // the stream has dropped them. Count free slots from the grant.
        let mut free = MAX_CONNECTIONS;
        for row in batch.rows() {
            let id = row.id();
            match row.command {
                CONNECT => {
                    stream.connect(id);
                }
                ACCEPT => {
                    stream.accept(id);
                }
                FORGET => {
                    stream.forget(id);
                    continue;
                }
                _ => {}
            }
            free -= 1;
            if let Some(c) = stream.connections.get_mut(&id) {
                Stream::consume(c, (row.consumed as usize).min(c.unread));
            }
            if u32::from(row.shutdown) & SHUTDOWN_RCV != 0 {
                stream.shut_down(id, SHUTDOWN_RCV);
            }
        }
        let rx = &mut batch.rx[..usize::from(batch.received)];
        for packet in &mut *rx {
            if let Some(room) = usize::from(packet.written).checked_sub(HEADER_SIZE)
                && stream.receive_header(packet.header, room)
            {
                packet.action = DELIVER;
            }
        }
        while let Some(id) = stream.take_request() {
            if free == 0 {
                stream.forget(id);
                continue;
            }
            if let Some(packet) = rx.iter_mut().find(|p| {
                p.valid_for(batch.cid) && p.header.op == op::REQUEST && p.header.connection() == id
            }) {
                packet.action = REQUEST;
                free -= 1;
            }
        }
        let slots = batch.transmit;
        let mut posted = 0u16;
        let rows = &mut batch.rows[..usize::from(batch.count)];
        let post_controls = |stream: &mut Stream, posted: &mut u16, tx: &mut [Header]| {
            while *posted < slots {
                let Some(header) = stream.next_control() else {
                    break;
                };
                tx[usize::from(*posted)] = header;
                *posted += 1;
            }
        };
        post_controls(stream, &mut posted, &mut batch.tx);
        let start = self.next;
        for offset in 0..rows.len() {
            let i = (start + offset) % rows.len();
            let row = &rows[i];
            let id = row.id();
            let mut remaining = row.staged as usize;
            while posted < slots && remaining != 0 {
                let n = remaining
                    .min(MAX_PAYLOAD)
                    .min(stream.send_budget(id).unwrap_or(0));
                if n == 0 {
                    break;
                }
                let Some(header) = stream.data_header(id, n) else {
                    break;
                };
                batch.tx[usize::from(posted)] = header;
                posted += 1;
                remaining -= n;
                self.next = i + 1;
            }
            if (remaining == 0 || stream.send_budget(id).is_none())
                && u32::from(row.shutdown) & SHUTDOWN_SEND != 0
            {
                stream.shut_down(id, u32::from(row.shutdown));
            }
        }
        post_controls(stream, &mut posted, &mut batch.tx);
        batch.transmit = posted;
        batch.deferred = 0;
        for (slot, reset) in batch.resets.iter_mut().zip(&stream.resets) {
            let id = destination(*reset);
            *slot = [id.guest_port, id.host_port];
            batch.deferred += 1;
        }
        for row in rows {
            let id = row.id();
            row.state = match stream.connections.get(&id).map(|c| c.phase) {
                None => ABSENT,
                Some(Phase::Requested) => REQUESTED,
                Some(Phase::Connecting) => CONNECTING,
                Some(Phase::Live) => LIVE,
                Some(Phase::Gone) => GONE,
            };
            let status = stream.status(id, true);
            row.ends = if status.host_sending_ended { EOF } else { 0 };
            match stream.send_budget(id) {
                None => row.ends |= SEND_ENDED,
                Some(budget) => {
                    row.credit = u32::try_from(budget).unwrap_or(u32::MAX).min(TX_CAPACITY);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
