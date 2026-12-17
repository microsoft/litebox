// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The metadata-only interface between a kernel-owned vsock queue pair and
//! its ring-3 stream driver. The device has a third queue for reset events.
//! A batch names RX slots and connections by their position in one outstanding
//! grant. No address, DMA mapping or stream payload crosses this interface.

use super::{
    ConnectionId, Header, MAX_CONNECTIONS, MAX_PAYLOAD, MAX_QUEUED_RESETS, Phase, RX_BUFFERS,
    SHUTDOWN_RCV, SHUTDOWN_SEND, TX_BUFFERS, op,
};
use zerocopy::{FromBytes, FromZeros as _, Immutable, IntoBytes, KnownLayout};

pub mod queues;

/// Allow two full batches in flight while the driver returns RX credit.
const RX_WINDOW: u32 = 128 * 1024;
/// Independent per-connection cap on broker writes awaiting TX submission.
const TX_CAPACITY: u32 = 64 * 1024;

type Stream = super::Stream<RX_WINDOW>;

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
        self.header.src_cid == super::HOST_CID
            && self.header.dst_cid == cid
            && self.header.ty == super::TYPE_STREAM
            && usize::from(self.written)
                .checked_sub(super::HEADER_SIZE)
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

/// The ring-3 half. Runs the same protocol as the native driver, but the
/// receive window counts bytes instead of holding their contents.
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
            if let Some(room) = usize::from(packet.written).checked_sub(super::HEADER_SIZE) {
                stream.receive_header(packet.header, room, |_, _| {
                    packet.action = DELIVER;
                    true
                });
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
