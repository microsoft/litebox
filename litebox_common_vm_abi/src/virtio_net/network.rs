// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Bounded external socket and Ethernet batches. Socket IDs are broker-assigned
//! generations, not stack handles. Decoding validates framing and direction,
//! not authority: only the broker can validate IDs, credits and destinations.

use crate::envelope::{Header, Layout, Part, PartKind, Protocol};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};

/// Room for one maximum IPv4 datagram, records and the envelope.
pub const PAGES: u8 = 17;
const TABLE: usize = size_of::<Header>() + size_of::<Part>();
const MAX_PAYLOAD: usize = PAGES as usize * 4096 - TABLE;
// Batch: direction, record count, time (u64). Record: opcode, ID (u64),
// body size (u32: the largest IPv4 packet plus Ethernet exceeds u16), body. Integers are little endian except network addresses.
const PREFIX: usize = 10;
const RECORD: usize = 13;
const MAX_RECORDS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op<'a> {
    /// One-time random seed and the device's MAC address.
    Init(u64, [u8; 6]),
    Connect(u64, SocketAddrV4, SocketAddrV4),
    BindUdp(u64, SocketAddrV4),
    Write(u64, &'a [u8]),
    Datagram(u64, SocketAddrV4, &'a [u8]),
    /// Receive room offered for this exchange only (bytes).
    Read(u64, u32),
    Options(u64, bool, bool),
    Shutdown(u64),
    Abort(u64),
    Forget(u64),
    /// Snapshot of exactly the device-written slot, including the virtio header.
    Ingress(&'a [u8]),
    /// Complete Ethernet proposal, before trusted fragmentation.
    Egress(&'a [u8]),
    Data(u64, &'a [u8]),
    Received(u64, SocketAddrV4, &'a [u8]),
    Accepted(u64, u32),
    Connected(u64),
    Eof(u64),
    Reset(u64),
    Finished(u64),
    TimedOut(u64),
    Unreachable(u64, SocketAddrV4, u8),
}

/// The timestamp is absolute monotonic microseconds. Replies give the next
/// poll time or `u64::MAX` if there is no outstanding timer.
pub struct Batch<'a> {
    pub time: u64,
    pub ops: Vec<Op<'a>>,
}

/// Incremental writer: a failed push leaves the entire previous batch intact.
pub struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    pub fn new(reply: bool) -> Self {
        // Reserve framing in place; the finished batch is itself the message.
        let mut bytes = alloc::vec![0; TABLE + PREFIX];
        bytes[TABLE] = u8::from(reply);
        Self { bytes }
    }

    /// Capacity remaining for the next record body.
    pub fn room(&self) -> Option<usize> {
        if usize::from(self.bytes[TABLE + 1]) == MAX_RECORDS {
            return None;
        }
        (TABLE + MAX_PAYLOAD).checked_sub(self.bytes.len() + RECORD)
    }

    #[must_use]
    pub fn push(&mut self, op: Op<'_>) -> bool {
        let Some(room) = self.room() else {
            return false;
        };
        let start = self.bytes.len();
        let (tag, id) = op.key();
        if (tag >= 128) != (self.bytes[TABLE] == 1) {
            return false;
        }
        self.bytes.push(tag);
        self.bytes.extend(id.to_le_bytes());
        self.bytes.extend([0; 4]);
        let b = &mut self.bytes;
        match op {
            Op::Init(_, mac) => b.extend(mac),
            Op::Connect(_, local, peer) => {
                put_addr(b, local);
                put_addr(b, peer);
            }
            Op::BindUdp(_, local) => put_addr(b, local),
            Op::Options(_, nodelay, keepalive) => {
                b.extend([u8::from(nodelay), u8::from(keepalive)]);
            }
            Op::Read(_, n) | Op::Accepted(_, n) => b.extend(n.to_le_bytes()),
            Op::Datagram(_, peer, _) | Op::Received(_, peer, _) => put_addr(b, peer),
            Op::Unreachable(_, peer, code) => {
                put_addr(b, peer);
                b.push(code);
            }
            _ => {}
        }
        let data = match op {
            Op::Datagram(_, _, data)
            | Op::Received(_, _, data)
            | Op::Write(_, data)
            | Op::Data(_, data)
            | Op::Ingress(data)
            | Op::Egress(data) => data,
            _ => &[],
        };
        let len = b.len() - start - RECORD + data.len();
        if len > room {
            b.truncate(start);
            return false;
        }
        b[start + 9..start + RECORD].copy_from_slice(&len.to_le_bytes()[..4]);
        b.extend_from_slice(data);
        b[TABLE + 1] += 1;
        true
    }

    /// Let smoltcp generate a complete frame directly in the reply.
    pub fn egress(&mut self, len: usize) -> Option<&mut [u8]> {
        self.reserve_body(Op::Egress(&[]), len)
    }

    /// Read a stream directly into an exactly sized reply record.
    pub fn data(&mut self, id: u64, len: usize) -> Option<&mut [u8]> {
        self.reserve_body(Op::Data(id, &[]), len)
    }

    fn reserve_body(&mut self, empty: Op<'_>, len: usize) -> Option<&mut [u8]> {
        if len > self.room()? || !self.push(empty) {
            return None;
        }
        let start = self.bytes.len();
        self.bytes[start - 4..].copy_from_slice(&len.to_le_bytes()[..4]);
        self.bytes.resize(start + len, 0);
        Some(&mut self.bytes[start..])
    }

    pub fn finish(mut self, time: u64) -> Option<Vec<u8>> {
        self.bytes[TABLE + 2..TABLE + PREFIX].copy_from_slice(&time.to_le_bytes());
        let layout = Layout::new(
            Protocol::NETWORK,
            &[(PartKind::PAYLOAD, (self.bytes.len() - TABLE) as u64)],
        )
        .ok()?;
        layout.write_table(&mut self.bytes).ok()?;
        Some(self.bytes)
    }
}

fn put_addr(b: &mut Vec<u8>, addr: SocketAddrV4) {
    b.extend(addr.ip().octets());
    b.extend(addr.port().to_be_bytes());
}

fn addr(b: &[u8]) -> Option<SocketAddrV4> {
    let ip: [u8; 4] = b.get(..4)?.try_into().ok()?;
    Some(SocketAddrV4::new(
        Ipv4Addr::from(ip),
        u16::from_be_bytes(b.get(4..6)?.try_into().ok()?),
    ))
}

impl<'a> Op<'a> {
    fn key(self) -> (u8, u64) {
        match self {
            Self::Init(seed, _) => (1, seed),
            Self::Connect(id, ..) => (2, id),
            Self::BindUdp(id, _) => (3, id),
            Self::Write(id, _) => (4, id),
            Self::Datagram(id, ..) => (5, id),
            Self::Read(id, _) => (6, id),
            Self::Options(id, ..) => (7, id),
            Self::Shutdown(id) => (8, id),
            Self::Abort(id) => (9, id),
            Self::Forget(id) => (10, id),
            // 11 was headerless ingress. Reject old grants, never guess a frame offset.
            Self::Ingress(_) => (12, 0),
            Self::Egress(_) => (128, 0),
            Self::Data(id, _) => (129, id),
            Self::Received(id, ..) => (130, id),
            Self::Accepted(id, _) => (131, id),
            Self::Connected(id) => (132, id),
            Self::Eof(id) => (133, id),
            Self::Reset(id) => (134, id),
            Self::Finished(id) => (135, id),
            Self::TimedOut(id) => (137, id),
            Self::Unreachable(id, ..) => (136, id),
        }
    }

    fn decode(tag: u8, id: u64, b: &'a [u8]) -> Option<Self> {
        Some(match (tag, b) {
            (1, _) => Self::Init(id, b.try_into().ok()?),
            (2, [..]) if b.len() == 12 => Self::Connect(id, addr(b)?, addr(&b[6..])?),
            (3, _) if b.len() == 6 => Self::BindUdp(id, addr(b)?),
            (4, _) => Self::Write(id, b),
            (5, _) => Self::Datagram(id, addr(b)?, b.get(6..)?),
            (6, _) => Self::Read(id, u32::from_le_bytes(b.try_into().ok()?)),
            (7, [a @ 0..=1, c @ 0..=1]) => Self::Options(id, *a == 1, *c == 1),
            (8, []) => Self::Shutdown(id),
            (9, []) => Self::Abort(id),
            (10, []) => Self::Forget(id),
            (12, _) if id == 0 => Self::Ingress(b),
            (128, _) if id == 0 => Self::Egress(b),
            (129, _) => Self::Data(id, b),
            (130, _) => Self::Received(id, addr(b)?, b.get(6..)?),
            (131, _) => Self::Accepted(id, u32::from_le_bytes(b.try_into().ok()?)),
            (132, []) => Self::Connected(id),
            (133, []) => Self::Eof(id),
            (134, []) => Self::Reset(id),
            (135, []) => Self::Finished(id),
            (137, []) => Self::TimedOut(id),
            (136, _) if b.len() == 7 => Self::Unreachable(id, addr(b)?, b[6]),
            _ => return None,
        })
    }
}

impl<'a> Batch<'a> {
    pub fn decode(bytes: &'a [u8], reply: bool) -> Option<Self> {
        let payload = Protocol::NETWORK.single_payload(bytes)?;
        if payload.len() > MAX_PAYLOAD
            || bytes.len() != size_of::<Header>() + size_of::<Part>() + payload.len()
        {
            return None;
        }
        let (prefix, mut rest) = payload.split_at_checked(PREFIX)?;
        if prefix[0] != u8::from(reply) || usize::from(prefix[1]) > MAX_RECORDS {
            return None;
        }
        let time = u64::from_le_bytes(prefix[2..].try_into().ok()?);
        let mut ops = Vec::with_capacity(prefix[1].into());
        for _ in 0..prefix[1] {
            let (head, body) = rest.split_at_checked(RECORD)?;
            if (head[0] >= 128) != reply {
                return None;
            }
            let id = u64::from_le_bytes(head[1..9].try_into().ok()?);
            let len = u32::from_le_bytes(head[9..].try_into().ok()?);
            let (data, tail) = body.split_at_checked(usize::try_from(len).ok()?)?;
            ops.push(Op::decode(head[0], id, data)?);
            rest = tail;
        }
        rest.is_empty().then_some(Self { time, ops })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_records_are_bounded_and_round_trip() {
        let mut request = Writer::new(false);
        assert!(request.egress(8).is_none());
        assert!(request.data(3, 2).is_none());
        let mut reply = Writer::new(true);
        reply.egress(4).unwrap().copy_from_slice(b"wire");
        let remaining = reply.room().unwrap();
        assert!(reply.data(7, remaining + 1).is_none());
        reply.data(7, 3).unwrap().copy_from_slice(b"tcp");
        let bytes = reply.finish(99).unwrap();
        let batch = Batch::decode(&bytes, true).unwrap();
        assert_eq!(batch.time, 99);
        assert_eq!(batch.ops, [Op::Egress(b"wire"), Op::Data(7, b"tcp")]);
    }

    #[test]
    fn exact_framing_and_direction() {
        let mut writer = Writer::new(false);
        assert!(!writer.push(Op::Reset(42)));
        assert!(writer.push(Op::Options(42, true, false)));
        let mut message = writer.finish(14).unwrap();
        assert_eq!(
            Batch::decode(&message, false).unwrap().ops,
            [Op::Options(42, true, false)]
        );
        assert!(Batch::decode(&message, true).is_none());
        for len in 0..message.len() {
            assert!(Batch::decode(&message[..len], false).is_none());
        }
        let start = message.len() - PREFIX - RECORD - 2;
        for (index, value) in [
            (0, 1),
            (1, 0),
            (1, 65),
            (PREFIX, 255),
            (PREFIX, 131),
            (PREFIX + 9, 1),
            (PREFIX + 9, 3),
            (PREFIX + RECORD, 2),
        ] {
            let mut bytes = message.clone();
            bytes[start + index] = value;
            assert!(Batch::decode(&bytes, false).is_none());
        }
        message.push(0);
        assert!(Batch::decode(&message, false).is_none());
    }

    #[test]
    fn record_and_byte_limits_leave_existing_records_intact() {
        let mut writer = Writer::new(true);
        for id in 0..64 {
            assert!(writer.push(Op::Connected(id)));
        }
        assert!(!writer.push(Op::Connected(64)));
        let message = writer.finish(0).unwrap();
        assert_eq!(Batch::decode(&message, true).unwrap().ops.len(), 64);
        let mut writer = Writer::new(true);
        let packet = alloc::vec![0;65535];
        assert!(writer.push(Op::Egress(&packet)));
        assert!(!writer.push(Op::Egress(&packet)));
        let rest = alloc::vec![1;writer.room().unwrap()];
        assert!(writer.push(Op::Data(7, &rest)));
        let message = writer.finish(0).unwrap();
        assert_eq!(message.len(), usize::from(PAGES) * 4096);
        assert_eq!(
            Batch::decode(&message, true).unwrap().ops,
            [Op::Egress(&packet), Op::Data(7, &rest)]
        );
    }
}
