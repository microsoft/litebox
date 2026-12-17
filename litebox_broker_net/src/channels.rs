// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Nonblocking VM socket channels. Only the broker touches the queues and
//! permission tables. One immutable mailbox request is outstanding at a time.
use super::egress::{Grants as TransmissionGrants, Neighbor};
use super::fragment::fragment;
use super::{CLOSE_TIMEOUT, MAX_FRAME_SIZE};
use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use core::time::Duration;
use litebox_broker_core::transfer::append_to_queue;
use litebox_broker_core::{BrokerError, Result};
use litebox_common_vm_abi::virtio_net::HEADER;
use litebox_common_vm_abi::virtio_net::network::{Batch, Op, Writer};
use litebox_platform::buffer::WriteBuffer;

/// Scheduling hint for a published network turn, not permission to skip it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wake {
    /// A new flow, write, or reader may need this turn to make progress.
    Prompt,
    /// Every reader can continue from its existing TCP backlog.
    BufferedRead,
}

/// Nonblocking single-producer mailbox, independent of hardware queue grants.
pub trait Service: Sync {
    fn mac(&self) -> [u8; 6];
    /// A shared interrupt alone does not warrant starting the service.
    fn input_pending(&self) -> bool;
    fn interrupts(&self) -> bool;
    fn post_approved(&self, frames: &mut VecDeque<Vec<u8>>);
    fn receive_slot(&self, slot: &mut [u8]) -> Option<usize>;
    fn refill(&self);
    fn submit(&self, request: Vec<u8>, wake: Wake) -> bool;
    fn take_reply(&self) -> Option<Vec<u8>>;
    fn failed(&self) -> bool;
}

const DATAGRAM_TIMEOUT: Duration = Duration::from_secs(3);
const TX: usize = 64 * 1024;
const RX: usize = 128 * 1024;
pub(super) const STREAM_BYTES: usize = TX + RX;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum End {
    Finished,
    Reset,
    TimedOut,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "stream directions and broker shutdown are independent"
)]
#[derive(Default)]
pub(super) struct Stream {
    pub connected: bool,
    pub eof: bool,
    pub end: Option<End>,
    pub rx: VecDeque<u8>,
    tx: VecDeque<u8>,
    shutdown: bool,
    sent_fin: bool,
    pub abort: bool,
    pub options: Option<(bool, bool)>,
}
impl Stream {
    pub fn full(&self) -> bool {
        self.rx.len() == RX
    }
    pub fn writable(&self) -> bool {
        self.tx.len() < TX
    }
    pub fn send(&mut self, data: &dyn WriteBuffer) -> Result<usize> {
        let n = data.len().min(TX - self.tx.len());
        if n == 0 {
            return Err(BrokerError::WouldBlock);
        }
        append_to_queue(&mut self.tx, n, data)?;
        Ok(n)
    }
    pub fn finish(&mut self) {
        self.shutdown = true;
    }
}

#[derive(Default)]
pub(super) struct Datagrams {
    pub rx: VecDeque<(SocketAddrV4, Vec<u8>)>,
    tx: VecDeque<(SocketAddrV4, Vec<u8>)>,
    pub failure_pending: bool,
    // At most one reply batch, drained on each readiness pass.
    pub errors: Vec<(SocketAddrV4, u8)>,
    outstanding: usize,
    expiry: Option<Duration>,
}
impl Datagrams {
    pub fn room(&self, n: usize) -> bool {
        self.outstanding < super::udp::PACKETS
            && self.tx.iter().map(|(_, b)| b.len()).sum::<usize>() + n <= TX
    }
}

enum Kind {
    Tcp(SocketAddrV4, Stream),
    Udp(Datagrams),
}
pub(super) struct Flow {
    local: SocketAddrV4,
    kind: Kind,
    opened: bool,
    closing: Option<Duration>,
    read: Option<usize>,
    write: Option<usize>,
    blocked: bool,
}
impl Flow {
    fn new(local: SocketAddrV4, kind: Kind) -> Self {
        Self {
            local,
            kind,
            opened: false,
            closing: None,
            read: None,
            write: None,
            blocked: false,
        }
    }
    fn offer(&mut self, id: u64, b: &mut Writer) -> bool {
        self.read = None;
        self.write = None;
        let mut work = false;
        if !self.opened {
            let op = match self.kind {
                Kind::Tcp(peer, _) => Op::Connect(id, self.local, peer),
                Kind::Udp(_) => Op::BindUdp(id, self.local),
            };
            if !b.push(op) {
                return false;
            }
            self.opened = true;
            work = true;
        }
        match &mut self.kind {
            Kind::Tcp(_, s) => {
                if s.end.is_some() {
                    return work;
                }
                if s.abort {
                    if b.push(Op::Abort(id)) {
                        s.abort = false;
                        s.end = Some(End::Reset);
                        return true;
                    }
                    return work;
                }
                if let Some((n, k)) = s.options
                    && b.push(Op::Options(id, n, k))
                {
                    s.options = None;
                    work = true;
                }
                if !self.blocked && !s.tx.is_empty() {
                    let n = b.room().unwrap_or(0).min(s.tx.len());
                    if n != 0 && b.push(Op::Write(id, &s.tx.make_contiguous()[..n])) {
                        self.write = Some(n);
                        work = true;
                    }
                }
                if s.shutdown && !s.sent_fin && s.tx.is_empty() && b.push(Op::Shutdown(id)) {
                    s.sent_fin = true;
                    work = true;
                }
            }
            Kind::Udp(u) => {
                if !self.blocked
                    && let Some((peer, data)) = u.tx.front()
                    && b.push(Op::Datagram(id, *peer, data))
                {
                    self.write = Some(data.len());
                    work = true;
                }
            }
        }
        work
    }
    fn deferred(&self) -> bool {
        !self.opened
            || (!self.blocked
                && self.write.is_none()
                && match &self.kind {
                    Kind::Tcp(_, s) => s.end.is_none() && !s.tx.is_empty(),
                    Kind::Udp(u) => !u.tx.is_empty(),
                })
    }
    fn offer_read(&mut self, id: u64, b: &mut Writer) -> bool {
        if !self.opened {
            return true;
        }
        let room = match &self.kind {
            Kind::Tcp(_, s) if s.eof || s.end.is_some() => return true,
            Kind::Tcp(_, s) => RX - s.rx.len(),
            Kind::Udp(_) if self.closing.is_some() => return true,
            Kind::Udp(_) => 65507,
        };
        if room > 0 {
            if !b.push(Op::Read(id, u32::try_from(room).unwrap_or(0))) {
                return false;
            }
            self.read = Some(room);
        }
        true
    }
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "independent scheduling and endpoint flags"
)]
#[derive(Default)]
pub(super) struct Channels {
    pub link: Option<&'static dyn Service>,
    pub(super) flows: BTreeMap<u64, Flow>,
    grants: TransmissionGrants,
    pending_arp: BTreeMap<Ipv4Addr, Duration>,
    arp_replies: Vec<[u8; 42]>,
    neighbors: BTreeMap<Ipv4Addr, (Neighbor, Duration)>,
    pub(super) pending: VecDeque<Vec<u8>>,
    stalled_since: Option<Duration>,
    forget: VecDeque<u64>,
    ident: u16,
    started: bool,
    waiting: bool,
    pub(super) failed: bool,
    again: bool,
    read_cursor: Option<u64>,
    write_cursor: Option<u64>,
    next: Option<Duration>,
}
impl Channels {
    pub fn consumed(&mut self) {
        self.again = true;
    }
    pub fn reserved(&self) -> usize {
        self.flows
            .values()
            .map(|f| match f.kind {
                Kind::Tcp(..) => STREAM_BYTES,
                // The binding's reservation moves here when its owner closes.
                Kind::Udp(_) if f.closing.is_some() => 2 * super::udp::EXTERNAL_PAYLOAD,
                Kind::Udp(_) => 0,
            })
            .sum()
    }
    pub fn stream(&mut self, id: u64) -> Option<&mut Stream> {
        match &mut self.flows.get_mut(&id)?.kind {
            Kind::Tcp(_, s) => Some(s),
            Kind::Udp(_) => None,
        }
    }
    pub fn udp(&mut self, id: u64) -> Option<&mut Datagrams> {
        match &mut self.flows.get_mut(&id)?.kind {
            Kind::Udp(u) => Some(u),
            Kind::Tcp(..) => None,
        }
    }
    pub fn connect(
        &mut self,
        id: u64,
        local: SocketAddrV4,
        peer: SocketAddrV4,
        options: (bool, bool),
    ) -> bool {
        if self.failed
            || self
                .flows
                .values()
                .any(|f| f.local == local && matches!(f.kind,Kind::Tcp(p,_) if p==peer))
        {
            return false;
        }
        self.grants.connect(id, local, peer);
        self.flows.insert(
            id,
            Flow::new(
                local,
                Kind::Tcp(
                    peer,
                    Stream {
                        options: Some(options),
                        ..Stream::default()
                    },
                ),
            ),
        );
        true
    }
    pub fn bind(&mut self, id: u64, local: SocketAddrV4) -> Result<()> {
        if self.failed || self.flows.contains_key(&id) {
            return Err(BrokerError::Internal);
        }
        self.flows
            .insert(id, Flow::new(local, Kind::Udp(Datagrams::default())));
        Ok(())
    }
    pub fn reuse_udp_port(&mut self, port: u16) {
        let retired = self.flows.iter().find(|(_, f)| {
            f.closing.is_some() && f.local.port() == port && matches!(f.kind, Kind::Udp(_))
        });
        if let Some((&id, _)) = retired {
            self.remove(id);
        }
    }
    pub fn send_datagram(&mut self, id: u64, peer: SocketAddrV4, bytes: Vec<u8>) -> Result<()> {
        if self.failed {
            return Err(BrokerError::Internal);
        }
        let u = self.udp(id).ok_or(BrokerError::Internal)?;
        if !u.room(bytes.len()) {
            return Err(BrokerError::WouldBlock);
        }
        // Keep each authorized send with its socket generation until the
        // service acknowledges this exact offer, even if the port is reused.
        u.tx.push_back((peer, bytes));
        u.outstanding += 1;
        Ok(())
    }
    pub fn close(&mut self, id: u64, abort: bool, now: Duration) {
        let Some(f) = self.flows.get_mut(&id) else {
            return;
        };
        if self.failed || matches!(&f.kind, Kind::Udp(u) if u.outstanding == 0) {
            self.remove(id);
            return;
        }
        let udp = matches!(f.kind, Kind::Udp(_));
        f.closing = Some(match &mut f.kind {
            Kind::Tcp(_, s) => {
                s.abort = abort;
                s.finish();
                now.saturating_add(CLOSE_TIMEOUT)
            }
            // Keep the earlier stall deadline, never extend it on progress.
            Kind::Udp(u) => u
                .expiry
                .unwrap_or_else(|| now.saturating_add(DATAGRAM_TIMEOUT)),
        });
        let closing = self
            .flows
            .iter()
            .filter(|(_, f)| matches!(f.kind, Kind::Udp(_)) == udp)
            .filter_map(|(&key, f)| f.closing.map(|end| (end, key)));
        if closing.clone().count() > super::MAX_CLOSING
            && let Some((_, old)) = closing.min()
        {
            self.remove(old);
        }
    }
    pub fn remove(&mut self, id: u64) {
        if let Some(f) = self.flows.remove(&id) {
            if f.opened && !self.failed {
                self.forget.push_back(id);
            }
            match f.kind {
                Kind::Tcp(..) => self.grants.release(id),
                Kind::Udp(_) => self.grants.discard(f.local.port()),
            }
        }
    }
    pub fn deadline(&self) -> Option<Duration> {
        if self.failed {
            return None;
        }
        if !self.pending.is_empty() {
            return Some(Duration::ZERO);
        }
        self.flows
            .values()
            .filter_map(|f| match &f.kind {
                Kind::Tcp(..) => f.closing,
                Kind::Udp(u) => f.closing.or(u.expiry),
            })
            .chain(self.next)
            .min()
    }
    pub fn poll(&mut self, now: Duration, random: fn() -> u64) {
        let Some(link) = self.link else { return };
        if self.failed {
            return;
        }
        if link.failed() || self.step(link, now, random).is_none() {
            self.failed = true;
            self.pending.clear();
            self.grants = TransmissionGrants::default();
            self.forget.clear();
            self.flows.retain(|_, f| f.closing.is_none());
            for f in self.flows.values_mut() {
                match &mut f.kind {
                    Kind::Tcp(_, s) => s.end = Some(End::Reset),
                    Kind::Udp(u) => u.failure_pending = true,
                }
            }
        }
    }

    /// Drain the approved prefix before accepting another turn. A device
    /// that stops making progress must not pin the backlog indefinitely.
    fn flush_pending(&mut self, link: &dyn Service, now: Duration) -> bool {
        let before = self.pending.len();
        if before == 0 {
            return true;
        }
        link.post_approved(&mut self.pending);
        if self.pending.len() < before {
            self.stalled_since = None;
        }
        if self.pending.is_empty() {
            return true;
        }
        let since = *self.stalled_since.get_or_insert(now);
        if now.saturating_sub(since) < Duration::from_secs(3) {
            return false;
        }
        self.pending.clear();
        self.stalled_since = None;
        true
    }

    /// Accepting datagrams is not proof they went on the wire. Track the
    /// tickets not yet spent and discard a stalled neighbor's queue.
    fn expire_datagrams(&mut self, now: Duration) {
        for (&id, flow) in &mut self.flows {
            let Kind::Udp(udp) = &mut flow.kind else {
                continue;
            };
            if flow.closing.is_some() {
                continue;
            }
            let left = udp.tx.len() + self.grants.pending_datagrams(flow.local);
            if left == 0 {
                udp.expiry = None;
            } else if left < udp.outstanding || udp.expiry.is_none() {
                udp.expiry = Some(now.saturating_add(DATAGRAM_TIMEOUT));
            } else if udp.expiry.is_some_and(|t| t <= now) {
                self.grants.discard(flow.local.port());
                udp.tx.clear();
                udp.expiry = None;
                udp.outstanding = 0;
                if flow.opened {
                    self.forget.push_back(id);
                    flow.opened = false;
                }
                continue;
            }
            udp.outstanding = left;
        }
    }

    /// Only the original RX bytes can authorize a reply or establish a
    /// neighbor. Never use a driver-selected offset into the slot.
    fn observe_arp(&mut self, slot: &[u8], link: &dyn Service, now: Duration) {
        let Some(rx) = slot.get(HEADER..) else { return };
        if rx.len() < 42 || rx[12..14] != [8, 6] {
            return;
        }
        let mac = link.mac();
        if let Some(allowed) = self.grants.arp_response(mac, rx) {
            self.arp_replies.push(allowed);
        }
        let hop = Ipv4Addr::new(rx[28], rx[29], rx[30], rx[31]);
        if self
            .pending_arp
            .get(&hop)
            .is_some_and(|&expiry| expiry >= now)
            && let Some(neighbor) = Neighbor::from_reply(mac, hop, rx)
        {
            self.pending_arp.remove(&hop);
            self.neighbors.insert(
                hop,
                (neighbor, now.saturating_add(Duration::from_secs(120))),
            );
        }
    }

    fn step(&mut self, link: &dyn Service, now: Duration, random: fn() -> u64) -> Option<()> {
        // Expire before accepting even a delayed reply. A driver that never
        // answers must not pin a retired socket's reservation or tickets.
        let expired: Vec<_> = self
            .flows
            .iter()
            .filter_map(|(&id, f)| {
                (f.closing? <= now && matches!(f.kind, Kind::Udp(_))).then_some(id)
            })
            .collect();
        for id in expired {
            self.remove(id);
        }
        if self.waiting {
            let Some(bytes) = link.take_reply() else {
                return Some(());
            };
            self.waiting = false;
            let batch = Batch::decode(&bytes, true)?;
            self.next = (batch.time != u64::MAX).then(|| Duration::from_micros(batch.time));
            for op in batch.ops {
                self.apply(link.mac(), now, op)?;
            }
            self.arp_replies.clear();
        }
        let retire: Vec<_> = self
            .flows
            .iter()
            .filter_map(|(&id, f)| {
                let until = f.closing?;
                match &f.kind {
                    Kind::Tcp(_, s) => until <= now || s.end.is_some(),
                    Kind::Udp(u) => u.tx.is_empty() && self.grants.pending_datagrams(f.local) == 0,
                }
                .then_some(id)
            })
            .collect();
        for id in retire {
            self.remove(id);
        }
        if !self.flush_pending(link, now) {
            return Some(());
        }
        if self.flows.is_empty() && self.forget.is_empty() && !self.started && !link.input_pending()
        {
            return Some(());
        }
        let mut b = Writer::new(false);
        let due = self.next.is_some_and(|t| t <= now);
        let retry = core::mem::take(&mut self.again) || due;
        let mut work = retry || self.read_cursor.is_some();
        self.expire_datagrams(now);
        if !self.started && (!self.flows.is_empty() || link.input_pending()) {
            b.push(Op::Init(random(), link.mac())).then_some(())?;
            self.started = true;
            work = true;
        }
        while let Some(&id) = self.forget.front() {
            if !b.push(Op::Forget(id)) {
                break;
            }
            self.forget.pop_front();
            work = true;
        }
        // A full-size datagram cannot share a turn with a burst of RX.
        // Give a skipped writer first use of the next batch, before RX.
        let priority = self.write_cursor.take();
        if let Some(id) = priority
            && let Some(f) = self.flows.get_mut(&id)
        {
            work |= f.offer(id, &mut b);
        }
        let mut frame = [0; HEADER + MAX_FRAME_SIZE];
        let mut received = false;
        for _ in 0..super::MAX_FRAMES_PER_RUN {
            if b.room().unwrap_or(0) < frame.len() {
                break;
            }
            let Some(n) = link.receive_slot(&mut frame) else {
                break;
            };
            let slot = frame.get(..n)?;
            received = true;
            b.push(Op::Ingress(slot)).then_some(())?;
            self.observe_arp(slot, link, now);
        }
        if received {
            link.refill();
        }
        work |= received;
        // Only relax preemption if every live flow has multiple application
        // reads ready. Never let a bulk download delay a different socket's
        // first request, or a pending write on the same stream.
        let mut buffered = !self.flows.is_empty();
        for (&id, f) in &mut self.flows {
            buffered &= matches!(&f.kind, Kind::Tcp(_, s)
                if f.closing.is_none() && s.rx.len() >= RX / 2 && s.tx.is_empty());
            if received || due {
                f.blocked = false;
            }
            if Some(id) != priority {
                work |= f.offer(id, &mut b);
            }
            if f.deferred()
                && (self.write_cursor.is_none()
                    || (self.write_cursor <= priority && Some(id) > priority))
            {
                self.write_cursor = Some(id);
            }
        }
        if work {
            // Socket commands take precedence over speculative reads. Continue
            // a full credit pass on later turns, not always from socket zero.
            // New input or a retry during a continuation may target an
            // earlier ID. Finish this pass, then cover those sockets again.
            let start = self.read_cursor.take().unwrap_or(0);
            self.again |= (received || retry) && start != 0;
            for (&id, f) in self.flows.range_mut(start..) {
                if !f.offer_read(id, &mut b) {
                    self.read_cursor = Some(id);
                    break;
                }
            }
            self.next = None;
            let bytes = b.finish(u64::try_from(now.as_micros()).ok()?)?;
            let wake = if buffered {
                Wake::BufferedRead
            } else {
                Wake::Prompt
            };
            link.submit(bytes, wake).then_some(())?;
            self.waiting = true;
        }
        Some(())
    }

    fn apply(&mut self, mac: [u8; 6], now: Duration, op: Op<'_>) -> Option<()> {
        match op {
            Op::Egress(frame) => {
                if self.grants.permits_resolution(mac, frame) {
                    let hop = Ipv4Addr::new(frame[38], frame[39], frame[40], frame[41]);
                    self.pending_arp
                        .insert(hop, now.saturating_add(Duration::from_secs(5)));
                } else if let Some(index) = self
                    .arp_replies
                    .iter()
                    .position(|expected| expected == frame)
                {
                    self.arp_replies.swap_remove(index);
                } else if !self.neighbors.values().any(|&(neighbor, until)| {
                    until > now && self.grants.admit_frame(neighbor, frame)
                }) {
                    // Stale proposals, unsolicited replies and control protocols
                    // without a matching grant never reach a hardware queue.
                    return Some(());
                }
                if frame.len() <= 1514 {
                    self.pending.push_back(frame.to_vec());
                } else {
                    self.ident = self.ident.wrapping_add(1);
                    let _ = fragment(frame, self.ident, 0, &mut [0; 1514], |part| {
                        self.pending.push_back(part.to_vec());
                        true
                    });
                }
            }
            Op::Accepted(id, n) => {
                let Some(f) = self.flows.get_mut(&id) else {
                    return Some(());
                };
                let offered = f.write.take()?;
                let n = usize::try_from(n).ok()?;
                match &mut f.kind {
                    Kind::Tcp(_, s) if n <= offered => {
                        s.tx.drain(..n);
                        f.blocked = n == 0;
                    }
                    Kind::Udp(u) if n == offered => {
                        // Transfer one existing authorization, using only the
                        // broker's tuple and length. Old replies cannot spend
                        // a new binding's queued sends before its first turn.
                        let (peer, data) = u.tx.pop_front()?;
                        self.grants.enqueue(f.local, peer, data.len());
                    }
                    _ => return None,
                }
            }
            Op::Data(id, data) => {
                let Some(f) = self.flows.get_mut(&id) else {
                    return Some(());
                };
                let granted = f.read.take()?;
                if data.len() > granted {
                    return None;
                }
                let Kind::Tcp(_, s) = &mut f.kind else {
                    return None;
                };
                if f.closing.is_some() && !data.is_empty() {
                    s.abort = true;
                } else {
                    s.rx.extend(data);
                }
                // The application may have freed room while this turn ran.
                self.again |= data.len() == granted && !s.full();
            }
            Op::Received(id, peer, data) => {
                let Some(f) = self.flows.get_mut(&id) else {
                    return Some(());
                };
                if data.len() > f.read.take()? {
                    return None;
                }
                let Kind::Udp(u) = &mut f.kind else {
                    return None;
                };
                u.rx.push_back((peer, data.to_vec()));
            }
            Op::Unreachable(id, peer, code) => {
                if let Some(u) = self.udp(id) {
                    u.errors.push((peer, code));
                }
            }
            Op::Connected(id) => {
                if let Some(s) = self.stream(id) {
                    s.connected = true;
                }
            }
            Op::Eof(id) => {
                if let Some(s) = self.stream(id) {
                    s.eof = true;
                }
            }
            Op::Reset(id) | Op::Finished(id) | Op::TimedOut(id) => {
                if let Some(s) = self.stream(id) {
                    s.end = Some(match op {
                        Op::TimedOut(_) => End::TimedOut,
                        Op::Finished(_) if s.eof && s.sent_fin => End::Finished,
                        _ => End::Reset,
                    });
                }
                self.grants.release(id);
            }
            _ => return None,
        }
        Some(())
    }
}
