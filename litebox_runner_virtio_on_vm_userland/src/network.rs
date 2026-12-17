// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! External IPv4 protocol engine. The service has no broker connection, clock
//! calls or hardware access. One scheduler turn supplies socket work, IP input
//! and the current time. Outgoing Ethernet frames are proposals, not DMA grants.

pub mod device;
pub mod reassembly;
#[cfg(test)]
mod tests;

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use device::{Ingress, MAX_SENT_FRAME, adjust_mss, udp_quote};
use litebox_broker_core::socket::{GUEST_IPV4_ADDRESS, HOST_GATEWAY_IPV4_ADDRESS};
use litebox_common_vm_abi::virtio_net::network::{Batch, Op, Writer};
use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::socket::tcp::State;
use smoltcp::socket::{tcp, udp};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpCidr};

const ETHERNET_MTU: usize = 1514;
const MAX_FRAME_SIZE: usize = 1518;
const KIB: usize = 1024;
const MAX_PACKET: usize = u16::MAX as usize;

struct Link<'a> {
    rx: Option<&'a [u8]>,
    reply: &'a mut Writer,
    held: &'a mut Option<Vec<u8>>,
}
struct Rx<'a>(&'a [u8]);
struct Tx<'a>(&'a mut Writer, &'a mut Option<Vec<u8>>);

impl phy::RxToken for Rx<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        if let Some(frame) = self.0.egress(len) {
            let result = f(frame);
            adjust_mss(frame, false);
            return result;
        }
        // A transmit token cannot know its length until consumed. Hold one
        // complete packet across turns; never emit a partial packet.
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        adjust_mss(&mut packet, false);
        if self.1.is_none() {
            *self.1 = Some(packet);
        }
        result
    }
}
impl phy::Device for Link<'_> {
    type RxToken<'a>
        = Rx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = Tx<'a>
    where
        Self: 'a;
    fn receive(&mut self, _: Instant) -> Option<(Rx<'_>, Tx<'_>)> {
        Some((Rx(self.rx.take()?), Tx(self.reply, self.held)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.held.is_none() && self.reply.room().is_some()).then_some(Tx(self.reply, self.held))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        // Fragmentation happens only after checking the complete packet.
        caps.max_transmission_unit = MAX_SENT_FRAME;
        caps
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Connecting,
    Connected,
    Eof,
    Finished,
    Udp,
}

/// The stack can close a socket on ingress (reset) or egress (timeout).
/// Preserve a timeout until the reply has room for the event.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Expiry {
    Idle,
    Armed,
    TimedOut,
}

struct Socket {
    handle: SocketHandle,
    phase: Phase,
    keep_alive: bool,
    expiry: Expiry,
    armed: Option<Instant>,
    heard: Instant,
    delivered: bool,
    /// Unread TCP data saved from TIME-WAIT, whose expiry clears smoltcp's
    /// receive buffer. At most one socket buffer.
    tail: Vec<u8>,
    /// The tail ends with the peer's FIN, even once TIME-WAIT expired.
    saved_fin: bool,
}

impl Socket {
    fn new(handle: SocketHandle, phase: Phase) -> Self {
        Self {
            handle,
            phase,
            keep_alive: false,
            expiry: Expiry::Idle,
            armed: None,
            heard: Instant::ZERO,
            delivered: false,
            tail: Vec::new(),
            saved_fin: false,
        }
    }
}

/// State private to one network process. IDs are never smoltcp slot indices.
pub struct Engine {
    interface: Interface,
    last_neighbor_flush: Instant,
    ingress: Ingress,
    frame: Vec<u8>,
    sockets: SocketSet<'static>,
    ids: BTreeMap<u64, Socket>,
    held: Option<Vec<u8>>,
    blocked: Vec<u64>,
}

fn timestamp(micros: u64) -> Option<Instant> {
    Some(Instant::from_micros(i64::try_from(micros).ok()?))
}

fn udp_buffer(slots: usize) -> udp::PacketBuffer<'static> {
    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; slots], vec![0; 64 * KIB])
}

impl Engine {
    fn new(now: Instant, seed: u64, mac: [u8; 6], local: Ipv4Addr) -> Option<Self> {
        let mac = EthernetAddress(mac);
        if !mac.is_unicast() {
            return None;
        }
        let mut config = Config::new(HardwareAddress::Ethernet(mac));
        config.random_seed = seed;
        let mut interface = Interface::new(
            config,
            &mut Link {
                rx: None,
                reply: &mut Writer::new(true),
                held: &mut None,
            },
            now,
        );
        interface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(local.into(), 24))
                .expect("room for the guest address");
        });
        interface
            .routes_mut()
            .add_default_ipv4_route(HOST_GATEWAY_IPV4_ADDRESS)
            .ok()?;
        Some(Self {
            interface,
            last_neighbor_flush: now,
            ingress: Ingress::new(mac, local),
            frame: Vec::new(),
            sockets: SocketSet::new(vec![]),
            ids: BTreeMap::new(),
            held: None,
            blocked: Vec::new(),
        })
    }

    fn connect(&mut self, id: u64, local: SocketAddrV4, peer: SocketAddrV4) -> Option<()> {
        if self.ids.contains_key(&id) {
            return None;
        }
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 128 * KIB]),
            tcp::SocketBuffer::new(vec![0; 64 * KIB]),
        );
        socket.set_timeout(Some(Duration::from_secs(75)));
        socket.connect(self.interface.context(), peer, local).ok()?;
        let handle = self.sockets.add(socket);
        self.ids.insert(id, Socket::new(handle, Phase::Connecting));
        Some(())
    }

    fn tcp(&mut self, id: u64) -> Option<&mut tcp::Socket<'static>> {
        let entry = self.ids.get(&id)?;
        if entry.phase == Phase::Udp {
            return None;
        }
        Some(self.sockets.get_mut(entry.handle))
    }

    fn command(&mut self, op: Op<'_>, reply: &mut Writer) -> Option<()> {
        match op {
            Op::Connect(id, local, peer) => self.connect(id, local, peer)?,
            Op::BindUdp(id, local) => {
                if self.ids.contains_key(&id) {
                    return None;
                }
                let mut socket = udp::Socket::new(udp_buffer(64), udp_buffer(32));
                socket.bind(local).ok()?;
                let handle = self.sockets.add(socket);
                self.ids.insert(id, Socket::new(handle, Phase::Udp));
            }
            Op::Options(id, nodelay, keepalive) => {
                let socket = self.tcp(id)?;
                socket.set_nagle_enabled(!nodelay);
                self.ids.get_mut(&id)?.keep_alive = keepalive;
            }
            Op::Write(id, data) => {
                let n = self.tcp(id)?.send_slice(data).unwrap_or(0);
                if n == 0 {
                    self.blocked.push(id);
                }
                reply
                    .push(Op::Accepted(id, u32::try_from(n).ok()?))
                    .then_some(())?;
            }
            Op::Datagram(id, peer, data) => {
                let entry = self.ids.get(&id)?;
                if entry.phase != Phase::Udp || data.len() > MAX_PACKET - 28 {
                    return None;
                }
                let socket = self.sockets.get_mut::<udp::Socket>(entry.handle);
                // No acknowledgement means the whole datagram must be retried,
                // distinct from accepting an empty datagram.
                if socket.send_slice(data, peer).is_ok() {
                    reply
                        .push(Op::Accepted(id, u32::try_from(data.len()).ok()?))
                        .then_some(())?;
                }
            }
            Op::Shutdown(id) => self.tcp(id)?.close(),
            Op::Abort(id) => self.tcp(id)?.abort(),
            Op::Forget(id) => {
                self.sockets.remove(self.ids.remove(&id)?.handle);
            }
            Op::Read(id, _) => self.ids.get_mut(&id)?.delivered = false,
            Op::Ingress(_) => (),
            _ => return None,
        }
        Some(())
    }

    // Repoll only if the reply couldn't drain a granted read. The broker
    // handles the separate case where its own receive window filled.
    fn read(&mut self, id: u64, limit: usize, reply: &mut Writer) -> Option<bool> {
        let entry = self.ids.get_mut(&id)?;
        let room = reply.room().unwrap_or(0);
        if entry.phase == Phase::Udp {
            let socket = self.sockets.get_mut::<udp::Socket>(entry.handle);
            if !entry.delivered
                && let Ok((data, _)) = socket.peek()
                && data.len() <= limit
                && data.len() + 6 <= room
            {
                entry.delivered = true;
                let (data, meta) = socket.recv().ok()?;
                let smoltcp::wire::IpAddress::Ipv4(ip) = meta.endpoint.addr;
                reply
                    .push(Op::Received(
                        id,
                        SocketAddrV4::new(ip, meta.endpoint.port),
                        data,
                    ))
                    .then_some(())?;
            }
            Some(socket.peek().is_ok_and(|(data, _)| data.len() <= limit))
        } else {
            let socket = self.sockets.get_mut::<tcp::Socket>(entry.handle);
            let granted = limit.min(entry.tail.len() + socket.recv_queue());
            let len = granted.min(room);
            if len != 0 {
                let out = reply.data(id, len)?;
                let saved = len.min(entry.tail.len());
                out[..saved].copy_from_slice(&entry.tail[..saved]);
                entry.tail.drain(..saved);
                if len > saved && socket.recv_slice(&mut out[saved..]).ok()? != len - saved {
                    return None;
                }
            }
            Some(granted > len)
        }
    }

    // smoltcp also times out idle sockets if left armed. Enable the
    // retransmission deadline only for data, FIN or explicit keepalive.
    // A peer advertising a zero window still needs periodic probes.
    fn arm_timers(&mut self, now: Instant) {
        for entry in self.ids.values_mut() {
            if matches!(entry.phase, Phase::Udp | Phase::Finished) {
                continue;
            }
            let socket = self.sockets.get_mut::<tcp::Socket>(entry.handle);
            let state = socket.state();
            let data = socket.send_queue() != 0;
            let fin = matches!(state, State::FinWait1 | State::Closing | State::LastAck);
            let probe = if entry.keep_alive {
                Some(Duration::from_secs(75))
            } else {
                data.then_some(Duration::from_secs(120))
            };
            if socket.keep_alive() != probe {
                socket.set_keep_alive(probe);
            }
            if !matches!(state, State::SynSent | State::SynReceived) {
                // smoltcp counts from the last received segment, not the
                // start of the pending write, keepalive or FIN.
                if !data && !fin && !entry.keep_alive {
                    entry.armed = None;
                } else if entry.armed.is_none() {
                    entry.armed = Some(now);
                    if data {
                        entry.heard = now;
                    }
                }
                socket.set_timeout(entry.armed.map(|armed| {
                    Duration::from_millis(924_600) + (armed.max(entry.heard) - entry.heard)
                }));
            }
            if entry.expiry != Expiry::TimedOut {
                entry.expiry = if !matches!(state, State::Closed | State::TimeWait)
                    && socket.timeout().is_some()
                {
                    Expiry::Armed
                } else {
                    Expiry::Idle
                };
            }
        }
    }

    fn events(&mut self, reply: &mut Writer) -> bool {
        for (&id, entry) in &mut self.ids {
            if matches!(entry.phase, Phase::Udp | Phase::Finished) {
                continue;
            }
            let socket = self.sockets.get_mut::<tcp::Socket>(entry.handle);
            if socket.state() == State::TimeWait && socket.recv_queue() != 0 {
                let start = entry.tail.len();
                entry.tail.resize(start + socket.recv_queue(), 0);
                let n = socket.recv_slice(&mut entry.tail[start..]).unwrap_or(0);
                entry.tail.truncate(start + n);
                entry.saved_fin = true;
            }
            let unread = entry.tail.len() + socket.recv_queue();
            if entry.expiry == Expiry::Armed && socket.state() == State::Closed {
                entry.expiry = Expiry::TimedOut;
            }
            let (event, phase) = match (entry.phase, socket.state()) {
                (_, State::SynSent | State::SynReceived) => continue,
                (_, State::Closed) if unread != 0 => continue,
                (_, State::Closed) if entry.expiry == Expiry::TimedOut => {
                    (Op::TimedOut(id), Phase::Finished)
                }
                (Phase::Eof, State::Closed) if socket.send_queue() == 0 => {
                    (Op::Finished(id), Phase::Finished)
                }
                (Phase::Connected, State::Closed) if entry.saved_fin => (Op::Eof(id), Phase::Eof),
                (_, State::Closed) => (Op::Reset(id), Phase::Finished),
                (Phase::Connecting, _) => (Op::Connected(id), Phase::Connected),
                (
                    Phase::Connected,
                    State::CloseWait | State::TimeWait | State::Closing | State::LastAck,
                ) if unread == 0 => (Op::Eof(id), Phase::Eof),
                _ => continue,
            };
            if !reply.push(event) {
                return true;
            }
            entry.phase = phase;
        }
        false
    }

    /// A malformed command ends the service; never retry a partially applied turn.
    pub fn exchange(state: &mut Option<Self>, bytes: &[u8]) -> Option<Vec<u8>> {
        let batch = Batch::decode(bytes, false)?;
        let now = timestamp(batch.time)?;
        let mut ops = batch.ops.as_slice();
        if state.is_none() {
            let [Op::Init(seed, mac), rest @ ..] = ops else {
                return None;
            };
            *state = Some(Self::new(now, *seed, *mac, GUEST_IPV4_ADDRESS)?);
            ops = rest;
        }
        let engine = state.as_mut()?;
        // IPv4 traffic can keep smoltcp's cache warm indefinitely. Force
        // fresh ARP resolution before the broker's 120 s evidence expires.
        // In smoltcp 0.12 updating the addresses flushes the neighbor cache.
        if now - engine.last_neighbor_flush >= Duration::from_secs(60) {
            engine.interface.update_ip_addrs(|_| {});
            engine.last_neighbor_flush = now;
        }
        engine.ingress.expire(now);
        engine.blocked.clear();
        let mut reply = Writer::new(true);
        for &op in ops {
            engine.command(op, &mut reply)?;
        }
        if let Some(packet) = engine.held.take()
            && !reply.push(Op::Egress(&packet))
        {
            engine.held = Some(packet);
        }
        for &op in ops {
            if let Op::Ingress(slot) = op {
                let Some(packet) = slot.get(litebox_common_vm_abi::virtio_net::HEADER..) else {
                    continue;
                };
                engine.frame.clear();
                engine.frame.extend_from_slice(packet);
                let frame = engine.ingress.prepare(&mut engine.frame, now);
                if frame.is_empty() {
                    continue;
                }
                if frame.get(12..14) == Some(&[8, 0])
                    && frame.get(23) == Some(&1)
                    && let Some((local, peer, code)) = udp_quote(&frame[14..])
                {
                    for (&id, entry) in &engine.ids {
                        if entry.phase == Phase::Udp
                            && engine.sockets.get::<udp::Socket>(entry.handle).endpoint()
                                == local.into()
                        {
                            let _ = reply.push(Op::Unreachable(id, peer, code));
                            break;
                        }
                    }
                }
                let udp = frame.get(23) == Some(&17);
                if frame.get(23) == Some(&6)
                    && frame.get(12..14) == Some(&[8, 0])
                    && let Ok(ip) = smoltcp::wire::Ipv4Packet::new_checked(&frame[14..])
                    && ip.header_len() >= 20
                    && let Ok(segment) = smoltcp::wire::TcpPacket::new_checked(ip.payload())
                {
                    for entry in engine
                        .ids
                        .values_mut()
                        .filter(|e| !matches!(e.phase, Phase::Udp | Phase::Finished))
                    {
                        let socket = engine.sockets.get::<tcp::Socket>(entry.handle);
                        if socket.local_endpoint()
                            == Some(SocketAddrV4::new(ip.dst_addr(), segment.dst_port()).into())
                            && socket.remote_endpoint()
                                == Some(SocketAddrV4::new(ip.src_addr(), segment.src_port()).into())
                        {
                            entry.heard = now;
                            break;
                        }
                    }
                }
                let mut link = Link {
                    rx: Some(frame),
                    reply: &mut reply,
                    held: &mut engine.held,
                };
                engine
                    .interface
                    .poll_ingress_single(now, &mut link, &mut engine.sockets);
                // Drain a full-size datagram before another packet in this
                // batch needs the same buffer. Spend each read credit once.
                if udp {
                    for &cmd in ops {
                        if let Op::Read(id, n) = cmd
                            && let Some(entry) = engine.ids.get(&id)
                            && entry.phase == Phase::Udp
                            && !entry.delivered
                        {
                            engine.read(id, usize::try_from(n).ok()?, &mut reply)?;
                        }
                    }
                }
            }
        }
        // Writes precede ingress. An ACK in this same turn may have freed
        // space after Accepted(0). Don't wait for a second ACK that may
        // never come. Forget can also retire a socket in the same batch.
        let mut retry = engine.blocked.iter().any(|id| {
            engine.ids.get(id).is_some_and(|entry| {
                entry.phase != Phase::Udp
                    && engine.sockets.get::<tcp::Socket>(entry.handle).can_send()
            })
        });
        for &op in ops {
            if let Op::Read(id, n) = op {
                retry |= engine.read(id, usize::try_from(n).ok()?, &mut reply)?;
            }
        }
        engine.arm_timers(now);
        let mut link = Link {
            rx: None,
            reply: &mut reply,
            held: &mut engine.held,
        };
        for _ in 0..32 {
            if matches!(
                engine
                    .interface
                    .poll_egress(now, &mut link, &mut engine.sockets),
                PollResult::None
            ) {
                break;
            }
        }
        let more = engine.events(&mut reply) || engine.held.is_some() || retry;
        let deadline = if more {
            batch.time
        } else {
            [
                engine.interface.poll_at(now, &engine.sockets),
                engine.ingress.next_expiry(),
            ]
            .into_iter()
            .flatten()
            .min()
            .map_or(u64::MAX, |t| u64::try_from(t.total_micros()).unwrap_or(0))
        };
        reply.finish(deadline)
    }
}
