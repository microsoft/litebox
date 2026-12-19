// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The stack's smoltcp device: [`Ethernet`], over the [`Network`] device.

use alloc::vec;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, ETHERNET_HEADER_LEN, EthernetAddress, EthernetFrame,
    EthernetProtocol, IpAddress, IpProtocol, Ipv4Packet, TcpPacket, UdpPacket,
};

use super::Network;
use super::reassembly::{Added, Reassembler, is_fragment};

/// On a point-to-point link every destination has the same next hop. Only ARP needs to
/// distinguish smoltcp's on-subnet neighbor from the gateway; IP packets pass unchanged.
#[derive(Clone, Copy)]
pub(super) struct Peer {
    pub neighbor: Ipv4Addr,
    pub gateway: Ipv4Addr,
}

fn arp(frame: &mut [u8]) -> Option<(ArpPacket<&mut [u8]>, ArpRepr)> {
    if EthernetFrame::new_checked(&*frame).ok()?.ethertype() != EthernetProtocol::Arp {
        return None;
    }
    let packet = ArpPacket::new_checked(&mut frame[ETHERNET_HEADER_LEN..]).ok()?;
    let repr = ArpRepr::parse(&packet).ok()?;
    Some((packet, repr))
}

#[derive(Clone, Copy)]
struct Neighbor {
    mac: EthernetAddress,
    ip: Ipv4Addr,
}

fn reply(frame: &mut [u8], source: Neighbor, target: Neighbor) -> usize {
    let arp = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Reply,
        source_hardware_addr: source.mac,
        source_protocol_addr: source.ip,
        target_hardware_addr: target.mac,
        target_protocol_addr: target.ip,
    };
    let mut ethernet = EthernetFrame::new_unchecked(frame);
    ethernet.set_src_addr(source.mac);
    ethernet.set_dst_addr(target.mac);
    ethernet.set_ethertype(EthernetProtocol::Arp);
    arp.emit(&mut ArpPacket::new_unchecked(ethernet.payload_mut()));
    ETHERNET_HEADER_LEN + arp.buffer_len()
}

/// A received frame may carry a VLAN tag beyond its MTU.
const VLAN_TAG_LEN: usize = 4;

/// How long a held packet may make no progress before it is dropped.
const HELD_TIMEOUT: Duration = Duration::from_secs(3);

/// The longest frame smoltcp sends: the largest IPv4 packet.
const MAX_SENT_FRAME: usize = ETHERNET_HEADER_LEN + u16::MAX as usize;

// XXX: smoltcp's own fragmentation is broken (still in 0.14): its one
// fragmenter is shared by every packet, so a packet sent while another's
// fragments wait for the device overwrites them; it checksums an ICMP reply
// over the fragmenter's whole buffer, not the reply; and its reassembly
// allocates infallibly. Once fixed, let smoltcp fragment and reassemble, and
// drop this workaround.
/// Frames to and from the [`Network`] device. smoltcp computes and checks
/// every checksum: the device offloads none.
///
/// Frames it drops (see [`admits`]) still reach smoltcp, empty,
/// which counts them as processed and ignores them: a run's frame budget
/// covers every frame taken off the device.
///
/// smoltcp sees an MTU of any IPv4 packet, so it never fragments; the device
/// fragments and clamps TCP's MSS to the smaller of the route and link MTUs,
/// but receives frames up to the link MTU. Without path MTU discovery, a packet
/// goes without smoltcp's Don't Fragment, for a router onto a smaller link to
/// fragment it (as Linux's `ip_no_pmtu_disc`), and so with an identification
/// of its own (RFC 6864).
/// What of a packet the [`Network`] device has no room for is held until
/// there is; meanwhile smoltcp's packets wait in smoltcp, and replies that
/// need fragmenting are dropped.
pub(super) struct Ethernet {
    /// The sole next hop on a point-to-point link.
    peer: Option<Peer>,
    /// The guest's actual address and subnet, before any point-to-point adaptation.
    cidr: smoltcp::wire::Ipv4Cidr,
    network: &'static dyn Network,
    receive: Vec<u8>,
    reassembler: Reassembler,
    /// A packet's frame, reassembled.
    reassembled: Vec<u8>,
    /// The connections TCP segments came for (see [`Heard`]).
    pub(super) heard: Heard,
    /// See [`Self::take_datagram`].
    datagram: bool,
    /// See [`Self::take_segment`].
    segment: Option<(u16, bool)>,
    output: Output,
}

/// The device's sending side.
struct Output {
    network: &'static dyn Network,
    /// The link MTU limited by the routes' MTUs.
    mtu: usize,
    /// The statically configured gateway, if ARP cannot resolve it on the link.
    permanent: Option<Neighbor>,
    /// The next receive supplies the permanent neighbor to smoltcp before any wire traffic.
    gateway_reply: bool,
    /// smoltcp's frame.
    frame: Vec<u8>,
    /// A fragment being made.
    fragment: Vec<u8>,
    /// A packet part sent: its frame, identification, and next fragment's
    /// payload offset, if one is held.
    held: Vec<u8>,
    held_len: usize,
    held_ident: u16,
    held_next: Option<usize>,
    /// When the held packet last made progress.
    held_progress: Instant,
    /// Gives packets their identifications (smoltcp gives 0).
    random: fn() -> u64,
    /// The last packet's identification.
    last_ident: u16,
    /// The time smoltcp last gave.
    now: Instant,
    sent_udp: Vec<u16>,
}

impl Ethernet {
    /// `random` gives packets their identifications.
    pub(super) fn new(
        network: &'static dyn Network,
        ipv4: super::Ipv4Config,
        peer: Option<Peer>,
        random: fn() -> u64,
    ) -> Self {
        let link_mtu = network.mtu();
        let mtu = ipv4.route_mtu.map_or(link_mtu, |route| route.min(link_mtu));
        Self {
            network,
            peer,
            cidr: ipv4.cidr,
            receive: vec![0; ETHERNET_HEADER_LEN + VLAN_TAG_LEN + link_mtu],
            reassembler: Reassembler::default(),
            reassembled: Vec::new(),
            heard: Vec::new(),
            datagram: false,
            segment: None,
            output: Output {
                network,
                mtu,
                permanent: ipv4.gateway_mac.map(|mac| Neighbor {
                    mac,
                    ip: ipv4.gateway,
                }),
                gateway_reply: false,
                frame: vec![0; MAX_SENT_FRAME],
                fragment: vec![0; ETHERNET_HEADER_LEN + mtu],
                held: vec![0; MAX_SENT_FRAME],
                held_len: 0,
                held_ident: 0,
                held_next: None,
                held_progress: Instant::ZERO,
                now: Instant::ZERO,
                random,
                last_ident: 0,
                sent_udp: Vec::new(),
            },
        }
    }

    pub(super) fn gateway_reply_pending(&self) -> bool {
        self.output.gateway_reply
    }

    /// Sends what it can of the held packet.
    pub(super) fn flush(&mut self, now: Instant) {
        self.output.now = now;
        self.output.flush();
    }

    /// Whether a UDP or ICMP packet reached smoltcp since last asked.
    pub(super) fn take_datagram(&mut self) -> bool {
        core::mem::take(&mut self.datagram)
    }

    /// The destination port of the last TCP segment that reached smoltcp,
    /// if one did since last asked, and whether it is a SYN.
    pub(super) fn take_segment(&mut self) -> Option<(u16, bool)> {
        self.segment.take()
    }

    /// UDP source ports transmitted since the last call.
    pub(super) fn take_sent_udp(&mut self) -> Vec<u16> {
        core::mem::take(&mut self.output.sent_udp)
    }

    /// Whether part of a packet is held.
    pub(super) fn holds_packet(&self) -> bool {
        self.output.held_next.is_some()
    }

    pub(super) fn begin_poll(&mut self, now: Instant) {
        self.reassembler.expire(now);
        // Prime smoltcp before ingress: immediate replies aren't retried on a cache miss,
        // and a lookup for another neighbor can rate-limit ARP for the whole interface.
        self.output.gateway_reply = self.output.permanent.is_some();
    }

    /// When a partial packet next expires.
    pub(super) fn next_expiry(&self) -> Option<Instant> {
        self.reassembler.next_expiry()
    }
}

impl phy::Device for Ethernet {
    type RxToken<'a> = RxToken<'a>;
    type TxToken<'a> = EthernetTxToken<'a>;

    fn receive(&mut self, now: Instant) -> Option<(RxToken<'_>, EthernetTxToken<'_>)> {
        self.output.now = now;
        let mac = EthernetAddress(self.network.mac());
        let guest = self.cidr.address();
        let len = if let Some(gateway) = self.output.permanent
            && core::mem::take(&mut self.output.gateway_reply)
        {
            reply(&mut self.receive, gateway, Neighbor { mac, ip: guest })
        } else {
            self.network.receive(&mut self.receive)?
        };
        // Truncated (longer than any the stack sends), or not admitted.
        let len = if len <= self.receive.len() && admits(&self.receive[..len], mac, guest) {
            len
        } else {
            0
        };
        let fragment = EthernetFrame::new_checked(&self.receive[..len])
            .ok()
            .filter(|frame| frame.ethertype() == EthernetProtocol::Ipv4)
            .and_then(|frame| {
                Ipv4Packet::new_checked(frame.payload())
                    .ok()
                    .map(|ip| is_fragment(&ip))
            })
            == Some(true);
        let frame = if !fragment {
            &mut self.receive[..len]
        } else if self
            .reassembler
            .add(&self.receive[..len], now, &mut self.reassembled)
            == Added::Complete
        {
            &mut self.reassembled[..]
        } else {
            // Kept, or dropped: smoltcp sees nothing.
            &mut self.receive[..0]
        };
        if let Ok(mut ethernet) = EthernetFrame::new_checked(&mut *frame)
            && ethernet.ethertype() == EthernetProtocol::Ipv4
        {
            clamp_mss(ethernet.payload_mut(), true, self.output.mtu);
            if let Some((local, remote, syn)) = tcp_segment(ethernet.payload_mut()) {
                self.heard.push((local, remote));
                self.segment = Some((local.port(), syn));
            }
            if let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload_mut()) {
                self.datagram |= matches!(ip.next_header(), IpProtocol::Udp | IpProtocol::Icmp);
            }
        }
        if let Some((
            mut packet,
            ArpRepr::EthernetIpv4 {
                operation,
                source_hardware_addr: sender,
                source_protocol_addr: source,
                target_protocol_addr: target,
                ..
            },
        )) = arp(frame)
        {
            // A node may ask from an address on another interface. Answer without letting
            // smoltcp learn an off-link neighbor or replace a permanent gateway entry.
            let on_link = match self.peer {
                Some(peer) => source == peer.gateway,
                None => self.cidr.contains_addr(&source),
            };
            // RFC 5227 probes use 0.0.0.0: answer them without learning a neighbor.
            if source.is_unspecified()
                || !on_link
                || self
                    .output
                    .permanent
                    .is_some_and(|gateway| source == gateway.ip && sender != gateway.mac)
            {
                if operation == ArpOperation::Request
                    && target == guest
                    && sender.is_unicast()
                    && !source.is_multicast()
                    && !source.is_broadcast()
                    && self.network.can_transmit()
                {
                    let len = reply(
                        frame,
                        Neighbor { mac, ip: target },
                        Neighbor {
                            mac: sender,
                            ip: source,
                        },
                    );
                    self.network.transmit(&frame[..len]);
                }
                return Some((
                    RxToken(&[]),
                    EthernetTxToken {
                        output: &mut self.output,
                        gateway: None,
                    },
                ));
            }
            if let Some(peer) = self.peer {
                packet.set_source_protocol_addr(&peer.neighbor.octets());
            } else if target == guest
                && self
                    .output
                    .permanent
                    .is_some_and(|gateway| source != gateway.ip)
            {
                // Learning another neighbor can evict the gateway in this very poll. Restore it
                // before the next wire frame, whose reply might need it immediately.
                self.output.gateway_reply = true;
            }
        }
        Some((
            RxToken(frame),
            EthernetTxToken {
                output: &mut self.output,
                gateway: self.peer.map(|peer| peer.gateway),
            },
        ))
    }

    fn transmit(&mut self, now: Instant) -> Option<EthernetTxToken<'_>> {
        self.output.now = now;
        self.output.flush();
        (self.output.held_next.is_none() && self.network.can_transmit()).then_some(
            EthernetTxToken {
                output: &mut self.output,
                gateway: self.peer.map(|peer| peer.gateway),
            },
        )
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ethernet;
        capabilities.max_transmission_unit = MAX_SENT_FRAME;
        capabilities
    }
}

impl Output {
    /// Sends what it can of the held packet; drops it after [`HELD_TIMEOUT`]
    /// without progress.
    fn flush(&mut self) {
        let Some(next) = self.held_next else {
            return;
        };
        let held = core::mem::take(&mut self.held);
        let left = self.send_fragments(&held[..self.held_len], self.held_ident, next);
        self.held = held;
        if left != Some(next) {
            self.held_next = left;
            self.held_progress = self.now;
        } else if self.now >= self.held_progress + HELD_TIMEOUT {
            log::debug!("network device dropped the rest of a held packet");
            self.held_next = None;
        }
    }

    /// Sends smoltcp's frame of `len` bytes, fragmenting it if needed.
    fn send_frame(&mut self, len: usize) {
        self.flush();
        let mut frame = core::mem::take(&mut self.frame);
        let mut fragmented = false;
        if let Ok(mut ethernet) = EthernetFrame::new_checked(&mut frame[..len])
            && ethernet.ethertype() == EthernetProtocol::Ipv4
        {
            clamp_mss(ethernet.payload_mut(), false, self.mtu);
            fragmented = len - ETHERNET_HEADER_LEN > self.mtu;
            if let Some(port) = udp_source_port(ethernet.payload_mut()) {
                self.sent_udp.push(port);
            }
            if !fragmented && let Ok(mut ip) = Ipv4Packet::new_checked(ethernet.payload_mut()) {
                ip.set_ident(self.next_ident());
                ip.set_dont_frag(false);
                ip.fill_checksum();
            }
        }
        if !fragmented {
            // Only a reply can find no room.
            if !(self.network.can_transmit() && self.network.transmit(&frame[..len])) {
                log::debug!("network device dropped a {len}-byte frame");
            }
        } else if self.held_next.is_some() {
            // A reply.
            log::debug!("network device dropped a {len}-byte packet");
        } else {
            let ident = self.next_ident();
            if let Some(next) = self.send_fragments(&frame[..len], ident, 0) {
                self.held_len = len;
                self.held_ident = ident;
                self.held_next = Some(next);
                self.held_progress = self.now;
                core::mem::swap(&mut frame, &mut self.held);
            }
        }
        self.frame = frame;
    }

    /// A packet's identification: random, but never the last packet's, which
    /// its receiver may still be reassembling.
    fn next_ident(&mut self) -> u16 {
        let [low, high, ..] = (self.random)().to_le_bytes();
        let mut ident = u16::from_le_bytes([low, high]);
        if ident == self.last_ident {
            ident = ident.wrapping_add(1);
        }
        self.last_ident = ident;
        ident
    }

    /// Sends the IPv4 packet in `frame` as fragments from payload offset
    /// `start`, as Linux's `ip_fragment` does, while the [`Network`] device
    /// has room; returns where it stopped, if it did.
    fn send_fragments(&mut self, frame: &[u8], ident: u16, start: usize) -> Option<usize> {
        let (ethernet, packet) = frame.split_at(ETHERNET_HEADER_LEN);
        let Ok(ip) = Ipv4Packet::new_checked(packet) else {
            return None;
        };
        let header_len = usize::from(ip.header_len());
        let payload = ip.payload();
        let chunk = (self.mtu - header_len) & !7;
        let mut fragment = core::mem::take(&mut self.fragment);
        let mut offset = start;
        let mut next = None;
        while offset < payload.len() {
            let data = &payload[offset..payload.len().min(offset + chunk)];
            let len = ETHERNET_HEADER_LEN + header_len + data.len();
            let (fragment_ethernet, rest) = fragment[..len].split_at_mut(ETHERNET_HEADER_LEN);
            fragment_ethernet.copy_from_slice(ethernet);
            rest[..header_len].copy_from_slice(&packet[..header_len]);
            rest[header_len..].copy_from_slice(data);
            let mut fragment_ip = Ipv4Packet::new_unchecked(rest);
            fragment_ip.set_total_len(u16::try_from(header_len + data.len()).unwrap());
            fragment_ip.set_ident(ident);
            fragment_ip.set_dont_frag(false);
            fragment_ip.set_more_frags(offset + data.len() < payload.len());
            fragment_ip.set_frag_offset(u16::try_from(offset).unwrap());
            fragment_ip.fill_checksum();
            if !(self.network.can_transmit() && self.network.transmit(&fragment[..len])) {
                next = Some(offset);
                break;
            }
            offset += data.len();
        }
        self.fragment = fragment;
        next
    }
}

/// Clamps the MSS option of a TCP SYN in IPv4 `packet` to what a frame of
/// `mtu` carries. A `received` one with a bad checksum is left for smoltcp to
/// drop.
pub(super) fn clamp_mss(packet: &mut [u8], received: bool, mtu: usize) {
    const END: u8 = 0;
    const NOP: u8 = 1;
    const MSS: u8 = 2;
    let max_mss = u16::try_from(mtu - 40).unwrap_or(u16::MAX);
    let Ok(mut ip) = Ipv4Packet::new_checked(packet) else {
        return;
    };
    if ip.next_header() != IpProtocol::Tcp || ip.more_frags() || ip.frag_offset() != 0 {
        return;
    }
    let (source, destination) = (
        IpAddress::from(ip.src_addr()),
        IpAddress::from(ip.dst_addr()),
    );
    let Ok(mut tcp) = TcpPacket::new_checked(ip.payload_mut()) else {
        return;
    };
    if !tcp.syn() || (received && !tcp.verify_checksum(&source, &destination)) {
        return;
    }
    let options = tcp.options_mut();
    let mut at = 0;
    let mut clamped = false;
    while let Some(&kind) = options.get(at) {
        match kind {
            END => break,
            NOP => at += 1,
            _ => {
                let Some(&len) = options.get(at + 1) else {
                    break;
                };
                let len = usize::from(len);
                if len < 2 || at + len > options.len() {
                    break;
                }
                if kind == MSS && len == 4 {
                    let mss = u16::from_be_bytes([options[at + 2], options[at + 3]]);
                    if mss > max_mss {
                        options[at + 2..at + 4].copy_from_slice(&max_mss.to_be_bytes());
                        clamped = true;
                    }
                }
                at += len;
            }
        }
    }
    if clamped {
        tcp.fill_checksum(&source, &destination);
    }
}

/// Whether `frame` from the device may reach the stack: not one to another
/// unicast MAC address (checked before reassembly), nor an IPv4 packet with
/// a martian address, which Linux drops by default (as with
/// `route_localnet` and `accept_local` off): a source on loopback, in
/// `0.0.0.0/8`, or the guest's own (the device cannot carry the guest's own
/// traffic); a destination on loopback or in `0.0.0.0/8`. smoltcp drops
/// broadcast and multicast sources itself. Without this, e.g., a datagram
/// "from 127.0.0.1" would reach a socket connected to a loopback peer.
pub(super) fn admits(frame: &[u8], mac: EthernetAddress, guest: Ipv4Addr) -> bool {
    let Ok(ethernet) = EthernetFrame::new_checked(frame) else {
        return true;
    };
    let destination = ethernet.dst_addr();
    if destination != mac && !destination.is_broadcast() && !destination.is_multicast() {
        return false;
    }
    if ethernet.ethertype() != EthernetProtocol::Ipv4 {
        return true;
    }
    let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else {
        return true;
    };
    let martian = |address: core::net::Ipv4Addr| address.is_loopback() || address.octets()[0] == 0;
    let (source, destination) = (ip.src_addr(), ip.dst_addr());
    !(martian(source) || source == guest || martian(destination))
}

/// Connections, as (local, remote) endpoints, that TCP segments came for,
/// in a run: when smoltcp last heard from a peer, which it counts its
/// timeouts from but does not tell.
pub(super) type Heard = Vec<(SocketAddrV4, SocketAddrV4)>;

/// The connection `packet` (IPv4) is a TCP segment for.
fn tcp_segment(packet: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, bool)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    Some((
        SocketAddrV4::new(ip.dst_addr(), tcp.dst_port()),
        SocketAddrV4::new(ip.src_addr(), tcp.src_port()),
        tcp.syn(),
    ))
}

fn udp_source_port(packet: &[u8]) -> Option<u16> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Udp {
        return None;
    }
    Some(UdpPacket::new_checked(ip.payload()).ok()?.src_port())
}

pub(super) struct RxToken<'a>(&'a [u8]);

impl phy::RxToken for RxToken<'_> {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(self.0)
    }
}

pub(super) struct EthernetTxToken<'a> {
    output: &'a mut Output,
    /// A point-to-point link's actual ARP target.
    gateway: Option<Ipv4Addr>,
}

impl phy::TxToken for EthernetTxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let frame = &mut self.output.frame[..len];
        let result = f(frame);
        if (self.gateway.is_some() || self.output.permanent.is_some())
            && let Some((mut packet, _)) = arp(frame)
        {
            if let Some(target) = self.gateway {
                packet.set_target_protocol_addr(&target.octets());
            }
            // The entry can still be evicted during a burst of ingress frames.
            if let Some(gateway) = self.output.permanent
                && packet.operation() == ArpOperation::Request
                && packet.target_protocol_addr() == gateway.ip.octets()
            {
                self.output.gateway_reply = true;
                return result;
            }
        }
        self.output.send_frame(len);
        result
    }
}
