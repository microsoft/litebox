// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Ethernet admission, reassembly and MSS clamping for the network service.
//! The broker validates proposals independently.

use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use litebox_broker_core::socket::GUEST_IPV4_ADDRESS;
use smoltcp::time::Instant;
use smoltcp::wire::{
    ETHERNET_HEADER_LEN, EthernetAddress, EthernetFrame, EthernetProtocol, IpAddress, IpProtocol,
    Ipv4Packet, TcpPacket,
};

use super::reassembly::{Added, Reassembler, is_fragment};

/// The largest IP packet a frame carries.
const IP_MTU: usize = super::ETHERNET_MTU - ETHERNET_HEADER_LEN;

/// The largest TCP segment a frame carries.
#[expect(clippy::cast_possible_truncation, reason = "a frame's MTU fits")]
const TCP_MSS: u16 = (IP_MTU - 40) as u16;

/// The longest frame smoltcp sends: the largest IPv4 packet.
pub const MAX_SENT_FRAME: usize = ETHERNET_HEADER_LEN + u16::MAX as usize;

/// Reassembly and frame admission shared by the broker and isolated driver.
/// The configured local address is not a valid source on this link.
pub struct Ingress {
    mac: EthernetAddress,
    local: Ipv4Addr,
    reassembler: Reassembler,
    reassembled: Vec<u8>,
}

impl Ingress {
    pub fn new(mac: EthernetAddress, local: Ipv4Addr) -> Self {
        Self {
            mac,
            local,
            reassembler: Reassembler::default(),
            reassembled: Vec::new(),
        }
    }

    pub fn expire(&mut self, now: Instant) {
        self.reassembler.expire(now);
    }
    pub fn next_expiry(&self) -> Option<Instant> {
        self.reassembler.next_expiry()
    }

    /// Empty means a drop or an incomplete datagram. Never lend partial
    /// packets to smoltcp, and check link identity before reassembly.
    pub fn prepare<'a>(&'a mut self, frame: &'a mut [u8], now: Instant) -> &'a [u8] {
        if frame.len() > super::MAX_FRAME_SIZE || !admits(frame, self.mac, self.local) {
            return &[];
        }
        let fragment = EthernetFrame::new_checked(&*frame)
            .ok()
            .filter(|e| e.ethertype() == EthernetProtocol::Ipv4)
            .is_some_and(|e| Ipv4Packet::new_checked(e.payload()).is_ok_and(|ip| is_fragment(&ip)));
        let frame = if !fragment {
            frame
        } else if self.reassembler.add(frame, now, &mut self.reassembled) == Added::Complete {
            &mut self.reassembled[..]
        } else {
            return &[];
        };
        adjust_mss(frame, true);
        frame
    }
}

/// Clamp TCP's MSS for the physical MTU despite the larger virtual MTU.
pub fn adjust_mss(frame: &mut [u8], received: bool) {
    if let Ok(mut ethernet) = EthernetFrame::new_checked(frame)
        && ethernet.ethertype() == EthernetProtocol::Ipv4
    {
        clamp_mss(ethernet.payload_mut(), received);
    }
}

/// Clamps the MSS option of a TCP SYN in IPv4 `packet` to `TCP_MSS`. A
/// `received` one with a bad checksum is left for smoltcp to drop.
pub fn clamp_mss(packet: &mut [u8], received: bool) {
    const END: u8 = 0;
    const NOP: u8 = 1;
    const MSS: u8 = 2;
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
                    if mss > TCP_MSS {
                        options[at + 2..at + 4].copy_from_slice(&TCP_MSS.to_be_bytes());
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
fn admits(frame: &[u8], mac: EthernetAddress, local: Ipv4Addr) -> bool {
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
    !(martian(source) || source == local || martian(destination))
}

/// Parse the UDP endpoints and code of an ICMP unreachable.
/// Parsed here, not by smoltcp, which rejects the usual quote: the
/// datagram's headers and only the start of its payload (e.g., eight bytes,
/// per RFC 792).
pub fn udp_quote(packet: &[u8]) -> Option<(SocketAddrV4, SocketAddrV4, u8)> {
    use smoltcp::wire::{Icmpv4Packet, IpProtocol, Ipv4Packet};
    /// ICMP type 3, and its header's length.
    const DESTINATION_UNREACHABLE: u8 = 3;
    const ICMP_HEADER: usize = 8;
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.header_len() < 20
        || ip.version() != 4
        || ip.next_header() != IpProtocol::Icmp
        || ip.dst_addr() != GUEST_IPV4_ADDRESS
        || !ip.verify_checksum()
    {
        return None;
    }
    let icmp = ip.payload();
    if !Icmpv4Packet::new_checked(icmp).ok()?.verify_checksum() {
        return None;
    }
    if icmp.len() < ICMP_HEADER || icmp[0] != DESTINATION_UNREACHABLE {
        return None;
    }
    let quote = &icmp[ICMP_HEADER..];
    if quote.len() < 20 {
        return None;
    }
    let quoted = Ipv4Packet::new_unchecked(quote);
    let header_len = usize::from(quoted.header_len());
    let ports = quote.get(header_len..header_len + 4)?;
    if header_len < 20 || quoted.next_header() != IpProtocol::Udp {
        return None;
    }
    let source = SocketAddrV4::new(quoted.src_addr(), u16::from_be_bytes([ports[0], ports[1]]));
    let destination =
        SocketAddrV4::new(quoted.dst_addr(), u16::from_be_bytes([ports[2], ports[3]]));
    Some((source, destination, icmp[1]))
}
