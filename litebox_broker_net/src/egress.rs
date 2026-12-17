// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker authority for outgoing TCP and UDP packets. A TCP connect
//! authorizes one tuple until the connection is released. Each successful
//! UDP enqueue authorizes exactly one datagram, in the socket's send order.
//! Check the complete IP packet before the trusted output path fragments it.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use litebox_broker_core::socket::{GUEST_IPV4_ADDRESS, HOST_GATEWAY_IPV4_ADDRESS};

fn next_hop(peer: Ipv4Addr) -> Ipv4Addr {
    if peer.octets()[..3] == GUEST_IPV4_ADDRESS.octets()[..3] {
        peer
    } else {
        HOST_GATEWAY_IPV4_ADDRESS
    }
}

/// A next-hop binding witnessed on the kernel's receive queue. A driver
/// proposal must never be used as the source of this evidence.
#[derive(Clone, Copy)]
pub struct Neighbor {
    hop: Ipv4Addr,
    remote: [u8; 6],
    local: [u8; 6],
}

impl Neighbor {
    /// Check a reply to an outstanding resolution request using the original
    /// RX bytes, before exposing them to the service. Ignore Ethernet padding.
    pub fn from_reply(local: [u8; 6], hop: Ipv4Addr, rx: &[u8]) -> Option<Self> {
        let arp = rx.get(..42)?;
        let remote: [u8; 6] = arp[6..12].try_into().ok()?;
        (arp[..6] == local
            && remote[0] & 1 == 0
            && remote != [0; 6]
            && remote != local
            && arp[12..22] == [8, 6, 0, 1, 8, 0, 6, 4, 0, 2]
            && arp[22..28] == remote
            && arp[28..32] == hop.octets()
            && arp[32..38] == local
            && arp[38..42] == GUEST_IPV4_ADDRESS.octets())
        .then_some(Self { hop, remote, local })
    }
}

type Flow = (SocketAddrV4, SocketAddrV4);

struct Datagrams {
    local: SocketAddrV4,
    pending: VecDeque<(SocketAddrV4, usize)>,
}

// Only external sockets with traffic need entries. Keep the common case
// (one or a handful of sockets) contiguous, and reuse the UDP ticket slots.
/// The trusted caller records successful, authorized socket operations here.
/// This table is never populated from service-provided packet headers.
#[derive(Default)]
pub struct Grants {
    // The broker's socket ID, not a reusable stack slot. A retired socket
    // finishing its close must not revoke a newer use of the same tuple.
    tcp: Vec<(Flow, u64)>,
    // External UDP source ports are exclusively bound by the broker.
    udp: Vec<Datagrams>,
}

impl Grants {
    pub fn connect(&mut self, id: u64, local: SocketAddrV4, peer: SocketAddrV4) {
        self.tcp.retain(|&(flow, _)| flow != (local, peer));
        self.tcp.push(((local, peer), id));
    }

    pub fn release(&mut self, id: u64) {
        self.tcp.retain(|&(_, owner)| owner != id);
    }

    pub fn enqueue(&mut self, local: SocketAddrV4, peer: SocketAddrV4, len: usize) {
        if let Some(queue) = self.udp.iter_mut().find(|q| q.local == local) {
            queue.pending.push_back((peer, len));
        } else {
            self.udp.push(Datagrams {
                local,
                pending: VecDeque::from([(peer, len)]),
            });
        }
    }

    pub(super) fn pending_datagrams(&self, local: SocketAddrV4) -> usize {
        self.udp
            .iter()
            .find(|q| q.local == local)
            .map_or(0, |q| q.pending.len())
    }

    pub fn discard(&mut self, port: u16) {
        self.udp.retain(|q| q.local.port() != port);
    }

    /// A broadcast Ethernet/IPv4 ARP request for the next hop of an
    /// authorized flow. Never grants permission to advertise a new mapping.
    #[must_use]
    pub fn permits_resolution(&self, mac: [u8; 6], frame: &[u8]) -> bool {
        if frame.len() != 42
            || frame[..6] != [255; 6]
            || frame[6..12] != mac
            || frame[12..22] != [8, 6, 0, 1, 8, 0, 6, 4, 0, 1]
            || frame[22..28] != mac
            || frame[28..32] != GUEST_IPV4_ADDRESS.octets()
            || frame[32..38] != [255; 6]
        {
            return false;
        }
        self.authorized_hop(&frame[38..42])
    }

    fn authorized_hop(&self, hop: &[u8]) -> bool {
        let matches = |peer: SocketAddrV4| next_hop(*peer.ip()).octets() == hop;
        self.tcp.iter().any(|&((_, peer), _)| matches(peer))
            || self
                .udp
                .iter()
                .any(|q| q.pending.front().is_some_and(|&(peer, _)| matches(peer)))
    }

    /// One tightly scoped reply to a hardware-observed ARP query. No
    /// advertisements on behalf of another address, or to unrelated peers.
    pub(super) fn arp_response(&self, mac: [u8; 6], rx: &[u8]) -> Option<[u8; 42]> {
        let request = rx.get(..42)?;
        let remote = &request[6..12];
        if (request[..6] != mac && request[..6] != [255; 6])
            || remote[0] & 1 != 0
            || remote == [0; 6]
            || remote == mac
            || request[12..22] != [8, 6, 0, 1, 8, 0, 6, 4, 0, 1]
            || request[22..28] != *remote
            || request[38..42] != GUEST_IPV4_ADDRESS.octets()
            || !self.authorized_hop(&request[28..32])
        {
            return None;
        }
        let mut reply = [0; 42];
        reply[..6].copy_from_slice(remote);
        reply[6..12].copy_from_slice(&mac);
        reply[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 2]);
        reply[22..28].copy_from_slice(&mac);
        reply[28..32].copy_from_slice(&GUEST_IPV4_ADDRESS.octets());
        reply[32..].copy_from_slice(&request[22..32]);
        Some(reply)
    }

    /// Admit an entire IPv4 proposal against a next-hop binding supplied
    /// independently of the driver. Check L2 before spending a UDP grant.
    #[must_use]
    pub fn admit_frame(&mut self, neighbor: Neighbor, frame: &[u8]) -> bool {
        frame.len() >= 34
            && frame[..6] == neighbor.remote
            && frame[6..12] == neighbor.local
            && frame[12..14] == [8, 0]
            && next_hop(Ipv4Addr::new(frame[30], frame[31], frame[32], frame[33])) == neighbor.hop
            && self.admit(&frame[14..])
    }

    /// Only the fixed IPv4 profile: no options, trailing bytes, or fragments
    /// from the protocol engine. This does not authorize control traffic.
    #[must_use]
    pub fn admit(&mut self, packet: &[u8]) -> bool {
        let Some((header, transport)) = packet.split_at_checked(20) else {
            return false;
        };
        if header[0] != 0x45
            || word(header, 2) as usize != packet.len()
            || word(header, 6) & !0x4000 != 0
            || header[12..16] != GUEST_IPV4_ADDRESS.octets()
            || transport.len() < 8
        {
            return false;
        }
        let local = SocketAddrV4::new(GUEST_IPV4_ADDRESS, word(transport, 0));
        let peer = SocketAddrV4::new(
            Ipv4Addr::new(header[16], header[17], header[18], header[19]),
            word(transport, 2),
        );
        match header[9] {
            6 if transport.len() >= 20 => {
                let header_len = usize::from(transport[12] >> 4) * 4;
                (20..=transport.len()).contains(&header_len)
                    && self.tcp.iter().any(|&(flow, _)| flow == (local, peer))
            }
            17 if usize::from(word(transport, 4)) == transport.len() => self
                .udp
                .iter_mut()
                .find(|q| q.local == local)
                .is_some_and(|q| {
                    q.pending
                        .pop_front_if(|ticket| *ticket == (peer, transport.len() - 8))
                        .is_some()
                }),
            _ => false,
        }
    }
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

#[cfg(test)]
mod tests {
    use super::*;
    const LOCAL: SocketAddrV4 = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 31000);
    const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(10, 0, 2, 100), 7);

    fn packet(protocol: u8) -> [u8; 40] {
        let mut packet = [0; 40];
        packet[0] = 0x45;
        packet[3] = 40;
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&LOCAL.ip().octets());
        packet[16..20].copy_from_slice(&PEER.ip().octets());
        packet[20..22].copy_from_slice(&LOCAL.port().to_be_bytes());
        packet[22..24].copy_from_slice(&PEER.port().to_be_bytes());
        packet[25] = 20;
        packet[32] = 0x50;
        packet
    }

    #[test]
    fn only_the_authorized_tcp_tuple_until_released() {
        let mut grants = Grants::default();
        let packet = packet(6);
        assert!(!grants.admit(&packet));
        grants.connect(1, LOCAL, PEER);
        for i in [0, 3, 6, 7, 9, 12, 16, 20, 22, 32] {
            let mut changed = packet;
            changed[i] ^= 0x10;
            assert!(!grants.admit(&changed));
        }
        for len in 0..packet.len() {
            assert!(!grants.admit(&packet[..len]));
        }
        assert!(grants.admit(&packet));
        grants.connect(2, LOCAL, PEER);
        grants.release(1);
        assert!(grants.admit(&packet));
        grants.release(2);
        assert!(!grants.admit(&packet));
    }

    #[test]
    fn ethernet_checks_precede_datagram_credit() {
        let mut grants = Grants::default();
        let mac = [2, 0, 0, 0, 0, 15];
        let remote = [2, 0, 0, 0, 0, 1];
        let neighbor = Neighbor {
            hop: *PEER.ip(),
            remote,
            local: mac,
        };
        let mut frame = [0; 54];
        frame[..6].copy_from_slice(&remote);
        frame[6..12].copy_from_slice(&mac);
        frame[12..14].copy_from_slice(&[8, 0]);
        frame[14..].copy_from_slice(&packet(17));
        grants.enqueue(LOCAL, PEER, 12);
        for i in [0, 6, 12, 13, 30] {
            let mut forged = frame;
            forged[i] ^= 1;
            assert!(!grants.admit_frame(neighbor, &forged));
        }
        assert!(!grants.admit_frame(
            Neighbor {
                hop: HOST_GATEWAY_IPV4_ADDRESS,
                ..neighbor
            },
            &frame
        ));
        assert!(grants.admit_frame(neighbor, &frame));
        assert!(!grants.admit_frame(neighbor, &frame));
    }

    #[test]
    fn datagrams_cannot_change_peer_length_or_reuse_credit() {
        let mut grants = Grants::default();
        let packet = packet(17);
        grants.enqueue(LOCAL, PEER, 12);
        for i in [19, 21, 23, 25] {
            let mut changed = packet;
            changed[i] ^= 1;
            assert!(!grants.admit(&changed));
        }
        assert!(grants.admit(&packet));
        assert!(!grants.admit(&packet));
        grants.enqueue(LOCAL, PEER, 12);
        grants.discard(LOCAL.port());
        assert!(!grants.admit(&packet));
    }
}
