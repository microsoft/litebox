// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! IPv4 reassembly, for the device (see `device::Ethernet`).

use alloc::vec::Vec;
use core::net::Ipv4Addr;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{ETHERNET_HEADER_LEN, EthernetFrame, IpProtocol, Ipv4Packet};

/// How long fragments wait for the rest, as Linux's `ipfrag_time`.
pub(super) const TIMEOUT: Duration = Duration::from_secs(30);

/// Packets reassembled at once.
pub(super) const MAX_PACKETS: usize = 8;

/// The largest IPv4 packet.
const MAX_PACKET: usize = u16::MAX as usize;

/// What identifies a packet's fragments.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Key {
    source: Ipv4Addr,
    destination: Ipv4Addr,
    protocol: IpProtocol,
    ident: u16,
}

/// A packet being reassembled.
struct Packet {
    key: Key,
    expires: Instant,
    /// The Ethernet and IPv4 headers of its first fragment.
    head: Vec<u8>,
    /// Its payload, as far as received.
    payload: Vec<u8>,
    /// The payload ranges received, ordered.
    parts: Vec<(usize, usize)>,
    /// The payload's length, once known.
    len: Option<usize>,
}

/// IPv4 packets being reassembled, as Linux does: an overlapping (but not
/// duplicate) or empty fragment drops its packet, as does one past 65535
/// bytes with the first fragment's header, or a lack of memory. A new packet
/// beyond [`MAX_PACKETS`] evicts the oldest, so incomplete packets cannot
/// stop reassembly until they expire.
#[derive(Default)]
pub(super) struct Reassembler {
    packets: Vec<Packet>,
}

/// What [`Reassembler::add`] made of a fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Added {
    /// Its packet waits for more.
    Waiting,
    /// It completed its packet, now in the output.
    Complete,
    /// It, or its packet, was dropped.
    Dropped,
}

/// Whether IPv4 `packet` is a fragment.
pub(super) fn is_fragment(packet: &Ipv4Packet<&[u8]>) -> bool {
    packet.more_frags() || packet.frag_offset() != 0
}

impl Reassembler {
    /// Takes the IPv4 fragment in `frame`; puts a completed packet's frame in
    /// `output`.
    pub(super) fn add(&mut self, frame: &[u8], now: Instant, output: &mut Vec<u8>) -> Added {
        self.expire(now);
        let Ok(ethernet) = EthernetFrame::new_checked(frame) else {
            return Added::Dropped;
        };
        let Ok(ip) = Ipv4Packet::new_checked(ethernet.payload()) else {
            return Added::Dropped;
        };
        // smoltcp checks only the bounds.
        if ip.version() != 4 || ip.header_len() < 20 || !ip.verify_checksum() {
            return Added::Dropped;
        }
        let key = Key {
            source: ip.src_addr(),
            destination: ip.dst_addr(),
            protocol: ip.next_header(),
            ident: ip.ident(),
        };
        let data = ip.payload();
        let start = usize::from(ip.frag_offset());
        let end = start + data.len();
        let last = !ip.more_frags();
        if data.is_empty() || (!last && data.len() % 8 != 0) || 20 + end > MAX_PACKET {
            self.drop_packet(key);
            return Added::Dropped;
        }
        let index = if let Some(index) = self.packets.iter().position(|packet| packet.key == key) {
            index
        } else {
            if self.packets.len() >= MAX_PACKETS {
                let oldest = (0..self.packets.len()).min_by_key(|&i| self.packets[i].expires);
                self.packets.swap_remove(oldest.unwrap_or(0));
            } else if self.packets.try_reserve(1).is_err() {
                return Added::Dropped;
            }
            self.packets.push(Packet {
                key,
                expires: now + TIMEOUT,
                head: Vec::new(),
                payload: Vec::new(),
                parts: Vec::new(),
                len: None,
            });
            self.packets.len() - 1
        };
        let packet = &mut self.packets[index];
        if packet.repeats(start, data, last) {
            return Added::Waiting;
        }
        match packet.add(frame, &ip, start, end, last) {
            Some(false) => Added::Waiting,
            Some(true) => {
                let complete = packet.assemble(output);
                self.packets.swap_remove(index);
                if complete {
                    Added::Complete
                } else {
                    Added::Dropped
                }
            }
            None => {
                self.packets.swap_remove(index);
                Added::Dropped
            }
        }
    }

    /// Drops the packets expired by `now`.
    pub(super) fn expire(&mut self, now: Instant) {
        self.packets.retain(|packet| packet.expires > now);
    }

    /// When a packet next expires.
    pub(super) fn next_expiry(&self) -> Option<Instant> {
        self.packets.iter().map(|packet| packet.expires).min()
    }

    fn drop_packet(&mut self, key: Key) {
        self.packets.retain(|packet| packet.key != key);
    }
}

impl Packet {
    /// Whether the fragment is an exact duplicate of one received.
    fn repeats(&self, start: usize, data: &[u8], last: bool) -> bool {
        let end = start + data.len();
        self.parts.contains(&(start, end))
            && self.payload[start..end] == *data
            && last == (self.len == Some(end))
    }

    /// Takes the fragment: whether the packet is now complete, or `None` if
    /// the fragment does not fit.
    fn add(
        &mut self,
        frame: &[u8],
        ip: &Ipv4Packet<&[u8]>,
        start: usize,
        end: usize,
        last: bool,
    ) -> Option<bool> {
        if self
            .parts
            .iter()
            .any(|&(from, to)| start < to && from < end)
        {
            return None;
        }
        let max = self.parts.last().map_or(0, |&(_, to)| to);
        match (last, self.len) {
            (true, Some(_)) => return None,
            (true, None) if end < max => return None,
            (false, Some(len)) if end > len => return None,
            _ => {}
        }
        if start == 0 {
            let head = ETHERNET_HEADER_LEN + usize::from(ip.header_len());
            self.head.try_reserve_exact(head).ok()?;
            self.head.extend_from_slice(&frame[..head]);
        }
        if end > self.payload.capacity() {
            let capacity = end.max((2 * self.payload.capacity()).min(MAX_PACKET));
            self.payload
                .try_reserve_exact(capacity - self.payload.len())
                .ok()?;
        }
        if end > self.payload.len() {
            self.payload.resize(end, 0);
        }
        self.payload[start..end].copy_from_slice(ip.payload());
        self.parts.try_reserve(1).ok()?;
        let at = self.parts.partition_point(|&(from, _)| from < start);
        self.parts.insert(at, (start, end));
        if last {
            self.len = Some(end);
        }
        let Some(len) = self.len else {
            return Some(false);
        };
        let mut covered = 0;
        for &(from, to) in &self.parts {
            if from != covered {
                return Some(false);
            }
            covered = to;
        }
        Some(covered == len && !self.head.is_empty())
    }

    /// Puts the complete packet's frame in `output`, if it fits in a packet
    /// and memory.
    fn assemble(&self, output: &mut Vec<u8>) -> bool {
        let len = self.len.unwrap_or(0);
        let header = self.head.len() - ETHERNET_HEADER_LEN;
        if header + len > MAX_PACKET {
            return false;
        }
        output.clear();
        if output.try_reserve_exact(self.head.len() + len).is_err() {
            return false;
        }
        output.extend_from_slice(&self.head);
        output.extend_from_slice(&self.payload[..len]);
        let mut ip = Ipv4Packet::new_unchecked(&mut output[ETHERNET_HEADER_LEN..]);
        ip.set_total_len(u16::try_from(header + len).unwrap());
        ip.set_more_frags(false);
        ip.set_frag_offset(0);
        ip.fill_checksum();
        true
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    /// The fragments of `payload`, `chunk` bytes each, the first with
    /// `options` bytes of IP options.
    fn fragments(ident: u16, payload: &[u8], chunk: usize, options: usize) -> Vec<Vec<u8>> {
        let count = payload.len().div_ceil(chunk);
        payload
            .chunks(chunk)
            .enumerate()
            .map(|(index, data)| {
                let header = 20 + if index == 0 { options } else { 0 };
                let mut frame = vec![0; ETHERNET_HEADER_LEN + header + data.len()];
                let mut ethernet = EthernetFrame::new_unchecked(&mut frame[..]);
                ethernet.set_ethertype(smoltcp::wire::EthernetProtocol::Ipv4);
                let mut ip = Ipv4Packet::new_unchecked(ethernet.payload_mut());
                ip.set_version(4);
                ip.set_header_len(u8::try_from(header).unwrap());
                ip.set_total_len(u16::try_from(header + data.len()).unwrap());
                ip.set_ident(ident);
                ip.clear_flags();
                ip.set_more_frags(index + 1 < count);
                ip.set_frag_offset(u16::try_from(index * chunk).unwrap());
                ip.set_hop_limit(64);
                ip.set_next_header(IpProtocol::Udp);
                ip.set_src_addr(Ipv4Addr::new(10, 0, 2, 1));
                ip.set_dst_addr(Ipv4Addr::new(10, 0, 2, 15));
                ip.payload_mut().copy_from_slice(data);
                // NOP options.
                frame[ETHERNET_HEADER_LEN + 20..ETHERNET_HEADER_LEN + header].fill(1);
                let mut ip = Ipv4Packet::new_unchecked(&mut frame[ETHERNET_HEADER_LEN..]);
                ip.fill_checksum();
                frame
            })
            .collect()
    }

    fn payload(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| u8::try_from(index % 251).unwrap())
            .collect()
    }

    /// Adds `frames`: what each came to, and the output.
    fn add(
        reassembler: &mut Reassembler,
        frames: &[Vec<u8>],
        now: Instant,
    ) -> (Vec<Added>, Vec<u8>) {
        let mut output = Vec::new();
        let added = frames
            .iter()
            .map(|frame| reassembler.add(frame, now, &mut output))
            .collect();
        (added, output)
    }

    /// Checks that `output` is the whole packet of `payload`.
    fn assert_packet(output: &[u8], payload: &[u8]) {
        let ip = Ipv4Packet::new_checked(&output[ETHERNET_HEADER_LEN..]).unwrap();
        assert!(ip.verify_checksum());
        assert!(!is_fragment(&ip));
        assert_eq!(ip.payload(), payload);
    }

    #[test]
    fn fragments_are_reassembled_in_any_order() {
        let data = payload(3000);
        let frames = fragments(1, &data, 1480, 0);
        let mut reassembler = Reassembler::default();
        let shuffled = [frames[2].clone(), frames[0].clone(), frames[1].clone()];
        let (added, output) = add(&mut reassembler, &shuffled, Instant::ZERO);
        assert_eq!(added, [Added::Waiting, Added::Waiting, Added::Complete]);
        assert_packet(&output, &data);
    }

    #[test]
    fn an_exact_duplicate_is_ignored_but_an_overlap_drops_its_packet() {
        let data = payload(3000);
        let frames = fragments(1, &data, 1480, 0);
        let mut reassembler = Reassembler::default();
        let duplicated = [
            frames[0].clone(),
            frames[0].clone(),
            frames[1].clone(),
            frames[2].clone(),
        ];
        let (added, output) = add(&mut reassembler, &duplicated, Instant::ZERO);
        assert_eq!(added.last(), Some(&Added::Complete));
        assert!(!added.contains(&Added::Dropped));
        assert_packet(&output, &data);
        let overlapping = fragments(2, &data[8..], 1480, 0)[0].clone();
        let mut overlapping_ip = overlapping;
        let mut ip = Ipv4Packet::new_unchecked(&mut overlapping_ip[ETHERNET_HEADER_LEN..]);
        ip.set_ident(1);
        ip.set_frag_offset(8);
        ip.fill_checksum();
        let frames = fragments(1, &data, 1480, 0);
        let (added, _) = add(
            &mut reassembler,
            &[
                frames[0].clone(),
                overlapping_ip,
                frames[1].clone(),
                frames[2].clone(),
            ],
            Instant::ZERO,
        );
        assert_eq!(added[1], Added::Dropped);
        assert!(!added.contains(&Added::Complete));
    }

    #[test]
    fn a_repeat_that_differs_drops_its_packet() {
        let data = payload(3000);
        let frames = fragments(1, &data, 1480, 0);
        let mut changed = frames[1].clone();
        let at = changed.len() - 1;
        changed[at] ^= 1;
        let mut ip = Ipv4Packet::new_unchecked(&mut changed[ETHERNET_HEADER_LEN..]);
        ip.fill_checksum();
        let mut not_last = frames[2].clone();
        let mut ip = Ipv4Packet::new_unchecked(&mut not_last[ETHERNET_HEADER_LEN..]);
        ip.set_more_frags(true);
        ip.fill_checksum();
        for (first, repeat) in [(&frames[1], changed), (&frames[2], not_last)] {
            let mut reassembler = Reassembler::default();
            let (added, _) = add(&mut reassembler, &[first.clone(), repeat], Instant::ZERO);
            assert_eq!(added, [Added::Waiting, Added::Dropped]);
            assert!(reassembler.packets.is_empty());
        }
    }

    #[test]
    fn the_payload_grows_geometrically_to_the_largest_packet() {
        let data = payload(MAX_PACKET - 20);
        let mut reassembler = Reassembler::default();
        let mut capacities = Vec::new();
        for (index, frame) in fragments(1, &data, 1480, 0)[..44].iter().enumerate() {
            let before = reassembler
                .packets
                .first()
                .map_or(0, |packet| packet.payload.capacity());
            add(
                &mut reassembler,
                core::slice::from_ref(frame),
                Instant::ZERO,
            );
            let after = reassembler.packets[0].payload.capacity();
            if (index + 1) * 1480 <= before {
                assert_eq!(after, before, "fragment {index} grew what it fit");
            }
            capacities.push(after);
        }
        capacities.dedup();
        assert!(capacities.len() <= 8, "{capacities:?}");
        assert!(capacities.iter().all(|&capacity| capacity <= MAX_PACKET));
    }

    #[test]
    fn a_packet_is_bounded_with_its_first_fragments_header() {
        let data = payload(MAX_PACKET - 20);
        for (options, complete) in [(0, true), (4, false)] {
            let mut reassembler = Reassembler::default();
            let (added, output) = add(
                &mut reassembler,
                &fragments(1, &data, 1480, options),
                Instant::ZERO,
            );
            assert_eq!(
                added.last(),
                Some(if complete {
                    &Added::Complete
                } else {
                    &Added::Dropped
                })
            );
            if complete {
                assert_packet(&output, &data);
            }
        }
    }

    #[test]
    fn an_empty_fragment_drops_its_packet() {
        let data = payload(3000);
        let frames = fragments(1, &data, 1480, 0);
        let mut first = frames[0][..ETHERNET_HEADER_LEN + 20].to_vec();
        let mut ip = Ipv4Packet::new_unchecked(&mut first[ETHERNET_HEADER_LEN..]);
        ip.set_total_len(20);
        ip.fill_checksum();
        let empty = vec![first; 100];
        let mut reassembler = Reassembler::default();
        let (added, _) = add(&mut reassembler, &empty, Instant::ZERO);
        assert!(added.iter().all(|added| *added == Added::Dropped));
        assert!(reassembler.packets.is_empty());
        let (added, _) = add(
            &mut reassembler,
            &[
                frames[1].clone(),
                empty[0].clone(),
                frames[0].clone(),
                frames[2].clone(),
            ],
            Instant::ZERO,
        );
        assert_eq!(added[1], Added::Dropped);
        assert!(!added.contains(&Added::Complete));
    }

    #[test]
    fn a_fragment_with_no_ipv4_header_is_dropped() {
        let data = payload(3000);
        let first = fragments(1, &data, 1480, 0).swap_remove(0);
        for (version, header_len) in [(6, 20), (4, 16)] {
            let mut frame = first.clone();
            let mut ip = Ipv4Packet::new_unchecked(&mut frame[ETHERNET_HEADER_LEN..]);
            ip.set_version(version);
            ip.set_header_len(header_len);
            ip.fill_checksum();
            let mut reassembler = Reassembler::default();
            let (added, _) = add(&mut reassembler, &[frame], Instant::ZERO);
            assert_eq!(added, [Added::Dropped]);
            assert!(reassembler.packets.is_empty());
        }
    }

    #[test]
    fn fragments_wait_no_longer_than_the_timeout() {
        let data = payload(3000);
        let frames = fragments(1, &data, 1480, 0);
        let mut reassembler = Reassembler::default();
        add(&mut reassembler, &frames[..2], Instant::ZERO);
        let late = Instant::ZERO + TIMEOUT + Duration::from_millis(1);
        let (added, _) = add(&mut reassembler, &frames[2..], late);
        assert_eq!(added, [Added::Waiting]);
    }

    #[test]
    fn a_packet_beyond_the_limit_evicts_the_oldest() {
        let data = payload(3000);
        let mut reassembler = Reassembler::default();
        let packets: Vec<Vec<Vec<u8>>> = (0..=MAX_PACKETS)
            .map(|ident| fragments(u16::try_from(ident).unwrap(), &data, 1480, 0))
            .collect();
        for (second, packet) in (0..).zip(&packets) {
            let (added, _) = add(&mut reassembler, &packet[..1], Instant::from_secs(second));
            assert_eq!(added, [Added::Waiting]);
        }
        let now = Instant::from_secs(i64::try_from(MAX_PACKETS).unwrap());
        for packet in &packets[1..] {
            let (added, output) = add(&mut reassembler, &packet[1..], now);
            assert_eq!(added, [Added::Waiting, Added::Complete]);
            assert_packet(&output, &data);
        }
        // The oldest lost its first fragment.
        let (added, _) = add(&mut reassembler, &packets[0][1..], now);
        assert_eq!(added, [Added::Waiting, Added::Waiting]);
    }
}
