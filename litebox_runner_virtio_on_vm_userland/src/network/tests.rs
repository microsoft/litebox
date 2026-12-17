// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use litebox_broker_net::egress::{Grants as TransmissionGrants, Neighbor};
use litebox_broker_net::fragment::fragment;

const MAC: [u8; 6] = [2, 0, 0, 0, 0, 15];
const HOST: [u8; 6] = [2, 0, 0, 0, 0, 1];
const LOCAL: SocketAddrV4 = SocketAddrV4::new(GUEST_IPV4_ADDRESS, 32768);
const PEER: SocketAddrV4 = SocketAddrV4::new(HOST_GATEWAY_IPV4_ADDRESS, 80);

fn exchange(state: &mut Option<Engine>, now: u64, ops: &[Op<'_>]) -> Vec<u8> {
    let mut request = Writer::new(false);
    for &op in ops {
        if let Op::Ingress(frame) = op {
            let mut slot = vec![0; litebox_common_vm_abi::virtio_net::HEADER];
            slot.extend_from_slice(frame);
            assert!(request.push(Op::Ingress(&slot)));
        } else {
            assert!(request.push(op));
        }
    }
    Engine::exchange(state, &request.finish(now).unwrap()).unwrap()
}

fn packet(bytes: &[u8]) -> &[u8] {
    Batch::decode(bytes, true)
        .unwrap()
        .ops
        .into_iter()
        .find_map(|op| match op {
            Op::Egress(packet) => Some(packet),
            _ => None,
        })
        .expect("packet proposal")
}

fn peer() -> Engine {
    Engine::new(Instant::ZERO, 2, HOST, HOST_GATEWAY_IPV4_ADDRESS).unwrap()
}

fn resolve(
    guest: &mut Option<Engine>,
    host: &mut Option<Engine>,
    first: &[u8],
    grants: &mut TransmissionGrants,
) -> Vec<u8> {
    let request = packet(first);
    assert_eq!(&request[..6], &[255; 6]);
    assert_eq!(&request[12..14], &[8, 6]);
    assert!(!TransmissionGrants::default().permits_resolution(MAC, request));
    assert!(grants.permits_resolution(MAC, request));
    for i in 0..request.len() {
        let mut modified = request.to_vec();
        modified[i] ^= 1;
        assert!(!grants.permits_resolution(MAC, &modified));
    }
    let reply = exchange(host, 1, &[Op::Ingress(request)]);
    let arp = packet(&reply);
    assert_eq!(&arp[..6], &MAC);
    assert_eq!(&arp[12..14], &[8, 6]);
    let neighbor = Neighbor::from_reply(MAC, *PEER.ip(), arp).unwrap();
    for i in 0..arp.len() {
        let mut modified = arp.to_vec();
        modified[i] ^= 1;
        assert!(Neighbor::from_reply(MAC, *PEER.ip(), &modified).is_none());
    }
    let resolved = exchange(guest, 1, &[Op::Ingress(arp)]);
    assert_eq!(&packet(&resolved)[..6], &HOST);
    assert!(grants.admit_frame(neighbor, packet(&resolved)));
    resolved
}

fn connected() -> (Option<Engine>, Option<Engine>) {
    let mut host = peer();
    let mut listener = tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0; 8192]),
        tcp::SocketBuffer::new(vec![0; 8192]),
    );
    listener.listen(PEER).unwrap();
    let handle = host.sockets.add(listener);
    host.ids.insert(2, Socket::new(handle, Phase::Connecting));
    let mut host = Some(host);
    let mut guest = None;
    let first = exchange(
        &mut guest,
        1,
        &[Op::Init(1, MAC), Op::Connect(1, LOCAL, PEER)],
    );
    let mut grants = TransmissionGrants::default();
    grants.connect(1, LOCAL, PEER);
    let syn = resolve(&mut guest, &mut host, &first, &mut grants);
    assert!(packet(&syn)[54..].windows(4).any(|x| x == [2, 4, 5, 180])); // MSS 1460
    let deadline = Batch::decode(&syn, true).unwrap().time;
    assert!(deadline > 1 && deadline < u64::MAX);
    let syn_ack = exchange(&mut host, 2, &[Op::Ingress(packet(&syn))]);
    let ack = exchange(&mut guest, 3, &[Op::Ingress(packet(&syn_ack))]);
    assert!(
        Batch::decode(&ack, true)
            .unwrap()
            .ops
            .contains(&Op::Connected(1))
    );
    exchange(&mut host, 4, &[Op::Ingress(packet(&ack))]);
    (guest, host)
}

#[test]
fn ack_in_a_blocked_write_turn_requests_a_retry() {
    let (mut guest, mut host) = connected();
    let full = exchange(&mut guest, 5, &[Op::Write(1, &vec![1; 64 * KIB])]);
    let segment = packet(&full);
    let ack = exchange(&mut host, 6, &[Op::Ingress(segment), Op::Write(2, b"ack")]);
    let blocked = exchange(
        &mut guest,
        7,
        &[Op::Write(1, b"x"), Op::Ingress(packet(&ack))],
    );
    let batch = Batch::decode(&blocked, true).unwrap();
    assert!(batch.ops.contains(&Op::Accepted(1, 0)));
    assert_eq!(batch.time, 7);
    let retry = exchange(&mut guest, 8, &[Op::Write(1, b"x")]);
    assert!(
        Batch::decode(&retry, true)
            .unwrap()
            .ops
            .contains(&Op::Accepted(1, 1))
    );
}

#[test]
fn tcp_crosses_the_mailbox_in_both_directions() {
    let (mut guest, mut host) = connected();
    let write = exchange(&mut guest, 5, &[Op::Write(1, b"hello")]);
    assert!(
        Batch::decode(&write, true)
            .unwrap()
            .ops
            .contains(&Op::Accepted(1, 5))
    );
    let read = exchange(&mut host, 6, &[Op::Ingress(packet(&write)), Op::Read(2, 2)]);
    assert!(
        Batch::decode(&read, true)
            .unwrap()
            .ops
            .contains(&Op::Data(2, b"he"))
    );
    let rest = exchange(&mut host, 7, &[Op::Read(2, 50), Op::Write(2, b"world")]);
    assert!(
        Batch::decode(&rest, true)
            .unwrap()
            .ops
            .contains(&Op::Data(2, b"llo"))
    );
    let response = exchange(
        &mut guest,
        8,
        &[Op::Ingress(packet(&rest)), Op::Read(1, 50)],
    );
    assert!(
        Batch::decode(&response, true)
            .unwrap()
            .ops
            .contains(&Op::Data(1, b"world"))
    );
}

#[test]
fn a_timer_only_turn_retransmits_and_forget_retires_the_id() {
    let mut guest = None;
    let first = exchange(
        &mut guest,
        1,
        &[Op::Init(1, MAC), Op::Connect(42, LOCAL, PEER)],
    );
    let mut grants = TransmissionGrants::default();
    grants.connect(42, LOCAL, PEER);
    let syn = resolve(&mut guest, &mut Some(peer()), &first, &mut grants);
    let deadline = Batch::decode(&syn, true).unwrap().time;
    let retry = exchange(&mut guest, deadline, &[]);
    assert_eq!(&packet(&retry)[34..42], &packet(&syn)[34..42]);
    let done = exchange(&mut guest, deadline + 1, &[Op::Forget(42)]);
    assert_eq!(Batch::decode(&done, true).unwrap().time, u64::MAX);
    let mut stale = Writer::new(false);
    assert!(stale.push(Op::Write(42, b"stale")));
    assert!(Engine::exchange(&mut guest, &stale.finish(deadline + 2).unwrap()).is_none());
}

#[test]
fn an_off_link_connection_resolves_only_the_gateway() {
    let remote = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 88), 443);
    let mut guest = None;
    let first = exchange(
        &mut guest,
        1,
        &[Op::Init(11, MAC), Op::Connect(42, LOCAL, remote)],
    );
    let mut grants = TransmissionGrants::default();
    grants.connect(42, LOCAL, remote);
    let syn = resolve(&mut guest, &mut Some(peer()), &first, &mut grants);
    assert_eq!(packet(&syn)[30..34], remote.ip().octets());
    grants.release(42);
    assert!(!grants.permits_resolution(MAC, packet(&first)));
}

#[test]
fn udp_is_atomic_even_for_maximum_and_empty_datagrams() {
    let mut host = Some(peer());
    let mut guest = None;
    exchange(&mut host, 1, &[Op::BindUdp(1, PEER)]);
    exchange(&mut guest, 1, &[Op::Init(123, MAC), Op::BindUdp(7, LOCAL)]);
    for size in [65507, 0] {
        let bytes = vec![7; size];
        let mut sent = exchange(&mut guest, 1, &[Op::Datagram(7, PEER, &bytes)]);
        if size != 0 {
            let mut grants = TransmissionGrants::default();
            grants.enqueue(LOCAL, PEER, size);
            sent = resolve(&mut guest, &mut host, &sent, &mut grants);
        }
        let frame = packet(&sent);
        assert_eq!(frame.len(), size + 42);
        let mut parts = Vec::new();
        if size == 0 {
            parts.push(frame.to_vec());
        } else {
            let left = fragment(frame, 1, 0, &mut [0; 1514], |part| {
                parts.push(part.to_vec());
                true
            });
            assert_eq!(left, None);
            assert_eq!(parts.len(), 45);
            parts.reverse();
        }
        let mut ops: Vec<_> = parts.iter().map(|f| Op::Ingress(f)).collect();
        ops.push(Op::Read(1, 1));
        let received = exchange(&mut host, 3, &ops);
        let result = if size == 0 {
            received
        } else {
            assert_eq!(Batch::decode(&received, true).unwrap().ops, []);
            exchange(&mut host, 4, &[Op::Read(1, 65507)])
        };
        assert_eq!(
            Batch::decode(&result, true).unwrap().ops,
            [Op::Received(1, LOCAL, &bytes)]
        );
    }
}
