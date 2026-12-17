// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use crate::devices::ConnectState;
use crate::dma::Mmio;
use crate::virtio::pci::tests::{COMMON_LEN, DEVICE_STATUS, DRIVER_OK, FAILED};
use crate::virtio::queue::Buffer;
use crate::virtio::queue::testing::{HeapHal, device_returns};
use alloc::boxed::Box;
use core::ptr::NonNull;

pub(super) const GUEST: u64 = 7;
const PORT: u32 = 1024;
const PEER: u32 = 50000;
pub(super) const ID: ConnectionId = id(PORT, PEER);

const fn id(guest_port: u32, host_port: u32) -> ConnectionId {
    ConnectionId {
        guest_port,
        host_port,
    }
}

/// A packet from the host on connection `id`.
pub(super) fn on(id: ConnectionId, op: u16) -> Header {
    Header {
        src_cid: U64::new(HOST_CID),
        dst_cid: U64::new(GUEST),
        src_port: U32::new(id.host_port),
        dst_port: U32::new(id.guest_port),
        ty: U16::new(TYPE_STREAM),
        op: U16::new(op),
        buf_alloc: U32::new(256 * 1024),
        ..Header::default()
    }
}

pub(super) fn from_host(op: u16) -> Header {
    on(ID, op)
}

fn shutdown_from_host(flags: u32) -> Header {
    Header {
        flags: U32::new(flags),
        ..from_host(op::SHUTDOWN)
    }
}

pub(super) fn packet(header: Header, payload: &[u8]) -> Vec<u8> {
    let mut packet = header.as_bytes().to_vec();
    packet.extend_from_slice(payload);
    packet
}

fn send(stream: &mut Stream, header: Header) {
    stream.receive(&packet(header, &[]));
}

fn send_data_on(stream: &mut Stream, id: ConnectionId, data: &[u8]) {
    let header = Header {
        len: U32::new(u32::try_from(data.len()).unwrap()),
        ..on(id, op::RW)
    };
    stream.receive(&packet(header, data));
}

fn send_data(stream: &mut Stream, data: &[u8]) {
    send_data_on(stream, ID, data);
}

fn controls(stream: &mut Stream) -> Vec<Header> {
    core::iter::from_fn(|| stream.next_control()).collect()
}

fn ops(stream: &mut Stream) -> Vec<u16> {
    controls(stream)
        .iter()
        .map(|header| header.op.get())
        .collect()
}

/// Connection `ID`, accepted, with the response sent.
fn connected() -> Stream {
    let mut s = Stream::new(GUEST);
    send(&mut s, from_host(op::REQUEST));
    assert_eq!(s.take_request(), Some(ID));
    assert!(s.accept(ID));
    assert_eq!(ops(&mut s), [op::RESPONSE]);
    s
}

fn read_all_on(stream: &mut Stream, id: ConnectionId) -> Vec<u8> {
    let mut output = vec![0; 2 * RX_WINDOW as usize];
    let len = stream.read(id, &mut output).unwrap();
    output.truncate(len);
    output
}

fn read_all(stream: &mut Stream) -> Vec<u8> {
    read_all_on(stream, ID)
}

#[test]
fn headers_are_little_endian_with_full_width_cids() {
    let header = Header {
        src_cid: U64::new(0x0102_0304_0506_0708),
        ty: U16::new(0x0a0b),
        fwd_cnt: U32::new(0xdead_beef),
        ..Header::default()
    };
    let bytes = header.as_bytes();
    assert_eq!(bytes[..8], [8, 7, 6, 5, 4, 3, 2, 1]);
    assert_eq!(bytes[28..30], [0x0b, 0x0a]);
    assert_eq!(bytes[40..], [0xef, 0xbe, 0xad, 0xde]);
    assert_eq!(Header::read_from_bytes(bytes).unwrap(), header);
}

#[test]
fn a_request_waits_for_the_user_and_is_accepted() {
    let mut s = Stream::new(GUEST);
    send(&mut s, from_host(op::REQUEST));
    assert_eq!(ops(&mut s), []);
    assert_eq!(s.send_budget(ID), None);
    assert_eq!(s.take_request(), Some(ID));
    assert_eq!(s.take_request(), None);
    assert!(s.accept(ID));
    // Data must wait for the response.
    assert_eq!(s.send_budget(ID), Some(0));
    assert_eq!(
        controls(&mut s),
        [Header {
            src_cid: U64::new(GUEST),
            dst_cid: U64::new(HOST_CID),
            src_port: U32::new(PORT),
            dst_port: U32::new(PEER),
            ty: U16::new(TYPE_STREAM),
            op: U16::new(op::RESPONSE),
            buf_alloc: U32::new(RX_WINDOW),
            ..Header::default()
        }]
    );
    assert_eq!(s.send_budget(ID), Some(256 * 1024));
    assert!(!s.accept(ID));
}

#[test]
fn a_refused_request_is_reset_and_forgotten() {
    let mut s = Stream::new(GUEST);
    send(&mut s, from_host(op::REQUEST));
    let request = s.take_request().unwrap();
    s.refuse(request);
    let refused = controls(&mut s);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        (
            refused[0].op.get(),
            refused[0].src_port.get(),
            refused[0].dst_port.get()
        ),
        (op::RST, PORT, PEER)
    );
    assert!(s.connections.is_empty());
    // The host may ask again.
    send(&mut s, from_host(op::REQUEST));
    assert_eq!(s.take_request(), Some(ID));
}

#[test]
fn many_connections_on_any_ports_are_independent() {
    let mut s = Stream::new(GUEST);
    let ids = [id(PORT, PEER), id(PORT, PEER + 1), id(PORT + 1, PEER)];
    for id in ids {
        send(&mut s, on(id, op::REQUEST));
    }
    // Oldest first.
    for id in ids {
        assert_eq!(s.take_request(), Some(id));
        assert!(s.accept(id));
    }
    assert_eq!(ops(&mut s), [op::RESPONSE; 3]);
    for (i, id) in ids.iter().enumerate() {
        send_data_on(&mut s, *id, &[u8::try_from(i).unwrap(); 3]);
    }
    for (i, id) in ids.iter().enumerate() {
        assert_eq!(read_all_on(&mut s, *id), [u8::try_from(i).unwrap(); 3]);
    }
    // Each is credited on its own.
    let updates = controls(&mut s);
    assert_eq!(updates.len(), 3);
    for (update, id) in updates.iter().zip(ids) {
        assert_eq!(
            (
                update.op.get(),
                update.src_port.get(),
                update.dst_port.get(),
                update.fwd_cnt.get()
            ),
            (op::CREDIT_UPDATE, id.guest_port, id.host_port, 3)
        );
    }
    // One's end leaves the others.
    send(&mut s, on(ids[1], op::RST));
    assert!(s.is_closed(ids[1]));
    assert!(s.live(ids[0]).is_some() && s.live(ids[2]).is_some());
    s.forget(ids[1]);
    assert_eq!(ops(&mut s), []);
    assert_eq!(s.connections.len(), 2);
}

#[test]
fn requests_beyond_the_cap_are_refused() {
    let mut s = Stream::new(GUEST);
    for port in 0..u32::try_from(MAX_CONNECTIONS).unwrap() {
        send(&mut s, on(id(PORT, port), op::REQUEST));
    }
    assert_eq!(ops(&mut s), []);
    send(&mut s, on(id(PORT, PEER), op::REQUEST));
    let refused = controls(&mut s);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        (refused[0].op.get(), refused[0].dst_port.get()),
        (op::RST, PEER)
    );
    assert_eq!(s.requests.len(), MAX_CONNECTIONS);
    // Gone connections count until forgotten.
    let first = s.take_request().unwrap();
    assert!(s.accept(first));
    send(&mut s, on(first, op::RST));
    send(&mut s, on(id(PORT, PEER), op::REQUEST));
    assert_eq!(ops(&mut s), [op::RST]);
    s.forget(first);
    send(&mut s, on(id(PORT, PEER), op::REQUEST));
    assert_eq!(ops(&mut s), []);
    assert_eq!(s.requests.back(), Some(&id(PORT, PEER)));
}

#[test]
fn a_request_the_host_resets_is_dropped() {
    let mut s = Stream::new(GUEST);
    send(&mut s, from_host(op::REQUEST));
    send(&mut s, from_host(op::RST));
    assert_eq!(s.take_request(), None);
    assert!(!s.accept(ID));
    assert_eq!(ops(&mut s), []);
    // Anything else before the response resets it.
    send(&mut s, from_host(op::REQUEST));
    send_data(&mut s, b"early");
    assert_eq!(ops(&mut s), [op::RST]);
    assert_eq!(s.take_request(), None);
    assert!(s.connections.is_empty());
}

#[test]
fn foreign_and_short_packets_are_dropped() {
    let mut s = Stream::new(GUEST);
    for header in [
        Header {
            src_cid: U64::new(3),
            ..from_host(op::REQUEST)
        },
        Header {
            src_cid: U64::new(1 << 32 | HOST_CID),
            ..from_host(op::REQUEST)
        },
        Header {
            dst_cid: U64::new(GUEST + 1),
            ..from_host(op::REQUEST)
        },
        Header {
            ty: U16::new(2),
            ..from_host(op::REQUEST)
        },
    ] {
        send(&mut s, header);
    }
    s.receive(&from_host(op::REQUEST).as_bytes()[..HEADER_SIZE - 1]);
    s.receive(&[]);
    assert_eq!(s.take_request(), None);
    assert_eq!(ops(&mut s), []);
}

#[test]
fn rsts_are_never_answered() {
    let mut s = Stream::new(GUEST);
    send(&mut s, from_host(op::RST));
    assert_eq!(ops(&mut s), []);
    // Others for unknown connections are.
    send(&mut s, from_host(op::RW));
    assert_eq!(ops(&mut s), [op::RST]);
    // Nor are malformed ones on a connection, which they end.
    let malformed = Header {
        len: U32::new(1),
        ..from_host(op::RST)
    };
    let mut s = connected();
    s.receive(malformed.as_bytes());
    assert_eq!(ops(&mut s), []);
    assert!(s.is_closed(ID));
    let mut s = connecting();
    s.receive(malformed.as_bytes());
    assert_eq!(ops(&mut s), []);
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
}

/// Connection `ID`, asked for, with the request sent.
fn connecting() -> Stream {
    let mut s = Stream::new(GUEST);
    assert!(s.connect(ID));
    assert_eq!(ops(&mut s), [op::REQUEST]);
    s
}

#[test]
fn a_connect_requests_the_connection_with_the_credit() {
    let mut s = Stream::new(GUEST);
    assert!(s.connect(ID));
    assert_eq!(s.connect_state(ID), ConnectState::Connecting);
    assert_eq!(
        controls(&mut s),
        [Header {
            src_cid: U64::new(GUEST),
            dst_cid: U64::new(HOST_CID),
            src_port: U32::new(PORT),
            dst_port: U32::new(PEER),
            ty: U16::new(TYPE_STREAM),
            op: U16::new(op::REQUEST),
            buf_alloc: U32::new(RX_WINDOW),
            ..Header::default()
        }]
    );
    // Nothing else until the host answers.
    assert_eq!(s.send_budget(ID), None);
    assert_eq!(s.data_header(ID, 1), None);
    assert_eq!(s.read(ID, &mut [0]), Some(0));
    assert!(!s.is_closed(ID));
    assert_eq!(s.take_request(), None);
    assert_eq!(s.connect_state(ID), ConnectState::Connecting);
}

#[test]
fn the_hosts_response_makes_the_connection_live() {
    let mut s = connecting();
    send(&mut s, from_host(op::RESPONSE));
    assert_eq!(s.connect_state(ID), ConnectState::Established);
    assert_eq!(ops(&mut s), []);
    assert_eq!(s.send_budget(ID), Some(256 * 1024));
    assert_eq!(
        s.data_header(ID, 5).map(|header| header.op.get()),
        Some(op::RW)
    );
    send_data(&mut s, b"reply");
    assert_eq!(read_all(&mut s), b"reply");
    assert_eq!(ops(&mut s), [op::CREDIT_UPDATE]);
    // Gone since, it was still established.
    send(&mut s, from_host(op::RST));
    assert_eq!(s.connect_state(ID), ConnectState::Established);
    assert!(s.is_closed(ID));
}

#[test]
fn the_hosts_rst_refuses_the_connection() {
    let mut s = connecting();
    send(&mut s, from_host(op::RST));
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
    // Not answered, and forgotten: the connection may be asked for again.
    assert_eq!(ops(&mut s), []);
    assert!(s.connections.is_empty());
    assert!(s.connect(ID));
    assert_eq!(ops(&mut s), [op::REQUEST]);
}

#[test]
fn the_hosts_connection_on_a_refused_ones_id_is_not_the_users() {
    let mut s = connecting();
    send(&mut s, from_host(op::RST));
    send(&mut s, from_host(op::REQUEST));
    assert_eq!(s.take_request(), Some(ID));
    assert!(s.accept(ID));
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
}

#[test]
fn anything_but_an_answer_resets_a_connecting_connection() {
    for unexpected in [
        op::REQUEST,
        op::SHUTDOWN,
        op::RW,
        op::CREDIT_UPDATE,
        op::CREDIT_REQUEST,
        0,
        99,
    ] {
        let mut s = connecting();
        send(&mut s, from_host(unexpected));
        assert_eq!(ops(&mut s), [op::RST]);
        assert_eq!(s.connect_state(ID), ConnectState::Failed);
        assert!(s.connections.is_empty());
    }
    // Data, and a malformed answer.
    let mut s = connecting();
    send_data(&mut s, b"early");
    assert_eq!(ops(&mut s), [op::RST]);
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
    let mut s = connecting();
    let header = Header {
        len: U32::new(1),
        ..from_host(op::RESPONSE)
    };
    s.receive(&packet(header, &[]));
    assert_eq!(ops(&mut s), [op::RST]);
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
    // A response before the request went out.
    let mut s = Stream::new(GUEST);
    assert!(s.connect(ID));
    send(&mut s, from_host(op::RESPONSE));
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
    assert_eq!(
        controls(&mut s)
            .iter()
            .map(|header| (header.op.get(), header.dst_port.get()))
            .collect::<Vec<_>>(),
        [(op::RST, PEER)]
    );
}

#[test]
fn connects_on_ids_in_use_or_beyond_the_cap_fail() {
    let mut s = Stream::new(GUEST);
    send(&mut s, from_host(op::REQUEST));
    assert!(!s.connect(ID));
    // The request is untouched.
    assert_eq!(s.take_request(), Some(ID));
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
    assert!(s.accept(ID));
    send(&mut s, from_host(op::RST));
    // Gone, not yet forgotten.
    assert!(!s.connect(ID));
    s.forget(ID);
    for port in 0..u32::try_from(MAX_USER_CONNECTIONS).unwrap() {
        assert!(s.connect(id(PORT, port)));
    }
    assert!(!s.connect(ID));
    assert_eq!(ops(&mut s), [op::REQUEST; MAX_USER_CONNECTIONS]);
    // Live, or gone but not forgotten, they still count.
    let live = id(PORT, 0);
    send(&mut s, on(live, op::RESPONSE));
    assert_eq!(s.connect_state(live), ConnectState::Established);
    assert!(!s.connect(ID));
    send(&mut s, on(live, op::RST));
    assert!(!s.connect(ID));
    s.forget(live);
    assert!(s.connect(ID));
    assert!(!s.connect(id(PORT + 1, PEER)));
}

#[test]
fn the_hosts_requests_are_accepted_with_the_users_connections_at_their_cap() {
    let mut s = Stream::new(GUEST);
    for port in 0..u32::try_from(MAX_USER_CONNECTIONS).unwrap() {
        assert!(s.connect(id(PORT + 1, port)));
    }
    assert!(!s.connect(ID));
    let host = MAX_CONNECTIONS - MAX_USER_CONNECTIONS;
    for port in 0..u32::try_from(host).unwrap() {
        send(&mut s, on(id(PORT, port), op::REQUEST));
        assert_eq!(s.take_request(), Some(id(PORT, port)));
    }
    assert_eq!(s.connections.len(), MAX_CONNECTIONS);
    // Then the table is full: neither end gets more.
    send(&mut s, on(ID, op::REQUEST));
    assert_eq!(s.take_request(), None);
    assert!(!s.connect(id(PORT + 2, PEER)));
}

#[test]
fn forgetting_a_connect_the_host_never_heard_of_sends_nothing() {
    let mut s = Stream::new(GUEST);
    assert!(s.connect(ID));
    s.forget(ID);
    assert_eq!(ops(&mut s), []);
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
}

#[test]
fn a_new_request_drops_the_rst_still_queued_for_its_ports() {
    let mut s = Stream::new(GUEST);
    send(&mut s, from_host(op::REQUEST));
    let request = s.take_request().unwrap();
    s.refuse(request);
    // The host gave up before the RST went out, and asks again.
    send(&mut s, from_host(op::REQUEST));
    assert_eq!(s.take_request(), Some(ID));
    assert!(s.accept(ID));
    assert_eq!(ops(&mut s), [op::RESPONSE]);
    assert!(s.live(ID).is_some());
}

#[test]
fn forgetting_a_connecting_connection_resets_it() {
    let mut s = connecting();
    s.forget(ID);
    assert_eq!(ops(&mut s), [op::RST]);
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
    // Its answer is too late.
    send(&mut s, from_host(op::RESPONSE));
    assert_eq!(ops(&mut s), [op::RST]);
}

#[test]
fn a_transport_reset_fails_connecting_connections_silently() {
    let mut s = connecting();
    s.transport_reset(GUEST + 1);
    assert_eq!(s.connect_state(ID), ConnectState::Failed);
    assert_eq!(ops(&mut s), []);
    assert!(s.connections.is_empty());
    // Asked again, from the new CID.
    assert!(s.connect(ID));
    assert_eq!(controls(&mut s)[0].src_cid, GUEST + 1);
}

#[test]
fn data_is_read_and_credited() {
    let mut s = connected();
    send_data(&mut s, b"hello");
    send_data(&mut s, b" world");
    let mut output = [0; 8];
    assert_eq!(s.read(ID, &mut output), Some(8));
    assert_eq!(&output, b"hello wo");
    // Not yet emptied, nor half the capacity.
    assert_eq!(ops(&mut s), []);
    assert_eq!(s.read(ID, &mut output), Some(3));
    let update = controls(&mut s);
    assert_eq!(update.len(), 1);
    assert_eq!(
        (update[0].op.get(), update[0].fwd_cnt.get()),
        (op::CREDIT_UPDATE, 11)
    );
    assert_eq!(s.read(ID, &mut output), Some(0));
    assert_eq!(ops(&mut s), []);
}

#[test]
fn half_the_capacity_read_is_credited_at_once() {
    let mut s = connected();
    for _ in 0..RX_WINDOW as usize / MAX_PAYLOAD - 1 {
        send_data(&mut s, &[1; MAX_PAYLOAD]);
    }
    let mut output = vec![0; RX_WINDOW as usize / 2];
    assert_eq!(s.read(ID, &mut output), Some(output.len()));
    assert_eq!(ops(&mut s), [op::CREDIT_UPDATE]);
}

#[test]
fn data_around_the_end_of_the_buffer_is_read_in_order() {
    let mut s = connected();
    let data: Vec<u8> = (0..5 * MAX_PAYLOAD)
        .map(|i| u8::try_from(i % 251).unwrap())
        .collect();
    let (first, rest) = data.split_at(3 * MAX_PAYLOAD);
    for chunk in first.chunks(MAX_PAYLOAD) {
        send_data(&mut s, chunk);
    }
    let mut read = vec![0; 2 * MAX_PAYLOAD];
    assert_eq!(s.read(ID, &mut read), Some(read.len()));
    // Past the end of the buffer's memory, which this does not grow.
    let capacity = s.connections[&ID].rx.capacity();
    for chunk in rest.chunks(MAX_PAYLOAD) {
        send_data(&mut s, chunk);
    }
    assert_eq!(s.connections[&ID].rx.capacity(), capacity);
    assert_ne!(s.connections[&ID].rx.as_slices().1, []);
    read.extend(read_all(&mut s));
    assert_eq!(read, data);
}

#[test]
fn a_peer_beyond_its_credit_is_reset() {
    let mut s = connected();
    // Sizes that would double its buffer past the credit.
    send_data(&mut s, &[1]);
    for _ in 0..RX_WINDOW as usize / MAX_PAYLOAD - 1 {
        send_data(&mut s, &[1; MAX_PAYLOAD]);
    }
    send_data(&mut s, &[1; MAX_PAYLOAD - 1]);
    assert!(s.live(ID).is_some());
    assert_eq!(s.connections[&ID].rx.capacity(), RX_WINDOW as usize);
    send_data(&mut s, &[1]);
    assert_eq!(ops(&mut s), [op::RST]);
    // What arrived in its credit can still be read.
    assert!(!s.is_closed(ID));
    assert_eq!(read_all(&mut s).len(), RX_WINDOW as usize);
    assert!(s.is_closed(ID));
    assert_eq!(s.read(ID, &mut [0]), None);
}

#[test]
fn a_payload_beyond_the_packet_is_malformed() {
    let mut s = connected();
    let header = Header {
        len: U32::new(6),
        ..from_host(op::RW)
    };
    s.receive(&packet(header, b"hello"));
    assert_eq!(ops(&mut s), [op::RST]);
    assert!(s.is_closed(ID));
    // Off a connection, it is dropped.
    let mut s = Stream::new(GUEST);
    s.receive(&packet(header, b"hello"));
    assert_eq!(ops(&mut s), []);
    // A packet may be longer than its header says.
    let mut s = connected();
    let header = Header {
        len: U32::new(2),
        ..from_host(op::RW)
    };
    s.receive(&packet(header, b"hello"));
    assert_eq!(read_all(&mut s), b"he");
}

#[test]
fn a_peer_shutting_down_sending_ends_the_stream_after_its_data() {
    let mut s = connected();
    send_data(&mut s, b"bye");
    send(&mut s, shutdown_from_host(SHUTDOWN_SEND));
    assert_eq!(ops(&mut s), []);
    assert_eq!(read_all(&mut s), b"bye");
    assert_eq!(s.read(ID, &mut [0]), None);
    // It still receives.
    assert!(!s.is_closed(ID));
    assert!(s.send_budget(ID).is_some());
    // More data is a violation.
    send_data(&mut s, b"more");
    assert_eq!(ops(&mut s), [op::RST]);
    assert!(s.is_closed(ID));
}

#[test]
fn a_peer_shutting_down_both_ways_is_reset_after_its_data() {
    let mut s = connected();
    send(&mut s, shutdown_from_host(SHUTDOWN_RCV));
    assert_eq!(ops(&mut s), []);
    assert_eq!(s.send_budget(ID), None);
    assert_eq!(s.read(ID, &mut [0]), Some(0));
    send_data(&mut s, b"bye");
    // The flags accumulate.
    send(&mut s, shutdown_from_host(SHUTDOWN_SEND));
    assert_eq!(ops(&mut s), [op::RST]);
    assert!(!s.is_closed(ID));
    assert_eq!(read_all(&mut s), b"bye");
    assert!(s.is_closed(ID));
    // Already reset.
    s.forget(ID);
    assert_eq!(ops(&mut s), []);
    assert!(s.connections.is_empty());
}

#[test]
fn the_status_tells_what_reads_and_writes_would_do() {
    let status = |readable, host_sending_ended, writable| ConnectionStatus {
        readable,
        host_sending_ended,
        writable,
    };
    let mut s = Stream::new(GUEST);
    // Unknown: ended, and writes fail.
    assert_eq!(s.status(ID, false), status(false, true, true));
    send(&mut s, from_host(op::REQUEST));
    assert!(s.accept(s.requests[0]));
    // Data waits for the response.
    assert_eq!(s.status(ID, true), status(false, false, false));
    assert_eq!(ops(&mut s), [op::RESPONSE]);
    assert_eq!(s.status(ID, true), status(false, false, true));
    assert_eq!(s.status(ID, false), status(false, false, false));
    // Without credit.
    let no_credit = Header {
        buf_alloc: U32::new(0),
        ..from_host(op::CREDIT_UPDATE)
    };
    send(&mut s, no_credit);
    assert_eq!(s.status(ID, true), status(false, false, false));
    send(&mut s, from_host(op::CREDIT_UPDATE));
    send_data(&mut s, b"data");
    assert_eq!(s.status(ID, true), status(true, false, true));
    // The host's end comes before its data is read.
    send(&mut s, shutdown_from_host(SHUTDOWN_SEND));
    assert_eq!(s.status(ID, false), status(true, true, false));
    assert_eq!(read_all(&mut s), b"data");
    assert_eq!(s.status(ID, true), status(false, true, true));
    // Writes fail once the host receives no more, or this end shut down
    // sending.
    let mut s = connected();
    send(&mut s, shutdown_from_host(SHUTDOWN_RCV));
    assert_eq!(s.status(ID, false), status(false, false, true));
    let mut s = connected();
    s.shut_down(ID, SHUTDOWN_SEND);
    assert_eq!(s.status(ID, false), status(false, false, true));
    // A reset ends it, after its data.
    send_data(&mut s, b"last");
    send(&mut s, from_host(op::RST));
    assert_eq!(s.status(ID, false), status(true, true, true));
}

#[test]
fn shutting_down_sending_follows_the_data_and_stops_writes() {
    let mut s = connected();
    assert_eq!(s.data_header(ID, 5).unwrap().op, op::RW);
    s.shut_down(ID, SHUTDOWN_SEND);
    assert_eq!(s.send_budget(ID), None);
    assert_eq!(s.data_header(ID, 1), None);
    let shutdown = controls(&mut s);
    assert_eq!(
        shutdown
            .iter()
            .map(|header| (header.op.get(), header.flags.get()))
            .collect::<Vec<_>>(),
        [(op::SHUTDOWN, SHUTDOWN_SEND)]
    );
    // Once only.
    s.shut_down(ID, SHUTDOWN_SEND);
    assert_eq!(ops(&mut s), []);
    // It still receives.
    send_data(&mut s, b"reply");
    assert_eq!(read_all(&mut s), b"reply");
}

#[test]
fn shutting_down_receiving_drops_data_until_shut_down_both_ways() {
    let mut s = connected();
    send_data(&mut s, b"early");
    s.shut_down(ID, SHUTDOWN_RCV);
    let shutdown = controls(&mut s);
    assert_eq!(
        shutdown
            .iter()
            .map(|header| (header.op.get(), header.flags.get()))
            .collect::<Vec<_>>(),
        [(op::SHUTDOWN, SHUTDOWN_RCV)]
    );
    // What the host sent before it knew is dropped, not a violation.
    send_data(&mut s, b"late");
    assert_eq!(ops(&mut s), []);
    assert!(s.live(ID).is_some());
    // What arrived before can still be read, then the stream ends.
    assert_eq!(read_all(&mut s), b"early");
    assert_eq!(s.read(ID, &mut [0]), None);
    // It still sends; its end of sending ends both ways.
    assert!(s.send_budget(ID).is_some());
    s.shut_down(ID, SHUTDOWN_SEND);
    let shutdown = controls(&mut s);
    assert_eq!(
        shutdown
            .last()
            .map(|header| (header.op.get(), header.flags.get())),
        Some((op::SHUTDOWN, SHUTDOWN_BOTH))
    );
    // Data is still dropped, as Linux does.
    send_data(&mut s, b"later");
    assert_eq!(ops(&mut s), []);
    assert!(!s.is_closed(ID));
}

#[test]
fn a_shutdown_waits_for_the_response() {
    let mut s = Stream::new(GUEST);
    send(&mut s, from_host(op::REQUEST));
    let request = s.take_request().unwrap();
    assert!(s.accept(request));
    s.shut_down(ID, SHUTDOWN_SEND);
    assert_eq!(ops(&mut s), [op::RESPONSE, op::SHUTDOWN]);
}

#[test]
fn closing_shuts_down_both_ways_until_the_host_resets() {
    let mut s = connected();
    s.shut_down(ID, SHUTDOWN_BOTH);
    let shutdown = controls(&mut s);
    assert_eq!(
        (shutdown[0].op.get(), shutdown[0].flags.get()),
        (op::SHUTDOWN, SHUTDOWN_BOTH)
    );
    assert_eq!(s.read(ID, &mut [0]), None);
    assert!(!s.is_closed(ID));
    send(&mut s, from_host(op::RST));
    assert!(s.is_closed(ID));
    assert_eq!(ops(&mut s), []);
    // Data after the close is dropped, as Linux does.
    let mut s = connected();
    s.shut_down(ID, SHUTDOWN_BOTH);
    controls(&mut s);
    send_data(&mut s, b"late");
    assert_eq!(ops(&mut s), []);
    assert_eq!(s.read(ID, &mut [0]), None);
    assert!(!s.is_closed(ID));
}

#[test]
fn packets_on_a_gone_connection_are_reset_until_it_is_forgotten() {
    let mut s = connected();
    send_data(&mut s, b"unread");
    send(&mut s, from_host(op::RST));
    assert_eq!(s.send_budget(ID), None);
    // Gone, not yet closed.
    assert!(!s.is_closed(ID));
    send_data(&mut s, b"more");
    send(&mut s, from_host(op::REQUEST));
    let resets = controls(&mut s);
    assert_eq!(
        resets
            .iter()
            .map(|header| (header.op.get(), header.dst_port.get()))
            .collect::<Vec<_>>(),
        [(op::RST, PEER); 2]
    );
    assert_eq!(s.take_request(), None);
    assert_eq!(read_all(&mut s), b"unread");
    assert!(s.is_closed(ID));
    s.forget(ID);
    assert_eq!(ops(&mut s), []);
    send(&mut s, from_host(op::REQUEST));
    assert_eq!(s.take_request(), Some(ID));
}

#[test]
fn forgetting_a_live_connection_resets_it() {
    let mut s = connected();
    send_data(&mut s, b"unread");
    s.forget(ID);
    let reset = controls(&mut s);
    assert_eq!(reset.len(), 1);
    assert_eq!(
        (reset[0].op.get(), reset[0].dst_port.get()),
        (op::RST, PEER)
    );
    assert!(s.is_closed(ID));
    assert_eq!(s.read(ID, &mut [0]), None);
}

#[test]
fn unexpected_operations_reset_the_connection() {
    for unexpected in [0, op::REQUEST, op::RESPONSE, 99] {
        let mut s = connected();
        send(&mut s, from_host(unexpected));
        assert_eq!(ops(&mut s), [op::RST]);
        assert!(s.is_closed(ID));
    }
}

#[test]
fn a_transport_reset_loses_the_connections_silently() {
    let mut s = connected();
    send(&mut s, on(id(PORT, PEER + 1), op::REQUEST));
    send(&mut s, from_host(op::CREDIT_REQUEST));
    s.transport_reset(GUEST + 1);
    assert_eq!(ops(&mut s), []);
    assert!(s.is_closed(ID));
    assert_eq!(s.take_request(), None);
    s.forget(ID);
    assert_eq!(ops(&mut s), []);
    // The new CID is used.
    send(&mut s, from_host(op::REQUEST));
    assert_eq!(s.take_request(), None);
    send(
        &mut s,
        Header {
            dst_cid: U64::new(GUEST + 1),
            ..from_host(op::REQUEST)
        },
    );
    let request = s.take_request().unwrap();
    assert!(s.accept(request));
    assert_eq!(controls(&mut s)[0].src_cid, GUEST + 1);
}

#[test]
fn credit_follows_the_peer_with_wrapping_counters() {
    let mut s = connected();
    assert_eq!(s.data_header(ID, 1000).unwrap().len, 1000);
    assert_eq!(s.send_budget(ID), Some(256 * 1024 - 1000));
    send(
        &mut s,
        Header {
            fwd_cnt: U32::new(1000),
            ..from_host(op::CREDIT_UPDATE)
        },
    );
    assert_eq!(s.send_budget(ID), Some(256 * 1024));
    // Counters wrap.
    s.live(ID).unwrap().tx_cnt = u32::MAX - 9;
    send(
        &mut s,
        Header {
            buf_alloc: U32::new(100),
            fwd_cnt: U32::new(u32::MAX - 9),
            ..from_host(op::CREDIT_UPDATE)
        },
    );
    assert_eq!(
        s.data_header(ID, 30).map(|header| header.len.get()),
        Some(30)
    );
    assert_eq!(s.live(ID).unwrap().tx_cnt, 20);
    assert_eq!(s.send_budget(ID), Some(70));
    assert_eq!(s.data_header(ID, 71), None);
    // Bogus numbers give no credit.
    send(
        &mut s,
        Header {
            buf_alloc: U32::new(100),
            fwd_cnt: U32::new(1000),
            ..from_host(op::CREDIT_UPDATE)
        },
    );
    assert_eq!(s.send_budget(ID), Some(0));
}

#[test]
fn credit_requests_are_answered() {
    let mut s = connected();
    send(&mut s, from_host(op::CREDIT_REQUEST));
    let update = controls(&mut s);
    assert_eq!(
        (update[0].op.get(), update[0].buf_alloc.get()),
        (op::CREDIT_UPDATE, RX_WINDOW)
    );
}

#[test]
fn data_carries_the_reader_progress() {
    let mut s = connected();
    send_data(&mut s, b"request");
    assert_eq!(read_all(&mut s).len(), 7);
    let data = s.data_header(ID, 3).unwrap();
    assert_eq!(
        (data.op.get(), data.fwd_cnt.get(), data.len.get()),
        (op::RW, 7, 3)
    );
    // Data carries the pending credit update.
    assert_eq!(ops(&mut s), []);
}

#[test]
fn resets_for_unknown_connections_are_bounded() {
    let mut s = connected();
    for port in 0..2 * u32::try_from(MAX_RESETS).unwrap() {
        send(&mut s, on(id(PORT + 1, port), op::RW));
    }
    // The connection's own reset is kept.
    send(&mut s, from_host(op::RESPONSE));
    let resets = controls(&mut s);
    assert_eq!(resets.len(), MAX_RESETS + 1);
    assert_eq!(resets.last().unwrap().dst_port, PEER);
}

#[test]
fn connection_resets_are_bounded_too() {
    let mut s = Stream::new(GUEST);
    for round in 0..3 {
        for port in 0..u32::try_from(MAX_CONNECTIONS).unwrap() {
            send(&mut s, on(id(PORT, round * 1000 + port), op::REQUEST));
            let request = s.take_request().unwrap();
            s.refuse(request);
        }
    }
    assert_eq!(controls(&mut s).len(), MAX_QUEUED_RESETS);
}

// The transport: the driver on a device the test plays.

/// The registers' words: the common configuration's, the notify
/// region's, then the device configuration's.
const COMMON_WORDS: usize = COMMON_LEN.div_ceil(8);
const REGISTER_WORDS: usize = COMMON_WORDS + 2;

/// The test, playing the device: its registers, in heap memory, and by
/// queue index, the next available entry to take and used entry to fill.
/// A driver brought up on it must be dropped first (declared after it).
pub(super) struct Device {
    registers: NonNull<[u64; REGISTER_WORDS]>,
    next_avail: [u16; 3],
    next_used: [u16; 3],
}

impl Device {
    pub(super) fn new(guest_cid: u64) -> Self {
        let device = Self {
            registers: NonNull::from(Box::leak(Box::new([0; REGISTER_WORDS]))),
            next_avail: [0; 3],
            next_used: [0; 3],
        };
        device.set_guest_cid(guest_cid);
        device
    }

    /// `len` bytes of the registers, from word `word`.
    fn mmio(&self, word: usize, len: usize) -> Mmio {
        assert!(word * 8 + len <= REGISTER_WORDS * 8);
        // Safety: within the registers, which only the test and the
        // driver's transport access, as registers, while they live.
        unsafe { Mmio::new(self.registers.cast::<u64>().add(word).cast(), len) }
    }

    pub(super) fn set_guest_cid(&self, cid: u64) {
        let config = self.mmio(COMMON_WORDS + 1, 8);
        #[expect(clippy::cast_possible_truncation, reason = "split into words")]
        {
            config.write_u32(0, cid as u32);
            config.write_u32(4, (cid >> 32) as u32);
        }
    }

    fn status(&self) -> u8 {
        self.mmio(0, COMMON_LEN).read_u8(DEVICE_STATUS)
    }

    pub(super) fn hardware(&self) -> Result<Hardware, Error> {
        let transport = PciTransport::fake(
            self.mmio(0, COMMON_LEN),
            self.mmio(COMMON_WORDS, 8),
            self.mmio(COMMON_WORDS + 1, 8),
        );
        Hardware::bring_up(&HeapHal, transport)
    }

    /// How many buffers the driver made available on `queue` that the
    /// device has yet to take.
    fn available(&self, queue: &VirtQueue) -> usize {
        let next = self.next_avail[usize::from(queue.index())];
        let mut count = 0;
        while queue.device_takes(next.wrapping_add(count)).is_some() {
            count += 1;
        }
        usize::from(count)
    }

    /// Takes the next buffer the driver made available on `queue`: its
    /// head, descriptor and memory.
    fn take(&mut self, queue: &VirtQueue) -> Option<(u16, Buffer, *mut u8)> {
        let slot = &mut self.next_avail[usize::from(queue.index())];
        let (head, buffer) = queue.device_takes(*slot)?;
        *slot = slot.wrapping_add(1);
        // `HeapHal`'s physical addresses are virtual ones.
        let memory = core::ptr::with_exposed_provenance_mut(usize::try_from(buffer.pa).unwrap());
        Some((head, buffer, memory))
    }

    /// Returns chain `head` on `queue`, with `len` bytes written.
    fn give_back(&mut self, queue: &VirtQueue, head: u16, len: usize) {
        let slot = &mut self.next_used[usize::from(queue.index())];
        device_returns(queue, *slot, u32::from(head), u32::try_from(len).unwrap());
        *slot = slot.wrapping_add(1);
    }

    /// Delivers `packet` in the next posted receive buffer: its head.
    pub(super) fn deliver(&mut self, driver: &Hardware, packet: &[u8]) -> u16 {
        let (head, buffer, memory) = self.take(&driver.rx).expect("a receive buffer");
        assert!(buffer.device_writes && packet.len() <= buffer.len as usize);
        // Safety: a buffer the driver lent the device to write, at least
        // `packet.len()` bytes long.
        unsafe { core::ptr::copy_nonoverlapping(packet.as_ptr(), memory, packet.len()) };
        self.give_back(&driver.rx, head, packet.len());
        head
    }

    /// Complete an RX descriptor without touching the posted memory.
    pub(super) fn return_unwritten(&mut self, driver: &Hardware) -> u16 {
        let (head, _, _) = self.take(&driver.rx).expect("a receive buffer");
        self.give_back(&driver.rx, head, HEADER_SIZE);
        head
    }

    /// Reports event `id` in the next posted event buffer.
    pub(super) fn event(&mut self, driver: &Hardware, id: u32) {
        let (head, buffer, memory) = self.take(&driver.event).expect("an event buffer");
        assert!(buffer.device_writes && buffer.len as usize == EVENT_SIZE);
        // Safety: a buffer the driver lent the device to write,
        // `EVENT_SIZE` bytes long.
        unsafe {
            core::ptr::copy_nonoverlapping(id.to_le_bytes().as_ptr(), memory, EVENT_SIZE);
        };
        self.give_back(&driver.event, head, EVENT_SIZE);
    }

    /// Takes the packets the driver sent, and returns their buffers.
    pub(super) fn sent(&mut self, driver: &Hardware) -> Vec<(Header, Vec<u8>)> {
        core::iter::from_fn(|| {
            let (head, buffer, memory) = self.take(&driver.tx)?;
            assert!(!buffer.device_writes);
            let mut packet = vec![0; buffer.len as usize];
            // Safety: a buffer the driver lent the device to read,
            // `buffer.len` bytes long.
            unsafe {
                core::ptr::copy_nonoverlapping(memory, packet.as_mut_ptr(), packet.len());
            };
            self.give_back(&driver.tx, head, 0);
            let (header, payload) = Header::read_from_prefix(&packet).unwrap();
            assert_eq!(header.len.get() as usize, payload.len());
            Some((header, payload.to_vec()))
        })
        .collect()
    }

    pub(super) fn sent_ops(&mut self, driver: &Hardware) -> Vec<u16> {
        let sent = self.sent(driver);
        sent.iter().map(|(header, _)| header.op.get()).collect()
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        // Safety: leaked in `new`; the driver, which accessed it, is
        // dropped.
        drop(unsafe { Box::from_raw(self.registers.as_ptr()) });
    }
}

#[test]
fn bring_up_reads_the_guest_cid_and_lends_the_receive_and_event_buffers() {
    let device = Device::new(GUEST);
    let driver = device.hardware().unwrap();
    assert_eq!(driver.guest_cid, GUEST);
    assert_ne!(device.status() & DRIVER_OK, 0);
    assert_eq!(device.available(&driver.rx), usize::from(RX_BUFFERS));
    assert_eq!(device.available(&driver.event), usize::from(EVENT_BUFFERS));
    assert_eq!(device.available(&driver.tx), 0);
    // Dropping the driver resets the device.
    drop(driver);
    assert_eq!(device.status(), 0);
}

#[test]
fn invalid_guest_cids_fail_bring_up() {
    for cid in [0, 1, HOST_CID, u64::from(u32::MAX), 1 << 32 | GUEST] {
        let device = Device::new(cid);
        assert_eq!(device.hardware().err(), Some(Error::BadStructure("device")));
        assert_ne!(device.status() & FAILED, 0);
    }
}

// Model the broker side for stream protocol tests only.
impl Stream {
    /// A packet the device delivered: everything it wrote to the buffer.
    fn receive(&mut self, packet: &[u8]) {
        let Ok((header, rest)) = Header::read_from_prefix(packet) else {
            return;
        };
        if self.receive_header(header, rest.len()) {
            let rx = &mut self.connections.get_mut(&header.connection()).unwrap().rx;
            let len = header.len.get() as usize;
            assert!(make_room(rx, len, RX_WINDOW));
            rx.extend(&rest[..len]);
        }
    }

    /// Refuses a requested connection.
    fn refuse(&mut self, id: ConnectionId) {
        if self
            .connections
            .get(&id)
            .is_some_and(|connection| connection.phase == Phase::Requested)
        {
            self.reset(id);
        }
    }

    /// What became of connection `id`, which the user [`Self::connect`]ed.
    fn connect_state(&self, id: ConnectionId) -> ConnectState {
        let connection = self
            .connections
            .get(&id)
            .filter(|connection| connection.by_user);
        match connection.map(|connection| connection.phase) {
            Some(Phase::Connecting) => ConnectState::Connecting,
            Some(Phase::Live | Phase::Gone) => ConnectState::Established,
            Some(Phase::Requested) | None => ConnectState::Failed,
        }
    }

    /// Copies data received on connection `id` into `output`: how much, or
    /// `None` at the end of the stream (there is no such connection, or no
    /// more data will come).
    fn read(&mut self, id: ConnectionId, output: &mut [u8]) -> Option<usize> {
        let connection = self.connections.get_mut(&id)?;
        if connection.rx.is_empty() {
            let ended = connection.phase == Phase::Gone
                || connection.peer.shutdown & SHUTDOWN_SEND != 0
                || connection.shutdown & SHUTDOWN_RCV != 0;
            return if ended { None } else { Some(0) };
        }
        let len = read_buffer(&mut connection.rx, output);
        Self::consume(connection, len);
        Some(len)
    }

    /// Whether connection `id` is gone and its data read, or unknown: the
    /// user [`Self::forget`]s it then.
    fn is_closed(&self, id: ConnectionId) -> bool {
        self.connections
            .get(&id)
            .is_none_or(|connection| connection.phase == Phase::Gone && connection.unread == 0)
    }
}
