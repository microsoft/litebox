// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use crate::virtio::vsock::Driver;
use crate::virtio::vsock::tests::{Device, GUEST, ID, from_host, on, packet};
use crate::virtio::vsock::{EVENT_TRANSPORT_RESET, Header};

fn queues(device: &Device) -> VsockDevice {
    VsockDevice::new(device.hardware().unwrap())
}

fn process(q: &mut VsockDevice, driver: &mut Driver) -> Batch {
    let mut batch = Batch::decode(q.grant().unwrap().bytes()).unwrap();
    assert!(q.grant().is_none());
    driver.process(&mut batch);
    Batch::decode(batch.bytes()).unwrap()
}

fn run(q: &mut VsockDevice, driver: &mut Driver) {
    let batch = process(q, driver);
    assert!(q.submit(&batch));
    assert!(!q.submit(&batch));
}

fn connected(device: &mut Device) -> (VsockDevice, Driver) {
    let mut q = queues(device);
    let mut driver = Driver::default();
    assert!(q.connect(ID));
    run(&mut q, &mut driver);
    assert_eq!(device.sent_ops(&q.device), [op::REQUEST]);
    assert_eq!(q.connect_state(ID), ConnectState::Connecting);
    device.deliver(&q.device, &packet(from_host(op::RESPONSE), &[]));
    run(&mut q, &mut driver);
    assert_eq!(q.connect_state(ID), ConnectState::Established);
    (q, driver)
}

fn receive_batch(device: &mut Device, q: &mut VsockDevice, driver: &mut Driver, first: u8) {
    let header = Header {
        len: 4096.into(),
        ..from_host(op::RW)
    };
    for byte in first..first + 16 {
        device.deliver(&q.device, &packet(header, &[byte; 4096]));
    }
    run(q, driver);
}

#[test]
fn polling_an_idle_device_needs_no_driver() {
    let mut device = Device::new(GUEST);
    let mut q = queues(&device);
    assert!(!q.pending());
    assert!(q.grant().is_none());
    device.deliver(&q.device, &packet(from_host(op::REQUEST), &[]));
    assert!(q.pending());
    run(&mut q, &mut Driver::default());
    assert_eq!(q.take_request(), Some(ID));
}

#[test]
fn a_receive_buffer_returned_unwritten_replays_nothing() {
    let mut device = Device::new(GUEST);
    let mut q = queues(&device);
    let mut driver = Driver::default();
    let slot = device.deliver(&q.device, &packet(from_host(op::REQUEST), &[]));
    run(&mut q, &mut driver);
    assert_eq!(q.take_request(), Some(ID));
    q.forget(ID);
    run(&mut q, &mut driver);
    assert_eq!(device.sent_ops(&q.device), [op::RST]);

    // Cycle back to the reposted request buffer, then return it untouched.
    for _ in 1..RX_BUFFERS {
        device.deliver(&q.device, &packet(from_host(op::RST), &[]));
    }
    assert_eq!(device.return_unwritten(&q.device), slot);
    run(&mut q, &mut driver);
    assert_eq!(q.take_request(), None);
    assert_eq!(device.sent_ops(&q.device), [] as [u16; 0]);
}

#[test]
fn transmit_splits_payloads_at_the_hardware_slot_limit() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    let bytes = alloc::vec![7; MAX_PAYLOAD + 1];
    assert_eq!(q.write(ID, &bytes), Some(bytes.len()));
    run(&mut q, &mut driver);
    let sent = device.sent(&q.device);
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].1, bytes[..MAX_PAYLOAD]);
    assert_eq!(sent[1].1, bytes[MAX_PAYLOAD..]);
}

#[test]
fn two_rx_batches_fit_and_wrapped_reads_return_credit_in_order() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    receive_batch(&mut device, &mut q, &mut driver, 0);
    receive_batch(&mut device, &mut q, &mut driver, 16);
    assert_eq!(device.sent_ops(&q.device), [] as [u16; 0]);

    let mut bytes = alloc::vec![0; 128 * 1024];
    let half = bytes.len() / 2;
    assert_eq!(q.read(ID, &mut bytes[..half - 1]), Some(half - 1));
    run(&mut q, &mut driver);
    assert_eq!(device.sent_ops(&q.device), [] as [u16; 0]);
    assert_eq!(q.read(ID, &mut bytes[half - 1..half]), Some(1));
    run(&mut q, &mut driver);
    let sent = device.sent(&q.device);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0.op, op::CREDIT_UPDATE);
    assert_eq!(sent[0].0.buf_alloc, 128 * 1024);
    assert_eq!(sent[0].0.fwd_cnt, 64 * 1024);
    for (i, byte) in bytes[..half].iter().enumerate() {
        assert_eq!(usize::from(*byte), i / 4096);
    }

    receive_batch(&mut device, &mut q, &mut driver, 32);
    assert_eq!(q.sockets.get(ID).unwrap().rx.as_slices().1.len(), half);
    assert_eq!(q.read(ID, &mut bytes), Some(bytes.len()));
    for (i, byte) in bytes.iter().enumerate() {
        assert_eq!(usize::from(*byte), 16 + i / 4096);
    }
    run(&mut q, &mut driver);
    assert_eq!(device.sent(&q.device)[0].0.fwd_cnt, 192 * 1024);
}

#[test]
fn rx_overflow_resets_the_stream_and_cannot_be_forced_through() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    receive_batch(&mut device, &mut q, &mut driver, 0);
    receive_batch(&mut device, &mut q, &mut driver, 16);
    let extra = Header {
        len: 1.into(),
        ..from_host(op::RW)
    };
    device.deliver(&q.device, &packet(extra, b"x"));
    let reply = process(&mut q, &mut driver);
    let mut forged = reply.clone();
    forged.rx[0].action = DELIVER;
    assert!(!q.valid(q.granted.as_ref().unwrap(), &forged));
    assert!(q.submit(&reply));
    assert_eq!(device.sent_ops(&q.device), [op::RST]);
    assert_eq!(q.sockets.get(ID).unwrap().rx.len(), 128 * 1024);
}

#[test]
fn larger_rx_window_does_not_increase_tx_staging() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    let data = alloc::vec![0; 128 * 1024];
    assert_eq!(q.write(ID, &data), Some(64 * 1024));
    assert_eq!(q.write(ID, b"x"), Some(0));
    assert!(!q.status(ID).writable);
    let mut reply = process(&mut q, &mut driver);
    reply.rows[0].credit = 64 * 1024 + 1;
    assert!(!q.submit(&reply));
    assert_eq!(device.sent_ops(&q.device), [] as [u16; 0]);
}

#[test]
fn host_request_and_data_use_original_slots_and_return_credit_after_read() {
    let mut device = Device::new(GUEST);
    let mut q = queues(&device);
    let mut driver = Driver::default();
    // Same ports, invalid CID: only the second request is admissible.
    let mut bad = from_host(op::REQUEST);
    bad.dst_cid = (GUEST + 1).into();
    device.deliver(&q.device, &packet(bad, &[]));
    device.deliver(&q.device, &packet(from_host(op::REQUEST), &[]));
    run(&mut q, &mut driver);
    assert_eq!(q.take_request(), Some(ID));
    assert_eq!(q.take_request(), None);
    assert!(q.accept(ID));
    assert_eq!(q.write(ID, b"later"), Some(0));
    run(&mut q, &mut driver);
    assert_eq!(device.sent_ops(&q.device), [op::RESPONSE]);
    let mut data = from_host(op::RW);
    data.len = 5.into();
    device.deliver(&q.device, &packet(data, b"hello"));
    let mut reply = process(&mut q, &mut driver);
    // Neither a changed port nor a changed length in the reply selects bytes.
    reply.rx[0].header.src_port = 0.into();
    reply.rx[0].header.len = u32::MAX.into();
    assert!(q.submit(&reply));
    assert!(q.status(ID).readable);
    let mut bytes = [0; 8];
    assert_eq!(q.read(ID, &mut bytes), Some(5));
    assert_eq!(&bytes[..5], b"hello");
    run(&mut q, &mut driver);
    let sent = device.sent(&q.device);
    assert_eq!(sent[0].0.op, op::CREDIT_UPDATE);
    assert_eq!(sent[0].0.fwd_cnt, 5);
}

#[test]
fn insertion_during_a_grant_does_not_redirect_staged_data() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    assert_eq!(q.write(ID, b"first"), Some(5));
    let reply = process(&mut q, &mut driver);
    let earlier = ConnectionId {
        guest_port: ID.guest_port - 1,
        ..ID
    };
    assert!(q.connect(earlier));
    assert!(!q.connect(ID));
    assert!(q.submit(&reply));
    let sent = device.sent(&q.device);
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0].0.src_port, ID.guest_port);
    assert_eq!(sent[0].1, b"first");
    let next = q.grant().unwrap();
    assert_eq!(next.rows()[0].id(), earlier);
    assert_eq!(next.rows()[1].id(), ID);
}

#[test]
fn table_is_lazy_bounded_and_keeps_existing_entries() {
    let mut table = Sockets::default();
    assert_eq!(table.entries.capacity(), 0);
    let key = |port| ConnectionId {
        guest_port: port,
        ..ID
    };
    let limit = u32::try_from(MAX_CONNECTIONS).unwrap();
    for port in (1..=limit).rev() {
        assert!(table.insert(
            key(port),
            Socket {
                consumed: port,
                ..Socket::default()
            }
        ));
    }
    assert!(!table.insert(key(limit + 1), Socket::default()));
    table.remove(key(2));
    assert!(!table.insert(key(1), Socket::default()));
    assert!(table.insert(key(limit + 1), Socket::default()));
    assert_eq!(table.get(key(1)).unwrap().consumed, 1);
    assert!(table.get(key(2)).is_none());
    assert!(table.entries.windows(2).all(|pair| pair[0].0 < pair[1].0));
}

#[test]
fn local_receive_shutdown_returns_eof_after_buffered_data() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    let mut data = from_host(op::RW);
    data.len = 1.into();
    device.deliver(&q.device, &packet(data, b"x"));
    run(&mut q, &mut driver);
    q.shutdown_receiving(ID);
    let mut byte = [0];
    assert_eq!(q.read(ID, &mut byte), Some(1));
    assert_eq!(byte, *b"x");
    assert_eq!(q.read(ID, &mut byte), None);
}

#[test]
fn shutdown_does_not_admit_new_data_after_eof() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    let mut data = from_host(op::RW);
    data.len = 1.into();
    device.deliver(&q.device, &packet(data, b"x"));
    let reply = process(&mut q, &mut driver);
    q.shutdown_receiving(ID);
    assert_eq!(q.read(ID, &mut [0]), None);
    assert!(q.submit(&reply));
    assert_eq!(q.read(ID, &mut [0]), None);
    q.close(ID);
    device.deliver(&q.device, &packet(data, b"y"));
    run(&mut q, &mut driver);
    assert_eq!(q.read(ID, &mut [0]), None);
}

#[test]
fn a_posted_send_shutdown_retires_unsent_bytes() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    assert_eq!(q.write(ID, b"last"), Some(4));
    q.shutdown_sending(ID);
    let mut reply = process(&mut q, &mut driver);
    assert_eq!(reply.tx[1].op, op::SHUTDOWN);
    reply.tx.swap(0, 1);
    reply.transmit = 1;
    assert!(q.submit(&reply));
    assert_eq!(device.sent_ops(&q.device), [op::SHUTDOWN]);
    q.shutdown_receiving(ID);
    assert_eq!(q.grant().unwrap().rows()[0].staged, 0);
}

#[test]
fn writes_during_a_grant_stay_ordered_before_shutdown() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    assert_eq!(q.write(ID, b"first"), Some(5));
    let reply = process(&mut q, &mut driver);
    assert_eq!(q.write(ID, b"second"), Some(6));
    q.shutdown_sending(ID);
    assert!(q.submit(&reply));
    assert_eq!(q.write(ID, b"late"), None);
    let reply = process(&mut q, &mut driver);
    let mut reversed = reply.clone();
    reversed.tx.swap(0, 1);
    assert!(!q.valid(q.granted.as_ref().unwrap(), &reversed));
    assert!(q.submit(&reply));
    let sent = device.sent(&q.device);
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[0].1, b"first");
    assert_eq!(sent[1].1, b"second");
    assert_eq!(sent[2].0.op, op::SHUTDOWN);
    assert_eq!(sent[2].0.flags, SHUTDOWN_SEND);
}

#[test]
fn invalid_batch_counts_and_short_payloads_are_rejected() {
    let mut invalid = Batch {
        transmit: u16::MAX,
        ..Batch::default()
    };
    assert!(Batch::decode(invalid.bytes()).is_none());
    invalid.transmit = 0;
    invalid.deferred = u8::MAX;
    assert!(Batch::decode(invalid.bytes()).is_none());
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    let short = Header {
        len: 9.into(),
        ..from_host(op::RW)
    };
    device.deliver(&q.device, &packet(short, b"short"));
    let mut reply = process(&mut q, &mut driver);
    reply.rx[0].action = DELIVER;
    reply.rx[0].written = u16::MAX;
    assert!(!q.submit(&reply));
    assert!(!q.status(ID).readable);
    assert_eq!(device.sent_ops(&q.device), [] as [u16; 0]);
}

#[test]
fn opening_grant_allows_only_one_header_in_the_requested_direction() {
    for duplicate in [false, true] {
        let mut device = Device::new(GUEST);
        let mut q = queues(&device);
        assert!(q.connect(ID));
        let mut reply = process(&mut q, &mut Driver::default());
        assert_eq!(reply.transmit, 1);
        assert_eq!(reply.tx[0].op, op::REQUEST);
        if duplicate {
            reply.tx[1] = reply.tx[0];
            reply.transmit = 2;
        } else {
            reply.tx[0].op = op::RESPONSE.into();
        }
        assert!(!q.submit(&reply));
        assert_eq!(device.sent_ops(&q.device), [] as [u16; 0]);
    }
}

#[test]
fn malformed_commands_cannot_post_data_or_open_another_port() {
    for change in 0..6 {
        let mut device = Device::new(GUEST);
        let (mut q, mut driver) = connected(&mut device);
        assert_eq!(q.write(ID, b"abc"), Some(3));
        let mut reply = process(&mut q, &mut driver);
        assert_eq!(q.write(ID, b"not granted"), Some(11));
        match change {
            0 => reply.tx[0].len = 4.into(),
            1 => reply.tx[0].dst_port = 77.into(),
            2 => reply.tx[0].dst_cid = 77.into(),
            3 => {
                reply.tx[0].op = op::REQUEST.into();
                reply.tx[0].len = 0.into();
            }
            4 => {
                reply.tx[1] = reply.tx[0];
                reply.transmit = 2;
            }
            _ => {
                reply.tx[0].op = op::RST.into();
                reply.tx[0].len = 0.into();
                reply.tx[0].dst_port = 77.into();
            }
        }
        assert!(!q.submit(&reply));
        assert_eq!(device.sent_ops(&q.device), [] as [u16; 0]);
    }
}

#[test]
fn reset_during_grant_rejects_the_stale_reply_even_for_the_same_cid() {
    for cid in [GUEST, GUEST + 1] {
        let mut device = Device::new(GUEST);
        let (mut q, mut driver) = connected(&mut device);
        assert_eq!(q.write(ID, b"old"), Some(3));
        let reply = process(&mut q, &mut driver);
        device.set_guest_cid(cid);
        device.event(&q.device, EVENT_TRANSPORT_RESET);
        assert!(!q.submit(&reply));
        assert_eq!(q.guest_cid(), cid);
        assert!(!q.submit(&reply));
        assert_eq!(device.sent_ops(&q.device), [] as [u16; 0]);
    }
}

#[test]
fn host_request_reserves_its_id_and_capacity_during_a_grant() {
    let mut device = Device::new(GUEST);
    let mut q = queues(&device);
    let mut driver = Driver::default();
    let key = |offset| ConnectionId {
        guest_port: ID.guest_port + offset,
        ..ID
    };
    let limit = u32::try_from(MAX_CONNECTIONS).unwrap();
    let incoming = u32::try_from(MAX_CONNECTIONS - MAX_USER_CONNECTIONS).unwrap();
    // Fill the host half of the table in reverse order, then reserve the
    // last slot for a host request not yet approved by the service.
    for offset in (1..=incoming).rev() {
        device.deliver(&q.device, &packet(on(key(offset), op::REQUEST), &[]));
        run(&mut q, &mut driver);
    }
    device.deliver(&q.device, &packet(from_host(op::REQUEST), &[]));
    let reply = process(&mut q, &mut driver);
    assert!(!q.connect(ID));
    for offset in incoming + 1..limit {
        assert!(q.connect(key(offset)));
    }
    assert!(!q.connect(key(limit)));
    assert!(q.submit(&reply));
    assert_eq!(q.sockets.entries.len(), MAX_CONNECTIONS);
    assert_eq!(q.sockets.get(ID).unwrap().state, REQUESTED);

    // A refused outbound connection is gone from the stream but still
    // occupies a kernel slot until the broker forgets it.
    run(&mut q, &mut driver);
    assert_eq!(device.sent_ops(&q.device).len(), MAX_USER_CONNECTIONS - 1);
    let refused = key(limit - 1);
    device.deliver(&q.device, &packet(on(refused, op::RST), &[]));
    device.deliver(&q.device, &packet(on(key(limit), op::REQUEST), &[]));
    run(&mut q, &mut driver);
    assert_eq!(q.connect_state(refused), ConnectState::Failed);
    assert_eq!(device.sent_ops(&q.device), [op::RST]);
    q.forget(refused);
    run(&mut q, &mut driver);
    assert!(q.connect(key(limit)));
}

#[test]
fn peer_reset_retires_staged_writes() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    assert_eq!(q.write(ID, b"old"), Some(3));
    device.deliver(&q.device, &packet(from_host(op::RST), &[]));
    run(&mut q, &mut driver);
    assert!(q.is_closed(ID));
    assert!(q.connect(ConnectionId {
        guest_port: ID.guest_port + 1,
        ..ID
    }));
    let grant = q.grant().unwrap();
    assert_eq!(
        grant
            .rows()
            .iter()
            .find(|row| row.id() == ID)
            .unwrap()
            .staged,
        0
    );
}

#[test]
fn reset_keeps_already_received_data_but_not_staged_writes() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    let header = Header {
        len: 3.into(),
        ..from_host(op::RW)
    };
    device.deliver(&q.device, &packet(header, b"old"));
    run(&mut q, &mut driver);
    assert_eq!(q.write(ID, b"never"), Some(5));
    device.set_guest_cid(GUEST + 1);
    device.event(&q.device, EVENT_TRANSPORT_RESET);
    run(&mut q, &mut driver);
    assert_eq!(q.guest_cid(), GUEST + 1);
    assert_eq!(device.sent_ops(&q.device), [] as [u16; 0]);
    assert!(!q.is_closed(ID));
    let mut buf = [0; 4];
    assert_eq!(q.read(ID, &mut buf), Some(3));
    assert_eq!(&buf[..3], b"old");
    assert_eq!(q.read(ID, &mut buf), None);
    assert!(q.is_closed(ID));
    q.forget(ID);
    let reply = process(&mut q, &mut driver);
    assert!(!q.connect(ID));
    assert!(q.submit(&reply));
    assert!(q.connect(ID));
}

#[test]
fn a_full_tx_queue_defers_resets_and_other_connections_get_a_turn() {
    let mut device = Device::new(GUEST);
    let (mut q, mut driver) = connected(&mut device);
    let other = ConnectionId {
        host_port: ID.host_port + 1,
        ..ID
    };
    assert!(q.connect(other));
    run(&mut q, &mut driver);
    assert_eq!(device.sent_ops(&q.device), [op::REQUEST]);
    device.deliver(&q.device, &packet(on(other, op::RESPONSE), &[]));
    run(&mut q, &mut driver);
    let full = alloc::vec![0; TX_CAPACITY as usize];
    assert_eq!(q.write(ID, &full), Some(full.len()));
    assert_eq!(q.write(other, b"y"), Some(1));
    run(&mut q, &mut driver);
    let unknown = ConnectionId {
        host_port: 999,
        ..ID
    };
    device.deliver(&q.device, &packet(on(unknown, op::RW), &[]));
    run(&mut q, &mut driver);
    assert_eq!(device.sent(&q.device).len(), 16);
    assert_eq!(q.write(ID, &full), Some(full.len()));
    run(&mut q, &mut driver);
    let sent = device.sent(&q.device);
    assert_eq!(sent[0].0.op, op::RST);
    assert_eq!(sent[0].0.dst_port, unknown.host_port);
    assert_eq!(sent[1].0.dst_port, other.host_port);
    assert_eq!(sent[1].1, b"y");
}
