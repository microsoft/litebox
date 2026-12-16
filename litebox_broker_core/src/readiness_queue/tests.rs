// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fs::{
    FileAccessMode, FileOpenFlags, FileStatusFlags, SetStatusFlagsRequest,
};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::readiness_queue::{
    GuestEntry, ReadinessQueueEntryFlags, ReadinessQueueError, ReadinessQueueInterest, ReadyEvent,
};

use crate::readiness::ReadinessSink;
use crate::readiness::tests::TestReadinessSink;
use crate::test_support::TestBrokerBuilder;
use crate::{
    BrokerCoreLimits, BrokerError, BrokerProcess, CallerCredential, ObjectRights, PolicyEngine,
};

fn builder() -> TestBrokerBuilder {
    TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
        ObjectRights::all(),
    ))
}

fn process(builder: TestBrokerBuilder) -> Arc<BrokerProcess> {
    builder
        .build()
        .unwrap()
        .create_process(CallerCredential::Unauthenticated)
        .unwrap()
}

fn create(process: &BrokerProcess, sink: &Arc<TestReadinessSink>) -> ObjectHandle {
    super::create(process, &(sink.clone() as Arc<dyn ReadinessSink>)).unwrap()
}

fn interest(
    readiness: ReadinessFlags,
    flags: ReadinessQueueEntryFlags,
    token: u64,
) -> ReadinessQueueInterest {
    ReadinessQueueInterest {
        readiness,
        flags,
        token,
    }
}

fn read_interest(token: u64) -> ReadinessQueueInterest {
    interest(
        ReadinessFlags::READ,
        ReadinessQueueEntryFlags::empty(),
        token,
    )
}

fn event(token: u64, readiness: ReadinessFlags) -> ReadyEvent {
    ReadyEvent { token, readiness }
}

fn take(process: &BrokerProcess, queue: ObjectHandle) -> Vec<ReadyEvent> {
    super::take_ready(process, queue, 16).unwrap().events
}

fn event_counter(process: &BrokerProcess, count: u64) -> ObjectHandle {
    crate::event::create(process, count, FileOpenFlags::NONE).unwrap()
}

fn entries(process: &BrokerProcess) -> usize {
    process.readiness_queue_entries.load(Ordering::Relaxed)
}

#[test]
fn level_triggered_entries_report_while_their_targets_stay_ready() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let (read, write) = crate::pipe::create(&process, 16, 1, FileOpenFlags::NONE).unwrap();
    let woken = || sink.republished.lock().unwrap().len();

    super::add(&process, queue, read, 3, read_interest(7))
        .unwrap()
        .unwrap();
    assert_eq!(take(&process, queue), []);
    assert_eq!(
        process.check_readiness(queue),
        Ok(ReadinessFlags::default())
    );
    assert_eq!(woken(), 0);

    crate::pipe::write(&process, write, b"ab").unwrap();
    assert_eq!(
        *sink.republished.lock().unwrap(),
        [(queue, ReadinessFlags::READ)]
    );
    assert_eq!(process.check_readiness(queue), Ok(ReadinessFlags::READ));
    assert_eq!(take(&process, queue), [event(7, ReadinessFlags::READ)]);
    // Queueing the entry again for the next take wakes no one.
    assert_eq!(woken(), 1);
    assert_eq!(take(&process, queue), [event(7, ReadinessFlags::READ)]);

    crate::pipe::read(&process, read, &mut [0; 2]).unwrap();
    assert_eq!(take(&process, queue), []);
    assert_eq!(
        process.check_readiness(queue),
        Ok(ReadinessFlags::default())
    );

    // Only readiness within the interest is reported.
    super::modify(
        &process,
        queue,
        read,
        3,
        interest(
            ReadinessFlags::READ | ReadinessFlags::CLOSED,
            ReadinessQueueEntryFlags::empty(),
            8,
        ),
    )
    .unwrap()
    .unwrap();
    process.close_object_reference(write).unwrap();
    assert_eq!(take(&process, queue), [event(8, ReadinessFlags::CLOSED)]);
}

#[test]
fn edge_triggered_entries_report_once_per_publication() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let counter = event_counter(&process, 1);
    let edge = interest(
        ReadinessFlags::READ,
        ReadinessQueueEntryFlags::EDGE_TRIGGERED,
        1,
    );

    super::add(&process, queue, counter, 0, edge)
        .unwrap()
        .unwrap();
    assert_eq!(take(&process, queue), [event(1, ReadinessFlags::READ)]);
    assert_eq!(take(&process, queue), []);

    // Each change queues the entry again, even if it stays readable.
    crate::event::add(&process, counter, 1).unwrap();
    assert_eq!(take(&process, queue), [event(1, ReadinessFlags::READ)]);
    assert_eq!(take(&process, queue), []);

    // A publication the target no longer matches by the take reports nothing.
    crate::event::add(&process, counter, 1).unwrap();
    crate::event::consume(&process, counter).unwrap();
    assert_eq!(take(&process, queue), []);
}

#[test]
fn one_shot_entries_are_disabled_until_modified() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let counter = event_counter(&process, 1);
    let one_shot = |token| {
        interest(
            ReadinessFlags::READ,
            ReadinessQueueEntryFlags::ONE_SHOT,
            token,
        )
    };

    super::add(&process, queue, counter, 0, one_shot(4))
        .unwrap()
        .unwrap();
    assert_eq!(take(&process, queue), [event(4, ReadinessFlags::READ)]);
    assert_eq!(take(&process, queue), []);
    crate::event::add(&process, counter, 1).unwrap();
    assert_eq!(take(&process, queue), []);

    super::modify(&process, queue, counter, 0, one_shot(5))
        .unwrap()
        .unwrap();
    assert_eq!(take(&process, queue), [event(5, ReadinessFlags::READ)]);
    assert_eq!(take(&process, queue), []);
}

#[test]
fn takes_are_bounded_and_resume_where_they_stopped() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let first = event_counter(&process, 1);
    let second = event_counter(&process, 1);
    super::add(&process, queue, first, 0, read_interest(1))
        .unwrap()
        .unwrap();
    super::add(&process, queue, second, 0, read_interest(2))
        .unwrap()
        .unwrap();

    assert_eq!(
        super::take_ready(&process, queue, 1).map(|taken| taken.events),
        Ok(alloc::vec![event(1, ReadinessFlags::READ)])
    );
    assert_eq!(
        super::take_ready(&process, queue, 1).map(|taken| taken.events),
        Ok(alloc::vec![event(2, ReadinessFlags::READ)])
    );
    assert_eq!(
        take(&process, queue),
        [
            event(1, ReadinessFlags::READ),
            event(2, ReadinessFlags::READ)
        ]
    );
}

#[test]
fn entries_are_identified_by_target_and_key() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let first = event_counter(&process, 1);
    let second = event_counter(&process, 0);

    super::add(&process, queue, first, 1, read_interest(1))
        .unwrap()
        .unwrap();
    assert_eq!(
        super::add(&process, queue, first, 1, read_interest(9)),
        Ok(Err(ReadinessQueueError::AlreadyRegistered))
    );
    super::add(&process, queue, first, 2, read_interest(2))
        .unwrap()
        .unwrap();
    super::add(&process, queue, second, 1, read_interest(3))
        .unwrap()
        .unwrap();
    assert_eq!(
        super::modify(&process, queue, second, 2, read_interest(4)),
        Ok(Err(ReadinessQueueError::NotRegistered))
    );

    // Removing a queued entry also removes it from the ready entries.
    super::remove(&process, queue, first, 1).unwrap().unwrap();
    assert_eq!(
        super::remove(&process, queue, first, 1),
        Ok(Err(ReadinessQueueError::NotRegistered))
    );
    assert_eq!(take(&process, queue), [event(2, ReadinessFlags::READ)]);
    super::remove(&process, queue, first, 2).unwrap().unwrap();
    assert_eq!(take(&process, queue), []);
    assert_eq!(
        process.check_readiness(queue),
        Ok(ReadinessFlags::default())
    );
    assert_eq!(entries(&process), 1);
}

#[test]
fn objects_without_published_readiness_cannot_be_watched() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let other = create(&process, &sink);
    let signals = crate::signal::open(&process, sink.clone() as Arc<dyn ReadinessSink>).unwrap();

    for target in [queue, other, signals] {
        assert_eq!(
            super::add(&process, queue, target, 0, read_interest(0)),
            Err(BrokerError::UnsupportedOperation)
        );
    }
    assert_eq!(entries(&process), 0);
    assert_eq!(
        super::add(&process, signals, queue, 0, read_interest(0)),
        Err(BrokerError::InvalidRights)
    );
}

#[test]
fn entries_of_closed_targets_are_removed() {
    let process = process(
        builder().with_limits(BrokerCoreLimits::DEFAULT.with_readiness_queue_limits(16, 2)),
    );
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let ready = event_counter(&process, 1);
    let idle = event_counter(&process, 0);
    let third = event_counter(&process, 0);
    let fourth = event_counter(&process, 1);
    super::add(&process, queue, ready, 0, read_interest(1))
        .unwrap()
        .unwrap();
    super::add(&process, queue, idle, 0, read_interest(2))
        .unwrap()
        .unwrap();
    assert_eq!(
        super::add(&process, queue, third, 0, read_interest(3)),
        Err(BrokerError::ResourceExhausted)
    );

    // A queued entry is removed when taken after its target closes.
    process.close_object_reference(ready).unwrap();
    assert_eq!(take(&process, queue), []);
    assert_eq!(entries(&process), 1);

    // An idle one lingers until the quota runs out.
    process.close_object_reference(idle).unwrap();
    super::add(&process, queue, third, 0, read_interest(3))
        .unwrap()
        .unwrap();
    super::add(&process, queue, fourth, 0, read_interest(4))
        .unwrap()
        .unwrap();
    assert_eq!(entries(&process), 2);
    assert_eq!(take(&process, queue), [event(4, ReadinessFlags::READ)]);

    // Closing the queue releases its entries.
    process.close_object_reference(queue).unwrap();
    assert_eq!(entries(&process), 0);
    assert_eq!(
        process.core.readiness_queue_entries.load(Ordering::Relaxed),
        0
    );
}

#[test]
fn queues_are_shared_by_every_process_holding_them() {
    let broker = builder().build().unwrap();
    let parent = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let child = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let parent_sink = Arc::new(TestReadinessSink::default());
    let child_sink = Arc::new(TestReadinessSink::default());
    let queue = create(&parent, &parent_sink);
    let counter = event_counter(&parent, 0);
    let child_queue = parent
        .duplicate_object_reference_to(queue, &child, ObjectRights::all())
        .unwrap();
    let child_counter = parent
        .duplicate_object_reference_to(counter, &child, ObjectRights::all())
        .unwrap();
    child
        .register_readiness(&(child_sink.clone() as Arc<dyn ReadinessSink>))
        .unwrap();

    // An entry added through either reference is visible through the other,
    // and its target's changes wake both.
    super::add(&child, child_queue, child_counter, 5, read_interest(6))
        .unwrap()
        .unwrap();
    assert_eq!((entries(&parent), entries(&child)), (0, 1));
    assert_eq!(
        super::add(&parent, queue, counter, 5, read_interest(6)),
        Ok(Err(ReadinessQueueError::AlreadyRegistered))
    );
    crate::event::add(&parent, counter, 1).unwrap();
    assert_eq!(
        *parent_sink.republished.lock().unwrap(),
        [(queue, ReadinessFlags::READ)]
    );
    assert!(
        child_sink
            .republished
            .lock()
            .unwrap()
            .contains(&(child_queue, ReadinessFlags::READ))
    );
    assert_eq!(take(&parent, queue), [event(6, ReadinessFlags::READ)]);
    assert_eq!(take(&child, child_queue), [event(6, ReadinessFlags::READ)]);

    // The entry outlives the parent's references to the queue and target.
    parent.close_object_reference(queue).unwrap();
    parent.close_object_reference(counter).unwrap();
    assert_eq!(take(&child, child_queue), [event(6, ReadinessFlags::READ)]);
    super::remove(&child, child_queue, child_counter, 5)
        .unwrap()
        .unwrap();
    assert_eq!(entries(&child), 0);
}

#[test]
fn queue_status_flags_are_shared() {
    let broker = builder().build().unwrap();
    let parent = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let child = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&parent, &sink);
    let child_queue = parent
        .duplicate_object_reference_to(queue, &child, ObjectRights::all())
        .unwrap();

    assert_eq!(
        parent.get_status_flags(queue),
        Ok(FileStatusFlags {
            access: FileAccessMode::ReadWrite,
            flags: FileOpenFlags::NONE,
        })
    );
    child
        .set_status_flags(SetStatusFlagsRequest {
            handle: child_queue,
            mask: FileOpenFlags::NONBLOCKING,
            flags: FileOpenFlags::NONBLOCKING,
        })
        .unwrap();
    assert_eq!(
        parent.get_status_flags(queue).unwrap().flags,
        FileOpenFlags::NONBLOCKING
    );
}

fn list(process: &BrokerProcess, queue: ObjectHandle, after: Option<u64>) -> Vec<GuestEntry> {
    super::list_guest_entries(process, queue, after, 16).unwrap()
}

fn signal_mask(process: &BrokerProcess, mask: u64) -> ObjectHandle {
    crate::signal_file::create(process, mask, FileOpenFlags::NONE).unwrap()
}

#[test]
fn guest_entries_are_listed_with_their_targets_state_but_never_queued() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let mask = signal_mask(&process, 0b101);
    let counter = event_counter(&process, 1);
    super::add(&process, queue, mask, 3, read_interest(30))
        .unwrap()
        .unwrap();
    super::add(&process, queue, counter, 4, read_interest(40))
        .unwrap()
        .unwrap();
    let taken = super::take_ready(&process, queue, 16).unwrap();
    assert_eq!(taken.events, [event(40, ReadinessFlags::READ)]);
    assert_eq!(taken.guest_entries, 1);
    let listed = list(&process, queue, None);
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].interest.token, listed[0].state), (30, 0b101));

    // A claimed one-shot entry is not listed until modified, which revises it.
    let one_shot = interest(ReadinessFlags::READ, ReadinessQueueEntryFlags::ONE_SHOT, 30);
    super::modify(&process, queue, mask, 3, one_shot)
        .unwrap()
        .unwrap();
    assert!(!super::claim_guest_entry(&process, queue, listed[0], 0).unwrap());
    let armed = list(&process, queue, None)[0];
    let competitor = list(&process, queue, None)[0];
    assert!(super::claim_guest_entry(&process, queue, armed, 0).unwrap());
    assert!(!super::claim_guest_entry(&process, queue, competitor, 0).unwrap());
    assert_eq!(list(&process, queue, None), []);
    assert_eq!(
        super::take_ready(&process, queue, 16)
            .unwrap()
            .guest_entries,
        0
    );
    super::modify(&process, queue, mask, 3, read_interest(31))
        .unwrap()
        .unwrap();
    let relisted = list(&process, queue, None);
    assert_eq!(relisted.len(), 1);
    assert_eq!(relisted[0].interest.token, 31);
    assert!(!super::claim_guest_entry(&process, queue, armed, 0).unwrap());

    // An edge-triggered entry is claimed once per edge, which listing reports.
    let edge = interest(
        ReadinessFlags::READ,
        ReadinessQueueEntryFlags::EDGE_TRIGGERED,
        32,
    );
    super::modify(&process, queue, mask, 3, edge)
        .unwrap()
        .unwrap();
    let armed = list(&process, queue, None)[0];
    let competitor = list(&process, queue, None)[0];
    assert!(super::claim_guest_entry(&process, queue, armed, 9).unwrap());
    assert!(!super::claim_guest_entry(&process, queue, competitor, 9).unwrap());
    let relisted = list(&process, queue, None);
    assert_eq!(relisted[0].claimed_edge, Some(9));
    // A claim for an earlier listing cannot record its edge over a newer one.
    assert!(!super::claim_guest_entry(&process, queue, armed, 10).unwrap());
    assert!(super::claim_guest_entry(&process, queue, relisted[0], 10).unwrap());

    // Closing the target removes its entry.
    process.close_object_reference(mask).unwrap();
    assert_eq!(list(&process, queue, None), []);
    assert_eq!(
        super::take_ready(&process, queue, 16)
            .unwrap()
            .guest_entries,
        0
    );
}

#[test]
fn replacing_a_mask_invalidates_poll_and_claim_without_consuming_one_shot() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let mask = signal_mask(&process, 1);
    let once = interest(ReadinessFlags::READ, ReadinessQueueEntryFlags::ONE_SHOT, 1);
    super::add(&process, queue, mask, 0, once).unwrap().unwrap();
    let old = list(&process, queue, None)[0];
    let target = process
        .authorized_object(mask, ObjectRights::WRITE)
        .unwrap();
    {
        let mut object = target.write();
        let crate::object::ObjectEntry::SignalFile(file) = &mut *object else {
            panic!("expected signal file");
        };
        file.set_mask(2);
        file.set_mask(1);
    }
    let poll = |entry: GuestEntry| {
        super::authorized_queue(&process, queue, ObjectRights::WAIT)
            .unwrap()
            .claim_guest_entry(&process, entry.id, entry.revision, None)
    };
    assert!(!poll(old));
    assert!(!super::claim_guest_entry(&process, queue, old, 0).unwrap());
    let current = list(&process, queue, None)[0];
    assert!(poll(current));
    assert!(super::claim_guest_entry(&process, queue, current, 0).unwrap());
    assert_eq!(list(&process, queue, None), []);
}

#[test]
fn guest_entries_are_claimed_only_while_their_targets_are_open() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let mask = signal_mask(&process, 1);
    super::add(&process, queue, mask, 0, read_interest(1))
        .unwrap()
        .unwrap();
    let listed = list(&process, queue, None);

    process.close_object_reference(mask).unwrap();
    assert!(!super::claim_guest_entry(&process, queue, listed[0], 0).unwrap());
    assert_eq!(
        super::take_ready(&process, queue, 16)
            .unwrap()
            .guest_entries,
        0
    );
}

#[test]
fn guest_entries_are_decided_by_the_process_that_added_them() {
    let broker = builder().build().unwrap();
    let parent = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let child = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&parent, &sink);
    let mask = signal_mask(&parent, 1);
    super::add(&parent, queue, mask, 0, read_interest(1))
        .unwrap()
        .unwrap();
    let child_queue = parent
        .duplicate_object_reference_to(queue, &child, ObjectRights::all())
        .unwrap();
    let parent_entry = list(&parent, queue, None)[0];

    assert_eq!(list(&child, child_queue, None), []);
    assert!(!super::claim_guest_entry(&child, child_queue, parent_entry, 0).unwrap());

    // Nor does the parent's entry defer the child's takes of other ready entries.
    let counter = event_counter(&parent, 1);
    super::add(&parent, queue, counter, 1, read_interest(2))
        .unwrap()
        .unwrap();
    assert_eq!(
        super::take_ready(&parent, queue, 1).unwrap().events,
        [event(2, ReadinessFlags::READ)]
    );
    for _ in 0..2 {
        let taken = super::take_ready(&child, child_queue, 1).unwrap();
        assert_eq!(
            (taken.events, taken.guest_entries, taken.guest_turn),
            (alloc::vec![event(2, ReadinessFlags::READ)], 0, false)
        );
    }
    assert!(super::take_ready(&parent, queue, 1).unwrap().guest_turn);
    let second = signal_mask(&parent, 1);
    super::add(&parent, queue, second, 2, read_interest(3))
        .unwrap()
        .unwrap();
    let child_mask = signal_mask(&child, 1);
    super::add(&child, child_queue, child_mask, 3, read_interest(4))
        .unwrap()
        .unwrap();
    assert!(super::claim_guest_entry(&parent, queue, parent_entry, 0).unwrap());
    let child_entry = list(&child, child_queue, None)[0];
    assert!(super::claim_guest_entry(&child, child_queue, child_entry, 0).unwrap());
    assert_eq!(list(&parent, queue, None)[0].interest.token, 3);
}

#[test]
fn guest_entry_pages_are_filled_past_closed_targets() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let masks: Vec<_> = (0..4)
        .map(|key| {
            let mask = signal_mask(&process, 1);
            super::add(&process, queue, mask, key, read_interest(key))
                .unwrap()
                .unwrap();
            mask
        })
        .collect();
    process.close_object_reference(masks[0]).unwrap();
    process.close_object_reference(masks[1]).unwrap();
    let listed = super::list_guest_entries(&process, queue, None, 2).unwrap();
    assert_eq!(
        listed
            .iter()
            .map(|entry| entry.interest.token)
            .collect::<Vec<_>>(),
        [2, 3]
    );
}

#[test]
fn guest_entries_are_listed_after_the_last_claimed_one() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    for key in 0..3 {
        let mask = signal_mask(&process, 1);
        super::add(&process, queue, mask, key, read_interest(key))
            .unwrap()
            .unwrap();
    }
    let tokens = |entries: Vec<GuestEntry>| -> Vec<u64> {
        entries.iter().map(|entry| entry.interest.token).collect()
    };
    let listed = list(&process, queue, None);
    assert_eq!(tokens(listed.clone()), [0, 1, 2]);

    assert!(super::claim_guest_entry(&process, queue, listed[1], 0).unwrap());
    assert_eq!(tokens(list(&process, queue, None)), [2, 0, 1]);
    // Pages continue after a given entry, wrapping around, and a short page
    // keeps the first entries in that order.
    assert_eq!(tokens(list(&process, queue, Some(listed[0].id))), [1, 2, 0]);
    assert_eq!(
        tokens(super::list_guest_entries(&process, queue, Some(listed[2].id), 2).unwrap()),
        [0, 1]
    );
}

#[test]
fn takes_alternate_with_guest_entries_while_both_may_be_ready() {
    let process = process(builder());
    let sink = Arc::new(TestReadinessSink::default());
    let queue = create(&process, &sink);
    let counter = event_counter(&process, 1);
    super::add(&process, queue, counter, 0, read_interest(1))
        .unwrap()
        .unwrap();
    let turns = |count| {
        (0..count)
            .map(|_| super::take_ready(&process, queue, 1).unwrap().guest_turn)
            .collect::<Vec<_>>()
    };
    assert_eq!(turns(2), [false, false]);

    let mask = signal_mask(&process, 1);
    super::add(&process, queue, mask, 0, read_interest(2))
        .unwrap()
        .unwrap();
    let taken = super::take_ready(&process, queue, 1).unwrap();
    assert_eq!(taken.events, [event(1, ReadinessFlags::READ)]);
    let taken = super::take_ready(&process, queue, 1).unwrap();
    assert_eq!((taken.events, taken.guest_turn), (alloc::vec![], true));
    assert_eq!(turns(2), [false, true]);

    // Nothing is left for a guest turn once no entry is queued.
    crate::event::consume(&process, counter).unwrap();
    assert_eq!(turns(2), [false, false]);
}
