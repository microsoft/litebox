// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::{AWAITING_USAGE, RingWait, Slot, Watched};
use core::time::Duration;
use litebox_broker_protocol::process::{CpuTime, ProcessExitStatus};
use litebox_common_vm_abi::{Status, WireFrame};

const STATUS: ProcessExitStatus = ProcessExitStatus::Exited { code: 0 };

#[test]
fn only_a_lanes_request_and_capacity_wakes_target_its_worker() {
    let layout = crate::CONTROL_RING_LAYOUT;
    let mut matched = 0;
    for offset in (0..layout.memory_size()).step_by(4) {
        if let Some((lane, kind)) = Watched::at(offset) {
            assert!(lane < layout.lane_count());
            let expected = match kind {
                Watched::Requests => layout.requests(lane).producer_wake_offset(),
                Watched::Capacity => layout.responses(lane).consumer_wake_offset(),
            };
            assert_eq!(offset, expected);
            matched += 1;
        }
    }
    assert_eq!(matched, 2 * layout.lane_count());
}

fn requests(expected: u32) -> RingWait {
    RingWait {
        watched: Watched::Requests,
        expected,
    }
}

fn counter(counter: u32) -> impl Fn(RingWait) -> bool {
    move |wait| wait.expected != counter
}

fn busy() -> Slot<u32> {
    let mut slot = Slot::new();
    slot.adopt();
    slot
}

fn park(slot: &mut Slot<u32>, thread: u32, count: u32) {
    assert_eq!(
        slot.commit(thread, Some(requests(count)), false, counter(count)),
        Ok(())
    );
    assert!(slot.state.is_idle());
}

fn request() -> WireFrame {
    WireFrame::new(b"handshake").expect("a frame")
}

type Call = fn(&mut Slot<u32>) -> Option<u32>;

fn wake(slot: &mut Slot<u32>) -> Option<u32> {
    slot.wake(Watched::Requests)
}

fn post(slot: &mut Slot<u32>) -> Option<u32> {
    slot.store_handshake(request())
        .expect("the first handshake");
    slot.post_handshake()
}

#[test]
fn the_end_is_final_and_ends_every_commit() {
    let mut slot = busy();
    park(&mut slot, 1, 0);
    assert_eq!(slot.end(STATUS), Some(1));
    assert!(!slot.state.is_idle(), "until the thread exits");
    assert_eq!(slot.commit(1, Some(requests(0)), false, counter(0)), Err(1));
    assert_eq!(slot.commit(1, None, false, counter(0)), Err(1));
    assert_eq!(slot.end(STATUS), None);
    assert_eq!(slot.store_handshake(request()), Err(Status::Denied));
    slot.exit();
    assert!(slot.state.is_idle());
}

#[test]
fn a_second_handshake_is_refused() {
    let mut slot = busy();
    assert_eq!(post(&mut slot), None, "the thread is busy");
    assert_eq!(slot.store_handshake(request()), Err(Status::Denied));
    assert_eq!(slot.take_handshake(), Some(request()));
    assert_eq!(
        slot.store_handshake(request()),
        Err(Status::Denied),
        "once made"
    );
}

#[test]
fn a_wake_or_a_post_before_the_commit_bounces_it_and_one_after_takes_the_thread() {
    let calls: [(Call, u32); 2] = [(wake, 1), (post, 0)];
    for (call, count) in calls {
        let mut slot = busy();
        assert_eq!(call(&mut slot), None);
        assert_eq!(
            slot.commit(1, Some(requests(0)), false, counter(count)),
            Err(1)
        );
        let mut slot = busy();
        park(&mut slot, 1, count);
        assert_eq!(slot.wake(Watched::Capacity), None, "a Wake of another word");
        assert_eq!(call(&mut slot), Some(1));
    }
}

#[test]
fn a_handoff_advances_the_count_before_the_thread_can_be_taken_again() {
    let mut slot = busy();
    park(&mut slot, 1, 0);
    let ticket = slot.state.handoffs();
    assert_eq!(wake(&mut slot), Some(1));
    slot.count_handoff();
    park(&mut slot, 1, 1);
    let later = slot.state.handoffs();
    assert_ne!(later, ticket);
    assert_eq!(wake(&mut slot), Some(1));
    assert_eq!(
        slot.commit(1, Some(requests(1)), true, counter(1)),
        Ok(()),
        "its handoff's"
    );
    assert_ne!(slot.state.handoffs(), later);
}

#[test]
fn an_unthreaded_end_is_idle_only_once_exited() {
    let mut slot: Slot<u32> = Slot::new();
    assert!(slot.state.is_idle(), "a process clone before adoption");
    assert_eq!(slot.end(STATUS), None);
    assert!(!slot.state.is_idle(), "until its stack is freed");
    slot.exit();
    assert!(slot.state.is_idle());
}

const USED: CpuTime = CpuTime {
    user: Duration::from_millis(3),
    system: Duration::from_millis(1),
};

#[test]
fn usage_ends_the_wait_for_it_once() {
    let mut slot = busy();
    park(&mut slot, 1, 0);
    assert_eq!(slot.end(STATUS), Some(1));
    slot.state.0 |= AWAITING_USAGE;
    assert_eq!(slot.commit(1, None, false, counter(0)), Ok(()));
    assert!(!slot.state.is_idle(), "until the thread exits");
    assert_eq!(slot.post_usage(USED), Some(1));
    assert_eq!(slot.post_usage(CpuTime::default()), None);
    assert_eq!(slot.cpu_time, Some(USED));
    // Posted before the wait parks: the park bounces.
    assert_eq!(slot.commit(1, None, false, counter(0)), Err(1));
}
