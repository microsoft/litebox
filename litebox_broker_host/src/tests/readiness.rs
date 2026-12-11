// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{EpollControl, FdCreate, FdOperation, FdRequest, FdResponse};
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::readiness_queue::{
    GUEST_ENTRY_SIZE, MAX_READINESS_QUEUE_EVENTS, READY_EVENT_SIZE, ReadinessQueueError,
    ReadinessQueueInterest, ReadyEvent,
};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;

use crate::tests::fd::create_eventfd_operation;
use crate::tests::{
    handle_test_request, sequence, single_slot_sequence, test_broker, test_readiness_sink,
    test_shared_buffers,
};
use crate::{RequestFailure, handle_request};

#[test]
fn association_shared_buffer_sequences_stage_ready_events() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let fd_op = |operation| {
        BrokerOperation::Fd(FdRequest {
            pending_child: None,
            operation,
        })
    };
    let BrokerResult::Fd(FdResponse::Installed { first: queue, .. }) = handle_test_request(
        &process,
        fd_op(FdOperation::Create {
            object: FdCreate::Epoll,
            cloexec: false,
        }),
    ) else {
        panic!("expected epoll fd");
    };
    let BrokerResult::Fd(FdResponse::Installed { first: event, .. }) =
        handle_test_request(&process, create_eventfd_operation(1))
    else {
        panic!("expected eventfd");
    };
    let add = fd_op(FdOperation::EpollCtl {
        queue: queue.number,
        target: event.number,
        control: EpollControl::Add(ReadinessQueueInterest {
            readiness: ReadinessFlags::READ,
            token: 0x1122_3344_5566_7788,
            ..ReadinessQueueInterest::default()
        }),
    });
    assert_eq!(
        handle_test_request(&process, add.clone()),
        BrokerResult::Fd(FdResponse::Done)
    );
    assert_eq!(
        handle_test_request(&process, add),
        BrokerResult::Fd(FdResponse::EpollCtlFailed(
            ReadinessQueueError::AlreadyRegistered
        ))
    );

    let take = |buffer, expected| {
        handle_request(
            &process,
            fd_op(FdOperation::EpollTake {
                queue: queue.number,
                expected,
                buffer,
            }),
            &shared_buffers,
            &test_readiness_sink(),
        )
    };
    shared_buffers
        .write(
            SharedBufferSlotIndex(3),
            &[0xa5; 2 * READY_EVENT_SIZE as usize],
        )
        .unwrap();
    let buffer = single_slot_sequence(3, 2 * READY_EVENT_SIZE);
    assert_eq!(
        take(buffer, Some(event.handle)),
        Err(RequestFailure::Respond(ErrorCode::UnknownObject))
    );
    assert_eq!(
        take(buffer, Some(queue.handle)),
        Ok(BrokerResult::Fd(FdResponse::EpollReady {
            object: queue.handle,
            count: 1,
            guest_entries: 0,
            guest_turn: false,
        }))
    );
    let mut output = [0u8; 2 * READY_EVENT_SIZE as usize];
    shared_buffers
        .read(SharedBufferSlotIndex(3), &mut output)
        .unwrap();
    let (first, rest) = output.split_at(READY_EVENT_SIZE as usize);
    assert_eq!(
        ReadyEvent::decode(first.try_into().unwrap()),
        ReadyEvent {
            token: 0x1122_3344_5566_7788,
            readiness: ReadinessFlags::READ,
        }
    );
    assert_eq!(rest, [0xa5; READY_EVENT_SIZE as usize]);

    // Buffers holding partial events or too many are malformed.
    for length in [
        READY_EVENT_SIZE - 1,
        READY_EVENT_SIZE + 1,
        (MAX_READINESS_QUEUE_EVENTS + 1) * READY_EVENT_SIZE,
    ] {
        assert_eq!(
            take(single_slot_sequence(3, length), None),
            Err(RequestFailure::Abort(ErrorCode::MalformedRequest))
        );
    }

    process.close_fd(queue.number).unwrap();
    process.close_fd(event.number).unwrap();
}

#[test]
fn guest_entry_lists_must_hold_whole_entries_within_the_limit() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let BrokerResult::Fd(FdResponse::Installed { first: queue, .. }) = handle_test_request(
        &process,
        BrokerOperation::Fd(FdRequest {
            pending_child: None,
            operation: FdOperation::Create {
                object: FdCreate::Epoll,
                cloexec: false,
            },
        }),
    ) else {
        panic!("expected epoll fd");
    };
    let list = |buffer| {
        handle_request(
            &process,
            BrokerOperation::Fd(FdRequest {
                pending_child: None,
                operation: FdOperation::EpollListGuest {
                    queue: queue.number,
                    expected: Some(queue.handle),
                    after: None,
                    buffer,
                },
            }),
            &shared_buffers,
            &test_readiness_sink(),
        )
    };

    let max = MAX_READINESS_QUEUE_EVENTS * GUEST_ENTRY_SIZE;
    assert_eq!(
        list(sequence([3, 4, 5], max)),
        Ok(BrokerResult::Fd(FdResponse::EpollGuestEntries(0)))
    );
    for buffer in [
        single_slot_sequence(3, 0),
        single_slot_sequence(3, GUEST_ENTRY_SIZE - 1),
        single_slot_sequence(3, GUEST_ENTRY_SIZE + 1),
        sequence([3, 4, 5, 6], max + GUEST_ENTRY_SIZE),
    ] {
        assert_eq!(
            list(buffer),
            Err(RequestFailure::Abort(ErrorCode::MalformedRequest))
        );
    }
    process.close_fd(queue.number).unwrap();
}
