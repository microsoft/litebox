// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_core::test_support::TestBroker;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::FdResponse;
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, ReadinessQueueRequest, ReadinessQueueResponse,
};
use litebox_broker_protocol::readiness_queue::{
    CreateReadinessQueueResponse, MAX_READINESS_QUEUE_EVENTS, READY_EVENT_SIZE, TakeReadyResponse,
};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;

use crate::tests::fd::create_eventfd_operation;
use crate::tests::{
    handle_test_request, single_slot_sequence, test_readiness_sink, test_shared_buffers,
};
use crate::{RequestFailure, handle_request};

pub(super) fn association_shared_buffer_sequences_stage_ready_events(broker: &TestBroker) {
    use litebox_broker_protocol::readiness::ReadinessFlags;
    use litebox_broker_protocol::readiness_queue::{
        AddReadinessQueueEntryRequest, ReadinessQueueError, ReadinessQueueInterest, ReadyEvent,
        TakeReadyRequest,
    };

    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let response = handle_test_request(
        &process,
        BrokerOperation::ReadinessQueue(ReadinessQueueRequest::Create),
    );
    let BrokerResult::ReadinessQueue(ReadinessQueueResponse::Create(
        CreateReadinessQueueResponse { handle: queue },
    )) = response
    else {
        panic!("unexpected create response: {response:?}");
    };
    let response = handle_test_request(&process, create_eventfd_operation(1));
    let BrokerResult::Fd(FdResponse::Installed { first: event, .. }) = response else {
        panic!("unexpected create response: {response:?}");
    };
    let add = BrokerOperation::ReadinessQueue(ReadinessQueueRequest::Add(
        AddReadinessQueueEntryRequest {
            queue,
            target: event.handle,
            key: 0,
            interest: ReadinessQueueInterest {
                readiness: ReadinessFlags::READ,
                token: 0x1122_3344_5566_7788,
                ..ReadinessQueueInterest::default()
            },
        },
    ));
    assert_eq!(
        handle_test_request(&process, add.clone()),
        BrokerResult::ReadinessQueue(ReadinessQueueResponse::Add)
    );
    assert_eq!(
        handle_test_request(&process, add),
        BrokerResult::ReadinessQueue(ReadinessQueueResponse::Failed(
            ReadinessQueueError::AlreadyRegistered
        ))
    );

    let take = |buffer| {
        handle_request(
            &process,
            BrokerOperation::ReadinessQueue(ReadinessQueueRequest::TakeReady(TakeReadyRequest {
                queue,
                buffer,
            })),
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
    assert_eq!(
        take(single_slot_sequence(3, 2 * READY_EVENT_SIZE)),
        Ok(BrokerResult::ReadinessQueue(
            ReadinessQueueResponse::TakeReady(TakeReadyResponse { count: 1 })
        ))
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
            take(single_slot_sequence(3, length)),
            Err(RequestFailure::Abort(ErrorCode::MalformedRequest))
        );
    }

    process.close_object_reference(queue).unwrap();
    process.close_fd(event.number).unwrap();
}
