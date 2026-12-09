// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_core::random::{RandomProvider, RandomProviderError};
use litebox_broker_core::test_support::TestBroker;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::random::MAX_RANDOM_TRANSFER_SIZE;
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;

use crate::tests::{
    handle_test_request_with_buffers, single_slot_sequence, test_readiness_sink,
    test_shared_buffers,
};
use crate::{RequestFailure, handle_request};

pub(super) struct TestRandomProvider;

impl RandomProvider for TestRandomProvider {
    fn fill(&self, output: &mut [u8]) -> core::result::Result<(), RandomProviderError> {
        if output.len() == 2 {
            output.fill(0xcc);
            return Err(RandomProviderError);
        }
        output.fill(0x5a);
        Ok(())
    }
}

pub(super) fn association_shared_buffer_sequence_stages_random_data(broker: &TestBroker) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    shared_buffers
        .write(SharedBufferSlotIndex(3), &[0xa5; 4])
        .unwrap();

    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::FillRandom(single_slot_sequence(3, 3)),
            &shared_buffers,
        ),
        BrokerResult::RandomFilled
    );
    let mut output = [0u8; 4];
    shared_buffers
        .read(SharedBufferSlotIndex(3), &mut output)
        .unwrap();
    assert_eq!(output, [0x5a, 0x5a, 0x5a, 0xa5]);

    assert_eq!(
        handle_request(
            &process,
            BrokerOperation::FillRandom(single_slot_sequence(3, MAX_RANDOM_TRANSFER_SIZE + 1)),
            &shared_buffers,
            &test_readiness_sink(),
        ),
        Err(RequestFailure::Abort(ErrorCode::MalformedRequest))
    );

    shared_buffers
        .write(SharedBufferSlotIndex(3), &[0xa5; 2])
        .unwrap();
    assert_eq!(
        handle_request(
            &process,
            BrokerOperation::FillRandom(single_slot_sequence(3, 2)),
            &shared_buffers,
            &test_readiness_sink(),
        ),
        Err(RequestFailure::Abort(ErrorCode::Internal))
    );
    let mut output = [0u8; 2];
    shared_buffers
        .read(SharedBufferSlotIndex(3), &mut output)
        .unwrap();
    assert_eq!(output, [0xa5; 2]);
}
