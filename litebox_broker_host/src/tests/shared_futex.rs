// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_core::test_support::TestBroker;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, SharedFutexRequest, SharedFutexResponse,
};

use crate::tests::handle_test_request;

pub(super) fn active_requests_operate_shared_futexes(broker: &TestBroker) {
    use litebox_broker_protocol::shared_futex::{
        CreateFutexWaiterResponse, FutexArmRequest, FutexDisarmRequest, FutexDisarmResponse,
        FutexWakeRequest, FutexWakeResponse, IssueMemoryIdResponse, SharedFutexKey, SharedMemoryId,
    };

    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let request = |request| handle_test_request(&process, BrokerOperation::SharedFutex(request));
    let response = request(SharedFutexRequest::IssueMemoryId);
    let BrokerResult::SharedFutex(SharedFutexResponse::IssueMemoryId(IssueMemoryIdResponse {
        memory,
    })) = response
    else {
        panic!("unexpected create memory response: {response:?}");
    };
    let response = request(SharedFutexRequest::CreateWaiter);
    let BrokerResult::SharedFutex(SharedFutexResponse::CreateWaiter(CreateFutexWaiterResponse {
        handle: waiter,
    })) = response
    else {
        panic!("unexpected create response: {response:?}");
    };
    let key = SharedFutexKey { memory, offset: 4 };
    let arm = |key| {
        request(SharedFutexRequest::Arm(FutexArmRequest {
            key,
            bitset: u32::MAX,
            waiter,
        }))
    };

    // An ID the broker did not sign names no memory.
    let forged = SharedFutexKey {
        memory: SharedMemoryId(memory.0 ^ 1),
        offset: 4,
    };
    assert_eq!(arm(forged), BrokerResult::Error(ErrorCode::PolicyDenied));
    assert_eq!(
        arm(key),
        BrokerResult::SharedFutex(SharedFutexResponse::Arm)
    );
    assert_eq!(
        arm(key),
        BrokerResult::Error(ErrorCode::UnsupportedOperation)
    );
    assert_eq!(
        request(SharedFutexRequest::Wake(FutexWakeRequest {
            key,
            count: 1,
            bitset: u32::MAX,
        })),
        BrokerResult::SharedFutex(SharedFutexResponse::Wake(FutexWakeResponse { woken: 1 }))
    );
    assert_eq!(
        request(SharedFutexRequest::Disarm(FutexDisarmRequest { waiter })),
        BrokerResult::SharedFutex(SharedFutexResponse::Disarm(FutexDisarmResponse {
            woken: true
        }))
    );
    assert_eq!(
        handle_test_request(&process, BrokerOperation::CloseObject(waiter)),
        BrokerResult::ObjectClosed
    );
}
