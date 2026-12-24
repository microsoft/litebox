// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::test_support::{TestBroker, TestBrokerBuilder};
use litebox_broker_core::{
    BrokerCoreLimits, BrokerError, BrokerProcess, CallerCredential, ObjectRights, PolicyEngine,
};
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::message::{
    BrokerHandshakeRequest, BrokerHandshakeResponse, BrokerOperation, BrokerRequest, BrokerResult,
    ThreadRequest, ThreadResponse,
};
use litebox_broker_protocol::shared_buffer::SHARED_BUFFER_POOL_SIZE;
use litebox_broker_protocol::{BROKER_PROTOCOL_VERSION, RequestId, ThreadId};
use litebox_broker_transport::channel::{LocalCallChannel, LocalSetupChannel};
use std::sync::Arc;

use crate::BrokerHostError;
use crate::in_process::{InProcessBrokerChannel, InProcessBrokerSetup};
use crate::tests::{TestSharedMemory, test_broker};

fn setup(process: &Arc<BrokerProcess>) -> InProcessBrokerSetup<TestSharedMemory> {
    InProcessBrokerSetup::with_shared_memory(
        Arc::clone(process),
        Arc::new(TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE)),
    )
}

fn negotiate(setup: &mut InProcessBrokerSetup<TestSharedMemory>) {
    setup
        .send_handshake_request(&BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        })
        .unwrap();
    assert!(matches!(
        setup.recv_handshake_response().unwrap(),
        Some(BrokerHandshakeResponse::Negotiated { .. })
    ));
}

#[test]
fn activating_unnegotiated_setup_fails_process_start() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    assert!(matches!(
        setup(&process).activate(),
        Err(BrokerHostError::Broker(ErrorCode::ProtocolState))
    ));
    assert_eq!(process.startup_result(), Some(Err(BrokerError::PeerClosed)));
}

#[test]
fn dropping_active_channel_releases_remaining_thread_quota() {
    let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
        ObjectRights::all(),
    ))
    .with_limits(BrokerCoreLimits::DEFAULT.with_thread_quotas(2, 2))
    .build()
    .unwrap();

    let (first, creator) = active_channel(&broker);
    assert!(creates_thread(&first, creator));
    drop(first);

    let (second, creator) = active_channel(&broker);
    assert!(creates_thread(&second, creator));
}

/// Returns an active channel for a new root process, and the ID of its initial thread.
fn active_channel(broker: &TestBroker) -> (InProcessBrokerChannel<TestSharedMemory>, ThreadId) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let mut setup = setup(&process);
    negotiate(&mut setup);
    (setup.activate().unwrap(), process.initial_thread_id())
}

fn creates_thread(channel: &InProcessBrokerChannel<TestSharedMemory>, creator: ThreadId) -> bool {
    matches!(
        channel
            .call(BrokerRequest {
                request_id: RequestId(0),
                operation: BrokerOperation::Thread(ThreadRequest::Create {
                    creator,
                    io: litebox_broker_protocol::process::CloneIo::SHARE,
                }),
            })
            .unwrap()
            .result,
        BrokerResult::Thread(ThreadResponse::Create(_))
    )
}
