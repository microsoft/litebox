// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::{BrokerError, BrokerProcess, CallerCredential};
use litebox_broker_protocol::BROKER_PROTOCOL_VERSION;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::message::{BrokerHandshakeRequest, BrokerHandshakeResponse};
use litebox_broker_protocol::shared_buffer::SHARED_BUFFER_POOL_SIZE;
use litebox_broker_transport::channel::LocalSetupChannel;
use std::sync::Arc;

use crate::BrokerHostError;
use crate::in_process::InProcessBrokerSetup;
use crate::tests::{TestSharedMemory, test_broker};

fn starting_process() -> (
    litebox_broker_core::test_support::TestBroker,
    Arc<BrokerProcess>,
) {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    assert_eq!(process.startup_result(), None);
    (broker, process)
}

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
fn dropping_unnegotiated_setup_fails_process_start() {
    let (_broker, process) = starting_process();
    drop(setup(&process));
    assert_eq!(process.startup_result(), Some(Err(BrokerError::PeerClosed)));
}

#[test]
fn dropping_negotiated_setup_fails_process_start() {
    let (_broker, process) = starting_process();
    let mut setup = setup(&process);
    negotiate(&mut setup);
    drop(setup);
    assert_eq!(process.startup_result(), Some(Err(BrokerError::PeerClosed)));
}

#[test]
fn activating_unnegotiated_setup_fails_process_start() {
    let (_broker, process) = starting_process();
    assert!(matches!(
        setup(&process).activate(),
        Err(BrokerHostError::Broker(ErrorCode::ProtocolState))
    ));
    assert_eq!(process.startup_result(), Some(Err(BrokerError::PeerClosed)));
}

#[test]
fn activated_setup_leaves_process_to_its_channel() {
    let (_broker, process) = starting_process();
    let mut setup = setup(&process);
    negotiate(&mut setup);
    let Ok(channel) = setup.activate() else {
        panic!("the negotiated setup must activate");
    };
    assert_eq!(process.startup_result(), Some(Ok(())));
    assert!(process.is_running());
    drop(channel);
}
