// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec;
use litebox_broker_core::CallerCredential;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, CredentialRequest, CredentialResponse,
};
use litebox_broker_protocol::security::{
    CommitCredentialRequest, CommitScope, Credential, CredentialRef, CredentialSnapshot,
    MAX_CREDENTIAL_SIZE, ReadCredentialRequest, SecurityError,
};
use litebox_broker_protocol::shared_buffer::SharedBufferSequence;
use litebox_broker_transport::shared_memory::SharedBufferPool;

use crate::tests::{
    TestSharedMemory, handle_test_request_with_buffers, single_slot_sequence, test_broker,
    test_readiness_sink, test_shared_buffers,
};
use crate::{RequestFailure, handle_request};

/// Returns the credential encoded at the start of `buffer`.
fn read_back(
    shared_buffers: &SharedBufferPool<TestSharedMemory>,
    buffer: SharedBufferSequence,
    snapshot: CredentialSnapshot,
) -> Credential {
    let mut bytes = vec![0; snapshot.length as usize];
    shared_buffers.read_sequence(buffer, 0, &mut bytes).unwrap();
    Credential::from_bytes(&bytes).unwrap()
}

/// Encodes `credential` at the start of `buffer` and returns its length.
fn stage(
    shared_buffers: &SharedBufferPool<TestSharedMemory>,
    buffer: SharedBufferSequence,
    credential: &Credential,
) -> u32 {
    let bytes = credential.to_bytes().unwrap();
    shared_buffers.write_sequence(buffer, 0, &bytes).unwrap();
    u32::try_from(bytes.len()).unwrap()
}

#[test]
fn credential_requests_read_and_commit_through_the_shared_buffer() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    process.complete_start().unwrap();
    let holder = CredentialRef::Thread(process.initial_thread_id());
    let shared_buffers = test_shared_buffers();
    let buffer = single_slot_sequence(2, 4096);
    let request = |request| {
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Credential(request),
            &shared_buffers,
        )
    };
    let commit = |version, length| {
        request(CredentialRequest::Commit(CommitCredentialRequest {
            holder,
            version,
            scope: CommitScope::Holder,
            length,
            buffer,
        }))
    };

    let BrokerResult::Credential(CredentialResponse::Read(read)) =
        request(CredentialRequest::Read(ReadCredentialRequest {
            holder,
            buffer,
        }))
    else {
        panic!("credential read failed");
    };
    let launched = read_back(&shared_buffers, buffer, read);
    assert_eq!(launched, broker.launch.clone().into_parts().0);

    // The stale proposal below widens this one, which forbids elevation.
    let mut changed = Credential {
        native: vec![1],
        ..launched.clone()
    };
    changed.term.no_elevation = true;
    let length = stage(&shared_buffers, buffer, &changed);
    let BrokerResult::Credential(CredentialResponse::Committed(committed)) =
        commit(read.version, length)
    else {
        panic!("credential commit failed");
    };

    // A stale commit of a proposal valid on its own receives the current
    // credential in its buffer, even though the change would widen the term.
    let length = stage(&shared_buffers, buffer, &launched);
    let BrokerResult::Credential(CredentialResponse::Conflict(current)) =
        commit(read.version, length)
    else {
        panic!("stale credential commit did not conflict");
    };
    assert_eq!(current.version, committed);
    assert_eq!(read_back(&shared_buffers, buffer, current), changed);

    // The broker refuses a proposal invalid on its own, as a response,
    // whatever its version.
    let length = stage(
        &shared_buffers,
        buffer,
        &Credential {
            slots: vec![],
            ..changed.clone()
        },
    );
    assert_eq!(
        commit(read.version, length),
        BrokerResult::Credential(CredentialResponse::Refused(SecurityError::SlotCount))
    );

    // A read or commit fits a buffer exactly the credential's size; a read
    // into a byte less fails.
    let exact = single_slot_sequence(2, current.length);
    let read_into = |buffer| {
        request(CredentialRequest::Read(ReadCredentialRequest {
            holder,
            buffer,
        }))
    };
    let BrokerResult::Credential(CredentialResponse::Read(read)) = read_into(exact) else {
        panic!("exact-fit credential read failed");
    };
    assert_eq!(read_back(&shared_buffers, exact, read), changed);
    let BrokerResult::Credential(CredentialResponse::Committed(version)) =
        request(CredentialRequest::Commit(CommitCredentialRequest {
            holder,
            version: read.version,
            scope: CommitScope::Holder,
            length: read.length,
            buffer: exact,
        }))
    else {
        panic!("exact-fit credential commit failed");
    };
    // Even an unchanged credential commits at a new version.
    assert_ne!(version, read.version);
    assert_eq!(
        read_into(single_slot_sequence(2, current.length - 1)),
        BrokerResult::Error(ErrorCode::ResourceExhausted)
    );
}

#[test]
fn malformed_credential_requests_abort() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    process.complete_start().unwrap();
    let holder = CredentialRef::Thread(process.initial_thread_id());
    let shared_buffers = test_shared_buffers();
    let buffer = single_slot_sequence(2, 4096);
    let version = process.read_credential(holder).unwrap().version;
    let commit = |length| {
        handle_request(
            &process,
            BrokerOperation::Credential(CredentialRequest::Commit(CommitCredentialRequest {
                holder,
                version,
                scope: CommitScope::Shared,
                length,
                buffer,
            })),
            &shared_buffers,
            &test_readiness_sink(),
        )
    };
    let malformed = Err(RequestFailure::Abort(ErrorCode::MalformedRequest));

    assert_eq!(commit(4097), malformed);
    shared_buffers
        .write_sequence(buffer, 0, &[0xff; 8])
        .unwrap();
    assert_eq!(commit(8), malformed);
    assert_eq!(
        handle_request(
            &process,
            BrokerOperation::Credential(CredentialRequest::Read(ReadCredentialRequest {
                holder,
                buffer: SharedBufferSequence::new(
                    &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]
                        .map(litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex),
                    MAX_CREDENTIAL_SIZE + 1,
                )
                .unwrap(),
            })),
            &shared_buffers,
            &test_readiness_sink(),
        ),
        malformed
    );
}
