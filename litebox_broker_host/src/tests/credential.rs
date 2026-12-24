// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec;
use litebox_broker_core::CallerCredential;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, CredentialRequest, CredentialResponse,
};
use litebox_broker_protocol::security::{
    CommitCredentialRequest, CommitScope, Credential, CredentialRef, MAX_CREDENTIAL_SIZE,
    ReadCredentialRequest, SecurityError,
};
use litebox_broker_protocol::shared_buffer::SharedBufferSequence;
use litebox_broker_transport::shared_memory::SharedBufferPool;

use crate::tests::{
    TestSharedMemory, handle_test_request_with_buffers, single_slot_sequence, test_broker,
    test_readiness_sink, test_shared_buffers,
};
use crate::{RequestFailure, handle_request};

/// Returns the credential encoded in the first `length` bytes of `buffer`.
fn read_back(
    shared_buffers: &SharedBufferPool<TestSharedMemory>,
    buffer: SharedBufferSequence,
    length: u32,
) -> Credential {
    let mut bytes = vec![0; length as usize];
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
    let commit = |length| {
        request(CredentialRequest::Commit(CommitCredentialRequest {
            holder,
            scope: CommitScope::Holder,
            length,
            buffer,
        }))
    };

    let BrokerResult::Credential(CredentialResponse::Read(length)) =
        request(CredentialRequest::Read(ReadCredentialRequest {
            holder,
            buffer,
        }))
    else {
        panic!("credential read failed");
    };
    let initial = read_back(&shared_buffers, buffer, length);
    assert_eq!(initial, broker.root_security.credential);

    let mut changed = Credential {
        native: vec![1],
        ..initial.clone()
    };
    changed.term.no_elevation = true;
    let length = stage(&shared_buffers, buffer, &changed);
    assert_eq!(
        commit(length),
        BrokerResult::Credential(CredentialResponse::Committed)
    );

    // The broker refuses, as a response, a proposal that widens the
    // credential the holder now has, though not the one read first, and one
    // invalid on its own.
    let length = stage(&shared_buffers, buffer, &initial);
    assert_eq!(
        commit(length),
        BrokerResult::Credential(CredentialResponse::Refused(SecurityError::NotRestriction))
    );
    let length = stage(
        &shared_buffers,
        buffer,
        &Credential {
            subjects: vec![],
            ..changed.clone()
        },
    );
    assert_eq!(
        commit(length),
        BrokerResult::Credential(CredentialResponse::Refused(SecurityError::SubjectCount))
    );

    // A read or commit fits a buffer exactly the credential's size; a read
    // into a byte less fails.
    let size = u32::try_from(changed.to_bytes().unwrap().len()).unwrap();
    let exact = single_slot_sequence(2, size);
    shared_buffers
        .write_sequence(exact, 0, &vec![0; size as usize])
        .unwrap();
    let read_into = |buffer| {
        request(CredentialRequest::Read(ReadCredentialRequest {
            holder,
            buffer,
        }))
    };
    assert_eq!(
        read_into(exact),
        BrokerResult::Credential(CredentialResponse::Read(size))
    );
    assert_eq!(read_back(&shared_buffers, exact, size), changed);
    assert_eq!(
        request(CredentialRequest::Commit(CommitCredentialRequest {
            holder,
            scope: CommitScope::Holder,
            length: size,
            buffer: exact,
        })),
        BrokerResult::Credential(CredentialResponse::Committed)
    );
    assert_eq!(
        read_into(single_slot_sequence(2, size - 1)),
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
    let commit = |length| {
        handle_request(
            &process,
            BrokerOperation::Credential(CredentialRequest::Commit(CommitCredentialRequest {
                holder,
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
