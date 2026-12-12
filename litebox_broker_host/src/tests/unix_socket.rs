// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_protocol::ObjectKind;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::FdResponse;
use litebox_broker_protocol::fs::{FileOpenFlags, FileUser};
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, UnixSocketRequest, UnixSocketResponse,
};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;
use litebox_broker_protocol::socket::SocketType;
use litebox_broker_protocol::unix_socket::{
    ConnectUnixSocketRequest, CreateUnixSocketPairRequest, ENCODED_TRANSFERRED_OBJECT_SIZE,
    MAX_ENCODED_UNIX_SOCKET_NAME_SIZE, MAX_UNIX_SOCKET_OBJECTS, ReceiveUnixSocketRequest,
    ReceiveUnixSocketResponse, SendUnixSocketRequest, SendUnixSocketResponse, TransferredObject,
    UnixSocketError, UnixSocketName,
};

use crate::tests::fd::create_pipe_operation;
use crate::tests::{
    ROOT, handle_test_request_with_buffers, single_slot_sequence, test_broker, test_readiness_sink,
    test_shared_buffers,
};
use crate::{complete_request, handle_request};

#[test]
fn association_shared_buffer_sequences_stage_unix_socket_data() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let request = |operation| {
        let BrokerResult::UnixSocket(response) =
            handle_test_request_with_buffers(&process, operation, &shared_buffers)
        else {
            panic!("expected a Unix socket response");
        };
        response
    };
    let stage = |slot, data: &[u8]| {
        shared_buffers
            .write(SharedBufferSlotIndex(slot), data)
            .unwrap();
        single_slot_sequence(slot, u32::try_from(data.len()).unwrap())
    };
    let receive = |handle, capacity: u32| {
        let response = request(BrokerOperation::UnixSocket(UnixSocketRequest::Receive(
            ReceiveUnixSocketRequest {
                handle,
                buffer: single_slot_sequence(9, capacity + MAX_ENCODED_UNIX_SOCKET_NAME_SIZE),
                capacity,
                max_objects: 0,
                peek: false,
                source: true,
                nonblocking: false,
            },
        )));
        let UnixSocketResponse::Receive(response) = response else {
            panic!("expected a receive response, got {response:?}");
        };
        let mut output = std::vec![0; (response.received + response.source_length) as usize];
        shared_buffers
            .read(SharedBufferSlotIndex(9), &mut output)
            .unwrap();
        let source = output.split_off(response.received as usize);
        (
            output,
            response.length,
            UnixSocketName::decode(&source).unwrap(),
        )
    };

    // A stream pair moves staged bytes to its peer.
    let UnixSocketResponse::CreatePair(pair) = request(BrokerOperation::UnixSocket(
        UnixSocketRequest::CreatePair(CreateUnixSocketPairRequest {
            socket_type: SocketType::Stream,
            flags: FileOpenFlags::NONE,
            user: FileUser::ROOT,
        }),
    )) else {
        panic!("expected Unix socket pair creation");
    };
    assert_eq!(
        request(BrokerOperation::UnixSocket(UnixSocketRequest::Send(
            SendUnixSocketRequest {
                handle: pair.first,
                buffer: stage(2, &[1, 2, 3]),
                address_length: 0,
                object_count: 0,
                user: ROOT,
            },
        ))),
        UnixSocketResponse::Send(SendUnixSocketResponse { sent: 3 })
    );
    assert_eq!(
        receive(pair.second, 8),
        (std::vec![1, 2, 3], 3, UnixSocketName::Unnamed)
    );

    // An undecodable address fails the operation without aborting.
    assert_eq!(
        request(BrokerOperation::UnixSocket(UnixSocketRequest::Connect(
            ConnectUnixSocketRequest {
                handle: pair.first,
                address: stage(3, &[0xff]),
                user: ROOT,
            },
        ))),
        UnixSocketResponse::Failed(UnixSocketError::InvalidArgument)
    );

    // A receive that does not ask for the source name needs room only
    // for the data, and one that does but lacks room for it is malformed.
    let receive_into_data_buffer = |source| {
        complete_request(handle_request(
            &process,
            BrokerOperation::UnixSocket(UnixSocketRequest::Receive(ReceiveUnixSocketRequest {
                handle: pair.second,
                buffer: single_slot_sequence(9, 8),
                capacity: 8,
                max_objects: 0,
                peek: false,
                source,
                nonblocking: false,
            })),
            &shared_buffers,
            &test_readiness_sink(),
        ))
    };
    request(BrokerOperation::UnixSocket(UnixSocketRequest::Send(
        SendUnixSocketRequest {
            handle: pair.first,
            buffer: stage(2, &[4, 5]),
            address_length: 0,
            object_count: 0,
            user: ROOT,
        },
    )));
    assert_eq!(
        receive_into_data_buffer(true),
        Err(ErrorCode::MalformedRequest)
    );
    assert_eq!(
        receive_into_data_buffer(false),
        Ok(BrokerResult::UnixSocket(UnixSocketResponse::Receive(
            ReceiveUnixSocketResponse {
                received: 2,
                length: 2,
                source_length: 0,
                object_count: 0,
                objects_truncated: false,
            }
        )))
    );

    // A send stages the handles of the objects it carries after the
    // address, and a receive gets the receiver's handles after the
    // name's room.
    let BrokerResult::Fd(FdResponse::Installed {
        second: Some(carried),
        ..
    }) = handle_test_request_with_buffers(&process, create_pipe_operation(), &shared_buffers)
    else {
        panic!("expected pipe creation");
    };
    let mut staged = carried.handle.encode().to_vec();
    staged.push(6);
    assert_eq!(
        request(BrokerOperation::UnixSocket(UnixSocketRequest::Send(
            SendUnixSocketRequest {
                handle: pair.first,
                buffer: stage(2, &staged),
                address_length: 0,
                object_count: 1,
                user: ROOT,
            },
        ))),
        UnixSocketResponse::Send(SendUnixSocketResponse { sent: 1 })
    );
    let response = request(BrokerOperation::UnixSocket(UnixSocketRequest::Receive(
        ReceiveUnixSocketRequest {
            handle: pair.second,
            buffer: single_slot_sequence(9, 8 + ENCODED_TRANSFERRED_OBJECT_SIZE),
            capacity: 8,
            max_objects: 1,
            peek: false,
            source: false,
            nonblocking: false,
        },
    )));
    let UnixSocketResponse::Receive(response) = response else {
        panic!("expected a receive response, got {response:?}");
    };
    assert_eq!((response.received, response.object_count), (1, 1));
    let mut encoded = [0; ENCODED_TRANSFERRED_OBJECT_SIZE as usize + 8];
    shared_buffers
        .read(SharedBufferSlotIndex(9), &mut encoded)
        .unwrap();
    assert_eq!(encoded[0], 6);
    let object = TransferredObject::decode(encoded[8..].try_into().unwrap()).unwrap();
    assert_ne!(object.handle, carried.handle);
    assert_eq!(object.kind, ObjectKind::PipeWriteEnd);
    assert_eq!(
        complete_request(handle_request(
            &process,
            BrokerOperation::UnixSocket(UnixSocketRequest::Send(SendUnixSocketRequest {
                handle: pair.first,
                buffer: stage(2, &staged),
                address_length: 0,
                object_count: MAX_UNIX_SOCKET_OBJECTS + 1,
                user: ROOT,
            })),
            &shared_buffers,
            &test_readiness_sink(),
        )),
        Err(ErrorCode::MalformedRequest)
    );
    // A receive asks for at most the limit's objects, and the buffer must
    // hold room for them all.
    let receive_objects = |max_objects, length| {
        complete_request(handle_request(
            &process,
            BrokerOperation::UnixSocket(UnixSocketRequest::Receive(ReceiveUnixSocketRequest {
                handle: pair.second,
                buffer: single_slot_sequence(9, length),
                capacity: 8,
                max_objects,
                peek: false,
                source: false,
                nonblocking: true,
            })),
            &shared_buffers,
            &test_readiness_sink(),
        ))
    };
    assert_eq!(
        receive_objects(
            MAX_UNIX_SOCKET_OBJECTS + 1,
            8 + (MAX_UNIX_SOCKET_OBJECTS + 1) * ENCODED_TRANSFERRED_OBJECT_SIZE
        ),
        Err(ErrorCode::MalformedRequest)
    );
    assert_eq!(
        receive_objects(2, 8 + ENCODED_TRANSFERRED_OBJECT_SIZE),
        Err(ErrorCode::MalformedRequest)
    );
}
