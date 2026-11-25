// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    DupTarget, FdCreate, FdKind, FdOperation, FdRequest, FdResponse, FdSocketAddress,
    FdSocketOperation as Op, ReceivedFd, SocketBuffer, SocketReceive, SocketSend, SocketTarget,
};
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;
use litebox_broker_protocol::socket::{SocketError, SocketType};
use litebox_broker_protocol::unix_socket::{
    CreateUnixSocketRequest, MAX_UNIX_SOCKET_OBJECTS, ReceiveOptions, UNIX_SOCKET_NAME_SLOT,
    UnixSocketError, UnixSocketName,
};

use crate::tests::fd::create_pipe_operation;
use crate::tests::{
    ROOT, handle_test_request_with_buffers, single_slot_sequence, test_broker, test_readiness_sink,
    test_shared_buffers,
};
use crate::{complete_request, handle_request};

#[test]
fn association_shared_buffer_sequences_stage_unix_socket_data_and_fds() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let buffers = test_shared_buffers();
    let sink = test_readiness_sink();
    let request = |operation| {
        complete_request(handle_request(
            &process,
            BrokerOperation::Fd(FdRequest {
                io: litebox_broker_protocol::fd::IoTarget::Caller,
                operation,
            }),
            &buffers,
            &sink,
        ))
    };
    let stage = |slot, data: &[u8]| {
        buffers.write(SharedBufferSlotIndex(slot), data).unwrap();
        single_slot_sequence(slot, u32::try_from(data.len()).unwrap())
    };
    let Ok(BrokerResult::Fd(FdResponse::Installed {
        first,
        second: Some(second),
        ..
    })) = request(FdOperation::Create {
        object: FdCreate::UnixPair(CreateUnixSocketRequest {
            socket_type: SocketType::Datagram,
            flags: FileOpenFlags::NONE,
        }),
        cloexec: false,
    })
    else {
        panic!("expected Unix socket pair");
    };
    let send = |socket, data: &[u8], fds| {
        request(FdOperation::Socket {
            socket,
            operation: Op::Send {
                buffer: SocketBuffer::new(stage(2, data)).unwrap(),
                send: SocketSend {
                    fds,
                    valid: u32::try_from(data.len())
                        .unwrap()
                        .saturating_sub(u32::from(fds) * 4),
                    user: ROOT,
                    ..SocketSend::default()
                },
            },
        })
    };
    let receive = |socket, max_fds, length| {
        request(FdOperation::Socket {
            socket,
            operation: Op::Receive {
                buffer: SocketBuffer::new(single_slot_sequence(9, u32::try_from(length).unwrap()))
                    .unwrap(),
                receive: SocketReceive {
                    capacity: 8,
                    writable: 8,
                    options: ReceiveOptions {
                        source: true,
                        max_fds,
                        cloexec: true,
                        ..Default::default()
                    },
                    ..SocketReceive::default()
                },
            },
        })
    };

    assert_eq!(
        request(FdOperation::Socket {
            socket: first.into(),
            operation: Op::Connect {
                address: Some(FdSocketAddress::Unix(stage(3, &[0xff]))),
                user: ROOT,
                restart: false
            },
        }),
        Ok(BrokerResult::Fd(FdResponse::UnixFailed(
            UnixSocketError::InvalidArgument
        )))
    );

    let BrokerResult::Fd(FdResponse::Installed { first: read, .. }) =
        handle_test_request_with_buffers(&process, create_pipe_operation(), &buffers)
    else {
        panic!("expected pipe");
    };
    let Ok(BrokerResult::Fd(FdResponse::Installed { first: carried, .. })) =
        request(FdOperation::Create {
            object: FdCreate::UnixPair(CreateUnixSocketRequest {
                socket_type: SocketType::Stream,
                flags: FileOpenFlags::NONE,
            }),
            cloexec: false,
        })
    else {
        panic!("expected Unix socket pair");
    };
    let handle = process.fd_handle(carried).unwrap();
    let mut staged = carried.0.to_le_bytes().to_vec();
    staged.push(6);
    assert_eq!(
        send(
            first.into(),
            &staged,
            u8::try_from(MAX_UNIX_SOCKET_OBJECTS + 1).unwrap()
        ),
        Ok(BrokerResult::Error(ErrorCode::InvalidArgument))
    );

    // Park a receive, then replace its descriptor number. Retrying must still read the
    // original socket and install the message's descriptors into the receiving table.
    let length = 8 + UNIX_SOCKET_NAME_SLOT + ReceivedFd::STRIDE;
    let Ok(BrokerResult::Fd(FdResponse::SocketWouldBlock { object, retry, .. })) =
        receive(second.into(), 1, length)
    else {
        panic!("expected a retained receive");
    };
    assert_eq!(Ok(object), process.fd_handle(second));
    request(FdOperation::Duplicate {
        fd: read,
        target: DupTarget::Exact {
            number: second,
            distinct: true,
        },
        cloexec: false,
    })
    .unwrap();
    assert_eq!(
        send(first.into(), &staged, 1),
        Ok(BrokerResult::Fd(FdResponse::Io(1)))
    );
    request(FdOperation::Close(carried)).unwrap();
    assert_eq!(
        receive(second.into(), 1, length),
        Ok(BrokerResult::Fd(FdResponse::SocketFailed(
            SocketError::NotSocket
        )))
    );
    assert_eq!(
        receive(SocketTarget::Retry(retry), 1, length),
        Ok(BrokerResult::Fd(FdResponse::UnixReceived {
            received: 1,
            length: 1,
            source_length: 1,
            fds: 1,
            truncated: false,
        }))
    );
    let mut bytes = std::vec![0; length];
    buffers.read(SharedBufferSlotIndex(9), &mut bytes).unwrap();
    assert_eq!(bytes[0], 6);
    assert_eq!(
        UnixSocketName::decode(&bytes[8..9]),
        Some(UnixSocketName::Unnamed)
    );
    let received =
        ReceivedFd::decode(bytes[8 + UNIX_SOCKET_NAME_SLOT..].try_into().unwrap()).unwrap();
    assert_eq!(received.fd, carried);
    assert_ne!(process.fd_handle(received.fd).unwrap(), handle);
    assert_eq!(
        process.fd_kind(received.fd),
        Ok(FdKind::Unix(SocketType::Stream))
    );
    assert_eq!(
        request(FdOperation::GetCloexec(received.fd)),
        Ok(BrokerResult::Fd(FdResponse::Cloexec(true)))
    );
}
