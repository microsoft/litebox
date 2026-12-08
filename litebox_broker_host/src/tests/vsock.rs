// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec;
use litebox_broker_core::readiness::ReadinessRegistration;
use litebox_broker_core::socket::PlatformStreamReceive;
use litebox_broker_core::test_support::TestBroker;
use litebox_broker_core::vsock_socket::{
    AcceptedPlatformVsockSocket, PlatformVsockSocket, VsockProvider,
};
use litebox_broker_core::{BrokerError, CallerCredential};
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, VsockSocketRequest, VsockSocketResponse,
};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;
use litebox_broker_protocol::socket::{
    ConnectSocketResponse, CreateSocketResponse, GetSocketNameRequest, MAX_SOCKET_TRANSFER_SIZE,
    ReceiveSocketResponse, SendFlags, SendSocketRequest, SendSocketResponse, ShutdownMode,
    ShutdownSocketRequest, SocketConnectionStatus, SocketError, SocketOutcome, SocketType,
};
use litebox_broker_protocol::vsock_socket::{
    ConnectVsockSocketRequest, CreateVsockSocketRequest, GetVsockSocketNameResponse,
    MAX_VSOCK_LISTEN_BACKLOG, ReceiveVsockSocketRequest, VsockAddress, VsockCid, VsockPort,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use std::sync::{Arc, Mutex};

use crate::tests::{single_slot_sequence, test_readiness_sink, test_shared_buffers};
use crate::{complete_request, handle_request};

const VSOCK_HOST: VsockAddress = VsockAddress {
    cid: VsockCid::HOST,
    port: VsockPort(5000),
};

pub(super) struct EchoVsockProvider;

impl VsockProvider for EchoVsockProvider {
    fn create(
        &self,
        _socket_type: SocketType,
        _readiness: ReadinessRegistration,
    ) -> litebox_broker_core::Result<Arc<dyn PlatformVsockSocket>> {
        Ok(Arc::new(EchoVsockSocket::default()))
    }
}

/// A connected socket whose receives return the bytes it was sent.
#[derive(Default)]
struct EchoVsockSocket {
    sent: Mutex<std::vec::Vec<u8>>,
}

impl PlatformVsockSocket for EchoVsockSocket {
    fn bind(&self, _address: VsockAddress) -> litebox_broker_core::Result<SocketOutcome<()>> {
        Ok(SocketOutcome::Completed(()))
    }

    fn listen(&self, _backlog: u32) -> litebox_broker_core::Result<SocketOutcome<()>> {
        Ok(SocketOutcome::Completed(()))
    }

    fn accept(
        &self,
        _readiness: ReadinessRegistration,
    ) -> litebox_broker_core::Result<SocketOutcome<AcceptedPlatformVsockSocket>> {
        Ok(SocketOutcome::Failed(SocketError::InvalidArgument))
    }

    fn connect(
        &self,
        address: VsockAddress,
    ) -> litebox_broker_core::Result<SocketOutcome<SocketConnectionStatus>> {
        Ok(if address == VSOCK_HOST {
            SocketOutcome::Completed(SocketConnectionStatus::Connected)
        } else {
            SocketOutcome::Failed(SocketError::NetworkUnreachable)
        })
    }

    fn check_connect(&self) -> litebox_broker_core::Result<SocketOutcome<SocketConnectionStatus>> {
        Ok(SocketOutcome::Completed(SocketConnectionStatus::Connected))
    }

    fn cancel_connect(&self) -> litebox_broker_core::Result<SocketOutcome<()>> {
        Ok(SocketOutcome::Failed(SocketError::AlreadyConnected))
    }

    fn take_error(&self) -> Option<SocketError> {
        None
    }

    fn send(&self, data: &dyn WriteBuffer) -> litebox_broker_core::Result<SocketOutcome<usize>> {
        let mut bytes = vec![0; data.len()];
        data.copy_to_slice_at(0, &mut bytes)
            .map_err(|_| BrokerError::Internal)?;
        self.sent.lock().unwrap().extend_from_slice(&bytes);
        Ok(SocketOutcome::Completed(bytes.len()))
    }

    fn receive(
        &self,
        output: &mut dyn ReadBuffer,
    ) -> litebox_broker_core::Result<SocketOutcome<PlatformStreamReceive>> {
        let mut sent = self.sent.lock().unwrap();
        if sent.is_empty() {
            return Err(BrokerError::WouldBlock);
        }
        let length = sent.len().min(output.len());
        output
            .copy_from_slice_at(0, &sent[..length])
            .map_err(|_| BrokerError::Internal)?;
        sent.drain(..length);
        Ok(SocketOutcome::Completed(PlatformStreamReceive::Received(
            length,
        )))
    }

    fn shutdown(&self, _mode: ShutdownMode) -> litebox_broker_core::Result<SocketOutcome<()>> {
        Ok(SocketOutcome::Completed(()))
    }

    fn local_address(&self) -> Option<VsockAddress> {
        None
    }

    fn peer_address(&self) -> Option<VsockAddress> {
        Some(VSOCK_HOST)
    }

    fn readiness(&self) -> litebox_broker_protocol::readiness::ReadinessFlags {
        litebox_broker_protocol::readiness::ReadinessFlags::WRITE
    }

    fn retire(&self) {}
}

pub(super) fn association_shared_buffer_sequences_stage_vsock_data(broker: &TestBroker) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let request = |request| {
        complete_request(handle_request(
            &process,
            BrokerOperation::VsockSocket(request),
            &shared_buffers,
            &test_readiness_sink(),
        ))
    };
    let Ok(BrokerResult::VsockSocket(VsockSocketResponse::Create(CreateSocketResponse { handle }))) =
        request(VsockSocketRequest::Create(CreateVsockSocketRequest {
            socket_type: SocketType::Stream,
            flags: FileOpenFlags::NONE,
        }))
    else {
        panic!("expected successful vsock socket creation");
    };

    // Ordinary failures are responses, and a connect reports its status.
    assert_eq!(
        request(VsockSocketRequest::Connect(ConnectVsockSocketRequest {
            handle,
            address: VsockAddress {
                cid: VsockCid(3),
                port: VsockPort(1),
            },
        })),
        Ok(BrokerResult::VsockSocket(VsockSocketResponse::Failed(
            SocketError::NetworkUnreachable
        )))
    );
    assert_eq!(
        request(VsockSocketRequest::Connect(ConnectVsockSocketRequest {
            handle,
            address: VSOCK_HOST,
        })),
        Ok(BrokerResult::VsockSocket(VsockSocketResponse::Connect(
            ConnectSocketResponse {
                status: SocketConnectionStatus::Connected,
            }
        )))
    );
    assert_eq!(
        request(VsockSocketRequest::GetName(GetSocketNameRequest {
            handle,
            peer: true
        })),
        Ok(BrokerResult::VsockSocket(VsockSocketResponse::GetName(
            GetVsockSocketNameResponse {
                address: Some(VSOCK_HOST),
            }
        )))
    );

    // Transfers stage their bytes in the shared buffers they name.
    shared_buffers
        .write(SharedBufferSlotIndex(2), &[1, 2, 3])
        .unwrap();
    assert_eq!(
        request(VsockSocketRequest::Send(SendSocketRequest {
            handle,
            buffer: single_slot_sequence(2, 3),
            flags: SendFlags::NONE,
        })),
        Ok(BrokerResult::VsockSocket(VsockSocketResponse::Send(
            SendSocketResponse { sent: 3 }
        )))
    );
    assert_eq!(
        request(VsockSocketRequest::Receive(ReceiveVsockSocketRequest {
            handle,
            buffer: single_slot_sequence(4, 4),
        })),
        Ok(BrokerResult::VsockSocket(VsockSocketResponse::Receive(
            ReceiveSocketResponse::Received(3)
        )))
    );
    let mut received = [0; 3];
    shared_buffers
        .read(SharedBufferSlotIndex(4), &mut received)
        .unwrap();
    assert_eq!(received, [1, 2, 3]);
    assert_eq!(
        request(VsockSocketRequest::Receive(ReceiveVsockSocketRequest {
            handle,
            buffer: single_slot_sequence(4, 4),
        })),
        Ok(BrokerResult::Error(ErrorCode::WouldBlock))
    );

    // Requests no client sends fail the association; unsupported ones
    // fail the request.
    for malformed in [
        VsockSocketRequest::Send(SendSocketRequest {
            handle,
            buffer: single_slot_sequence(2, 0),
            flags: SendFlags(1),
        }),
        VsockSocketRequest::Send(SendSocketRequest {
            handle,
            buffer: single_slot_sequence(2, MAX_SOCKET_TRANSFER_SIZE + 1),
            flags: SendFlags::NONE,
        }),
        VsockSocketRequest::Listen(litebox_broker_protocol::socket::ListenSocketRequest {
            handle,
            backlog: MAX_VSOCK_LISTEN_BACKLOG + 1,
        }),
    ] {
        assert_eq!(request(malformed), Err(ErrorCode::MalformedRequest));
    }
    assert_eq!(
        request(VsockSocketRequest::Shutdown(ShutdownSocketRequest {
            handle,
            mode: ShutdownMode::Abort,
        })),
        Ok(BrokerResult::Error(ErrorCode::UnsupportedOperation))
    );

    process.close_object_reference(handle).unwrap();
    process.retire(true);
}
