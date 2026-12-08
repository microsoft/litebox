// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use litebox_broker_core::readiness::ReadinessRegistration;
use litebox_broker_core::socket::{
    AcceptedPlatformSocket, PlatformConnectError, PlatformDatagramReceive, PlatformSocket,
    PlatformSocketStatus, PlatformStreamReceive, SocketProvider,
};
use litebox_broker_core::test_support::TestBroker;
use litebox_broker_core::{CallerCredential, ProcessKey};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, SocketRequest, SocketResponse,
};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;
use litebox_broker_protocol::socket::{
    AddressFamily, CheckConnectSocketRequest, ConnectSocketRequest, ConnectSocketResponse,
    CreateSocketRequest, GetSocketNameRequest, GetSocketNameResponse, IpProtocol, ReceiveFlags,
    ReceiveFromFlags, ReceiveFromSocketRequest, ReceiveFromSocketResponse, ReceiveSocketRequest,
    ReceiveSocketResponse, SendFlags, SendSocketRequest, SendSocketResponse, SendToSocketRequest,
    SendToSocketResponse, ShutdownMode, ShutdownSocketRequest, SocketConnectionStatus, SocketError,
    SocketOptionName, SocketOptionValue, SocketOutcome, SocketType,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use std::sync::{Arc, Mutex};

use crate::tests::{
    handle_test_request_with_buffers, single_slot_sequence, test_readiness_sink,
    test_shared_buffers,
};
use crate::{RequestFailure, complete_request, handle_request};

#[derive(Default)]
pub(super) struct TestSocketProvider;

impl SocketProvider for TestSocketProvider {
    fn create(
        &self,
        _process_key: ProcessKey,
        request: CreateSocketRequest,
        readiness: ReadinessRegistration,
    ) -> litebox_broker_core::Result<Arc<dyn PlatformSocket>> {
        Ok(Arc::new(TestPlatformSocket {
            readiness,
            create_request: request,
            binding: Mutex::new(None),
            local_address: Mutex::new(None),
        }))
    }

    fn close_process(&self, _process_key: ProcessKey) {}
}

struct TestPlatformSocket {
    readiness: ReadinessRegistration,
    create_request: CreateSocketRequest,
    binding: Mutex<Option<litebox_broker_core::socket::GuestSocketBinding>>,
    local_address: Mutex<Option<SocketAddrV4>>,
}

impl PlatformSocket for TestPlatformSocket {
    fn bind(
        &self,
        request: litebox_broker_core::socket::SocketBindRequest,
    ) -> litebox_broker_core::Result<SocketOutcome<SocketAddrV4>> {
        let litebox_broker_core::socket::SocketBindRequest::Isolated(binding) = request else {
            return Err(litebox_broker_core::BrokerError::Internal);
        };
        let address = binding.local_address();
        *self.binding.lock().unwrap() = Some(binding);
        if self.create_request.socket_type == SocketType::Stream {
            *self.local_address.lock().unwrap() = Some(address);
            return Ok(SocketOutcome::Completed(address));
        }
        let address = if address.port() == 0 {
            SocketAddrV4::new(*address.ip(), 49152)
        } else {
            address
        };
        *self.local_address.lock().unwrap() = Some(address);
        Ok(SocketOutcome::Completed(address))
    }

    fn listen(&self, _backlog: u32) -> litebox_broker_core::Result<SocketOutcome<SocketAddrV4>> {
        self.local_address
            .lock()
            .unwrap()
            .ok_or(litebox_broker_core::BrokerError::Internal)
            .map(SocketOutcome::Completed)
    }

    fn accept(
        &self,
        _readiness: ReadinessRegistration,
    ) -> litebox_broker_core::Result<SocketOutcome<AcceptedPlatformSocket>> {
        Err(litebox_broker_core::BrokerError::WouldBlock)
    }

    fn connect(
        &self,
        address: SocketAddrV4,
        _guest_source_lease: Option<litebox_broker_core::socket::GuestSourceLease>,
        _egress: litebox_broker_core::socket::SocketEgressVerdict,
    ) -> core::result::Result<SocketConnectionStatus, PlatformConnectError> {
        let source_address = self
            .binding
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|binding| binding.source_address_for_destination(address));
        if let Some(source_address) = source_address {
            *self.local_address.lock().unwrap() = Some(source_address);
        }
        self.readiness
            .publish(litebox_broker_protocol::readiness::ReadinessFlags::WRITE);
        if self.create_request.socket_type == SocketType::Datagram {
            Ok(SocketConnectionStatus::Connected)
        } else {
            Ok(SocketConnectionStatus::Connecting)
        }
    }

    fn send(
        &self,
        data: &dyn WriteBuffer,
        _flags: SendFlags,
    ) -> litebox_broker_core::Result<SocketOutcome<usize>> {
        data.copy_to_slice_at(0, &mut vec![0; data.len()])?;
        Ok(SocketOutcome::Completed(data.len()))
    }

    fn send_to(
        &self,
        data: &dyn WriteBuffer,
        _flags: SendFlags,
        _destination: Option<SocketAddrV4>,
        egress: litebox_broker_core::socket::SocketEgressVerdict,
    ) -> litebox_broker_core::Result<SocketOutcome<usize>> {
        if egress == litebox_broker_core::socket::SocketEgressVerdict::ServedOnly {
            return Ok(SocketOutcome::Failed(SocketError::PolicyDenied));
        }
        data.copy_to_slice_at(0, &mut vec![0; data.len()])?;
        Ok(SocketOutcome::Completed(data.len()))
    }

    fn receive(
        &self,
        _reader: ObjectHandle,
        output: &mut dyn ReadBuffer,
        _flags: ReceiveFlags,
        _peek_offset: u32,
        _peek_length: u32,
    ) -> litebox_broker_core::Result<SocketOutcome<PlatformStreamReceive>> {
        let received = output.len().min(3);
        output.copy_from_slice_at(0, &[4, 5, 6][..received])?;
        Ok(SocketOutcome::Completed(PlatformStreamReceive::Received(
            received,
        )))
    }

    fn receive_from(
        &self,
        output: &mut dyn ReadBuffer,
        _flags: ReceiveFromFlags,
    ) -> litebox_broker_core::Result<SocketOutcome<PlatformDatagramReceive>> {
        let received = output.len().min(3);
        output.copy_from_slice_at(0, &[4, 5, 6][..received])?;
        Ok(SocketOutcome::Completed(PlatformDatagramReceive {
            received,
            datagram_length: 4,
            source_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49153),
        }))
    }

    fn shutdown(&self, _mode: ShutdownMode) -> litebox_broker_core::Result<SocketOutcome<()>> {
        Ok(SocketOutcome::Completed(()))
    }

    fn set_transport_option(&self, _value: SocketOptionValue) -> litebox_broker_core::Result<()> {
        Ok(())
    }

    fn get_transport_option(
        &self,
        name: SocketOptionName,
    ) -> litebox_broker_core::Result<SocketOptionValue> {
        match name {
            SocketOptionName::NoDelay => Ok(SocketOptionValue::NoDelay(false)),
            SocketOptionName::KeepAlive => Ok(SocketOptionValue::KeepAlive(false)),
            _ => Err(litebox_broker_core::BrokerError::UnsupportedOperation),
        }
    }

    fn status(&self) -> litebox_broker_core::Result<PlatformSocketStatus> {
        Ok(PlatformSocketStatus {
            status: SocketConnectionStatus::Connected,
            local_address: *self.local_address.lock().unwrap(),
            pending_error: None,
        })
    }

    fn retire(&self) {}

    fn readiness(&self) -> litebox_broker_protocol::readiness::ReadinessFlags {
        litebox_broker_protocol::readiness::ReadinessFlags::READ
            | litebox_broker_protocol::readiness::ReadinessFlags::WRITE
    }
}

pub(super) fn association_shared_buffer_sequences_stage_socket_data(broker: &TestBroker) {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let created = handle_test_request_with_buffers(
        &process,
        BrokerOperation::Socket(SocketRequest::Create(CreateSocketRequest {
            address_family: AddressFamily::Ipv4,
            socket_type: SocketType::Stream,
            protocol: IpProtocol::Tcp,
            flags: FileOpenFlags::NONE,
        })),
        &shared_buffers,
    );
    let BrokerResult::Socket(SocketResponse::Create(response)) = created else {
        panic!("expected successful socket creation");
    };

    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Socket(SocketRequest::Connect(ConnectSocketRequest {
                handle: response.handle,
                address: SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 8080),
            })),
            &shared_buffers,
        ),
        BrokerResult::Socket(SocketResponse::Failed(SocketError::PolicyDenied))
    );
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Socket(SocketRequest::Connect(ConnectSocketRequest {
                handle: response.handle,
                address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080),
            })),
            &shared_buffers,
        ),
        BrokerResult::Socket(SocketResponse::Connect(ConnectSocketResponse {
            status: SocketConnectionStatus::Connecting,
        }))
    );
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Socket(SocketRequest::CheckConnect(CheckConnectSocketRequest {
                handle: response.handle,
            })),
            &shared_buffers,
        ),
        BrokerResult::Socket(SocketResponse::CheckConnect(ConnectSocketResponse {
            status: SocketConnectionStatus::Connected,
        }))
    );
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Socket(SocketRequest::GetName(GetSocketNameRequest {
                handle: response.handle,
                peer: false,
            })),
            &shared_buffers,
        ),
        BrokerResult::Socket(SocketResponse::GetName(GetSocketNameResponse {
            address: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49152)),
        }))
    );

    shared_buffers
        .write(SharedBufferSlotIndex(2), &[1, 2, 3])
        .unwrap();
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Socket(SocketRequest::Send(SendSocketRequest {
                handle: response.handle,
                buffer: single_slot_sequence(2, 3),
                flags: SendFlags::NONE,
            })),
            &shared_buffers,
        ),
        BrokerResult::Socket(SocketResponse::Send(SendSocketResponse { sent: 3 }))
    );
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Socket(SocketRequest::Receive(ReceiveSocketRequest {
                handle: response.handle,
                buffer: single_slot_sequence(4, 4),
                flags: ReceiveFlags::PEEK,
                peek_offset: 0,
                peek_length: 4,
            })),
            &shared_buffers,
        ),
        BrokerResult::Socket(SocketResponse::Receive(ReceiveSocketResponse::Received(3)))
    );
    let mut received = [0; 3];
    shared_buffers
        .read(SharedBufferSlotIndex(4), &mut received)
        .unwrap();
    assert_eq!(received, [4, 5, 6]);
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Socket(SocketRequest::Shutdown(ShutdownSocketRequest {
                handle: response.handle,
                mode: ShutdownMode::Both,
            })),
            &shared_buffers,
        ),
        BrokerResult::Socket(SocketResponse::Shutdown)
    );

    assert_eq!(
        complete_request(handle_request(
            &process,
            BrokerOperation::Socket(SocketRequest::Send(SendSocketRequest {
                handle: response.handle,
                buffer: single_slot_sequence(2, 0),
                flags: SendFlags(1),
            })),
            &shared_buffers,
            &test_readiness_sink(),
        )),
        Err(ErrorCode::MalformedRequest)
    );
    assert_eq!(
        complete_request(handle_request(
            &process,
            BrokerOperation::Socket(SocketRequest::Receive(ReceiveSocketRequest {
                handle: response.handle,
                buffer: single_slot_sequence(2, 0),
                flags: ReceiveFlags(ReceiveFlags::SUPPORTED.0 | (1 << 31)),
                peek_offset: 0,
                peek_length: 0,
            })),
            &shared_buffers,
            &test_readiness_sink(),
        )),
        Err(ErrorCode::MalformedRequest)
    );
    assert_eq!(
        complete_request(handle_request(
            &process,
            BrokerOperation::Socket(SocketRequest::Receive(ReceiveSocketRequest {
                handle: response.handle,
                buffer: single_slot_sequence(2, 1),
                flags: ReceiveFlags::PEEK,
                peek_offset: 1,
                peek_length: 2,
            })),
            &shared_buffers,
            &test_readiness_sink(),
        )),
        Err(ErrorCode::MalformedRequest)
    );
    assert_eq!(
        RequestFailure::from(litebox_broker_core::BrokerError::UnsupportedOperation),
        RequestFailure::Respond(ErrorCode::UnsupportedOperation)
    );
    assert_eq!(
        RequestFailure::from(litebox_broker_core::BrokerError::Internal),
        RequestFailure::Abort(ErrorCode::Internal)
    );
    process.close_object_reference(response.handle).unwrap();

    let created = handle_test_request_with_buffers(
        &process,
        BrokerOperation::Socket(SocketRequest::Create(CreateSocketRequest {
            address_family: AddressFamily::Ipv4,
            socket_type: SocketType::Datagram,
            protocol: IpProtocol::Udp,
            flags: FileOpenFlags::NONE,
        })),
        &shared_buffers,
    );
    let BrokerResult::Socket(SocketResponse::Create(udp)) = created else {
        panic!("expected successful UDP socket creation");
    };
    shared_buffers
        .write(SharedBufferSlotIndex(3), &[8, 9])
        .unwrap();
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Socket(SocketRequest::SendTo(SendToSocketRequest {
                handle: udp.handle,
                buffer: single_slot_sequence(3, 2),
                flags: SendFlags::NONE,
                destination: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53)),
            })),
            &shared_buffers,
        ),
        BrokerResult::Socket(SocketResponse::SendTo(SendToSocketResponse { sent: 2 }))
    );
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Socket(SocketRequest::ReceiveFrom(ReceiveFromSocketRequest {
                handle: udp.handle,
                buffer: single_slot_sequence(5, 2),
                flags: ReceiveFromFlags::PEEK,
            })),
            &shared_buffers,
        ),
        BrokerResult::Socket(SocketResponse::ReceiveFrom(ReceiveFromSocketResponse {
            received: 2,
            datagram_length: 4,
            source_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49153),
        }))
    );
    let mut received = [0; 2];
    shared_buffers
        .read(SharedBufferSlotIndex(5), &mut received)
        .unwrap();
    assert_eq!(received, [4, 5]);
    assert_eq!(
        complete_request(handle_request(
            &process,
            BrokerOperation::Socket(SocketRequest::ReceiveFrom(ReceiveFromSocketRequest {
                handle: udp.handle,
                buffer: single_slot_sequence(5, 0),
                flags: ReceiveFromFlags(1 << 31),
            })),
            &shared_buffers,
            &test_readiness_sink(),
        )),
        Err(ErrorCode::MalformedRequest)
    );
    process.close_object_reference(udp.handle).unwrap();
}
