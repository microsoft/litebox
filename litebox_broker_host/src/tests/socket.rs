// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec;
use core::net::{Ipv4Addr, SocketAddrV4};
use litebox_broker_core::readiness::ReadinessRegistration;
use litebox_broker_core::socket::{
    AcceptedPlatformSocket, PlatformConnectError, PlatformDatagramReceive, PlatformSocket,
    PlatformSocketStatus, PlatformStreamReceive, SocketProvider,
};
use litebox_broker_core::{CallerCredential, ProcessKey};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    DupTarget, FdCreate, FdOperation, FdRequest, FdResponse, FdSocketAddress,
    FdSocketOperation as Op, FdSocketSetting, SocketBuffer, SocketDestination, SocketReceive,
    SocketSend, SocketTarget,
};
use litebox_broker_protocol::fs::{FileOpenFlags, FileUser};
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;
use litebox_broker_protocol::socket::{
    AddressFamily, CreateSocketRequest, IpProtocol, ReceiveFlags, ReceiveFromFlags,
    ReceiveFromSocketResponse, SendFlags, ShutdownMode, SocketConnectionStatus, SocketError,
    SocketOptionName, SocketOptionValue, SocketOutcome, SocketType,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use std::sync::{Arc, Mutex};

use crate::tests::{single_slot_sequence, test_broker, test_readiness_sink, test_shared_buffers};
use crate::{RequestFailure, handle_request};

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
        _original_destination: Option<SocketAddrV4>,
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

#[test]
fn fd_socket_io_uses_association_shared_buffers() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let buffers = test_shared_buffers();
    let readiness = test_readiness_sink();
    let request = |operation| {
        handle_request(
            &process,
            BrokerOperation::Fd(FdRequest {
                io: litebox_broker_protocol::fd::IoTarget::Caller,
                operation,
            }),
            &buffers,
            &readiness,
        )
    };
    let response = |operation| request(operation).unwrap();
    let create = |socket_type, protocol| {
        let BrokerResult::Fd(FdResponse::Installed { first, .. }) = response(FdOperation::Create {
            object: FdCreate::Inet(CreateSocketRequest {
                address_family: AddressFamily::Ipv4,
                socket_type,
                protocol,
                flags: FileOpenFlags::NONE,
            }),
            cloexec: false,
        }) else {
            panic!("expected installed socket")
        };
        first
    };
    let inet = |socket, operation| FdOperation::Socket { socket, operation };
    let tcp = create(SocketType::Stream, IpProtocol::Tcp);
    let peer = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080);
    let connect_to = |address| Op::Connect {
        address: Some(FdSocketAddress::Inet(address)),
        user: FileUser::ROOT,
        restart: false,
    };
    let connect = connect_to(peer);
    let other = connect_to(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 8080));
    let fd = |response| BrokerResult::Fd(response);
    assert_eq!(
        response(inet(tcp.into(), other)),
        fd(FdResponse::SocketFailed(SocketError::PolicyDenied))
    );
    let BrokerResult::Fd(FdResponse::InetWouldBlock { object, retry, .. }) =
        response(inet(tcp.into(), connect))
    else {
        panic!("expected an in-progress connect")
    };
    assert_eq!(Ok(object), process.fd_handle(tcp));
    assert_eq!(
        response(inet(SocketTarget::Retry(retry), connect)),
        fd(FdResponse::Done)
    );
    assert_eq!(
        response(inet(
            tcp.into(),
            Op::Name {
                peer: false,
                buffer: single_slot_sequence(0, 0)
            }
        )),
        fd(FdResponse::InetName(Some(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            49152
        ))))
    );

    let buffer = |slot, length| SocketBuffer::new(single_slot_sequence(slot, length)).unwrap();
    let send = |slot, length, destination: Option<_>| Op::Send {
        buffer: buffer(slot, length),
        send: SocketSend {
            destination: destination.map_or(SocketDestination::None, SocketDestination::Inet),
            valid: length,
            ..SocketSend::default()
        },
    };
    let receive = |slot, length, capacity| Op::Receive {
        buffer: buffer(slot, length),
        receive: SocketReceive {
            capacity,
            writable: capacity,
            options: litebox_broker_protocol::unix_socket::ReceiveOptions {
                peek: true,
                ..Default::default()
            },
            ..SocketReceive::default()
        },
    };
    buffers.write(SharedBufferSlotIndex(2), &[1, 2, 3]).unwrap();
    assert_eq!(
        response(inet(tcp.into(), send(2, 3, None))),
        fd(FdResponse::Io(3))
    );
    assert_eq!(
        response(inet(tcp.into(), receive(4, 4, 4))),
        fd(FdResponse::Io(3))
    );
    let mut read = [0; 3];
    buffers.read(SharedBufferSlotIndex(4), &mut read).unwrap();
    assert_eq!(read, [4, 5, 6]);
    assert_eq!(
        request(inet(tcp.into(), receive(4, 4, 5))),
        Err(RequestFailure::Respond(ErrorCode::InvalidArgument))
    );
    assert_eq!(
        response(inet(tcp.into(), Op::Shutdown(ShutdownMode::Both))),
        fd(FdResponse::Done)
    );

    let udp = create(SocketType::Datagram, IpProtocol::Udp);
    buffers.write(SharedBufferSlotIndex(3), &[8, 9]).unwrap();
    assert_eq!(
        response(inet(udp.into(), send(3, 2, Some(peer)))),
        fd(FdResponse::Io(2))
    );
    assert_eq!(
        response(inet(udp.into(), receive(5, 2, 2))),
        fd(FdResponse::InetDatagram(ReceiveFromSocketResponse {
            received: 2,
            datagram_length: 4,
            source_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 49153),
        }))
    );
    let mut read = [0; 2];
    buffers.read(SharedBufferSlotIndex(5), &mut read).unwrap();
    assert_eq!(read, [4, 5]);

    // A blocked accept retains its listener and receive timeout after dup2 replaces the fd.
    let listener = create(SocketType::Stream, IpProtocol::Tcp);
    let timeout = Some(core::time::Duration::from_millis(50));
    assert_eq!(
        response(inet(listener.into(), Op::Listen(1))),
        fd(FdResponse::Done)
    );
    assert_eq!(
        response(inet(
            listener.into(),
            Op::SetOption(FdSocketSetting::Value(SocketOptionValue::ReceiveTimeout(
                timeout
            )))
        )),
        fd(FdResponse::Done)
    );
    let accept = |listener| {
        inet(
            listener,
            Op::Accept {
                flags: FileOpenFlags::NONE,
                cloexec: false,
                name: None,
            },
        )
    };
    let BrokerResult::Fd(FdResponse::InetWouldBlock {
        object,
        retry,
        timeout: observed,
        ..
    }) = response(accept(listener.into()))
    else {
        panic!("expected blocked accept")
    };
    let listener_handle = process.fd_handle(listener).unwrap();
    assert_eq!((object, observed), (listener_handle, timeout));
    assert!(matches!(
        response(FdOperation::Duplicate {
            fd: udp,
            target: DupTarget::Exact {
                number: listener,
                distinct: false
            },
            cloexec: false,
        }),
        BrokerResult::Fd(FdResponse::Duplicated { retired: Some(retired), .. }) if retired == listener_handle
    ));
    let BrokerResult::Fd(FdResponse::InetWouldBlock {
        object,
        retry,
        timeout: observed,
        ..
    }) = response(accept(SocketTarget::Retry(retry)))
    else {
        panic!("accept retargeted instead of waiting on the original listener")
    };
    assert_eq!((object, observed), (listener_handle, timeout));
    assert_eq!(response(FdOperation::CancelIo(retry)), fd(FdResponse::Done));
    assert_eq!(
        response(accept(listener.into())),
        fd(FdResponse::SocketFailed(SocketError::UnsupportedOperation))
    );
}
