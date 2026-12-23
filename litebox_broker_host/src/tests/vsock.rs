// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec;
use litebox_broker_core::readiness::ReadinessRegistration;
use litebox_broker_core::socket::PlatformStreamReceive;
use litebox_broker_core::vsock_socket::{
    AcceptedPlatformVsockSocket, PlatformVsockSocket, VsockProvider,
};
use litebox_broker_core::{BrokerError, CallerCredential};
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    DupTarget, FdCreate, FdOperation, FdRequest, FdResponse, FdSocketAddress,
    FdSocketOperation as Op, SocketBuffer, SocketReceive, SocketSend, SocketTarget,
};
use litebox_broker_protocol::fs::{FileOpenFlags, FileUser};
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;
use litebox_broker_protocol::socket::{
    ShutdownMode, SocketConnectionStatus, SocketError, SocketOutcome, SocketType,
};
use litebox_broker_protocol::vsock_socket::{
    CreateVsockSocketRequest, VsockAddress, VsockCid, VsockPort,
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use std::sync::{Arc, Mutex};

use crate::tests::{single_slot_sequence, test_broker, test_readiness_sink, test_shared_buffers};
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

#[test]
fn association_shared_buffer_sequences_stage_vsock_data() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let readiness = test_readiness_sink();
    let request = |operation| {
        complete_request(handle_request(
            &process,
            BrokerOperation::Fd(FdRequest {
                io: litebox_broker_protocol::fd::IoTarget::Caller,
                operation,
            }),
            &shared_buffers,
            &readiness,
        ))
    };
    let create = || {
        let Ok(BrokerResult::Fd(FdResponse::Installed { first, .. })) =
            request(FdOperation::Create {
                object: FdCreate::Vsock(CreateVsockSocketRequest {
                    socket_type: SocketType::Stream,
                    flags: FileOpenFlags::NONE,
                }),
                cloexec: false,
            })
        else {
            panic!("expected successful vsock socket creation");
        };
        first
    };
    let fd = create();
    let vsock = |socket, operation| request(FdOperation::Socket { socket, operation });
    let op = |operation| vsock(fd.into(), operation);
    let ok = |response| Ok(BrokerResult::Fd(response));
    let io = |write, slot, length, nonblocking| {
        let buffer = SocketBuffer::new(single_slot_sequence(slot, length)).unwrap();
        if write {
            Op::Send {
                buffer,
                send: SocketSend {
                    valid: length,
                    nonblocking,
                    ..SocketSend::default()
                },
            }
        } else {
            Op::Receive {
                buffer,
                receive: SocketReceive {
                    capacity: length,
                    writable: length,
                    options: litebox_broker_protocol::unix_socket::ReceiveOptions {
                        nonblocking,
                        ..Default::default()
                    },
                    ..SocketReceive::default()
                },
            }
        }
    };
    let connect = |address| Op::Connect {
        address: Some(FdSocketAddress::Vsock(address)),
        user: FileUser::ROOT,
        restart: false,
    };
    assert_eq!(
        op(connect(VsockAddress {
            cid: VsockCid(3),
            port: VsockPort(1)
        })),
        ok(FdResponse::SocketFailed(SocketError::NetworkUnreachable))
    );
    assert_eq!(op(connect(VSOCK_HOST)), ok(FdResponse::Done));
    assert_eq!(
        op(Op::Name {
            peer: true,
            buffer: single_slot_sequence(0, 0)
        }),
        ok(FdResponse::VsockName(Some(VSOCK_HOST)))
    );

    let receive = io(false, 4, 4, false);
    assert_eq!(
        op(io(false, 4, 4, true)),
        Ok(BrokerResult::Error(ErrorCode::NonBlockingWouldBlock))
    );
    let Ok(BrokerResult::Fd(FdResponse::SocketWouldBlock { object, retry, .. })) = op(receive)
    else {
        panic!("expected a retained vsock receive");
    };
    assert_eq!(Ok(object), process.fd_handle(fd));
    let Ok(BrokerResult::Fd(FdResponse::Duplicated {
        fd: alias,
        retired: None,
    })) = request(FdOperation::Duplicate {
        fd,
        target: DupTarget::Lowest,
        cloexec: false,
    })
    else {
        panic!("expected successful vsock duplication");
    };
    assert_eq!(Ok(object), process.fd_handle(alias));
    assert_eq!(
        request(FdOperation::Close(fd)),
        Ok(BrokerResult::Fd(FdResponse::Closed { retired: None }))
    );
    let replacement = create();
    assert_eq!(fd, replacement);
    assert_ne!(object, process.fd_handle(replacement).unwrap());

    shared_buffers
        .write(SharedBufferSlotIndex(2), &[1, 2, 3])
        .unwrap();
    assert_eq!(
        vsock(alias.into(), io(true, 2, 3, false)),
        ok(FdResponse::Io(3))
    );
    assert_eq!(
        request(FdOperation::Close(alias)),
        Ok(BrokerResult::Fd(FdResponse::Closed {
            retired: Some(object)
        }))
    );
    assert_eq!(
        vsock(SocketTarget::Retry(retry), receive),
        ok(FdResponse::Io(3))
    );
    let mut received = [0; 3];
    shared_buffers
        .read(SharedBufferSlotIndex(4), &mut received)
        .unwrap();
    assert_eq!(received, [1, 2, 3]);
    assert_eq!(
        vsock(replacement.into(), io(false, 4, 4, true)),
        Ok(BrokerResult::Error(ErrorCode::NonBlockingWouldBlock))
    );

    assert_eq!(
        vsock(replacement.into(), Op::Shutdown(ShutdownMode::Abort)),
        Ok(BrokerResult::Error(ErrorCode::UnsupportedOperation))
    );
    process.retire(true);
}
