// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::vsock_socket::{VsockCid, VsockPort};

wire_newtype!(VsockCid: u32);
wire_newtype!(VsockPort: u32);

#[cfg(test)]
mod tests {
    use crate::fd::{
        FdCreate, FdOperation, FdRequest, FdResponse, FdSocketAddress, FdSocketOperation as Op,
        FdSocketQuery, GuestFd, SocketBuffer, SocketReceive, SocketSend, SocketTarget,
    };
    use crate::fs::{FileMode, FileOpenFlags};
    use crate::message::{BrokerOperation, BrokerRequest, BrokerResponse, BrokerResult};
    use crate::shared_buffer::{SharedBufferSequence, SharedBufferSlotIndex};
    use crate::socket::{ShutdownMode, SocketError, SocketType};
    use crate::vsock_socket::{CreateVsockSocketRequest, VsockAddress, VsockCid, VsockPort};
    use crate::wire::{
        WireError, decode_request, decode_response, encode_request, encode_response,
    };
    use crate::{ObjectHandle, RequestId};

    const HOST: VsockAddress = VsockAddress {
        cid: VsockCid::HOST,
        port: VsockPort(0x0102_0304),
    };

    #[test]
    fn vsock_fd_operations_round_trip() {
        let socket = SocketTarget::Number(GuestFd(3));
        let retry = SocketTarget::Retry(11);
        let buffer = SharedBufferSequence::new(&[SharedBufferSlotIndex(2)], 64).unwrap();
        let op = |socket, operation| FdOperation::Socket { socket, operation };
        let address = FdSocketAddress::Vsock(HOST);
        let create = |object| FdOperation::Create {
            object,
            cloexec: true,
        };
        for (operation, lease) in [
            (
                create(FdCreate::Vsock(CreateVsockSocketRequest {
                    socket_type: SocketType::Stream,
                    flags: FileOpenFlags::NONBLOCKING,
                })),
                None,
            ),
            (
                op(
                    retry,
                    Op::Accept {
                        name: None,
                        flags: FileOpenFlags::NONE,
                        cloexec: false,
                    },
                ),
                None,
            ),
            (
                op(
                    socket,
                    Op::Bind {
                        address,
                        subject: ObjectHandle(5),
                        mode: FileMode::empty(),
                    },
                ),
                None,
            ),
            (op(socket, Op::Listen(128)), None),
            (
                op(
                    socket,
                    Op::Connect {
                        address: Some(address),
                        subject: ObjectHandle(5),
                        restart: false,
                    },
                ),
                None,
            ),
            (
                op(
                    retry,
                    Op::Connect {
                        address: None,
                        subject: ObjectHandle(5),
                        restart: false,
                    },
                ),
                None,
            ),
            (op(retry, Op::CancelConnect), None),
            (op(socket, Op::GetOption(FdSocketQuery::Error)), None),
            (op(socket, Op::Name { peer: true, buffer }), Some(buffer)),
            (op(socket, Op::Shutdown(ShutdownMode::Write)), None),
            (
                op(
                    retry,
                    Op::Send {
                        buffer: SocketBuffer::new(buffer).unwrap(),
                        send: SocketSend {
                            more: true,
                            ..SocketSend::default()
                        },
                    },
                ),
                Some(buffer),
            ),
            (
                op(
                    socket,
                    Op::Receive {
                        buffer: SocketBuffer::new(buffer).unwrap(),
                        receive: SocketReceive {
                            capacity: 64,
                            writable: 64,
                            ..SocketReceive::default()
                        },
                    },
                ),
                Some(buffer),
            ),
        ] {
            let request = BrokerRequest {
                request_id: RequestId(1),
                operation: BrokerOperation::Fd(FdRequest {
                    pending_child: None,
                    operation,
                }),
            };
            assert_eq!(request.operation.shared_buffer(), lease);
            let frame = encode_request(&request);
            assert_eq!(decode_request(&frame), Ok(request));
            for len in 0..frame.len() {
                assert_eq!(
                    decode_request(&frame[..len]),
                    Err(WireError::TruncatedFrame)
                );
            }
        }
        for result in [
            FdResponse::Connecting,
            FdResponse::ConnectInterrupted,
            FdResponse::VsockName(Some(HOST)),
            FdResponse::VsockName(None),
            FdResponse::SocketError(Some(SocketError::ConnectionReset)),
            FdResponse::SocketError(None),
        ] {
            let response = BrokerResponse {
                request_id: RequestId(1),
                result: BrokerResult::Fd(result),
            };
            let frame = encode_response(&response);
            assert_eq!(decode_response(&frame), Ok(response));
            for len in 0..frame.len() {
                assert_eq!(
                    decode_response(&frame[..len]),
                    Err(WireError::TruncatedFrame)
                );
            }
        }
    }
}
