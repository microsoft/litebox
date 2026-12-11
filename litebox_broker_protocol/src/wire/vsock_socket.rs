// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::vsock_socket::{VsockCid, VsockPort};

wire_newtype!(VsockCid: u32);
wire_newtype!(VsockPort: u32);

#[cfg(test)]
mod tests {
    use crate::fd::{
        FdCreate, FdIoTarget, FdOperation, FdRequest, FdResponse, GuestFd, VsockOperation,
    };
    use crate::fs::FileOpenFlags;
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
        let socket = FdIoTarget::Number {
            fd: GuestFd(3),
            handle: ObjectHandle(9),
        };
        let retry = FdIoTarget::Retry(11);
        let buffer = SharedBufferSequence::new(&[SharedBufferSlotIndex(2)], 64).unwrap();
        let op = |socket, operation| FdOperation::Vsock { socket, operation };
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
                create(FdCreate::AcceptVsock {
                    listener: retry,
                    flags: FileOpenFlags::NONE,
                }),
                None,
            ),
            (op(socket, VsockOperation::Bind(HOST)), None),
            (op(socket, VsockOperation::Listen(128)), None),
            (op(socket, VsockOperation::Connect(HOST)), None),
            (op(retry, VsockOperation::CheckConnect), None),
            (op(retry, VsockOperation::CancelConnect), None),
            (op(socket, VsockOperation::TakeError), None),
            (op(socket, VsockOperation::Name { peer: true }), None),
            (
                op(socket, VsockOperation::Shutdown(ShutdownMode::Write)),
                None,
            ),
            (
                op(socket, VsockOperation::Probe { nonblocking: false }),
                None,
            ),
            (
                op(
                    retry,
                    VsockOperation::Io {
                        buffer,
                        write: true,
                        more: true,
                        nonblocking: false,
                    },
                ),
                Some(buffer),
            ),
            (
                op(
                    socket,
                    VsockOperation::Io {
                        buffer,
                        write: false,
                        more: false,
                        nonblocking: true,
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
