// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use core::cell::Cell;
use litebox_broker_core::test_support::TestBroker;
use litebox_broker_core::{BrokerProcess, CallerCredential};
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::FdResponse;
use litebox_broker_protocol::message::{
    BrokerHandshakeRequest, BrokerHandshakeResponse, BrokerOperation, BrokerRequest,
    BrokerResponse, BrokerResult,
};
use litebox_broker_protocol::process::AllocateChildRequest;
use litebox_broker_protocol::shared_buffer::{
    SHARED_BUFFER_LAYOUT, SHARED_BUFFER_POOL_SIZE, SharedBufferSequence, SharedBufferSlotIndex,
};
use litebox_broker_protocol::{
    BROKER_PROTOCOL_VERSION, ProcessId, ProtocolVersion, RequestId, ThreadId,
};
use litebox_broker_transport::channel::{HostReceive, HostSetupChannel, PeerCredential};
use litebox_broker_transport::shared_memory::{SharedBufferPool, SharedMemory, SharedMemoryError};
use std::sync::Arc;

use crate::tests::fd::{
    create_eventfd_operation, create_pipe_operation, read_request, write_request,
};
use crate::tests::{TestSharedMemory, test_broker, test_readiness_sink, test_shared_buffers};
use crate::{BrokerHostError, ConnectionTermination, Result, setup_connection};

fn root_process_id(id: u32) -> ProcessId {
    ProcessId(id)
}

/// The presentation map descriptor of a test root, whose launch has none.
fn empty_presentation() -> SharedBufferSequence {
    SharedBufferSequence::new(&[SharedBufferSlotIndex(1)], 0).unwrap()
}

#[test]
fn setup_failure_leaves_the_process_with_the_caller() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::new(),
    );

    assert!(matches!(
        setup_connection(
            &process,
            None,
            &mut channel,
            Arc::new(test_shared_buffers()),
            test_readiness_sink(),
            |_| Err(()),
        ),
        Err(BrokerHostError::Channel(()))
    ));

    assert!(!process.is_running());
    process.retire(true);
}

#[test]
fn setup_rejects_a_peer_without_the_process_credential() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::HostGuaranteed)
        .unwrap();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::new(),
    );

    assert!(matches!(
        setup_connection(
            &process,
            None,
            &mut channel,
            Arc::new(test_shared_buffers()),
            test_readiness_sink(),
            |_| Ok(()),
        ),
        Ok(Err(ConnectionTermination::Rejected(
            ErrorCode::PolicyDenied
        )))
    ));
    assert_eq!(
        channel.handshake_responses,
        [BrokerHandshakeResponse::Error(ErrorCode::PolicyDenied)]
    );
    process.retire(true);
}

#[test]
fn setup_associates_the_given_process() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::new(),
    );

    let association = setup_connection(
        &process,
        None,
        &mut channel,
        Arc::new(test_shared_buffers()),
        test_readiness_sink(),
        |_| Ok(()),
    )
    .unwrap()
    .unwrap();

    assert_eq!(association.process.id(), process.id());
    association.activate_process().unwrap();
    association.finish();
}

#[test]
fn setup_delivers_the_presentation_to_root_and_children() {
    let (mut broker, _) = test_broker();
    broker.launch.presentation = std::vec![1, 2, 3];
    // Connects `process`, returning the association and the presentation map
    // it received.
    let connect = |process: &Arc<BrokerProcess>| {
        let mut channel = FakeHostControlChannel::new(
            std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
                protocol_version: BROKER_PROTOCOL_VERSION,
            }))]),
            std::vec::Vec::new(),
        );
        let shared_buffers = Arc::new(test_shared_buffers());
        let association = setup_connection(
            process,
            None,
            &mut channel,
            Arc::clone(&shared_buffers),
            test_readiness_sink(),
            |_| Ok(()),
        )
        .unwrap()
        .unwrap();
        let [BrokerHandshakeResponse::Negotiated { presentation, .. }] =
            channel.handshake_responses[..]
        else {
            panic!("unexpected handshake: {:?}", channel.handshake_responses);
        };
        let mut received = std::vec![0; presentation.length() as usize];
        shared_buffers
            .read_sequence(presentation, 0, &mut received)
            .unwrap();
        (association, received)
    };
    let root = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let (root_association, received) = connect(&root);
    assert_eq!(received, [1, 2, 3]);
    root_association.activate_process().unwrap();

    let child = root
        .allocate_child_process(AllocateChildRequest::new(root.initial_thread_id()))
        .unwrap();
    let child = root.take_child_process(child.process_id).unwrap();
    let (child_association, received) = connect(&child);
    assert_eq!(received, [1, 2, 3]);
    child_association.activate_process().unwrap();
    child_association.finish();
    root_association.finish();
}

#[test]
fn test_channel_negotiates_routes_one_request_and_returns_peer_closed() {
    let (broker, _) = test_broker();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::from([
            Ok(HostReceive::Message(create_eventfd_operation(0))),
            Ok(HostReceive::PeerClosed),
        ]),
    );
    channel.next_request_id = 41;
    assert_eq!(
        serve_test_channel(&broker, &mut channel, test_shared_buffers(), |_| Ok(())).unwrap(),
        ConnectionTermination::PeerClosed
    );
    assert_eq!(
        channel.handshake_responses[0],
        BrokerHandshakeResponse::Negotiated {
            broker_protocol_version: BROKER_PROTOCOL_VERSION,
            process_id: root_process_id(1),
            initial_thread_id: ThreadId(2),
            presentation: empty_presentation(),
            startup: None,
        }
    );
    assert!(matches!(
        channel.results[0],
        BrokerResult::Fd(FdResponse::Installed {
            first: litebox_broker_protocol::fd::GuestFd(0),
            ..
        })
    ));
    assert_eq!(channel.response_ids, [RequestId(41)]);
}

#[test]
fn test_channel_retries_after_version_mismatch() {
    let (broker, _) = test_broker();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([
            Ok(HostReceive::Message(BrokerHandshakeRequest {
                protocol_version: ProtocolVersion(BROKER_PROTOCOL_VERSION.0 + 1),
            })),
            Ok(HostReceive::Message(BrokerHandshakeRequest {
                protocol_version: BROKER_PROTOCOL_VERSION,
            })),
        ]),
        std::vec::Vec::from([Ok(HostReceive::PeerClosed)]),
    );
    assert_eq!(
        serve_test_channel(&broker, &mut channel, test_shared_buffers(), |_| Ok(())).unwrap(),
        ConnectionTermination::PeerClosed
    );
    assert_eq!(
        channel.handshake_responses,
        [
            BrokerHandshakeResponse::VersionMismatch {
                broker_protocol_version: BROKER_PROTOCOL_VERSION
            },
            BrokerHandshakeResponse::Negotiated {
                broker_protocol_version: BROKER_PROTOCOL_VERSION,
                process_id: root_process_id(1),
                initial_thread_id: ThreadId(2),
                presentation: empty_presentation(),
                startup: None,
            }
        ]
    );
}

#[test]
fn test_channel_skips_setup_after_version_mismatch() {
    let (broker, _) = test_broker();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([
            Ok(HostReceive::Message(BrokerHandshakeRequest {
                protocol_version: ProtocolVersion(BROKER_PROTOCOL_VERSION.0 + 1),
            })),
            Ok(HostReceive::PeerClosed),
        ]),
        std::vec::Vec::new(),
    );
    let setup_called = Cell::new(false);

    assert_eq!(
        serve_test_channel(&broker, &mut channel, test_shared_buffers(), |_| {
            setup_called.set(true);
            Ok(())
        })
        .unwrap(),
        ConnectionTermination::PeerClosed
    );
    assert_eq!(
        channel.handshake_responses,
        [BrokerHandshakeResponse::VersionMismatch {
            broker_protocol_version: BROKER_PROTOCOL_VERSION
        }]
    );
    assert!(!setup_called.get());
}

#[test]
fn test_channel_rejects_active_request_before_negotiation() {
    let (broker, _) = test_broker();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::ProtocolViolation)]),
        std::vec::Vec::new(),
    );
    assert_eq!(
        serve_test_channel(&broker, &mut channel, test_shared_buffers(), |_| Ok(())).unwrap(),
        ConnectionTermination::ProtocolViolation
    );
    assert_eq!(
        channel.handshake_responses,
        [BrokerHandshakeResponse::Error(ErrorCode::ProtocolState)]
    );
    assert_eq!(channel.results, []);
}

#[test]
fn test_channel_rejects_handshake_request_after_negotiation() {
    let (broker, _) = test_broker();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::from([Ok(HostReceive::ProtocolViolation)]),
    );
    assert_eq!(
        serve_test_channel(&broker, &mut channel, test_shared_buffers(), |_| Ok(())).unwrap(),
        ConnectionTermination::ProtocolViolation
    );
    assert_eq!(
        channel.handshake_responses,
        [BrokerHandshakeResponse::Negotiated {
            broker_protocol_version: BROKER_PROTOCOL_VERSION,
            process_id: root_process_id(1),
            initial_thread_id: ThreadId(2),
            presentation: empty_presentation(),
            startup: None,
        }]
    );
    assert_eq!(channel.results, []);
}

#[test]
fn test_channel_returns_channel_error_when_response_send_fails() {
    let (broker, _) = test_broker();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::from([Ok(HostReceive::Message(create_eventfd_operation(0)))]),
    );
    channel.response_send_error = true;
    match serve_test_channel(&broker, &mut channel, test_shared_buffers(), |_| Ok(())) {
        Err(BrokerHostError::Channel(())) => {}
        result => panic!("unexpected serve result: {result:?}"),
    }
    assert_eq!(channel.handshake_responses.len(), 1);
    assert_eq!(channel.results, []);
}

#[test]
fn test_channel_continues_after_recoverable_request_failure() {
    let (broker, _) = test_broker();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::from([
            Ok(HostReceive::Message(read_request(0, 0).operation)),
            Ok(HostReceive::Message(create_eventfd_operation(0))),
            Ok(HostReceive::PeerClosed),
        ]),
    );
    assert_eq!(
        serve_test_channel(&broker, &mut channel, test_shared_buffers(), |_| Ok(())).unwrap(),
        ConnectionTermination::PeerClosed
    );
    assert_eq!(
        channel.results[0],
        BrokerResult::Error(ErrorCode::UnknownObject)
    );
    assert!(matches!(
        channel.results[1],
        BrokerResult::Fd(FdResponse::Installed { .. })
    ));
    assert_eq!(channel.response_ids, [RequestId(0), RequestId(1)]);
}

#[test]
fn test_channel_aborts_on_stale_shared_buffer_request() {
    let (broker, _) = test_broker();
    let stale_request = read_request(0, 0).operation;
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::from([
            Ok(HostReceive::Message(stale_request.clone())),
            Ok(HostReceive::Message(stale_request)),
        ]),
    );
    channel.request_id_step = 0;
    assert!(matches!(
        serve_test_channel(&broker, &mut channel, test_shared_buffers(), |_| Ok(())),
        Err(BrokerHostError::Broker(ErrorCode::MalformedRequest))
    ));
    assert_eq!(
        channel.results,
        [BrokerResult::Error(ErrorCode::UnknownObject)]
    );
    assert_eq!(channel.response_ids, [RequestId(0)]);
}

#[test]
fn test_channel_aborts_without_response_on_shared_memory_failure() {
    let (broker, _) = test_broker();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::from([Ok(HostReceive::Message(create_pipe_operation()))]),
    );
    channel.enqueue_write_request_after_pipe_create = true;
    assert!(matches!(
        serve_test_channel(
            &broker,
            &mut channel,
            SharedBufferPool::new(FailingSharedMemory, SHARED_BUFFER_LAYOUT).unwrap(),
            |_| Ok(()),
        ),
        Err(BrokerHostError::Broker(ErrorCode::Internal))
    ));
    assert_eq!(channel.results.len(), 1);
    assert!(matches!(
        channel.results[0],
        BrokerResult::Fd(FdResponse::Installed {
            second: Some(_),
            ..
        })
    ));
}

#[test]
fn test_channel_rejects_incompatible_shared_buffer_layout() {
    let (broker, _) = test_broker();
    let mut channel = FakeHostControlChannel::new(
        std::vec::Vec::from([Ok(HostReceive::Message(BrokerHandshakeRequest {
            protocol_version: BROKER_PROTOCOL_VERSION,
        }))]),
        std::vec::Vec::new(),
    );
    let incompatible_layout = litebox_broker_protocol::shared_buffer::SharedBufferLayout::new(
        u32::try_from(SHARED_BUFFER_POOL_SIZE).unwrap(),
        1,
    )
    .unwrap();
    let shared_buffers = SharedBufferPool::new(
        TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE),
        incompatible_layout,
    )
    .unwrap();
    let setup_called = Cell::new(false);

    assert!(matches!(
        serve_test_channel(&broker, &mut channel, shared_buffers, |_| {
            setup_called.set(true);
            Ok(())
        }),
        Err(BrokerHostError::SharedBufferLayoutMismatch)
    ));
    assert!(!setup_called.get());
    assert_eq!(channel.handshake_responses, []);
}

fn serve_test_channel<Memory: SharedMemory>(
    broker: &TestBroker,
    control_channel: &mut FakeHostControlChannel,
    shared_buffers: SharedBufferPool<Memory>,
    send_shared_memory: impl FnOnce(&mut FakeHostControlChannel) -> core::result::Result<(), ()>,
) -> Result<ConnectionTermination, ()> {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .expect("test broker must create the root process");
    let association = match setup_connection(
        &process,
        None,
        control_channel,
        Arc::new(shared_buffers),
        test_readiness_sink(),
        send_shared_memory,
    ) {
        Ok(Ok(association)) => association,
        setup => {
            process.retire(true);
            return setup.map(|setup| setup.err().unwrap());
        }
    };
    association
        .activate_process()
        .expect("test broker process must activate once");
    let result = (|| {
        loop {
            let request = match control_channel
                .recv_request()
                .map_err(BrokerHostError::Channel)?
            {
                HostReceive::Message(request) => request,
                HostReceive::ProtocolViolation => {
                    return Ok(ConnectionTermination::ProtocolViolation);
                }
                HostReceive::PeerClosed => break,
            };
            association
                .execute_request(request, |response| control_channel.send_response(response))?;
        }
        Ok(ConnectionTermination::PeerClosed)
    })();
    association.finish();
    result
}

struct FakeHostControlChannel {
    handshake_requests:
        std::vec::Vec<core::result::Result<HostReceive<BrokerHandshakeRequest>, ()>>,
    operations: std::vec::Vec<core::result::Result<HostReceive<BrokerOperation>, ()>>,
    handshake_responses: std::vec::Vec<BrokerHandshakeResponse>,
    results: std::vec::Vec<BrokerResult>,
    response_ids: std::vec::Vec<RequestId>,
    next_request_id: u64,
    request_id_step: u64,
    enqueue_write_request_after_pipe_create: bool,
    response_send_error: bool,
}

impl FakeHostControlChannel {
    fn new(
        handshake_requests: std::vec::Vec<
            core::result::Result<HostReceive<BrokerHandshakeRequest>, ()>,
        >,
        operations: std::vec::Vec<core::result::Result<HostReceive<BrokerOperation>, ()>>,
    ) -> Self {
        Self {
            handshake_requests,
            operations,
            handshake_responses: std::vec::Vec::new(),
            results: std::vec::Vec::new(),
            response_ids: std::vec::Vec::new(),
            next_request_id: 0,
            request_id_step: 1,
            enqueue_write_request_after_pipe_create: false,
            response_send_error: false,
        }
    }
}

impl HostSetupChannel for FakeHostControlChannel {
    type Error = ();

    fn peer_credential(&self) -> core::result::Result<PeerCredential, Self::Error> {
        Ok(PeerCredential::Unauthenticated)
    }

    fn recv_handshake_request(
        &mut self,
    ) -> core::result::Result<HostReceive<BrokerHandshakeRequest>, Self::Error> {
        if self.handshake_requests.is_empty() {
            Ok(HostReceive::PeerClosed)
        } else {
            self.handshake_requests.remove(0)
        }
    }

    fn send_handshake_response(
        &mut self,
        response: &BrokerHandshakeResponse,
    ) -> core::result::Result<(), Self::Error> {
        self.handshake_responses.push(response.clone());
        Ok(())
    }
}

impl FakeHostControlChannel {
    fn recv_request(&mut self) -> core::result::Result<HostReceive<BrokerRequest>, ()> {
        let received = if self.operations.is_empty() {
            HostReceive::PeerClosed
        } else {
            self.operations.remove(0)?
        };
        Ok(match received {
            HostReceive::Message(request) => {
                let request_id = RequestId(self.next_request_id);
                self.next_request_id += self.request_id_step;
                HostReceive::Message(BrokerRequest {
                    request_id,
                    operation: request,
                })
            }
            HostReceive::ProtocolViolation => HostReceive::ProtocolViolation,
            HostReceive::PeerClosed => HostReceive::PeerClosed,
        })
    }

    fn send_response(&mut self, response: &BrokerResponse) -> core::result::Result<(), ()> {
        if self.response_send_error {
            return Err(());
        }
        let result = &response.result;
        if self.enqueue_write_request_after_pipe_create
            && let BrokerResult::Fd(FdResponse::Installed {
                second: Some(writer),
                ..
            }) = result
        {
            self.operations.push(Ok(HostReceive::Message(
                write_request(0, 0, *writer).operation,
            )));
            self.operations.push(Ok(HostReceive::PeerClosed));
        }
        self.results.push(result.clone());
        self.response_ids.push(response.request_id);
        Ok(())
    }
}

struct FailingSharedMemory;

impl SharedMemory for FailingSharedMemory {
    fn len(&self) -> usize {
        SHARED_BUFFER_POOL_SIZE
    }

    fn read(
        &self,
        _offset: usize,
        _destination: &mut [u8],
    ) -> core::result::Result<(), SharedMemoryError> {
        Err(SharedMemoryError::InvalidRange)
    }

    fn write(&self, _offset: usize, _source: &[u8]) -> core::result::Result<(), SharedMemoryError> {
        Err(SharedMemoryError::InvalidRange)
    }
}
