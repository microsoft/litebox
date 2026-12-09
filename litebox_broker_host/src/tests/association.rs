// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_core::test_support::TestBroker;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::FdResponse;
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_broker_protocol::message::{BrokerOperation, BrokerRequest, BrokerResult};
use litebox_broker_protocol::shared_buffer::{
    SHARED_BUFFER_LAYOUT, SHARED_BUFFER_POOL_SIZE, SHARED_BUFFER_SLOT_COUNT,
    SHARED_BUFFER_SLOT_SIZE,
};
use litebox_broker_protocol::{ObjectHandle, RequestId};
use litebox_broker_transport::shared_memory::{SharedBufferPool, SharedMemory, SharedMemoryError};
use spin::mutex::SpinMutex;
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::Duration;

use crate::tests::fd::{
    create_eventfd_operation, create_pipe_operation, read_request, write_request,
};
use crate::tests::{
    TestSharedMemory, handle_test_request, handle_test_request_with_buffers, sequence, test_broker,
    test_readiness_sink, test_shared_buffers,
};
use crate::{AssociationState, BrokerHostAssociation, BrokerHostError, SharedBufferUsage};

#[test]
fn active_request_closes_object_reference() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let handle =
        litebox_broker_core::event::create_with_mode(&process, 0, FileOpenFlags::NONE, false)
            .unwrap();

    assert_eq!(
        handle_test_request(&process, BrokerOperation::CloseObject(handle)),
        BrokerResult::ObjectClosed
    );
    assert_eq!(
        handle_test_request(&process, BrokerOperation::CheckReadiness(handle)),
        BrokerResult::Error(ErrorCode::UnknownObject)
    );
    assert_eq!(
        handle_test_request(
            &process,
            BrokerOperation::CloseObject(ObjectHandle(handle.0 + 1))
        ),
        BrokerResult::Error(ErrorCode::UnknownObject)
    );
}

#[test]
fn shared_buffer_usage_rejects_invalid_sequences() {
    let mut usage = SharedBufferUsage::new();
    usage
        .begin(RequestId(1), sequence([0], 3), SHARED_BUFFER_LAYOUT)
        .unwrap();
    assert_eq!(
        usage.begin(RequestId(2), sequence([0], 3), SHARED_BUFFER_LAYOUT),
        Err(ErrorCode::MalformedRequest)
    );
    usage.end(RequestId(1), sequence([0], 3));
    assert_eq!(
        usage.begin(RequestId(1), sequence([0], 3), SHARED_BUFFER_LAYOUT),
        Err(ErrorCode::MalformedRequest)
    );
    assert_eq!(
        usage.begin(RequestId(0), sequence([0], 3), SHARED_BUFFER_LAYOUT),
        Err(ErrorCode::MalformedRequest)
    );
    assert!(
        usage
            .begin(RequestId(3), sequence([0], 3), SHARED_BUFFER_LAYOUT)
            .is_ok()
    );
    assert_eq!(
        usage.begin(
            RequestId(2),
            sequence([SHARED_BUFFER_SLOT_COUNT], 3),
            SHARED_BUFFER_LAYOUT
        ),
        Err(ErrorCode::MalformedRequest)
    );
    assert_eq!(
        usage.begin(
            RequestId(2),
            sequence([1], SHARED_BUFFER_SLOT_SIZE + 1),
            SHARED_BUFFER_LAYOUT
        ),
        Err(ErrorCode::MalformedRequest)
    );
    usage.end(RequestId(3), sequence([0], 3));

    let first = sequence([0, 2], SHARED_BUFFER_SLOT_SIZE + 1);
    usage
        .begin(RequestId(4), first, SHARED_BUFFER_LAYOUT)
        .unwrap();
    assert_eq!(
        usage.begin(
            RequestId(5),
            sequence([1, 2], SHARED_BUFFER_SLOT_SIZE + 1),
            SHARED_BUFFER_LAYOUT,
        ),
        Err(ErrorCode::MalformedRequest)
    );
    let second = sequence([1], 1);
    usage
        .begin(RequestId(5), second, SHARED_BUFFER_LAYOUT)
        .unwrap();
    usage.end(RequestId(4), first);
    usage.end(RequestId(5), second);
}

#[test]
fn association_executes_distinct_slots_concurrently() {
    let (broker, _) = test_broker();
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let (entered_sender, entered_receiver) = mpsc::sync_channel(2);
    let memory = BlockingReadSharedMemory {
        memory: TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE),
        entered_sender,
        release: Arc::clone(&release),
    };
    let shared_buffers = Arc::new(SharedBufferPool::new(memory, SHARED_BUFFER_LAYOUT).unwrap());
    let association = test_association(&broker, Arc::clone(&shared_buffers));
    let writer = || {
        let BrokerResult::Fd(FdResponse::Installed {
            second: Some(writer),
            ..
        }) = handle_test_request_with_buffers(
            &association.process,
            create_pipe_operation(),
            &shared_buffers,
        )
        else {
            panic!("expected pipe creation");
        };
        writer
    };
    let first_writer = writer();
    let second_writer = writer();

    std::thread::scope(|scope| {
        let first_association = &association;
        let first = scope.spawn(move || {
            first_association
                .execute_request(write_request(1, 0, first_writer), |_| Ok::<_, ()>(()))
        });
        let second_association = &association;
        let second = scope.spawn(move || {
            second_association
                .execute_request(write_request(2, 1, second_writer), |_| Ok::<_, ()>(()))
        });

        let entered = [
            entered_receiver.recv_timeout(Duration::from_secs(1)),
            entered_receiver.recv_timeout(Duration::from_secs(1)),
        ];
        let (released, available) = &*release;
        *released.lock().unwrap() = true;
        available.notify_all();
        first.join().unwrap().unwrap();
        second.join().unwrap().unwrap();
        let [first_offset, second_offset] = entered.map(|result| result.unwrap());
        assert_ne!(first_offset, second_offset);
    });
}

#[test]
fn association_allows_slot_reuse_during_response_emission() {
    let (broker, _) = test_broker();
    let shared_buffers = Arc::new(test_shared_buffers());
    let association = test_association(&broker, Arc::clone(&shared_buffers));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let (started_sender, started_receiver) = mpsc::sync_channel(1);

    std::thread::scope(|scope| {
        let worker_release = Arc::clone(&release);
        let first_association = &association;
        let first = scope.spawn(move || {
            first_association.execute_request(read_request(1, 0), |_| {
                started_sender.send(()).unwrap();
                wait_for_release(&worker_release);
                Ok::<_, ()>(())
            })
        });
        started_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        association
            .execute_request(read_request(2, 0), |_| Ok::<_, ()>(()))
            .unwrap();
        let (released, available) = &*release;
        *released.lock().unwrap() = true;
        available.notify_all();
        first.join().unwrap().unwrap();
    });
}

#[test]
fn association_allows_out_of_order_responses() {
    let (broker, _) = test_broker();
    let shared_buffers = Arc::new(test_shared_buffers());
    let association = test_association(&broker, Arc::clone(&shared_buffers));
    let release = Arc::new((Mutex::new(false), Condvar::new()));
    let (first_started_sender, first_started_receiver) = mpsc::sync_channel(1);
    let (response_sender, response_receiver) = mpsc::sync_channel(2);

    std::thread::scope(|scope| {
        let first_association = &association;
        let first_release = Arc::clone(&release);
        let first_response_sender = response_sender.clone();
        let first = scope.spawn(move || {
            first_association.execute_request(event_create_request(1), |response| {
                first_started_sender.send(()).unwrap();
                wait_for_release(&first_release);
                first_response_sender.send(response.request_id).unwrap();
                Ok::<_, ()>(())
            })
        });
        first_started_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let second_association = &association;
        let second = scope.spawn(move || {
            second_association.execute_request(event_create_request(2), |response| {
                response_sender.send(response.request_id).unwrap();
                Ok::<_, ()>(())
            })
        });
        assert_eq!(
            response_receiver
                .recv_timeout(Duration::from_secs(1))
                .unwrap(),
            RequestId(2)
        );
        let (released, available) = &*release;
        *released.lock().unwrap() = true;
        available.notify_all();
        assert_eq!(
            response_receiver
                .recv_timeout(Duration::from_secs(1))
                .unwrap(),
            RequestId(1)
        );
        first.join().unwrap().unwrap();
        second.join().unwrap().unwrap();
    });
}

#[test]
fn association_preserves_the_initiating_failure() {
    let (broker, _) = test_broker();
    let shared_buffers = Arc::new(test_shared_buffers());
    let association = test_association(&broker, Arc::clone(&shared_buffers));

    assert!(matches!(
        association.execute_request(event_create_request(1), |_| Err::<(), _>(())),
        Err(BrokerHostError::Channel(()))
    ));
    assert!(matches!(
        association.execute_request(event_create_request(2), |_| Ok::<_, ()>(())),
        Err(BrokerHostError::AssociationFailed)
    ));
}

fn test_association<Memory: SharedMemory>(
    broker: &TestBroker,
    shared_buffers: Arc<SharedBufferPool<Memory>>,
) -> BrokerHostAssociation<Memory> {
    BrokerHostAssociation {
        process: broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap(),
        shared_buffers,
        readiness_sink: test_readiness_sink(),
        state: SpinMutex::new(AssociationState {
            failed: false,
            shared_buffer_usage: SharedBufferUsage::new(),
        }),
    }
}

fn event_create_request(request_id: u64) -> BrokerRequest {
    BrokerRequest {
        request_id: RequestId(request_id),
        operation: create_eventfd_operation(0),
    }
}

fn wait_for_release(release: &(Mutex<bool>, Condvar)) {
    let (released, available) = release;
    let mut released = released.lock().unwrap();
    while !*released {
        released = available.wait(released).unwrap();
    }
}

struct BlockingReadSharedMemory {
    memory: TestSharedMemory,
    entered_sender: mpsc::SyncSender<usize>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl SharedMemory for BlockingReadSharedMemory {
    fn len(&self) -> usize {
        self.memory.len()
    }

    fn read(
        &self,
        offset: usize,
        destination: &mut [u8],
    ) -> core::result::Result<(), SharedMemoryError> {
        self.entered_sender.send(offset).unwrap();
        wait_for_release(&self.release);
        self.memory.read(offset, destination)
    }

    fn write(&self, offset: usize, source: &[u8]) -> core::result::Result<(), SharedMemoryError> {
        self.memory.write(offset, source)
    }
}
