// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;
use litebox_broker_core::readiness::ReadinessSink;
use litebox_broker_core::stdio::StdioStream;
use litebox_broker_core::test_platform::TestPlatform;
use litebox_broker_core::test_support::{
    ManualTimerProvider, TestBroker, TestBrokerBuilder, TestStdioProvider,
};
use litebox_broker_core::{BrokerProcess, ObjectRights, PolicyEngine, SocketPolicy, VsockPolicy};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fs::FileUser;
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult};
use litebox_broker_protocol::shared_buffer::{
    SHARED_BUFFER_LAYOUT, SHARED_BUFFER_POOL_SIZE, SharedBufferSequence, SharedBufferSlotIndex,
};
use litebox_broker_transport::shared_memory::{SharedBufferPool, SharedMemory, SharedMemoryError};
use std::sync::{Arc, Mutex};

use self::random::TestRandomProvider;
use self::socket::TestSocketProvider;
use self::vsock::EchoVsockProvider;
use crate::{complete_request, handle_request};

mod association;
mod channel;
mod credential;
mod fd;
mod file;
mod in_process;
mod process;
mod random;
mod readiness;
mod shared_futex;
mod socket;
mod timer;
mod unix_socket;
mod vsock;

// Nextest isolates each test in a process, as required by BrokerCore.
fn test_broker() -> (TestBroker, Arc<ManualTimerProvider>) {
    let stdio_provider = Arc::new(TestStdioProvider::default().with_terminal(StdioStream::Stderr));
    let fs = litebox_broker_core::fs::composer::Composer::<TestPlatform>::builder()
        .mount(
            "/",
            litebox_broker_core::fs::in_mem::InMem::<TestPlatform>::new,
        )
        .mount("/dev", |allocator| {
            litebox_broker_core::fs::devices::Devices::new(
                allocator,
                stdio_provider.clone(),
                Arc::new(TestRandomProvider),
            )
        })
        .mount("/proc", litebox_broker_core::fs::procfs::ProcFs::new)
        .build()
        .unwrap();
    let timer_provider = Arc::new(ManualTimerProvider::default());
    let broker = TestBrokerBuilder::new(
        PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
            .with_socket_policy(SocketPolicy::guest_network())
            .with_vsock_policy(VsockPolicy::any())
            .with_process_duplication_enabled(true),
    )
    .with_socket_provider(Arc::new(TestSocketProvider))
    .with_vsock_provider(Arc::new(EchoVsockProvider))
    .with_random_provider(Arc::new(TestRandomProvider))
    .with_timer_provider(timer_provider.clone())
    .with_file_service(Arc::new(litebox_broker_core::fs::resolver::Resolver::<
        TestPlatform,
        _,
    >::new(fs)))
    .build()
    .unwrap();
    (broker, timer_provider)
}

const ROOT: FileUser = FileUser { user: 0, group: 0 };

struct TestReadinessSink;

impl ReadinessSink for TestReadinessSink {
    fn max_tracked_objects(&self) -> usize {
        usize::MAX
    }

    fn publish(
        &self,
        _handle: ObjectHandle,
        _readiness: litebox_broker_protocol::readiness::ReadinessFlags,
    ) -> litebox_broker_core::Result<()> {
        Ok(())
    }

    fn republish(
        &self,
        handle: ObjectHandle,
        readiness: litebox_broker_protocol::readiness::ReadinessFlags,
    ) -> litebox_broker_core::Result<()> {
        self.publish(handle, readiness)
    }

    fn retire(&self, _handle: ObjectHandle) {}
}

fn test_readiness_sink() -> Arc<dyn ReadinessSink> {
    Arc::new(TestReadinessSink)
}

fn single_slot_sequence(slot: u32, length: u32) -> SharedBufferSequence {
    sequence([slot], length)
}

fn sequence<const N: usize>(slots: [u32; N], length: u32) -> SharedBufferSequence {
    let slots = slots.map(SharedBufferSlotIndex);
    SharedBufferSequence::new(&slots, length).unwrap()
}

fn handle_test_request(process: &BrokerProcess, operation: BrokerOperation) -> BrokerResult {
    handle_test_request_with_buffers(process, operation, &test_shared_buffers())
}

fn handle_test_request_with_buffers<Memory: SharedMemory>(
    process: &BrokerProcess,
    operation: BrokerOperation,
    shared_buffers: &SharedBufferPool<Memory>,
) -> BrokerResult {
    complete_request(handle_request(
        process,
        operation,
        shared_buffers,
        &test_readiness_sink(),
    ))
    .unwrap()
}

fn test_shared_buffers() -> SharedBufferPool<TestSharedMemory> {
    SharedBufferPool::new(
        TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE),
        SHARED_BUFFER_LAYOUT,
    )
    .unwrap()
}

#[derive(Clone)]
struct TestSharedMemory(Arc<Mutex<Vec<u8>>>);

impl TestSharedMemory {
    fn new(length: usize) -> Self {
        Self(Arc::new(Mutex::new(std::vec![0; length])))
    }
}

impl SharedMemory for TestSharedMemory {
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    fn read(
        &self,
        offset: usize,
        destination: &mut [u8],
    ) -> core::result::Result<(), SharedMemoryError> {
        let memory = self.0.lock().unwrap();
        let end = offset
            .checked_add(destination.len())
            .ok_or(SharedMemoryError::InvalidRange)?;
        let source = memory
            .get(offset..end)
            .ok_or(SharedMemoryError::InvalidRange)?;
        destination.copy_from_slice(source);
        Ok(())
    }

    fn write(&self, offset: usize, source: &[u8]) -> core::result::Result<(), SharedMemoryError> {
        let mut memory = self.0.lock().unwrap();
        let end = offset
            .checked_add(source.len())
            .ok_or(SharedMemoryError::InvalidRange)?;
        let destination = memory
            .get_mut(offset..end)
            .ok_or(SharedMemoryError::InvalidRange)?;
        destination.copy_from_slice(source);
        Ok(())
    }
}
