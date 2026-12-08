// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;
use litebox_broker_core::readiness::ReadinessSink;
use litebox_broker_core::stdio::StdioStream;
use litebox_broker_core::test_platform::TestPlatform;
use litebox_broker_core::test_support::{
    ManualTimerProvider, TestBrokerBuilder, TestStdioProvider,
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

use crate::tests::association::{
    active_request_closes_object_reference, association_allows_out_of_order_responses,
    association_allows_slot_reuse_during_response_emission,
    association_executes_distinct_slots_concurrently, association_preserves_the_initiating_failure,
    shared_buffer_usage_rejects_invalid_sequences,
};
use crate::tests::channel::{
    setup_associates_the_given_process, setup_failure_leaves_the_process_with_the_caller,
    setup_rejects_a_peer_without_the_process_credential,
    test_channel_aborts_on_stale_shared_buffer_request,
    test_channel_aborts_without_response_on_shared_memory_failure,
    test_channel_continues_after_recoverable_request_failure,
    test_channel_negotiates_routes_one_request_and_returns_peer_closed,
    test_channel_rejects_active_request_before_negotiation,
    test_channel_rejects_handshake_request_after_negotiation,
    test_channel_rejects_incompatible_shared_buffer_layout,
    test_channel_retries_after_version_mismatch,
    test_channel_returns_channel_error_when_response_send_fails,
    test_channel_skips_setup_after_version_mismatch,
};
use crate::tests::fd::{
    active_requests_retry_partial_eventfd_writes,
    association_shared_buffer_sequences_stage_pipe_data, descriptor_tables_copy_and_commit_exec,
};
use crate::tests::file::{
    active_request_queries_file_terminal, active_request_reads_file_handle_path,
    active_requests_change_file_status_flags, association_shared_buffer_sequence_mounts_tmpfs,
    association_shared_buffer_sequences_stage_file_data,
};
use crate::tests::process::{
    active_request_allocates_and_releases_thread_id,
    association_shared_buffer_sequences_stage_host_names,
};
use crate::tests::random::{
    TestRandomProvider, association_shared_buffer_sequence_stages_random_data,
};
use crate::tests::readiness::association_shared_buffer_sequences_stage_ready_events;
use crate::tests::shared_futex::active_requests_operate_shared_futexes;
use crate::tests::socket::{
    TestSocketProvider, association_shared_buffer_sequences_stage_socket_data,
};
use crate::tests::timer::active_requests_operate_timers;
use crate::tests::unix_socket::association_shared_buffer_sequences_stage_unix_socket_data;
use crate::tests::vsock::{
    EchoVsockProvider, association_shared_buffer_sequences_stage_vsock_data,
};
use crate::{complete_request, handle_request};

mod association;
mod channel;
mod fd;
mod file;
mod process;
mod random;
mod readiness;
mod shared_futex;
mod socket;
mod timer;
mod unix_socket;
mod vsock;

#[test]
fn host_request_handling_uses_one_broker_core() {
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

    test_channel_negotiates_routes_one_request_and_returns_peer_closed(&broker);
    test_channel_retries_after_version_mismatch(&broker);
    test_channel_skips_setup_after_version_mismatch(&broker);
    test_channel_rejects_active_request_before_negotiation(&broker);
    test_channel_rejects_handshake_request_after_negotiation(&broker);
    test_channel_returns_channel_error_when_response_send_fails(&broker);
    active_requests_retry_partial_eventfd_writes(&broker);
    test_channel_continues_after_recoverable_request_failure(&broker);
    test_channel_aborts_on_stale_shared_buffer_request(&broker);
    test_channel_aborts_without_response_on_shared_memory_failure(&broker);
    setup_failure_leaves_the_process_with_the_caller(&broker);
    setup_rejects_a_peer_without_the_process_credential(&broker);
    setup_associates_the_given_process(&broker);
    test_channel_rejects_incompatible_shared_buffer_layout(&broker);
    active_request_allocates_and_releases_thread_id(&broker);
    active_request_closes_object_reference(&broker);
    descriptor_tables_copy_and_commit_exec(&broker);
    active_requests_operate_timers(&broker, &timer_provider);
    active_requests_operate_shared_futexes(&broker);
    association_shared_buffer_sequences_stage_pipe_data(&broker);
    association_shared_buffer_sequences_stage_socket_data(&broker);
    association_shared_buffer_sequences_stage_unix_socket_data(&broker);
    association_shared_buffer_sequences_stage_vsock_data(&broker);
    association_shared_buffer_sequence_stages_random_data(&broker);
    association_shared_buffer_sequences_stage_host_names(&broker);
    association_shared_buffer_sequences_stage_ready_events(&broker);
    active_request_queries_file_terminal(&broker);
    active_request_reads_file_handle_path(&broker);
    active_requests_change_file_status_flags(&broker);
    association_shared_buffer_sequences_stage_file_data(&broker);
    association_shared_buffer_sequence_mounts_tmpfs(&broker);
    shared_buffer_usage_rejects_invalid_sequences();
    association_executes_distinct_slots_concurrently(&broker);
    association_allows_slot_reuse_during_response_emission(&broker);
    association_allows_out_of_order_responses(&broker);
    association_preserves_the_initiating_failure(&broker);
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
