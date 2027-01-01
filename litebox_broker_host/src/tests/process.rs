// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::{boxed::Box, vec, vec::Vec};
use litebox_broker_core::test_support::TestBrokerBuilder;
use litebox_broker_core::{
    BrokerError, BrokerProcess, CallerCredential, ChildImage, ObjectRights, PolicyEngine,
    ProcessImage, ProcessKey,
};
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, ProcessRequest, ProcessResponse, ThreadRequest, ThreadResponse,
};
use litebox_broker_protocol::process::{
    AllocateChildRequest, GetHostNamesRequest, HostNameSizes, MAX_HOST_NAME_SIZE,
    ProcessStartupData, SetHostNameRequest, StartChildWithExistingRunnerRequest,
};
use litebox_broker_protocol::shared_buffer::SharedBufferSlotIndex;
use litebox_broker_protocol::{ProcessId, SharedObjectToken};
use std::sync::{Arc, Mutex};

use crate::tests::{
    handle_test_request, single_slot_sequence, test_broker, test_readiness_sink,
    test_shared_buffers,
};
use crate::{
    ProcessLauncher, RequestFailure, complete_request, handle_process_operation, handle_request,
};

#[test]
fn association_shared_buffer_sequences_stage_host_names() {
    use litebox_broker_protocol::process::HostNameKind;

    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let process_id = process.id();
    let shared_buffers = test_shared_buffers();
    let request = |request| {
        handle_request(
            &process,
            BrokerOperation::Process(request),
            &shared_buffers,
            &test_readiness_sink(),
        )
    };
    let set = |kind, length| {
        request(ProcessRequest::SetHostName(SetHostNameRequest {
            process_id,
            kind,
            name: single_slot_sequence(3, length),
        }))
    };
    let get = |length| {
        request(ProcessRequest::GetHostNames(GetHostNamesRequest {
            process_id,
            buffer: single_slot_sequence(3, length),
        }))
    };
    let name_set = Ok(BrokerResult::Process(ProcessResponse::SetHostName));
    let domain = [0xd0; MAX_HOST_NAME_SIZE as usize];
    shared_buffers
        .write(SharedBufferSlotIndex(3), &domain)
        .unwrap();
    assert_eq!(set(HostNameKind::Domain, MAX_HOST_NAME_SIZE), name_set);
    shared_buffers
        .write(SharedBufferSlotIndex(3), b"host")
        .unwrap();
    assert_eq!(set(HostNameKind::Host, 4), name_set);

    assert_eq!(
        get(2 * MAX_HOST_NAME_SIZE),
        Ok(BrokerResult::Process(ProcessResponse::GetHostNames(
            HostNameSizes {
                host: 4,
                domain: MAX_HOST_NAME_SIZE,
            }
        )))
    );
    let mut output = [0u8; 4 + MAX_HOST_NAME_SIZE as usize];
    shared_buffers
        .read(SharedBufferSlotIndex(3), &mut output)
        .unwrap();
    assert_eq!(output[..4], *b"host");
    assert_eq!(output[4..], domain);

    assert_eq!(set(HostNameKind::Host, 0), name_set);
    assert_eq!(
        get(2 * MAX_HOST_NAME_SIZE),
        Ok(BrokerResult::Process(ProcessResponse::GetHostNames(
            HostNameSizes {
                host: 0,
                domain: MAX_HOST_NAME_SIZE,
            }
        )))
    );
    let mut output = [0u8; MAX_HOST_NAME_SIZE as usize];
    shared_buffers
        .read(SharedBufferSlotIndex(3), &mut output)
        .unwrap();
    assert_eq!(output, domain);

    let malformed = Err(RequestFailure::Abort(ErrorCode::MalformedRequest));
    assert_eq!(get(2 * MAX_HOST_NAME_SIZE - 1), malformed);
    assert_eq!(set(HostNameKind::Domain, MAX_HOST_NAME_SIZE + 1), malformed);
}

#[test]
fn active_request_allocates_and_releases_thread_id() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let response = handle_test_request(
        &process,
        BrokerOperation::Thread(ThreadRequest::Create {
            creator: process.initial_thread_id(),
            io: litebox_broker_protocol::process::CloneIo::SHARE,
        }),
    );
    let BrokerResult::Thread(ThreadResponse::Create(thread_id)) = response else {
        panic!("unexpected thread-ID allocation response: {response:?}");
    };
    assert_ne!(thread_id.0, process.id().0);
    assert_eq!(
        handle_test_request(
            &process,
            BrokerOperation::Thread(ThreadRequest::Exit(thread_id))
        ),
        BrokerResult::Thread(ThreadResponse::Exit)
    );
    assert_eq!(
        handle_test_request(
            &process,
            BrokerOperation::Thread(ThreadRequest::Exit(thread_id))
        ),
        BrokerResult::Error(ErrorCode::UnknownObject)
    );
}

#[test]
fn existing_runner_launch_receives_the_connection_created_for_its_child() {
    /// Creates `u32` connections if `connects`, and records what each launch receives.
    struct TestLauncher {
        connects: bool,
        launched: Mutex<Vec<(Vec<u8>, Option<u32>)>>,
    }

    impl ProcessLauncher for TestLauncher {
        type ChildConnection = u32;

        fn launch(
            self: Arc<Self>,
            _process: Arc<BrokerProcess>,
            _startup: ProcessStartupData,
            _image: Option<ChildImage>,
        ) -> core::result::Result<(), BrokerError> {
            Err(BrokerError::UnsupportedOperation)
        }

        fn deliver_child_connection(
            &self,
            _parent: &BrokerProcess,
        ) -> core::result::Result<(u32, SharedObjectToken), BrokerError> {
            if !self.connects {
                return Err(BrokerError::UnsupportedOperation);
            }
            Ok((7, SharedObjectToken(9)))
        }

        fn launch_existing(
            self: Arc<Self>,
            _parent: ProcessKey,
            process: Arc<BrokerProcess>,
            _startup: ProcessStartupData,
            runner_descriptor: Vec<u8>,
            connection: Option<u32>,
        ) -> core::result::Result<(), BrokerError> {
            self.launched
                .lock()
                .unwrap()
                .push((runner_descriptor, connection));
            process.complete_start()
        }

        fn create_image(
            &self,
            _capacity: u64,
        ) -> core::result::Result<Box<dyn ProcessImage>, BrokerError> {
            Err(BrokerError::UnsupportedOperation)
        }
    }

    let broker = TestBrokerBuilder::new(
        PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
            .with_process_duplication_enabled(true),
    )
    .build()
    .unwrap();
    let parent = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    parent.complete_start().unwrap();
    let shared_buffers = test_shared_buffers();
    shared_buffers
        .write(SharedBufferSlotIndex(0), &[1, 2, 3])
        .unwrap();
    let handle = |launcher: &Arc<TestLauncher>, request| {
        complete_request(
            handle_process_operation(
                launcher,
                &parent,
                &BrokerOperation::Process(request),
                &shared_buffers,
            )
            .unwrap(),
        )
        .unwrap()
    };
    let start = |child_process_id| {
        ProcessRequest::StartChildWithExistingRunner(StartChildWithExistingRunnerRequest {
            child_process_id,
            runner_descriptor_length: 1,
            data: single_slot_sequence(0, 3),
        })
    };

    for connects in [true, false] {
        let launcher = Arc::new(TestLauncher {
            connects,
            launched: Mutex::new(Vec::new()),
        });
        let child = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        assert_eq!(
            handle(
                &launcher,
                ProcessRequest::CreateChildConnection(ProcessId(child.0 + 1))
            ),
            BrokerResult::Error(ErrorCode::UnknownObject)
        );
        assert_eq!(
            handle(&launcher, ProcessRequest::CreateChildConnection(child)),
            if connects {
                BrokerResult::Process(ProcessResponse::CreateChildConnection(SharedObjectToken(9)))
            } else {
                BrokerResult::Error(ErrorCode::UnsupportedOperation)
            }
        );
        assert_eq!(
            handle(&launcher, start(child)),
            BrokerResult::Process(ProcessResponse::StartChildWithExistingRunner)
        );
        assert_eq!(
            *launcher.launched.lock().unwrap(),
            [(vec![1], connects.then_some(7))]
        );
        // A started child is no longer pending.
        assert_eq!(
            handle(&launcher, ProcessRequest::CreateChildConnection(child)),
            BrokerResult::Error(ErrorCode::UnknownObject)
        );
    }
}
