// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;
use litebox_broker_core::{BrokerError, CallerCredential};
use litebox_broker_protocol::RequestId;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    FdCreate, FdIoMode, FdIoTarget, FdOperation, FdRequest, FdResponse, GuestFd, IoTarget,
    SignalMaskOperation,
};
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_broker_protocol::message::{BrokerOperation, BrokerRequest, BrokerResult};
use litebox_broker_protocol::process::AllocateChildRequest;
use litebox_broker_protocol::shared_buffer::{
    SHARED_BUFFER_LAYOUT, SHARED_BUFFER_POOL_SIZE, SharedBufferSlotIndex,
};
use litebox_broker_transport::shared_memory::SharedBufferPool;

use crate::tests::{
    TestSharedMemory, handle_test_request_with_buffers, single_slot_sequence, test_broker,
    test_readiness_sink, test_shared_buffers,
};
use crate::{RequestFailure, handle_request};

#[test]
fn descriptor_tables_copy_and_commit_exec() {
    use litebox_broker_protocol::fd::DupTarget;
    use litebox_broker_protocol::message::{ProcessRequest, ProcessResponse};
    use litebox_broker_protocol::process::{ResourceKind, ResourceLimit};
    use litebox_broker_protocol::readiness::ReadinessFlags;

    let (broker, _) = test_broker();
    let parent = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    parent.complete_start().unwrap();
    let buffers = test_shared_buffers();
    let readiness = test_readiness_sink();
    let request = |pending_child: Option<_>, operation| match handle_request(
        &parent,
        BrokerOperation::Fd(FdRequest {
            io: pending_child.map_or(IoTarget::Caller, IoTarget::PendingChild),
            operation,
        }),
        &buffers,
        &readiness,
    )? {
        BrokerResult::Fd(response) => Ok(response),
        result => panic!("expected a descriptor response, got {result:?}"),
    };
    let pipe = || FdOperation::Create {
        object: FdCreate::Pipe {
            capacity: 4096,
            atomic_write_size: 4096,
            flags: FileOpenFlags::NONE,
        },
        cloexec: false,
    };
    parent
        .set_resource_limit(
            parent.id(),
            ResourceKind::OpenFiles,
            ResourceLimit::new(1, 1024).unwrap(),
        )
        .unwrap();
    assert_eq!(
        request(None, pipe()),
        Err(RequestFailure::Respond(ErrorCode::TooManyOpenFiles))
    );
    parent
        .set_resource_limit(
            parent.id(),
            ResourceKind::OpenFiles,
            ResourceLimit::new(1024, 1024).unwrap(),
        )
        .unwrap();
    let FdResponse::Installed {
        first: read,
        second: Some(write),
        installed,
        ..
    } = request(None, pipe()).unwrap()
    else {
        panic!("pipe not installed")
    };
    assert_eq!((read, write), (GuestFd(0), GuestFd(1)));
    let read_handle = parent.fd_handle(read).unwrap();
    let write_handle = parent.fd_handle(write).unwrap();
    assert_eq!(
        parent.close_object_reference(write_handle),
        Err(BrokerError::UnknownObject)
    );
    assert!(matches!(
        request(
            None,
            FdOperation::Duplicate {
                fd: write,
                target: DupTarget::AtLeast(GuestFd(1000)),
                cloexec: true,
            }
        ),
        Ok(FdResponse::Duplicated {
            fd: GuestFd(1000),
            retired: None
        })
    ));

    let BrokerResult::Process(ProcessResponse::AllocateChild(identity)) = handle_request(
        &parent,
        BrokerOperation::Process(ProcessRequest::AllocateChild(AllocateChildRequest {
            vfork: true,
            ..AllocateChildRequest::new(parent.initial_thread_id())
        })),
        &buffers,
        &readiness,
    )
    .unwrap() else {
        panic!("expected pending child");
    };
    let child = identity.process_id;
    let child_write = parent
        .with_fd_target(IoTarget::PendingChild(child), |target| {
            let handle = target.fd_handle(write)?;
            assert_eq!(Ok(handle), target.fd_handle(GuestFd(1000)));
            Ok::<_, BrokerError>(handle)
        })
        .unwrap();
    assert_ne!(child_write, write_handle);
    assert!(parent.check_readiness(child_write).is_ok());
    assert_eq!(
        request(Some(child), FdOperation::GetCloexec(GuestFd(1000))),
        Ok(FdResponse::Cloexec(true))
    );
    assert!(matches!(
        request(
            Some(child),
            FdOperation::CloseRange {
                first: GuestFd(1),
                last: GuestFd(1),
                cloexec: true,
                unshare: false,
            }
        ),
        Ok(FdResponse::Done)
    ));
    assert_eq!(
        request(None, FdOperation::GetCloexec(GuestFd(1))),
        Ok(FdResponse::Cloexec(false))
    );
    assert_eq!(
        request(Some(child), FdOperation::Exec),
        Ok(FdResponse::Done)
    );
    assert_eq!(
        parent.check_readiness(child_write),
        Err(BrokerError::UnknownObject)
    );
    let child = parent.take_child_process(child).unwrap();
    assert_eq!(child.fd_handle(write), Err(BrokerError::UnknownObject));
    assert_eq!(
        child.fd_handle(GuestFd(1000)),
        Err(BrokerError::UnknownObject)
    );
    let child_read = child.fd_handle(read).unwrap();
    assert_eq!(
        parent.check_readiness(child_read),
        Err(BrokerError::UnknownObject)
    );
    assert!(child.check_readiness(child_read).is_ok());
    request(None, FdOperation::Close(write)).unwrap();
    assert!(
        !parent
            .check_readiness(read_handle)
            .unwrap()
            .contains(ReadinessFlags::CLOSED)
    );
    assert!(matches!(
        request(
            None,
            FdOperation::Duplicate {
                fd: GuestFd(1000),
                target: DupTarget::Exact {
                    number: write,
                    distinct: true
                },
                cloexec: false
            }
        ),
        Ok(FdResponse::Duplicated { retired: None, .. })
    ));
    // A failed copyout from the original pipe cannot close a reused fd, even when
    // the replacement points to the same open file description.
    assert_eq!(
        request(
            None,
            FdOperation::Rollback {
                first: write,
                second: None,
                installed
            }
        ),
        Ok(FdResponse::Done)
    );
    assert_eq!(
        request(None, FdOperation::Close(write)),
        Ok(FdResponse::Closed { retired: None })
    );
    assert_eq!(
        request(None, FdOperation::Close(GuestFd(1000))),
        Ok(FdResponse::Closed {
            retired: Some(write_handle)
        })
    );
    assert!(
        parent
            .check_readiness(read_handle)
            .unwrap()
            .contains(ReadinessFlags::CLOSED)
    );
}

#[test]
fn signal_mask_read_keeps_the_open_file_until_canceled() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let buffers = test_shared_buffers();
    let readiness = test_readiness_sink();
    let create = BrokerOperation::Fd(FdRequest {
        io: IoTarget::Caller,
        operation: FdOperation::Create {
            object: FdCreate::SignalFile {
                mask: 7,
                flags: FileOpenFlags::NONE,
            },
            cloexec: false,
        },
    });
    let BrokerResult::Fd(FdResponse::Installed { first, .. }) =
        handle_request(&process, create, &buffers, &readiness).unwrap()
    else {
        panic!("signal mask creation failed");
    };
    let read = fd_io_operation(io_target(first), 0, 128, false, false);
    let BrokerResult::Fd(FdResponse::SignalMask {
        mask: 7,
        retry: Some(id),
        ..
    }) = handle_request(&process, read, &buffers, &readiness).unwrap()
    else {
        panic!("expected a retained signal mask");
    };
    let process = process.initial_task().unwrap();
    process.close_fd(first).unwrap();
    let retry = FdIoTarget::Retry(id);
    let refresh = || process.fd_signal_mask(retry, SignalMaskOperation::Query);
    assert!(matches!(
        refresh(),
        Ok(FdResponse::SignalMask { mask: 7, .. })
    ));
    process.cancel_fd_io(id).unwrap();
    assert_eq!(refresh(), Err(BrokerError::UnknownObject));
}

#[test]
fn active_requests_retry_partial_eventfd_writes() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let buffers = test_shared_buffers();
    let readiness = test_readiness_sink();
    let request = |operation| handle_request(&process, operation, &buffers, &readiness).unwrap();
    let BrokerResult::Fd(FdResponse::Installed { first, .. }) =
        request(create_eventfd_operation(0))
    else {
        panic!("eventfd creation failed");
    };
    let fd = io_target(first);
    let io = |file, length, mode| {
        request(BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Io {
                file,
                buffer: single_slot_sequence(0, length),
                mode,
                more: false,
            },
        }))
    };
    let BrokerResult::Fd(FdResponse::EventWords(retry)) =
        io(fd, 0, FdIoMode::WriteVector { valid: 0 })
    else {
        panic!("expected a pinned eventfd");
    };
    let words = [u64::MAX - 2, 1, 3];
    let bytes: Vec<_> = words.into_iter().flat_map(u64::to_ne_bytes).collect();
    buffers.write(SharedBufferSlotIndex(0), &bytes).unwrap();
    let BrokerResult::Fd(FdResponse::WouldBlock {
        object,
        retry,
        transferred,
    }) = io(
        FdIoTarget::Retry(retry),
        24,
        FdIoMode::EventWords { fault: false },
    )
    else {
        panic!("eventfd write did not block");
    };
    assert_eq!(
        (object, transferred),
        (process.fd_handle(first).unwrap(), 16)
    );
    let read = || {
        assert_eq!(
            io(fd, 8, FdIoMode::Read),
            BrokerResult::Fd(FdResponse::Io(8))
        );
        let mut word = [0; 8];
        buffers.read(SharedBufferSlotIndex(0), &mut word).unwrap();
        u64::from_ne_bytes(word)
    };
    assert_eq!(read(), u64::MAX - 1);
    buffers
        .write(SharedBufferSlotIndex(0), &bytes[16..])
        .unwrap();
    assert_eq!(
        io(
            FdIoTarget::Retry(retry),
            8,
            FdIoMode::EventWords { fault: false }
        ),
        BrokerResult::Fd(FdResponse::Io(8))
    );
    assert_eq!(read(), 3);
}

#[test]
fn association_shared_buffer_sequences_stage_pipe_data() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let memory = TestSharedMemory::new(SHARED_BUFFER_POOL_SIZE);
    let shared_buffers = SharedBufferPool::new(memory.clone(), SHARED_BUFFER_LAYOUT).unwrap();
    shared_buffers
        .write(SharedBufferSlotIndex(1), &[9])
        .unwrap();
    let request =
        |operation| handle_test_request_with_buffers(&process, operation, &shared_buffers);
    let BrokerResult::Fd(FdResponse::Installed {
        first: reader,
        second: Some(writer),
        ..
    }) = request(create_pipe_operation())
    else {
        panic!("expected successful pipe creation");
    };
    let read_target = io_target(reader);
    let write_target = io_target(writer);
    assert_eq!(
        request(fd_io_operation(write_target, 2, 0, true, true)),
        BrokerResult::Error(ErrorCode::InvalidArgument)
    );

    shared_buffers
        .write(SharedBufferSlotIndex(2), &[1, 2, 3])
        .unwrap();
    let BrokerResult::Fd(FdResponse::Continue {
        retry,
        transferred: 3,
    }) = request(fd_io_operation(write_target, 2, 3, true, true))
    else {
        panic!("expected a pipe write continuation");
    };
    assert!(matches!(
        request(BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Close(writer),
        })),
        BrokerResult::Fd(FdResponse::Closed { retired: Some(_) })
    ));
    let BrokerResult::Fd(FdResponse::Installed {
        first: replacement, ..
    }) = request(create_eventfd_operation(7))
    else {
        panic!("expected a replacement descriptor");
    };
    assert_eq!(replacement, writer);
    shared_buffers
        .write(SharedBufferSlotIndex(2), &1u64.to_ne_bytes())
        .unwrap();
    assert_eq!(
        request(fd_io_operation(write_target, 2, 8, true, false)),
        BrokerResult::Fd(FdResponse::Io(8))
    );
    assert_eq!(
        request(fd_io_operation(io_target(replacement), 2, 8, false, false)),
        BrokerResult::Fd(FdResponse::Io(8))
    );
    let mut count = [0; 8];
    shared_buffers
        .read(SharedBufferSlotIndex(2), &mut count)
        .unwrap();
    assert_eq!(u64::from_ne_bytes(count), 8);

    shared_buffers
        .write(SharedBufferSlotIndex(3), &[4, 5, 6])
        .unwrap();
    assert_eq!(
        request(fd_io_operation(FdIoTarget::Retry(retry), 3, 3, true, false)),
        BrokerResult::Fd(FdResponse::Io(3))
    );
    assert_eq!(
        request(fd_io_operation(read_target, 4, 6, false, false)),
        BrokerResult::Fd(FdResponse::Io(6))
    );
    let mut data = [0; 6];
    shared_buffers
        .read(SharedBufferSlotIndex(4), &mut data)
        .unwrap();
    assert_eq!(data, [1, 2, 3, 4, 5, 6]);
    let mut second_slot = [0];
    shared_buffers
        .read(SharedBufferSlotIndex(1), &mut second_slot)
        .unwrap();
    assert_eq!(second_slot, [9]);
}

pub(super) fn read_request(request_id: u64, slot_index: u32) -> BrokerRequest {
    let file = FdIoTarget::Number {
        fd: GuestFd(u32::MAX),
        offset: None,
    };
    BrokerRequest {
        request_id: RequestId(request_id),
        operation: fd_io_operation(file, slot_index, 1, false, false),
    }
}

pub(super) fn write_request(request_id: u64, slot_index: u32, fd: GuestFd) -> BrokerRequest {
    BrokerRequest {
        request_id: RequestId(request_id),
        operation: fd_io_operation(io_target(fd), slot_index, 1, true, false),
    }
}

pub(super) fn io_target(fd: GuestFd) -> FdIoTarget {
    fd.into()
}

fn fd_io_operation(
    file: FdIoTarget,
    slot_index: u32,
    len: u32,
    write: bool,
    more: bool,
) -> BrokerOperation {
    BrokerOperation::Fd(FdRequest {
        io: IoTarget::Caller,
        operation: FdOperation::Io {
            file,
            buffer: single_slot_sequence(slot_index, len),
            mode: if write {
                FdIoMode::Write { valid: len }
            } else {
                FdIoMode::Read
            },
            more,
        },
    })
}

pub(super) fn create_pipe_operation() -> BrokerOperation {
    BrokerOperation::Fd(FdRequest {
        io: IoTarget::Caller,
        operation: FdOperation::Create {
            object: FdCreate::Pipe {
                capacity: 64,
                atomic_write_size: 16,
                flags: FileOpenFlags::NONE,
            },
            cloexec: false,
        },
    })
}

pub(super) fn create_eventfd_operation(initial_count: u64) -> BrokerOperation {
    BrokerOperation::Fd(FdRequest {
        io: IoTarget::Caller,
        operation: FdOperation::Create {
            object: FdCreate::Event {
                initial_count,
                flags: FileOpenFlags::NONE,
                semaphore: false,
            },
            cloexec: false,
        },
    })
}
