// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;
use litebox_broker_core::{BrokerError, CallerCredential};
use litebox_broker_protocol::RequestId;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    FdCreate, FdInfo, FdIoMode, FdIoTarget, FdOperation, FdRequest, FdResponse, GuestFd,
};
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_broker_protocol::message::{BrokerOperation, BrokerRequest, BrokerResult};
use litebox_broker_protocol::process::AllocateChildRequest;
use litebox_broker_protocol::shared_buffer::{
    SHARED_BUFFER_LAYOUT, SHARED_BUFFER_POOL_SIZE, SHARED_BUFFER_SLOT_SIZE, SharedBufferSlotIndex,
};
use litebox_broker_transport::shared_memory::SharedBufferPool;

use crate::tests::{
    TestSharedMemory, handle_test_request_with_buffers, single_slot_sequence, test_broker,
    test_readiness_sink, test_shared_buffers,
};
use crate::{RequestFailure, handle_request};

#[test]
fn descriptor_tables_copy_and_commit_exec() {
    use litebox_broker_protocol::fd::{
        DupTarget, FD_LIST_STRIDE, FdCreate, FdInfo, FdOperation, FdRequest, FdResponse,
    };
    use litebox_broker_protocol::process::{ResourceKind, ResourceLimit};
    use litebox_broker_protocol::readiness::ReadinessFlags;

    let (broker, _) = test_broker();
    let parent = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    parent.complete_start().unwrap();
    let buffers = test_shared_buffers();
    let readiness = test_readiness_sink();
    let request = |pending_child, operation| match handle_request(
        &parent,
        BrokerOperation::Fd(FdRequest {
            pending_child,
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
        revision: installed,
        ..
    } = request(None, pipe()).unwrap()
    else {
        panic!("pipe not installed")
    };
    assert_eq!((read.number, write.number), (GuestFd(0), GuestFd(1)));
    assert_eq!(
        parent.close_object_reference(write.handle),
        Err(BrokerError::UnknownObject)
    );
    assert!(matches!(
        request(
            None,
            FdOperation::Duplicate {
                fd: write.number,
                target: DupTarget::AtLeast(GuestFd(1000)),
                cloexec: true,
            }
        ),
        Ok(FdResponse::Installed {
            first: FdInfo {
                number: GuestFd(1000),
                ..
            },
            ..
        })
    ));

    let child = parent
        .allocate_child_process(AllocateChildRequest::default())
        .unwrap()
        .process_id;
    let buffer = single_slot_sequence(0, SHARED_BUFFER_SLOT_SIZE);
    assert!(matches!(
        request(Some(child), FdOperation::List(buffer)),
        Ok(FdResponse::Listed { entries: 3, .. })
    ));
    let mut bytes = [0; 3 * FD_LIST_STRIDE];
    buffers.read(SharedBufferSlotIndex(0), &mut bytes).unwrap();
    let child_write = FdInfo::read(&bytes[FD_LIST_STRIDE..2 * FD_LIST_STRIDE]).unwrap();
    let child_dup = FdInfo::read(&bytes[2 * FD_LIST_STRIDE..]).unwrap();
    assert_eq!(child_write.number, write.number);
    assert_ne!(child_write.handle, write.handle);
    assert_eq!(
        (child_dup.number, child_dup.handle),
        (GuestFd(1000), child_write.handle)
    );
    assert!(parent.check_readiness(child_write.handle).is_ok());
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
                cloexec: true
            }
        ),
        Ok(FdResponse::Changed(_))
    ));
    assert_eq!(
        request(None, FdOperation::GetCloexec(GuestFd(1))),
        Ok(FdResponse::Cloexec(false))
    );
    assert!(matches!(
        request(Some(child), FdOperation::Exec(Some(buffer))),
        Ok(FdResponse::Listed { entries: 1, .. })
    ));
    assert_eq!(
        parent.check_readiness(child_write.handle),
        Err(BrokerError::UnknownObject)
    );
    let child = parent.take_child_process(child).unwrap();
    let child_read = child.fd_info(GuestFd(0)).unwrap().handle;
    assert_eq!(
        parent.check_readiness(child_read),
        Err(BrokerError::UnknownObject)
    );
    assert!(child.check_readiness(child_read).is_ok());
    request(None, FdOperation::Close(write.number)).unwrap();
    assert!(
        !parent
            .check_readiness(read.handle)
            .unwrap()
            .contains(ReadinessFlags::CLOSED)
    );
    assert!(matches!(
        request(
            None,
            FdOperation::Duplicate {
                fd: GuestFd(1000),
                target: DupTarget::Exact {
                    number: write.number,
                    distinct: true
                },
                cloexec: false
            }
        ),
        Ok(FdResponse::Installed { .. })
    ));
    // A failed copyout from the original pipe cannot close a reused fd, even when
    // the replacement points to the same open file description.
    assert!(matches!(
        request(
            None,
            FdOperation::Rollback {
                first: write.number,
                second: None,
                installed
            }
        ),
        Ok(FdResponse::RolledBack {
            first: false,
            second: false,
            ..
        })
    ));
    request(None, FdOperation::Close(write.number)).unwrap();
    request(None, FdOperation::Close(GuestFd(1000))).unwrap();
    assert!(
        parent
            .check_readiness(read.handle)
            .unwrap()
            .contains(ReadinessFlags::CLOSED)
    );
}

#[test]
fn pending_children_act_as_subjects_their_creator_holds() {
    use litebox_broker_core::test_support::privileged_subject;
    use litebox_broker_protocol::fd::{
        FdSocketAddress, FdSocketOperation, FileAttributeOperation, FileTarget,
    };
    use litebox_broker_protocol::fs::{
        FileAccessMode, FileMode, OpenFileRequest, PathAnchor, SecurityDescriptorChange,
    };
    use litebox_broker_protocol::socket::SocketType;
    use litebox_broker_protocol::unix_socket::{
        CreateUnixSocketRequest, UNIX_SOCKET_NAME_SLOT, UnixSocketName,
    };

    let (broker, _) = test_broker();
    let parent = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    parent.complete_start().unwrap();
    let root = privileged_subject(&parent);
    let child = parent
        .allocate_child_process(AllocateChildRequest::default())
        .unwrap()
        .process_id;
    let buffers = test_shared_buffers();
    let readiness = test_readiness_sink();
    let request = |operation| match handle_request(
        &parent,
        BrokerOperation::Fd(FdRequest {
            pending_child: Some(child),
            operation,
        }),
        &buffers,
        &readiness,
    ) {
        Ok(BrokerResult::Fd(response)) => response,
        result => panic!("expected a descriptor response, got {result:?}"),
    };
    let created = |object| match request(FdOperation::Create {
        object,
        cloexec: false,
    }) {
        FdResponse::Installed { first, .. } => first,
        response => panic!("expected an installed descriptor, got {response:?}"),
    };
    buffers.write(SharedBufferSlotIndex(0), b"/file").unwrap();
    let file = created(FdCreate::Open(OpenFileRequest {
        dir: PathAnchor::None,
        path: single_slot_sequence(0, 5),
        subject: root,
        access: FileAccessMode::ReadOnly,
        flags: FileOpenFlags::CREATE,
        mode: FileMode::RUSR,
    }));
    assert_eq!(
        request(FdOperation::FileAttribute {
            target: FileTarget::Fd(file.number),
            operation: FileAttributeOperation::SetSecurityDescriptor {
                subject: root,
                change: SecurityDescriptorChange {
                    owner: None,
                    group: None,
                    access: Some(FileMode::RUSR | FileMode::WUSR),
                },
                allow_path: false,
            },
        }),
        FdResponse::Done
    );
    assert!(matches!(
        request(FdOperation::Stat {
            target: FileTarget::Cwd,
            subject: root,
        }),
        FdResponse::Stat(_)
    ));
    let socket = created(FdCreate::Unix(CreateUnixSocketRequest {
        socket_type: SocketType::Stream,
        flags: FileOpenFlags::NONE,
    }));
    let mut name = [0; UNIX_SOCKET_NAME_SLOT];
    let length = UnixSocketName::Path(b"/socket".to_vec())
        .encode(&mut name)
        .unwrap();
    buffers
        .write(SharedBufferSlotIndex(1), &name[..usize::from(length)])
        .unwrap();
    assert_eq!(
        request(FdOperation::Socket {
            socket: socket.into(),
            operation: FdSocketOperation::Bind {
                address: FdSocketAddress::Unix(single_slot_sequence(1, u32::from(length))),
                subject: root,
                mode: FileMode::RWXU,
            },
        }),
        FdResponse::Done
    );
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
            pending_child: None,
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
    assert_eq!((object, transferred), (first.handle, 16));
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
            pending_child: None,
            operation: FdOperation::Close(writer.number),
        })),
        BrokerResult::Fd(FdResponse::Changed(_))
    ));
    let BrokerResult::Fd(FdResponse::Installed {
        first: replacement, ..
    }) = request(create_eventfd_operation(7))
    else {
        panic!("expected a replacement descriptor");
    };
    assert_eq!(replacement.number, writer.number);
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

pub(super) fn write_request(request_id: u64, slot_index: u32, fd: FdInfo) -> BrokerRequest {
    BrokerRequest {
        request_id: RequestId(request_id),
        operation: fd_io_operation(io_target(fd), slot_index, 1, true, false),
    }
}

pub(super) fn io_target(info: FdInfo) -> FdIoTarget {
    info.into()
}

fn fd_io_operation(
    file: FdIoTarget,
    slot_index: u32,
    len: u32,
    write: bool,
    more: bool,
) -> BrokerOperation {
    BrokerOperation::Fd(FdRequest {
        pending_child: None,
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
        pending_child: None,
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
        pending_child: None,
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
