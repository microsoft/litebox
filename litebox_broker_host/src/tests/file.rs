// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    DirectoryReadMode, FdCreate, FdFileOperation, FdOperation, FdRequest, FdResponse, IoTarget,
};
use litebox_broker_protocol::fs::{
    FdPathRequest, FileAccessMode, FileError, FileMode, FileOpenFlags, FilePathResponse,
    FileSeekWhence, FileStatusFlags, FileTimeUpdate, FileTimestamp, FileTimestamps, FileType,
    HandleFileStatusRequest, MountFileRequest, MountOperation, OpenFileRequest,
    PathFileStatusRequest, ReadFileRequest, ReadFileResponse, SeekFileRequest, SeekFileResponse,
    SetFileTimes, SetTimesFileRequest, WriteFileRequest, WriteFileResponse,
    decode_directory_entries,
};
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult, FileRequest, FileResponse};
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_SLOT_SIZE, SharedBufferSlotIndex};
use litebox_broker_protocol::terminal::TerminalOperation;

use crate::tests::{
    ROOT, handle_test_request, handle_test_request_with_buffers, sequence, single_slot_sequence,
    test_broker, test_readiness_sink, test_shared_buffers,
};
use crate::{RequestFailure, handle_request};

#[test]
fn invalid_exec_selector_preserves_executable_and_cloexec() {
    use litebox_broker_core::fs;
    use litebox_broker_protocol::ThreadId;
    use litebox_broker_protocol::process::AllocateChildRequest;

    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    process.complete_start().unwrap();
    let sink = test_readiness_sink();
    let open = |path| {
        fs::open(
            &process,
            None,
            path,
            ROOT,
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
            FileMode::RUSR,
            &sink,
        )
        .unwrap()
        .unwrap()
    };
    let set_executable = |handle, io, close_on_exec| {
        handle_test_request(
            &process,
            BrokerOperation::File(FileRequest::SetProcessExecutable {
                handle,
                io,
                close_on_exec,
            }),
        )
    };
    let original = open("/original");
    let replacement = open("/replacement");
    assert_eq!(
        set_executable(original, IoTarget::Caller, false),
        BrokerResult::File(FileResponse::SetProcessExecutable)
    );

    let BrokerResult::Fd(FdResponse::Installed { first: fd, .. }) = handle_test_request(
        &process,
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Create {
                object: FdCreate::Event {
                    initial_count: 0,
                    flags: FileOpenFlags::NONE,
                    semaphore: false,
                },
                cloexec: true,
            },
        }),
    ) else {
        panic!("expected a CLOEXEC descriptor")
    };
    let child = process
        .allocate_child_process(AllocateChildRequest::new(process.initial_thread_id()))
        .unwrap();
    for (io, error) in [
        (
            IoTarget::Thread(ThreadId(u32::MAX)),
            ErrorCode::UnknownObject,
        ),
        (
            IoTarget::PendingChild(child.process_id),
            ErrorCode::InvalidArgument,
        ),
    ] {
        for close_on_exec in [false, true] {
            assert_eq!(
                set_executable(replacement, io, close_on_exec),
                BrokerResult::Error(error)
            );
            assert_eq!(
                fs::read_link(&process, None, "/proc/self/exe", ROOT),
                Ok(Ok("/original".into()))
            );
            assert_eq!(
                process.initial_task().unwrap().fd_cloexec(fd, None),
                Ok(true)
            );
            assert_eq!(
                process.with_fd_target(IoTarget::PendingChild(child.process_id), |task| task
                    .fd_cloexec(fd, None)),
                Ok(true)
            );
        }
    }
}

#[test]
fn association_shared_buffer_sequences_stage_file_data() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    shared_buffers
        .write(SharedBufferSlotIndex(0), b"/file")
        .unwrap();
    let opened = handle_test_request_with_buffers(
        &process,
        BrokerOperation::File(FileRequest::Open(OpenFileRequest {
            dir: litebox_broker_protocol::fs::PathAnchor::None,
            path: single_slot_sequence(0, 5),
            user: ROOT,
            access: FileAccessMode::ReadWrite,
            flags: FileOpenFlags::CREATE,
            mode: FileMode::from_bits(0o600).unwrap(),
        })),
        &shared_buffers,
    );
    let BrokerResult::File(FileResponse::Open(opened)) = opened else {
        panic!("expected successful file open");
    };

    shared_buffers
        .write(SharedBufferSlotIndex(1), b"abc")
        .unwrap();
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::File(FileRequest::Write(WriteFileRequest {
                handle: opened.handle,
                buffer: sequence([1], 3),
                offset: None,
            })),
            &shared_buffers,
        ),
        BrokerResult::File(FileResponse::Write(WriteFileResponse { written: 3 }))
    );
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::File(FileRequest::Seek(SeekFileRequest {
                handle: opened.handle,
                offset: 0,
                whence: FileSeekWhence::RelativeToBeginning,
            })),
            &shared_buffers,
        ),
        BrokerResult::File(FileResponse::Seek(SeekFileResponse { offset: 0 }))
    );
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::File(FileRequest::Read(ReadFileRequest {
                handle: opened.handle,
                buffer: sequence([2], 3),
                offset: None,
            })),
            &shared_buffers,
        ),
        BrokerResult::File(FileResponse::Read(ReadFileResponse { read: 3 }))
    );
    let mut data = [0; 3];
    shared_buffers
        .read(SharedBufferSlotIndex(2), &mut data)
        .unwrap();
    assert_eq!(data, *b"abc");

    shared_buffers
        .write(SharedBufferSlotIndex(3), b"/")
        .unwrap();
    let directory = handle_test_request_with_buffers(
        &process,
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Create {
                object: FdCreate::Open(OpenFileRequest {
                    dir: litebox_broker_protocol::fs::PathAnchor::None,
                    path: single_slot_sequence(3, 1),
                    user: ROOT,
                    access: FileAccessMode::ReadOnly,
                    flags: FileOpenFlags::DIRECTORY,
                    mode: FileMode::default(),
                }),
                cloexec: false,
            },
        }),
        &shared_buffers,
    );
    let BrokerResult::Fd(FdResponse::Installed {
        first: directory, ..
    }) = directory
    else {
        panic!("expected successful directory open");
    };
    let response = handle_test_request_with_buffers(
        &process,
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::File {
                fd: directory,
                operation: FdFileOperation::Directory {
                    buffer: single_slot_sequence(4, 64),
                    mode: DirectoryReadMode::List(0),
                },
            },
        }),
        &shared_buffers,
    );
    let BrokerResult::Fd(FdResponse::Directory(response)) = response else {
        panic!("expected successful directory read");
    };
    let mut payload = std::vec![0; response.length as usize];
    shared_buffers
        .read(SharedBufferSlotIndex(4), &mut payload)
        .unwrap();
    let entries = decode_directory_entries(&payload).unwrap();
    assert!(
        entries
            .iter()
            .any(|entry| entry.name == "file" && entry.file_type == FileType::RegularFile)
    );

    let explicit = FileTimestamp {
        seconds: -1,
        nanoseconds: 999_999_999,
    };
    let modified = FileTimestamp {
        seconds: 17,
        nanoseconds: 23,
    };
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::File(FileRequest::SetTimes(SetTimesFileRequest {
                handle: opened.handle,
                user: ROOT,
                times: SetFileTimes {
                    access: FileTimeUpdate::Set(explicit),
                    modify: FileTimeUpdate::Set(modified),
                },
            })),
            &shared_buffers,
        ),
        BrokerResult::File(FileResponse::SetTimes)
    );
    let status = handle_test_request_with_buffers(
        &process,
        BrokerOperation::File(FileRequest::HandleStatus(HandleFileStatusRequest {
            handle: opened.handle,
        })),
        &shared_buffers,
    );
    let BrokerResult::File(FileResponse::HandleStatus(status)) = status else {
        panic!("expected successful file handle status");
    };
    assert_eq!(
        status.times,
        Some(FileTimestamps {
            accessed: explicit,
            modified,
            changed: FileTimestamp::default(),
        })
    );
    let later = FileTimestamp {
        seconds: 29,
        nanoseconds: 31,
    };
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::File(FileRequest::SetTimes(SetTimesFileRequest {
                handle: opened.handle,
                user: ROOT,
                times: SetFileTimes {
                    access: FileTimeUpdate::Omit,
                    modify: FileTimeUpdate::Set(later),
                },
            })),
            &shared_buffers,
        ),
        BrokerResult::File(FileResponse::SetTimes)
    );
    let status = handle_test_request_with_buffers(
        &process,
        BrokerOperation::File(FileRequest::PathStatus(PathFileStatusRequest {
            dir: litebox_broker_protocol::fs::PathAnchor::None,
            path: single_slot_sequence(0, 5),
            user: ROOT,
            follow_symlinks: true,
        })),
        &shared_buffers,
    );
    let BrokerResult::File(FileResponse::PathStatus(status)) = status else {
        panic!("expected successful file path status");
    };
    assert_eq!(
        status.times,
        Some(FileTimestamps {
            accessed: explicit,
            modified: later,
            changed: FileTimestamp::default(),
        })
    );

    process.close_object_reference(opened.handle).unwrap();
    assert!(matches!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Fd(FdRequest {
                io: IoTarget::Caller,
                operation: FdOperation::Close(directory),
            }),
            &shared_buffers,
        ),
        BrokerResult::Fd(FdResponse::Closed { retired: Some(_) })
    ));
}

#[test]
fn association_shared_buffer_sequence_mounts_tmpfs() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    shared_buffers
        .write(SharedBufferSlotIndex(0), b"/mount")
        .unwrap();
    let path = single_slot_sequence(0, 6);
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::File(FileRequest::CreateNode {
                dir: litebox_broker_protocol::fs::PathAnchor::None,
                path,
                user: ROOT,
                mode: FileMode::from_bits(0o755).unwrap(),
                file_type: litebox_broker_protocol::fs::FileType::Directory,
            }),
            &shared_buffers,
        ),
        BrokerResult::File(FileResponse::CreateNode)
    );
    for expected in [FileResponse::Mount, FileResponse::Failed(FileError::Busy)] {
        assert_eq!(
            handle_test_request_with_buffers(
                &process,
                BrokerOperation::File(FileRequest::Mount(MountFileRequest {
                    paths: path,
                    source_path_length: 0,
                    operation: MountOperation::InMem,
                    user: ROOT,
                })),
                &shared_buffers,
            ),
            BrokerResult::File(expected)
        );
    }
    // Once the mount is the root, `/mount` is gone.
    shared_buffers
        .write(SharedBufferSlotIndex(1), b"/mount/")
        .unwrap();
    for expected in [
        FileResponse::Mount,
        FileResponse::Failed(FileError::NoSuchFileOrDirectory),
    ] {
        assert_eq!(
            handle_test_request_with_buffers(
                &process,
                BrokerOperation::File(FileRequest::Mount(MountFileRequest {
                    paths: single_slot_sequence(1, 7),
                    source_path_length: 6,
                    operation: MountOperation::Move,
                    user: ROOT,
                })),
                &shared_buffers,
            ),
            BrokerResult::File(expected)
        );
    }
    // Too long, or a tmpfs with a source.
    for (paths, source_path_length) in [
        (single_slot_sequence(0, SHARED_BUFFER_SLOT_SIZE + 1), 0),
        (single_slot_sequence(1, 7), 1),
    ] {
        assert_eq!(
            handle_request(
                &process,
                BrokerOperation::File(FileRequest::Mount(MountFileRequest {
                    paths,
                    source_path_length,
                    operation: MountOperation::InMem,
                    user: ROOT,
                })),
                &shared_buffers,
                &test_readiness_sink(),
            ),
            Err(RequestFailure::Abort(ErrorCode::MalformedRequest))
        );
    }
}

#[test]
fn active_request_queries_file_terminal() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let is_terminal = |path: &[u8]| {
        shared_buffers
            .write(SharedBufferSlotIndex(0), path)
            .unwrap();
        let opened = handle_test_request_with_buffers(
            &process,
            BrokerOperation::Fd(FdRequest {
                io: IoTarget::Caller,
                operation: FdOperation::Create {
                    object: FdCreate::Open(OpenFileRequest {
                        dir: litebox_broker_protocol::fs::PathAnchor::None,
                        path: single_slot_sequence(0, u32::try_from(path.len()).unwrap()),
                        user: ROOT,
                        access: FileAccessMode::WriteOnly,
                        flags: FileOpenFlags::NONE,
                        mode: FileMode::default(),
                    }),
                    cloexec: false,
                },
            }),
            &shared_buffers,
        );
        let BrokerResult::Fd(FdResponse::Installed { first, .. }) = opened else {
            panic!("expected successful file open");
        };
        let response = handle_test_request_with_buffers(
            &process,
            BrokerOperation::Fd(FdRequest {
                io: IoTarget::Caller,
                operation: FdOperation::Terminal {
                    file: first.into(),
                    operation: TerminalOperation::GetSettings,
                },
            }),
            &shared_buffers,
        );
        process.initial_task().unwrap().close_fd(first).unwrap();
        response
    };

    assert!(matches!(
        is_terminal(b"/dev/stderr"),
        BrokerResult::Fd(FdResponse::Terminal(_))
    ));
    for path in [b"/dev/stdout".as_slice(), b"/dev/null"] {
        assert_eq!(
            is_terminal(path),
            BrokerResult::Fd(FdResponse::FileFailed(FileError::NotTerminal))
        );
    }
}

#[test]
fn active_request_reads_descriptor_path() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let path = b"/dev/./stdout";
    shared_buffers
        .write(SharedBufferSlotIndex(0), path)
        .unwrap();
    let open = |flags| {
        let BrokerResult::Fd(FdResponse::Installed { first, .. }) =
            handle_test_request_with_buffers(
                &process,
                BrokerOperation::Fd(FdRequest {
                    io: IoTarget::Caller,
                    operation: FdOperation::Create {
                        object: FdCreate::Open(OpenFileRequest {
                            dir: litebox_broker_protocol::fs::PathAnchor::None,
                            path: single_slot_sequence(0, u32::try_from(path.len()).unwrap()),
                            user: ROOT,
                            access: FileAccessMode::WriteOnly,
                            flags,
                            mode: FileMode::default(),
                        }),
                        cloexec: false,
                    },
                }),
                &shared_buffers,
            )
        else {
            panic!("expected successful file open")
        };
        first
    };
    let fd_path = |fd, directory, length| {
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::File(FileRequest::FdPath(FdPathRequest {
                fd,
                directory,
                buffer: single_slot_sequence(1, length),
            })),
            &shared_buffers,
        )
    };
    let fd = open(FileOpenFlags::NONE);
    assert_eq!(
        fd_path(fd, false, 64),
        BrokerResult::File(FileResponse::FdPath(Some(FilePathResponse { length: 11 })))
    );
    let mut output = [0; 11];
    shared_buffers
        .read(SharedBufferSlotIndex(1), &mut output)
        .unwrap();
    assert_eq!(output, *b"/dev/stdout");
    assert_eq!(
        fd_path(fd, false, 4),
        BrokerResult::File(FileResponse::Failed(FileError::Io))
    );
    assert_eq!(
        fd_path(fd, true, 64),
        BrokerResult::File(FileResponse::Failed(FileError::NotDirectory))
    );
    let unnamed = open(FileOpenFlags::HIDE_PATH);
    assert_eq!(
        fd_path(unnamed, false, 64),
        BrokerResult::File(FileResponse::FdPath(None))
    );
}

#[test]
fn active_requests_change_file_status_flags() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let shared_buffers = test_shared_buffers();
    let path = b"/dev/stdout";
    shared_buffers
        .write(SharedBufferSlotIndex(0), path)
        .unwrap();
    let request = |operation| {
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::Fd(FdRequest {
                io: IoTarget::Caller,
                operation,
            }),
            &shared_buffers,
        )
    };
    let BrokerResult::Fd(FdResponse::Installed { first: fd, .. }) = request(FdOperation::Create {
        object: FdCreate::Open(OpenFileRequest {
            dir: litebox_broker_protocol::fs::PathAnchor::None,
            path: single_slot_sequence(0, u32::try_from(path.len()).unwrap()),
            user: ROOT,
            access: FileAccessMode::WriteOnly,
            flags: FileOpenFlags::APPEND,
            mode: FileMode::default(),
        }),
        cloexec: false,
    }) else {
        panic!("expected successful file open")
    };
    let set = |mask, flags, vnode_only| {
        request(FdOperation::SetStatus {
            fd,
            mask,
            flags,
            vnode_only,
        })
    };
    let status = |flags| {
        BrokerResult::Fd(FdResponse::Status(FileStatusFlags {
            access: FileAccessMode::WriteOnly,
            flags,
        }))
    };
    assert_eq!(
        request(FdOperation::GetStatus(fd)),
        status(FileOpenFlags::APPEND)
    );
    assert_eq!(
        set(FileOpenFlags::ASYNC, FileOpenFlags::ASYNC, true),
        BrokerResult::Fd(FdResponse::FileFailed(FileError::NotSupported))
    );
    let flags = FileOpenFlags::NONBLOCKING | FileOpenFlags::ASYNC;
    assert_eq!(
        set(FileOpenFlags::STATUS, flags, false),
        BrokerResult::Fd(FdResponse::Done)
    );
    assert_eq!(request(FdOperation::GetStatus(fd)), status(flags));
    assert_eq!(
        set(FileOpenFlags::PATH, FileOpenFlags::PATH, false),
        BrokerResult::Error(ErrorCode::UnsupportedOperation)
    );
    process.initial_task().unwrap().close_fd(fd).unwrap();
    assert_eq!(
        request(FdOperation::GetStatus(fd)),
        BrokerResult::Error(ErrorCode::UnknownObject)
    );
}
