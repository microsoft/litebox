// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_core::CallerCredential;
use litebox_broker_core::test_support::privileged_subject;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{FdCreate, FdOperation, FdRequest, FdResponse};
use litebox_broker_protocol::fs::{
    FileAccessMode, FileError, FileMode, FileOpenFlags, FilePathResponse, FileSeekWhence,
    FileStatusFlags, FileTimeUpdate, FileTimestamp, FileTimestamps, FileType,
    HandleFilePathRequest, HandleFileStatusRequest, MkdirFileRequest, MountFileRequest,
    MountOperation, OpenFileRequest, PathFileStatusRequest, ReadDirectoryRequest, ReadFileRequest,
    ReadFileResponse, SecurityDescriptorChange, SeekFileRequest, SeekFileResponse, SetFileTimes,
    SetSecurityDescriptorFileRequest, SetStatusFlagsRequest, SetTimesFileRequest, WriteFileRequest,
    WriteFileResponse, decode_directory_entries,
};
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult, FileRequest, FileResponse};
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_SLOT_SIZE, SharedBufferSlotIndex};
use litebox_broker_protocol::terminal::TerminalOperation;

use crate::tests::{
    handle_test_request, handle_test_request_with_buffers, sequence, single_slot_sequence,
    test_broker, test_readiness_sink, test_shared_buffers,
};
use crate::{RequestFailure, handle_request};

#[test]
fn association_shared_buffer_sequences_stage_file_data() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let root = privileged_subject(&process);
    let shared_buffers = test_shared_buffers();
    shared_buffers
        .write(SharedBufferSlotIndex(0), b"/file")
        .unwrap();
    let opened = handle_test_request_with_buffers(
        &process,
        BrokerOperation::File(FileRequest::Open(OpenFileRequest {
            dir: litebox_broker_protocol::fs::PathAnchor::None,
            path: single_slot_sequence(0, 5),
            subject: root,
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
        BrokerOperation::File(FileRequest::Open(OpenFileRequest {
            dir: litebox_broker_protocol::fs::PathAnchor::None,
            path: single_slot_sequence(3, 1),
            subject: root,
            access: FileAccessMode::ReadOnly,
            flags: FileOpenFlags::DIRECTORY,
            mode: FileMode::default(),
        })),
        &shared_buffers,
    );
    let BrokerResult::File(FileResponse::Open(directory)) = directory else {
        panic!("expected successful directory open");
    };
    let response = handle_test_request_with_buffers(
        &process,
        BrokerOperation::File(FileRequest::ReadDirectory(ReadDirectoryRequest {
            handle: directory.handle,
            buffer: single_slot_sequence(4, 64),
            start: 0,
        })),
        &shared_buffers,
    );
    let BrokerResult::File(FileResponse::ReadDirectory(response)) = response else {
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
                subject: root,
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
                subject: root,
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
            subject: root,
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
    process.close_object_reference(directory.handle).unwrap();
}

#[test]
fn set_security_reads_its_change_ahead_of_the_path() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let root = privileged_subject(&process);
    let shared_buffers = test_shared_buffers();
    shared_buffers
        .write(SharedBufferSlotIndex(0), b"/file")
        .unwrap();
    let BrokerResult::File(FileResponse::Open(opened)) = handle_test_request_with_buffers(
        &process,
        BrokerOperation::File(FileRequest::Open(OpenFileRequest {
            dir: litebox_broker_protocol::fs::PathAnchor::None,
            path: single_slot_sequence(0, 5),
            subject: root,
            access: FileAccessMode::ReadOnly,
            flags: FileOpenFlags::CREATE,
            mode: FileMode::from_bits(0o600).unwrap(),
        })),
        &shared_buffers,
    ) else {
        panic!("expected successful file open");
    };
    let payload = SecurityDescriptorChange {
        owner: None,
        group: None,
        access: Some(FileMode::from_bits(0o640).unwrap()),
    }
    .encode_path("/file");
    shared_buffers
        .write(SharedBufferSlotIndex(1), &payload)
        .unwrap();
    let set_security = |length| {
        BrokerOperation::File(FileRequest::SetSecurityDescriptor(
            SetSecurityDescriptorFileRequest {
                dir: litebox_broker_protocol::fs::PathAnchor::None,
                path: single_slot_sequence(1, length),
                subject: root,
                follow_symlinks: true,
            },
        ))
    };
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            set_security(u32::try_from(payload.len()).unwrap()),
            &shared_buffers,
        ),
        BrokerResult::File(FileResponse::SetSecurityDescriptor)
    );
    let BrokerResult::File(FileResponse::HandleStatus(status)) = handle_test_request_with_buffers(
        &process,
        BrokerOperation::File(FileRequest::HandleStatus(HandleFileStatusRequest {
            handle: opened.handle,
        })),
        &shared_buffers,
    ) else {
        panic!("expected successful file handle status");
    };
    assert_eq!(status.mode, FileMode::from_bits(0o640).unwrap());
    // A change cut short, or a payload longer than a slot.
    for length in [3, SHARED_BUFFER_SLOT_SIZE + 1] {
        assert_eq!(
            handle_request(
                &process,
                set_security(length),
                &shared_buffers,
                &test_readiness_sink(),
            ),
            Err(RequestFailure::Abort(ErrorCode::MalformedRequest))
        );
    }

    process.close_object_reference(opened.handle).unwrap();
}

#[test]
fn association_shared_buffer_sequence_mounts_tmpfs() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let root = privileged_subject(&process);
    let shared_buffers = test_shared_buffers();
    shared_buffers
        .write(SharedBufferSlotIndex(0), b"/mount")
        .unwrap();
    let path = single_slot_sequence(0, 6);
    assert_eq!(
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::File(FileRequest::Mkdir(MkdirFileRequest {
                dir: litebox_broker_protocol::fs::PathAnchor::None,
                path,
                subject: root,
                mode: FileMode::from_bits(0o755).unwrap(),
            })),
            &shared_buffers,
        ),
        BrokerResult::File(FileResponse::Mkdir)
    );
    for expected in [FileResponse::Mount, FileResponse::Failed(FileError::Busy)] {
        assert_eq!(
            handle_test_request_with_buffers(
                &process,
                BrokerOperation::File(FileRequest::Mount(MountFileRequest {
                    paths: path,
                    source_path_length: 0,
                    operation: MountOperation::InMem,
                    subject: root,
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
                    subject: root,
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
                    subject: root,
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
    let root = privileged_subject(&process);
    let shared_buffers = test_shared_buffers();
    let is_terminal = |path: &[u8]| {
        shared_buffers
            .write(SharedBufferSlotIndex(0), path)
            .unwrap();
        let opened = handle_test_request_with_buffers(
            &process,
            BrokerOperation::Fd(FdRequest {
                pending_child: None,
                operation: FdOperation::Create {
                    object: FdCreate::Open(OpenFileRequest {
                        dir: litebox_broker_protocol::fs::PathAnchor::None,
                        path: single_slot_sequence(0, u32::try_from(path.len()).unwrap()),
                        subject: root,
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
                pending_child: None,
                operation: FdOperation::Terminal {
                    file: first.into(),
                    operation: TerminalOperation::GetSettings,
                },
            }),
            &shared_buffers,
        );
        process.close_fd(first.number).unwrap();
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
fn active_request_reads_file_handle_path() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let root = privileged_subject(&process);
    let shared_buffers = test_shared_buffers();
    let path = b"/dev/./stdout";
    shared_buffers
        .write(SharedBufferSlotIndex(0), path)
        .unwrap();
    let BrokerResult::File(FileResponse::Open(opened)) = handle_test_request_with_buffers(
        &process,
        BrokerOperation::File(FileRequest::Open(OpenFileRequest {
            dir: litebox_broker_protocol::fs::PathAnchor::None,
            path: single_slot_sequence(0, u32::try_from(path.len()).unwrap()),
            subject: root,
            access: FileAccessMode::WriteOnly,
            flags: FileOpenFlags::NONE,
            mode: FileMode::default(),
        })),
        &shared_buffers,
    ) else {
        panic!("expected successful file open");
    };
    let handle_path = |length| {
        handle_test_request_with_buffers(
            &process,
            BrokerOperation::File(FileRequest::HandlePath(HandleFilePathRequest {
                handle: opened.handle,
                buffer: single_slot_sequence(1, length),
            })),
            &shared_buffers,
        )
    };

    assert_eq!(
        handle_path(64),
        BrokerResult::File(FileResponse::HandlePath(FilePathResponse { length: 11 }))
    );
    let mut output = [0; 11];
    shared_buffers
        .read(SharedBufferSlotIndex(1), &mut output)
        .unwrap();
    assert_eq!(output, *b"/dev/stdout");
    assert_eq!(
        handle_path(4),
        BrokerResult::File(FileResponse::Failed(FileError::Io))
    );

    process.close_object_reference(opened.handle).unwrap();
}

#[test]
fn active_requests_change_file_status_flags() {
    let (broker, _) = test_broker();
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    let root = privileged_subject(&process);
    let shared_buffers = test_shared_buffers();
    let path = b"/dev/stdout";
    shared_buffers
        .write(SharedBufferSlotIndex(0), path)
        .unwrap();
    let opened = handle_test_request_with_buffers(
        &process,
        BrokerOperation::File(FileRequest::Open(OpenFileRequest {
            dir: litebox_broker_protocol::fs::PathAnchor::None,
            path: single_slot_sequence(0, u32::try_from(path.len()).unwrap()),
            subject: root,
            access: FileAccessMode::WriteOnly,
            flags: FileOpenFlags::APPEND,
            mode: FileMode::default(),
        })),
        &shared_buffers,
    );
    let BrokerResult::File(FileResponse::Open(opened)) = opened else {
        panic!("expected successful file open");
    };
    let set = |mask, flags| {
        handle_test_request(
            &process,
            BrokerOperation::SetStatusFlags(SetStatusFlagsRequest {
                handle: opened.handle,
                mask,
                flags,
            }),
        )
    };

    assert_eq!(
        handle_test_request(&process, BrokerOperation::GetStatusFlags(opened.handle)),
        BrokerResult::StatusFlags(FileStatusFlags {
            access: FileAccessMode::WriteOnly,
            flags: FileOpenFlags::APPEND,
        })
    );
    assert_eq!(
        set(FileOpenFlags::STATUS, FileOpenFlags::NONBLOCKING),
        BrokerResult::StatusFlagsSet
    );
    assert_eq!(
        handle_test_request(&process, BrokerOperation::GetStatusFlags(opened.handle)),
        BrokerResult::StatusFlags(FileStatusFlags {
            access: FileAccessMode::WriteOnly,
            flags: FileOpenFlags::NONBLOCKING,
        })
    );
    assert_eq!(
        set(FileOpenFlags::PATH, FileOpenFlags::PATH),
        BrokerResult::Error(ErrorCode::UnsupportedOperation)
    );
    process.close_object_reference(opened.handle).unwrap();
    assert_eq!(
        handle_test_request(&process, BrokerOperation::GetStatusFlags(opened.handle)),
        BrokerResult::Error(ErrorCode::UnknownObject)
    );
}
