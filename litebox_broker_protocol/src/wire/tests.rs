// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use core::time::Duration;

use crate::error::ErrorCode;
use crate::fd::{
    DirectoryReadMode, DupTarget, EpollControl, FdCreate, FdFileOperation, FdIoMode, FdIoTarget,
    FdOperation, FdRequest, FdResponse, FdSocketAddress, FdSocketOperation, FdSocketQuery,
    FdSocketSetting, FileAttributeOperation, FileTarget, GuestFd, IoTarget, MappingTarget,
    PidfdWaitTarget, SignalMaskOperation, SocketBuffer, SocketDestination, SocketReceive,
    SocketSend, SocketTarget,
};
use crate::fs::{
    ChmodFileRequest, ChownFileRequest, DirectoryRecordBudget, FdPathRequest, FileAccessMode,
    FileError, FileLockOperation, FileMode, FileNodeInfo, FileOpenFlags, FilePathResponse,
    FileSeekWhence, FileStatus, FileStatusFlags, FileTimeUpdate, FileTimestamp, FileTimestamps,
    FileType, FileUser, HandleFileStatusRequest, MapFileResponse, MountFileRequest, MountOperation,
    OpenFileRequest, OpenFileResponse, PathAnchor, PathFileStatusRequest, ReadDirectoryResponse,
    ReadFileRequest, ReadFileResponse, ReadLinkFileRequest, RenameFileRequest, RmdirFileRequest,
    SeekFileRequest, SeekFileResponse, SetFileTimes, SetTimesFileRequest, SymlinkFileRequest,
    UnlinkFileRequest, WriteFileRequest, WriteFileResponse,
};
use crate::key::{
    AddKeyRequest, ComputeKeyRequest, EndorsementFraming, JoinSessionKeyringRequest, KeyError,
    KeyFormat, KeyId, KeyInfo, KeyOperation, KeyScope, KeyType, ProgramId, ReadKeyRequest,
    SearchKeyRequest, UnlinkKeyRequest,
};
use crate::message::{
    BrokerOperation, BrokerResult, CredentialRequest, CredentialResponse, FileRequest,
    FileResponse, KeyRequest, KeyResponse, ProcessGroupRequest, ProcessGroupResponse,
    ProcessRequest, ProcessResponse, ReadinessNotification, SegmentRequest, SegmentResponse,
    SharedFutexRequest, SharedFutexResponse, SignalRequest, SignalResponse, ThreadRequest,
    ThreadResponse,
};
use crate::process::{
    AllocateChildRequest, ChildExit, ChildSelector, ChildWaitMode, CloneIo, CpuTime,
    CreateNamespacesRequest, DuplicateObjectsToChildRequest, ExitChildProcessRequest,
    GetHostNamesRequest, GetResourceLimitRequest, HostNameKind, HostNameSizes, JoinedNamespaces,
    MAX_HOST_NAME_SIZE, PidNamespaceOptions, ProcessExitStatus, ProcessIdentity, ProcessInfo,
    ProcessStartupDescriptor, ResourceKind, ResourceLimit, SetHostNameRequest,
    SetResourceLimitRequest, StartChildProcessRequest, StartChildWithExistingRunnerRequest,
    ThreadInfo, WriteChildMemoryRequest,
};
use crate::process_group::{
    ProcessGroupError, ProcessGroupMembership, SetControllingTerminalRequest,
    SetForegroundGroupRequest, SetProcessGroupRequest,
};
use crate::readiness::ReadinessFlags;
use crate::readiness_queue::{
    ReadinessQueueEntryFlags, ReadinessQueueError, ReadinessQueueInterest,
};
use crate::security::{
    CommitCredentialRequest, CommitScope, CredentialRef, CredentialSnapshot, CredentialVersion,
    MAX_CREDENTIAL_SIZE, ReadCredentialRequest, SecurityError,
};
use crate::segment::{
    AttachedSegment, GetSegmentRequest, ReleaseSegmentRequest, SegmentError, SegmentId,
    SegmentInfo, SegmentSlotStatus, SegmentSlotStatusRequest, SegmentStatus, SetSegmentRequest,
};
use crate::shared_buffer::{
    MAX_SHARED_BUFFER_SEQUENCE_SLOTS, SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence,
    SharedBufferSlotIndex,
};
use crate::shared_futex::{
    CreateFutexWaiterResponse, FutexArmRequest, FutexDisarmRequest, FutexDisarmResponse,
    FutexWakeRequest, FutexWakeResponse, IssueMemoryIdResponse, SharedFutexKey, SharedMemoryId,
};
use crate::signal::{
    OpenSignalsResponse, PendingSignal, SendSignalRequest, SignalEvent, SignalTarget,
    TakeSignalRequest,
};
use crate::socket::{
    AddressFamily, CreateSocketRequest, IpProtocol, ReceiveFlags, ReceiveFromFlags,
    ReceiveFromSocketResponse, SendFlags, ShutdownMode, SocketError, SocketOptionName,
    SocketOptionValue, SocketType,
};
use crate::timer::{CreateTimerRequest, ReadClocksResponse, TimerClock, TimerSetting, TimerSpec};
use crate::unix_socket::{CreateUnixSocketRequest, ReceiveOptions, UnixSocketError};
use crate::{
    ObjectHandle, ProcessGroupId, ProcessId, ProtocolVersion, RequestId, SessionId, ThreadId,
};
use core::net::{Ipv4Addr, SocketAddrV4};
use core::num::NonZeroU64;

const TEST_REQUEST_ID: RequestId = RequestId(0x0102_0304_0506_0708);

fn process_id(id: u32) -> ProcessId {
    ProcessId(id)
}

fn thread_id(id: u32) -> ThreadId {
    ThreadId(id)
}

fn sequence(slot_index: u32, length: u32) -> SharedBufferSequence {
    SharedBufferSequence::new(&[SharedBufferSlotIndex(slot_index)], length).unwrap()
}

#[test]
fn handshake_request_codec_round_trips_all_variants() {
    let requests = [BrokerHandshakeRequest {
        protocol_version: ProtocolVersion(1),
    }];

    for request in requests {
        assert_eq!(
            decode_handshake_request(&encode_handshake_request(&request)).unwrap(),
            request
        );
    }
}

#[test]
fn request_codec_round_trips_all_variants() {
    let handle = ObjectHandle(13);
    // The wire bound covers encodable requests before operation-specific
    // transfer limits are validated.
    let largest_slots: [SharedBufferSlotIndex; MAX_SHARED_BUFFER_SEQUENCE_SLOTS] =
        core::array::from_fn(|index| SharedBufferSlotIndex(u32::try_from(2 * index + 1).unwrap()));
    let largest_sequence = SharedBufferSequence::new(
        &largest_slots,
        u32::try_from(MAX_SHARED_BUFFER_SEQUENCE_SLOTS).unwrap() * SHARED_BUFFER_SLOT_SIZE,
    )
    .unwrap();
    let fd = |operation| {
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation,
        })
    };
    let key = KeyId::new(7).unwrap();
    let scope = KeyScope::Session;
    let key_type = KeyType::Data;
    let buffer = sequence(10, 10);
    let operations = alloc::vec![
        BrokerOperation::Key(KeyRequest::Search(SearchKeyRequest {
            scope,
            key_type,
            buffer
        })),
        BrokerOperation::Key(KeyRequest::Add(AddKeyRequest {
            scope,
            key_type,
            name_length: 4,
            payload_length: 6,
            buffer,
        })),
        BrokerOperation::Key(KeyRequest::Info { scope, key }),
        BrokerOperation::Key(KeyRequest::Compute(ComputeKeyRequest {
            scope: KeyScope::Program(ProgramId::Ta { uuid: [7; 16] }),
            key,
            operation: KeyOperation::Endorse(EndorsementFraming::Prefix),
            input_length: 44,
            buffer: sequence(10, 300),
        })),
        BrokerOperation::Key(KeyRequest::Read(ReadKeyRequest {
            key,
            format: KeyFormat::Raw,
            buffer
        })),
        BrokerOperation::Key(KeyRequest::Unlink(UnlinkKeyRequest { scope, key })),
        BrokerOperation::Key(KeyRequest::Clear(KeyScope::SessionById(key))),
        BrokerOperation::Key(KeyRequest::KeyringId {
            scope,
            create: true
        }),
        BrokerOperation::Key(KeyRequest::JoinSessionKeyring(JoinSessionKeyringRequest {
            name: Some(buffer)
        })),
        BrokerOperation::Segment(SegmentRequest::Get(GetSegmentRequest {
            key: -7,
            size: u64::MAX,
            mode: 0o620,
            create: true,
            exclusive: false
        })),
        BrokerOperation::Segment(SegmentRequest::Status(SegmentId(33))),
        BrokerOperation::Segment(SegmentRequest::Set(SetSegmentRequest {
            id: SegmentId(7),
            mode: 0o114
        })),
        BrokerOperation::Segment(SegmentRequest::Remove(SegmentId(63))),
        BrokerOperation::Segment(SegmentRequest::Info),
        BrokerOperation::Segment(SegmentRequest::SlotStatus(SegmentSlotStatusRequest {
            slot: u32::MAX
        })),
        BrokerOperation::Segment(SegmentRequest::Attach(SegmentId(12))),
        BrokerOperation::Segment(SegmentRequest::Release(ReleaseSegmentRequest {
            id: SegmentId(u32::MAX),
            count: u64::MAX,
        })),
        BrokerOperation::Thread(ThreadRequest::Exit(thread_id(17))),
        BrokerOperation::CloseObject(handle),
        BrokerOperation::CheckReadiness(handle),
        fd(FdOperation::Create {
            object: FdCreate::Event {
                initial_count: 7,
                flags: FileOpenFlags::NONBLOCKING,
                semaphore: true,
            },
            cloexec: false,
        }),
        fd(FdOperation::Create {
            object: FdCreate::Timer(CreateTimerRequest {
                flags: FileOpenFlags::NONBLOCKING,
                clock: TimerClock::RealTime,
            }),
            cloexec: true,
        }),
        fd(FdOperation::TimerSet {
            fd: GuestFd(3),
            setting: TimerSetting::Relative(TimerSpec {
                value_ns: u64::MAX,
                interval_ns: 1
            }),
        }),
        fd(FdOperation::TimerSet {
            fd: GuestFd(3),
            setting: TimerSetting::Absolute {
                deadline: Duration::new(u64::MAX, 1),
                interval_ns: 2,
                realtime_now: Duration::new(3, 4),
                monotonic_now: Duration::new(5, 6),
            },
        }),
        fd(FdOperation::TimerGet(GuestFd(3))),
        fd(FdOperation::Io {
            file: FdIoTarget::Number {
                fd: GuestFd(3),
                offset: None,
            },
            buffer: sequence(2, 32),
            mode: FdIoMode::Read,
            more: false,
        }),
        fd(FdOperation::Io {
            file: FdIoTarget::Number {
                fd: GuestFd(3),
                offset: Some(0)
            },
            buffer: sequence(2, 32),
            mode: FdIoMode::Map(MappingTarget::InspectRegular),
            more: false,
        }),
        fd(FdOperation::Io {
            file: FdIoTarget::Retry(u64::MAX),
            buffer: sequence(15, SHARED_BUFFER_SLOT_SIZE),
            mode: FdIoMode::Write {
                valid: SHARED_BUFFER_SLOT_SIZE
            },
            more: true,
        }),
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::PendingChild(process_id(5)),
            operation: FdOperation::Io {
                file: FdIoTarget::Number {
                    fd: GuestFd(3),
                    offset: Some(u64::MAX)
                },
                buffer: largest_sequence,
                mode: FdIoMode::Sendfile {
                    out: GuestFd(u32::MAX)
                },
                more: false,
            },
        }),
        fd(FdOperation::CancelIo(u64::MAX)),
        fd(FdOperation::ResumeOpen {
            object: ObjectHandle(3),
            final_attempt: false
        }),
        fd(FdOperation::ResumeOpen {
            object: ObjectHandle(3),
            final_attempt: true
        }),
        fd(FdOperation::Poll {
            nfds: 3,
            bitmap_len: 1,
            buffer: sequence(2, 48)
        }),
        fd(FdOperation::Stat {
            target: FileTarget::Fd(GuestFd(3)),
            expected: Some(handle)
        }),
        fd(FdOperation::Stat {
            target: FileTarget::Cwd,
            expected: None
        }),
        fd(FdOperation::GetStatus(GuestFd(3))),
        fd(FdOperation::SetStatus {
            fd: GuestFd(3),
            mask: FileOpenFlags::STATUS,
            flags: FileOpenFlags::APPEND,
            vnode_only: true,
        }),
        fd(FdOperation::SignalMask {
            file: FdIoTarget::Number {
                fd: GuestFd(3),
                offset: None
            },
            operation: SignalMaskOperation::Set(u64::MAX),
        }),
        fd(FdOperation::SignalMask {
            file: FdIoTarget::Retry(u64::MAX),
            operation: SignalMaskOperation::Query,
        }),
        BrokerOperation::ReadClocks,
        fd(FdOperation::Create {
            object: FdCreate::Epoll,
            cloexec: true
        }),
        fd(FdOperation::EpollCtl {
            queue: GuestFd(3),
            target: GuestFd(u32::MAX),
            control: EpollControl::Add(ReadinessQueueInterest {
                readiness: ReadinessFlags(u32::MAX),
                flags: ReadinessQueueEntryFlags::all(),
                token: u64::MAX,
            }),
        }),
        fd(FdOperation::EpollCtl {
            queue: GuestFd(3),
            target: GuestFd(7),
            control: EpollControl::Modify(ReadinessQueueInterest::default()),
        }),
        fd(FdOperation::EpollCtl {
            queue: GuestFd(3),
            target: GuestFd(7),
            control: EpollControl::Delete,
        }),
        fd(FdOperation::EpollTake {
            queue: GuestFd(3),
            expected: Some(handle),
            buffer: sequence(4, 48),
        }),
        BrokerOperation::SharedFutex(SharedFutexRequest::IssueMemoryId),
        BrokerOperation::SharedFutex(SharedFutexRequest::CreateWaiter),
        BrokerOperation::SharedFutex(SharedFutexRequest::Arm(FutexArmRequest {
            key: SharedFutexKey {
                memory: SharedMemoryId(u128::MAX - 1),
                offset: u64::MAX,
            },
            bitset: u32::MAX,
            waiter: ObjectHandle(1),
        })),
        BrokerOperation::SharedFutex(SharedFutexRequest::Wake(FutexWakeRequest {
            key: SharedFutexKey {
                memory: SharedMemoryId(1 << 64 | 2),
                offset: 4,
            },
            count: u32::MAX,
            bitset: 1,
        })),
        BrokerOperation::SharedFutex(SharedFutexRequest::Disarm(FutexDisarmRequest {
            waiter: handle,
        })),
        BrokerOperation::Signal(SignalRequest::Open),
        BrokerOperation::Signal(SignalRequest::Send(SendSignalRequest {
            target: SignalTarget::Process(process_id(u32::MAX)),
            signal: 9,
        })),
        BrokerOperation::Signal(SignalRequest::Send(SendSignalRequest {
            target: SignalTarget::ProcessGroup(ProcessGroupId(7)),
            signal: 0,
        })),
        BrokerOperation::Signal(SignalRequest::Send(SendSignalRequest {
            target: SignalTarget::All,
            signal: 64,
        })),
        BrokerOperation::Signal(SignalRequest::Send(SendSignalRequest {
            target: SignalTarget::Thread {
                process: process_id(2),
                thread: ThreadId(u32::MAX),
            },
            signal: 0,
        })),
        BrokerOperation::ProcessGroup(ProcessGroupRequest::Set(SetProcessGroupRequest {
            process_id: process_id(3),
            process_group: ProcessGroupId(u32::MAX),
        })),
        BrokerOperation::ProcessGroup(ProcessGroupRequest::CreateSession(process_id(5))),
        BrokerOperation::ProcessGroup(ProcessGroupRequest::GetForegroundGroup {
            io: IoTarget::Caller,
            fd: GuestFd(7)
        }),
        BrokerOperation::ProcessGroup(ProcessGroupRequest::SetForegroundGroup(
            SetForegroundGroupRequest {
                io: IoTarget::Caller,
                fd: GuestFd(7),
                process_group: ProcessGroupId(u32::MAX),
            },
        )),
        BrokerOperation::ProcessGroup(ProcessGroupRequest::SetControllingTerminal(
            SetControllingTerminalRequest {
                io: IoTarget::PendingChild(process_id(7)),
                fd: GuestFd(7),
            },
        )),
        BrokerOperation::Signal(SignalRequest::Take(TakeSignalRequest { handle })),
        fd(FdOperation::Create {
            object: FdCreate::Pipe {
                capacity: 4096,
                atomic_write_size: 512,
                flags: FileOpenFlags::STATUS,
            },
            cloexec: true,
        }),
        BrokerOperation::FillRandom(sequence(7, 256)),
        BrokerOperation::File(FileRequest::Open(OpenFileRequest {
            dir: PathAnchor::Object(handle),
            path: sequence(1, 7),
            user: FileUser { user: 2, group: 3 },
            access: FileAccessMode::ReadWrite,
            flags: FileOpenFlags::CREATE | FileOpenFlags::EXCLUSIVE | FileOpenFlags::NO_FOLLOW,
            mode: FileMode::from_bits(0o640).unwrap(),
        })),
        BrokerOperation::File(FileRequest::Read(ReadFileRequest {
            handle,
            buffer: largest_sequence,
            offset: Some(u64::MAX),
        })),
        BrokerOperation::File(FileRequest::Read(ReadFileRequest {
            handle,
            buffer: SharedBufferSequence::new(&[SharedBufferSlotIndex(2)], 32).unwrap(),
            offset: None,
        })),
        BrokerOperation::File(FileRequest::Write(WriteFileRequest {
            handle,
            buffer: SharedBufferSequence::new(&[SharedBufferSlotIndex(3)], 17).unwrap(),
            offset: Some(11),
        })),
        BrokerOperation::File(FileRequest::Seek(SeekFileRequest {
            handle,
            offset: -19,
            whence: FileSeekWhence::RelativeToCurrentOffset,
        })),
        fd(FdOperation::File {
            fd: GuestFd(7),
            operation: FdFileOperation::Truncate(4096)
        }),
        fd(FdOperation::File {
            fd: GuestFd(7),
            operation: FdFileOperation::Sync { data_only: true }
        }),
        fd(FdOperation::File {
            fd: GuestFd(3),
            operation: FdFileOperation::ReadableBytes
        }),
        fd(FdOperation::File {
            fd: GuestFd(7),
            operation: FdFileOperation::Seek {
                offset: -19,
                whence: FileSeekWhence::RelativeToCurrentOffset,
            }
        }),
        fd(FdOperation::FileAttribute {
            target: FileTarget::Fd(GuestFd(7)),
            operation: FileAttributeOperation::Chown {
                user: FileUser::ROOT,
                owner: Some(5),
                group: None,
                allow_path: true,
            }
        }),
        fd(FdOperation::SetIoctlCloexec {
            fd: GuestFd(7),
            cloexec: true
        }),
        fd(FdOperation::File {
            fd: GuestFd(7),
            operation: FdFileOperation::Directory {
                buffer: sequence(4, 256),
                mode: DirectoryReadMode::List(19),
            }
        }),
        fd(FdOperation::File {
            fd: GuestFd(7),
            operation: FdFileOperation::Directory {
                buffer: sequence(4, 256),
                mode: DirectoryReadMode::Cursor(DirectoryRecordBudget {
                    capacity: 96,
                    fixed: 20,
                    alignment: 8
                }),
            }
        }),
        BrokerOperation::File(FileRequest::PathStatus(PathFileStatusRequest {
            dir: PathAnchor::Cwd(IoTarget::PendingChild(ProcessId(77))),
            path: sequence(5, 9),
            user: FileUser { user: 2, group: 3 },
            follow_symlinks: true,
        })),
        BrokerOperation::File(FileRequest::PathStatus(PathFileStatusRequest {
            dir: PathAnchor::Cwd(IoTarget::Thread(ThreadId(32))),
            path: sequence(5, 9),
            user: FileUser { user: 2, group: 3 },
            follow_symlinks: false,
        })),
        BrokerOperation::File(FileRequest::HandleStatus(HandleFileStatusRequest {
            handle
        })),
        BrokerOperation::File(FileRequest::SetTimes(SetTimesFileRequest {
            handle,
            user: FileUser::ROOT,
            times: SetFileTimes {
                access: FileTimeUpdate::Set(FileTimestamp::default()),
                modify: FileTimeUpdate::Set(FileTimestamp::default()),
            },
        })),
        fd(FdOperation::Terminal {
            file: FdIoTarget::Number {
                fd: GuestFd(7),
                offset: None,
            },
            operation: crate::terminal::TerminalOperation::SetSettings {
                settings: crate::terminal::TerminalSettings::default(),
                timing: crate::terminal::ChangeTiming::Now,
            },
        }),
        BrokerOperation::File(FileRequest::Chmod(ChmodFileRequest {
            dir: PathAnchor::Object(handle),
            path: sequence(6, 9),
            user: FileUser { user: 2, group: 3 },
            mode: FileMode::from_bits(0o755).unwrap(),
        })),
        fd(FdOperation::FileAttribute {
            target: FileTarget::Fd(GuestFd(7)),
            operation: FileAttributeOperation::Chmod {
                user: FileUser { user: 2, group: 3 },
                mode: FileMode::from_bits(0o640).unwrap(),
            }
        }),
        BrokerOperation::File(FileRequest::Chown(ChownFileRequest {
            dir: PathAnchor::Fd {
                io: IoTarget::Caller,
                fd: GuestFd(7)
            },
            path: sequence(7, 9),
            acting_user: FileUser { user: 0, group: 0 },
            follow_symlinks: true,
            user: Some(2),
            group: None,
        })),
        BrokerOperation::File(FileRequest::Unlink(UnlinkFileRequest {
            dir: PathAnchor::Object(handle),
            path: sequence(8, 9),
            user: FileUser { user: 2, group: 3 },
        })),
        BrokerOperation::File(FileRequest::CreateNode {
            dir: PathAnchor::Object(handle),
            path: sequence(9, 9),
            user: FileUser { user: 2, group: 3 },
            mode: FileMode::from_bits(0o750).unwrap(),
            file_type: FileType::Directory,
        }),
        BrokerOperation::File(FileRequest::CreateNode {
            dir: PathAnchor::Object(handle),
            path: sequence(9, 9),
            user: FileUser { user: 2, group: 3 },
            mode: FileMode::from_bits(0o640).unwrap(),
            file_type: FileType::Fifo,
        }),
        BrokerOperation::File(FileRequest::CreateNode {
            dir: PathAnchor::None,
            path: sequence(9, 9),
            user: FileUser { user: 2, group: 3 },
            mode: FileMode::from_bits(0o600).unwrap(),
            file_type: FileType::RegularFile,
        }),
        BrokerOperation::File(FileRequest::Rmdir(RmdirFileRequest {
            dir: PathAnchor::Object(handle),
            path: sequence(10, 9),
            user: FileUser { user: 2, group: 3 },
        })),
        BrokerOperation::File(FileRequest::Rename(RenameFileRequest {
            old_dir: PathAnchor::Fd {
                io: IoTarget::Thread(ThreadId(32)),
                fd: GuestFd(7)
            },
            new_dir: PathAnchor::Fd {
                io: IoTarget::PendingChild(ProcessId(77)),
                fd: GuestFd(8)
            },
            paths: largest_sequence,
            old_path_length: 3,
            user: FileUser { user: 2, group: 3 },
        })),
        BrokerOperation::File(FileRequest::Symlink(SymlinkFileRequest {
            dir: PathAnchor::Object(handle),
            buffer: sequence(6, 9),
            path_length: 3,
            user: FileUser { user: 2, group: 3 },
        })),
        BrokerOperation::File(FileRequest::ReadLink(ReadLinkFileRequest {
            dir: PathAnchor::Object(handle),
            buffer: sequence(11, 256),
            path_length: 9,
            user: FileUser { user: 2, group: 3 },
        })),
        BrokerOperation::File(FileRequest::FdPath(FdPathRequest {
            fd: GuestFd(3),
            directory: true,
            buffer: sequence(13, 256),
        })),
        fd(FdOperation::File {
            fd: GuestFd(7),
            operation: FdFileOperation::MapShared {
                end: 3 << 32 | 0x1000,
                write: true
            }
        }),
        BrokerOperation::File(FileRequest::Mount(MountFileRequest {
            paths: sequence(14, 9),
            source_path_length: 0,
            operation: MountOperation::InMem,
            user: FileUser { user: 2, group: 3 },
        })),
        BrokerOperation::File(FileRequest::Mount(MountFileRequest {
            paths: sequence(14, 9),
            source_path_length: 5,
            operation: MountOperation::Bind,
            user: FileUser::ROOT,
        })),
        BrokerOperation::File(FileRequest::Mount(MountFileRequest {
            paths: sequence(14, 9),
            source_path_length: 5,
            operation: MountOperation::Move,
            user: FileUser::ROOT,
        })),
        BrokerOperation::File(FileRequest::Chdir {
            io: IoTarget::PendingChild(ProcessId(77)),
            dir: PathAnchor::Cwd(IoTarget::PendingChild(ProcessId(77))),
            path: sequence(14, 9),
            user: FileUser::ROOT,
        }),
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::File {
                fd: GuestFd(7),
                operation: crate::fd::FdFileOperation::Chdir(FileUser::ROOT)
            },
        }),
        BrokerOperation::File(FileRequest::GetCwd {
            io: IoTarget::Caller,
            buffer: sequence(14, 256)
        }),
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::PendingChild(ProcessId(77)),
            operation: FdOperation::Stat {
                target: FileTarget::Cwd,
                expected: None
            },
        }),
        fd(FdOperation::FileAttribute {
            target: FileTarget::Cwd,
            operation: FileAttributeOperation::SetTimes {
                user: FileUser::ROOT,
                times: SetFileTimes {
                    access: FileTimeUpdate::Omit,
                    modify: FileTimeUpdate::Now
                },
            },
        }),
        BrokerOperation::File(FileRequest::SetPathTimes {
            dir: PathAnchor::Fd {
                io: IoTarget::PendingChild(ProcessId(77)),
                fd: GuestFd(3)
            },
            path: sequence(14, 42),
            user: FileUser::ROOT,
            follow: false,
        }),
        BrokerOperation::File(FileRequest::SetProcessExecutable {
            handle,
            close_on_exec: true,
            io: IoTarget::Thread(ThreadId(32)),
        }),
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::PendingChild(ProcessId(77)),
            operation: FdOperation::FileAttribute {
                target: FileTarget::Cwd,
                operation: FileAttributeOperation::Chown {
                    user: FileUser {
                        user: 1000,
                        group: 1001
                    },
                    owner: Some(23),
                    group: None,
                    allow_path: true,
                },
            },
        }),
        fd(FdOperation::CloseRange {
            first: GuestFd(3),
            last: GuestFd(u32::MAX),
            cloexec: true,
            unshare: true
        }),
        BrokerOperation::Thread(ThreadRequest::Create {
            creator: thread_id(3),
            io: CloneIo {
                source: IoTarget::Thread(ThreadId(32)),
                share_fs: true,
                share_files: false
            }
        }),
        BrokerOperation::Thread(ThreadRequest::Exit(thread_id(u32::MAX))),
        BrokerOperation::Thread(ThreadRequest::TakeOverInitial(thread_id(4))),
        BrokerOperation::Credential(CredentialRequest::Read(ReadCredentialRequest {
            holder: CredentialRef::Thread(thread_id(5)),
            buffer: sequence(2, 9),
        })),
        BrokerOperation::Credential(CredentialRequest::Commit(CommitCredentialRequest {
            holder: CredentialRef::PendingChild(process_id(6)),
            version: CredentialVersion(u64::MAX),
            scope: CommitScope::Shared,
            length: 7,
            buffer: sequence(3, 11),
        })),
        BrokerOperation::Process(ProcessRequest::AllocateChild(AllocateChildRequest {
            creator: thread_id(1),
            new_pid_namespace: None,
            sibling: false,
            inherit_segment_attachments: true,
            vfork: false,
            io: CloneIo::SHARE,
        })),
        BrokerOperation::Process(ProcessRequest::AllocateChild(AllocateChildRequest {
            creator: thread_id(2),
            new_pid_namespace: Some(PidNamespaceOptions::new(true, false)),
            sibling: true,
            inherit_segment_attachments: false,
            vfork: true,
            io: CloneIo::default(),
        })),
        BrokerOperation::Process(ProcessRequest::AllocateChild(AllocateChildRequest {
            creator: thread_id(u32::MAX),
            new_pid_namespace: Some(PidNamespaceOptions::new(false, true)),
            sibling: false,
            inherit_segment_attachments: false,
            vfork: false,
            io: CloneIo::default(),
        })),
        BrokerOperation::Process(ProcessRequest::CreateNamespaces(CreateNamespacesRequest {
            process_id: process_id(7),
            children_pid_namespace: Some(PidNamespaceOptions::new(true, true)),
            new_segment_namespace: false,
            copy_host_names: false,
            copy_mount_view: true,
            ..CreateNamespacesRequest::default()
        })),
        BrokerOperation::Process(ProcessRequest::CreateNamespaces(CreateNamespacesRequest {
            process_id: process_id(u32::MAX),
            children_pid_namespace: Some(PidNamespaceOptions::new(true, false)),
            new_segment_namespace: true,
            copy_host_names: true,
            copy_mount_view: false,
            unshare_files: true,
            ..CreateNamespacesRequest::default()
        })),
        BrokerOperation::Process(ProcessRequest::CreateNamespaces(CreateNamespacesRequest {
            process_id: process_id(1),
            children_pid_namespace: None,
            new_segment_namespace: false,
            copy_host_names: true,
            copy_mount_view: true,
            unshare_fs: true,
            ..CreateNamespacesRequest::default()
        })),
        fd(FdOperation::PidfdJoin {
            fd: GuestFd(3),
            children_pid_namespace: true,
            mount_view: false
        }),
        fd(FdOperation::PidfdSignal {
            fd: GuestFd(3),
            signal: 15
        }),
        fd(FdOperation::PidfdWait {
            target: PidfdWaitTarget::Number(GuestFd(3)),
            nohang: false,
            mode: ChildWaitMode::Peek
        }),
        fd(FdOperation::PidfdWait {
            target: PidfdWaitTarget::Retry(u64::MAX),
            nohang: true,
            mode: ChildWaitMode::Collect
        }),
        BrokerOperation::Process(ProcessRequest::DuplicateObjectsToChild(
            DuplicateObjectsToChildRequest {
                child_process_id: process_id(u32::MAX),
                handles: largest_sequence,
            }
        )),
        BrokerOperation::Process(ProcessRequest::WriteChildMemory(WriteChildMemoryRequest {
            child_process_id: process_id(u32::MAX),
            offset: u64::MAX,
            data: largest_sequence,
        })),
        BrokerOperation::Process(ProcessRequest::StartChild(StartChildProcessRequest {
            child_process_id: process_id(u32::MAX),
            startup: ProcessStartupDescriptor {
                buffer: largest_sequence
            },
        })),
        BrokerOperation::Process(ProcessRequest::StartChildWithExistingRunner(
            StartChildWithExistingRunnerRequest {
                child_process_id: process_id(u32::MAX),
                runner_descriptor_length: u32::MAX,
                data: largest_sequence,
            }
        )),
        BrokerOperation::Process(ProcessRequest::ExitChild(ExitChildProcessRequest {
            child_process_id: process_id(u32::MAX),
            exit_status: ProcessExitStatus::Exited { code: u32::MAX },
        })),
        BrokerOperation::Process(ProcessRequest::ExitChild(ExitChildProcessRequest {
            child_process_id: process_id(1),
            exit_status: ProcessExitStatus::Signaled { signal: 9 },
        })),
        BrokerOperation::Process(ProcessRequest::ExitChild(ExitChildProcessRequest {
            child_process_id: process_id(1),
            exit_status: ProcessExitStatus::Unknown,
        })),
        BrokerOperation::Process(ProcessRequest::CancelChild(process_id(u32::MAX))),
        BrokerOperation::Process(ProcessRequest::ReportExitStatus(
            ProcessExitStatus::Exited { code: u32::MAX }
        )),
        BrokerOperation::Process(ProcessRequest::ReportExitStatus(
            ProcessExitStatus::Signaled { signal: 6 }
        )),
        BrokerOperation::Process(ProcessRequest::ReportExitStatus(ProcessExitStatus::Unknown)),
        BrokerOperation::Process(ProcessRequest::SetChildExitRetention(false)),
        BrokerOperation::Process(ProcessRequest::SetChildExitRetention(true)),
        BrokerOperation::Process(ProcessRequest::SetOrphanAdoption(false)),
        BrokerOperation::Process(ProcessRequest::SetOrphanAdoption(true)),
        BrokerOperation::Process(ProcessRequest::WaitChild {
            selector: ChildSelector::Any,
            mode: ChildWaitMode::Peek,
        }),
        BrokerOperation::Process(ProcessRequest::WaitChild {
            selector: ChildSelector::Process(process_id(u32::MAX)),
            mode: ChildWaitMode::Collect,
        }),
        BrokerOperation::Process(ProcessRequest::WaitChild {
            selector: ChildSelector::ProcessGroup(ProcessGroupId(7)),
            mode: ChildWaitMode::Collect,
        }),
        BrokerOperation::Process(ProcessRequest::GetInfo(process_id(u32::MAX))),
        BrokerOperation::Process(ProcessRequest::GetThreadInfo(thread_id(u32::MAX))),
        BrokerOperation::Process(ProcessRequest::CreateChildConnection(process_id(u32::MAX))),
        BrokerOperation::Process(ProcessRequest::GetChildrenCpuTime),
        BrokerOperation::Process(ProcessRequest::GetResourceLimit(GetResourceLimitRequest {
            process_id: process_id(u32::MAX),
            resource: ResourceKind::CpuTime,
        })),
        BrokerOperation::Process(ProcessRequest::GetResourceLimit(GetResourceLimitRequest {
            process_id: process_id(1),
            resource: ResourceKind::Tasks,
        })),
        BrokerOperation::Process(ProcessRequest::SetResourceLimit(SetResourceLimitRequest {
            process_id: process_id(u32::MAX),
            resource: ResourceKind::CpuTime,
            limit: ResourceLimit::UNLIMITED,
        })),
        BrokerOperation::Process(ProcessRequest::SetResourceLimit(SetResourceLimitRequest {
            process_id: process_id(1),
            resource: ResourceKind::Tasks,
            limit: ResourceLimit::new(0, 7).unwrap(),
        })),
        BrokerOperation::Process(ProcessRequest::GetHostNames(GetHostNamesRequest {
            process_id: process_id(u32::MAX),
            buffer: largest_sequence,
        })),
        BrokerOperation::Process(ProcessRequest::SetHostName(SetHostNameRequest {
            process_id: process_id(u32::MAX),
            kind: HostNameKind::Host,
            name: largest_sequence,
        })),
        BrokerOperation::Process(ProcessRequest::SetHostName(SetHostNameRequest {
            process_id: process_id(1),
            kind: HostNameKind::Domain,
            name: sequence(0, 0),
        })),
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::PendingChild(process_id(u32::MAX)),
            operation: FdOperation::Socket {
                socket: SocketTarget::Retry(u64::MAX),
                operation: FdSocketOperation::Bind {
                    address: FdSocketAddress::Unix(largest_sequence),
                    user: FileUser {
                        user: 1000,
                        group: u32::MAX
                    },
                    mode: FileMode::from_bits(0o755).unwrap(),
                },
            },
        }),
        fd(FdOperation::Socket {
            socket: SocketTarget::Number(GuestFd(u32::MAX)),
            operation: FdSocketOperation::Send {
                buffer: SocketBuffer::new(sequence(0, 2048)).unwrap(),
                send: SocketSend {
                    fds: 253,
                    destination: SocketDestination::Unix(109),
                    nonblocking: true,
                    more: true,
                    valid: 99,
                    ..SocketSend::default()
                },
            },
        }),
        fd(FdOperation::Socket {
            socket: SocketTarget::Number(GuestFd(u32::MAX)),
            operation: FdSocketOperation::Receive {
                buffer: SocketBuffer::new(sequence(0, 2048)).unwrap(),
                receive: SocketReceive {
                    capacity: 256,
                    writable: 200,
                    options: ReceiveOptions {
                        peek: true,
                        source: true,
                        nonblocking: true,
                        cloexec: true,
                        max_fds: 253
                    },
                    ..SocketReceive::default()
                },
            },
        }),
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Create {
                object: FdCreate::UnixPair(CreateUnixSocketRequest {
                    socket_type: SocketType::SeqPacket,
                    flags: FileOpenFlags::NONE
                }),
                cloexec: true,
            },
        }),
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::PendingChild(process_id(u32::MAX)),
            operation: FdOperation::Create {
                object: FdCreate::Open(OpenFileRequest {
                    dir: PathAnchor::Object(handle),
                    path: largest_sequence,
                    user: FileUser { user: 1, group: 2 },
                    access: FileAccessMode::ReadOnly,
                    flags: FileOpenFlags::NONE,
                    mode: FileMode::empty(),
                }),
                cloexec: true,
            },
        }),
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Duplicate {
                fd: GuestFd(3),
                target: DupTarget::Exact {
                    number: GuestFd(900),
                    distinct: true
                },
                cloexec: false
            },
        }),
        BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Exec,
        }),
        fd(FdOperation::Create {
            object: FdCreate::Inet(CreateSocketRequest {
                address_family: AddressFamily::Ipv4,
                socket_type: SocketType::Stream,
                protocol: IpProtocol::Tcp,
                flags: FileOpenFlags::NONE
            }),
            cloexec: true,
        }),
    ];
    let address = FdSocketAddress::Inet(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080));
    let socket_operations = [
        FdSocketOperation::Bind {
            address,
            user: FileUser::ROOT,
            mode: FileMode::empty(),
        },
        FdSocketOperation::Listen(16),
        FdSocketOperation::Connect {
            address: Some(address),
            user: FileUser::ROOT,
            restart: false,
        },
        FdSocketOperation::Name {
            peer: true,
            buffer: sequence(0, 64),
        },
        FdSocketOperation::Shutdown(ShutdownMode::Both),
        FdSocketOperation::GetOption(FdSocketQuery::Value(SocketOptionName::ReceiveTimeout)),
        FdSocketOperation::SetOption(FdSocketSetting::Value(SocketOptionValue::NoDelay(true))),
        FdSocketOperation::SetOption(FdSocketSetting::ReceiveErrors(true)),
        FdSocketOperation::Accept {
            name: Some(sequence(0, 64)),
            flags: FileOpenFlags::NONBLOCKING,
            cloexec: true,
        },
    ]
    .map(|operation| {
        fd(FdOperation::Socket {
            socket: SocketTarget::Number(GuestFd(3)),
            operation,
        })
    });
    let mut maximum_encoded_size = 0;

    // The host reserves the shared buffer a credential request names for the request's duration.
    let credential_buffers: Vec<_> = operations
        .iter()
        .filter(|operation| matches!(operation, BrokerOperation::Credential(_)))
        .map(BrokerOperation::shared_buffer)
        .collect();
    assert_eq!(
        credential_buffers,
        [Some(sequence(2, 9)), Some(sequence(3, 11))]
    );

    for operation in operations.into_iter().chain(socket_operations) {
        let request = BrokerRequest {
            request_id: TEST_REQUEST_ID,
            operation,
        };
        let encoded = encode_request(&request);
        maximum_encoded_size = maximum_encoded_size.max(encoded.len());
        assert!(encoded.len() <= MAX_ENCODED_ACTIVE_MESSAGE_SIZE);
        assert_eq!(decode_request(&encoded).unwrap(), request);
        // Every active frame must be reported as a phase violation during
        // the handshake, not as an unknown tag: only the former is turned
        // into a clean protocol-violation shutdown by the transport.
        assert_eq!(
            decode_handshake_request(&encoded),
            Err(WireError::WrongMessagePhase)
        );
    }
    assert_eq!(maximum_encoded_size, MAX_ENCODED_ACTIVE_MESSAGE_SIZE);
}

#[test]
fn flag_bits_round_trip_unmasked() {
    let unsupported = 0x8000_0001;
    assert!(SendFlags(unsupported).has_unsupported_bits());
    assert!(ReceiveFlags(unsupported).has_unsupported_bits());
    // No send flag exists yet, so every bit is unsupported there.
    assert!(SendFlags(ReceiveFlags::PEEK.0).has_unsupported_bits());
    assert!(!SendFlags::NONE.has_unsupported_bits());
    assert!(!ReceiveFlags::PEEK.has_unsupported_bits());
    assert!(ReceiveFlags::PEEK.contains(ReceiveFlags::PEEK));
    assert!(!ReceiveFlags::NONE.contains(ReceiveFlags::PEEK));
    assert!(ReceiveFromFlags(unsupported).has_unsupported_bits());
    assert!(!ReceiveFromFlags::PEEK.has_unsupported_bits());
    assert!(ReceiveFromFlags::PEEK.contains(ReceiveFromFlags::PEEK));
}

#[test]
fn socket_error_codec_round_trips_all_variants() {
    for error in [
        SocketError::ConnectionRefused,
        SocketError::ConnectionReset,
        SocketError::ConnectionAborted,
        SocketError::NetworkUnreachable,
        SocketError::HostUnreachable,
        SocketError::TimedOut,
        SocketError::AddressInUse,
        SocketError::AddressNotAvailable,
        SocketError::PolicyDenied,
        SocketError::Other,
        SocketError::NotConnected,
        SocketError::InvalidArgument,
        SocketError::AlreadyConnected,
        SocketError::AlreadyInProgress,
        SocketError::Shutdown,
        SocketError::DestinationAddressRequired,
        SocketError::Listening,
        SocketError::ResourceExhausted,
        SocketError::UnsupportedOperation,
    ] {
        for fd_response in [
            FdResponse::SocketFailed(error),
            FdResponse::SocketError(Some(error)),
        ] {
            let response = BrokerResponse {
                request_id: TEST_REQUEST_ID,
                result: BrokerResult::Fd(fd_response),
            };
            assert_eq!(
                decode_response(&encode_response(&response)).unwrap(),
                response
            );
        }
    }
}

#[test]
fn file_lock_wire_values_are_stable_and_round_trip() {
    for operation in [
        FileLockOperation::Shared,
        FileLockOperation::Exclusive,
        FileLockOperation::Unlock,
    ] {
        let request = BrokerRequest {
            request_id: TEST_REQUEST_ID,
            operation: BrokerOperation::Fd(FdRequest {
                io: IoTarget::Caller,
                operation: FdOperation::File {
                    fd: GuestFd(7),
                    operation: FdFileOperation::Lock {
                        expected: Some(ObjectHandle(13)),
                        wait: true,
                        operation,
                    },
                },
            }),
        };
        assert_eq!(request.operation.shared_buffer(), None);
        let encoded = encode_request(&request);
        assert_eq!(decode_request(&encoded).unwrap(), request);
        for length in 0..encoded.len() {
            assert_eq!(
                decode_request(&encoded[..length]),
                Err(WireError::TruncatedFrame)
            );
        }
    }
    let response = BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Fd(FdResponse::Done),
    };
    let encoded = encode_response(&response);
    assert_eq!(decode_response(&encoded).unwrap(), response);
}

#[test]
fn file_lock_wire_rejects_invalid_operations() {
    let mut encoded = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::File {
                fd: GuestFd(7),
                operation: FdFileOperation::Lock {
                    expected: Some(ObjectHandle(13)),
                    wait: true,
                    operation: FileLockOperation::Shared,
                },
            },
        }),
    });
    for raw in 3..=u8::MAX {
        *encoded.last_mut().unwrap() = raw;
        assert_eq!(decode_request(&encoded), Err(WireError::InvalidTag));
    }
}

#[test]
fn file_error_wire_values_are_stable_and_round_trip() {
    for (error, raw) in [
        (FileError::AccessNotAllowed, 0),
        (FileError::NoWritePermissions, 1),
        (FileError::ReadOnlyFs, 2),
        (FileError::AlreadyExists, 3),
        (FileError::Io, 4),
        (FileError::NoSuchFileOrDirectory, 5),
        (FileError::NoSearchPermissions, 6),
        (FileError::InvalidPathname, 7),
        (FileError::MissingComponent, 8),
        (FileError::ComponentNotDirectory, 9),
        (FileError::NotFile, 10),
        (FileError::NotForReading, 11),
        (FileError::NotForWriting, 12),
        (FileError::InvalidOffset, 13),
        (FileError::NonSeekable, 14),
        (FileError::IsDirectory, 15),
        (FileError::IsTerminalDevice, 16),
        (FileError::NotOwner, 17),
        (FileError::NotDirectory, 18),
        (FileError::Busy, 19),
        (FileError::NotEmpty, 20),
        (FileError::PathOnly, 21),
        (FileError::NotTerminal, 22),
        (FileError::InvalidTerminalControl, 23),
        (FileError::TooManySymlinks, 24),
        (FileError::NoSuchDevice, 25),
        (FileError::NoSpace, 26),
        (FileError::QuotaExceeded, 31),
        (FileError::Interrupted, 32),
        (FileError::NotSyncable, 33),
        (FileError::SizeLimitExceeded, 34),
        (FileError::PeerClosed, 35),
    ] {
        let response = BrokerResponse {
            request_id: TEST_REQUEST_ID,
            result: BrokerResult::File(FileResponse::Failed(error)),
        };
        let encoded = encode_response(&response);
        assert_eq!(encoded.last(), Some(&raw));
        assert_eq!(decode_response(&encoded).unwrap(), response);
    }
}

#[test]
fn request_codec_round_trips_identifier_bounds() {
    for request_id in [RequestId(0), RequestId(u64::MAX)] {
        let request = BrokerRequest {
            request_id,
            operation: BrokerOperation::CloseObject(ObjectHandle(13)),
        };
        assert_eq!(decode_request(&encode_request(&request)).unwrap(), request);
    }
    for thread_id in [ThreadId(0), ThreadId(u32::MAX)] {
        let request = BrokerRequest {
            request_id: TEST_REQUEST_ID,
            operation: BrokerOperation::Thread(ThreadRequest::Exit(thread_id)),
        };
        assert_eq!(decode_request(&encode_request(&request)).unwrap(), request);
    }
}

#[test]
fn handshake_response_codec_round_trips_all_variants() {
    let responses = [
        BrokerHandshakeResponse::Negotiated {
            broker_protocol_version: ProtocolVersion(1),
            process_id: process_id(1),
            initial_thread_id: thread_id(2),
            presentation: sequence(1, 2),
            startup: None,
        },
        BrokerHandshakeResponse::Negotiated {
            broker_protocol_version: ProtocolVersion(1),
            process_id: process_id(7),
            initial_thread_id: thread_id(8),
            presentation: sequence(1, 8),
            startup: Some(ProcessStartupDescriptor {
                buffer: sequence(0, 37),
            }),
        },
        BrokerHandshakeResponse::VersionMismatch {
            broker_protocol_version: ProtocolVersion(1),
        },
        BrokerHandshakeResponse::Error(ErrorCode::PolicyDenied),
        BrokerHandshakeResponse::Error(ErrorCode::Internal),
    ];

    for response in responses {
        assert_eq!(
            decode_handshake_response(&encode_handshake_response(&response)).unwrap(),
            response
        );
    }
}

#[test]
fn response_codec_round_trips_all_variants() {
    let handle = ObjectHandle(13);
    let key = KeyId::new(7).unwrap();
    let results = alloc::vec![
        BrokerResult::Key(KeyResponse::Found(key)),
        BrokerResult::Key(KeyResponse::Added(key)),
        BrokerResult::Key(KeyResponse::Info(KeyInfo {
            key_type: KeyType::Asymmetric,
            size: 0,
            endorsement_overhead: 200,
        })),
        BrokerResult::Key(KeyResponse::Computed(32)),
        BrokerResult::Key(KeyResponse::Read(32)),
        BrokerResult::Key(KeyResponse::Unlinked),
        BrokerResult::Key(KeyResponse::Cleared),
        BrokerResult::Key(KeyResponse::KeyringId(key)),
        BrokerResult::Key(KeyResponse::JoinedSessionKeyring(key)),
        BrokerResult::Key(KeyResponse::Failed(KeyError::ShortBuffer(u32::MAX))),
        BrokerResult::Segment(SegmentResponse::Get(SegmentId(53))),
        BrokerResult::Segment(SegmentResponse::Status(SegmentStatus {
            key: -11,
            size: 271,
            mode: 0o640,
            creator_pid: 28,
            last_pid: 9,
            attachments: 42,
            change_time: 8,
            attach_time: 17,
            detach_time: 4,
            removed: true,
        })),
        BrokerResult::Segment(SegmentResponse::Set),
        BrokerResult::Segment(SegmentResponse::Remove),
        BrokerResult::Segment(SegmentResponse::Attach(AttachedSegment {
            mapping: MapFileResponse {
                memory: SharedMemoryId(1234),
                token: 56,
                writable: false
            },
            size: 751
        })),
        BrokerResult::Segment(SegmentResponse::Release),
        BrokerResult::Segment(SegmentResponse::Failed(SegmentError::AccessDenied)),
        BrokerResult::Segment(SegmentResponse::Failed(SegmentError::Io)),
        BrokerResult::Segment(SegmentResponse::Info(SegmentInfo {
            segments: 3,
            bytes: 12288,
            highest_slot: Some(7),
            max_segment_size: u64::MAX,
            max_segments: 256,
            max_total_bytes: 1 << 30,
        })),
        BrokerResult::Segment(SegmentResponse::Info(SegmentInfo {
            segments: 0,
            bytes: 0,
            highest_slot: None,
            max_segment_size: 1,
            max_segments: 1,
            max_total_bytes: 0,
        })),
        BrokerResult::Segment(SegmentResponse::SlotStatus(SegmentSlotStatus {
            id: SegmentId(19),
            status: SegmentStatus {
                key: 0,
                size: 1,
                mode: 0o700,
                creator_pid: 0,
                last_pid: 0,
                attachments: 0,
                change_time: 0,
                attach_time: 0,
                detach_time: 0,
                removed: false,
            },
        })),
        BrokerResult::Thread(ThreadResponse::Create(thread_id(17))),
        BrokerResult::Thread(ThreadResponse::Exit),
        BrokerResult::Thread(ThreadResponse::TakeOverInitial),
        BrokerResult::Credential(CredentialResponse::Read(CredentialSnapshot {
            version: CredentialVersion(1),
            length: 300,
        })),
        BrokerResult::Credential(CredentialResponse::Committed(CredentialVersion(2))),
        BrokerResult::Credential(CredentialResponse::Conflict(CredentialSnapshot {
            version: CredentialVersion(3),
            length: MAX_CREDENTIAL_SIZE,
        })),
        BrokerResult::Credential(CredentialResponse::Refused(SecurityError::NotRestriction)),
        BrokerResult::ObjectClosed,
        BrokerResult::Readiness(ReadinessFlags::READ),
        BrokerResult::Readiness(ReadinessFlags::WRITE),
        BrokerResult::Fd(FdResponse::Closed {
            retired: Some(handle)
        }),
        BrokerResult::Fd(FdResponse::FileRead {
            count: 32,
            object: handle,
            more: false,
            size: Some(4096)
        }),
        BrokerResult::Fd(FdResponse::ReadableBytes(16)),
        BrokerResult::Fd(FdResponse::Duplicated {
            fd: GuestFd(3),
            retired: None
        }),
        BrokerResult::Fd(FdResponse::Timer(TimerSpec {
            value_ns: 5,
            interval_ns: u64::MAX
        })),
        BrokerResult::Fd(FdResponse::SignalMask {
            mask: u64::MAX,
            retry: Some(u64::MAX),
        }),
        BrokerResult::Fd(FdResponse::Io(8)),
        BrokerResult::Fd(FdResponse::OpenPending(ObjectHandle(3))),
        BrokerResult::Fd(FdResponse::WouldBlock {
            object: handle,
            retry: u64::MAX,
            transferred: 16
        }),
        BrokerResult::Fd(FdResponse::Continue {
            retry: u64::MAX,
            transferred: SHARED_BUFFER_SLOT_SIZE
        }),
        BrokerResult::Fd(FdResponse::Done),
        BrokerResult::Fd(FdResponse::Status(FileStatusFlags {
            access: FileAccessMode::ReadWrite,
            flags: FileOpenFlags::NONBLOCKING,
        })),
        BrokerResult::Fd(FdResponse::Stat(FileStatus {
            file_type: FileType::AnonymousInode,
            mode: FileMode::RUSR | FileMode::WUSR,
            size: 0,
            owner: FileUser::ROOT,
            node_info: FileNodeInfo {
                dev: 0,
                ino: 0,
                rdev: None
            },
            link_count: 1,
            blksize: 4096,
            times: None,
        })),
        BrokerResult::Fd(FdResponse::Polled(u32::MAX)),
        BrokerResult::Fd(FdResponse::SocketWouldBlock {
            object: handle,
            retry: u64::MAX,
            timeout: Some(Duration::new(u64::MAX, 999_999_999)),
            interest: ReadinessFlags::READ | ReadinessFlags::WRITE,
        }),
        BrokerResult::Fd(FdResponse::UnixReceived {
            received: 1,
            length: u32::MAX,
            source_length: 109,
            fds: 253,
            truncated: true
        }),
        BrokerResult::Fd(FdResponse::UnixFailed(UnixSocketError::TooManyReferences)),
        BrokerResult::Fd(FdResponse::UnixOption(SocketOptionValue::ReceiveTimeout(
            None
        ))),
        BrokerResult::Fd(FdResponse::UnixName(109)),
        BrokerResult::ReadClocks(ReadClocksResponse {
            monotonic: Duration::new(1, 2),
            realtime: Duration::new(u64::MAX, 999_999_999),
        }),
        BrokerResult::SharedFutex(SharedFutexResponse::IssueMemoryId(IssueMemoryIdResponse {
            memory: SharedMemoryId(u128::MAX - 1)
        })),
        BrokerResult::SharedFutex(SharedFutexResponse::CreateWaiter(
            CreateFutexWaiterResponse { handle }
        )),
        BrokerResult::SharedFutex(SharedFutexResponse::Arm),
        BrokerResult::SharedFutex(SharedFutexResponse::Wake(FutexWakeResponse {
            woken: u32::MAX
        })),
        BrokerResult::SharedFutex(SharedFutexResponse::Disarm(FutexDisarmResponse {
            woken: true
        })),
        BrokerResult::SharedFutex(SharedFutexResponse::Disarm(FutexDisarmResponse {
            woken: false
        })),
        BrokerResult::Fd(FdResponse::EpollCtlFailed(
            ReadinessQueueError::AlreadyRegistered
        )),
        BrokerResult::Fd(FdResponse::EpollCtlFailed(
            ReadinessQueueError::NotRegistered
        )),
        BrokerResult::Fd(FdResponse::EpollReady {
            object: handle,
            count: u32::MAX
        }),
        BrokerResult::Signal(SignalResponse::Open(OpenSignalsResponse { handle })),
        BrokerResult::Signal(SignalResponse::Sent),
        BrokerResult::Signal(SignalResponse::Take(SignalEvent::Signal(PendingSignal {
            thread: None,
            signal: 64,
            sender: process_id(u32::MAX)
        }))),
        BrokerResult::Signal(SignalResponse::Take(SignalEvent::Signal(PendingSignal {
            thread: Some(ThreadId(u32::MAX)),
            signal: 33,
            sender: process_id(1)
        }))),
        BrokerResult::Signal(SignalResponse::Take(SignalEvent::ChildExited(ChildExit {
            process_id: process_id(u32::MAX),
            exit_status: ProcessExitStatus::Signaled { signal: 9 },
            cpu_time: CpuTime {
                user: Duration::new(u64::MAX, 999_999_999),
                system: Duration::new(u64::MAX, 999_999_999)
            },
            children_cpu_time: CpuTime {
                user: Duration::new(1, 2),
                system: Duration::new(3, 4)
            },
        }))),
        BrokerResult::Signal(SignalResponse::Take(SignalEvent::ChildRemoved)),
        BrokerResult::Signal(SignalResponse::Take(SignalEvent::Terminal(
            crate::terminal::TerminalEvents::INTERRUPT
        ))),
        BrokerResult::Signal(SignalResponse::Take(SignalEvent::Terminal(
            crate::terminal::TerminalEvents::all()
        ))),
        BrokerResult::ProcessGroup(ProcessGroupResponse::Set),
        BrokerResult::ProcessGroup(ProcessGroupResponse::CreateSession),
        BrokerResult::ProcessGroup(ProcessGroupResponse::GetForegroundGroup(
            ProcessGroupMembership {
                process_group: ProcessGroupId(3),
                session: SessionId(u32::MAX)
            }
        )),
        BrokerResult::ProcessGroup(ProcessGroupResponse::SetForegroundGroup),
        BrokerResult::ProcessGroup(ProcessGroupResponse::SetControllingTerminal),
        BrokerResult::ProcessGroup(ProcessGroupResponse::Failed(
            ProcessGroupError::NotControllingTerminal
        )),
        BrokerResult::ProcessGroup(ProcessGroupResponse::Failed(
            ProcessGroupError::NoSuchProcessGroup
        )),
        BrokerResult::ProcessGroup(ProcessGroupResponse::Failed(
            ProcessGroupError::NotInSession
        )),
        BrokerResult::Fd(FdResponse::Stat(FileStatus {
            file_type: FileType::Fifo,
            mode: FileMode::RUSR,
            size: 0,
            owner: FileUser::ROOT,
            node_info: FileNodeInfo {
                dev: 0,
                ino: 0,
                rdev: None
            },
            link_count: 1,
            blksize: 4096,
            times: None,
        })),
        BrokerResult::Fd(FdResponse::InetWouldBlock {
            object: handle,
            retry: u64::MAX,
            timeout: Some(core::time::Duration::new(3, 5000)),
            already_connecting: true,
        }),
        BrokerResult::Fd(FdResponse::InetName(Some(SocketAddrV4::new(
            Ipv4Addr::LOCALHOST,
            80
        )))),
        BrokerResult::Fd(FdResponse::InetOption(SocketOptionValue::NoDelay(true))),
        BrokerResult::Fd(FdResponse::InetReceiveErrors(true)),
        BrokerResult::Fd(FdResponse::InetDatagram(ReceiveFromSocketResponse {
            received: 60,
            datagram_length: 90,
            source_address: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53),
        })),
        BrokerResult::RandomFilled,
        BrokerResult::File(FileResponse::Open(OpenFileResponse { handle })),
        BrokerResult::File(FileResponse::Read(ReadFileResponse { read: 11 })),
        BrokerResult::File(FileResponse::Write(WriteFileResponse { written: 17 })),
        BrokerResult::File(FileResponse::Seek(SeekFileResponse { offset: 19 })),
        BrokerResult::Fd(FdResponse::Directory(ReadDirectoryResponse {
            length: 23,
            first_index: 28,
            next_index: Some(29)
        })),
        BrokerResult::File(FileResponse::PathStatus(FileStatus {
            file_type: FileType::CharacterDevice,
            mode: FileMode::from_bits(0o620).unwrap(),
            size: u64::MAX,
            owner: FileUser {
                user: u32::MAX,
                group: u32::MAX
            },
            node_info: FileNodeInfo {
                dev: u64::MAX,
                ino: u64::MAX,
                rdev: Some(NonZeroU64::MAX)
            },
            link_count: u64::MAX,
            blksize: u64::MAX,
            times: Some(FileTimestamps {
                accessed: FileTimestamp {
                    seconds: i64::MIN,
                    nanoseconds: 0
                },
                modified: FileTimestamp {
                    seconds: -1,
                    nanoseconds: 999_999_999
                },
                changed: FileTimestamp {
                    seconds: i64::MAX,
                    nanoseconds: 1
                },
            }),
        })),
        BrokerResult::File(FileResponse::HandleStatus(FileStatus {
            file_type: FileType::CharacterDevice,
            mode: FileMode::from_bits(0o620).unwrap(),
            size: u64::MAX,
            owner: FileUser {
                user: u32::MAX,
                group: u32::MAX
            },
            node_info: FileNodeInfo {
                dev: u64::MAX,
                ino: u64::MAX,
                rdev: Some(NonZeroU64::MAX)
            },
            link_count: 1,
            blksize: u64::MAX,
            times: None,
        })),
        BrokerResult::File(FileResponse::SetTimes),
        BrokerResult::Fd(FdResponse::Terminal(
            crate::terminal::TerminalResponse::Settings(
                crate::terminal::TerminalSettings::default()
            )
        )),
        BrokerResult::File(FileResponse::Chmod),
        BrokerResult::File(FileResponse::Chown),
        BrokerResult::File(FileResponse::Unlink),
        BrokerResult::File(FileResponse::CreateNode),
        BrokerResult::File(FileResponse::Mount),
        BrokerResult::File(FileResponse::Chdir),
        BrokerResult::File(FileResponse::GetCwd(FilePathResponse { length: 1 })),
        BrokerResult::File(FileResponse::Rmdir),
        BrokerResult::File(FileResponse::ReadLink(FilePathResponse { length: 31 })),
        BrokerResult::File(FileResponse::FdPath(Some(FilePathResponse { length: 41 }))),
        BrokerResult::File(FileResponse::FdPath(None)),
        BrokerResult::File(FileResponse::SetProcessExecutable),
        BrokerResult::Fd(FdResponse::Mapping(MapFileResponse {
            memory: SharedMemoryId((7 << 64) | 9),
            token: 11,
            writable: true
        })),
        BrokerResult::Fd(FdResponse::Mapping(MapFileResponse {
            memory: SharedMemoryId(13),
            token: 15,
            writable: false
        })),
        BrokerResult::File(FileResponse::Failed(FileError::Io)),
        BrokerResult::Process(ProcessResponse::AllocateChild(ProcessIdentity {
            process_id: process_id(19),
            initial_thread_id: thread_id(21),
            own_process_id: process_id(19)
        })),
        BrokerResult::Process(ProcessResponse::AllocateChild(ProcessIdentity {
            process_id: process_id(19),
            initial_thread_id: thread_id(21),
            own_process_id: process_id(1)
        })),
        BrokerResult::Process(ProcessResponse::DuplicateObjectsToChild),
        BrokerResult::Process(ProcessResponse::WriteChildMemory),
        BrokerResult::Process(ProcessResponse::StartChild),
        BrokerResult::Process(ProcessResponse::StartChildWithExistingRunner),
        BrokerResult::Process(ProcessResponse::CreateChildConnection(
            crate::SharedObjectToken(u64::MAX)
        )),
        BrokerResult::Process(ProcessResponse::ExitChild),
        BrokerResult::Process(ProcessResponse::CancelChild),
        BrokerResult::Process(ProcessResponse::ReportExitStatus),
        BrokerResult::Process(ProcessResponse::SetChildExitRetention),
        BrokerResult::Process(ProcessResponse::SetOrphanAdoption),
        BrokerResult::Process(ProcessResponse::CreateNamespaces),
        BrokerResult::Fd(FdResponse::JoinedNamespaces(JoinedNamespaces {
            children_pid_namespace_nested: true,
        })),
        BrokerResult::Process(ProcessResponse::WaitChild(ChildExit {
            process_id: process_id(u32::MAX),
            exit_status: ProcessExitStatus::Exited { code: u32::MAX },
            cpu_time: CpuTime {
                user: Duration::new(u64::MAX, 999_999_999),
                system: Duration::new(u64::MAX, 999_999_999)
            },
            children_cpu_time: CpuTime {
                user: Duration::new(u64::MAX, 999_999_999),
                system: Duration::new(u64::MAX, 999_999_999)
            },
        })),
        BrokerResult::Process(ProcessResponse::WaitChild(ChildExit {
            process_id: process_id(1),
            exit_status: ProcessExitStatus::Signaled { signal: 11 },
            cpu_time: CpuTime {
                user: Duration::from_micros(1),
                system: Duration::ZERO
            },
            children_cpu_time: CpuTime {
                user: Duration::ZERO,
                system: Duration::from_micros(2)
            },
        })),
        BrokerResult::Fd(FdResponse::ChildExit(ChildExit {
            process_id: process_id(1),
            exit_status: ProcessExitStatus::Unknown,
            cpu_time: CpuTime::default(),
            children_cpu_time: CpuTime::default(),
        })),
        BrokerResult::Process(ProcessResponse::GetInfo(ProcessInfo {
            creator: None,
            parent: None,
            membership: ProcessGroupMembership {
                process_group: ProcessGroupId(1),
                session: SessionId(1)
            },
            initial_thread: None,
            first_in_namespace: Some(PidNamespaceOptions::new(true, true)),
        })),
        BrokerResult::Process(ProcessResponse::GetInfo(ProcessInfo {
            creator: None,
            parent: None,
            membership: ProcessGroupMembership {
                process_group: ProcessGroupId(0),
                session: SessionId(0)
            },
            initial_thread: Some(ThreadId(1)),
            first_in_namespace: Some(PidNamespaceOptions::default()),
        })),
        BrokerResult::Process(ProcessResponse::GetInfo(ProcessInfo {
            creator: Some(process_id(u32::MAX)),
            parent: Some(process_id(1)),
            membership: ProcessGroupMembership {
                process_group: ProcessGroupId(u32::MAX),
                session: SessionId(3)
            },
            initial_thread: Some(ThreadId(u32::MAX)),
            first_in_namespace: None,
        })),
        BrokerResult::Process(ProcessResponse::GetThreadInfo(ThreadInfo {
            process_id: process_id(1),
            initial: false
        })),
        BrokerResult::Process(ProcessResponse::GetThreadInfo(ThreadInfo {
            process_id: process_id(u32::MAX),
            initial: true
        })),
        BrokerResult::Process(ProcessResponse::GetChildrenCpuTime(CpuTime::default())),
        BrokerResult::Process(ProcessResponse::GetChildrenCpuTime(CpuTime {
            user: Duration::new(1, 2),
            system: Duration::new(u64::MAX, 999_999_999)
        })),
        BrokerResult::Process(ProcessResponse::GetResourceLimit(ResourceLimit::UNLIMITED)),
        BrokerResult::Process(ProcessResponse::GetResourceLimit(
            ResourceLimit::new(3, 3).unwrap()
        )),
        BrokerResult::Process(ProcessResponse::SetResourceLimit(
            ResourceLimit::new(0, u64::MAX).unwrap()
        )),
        BrokerResult::Process(ProcessResponse::GetHostNames(HostNameSizes {
            host: 0,
            domain: MAX_HOST_NAME_SIZE
        })),
        BrokerResult::Process(ProcessResponse::GetHostNames(HostNameSizes {
            host: MAX_HOST_NAME_SIZE,
            domain: 0
        })),
        BrokerResult::Process(ProcessResponse::SetHostName),
        BrokerResult::Error(ErrorCode::PolicyDenied),
        BrokerResult::Error(ErrorCode::WouldBlock),
        BrokerResult::Error(ErrorCode::NonBlockingWouldBlock),
        BrokerResult::Error(ErrorCode::PeerClosed),
        BrokerResult::Error(ErrorCode::OutOfMemory),
        BrokerResult::Error(ErrorCode::Internal),
        BrokerResult::Error(ErrorCode::TooManyOpenFiles),
        BrokerResult::Fd(FdResponse::Installed {
            first: GuestFd(3),
            second: Some(GuestFd(4)),
            installed: u64::MAX,
            peer: None,
        }),
    ];
    let mut maximum_encoded_size = 0;

    for result in results {
        let response = BrokerResponse {
            request_id: TEST_REQUEST_ID,
            result,
        };
        let encoded = encode_response(&response);
        maximum_encoded_size = maximum_encoded_size.max(encoded.len());
        assert!(encoded.len() <= MAX_ENCODED_ACTIVE_MESSAGE_SIZE);
        assert_eq!(decode_response(&encoded).unwrap(), response);
        assert_eq!(
            decode_handshake_response(&encoded),
            Err(WireError::WrongMessagePhase)
        );
    }
    assert_eq!(maximum_encoded_size, 1 + BrokerResponse::MAX_SIZE);
}

#[test]
fn response_codec_round_trips_identifier_bounds() {
    for request_id in [RequestId(0), RequestId(u64::MAX)] {
        let response = BrokerResponse {
            request_id,
            result: BrokerResult::ObjectClosed,
        };
        assert_eq!(
            decode_response(&encode_response(&response)).unwrap(),
            response
        );
    }
    for thread_id in [ThreadId(0), ThreadId(u32::MAX)] {
        let response = BrokerResponse {
            request_id: TEST_REQUEST_ID,
            result: BrokerResult::Thread(ThreadResponse::Create(thread_id)),
        };
        assert_eq!(
            decode_response(&encode_response(&response)).unwrap(),
            response
        );
    }
    for process_id in [ProcessId(0), ProcessId(u32::MAX)] {
        let response = BrokerResponse {
            request_id: TEST_REQUEST_ID,
            result: BrokerResult::Process(ProcessResponse::AllocateChild(ProcessIdentity {
                process_id,
                initial_thread_id: ThreadId(0),
                own_process_id: process_id,
            })),
        };
        assert_eq!(
            decode_response(&encode_response(&response)).unwrap(),
            response
        );
    }
}

#[test]
fn notification_codec_round_trips_all_variants() {
    let handle = ObjectHandle(13);
    let notifications = [BrokerNotification::Readiness(ReadinessNotification {
        handle,
        readiness: ReadinessFlags::READ | ReadinessFlags::HANGUP,
    })];
    let mut maximum_encoded_size = 0;

    for notification in notifications {
        let encoded = encode_notification(&notification);
        maximum_encoded_size = maximum_encoded_size.max(encoded.len());
        assert!(encoded.len() <= MAX_ENCODED_NOTIFICATION_SIZE);
        assert_eq!(decode_notification(&encoded).unwrap(), notification);
    }
    assert_eq!(maximum_encoded_size, MAX_ENCODED_NOTIFICATION_SIZE);
}

#[test]
fn decode_rejects_malformed_handshake_request_frames() {
    assert_eq!(
        decode_handshake_request(&[0xff, 1, 2, 3]),
        Err(WireError::InvalidTag)
    );
    assert_eq!(
        decode_handshake_request(&[0, 1]),
        Err(WireError::TruncatedFrame)
    );
    assert_eq!(
        decode_handshake_request(&encode_request(&BrokerRequest {
            request_id: TEST_REQUEST_ID,
            operation: BrokerOperation::Fd(FdRequest {
                io: IoTarget::Caller,
                operation: FdOperation::Stat {
                    target: FileTarget::Fd(GuestFd(3)),
                    expected: None
                },
            }),
        })),
        Err(WireError::WrongMessagePhase)
    );
    assert_eq!(
        decode_handshake_request(&encode_request(&BrokerRequest {
            request_id: TEST_REQUEST_ID,
            operation: BrokerOperation::CloseObject(ObjectHandle(13)),
        })),
        Err(WireError::WrongMessagePhase)
    );
    let mut frame = encode_handshake_request(&BrokerHandshakeRequest {
        protocol_version: ProtocolVersion(1),
    });
    frame.push(0xff);
    assert_eq!(
        decode_handshake_request(&frame),
        Err(WireError::TrailingBytes)
    );
}

#[test]
fn decode_rejects_malformed_request_frames() {
    assert_eq!(decode_request(&[0xff, 1, 2, 3]), Err(WireError::InvalidTag));
    assert_eq!(
        decode_request(&encode_handshake_request(&BrokerHandshakeRequest {
            protocol_version: ProtocolVersion(1)
        })),
        Err(WireError::WrongMessagePhase)
    );
    assert_eq!(
        decode_request(&[1, 0, 0, 0, 0, 0, 0, 0]),
        Err(WireError::TruncatedFrame)
    );
    let mut unknown_operation = Vec::from([1]);
    unknown_operation.extend_from_slice(&TEST_REQUEST_ID.0.to_le_bytes());
    unknown_operation.push(u8::MAX);
    assert_eq!(
        decode_request(&unknown_operation),
        Err(WireError::InvalidTag)
    );
    let mut invalid_semaphore_flag = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Create {
                object: FdCreate::Event {
                    initial_count: 0,
                    flags: FileOpenFlags::NONE,
                    semaphore: false,
                },
                cloexec: false,
            },
        }),
    });
    let semaphore = invalid_semaphore_flag.len() - 2;
    invalid_semaphore_flag[semaphore] = 0xff;
    assert_eq!(
        decode_request(&invalid_semaphore_flag),
        Err(WireError::InvalidTag)
    );
    let mut unknown_fd_io_target = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Io {
                file: FdIoTarget::Number {
                    fd: GuestFd(3),
                    offset: None,
                },
                buffer: sequence(0, 8),
                mode: FdIoMode::Read,
                more: false,
            },
        }),
    });
    let mut invalid_more = unknown_fd_io_target.clone();
    *invalid_more.last_mut().unwrap() = 0xff;
    assert_eq!(decode_request(&invalid_more), Err(WireError::InvalidTag));
    unknown_fd_io_target[12] = 0xff;
    assert_eq!(
        decode_request(&unknown_fd_io_target),
        Err(WireError::InvalidTag)
    );
    let truncated_timer_set = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::TimerSet {
                fd: GuestFd(3),
                setting: TimerSpec::default().into(),
            },
        }),
    });
    assert_eq!(
        decode_request(&truncated_timer_set[..truncated_timer_set.len() - 1]),
        Err(WireError::TruncatedFrame)
    );
    let set_resource_limit = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Process(ProcessRequest::SetResourceLimit(
            SetResourceLimitRequest {
                process_id: ProcessId(1),
                resource: ResourceKind::Tasks,
                limit: ResourceLimit::new(1, 1).unwrap(),
            },
        )),
    });
    let limits = set_resource_limit.len() - 2 * size_of::<u64>();
    let mut unknown_resource_kind = set_resource_limit.clone();
    unknown_resource_kind[limits - 1] = 0xff;
    assert_eq!(
        decode_request(&unknown_resource_kind),
        Err(WireError::InvalidTag)
    );
    let mut soft_above_hard = set_resource_limit;
    soft_above_hard[limits + size_of::<u64>()..].fill(0);
    assert_eq!(decode_request(&soft_above_hard), Err(WireError::InvalidTag));
    let mut unknown_host_name_kind = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Process(ProcessRequest::SetHostName(SetHostNameRequest {
            process_id: ProcessId(1),
            kind: HostNameKind::Domain,
            name: sequence(0, 0),
        })),
    });
    unknown_host_name_kind[15] = 0xff;
    assert_eq!(
        decode_request(&unknown_host_name_kind),
        Err(WireError::InvalidTag)
    );
    let mut unknown_signal_request = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Signal(SignalRequest::Open),
    });
    unknown_signal_request[10] = 0xff;
    assert_eq!(
        decode_request(&unknown_signal_request),
        Err(WireError::InvalidTag)
    );
    let mut unknown_shared_futex_request = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::SharedFutex(SharedFutexRequest::CreateWaiter),
    });
    unknown_shared_futex_request[10] = 0xff;
    assert_eq!(
        decode_request(&unknown_shared_futex_request),
        Err(WireError::InvalidTag)
    );
    let futex_arm = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::SharedFutex(SharedFutexRequest::Arm(FutexArmRequest {
            key: SharedFutexKey {
                memory: SharedMemoryId(u128::MAX),
                offset: 4,
            },
            bitset: 1,
            waiter: ObjectHandle(13),
        })),
    });
    // Phase, request ID, operation tag, and family tag precede the key,
    // whose memory ID is cut short.
    for length in [futex_arm.len() - 1, 11 + 15] {
        assert_eq!(
            decode_request(&futex_arm[..length]),
            Err(WireError::TruncatedFrame)
        );
    }
    let mut unknown_readiness_queue_flags = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::EpollCtl {
                queue: GuestFd(1),
                target: GuestFd(2),
                control: EpollControl::Add(ReadinessQueueInterest::default()),
            },
        }),
    });
    // The entry flags precede the eight-byte token at the end of the frame.
    let flags = unknown_readiness_queue_flags.len() - 9;
    unknown_readiness_queue_flags[flags] = 1 << 7;
    assert_eq!(
        decode_request(&unknown_readiness_queue_flags),
        Err(WireError::InvalidTag)
    );
    let truncated_signal_send = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Signal(SignalRequest::Send(SendSignalRequest {
            target: SignalTarget::Process(process_id(1)),
            signal: 10,
        })),
    });
    assert_eq!(
        decode_request(&truncated_signal_send[..truncated_signal_send.len() - 1]),
        Err(WireError::TruncatedFrame)
    );
    let mut unknown_signal_target = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Signal(SignalRequest::Send(SendSignalRequest {
            target: SignalTarget::All,
            signal: 10,
        })),
    });
    unknown_signal_target[11] = 0xff;
    assert_eq!(
        decode_request(&unknown_signal_target),
        Err(WireError::InvalidTag)
    );
    let mut unknown_process_group_request = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::ProcessGroup(ProcessGroupRequest::CreateSession(process_id(1))),
    });
    unknown_process_group_request[10] = 0xff;
    assert_eq!(
        decode_request(&unknown_process_group_request),
        Err(WireError::InvalidTag)
    );
    let truncated_process_group_set = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::ProcessGroup(ProcessGroupRequest::Set(
            SetProcessGroupRequest {
                process_id: process_id(1),
                process_group: ProcessGroupId(2),
            },
        )),
    });
    assert_eq!(
        decode_request(&truncated_process_group_set[..truncated_process_group_set.len() - 1]),
        Err(WireError::TruncatedFrame)
    );

    let mut unknown_thread_request = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Thread(ThreadRequest::Create {
            creator: thread_id(1),
            io: CloneIo::SHARE,
        }),
    });
    unknown_thread_request[10] = 0xff;
    assert_eq!(
        decode_request(&unknown_thread_request),
        Err(WireError::InvalidTag)
    );
    let mut unknown_process_request = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Process(ProcessRequest::GetChildrenCpuTime),
    });
    unknown_process_request[10] = 0xff;
    assert_eq!(
        decode_request(&unknown_process_request),
        Err(WireError::InvalidTag)
    );
    let mut unknown_exit_status = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Process(ProcessRequest::ExitChild(ExitChildProcessRequest {
            child_process_id: process_id(1),
            exit_status: ProcessExitStatus::Unknown,
        })),
    });
    unknown_exit_status[15] = 0xff;
    assert_eq!(
        decode_request(&unknown_exit_status),
        Err(WireError::InvalidTag)
    );
    let mut invalid_child_exit_retention = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Process(ProcessRequest::SetChildExitRetention(true)),
    });
    invalid_child_exit_retention[11] = 2;
    assert_eq!(
        decode_request(&invalid_child_exit_retention),
        Err(WireError::InvalidTag)
    );
    let mut invalid_orphan_adoption = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Process(ProcessRequest::SetOrphanAdoption(true)),
    });
    invalid_orphan_adoption[11] = 2;
    assert_eq!(
        decode_request(&invalid_orphan_adoption),
        Err(WireError::InvalidTag)
    );
    // Reject an invalid option tag, namespace flags, or boolean field.
    let allocate_child = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Process(ProcessRequest::AllocateChild(AllocateChildRequest {
            creator: thread_id(9),
            new_pid_namespace: Some(PidNamespaceOptions::new(true, true)),
            sibling: true,
            inherit_segment_attachments: true,
            vfork: false,
            io: CloneIo::default(),
        })),
    });
    assert_eq!(
        allocate_child[10..],
        [0, 9, 0, 0, 0, 1, 1, 1, 1, 1, 0, 0, 0, 0]
    );
    for (index, value) in [
        (15, 2),
        (16, 0b100),
        (16, 0x80),
        (17, 2),
        (18, 2),
        (19, 2),
        (20, 2),
    ] {
        let mut invalid_allocate_child = allocate_child.clone();
        invalid_allocate_child[index] = value;
        assert_eq!(
            decode_request(&invalid_allocate_child),
            Err(WireError::InvalidTag)
        );
    }
    let mut invalid_children_pid_namespace = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Process(ProcessRequest::CreateNamespaces(
            CreateNamespacesRequest {
                process_id: process_id(1),
                children_pid_namespace: Some(PidNamespaceOptions::default()),
                new_segment_namespace: false,
                copy_host_names: false,
                copy_mount_view: false,
                ..CreateNamespacesRequest::default()
            },
        )),
    });
    invalid_children_pid_namespace[16] = 0b100;
    assert_eq!(
        decode_request(&invalid_children_pid_namespace),
        Err(WireError::InvalidTag)
    );
    let mut unknown_child_selector = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Process(ProcessRequest::WaitChild {
            selector: ChildSelector::Any,
            mode: ChildWaitMode::Collect,
        }),
    });
    unknown_child_selector[11] = 0xff;
    assert_eq!(
        decode_request(&unknown_child_selector),
        Err(WireError::InvalidTag)
    );
    let mut frame = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::Stat {
                target: FileTarget::Fd(GuestFd(3)),
                expected: None,
            },
        }),
    });
    frame.push(0xff);
    assert_eq!(decode_request(&frame), Err(WireError::TrailingBytes));
}

#[test]
fn file_time_requests_round_trip() {
    let timestamps = [
        FileTimestamp::default(),
        FileTimestamp {
            seconds: i64::MIN,
            nanoseconds: 0,
        },
        FileTimestamp {
            seconds: -1,
            nanoseconds: 999_999_999,
        },
        FileTimestamp {
            seconds: i64::MAX,
            nanoseconds: 1,
        },
    ];
    for timestamp in timestamps {
        let updates = [
            FileTimeUpdate::Omit,
            FileTimeUpdate::Now,
            FileTimeUpdate::Set(timestamp),
        ];
        for access in updates {
            for modify in updates {
                let times = SetFileTimes { access, modify };
                let operation = BrokerOperation::File(FileRequest::SetTimes(SetTimesFileRequest {
                    handle: ObjectHandle(u64::MAX),
                    user: FileUser { user: 2, group: 3 },
                    times,
                }));
                assert_eq!(operation.shared_buffer(), None);
                let request = BrokerRequest {
                    request_id: TEST_REQUEST_ID,
                    operation,
                };
                assert_eq!(decode_request(&encode_request(&request)), Ok(request));
            }
        }
    }
}

/// Overwrites the only occurrence of `nanoseconds` in `frame` with an out-of-range count.
fn invalidate_nanoseconds(frame: &[u8], nanoseconds: u32) -> Vec<u8> {
    let needle = nanoseconds.to_le_bytes();
    let mut found = (0..frame.len() - 3).filter(|&at| frame[at..at + 4] == needle);
    let at = found.next().expect("nanoseconds are encoded");
    assert!(found.next().is_none(), "nanoseconds must be distinctive");
    let mut invalid = frame.to_vec();
    invalid[at..at + 4].copy_from_slice(&1_000_000_000u32.to_le_bytes());
    invalid
}

#[test]
fn decode_rejects_invalid_file_time_requests() {
    let encode = |times| {
        encode_request(&BrokerRequest {
            request_id: TEST_REQUEST_ID,
            operation: BrokerOperation::File(FileRequest::SetTimes(SetTimesFileRequest {
                handle: ObjectHandle(7),
                user: FileUser::ROOT,
                times,
            })),
        })
    };
    // With both updates omitted, the two update tags end the frame.
    let frame = encode(SetFileTimes {
        access: FileTimeUpdate::Omit,
        modify: FileTimeUpdate::Omit,
    });
    for tag in frame.len() - 2..frame.len() {
        let mut invalid = frame.clone();
        invalid[tag] = u8::MAX;
        assert_eq!(decode_request(&invalid), Err(WireError::InvalidTag));
    }
    let access = FileTimestamp {
        seconds: -17,
        nanoseconds: 111_111_111,
    };
    let modify = FileTimestamp {
        seconds: -17,
        nanoseconds: 222_222_222,
    };
    let frame = encode(SetFileTimes {
        access: FileTimeUpdate::Set(access),
        modify: FileTimeUpdate::Set(modify),
    });
    for nanoseconds in [access.nanoseconds, modify.nanoseconds] {
        assert_eq!(
            decode_request(&invalidate_nanoseconds(&frame, nanoseconds)),
            Err(WireError::InvalidTag)
        );
    }
    for length in 0..frame.len() {
        assert_eq!(
            decode_request(&frame[..length]),
            Err(WireError::TruncatedFrame)
        );
    }
}

#[test]
fn decode_rejects_invalid_file_status_times() {
    let status = |times| FileStatus {
        file_type: FileType::RegularFile,
        mode: FileMode::default(),
        size: 0,
        owner: FileUser::ROOT,
        node_info: FileNodeInfo {
            dev: 1,
            ino: 2,
            rdev: None,
        },
        link_count: 1,
        blksize: 4096,
        times,
    };
    let at = |nanoseconds| FileTimestamp {
        seconds: -17,
        nanoseconds,
    };
    let times = FileTimestamps {
        accessed: at(111_111_111),
        modified: at(222_222_222),
        changed: at(333_333_333),
    };
    let responses: [fn(FileStatus) -> FileResponse; 2] =
        [FileResponse::PathStatus, FileResponse::HandleStatus];
    for response in responses {
        let encode = |status| {
            encode_response(&BrokerResponse {
                request_id: TEST_REQUEST_ID,
                result: BrokerResult::File(response(status)),
            })
        };
        // Without times, the times flag ends the frame.
        let mut invalid = encode(status(None));
        *invalid.last_mut().unwrap() = u8::MAX;
        assert_eq!(decode_response(&invalid), Err(WireError::InvalidTag));
        let frame = encode(status(Some(times)));
        for timestamp in [times.accessed, times.modified, times.changed] {
            assert_eq!(
                decode_response(&invalidate_nanoseconds(&frame, timestamp.nanoseconds)),
                Err(WireError::InvalidTag)
            );
        }
        for length in 0..frame.len() {
            assert_eq!(
                decode_response(&frame[..length]),
                Err(WireError::TruncatedFrame)
            );
        }
    }
}

#[test]
fn decode_rejects_malformed_fs_request_frames() {
    let open = BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::File(FileRequest::Open(OpenFileRequest {
            dir: PathAnchor::None,
            path: sequence(1, 9),
            user: FileUser { user: 2, group: 3 },
            access: FileAccessMode::ReadOnly,
            flags: FileOpenFlags::CREATE,
            mode: FileMode::from_bits(0o640).unwrap(),
        })),
    };

    let open = encode_request(&open);
    let mut unknown_operation = open.clone();
    unknown_operation[10] = 0xff;
    assert_eq!(
        decode_request(&unknown_operation),
        Err(WireError::InvalidTag)
    );
    let mut invalid_dir = open.clone();
    invalid_dir[11] = 0xff;
    assert_eq!(decode_request(&invalid_dir), Err(WireError::InvalidTag));
    let mut unknown_access = open.clone();
    unknown_access[29] = 0xff;
    assert_eq!(decode_request(&unknown_access), Err(WireError::InvalidTag));
    // Pin the field offsets so a layout change cannot retarget the corruptions below.
    assert_eq!(open[30..34], FileOpenFlags::CREATE.bits().to_le_bytes());
    assert_eq!(open[34..36], 0o640u16.to_le_bytes());
    let mut unsupported_flags = open.clone();
    unsupported_flags[30..34].copy_from_slice(&(1u32 << 31).to_le_bytes());
    assert_eq!(
        decode_request(&unsupported_flags),
        Err(WireError::InvalidTag)
    );
    let mut unsupported_mode = open.clone();
    unsupported_mode[34..36].copy_from_slice(&0o10000u16.to_le_bytes());
    assert_eq!(
        decode_request(&unsupported_mode),
        Err(WireError::InvalidTag)
    );
    let mut invalid_write = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::Fd(FdRequest {
            io: IoTarget::Caller,
            operation: FdOperation::File {
                fd: GuestFd(7),
                operation: FdFileOperation::MapShared {
                    end: 4096,
                    write: false,
                },
            },
        }),
    });
    *invalid_write.last_mut().unwrap() = 2;
    assert_eq!(decode_request(&invalid_write), Err(WireError::InvalidTag));
    let mut invalid_whence = encode_request(&BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::File(FileRequest::Seek(SeekFileRequest {
            handle: ObjectHandle(13),
            offset: 0,
            whence: FileSeekWhence::RelativeToBeginning,
        })),
    });
    *invalid_whence.last_mut().unwrap() = 0xff;
    assert_eq!(decode_request(&invalid_whence), Err(WireError::InvalidTag));

    let chown = BrokerRequest {
        request_id: TEST_REQUEST_ID,
        operation: BrokerOperation::File(FileRequest::Chown(ChownFileRequest {
            dir: PathAnchor::None,
            path: sequence(1, 9),
            acting_user: FileUser { user: 0, group: 0 },
            follow_symlinks: true,
            user: Some(2),
            group: None,
        })),
    };
    let mut invalid_user = encode_request(&chown);
    let user_tag = invalid_user.len() - 6;
    invalid_user[user_tag] = 2;
    assert_eq!(decode_request(&invalid_user), Err(WireError::InvalidTag));
}

#[test]
fn decode_rejects_malformed_fs_response_frames() {
    let status = BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::File(FileResponse::PathStatus(FileStatus {
            file_type: FileType::RegularFile,
            mode: FileMode::from_bits(0o640).unwrap(),
            size: 17,
            owner: FileUser { user: 2, group: 3 },
            node_info: FileNodeInfo {
                dev: 5,
                ino: 7,
                rdev: None,
            },
            link_count: 1,
            blksize: 4096,
            times: None,
        })),
    };
    let status = encode_response(&status);
    let mut unknown_file_type = status.clone();
    unknown_file_type[11] = 0xff;
    assert_eq!(
        decode_response(&unknown_file_type),
        Err(WireError::InvalidTag)
    );
    let mut unsupported_mode = status.clone();
    unsupported_mode[12..14].copy_from_slice(&0o10000u16.to_le_bytes());
    assert_eq!(
        decode_response(&unsupported_mode),
        Err(WireError::InvalidTag)
    );
    let mut invalid_next_index = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Fd(FdResponse::Directory(ReadDirectoryResponse {
            length: 17,
            first_index: 4,
            next_index: None,
        })),
    });
    *invalid_next_index.last_mut().unwrap() = 2;
    assert_eq!(
        decode_response(&invalid_next_index),
        Err(WireError::InvalidTag)
    );
    let mut invalid_error = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::File(FileResponse::Failed(FileError::Io)),
    });
    *invalid_error.last_mut().unwrap() = 0xff;
    assert_eq!(decode_response(&invalid_error), Err(WireError::InvalidTag));
}

#[test]
fn decode_rejects_malformed_handshake_response_frames() {
    assert_eq!(
        decode_handshake_response(&[0xfb, 1, 2, 3]),
        Err(WireError::InvalidTag)
    );
    assert_eq!(
        decode_handshake_response(&[0, 1]),
        Err(WireError::TruncatedFrame)
    );
    assert_eq!(
        decode_handshake_response(&[0, 0xff]),
        Err(WireError::InvalidTag)
    );
    assert_eq!(
        decode_handshake_response(&[0, 2, 0xff]),
        Err(WireError::InvalidTag)
    );
    assert_eq!(
        decode_handshake_response(&encode_response(&BrokerResponse {
            request_id: TEST_REQUEST_ID,
            result: BrokerResult::Fd(FdResponse::Done),
        })),
        Err(WireError::WrongMessagePhase)
    );
    assert_eq!(
        decode_handshake_response(&encode_response(&BrokerResponse {
            request_id: TEST_REQUEST_ID,
            result: BrokerResult::ObjectClosed
        })),
        Err(WireError::WrongMessagePhase)
    );
    assert_eq!(
        decode_handshake_response(&encode_response(&BrokerResponse {
            request_id: TEST_REQUEST_ID,
            result: BrokerResult::Error(ErrorCode::WouldBlock)
        })),
        Err(WireError::WrongMessagePhase)
    );

    let negotiated = BrokerHandshakeResponse::Negotiated {
        broker_protocol_version: ProtocolVersion(1),
        process_id: process_id(1),
        initial_thread_id: thread_id(2),
        presentation: sequence(1, 2),
        startup: None,
    };
    let mut invalid_startup = encode_handshake_response(&negotiated);
    *invalid_startup.last_mut().unwrap() = 2;
    assert_eq!(
        decode_handshake_response(&invalid_startup),
        Err(WireError::InvalidTag)
    );

    let mut frame = encode_handshake_response(&negotiated);
    frame.push(0xff);
    assert_eq!(
        decode_handshake_response(&frame),
        Err(WireError::TrailingBytes)
    );
}

#[test]
fn decode_rejects_malformed_response_frames() {
    assert_eq!(
        decode_response(&[0xfb, 1, 2, 3]),
        Err(WireError::InvalidTag)
    );
    for response in [
        BrokerHandshakeResponse::Negotiated {
            broker_protocol_version: ProtocolVersion(1),
            process_id: process_id(1),
            initial_thread_id: thread_id(2),
            presentation: sequence(1, 2),
            startup: None,
        },
        BrokerHandshakeResponse::Negotiated {
            broker_protocol_version: ProtocolVersion(1),
            process_id: process_id(2),
            initial_thread_id: thread_id(3),
            presentation: sequence(1, 3),
            startup: Some(ProcessStartupDescriptor {
                buffer: sequence(0, 5),
            }),
        },
        BrokerHandshakeResponse::VersionMismatch {
            broker_protocol_version: ProtocolVersion(1),
        },
        BrokerHandshakeResponse::Error(ErrorCode::PolicyDenied),
    ] {
        assert_eq!(
            decode_response(&encode_handshake_response(&response)),
            Err(WireError::WrongMessagePhase)
        );
    }
    assert_eq!(decode_response(&[1, 0xff]), Err(WireError::TruncatedFrame));
    let mut invalid_result = Vec::from([1]);
    invalid_result.extend_from_slice(&TEST_REQUEST_ID.0.to_le_bytes());
    invalid_result.push(u8::MAX);
    assert_eq!(decode_response(&invalid_result), Err(WireError::InvalidTag));
    let mut invalid_error = Vec::from([1]);
    invalid_error.extend_from_slice(&TEST_REQUEST_ID.0.to_le_bytes());
    invalid_error.extend_from_slice(&[18, u8::MAX]);
    assert_eq!(decode_response(&invalid_error), Err(WireError::InvalidTag));

    let truncated = [1, 2, 2, 0];
    assert_eq!(decode_response(&truncated), Err(WireError::TruncatedFrame));

    let mut unknown_thread_response = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Thread(ThreadResponse::Create(thread_id(1))),
    });
    unknown_thread_response[10] = 0xff;
    assert_eq!(
        decode_response(&unknown_thread_response),
        Err(WireError::InvalidTag)
    );
    let mut unknown_process_response = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Process(ProcessResponse::StartChild),
    });
    unknown_process_response[10] = 0xff;
    assert_eq!(
        decode_response(&unknown_process_response),
        Err(WireError::InvalidTag)
    );
    let mut oversized_host_name = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Process(ProcessResponse::GetHostNames(HostNameSizes {
            host: MAX_HOST_NAME_SIZE,
            domain: MAX_HOST_NAME_SIZE,
        })),
    });
    let domain = oversized_host_name.len() - size_of::<u32>();
    oversized_host_name[domain..].copy_from_slice(&(MAX_HOST_NAME_SIZE + 1).to_le_bytes());
    assert_eq!(
        decode_response(&oversized_host_name),
        Err(WireError::InvalidTag)
    );

    let mut invalid_exit_status = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Process(ProcessResponse::WaitChild(ChildExit {
            process_id: process_id(1),
            exit_status: ProcessExitStatus::Unknown,
            cpu_time: CpuTime::default(),
            children_cpu_time: CpuTime::default(),
        })),
    });
    let mut invalid_cpu_time = invalid_exit_status.clone();
    invalid_exit_status[15] = 0xff;
    assert_eq!(
        decode_response(&invalid_exit_status),
        Err(WireError::InvalidTag)
    );
    invalid_cpu_time[24..28].copy_from_slice(&1_000_000_000_u32.to_le_bytes());
    assert_eq!(
        decode_response(&invalid_cpu_time),
        Err(WireError::InvalidTag)
    );
    let mut invalid_creator = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Process(ProcessResponse::GetInfo(ProcessInfo {
            creator: None,
            parent: None,
            membership: ProcessGroupMembership {
                process_group: ProcessGroupId(1),
                session: SessionId(1),
            },
            initial_thread: None,
            first_in_namespace: None,
        })),
    });
    invalid_creator[11] = 2;
    assert_eq!(
        decode_response(&invalid_creator),
        Err(WireError::InvalidTag)
    );
    // The child's own ID follows its IDs in the caller's namespace.
    let allocated_child = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Process(ProcessResponse::AllocateChild(ProcessIdentity {
            process_id: process_id(19),
            initial_thread_id: thread_id(21),
            own_process_id: process_id(1),
        })),
    });
    assert_eq!(
        decode_response(&allocated_child[..allocated_child.len() - 1]),
        Err(WireError::TruncatedFrame)
    );
    // The first-process options end the process information.
    let first_process_info = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Process(ProcessResponse::GetInfo(ProcessInfo {
            creator: None,
            parent: None,
            membership: ProcessGroupMembership {
                process_group: ProcessGroupId(1),
                session: SessionId(1),
            },
            initial_thread: None,
            first_in_namespace: Some(PidNamespaceOptions::default()),
        })),
    });
    let options = first_process_info.len() - 3;
    assert_eq!(first_process_info[options..], [1, 0, 0]);
    for (index, value) in [(options, 2), (options + 1, 0b100), (options + 2, 2)] {
        let mut invalid_first_process = first_process_info.clone();
        invalid_first_process[index] = value;
        assert_eq!(
            decode_response(&invalid_first_process),
            Err(WireError::InvalidTag)
        );
    }

    let mut unknown_fd_response = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Fd(FdResponse::Io(8)),
    });
    unknown_fd_response[10] = 0xff;
    assert_eq!(
        decode_response(&unknown_fd_response),
        Err(WireError::InvalidTag)
    );

    let mut unknown_shared_futex_response = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::SharedFutex(SharedFutexResponse::Arm),
    });
    unknown_shared_futex_response[10] = 0xff;
    assert_eq!(
        decode_response(&unknown_shared_futex_response),
        Err(WireError::InvalidTag)
    );
    let mut invalid_futex_disarm = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::SharedFutex(SharedFutexResponse::Disarm(FutexDisarmResponse {
            woken: true,
        })),
    });
    *invalid_futex_disarm.last_mut().unwrap() = 2;
    assert_eq!(
        decode_response(&invalid_futex_disarm),
        Err(WireError::InvalidTag)
    );
    let reserved = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::SharedFutex(SharedFutexResponse::IssueMemoryId(
            IssueMemoryIdResponse {
                memory: SharedMemoryId(1),
            },
        )),
    });
    assert_eq!(
        decode_response(&reserved[..reserved.len() - 1]),
        Err(WireError::TruncatedFrame)
    );

    let mut unknown_readiness_queue_error = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Fd(FdResponse::EpollCtlFailed(
            ReadinessQueueError::NotRegistered,
        )),
    });
    unknown_readiness_queue_error[11] = 0xff;
    assert_eq!(
        decode_response(&unknown_readiness_queue_error),
        Err(WireError::InvalidTag)
    );

    let mut unknown_signal_response = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Signal(SignalResponse::Sent),
    });
    unknown_signal_response[10] = 0xff;
    assert_eq!(
        decode_response(&unknown_signal_response),
        Err(WireError::InvalidTag)
    );
    let mut unknown_signal_event = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Signal(SignalResponse::Take(SignalEvent::Signal(PendingSignal {
            thread: None,
            signal: 1,
            sender: process_id(1),
        }))),
    });
    unknown_signal_event[11] = 0xff;
    assert_eq!(
        decode_response(&unknown_signal_event),
        Err(WireError::InvalidTag)
    );
    unknown_signal_event[11] = 1;
    assert!(decode_response(&unknown_signal_event).is_ok());
    let thread_presence = 12;
    unknown_signal_event[thread_presence] = 2;
    assert_eq!(
        decode_response(&unknown_signal_event),
        Err(WireError::InvalidTag)
    );
    for invalid_terminal_events in [0, 0xff] {
        let mut frame = encode_response(&BrokerResponse {
            request_id: TEST_REQUEST_ID,
            result: BrokerResult::Signal(SignalResponse::Take(SignalEvent::Terminal(
                crate::terminal::TerminalEvents::INTERRUPT,
            ))),
        });
        assert_eq!(frame.len(), 13);
        frame[12] = invalid_terminal_events;
        assert_eq!(decode_response(&frame), Err(WireError::InvalidTag));
    }

    let mut frame = encode_response(&BrokerResponse {
        request_id: TEST_REQUEST_ID,
        result: BrokerResult::Fd(FdResponse::Polled(3)),
    });
    frame.push(0xff);
    assert_eq!(decode_response(&frame), Err(WireError::TrailingBytes));
}

#[test]
fn decode_rejects_malformed_notification_frames() {
    assert_eq!(
        decode_notification(&[0xff, 1, 2, 3]),
        Err(WireError::InvalidTag)
    );
    assert_eq!(decode_notification(&[0]), Err(WireError::TruncatedFrame));

    let mut truncated =
        encode_notification(&BrokerNotification::Readiness(ReadinessNotification {
            handle: ObjectHandle(13),
            readiness: ReadinessFlags::READ,
        }));
    truncated.pop();
    assert_eq!(
        decode_notification(&truncated),
        Err(WireError::TruncatedFrame)
    );

    let mut trailing = encode_notification(&BrokerNotification::Readiness(ReadinessNotification {
        handle: ObjectHandle(13),
        readiness: ReadinessFlags::READ,
    }));
    trailing.push(0xff);
    assert_eq!(
        decode_notification(&trailing),
        Err(WireError::TrailingBytes)
    );
}

#[test]
fn key_requests_reject_invalid_ids_and_lengths() {
    for request in [
        KeyRequest::Clear(KeyScope::SessionById(KeyId { id: 0 })),
        KeyRequest::Info {
            scope: KeyScope::Session,
            key: KeyId { id: 1 << 31 },
        },
        KeyRequest::Add(AddKeyRequest {
            scope: KeyScope::Session,
            key_type: KeyType::Data,
            name_length: 4,
            payload_length: 4,
            buffer: sequence(1, 9),
        }),
    ] {
        let request = BrokerRequest {
            request_id: TEST_REQUEST_ID,
            operation: BrokerOperation::Key(request),
        };
        assert_eq!(
            decode_request(&encode_request(&request)),
            Err(WireError::InvalidTag)
        );
    }
}
