// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::{
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::net::SocketAddrV4;

use hashbrown::HashMap;
use litebox_broker_local::{BrokerLocal, ReceivedUnixSocket};
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    FD_LIST_BUFFER_SIZE, FdCreate, FdInfo, FdIoTarget, FdOperation, FdPeer, FdRequest, FdResponse,
};
use litebox_broker_protocol::fs::{
    DirectoryReadMode, FileAccessMode, FileDirectoryEntry, FileError, FileLockOperation, FileMode,
    FileOpenFlags, FileSeekWhence, FileStatus, FileStatusFlags, FileUser, MAX_FILE_TRANSFER_SIZE,
    MapFileResponse, OpenFileRequest, PathAnchor, ReadDirectoryResponse, SetFileTimes,
};
use litebox_broker_protocol::process::{
    AllocateChildRequest, ChildExit, ChildSelector, CpuTime, CreateNamespacesRequest, HostName,
    HostNameKind, HostNames, JoinNamespacesRequest, JoinedNamespaces, MAX_CHILD_MEMORY_WRITE_SIZE,
    MAX_CHILD_OBJECT_DUPLICATES, MAX_HOST_NAME_SIZE, MAX_PROCESS_BOOTSTRAP_SIZE, ProcessExitStatus,
    ProcessIdentity, ProcessInfo, ResourceKind, ResourceLimit, ThreadInfo,
};
use litebox_broker_protocol::process_group::{ProcessGroupError, ProcessGroupMembership};
use litebox_broker_protocol::random::MAX_RANDOM_TRANSFER_SIZE;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::readiness_queue::{
    MAX_READINESS_QUEUE_EVENTS, READY_EVENT_SIZE, ReadinessQueueError, ReadinessQueueInterest,
    ReadyEvent,
};
use litebox_broker_protocol::segment::{
    AttachedSegment, GetSegmentRequest, ReleaseSegmentRequest, SegmentError, SegmentId,
    SegmentInfo, SegmentSlotStatus, SegmentSlotStatusRequest, SegmentStatus, SetSegmentRequest,
};
use litebox_broker_protocol::shared_buffer::SHARED_BUFFER_SLOT_SIZE;
use litebox_broker_protocol::shared_futex::{SharedFutexKey, SharedMemoryId};
use litebox_broker_protocol::signal::{SignalEvent, SignalTarget};
use litebox_broker_protocol::socket::{
    AcceptSocketResponse, MAX_SOCKET_TRANSFER_SIZE, MAX_UDP_DATAGRAM_SIZE,
    ReceiveFlags as BrokerReceiveFlags, ReceiveFromFlags as BrokerReceiveFromFlags,
    ReceiveFromSocketResponse, ReceiveSocketResponse, SendFlags as BrokerSendFlags, ShutdownMode,
    SocketConnectionStatus, SocketError, SocketOptionName, SocketOptionValue, SocketOutcome,
    SocketType,
};
use litebox_broker_protocol::terminal::{TerminalOperation, TerminalResponse};
use litebox_broker_protocol::unix_socket::{
    CreateUnixSocketPairResponse, ENCODED_TRANSFERRED_OBJECT_SIZE,
    MAX_ENCODED_UNIX_SOCKET_NAME_SIZE, MAX_UNIX_SOCKET_OBJECTS, MAX_UNIX_SOCKET_TRANSFER_SIZE,
    ReceiveOptions, UNIX_SOCKET_BUFFER_SIZE, UnixSocketAddress, UnixSocketError, UnixSocketName,
};
use litebox_broker_protocol::vsock_socket::{AcceptVsockSocketResponse, VsockAddress};
use litebox_broker_protocol::{ObjectHandle, ProcessId, ThreadId};
use litebox_broker_transport::channel::LocalCallChannel;
use litebox_platform::time::TimeProvider;

use crate::event::{Events, polling::Pollee};
use crate::sync::{Mutex, RawSyncPrimitivesProvider};
use litebox_platform::buffer::{Buffer, ReadBuffer, WriteBuffer};

pub(crate) mod error;
mod shared_buffer;
use error::BrokerControlError;
use shared_buffer::{AcquireError, SlotAllocator, SlotLease};

pub(crate) type SegmentControlResult<T> =
    core::result::Result<core::result::Result<T, SegmentError>, BrokerControlError>;

/// Keyed shared segments.
pub(crate) trait SegmentControl: Send + Sync {
    fn get_segment(&self, request: GetSegmentRequest) -> SegmentControlResult<SegmentId>;

    fn segment_status(&self, id: SegmentId) -> SegmentControlResult<SegmentStatus>;

    fn segment_slot_status(
        &self,
        request: SegmentSlotStatusRequest,
    ) -> SegmentControlResult<SegmentSlotStatus>;

    fn segment_info(&self) -> SegmentControlResult<SegmentInfo>;

    fn set_segment(&self, request: SetSegmentRequest) -> SegmentControlResult<()>;

    fn remove_segment(&self, id: SegmentId) -> SegmentControlResult<()>;

    fn attach_segment(&self, id: SegmentId) -> SegmentControlResult<AttachedSegment>;

    fn release_segment(&self, request: ReleaseSegmentRequest) -> SegmentControlResult<()>;
}

/// Local-core access to the negotiated broker control channel.
///
/// LiteBox owns broker-backed local objects and constructs broker protocol
/// requests. Deployment code owns endpoint selection and supplies the connected
/// transport behind this protocol-level boundary.
///
/// The current interface is intentionally blocking for the initial broker POC.
/// Longer-term broker integrations should move away from blocking control calls
/// once the local-core wait and notification model supports that shape.
pub(crate) trait BrokerControl: SegmentControl {
    fn allocate_child_process(
        &self,
        request: AllocateChildRequest,
    ) -> core::result::Result<ProcessIdentity, BrokerControlError>;

    fn create_namespaces(
        &self,
        request: CreateNamespacesRequest,
    ) -> core::result::Result<(), BrokerControlError>;

    fn join_namespaces(
        &self,
        request: JoinNamespacesRequest,
    ) -> core::result::Result<JoinedNamespaces, BrokerControlError>;

    fn cancel_child_process(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<(), BrokerControlError>;

    /// Creates the control connection for a native clone that will start as the pending child,
    /// returning the token under which the broker delivered the runner's end.
    fn request_child_connection(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<litebox_broker_protocol::SharedObjectToken, BrokerControlError>;

    fn start_child_process(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        payload: &[u8],
    ) -> core::result::Result<(), BrokerControlError>;

    /// Starts the logical guest child using an already-created host runner.
    ///
    /// `runner_descriptor` encodes the platform-specific host identity and control endpoint;
    /// `payload` contains the guest startup state.
    fn start_child_with_existing_runner(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        runner_descriptor: &[u8],
        payload: &[u8],
    ) -> core::result::Result<(), BrokerControlError>;

    fn write_child_memory(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        offset: u64,
        data: &[u8],
    ) -> core::result::Result<(), BrokerControlError>;

    fn exit_child_process(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        exit_status: ProcessExitStatus,
    ) -> core::result::Result<(), BrokerControlError>;

    fn duplicate_objects_to_child(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        handles: &[ObjectHandle],
    ) -> core::result::Result<Vec<ObjectHandle>, BrokerControlError>;

    fn report_exit_status(
        &self,
        exit_status: ProcessExitStatus,
    ) -> core::result::Result<(), BrokerControlError>;

    fn set_child_exit_retention(
        &self,
        enabled: bool,
    ) -> core::result::Result<(), BrokerControlError>;

    fn set_orphan_adoption(&self, enabled: bool) -> core::result::Result<(), BrokerControlError>;

    fn collect_child_exit(
        &self,
        selector: ChildSelector,
    ) -> core::result::Result<ChildExit, BrokerControlError>;

    fn process_info(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<ProcessInfo, BrokerControlError>;

    fn thread_info(
        &self,
        thread_id: ThreadId,
    ) -> core::result::Result<ThreadInfo, BrokerControlError>;

    fn children_cpu_time(&self) -> core::result::Result<CpuTime, BrokerControlError>;

    fn get_resource_limit(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        resource: ResourceKind,
    ) -> core::result::Result<ResourceLimit, BrokerControlError>;

    fn set_resource_limit(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        resource: ResourceKind,
        limit: ResourceLimit,
    ) -> core::result::Result<ResourceLimit, BrokerControlError>;

    fn get_host_names(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<HostNames, BrokerControlError>;

    fn set_host_name(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        kind: HostNameKind,
        name: &HostName,
    ) -> core::result::Result<(), BrokerControlError>;

    fn get_parent_exit_signal(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<u32, BrokerControlError>;

    fn set_parent_exit_signal(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        signal: u32,
    ) -> core::result::Result<(), BrokerControlError>;

    fn open_signals(&self) -> core::result::Result<ObjectHandle, BrokerControlError>;

    fn open_process_handle(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError>;

    fn send_signal(
        &self,
        target: SignalTarget,
        signal: u32,
    ) -> core::result::Result<(), BrokerControlError>;

    fn take_signal(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<SignalEvent, BrokerControlError>;

    fn set_process_group(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        process_group: litebox_broker_protocol::ProcessGroupId,
    ) -> core::result::Result<(), BrokerControlError>;

    fn create_session(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<(), BrokerControlError>;

    fn get_foreground_group(
        &self,
        terminal: ObjectHandle,
    ) -> core::result::Result<
        core::result::Result<ProcessGroupMembership, ProcessGroupError>,
        BrokerControlError,
    >;

    fn set_foreground_group(
        &self,
        terminal: ObjectHandle,
        process_group: litebox_broker_protocol::ProcessGroupId,
    ) -> core::result::Result<core::result::Result<(), ProcessGroupError>, BrokerControlError>;

    fn set_controlling_terminal(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        terminal: ObjectHandle,
    ) -> core::result::Result<core::result::Result<(), ProcessGroupError>, BrokerControlError>;

    fn create_thread(&self) -> core::result::Result<ThreadId, BrokerControlError>;

    fn exit_thread(&self, thread_id: ThreadId) -> core::result::Result<(), BrokerControlError>;

    fn fill_random(
        &self,
        output: &mut dyn ReadBuffer,
    ) -> core::result::Result<(), BrokerControlError>;

    fn create_tcp_socket(
        &self,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError>;

    fn create_udp_socket(
        &self,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError>;

    fn connect_socket(
        &self,
        handle: ObjectHandle,
        address: SocketAddrV4,
    ) -> core::result::Result<SocketOutcome<SocketConnectionStatus>, BrokerControlError>;

    fn bind_socket(
        &self,
        handle: ObjectHandle,
        address: SocketAddrV4,
    ) -> core::result::Result<SocketOutcome<SocketAddrV4>, BrokerControlError>;

    fn listen_socket(
        &self,
        handle: ObjectHandle,
        backlog: u32,
    ) -> core::result::Result<SocketOutcome<SocketAddrV4>, BrokerControlError>;

    fn accept_socket(
        &self,
        handle: ObjectHandle,
        flags: FileOpenFlags,
    ) -> core::result::Result<SocketOutcome<AcceptSocketResponse>, BrokerControlError>;

    fn check_connect_socket(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<SocketOutcome<SocketConnectionStatus>, BrokerControlError>;

    fn get_socket_name(
        &self,
        handle: ObjectHandle,
        peer: bool,
    ) -> core::result::Result<Option<SocketAddrV4>, BrokerControlError>;

    fn take_socket_error(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<Option<SocketError>, BrokerControlError>;

    fn set_socket_error(
        &self,
        handle: ObjectHandle,
        error: SocketError,
    ) -> core::result::Result<(), BrokerControlError>;

    fn send_socket(
        &self,
        handle: ObjectHandle,
        data: &dyn WriteBuffer,
        flags: BrokerSendFlags,
    ) -> core::result::Result<SocketOutcome<usize>, BrokerControlError>;

    fn receive_socket(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
        flags: BrokerReceiveFlags,
        peek_offset: u32,
        peek_length: u32,
        discard: bool,
    ) -> core::result::Result<SocketOutcome<ReceiveSocketResponse>, BrokerControlError>;

    fn send_to_socket(
        &self,
        handle: ObjectHandle,
        data: &dyn WriteBuffer,
        flags: BrokerSendFlags,
        destination: Option<SocketAddrV4>,
    ) -> core::result::Result<SocketOutcome<usize>, BrokerControlError>;

    fn receive_from_socket(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
        flags: BrokerReceiveFromFlags,
    ) -> core::result::Result<SocketOutcome<ReceiveFromSocketResponse>, BrokerControlError>;

    fn shutdown_socket(
        &self,
        handle: ObjectHandle,
        mode: ShutdownMode,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError>;

    fn set_socket_option(
        &self,
        handle: ObjectHandle,
        value: SocketOptionValue,
    ) -> core::result::Result<(), BrokerControlError>;

    fn get_socket_option(
        &self,
        handle: ObjectHandle,
        name: SocketOptionName,
    ) -> core::result::Result<SocketOptionValue, BrokerControlError>;

    fn check_readiness(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<ReadinessFlags, BrokerControlError>;

    fn get_status_flags(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<FileStatusFlags, BrokerControlError>;

    fn set_status_flags(
        &self,
        handle: ObjectHandle,
        mask: FileOpenFlags,
        flags: FileOpenFlags,
    ) -> core::result::Result<(), BrokerControlError>;

    fn read_clocks(
        &self,
    ) -> core::result::Result<(core::time::Duration, core::time::Duration), BrokerControlError>;

    fn create_readiness_queue(&self) -> core::result::Result<ObjectHandle, BrokerControlError>;

    fn add_readiness_queue_entry(
        &self,
        queue: ObjectHandle,
        target: ObjectHandle,
        key: u64,
        interest: ReadinessQueueInterest,
    ) -> core::result::Result<core::result::Result<(), ReadinessQueueError>, BrokerControlError>;

    fn modify_readiness_queue_entry(
        &self,
        queue: ObjectHandle,
        target: ObjectHandle,
        key: u64,
        interest: ReadinessQueueInterest,
    ) -> core::result::Result<core::result::Result<(), ReadinessQueueError>, BrokerControlError>;

    fn remove_readiness_queue_entry(
        &self,
        queue: ObjectHandle,
        target: ObjectHandle,
        key: u64,
    ) -> core::result::Result<core::result::Result<(), ReadinessQueueError>, BrokerControlError>;

    /// Takes up to `events.len()` ready events, which must be between one and
    /// [`MAX_READINESS_QUEUE_EVENTS`], returning how many it stored.
    fn take_ready(
        &self,
        queue: ObjectHandle,
        events: &mut [ReadyEvent],
    ) -> core::result::Result<usize, BrokerControlError>;

    fn open_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        access: FileAccessMode,
        flags: FileOpenFlags,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<ObjectHandle, FileError>, BrokerControlError>;

    /// Reads into at most the first [`MAX_FILE_TRANSFER_SIZE`] bytes of `data`, as the start of
    /// an access spanning all of `data`.
    fn read_file(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
        offset: Option<u64>,
    ) -> core::result::Result<core::result::Result<usize, FileError>, BrokerControlError>;

    /// Writes at most the first [`MAX_FILE_TRANSFER_SIZE`] bytes of `data`, as the start of an
    /// access spanning all of `data`.
    fn write_file(
        &self,
        handle: ObjectHandle,
        data: &dyn WriteBuffer,
        offset: Option<u64>,
    ) -> core::result::Result<core::result::Result<usize, FileError>, BrokerControlError>;

    fn seek_file(
        &self,
        handle: ObjectHandle,
        offset: i64,
        whence: FileSeekWhence,
    ) -> core::result::Result<core::result::Result<u64, FileError>, BrokerControlError>;

    fn truncate_file(
        &self,
        handle: ObjectHandle,
        length: u64,
        reset_offset: bool,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn lock_file(
        &self,
        handle: ObjectHandle,
        operation: FileLockOperation,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn map_file(
        &self,
        handle: ObjectHandle,
        end: u64,
    ) -> core::result::Result<core::result::Result<MapFileResponse, FileError>, BrokerControlError>;

    fn read_directory(
        &self,
        handle: ObjectHandle,
        mode: DirectoryReadMode,
    ) -> Result<
        Result<(ReadDirectoryResponse, Vec<FileDirectoryEntry>), FileError>,
        BrokerControlError,
    >;

    fn path_file_status(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        follow_symlinks: bool,
    ) -> core::result::Result<core::result::Result<FileStatus, FileError>, BrokerControlError>;

    fn read_link_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<String, FileError>, BrokerControlError>;

    fn handle_file_status(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<core::result::Result<FileStatus, FileError>, BrokerControlError>;

    fn set_file_times(
        &self,
        handle: ObjectHandle,
        user: FileUser,
        times: &SetFileTimes,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn handle_file_path(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<core::result::Result<String, FileError>, BrokerControlError>;

    fn chdir(
        &self,
        pending_child: Option<ProcessId>,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> Result<Result<(), FileError>, BrokerControlError>;

    fn fchdir(
        &self,
        pending_child: Option<ProcessId>,
        handle: ObjectHandle,
        user: FileUser,
    ) -> Result<Result<(), FileError>, BrokerControlError>;

    fn getcwd(
        &self,
        pending_child: Option<ProcessId>,
    ) -> Result<Result<String, FileError>, BrokerControlError>;

    fn cwd_status(
        &self,
        pending_child: Option<ProcessId>,
    ) -> Result<Result<FileStatus, FileError>, BrokerControlError>;

    fn set_cwd_times(
        &self,
        pending_child: Option<ProcessId>,
        user: FileUser,
        times: &SetFileTimes,
    ) -> Result<Result<(), FileError>, BrokerControlError>;

    fn set_process_executable(
        &self,
        handle: ObjectHandle,
    ) -> Result<Result<(), FileError>, BrokerControlError>;

    fn is_terminal_file(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<core::result::Result<bool, FileError>, BrokerControlError>;

    fn terminal_control(
        &self,
        handle: ObjectHandle,
        operation: TerminalOperation,
    ) -> core::result::Result<core::result::Result<TerminalResponse, FileError>, BrokerControlError>;

    fn chmod_handle(
        &self,
        handle: ObjectHandle,
        user: FileUser,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn chmod_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn chown_file(
        &self,
        dir: PathAnchor,
        path: &str,
        acting_user: FileUser,
        user: Option<u16>,
        group: Option<u16>,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn symlink_file(
        &self,
        target: &str,
        dir: PathAnchor,
        linkpath: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn unlink_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn rename_file(
        &self,
        old_dir: PathAnchor,
        old_path: &str,
        new_dir: PathAnchor,
        new_path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn mkdir_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn mount_in_mem(
        &self,
        path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn move_mount(
        &self,
        source: &str,
        target: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn rmdir_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    fn create_unix_socket(
        &self,
        socket_type: SocketType,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError>;

    fn create_unix_socket_pair(
        &self,
        socket_type: SocketType,
        flags: FileOpenFlags,
    ) -> core::result::Result<CreateUnixSocketPairResponse, BrokerControlError>;

    fn bind_unix_socket(
        &self,
        handle: ObjectHandle,
        address: &UnixSocketAddress,
        user: FileUser,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<(), UnixSocketError>, BrokerControlError>;

    fn listen_unix_socket(
        &self,
        handle: ObjectHandle,
        backlog: u32,
    ) -> core::result::Result<core::result::Result<(), UnixSocketError>, BrokerControlError>;

    fn connect_unix_socket(
        &self,
        handle: ObjectHandle,
        address: &UnixSocketAddress,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), UnixSocketError>, BrokerControlError>;

    fn accept_unix_socket(
        &self,
        handle: ObjectHandle,
        flags: FileOpenFlags,
    ) -> core::result::Result<core::result::Result<ObjectHandle, UnixSocketError>, BrokerControlError>;

    /// Sends `data` to `address`, or to the connected peer if `address` is
    /// `None`, carrying the objects `objects` refer to, at most
    /// [`MAX_UNIX_SOCKET_OBJECTS`].
    ///
    /// Data that does not fit in one transfer fails with
    /// [`UnixSocketError::MessageTooLarge`], so stream callers send it in
    /// chunks of at most [`UNIX_SOCKET_BUFFER_SIZE`] bytes.
    fn send_unix_socket(
        &self,
        handle: ObjectHandle,
        address: Option<&UnixSocketAddress>,
        objects: &[ObjectHandle],
        data: &dyn WriteBuffer,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<usize, UnixSocketError>, BrokerControlError>;

    /// Receives into at most [`UNIX_SOCKET_BUFFER_SIZE`] bytes of `data`, with
    /// handles to at most `options.max_objects` of the objects the data
    /// carried.
    ///
    /// Returns the broker's response with the sender's name, if
    /// `options.source` is set, and the received objects. The caller owns the
    /// returned handles.
    fn receive_unix_socket(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
        options: ReceiveOptions,
    ) -> core::result::Result<
        core::result::Result<ReceivedUnixSocket, UnixSocketError>,
        BrokerControlError,
    >;

    fn shutdown_unix_socket(
        &self,
        handle: ObjectHandle,
        mode: ShutdownMode,
    ) -> core::result::Result<core::result::Result<(), UnixSocketError>, BrokerControlError>;

    fn unix_socket_name(
        &self,
        handle: ObjectHandle,
        peer: bool,
    ) -> core::result::Result<
        core::result::Result<UnixSocketName, UnixSocketError>,
        BrokerControlError,
    >;

    fn set_unix_socket_option(
        &self,
        handle: ObjectHandle,
        value: SocketOptionValue,
    ) -> core::result::Result<(), BrokerControlError>;

    fn get_unix_socket_option(
        &self,
        handle: ObjectHandle,
        name: SocketOptionName,
    ) -> core::result::Result<SocketOptionValue, BrokerControlError>;

    fn create_vsock_socket(
        &self,
        socket_type: SocketType,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError>;

    fn bind_vsock_socket(
        &self,
        handle: ObjectHandle,
        address: VsockAddress,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError>;

    fn listen_vsock_socket(
        &self,
        handle: ObjectHandle,
        backlog: u32,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError>;

    fn accept_vsock_socket(
        &self,
        handle: ObjectHandle,
        flags: FileOpenFlags,
    ) -> core::result::Result<SocketOutcome<AcceptVsockSocketResponse>, BrokerControlError>;

    fn connect_vsock_socket(
        &self,
        handle: ObjectHandle,
        address: VsockAddress,
    ) -> core::result::Result<SocketOutcome<SocketConnectionStatus>, BrokerControlError>;

    fn check_connect_vsock_socket(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<SocketOutcome<SocketConnectionStatus>, BrokerControlError>;

    fn cancel_connect_vsock_socket(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError>;

    fn take_vsock_socket_error(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<Option<SocketError>, BrokerControlError>;

    /// Sends a prefix of at most [`MAX_SOCKET_TRANSFER_SIZE`] bytes of `data`.
    fn send_vsock_socket(
        &self,
        handle: ObjectHandle,
        data: &dyn WriteBuffer,
    ) -> core::result::Result<SocketOutcome<usize>, BrokerControlError>;

    /// Receives into at most [`MAX_SOCKET_TRANSFER_SIZE`] bytes of `data`.
    fn receive_vsock_socket(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
    ) -> core::result::Result<SocketOutcome<ReceiveSocketResponse>, BrokerControlError>;

    fn shutdown_vsock_socket(
        &self,
        handle: ObjectHandle,
        mode: ShutdownMode,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError>;

    fn vsock_socket_name(
        &self,
        handle: ObjectHandle,
        peer: bool,
    ) -> core::result::Result<Option<VsockAddress>, BrokerControlError>;

    fn issue_shared_memory_id(&self) -> core::result::Result<SharedMemoryId, BrokerControlError>;

    fn create_futex_waiter(&self) -> core::result::Result<ObjectHandle, BrokerControlError>;

    fn futex_arm(
        &self,
        key: SharedFutexKey,
        bitset: u32,
        waiter: ObjectHandle,
    ) -> core::result::Result<(), BrokerControlError>;

    fn futex_wake(
        &self,
        key: SharedFutexKey,
        count: u32,
        bitset: u32,
    ) -> core::result::Result<u32, BrokerControlError>;

    fn futex_disarm(&self, waiter: ObjectHandle) -> core::result::Result<bool, BrokerControlError>;

    fn fd_request(&self, request: FdRequest) -> Result<FdResponse, BrokerControlError>;

    fn fd_io(
        &self,
        pending_child: Option<ProcessId>,
        file: FdIoTarget,
        write: bool,
        more: bool,
        bytes: &mut [u8],
    ) -> Result<FdResponse, BrokerControlError>;

    fn accept_unix_fd(
        &self,
        request: FdRequest,
    ) -> Result<(FdResponse, Option<UnixSocketName>), BrokerControlError>;

    fn list_fds(
        &self,
        pending_child: Option<ProcessId>,
        exec: bool,
    ) -> Result<(u64, Vec<FdInfo>), BrokerControlError>;

    #[allow(clippy::too_many_arguments)]
    fn open_fd(
        &self,
        pending_child: Option<ProcessId>,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        access: FileAccessMode,
        flags: FileOpenFlags,
        mode: FileMode,
        cloexec: bool,
    ) -> Result<FdResponse, BrokerControlError>;

    fn close_object(&self, handle: ObjectHandle) -> core::result::Result<(), BrokerControlError>;

    fn fail_connection(&self);
}

pub(crate) struct BrokerPollableRegistry<Platform: RawSyncPrimitivesProvider> {
    pollables: Mutex<Platform, HashMap<ObjectHandle, RegisteredPollable<Platform>>>,
}

struct RegisteredPollable<Platform: RawSyncPrimitivesProvider> {
    pollee: Weak<Pollee<Platform>>,
    temporary_users: usize,
}

/// A lease on the local pollable shared by waiters on one broker-owned open file.
pub struct FdPollable<Platform: RawSyncPrimitivesProvider> {
    registry: Arc<BrokerPollableRegistry<Platform>>,
    handle: ObjectHandle,
    pollee: Arc<Pollee<Platform>>,
}

impl<Platform: RawSyncPrimitivesProvider> FdPollable<Platform> {
    /// Returns the pollable to attach an observer to.
    #[must_use]
    pub fn pollee(&self) -> &Pollee<Platform> {
        &self.pollee
    }
}

impl<Platform: RawSyncPrimitivesProvider> Drop for FdPollable<Platform> {
    fn drop(&mut self) {
        let mut pollables = self.registry.pollables.lock();
        let registered = pollables.get_mut(&self.handle).unwrap();
        registered.temporary_users -= 1;
        if registered.temporary_users == 0 {
            pollables.remove(&self.handle);
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider> BrokerPollableRegistry<Platform> {
    pub(crate) fn new() -> Self {
        Self {
            pollables: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn temporary_pollable(self: &Arc<Self>, handle: ObjectHandle) -> FdPollable<Platform>
    where
        Platform: TimeProvider,
    {
        let mut pollables = self.pollables.lock();
        let registered = pollables
            .entry(handle)
            .or_insert_with(|| RegisteredPollable {
                pollee: Weak::new(),
                temporary_users: 0,
            });
        let pollee = registered.pollee.upgrade().unwrap_or_else(|| {
            let pollee = Arc::new(Pollee::new());
            registered.pollee = Arc::downgrade(&pollee);
            pollee
        });
        registered.temporary_users += 1;
        FdPollable {
            registry: self.clone(),
            handle,
            pollee,
        }
    }

    pub(crate) fn register_pollable(&self, handle: ObjectHandle, pollee: &Arc<Pollee<Platform>>) {
        // A borrowed view's last Arc can disappear just before its destructor unregisters.
        self.pollables.lock().insert(
            handle,
            RegisteredPollable {
                pollee: Arc::downgrade(pollee),
                temporary_users: 0,
            },
        );
    }

    pub(crate) fn unregister_pollable(&self, handle: ObjectHandle, pollee: &Arc<Pollee<Platform>>) {
        let mut pollables = self.pollables.lock();
        if pollables.get(&handle).is_some_and(|current| {
            current.temporary_users == 0
                && core::ptr::eq(current.pollee.as_ptr(), Arc::as_ptr(pollee))
        }) {
            pollables.remove(&handle);
        }
    }

    pub(crate) fn notify_readiness(&self, handle: ObjectHandle, readiness: ReadinessFlags)
    where
        Platform: TimeProvider,
    {
        let events = readiness_events(readiness);
        let pollee = {
            let mut pollables = self.pollables.lock();
            let pollee = pollables
                .get(&handle)
                .and_then(|entry| entry.pollee.upgrade());
            if pollee.is_none() {
                pollables.remove(&handle);
            }
            pollee
        };
        if let Some(pollee) = pollee {
            if events.is_empty() {
                pollee.wake_observers();
            } else {
                pollee.notify_observers(events);
            }
        }
    }

    fn notify_all(&self, events: Events)
    where
        Platform: TimeProvider,
    {
        let pollables = {
            let mut pollables = Vec::new();
            self.pollables.lock().retain(|_, registered| {
                let Some(pollee) = registered.pollee.upgrade() else {
                    return false;
                };
                pollables.push(pollee);
                true
            });
            pollables
        };
        for pollee in pollables {
            pollee.notify_observers(events);
        }
    }
}

pub(crate) struct BrokerLocalControl<
    Platform: RawSyncPrimitivesProvider,
    Channel: LocalCallChannel + Send + Sync,
> {
    local: Mutex<Platform, Option<Arc<BrokerLocal<Channel>>>>,
    pollable_registry: Arc<BrokerPollableRegistry<Platform>>,
    slot_allocator: SlotAllocator<Platform>,
}

impl<Platform, Channel> BrokerLocalControl<Platform, Channel>
where
    Platform: RawSyncPrimitivesProvider + TimeProvider,
    Channel: LocalCallChannel + Send + Sync,
{
    pub(crate) fn new(
        local: BrokerLocal<Channel>,
        pollable_registry: Arc<BrokerPollableRegistry<Platform>>,
    ) -> Self {
        Self {
            local: Mutex::new(Some(Arc::new(local))),
            pollable_registry,
            slot_allocator: SlotAllocator::new(),
        }
    }

    fn request<T>(
        &self,
        request: impl FnOnce(&BrokerLocal<Channel>) -> litebox_broker_local::Result<T, Channel::Error>,
    ) -> core::result::Result<T, BrokerControlError> {
        let connection = {
            let local = self.local.lock();
            let Some(connection) = local.as_ref() else {
                return Err(BrokerControlError::AssociationFailed);
            };
            Arc::clone(connection)
        };
        let result = request(&connection).map_err(BrokerControlError::from);
        if matches!(result.as_ref(), Err(BrokerControlError::AssociationFailed)) {
            self.fail_association();
        }
        result
    }

    fn acquire_shared_buffer(
        &self,
        length: usize,
    ) -> core::result::Result<SlotLease<'_, Platform>, BrokerControlError> {
        let length = u32::try_from(length)
            .map_err(|_| BrokerControlError::Broker(ErrorCode::ResourceExhausted))?;
        match self.slot_allocator.acquire(length) {
            Ok(lease) => Ok(lease),
            Err(AcquireError::TooLarge) => {
                Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted))
            }
            Err(AcquireError::AssociationFailed) => {
                self.fail_association();
                Err(BrokerControlError::AssociationFailed)
            }
        }
    }

    fn acquire_file_path_buffer(
        &self,
        path: &str,
    ) -> core::result::Result<SlotLease<'_, Platform>, BrokerControlError> {
        if path.len() > SHARED_BUFFER_SLOT_SIZE as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        self.acquire_shared_buffer(path.len())
    }

    /// Acquires a whole slot that carries `path` to the broker and a resulting path back.
    fn acquire_file_path_result_buffer(
        &self,
        path: &str,
    ) -> core::result::Result<SlotLease<'_, Platform>, BrokerControlError> {
        if path.len() > SHARED_BUFFER_SLOT_SIZE as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        self.acquire_shared_buffer(SHARED_BUFFER_SLOT_SIZE as usize)
    }

    fn fail_association(&self) {
        self.slot_allocator.fail();
        if self.local.lock().take().is_some() {
            self.pollable_registry.notify_all(Events::ERR);
        }
    }
}

impl<Platform, Channel> SegmentControl for BrokerLocalControl<Platform, Channel>
where
    Platform: RawSyncPrimitivesProvider + TimeProvider,
    Channel: LocalCallChannel + Send + Sync,
{
    fn get_segment(&self, request: GetSegmentRequest) -> SegmentControlResult<SegmentId> {
        self.request(|local| local.get_segment(request))
    }

    fn segment_status(&self, id: SegmentId) -> SegmentControlResult<SegmentStatus> {
        self.request(|local| local.segment_status(id))
    }

    fn segment_slot_status(
        &self,
        request: SegmentSlotStatusRequest,
    ) -> SegmentControlResult<SegmentSlotStatus> {
        self.request(|local| local.segment_slot_status(request))
    }

    fn segment_info(&self) -> SegmentControlResult<SegmentInfo> {
        self.request(BrokerLocal::segment_info)
    }

    fn set_segment(&self, request: SetSegmentRequest) -> SegmentControlResult<()> {
        self.request(|local| local.set_segment(request))
    }

    fn remove_segment(&self, id: SegmentId) -> SegmentControlResult<()> {
        self.request(|local| local.remove_segment(id))
    }

    fn attach_segment(&self, id: SegmentId) -> SegmentControlResult<AttachedSegment> {
        self.request(|local| local.attach_segment(id))
    }

    fn release_segment(&self, request: ReleaseSegmentRequest) -> SegmentControlResult<()> {
        self.request(|local| local.release_segment(request))
    }
}

impl<Platform, Channel> BrokerControl for BrokerLocalControl<Platform, Channel>
where
    Platform: RawSyncPrimitivesProvider + TimeProvider,
    Channel: LocalCallChannel + Send + Sync,
{
    fn allocate_child_process(
        &self,
        request: AllocateChildRequest,
    ) -> core::result::Result<ProcessIdentity, BrokerControlError> {
        self.request(|local| local.allocate_child_process(request))
    }

    fn create_namespaces(
        &self,
        request: CreateNamespacesRequest,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.create_namespaces(request))
    }

    fn join_namespaces(
        &self,
        request: JoinNamespacesRequest,
    ) -> core::result::Result<JoinedNamespaces, BrokerControlError> {
        self.request(|local| local.join_namespaces(request))
    }

    fn cancel_child_process(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.cancel_child_process(child_process_id))
    }

    fn request_child_connection(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<litebox_broker_protocol::SharedObjectToken, BrokerControlError> {
        self.request(|local| local.request_child_connection(child_process_id))
    }

    fn start_child_process(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        payload: &[u8],
    ) -> core::result::Result<(), BrokerControlError> {
        if payload.len() > MAX_PROCESS_BOOTSTRAP_SIZE as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let shared_buffer_lease = self.acquire_shared_buffer(payload.len())?;
        self.request(|local| {
            local.start_child_process(child_process_id, shared_buffer_lease.sequence(), payload)
        })
    }

    fn start_child_with_existing_runner(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        runner_descriptor: &[u8],
        payload: &[u8],
    ) -> core::result::Result<(), BrokerControlError> {
        use litebox_broker_protocol::process::{
            MAX_EXISTING_RUNNER_START_SIZE, MAX_RUNNER_DESCRIPTOR_SIZE,
        };

        if runner_descriptor.len() > MAX_RUNNER_DESCRIPTOR_SIZE as usize
            || payload.len() > MAX_PROCESS_BOOTSTRAP_SIZE as usize
        {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let length = runner_descriptor
            .len()
            .checked_add(payload.len())
            .filter(|length| *length <= MAX_EXISTING_RUNNER_START_SIZE as usize)
            .ok_or(BrokerControlError::Broker(ErrorCode::ResourceExhausted))?;
        let shared_buffer_lease = self.acquire_shared_buffer(length)?;
        self.request(|local| {
            local.start_child_with_existing_runner(
                child_process_id,
                shared_buffer_lease.sequence(),
                runner_descriptor,
                payload,
            )
        })
    }

    fn write_child_memory(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        offset: u64,
        data: &[u8],
    ) -> core::result::Result<(), BrokerControlError> {
        if data.is_empty() || data.len() > MAX_CHILD_MEMORY_WRITE_SIZE as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let lease = self.acquire_shared_buffer(data.len())?;
        self.request(|local| {
            local.write_child_memory(child_process_id, offset, lease.sequence(), data)
        })
    }

    fn exit_child_process(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        exit_status: ProcessExitStatus,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.exit_child_process(child_process_id, exit_status))
    }

    fn duplicate_objects_to_child(
        &self,
        child_process_id: litebox_broker_protocol::ProcessId,
        handles: &[ObjectHandle],
    ) -> core::result::Result<Vec<ObjectHandle>, BrokerControlError> {
        if handles.is_empty() {
            return Ok(Vec::new());
        }
        if handles.len() > MAX_CHILD_OBJECT_DUPLICATES as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let lease = self.acquire_shared_buffer(handles.len() * size_of::<u64>())?;
        self.request(|local| {
            local.duplicate_objects_to_child(child_process_id, lease.sequence(), handles)
        })
    }

    fn report_exit_status(
        &self,
        exit_status: ProcessExitStatus,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.report_exit_status(exit_status))
    }

    fn set_child_exit_retention(
        &self,
        enabled: bool,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.set_child_exit_retention(enabled))
    }

    fn set_orphan_adoption(&self, enabled: bool) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.set_orphan_adoption(enabled))
    }

    fn collect_child_exit(
        &self,
        selector: ChildSelector,
    ) -> core::result::Result<ChildExit, BrokerControlError> {
        self.request(|local| local.collect_child_exit(selector))
    }

    fn process_info(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<ProcessInfo, BrokerControlError> {
        self.request(|local| local.process_info(process_id))
    }

    fn thread_info(
        &self,
        thread_id: ThreadId,
    ) -> core::result::Result<ThreadInfo, BrokerControlError> {
        self.request(|local| local.thread_info(thread_id))
    }

    fn children_cpu_time(&self) -> core::result::Result<CpuTime, BrokerControlError> {
        self.request(BrokerLocal::children_cpu_time)
    }

    fn get_resource_limit(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        resource: ResourceKind,
    ) -> core::result::Result<ResourceLimit, BrokerControlError> {
        self.request(|local| local.get_resource_limit(process_id, resource))
    }

    fn set_resource_limit(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        resource: ResourceKind,
        limit: ResourceLimit,
    ) -> core::result::Result<ResourceLimit, BrokerControlError> {
        self.request(|local| local.set_resource_limit(process_id, resource, limit))
    }

    fn get_host_names(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<HostNames, BrokerControlError> {
        let lease = self.acquire_shared_buffer(2 * MAX_HOST_NAME_SIZE as usize)?;
        self.request(|local| local.get_host_names(process_id, lease.sequence()))
    }

    fn set_host_name(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        kind: HostNameKind,
        name: &HostName,
    ) -> core::result::Result<(), BrokerControlError> {
        let lease = self.acquire_shared_buffer(name.as_bytes().len())?;
        self.request(|local| local.set_host_name(process_id, kind, lease.sequence(), name))
    }

    fn get_parent_exit_signal(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<u32, BrokerControlError> {
        self.request(|local| local.get_parent_exit_signal(process_id))
    }

    fn set_parent_exit_signal(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        signal: u32,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.set_parent_exit_signal(process_id, signal))
    }

    fn open_signals(&self) -> core::result::Result<ObjectHandle, BrokerControlError> {
        self.request(BrokerLocal::open_signals)
    }

    fn open_process_handle(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError> {
        self.request(|local| local.open_process_handle(process_id, flags))
    }

    fn send_signal(
        &self,
        target: SignalTarget,
        signal: u32,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.send_signal(target, signal))
    }

    fn take_signal(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<SignalEvent, BrokerControlError> {
        self.request(|local| local.take_signal(handle))
    }

    fn set_process_group(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        process_group: litebox_broker_protocol::ProcessGroupId,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.set_process_group(process_id, process_group))
    }

    fn create_session(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.create_session(process_id))
    }

    fn get_foreground_group(
        &self,
        terminal: ObjectHandle,
    ) -> core::result::Result<
        core::result::Result<ProcessGroupMembership, ProcessGroupError>,
        BrokerControlError,
    > {
        self.request(|local| local.get_foreground_group(terminal))
    }

    fn set_foreground_group(
        &self,
        terminal: ObjectHandle,
        process_group: litebox_broker_protocol::ProcessGroupId,
    ) -> core::result::Result<core::result::Result<(), ProcessGroupError>, BrokerControlError> {
        self.request(|local| local.set_foreground_group(terminal, process_group))
    }

    fn set_controlling_terminal(
        &self,
        process_id: litebox_broker_protocol::ProcessId,
        terminal: ObjectHandle,
    ) -> core::result::Result<core::result::Result<(), ProcessGroupError>, BrokerControlError> {
        self.request(|local| local.set_controlling_terminal(process_id, terminal))
    }

    fn create_thread(&self) -> core::result::Result<ThreadId, BrokerControlError> {
        self.request(BrokerLocal::create_thread)
    }

    fn exit_thread(&self, thread_id: ThreadId) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.exit_thread(thread_id))
    }

    fn fill_random(
        &self,
        output: &mut dyn ReadBuffer,
    ) -> core::result::Result<(), BrokerControlError> {
        if output.len() > MAX_RANDOM_TRANSFER_SIZE as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let lease = self.acquire_shared_buffer(output.len())?;
        self.request(|local| local.fill_random(lease.sequence(), output))
    }

    fn create_tcp_socket(
        &self,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError> {
        self.request(|local| local.create_tcp_socket(flags))
    }

    fn create_udp_socket(
        &self,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError> {
        self.request(|local| local.create_udp_socket(flags))
    }

    fn connect_socket(
        &self,
        handle: ObjectHandle,
        address: SocketAddrV4,
    ) -> core::result::Result<SocketOutcome<SocketConnectionStatus>, BrokerControlError> {
        self.request(|local| local.connect_socket(handle, address))
            .map(|result| match result {
                Ok(status) => SocketOutcome::Completed(status),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn bind_socket(
        &self,
        handle: ObjectHandle,
        address: SocketAddrV4,
    ) -> core::result::Result<SocketOutcome<SocketAddrV4>, BrokerControlError> {
        self.request(|local| local.bind_socket(handle, address))
            .map(|result| match result {
                Ok(address) => SocketOutcome::Completed(address),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn listen_socket(
        &self,
        handle: ObjectHandle,
        backlog: u32,
    ) -> core::result::Result<SocketOutcome<SocketAddrV4>, BrokerControlError> {
        self.request(|local| local.listen_socket(handle, backlog))
            .map(|result| match result {
                Ok(address) => SocketOutcome::Completed(address),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn accept_socket(
        &self,
        handle: ObjectHandle,
        flags: FileOpenFlags,
    ) -> core::result::Result<SocketOutcome<AcceptSocketResponse>, BrokerControlError> {
        self.request(|local| local.accept_socket(handle, flags))
            .map(|result| match result {
                Ok(accepted) => SocketOutcome::Completed(accepted),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn check_connect_socket(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<SocketOutcome<SocketConnectionStatus>, BrokerControlError> {
        self.request(|local| local.check_connect_socket(handle))
            .map(|result| match result {
                Ok(status) => SocketOutcome::Completed(status),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn get_socket_name(
        &self,
        handle: ObjectHandle,
        peer: bool,
    ) -> core::result::Result<Option<SocketAddrV4>, BrokerControlError> {
        self.request(|local| local.get_socket_name(handle, peer))
    }

    fn take_socket_error(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<Option<SocketError>, BrokerControlError> {
        self.request(|local| local.take_socket_error(handle))
    }

    fn set_socket_error(
        &self,
        handle: ObjectHandle,
        error: SocketError,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.set_socket_error(handle, error))
    }

    fn send_socket(
        &self,
        handle: ObjectHandle,
        data: &dyn WriteBuffer,
        flags: BrokerSendFlags,
    ) -> core::result::Result<SocketOutcome<usize>, BrokerControlError> {
        if data.len() > MAX_SOCKET_TRANSFER_SIZE as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let lease = self.acquire_shared_buffer(data.len())?;
        self.request(|local| local.send_socket(handle, lease.sequence(), data, flags))
            .map(|result| match result {
                Ok(sent) => SocketOutcome::Completed(sent),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn receive_socket(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
        flags: BrokerReceiveFlags,
        peek_offset: u32,
        peek_length: u32,
        discard: bool,
    ) -> core::result::Result<SocketOutcome<ReceiveSocketResponse>, BrokerControlError> {
        if data.len() > MAX_SOCKET_TRANSFER_SIZE as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let lease = self.acquire_shared_buffer(data.len())?;
        self.request(|local| {
            local.receive_socket(
                litebox_broker_protocol::socket::ReceiveSocketRequest {
                    handle,
                    buffer: lease.sequence(),
                    flags,
                    peek_offset,
                    peek_length,
                },
                data,
                !discard,
            )
        })
        .map(|result| match result {
            Ok(received) => SocketOutcome::Completed(received),
            Err(error) => SocketOutcome::Failed(error),
        })
    }

    fn send_to_socket(
        &self,
        handle: ObjectHandle,
        data: &dyn WriteBuffer,
        flags: BrokerSendFlags,
        destination: Option<SocketAddrV4>,
    ) -> core::result::Result<SocketOutcome<usize>, BrokerControlError> {
        if data.len() > MAX_UDP_DATAGRAM_SIZE as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let lease = self.acquire_shared_buffer(data.len())?;
        self.request(|local| {
            local.send_to_socket(handle, lease.sequence(), data, flags, destination)
        })
        .map(|result| match result {
            Ok(sent) => SocketOutcome::Completed(sent),
            Err(error) => SocketOutcome::Failed(error),
        })
    }

    fn receive_from_socket(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
        flags: BrokerReceiveFromFlags,
    ) -> core::result::Result<SocketOutcome<ReceiveFromSocketResponse>, BrokerControlError> {
        if data.len() > MAX_UDP_DATAGRAM_SIZE as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let lease = self.acquire_shared_buffer(data.len())?;
        self.request(|local| local.receive_from_socket(handle, lease.sequence(), data, flags))
            .map(|result| match result {
                Ok(received) => SocketOutcome::Completed(received),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn shutdown_socket(
        &self,
        handle: ObjectHandle,
        mode: ShutdownMode,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError> {
        self.request(|local| local.shutdown_socket(handle, mode))
            .map(|result| match result {
                Ok(()) => SocketOutcome::Completed(()),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn set_socket_option(
        &self,
        handle: ObjectHandle,
        value: SocketOptionValue,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.set_socket_option(handle, value))
    }

    fn get_socket_option(
        &self,
        handle: ObjectHandle,
        name: SocketOptionName,
    ) -> core::result::Result<SocketOptionValue, BrokerControlError> {
        self.request(|local| local.get_socket_option(handle, name))
    }

    fn check_readiness(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<ReadinessFlags, BrokerControlError> {
        self.request(|local| local.check_readiness(handle))
    }

    fn get_status_flags(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<FileStatusFlags, BrokerControlError> {
        self.request(|local| local.get_status_flags(handle))
    }

    fn set_status_flags(
        &self,
        handle: ObjectHandle,
        mask: FileOpenFlags,
        flags: FileOpenFlags,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.set_status_flags(handle, mask, flags))
    }

    fn read_clocks(
        &self,
    ) -> core::result::Result<(core::time::Duration, core::time::Duration), BrokerControlError>
    {
        self.request(BrokerLocal::read_clocks)
    }

    fn create_readiness_queue(&self) -> core::result::Result<ObjectHandle, BrokerControlError> {
        self.request(BrokerLocal::create_readiness_queue)
    }

    fn add_readiness_queue_entry(
        &self,
        queue: ObjectHandle,
        target: ObjectHandle,
        key: u64,
        interest: ReadinessQueueInterest,
    ) -> core::result::Result<core::result::Result<(), ReadinessQueueError>, BrokerControlError>
    {
        self.request(|local| local.add_readiness_queue_entry(queue, target, key, interest))
    }

    fn modify_readiness_queue_entry(
        &self,
        queue: ObjectHandle,
        target: ObjectHandle,
        key: u64,
        interest: ReadinessQueueInterest,
    ) -> core::result::Result<core::result::Result<(), ReadinessQueueError>, BrokerControlError>
    {
        self.request(|local| local.modify_readiness_queue_entry(queue, target, key, interest))
    }

    fn remove_readiness_queue_entry(
        &self,
        queue: ObjectHandle,
        target: ObjectHandle,
        key: u64,
    ) -> core::result::Result<core::result::Result<(), ReadinessQueueError>, BrokerControlError>
    {
        self.request(|local| local.remove_readiness_queue_entry(queue, target, key))
    }

    fn take_ready(
        &self,
        queue: ObjectHandle,
        events: &mut [ReadyEvent],
    ) -> core::result::Result<usize, BrokerControlError> {
        assert!(
            (1..=MAX_READINESS_QUEUE_EVENTS as usize).contains(&events.len()),
            "a take must request between one and MAX_READINESS_QUEUE_EVENTS events"
        );
        let lease = self.acquire_shared_buffer(events.len() * READY_EVENT_SIZE as usize)?;
        self.request(|local| local.take_ready(queue, lease.sequence(), events))
    }

    fn open_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        access: FileAccessMode,
        flags: FileOpenFlags,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<ObjectHandle, FileError>, BrokerControlError>
    {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| {
            local.open_file(lease.sequence(), dir, path, user, access, flags, mode)
        })
    }

    fn read_file(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
        offset: Option<u64>,
    ) -> core::result::Result<core::result::Result<usize, FileError>, BrokerControlError> {
        let access_len = data.len() as u64;
        let length = data.len().min(MAX_FILE_TRANSFER_SIZE as usize);
        let data = &mut data.sub_buffer(0, length);
        let lease = self.acquire_shared_buffer(length)?;
        self.request(|local| local.read_file(handle, lease.sequence(), data, offset, access_len))
    }

    fn write_file(
        &self,
        handle: ObjectHandle,
        data: &dyn WriteBuffer,
        offset: Option<u64>,
    ) -> core::result::Result<core::result::Result<usize, FileError>, BrokerControlError> {
        let access_len = data.len() as u64;
        let length = data.len().min(MAX_FILE_TRANSFER_SIZE as usize);
        let data = &data.sub_buffer(0, length);
        let lease = self.acquire_shared_buffer(length)?;
        self.request(|local| local.write_file(handle, lease.sequence(), data, offset, access_len))
    }

    fn seek_file(
        &self,
        handle: ObjectHandle,
        offset: i64,
        whence: FileSeekWhence,
    ) -> core::result::Result<core::result::Result<u64, FileError>, BrokerControlError> {
        self.request(|local| local.seek_file(handle, offset, whence))
    }

    fn truncate_file(
        &self,
        handle: ObjectHandle,
        length: u64,
        reset_offset: bool,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        self.request(|local| local.truncate_file(handle, length, reset_offset))
    }

    fn lock_file(
        &self,
        handle: ObjectHandle,
        operation: FileLockOperation,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        self.request(|local| local.lock_file(handle, operation))
    }

    fn map_file(
        &self,
        handle: ObjectHandle,
        end: u64,
    ) -> core::result::Result<core::result::Result<MapFileResponse, FileError>, BrokerControlError>
    {
        self.request(|local| local.map_file(handle, end))
    }

    fn read_directory(
        &self,
        handle: ObjectHandle,
        mode: DirectoryReadMode,
    ) -> Result<
        Result<(ReadDirectoryResponse, Vec<FileDirectoryEntry>), FileError>,
        BrokerControlError,
    > {
        let length = match mode {
            DirectoryReadMode::List(_) => SHARED_BUFFER_SLOT_SIZE as usize,
            // A broker entry encodes to name+31 bytes, while a Linux dirent is at least
            // name+20 rounded up to 8. The worst ratio (4-byte name: 35 vs 24) is under 1.5,
            // so 1.5x the guest capacity plus the count prefix suffices, and glibc's 32 KiB
            // getdents buffer fits in one shared-buffer slot.
            DirectoryReadMode::Cursor(budget) => {
                (budget.capacity as usize).saturating_mul(3) / 2
                    + size_of::<u32>().min(MAX_FILE_TRANSFER_SIZE as usize)
            }
        };
        let lease = self.acquire_shared_buffer(length)?;
        self.request(|local| local.read_directory(handle, lease.sequence(), mode))
    }

    fn path_file_status(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        follow_symlinks: bool,
    ) -> core::result::Result<core::result::Result<FileStatus, FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| {
            local.path_file_status(lease.sequence(), dir, path, user, follow_symlinks)
        })
    }

    fn read_link_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<String, FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_result_buffer(path)?;
        self.request(|local| local.read_link_file(lease.sequence(), dir, path, user))
    }

    fn handle_file_status(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<core::result::Result<FileStatus, FileError>, BrokerControlError> {
        self.request(|local| local.handle_file_status(handle))
    }

    fn set_file_times(
        &self,
        handle: ObjectHandle,
        user: FileUser,
        times: &SetFileTimes,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        self.request(|local| local.set_file_times(handle, user, times))
    }

    fn handle_file_path(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<core::result::Result<String, FileError>, BrokerControlError> {
        let lease = self.acquire_shared_buffer(SHARED_BUFFER_SLOT_SIZE as usize)?;
        self.request(|local| local.handle_file_path(handle, lease.sequence()))
    }

    fn chdir(
        &self,
        pending_child: Option<ProcessId>,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> Result<Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| local.chdir(lease.sequence(), pending_child, dir, path, user))
    }

    fn fchdir(
        &self,
        pending_child: Option<ProcessId>,
        handle: ObjectHandle,
        user: FileUser,
    ) -> Result<Result<(), FileError>, BrokerControlError> {
        self.request(|local| local.fchdir(pending_child, handle, user))
    }

    fn getcwd(
        &self,
        pending_child: Option<ProcessId>,
    ) -> Result<Result<String, FileError>, BrokerControlError> {
        let lease = self.acquire_shared_buffer(SHARED_BUFFER_SLOT_SIZE as usize)?;
        self.request(|local| local.getcwd(pending_child, lease.sequence()))
    }

    fn cwd_status(
        &self,
        pending_child: Option<ProcessId>,
    ) -> Result<Result<FileStatus, FileError>, BrokerControlError> {
        self.request(|local| local.cwd_status(pending_child))
    }

    fn set_cwd_times(
        &self,
        pending_child: Option<ProcessId>,
        user: FileUser,
        times: &SetFileTimes,
    ) -> Result<Result<(), FileError>, BrokerControlError> {
        self.request(|local| local.set_cwd_times(pending_child, user, times))
    }

    fn set_process_executable(
        &self,
        handle: ObjectHandle,
    ) -> Result<Result<(), FileError>, BrokerControlError> {
        self.request(|local| local.set_process_executable(handle))
    }

    fn is_terminal_file(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<core::result::Result<bool, FileError>, BrokerControlError> {
        self.request(|local| local.is_terminal_file(handle))
    }

    fn terminal_control(
        &self,
        handle: ObjectHandle,
        operation: TerminalOperation,
    ) -> core::result::Result<core::result::Result<TerminalResponse, FileError>, BrokerControlError>
    {
        self.request(|local| local.terminal_control(handle, operation))
    }

    fn chmod_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| local.chmod_file(lease.sequence(), dir, path, user, mode))
    }

    fn chmod_handle(
        &self,
        handle: ObjectHandle,
        user: FileUser,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        self.request(|local| local.chmod_handle(handle, user, mode))
    }

    fn chown_file(
        &self,
        dir: PathAnchor,
        path: &str,
        acting_user: FileUser,
        user: Option<u16>,
        group: Option<u16>,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| {
            local.chown_file(lease.sequence(), dir, path, acting_user, user, group)
        })
    }

    fn symlink_file(
        &self,
        target: &str,
        dir: PathAnchor,
        linkpath: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let length = linkpath
            .len()
            .checked_add(target.len())
            .filter(|length| *length <= SHARED_BUFFER_SLOT_SIZE as usize)
            .ok_or(BrokerControlError::Broker(ErrorCode::ResourceExhausted))?;
        let lease = self.acquire_shared_buffer(length)?;
        self.request(|local| local.symlink_file(lease.sequence(), target, dir, linkpath, user))
    }

    fn unlink_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| local.unlink_file(lease.sequence(), dir, path, user))
    }

    fn rename_file(
        &self,
        old_dir: PathAnchor,
        old_path: &str,
        new_dir: PathAnchor,
        new_path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let length = old_path
            .len()
            .checked_add(new_path.len())
            .filter(|&length| length <= SHARED_BUFFER_SLOT_SIZE as usize)
            .ok_or(BrokerControlError::Broker(ErrorCode::ResourceExhausted))?;
        let lease = self.acquire_shared_buffer(length)?;
        self.request(|local| {
            local.rename_file(lease.sequence(), old_dir, old_path, new_dir, new_path, user)
        })
    }

    fn mkdir_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| local.mkdir_file(lease.sequence(), dir, path, user, mode))
    }

    fn mount_in_mem(
        &self,
        path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| local.mount_in_mem(lease.sequence(), path, user))
    }

    fn move_mount(
        &self,
        source: &str,
        target: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let length = source
            .len()
            .checked_add(target.len())
            .filter(|&length| length <= SHARED_BUFFER_SLOT_SIZE as usize)
            .ok_or(BrokerControlError::Broker(ErrorCode::ResourceExhausted))?;
        let lease = self.acquire_shared_buffer(length)?;
        self.request(|local| local.move_mount(lease.sequence(), source, target, user))
    }

    fn rmdir_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| local.rmdir_file(lease.sequence(), dir, path, user))
    }

    fn create_unix_socket(
        &self,
        socket_type: SocketType,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError> {
        self.request(|local| local.create_unix_socket(socket_type, flags))
    }

    fn create_unix_socket_pair(
        &self,
        socket_type: SocketType,
        flags: FileOpenFlags,
    ) -> core::result::Result<CreateUnixSocketPairResponse, BrokerControlError> {
        self.request(|local| local.create_unix_socket_pair(socket_type, flags))
    }

    fn bind_unix_socket(
        &self,
        handle: ObjectHandle,
        address: &UnixSocketAddress,
        user: FileUser,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<(), UnixSocketError>, BrokerControlError> {
        let Some(address) = address.encode() else {
            return Ok(Err(UnixSocketError::InvalidArgument));
        };
        let lease = self.acquire_shared_buffer(address.len())?;
        self.request(|local| local.bind_unix_socket(handle, lease.sequence(), &address, user, mode))
    }

    fn listen_unix_socket(
        &self,
        handle: ObjectHandle,
        backlog: u32,
    ) -> core::result::Result<core::result::Result<(), UnixSocketError>, BrokerControlError> {
        self.request(|local| local.listen_unix_socket(handle, backlog))
    }

    fn connect_unix_socket(
        &self,
        handle: ObjectHandle,
        address: &UnixSocketAddress,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<(), UnixSocketError>, BrokerControlError> {
        let Some(address) = address.encode() else {
            return Ok(Err(UnixSocketError::InvalidArgument));
        };
        let lease = self.acquire_shared_buffer(address.len())?;
        self.request(|local| local.connect_unix_socket(handle, lease.sequence(), &address, user))
    }

    fn accept_unix_socket(
        &self,
        handle: ObjectHandle,
        flags: FileOpenFlags,
    ) -> core::result::Result<core::result::Result<ObjectHandle, UnixSocketError>, BrokerControlError>
    {
        self.request(|local| local.accept_unix_socket(handle, flags))
    }

    fn send_unix_socket(
        &self,
        handle: ObjectHandle,
        address: Option<&UnixSocketAddress>,
        objects: &[ObjectHandle],
        data: &dyn WriteBuffer,
        user: FileUser,
    ) -> core::result::Result<core::result::Result<usize, UnixSocketError>, BrokerControlError>
    {
        if objects.len() > MAX_UNIX_SOCKET_OBJECTS as usize {
            return Err(BrokerControlError::Broker(ErrorCode::ResourceExhausted));
        }
        let address = match address {
            Some(address) => match address.encode() {
                Some(address) => address,
                None => return Ok(Err(UnixSocketError::InvalidArgument)),
            },
            None => Vec::new(),
        };
        let staged = address.len() + objects.len() * ObjectHandle::ENCODED_SIZE;
        if data.len() > MAX_UNIX_SOCKET_TRANSFER_SIZE as usize - staged {
            return Ok(Err(UnixSocketError::MessageTooLarge));
        }
        let lease = self.acquire_shared_buffer(staged + data.len())?;
        self.request(|local| {
            local.send_unix_socket(handle, lease.sequence(), &address, objects, data, user)
        })
    }

    fn receive_unix_socket(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
        mut options: ReceiveOptions,
    ) -> core::result::Result<
        core::result::Result<ReceivedUnixSocket, UnixSocketError>,
        BrokerControlError,
    > {
        let capacity = data.len().min(UNIX_SOCKET_BUFFER_SIZE as usize);
        let data = &mut data.sub_buffer(0, capacity);
        let name_size = if options.source {
            MAX_ENCODED_UNIX_SOCKET_NAME_SIZE as usize
        } else {
            0
        };
        options.max_objects = options.max_objects.min(MAX_UNIX_SOCKET_OBJECTS as usize);
        let lease = self.acquire_shared_buffer(
            capacity + name_size + options.max_objects * ENCODED_TRANSFERRED_OBJECT_SIZE as usize,
        )?;
        self.request(|local| local.receive_unix_socket(handle, lease.sequence(), data, options))
    }

    fn shutdown_unix_socket(
        &self,
        handle: ObjectHandle,
        mode: ShutdownMode,
    ) -> core::result::Result<core::result::Result<(), UnixSocketError>, BrokerControlError> {
        self.request(|local| local.shutdown_unix_socket(handle, mode))
    }

    fn unix_socket_name(
        &self,
        handle: ObjectHandle,
        peer: bool,
    ) -> core::result::Result<
        core::result::Result<UnixSocketName, UnixSocketError>,
        BrokerControlError,
    > {
        let lease = self.acquire_shared_buffer(MAX_ENCODED_UNIX_SOCKET_NAME_SIZE as usize)?;
        self.request(|local| local.unix_socket_name(handle, peer, lease.sequence()))
    }

    fn set_unix_socket_option(
        &self,
        handle: ObjectHandle,
        value: SocketOptionValue,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.set_unix_socket_option(handle, value))
    }

    fn get_unix_socket_option(
        &self,
        handle: ObjectHandle,
        name: SocketOptionName,
    ) -> core::result::Result<SocketOptionValue, BrokerControlError> {
        self.request(|local| local.get_unix_socket_option(handle, name))
    }

    fn create_vsock_socket(
        &self,
        socket_type: SocketType,
        flags: FileOpenFlags,
    ) -> core::result::Result<ObjectHandle, BrokerControlError> {
        self.request(|local| local.create_vsock_socket(socket_type, flags))
    }

    fn bind_vsock_socket(
        &self,
        handle: ObjectHandle,
        address: VsockAddress,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError> {
        self.request(|local| local.bind_vsock_socket(handle, address))
            .map(|result| match result {
                Ok(()) => SocketOutcome::Completed(()),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn listen_vsock_socket(
        &self,
        handle: ObjectHandle,
        backlog: u32,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError> {
        self.request(|local| local.listen_vsock_socket(handle, backlog))
            .map(|result| match result {
                Ok(()) => SocketOutcome::Completed(()),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn accept_vsock_socket(
        &self,
        handle: ObjectHandle,
        flags: FileOpenFlags,
    ) -> core::result::Result<SocketOutcome<AcceptVsockSocketResponse>, BrokerControlError> {
        self.request(|local| local.accept_vsock_socket(handle, flags))
            .map(|result| match result {
                Ok(accepted) => SocketOutcome::Completed(accepted),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn connect_vsock_socket(
        &self,
        handle: ObjectHandle,
        address: VsockAddress,
    ) -> core::result::Result<SocketOutcome<SocketConnectionStatus>, BrokerControlError> {
        self.request(|local| local.connect_vsock_socket(handle, address))
            .map(|result| match result {
                Ok(status) => SocketOutcome::Completed(status),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn check_connect_vsock_socket(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<SocketOutcome<SocketConnectionStatus>, BrokerControlError> {
        self.request(|local| local.check_connect_vsock_socket(handle))
            .map(|result| match result {
                Ok(status) => SocketOutcome::Completed(status),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn cancel_connect_vsock_socket(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError> {
        self.request(|local| local.cancel_connect_vsock_socket(handle))
            .map(|result| match result {
                Ok(()) => SocketOutcome::Completed(()),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn take_vsock_socket_error(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<Option<SocketError>, BrokerControlError> {
        self.request(|local| local.take_vsock_socket_error(handle))
    }

    fn send_vsock_socket(
        &self,
        handle: ObjectHandle,
        data: &dyn WriteBuffer,
    ) -> core::result::Result<SocketOutcome<usize>, BrokerControlError> {
        let data = &data.sub_buffer(0, data.len().min(MAX_SOCKET_TRANSFER_SIZE as usize));
        let lease = self.acquire_shared_buffer(data.len())?;
        self.request(|local| local.send_vsock_socket(handle, lease.sequence(), data))
            .map(|result| match result {
                Ok(sent) => SocketOutcome::Completed(sent),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn receive_vsock_socket(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
    ) -> core::result::Result<SocketOutcome<ReceiveSocketResponse>, BrokerControlError> {
        let data = &mut data.sub_buffer(0, data.len().min(MAX_SOCKET_TRANSFER_SIZE as usize));
        let lease = self.acquire_shared_buffer(data.len())?;
        self.request(|local| local.receive_vsock_socket(handle, lease.sequence(), data))
            .map(|result| match result {
                Ok(received) => SocketOutcome::Completed(received),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn shutdown_vsock_socket(
        &self,
        handle: ObjectHandle,
        mode: ShutdownMode,
    ) -> core::result::Result<SocketOutcome<()>, BrokerControlError> {
        self.request(|local| local.shutdown_vsock_socket(handle, mode))
            .map(|result| match result {
                Ok(()) => SocketOutcome::Completed(()),
                Err(error) => SocketOutcome::Failed(error),
            })
    }

    fn vsock_socket_name(
        &self,
        handle: ObjectHandle,
        peer: bool,
    ) -> core::result::Result<Option<VsockAddress>, BrokerControlError> {
        self.request(|local| local.vsock_socket_name(handle, peer))
    }

    fn issue_shared_memory_id(&self) -> core::result::Result<SharedMemoryId, BrokerControlError> {
        self.request(BrokerLocal::issue_shared_memory_id)
    }

    fn create_futex_waiter(&self) -> core::result::Result<ObjectHandle, BrokerControlError> {
        self.request(BrokerLocal::create_futex_waiter)
    }

    fn futex_arm(
        &self,
        key: SharedFutexKey,
        bitset: u32,
        waiter: ObjectHandle,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.futex_arm(key, bitset, waiter))
    }

    fn futex_wake(
        &self,
        key: SharedFutexKey,
        count: u32,
        bitset: u32,
    ) -> core::result::Result<u32, BrokerControlError> {
        self.request(|local| local.futex_wake(key, count, bitset))
    }

    fn futex_disarm(&self, waiter: ObjectHandle) -> core::result::Result<bool, BrokerControlError> {
        self.request(|local| local.futex_disarm(waiter))
    }

    fn fd_request(&self, request: FdRequest) -> Result<FdResponse, BrokerControlError> {
        self.request(|local| local.fd_request(request))
    }

    fn fd_io(
        &self,
        pending_child: Option<ProcessId>,
        file: FdIoTarget,
        write: bool,
        more: bool,
        bytes: &mut [u8],
    ) -> Result<FdResponse, BrokerControlError> {
        let lease = self.acquire_shared_buffer(bytes.len())?;
        self.request(|local| local.fd_io(pending_child, file, lease.sequence(), write, more, bytes))
    }

    fn accept_unix_fd(
        &self,
        mut request: FdRequest,
    ) -> Result<(FdResponse, Option<UnixSocketName>), BrokerControlError> {
        let FdOperation::Create {
            object: FdCreate::AcceptUnix { name, .. },
            ..
        } = &mut request.operation
        else {
            return Err(BrokerControlError::Broker(ErrorCode::InvalidArgument));
        };
        let lease = self.acquire_shared_buffer(MAX_ENCODED_UNIX_SOCKET_NAME_SIZE as usize)?;
        let buffer = lease.sequence();
        *name = Some(buffer);
        self.request(|local| {
            let response = local.fd_request(request)?;
            let peer = if let FdResponse::Installed {
                peer: Some(FdPeer::Unix(len)),
                ..
            } = response
            {
                Some(local.fd_unix_peer(buffer, len)?)
            } else {
                None
            };
            Ok((response, peer))
        })
    }

    fn list_fds(
        &self,
        pending_child: Option<ProcessId>,
        exec: bool,
    ) -> Result<(u64, Vec<FdInfo>), BrokerControlError> {
        let lease = self.acquire_shared_buffer(FD_LIST_BUFFER_SIZE as usize)?;
        self.request(|local| local.list_fds(pending_child, lease.sequence(), exec))
    }

    fn open_fd(
        &self,
        pending_child: Option<ProcessId>,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        access: FileAccessMode,
        flags: FileOpenFlags,
        mode: FileMode,
        cloexec: bool,
    ) -> Result<FdResponse, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        let request = OpenFileRequest {
            dir,
            path: lease.sequence(),
            user,
            access,
            flags,
            mode,
        };
        self.request(|local| local.open_fd(pending_child, request, path, cloexec))
    }

    fn close_object(&self, handle: ObjectHandle) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.close_object(handle))
    }

    fn fail_connection(&self) {
        self.fail_association();
    }
}

/// Maps broker readiness to events: an object whose peer closed its write
/// side reports [`Events::RDHUP`], and one that can neither receive more data
/// nor send reports [`Events::HUP`].
/// Converts broker readiness flags to local events.
#[must_use]
pub fn readiness_events(readiness: ReadinessFlags) -> Events {
    let mut events = Events::empty();
    events.set(Events::IN, readiness.contains(ReadinessFlags::READ));
    events.set(Events::OUT, readiness.contains(ReadinessFlags::WRITE));
    events.set(Events::RDHUP, readiness.contains(ReadinessFlags::HANGUP));
    events.set(Events::HUP, readiness.contains(ReadinessFlags::CLOSED));
    events.set(Events::ERR, readiness.contains(ReadinessFlags::ERROR));
    events
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use core::convert::Infallible;
    use std::sync::{Arc as StdArc, Condvar as StdCondvar, Mutex as StdMutex, mpsc};
    use std::time::Duration;

    use litebox_broker_protocol::message::{
        BrokerOperation, BrokerRequest, BrokerResponse, BrokerResult,
    };
    use litebox_broker_protocol::shared_buffer::{
        SHARED_BUFFER_LAYOUT, SHARED_BUFFER_POOL_SIZE, SHARED_BUFFER_SLOT_SIZE,
        SharedBufferSequence,
    };
    use litebox_broker_transport::channel::LocalCallChannel;
    use litebox_broker_transport::shared_memory::{SharedMemory, SharedMemoryError};

    use litebox_broker_local::test_support::test_broker_local;

    use crate::platform::mock::MockPlatform;

    #[test]
    fn fd_io_observes_only_its_endpoint_before_the_reply() {
        use crate::event::wait::{WaitError, WaitState};
        use crate::guest_fd::FdIoError;
        use litebox_broker_protocol::fd::FdKind;
        use std::sync::OnceLock;

        struct Channel(Arc<OnceLock<Arc<BrokerPollableRegistry<MockPlatform>>>>);

        impl LocalCallChannel for Channel {
            type Error = Infallible;

            fn call(&self, request: BrokerRequest) -> Result<BrokerResponse, Self::Error> {
                let BrokerOperation::Fd(FdRequest { operation, .. }) = request.operation else {
                    panic!("expected fd operation");
                };
                let response = match operation {
                    FdOperation::Io {
                        file: FdIoTarget::Number { fd, handle },
                        write: false,
                        ..
                    } => {
                        let ready = if fd == 1 { handle } else { ObjectHandle(7) };
                        self.0
                            .get()
                            .unwrap()
                            .notify_readiness(ready, ReadinessFlags::CLOSED);
                        FdResponse::WouldBlock {
                            object: handle,
                            retry: u64::from(fd),
                            transferred: 0,
                        }
                    }
                    FdOperation::Io {
                        file: FdIoTarget::Retry(1),
                        ..
                    } => FdResponse::Io(0),
                    FdOperation::CancelIo(2) => FdResponse::Done,
                    _ => panic!("unexpected fd operation: {operation:?}"),
                };
                Ok(BrokerResponse {
                    request_id: request.request_id,
                    result: BrokerResult::Fd(response),
                })
            }
        }

        let registry = Arc::new(OnceLock::new());
        let local = test_broker_local(
            Channel(Arc::clone(&registry)),
            Arc::new(TestSharedMemory::new()),
        );
        let platform = MockPlatform::new();
        let litebox = crate::LiteBox::new_with_broker_local(platform, local);
        assert!(registry.set(litebox.broker_pollable_registry()).is_ok());
        let wait = WaitState::new(platform);
        // Observe notifications delivered during the request, without waiting for any later wake.
        let read = |number, handle| {
            let fd = FdInfo {
                number,
                handle: ObjectHandle(handle),
                kind: FdKind::PipeRead,
            };
            litebox.fd_read(
                None,
                fd,
                &wait.context().with_timeout(Duration::ZERO),
                &mut [0u8][..],
            )
        };
        assert!(matches!(read(1, 7), Ok(0)));
        assert!(matches!(
            read(2, 8),
            Err(FdIoError::Wait(WaitError::TimedOut))
        ));
    }

    #[test]
    fn concurrent_pipe_writes_use_distinct_shared_buffer_leases() {
        let memory = TestSharedMemory::new();
        let (observed_sender, observed_receiver) = mpsc::sync_channel(2);
        let release = StdArc::new((StdMutex::new(false), StdCondvar::new()));
        let channel = ConcurrentPipeChannel {
            memory: memory.clone(),
            observed_sender,
            release: StdArc::clone(&release),
        };
        let local = test_broker_local(channel, Arc::new(memory));
        let control = Arc::new(BrokerLocalControl::<MockPlatform, _>::new(
            local,
            Arc::new(BrokerPollableRegistry::new()),
        ));
        let first_control = Arc::clone(&control);
        let first = std::thread::spawn(move || {
            let mut bytes = *b"first";
            let file = FdIoTarget::Number {
                fd: 1,
                handle: ObjectHandle(1),
            };
            first_control.fd_io(None, file, true, false, &mut bytes)
        });
        let second_control = Arc::clone(&control);
        let second = std::thread::spawn(move || {
            let mut bytes = *b"second";
            let file = FdIoTarget::Number {
                fd: 2,
                handle: ObjectHandle(2),
            };
            second_control.fd_io(None, file, true, false, &mut bytes)
        });

        let first_observed = observed_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        let second_observed = observed_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        assert_ne!(
            first_observed.0.slot_indices(),
            second_observed.0.slot_indices(),
            "simultaneous payload calls reused one slot"
        );
        let mut payloads = [first_observed.1, second_observed.1];
        payloads.sort();
        assert_eq!(payloads, [b"first".to_vec(), b"second".to_vec()]);

        let (released, available) = &*release;
        *released.lock().unwrap() = true;
        available.notify_all();
        assert_eq!(first.join().unwrap().unwrap(), FdResponse::Io(5));
        assert_eq!(second.join().unwrap().unwrap(), FdResponse::Io(6));
    }

    #[test]
    fn concurrent_pipe_reads_retain_distinct_shared_buffer_data() {
        let memory = TestSharedMemory::new();
        let (observed_sender, observed_receiver) = mpsc::sync_channel(2);
        let release = StdArc::new((StdMutex::new(false), StdCondvar::new()));
        let channel = ConcurrentPipeReadChannel {
            memory: memory.clone(),
            observed_sender,
            release: StdArc::clone(&release),
        };
        let local = test_broker_local(channel, Arc::new(memory));
        let control = Arc::new(BrokerLocalControl::<MockPlatform, _>::new(
            local,
            Arc::new(BrokerPollableRegistry::new()),
        ));
        let read = |control: Arc<BrokerLocalControl<MockPlatform, _>>, number| {
            let mut data = [0; 3];
            let file = FdIoTarget::Number {
                fd: number,
                handle: ObjectHandle(u64::from(number)),
            };
            assert_eq!(
                control.fd_io(None, file, false, false, &mut data).unwrap(),
                FdResponse::Io(3)
            );
            data
        };
        let first_control = Arc::clone(&control);
        let first = std::thread::spawn(move || read(first_control, 1));
        let second_control = Arc::clone(&control);
        let second = std::thread::spawn(move || read(second_control, 2));

        let first_buffer = observed_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        let second_buffer = observed_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        assert_ne!(
            first_buffer.slot_indices(),
            second_buffer.slot_indices(),
            "simultaneous payload calls reused one slot"
        );

        let (released, available) = &*release;
        *released.lock().unwrap() = true;
        available.notify_all();
        assert_eq!(first.join().unwrap(), [1; 3]);
        assert_eq!(second.join().unwrap(), [2; 3]);
    }

    #[derive(Clone)]
    struct TestSharedMemory(StdArc<StdMutex<std::vec::Vec<u8>>>);

    impl TestSharedMemory {
        fn new() -> Self {
            Self(StdArc::new(StdMutex::new(std::vec![
                0;
                SHARED_BUFFER_POOL_SIZE
            ])))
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
            destination.copy_from_slice(
                memory
                    .get(offset..end)
                    .ok_or(SharedMemoryError::InvalidRange)?,
            );
            Ok(())
        }

        fn write(
            &self,
            offset: usize,
            source: &[u8],
        ) -> core::result::Result<(), SharedMemoryError> {
            let mut memory = self.0.lock().unwrap();
            let end = offset
                .checked_add(source.len())
                .ok_or(SharedMemoryError::InvalidRange)?;
            memory
                .get_mut(offset..end)
                .ok_or(SharedMemoryError::InvalidRange)?
                .copy_from_slice(source);
            Ok(())
        }
    }

    struct ConcurrentPipeChannel {
        memory: TestSharedMemory,
        observed_sender: mpsc::SyncSender<(SharedBufferSequence, std::vec::Vec<u8>)>,
        release: StdArc<(StdMutex<bool>, StdCondvar)>,
    }

    struct ConcurrentPipeReadChannel {
        memory: TestSharedMemory,
        observed_sender: mpsc::SyncSender<SharedBufferSequence>,
        release: StdArc<(StdMutex<bool>, StdCondvar)>,
    }

    impl LocalCallChannel for ConcurrentPipeChannel {
        type Error = Infallible;

        fn call(
            &self,
            request: BrokerRequest,
        ) -> core::result::Result<BrokerResponse, Self::Error> {
            let BrokerOperation::Fd(FdRequest {
                operation:
                    FdOperation::Io {
                        buffer,
                        write: true,
                        more: false,
                        ..
                    },
                ..
            }) = request.operation
            else {
                panic!("unexpected broker request");
            };
            let descriptor = buffer
                .descriptors(SHARED_BUFFER_LAYOUT)
                .unwrap()
                .next()
                .unwrap();
            let mut payload = std::vec![0; buffer.length() as usize];
            self.memory
                .read(
                    descriptor.slot_index.0 as usize * SHARED_BUFFER_SLOT_SIZE as usize,
                    &mut payload,
                )
                .unwrap();
            self.observed_sender.send((buffer, payload)).unwrap();
            let (released, available) = &*self.release;
            let mut released = released.lock().unwrap();
            while !*released {
                released = available.wait(released).unwrap();
            }
            Ok(BrokerResponse {
                request_id: request.request_id,
                result: BrokerResult::Fd(FdResponse::Io(buffer.length())),
            })
        }
    }

    impl LocalCallChannel for ConcurrentPipeReadChannel {
        type Error = Infallible;

        fn call(
            &self,
            request: BrokerRequest,
        ) -> core::result::Result<BrokerResponse, Self::Error> {
            let BrokerOperation::Fd(FdRequest {
                operation:
                    FdOperation::Io {
                        file: FdIoTarget::Number { fd, .. },
                        buffer,
                        write: false,
                        more: false,
                    },
                ..
            }) = request.operation
            else {
                panic!("unexpected broker request");
            };
            let payload = std::vec![u8::try_from(fd).unwrap(); buffer.length() as usize];
            let descriptor = buffer
                .descriptors(SHARED_BUFFER_LAYOUT)
                .unwrap()
                .next()
                .unwrap();
            self.memory
                .write(
                    descriptor.slot_index.0 as usize * SHARED_BUFFER_SLOT_SIZE as usize,
                    &payload,
                )
                .unwrap();
            self.observed_sender.send(buffer).unwrap();
            let (released, available) = &*self.release;
            let mut released = released.lock().unwrap();
            while !*released {
                released = available.wait(released).unwrap();
            }
            Ok(BrokerResponse {
                request_id: request.request_id,
                result: BrokerResult::Fd(FdResponse::Io(buffer.length())),
            })
        }
    }
}
