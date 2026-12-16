// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::{
    string::String,
    sync::{Arc, Weak},
    vec::Vec,
};

use hashbrown::HashMap;
use litebox_broker_local::BrokerLocal;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    DirectoryReadMode, FdIoMode, FdIoTarget, FdOperation, FdPollEvent, FdRequest, FdResponse,
    GuestFd, IoTarget,
};
use litebox_broker_protocol::fs::{
    FileAccessMode, FileDirectoryEntry, FileError, FileMode, FileOpenFlags, FileSeekWhence,
    FileStatus, FileType, FileUser, MAX_FILE_TRANSFER_SIZE, MountOperation, OpenFileRequest,
    PathAnchor, ReadDirectoryResponse, SetFileTimes,
};
use litebox_broker_protocol::key::{
    KeyError, KeyFormat, KeyId, KeyInfo, KeyOperation, KeyScope, KeyType,
};
use litebox_broker_protocol::process::{
    AllocateChildRequest, ChildExit, ChildSelector, ChildWaitMode, CloneIo, CpuTime,
    CreateNamespacesRequest, HostName, HostNameKind, HostNames, MAX_CHILD_MEMORY_WRITE_SIZE,
    MAX_CHILD_OBJECT_DUPLICATES, MAX_HOST_NAME_SIZE, MAX_PROCESS_BOOTSTRAP_SIZE, ProcessExitStatus,
    ProcessIdentity, ProcessInfo, ResourceKind, ResourceLimit, ThreadInfo,
};
use litebox_broker_protocol::process_group::{ProcessGroupError, ProcessGroupMembership};
use litebox_broker_protocol::random::MAX_RANDOM_TRANSFER_SIZE;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::readiness_queue::{READY_EVENT_SIZE, ReadyEvent};
use litebox_broker_protocol::security::{
    CommitRejection, CommitScope, Credential, CredentialRef, CredentialVersion, MAX_CREDENTIAL_SIZE,
};
use litebox_broker_protocol::segment::{
    AttachedSegment, GetSegmentRequest, ReleaseSegmentRequest, SegmentError, SegmentId,
    SegmentInfo, SegmentSlotStatus, SegmentSlotStatusRequest, SegmentStatus, SetSegmentRequest,
};
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence};
use litebox_broker_protocol::shared_futex::{SharedFutexKey, SharedMemoryId};
use litebox_broker_protocol::signal::{SignalEvent, SignalTarget};
use litebox_broker_protocol::{ObjectHandle, ThreadId};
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

pub(crate) type KeyControlResult<T> =
    core::result::Result<core::result::Result<T, KeyError>, BrokerControlError>;

pub(crate) trait KeyControl: Send + Sync {
    fn search_key(
        &self,
        scope: KeyScope,
        key_type: KeyType,
        name: &[u8],
    ) -> KeyControlResult<KeyId>;

    fn add_key(
        &self,
        scope: KeyScope,
        key_type: KeyType,
        name: &[u8],
        payload: &[u8],
    ) -> KeyControlResult<KeyId>;

    fn key_info(&self, scope: KeyScope, key: KeyId) -> KeyControlResult<KeyInfo>;

    fn read_key(&self, key: KeyId, format: KeyFormat, output: &mut [u8])
    -> KeyControlResult<usize>;

    fn unlink_key(&self, scope: KeyScope, key: KeyId) -> KeyControlResult<()>;

    fn clear_keyring(&self, scope: KeyScope) -> KeyControlResult<()>;

    fn keyring_id(&self, scope: KeyScope, create: bool) -> KeyControlResult<KeyId>;

    fn join_session_keyring(&self, name: Option<&[u8]>) -> KeyControlResult<KeyId>;

    fn compute_with_key(
        &self,
        scope: KeyScope,
        key: KeyId,
        operation: KeyOperation,
        input: &[u8],
        output: &mut [u8],
    ) -> KeyControlResult<usize>;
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
pub(crate) trait BrokerControl: SegmentControl + KeyControl {
    fn allocate_child_process(
        &self,
        request: AllocateChildRequest,
    ) -> core::result::Result<ProcessIdentity, BrokerControlError>;

    fn create_namespaces(
        &self,
        request: CreateNamespacesRequest,
    ) -> core::result::Result<(), BrokerControlError>;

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

    fn try_wait_child(
        &self,
        selector: ChildSelector,
        mode: ChildWaitMode,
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
        io: IoTarget,
        fd: GuestFd,
    ) -> core::result::Result<
        core::result::Result<ProcessGroupMembership, ProcessGroupError>,
        BrokerControlError,
    >;

    fn set_foreground_group(
        &self,
        io: IoTarget,
        fd: GuestFd,
        process_group: litebox_broker_protocol::ProcessGroupId,
    ) -> core::result::Result<core::result::Result<(), ProcessGroupError>, BrokerControlError>;

    fn set_controlling_terminal(
        &self,
        io: IoTarget,
        fd: GuestFd,
    ) -> core::result::Result<core::result::Result<(), ProcessGroupError>, BrokerControlError>;

    fn create_thread(
        &self,
        creator: ThreadId,
        io: CloneIo,
    ) -> core::result::Result<ThreadId, BrokerControlError>;

    fn exit_thread(&self, thread_id: ThreadId) -> core::result::Result<(), BrokerControlError>;

    fn take_over_initial_thread(
        &self,
        thread_id: ThreadId,
    ) -> core::result::Result<(), BrokerControlError>;

    fn read_credential(
        &self,
        holder: CredentialRef,
    ) -> core::result::Result<(CredentialVersion, Credential), BrokerControlError>;

    fn commit_credential(
        &self,
        holder: CredentialRef,
        version: CredentialVersion,
        scope: CommitScope,
        credential: &Credential,
    ) -> core::result::Result<
        core::result::Result<CredentialVersion, CommitRejection>,
        BrokerControlError,
    >;

    fn fill_random(
        &self,
        output: &mut dyn ReadBuffer,
    ) -> core::result::Result<(), BrokerControlError>;

    fn check_readiness(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<ReadinessFlags, BrokerControlError>;

    fn read_clocks(
        &self,
    ) -> core::result::Result<(core::time::Duration, core::time::Duration), BrokerControlError>;

    fn open_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        access: FileAccessMode,
        flags: FileOpenFlags,
        mode: FileMode,
    ) -> core::result::Result<core::result::Result<ObjectHandle, FileError>, BrokerControlError>;

    fn read_file(
        &self,
        handle: ObjectHandle,
        data: &mut dyn ReadBuffer,
        offset: Option<u64>,
    ) -> core::result::Result<core::result::Result<usize, FileError>, BrokerControlError>;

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

    fn set_path_times(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        times: SetFileTimes,
        follow: bool,
    ) -> Result<Result<(), FileError>, BrokerControlError>;

    fn fd_path(
        &self,
        fd: GuestFd,
        directory: bool,
    ) -> Result<Result<Option<String>, FileError>, BrokerControlError>;

    fn chdir(
        &self,
        io: IoTarget,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> Result<Result<(), FileError>, BrokerControlError>;

    fn getcwd(&self, io: IoTarget) -> Result<Result<String, FileError>, BrokerControlError>;

    fn set_process_executable(
        &self,
        handle: ObjectHandle,
        close_on_exec: bool,
        io: IoTarget,
    ) -> Result<Result<(), FileError>, BrokerControlError>;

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
        follow_symlinks: bool,
        user: Option<u32>,
        group: Option<u32>,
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

    /// See `BrokerLocal::create_node_file`.
    fn create_node_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        mode: FileMode,
        file_type: FileType,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError>;

    /// See `BrokerLocal::mount`.
    fn mount(
        &self,
        operation: MountOperation,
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

    fn poll_fds(
        &self,
        io: IoTarget,
        nfds: u32,
        bitmap: &[u8],
        distinct: usize,
        events: &mut Vec<FdPollEvent>,
    ) -> Result<(), BrokerControlError>;

    fn fd_epoll_take(
        &self,
        io: IoTarget,
        queue: GuestFd,
        expected: Option<ObjectHandle>,
        events: &mut [ReadyEvent],
    ) -> Result<(ObjectHandle, usize), BrokerControlError>;

    fn fd_directory(
        &self,
        io: IoTarget,
        fd: GuestFd,
        mode: DirectoryReadMode,
    ) -> Result<
        Result<(ReadDirectoryResponse, Vec<FileDirectoryEntry>), FileError>,
        BrokerControlError,
    >;

    fn fd_io(
        &self,
        io: IoTarget,
        file: FdIoTarget,
        transfer: FdIoMode,
        more: bool,
        bytes: &mut [u8],
    ) -> Result<FdResponse, BrokerControlError>;

    fn fd_socket_io(
        &self,
        io: IoTarget,
        operation: &dyn Fn(SharedBufferSequence) -> FdOperation,
        bytes: &mut [u8],
    ) -> Result<FdResponse, BrokerControlError>;

    #[allow(clippy::too_many_arguments)]
    fn open_fd(
        &self,
        io: IoTarget,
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
    state: Mutex<Platform, Pollables<Platform>>,
}

const READINESS_HISTORY: usize = 64;

struct Pollables<Platform: RawSyncPrimitivesProvider> {
    typed: HashMap<ObjectHandle, Weak<Pollee<Platform>>>,
    fds: HashMap<ObjectHandle, (Weak<Pollee<Platform>>, usize)>,
    sequence: usize,
    recent: [Option<ObjectHandle>; READINESS_HISTORY],
}

impl<P: RawSyncPrimitivesProvider> Pollables<P> {
    fn record(&mut self, handle: Option<ObjectHandle>) {
        self.recent[self.sequence % READINESS_HISTORY] = handle;
        self.sequence = self.sequence.wrapping_add(1);
    }
}

/// A lease on the local pollable shared by waiters on one broker-owned open file.
pub(crate) struct FdPollable<Platform: RawSyncPrimitivesProvider> {
    registry: Arc<BrokerPollableRegistry<Platform>>,
    handle: ObjectHandle,
    pollee: Arc<Pollee<Platform>>,
}

impl<Platform: RawSyncPrimitivesProvider> FdPollable<Platform> {
    /// Returns the pollable to attach an observer to.
    #[must_use]
    pub(crate) fn pollee(&self) -> &Pollee<Platform> {
        &self.pollee
    }
}

impl<Platform: RawSyncPrimitivesProvider> Drop for FdPollable<Platform> {
    fn drop(&mut self) {
        let mut state = self.registry.state.lock();
        let (_, users) = state.fds.get_mut(&self.handle).unwrap();
        *users -= 1;
        if *users == 0 {
            state.fds.remove(&self.handle);
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider> BrokerPollableRegistry<Platform> {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(Pollables {
                typed: HashMap::new(),
                fds: HashMap::new(),
                sequence: 0,
                recent: [None; READINESS_HISTORY],
            }),
        }
    }

    pub(crate) fn temporary_pollable(self: &Arc<Self>, handle: ObjectHandle) -> FdPollable<Platform>
    where
        Platform: TimeProvider,
    {
        let mut state = self.state.lock();
        let (registered, users) = state.fds.entry(handle).or_default();
        let pollee = registered.upgrade().unwrap_or_else(|| {
            let pollee = Arc::new(Pollee::new());
            *registered = Arc::downgrade(&pollee);
            pollee
        });
        *users += 1;
        FdPollable {
            registry: self.clone(),
            handle,
            pollee,
        }
    }

    pub(crate) fn register_pollable(&self, handle: ObjectHandle, pollee: &Arc<Pollee<Platform>>) {
        // A borrowed view's last Arc can disappear just before its destructor unregisters.
        self.state
            .lock()
            .typed
            .insert(handle, Arc::downgrade(pollee));
    }

    pub(crate) fn unregister_pollable(&self, handle: ObjectHandle, pollee: &Arc<Pollee<Platform>>) {
        let mut state = self.state.lock();
        if state
            .typed
            .get(&handle)
            .is_some_and(|current| core::ptr::eq(current.as_ptr(), Arc::as_ptr(pollee)))
        {
            state.typed.remove(&handle);
        }
    }

    pub(crate) fn readiness_sequence(&self) -> usize {
        self.state.lock().sequence
    }

    // Bounded notification history bridges the fd snapshot and observer attachment without an
    // extra RPC; overflow conservatively reports a notification.
    pub(crate) fn notified_since(
        &self,
        sequence: usize,
        watched: impl Fn(ObjectHandle) -> bool,
    ) -> bool {
        let state = self.state.lock();
        let count = state.sequence.wrapping_sub(sequence);
        count > READINESS_HISTORY
            || (0..count).any(|i| {
                state.recent[sequence.wrapping_add(i) % READINESS_HISTORY].is_none_or(&watched)
            })
    }

    pub(crate) fn notify_readiness(&self, handle: ObjectHandle, readiness: ReadinessFlags)
    where
        Platform: TimeProvider,
    {
        let events = readiness_events(readiness);
        let pollees = {
            let mut state = self.state.lock();
            state.record(Some(handle));
            let typed = state.typed.get(&handle).and_then(Weak::upgrade);
            if typed.is_none() {
                state.typed.remove(&handle);
            }
            [
                typed,
                state
                    .fds
                    .get(&handle)
                    .and_then(|(pollee, _)| pollee.upgrade()),
            ]
        };
        for pollee in pollees.into_iter().flatten() {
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
            let mut state = self.state.lock();
            state.record(None);
            state
                .typed
                .values()
                .chain(state.fds.values().map(|(pollee, _)| pollee))
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>()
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

    fn key_transfer<T>(
        &self,
        length: usize,
        transfer: impl FnOnce(
            &BrokerLocal<Channel>,
            SharedBufferSequence,
        ) -> litebox_broker_local::Result<T, Channel::Error>,
    ) -> Result<T, BrokerControlError> {
        use core::mem::DropGuard;

        let lease = self.acquire_shared_buffer(length)?;
        // On unwind the local buffer's Drop cannot report a failed wipe.
        let on_panic = DropGuard::new((), |()| self.fail_association());
        let result = self.request(|local| transfer(local, lease.sequence()));
        DropGuard::dismiss(on_panic);
        result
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

impl<Platform, Channel> KeyControl for BrokerLocalControl<Platform, Channel>
where
    Platform: RawSyncPrimitivesProvider + TimeProvider,
    Channel: LocalCallChannel + Send + Sync,
{
    fn search_key(
        &self,
        scope: KeyScope,
        key_type: KeyType,
        name: &[u8],
    ) -> KeyControlResult<KeyId> {
        let lease = self.acquire_shared_buffer(name.len())?;
        self.request(|local| local.search_key(scope, key_type, lease.sequence(), name))
    }

    fn add_key(
        &self,
        scope: KeyScope,
        key_type: KeyType,
        name: &[u8],
        payload: &[u8],
    ) -> KeyControlResult<KeyId> {
        self.key_transfer(name.len() + payload.len(), |local, buffer| {
            local.add_key(scope, key_type, buffer, name, payload)
        })
    }

    fn key_info(&self, scope: KeyScope, key: KeyId) -> KeyControlResult<KeyInfo> {
        self.request(|local| local.key_info(scope, key))
    }

    fn read_key(
        &self,
        key: KeyId,
        format: KeyFormat,
        output: &mut [u8],
    ) -> KeyControlResult<usize> {
        self.key_transfer(output.len(), |local, buffer| {
            local.read_key(key, format, buffer, output)
        })
    }

    fn unlink_key(&self, scope: KeyScope, key: KeyId) -> KeyControlResult<()> {
        self.request(|local| local.unlink_key(scope, key))
    }

    fn clear_keyring(&self, scope: KeyScope) -> KeyControlResult<()> {
        self.request(|local| local.clear_keyring(scope))
    }

    fn keyring_id(&self, scope: KeyScope, create: bool) -> KeyControlResult<KeyId> {
        self.request(|local| local.keyring_id(scope, create))
    }

    fn join_session_keyring(&self, name: Option<&[u8]>) -> KeyControlResult<KeyId> {
        let Some(name) = name else {
            return self.request(|local| local.join_session_keyring(None));
        };
        let lease = self.acquire_shared_buffer(name.len())?;
        self.request(|local| local.join_session_keyring(Some((lease.sequence(), name))))
    }

    fn compute_with_key(
        &self,
        scope: KeyScope,
        key: KeyId,
        operation: KeyOperation,
        input: &[u8],
        output: &mut [u8],
    ) -> KeyControlResult<usize> {
        self.key_transfer(input.len().max(output.len()), |local, buffer| {
            local.compute_with_key(scope, key, operation, buffer, input, output)
        })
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

    fn try_wait_child(
        &self,
        selector: ChildSelector,
        mode: ChildWaitMode,
    ) -> core::result::Result<ChildExit, BrokerControlError> {
        self.request(|local| local.try_wait_child(selector, mode))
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
        io: IoTarget,
        fd: GuestFd,
    ) -> core::result::Result<
        core::result::Result<ProcessGroupMembership, ProcessGroupError>,
        BrokerControlError,
    > {
        self.request(|local| local.get_foreground_group(io, fd))
    }

    fn set_foreground_group(
        &self,
        io: IoTarget,
        fd: GuestFd,
        process_group: litebox_broker_protocol::ProcessGroupId,
    ) -> core::result::Result<core::result::Result<(), ProcessGroupError>, BrokerControlError> {
        self.request(|local| local.set_foreground_group(io, fd, process_group))
    }

    fn set_controlling_terminal(
        &self,
        io: IoTarget,
        fd: GuestFd,
    ) -> core::result::Result<core::result::Result<(), ProcessGroupError>, BrokerControlError> {
        self.request(|local| local.set_controlling_terminal(io, fd))
    }

    fn create_thread(
        &self,
        creator: ThreadId,
        io: CloneIo,
    ) -> core::result::Result<ThreadId, BrokerControlError> {
        self.request(|local| local.create_thread(creator, io))
    }

    fn exit_thread(&self, thread_id: ThreadId) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.exit_thread(thread_id))
    }

    fn take_over_initial_thread(
        &self,
        thread_id: ThreadId,
    ) -> core::result::Result<(), BrokerControlError> {
        self.request(|local| local.take_over_initial_thread(thread_id))
    }

    fn read_credential(
        &self,
        holder: CredentialRef,
    ) -> core::result::Result<(CredentialVersion, Credential), BrokerControlError> {
        let lease = self.acquire_shared_buffer(MAX_CREDENTIAL_SIZE as usize)?;
        self.request(|local| local.read_credential(holder, lease.sequence()))
    }

    fn commit_credential(
        &self,
        holder: CredentialRef,
        version: CredentialVersion,
        scope: CommitScope,
        credential: &Credential,
    ) -> core::result::Result<
        core::result::Result<CredentialVersion, CommitRejection>,
        BrokerControlError,
    > {
        let lease = self.acquire_shared_buffer(MAX_CREDENTIAL_SIZE as usize)?;
        self.request(|local| {
            local.commit_credential(holder, version, scope, credential, lease.sequence())
        })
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

    fn check_readiness(
        &self,
        handle: ObjectHandle,
    ) -> core::result::Result<ReadinessFlags, BrokerControlError> {
        self.request(|local| local.check_readiness(handle))
    }

    fn read_clocks(
        &self,
    ) -> core::result::Result<(core::time::Duration, core::time::Duration), BrokerControlError>
    {
        self.request(BrokerLocal::read_clocks)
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
        let length = data.len().min(MAX_FILE_TRANSFER_SIZE as usize);
        let data = &mut data.sub_buffer(0, length);
        let lease = self.acquire_shared_buffer(length)?;
        self.request(|local| local.read_file(handle, lease.sequence(), data, offset))
    }

    fn write_file(
        &self,
        handle: ObjectHandle,
        data: &dyn WriteBuffer,
        offset: Option<u64>,
    ) -> core::result::Result<core::result::Result<usize, FileError>, BrokerControlError> {
        let length = data.len().min(MAX_FILE_TRANSFER_SIZE as usize);
        let data = &data.sub_buffer(0, length);
        let lease = self.acquire_shared_buffer(length)?;
        self.request(|local| local.write_file(handle, lease.sequence(), data, offset))
    }

    fn seek_file(
        &self,
        handle: ObjectHandle,
        offset: i64,
        whence: FileSeekWhence,
    ) -> core::result::Result<core::result::Result<u64, FileError>, BrokerControlError> {
        self.request(|local| local.seek_file(handle, offset, whence))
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

    fn set_path_times(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        times: SetFileTimes,
        follow: bool,
    ) -> Result<Result<(), FileError>, BrokerControlError> {
        let payload = times.encode_path(path);
        let lease = self.acquire_shared_buffer(payload.len())?;
        self.request(|local| local.set_path_times(lease.sequence(), dir, &payload, user, follow))
    }

    fn fd_path(
        &self,
        fd: GuestFd,
        directory: bool,
    ) -> Result<Result<Option<String>, FileError>, BrokerControlError> {
        let lease = self.acquire_shared_buffer(SHARED_BUFFER_SLOT_SIZE as usize)?;
        self.request(|local| local.fd_path(fd, directory, lease.sequence()))
    }

    fn chdir(
        &self,
        io: IoTarget,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
    ) -> Result<Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| local.chdir(lease.sequence(), io, dir, path, user))
    }

    fn getcwd(&self, io: IoTarget) -> Result<Result<String, FileError>, BrokerControlError> {
        let lease = self.acquire_shared_buffer(SHARED_BUFFER_SLOT_SIZE as usize)?;
        self.request(|local| local.getcwd(io, lease.sequence()))
    }

    fn set_process_executable(
        &self,
        handle: ObjectHandle,
        close_on_exec: bool,
        io: IoTarget,
    ) -> Result<Result<(), FileError>, BrokerControlError> {
        self.request(|local| local.set_process_executable(handle, close_on_exec, io))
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

    fn chown_file(
        &self,
        dir: PathAnchor,
        path: &str,
        acting_user: FileUser,
        follow_symlinks: bool,
        user: Option<u32>,
        group: Option<u32>,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| {
            local.chown_file(
                lease.sequence(),
                dir,
                path,
                acting_user,
                follow_symlinks,
                user,
                group,
            )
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

    fn create_node_file(
        &self,
        dir: PathAnchor,
        path: &str,
        user: FileUser,
        mode: FileMode,
        file_type: FileType,
    ) -> core::result::Result<core::result::Result<(), FileError>, BrokerControlError> {
        let lease = self.acquire_file_path_buffer(path)?;
        self.request(|local| {
            local.create_node_file(lease.sequence(), dir, path, user, mode, file_type)
        })
    }

    fn mount(
        &self,
        operation: MountOperation,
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
        self.request(|local| local.mount(lease.sequence(), operation, source, target, user))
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

    fn poll_fds(
        &self,
        io: IoTarget,
        nfds: u32,
        bitmap: &[u8],
        distinct: usize,
        events: &mut Vec<FdPollEvent>,
    ) -> Result<(), BrokerControlError> {
        let lease =
            self.acquire_shared_buffer(bitmap.len().max(FdPollEvent::capacity(distinct)))?;
        self.request(|local| local.poll_fds(io, nfds, lease.sequence(), bitmap, events))
    }

    fn fd_epoll_take(
        &self,
        io: IoTarget,
        queue: GuestFd,
        expected: Option<ObjectHandle>,
        events: &mut [ReadyEvent],
    ) -> Result<(ObjectHandle, usize), BrokerControlError> {
        let lease = self.acquire_shared_buffer(events.len() * READY_EVENT_SIZE as usize)?;
        self.request(|local| local.fd_epoll_take(io, queue, expected, lease.sequence(), events))
    }

    fn fd_directory(
        &self,
        io: IoTarget,
        fd: GuestFd,
        mode: DirectoryReadMode,
    ) -> Result<
        Result<(ReadDirectoryResponse, Vec<FileDirectoryEntry>), FileError>,
        BrokerControlError,
    > {
        let length = match mode {
            DirectoryReadMode::List(_) => SHARED_BUFFER_SLOT_SIZE as usize,
            // Broker entries encode to at most 1.5x the space of Linux dirents, plus the count.
            DirectoryReadMode::Cursor(budget) => ((budget.capacity as usize).saturating_mul(3) / 2)
                .saturating_add(size_of::<u32>())
                .min(MAX_FILE_TRANSFER_SIZE as usize),
        };
        let lease = self.acquire_shared_buffer(length)?;
        self.request(|local| local.fd_directory(io, fd, lease.sequence(), mode))
    }

    fn fd_io(
        &self,
        io: IoTarget,
        file: FdIoTarget,
        transfer: FdIoMode,
        more: bool,
        bytes: &mut [u8],
    ) -> Result<FdResponse, BrokerControlError> {
        let lease = self.acquire_shared_buffer(bytes.len())?;
        self.request(|local| local.fd_io(io, file, lease.sequence(), transfer, more, bytes))
    }

    fn fd_socket_io(
        &self,
        io: IoTarget,
        operation: &dyn Fn(SharedBufferSequence) -> FdOperation,
        bytes: &mut [u8],
    ) -> Result<FdResponse, BrokerControlError> {
        let lease = self.acquire_shared_buffer(bytes.len())?;
        self.request(|local| local.fd_socket_io(io, operation(lease.sequence()), bytes))
    }

    fn open_fd(
        &self,
        io: IoTarget,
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
        self.request(|local| local.open_fd(io, request, path, cloexec))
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
        use crate::guest_fd::{FdIoError, FdReadResult};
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
                        file: FdIoTarget::Number { fd, offset: None },
                        mode: FdIoMode::Read,
                        ..
                    } => {
                        let handle = ObjectHandle(6 + u64::from(fd.0));
                        self.0
                            .get()
                            .unwrap()
                            .notify_readiness(ObjectHandle(7), ReadinessFlags::CLOSED);
                        FdResponse::WouldBlock {
                            object: handle,
                            retry: u64::from(fd.0),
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
        let read = |fd| {
            litebox.fd_read(
                IoTarget::Caller,
                fd,
                &wait.context().with_timeout(Duration::ZERO),
                &mut [0u8][..],
                None,
                FdIoMode::Read,
                None,
            )
        };
        assert!(matches!(read(GuestFd(1)), Ok(FdReadResult::Bytes(0))));
        assert!(matches!(
            read(GuestFd(2)),
            Err(FdIoError::Wait(WaitError::TimedOut))
        ));
    }

    #[test]
    fn socket_peek_stages_full_tcp_limit_with_room_for_ancillary_output() {
        use crate::event::wait::WaitState;
        use crate::guest_fd::SocketReceived;
        use litebox_broker_protocol::fd::{
            FdSocketOperation, MAX_SOCKET_PEEK_BUFFER_SIZE, SocketReceive,
        };
        use litebox_broker_protocol::socket::MAX_SOCKET_PEEK_SIZE;
        use litebox_broker_protocol::unix_socket::{MAX_UNIX_SOCKET_OBJECTS, ReceiveOptions};

        struct Channel;

        impl LocalCallChannel for Channel {
            type Error = Infallible;

            fn call(&self, request: BrokerRequest) -> Result<BrokerResponse, Self::Error> {
                let BrokerOperation::Fd(FdRequest {
                    operation:
                        FdOperation::Socket {
                            operation: FdSocketOperation::Receive { buffer, receive },
                            ..
                        },
                    ..
                }) = request.operation
                else {
                    panic!("expected a socket receive");
                };
                assert!(receive.options.peek && receive.wait_all);
                assert_eq!(receive.capacity, MAX_SOCKET_PEEK_SIZE);
                assert_eq!(receive.writable, MAX_SOCKET_PEEK_SIZE);
                assert_eq!(
                    buffer.sequence().length() as usize,
                    MAX_SOCKET_PEEK_BUFFER_SIZE
                );
                Ok(BrokerResponse {
                    request_id: request.request_id,
                    result: BrokerResult::Fd(FdResponse::Io(MAX_SOCKET_PEEK_SIZE)),
                })
            }
        }

        let local = test_broker_local(Channel, Arc::new(TestSharedMemory::new()));
        let platform = MockPlatform::new();
        let litebox = crate::LiteBox::new_with_broker_local(platform, local);
        let wait = WaitState::new(platform);
        let mut output = alloc::vec![0xff; MAX_SOCKET_PEEK_SIZE as usize + 1];
        let result = litebox.fd_socket_receive(
            IoTarget::Caller,
            GuestFd(1),
            &wait.context(),
            output.as_mut_slice(),
            SocketReceive {
                writable: MAX_SOCKET_PEEK_SIZE + 1,
                wait_all: true,
                options: ReceiveOptions {
                    peek: true,
                    source: true,
                    max_fds: MAX_UNIX_SOCKET_OBJECTS,
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        assert!(
            matches!(result, Ok(SocketReceived::Bytes { copied, .. }) if copied == MAX_SOCKET_PEEK_SIZE as usize)
        );
        assert_eq!(output[MAX_SOCKET_PEEK_SIZE as usize - 1..], [0, 0xff]);
    }

    #[test]
    fn fd_wait_recovers_notifications_delivered_before_attaching() {
        use crate::event::wait::{WaitError, WaitState};
        use crate::guest_fd::FdIoError;

        let platform = MockPlatform::new();
        let litebox = crate::LiteBox::new(platform);
        let registry = litebox.broker_pollable_registry();
        let state = WaitState::new(platform);
        let cx = state.context();
        let mut wait = litebox.fd_readiness_wait(&cx);
        let sequence = wait.begin_scan();
        let first = ObjectHandle(7);
        let second = ObjectHandle(8);
        registry.notify_readiness(second, ReadinessFlags::READ);
        assert!(matches!(
            wait.wait(
                &cx.with_timeout(Duration::from_millis(10)),
                sequence,
                [(first, Events::IN)]
            ),
            Err(FdIoError::Wait(WaitError::TimedOut))
        ));

        let sequence = wait.begin_scan();
        registry.notify_readiness(second, ReadinessFlags::READ);
        assert!(
            wait.wait(
                &cx.with_timeout(Duration::from_secs(1)),
                sequence,
                [(second, Events::IN)]
            )
            .is_ok()
        );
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
                fd: GuestFd(1),
                offset: None,
            };
            first_control.fd_io(
                IoTarget::Caller,
                file,
                FdIoMode::Write { valid: 5 },
                false,
                &mut bytes,
            )
        });
        let second_control = Arc::clone(&control);
        let second = std::thread::spawn(move || {
            let mut bytes = *b"second";
            let file = FdIoTarget::Number {
                fd: GuestFd(2),
                offset: None,
            };
            second_control.fd_io(
                IoTarget::Caller,
                file,
                FdIoMode::Write { valid: 6 },
                false,
                &mut bytes,
            )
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
        let read = |control: Arc<BrokerLocalControl<MockPlatform, _>>, number: GuestFd| {
            let mut data = [0; 3];
            let file = FdIoTarget::Number {
                fd: number,
                offset: None,
            };
            assert_eq!(
                control
                    .fd_io(IoTarget::Caller, file, FdIoMode::Read, false, &mut data)
                    .unwrap(),
                FdResponse::Io(3)
            );
            data
        };
        let first_control = Arc::clone(&control);
        let first = std::thread::spawn(move || read(first_control, GuestFd(1)));
        let second_control = Arc::clone(&control);
        let second = std::thread::spawn(move || read(second_control, GuestFd(2)));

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
                        mode: FdIoMode::Write { .. },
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
                        mode: FdIoMode::Read,
                        more: false,
                    },
                ..
            }) = request.operation
            else {
                panic!("unexpected broker request");
            };
            let payload = std::vec![u8::try_from(fd.0).unwrap(); buffer.length() as usize];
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
