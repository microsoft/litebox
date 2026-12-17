// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::error::ErrorCode;
use crate::fd::{FdCreate, FdFileOperation, FdOperation, FdRequest, FdResponse, GuestFd, IoTarget};
use crate::fs::{
    ChmodFileRequest, ChownFileRequest, FdPathRequest, FileError, FilePathResponse, FileStatus,
    FileUser, HandleFileStatusRequest, MountFileRequest, OpenFileRequest, OpenFileResponse,
    PathAnchor, PathFileStatusRequest, ReadFileRequest, ReadFileResponse, ReadLinkFileRequest,
    RenameFileRequest, RmdirFileRequest, SeekFileRequest, SeekFileResponse, SetTimesFileRequest,
    SymlinkFileRequest, UnlinkFileRequest, WriteFileRequest, WriteFileResponse,
};
use crate::key::{
    AddKeyRequest, ComputeKeyRequest, JoinSessionKeyringRequest, KeyError, KeyId, KeyInfo,
    KeyScope, ReadKeyRequest, SearchKeyRequest, UnlinkKeyRequest,
};
use crate::process::{
    AllocateChildRequest, ChildExit, ChildSelector, ChildWaitMode, CloneIo, CpuTime,
    CreateNamespacesRequest, DuplicateObjectsToChildRequest, ExitChildProcessRequest,
    GetHostNamesRequest, GetResourceLimitRequest, HostNameSizes, ProcessExitStatus,
    ProcessIdentity, ProcessInfo, ProcessStartupDescriptor, ResourceLimit, SetHostNameRequest,
    SetParentExitSignalRequest, SetResourceLimitRequest, StartChildProcessRequest,
    StartChildWithExistingRunnerRequest, ThreadInfo, WriteChildMemoryRequest,
};
use crate::process_group::{
    ProcessGroupError, ProcessGroupMembership, SetControllingTerminalRequest,
    SetForegroundGroupRequest, SetProcessGroupRequest,
};
use crate::readiness::ReadinessFlags;
use crate::security::{
    CommitCredentialRequest, CredentialSnapshot, CredentialVersion, ReadCredentialRequest,
    SecurityError,
};
use crate::segment::{
    AttachedSegment, GetSegmentRequest, ReleaseSegmentRequest, SegmentError, SegmentId,
    SegmentInfo, SegmentSlotStatus, SegmentSlotStatusRequest, SegmentStatus, SetSegmentRequest,
};
use crate::shared_buffer::SharedBufferSequence;
use crate::shared_futex::{
    CreateFutexWaiterResponse, FutexArmRequest, FutexDisarmRequest, FutexDisarmResponse,
    FutexWakeRequest, FutexWakeResponse, IssueMemoryIdResponse,
};
use crate::signal::{OpenSignalsResponse, SendSignalRequest, SignalEvent, TakeSignalRequest};
use crate::timer::ReadClocksResponse;
use crate::{ObjectHandle, ProcessId, ProtocolVersion, RequestId, SharedObjectToken, ThreadId};

wire_struct! {
    /// Broker handshake request sent before the control channel is active.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct BrokerHandshakeRequest {
        /// Required protocol version.
        pub protocol_version: ProtocolVersion,
    }
}

wire_enum! {
    /// Operation requested over an active broker control channel.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum BrokerOperation {
        /// Thread request family.
        Thread(ThreadRequest),
        /// Close one broker object reference.
        CloseObject(ObjectHandle),
        // XXX: Handle clients still need handle-addressed readiness.
        /// Check the current readiness of a broker-owned object.
        CheckReadiness(ObjectHandle),
        /// Fill a shared buffer with cryptographically secure random bytes.
        FillRandom(SharedBufferSequence),
        /// File request family.
        File(FileRequest),
        /// Process request family.
        Process(ProcessRequest),
        /// Process group and session request family.
        ProcessGroup(ProcessGroupRequest),
        /// Read the broker's monotonic and wall clocks.
        ReadClocks,
        /// Signal request family.
        Signal(SignalRequest),
        /// Futex in shared memory request family.
        SharedFutex(SharedFutexRequest),
        /// Keyed shared segment request family.
        Segment(SegmentRequest),
        /// Guest descriptor table request.
        Fd(FdRequest),
        Key(KeyRequest),
        /// Credential request family.
        Credential(CredentialRequest),
    }
}

impl BrokerOperation {
    /// Returns the operation-scoped shared-buffer sequence, if this operation uses one.
    #[must_use]
    pub const fn shared_buffer(&self) -> Option<SharedBufferSequence> {
        match self {
            Self::Fd(FdRequest {
                operation: FdOperation::Socket { operation, .. },
                ..
            }) => operation.buffer(),
            Self::Fd(FdRequest {
                operation:
                    FdOperation::Io { buffer, .. }
                    | FdOperation::Poll { buffer, .. }
                    | FdOperation::EpollTake { buffer, .. }
                    | FdOperation::File {
                        operation: FdFileOperation::Directory { buffer, .. },
                        ..
                    }
                    | FdOperation::Create {
                        object: FdCreate::Open(OpenFileRequest { path: buffer, .. }),
                        ..
                    },
                ..
            })
            | Self::FillRandom(buffer)
            | Self::Key(
                KeyRequest::Search(SearchKeyRequest { buffer, .. })
                | KeyRequest::Add(AddKeyRequest { buffer, .. })
                | KeyRequest::Read(ReadKeyRequest { buffer, .. })
                | KeyRequest::Compute(ComputeKeyRequest { buffer, .. })
                | KeyRequest::JoinSessionKeyring(JoinSessionKeyringRequest { name: Some(buffer) }),
            )
            | Self::File(
                FileRequest::Open(OpenFileRequest { path: buffer, .. })
                | FileRequest::Read(ReadFileRequest { buffer, .. })
                | FileRequest::Write(WriteFileRequest { buffer, .. })
                | FileRequest::PathStatus(PathFileStatusRequest { path: buffer, .. })
                | FileRequest::Chmod(ChmodFileRequest { path: buffer, .. })
                | FileRequest::Chown(ChownFileRequest { path: buffer, .. })
                | FileRequest::Unlink(UnlinkFileRequest { path: buffer, .. })
                | FileRequest::Rename(RenameFileRequest { paths: buffer, .. })
                | FileRequest::CreateNode { path: buffer, .. }
                | FileRequest::Mount(MountFileRequest { paths: buffer, .. })
                | FileRequest::Chdir { path: buffer, .. }
                | FileRequest::SetPathTimes { path: buffer, .. }
                | FileRequest::GetCwd { buffer, .. }
                | FileRequest::Rmdir(RmdirFileRequest { path: buffer, .. })
                | FileRequest::FdPath(FdPathRequest { buffer, .. })
                | FileRequest::ReadLink(ReadLinkFileRequest { buffer, .. })
                | FileRequest::Symlink(SymlinkFileRequest { buffer, .. }),
            )
            | Self::Process(
                ProcessRequest::DuplicateObjectsToChild(DuplicateObjectsToChildRequest {
                    handles: buffer,
                    ..
                })
                | ProcessRequest::WriteChildMemory(WriteChildMemoryRequest { data: buffer, .. })
                | ProcessRequest::StartChild(StartChildProcessRequest {
                    startup: ProcessStartupDescriptor { buffer },
                    ..
                })
                | ProcessRequest::StartChildWithExistingRunner(StartChildWithExistingRunnerRequest {
                    data: buffer,
                    ..
                })
                | ProcessRequest::GetHostNames(GetHostNamesRequest { buffer, .. })
                | ProcessRequest::SetHostName(SetHostNameRequest { name: buffer, .. }),
            )
            | Self::Credential(
                CredentialRequest::Read(ReadCredentialRequest { buffer, .. })
                | CredentialRequest::Commit(CommitCredentialRequest { buffer, .. }),
            ) => Some(*buffer),
            Self::Thread(_)
            | Self::Fd(_)
            | Self::CloseObject(_)
            | Self::CheckReadiness(_)
            | Self::ProcessGroup(_)
            | Self::ReadClocks
            | Self::Signal(_)
            | Self::SharedFutex(_)
            | Self::Segment(_)
            | Self::Key(
                KeyRequest::Info { .. }
                | KeyRequest::Unlink(_)
                | KeyRequest::Clear(_)
                | KeyRequest::KeyringId { .. }
                | KeyRequest::JoinSessionKeyring(JoinSessionKeyringRequest { name: None }),
            )
            | Self::Process(
                ProcessRequest::AllocateChild(_)
                | ProcessRequest::CreateNamespaces(_)
                | ProcessRequest::ExitChild(_)
                | ProcessRequest::CancelChild(_)
                | ProcessRequest::ReportExitStatus(_)
                | ProcessRequest::SetChildExitRetention(_)
                | ProcessRequest::SetOrphanAdoption(_)
                | ProcessRequest::WaitChild { .. }
                | ProcessRequest::GetInfo(_)
                | ProcessRequest::GetThreadInfo(_)
                | ProcessRequest::CreateChildConnection(_)
                | ProcessRequest::GetChildrenCpuTime
                | ProcessRequest::GetResourceLimit(_)
                | ProcessRequest::SetResourceLimit(_)
                | ProcessRequest::GetParentExitSignal(_)
                | ProcessRequest::SetParentExitSignal(_),
            )
            | Self::File(
                FileRequest::Seek(_)
                | FileRequest::HandleStatus(_)
                | FileRequest::SetTimes(_)
                | FileRequest::SetProcessExecutable { .. },
            ) => None,
        }
    }
}

wire_struct! {
    /// Request sent over an active broker control channel.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct BrokerRequest {
        /// Correlation identifier allocated by the local endpoint.
        pub request_id: RequestId,
        /// Requested broker operation.
        pub operation: BrokerOperation,
    }
}

wire_enum! {
    /// Broker handshake response sent before the control channel is active.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum BrokerHandshakeResponse {
        /// Negotiation result.
        Negotiated {
            /// Broker protocol version supported by this endpoint.
            ///
            /// The broker returns its supported version after validating that the
            /// requested version matches it.
            broker_protocol_version: ProtocolVersion,
            /// Assigned process ID.
            process_id: ProcessId,
            /// Assigned initial thread ID.
            initial_thread_id: ThreadId,
            /// The process's presentation map (see
            /// [`Launch::presentation`](crate::security::Launch::presentation)), which every
            /// process of a launch receives unchanged.
            presentation: SharedBufferSequence,
            /// Child startup data, absent for the initial process.
            startup: Option<ProcessStartupDescriptor>,
        },
        /// Negotiation failed because the requested version is unsupported.
        ///
        /// The connection remains in negotiation state and the local peer may retry
        /// with a compatible version using the broker-supported version advertised
        /// here.
        VersionMismatch {
            /// Broker protocol version supported by this endpoint.
            broker_protocol_version: ProtocolVersion,
        },
        /// Handshake failed with an ABI-neutral broker error.
        Error(ErrorCode),
    }
}

wire_enum! {
    /// Request about futexes in shared memory.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum SharedFutexRequest {
        /// Issue a signed ID for memory the calling process creates.
        IssueMemoryId,
        /// Create an idle futex waiter.
        CreateWaiter,
        /// Arm a futex waiter on a futex word.
        Arm(FutexArmRequest),
        /// Wake waiters on a futex word.
        Wake(FutexWakeRequest),
        /// Disarm a futex waiter, reporting whether it was woken.
        Disarm(FutexDisarmRequest),
    }
}

wire_enum! {
    /// Request about keyed shared segments in the caller's namespace, or about
    /// the caller's attachments of segments, which outlive a move to another
    /// namespace.
    ///
    /// Ordinary guest-visible failures are [`SegmentResponse::Failed`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum SegmentRequest {
        /// Look up a key, optionally creating a segment.
        Get(GetSegmentRequest),
        /// Read a segment's metadata.
        Status(SegmentId),
        /// Change a segment's permission bits.
        Set(SetSegmentRequest),
        /// Unpublish a segment's key; it is freed once no attachments remain.
        Remove(SegmentId),
        /// Summarize the caller's namespace and the limits that apply to it.
        Info,
        /// Read the metadata of the segment in a slot.
        SlotStatus(SegmentSlotStatusRequest),
        /// Attach a segment, counting one more attachment of it, and deliver
        /// its backing object.
        Attach(SegmentId),
        /// Stop counting attachments of a segment the caller has ended.
        Release(ReleaseSegmentRequest),
    }
}

wire_enum! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum KeyRequest {
        Search(SearchKeyRequest),
        Add(AddKeyRequest),
        Info { scope: KeyScope, key: KeyId },
        Read(ReadKeyRequest),
        Unlink(UnlinkKeyRequest),
        Clear(KeyScope),
        /// `create` applies only to the implicit session keyring, never an explicit ID.
        KeyringId { scope: KeyScope, create: bool },
        JoinSessionKeyring(JoinSessionKeyringRequest),
        Compute(ComputeKeyRequest),
    }
}

wire_enum! {
    /// Request about the caller's threads.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ThreadRequest {
        /// Create another thread in the caller.
        Create {
            /// The caller's thread that creates it, whose credential the new thread holds too.
            creator: ThreadId,
            /// Which I/O state the new thread shares rather than copies.
            io: CloneIo,
        },
        /// Record a thread's exit after its local teardown completes.
        Exit(ThreadId),
        /// Record that the named thread, which is not the caller's initial thread, goes on as the
        /// initial thread, as a guest's exec from a thread other than its leader does.
        ///
        /// The initial thread takes the named thread's credential, replacing its own. The
        /// pending children either thread created are discarded, and the named thread's exit is
        /// recorded.
        TakeOverInitial(ThreadId),
    }
}

wire_enum! {
    /// Request about the credentials the caller's threads and pending children hold.
    ///
    /// The broker returns `UnknownObject` if the holder is not one of the caller's, `PeerClosed`
    /// if the caller is not running or the pending child no longer awaits startup, and
    /// `ResourceExhausted` if a credential it writes does not fit the request's buffer or, on a
    /// commit, once versions run out.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum CredentialRequest {
        /// Read a holder's credential.
        Read(ReadCredentialRequest),
        /// Replace a holder's credential.
        Commit(CommitCredentialRequest),
    }
}

wire_enum! {
    /// Request about the caller's pending children, its own exit, and the
    /// process tree.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ProcessRequest {
        /// Create a pending child process and its initial thread.
        ///
        /// The broker returns `UnsupportedOperation` if the request asks for a new
        /// PID namespace while the caller's children already go to another one,
        /// `PolicyDenied` if process creation is disabled or the request asks for
        /// a sibling of a process without a parent, `UnknownObject` if `creator` is
        /// not one of the caller's threads or exits or is taken over before the
        /// child is recorded, `WouldBlock` if the caller already holds as many
        /// pending children as it may, `ResourceExhausted` at a process limit, a
        /// namespace count or nesting limit, or once credential versions run out,
        /// and `PeerClosed` if the child's namespace has ended.
        AllocateChild(AllocateChildRequest),
        /// Duplicate object references into the selected pending child.
        DuplicateObjectsToChild(DuplicateObjectsToChildRequest),
        /// Write bytes into the selected pending child's memory image.
        WriteChildMemory(WriteChildMemoryRequest),
        /// Start one pending child process.
        StartChild(StartChildProcessRequest),
        /// Start one pending child in an already-created platform runner.
        StartChildWithExistingRunner(StartChildWithExistingRunnerRequest),
        /// Record the exit of one pending child process that never started.
        ExitChild(ExitChildProcessRequest),
        /// Discard one pending child process that never started, as if it had
        /// never been created, except that this process learns it was removed.
        CancelChild(ProcessId),
        /// Report this process's final termination status before its runner exits.
        ///
        /// The status is published once the runner exits, replacing the status the
        /// broker would otherwise infer from the runner's host termination.
        ReportExitStatus(ProcessExitStatus),
        /// Set whether this process retains its children's exits until it
        /// collects them, rather than discarding each when the child terminates.
        ///
        /// Each child applies the setting in effect when it terminates, so a change
        /// does not affect children that already terminated.
        SetChildExitRetention(bool),
        /// Set whether this process adopts the orphaned children of its exiting
        /// descendants.
        ///
        /// When a process exits, its children move to its nearest running ancestor
        /// that adopts orphans, and otherwise have their exits discarded.
        SetOrphanAdoption(bool),
        /// Return the exit of one exited child matching the selector, oldest
        /// first, without blocking.
        ///
        /// The broker returns `WouldBlock` if only live children match, and
        /// `UnknownObject` if none does. Each matching child's exit or removal is
        /// then reported through the caller's signals.
        WaitChild { selector: ChildSelector, mode: ChildWaitMode },
        /// Read a process's place in the process tree and its initial thread.
        ///
        /// The broker returns `UnknownObject` if no such process exists.
        GetInfo(ProcessId),
        /// Read which process a thread belongs to.
        ///
        /// The broker returns `UnknownObject` if no such thread exists.
        GetThreadInfo(ThreadId),
        /// Create the control connection through which a native clone of this process's runner
        /// will associate as this process's pending child, before starting it with
        /// [`Self::StartChildWithExistingRunner`].
        ///
        /// The broker returns `UnsupportedOperation` if it cannot create such connections, and
        /// `UnknownObject` if this process has no such pending child.
        CreateChildConnection(ProcessId),
        /// Read the CPU time used by the children whose exits this process
        /// collected, including the time they collected from their own children.
        GetChildrenCpuTime,
        /// Read one resource limit of the caller or of its pending child.
        ///
        /// The broker returns `UnknownObject` if the process is neither.
        GetResourceLimit(GetResourceLimitRequest),
        /// Replace one resource limit of the caller or of its pending child,
        /// returning the previous limit.
        ///
        /// The broker returns `UnknownObject` if the process is neither, and
        /// `PolicyDenied` if the new hard limit exceeds the current one.
        SetResourceLimit(SetResourceLimitRequest),
        /// Read the host names of the caller or of its pending child, both from
        /// one moment.
        ///
        /// The broker returns `UnknownObject` if the process is neither.
        GetHostNames(GetHostNamesRequest),
        /// Replace one of the host names of the caller or of its pending child,
        /// for every process that shares them.
        ///
        /// The broker returns `UnknownObject` if the process is neither.
        SetHostName(SetHostNameRequest),
        /// Read the parent-exit signal of the caller or of its pending child.
        ///
        /// The broker returns `UnknownObject` if the process is neither.
        GetParentExitSignal(ProcessId),
        /// Set the parent-exit signal of the caller or of its pending child.
        ///
        /// The broker returns `UnknownObject` if the process is neither, and
        /// `UnsupportedOperation` for a signal number above [`crate::signal::MAX_SIGNAL`].
        SetParentExitSignal(SetParentExitSignalRequest),
        /// Apply the requested namespace changes to the caller or its pending
        /// child together, or leave all its namespaces unchanged.
        CreateNamespaces(CreateNamespacesRequest),
    }
}

wire_enum! {
    /// Request about process groups and sessions.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ProcessGroupRequest {
        /// Move a process into a process group.
        Set(SetProcessGroupRequest),
        /// Make a process the leader of a new session and of a new process group
        /// in it.
        ///
        /// The process must be the caller or its pending child, or the broker
        /// returns `UnknownObject`. The broker returns `PolicyDenied` if a process
        /// group already has the process's ID.
        CreateSession(ProcessId),
        /// Read the foreground process group of the caller's controlling terminal,
        /// given an open handle to it, or of any session's controlling terminal,
        /// given an open handle to its pseudo-terminal manager.
        ///
        /// Fails with [`ProcessGroupError::NotControllingTerminal`] if the handle
        /// refers to no such terminal.
        GetForegroundGroup { io: IoTarget, fd: GuestFd },
        /// Make a process group the foreground group of the caller's controlling
        /// terminal.
        ///
        /// Fails with [`ProcessGroupError::NotControllingTerminal`] if the handle
        /// does not refer to the caller's controlling terminal, then with
        /// [`ProcessGroupError::NoSuchProcessGroup`] if no process is in the group,
        /// and then with [`ProcessGroupError::NotInSession`] if the group is in
        /// another session.
        SetForegroundGroup(SetForegroundGroupRequest),
        /// Make a terminal the controlling terminal of the session that a process
        /// leads.
        SetControllingTerminal(SetControllingTerminalRequest),
    }
}

wire_enum! {
    /// Request about signals sent between broker processes.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum SignalRequest {
        /// Open the caller's signals.
        ///
        /// Signals sent to the caller stay pending until it takes them, including
        /// signals sent before it opens them, except that a signal sent to one of
        /// its threads is dropped if that thread ends first. A process has at most
        /// one open signals handle; the broker returns `ResourceExhausted` for
        /// another.
        Open,
        /// Send a signal to processes or a thread.
        Send(SendSignalRequest),
        /// Take the caller's lowest-numbered pending signal, or else, for one of its
        /// threads in no particular order, that thread's lowest-numbered pending
        /// signal, then its pending child exit, and then its pending child removal.
        Take(TakeSignalRequest),
    }
}

wire_enum! {
    /// Result returned for an active broker operation.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum BrokerResult {
        /// Thread response family.
        Thread(ThreadResponse),
        /// Object close operation completed.
        ObjectClosed,
        /// Current readiness of a broker-owned object.
        Readiness(ReadinessFlags),
        /// The requested shared buffer was filled with random bytes.
        RandomFilled,
        /// File response family.
        File(FileResponse),
        /// Process response family.
        Process(ProcessResponse),
        /// Process group and session response family.
        ProcessGroup(ProcessGroupResponse),
        /// Current readings of the broker's clocks.
        ReadClocks(ReadClocksResponse),
        /// Signal response family.
        Signal(SignalResponse),
        /// Futex in shared memory response family.
        SharedFutex(SharedFutexResponse),
        /// Operation failed with an ABI-neutral broker error.
        Error(ErrorCode),
        /// Keyed shared segment response family.
        Segment(SegmentResponse),
        /// Guest descriptor table response.
        Fd(FdResponse),
        Key(KeyResponse),
        /// Credential response family.
        Credential(CredentialResponse),
    }
}

wire_enum! {
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum KeyResponse {
        Found(KeyId),
        Added(KeyId),
        Info(KeyInfo),
        /// Length written at the start of the request's buffer.
        Read(u32),
        Unlinked,
        Cleared,
        KeyringId(KeyId),
        JoinedSessionKeyring(KeyId),
        /// Length written at the start of the request's buffer.
        Computed(u32),
        Failed(KeyError),
    }
}

wire_struct! {
    /// Response sent over an active broker control channel.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct BrokerResponse {
        /// Correlation identifier copied from the request.
        pub request_id: RequestId,
        /// Result of the requested broker operation.
        pub result: BrokerResult,
    }
}

wire_enum! {
    /// Response about futexes in shared memory.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum SharedFutexResponse {
        /// Shared memory ID issue operation response.
        IssueMemoryId(IssueMemoryIdResponse),
        /// Futex waiter create operation response.
        CreateWaiter(CreateFutexWaiterResponse),
        /// Futex arm operation completed.
        Arm,
        /// Futex wake operation response.
        Wake(FutexWakeResponse),
        /// Futex disarm operation response.
        Disarm(FutexDisarmResponse),
    }
}

wire_enum! {
    /// Response about keyed shared segments.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum SegmentResponse {
        /// The segment's ID.
        Get(SegmentId),
        /// The segment's metadata.
        Status(SegmentStatus),
        /// The permission bits were changed.
        Set,
        /// The key was unpublished.
        Remove,
        /// Segment operation failed with a guest-visible error.
        Failed(SegmentError),
        /// The namespace summary and limits.
        Info(SegmentInfo),
        /// The segment in the slot, and its metadata.
        SlotStatus(SegmentSlotStatus),
        /// The segment was attached and its backing object delivered.
        Attach(AttachedSegment),
        /// The attachment was no longer counted.
        Release,
    }
}

wire_enum! {
    /// Response to a thread request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ThreadResponse {
        /// The thread was created.
        Create(ThreadId),
        /// The thread's exit was recorded.
        Exit,
        /// The named thread took over the initial thread.
        TakeOverInitial,
    }
}

wire_enum! {
    /// Response to a credential request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum CredentialResponse {
        /// The broker wrote the holder's credential into the buffer.
        Read(CredentialSnapshot),
        /// The holder holds the new credential, at this version.
        Committed(CredentialVersion),
        /// The holder no longer has the version read; the broker wrote its current credential
        /// into the buffer instead of committing.
        Conflict(CredentialSnapshot),
        /// The broker refused the new credential.
        Refused(SecurityError),
    }
}

wire_enum! {
    /// Response to a process request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ProcessResponse {
        /// The pending child was created.
        AllocateChild(ProcessIdentity),
        /// Object references were duplicated into the pending child, whose handles
        /// replaced the request's handles in its shared buffer.
        DuplicateObjectsToChild,
        /// Bytes were written into the pending child's memory image.
        WriteChildMemory,
        /// The pending child established its broker association.
        StartChild,
        /// The pending child established its broker association in an existing runner.
        StartChildWithExistingRunner,
        /// The pending child's exit was recorded.
        ExitChild,
        /// The pending child was discarded.
        CancelChild,
        /// This process's final termination status was recorded.
        ReportExitStatus,
        /// This process's child exit retention setting was recorded.
        SetChildExitRetention,
        /// This process's orphan-adoption setting was recorded.
        SetOrphanAdoption,
        /// The matching child's exit.
        WaitChild(ChildExit),
        /// A process's place in the process tree and its initial thread.
        GetInfo(ProcessInfo),
        /// The process a thread belongs to.
        GetThreadInfo(ThreadInfo),
        /// The child's control connection was created, and the runner's end delivered under this
        /// token.
        CreateChildConnection(SharedObjectToken),
        /// The CPU time used by the children whose exits this process collected.
        GetChildrenCpuTime(CpuTime),
        /// The process's limit on the resource.
        GetResourceLimit(ResourceLimit),
        /// The limit was replaced; this is the previous one.
        SetResourceLimit(ResourceLimit),
        /// The host names were written to the request's buffer, with these sizes.
        GetHostNames(HostNameSizes),
        /// The name was replaced.
        SetHostName,
        /// The process's parent-exit signal, or zero for none.
        GetParentExitSignal(u32),
        /// The parent-exit signal was set.
        SetParentExitSignal,
        /// All the requested namespace changes were applied.
        CreateNamespaces,
    }
}

wire_enum! {
    /// Response to a process group request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum ProcessGroupResponse {
        /// The process moved into the group.
        Set,
        /// The session was created.
        CreateSession,
        /// The foreground process group, in the terminal's session.
        GetForegroundGroup(ProcessGroupMembership),
        /// The foreground process group changed.
        SetForegroundGroup,
        /// The terminal controls the process's session.
        SetControllingTerminal,
        /// A terminal operation failed in a way the guest ABI reports.
        ///
        /// Other failures use [`BrokerResult::Error`].
        Failed(ProcessGroupError),
    }
}

wire_enum! {
    /// Response to a signal request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum SignalResponse {
        /// Open operation response.
        Open(OpenSignalsResponse),
        /// The signal was sent.
        Sent,
        /// Take operation response.
        Take(SignalEvent),
    }
}

wire_enum! {
    /// Broker-owned fs request.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum FileRequest {
        /// Open or create an object.
        Open(OpenFileRequest),
        /// Read from an open file.
        Read(ReadFileRequest),
        /// Write to an open file.
        Write(WriteFileRequest),
        /// Reposition an open file.
        Seek(SeekFileRequest),
        /// Read status by path.
        PathStatus(PathFileStatusRequest),
        /// Read status by open handle.
        HandleStatus(HandleFileStatusRequest),
        /// Change access and modification times by open handle.
        SetTimes(SetTimesFileRequest),
        /// Read the name of an open file by descriptor; see [`FdPathRequest`].
        FdPath(FdPathRequest),
        /// Change mode bits by path.
        Chmod(ChmodFileRequest),
        /// Change ownership by path.
        Chown(ChownFileRequest),
        /// Remove a file by path.
        Unlink(UnlinkFileRequest),
        /// Remove a directory by path.
        Rmdir(RmdirFileRequest),
        /// Read a symbolic link's target by path.
        ReadLink(ReadLinkFileRequest),
        /// Create a symbolic link with an opaque target.
        Symlink(SymlinkFileRequest),
        /// Rename a file or directory by path.
        Rename(RenameFileRequest),
        /// Mount at a directory path; see [`MountFileRequest`].
        Mount(MountFileRequest),
        /// Resolve and change a process's working directory.
        Chdir {
            /// Selects the task whose working directory changes.
            io: IoTarget,
            /// Explicit path anchor.
            dir: PathAnchor,
            /// Shared-buffer region containing a UTF-8 path.
            path: SharedBufferSequence,
            /// Credentials for search permission checks.
            user: FileUser,
        },
        /// Return the current name of the working directory.
        GetCwd {
            /// Selects the task whose working directory is queried.
            io: IoTarget,
            /// Shared-buffer region in which to return the path.
            buffer: SharedBufferSequence,
        },
        /// Record the regular file a caller-owned handle opens as the file of the program image
        /// the caller runs.
        SetProcessExecutable { handle: ObjectHandle, close_on_exec: bool, io: IoTarget },
        /// Change access and modification times by path.
        SetPathTimes {
            dir: PathAnchor,
            /// Timestamp updates followed by the path (see
            /// [`crate::fs::SetFileTimes::encode_path`]).
            path: SharedBufferSequence,
            user: FileUser,
            follow: bool,
        },
        /// Create a directory, or a non-directory node without opening it, by path.
        CreateNode {
            dir: PathAnchor,
            path: SharedBufferSequence,
            user: FileUser,
            mode: crate::fs::FileMode,
            file_type: crate::fs::FileType,
        },
    }
}

wire_enum! {
    /// Broker-owned fs response.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum FileResponse {
        /// Open response.
        Open(OpenFileResponse),
        /// Read response.
        Read(ReadFileResponse),
        /// Write response.
        Write(WriteFileResponse),
        /// Seek response.
        Seek(SeekFileResponse),
        /// Path-status response.
        PathStatus(FileStatus),
        /// Handle-status response.
        HandleStatus(FileStatus),
        /// Timestamp updates completed.
        SetTimes,
        /// Descriptor path, or `None` if the descriptor has no guest-visible name.
        FdPath(Option<FilePathResponse>),
        /// Mode change completed.
        Chmod,
        /// Ownership change completed.
        Chown,
        /// File removal completed.
        Unlink,
        /// Directory removal completed.
        Rmdir,
        /// Symbolic-link target response.
        ReadLink(FilePathResponse),
        /// Symbolic-link creation completed.
        Symlink,
        /// Rename completed.
        Rename,
        /// File operation failed with a guest-visible error.
        Failed(FileError),
        /// Mount completed.
        Mount,
        /// Working directory changed.
        Chdir,
        /// Working directory path.
        GetCwd(FilePathResponse),
        /// Executable recorded.
        SetProcessExecutable,
        /// Node or directory creation completed.
        CreateNode,
    }
}

wire_enum! {
    /// Broker-initiated asynchronous notification.
    ///
    /// Notifications are level-triggered snapshots and may be coalesced or
    /// duplicated by a transport. Local waiters must treat them as wakeups to
    /// re-check authoritative state, not as ordered state transitions.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum BrokerNotification {
        /// Readiness changed or should be re-checked for a broker-owned object.
        Readiness(ReadinessNotification),
    }
}

wire_struct! {
    /// Readiness notification for a broker-owned object.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReadinessNotification {
        /// Broker object handle.
        pub handle: ObjectHandle,
        /// Current broker-authoritative readiness snapshot.
        pub readiness: ReadinessFlags,
    }
}
