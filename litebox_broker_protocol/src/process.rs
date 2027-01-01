// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;
use core::time::Duration;
use vstd::prelude::*;

use crate::fs::FileOpenFlags;
use crate::process_group::ProcessGroupMembership;
use crate::shared_buffer::{
    MAX_SHARED_BUFFER_SEQUENCE_SLOTS, SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence,
};
use crate::{ProcessGroupId, ProcessId, ThreadId, fd::IoTarget};

/// Maximum size of one process bootstrap carried through the broker.
pub const MAX_PROCESS_BOOTSTRAP_SIZE: u32 = 64 * 1024;

/// Maximum size of opaque platform data used to adopt an already-created runner.
pub const MAX_RUNNER_DESCRIPTOR_SIZE: u32 = 4 * 1024;

/// Maximum combined runner descriptor and process bootstrap size.
pub const MAX_EXISTING_RUNNER_START_SIZE: u32 =
    MAX_RUNNER_DESCRIPTOR_SIZE + MAX_PROCESS_BOOTSTRAP_SIZE;

wire_struct! {
    /// Child startup descriptor transported through the broker protocol.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ProcessStartupDescriptor {
        /// Operation-scoped shared-buffer sequence containing the bootstrap bytes.
        pub buffer: SharedBufferSequence,
    }
}

/// Owned child startup data delivered during broker negotiation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessStartupData {
    /// Opaque runner-defined bytes whose schema follows the broker protocol version.
    pub payload: Vec<u8>,
}

wire_struct! {
    /// The namespace changes to apply together to the caller or its pending child.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CreateNamespacesRequest {
        /// The caller's process ID, or its pending child's ID in the caller's PID namespace.
        pub process_id: ProcessId,
        /// Give the caller's future children a new PID namespace. Only valid for the caller itself.
        pub children_pid_namespace: Option<PidNamespaceOptions>,
        /// Move the target into a new, empty shared-segment namespace.
        pub new_segment_namespace: bool,
        /// Give the target a private copy of its host names.
        pub copy_host_names: bool,
        /// Give the target a private copy of its mount view.
        pub copy_mount_view: bool,
        /// The task whose descriptor table or filesystem state is to be detached.
        pub io: IoTarget,
        /// Give the task a private descriptor table.
        pub unshare_files: bool,
        /// Give the task a private working directory.
        pub unshare_fs: bool,
    }
}

impl Default for CreateNamespacesRequest {
    fn default() -> Self {
        Self {
            process_id: ProcessId(0),
            children_pid_namespace: None,
            new_segment_namespace: false,
            copy_host_names: false,
            copy_mount_view: false,
            io: IoTarget::Caller,
            unshare_files: false,
            unshare_fs: false,
        }
    }
}

wire_struct! {
    /// Which of the creating task's I/O state a new task shares, rather than copies.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct CloneIo {
        /// Selects the creating thread.
        pub source: IoTarget,
        /// Share descriptor numbers and descriptor-local flags.
        pub share_files: bool,
        /// Share the working directory.
        pub share_fs: bool,
    }
}

impl CloneIo {
    /// Share all I/O state with the initial thread.
    pub const SHARE: Self = Self {
        source: IoTarget::Caller,
        share_files: true,
        share_fs: true,
    };
}

wire_struct! {
    /// The caller's namespaces after a [`FdOperation::PidfdJoin`](crate::fd::FdOperation::PidfdJoin).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct JoinedNamespaces {
        /// Whether the caller's future children go into a PID namespace other than its own.
        pub children_pid_namespace_nested: bool,
    }
}

wire_struct! {
    /// How a PID namespace behaves. A namespace that no process created has the
    /// options its host gives it.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct PidNamespaceOptions {
        /// Whether the namespace ends when its first process ends, for whatever
        /// reason: every process in it, and in the namespaces nested in it, is
        /// then killed, no process can join it, and the first process's exit is
        /// reported only once the others are gone.
        pub ends_with_first_process: bool,
        /// Whether the namespace's first process, while it runs, adopts the
        /// orphans that no other ancestor in the namespace adopts.
        pub first_process_adopts_orphans: bool,
    }
}

impl PidNamespaceOptions {
    /// A namespace whose first process is its init, as in Linux.
    pub const INIT: Self = Self::new(true, true);

    /// Creates options with each behavior on or off.
    #[must_use]
    pub const fn new(ends_with_first_process: bool, first_process_adopts_orphans: bool) -> Self {
        Self {
            ends_with_first_process,
            first_process_adopts_orphans,
        }
    }
}

wire_struct! {
    /// Creates a pending child process and its initial thread.
    ///
    /// The child's initial thread holds a copy of the creating thread's credential, which the
    /// caller reaches as [`CredentialRef::PendingChild`] until it takes the child for startup. The
    /// broker discards the child if the creating thread exits or is taken over first.
    ///
    /// [`CredentialRef::PendingChild`]: crate::security::CredentialRef::PendingChild
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AllocateChildRequest {
        /// The caller's thread that creates the child.
        pub creator: ThreadId,
        /// If set, the child is the first process of a new PID namespace with
        /// these options, nested in the caller's. Otherwise, the child goes into
        /// the PID namespace for the caller's children.
        pub new_pid_namespace: Option<PidNamespaceOptions>,
        /// Whether the child's parent is the caller's parent rather than the
        /// caller. Either way, the caller owns the child until it starts.
        pub sibling: bool,
        /// Whether the child starts with the caller's attachments of segments.
        pub inherit_segment_attachments: bool,
        /// Whether to publish the pending child's readiness to the caller during vfork.
        pub vfork: bool,
        /// Which state the child shares with its creator.
        pub io: CloneIo,
    }
}

impl AllocateChildRequest {
    /// A request from `creator` for a child in the PID namespace for the caller's children,
    /// whose parent is the caller, which starts without the caller's segment attachments and
    /// with a copy of the caller's I/O state, and whose readiness is not published during
    /// vfork.
    #[must_use]
    pub const fn new(creator: ThreadId) -> Self {
        Self {
            creator,
            new_pid_namespace: None,
            sibling: false,
            inherit_segment_attachments: false,
            vfork: false,
            io: CloneIo {
                source: IoTarget::Caller,
                share_files: false,
                share_fs: false,
            },
        }
    }
}

wire_struct! {
    /// Broker-assigned process and initial-thread identity.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ProcessIdentity {
        /// Broker-assigned process ID, in the caller's PID namespace.
        pub process_id: ProcessId,
        /// Broker-assigned initial thread ID, in the caller's PID namespace.
        pub initial_thread_id: ThreadId,
        /// The process's ID in its own PID namespace, which is the ID the process
        /// sees for itself. It differs from `process_id` only if the process is
        /// in a namespace nested in the caller's.
        pub own_process_id: ProcessId,
    }
}

wire_enum! {
    /// Portable process termination status retained until it is collected.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum ProcessExitStatus {
        /// The process exited normally with the supplied status code.
        Exited { code: u32 },
        /// The process was terminated by a signal.
        Signaled {
            /// Signal number reported by the runner platform.
            signal: u32,
        },
        /// The runner terminated without an observable platform status.
        Unknown,
    }
}

wire_struct! {
    /// CPU time a process used, split into user and system time.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct CpuTime {
        /// Time spent running the process's own code.
        pub user: Duration,
        /// Time the host spent on the process's behalf.
        pub system: Duration,
    }
}

impl CpuTime {
    /// Returns the sum of `self` and `other`, saturating each part.
    #[must_use]
    pub fn saturating_add(self, other: Self) -> Self {
        Self {
            user: self.user.saturating_add(other.user),
            system: self.system.saturating_add(other.system),
        }
    }
}

wire_enum! {
    /// A kind of resource the broker keeps limits on for each process.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[verus_verify]
    pub enum ResourceKind {
        /// CPU time the process uses, in seconds.
        ///
        /// Where the host can, the process is terminated once it uses its hard
        /// limit; the broker only keeps the soft limit. A child running in its
        /// creator's runner before starting its own uses that runner's time and
        /// is held to the creator's limit until it starts its own runner.
        CpuTime,
        /// Threads in the process's job: the group of processes, such as a
        /// container's, that the broker accounts for together. Each process's
        /// initial thread counts, so this bounds processes as well as threads. A
        /// process's threads stop counting once it exits or fails to start.
        ///
        /// Creating a thread or process fails with `ResourceExhausted` once the
        /// creator's job has as many threads as the creator's soft limit.
        Tasks,
        /// Exclusive upper bound on the number assigned to a new descriptor.
        OpenFiles,
        /// Size in bytes beyond which the process cannot grow a regular file.
        FileSize,
    }
}

impl ResourceKind {
    /// Every kind.
    pub const ALL: [Self; 4] = [Self::CpuTime, Self::Tasks, Self::OpenFiles, Self::FileSize];

    /// Limits of a process that no process created. Descriptor limits match Linux's
    /// `INR_OPEN_CUR` and `INR_OPEN_MAX`.
    #[must_use]
    pub const fn default_limit(self) -> ResourceLimit {
        match self {
            Self::CpuTime | Self::Tasks | Self::FileSize => ResourceLimit::UNLIMITED,
            Self::OpenFiles => ResourceLimit {
                soft: 1024,
                hard: 4096,
            },
        }
    }
}

/// Soft and hard limits on a process's use of one [`ResourceKind`].
///
/// The soft limit never exceeds the hard limit. A process starts with the
/// limits of the process that created it, or the resource's default, and can
/// lower its hard limit but never raise it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[verus_verify]
pub struct ResourceLimit {
    soft: u64,
    hard: u64,
}

impl ResourceLimit {
    /// The value of a limit that does not limit.
    pub const INFINITY: u64 = u64::MAX;

    /// Limits that do not limit.
    pub const UNLIMITED: Self = Self {
        soft: Self::INFINITY,
        hard: Self::INFINITY,
    };

    /// Largest open-files limit, matching Linux's `nr_open`.
    pub const MAX_OPEN_FILES: usize = 1 << 20;

    /// Returns the limits `soft` and `hard`, or `None` if `soft` exceeds
    /// `hard`.
    #[must_use]
    pub const fn new(soft: u64, hard: u64) -> Option<Self> {
        if soft > hard {
            None
        } else {
            Some(Self { soft, hard })
        }
    }

    /// Returns the soft limit, the one in effect.
    #[must_use]
    pub const fn soft(self) -> u64 {
        self.soft
    }

    /// Returns the hard limit, the highest the soft limit can be raised to.
    #[must_use]
    pub const fn hard(self) -> u64 {
        self.hard
    }
}

wire_struct! {
    /// Reads one limit of the caller or of its pending child.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct GetResourceLimitRequest {
        /// The caller or its pending child.
        pub process_id: ProcessId,
        /// The kind of resource limited.
        pub resource: ResourceKind,
    }
}

wire_struct! {
    /// Replaces one limit of the caller or of its pending child.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetResourceLimitRequest {
        /// The caller or its pending child.
        pub process_id: ProcessId,
        /// The kind of resource limited.
        pub resource: ResourceKind,
        /// The new limits, whose hard limit cannot exceed the current one.
        pub limit: ResourceLimit,
    }
}

/// Maximum size of a [`HostName`] in bytes: that of the longest DNS name
/// (RFC 1035, section 2.3.4), which is also the least maximum POSIX allows
/// for a host name (`_POSIX_HOST_NAME_MAX`).
pub const MAX_HOST_NAME_SIZE: u32 = 255;

/// A host name, or the name of the domain the host is in, of up to
/// [`MAX_HOST_NAME_SIZE`] bytes.
///
/// The broker stores and shares the bytes without interpreting them: they
/// have no character set and may include zero bytes. How a guest uses or
/// limits them is up to the guest.
#[derive(Clone)]
pub struct HostName {
    bytes: [u8; MAX_HOST_NAME_SIZE as usize],
    length: usize,
}

impl HostName {
    const EMPTY: Self = Self {
        bytes: [0; MAX_HOST_NAME_SIZE as usize],
        length: 0,
    };

    /// Returns the name `bytes`, or `None` if it is longer than
    /// [`MAX_HOST_NAME_SIZE`].
    #[must_use]
    pub const fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_HOST_NAME_SIZE as usize {
            return None;
        }
        let mut name = Self::EMPTY;
        name.bytes
            .split_at_mut(bytes.len())
            .0
            .copy_from_slice(bytes);
        name.length = bytes.len();
        Some(name)
    }

    /// Returns the name's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}

impl Default for HostName {
    /// Returns the empty name.
    fn default() -> Self {
        Self::EMPTY
    }
}

impl PartialEq for HostName {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes() == other.as_bytes()
    }
}

impl Eq for HostName {}

impl core::fmt::Debug for HostName {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "HostName(\"{}\")", self.as_bytes().escape_ascii())
    }
}

wire_enum! {
    /// One of the names in [`HostNames`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum HostNameKind {
        /// The host name.
        Host,
        /// The name of the domain the host is in.
        Domain,
    }
}

/// The host name and the name of the domain the host is in, as a process
/// uses them. Processes can share them, so that a change one makes is seen by
/// the others.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostNames {
    /// The host name.
    pub host: HostName,
    /// The name of the domain the host is in.
    pub domain: HostName,
}

wire_struct! {
    /// Reads the host names of the caller or of its pending child.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct GetHostNamesRequest {
        /// The caller or its pending child.
        pub process_id: ProcessId,
        /// Operation-scoped shared-buffer sequence of exactly twice
        /// [`MAX_HOST_NAME_SIZE`] bytes, into which the broker writes the host
        /// name and, right after it, the domain name.
        pub buffer: SharedBufferSequence,
    }
}

wire_struct! {
    /// The sizes of the names a [`GetHostNamesRequest`] wrote, each at most
    /// [`MAX_HOST_NAME_SIZE`] bytes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct HostNameSizes {
        /// Size of the host name, at the start of the buffer.
        pub host: u32,
        /// Size of the domain name, right after the host name.
        pub domain: u32,
    }
    validate |value| value.host <= MAX_HOST_NAME_SIZE && value.domain <= MAX_HOST_NAME_SIZE
}

wire_struct! {
    /// Replaces one of the host names of the caller or of its pending child.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetHostNameRequest {
        /// The caller or its pending child.
        pub process_id: ProcessId,
        /// The name replaced.
        pub kind: HostNameKind,
        /// Operation-scoped shared-buffer sequence holding the whole new name, of
        /// up to [`MAX_HOST_NAME_SIZE`] bytes.
        pub name: SharedBufferSequence,
    }
}

wire_struct! {
    /// Sets the parent-exit signal of the caller or of its pending child.
    ///
    /// When the process's parent exits, the process moves to a new parent or to
    /// none, and then, while it is starting or running, receives this signal from
    /// the exiting parent. No signal is sent if the parent is the first process of
    /// a PID namespace that ends with it (see
    /// [`PidNamespaceOptions::ends_with_first_process`]), since that shuts the
    /// process down. The setting is kept, so every later move sends the signal
    /// again. A new process has none.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetParentExitSignalRequest {
        /// The caller or its pending child.
        pub process_id: ProcessId,
        /// Signal number, or zero for none.
        pub signal: u32,
    }
}

wire_struct! {
    /// A child process's exit.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ChildExit {
        /// Child that exited.
        pub process_id: ProcessId,
        /// Child's termination status.
        pub exit_status: ProcessExitStatus,
        /// CPU time used by the child itself.
        pub cpu_time: CpuTime,
        /// CPU time used by the children whose exits the child collected,
        /// including the time they collected from their own children.
        pub children_cpu_time: CpuTime,
    }
}

wire_enum! {
    /// What to do with a matching child's exit.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ChildWaitMode {
        /// Leave the exit available to subsequent waits.
        Peek,
        /// Remove the child from the process tree and account for its CPU time.
        Collect,
    }
}

wire_enum! {
    /// Selects which of the caller's children a wait considers.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum ChildSelector {
        /// Any child.
        Any,
        /// One child.
        Process(ProcessId),
        /// Any child in a process group.
        ProcessGroup(ProcessGroupId),
    }
}

wire_struct! {
    /// Opens a handle to a process.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct OpenProcessHandleRequest {
        /// The process, by its ID in the caller's PID namespace.
        pub process_id: ProcessId,
        /// Initial status flags, within [`FileOpenFlags::STATUS`].
        pub flags: FileOpenFlags,
    }
}

wire_struct! {
    /// A process's place in the process tree and its initial thread.
    ///
    /// IDs are the ones in the caller's PID namespace: a process that namespace
    /// doesn't see is absent, and a process group or session it doesn't see is 0.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ProcessInfo {
        /// Process that created this one, absent for a root process.
        ///
        /// The creator never changes, even after it exits.
        pub creator: Option<ProcessId>,
        /// Process that collects this one's exit.
        ///
        /// The parent starts as the creator. When it exits, the nearest running
        /// ancestor that adopts orphans becomes the parent, or none does and the
        /// process's exit is discarded.
        pub parent: Option<ProcessId>,
        /// Process group and session.
        pub membership: ProcessGroupMembership,
        /// The thread the process was created with, or `None` while process
        /// creation has yet to create it or once it has ended.
        pub initial_thread: Option<ThreadId>,
        /// If the process is its PID namespace's first process, that namespace's
        /// options.
        pub first_in_namespace: Option<PidNamespaceOptions>,
    }
}

wire_struct! {
    /// The process a thread belongs to.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ThreadInfo {
        /// Process the thread belongs to.
        pub process_id: ProcessId,
        /// Whether the thread is the process's initial thread.
        pub initial: bool,
    }
}

wire_struct! {
    /// Starts a pending child created earlier.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct StartChildProcessRequest {
        /// Pending child to start.
        pub child_process_id: ProcessId,
        /// Opaque platform bootstrap for the child.
        ///
        /// The child's runner also receives the memory image written by
        /// [`WriteChildMemoryRequest`]s, if any.
        pub startup: ProcessStartupDescriptor,
    }
}

wire_struct! {
    /// Starts a pending child in an already-created platform runner.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct StartChildWithExistingRunnerRequest {
        /// Pending child to start.
        pub child_process_id: ProcessId,
        /// Number of bytes at the beginning of `data` describing the existing host runner's
        /// platform-specific identity and control endpoint.
        pub runner_descriptor_length: u32,
        /// Operation-scoped sequence containing the runner descriptor followed by guest startup bytes.
        pub data: SharedBufferSequence,
    }
}

/// Maximum number of object references one [`DuplicateObjectsToChildRequest`]
/// duplicates, which fill one shared-buffer slot.
pub const MAX_CHILD_OBJECT_DUPLICATES: u32 = SHARED_BUFFER_SLOT_SIZE / 8;

wire_struct! {
    /// Duplicates the caller's object references into its pending child, as a
    /// Linux child inherits its parent's descriptors.
    ///
    /// `handles` holds the caller's handles as consecutive little-endian `u64`
    /// values. On success, the broker overwrites them in place with the child's
    /// handles in the same order. Either every reference is duplicated or none is.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DuplicateObjectsToChildRequest {
        /// Pending child that receives the duplicates.
        pub child_process_id: ProcessId,
        /// Operation-scoped shared-buffer sequence holding between one and
        /// [`MAX_CHILD_OBJECT_DUPLICATES`] handles.
        pub handles: SharedBufferSequence,
    }
}

/// Number of shared-buffer slots one [`WriteChildMemoryRequest`] fills at most.
const MAX_CHILD_MEMORY_WRITE_SLOT_COUNT: u32 = 16;

const _: () =
    assert!(MAX_CHILD_MEMORY_WRITE_SLOT_COUNT as usize <= MAX_SHARED_BUFFER_SEQUENCE_SLOTS);

/// Maximum number of bytes one [`WriteChildMemoryRequest`] writes.
pub const MAX_CHILD_MEMORY_WRITE_SIZE: u32 =
    SHARED_BUFFER_SLOT_SIZE * MAX_CHILD_MEMORY_WRITE_SLOT_COUNT;

wire_struct! {
    /// Writes bytes into the memory image of the caller's pending child, as a
    /// Linux `fork` child starts from a copy of its parent's memory.
    ///
    /// The image is a byte array, zero wherever it was not written, that the
    /// child's runner receives when the child starts. Its layout is opaque to the
    /// broker. A pending child has no image until it is first written.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WriteChildMemoryRequest {
        /// Pending child whose image receives the bytes.
        pub child_process_id: ProcessId,
        /// Image offset of the first byte.
        pub offset: u64,
        /// Operation-scoped shared-buffer sequence holding between one and
        /// [`MAX_CHILD_MEMORY_WRITE_SIZE`] bytes.
        pub data: SharedBufferSequence,
    }
}

wire_struct! {
    /// Records the exit of a pending child that ran without starting its own
    /// runner, as a Linux `vfork` child does before `execve`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ExitChildProcessRequest {
        /// Pending child that exited.
        pub child_process_id: ProcessId,
        /// Termination status retained until it is collected.
        pub exit_status: ProcessExitStatus,
    }
}
