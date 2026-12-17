// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::{
    boxed::Box,
    sync::{Arc, Weak},
    vec::Vec,
};
use core::any::Any;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::credential::{CommitError, CredentialObject, HeldCredential};
use crate::fs::FileService;
use crate::job::Job;
use crate::key::SessionKeyring;
use crate::object::{self, ObjectEntry, ObjectGrant, ObjectReference, ObjectRights, StatusFlags};
use crate::pid_namespace::PidNamespace;
use crate::readiness::{ReadinessRegistration, ReadinessSink, ReadinessWatchers};
use crate::signal::ProcessSignals;
use crate::socket::SocketAccount;
use crate::{BrokerCore, BrokerError, Result};
use hashbrown::HashMap;
use litebox_broker_protocol::fs::{FileAccessMode, FileError, FileOpenFlags, FileStatusFlags};
use litebox_broker_protocol::process::{
    AllocateChildRequest, ChildExit, ChildSelector, ChildWaitMode, CloneIo, CpuTime,
    CreateNamespacesRequest, HostName, HostNameKind, HostNames, JoinedNamespaces,
    PidNamespaceOptions, ProcessExitStatus, ProcessIdentity, ProcessInfo, ResourceKind,
    ResourceLimit, ThreadInfo,
};

use crate::pid_namespace::PerNamespaceIds;
use crate::process_group::ProcessGroup;
use litebox_broker_protocol::fd::{GuestFd, IoTarget};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::security::{
    CommitScope, Credential, CredentialRef, CredentialVersion,
};
use litebox_broker_protocol::signal::MAX_SIGNAL;
use litebox_broker_protocol::{ObjectHandle, ProcessId, ThreadId};
use spin::{Mutex, Once, rwlock::RwLock};

#[cfg(verus_only)]
use vlitebox_externals::{hashbrown_s::HashMapSpec, spin_s::LockGuardSpec};
use vstd::prelude::*;

#[cfg(verus_only)]
use vstd::std_specs::iter::IteratorSpec;

#[cfg(verus_only)]
#[path = "specs/external/process_s.rs"]
mod external_specs;

#[cfg(verus_only)]
include!("specs/process_s.rs");

#[cfg(verus_only)]
verus! {

broadcast use {
    vlitebox_externals::hashbrown_s::group_hash_axioms,
    vlitebox_externals::hashbrown_s::thread_id_map_components_do_not_unwind,
    vlitebox_externals::hashbrown_s::axiom_thread_id_obeys_hash_table_key_model,
};

} // verus!

/// Platform-provided notification destination for broker-process lifecycle changes.
pub trait ProcessLifecycleSink: Send + Sync {
    /// Wakes waiters after authoritative process state changes.
    fn changed(&self);
}

/// Host runner shutdown action installed into a broker process.
pub type ProcessShutdown = Arc<dyn Fn() + Send + Sync>;

/// Host action that holds a process's runner to the hard limit on a
/// resource, installed into a broker process.
///
/// It is called for every resource, and holds the runner to those the host can
/// enforce. Calls can race and so arrive out of order, so it keeps the lowest
/// hard limit it was given, which is the latest, since hard limits only fall.
#[verus_verify]
pub trait ResourceLimitEnforcementCallback: Send + Sync {
    /// Holds the runner to `limit` for `resource`.
    fn enforce(&self, resource: ResourceKind, limit: ResourceLimit);
}

#[verus_verify]
impl<F: Fn(ResourceKind, ResourceLimit) + Send + Sync> ResourceLimitEnforcementCallback for F {
    #[verus_verify(external_body)]
    fn enforce(&self, resource: ResourceKind, limit: ResourceLimit) {
        self(resource, limit);
    }
}

/// Shared host action that enforces a process's resource limits.
pub type ResourceLimitEnforcement = Arc<dyn ResourceLimitEnforcementCallback>;

/// Platform storage for a pending child's memory image.
///
/// The image is a byte array, zero wherever it was not written, whose layout
/// only the parent and the child's runner understand.
pub trait ProcessImage: Send {
    /// Writes `data` at `offset`, extending the image as needed.
    fn write(&mut self, offset: u64, data: &[u8]) -> Result<()>;

    /// Copies the bytes at `range` in the shared memory `memory` to `offset`,
    /// extending the image as needed.
    ///
    /// Returns `None` if the image cannot read `memory`'s type directly, so
    /// the caller must copy the bytes through [`Self::write`] instead.
    fn write_from_shared(
        &mut self,
        _offset: u64,
        _memory: &dyn Any,
        _range: Range<usize>,
    ) -> Option<Result<()>> {
        None
    }

    /// Returns the image so the platform that created it can recover its
    /// concrete type when starting the child.
    fn as_any(&self) -> &dyn Any;
}

/// A pending child's memory image.
///
/// The image holds its share of the broker-wide child image budget until it is
/// dropped.
pub struct ChildImage {
    image: Box<dyn ProcessImage>,
    /// Image bytes counted in `budget`.
    reserved: u64,
    budget: Arc<AtomicU64>,
}

impl ChildImage {
    fn new(image: Box<dyn ProcessImage>, budget: Arc<AtomicU64>) -> Self {
        Self {
            image,
            reserved: 0,
            budget,
        }
    }

    /// Returns the platform image.
    #[must_use]
    pub fn image(&self) -> &dyn ProcessImage {
        &*self.image
    }

    /// Counts image bytes up to `end` in the budget, which must stay within
    /// `limit`.
    fn reserve(&mut self, end: u64, limit: u64) -> Result<()> {
        let Some(growth) = end.checked_sub(self.reserved).filter(|growth| *growth > 0) else {
            return Ok(());
        };
        self.budget
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |reserved| {
                reserved.checked_add(growth).filter(|total| *total <= limit)
            })
            .map_err(|_| BrokerError::ResourceExhausted)?;
        self.reserved = end;
        Ok(())
    }
}

impl Drop for ChildImage {
    fn drop(&mut self) {
        self.budget
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |reserved| {
                reserved.checked_sub(self.reserved)
            })
            .expect("reserved child image size must include every live image");
    }
}

/// A pending child taken for startup, with its memory image if one was written.
type ChildWithImage = (Arc<BrokerProcess>, Option<ChildImage>);

/// A pending child taken for startup, with the connection created for its runner, if any.
type ChildWithConnection<Connection> = (Arc<BrokerProcess>, Option<Connection>);

/// Caller identity information supplied by the broker entry layer.
///
/// The first userland proof of concept does not authenticate Unix-socket peers,
/// but BrokerCore still accepts an explicit credential value so authenticated
/// servers or hosts can plumb identity through the same process-creation seam.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum CallerCredential {
    /// The trusted broker entry layer authenticated and bound the caller.
    HostGuaranteed,
    /// Explicit deployment mode for the initial unauthenticated userland POC.
    Unauthenticated,
}

/// Cancellation state of one broker association.
///
/// Once the association starts ending, potentially blocking operations stop
/// waiting and the process accepts no new lifecycle operations.
#[derive(Debug, Default)]
pub struct AssociationCancellation {
    cancelled: AtomicBool,
}

impl AssociationCancellation {
    /// Returns whether the broker association is ending.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}

struct ProcessReferences {
    handles: Vec<ObjectHandle>,
    pending_handles: usize,
}

#[derive(Default)]
pub(crate) struct FsState {
    // None is the initial root, which does not need an open reference.
    pub(crate) cwd: Mutex<Option<crate::fs::HeldFile>>,
}

#[derive(Clone, Default)]
struct IoState {
    files: Arc<crate::fd::FdTable>,
    fs: Arc<FsState>,
}

/// A nonleader thread's identity. A held task directory must not follow TID reuse.
#[derive(Clone, Copy, PartialEq, Eq)]
#[verus_verify]
pub(crate) struct WorkerKey {
    tid: ThreadId,
    procfs_id: u64,
}

impl WorkerKey {
    /// One identity each for the task directory and its `children` file.
    #[verus_verify]
    const PROCFS_IDS: u64 = 2;

    pub(crate) const fn dir_id(self) -> u64 {
        self.procfs_id
    }

    pub(crate) const fn children_id(self) -> u64 {
        self.procfs_id + 1
    }
}

/// The process and I/O state selected for one request. The state stays alive without holding
/// the process's thread lock during filesystem, descriptor or provider operations.
pub struct BrokerTask<'a> {
    process: &'a BrokerProcess,
    pub(crate) thread: ThreadId,
    pub(crate) files: Arc<crate::fd::FdTable>,
    pub(crate) fs_state: Arc<FsState>,
    pub(crate) readiness: Option<&'a Arc<dyn ReadinessSink>>,
}

impl<'a> BrokerTask<'a> {
    /// Enables readiness publication for the association serving this request.
    #[must_use]
    pub fn with_readiness<'b>(self, sink: &'b Arc<dyn ReadinessSink>) -> BrokerTask<'b>
    where
        'a: 'b,
    {
        BrokerTask {
            readiness: Some(sink),
            ..self
        }
    }

    pub(crate) fn selector(&self) -> IoTarget {
        IoTarget::Thread(self.thread)
    }

    fn clone_fs(&self, share: bool) -> Arc<FsState> {
        if share {
            self.fs_state.clone()
        } else {
            Arc::new(FsState {
                cwd: Mutex::new(self.fs_state.cwd.lock().clone()),
            })
        }
    }

    fn clone_io(&self, share_files: bool, share_fs: bool) -> Result<IoState> {
        Ok(IoState {
            files: if share_files {
                self.files.clone()
            } else {
                self.copy_files(None)?
            },
            fs: self.clone_fs(share_fs),
        })
    }

    fn take_private_files(&mut self) -> Result<()> {
        // One reference is in the authoritative thread entry and one is in this request.
        if Arc::strong_count(&self.files) > 2 {
            self.files = self.copy_files(None)?;
        }
        Ok(())
    }

    /// Closes or marks a range, optionally detaching from the shared table first.
    pub fn close_range(
        mut self,
        first: GuestFd,
        last: GuestFd,
        cloexec: bool,
        unshare: bool,
    ) -> Result<()> {
        if unshare {
            self.take_private_files()?;
        }
        self.sweep_fds(first, last, cloexec, false)?;
        if unshare {
            let thread = self.thread;
            self.install_io(thread)?;
        }
        Ok(())
    }

    /// Detaches the table before applying CLOEXEC, and leaves the surviving task's state
    /// at the initial thread ID (the shim rebinds a nonleader at exec).
    pub fn exec(mut self) -> Result<()> {
        self.take_private_files()?;
        self.close_on_exec()?;
        let initial = self.initial_thread_id();
        self.install_io(initial)
    }

    fn install_io(self, thread: ThreadId) -> Result<()> {
        let old = {
            let mut threads = self.process.threads.lock();
            let target = threads.get_mut(&thread).ok_or(BrokerError::UnknownObject)?;
            core::mem::replace(
                &mut target.io,
                IoState {
                    files: self.files,
                    fs: self.fs_state,
                },
            )
        };
        drop(old);
        Ok(())
    }

    pub(crate) fn replace_cwd(&self, dir: crate::fs::HeldFile, pending: bool) -> Result<()> {
        self.replace_held_file(&self.fs_state.cwd, dir, pending)
    }
}

impl core::ops::Deref for BrokerTask<'_> {
    type Target = BrokerProcess;

    fn deref(&self) -> &Self::Target {
        self.process
    }
}

/// What a namespace's thread registry records about one live thread with an
/// ID there.
#[verus_verify]
pub(crate) struct BrokerThreadInfo {
    /// The process that owns the thread.
    owner: ProcessKey,
    /// The owner's ID in the registry's namespace.
    owner_id: ProcessId,
    /// The thread's ID in its process's namespace, its key in the process's
    /// thread table.
    own_id: ThreadId,
    /// Whether this is its process's initial thread.
    initial: bool,
}

/// One live broker thread, owned by its process's thread table.
#[verus_verify]
struct ProcessThread {
    /// The thread's IDs in its process's namespace and every namespace above.
    ids: PerNamespaceIds,
    /// The thread's procfs identity, or `None` for its process's initial
    /// thread, which uses its process's inodes, not its internal thread ID.
    worker: Option<WorkerKey>,
    /// Distinguishes this thread from every other thread its process has had,
    /// including earlier ones with its ID. A thread that takes another's
    /// credential (see [`BrokerProcess::take_over_initial_thread`]) gets a new
    /// serial.
    serial: u64,
    /// The credential object the thread holds, which other threads may share.
    ///
    /// Lock order: the process's thread table, then this lock, then the
    /// object's. No lock but the object's is taken while it is held.
    credential: Mutex<Arc<CredentialObject>>,
    /// The thread's descriptor table and working directory, which other
    /// threads may share.
    io: IoState,
}

impl ProcessThread {
    /// Whether this is its process's initial thread.
    fn is_initial(&self) -> bool {
        self.worker.is_none()
    }

    /// Returns the credential object the thread holds.
    fn credential(&self) -> Arc<CredentialObject> {
        Arc::clone(&self.credential.lock())
    }
}

/// Removes threads of one process from the namespaces' thread registries.
///
/// `thread_ids` holds each thread's IDs. A thread is registered under its ID
/// in every namespace from its process's up to the top level, and each of
/// those entries is removed. The threads all belong to one process, so they
/// have IDs in the same namespaces, whose registries are locked top level
/// first.
fn unregister_threads(thread_ids: &[PerNamespaceIds]) {
    let Some(first) = thread_ids.first() else {
        return;
    };
    // All of a process's threads have IDs in the same namespaces.
    let chain = first
        .iter()
        .map(|(namespace, _)| namespace)
        .collect::<Vec<_>>();
    let mut registries = chain
        .iter()
        .rev()
        .map(|namespace| namespace.threads.write())
        .collect::<Vec<_>>();
    let depth = registries.len();
    for ids in thread_ids {
        for (index, (_, id)) in ids.iter().enumerate() {
            registries[depth - 1 - index].remove(&ThreadId(id));
        }
    }
}

/// Broker-internal identity of one process.
///
/// Unlike a [`ProcessId`], which the guest sees and the broker may reuse, a
/// key is never reused and never shown to the guest. The broker identifies
/// processes by it in ownership checks, accounts and maps.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcessKey(u64);

impl ProcessKey {
    /// Takes the next key from `next`, the core's counter, which starts at 1.
    /// Fails rather than wrapping, so no key is ever reused.
    pub(crate) fn allocate(next: &AtomicU64) -> Result<Self> {
        next.try_update(Ordering::Relaxed, Ordering::Relaxed, |key| {
            key.checked_add(1)
        })
        .map(Self)
        .map_err(|_| BrokerError::ResourceExhausted)
    }

    /// Returns the key `raw`, for tests that need a key without a process.
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn for_test(raw: u64) -> Self {
        Self(raw)
    }
}

/// Until published, the process is exiting.
#[must_use = "an exit released must be published"]
#[derive(Debug)]
pub struct ReleasedExit {
    exit_status: ProcessExitStatus,
}

/// Broker-owned state for one authenticated guest process.
///
/// User mode cannot choose the process ID. The broker entry layer authenticates
/// the caller, then [`BrokerCore`] creates and registers this object before
/// serving its association.
#[verus_verify]
pub struct BrokerProcess {
    pub(crate) segments: Mutex<crate::segment::ProcessSegments>,
    pub(crate) core: Arc<BrokerCore>,
    /// The PID namespace this process's later children get their IDs in, if
    /// not its own (see [`Self::create_namespaces`] and
    /// [`Self::join_pidfd_namespaces`]). Released when the process releases its
    /// references, at exit.
    ///
    /// No other lock is taken while this one is held.
    children_namespace: Mutex<Option<Arc<PidNamespace>>>,
    /// The file of the program image this process runs, if it has loaded one: its creator's until
    /// it loads its own.
    pub(crate) executable: Mutex<Option<crate::fs::HeldFile>>,
    /// Inherited from the creator and kept across program replacement.
    pub(crate) session_keyring: Mutex<SessionKeyring>,
    /// The job that accounts for it: its parent's, for a child.
    pub(crate) job: Arc<Job>,
    /// This process's IDs in its own namespace, [`Self::pid_namespace`], which
    /// is the innermost one it has an ID in, and in every namespace above.
    pub(crate) ids: Arc<PerNamespaceIds>,
    /// Broker-internal identity, which owns this process's references and
    /// keys its accounts.
    key: ProcessKey,
    /// ID assigned to the initial thread when process creation completes.
    initial_thread_id: Once<ThreadId>,
    /// IDs of the process that created this one, if any, which owns it until
    /// it starts, whichever process is its parent. They also identify that
    /// process: holding them keeps their memory, and so their address, from
    /// being reused. The IDs themselves aren't retained, so once the creator is
    /// gone another process may reuse them.
    creator_ids: Option<Arc<PerNamespaceIds>>,
    /// This process's place in the process tree.
    ///
    /// No other lock is taken while this one is held. Changes are serialized
    /// by the core's process tree lock.
    tree_node: Mutex<ProcessTreeNode>,
    state: Mutex<BrokerProcessState>,
    /// Broker-entry-authenticated caller credential for this process.
    pub(crate) caller_credential: CallerCredential,
    /// Handles of the live object references owned by this process.
    references: Mutex<ProcessReferences>,
    /// Descriptor references remain charged to their installer until the last table drops them.
    fd_references: Arc<AtomicUsize>,
    pub(crate) fd_retries: Mutex<crate::fd::FdRetries>,
    // Pending fd handles are usable only via the creator's association until handoff; typed
    // shim clients borrow them and never issue Drop RPCs.
    pending_fd_access: Option<(ProcessKey, Arc<AtomicBool>)>,
    /// Descriptor-table calls its creator is running on this pending child,
    /// plus [`DETACHED`] once the thread that allocated it exits or is taken
    /// over.
    pending_fd_calls: AtomicUsize,
    /// Blocking opens awaiting a peer, keyed by the caller's object handle.
    pub(crate) pending_opens: Mutex<HashMap<ObjectHandle, crate::fd::PendingOpen>>,
    /// Authoritative broker threads owned by this process, by their IDs in its
    /// namespace; each is counted in the core's active thread count.
    ///
    /// Each entry owns the thread's IDs in its process's namespace and every
    /// namespace above; the thread registry of each of those namespaces
    /// describes the thread with a [`BrokerThreadInfo`].
    threads: Mutex<HashMap<ThreadId, ProcessThread>>,
    /// The serial of this process's next thread (see [`ProcessThread::serial`]).
    next_thread_serial: AtomicU64,
    /// IDs of the threads that ended with this process, which stay allocated
    /// until teardown decides whether they can be reused.
    ended_thread_ids: Mutex<Vec<PerNamespaceIds>>,
    /// Pipe capacity charged to this process by live pipe objects.
    pub(crate) reserved_pipe_capacity: Arc<AtomicUsize>,
    /// Bytes queued in Unix sockets created by this process.
    pub(crate) unix_socket_bytes: Arc<AtomicUsize>,
    /// References this process sent that queued Unix socket messages still
    /// carry.
    pub(crate) unix_socket_references: Arc<AtomicUsize>,
    /// The provider socket state charged to this process, until it releases
    /// its references.
    socket_account: Mutex<Option<Arc<SocketAccount>>>,
    /// Readiness queue entries added by this process that are still live.
    pub(crate) readiness_queue_entries: Arc<AtomicUsize>,
    /// PID namespaces created by this process that still exist.
    pub(crate) pid_namespaces: Arc<AtomicUsize>,
    /// Signals and child exits this process has not taken.
    pub(crate) signals: Arc<ProcessSignals>,
    /// This process's exit as handles to it see it.
    pub(crate) exit: Arc<ExitReadiness>,
    /// Cancellation state of this process's association.
    pub(crate) cancellation: AssociationCancellation,
    /// Limits on this process's use of resources, and the host action that
    /// enforces them.
    ///
    /// No other lock is taken while this one is held.
    resource_limits: Mutex<ProcessResourceLimits>,
    /// The host names this process uses, shared with every process that got
    /// them from the same creator or root until one takes a copy.
    ///
    /// No other lock is taken while this one is held but the names' own.
    host_names: Mutex<Arc<SharedHostNames>>,
    /// The presentation map of the launch this process descends from, which
    /// the broker never interprets.
    presentation: Arc<[u8]>,
}

/// A process's resource limits and the host action that enforces them.
#[verus_verify]
struct ProcessResourceLimits {
    limits: ResourceLimits,
    /// Installed once the process's runner starts, until the process retires.
    enforcement: Option<ResourceLimitEnforcement>,
}

/// Host names that processes share until one takes a copy (see
/// [`BrokerProcess::create_namespaces`]).
///
/// No other lock is taken while this one is held.
pub(crate) struct SharedHostNames(Mutex<HostNames>);

impl SharedHostNames {
    pub(crate) const fn new(names: HostNames) -> Self {
        Self(Mutex::new(names))
    }
}

/// A process's limits on each [`ResourceKind`].
#[derive(Clone, Copy)]
#[verus_verify]
struct ResourceLimits {
    cpu_time: ResourceLimit,
    tasks: ResourceLimit,
    open_files: ResourceLimit,
    file_size: ResourceLimit,
}

impl ResourceLimits {
    const DEFAULT: Self = Self {
        cpu_time: ResourceKind::CpuTime.default_limit(),
        tasks: ResourceKind::Tasks.default_limit(),
        open_files: ResourceKind::OpenFiles.default_limit(),
        file_size: ResourceKind::FileSize.default_limit(),
    };

    fn get(&self, resource: ResourceKind) -> ResourceLimit {
        match resource {
            ResourceKind::CpuTime => self.cpu_time,
            ResourceKind::Tasks => self.tasks,
            ResourceKind::OpenFiles => self.open_files,
            ResourceKind::FileSize => self.file_size,
        }
    }

    fn get_mut(&mut self, resource: ResourceKind) -> &mut ResourceLimit {
        match resource {
            ResourceKind::CpuTime => &mut self.cpu_time,
            ResourceKind::Tasks => &mut self.tasks,
            ResourceKind::OpenFiles => &mut self.open_files,
            ResourceKind::FileSize => &mut self.file_size,
        }
    }
}

/// A process's place in the process tree.
struct ProcessTreeNode {
    /// The process group it is in, and so its session.
    process_group: ProcessGroup,
    /// Process that collects this one's exit, if any.
    ///
    /// This starts as the creator. Once the parent exits, it becomes the
    /// nearest running ancestor that adopts orphans, or none.
    parent: Option<Weak<BrokerProcess>>,
    /// Processes this process created as its siblings, children of its own
    /// parent, which it owns until they start.
    created_siblings: Vec<Weak<BrokerProcess>>,
    /// Children whose exits are not yet collected, in the order this process
    /// gained them.
    ///
    /// Each keeps its child, and thus an exited child's exit status, alive.
    children: Vec<Arc<BrokerProcess>>,
    /// Whether children's exits are retained until collected, rather than
    /// discarded as soon as they exit.
    retain_child_exits: bool,
    /// Whether this process adopts the orphaned children of its exiting
    /// descendants.
    adopts_orphans: bool,
    /// Signal this process receives from its exiting parent once it moves to
    /// a new parent or to none, or 0 for none.
    parent_exit_signal: u32,
    /// Exit status, once this process exited.
    exit_status: Option<ProcessExitStatus>,
    /// Exit status and CPU time of a namespace's first process that exited
    /// while others in its namespace remain, until they are gone (see
    /// [`PidNamespaceOptions::ends_with_first_process`]).
    withheld_exit: Option<(ProcessExitStatus, CpuTime)>,
    /// CPU time this process used, once it exited.
    cpu_time: CpuTime,
    /// CPU time used by the children whose exits this process collected,
    /// including the time they collected from their own children.
    ///
    /// Not every guest uses this total, but the process cannot keep it itself:
    /// the broker adds to it as each exit is collected and passes it to this
    /// process's parent with this process's exit, so the total survives even if
    /// this process is killed before it could report it.
    children_cpu_time: CpuTime,
    /// Whether this process no longer exists for other processes, because its
    /// exit was collected or discarded, or it never started.
    released: bool,
}

impl ProcessTreeNode {
    /// Returns the exit of this node's process `process_id`, once it exited.
    fn exit(&self, process_id: ProcessId) -> Option<ChildExit> {
        Some(ChildExit {
            process_id,
            exit_status: self.exit_status?,
            cpu_time: self.cpu_time,
            children_cpu_time: self.children_cpu_time,
        })
    }
}

/// A process's exit as the handles to it see it, which they share with the
/// process so that they never need the process itself to read it.
///
/// It becomes readable once the process's exit is observable, when its exit
/// status is set, and readable and closed once the process is released or
/// torn down. It never changes back. Changes are published without holding a
/// process tree node lock, under which no other lock is taken.
#[derive(Default)]
pub(crate) struct ExitReadiness(Mutex<ExitReadinessState>);

#[derive(Default)]
struct ExitReadinessState {
    readiness: ReadinessFlags,
    watchers: ReadinessWatchers,
}

impl ExitReadiness {
    /// Returns the current readiness.
    pub(crate) fn readiness(&self) -> ReadinessFlags {
        self.0.lock().readiness
    }

    /// Publishes later changes through `registration` until every clone of it
    /// drops.
    pub(crate) fn watch(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.0.lock().watchers.watch(registration)
    }

    /// Records that the process's exit became observable.
    fn set_exited(&self) {
        self.add(ReadinessFlags::READ);
    }

    /// Records that the process was released or torn down.
    fn set_released(&self) {
        self.add(ReadinessFlags::READ | ReadinessFlags::CLOSED);
    }

    fn add(&self, readiness: ReadinessFlags) {
        let mut state = self.0.lock();
        let readiness = state.readiness | readiness;
        if readiness != state.readiness {
            state.readiness = readiness;
            state.watchers.publish_if_changed(readiness);
        }
    }
}

/// A handle to one process rather than to its ID, whose references share its
/// status flags.
///
/// A handle never refers to a later process that reuses its process's ID, and
/// it keeps neither the process, nor its IDs, nor its registration in its PID
/// namespace from going away. Its readiness is its process's
/// [`ExitReadiness`].
pub(crate) struct ProcessObject {
    /// The process, held weakly so that only its allocation is kept, whose
    /// address identifies it even once its ID is reused.
    pub(crate) target: Weak<BrokerProcess>,
    /// The process's exit, which the handle reads without upgrading `target`,
    /// so that the process's last reference never drops under an object lock.
    exit: Arc<ExitReadiness>,
    status: StatusFlags,
}

impl ProcessObject {
    pub(crate) fn readiness(&self) -> ReadinessFlags {
        self.exit.readiness()
    }

    pub(crate) fn unreaped_process(&self) -> Result<Arc<BrokerProcess>> {
        if self.readiness().contains(ReadinessFlags::CLOSED) {
            return Err(BrokerError::PeerClosed);
        }
        self.target.upgrade().ok_or(BrokerError::PeerClosed)
    }

    /// Publishes the process's exit through `registration` until every clone
    /// of `registration` drops.
    pub(crate) fn watch(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.exit.watch(registration)
    }

    /// Returns the handle's access mode and status flags.
    pub(crate) fn get_status_flags(&self) -> FileStatusFlags {
        self.status.get(FileAccessMode::ReadWrite)
    }

    /// Changes the status flags in `mask` to their values in `flags`.
    pub(crate) fn set_status_flags(&mut self, mask: FileOpenFlags, flags: FileOpenFlags) {
        self.status.set(mask, flags);
    }
}

impl ObjectEntry {
    pub(crate) fn as_process(&self) -> Result<&ProcessObject> {
        match self {
            Self::Process(process) => Ok(process),
            _ => Err(BrokerError::InvalidRights),
        }
    }
}

/// A process's membership of its mount view, which the view counts.
struct MountMember(Arc<dyn FileService>);

impl MountMember {
    fn new(fs: Arc<dyn FileService>) -> Self {
        if let Some(members) = fs.members() {
            members.fetch_add(1, Ordering::AcqRel);
        }
        Self(fs)
    }

    fn is_alone(&self) -> bool {
        self.0
            .members()
            .is_some_and(|members| members.load(Ordering::Acquire) == 1)
    }
}

impl Clone for MountMember {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.0))
    }
}

impl Drop for MountMember {
    fn drop(&mut self) {
        if let Some(members) = self.0.members() {
            members.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

struct BrokerProcessState {
    status: ProcessStatus,
    /// The file service through which this process opens files and resolves paths.
    /// `create_namespaces` may replace it with a copy that has a private mount view,
    /// `join_pidfd_namespaces` with another process's, [`crate::fs::move_mount`] with a view of one of
    /// its mounts, and teardown clears it. Open files keep the service that opened them.
    ///
    /// XXX: The first three are only for a single-threaded process, which the shim checks, since
    /// the broker doesn't order them against the process's other requests (e.g., `chdir`, mounts,
    /// forks). Allowing more threads needs that ordering.
    fs: Option<MountMember>,
    /// Final termination status reported by the running process.
    reported_exit_status: Option<ProcessExitStatus>,
    /// Children retained until this process requests their startup, as many as
    /// [`crate::BrokerCoreLimits::max_pending_children_per_process`] allows.
    pending_children: Vec<PendingChild>,
    retirement: ProcessRetirement,
    shutdown_request: ProcessShutdownRequest,
    shutdown: Option<ProcessShutdown>,
}

/// A child retained until its parent requests startup.
struct PendingChild {
    process: Arc<BrokerProcess>,
    /// The serial of the creator's thread that allocated the child, whose exit
    /// or take-over discards it.
    creator_serial: u64,
    /// Memory image the child starts from, once written.
    image: Option<ChildImage>,
    /// Connection the child's runner associates through.
    connection: Option<Box<dyn Any + Send>>,
}

/// Set in a pending child's descriptor-table call count once the thread that
/// allocated it exits or is taken over. The child then stays listed, but no
/// pending-child request can address it, and it is discarded once no call on
/// it remains.
const DETACHED: usize = 1 << (usize::BITS - 1);

impl PendingChild {
    /// Whether the thread that allocated this child has exited or been taken
    /// over. Set under the creator's state lock.
    fn is_detached(&self) -> bool {
        self.process.pending_fd_calls.load(Ordering::Relaxed) & DETACHED != 0
    }
}

/// Broker-visible status of one process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProcessStatus {
    /// Host process setup is in progress.
    Starting,
    /// The process is published and may issue guest-originated operations.
    Running,
    /// Exit is releasing the process's resources before its status becomes
    /// observable.
    Exiting,
    /// Startup failed and host cleanup is still pending.
    Failed(BrokerError),
    /// The process exited and retains its exit status.
    Exited(ProcessExitStatus),
}

impl ProcessStatus {
    fn transition(&mut self, next: Self) -> Result<()> {
        let allowed = matches!(
            (*self, next),
            (Self::Starting, Self::Running | Self::Failed(_))
                | (Self::Starting | Self::Running, Self::Exiting)
                | (Self::Exiting, Self::Exited(_))
        );
        if !allowed {
            return Err(BrokerError::Internal);
        }
        *self = next;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcessRetirement {
    Active { abnormal: bool },
    Retired { release_ids: bool },
    Cleaned,
}

impl ProcessRetirement {
    fn mark_abnormal(&mut self) {
        match self {
            Self::Active { abnormal } => *abnormal = true,
            Self::Retired { release_ids } => *release_ids = false,
            Self::Cleaned => {}
        }
    }

    fn retire(&mut self, release_ids: bool) {
        let release_ids = match *self {
            Self::Active { abnormal } => release_ids && !abnormal,
            Self::Retired {
                release_ids: current,
            } => current && release_ids,
            Self::Cleaned => return,
        };
        *self = Self::Retired { release_ids };
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProcessShutdownRequest {
    None,
    Expected,
    Unexpected,
}

impl BrokerProcess {
    /// Creates authenticated broker process state for the IDs `ids`, allocated
    /// in its own namespace and above, and key `key`.
    ///
    /// `parent` collects its exit. A child of `creator` starts in its group
    /// and session and with its
    /// resource limits, while a root process leads its own group and session
    /// and starts without limits. Either way, it uses the host names
    /// `host_names` and presentation map `presentation`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        core: Arc<BrokerCore>,
        fs: Arc<dyn FileService>,
        job: Arc<Job>,
        host_names: Arc<SharedHostNames>,
        presentation: Arc<[u8]>,
        ids: Arc<PerNamespaceIds>,
        key: ProcessKey,
        parent: Option<&Arc<BrokerProcess>>,
        creator: Option<&Arc<BrokerProcess>>,
        caller_credential: CallerCredential,
    ) -> Self {
        let process_group = creator.map_or_else(
            || ProcessGroup::new(&ids),
            |creator| creator.process_group(),
        );
        process_group.retain();
        let resource_limits = creator.map_or(ResourceLimits::DEFAULT, |creator| {
            creator.resource_limits.lock().limits
        });
        let socket_account = Arc::new(SocketAccount::new(&core, key));
        Self {
            core,
            segments: Mutex::new(
                creator.map_or_else(crate::segment::ProcessSegments::default, |p| {
                    p.segments.lock().new_for_child()
                }),
            ),
            children_namespace: Mutex::new(None),
            executable: Mutex::new(creator.and_then(|creator| creator.executable.lock().clone())),
            session_keyring: Mutex::new(creator.map_or(SessionKeyring::Absent, |creator| {
                creator.session_keyring.lock().clone()
            })),
            job,
            ids,
            key,
            initial_thread_id: Once::new(),
            creator_ids: creator.map(|creator| Arc::clone(&creator.ids)),
            tree_node: Mutex::new(ProcessTreeNode {
                process_group,
                parent: parent.map(Arc::downgrade),
                created_siblings: Vec::new(),
                children: Vec::new(),
                retain_child_exits: true,
                adopts_orphans: false,
                parent_exit_signal: 0,
                exit_status: None,
                withheld_exit: None,
                cpu_time: CpuTime::default(),
                children_cpu_time: CpuTime::default(),
                released: false,
            }),
            state: Mutex::new(BrokerProcessState {
                status: ProcessStatus::Starting,
                fs: Some(MountMember::new(fs)),
                reported_exit_status: None,
                pending_children: Vec::new(),
                retirement: ProcessRetirement::Active { abnormal: false },
                shutdown_request: ProcessShutdownRequest::None,
                shutdown: None,
            }),
            caller_credential,
            references: Mutex::new(ProcessReferences {
                handles: Vec::new(),
                pending_handles: 0,
            }),
            fd_references: Arc::default(),
            fd_retries: Mutex::default(),
            pending_fd_access: creator
                .map(|creator| (creator.key, Arc::new(AtomicBool::new(true)))),
            pending_fd_calls: AtomicUsize::new(0),
            pending_opens: Mutex::new(HashMap::new()),
            threads: Mutex::new(HashMap::new()),
            next_thread_serial: AtomicU64::new(0),
            ended_thread_ids: Mutex::new(Vec::new()),
            reserved_pipe_capacity: Arc::new(AtomicUsize::new(0)),
            unix_socket_bytes: Arc::new(AtomicUsize::new(0)),
            unix_socket_references: Arc::new(AtomicUsize::new(0)),
            socket_account: Mutex::new(Some(socket_account)),
            readiness_queue_entries: Arc::new(AtomicUsize::new(0)),
            pid_namespaces: Arc::new(AtomicUsize::new(0)),
            signals: Arc::new(ProcessSignals::new()),
            exit: Arc::default(),
            cancellation: AssociationCancellation::default(),
            resource_limits: Mutex::new(ProcessResourceLimits {
                limits: resource_limits,
                enforcement: None,
            }),
            host_names: Mutex::new(host_names),
            presentation,
        }
    }

    /// Returns this process's own PID namespace, the innermost one it has an ID
    /// in, whose processes it sees.
    pub(crate) fn pid_namespace(&self) -> &Arc<PidNamespace> {
        self.ids.namespace()
    }

    /// Returns this process's ID in its own namespace, which the guest sees
    /// there.
    ///
    /// It names this process only in that namespace's registry; compare
    /// processes by key or identity, never by ID.
    #[must_use]
    pub fn id(&self) -> ProcessId {
        ProcessId(self.ids.own_id())
    }

    /// Returns this process's broker-internal key.
    #[must_use]
    pub const fn key(&self) -> ProcessKey {
        self.key
    }

    /// Returns the ID assigned to this process's initial thread.
    ///
    /// This is immutable creation metadata. Live thread ownership remains
    /// authoritative in the process thread table.
    ///
    /// # Panics
    ///
    /// Panics if called on crate-internal process state before process creation
    /// initializes the initial thread.
    #[must_use]
    pub fn initial_thread_id(&self) -> ThreadId {
        *self
            .initial_thread_id
            .get()
            .expect("broker process creation did not initialize its initial thread ID")
    }

    /// Creates this process's initial thread, holding `credential`.
    ///
    /// # Panics
    ///
    /// Panics if called twice, or if the shared ID allocator violates its
    /// range or uniqueness invariants.
    pub(crate) fn create_initial_thread(&self, credential: Arc<CredentialObject>) -> Result<()> {
        assert!(
            self.initial_thread_id.get().is_none(),
            "broker process initial thread was created twice"
        );
        self.init_thread(IoState::default(), credential)
    }

    /// Creates this process's initial thread with I/O state `io`, holding
    /// `credential`.
    fn init_thread(&self, io: IoState, credential: Arc<CredentialObject>) -> Result<()> {
        let thread_id = self.add_thread(true, io, |_| Ok(credential))?;
        self.initial_thread_id.call_once(|| thread_id);
        Ok(())
    }

    /// Runs `f` with the ID in this process's own namespace of `thread`, its
    /// thread with that ID in `pid_namespace`, while the thread belongs to this
    /// process, so it cannot end meanwhile.
    ///
    /// Returns `UnknownObject` if `pid_namespace` has no such thread of this
    /// process.
    pub(crate) fn with_live_thread<R>(
        &self,
        pid_namespace: &PidNamespace,
        thread: ThreadId,
        f: impl FnOnce(ThreadId) -> Result<R>,
    ) -> Result<R> {
        // Lock order: this process's thread table, then a namespace's registry.
        let threads = self.threads.lock();
        let (owner, own_id) = pid_namespace
            .threads
            .read()
            .get(&thread)
            .map(|found| (found.owner, found.own_id))
            .ok_or(BrokerError::UnknownObject)?;
        // Compare by key: an ID alone may name a thread of another process.
        if owner != self.key {
            return Err(BrokerError::UnknownObject);
        }
        debug_assert!(threads.contains_key(&own_id));
        f(own_id)
    }

    /// Returns the credential authenticated for this process association.
    #[must_use]
    pub const fn caller_credential(&self) -> CallerCredential {
        self.caller_credential
    }

    /// Returns the presentation map of the launch this process descends from,
    /// which every process of the launch receives unchanged when it connects.
    #[must_use]
    pub fn presentation(&self) -> &[u8] {
        &self.presentation
    }

    /// Returns the broker core this process is on.
    #[must_use]
    pub const fn core(&self) -> &Arc<BrokerCore> {
        &self.core
    }

    fn mount_member(&self) -> Result<MountMember> {
        let state = self.state.lock();
        // A pending child whose creator dies is marked failed before it stops being pending.
        if !self.namespaces_joinable(&state) || self.is_pending() {
            return Err(BrokerError::PeerClosed);
        }
        state.fs.clone().ok_or(BrokerError::PeerClosed)
    }

    pub(crate) fn file_service(&self) -> Result<Arc<dyn FileService>> {
        self.state
            .lock()
            .fs
            .as_ref()
            .map(|fs| Arc::clone(&fs.0))
            .ok_or(BrokerError::PeerClosed)
    }

    /// Creates one child of this process and its initial thread, with IDs in
    /// `pid_namespace`, which is this process's namespace or nested in it, in
    /// this process's job, with its file service, caller credential, host
    /// names and presentation map. The initial thread holds `credential`, and
    /// shares or copies the I/O state of the thread `io` selects, as `io` says.
    ///
    /// With `sibling`, the child's parent is this process's parent, and this
    /// returns `PolicyDenied` if it has none. Either way, this process owns the
    /// child until it starts. Returns `PeerClosed` if this process's owner
    /// died, it exited or its job is terminating. If initial-thread creation
    /// fails, the child is discarded before the error is returned.
    fn create_child(
        &self,
        pid_namespace: &Arc<PidNamespace>,
        sibling: bool,
        io: CloneIo,
        credential: Arc<CredentialObject>,
    ) -> Result<Arc<BrokerProcess>> {
        let source = self.select_thread(io.source)?;
        // Snapshot the creator's file service, even for a sibling, without holding the process tree
        // lock.
        let fs = self.file_service()?;
        let child = {
            // The tree lock orders the new link against this process's and
            // the parent's exits.
            let _tree = self.core.process_tree_lock.lock();
            let this = self.pid_namespace().registered_process(self.id())?;
            if !core::ptr::eq(Arc::as_ptr(&this), self) {
                return Err(BrokerError::PeerClosed);
            }
            let parent = if sibling {
                // The owner's death lists the children it created, so it must
                // be live when this one is listed.
                this.with_live_owner(|| ())?;
                let mut node = this.tree_node.lock();
                node.created_siblings
                    .retain(|sibling| sibling.strong_count() != 0);
                node.created_siblings
                    .try_reserve(1)
                    .map_err(|_| BrokerError::OutOfMemory)?;
                node.parent
                    .as_ref()
                    .and_then(Weak::upgrade)
                    .ok_or(BrokerError::PolicyDenied)?
            } else {
                Arc::clone(&this)
            };
            let host_names = Arc::clone(&self.host_names.lock());
            let child = parent.with_live_owner(|| {
                self.core.register_process(
                    self.caller_credential,
                    pid_namespace,
                    &fs,
                    &self.job,
                    &host_names,
                    &self.presentation,
                    Some(&parent),
                    Some(&this),
                )
            })??;
            if sibling {
                this.tree_node
                    .lock()
                    .created_siblings
                    .push(Arc::downgrade(&child));
            }
            child
        };
        let started = (|| {
            let files = if io.share_files {
                source.files.clone()
            } else {
                source.copy_files(Some(&child))?
            };
            child.init_thread(
                IoState {
                    files,
                    fs: source.clone_fs(io.share_fs),
                },
                credential,
            )
        })();
        if let Err(error) = started {
            child.discard(error);
            return Err(error);
        }
        Ok(child)
    }

    /// Creates a child as [`Self::create_child`] does, whose initial thread
    /// holds a copy of this process's initial thread's credential.
    #[cfg(test)]
    pub(crate) fn create_test_child(
        &self,
        pid_namespace: &Arc<PidNamespace>,
        sibling: bool,
    ) -> Result<Arc<BrokerProcess>> {
        // Reads the slot directly, since `read_credential` refuses a process
        // that has not started.
        let credential = self
            .threads
            .lock()
            .get(&self.initial_thread_id())
            .filter(|thread| thread.is_initial())
            .ok_or(BrokerError::UnknownObject)?
            .credential
            .lock()
            .copy(&self.core)?;
        self.create_child(pid_namespace, sibling, CloneIo::default(), credential)
    }

    /// Applies a set of namespace changes to this process or its pending
    /// child `request.process_id`, leaving all the existing namespaces intact
    /// on failure.
    ///
    /// A mount that this process makes while its own mount view is being
    /// copied may apply only to its previous view.
    ///
    /// Returns:
    /// - `UnknownObject` if the target is neither.
    /// - `UnsupportedOperation` if the request asks for a children's PID
    ///   namespace for a pending child, or while this process's children
    ///   already go to another one, or for a mount view copy that the
    ///   target's file service can't make.
    /// - `ResourceExhausted` if the PID namespace can't be created.
    /// - `PolicyDenied` for a new segment namespace unless the process may
    ///   write.
    pub fn create_namespaces(&self, request: CreateNamespacesRequest) -> Result<()> {
        if request.new_segment_namespace {
            self.require_object_rights(ObjectRights::WAIT | ObjectRights::WRITE)?;
        }
        if request.children_pid_namespace.is_some() && request.process_id != self.id() {
            return Err(BrokerError::UnsupportedOperation);
        }
        // Declared before the guards below, so that an unused namespace or
        // file service drops after them.
        let mut pid_namespace = request
            .children_pid_namespace
            .map(|options| self.new_nested_pid_namespace(options))
            .transpose()?;
        let mut fs_copy = None;
        let mut replaced_io = None;
        let replaced_fs = loop {
            // Copying takes file service locks, which may not nest in a
            // process's, so the copy is made first, and again if the target's
            // file service changes before it is installed.
            if request.copy_mount_view {
                let current = if request.process_id == self.id() {
                    self.file_service()?
                } else {
                    self.pending_child_file_service(request.process_id)?
                };
                let copy = current.copy_mount_view()?;
                fs_copy = Some((current, copy));
            }
            let mut state = self.state.lock();
            if !self.accepts_operations(&state) {
                return Err(BrokerError::PeerClosed);
            }
            let child = if request.process_id == self.id() {
                None
            } else {
                let pending = self.pending_child(&mut state, request.process_id)?;
                Some(Arc::clone(&pending.process))
            };
            // Holding the child's state keeps it pending until the changes are made.
            let mut child_state = child.as_ref().map(|child| child.state.lock());
            let target = child.as_deref().unwrap_or(self);
            let target_state = child_state.as_deref_mut().unwrap_or(&mut *state);
            if let Some((current, _)) = &fs_copy
                && !target_state
                    .fs
                    .as_ref()
                    .is_some_and(|fs| Arc::ptr_eq(&fs.0, current))
            {
                continue;
            }

            let detach_fs = request.unshare_fs || request.copy_mount_view;
            let task = if request.unshare_files || detach_fs {
                let io = match request.io {
                    IoTarget::PendingChild(pid) if pid == request.process_id && child.is_some() => {
                        IoTarget::Caller
                    }
                    io => io,
                };
                Some(target.select_thread(io)?)
            } else {
                None
            };
            let detached = task
                .as_ref()
                .map(|task| task.clone_io(!request.unshare_files, !detach_fs))
                .transpose()?;
            let mut threads = task.as_ref().map(|_| target.threads.lock());
            let entry = if let (Some(task), Some(threads)) = (&task, &mut threads) {
                Some(
                    threads
                        .get_mut(&task.thread)
                        .ok_or(BrokerError::UnknownObject)?,
                )
            } else {
                None
            };

            // Each later change locks only its own namespace and cannot fail.
            if pid_namespace.is_some() {
                let mut children_namespace = self.children_namespace.lock();
                if children_namespace.is_some() {
                    return Err(BrokerError::UnsupportedOperation);
                }
                *children_namespace = pid_namespace.take();
            }
            if request.copy_host_names {
                let mut shared = target.host_names.lock();
                let copy = SharedHostNames::new(shared.0.lock().clone());
                let previous = core::mem::replace(&mut *shared, Arc::new(copy));
                drop(shared);
                drop(previous);
            }
            if request.new_segment_namespace {
                target.segments.lock().reset_namespace();
            }
            if let (Some(entry), Some(detached)) = (entry, detached) {
                replaced_io = Some(core::mem::replace(&mut entry.io, detached));
            }
            // Leaving the loop releases the locks before the replaced file service drops.
            break fs_copy
                .take()
                .and_then(|(_, copy)| target_state.fs.replace(MountMember::new(copy)));
        };
        drop(replaced_fs);
        drop(replaced_io);
        Ok(())
    }

    /// Returns the file service of this process's pending child `process_id`.
    fn pending_child_file_service(&self, process_id: ProcessId) -> Result<Arc<dyn FileService>> {
        let child = {
            let mut state = self.state.lock();
            Arc::clone(&self.pending_child(&mut state, process_id)?.process)
        };
        child.file_service()
    }

    /// Creates a PID namespace with `options` nested in this process's for its
    /// children, which must otherwise go to this process's own, so every
    /// namespace's parent has a first process (or is this process's).
    fn new_nested_pid_namespace(&self, options: PidNamespaceOptions) -> Result<Arc<PidNamespace>> {
        if self.children_namespace.lock().is_some() {
            return Err(BrokerError::UnsupportedOperation);
        }
        PidNamespace::new_child(self.pid_namespace(), self, options)
    }

    /// Makes this process join the namespaces of the process named by `fd` in `files`,
    /// all of them or none. A joined PID namespace replaces the one
    /// this process's later children go into; joining its own resets that. As
    /// in Linux, an ended namespace can be joined, though no child can then be
    /// created in it. Joining charges no namespace quota. A joined mount view
    /// replaces this process's, and its root becomes the working directory; a
    /// process handle is all it takes.
    ///
    /// A request selecting no namespace only checks the source.
    ///
    /// Returns:
    /// - `UnknownObject` if there is no such fd, `InvalidRights` if it cannot be waited on
    ///   or is an eventfd, timerfd, or path-only file, and `InvalidArgument` for other non-pidfds.
    /// - `PeerClosed` if the source has no namespaces to join: it was released,
    ///   isn't starting or running, or reported its exit status. Also if this
    ///   process no longer accepts operations.
    /// - For a PID namespace, `InvalidArgument` unless it is this process's or
    ///   nested in it, and `PeerClosed` if it is nested and has no recorded
    ///   first process yet.
    /// - For a mount view, `PeerClosed` while the source's creator hasn't started
    ///   it, since the creator may still replace the source's view.
    pub fn join_pidfd_namespaces(
        &self,
        files: &BrokerTask<'_>,
        fd: GuestFd,
        children_pid_namespace: bool,
        mount_view: bool,
    ) -> Result<JoinedNamespaces> {
        let (object, rights) = files.fd_object(fd)?;
        if !rights.contains(ObjectRights::WAIT) {
            return Err(BrokerError::InvalidRights);
        }
        let source = {
            let object = object.read();
            match &*object {
                ObjectEntry::Process(process) => process.unreaped_process()?,
                ObjectEntry::Event(_) | ObjectEntry::Timer(_) => {
                    return Err(BrokerError::InvalidRights);
                }
                ObjectEntry::File(file)
                    if file.get_status_flags().flags.contains(FileOpenFlags::PATH) =>
                {
                    return Err(BrokerError::InvalidRights);
                }
                _ => return Err(BrokerError::InvalidArgument),
            }
        };
        if !source.has_joinable_namespaces() {
            return Err(BrokerError::PeerClosed);
        }
        // `Some(None)` is this process's own namespace.
        let joined_pid_namespace = if children_pid_namespace {
            if source
                .process_id_in_namespace(self.pid_namespace())
                .is_none()
            {
                return Err(BrokerError::InvalidArgument);
            }
            // The source may be a first process still being created, whose
            // place a child of this process must not take. Once recorded, a
            // first process stays recorded.
            let namespace = source.pid_namespace();
            let nested = !Arc::ptr_eq(namespace, self.pid_namespace());
            if nested && !namespace.has_first_process() {
                return Err(BrokerError::PeerClosed);
            }
            Some(nested.then(|| Arc::clone(namespace)))
        } else {
            None
        };
        let joined_mount_view = if mount_view {
            if Arc::strong_count(&files.fs_state) > 2 {
                return Err(BrokerError::InvalidArgument);
            }
            // Taken under the source's state lock, so that a move of a mount onto the source's
            // root (see `replace_mount_view`) either counts this process or has happened.
            Some(source.mount_member()?)
        } else {
            None
        };
        // Held only to drop after the guards, declared later, as `source` does.
        let mut _replaced = None;
        let mut _replaced_mount_view = None;
        let mut _replaced_cwd = None;
        let children_pid_namespace_nested = {
            let mut state = self.state.lock();
            if !self.accepts_operations(&state) {
                return Err(BrokerError::PeerClosed);
            }
            if let Some(view) = joined_mount_view {
                _replaced_mount_view = state.fs.replace(view);
                _replaced_cwd = files.fs_state.cwd.lock().take();
            }
            // Last, since its lock may not nest another.
            let mut children_namespace = self.children_namespace.lock();
            if let Some(joined) = joined_pid_namespace {
                _replaced = core::mem::replace(&mut *children_namespace, joined);
            }
            children_namespace.is_some()
        };
        Ok(JoinedNamespaces {
            children_pid_namespace_nested,
        })
    }

    /// Returns the namespace this process's children get their IDs in.
    fn children_namespace(&self) -> Arc<PidNamespace> {
        let children_namespace = self.children_namespace.lock().clone();
        children_namespace.unwrap_or_else(|| Arc::clone(self.pid_namespace()))
    }

    /// Returns whether `process` created this one, and so owns it until it
    /// starts.
    pub(crate) fn created_by(&self, process: &BrokerProcess) -> bool {
        self.creator_ids
            .as_ref()
            .is_some_and(|creator| Arc::ptr_eq(creator, &process.ids))
    }

    /// Allocates and retains one pending child process. The child is its
    /// parent's child from the start, so its exit is reported to the parent
    /// even if it exits before starting its own runner.
    ///
    /// The child gets its IDs in this process's namespace for its children
    /// (see [`Self::create_namespaces`]), or, if
    /// `request.new_pid_namespace` gives options, in a new namespace with those
    /// options nested in this process's, which returns `UnsupportedOperation`
    /// if this process's children already go to another namespace. Its parent
    /// is this process, or with `request.sibling` this process's parent, and this
    /// returns `PolicyDenied` if it has none. Its job, file service, caller
    /// credential, group, session, limits, host names and presentation map are
    /// this process's either way.
    ///
    /// `request.creator` is the allocating thread of this process (an ID in its
    /// own namespace), else this returns `UnknownObject`, as it does if that
    /// thread exits or is taken over before the child is recorded. The child's
    /// initial thread holds a copy of that thread's credential, a new object only
    /// it holds, which this process reaches as
    /// [`CredentialRef::PendingChild`] until it takes the child for startup
    /// (see [`Self::take_child_process`]). The child is
    /// discarded if the creating thread exits or another thread takes it over
    /// first. The copy returns `ResourceExhausted` once versions run out.
    ///
    /// The returned IDs are in this process's namespace, plus the child's
    /// process ID in its own namespace.
    pub fn allocate_child_process(&self, request: AllocateChildRequest) -> Result<ProcessIdentity> {
        let AllocateChildRequest {
            creator,
            new_pid_namespace,
            sibling,
            inherit_segment_attachments,
            io,
            vfork,
        } = request;
        if vfork && (io.share_files || io.share_fs) {
            return Err(BrokerError::InvalidArgument);
        }
        if !self.core.policy.process_duplication_enabled() {
            return Err(BrokerError::PolicyDenied);
        }
        let (creator_serial, credential) = {
            let threads = self.threads.lock();
            let thread = threads.get(&creator).ok_or(BrokerError::UnknownObject)?;
            // Under the slot lock, so the copy is of the object the thread holds.
            (thread.serial, thread.credential.lock().copy(&self.core)?)
        };
        {
            let state = self.state.lock();
            if !self.accepts_operations(&state) {
                return Err(BrokerError::PeerClosed);
            }
            if !self.may_add_pending_child(&state) {
                return Err(BrokerError::WouldBlock);
            }
        }

        let pid_namespace = match new_pid_namespace {
            Some(options) => self.new_nested_pid_namespace(options)?,
            None => self.children_namespace(),
        };
        let child = self.create_child(&pid_namespace, sibling, io, credential)?;
        let result = {
            let mut state = self.state.lock();
            if !self.accepts_operations(&state) {
                Err(BrokerError::PeerClosed)
            } else if self
                .threads
                .lock()
                .get(&creator)
                .is_none_or(|thread| thread.serial != creator_serial)
            {
                // The creating thread exited or was taken over meanwhile, so the
                // copy may hold a credential it no longer has, and its exit or
                // take-over discards only the pending children recorded before.
                Err(BrokerError::UnknownObject)
            } else if !self.may_add_pending_child(&state) {
                Err(BrokerError::WouldBlock)
            } else if state.pending_children.try_reserve(1).is_err() {
                Err(BrokerError::OutOfMemory)
            } else {
                let child_state = child.state.lock();
                if !child.awaits_startup(&child_state) || !child.created_by(self) {
                    Err(BrokerError::Internal)
                } else {
                    drop(child_state);
                    let identity = child
                        .process_id_in_namespace(self.pid_namespace())
                        .zip(child.initial_thread_id_in_namespace(self.pid_namespace()))
                        .map(|(process_id, initial_thread_id)| ProcessIdentity {
                            process_id,
                            initial_thread_id,
                            own_process_id: child.id(),
                        })
                        .ok_or(BrokerError::Internal)
                        .and_then(|identity| {
                            if inherit_segment_attachments {
                                crate::segment::inherit(self, &child)?;
                            }
                            Ok(identity)
                        });
                    if identity.is_ok() {
                        state.pending_children.push(PendingChild {
                            process: Arc::clone(&child),
                            creator_serial,
                            image: None,
                            connection: None,
                        });
                        // A nested namespace's first process is the first
                        // child installed in it, so a child whose creation
                        // fails never is. Owner death fails pending children
                        // only after this lock.
                        if pid_namespace.level() > 0 {
                            pid_namespace.record_first_process(&child);
                        }
                    }
                    identity
                }
            }
        };
        if result.is_err() {
            child.discard(BrokerError::PeerClosed);
        }
        result
    }

    /// Whether this process may hold one more pending child.
    fn may_add_pending_child(&self, state: &BrokerProcessState) -> bool {
        state.pending_children.len() < self.core.limits.max_pending_children_per_process
    }

    /// Discards a process that never started, failing its start with `error`,
    /// as if it had never been created, except that a parent learns it was
    /// removed.
    pub(crate) fn discard(&self, error: BrokerError) {
        let _ = self.fail_start(error, false, true);
        self.retire(true);
    }

    /// Lets `create` create the connection through which the runner of the pending child
    /// selected by `child_process_id` will associate, and attaches it to the child, dropping any
    /// earlier one. The child holds it until taken for startup or discarded.
    ///
    /// The state lock keeps the child pending while `create` runs.
    pub fn attach_child_connection<Connection: Any + Send, T, E: From<BrokerError>>(
        &self,
        child_process_id: ProcessId,
        create: impl FnOnce() -> core::result::Result<(Connection, T), E>,
    ) -> core::result::Result<T, E> {
        let mut state = self.state.lock();
        let pending = self.pending_child(&mut state, child_process_id)?;
        let (connection, created) = create()?;
        pending.connection = Some(Box::new(connection));
        Ok(created)
    }

    /// Takes the pending child selected for startup.
    pub fn take_child_process(&self, child_process_id: ProcessId) -> Result<Arc<BrokerProcess>> {
        self.take_pending_child(child_process_id)
            .map(|pending| pending.process)
    }

    /// Takes the pending child selected for startup with its memory image, if
    /// one was written.
    pub fn take_child_process_with_image(
        &self,
        child_process_id: ProcessId,
    ) -> Result<ChildWithImage> {
        self.take_pending_child(child_process_id)
            .map(|pending| (pending.process, pending.image))
    }

    /// Takes the pending child selected for startup with the connection created for its runner
    /// by [`Self::attach_child_connection`], if any.
    ///
    /// Fails with [`BrokerError::Internal`], leaving the child pending, if the attached connection
    /// is not a `Connection`.
    pub fn take_child_process_with_connection<Connection: Any + Send>(
        &self,
        child_process_id: ProcessId,
    ) -> Result<ChildWithConnection<Connection>> {
        let mut state = self.state.lock();
        let index = self.startable_child_index(&state, child_process_id)?;
        let pending = &mut state.pending_children[index];
        let connection = match pending
            .connection
            .take()
            .map(<Box<dyn Any + Send>>::downcast::<Connection>)
        {
            None => None,
            Some(Ok(connection)) => Some(*connection),
            Some(Err(connection)) => {
                pending.connection = Some(connection);
                return Err(BrokerError::Internal);
            }
        };
        let pending = Self::remove_pending_child(state, index);
        Ok((pending.process, connection))
    }

    /// Takes the pending child selected by `child_process_id`.
    fn take_pending_child(&self, child_process_id: ProcessId) -> Result<PendingChild> {
        let state = self.state.lock();
        let index = self.startable_child_index(&state, child_process_id)?;
        Ok(Self::remove_pending_child(state, index))
    }

    fn idle_child_index(
        &self,
        state: &BrokerProcessState,
        child_process_id: ProcessId,
    ) -> Result<usize> {
        let index = self.pending_child_index(state, child_process_id)?;
        if state.pending_children[index]
            .process
            .pending_fd_calls
            .load(Ordering::Acquire)
            != 0
        {
            return Err(BrokerError::WouldBlock);
        }
        Ok(index)
    }

    fn startable_child_index(
        &self,
        state: &BrokerProcessState,
        child_process_id: ProcessId,
    ) -> Result<usize> {
        let index = self.idle_child_index(state, child_process_id)?;
        let child = &state.pending_children[index].process;
        if self
            .pending_opens
            .lock()
            .values()
            .any(|open| open.targets(child))
        {
            return Err(BrokerError::WouldBlock);
        }
        Ok(index)
    }

    fn take_child_for_exit(&self, child_process_id: ProcessId) -> Result<Arc<BrokerProcess>> {
        let state = self.state.lock();
        let index = self.idle_child_index(&state, child_process_id)?;
        let child = &state.pending_children[index].process;
        // The state lock excludes new child requests until removal. Close the
        // handles afterwards, outside both locks.
        let mut handles = Vec::new();
        for (&handle, open) in self.pending_opens.lock().iter() {
            if open.targets(child) {
                handles
                    .try_reserve(1)
                    .map_err(|_| BrokerError::OutOfMemory)?;
                handles.push(handle);
            }
        }
        let child = Self::remove_pending_child(state, index).process;
        for handle in handles {
            match self.close_object_reference(handle) {
                // A direct close may have won the race.
                Ok(()) | Err(BrokerError::UnknownObject) => {}
                Err(error) => {
                    child.discard(error);
                    return Err(error);
                }
            }
        }
        Ok(child)
    }

    fn remove_pending_child(
        mut state: spin::MutexGuard<'_, BrokerProcessState>,
        index: usize,
    ) -> PendingChild {
        let pending = state.pending_children.swap_remove(index);
        pending.process.revoke_pending_fd_access();
        drop(state);
        pending.process.reset_fd_readiness(true);
        pending
    }

    /// Finds the broker's object handle behind an initial-thread descriptor for tests.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fd_handle(&self, number: GuestFd) -> Result<ObjectHandle> {
        self.initial_task()?.fd_handle(number)
    }

    /// Finds the kind of an initial-thread descriptor for broker test instrumentation.
    #[cfg(any(test, feature = "test-support"))]
    pub fn fd_kind(&self, number: GuestFd) -> Result<litebox_broker_protocol::fd::FdKind> {
        self.initial_task()?.fd_kind(number)
    }

    /// Borrows the initial thread's I/O state.
    pub fn initial_task(&self) -> Result<BrokerTask<'_>> {
        self.select_thread(IoTarget::Caller)
    }

    fn select_thread(&self, io: IoTarget) -> Result<BrokerTask<'_>> {
        let thread = match io {
            IoTarget::Caller => *self
                .initial_thread_id
                .get()
                .ok_or(BrokerError::UnknownObject)?,
            IoTarget::Thread(thread) => thread,
            IoTarget::PendingChild(_) => return Err(BrokerError::InvalidArgument),
        };
        let state = self
            .threads
            .lock()
            .get(&thread)
            .ok_or(BrokerError::UnknownObject)?
            .io
            .clone();
        Ok(BrokerTask {
            process: self,
            thread,
            files: state.files,
            fs_state: state.fs,
            readiness: None,
        })
    }

    /// Runs an I/O operation against a thread in this association or its pending child.
    pub fn with_fd_target<R, E: From<BrokerError>>(
        &self,
        io: IoTarget,
        f: impl FnOnce(BrokerTask<'_>) -> core::result::Result<R, E>,
    ) -> core::result::Result<R, E> {
        struct InFlight<'a> {
            creator: &'a BrokerProcess,
            child: &'a BrokerProcess,
        }
        impl Drop for InFlight<'_> {
            fn drop(&mut self) {
                // The last call on a detached child makes it discardable.
                if self.child.pending_fd_calls.fetch_sub(1, Ordering::AcqRel) == DETACHED + 1 {
                    self.creator.discard_detached_children();
                }
            }
        }
        let Some(pid) = io.pending_child() else {
            return f(self.select_thread(io)?);
        };
        let child = self.with_pending_child(pid, |child| {
            child.pending_fd_calls.fetch_add(1, Ordering::Relaxed);
            Arc::clone(child)
        })?;
        let _in_flight = InFlight {
            creator: self,
            child: &child,
        };
        f(child.initial_task()?)
    }

    /// Discards the detached pending children (see [`DETACHED`]) on which no
    /// descriptor-table call remains.
    ///
    /// One caller removes each child under the state lock and discards it after unlocking;
    /// no other caller finds it after that. A child stays pending until it fails, so its
    /// mount view never becomes joinable.
    fn discard_detached_children(&self) {
        loop {
            let pending = {
                let mut state = self.state.lock();
                let Some(index) = state.pending_children.iter().position(|pending| {
                    pending.process.pending_fd_calls.load(Ordering::Acquire) == DETACHED
                }) else {
                    return;
                };
                state.pending_children.swap_remove(index)
            };
            pending.process.discard(BrokerError::PeerClosed);
        }
    }

    /// Whether this process's creator hasn't started it yet, and so may still replace its
    /// namespaces.
    fn is_pending(&self) -> bool {
        self.pending_fd_access
            .as_ref()
            .is_some_and(|(_, active)| active.load(Ordering::Acquire))
    }

    fn revoke_pending_fd_access(&self) {
        if let Some((_, active)) = &self.pending_fd_access {
            active.store(false, Ordering::Release);
        }
    }

    fn reset_fd_readiness(&self, pending_handoff: bool) {
        for reference in self.core.references.write().values_mut() {
            if reference.owner == self.key && reference.fd_owned {
                reference.readiness = None;
                if pending_handoff {
                    reference.fd_readiness.clear();
                }
            }
        }
    }

    /// Lets `write` store `length` bytes at `offset` in the memory image of
    /// the pending child selected by `child_process_id`.
    ///
    /// The first write creates the image with `create`, given the broker's
    /// child image size limit, which the image never grows past. All child
    /// images together stay within the broker's total child image size limit.
    pub fn write_child_memory<E: From<BrokerError>>(
        &self,
        child_process_id: ProcessId,
        offset: u64,
        length: u64,
        create: impl FnOnce(u64) -> Result<Box<dyn ProcessImage>>,
        write: impl FnOnce(&mut dyn ProcessImage) -> core::result::Result<(), E>,
    ) -> core::result::Result<(), E> {
        let limits = self.core.limits;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= limits.max_child_image_size)
            .ok_or(BrokerError::ResourceExhausted)?;
        // The state lock keeps the child pending while its image is written.
        let mut state = self.state.lock();
        let pending = self.pending_child(&mut state, child_process_id)?;
        let image = match &mut pending.image {
            Some(image) => image,
            None => pending.image.insert(ChildImage::new(
                create(limits.max_child_image_size)?,
                Arc::clone(&self.core.reserved_child_image_size),
            )),
        };
        image.reserve(end, limits.max_total_child_image_size)?;
        write(&mut *image.image)
    }

    /// Returns the pending child selected by `child_process_id` while it
    /// awaits startup.
    fn pending_child<'a>(
        &self,
        state: &'a mut BrokerProcessState,
        child_process_id: ProcessId,
    ) -> Result<&'a mut PendingChild> {
        let index = self.pending_child_index(state, child_process_id)?;
        Ok(&mut state.pending_children[index])
    }

    /// Returns the index in `state.pending_children` of the pending child selected by
    /// `child_process_id` while it awaits startup.
    fn pending_child_index(
        &self,
        state: &BrokerProcessState,
        child_process_id: ProcessId,
    ) -> Result<usize> {
        if !self.accepts_operations(state) {
            return Err(BrokerError::PeerClosed);
        }
        let index = state
            .pending_children
            .iter()
            .position(|pending| {
                !pending.is_detached()
                    && pending
                        .process
                        .process_id_in_namespace(self.pid_namespace())
                        == Some(child_process_id)
            })
            .ok_or(BrokerError::UnknownObject)?;
        let child = &state.pending_children[index].process;
        if !child.awaits_startup(&child.state.lock()) {
            return Err(BrokerError::PeerClosed);
        }
        Ok(index)
    }

    /// Records the exit of the pending child selected by `child_process_id`.
    ///
    /// A child may run in this process's runner before starting its own, as a
    /// Linux `vfork` child does until `execve`. If it exits there, it retains
    /// `exit_status`, like a started child after [`Self::complete_exit`]. Its
    /// CPU time is that runner's, so the child reports none of its own.
    pub fn exit_child_process(
        &self,
        child_process_id: ProcessId,
        exit_status: ProcessExitStatus,
    ) -> Result<()> {
        let child = self.take_child_for_exit(child_process_id)?;
        // The child never had a runner, so its teardown is fully accounted.
        child.retire(true);
        let release_thread_ids = {
            let mut state = child.state.lock();
            // Owner death fails the child if it takes the child lock first.
            if let ProcessStatus::Failed(error) = state.status {
                return Err(error);
            }
            state.status.transition(ProcessStatus::Exiting)?;
            matches!(
                state.retirement,
                ProcessRetirement::Retired { release_ids: true }
            )
        };
        child.finish_exit(exit_status, CpuTime::default(), release_thread_ids)
    }

    /// Discards the pending child selected by `child_process_id`, as if it
    /// had never been created, except that this process learns it was
    /// removed.
    pub fn cancel_child_process(&self, child_process_id: ProcessId) -> Result<()> {
        self.take_child_for_exit(child_process_id)?
            .discard(BrokerError::PeerClosed);
        Ok(())
    }

    /// Records the final termination status reported by this running process.
    ///
    /// A runner observes its guest's termination more precisely than its host
    /// exit status can convey, such as a guest killed by a signal. The latest
    /// report replaces the host status once [`Self::complete_exit`] runs.
    pub fn report_exit_status(&self, exit_status: ProcessExitStatus) -> Result<()> {
        let mut state = self.state.lock();
        if !self.accepts_operations(&state) {
            return Err(BrokerError::PeerClosed);
        }
        state.reported_exit_status = Some(exit_status);
        Ok(())
    }

    /// Sets whether this running process retains its children's exits until
    /// it collects them, rather than discarding each as soon as the child
    /// exits.
    ///
    /// Each child applies the setting in effect when it exits, so exits
    /// already retained are kept until collected.
    pub fn set_child_exit_retention(&self, enabled: bool) -> Result<()> {
        self.update_tree_node(|node| node.retain_child_exits = enabled)
    }

    /// Sets whether this running process adopts the orphaned children of its
    /// exiting descendants.
    ///
    /// When a process exits, its children move to its nearest running ancestor
    /// that adopts orphans. Without one, they have no parent, and their exits
    /// are discarded as soon as they exit.
    pub fn set_orphan_adoption(&self, enabled: bool) -> Result<()> {
        self.update_tree_node(|node| node.adopts_orphans = enabled)
    }

    /// Updates this running process's place in the process tree.
    fn update_tree_node(&self, update: impl FnOnce(&mut ProcessTreeNode)) -> Result<()> {
        let _tree = self.core.process_tree_lock.lock();
        if !self.accepts_operations(&self.state.lock()) {
            return Err(BrokerError::PeerClosed);
        }
        update(&mut self.tree_node.lock());
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn collect_child_exit(&self, selector: ChildSelector) -> Result<ChildExit> {
        self.try_wait_child(selector, ChildWaitMode::Collect)
    }

    /// Returns the exit of the oldest matching child that has exited. A peek does not
    /// reserve the exit against another waiter.
    ///
    /// Returns `UnknownObject` if no children match and `WouldBlock` if all matches are
    /// live. Retry on a child exit or removal in the caller's signals, which may coalesce.
    pub fn try_wait_child(
        &self,
        selector: ChildSelector,
        mode: ChildWaitMode,
    ) -> Result<ChildExit> {
        self.try_wait_matching_child(mode, |child, node, caller_group| match selector {
            ChildSelector::Any => true,
            ChildSelector::Process(id) => {
                child.process_id_in_namespace(self.pid_namespace()) == Some(id)
            }
            ChildSelector::ProcessGroup(id) => {
                node.process_group
                    .has_id(id, self.pid_namespace(), caller_group)
            }
        })
    }

    pub(crate) fn try_wait_pidfd(
        &self,
        target: &Weak<Self>,
        mode: ChildWaitMode,
    ) -> Result<ChildExit> {
        self.try_wait_matching_child(mode, |child, _, _| core::ptr::eq(target.as_ptr(), child))
    }

    fn try_wait_matching_child(
        &self,
        mode: ChildWaitMode,
        mut predicate: impl FnMut(&Self, &ProcessTreeNode, &ProcessGroup) -> bool,
    ) -> Result<ChildExit> {
        let _tree = self.core.process_tree_lock.lock();
        if !self.accepts_operations(&self.state.lock()) {
            return Err(BrokerError::PeerClosed);
        }
        // This process's node lock is released while its children's are read,
        // since no other lock is taken while one is held.
        let caller_group = self.process_group();
        let mut children = core::mem::take(&mut self.tree_node.lock().children);
        let mut result = Err(BrokerError::UnknownObject);
        let mut to_collect = None;
        for (index, child) in children.iter().enumerate() {
            let node = child.tree_node.lock();
            if !predicate(child, &node, &caller_group) {
                continue;
            }
            if node.exit_status.is_none() {
                result = Err(BrokerError::WouldBlock);
                continue;
            }
            result = child
                .process_id_in_namespace(self.pid_namespace())
                .and_then(|id| node.exit(id))
                .ok_or(BrokerError::Internal);
            if mode == ChildWaitMode::Collect {
                to_collect = Some(index);
            }
            break;
        }
        let collected = to_collect.map(|index| children.remove(index));
        self.tree_node.lock().children = children;
        let Some(child) = collected else {
            return result;
        };
        child.tree_node.lock().released = true;
        child.exit.set_released();
        let exit = result?;
        child.finish_withheld_exits();
        let mut node = self.tree_node.lock();
        node.children_cpu_time = node
            .children_cpu_time
            .saturating_add(exit.cpu_time)
            .saturating_add(exit.children_cpu_time);
        Ok(exit)
    }

    /// Returns the CPU time used by the children whose exits this running
    /// process collected, including the time they collected from their own
    /// children.
    pub fn children_cpu_time(&self) -> Result<CpuTime> {
        let _tree = self.core.process_tree_lock.lock();
        if !self.accepts_operations(&self.state.lock()) {
            return Err(BrokerError::PeerClosed);
        }
        Ok(self.tree_node.lock().children_cpu_time)
    }

    /// Returns the limit on `resource` of this process or of its pending
    /// child `target`.
    ///
    /// Returns `UnknownObject` if `target` is neither.
    pub fn get_resource_limit(
        &self,
        target: ProcessId,
        resource: ResourceKind,
    ) -> Result<ResourceLimit> {
        self.with_limits_of(target, |limits| limits.limits.get(resource))
    }

    /// Returns this process's soft limit on file size, or `None` if it is unlimited.
    pub(crate) fn file_size_limit(&self) -> Option<u64> {
        let limit = self.resource_limits.lock().limits.file_size.soft();
        (limit != ResourceLimit::INFINITY).then_some(limit)
    }

    /// Replaces the limit on `resource` of this process or of its pending
    /// child `target` with `limit`, returning the previous limit.
    ///
    /// The target's runner, if it started, is then held to the new limit.
    /// Returns `UnknownObject` if `target` is neither, and `PolicyDenied` if
    /// `limit` raises the hard limit.
    pub fn set_resource_limit(
        &self,
        target: ProcessId,
        resource: ResourceKind,
        limit: ResourceLimit,
    ) -> Result<ResourceLimit> {
        let (previous, enforcement) = self.with_limits_of(target, |limits| {
            let current = limits.limits.get_mut(resource);
            if limit.hard() > current.hard() {
                return Err(BrokerError::PolicyDenied);
            }
            Ok((
                core::mem::replace(current, limit),
                limits.enforcement.clone(),
            ))
        })??;
        if let Some(enforcement) = enforcement {
            enforcement.enforce(resource, limit);
        }
        Ok(previous)
    }

    /// Calls `f` with the resource limits of this process or of its pending
    /// child `target`, which stays pending until `f` returns.
    fn with_limits_of<R>(
        &self,
        target: ProcessId,
        f: impl FnOnce(&mut ProcessResourceLimits) -> R,
    ) -> Result<R> {
        if target == self.id() {
            Ok(f(&mut self.resource_limits.lock()))
        } else {
            self.with_pending_child(target, |child| f(&mut child.resource_limits.lock()))
        }
    }

    /// Returns the host names of this process or of its pending child
    /// `target`, both from one moment.
    ///
    /// Returns `UnknownObject` if `target` is neither.
    pub fn get_host_names(&self, target: ProcessId) -> Result<HostNames> {
        self.with_host_names_of(target, |shared| shared.lock().0.lock().clone())
    }

    /// Replaces the `kind` name of this process or of its pending child
    /// `target` with `name`, for every process that shares its host names.
    ///
    /// Returns `UnknownObject` if `target` is neither.
    pub fn set_host_name(
        &self,
        target: ProcessId,
        kind: HostNameKind,
        name: HostName,
    ) -> Result<()> {
        self.with_host_names_of(target, |shared| {
            let shared = shared.lock();
            let mut names = shared.0.lock();
            match kind {
                HostNameKind::Host => names.host = name,
                HostNameKind::Domain => names.domain = name,
            }
        })
    }

    /// Calls `f` with the host names of this process or of its pending child
    /// `target`, which stays pending until `f` returns.
    fn with_host_names_of<R>(
        &self,
        target: ProcessId,
        f: impl FnOnce(&Mutex<Arc<SharedHostNames>>) -> R,
    ) -> Result<R> {
        if target == self.id() {
            Ok(f(&self.host_names))
        } else {
            self.with_pending_child(target, |child| f(&child.host_names))
        }
    }

    /// Opens a handle to the process `process_id` in this process's PID
    /// namespace, which may be a child that hasn't started yet.
    ///
    /// The handle starts with the status flags `flags`, which must be within
    /// [`FileOpenFlags::STATUS`] (or this returns `UnsupportedOperation`), and
    /// its reference publishes readiness through `readiness_sink`. Returns
    /// `UnknownObject` if no such process exists or it was released, and
    /// `PolicyDenied` if this process may not wait on objects, since every use
    /// of the handle needs that right.
    pub(crate) fn open_process_handle(
        &self,
        process_id: ProcessId,
        flags: FileOpenFlags,
        readiness_sink: &Arc<dyn ReadinessSink>,
    ) -> Result<ObjectHandle> {
        let status = StatusFlags::new(flags)?;
        let target = self.pid_namespace().registered_process(process_id)?;
        let rights = self.require_object_rights(ObjectRights::WAIT)?;
        let reference = self.reserve_object_reference(rights)?;
        let registration =
            ReadinessRegistration::new(reference.handle(), Arc::clone(readiness_sink));
        target.exit.watch(&registration)?;
        reference.commit_with_readiness(
            ObjectEntry::Process(ProcessObject {
                target: Arc::downgrade(&target),
                exit: Arc::clone(&target.exit),
                status,
            }),
            Some(registration),
        )
    }

    /// Returns the parent-exit signal of this running process or of its
    /// pending child `target`, or 0 for none (see
    /// [`Self::set_parent_exit_signal`]).
    ///
    /// Returns `UnknownObject` if `target` is neither.
    pub fn get_parent_exit_signal(&self, target: ProcessId) -> Result<u32> {
        self.with_tree_node_of(target, |node| node.parent_exit_signal)
    }

    /// Sets the parent-exit signal of this running process or of its pending
    /// child `target` to `signal`, or clears it if `signal` is 0.
    ///
    /// When the process's parent exits, the process moves to a new parent or
    /// to none, and then, while it is starting or running, receives `signal`
    /// from the exiting parent. No signal is sent if the parent is the first
    /// process of a PID namespace that ends with it, since that shuts the
    /// process down. The setting is kept, so every later move sends the signal
    /// again. A new process has none.
    ///
    /// Returns `UnsupportedOperation` if `signal` is above [`MAX_SIGNAL`], and
    /// `UnknownObject` if `target` is neither.
    pub fn set_parent_exit_signal(&self, target: ProcessId, signal: u32) -> Result<()> {
        if signal > MAX_SIGNAL {
            return Err(BrokerError::UnsupportedOperation);
        }
        // The tree lock orders the setting against the process's moves.
        let _tree = self.core.process_tree_lock.lock();
        self.with_tree_node_of(target, |node| node.parent_exit_signal = signal)
    }

    /// Calls `f` with the place in the process tree of this running process
    /// or of its pending child `target`, which stays pending until `f`
    /// returns.
    fn with_tree_node_of<R>(
        &self,
        target: ProcessId,
        f: impl FnOnce(&mut ProcessTreeNode) -> R,
    ) -> Result<R> {
        if target == self.id() {
            if !self.accepts_operations(&self.state.lock()) {
                return Err(BrokerError::PeerClosed);
            }
            Ok(f(&mut self.tree_node.lock()))
        } else {
            self.with_pending_child(target, |child| f(&mut child.tree_node.lock()))
        }
    }

    /// Returns the place in the process tree and the initial thread of the
    /// process `target`.
    ///
    /// Returns `UnknownObject` if no such process exists.
    pub fn process_info(&self, target: ProcessId) -> Result<ProcessInfo> {
        let target = self.pid_namespace().registered_process(target)?;
        // While the node references a parent, it has yet to finish exiting,
        // so it is still registered; once an adoption replaces it, its exit
        // may be collected. Upgrade it under the node's lock, and drop it only
        // after releasing that lock.
        let (parent, process_group) = {
            let node = target.tree_node.lock();
            (
                node.parent.as_ref().and_then(Weak::upgrade),
                node.process_group.clone(),
            )
        };
        Ok(ProcessInfo {
            creator: target
                .creator_ids
                .as_ref()
                .and_then(|creator| creator.id_in_namespace(self.pid_namespace()))
                .map(ProcessId),
            parent: parent
                .as_ref()
                .and_then(|parent| parent.process_id_in_namespace(self.pid_namespace())),
            membership: process_group.group_and_session_ids_in_namespace(self.pid_namespace()),
            initial_thread: target.initial_thread_id_in_namespace(self.pid_namespace()),
            first_in_namespace: target
                .is_first_process()
                .then(|| target.pid_namespace().options()),
        })
    }

    /// Returns the process the thread `target` belongs to.
    ///
    /// Returns `UnknownObject` if no such thread exists.
    pub fn thread_info(&self, target: ThreadId) -> Result<ThreadInfo> {
        self.pid_namespace()
            .threads
            .read()
            .get(&target)
            .map(|thread| ThreadInfo {
                process_id: thread.owner_id,
                initial: thread.initial,
            })
            .ok_or(BrokerError::UnknownObject)
    }

    /// Duplicates object references into the pending child selected by
    /// `child_process_id`, as a Linux child inherits its parent's descriptors.
    ///
    /// Returned handles follow the requested order and belong to the child,
    /// which releases them when it terminates. If duplication fails, the
    /// child receives none of them.
    ///
    /// Since the child can now change these objects, this process's
    /// references first start publishing readiness through `readiness_sink`,
    /// as [`Self::register_readiness`] describes.
    pub fn duplicate_object_references_to_child(
        &self,
        child_process_id: ProcessId,
        handles: &[ObjectHandle],
        readiness_sink: &Arc<dyn ReadinessSink>,
    ) -> Result<Vec<ObjectHandle>> {
        // A registration left behind by a later failure only publishes
        // readiness the process does not need.
        self.register_readiness(readiness_sink)?;
        // The child stays pending while its references are duplicated, since a child
        // removed from the pending list may release its references before receiving these.
        self.with_pending_child(child_process_id, |child| {
            self.duplicate_object_references_to(handles, child)
        })?
    }

    /// Returns the process group this process is in, and so its session.
    pub(crate) fn process_group(&self) -> ProcessGroup {
        self.tree_node.lock().process_group.clone()
    }

    /// Moves this process into another group or session.
    ///
    /// Callers hold the core's process tree lock.
    pub(crate) fn set_process_group(&self, process_group: ProcessGroup) {
        // A process keeps its group's and session's IDs from being reused
        // while it belongs to them, as Linux keeps a PID in use as a process
        // group or session ID.
        process_group.retain();
        let previous = core::mem::replace(&mut self.tree_node.lock().process_group, process_group);
        previous.release();
    }

    /// Returns this process's ID in `pid_namespace`, or `None` if that
    /// namespace doesn't see it.
    pub(crate) fn process_id_in_namespace(
        &self,
        pid_namespace: &PidNamespace,
    ) -> Option<ProcessId> {
        self.ids.id_in_namespace(pid_namespace).map(ProcessId)
    }

    /// Live nonleader threads, excluding the broker's initial thread if still present.
    pub(crate) fn worker_count(&self) -> usize {
        self.threads
            .lock()
            .values()
            .filter(|t| t.worker.is_some())
            .count()
    }

    /// Live nonleader threads, numbered in the caller's namespace.
    pub(crate) fn workers(&self, namespace: &PidNamespace) -> Vec<(ThreadId, WorkerKey)> {
        self.threads
            .lock()
            .values()
            .filter_map(|t| Some((ThreadId(t.ids.id_in_namespace(namespace)?), t.worker?)))
            .collect()
    }

    /// Look up a nonleader by its ID in the caller's namespace.
    pub(crate) fn worker_key(&self, namespace: &PidNamespace, tid: ThreadId) -> Option<WorkerKey> {
        let threads = self.threads.lock();
        let registry = namespace.threads.read();
        let info = registry.get(&tid)?;
        if info.owner != self.key {
            return None;
        }
        threads.get(&info.own_id)?.worker
    }

    /// Translate a held task, rejecting a replacement with the same numeric ID.
    pub(crate) fn worker_id(
        &self,
        worker: WorkerKey,
        namespace: &PidNamespace,
    ) -> Option<ThreadId> {
        let threads = self.threads.lock();
        let thread = threads
            .get(&worker.tid)
            .filter(|t| t.worker == Some(worker))?;
        thread.ids.id_in_namespace(namespace).map(ThreadId)
    }

    /// Direct children, including unreaped exits, numbered in the reader's namespace.
    pub(crate) fn child_ids(
        &self,
        namespace: &PidNamespace,
        start: usize,
        limit: usize,
    ) -> Vec<ProcessId> {
        // A wait temporarily takes the children out of the node under this lock.
        let _tree = self.core.process_tree_lock.lock();
        self.tree_node
            .lock()
            .children
            .iter()
            .skip(start)
            .take(limit)
            .map(|child| {
                child
                    .process_id_in_namespace(namespace)
                    .expect("a child is visible in every namespace that sees its parent")
            })
            .collect()
    }

    /// Returns this process's initial thread's ID in `pid_namespace`, or
    /// `None` if it has none or that namespace doesn't see it.
    pub(crate) fn initial_thread_id_in_namespace(
        &self,
        pid_namespace: &PidNamespace,
    ) -> Option<ThreadId> {
        let initial = *self.initial_thread_id.get()?;
        self.threads
            .lock()
            .get(&initial)
            .and_then(|thread| thread.ids.id_in_namespace(pid_namespace))
            .map(ThreadId)
    }

    /// Returns whether this process's exit was collected or discarded, or it
    /// never started, so it no longer exists for other processes.
    pub(crate) fn is_released(&self) -> bool {
        self.tree_node.lock().released
    }

    /// Reserves room for one more child.
    ///
    /// Callers hold the core's process tree lock.
    pub(crate) fn reserve_child(&self) -> Result<()> {
        self.tree_node
            .lock()
            .children
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)
    }

    /// Adds a newly created child, for which [`Self::reserve_child`] made
    /// room.
    ///
    /// Callers hold the core's process tree lock.
    pub(crate) fn add_child(&self, child: Arc<BrokerProcess>) {
        self.tree_node.lock().children.push(child);
    }

    /// Calls `f` with the pending child selected by `child_process_id`, which
    /// stays pending until `f` returns.
    pub(crate) fn with_pending_child<R>(
        &self,
        child_process_id: ProcessId,
        f: impl FnOnce(&Arc<BrokerProcess>) -> R,
    ) -> Result<R> {
        let mut state = self.state.lock();
        Ok(f(&self
            .pending_child(&mut state, child_process_id)?
            .process))
    }

    /// Returns whether this process completed broker startup.
    #[must_use]
    pub fn is_running(&self) -> bool {
        let state = self.state.lock();
        matches!(state.status, ProcessStatus::Running)
            && matches!(state.retirement, ProcessRetirement::Active { .. })
    }

    /// Returns whether this process's namespaces can be joined. A process has
    /// none once its runner reports its exit status, which it does after all
    /// guest threads exited, though it stays running until host teardown.
    fn has_joinable_namespaces(&self) -> bool {
        self.namespaces_joinable(&self.state.lock())
    }

    fn namespaces_joinable(&self, state: &BrokerProcessState) -> bool {
        self.is_active(state)
            && matches!(
                state.status,
                ProcessStatus::Starting | ProcessStatus::Running
            )
            && state.reported_exit_status.is_none()
    }

    /// Returns whether this process exited or failed to start, after which it
    /// no longer leads its session (see [`crate::process_group`]).
    pub(crate) fn has_left(&self) -> bool {
        matches!(
            self.state.lock().status,
            ProcessStatus::Exited(_) | ProcessStatus::Failed(_)
        )
    }

    /// Returns the completed startup outcome, or `None` while startup is pending.
    pub fn startup_result(&self) -> Option<Result<()>> {
        match self.state.lock().status {
            ProcessStatus::Starting => None,
            // A process exits only after it runs, possibly before starting its
            // own runner.
            ProcessStatus::Running | ProcessStatus::Exiting | ProcessStatus::Exited(_) => {
                Some(Ok(()))
            }
            ProcessStatus::Failed(error) => Some(Err(error)),
        }
    }

    /// Completes startup after the process association becomes active.
    pub fn complete_start(&self) -> Result<()> {
        {
            let mut state = self.state.lock();
            if !self.is_active(&state) {
                return Err(BrokerError::PeerClosed);
            }
            match state.status {
                ProcessStatus::Starting => {}
                ProcessStatus::Running => return Err(BrokerError::Internal),
                ProcessStatus::Failed(error) => return Err(error),
                ProcessStatus::Exiting | ProcessStatus::Exited(_) => {
                    return Err(BrokerError::PeerClosed);
                }
            }
            state.status.transition(ProcessStatus::Running)?;
        }
        self.job.lifecycle_changed();
        Ok(())
    }

    /// Publishes one runner termination outcome.
    ///
    /// Exit releases object references, socket state, and threads, whose IDs
    /// can be reused only after clean retirement. An exited process keeps only
    /// its process ID, group and session, registry entry, and exit status, and
    /// remains until its exit is collected or discarded and runner supervision
    /// releases it. Only the first completion releases resources and records
    /// its status; later or concurrent completions return without effect.
    ///
    /// A status reported through [`Self::report_exit_status`] takes precedence
    /// over `exit_status`. `cpu_time` is the CPU time the process's runner
    /// used, as measured by the host.
    pub fn complete_exit(&self, exit_status: ProcessExitStatus, cpu_time: CpuTime) -> Result<()> {
        match self.release_exit(exit_status)? {
            Some(released) => self.publish_exit(released, cpu_time),
            None => Ok(()),
        }
    }

    /// [`Self::complete_exit`]'s first half, for a caller whose CPU time
    /// includes the release; `None` if another caller claimed the exit.
    pub fn release_exit(&self, exit_status: ProcessExitStatus) -> Result<Option<ReleasedExit>> {
        let (exit_status, release_thread_ids) = {
            let mut state = self.state.lock();
            match state.status {
                ProcessStatus::Running => {}
                ProcessStatus::Exiting | ProcessStatus::Exited(_) => return Ok(None),
                ProcessStatus::Starting => return Err(BrokerError::WouldBlock),
                ProcessStatus::Failed(error) => return Err(error),
            }
            // Only the caller that claims the exit releases resources.
            state.status.transition(ProcessStatus::Exiting)?;
            (
                state.reported_exit_status.unwrap_or(exit_status),
                matches!(
                    state.retirement,
                    ProcessRetirement::Retired { release_ids: true }
                ),
            )
        };
        self.release_for_exit(release_thread_ids);
        Ok(Some(ReleasedExit { exit_status }))
    }

    /// [`Self::complete_exit`]'s second half.
    pub fn publish_exit(&self, released: ReleasedExit, cpu_time: CpuTime) -> Result<()> {
        self.publish_exited(released.exit_status, cpu_time)
    }

    /// Releases the resources of a process whose exit this caller claimed,
    /// then marks it exited, retaining `exit_status` and `cpu_time`, the CPU
    /// time it used.
    ///
    /// The exit is reported to the parent, which retains it until collected
    /// unless it discards its children's exits. This process's children move
    /// to the nearest of its running ancestors that adopts orphans, if any,
    /// and then get their parent-exit signals, unless this exit ends their PID
    /// namespace.
    fn finish_exit(
        &self,
        exit_status: ProcessExitStatus,
        cpu_time: CpuTime,
        release_thread_ids: bool,
    ) -> Result<()> {
        self.release_for_exit(release_thread_ids);
        self.publish_exited(exit_status, cpu_time)
    }

    /// Drop the child's references to pipes and sockets before its parent can observe the exit.
    fn release_for_exit(&self, release_thread_ids: bool) {
        let invariant_fault = self.release_references();
        if invariant_fault {
            self.state.lock().retirement.mark_abnormal();
        }
        self.end_threads(release_thread_ids && !invariant_fault);
        // Children that cannot start without this process fail, as when its
        // owner dies.
        self.handle_owner_death();
    }

    fn publish_exited(&self, exit_status: ProcessExitStatus, cpu_time: CpuTime) -> Result<()> {
        let others = {
            let _tree = self.core.process_tree_lock.lock();
            self.state
                .lock()
                .status
                .transition(ProcessStatus::Exited(exit_status))?;
            crate::process_group::leader_left(self);
            // A first process that ends its namespace is reported only once
            // the rest of the namespace is gone.
            let others = self.end_namespace();
            let withhold = !others.is_empty();
            let (parent, children, exit) = {
                let mut node = self.tree_node.lock();
                if withhold {
                    node.withheld_exit = Some((exit_status, cpu_time));
                } else {
                    node.exit_status = Some(exit_status);
                }
                node.cpu_time = cpu_time;
                let parent = node.parent.as_ref().and_then(Weak::upgrade);
                // A child is always visible from its parent.
                let process_id = parent
                    .as_ref()
                    .and_then(|parent| self.process_id_in_namespace(parent.pid_namespace()))
                    .unwrap_or(self.id());
                (
                    parent,
                    core::mem::take(&mut node.children),
                    ChildExit {
                        process_id,
                        exit_status,
                        cpu_time,
                        children_cpu_time: node.children_cpu_time,
                    },
                )
            };
            if !withhold {
                self.exit.set_exited();
            }
            let adopter = self.nearest_adopter(parent.clone()).filter(|adopter| {
                // Without room for the orphans, they are left without a
                // parent.
                adopter
                    .tree_node
                    .lock()
                    .children
                    .try_reserve(children.len())
                    .is_ok()
            });
            // Every orphan moves to its adopter before any exit is reported,
            // so a withheld exit that a report releases goes to the adopter
            // rather than to this exiting process.
            let exits = children
                .iter()
                .filter_map(|child| Self::adopt(adopter.as_ref(), Arc::clone(child)))
                .collect::<Vec<_>>();
            // Orphans get their parent-exit signals once they have moved, so a
            // process that still sees its old parent gets the signal. None are
            // sent if this exit ends the namespace, which shuts them down.
            if others.is_empty() {
                for child in &children {
                    child.send_parent_exit_signal(self);
                }
            }
            for (child, exit) in exits {
                child.report_exit(adopter.as_deref(), exit);
            }
            if !withhold {
                self.report_exit(parent.as_deref(), exit);
            }
            others
        };
        for other in others {
            other.request_expected_shutdown();
        }
        self.job.lifecycle_changed();
        Ok(())
    }

    /// Ends this process's namespace if this is its first process and the
    /// namespace ends with it (see
    /// [`PidNamespaceOptions::ends_with_first_process`]), returning the
    /// namespace's other processes, so callers can ask their runners to shut
    /// down outside the process tree lock.
    ///
    /// A process that hasn't started yet shuts down once its runner starts,
    /// or fails when its creator cancels it or dies, so the first process's
    /// exit also waits for its creator to do one of these.
    ///
    /// Callers hold the process tree lock.
    fn end_namespace(&self) -> Vec<Arc<BrokerProcess>> {
        let namespace = self.pid_namespace();
        if !namespace.options().ends_with_first_process
            || !namespace.is_first_process(self)
            || namespace.ended.swap(true, Ordering::Relaxed)
        {
            return Vec::new();
        }
        let mut others = namespace.registered_processes();
        others.retain(|other| other.key != self.key);
        others
    }

    /// Reports the withheld exit of each namespace's first process that was
    /// waiting for the rest of its namespace to be gone, once this process,
    /// just released, was the last.
    ///
    /// Callers hold the process tree lock.
    fn finish_withheld_exits(&self) {
        for (namespace, _) in self.ids.iter() {
            let Some(first) = namespace.first_process() else {
                continue;
            };
            if first.key == self.key || first.tree_node.lock().withheld_exit.is_none() {
                continue;
            }
            // Released processes aren't listed.
            let others_remain = namespace
                .registered_processes()
                .iter()
                .any(|other| other.key != first.key);
            if others_remain {
                continue;
            }
            let (parent, exit) = {
                let mut node = first.tree_node.lock();
                let Some((exit_status, cpu_time)) = node.withheld_exit.take() else {
                    continue;
                };
                node.exit_status = Some(exit_status);
                let parent = node.parent.as_ref().and_then(Weak::upgrade);
                // A child is always visible from its parent.
                let process_id = parent
                    .as_ref()
                    .and_then(|parent| first.process_id_in_namespace(parent.pid_namespace()))
                    .unwrap_or(first.id());
                (
                    parent,
                    ChildExit {
                        process_id,
                        exit_status,
                        cpu_time,
                        children_cpu_time: node.children_cpu_time,
                    },
                )
            };
            first.exit.set_exited();
            first.report_exit(parent.as_deref(), exit);
        }
    }

    /// Returns the process that adopts this exiting process's orphans: the
    /// nearest of `ancestor` and its ancestors in this process's namespace that
    /// is running and adopts orphans, or else, if the namespace's options say
    /// so, its first process while it runs.
    ///
    /// Like Linux, this skips exiting ancestors, which could otherwise discard
    /// an exited orphan's exit before passing their children on.
    /// Callers hold the core's process tree lock.
    fn nearest_adopter(&self, mut ancestor: Option<Arc<Self>>) -> Option<Arc<Self>> {
        while let Some(process) = ancestor {
            if !Arc::ptr_eq(process.pid_namespace(), self.pid_namespace()) {
                break;
            }
            let running = process.accepts_operations(&process.state.lock());
            let node = process.tree_node.lock();
            if running && node.adopts_orphans {
                drop(node);
                return Some(process);
            }
            let parent = node.parent.as_ref().and_then(Weak::upgrade);
            drop(node);
            ancestor = parent;
        }
        let namespace = self.pid_namespace();
        if !namespace.options().first_process_adopts_orphans {
            return None;
        }
        namespace
            .first_process()
            .filter(|first| first.key != self.key && first.accepts_operations(&first.state.lock()))
    }

    /// Returns whether this process is its namespace's first process.
    #[must_use]
    pub fn is_first_process(&self) -> bool {
        self.pid_namespace().is_first_process(self)
    }

    /// Makes `parent`, which has room for it, the parent of the orphan
    /// `child`, or leaves `child` without one.
    ///
    /// Returns `child` and its exit if it already exited, which the caller
    /// reports to `parent` as if it just exited.
    /// Callers hold the core's process tree lock.
    fn adopt(parent: Option<&Arc<Self>>, child: Arc<Self>) -> Option<(Arc<Self>, ChildExit)> {
        let exit = {
            let mut node = child.tree_node.lock();
            node.parent = parent.map(Arc::downgrade);
            // A child is always visible from its parent.
            let id = parent
                .and_then(|parent| child.process_id_in_namespace(parent.pid_namespace()))
                .unwrap_or(child.id());
            node.exit(id)
        };
        if let Some(parent) = parent {
            parent.tree_node.lock().children.push(Arc::clone(&child));
        }
        exit.map(|exit| (child, exit))
    }

    /// Sends this orphan's parent-exit signal, if it has one, from its exiting
    /// parent `parent`, while this orphan is starting or running.
    ///
    /// Callers hold the core's process tree lock.
    fn send_parent_exit_signal(&self, parent: &Self) {
        let signal = self.tree_node.lock().parent_exit_signal;
        let Some(index) = signal.checked_sub(1) else {
            return;
        };
        if !matches!(
            self.state.lock().status,
            ProcessStatus::Starting | ProcessStatus::Running
        ) {
            return;
        }
        // A sender that this process's namespace doesn't see is 0.
        let sender = parent
            .process_id_in_namespace(self.pid_namespace())
            .unwrap_or(ProcessId(0));
        self.signals.send(index as usize, sender);
    }

    /// Reports this exited process's exit to `parent`, which keeps this
    /// process until it collects the exit, unless it discards its children's
    /// exits. Without a parent, the exit is discarded at once.
    ///
    /// Callers hold the core's process tree lock.
    fn report_exit(&self, parent: Option<&Self>, exit: ChildExit) {
        let mut discarded = parent.is_none();
        // The last reference may run this process's teardown, so it drops
        // only after the parent's node lock is released.
        let mut removed = None;
        if let Some(parent) = parent {
            {
                let mut node = parent.tree_node.lock();
                if !node.retain_child_exits {
                    discarded = true;
                    let index = node
                        .children
                        .iter()
                        .position(|child| core::ptr::eq(Arc::as_ptr(child), self));
                    removed = index.map(|index| node.children.remove(index));
                }
            }
            parent.signals.post_child_exit(exit);
        }
        if discarded {
            self.tree_node.lock().released = true;
            self.exit.set_released();
            self.finish_withheld_exits();
        }
        drop(removed);
    }

    /// Removes this process after a failed startup and notifies its parent, which
    /// may be waiting for an exit that will never be reported.
    ///
    /// Callers hold the core's process tree lock.
    fn release_unstarted(&self) {
        let parent = {
            let mut node = self.tree_node.lock();
            node.released = true;
            node.parent.take().as_ref().and_then(Weak::upgrade)
        };
        self.exit.set_released();
        self.finish_withheld_exits();
        let Some(parent) = parent else {
            return;
        };
        let removed = {
            let mut node = parent.tree_node.lock();
            let index = node
                .children
                .iter()
                .position(|child| core::ptr::eq(Arc::as_ptr(child), self));
            index.map(|index| node.children.remove(index))
        };
        if removed.is_some() {
            parent.signals.post_child_removed();
        }
        drop(removed);
    }

    /// Installs the host runner termination action.
    pub fn install_shutdown(&self, shutdown: ProcessShutdown) {
        let shutdown = {
            let mut state = self.state.lock();
            state.shutdown = Some(Arc::clone(&shutdown));
            (state.shutdown_request != ProcessShutdownRequest::None).then_some(shutdown)
        };
        if let Some(shutdown) = shutdown {
            shutdown();
        }
    }

    /// Holds this process's runner to its resource limits through the host
    /// action `enforcement`, now and whenever they change.
    pub fn enforce_resource_limits(&self, enforcement: ResourceLimitEnforcement) {
        let limits = {
            let mut limits = self.resource_limits.lock();
            limits.enforcement = Some(Arc::clone(&enforcement));
            limits.limits
        };
        for resource in ResourceKind::ALL {
            enforcement.enforce(resource, limits.get(resource));
        }
    }

    /// Fails pending startup and returns the authoritative startup outcome.
    ///
    /// A process whose startup failed leaves the process tree, as if it had
    /// never been created, except that its parent learns it was removed.
    pub fn fail_start(
        &self,
        error: BrokerError,
        abnormal: bool,
        expected_shutdown: bool,
    ) -> Result<()> {
        let shutdown = {
            let _tree = self.core.process_tree_lock.lock();
            let shutdown = {
                let mut state = self.state.lock();
                match state.status {
                    ProcessStatus::Starting => {}
                    ProcessStatus::Running | ProcessStatus::Exiting | ProcessStatus::Exited(_) => {
                        return Ok(());
                    }
                    ProcessStatus::Failed(error) => return Err(error),
                }
                if abnormal {
                    state.retirement.mark_abnormal();
                }
                state.status.transition(ProcessStatus::Failed(error))?;
                if state.shutdown_request == ProcessShutdownRequest::None {
                    state.shutdown_request = if expected_shutdown {
                        ProcessShutdownRequest::Expected
                    } else {
                        ProcessShutdownRequest::Unexpected
                    };
                }
                state.shutdown.clone()
            };
            crate::process_group::leader_left(self);
            self.release_unstarted();
            (shutdown, self.end_namespace())
        };
        let (shutdown, others) = shutdown;
        for other in others {
            other.request_expected_shutdown();
        }
        // Release the child's references before publishing the failure.
        if self.release_references() {
            self.state.lock().retirement.mark_abnormal();
        }
        self.end_threads(false);
        self.job.lifecycle_changed();
        if let Some(shutdown) = shutdown {
            shutdown();
        }
        Err(error)
    }

    /// Returns whether the first runner shutdown request was expected.
    #[must_use]
    pub fn shutdown_was_expected(&self) -> bool {
        self.state.lock().shutdown_request == ProcessShutdownRequest::Expected
    }

    /// Requests an expected shutdown of this process's runner, now if its
    /// termination action is installed and otherwise once it is.
    ///
    /// Does nothing if a shutdown was already requested, since that request
    /// runs the action.
    pub(crate) fn request_expected_shutdown(&self) {
        let shutdown = {
            let mut state = self.state.lock();
            if state.shutdown_request != ProcessShutdownRequest::None {
                return;
            }
            state.shutdown_request = ProcessShutdownRequest::Expected;
            state.shutdown.clone()
        };
        if let Some(shutdown) = shutdown {
            shutdown();
        }
    }

    /// Records final retirement disposition without releasing resources early.
    pub fn retire(&self, release_ids: bool) {
        {
            let mut state = self.state.lock();
            state.retirement.retire(release_ids);
            state.shutdown = None;
        }
        self.resource_limits.lock().enforcement = None;
    }

    /// Applies owner-death handling to every direct child process.
    ///
    /// Children that are still starting fail.
    /// Calling this method more than once is harmless.
    pub fn handle_owner_death(&self) {
        self.cancellation.cancel();
        let pending_children = core::mem::take(&mut self.state.lock().pending_children);
        let mut shutdowns = Vec::new();
        let mut failed_children = Vec::new();
        let mut ended_namespaces = Vec::new();
        {
            // Child creation checks cancellation under the tree lock, so once
            // this lock is taken every child created for a live owner is
            // listed.
            let _tree = self.core.process_tree_lock.lock();
            let (mut children, created_siblings) = {
                let mut node = self.tree_node.lock();
                (
                    core::mem::take(&mut node.children),
                    core::mem::take(&mut node.created_siblings),
                )
            };
            // Another process's starting child doesn't need this one to start.
            children.retain(|child| {
                if !child.created_by(self) {
                    return true;
                }
                let (failed, shutdown) = child.handle_parent_death();
                shutdowns.extend(shutdown);
                if failed {
                    crate::process_group::leader_left(child);
                    failed_children.push(Arc::clone(child));
                }
                !failed
            });
            self.tree_node.lock().children = children;
            // With the children back, so a withheld exit this releases and
            // reports here can remove its child.
            for child in &failed_children {
                ended_namespaces.extend(child.end_namespace());
                child.finish_withheld_exits();
            }
            // The siblings this process created can't start without it either.
            for sibling in created_siblings.iter().filter_map(Weak::upgrade) {
                let parent = sibling
                    .tree_node
                    .lock()
                    .parent
                    .as_ref()
                    .and_then(Weak::upgrade);
                let (failed, shutdown) = sibling.handle_parent_death();
                shutdowns.extend(shutdown);
                if failed {
                    if let Some(parent) = parent {
                        let removed = {
                            let mut node = parent.tree_node.lock();
                            let index = node
                                .children
                                .iter()
                                .position(|child| Arc::ptr_eq(child, &sibling));
                            index.map(|index| node.children.remove(index))
                        };
                        // The parent may be waiting for this child.
                        if removed.is_some() {
                            parent.signals.post_child_removed();
                        }
                    }
                    crate::process_group::leader_left(&sibling);
                    ended_namespaces.extend(sibling.end_namespace());
                    sibling.finish_withheld_exits();
                    failed_children.push(sibling);
                }
            }
        }
        // As in fail_start, release resources outside the tree lock, even if a supervisor
        // still holds the failed process.
        for child in &failed_children {
            if child.release_references() {
                child.state.lock().retirement.mark_abnormal();
            }
            child.end_threads(false);
        }
        if !failed_children.is_empty() {
            self.job.lifecycle_changed();
        }
        drop(failed_children);
        for shutdown in shutdowns {
            shutdown();
        }
        for process in ended_namespaces {
            process.request_expected_shutdown();
        }
        for PendingChild { process: child, .. } in pending_children {
            child.discard(BrokerError::PeerClosed);
        }
    }

    pub(crate) fn with_live_owner<T>(&self, operation: impl FnOnce() -> T) -> Result<T> {
        let state = self.state.lock();
        if !self.is_active(&state) {
            return Err(BrokerError::PeerClosed);
        }
        Ok(operation())
    }

    /// Returns whether this process's association is live and its process is
    /// not retired.
    ///
    /// Callers hold the state lock, which orders this check against
    /// [`Self::handle_owner_death`].
    fn is_active(&self, state: &BrokerProcessState) -> bool {
        !self.cancellation.is_cancelled()
            && matches!(state.retirement, ProcessRetirement::Active { .. })
    }

    /// Returns whether this active process is running and accepts
    /// guest-originated operations.
    fn accepts_operations(&self, state: &BrokerProcessState) -> bool {
        self.is_active(state) && matches!(state.status, ProcessStatus::Running)
    }

    /// Returns whether this active process is still waiting to start.
    fn awaits_startup(&self, state: &BrokerProcessState) -> bool {
        self.is_active(state) && matches!(state.status, ProcessStatus::Starting)
    }

    pub(crate) fn is_child_of(&self, parent: &BrokerProcess) -> bool {
        // The weak reference keeps the parent's allocation, so its address
        // cannot be reused by another process.
        self.tree_node
            .lock()
            .parent
            .as_ref()
            .is_some_and(|own_parent| core::ptr::eq(own_parent.as_ptr(), parent))
    }

    /// Fails this child if it is still starting after its parent's owner
    /// dies, returning whether it failed and the runner shutdown to run.
    ///
    /// A child whose startup failed leaves the process tree. Callers hold the
    /// core's process tree lock and remove the child from its parent.
    fn handle_parent_death(&self) -> (bool, Option<ProcessShutdown>) {
        let shutdown = {
            let mut state = self.state.lock();
            if state.status != ProcessStatus::Starting {
                return (false, None);
            }
            state
                .status
                .transition(ProcessStatus::Failed(BrokerError::PeerClosed))
                .expect("starting child rejection must be a valid transition");
            if state.shutdown_request == ProcessShutdownRequest::None {
                state.shutdown_request = ProcessShutdownRequest::Expected;
            }
            let mut node = self.tree_node.lock();
            node.released = true;
            node.parent = None;
            state.shutdown.clone()
        };
        self.exit.set_released();
        (true, shutdown)
    }

    /// Duplicates object references into another process.
    ///
    /// Each duplicate retains its source reference's rights. Returned handles
    /// follow the requested source order. If duplication fails, references
    /// already created by this call are removed from the target before the
    /// error is returned.
    pub fn duplicate_object_references_to(
        &self,
        handles: &[ObjectHandle],
        target: &BrokerProcess,
    ) -> Result<Vec<ObjectHandle>> {
        let mut duplicates = Vec::new();
        duplicates
            .try_reserve_exact(handles.len())
            .map_err(|_| BrokerError::OutOfMemory)?;
        for handle in handles {
            let duplicate = self.object_reference(*handle).and_then(|source| {
                if source.rights.is_empty() {
                    return Err(BrokerError::InvalidRights);
                }
                target.duplicate_open_reference(source)
            });
            match duplicate {
                Ok(duplicate) => duplicates.push(duplicate),
                Err(error) => {
                    for duplicate in duplicates.drain(..).rev() {
                        if target.close_object_reference(duplicate).is_err() {
                            return Err(BrokerError::Internal);
                        }
                    }
                    return Err(error);
                }
            }
        }
        Ok(duplicates)
    }

    /// Creates a thread as [`Self::create_thread_with_io`] does, sharing its
    /// creator's I/O state.
    #[cfg(test)]
    pub(crate) fn create_thread(&self, creator: ThreadId) -> Result<ThreadId> {
        let io = CloneIo {
            source: IoTarget::Thread(creator),
            ..CloneIo::SHARE
        };
        self.create_thread_with_io(creator, io)
    }

    /// Creates a broker thread belonging to this process, created by its
    /// thread `creator` (an ID in this process's own namespace), whose
    /// credential object it shares, with the I/O state `io` selects.
    ///
    /// Returns `UnknownObject` if this process has no thread `creator`, and
    /// `ResourceExhausted` once this process's job has as many threads as
    /// this process's soft limit on [`ResourceKind::Tasks`].
    ///
    /// # Panics
    ///
    /// Panics if the shared ID allocator violates its range or uniqueness
    /// invariants.
    pub fn create_thread_with_io(&self, creator: ThreadId, io: CloneIo) -> Result<ThreadId> {
        let task = self.select_thread(io.source)?;
        let state = task.clone_io(io.share_files, io.share_fs)?;
        self.add_thread(false, state, |threads| {
            threads
                .get(&creator)
                .map(ProcessThread::credential)
                .ok_or(BrokerError::UnknownObject)
        })
    }
}

#[verus_verify]
impl BrokerProcess {
    /// Adds a thread with I/O state `io`, holding the credential object
    /// `credential` returns, given this process's locked thread table.
    #[verus_spec(
        requires
            forall|threads: &HashMap<ThreadId, ProcessThread>| #[trigger] credential.requires((threads,)),
    )]
    fn add_thread(
        &self,
        initial: bool,
        io: IoState,
        credential: impl FnOnce(&HashMap<ThreadId, ProcessThread>) -> Result<Arc<CredentialObject>>,
    ) -> Result<ThreadId> {
        // Creating a thread fails once the thread count reaches this
        // process's soft limit on tasks, which a new process copies from its
        // creator. The count is the job's, so jobs don't use one another's
        // limits; `max_threads` bounds them all together.
        let max_tasks = self.resource_limits.lock().limits.tasks.soft();
        let max_tasks = usize::try_from(max_tasks).unwrap_or(usize::MAX);
        let mut threads = self.threads.lock();
        let credential = credential(&threads)?;
        if threads.len() >= self.core.limits.max_threads_per_process {
            return Err(BrokerError::ResourceExhausted);
        }
        threads
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
        // A thread has an ID in every namespace its process has one in; lock
        // their registries top level first.
        let chain = self
            .ids
            .iter()
            .map(|(namespace, _)| namespace)
            .collect::<Vec<_>>();
        let mut registries = chain
            .iter()
            .rev()
            .map(|namespace| namespace.thread().write())
            .collect::<Vec<_>>();
        #[cfg_attr(
            verus_only,
            verus_spec(iter =>
                invariant
                    forall|i: int| 0 <= i < iter.index() ==>
                        #[trigger] final(iter.seq()[i])@.value.spare_capacity() > 0,
            )
        )]
        for registry in &mut registries {
            registry
                .try_reserve(1)
                .map_err(|_| BrokerError::OutOfMemory)?;
        }
        self.job
            .threads()
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < max_tasks).then(
                    #[cfg_attr(verus_only, verus_spec(ret: usize => requires count < max_tasks))]
                    || count + 1,
                )
            })
            .map_err(|_| BrokerError::ResourceExhausted)?;
        if self
            .core
            .active_thread_count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
                (count < self.core.limits.max_threads).then(
                    #[cfg_attr(
                        verus_only,
                        verus_spec(ret: usize => requires count < self.core.limits.max_threads)
                    )]
                    || count + 1,
                )
            })
            .is_err()
        {
            self.job.threads().fetch_sub(1, Ordering::Relaxed);
            return Err(BrokerError::ResourceExhausted);
        }
        let ids = match PerNamespaceIds::create(self.pid_namespace()) {
            Ok(ids) => ids,
            Err(error) => {
                self.uncount_threads(1);
                return Err(error);
            }
        };
        let thread_id = ThreadId(ids.own_id());
        // TODO: discharge the uniqueness assumptions with IdAllocator allocation tokens.
        #[cfg_attr(
            verus_only,
            verus_spec(iter =>
                invariant
                    iter.iter.obeys_prophetic_iter_laws(),
                    threads@.value.spare_capacity() > 0,
                    forall|i: int| 0 <= i < iter.seq().len() ==>
                        #[trigger] iter.seq()[i].0.0@.value.spare_capacity() > 0,
            )
        )]
        for ((registry, (_, id)), (_, owner_id)) in registries
            .iter_mut()
            .zip(ids.iter().rev())
            .zip(self.ids.iter().rev())
        {
            let registered = BrokerThreadInfo {
                owner: self.key,
                owner_id: ProcessId(owner_id),
                own_id: thread_id,
                initial,
            };
            proof! {
                assume(Self::thread_slot_vacant(registry@.value, ThreadId(id)));
            }
            assert!(
                registry.insert(ThreadId(id), registered).is_none(),
                "the ID allocator returned a registered thread ID"
            );
        }
        let worker = (!initial).then(|| WorkerKey {
            tid: thread_id,
            procfs_id: self
                .core
                .next_procfs_id
                .fetch_add(WorkerKey::PROCFS_IDS, Ordering::Relaxed),
        });
        let thread = ProcessThread {
            ids,
            worker,
            serial: self.next_thread_serial.fetch_add(1, Ordering::Relaxed),
            credential: Mutex::new(credential),
            io,
        };
        proof! {
            assume(Self::thread_slot_vacant(threads@.value, thread_id));
        }
        assert!(
            threads.insert(thread_id, thread).is_none(),
            "the ID allocator returned an occupied thread ID"
        );
        Ok(thread_id)
    }
}

impl BrokerProcess {
    /// Records broker thread exit after its local task teardown completes.
    ///
    /// The thread drops its credential object, and the pending children it
    /// allocated are discarded with their credentials; one that calls are
    /// still using is discarded once the last of them ends. Signals sent to the
    /// thread that this process has yet to take are dropped.
    pub fn exit_thread(&self, thread_id: ThreadId) -> Result<()> {
        self.remove_thread(thread_id, None)
    }

    /// Lets thread `thread_id` take over this process's initial thread, as
    /// when a thread that is not the initial one replaces the process image
    /// and continues under the initial thread's ID.
    ///
    /// Atomically, the initial thread takes thread `thread_id`'s credential
    /// object in place of its own, and thread `thread_id` exits (see
    /// [`Self::exit_thread`]). The pending children either thread allocated
    /// are discarded.
    ///
    /// Returns `InvalidArgument` if `thread_id` is the initial thread, and
    /// `UnknownObject` if this process has no thread `thread_id` or no longer
    /// has its initial thread.
    pub fn take_over_initial_thread(&self, thread_id: ThreadId) -> Result<()> {
        self.remove_thread(thread_id, Some(self.initial_thread_id()))
    }

    /// Removes thread `thread_id` from this process, and discards the pending
    /// children it allocated. With a `successor`, which must be this process's
    /// initial thread, the successor first takes the thread's credential
    /// object, and the pending children the successor allocated are discarded
    /// too.
    ///
    /// The thread table and the pending children change under the state lock
    /// together, so no request sees the thread gone or taken over while a
    /// pending child it allocated is still addressable. A child a call is
    /// still using is discarded when the last such call ends.
    ///
    /// Fails only with `UnknownObject`, or `InvalidArgument` if `successor`
    /// is the thread itself, changing nothing.
    fn remove_thread(&self, thread_id: ThreadId, successor: Option<ThreadId>) -> Result<()> {
        let state = self.state.lock();
        let mut threads = self.threads.lock();
        let thread = threads.get(&thread_id).ok_or(BrokerError::UnknownObject)?;
        let (serial, credential) = (thread.serial, thread.credential());
        let successor_serial = match successor {
            Some(successor_id) => {
                // An ID can be reused once its thread exits, so check that the
                // successor is still the initial thread.
                let successor = threads
                    .get_mut(&successor_id)
                    .filter(|successor| successor.is_initial())
                    .ok_or(BrokerError::UnknownObject)?;
                if successor_id == thread_id {
                    return Err(BrokerError::InvalidArgument);
                }
                *successor.credential.lock() = credential;
                // A new serial, so no child the successor is still allocating
                // gets recorded with the credential it held before.
                let next = self.next_thread_serial.fetch_add(1, Ordering::Relaxed);
                Some(core::mem::replace(&mut successor.serial, next))
            }
            None => None,
        };
        for pending in &state.pending_children {
            if pending.creator_serial == serial || successor_serial == Some(pending.creator_serial)
            {
                pending
                    .process
                    .pending_fd_calls
                    .fetch_or(DETACHED, Ordering::AcqRel);
            }
        }
        let thread = threads.remove(&thread_id).ok_or(BrokerError::Internal)?;
        unregister_threads(core::slice::from_ref(&thread.ids));
        // Under the thread table lock, so no signal for the thread arrives later,
        // and before its IDs can be reused.
        self.signals.discard_signals_of_thread(thread_id);
        let retries = self.fd_retries.lock().remove_thread(thread_id);
        drop(threads);
        drop(state);
        drop(retries);
        self.uncount_threads(1);
        thread.ids.release();
        self.discard_detached_children();
        Ok(())
    }

    /// Runs `f` on the credential slot of `holder`: a thread of this process
    /// (an ID in its own namespace), or the initial thread of a pending child
    /// this process created, while the holder stays in place.
    ///
    /// Errors as [`Self::read_credential`] documents.
    fn with_credential_holder<R>(
        &self,
        holder: CredentialRef,
        f: impl FnOnce(&Mutex<Arc<CredentialObject>>) -> R,
    ) -> Result<R> {
        match holder {
            CredentialRef::Thread(thread_id) => {
                let state = self.state.lock();
                if !self.accepts_operations(&state) {
                    return Err(BrokerError::PeerClosed);
                }
                let threads = self.threads.lock();
                let thread = threads.get(&thread_id).ok_or(BrokerError::UnknownObject)?;
                Ok(f(&thread.credential))
            }
            CredentialRef::PendingChild(child_process_id) => {
                // The state lock keeps the child pending meanwhile.
                let mut state = self.state.lock();
                let child = &self.pending_child(&mut state, child_process_id)?.process;
                let threads = child.threads.lock();
                let thread = threads
                    .get(&child.initial_thread_id())
                    .ok_or(BrokerError::Internal)?;
                Ok(f(&thread.credential))
            }
        }
    }

    /// Returns the credential `holder` holds and its version (see
    /// [`Self::commit_credential`] for the holders).
    ///
    /// Returns `PeerClosed` if this process is not running (it has not
    /// started, or is ending) or the pending child no longer awaits startup,
    /// and `UnknownObject` if this process has no such holder, a pending
    /// child whose creating thread exited or was taken over included.
    pub fn read_credential(&self, holder: CredentialRef) -> Result<HeldCredential> {
        self.with_credential_holder(holder, |slot| slot.lock().held())
    }

    /// Replaces the credential `holder` holds with `credential`, if its
    /// version is still `version`, and returns the new version.
    ///
    /// `holder` is a thread of this process (an ID in its own namespace) or
    /// [`CredentialRef::PendingChild`], the initial thread of a pending child
    /// this process created. With [`CommitScope::Holder`] only the holder takes
    /// the new credential, in a new object, while other threads sharing its old
    /// object keep it. With [`CommitScope::Shared`] the object itself changes,
    /// so every thread sharing it does. A pending child's initial thread is the
    /// only holder of its object, so both scopes act alike there.
    ///
    /// Fails with [`CommitError::Conflict`], and the current state, if the
    /// holder's version is no longer `version`, and with
    /// [`CommitError::Refused`] if the model refuses the change (see
    /// [`Credential::validate_change`]). Returns `UnknownObject` or
    /// `PeerClosed` as [`Self::read_credential`] does, and `ResourceExhausted`
    /// once versions run out.
    pub fn commit_credential(
        &self,
        holder: CredentialRef,
        version: CredentialVersion,
        scope: CommitScope,
        credential: Credential,
    ) -> Result<core::result::Result<CredentialVersion, CommitError>> {
        let current = self.read_credential(holder)?;
        if current.version != version {
            return Ok(Err(CommitError::Conflict(current)));
        }
        // The proposal is validated against the state read, outside the locks.
        // A version names one state only, so if the holder still has `version`
        // at the swap below, it still holds the state the proposal was
        // validated against.
        if let Err(error) = credential.validate_change(&current.credential) {
            return Ok(Err(CommitError::Refused(error)));
        }
        let next = HeldCredential {
            version: self.core.allocate_credential_version()?,
            credential: Arc::new(credential),
        };
        let next_version = next.version;
        let committed = self.with_credential_holder(holder, |slot| {
            let mut slot = slot.lock();
            match scope {
                CommitScope::Holder => CredentialObject::move_slot(&mut slot, version, next),
                CommitScope::Shared => slot.replace(version, next),
            }
        })?;
        Ok(committed
            .map(|()| next_version)
            .map_err(CommitError::Conflict))
    }

    /// Stops counting `count` of this process's threads against its job's
    /// and the broker's thread limits.
    #[verus_spec]
    fn uncount_threads(&self, count: usize) {
        self.job.threads().fetch_sub(count, Ordering::Relaxed);
        self.core
            .active_thread_count
            .fetch_sub(count, Ordering::Relaxed);
    }

    /// Cancels this process's association because it is ending.
    pub fn request_cancellation(&self) {
        self.cancellation.cancel();
    }

    /// Returns whether association teardown requested cancellation.
    #[must_use]
    pub fn is_cancellation_requested(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    /// Returns the caller's object rights, failing with `PolicyDenied` unless they include
    /// `required`.
    pub(crate) fn require_object_rights(&self, required: ObjectRights) -> Result<ObjectRights> {
        let rights = self
            .core
            .policy
            .principal_object_rights(self.caller_credential)?;
        if rights.contains(required) {
            Ok(rights)
        } else {
            Err(BrokerError::PolicyDenied)
        }
    }

    pub(crate) fn create_object_reference(&self, object: ObjectEntry) -> Result<ObjectHandle> {
        let rights = self
            .core
            .policy
            .principal_object_rights(self.caller_credential)?;
        self.create_reference_from_grant(ObjectGrant::new(object, rights))
    }

    pub(crate) fn create_reference_from_grant(&self, object: ObjectGrant) -> Result<ObjectHandle> {
        let mut process_references = self.references.lock();
        self.prepare_process_references(&mut process_references, 1)?;
        let mut references = self.core.references.write();
        let preparation = (|| {
            let pending = self.core.pending_references.load(Ordering::Relaxed);
            if references
                .len()
                .checked_add(pending)
                .is_none_or(|count| count >= self.core.limits.max_references)
            {
                return Err(BrokerError::ResourceExhausted);
            }
            references
                .try_reserve(
                    pending
                        .checked_add(1)
                        .ok_or(BrokerError::ResourceExhausted)?,
                )
                .map_err(|_| BrokerError::OutOfMemory)?;
            let handle = self.core.allocate_reference_handle()?;
            if references.contains_key(&handle) {
                return Err(BrokerError::Internal);
            }
            Ok(handle)
        })();
        let handle = match preparation {
            Ok(handle) => handle,
            Err(error) => {
                drop(references);
                drop(process_references);
                return Err(error);
            }
        };
        self.insert_object_reference(
            &mut references,
            &mut process_references.handles,
            handle,
            object,
            None,
        );

        Ok(handle)
    }

    /// Duplicates a supported object reference into another process.
    ///
    /// The returned handle is owned by `target` and refers to the same
    /// underlying event, file, Unix socket, pipe endpoint, socket, timer,
    /// readiness queue, or process handle. `rights` must be nonempty, allowed
    /// by the target's policy, and no broader than the source reference's
    /// rights. The source reference is unchanged. Signal references are not
    /// supported because they belong to one process.
    ///
    /// Pipe capacity remains charged to the process that created the pipe,
    /// and a socket to the process that created it, or its listener.
    /// Child creation must call this operation explicitly according to the
    /// guest operating system's inheritance semantics.
    pub fn duplicate_object_reference_to(
        &self,
        handle: ObjectHandle,
        target: &BrokerProcess,
        rights: ObjectRights,
    ) -> Result<ObjectHandle> {
        if rights.is_empty() {
            return Err(BrokerError::InvalidRights);
        }

        let mut source = self.object_reference(handle)?;
        if !source.rights.contains(rights) {
            return Err(BrokerError::InvalidRights);
        }
        source.rights = rights;
        target.duplicate_open_reference(source)
    }

    pub(crate) fn duplicate_open_reference(&self, source: ObjectGrant) -> Result<ObjectHandle> {
        if !source.read().is_duplicable() {
            return Err(BrokerError::UnsupportedOperation);
        }

        let target_rights = self
            .core
            .policy
            .principal_object_rights(self.caller_credential)?;
        if !target_rights.contains(source.rights) {
            return Err(BrokerError::PolicyDenied);
        }
        self.create_reference_from_grant(source)
    }

    /// Returns the object `handle` refers to, and the reference's rights.
    pub(crate) fn object_reference(&self, handle: ObjectHandle) -> Result<ObjectGrant> {
        let references = self.core.references.read();
        let reference = references.get(&handle).ok_or(BrokerError::UnknownObject)?;
        if reference.owner != self.key {
            return Err(BrokerError::UnknownObject);
        }
        Ok(reference.object.clone())
    }

    /// Publishes readiness of all of this process's references through
    /// `readiness_sink` for object kinds that need it, skipping references
    /// that already publish readiness.
    ///
    /// Pipe references start publishing once the process shares objects,
    /// since only then can another process change them. Sharing one reference
    /// can expose objects behind others, such as a pipe's other endpoint, so
    /// all of them register. Connection setup calls this for references
    /// duplicated into the process before it connected, including files whose
    /// readiness changes outside broker requests, and
    /// [`Self::duplicate_object_references_to_child`] before sharing more.
    pub fn register_readiness(&self, readiness_sink: &Arc<dyn ReadinessSink>) -> Result<()> {
        let process_references = self.references.lock();
        let mut references = self.core.references.write();
        for &handle in &process_references.handles {
            let reference = references
                .get_mut(&handle)
                .filter(|reference| reference.owner == self.key)
                .ok_or(BrokerError::UnknownObject)?;
            if reference.readiness.is_none() {
                reference.readiness = reference
                    .object
                    .read()
                    .watch(handle, || readiness_sink.clone())?;
            }
        }
        drop(references);
        drop(process_references);
        if let Ok(task) = self.initial_task() {
            task.watch_files(readiness_sink)?;
        }
        Ok(())
    }

    pub(crate) fn create_object_reference_pair(
        &self,
        first: ObjectEntry,
        second: ObjectEntry,
    ) -> Result<(ObjectHandle, ObjectHandle)> {
        let rights = self
            .core
            .policy
            .principal_object_rights(self.caller_credential)?;
        let first = ObjectGrant::new(first, rights);
        let second = ObjectGrant::new(second, rights);
        let mut process_references = self.references.lock();
        self.prepare_process_references(&mut process_references, 2)?;
        let mut references = self.core.references.write();
        let preparation = (|| {
            let pending = self.core.pending_references.load(Ordering::Relaxed);
            if references
                .len()
                .checked_add(pending)
                .and_then(|count| count.checked_add(2))
                .is_none_or(|count| count > self.core.limits.max_references)
            {
                return Err(BrokerError::ResourceExhausted);
            }
            references
                .try_reserve(
                    pending
                        .checked_add(2)
                        .ok_or(BrokerError::ResourceExhausted)?,
                )
                .map_err(|_| BrokerError::OutOfMemory)?;
            let (first_handle, second_handle) = self.core.allocate_reference_handle_pair()?;
            if first_handle == second_handle
                || references.contains_key(&first_handle)
                || references.contains_key(&second_handle)
            {
                return Err(BrokerError::Internal);
            }
            Ok((first_handle, second_handle))
        })();
        let (first_handle, second_handle) = match preparation {
            Ok(handles) => handles,
            Err(error) => {
                drop(references);
                drop(process_references);
                return Err(error);
            }
        };
        for (handle, object) in [(first_handle, first), (second_handle, second)] {
            self.insert_object_reference(
                &mut references,
                &mut process_references.handles,
                handle,
                object,
                None,
            );
        }
        Ok((first_handle, second_handle))
    }

    pub(crate) fn reserve_object_reference(
        &self,
        rights: ObjectRights,
    ) -> Result<PendingObjectReference<'_>> {
        let mut process_references = self.references.lock();
        let next_process_pending = self.prepare_process_references(&mut process_references, 1)?;
        let mut references = self.core.references.write();
        let pending_references = self.core.pending_references.load(Ordering::Relaxed);
        if references
            .len()
            .checked_add(pending_references)
            .is_none_or(|count| count >= self.core.limits.max_references)
        {
            return Err(BrokerError::ResourceExhausted);
        }
        let handle = self.core.allocate_reference_handle()?;
        if references.contains_key(&handle) {
            return Err(BrokerError::Internal);
        }
        references
            .try_reserve(
                pending_references
                    .checked_add(1)
                    .ok_or(BrokerError::ResourceExhausted)?,
            )
            .map_err(|_| BrokerError::OutOfMemory)?;
        self.core
            .pending_references
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |pending| {
                pending.checked_add(1)
            })
            .map_err(|_| BrokerError::ResourceExhausted)?;
        process_references.pending_handles = next_process_pending;
        Ok(PendingObjectReference {
            process: self,
            handle,
            rights,
            active: true,
        })
    }

    fn prepare_process_references(
        &self,
        process_references: &mut ProcessReferences,
        additional: usize,
    ) -> Result<usize> {
        let pending_and_additional = process_references
            .pending_handles
            .checked_add(additional)
            .ok_or(BrokerError::ResourceExhausted)?;
        if process_references
            .handles
            .len()
            .checked_add(pending_and_additional)
            .and_then(|count| count.checked_add(self.fd_references.load(Ordering::Relaxed)))
            .is_none_or(|count| count > self.core.limits.max_references_per_process)
        {
            return Err(BrokerError::ResourceExhausted);
        }
        process_references
            .handles
            .try_reserve(pending_and_additional)
            .map_err(|_| BrokerError::OutOfMemory)?;
        Ok(pending_and_additional)
    }

    fn insert_object_reference(
        &self,
        references: &mut HashMap<ObjectHandle, ObjectReference>,
        reference_handles: &mut Vec<ObjectHandle>,
        handle: ObjectHandle,
        object: ObjectGrant,
        readiness: Option<ReadinessRegistration>,
    ) {
        let process_reference_index = reference_handles.len();
        references.insert(
            handle,
            ObjectReference {
                object,
                owner: self.key,
                process_reference_index,
                readiness,
                fd_owned: false,
                fd_readiness: Vec::new(),
                pending_fd_access: None,
            },
        );
        reference_handles.push(handle);
    }

    /// Returns an authorized object lease without holding the reference-table lock.
    ///
    /// Callers explicitly choose the object-lock lifetime. Socket operations use
    /// that control to release all broker locks before calling an external
    /// platform implementation, then reacquire only the object lock if they need
    /// to update broker-owned state.
    pub(crate) fn authorized_object(
        &self,
        handle: ObjectHandle,
        required_rights: ObjectRights,
    ) -> Result<Arc<RwLock<ObjectEntry>>> {
        let references = self.core.references.read();
        let reference = references.get(&handle).ok_or(BrokerError::UnknownObject)?;
        if !self.can_access_reference(reference) {
            return Err(BrokerError::UnknownObject);
        }
        if !reference.object.rights.contains(required_rights) {
            return Err(BrokerError::InvalidRights);
        }
        Ok(Arc::clone(reference.object.as_arc()))
    }

    pub(crate) fn authorized_object_with_any_rights(
        &self,
        handle: ObjectHandle,
        allowed_rights: ObjectRights,
    ) -> Result<Arc<RwLock<ObjectEntry>>> {
        self.authorized_reference_with_any_rights(handle, allowed_rights)
            .map(|(object, _)| object)
    }

    pub(crate) fn authorized_reference_with_any_rights(
        &self,
        handle: ObjectHandle,
        allowed_rights: ObjectRights,
    ) -> Result<(Arc<RwLock<ObjectEntry>>, ObjectRights)> {
        debug_assert!(!allowed_rights.is_empty());
        let references = self.core.references.read();
        let reference = references.get(&handle).ok_or(BrokerError::UnknownObject)?;
        if !self.can_access_reference(reference) {
            return Err(BrokerError::UnknownObject);
        }
        if !reference.object.rights.intersects(allowed_rights) {
            return Err(BrokerError::InvalidRights);
        }
        Ok((
            Arc::clone(reference.object.as_arc()),
            reference.object.rights,
        ))
    }

    fn can_access_reference(&self, reference: &ObjectReference) -> bool {
        reference.owner == self.key
            || reference
                .pending_fd_access
                .as_ref()
                .is_some_and(|(creator, active)| {
                    *creator == self.key && active.load(Ordering::Acquire)
                })
    }

    pub(crate) fn register_fd_readiness(
        &self,
        handles: &[ObjectHandle],
        sink: &Arc<dyn ReadinessSink>,
    ) -> Result<()> {
        let mut references = self.core.references.write();
        for handle in handles {
            let reference = references
                .get_mut(handle)
                .filter(|reference| reference.owner == self.key)
                .ok_or(BrokerError::UnknownObject)?;
            if reference.readiness.is_none() {
                reference.readiness = reference.object.read().watch(*handle, || sink.clone())?;
            }
        }
        Ok(())
    }

    pub(crate) fn take_fd_handles<const N: usize>(
        &self,
        handles: [ObjectHandle; N],
    ) -> Result<[Arc<crate::fd::FdReference>; N]> {
        let state = self.state.lock();
        if !(self.awaits_startup(&state) || self.accepts_operations(&state)) {
            return Err(BrokerError::PeerClosed);
        }
        let mut owned = self.references.lock();
        let mut references = self.core.references.write();
        for (i, handle) in handles.iter().enumerate() {
            let reference = references.get(handle).ok_or(BrokerError::UnknownObject)?;
            if reference.owner != self.key || reference.fd_owned || handles[..i].contains(handle) {
                return Err(BrokerError::UnknownObject);
            }
            if owned.handles.get(reference.process_reference_index) != Some(handle) {
                return Err(BrokerError::Internal);
            }
        }
        self.fd_references.fetch_add(N, Ordering::Relaxed);
        Ok(handles.map(|handle| {
            let reference = references.get_mut(&handle).unwrap();
            reference.fd_owned = true;
            reference
                .pending_fd_access
                .clone_from(&self.pending_fd_access);
            let index = reference.process_reference_index;
            owned.handles.swap_remove(index);
            if let Some(moved) = owned.handles.get(index) {
                references.get_mut(moved).unwrap().process_reference_index = index;
            }
            Arc::new(crate::fd::FdReference {
                handle,
                core: Arc::downgrade(&self.core),
                charged: self.fd_references.clone(),
            })
        }))
    }

    pub(crate) fn watch_fd(
        &self,
        handle: ObjectHandle,
        sink: &Arc<dyn ReadinessSink>,
    ) -> Result<Option<ReadinessRegistration>> {
        let mut references = self.core.references.write();
        let reference = references
            .get_mut(&handle)
            .ok_or(BrokerError::UnknownObject)?;
        if let Some(primary) = &reference.readiness
            && primary.is_for(sink)
        {
            return Ok(Some(primary.clone()));
        }
        reference
            .fd_readiness
            .retain(|(sink, _)| sink.strong_count() != 0);
        let weak = Arc::downgrade(sink);
        if let Some((_, registration)) = reference
            .fd_readiness
            .iter()
            .find(|(sink, _)| sink.ptr_eq(&weak))
        {
            return Ok(Some(registration.clone()));
        }
        let registration = reference
            .object
            .read()
            .watch(handle, || crate::readiness::weak_sink(&weak))?;
        if let Some(registration) = &registration {
            reference
                .fd_readiness
                .try_reserve(1)
                .map_err(|_| BrokerError::OutOfMemory)?;
            reference.fd_readiness.push((weak, registration.clone()));
        }
        Ok(registration)
    }

    /// Returns the current readiness of a broker-owned object.
    pub fn check_readiness(&self, handle: ObjectHandle) -> Result<ReadinessFlags> {
        let object = self.authorized_object(handle, ObjectRights::WAIT)?;
        crate::socket::refresh_readiness(&object);
        object::readiness(&object)
    }

    /// Returns the access mode and status flags of a broker-owned object.
    #[cfg(test)]
    pub(crate) fn get_status_flags(&self, handle: ObjectHandle) -> Result<FileStatusFlags> {
        let object = self
            .authorized_object_with_any_rights(handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
        object::get_status_flags(&object)
    }

    /// Changes status flags of a broker-owned object, which every reference to the object
    /// shares.
    ///
    /// Fails with [`BrokerError::UnsupportedOperation`] if `mask` has flags outside
    /// [`FileOpenFlags::STATUS`].
    pub fn set_status_flags(
        &self,
        handle: ObjectHandle,
        mask: FileOpenFlags,
        flags: FileOpenFlags,
    ) -> Result<()> {
        if !FileOpenFlags::STATUS.contains(mask) {
            return Err(BrokerError::UnsupportedOperation);
        }
        let object = self
            .authorized_object_with_any_rights(handle, ObjectRights::WAIT | ObjectRights::WRITE)?;
        object::set_status_flags(&object, mask, flags)
    }

    /// Replaces `current`, this process's file service, with `view`, and its working directories
    /// with the new root. Fails with `Busy` if other processes share `current`.
    pub(crate) fn replace_mount_view(
        &self,
        current: &Arc<dyn FileService>,
        view: Arc<dyn FileService>,
    ) -> Result<crate::fs::FileResult<()>> {
        let view = MountMember::new(view);
        let (replaced, cwds) = {
            // A process the host creates with `current` later keeps it unchanged.
            let mut state = self.state.lock();
            if !(self.awaits_startup(&state) || self.accepts_operations(&state)) {
                return Err(BrokerError::PeerClosed);
            }
            if !state
                .fs
                .as_ref()
                .is_some_and(|fs| Arc::ptr_eq(&fs.0, current) && fs.is_alone())
            {
                return Ok(Err(FileError::Busy));
            }
            // The mount view changes process-wide, even when the working directories differ.
            let threads = self.threads.lock();
            let mut cwds = Vec::new();
            cwds.try_reserve_exact(threads.len())
                .map_err(|_| BrokerError::OutOfMemory)?;
            cwds.extend(
                threads
                    .values()
                    .filter_map(|thread| thread.io.fs.cwd.lock().take()),
            );
            (state.fs.replace(view), cwds)
        };
        // Dropped outside this process's locks, but maybe under the view's mount lock.
        drop(replaced);
        drop(cwds);
        Ok(Ok(()))
    }

    pub(crate) fn replace_executable(&self, file: crate::fs::HeldFile) -> Result<()> {
        // A process loads its first program before it completes its startup.
        self.replace_held_file(&self.executable, file, false)
    }

    fn replace_held_file(
        &self,
        slot: &Mutex<Option<crate::fs::HeldFile>>,
        file: crate::fs::HeldFile,
        pending: bool,
    ) -> Result<()> {
        let old = {
            let state = self.state.lock();
            if !(self.awaits_startup(&state) || !pending && self.accepts_operations(&state)) {
                return Err(BrokerError::PeerClosed);
            }
            slot.lock().replace(file)
        };
        drop(old);
        Ok(())
    }

    /// Closes one object reference owned by this process.
    ///
    /// The underlying object is released when this was the last live reference.
    /// Destruction happens after releasing the process-wide reference-table
    /// lock, so an object may safely release platform resources.
    pub fn close_object_reference(&self, handle: ObjectHandle) -> Result<()> {
        let reference = self.remove_object_reference(handle)?;
        let pending = self.pending_opens.lock().remove(&handle);
        if let Some(open) = pending {
            open.cancel();
        }
        drop(reference);
        Ok(())
    }

    fn remove_object_reference(&self, handle: ObjectHandle) -> Result<ObjectReference> {
        let mut process_references = self.references.lock();
        let reference_handles = &mut process_references.handles;
        let mut references = self.core.references.write();
        let reference = references
            .remove(&handle)
            .ok_or(BrokerError::UnknownObject)?;
        let index = reference.process_reference_index;
        // Keep fallible validation in a nested scope so `?` and early returns
        // reach the shared rollback below instead of dropping the removed
        // reference while either reference-index lock is held.
        let removal_result = (|| {
            if reference.owner != self.key || reference.fd_owned {
                return Err(BrokerError::UnknownObject);
            }
            if reference_handles.get(index) != Some(&handle) {
                return Err(BrokerError::Internal);
            }
            let last_index = reference_handles
                .len()
                .checked_sub(1)
                .ok_or(BrokerError::Internal)?;
            if index != last_index {
                let moved_handle = *reference_handles
                    .get(last_index)
                    .ok_or(BrokerError::Internal)?;
                let moved_reference = references
                    .get_mut(&moved_handle)
                    .ok_or(BrokerError::Internal)?;
                if moved_reference.owner != self.key
                    || moved_reference.process_reference_index != last_index
                {
                    return Err(BrokerError::Internal);
                }
                moved_reference.process_reference_index = index;
            }
            reference_handles.swap_remove(index);
            Ok(())
        })();

        if let Err(error) = removal_result {
            let replaced_reference = references.insert(handle, reference);
            drop(references);
            drop(process_references);
            if replaced_reference.is_some() {
                return Err(BrokerError::Internal);
            }
            return Err(error);
        }
        Ok(reference)
    }

    /// Cleans up this process, optionally releasing its numeric IDs for reuse.
    /// Handles to it then become readable and closed.
    ///
    /// Set `release_ids` only after fully accounted teardown. Final process
    /// drop otherwise retains IDs after an unwind or uncertain retirement.
    /// Calling this method more than once is harmless. It never takes the
    /// core's process tree lock, so a process may drop while that lock is
    /// held.
    pub fn cleanup(&self, release_ids: bool) {
        let release_ids = {
            let mut state = self.state.lock();
            let release_ids = match state.retirement {
                ProcessRetirement::Active { abnormal } => release_ids && !abnormal,
                ProcessRetirement::Retired {
                    release_ids: decided,
                } => release_ids && decided,
                ProcessRetirement::Cleaned => return,
            };
            state.retirement = ProcessRetirement::Cleaned;
            release_ids
        };

        let mut invariant_fault = self.release_references();
        if self.unregister() {
            self.core.live_processes.fetch_sub(1, Ordering::Relaxed);
            self.job.remove(self.key);
        } else {
            invariant_fault = true;
        }
        // A process torn down without being released, such as a root that
        // never exited, is gone for its handles too.
        self.exit.set_released();
        // Before this process's ID, which names its session, can be reused.
        crate::process_group::leader_cleaned_up(self);
        let release_ids = release_ids && !invariant_fault;
        let threads = self.take_threads();
        let ended_threads = core::mem::take(&mut *self.ended_thread_ids.lock());
        if release_ids {
            // Threads still live never ended with this process, so they stay
            // counted unless cleanup is clean.
            self.uncount_threads(threads.len());
            for thread in threads.into_iter().chain(ended_threads) {
                thread.release();
            }
            self.ids.release();
            self.process_group().release();
        }
        self.job.lifecycle_changed();
    }

    /// Releases every object reference owned by this process, and the
    /// provider socket state charged to it once no socket charged to it
    /// remains, returning whether an accounting fault was observed.
    ///
    /// Calling this method more than once is harmless.
    fn release_references(&self) -> bool {
        let executable = self.executable.lock().take();
        drop(executable);
        let session_keyring =
            core::mem::replace(&mut *self.session_keyring.lock(), SessionKeyring::Closed);
        drop(session_keyring);
        self.segments.lock().close(self);
        self.revoke_pending_fd_access();
        self.reset_fd_readiness(false);
        let pending_opens = core::mem::take(&mut *self.pending_opens.lock());
        for (_, open) in pending_opens {
            open.cancel();
        }
        let mut invariant_fault = self.references.lock().pending_handles != 0;
        loop {
            let Some(handle) = self.references.lock().handles.pop() else {
                break;
            };
            // Do not restore an inconsistent handle: retrying it forever would
            // prevent later valid references from being released.
            let reference = {
                let mut references = self.core.references.write();
                let Some(reference) = references.get(&handle) else {
                    invariant_fault = true;
                    continue;
                };
                if reference.owner != self.key {
                    invariant_fault = true;
                    continue;
                }
                let Some(reference) = references.remove(&handle) else {
                    invariant_fault = true;
                    continue;
                };
                reference
            };
            // Object destruction may release platform resources and must never
            // run while either reference index lock is held.
            drop(reference);
        }

        loop {
            let stale = {
                let references = self.core.references.read();
                references.iter().find_map(|(handle, reference)| {
                    (reference.owner == self.key && !reference.fd_owned).then_some(*handle)
                })
            };
            let Some(handle) = stale else {
                break;
            };
            invariant_fault = true;
            let reference = self.core.references.write().remove(&handle);
            drop(reference);
        }
        debug_assert!(
            !self
                .core
                .references
                .read()
                .values()
                .any(|reference| reference.owner == self.key && !reference.fd_owned)
        );

        // Dropping the account may release provider state, so it must not
        // run while its lock is held.
        let socket_account = self.socket_account.lock().take();
        drop(socket_account);
        // A zombie must not pin its namespace's runtime mount slots. The last reference may
        // destroy backends, so release it outside the state lock.
        let fs = self.state.lock().fs.take();
        drop(fs);
        // Nor the namespace for its children, whether it created it (with `unshare`, and maybe
        // never used it) or joined another process's: either stays charged to its creator.
        let children_namespace = self.children_namespace.lock().take();
        drop(children_namespace);
        invariant_fault
    }

    /// Returns the account of the provider socket state charged to this
    /// process, or fails with `PeerClosed` once the process has released its
    /// references.
    pub(crate) fn socket_account(&self) -> Result<Arc<SocketAccount>> {
        self.socket_account
            .lock()
            .clone()
            .ok_or(BrokerError::PeerClosed)
    }

    /// Removes this process from the registry of every namespace it has an ID
    /// in, returning whether it was registered in all of them.
    fn unregister(&self) -> bool {
        let chain = self.ids.iter().collect::<Vec<_>>();
        let mut registries = chain
            .iter()
            .rev()
            .map(|(namespace, id)| (namespace.processes.write(), *id))
            .collect::<Vec<_>>();
        let mut registered = true;
        for (registry, id) in &mut registries {
            registered &= registry.remove(&ProcessId(*id)).is_some();
        }
        registered
    }

    /// Takes every thread owned by this process and removes them from the
    /// namespaces' thread registries, so they no longer resolve, dropping the
    /// signals pending for them, and returns their IDs. Their IDs stay
    /// allocated and they stay counted in the core's active thread count.
    fn take_threads(&self) -> Vec<PerNamespaceIds> {
        let mut table = self.threads.lock();
        let (ids, io): (Vec<_>, Vec<_>) = core::mem::take(&mut *table)
            .into_values()
            .map(|thread| (thread.ids, thread.io))
            .unzip();
        // Under the thread table lock, so a registered thread is always in it.
        unregister_threads(&ids);
        // Under the thread table lock, so no signal for the threads arrives later.
        self.signals.discard_signals_of_threads();
        let retries = core::mem::take(&mut *self.fd_retries.lock());
        drop(table);
        drop(retries);
        drop(io);
        ids
    }

    /// Ends every thread owned by this process because the process ended,
    /// releasing their job and global thread accounting, and their IDs
    /// if `release_ids`; cleanup otherwise decides whether to release the IDs.
    fn end_threads(&self, release_ids: bool) {
        let threads = self.take_threads();
        self.uncount_threads(threads.len());
        if release_ids {
            for thread in threads {
                thread.release();
            }
        } else {
            // A process ends at most once.
            *self.ended_thread_ids.lock() = threads;
        }
    }
}

pub(crate) struct PendingObjectReference<'process> {
    process: &'process BrokerProcess,
    handle: ObjectHandle,
    rights: ObjectRights,
    active: bool,
}

impl PendingObjectReference<'_> {
    pub(crate) const fn handle(&self) -> ObjectHandle {
        self.handle
    }

    pub(crate) fn restrict_rights(&mut self, rights: ObjectRights) {
        self.rights &= rights;
    }

    pub(crate) fn commit(self, object: ObjectEntry) -> Result<ObjectHandle> {
        self.commit_with_readiness(object, None)
    }

    /// Commits `object`, whose reference publishes readiness through
    /// `readiness`, if any.
    pub(crate) fn commit_with_readiness(
        mut self,
        object: ObjectEntry,
        readiness: Option<ReadinessRegistration>,
    ) -> Result<ObjectHandle> {
        let object = ObjectGrant::new(object, self.rights);
        let mut process_references = self.process.references.lock();
        let mut references = self.process.core.references.write();
        if references.contains_key(&self.handle) {
            drop(references);
            drop(process_references);
            return Err(BrokerError::Internal);
        }
        if !release_pending_reference(
            &self.process.core.pending_references,
            &mut process_references,
        ) {
            self.active = false;
            drop(references);
            drop(process_references);
            return Err(BrokerError::Internal);
        }
        self.active = false;
        self.process.insert_object_reference(
            &mut references,
            &mut process_references.handles,
            self.handle,
            object,
            readiness,
        );
        Ok(self.handle)
    }
}

impl Drop for PendingObjectReference<'_> {
    fn drop(&mut self) {
        if self.active {
            let mut process_references = self.process.references.lock();
            let released = release_pending_reference(
                &self.process.core.pending_references,
                &mut process_references,
            );
            self.active = false;
            assert!(
                released,
                "pending object reference counters are inconsistent"
            );
        }
    }
}

fn release_pending_reference(
    core_pending_references: &AtomicUsize,
    process_references: &mut ProcessReferences,
) -> bool {
    let next_pending_handles = process_references.pending_handles.checked_sub(1);
    let core_released = core_pending_references
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |pending| {
            pending.checked_sub(1)
        })
        .is_ok();
    if let Some(next_pending_handles) = next_pending_handles {
        process_references.pending_handles = next_pending_handles;
    }
    next_pending_handles.is_some() && core_released
}

impl Drop for BrokerProcess {
    fn drop(&mut self) {
        let release_ids = {
            let state = self.state.lock();
            matches!(
                state.retirement,
                ProcessRetirement::Retired { release_ids: true }
            )
        };
        self.cleanup(release_ids);
    }
}

#[cfg(test)]
mod tests {
    use core::any::Any;
    use core::sync::atomic::{AtomicUsize, Ordering};
    use litebox_broker_protocol::process::AllocateChildRequest;

    use super::{
        BrokerProcess, BrokerTask, PidNamespace, ProcessImage, ProcessLifecycleSink,
        ProcessReferences, ProcessStatus, Result, release_pending_reference,
    };
    use crate::event::create_with_mode as create_event;
    use crate::readiness::ReadinessSink;
    use crate::stdio::StdioOutputStream;
    use crate::test_platform::TestPlatform;
    use crate::test_support::{
        TestBroker, TestBrokerBuilder, TestStdioProvider, install_fds, install_fds_with_sink,
        read_fd, write_event, write_fd,
    };
    use crate::{
        BrokerCoreLimits, BrokerError, CallerCredential, ObjectRights, PolicyEngine, SocketPolicy,
    };
    use litebox_broker_protocol::fd::{
        DirectoryReadMode, FdFileOperation, FdIoMode, FdKind, FdPollState, FdResponse, GuestFd,
        IoTarget, PidfdWaitTarget,
    };
    use litebox_broker_protocol::fs::{
        FileAccessMode, FileError, FileMode, FileOpenFlags, FileSeekWhence, FileStatusFlags,
        FileType, FileUser, decode_directory_entries,
    };
    use litebox_broker_protocol::process::ChildWaitMode::{Collect, Peek};
    use litebox_broker_protocol::process::{
        ChildExit, ChildSelector, CpuTime, CreateNamespacesRequest, HostName, HostNameKind,
        HostNames, OpenProcessHandleRequest, PidNamespaceOptions, ProcessExitStatus, ResourceKind,
        ResourceLimit, ThreadInfo,
    };
    use litebox_broker_protocol::readiness::ReadinessFlags;
    use litebox_broker_protocol::readiness_queue::{
        ReadinessQueueEntryFlags, ReadinessQueueInterest, ReadyEvent,
    };
    use litebox_broker_protocol::shared_buffer::{SharedBufferSequence, SharedBufferSlotIndex};
    use litebox_broker_protocol::signal::{MAX_SIGNAL, PendingSignal, SignalEvent};
    use litebox_broker_protocol::{ObjectHandle, ProcessId, ThreadId};
    use std::{boxed::Box, sync::Arc, vec, vec::Vec};

    const TEST_MAX_REFERENCES: usize = 4;
    const TEST_MAX_PIPE_CAPACITY: usize = 8;
    const TEST_MAX_REFERENCES_PER_PROCESS: usize = 2;
    const TEST_MAX_PIPE_CAPACITY_PER_PROCESS: usize = 4;
    const ROOT: FileUser = FileUser { user: 0, group: 0 };
    const EXITED: ProcessExitStatus = ProcessExitStatus::Exited { code: 23 };
    const SIGNALED: ProcessExitStatus = ProcessExitStatus::Signaled { signal: 11 };

    fn child_exit(child: &BrokerProcess, exit_status: ProcessExitStatus) -> ChildExit {
        ChildExit {
            process_id: child.id(),
            exit_status,
            cpu_time: CpuTime::default(),
            children_cpu_time: CpuTime::default(),
        }
    }

    fn child_exited(child: &BrokerProcess, exit_status: ProcessExitStatus) -> SignalEvent {
        SignalEvent::ChildExited(child_exit(child, exit_status))
    }

    /// Creates a starting child of `parent`.
    fn child_of(parent: &BrokerProcess) -> Arc<BrokerProcess> {
        parent
            .create_test_child(parent.pid_namespace(), false)
            .unwrap()
    }

    /// Starts `process` if it is starting, then has it exit with
    /// `exit_status`.
    fn run_to_exit(process: &BrokerProcess, exit_status: ProcessExitStatus) {
        if process.startup_result().is_none() {
            process.complete_start().unwrap();
        }
        process.retire(true);
        process
            .complete_exit(exit_status, CpuTime::default())
            .unwrap();
    }

    fn read_pipe(task: &BrokerTask<'_>, fd: GuestFd, length: usize) -> Vec<u8> {
        let mut data = vec![0; length];
        let response = read_fd(task, fd, &mut data);
        let Ok(FdResponse::Io(read)) = response else {
            panic!("expected a completed pipe read, got {response:?}");
        };
        data.truncate(read as usize);
        data
    }

    fn cancel_blocked_io(
        task: &BrokerTask<'_>,
        response: Result<FdResponse>,
        expected_object: ObjectHandle,
        expected_transferred: u32,
    ) {
        let Ok(FdResponse::WouldBlock {
            object,
            retry,
            transferred,
        }) = response
        else {
            panic!("expected blocked fd I/O, got {response:?}");
        };
        assert_eq!(
            (object, transferred),
            (expected_object, expected_transferred)
        );
        task.cancel_fd_io(retry).unwrap();
    }

    /// Opens `process`'s signals, through which it learns of child exits.
    fn open_signals(
        process: &BrokerProcess,
    ) -> (
        ObjectHandle,
        Arc<crate::readiness::tests::TestReadinessSink>,
    ) {
        let sink = readiness_sink();
        (crate::signal::open(process, sink.clone()).unwrap(), sink)
    }

    #[derive(Default)]
    struct TestProcessLifecycleSink {
        changes: AtomicUsize,
    }

    impl ProcessLifecycleSink for TestProcessLifecycleSink {
        fn changed(&self) {
            self.changes.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn parent_id(process: &BrokerProcess) -> Option<ProcessId> {
        process
            .tree_node
            .lock()
            .parent
            .as_ref()
            .and_then(alloc::sync::Weak::upgrade)
            .map(|parent| parent.id())
    }

    fn process_statuses() -> [ProcessStatus; 5] {
        use ProcessStatus as State;

        [
            State::Starting,
            State::Running,
            State::Exiting,
            State::Failed(BrokerError::PeerClosed),
            State::Exited(EXITED),
        ]
    }

    #[test]
    fn process_status_transition_matrix() {
        use ProcessStatus as State;

        let failed = State::Failed(BrokerError::PeerClosed);
        let states = process_statuses();
        let allowed = [
            (State::Starting, State::Running),
            (State::Starting, State::Exiting),
            (State::Starting, failed),
            (State::Running, State::Exiting),
            (State::Exiting, State::Exited(EXITED)),
        ];

        for initial in states {
            for next in states {
                let expected = allowed.contains(&(initial, next));
                let mut current = initial;
                assert_eq!(
                    current.transition(next).is_ok(),
                    expected,
                    "{initial:?} -> {next:?}"
                );
                assert_eq!(current, if expected { next } else { initial });
            }
        }
    }

    fn readiness_sink() -> Arc<crate::readiness::tests::TestReadinessSink> {
        Arc::new(crate::readiness::tests::TestReadinessSink::default())
    }

    /// Returns the pipe wakeups `sink` received, which republish so a sink
    /// cannot drop them as unchanged.
    fn take_republished(
        sink: &crate::readiness::tests::TestReadinessSink,
    ) -> std::vec::Vec<(ObjectHandle, ReadinessFlags)> {
        core::mem::take(&mut *sink.republished.lock().unwrap())
    }

    #[test]
    fn pipe_readiness_reaches_every_process_holding_an_endpoint() {
        let broker = process_handle_broker();
        let parent = started_root(&broker);
        let parent_sink = readiness_sink();
        let child_sink = readiness_sink();
        let (reader, writer) = crate::pipe::create(&parent, 4, 2, FileOpenFlags::NONE).unwrap();
        let identity = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap();
        // Sharing only the write end still lets the child wake the parent's reader.
        let child_writer = parent
            .duplicate_object_references_to_child(
                identity.process_id,
                &[writer],
                &(parent_sink.clone() as Arc<dyn ReadinessSink>),
            )
            .unwrap()[0];
        let child = parent.take_child_process(identity.process_id).unwrap();
        for _ in 0..2 {
            child
                .register_readiness(&(child_sink.clone() as Arc<dyn ReadinessSink>))
                .unwrap();
        }
        child.complete_start().unwrap();
        // Installing the fds must not mask missing registrations on the tested sinks.
        let [reader_fd, writer_fd] = install_fds(
            &parent,
            [(reader, FdKind::PipeRead), (writer, FdKind::PipeWrite)],
        );
        let [child_fd] = install_fds(&child, [(child_writer, FdKind::PipeWrite)]);
        let parent = parent.initial_task().unwrap();
        let child = child.initial_task().unwrap();

        assert_eq!(
            write_fd(&child, child_fd, &mut [1, 2, 3]),
            Ok(FdResponse::Io(3))
        );
        assert_eq!(
            take_republished(&parent_sink),
            [(reader, ReadinessFlags::READ)]
        );
        assert_eq!(take_republished(&child_sink), []);

        // Freeing space that an atomic write still cannot use leaves `WRITE`
        // unchanged but must still wake writers.
        cancel_blocked_io(
            &parent,
            write_fd(&parent, writer_fd, &mut [4, 5]),
            writer,
            0,
        );
        assert_eq!(read_pipe(&parent, reader_fd, 1), [1]);
        assert_eq!(
            take_republished(&parent_sink),
            [(writer, ReadinessFlags::WRITE)]
        );
        assert_eq!(
            take_republished(&child_sink),
            [(child_writer, ReadinessFlags::WRITE)]
        );

        assert_eq!(parent.close_fd(writer_fd), Ok(Some(writer)));
        assert_eq!(*parent_sink.retired.lock().unwrap(), [writer]);
        assert_eq!(take_republished(&parent_sink), []);
        assert_eq!(take_republished(&child_sink), []);

        assert_eq!(child.close_fd(child_fd), Ok(Some(child_writer)));
        let hangup = ReadinessFlags::READ | ReadinessFlags::CLOSED;
        assert_eq!(take_republished(&parent_sink), [(reader, hangup)]);
        assert_eq!(take_republished(&child_sink), []);
        assert_eq!(*child_sink.retired.lock().unwrap(), [child_writer]);

        assert_eq!(parent.close_fd(reader_fd), Ok(Some(reader)));
        assert_eq!(*parent_sink.retired.lock().unwrap(), [writer, reader]);
        assert_eq!(take_republished(&parent_sink), []);
        assert_eq!(take_republished(&child_sink), []);
    }

    #[test]
    fn event_readiness_and_status_flags_reach_every_process_holding_it() {
        let broker = process_handle_broker();
        let parent = started_root(&broker);
        let parent_sink = readiness_sink();
        let child_sink = readiness_sink();
        let event = create_event(&parent, 0, FileOpenFlags::NONE, false).unwrap();
        let identity = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap();
        let child_event = parent
            .duplicate_object_references_to_child(
                identity.process_id,
                &[event],
                &(parent_sink.clone() as Arc<dyn ReadinessSink>),
            )
            .unwrap()[0];
        let child = parent.take_child_process(identity.process_id).unwrap();
        child
            .register_readiness(&(child_sink.clone() as Arc<dyn ReadinessSink>))
            .unwrap();
        child.complete_start().unwrap();
        let [parent_fd] = install_fds(&parent, [(event, FdKind::Event)]);
        let [child_fd] = install_fds(&child, [(child_event, FdKind::Event)]);
        let parent = parent.initial_task().unwrap();
        let child = child.initial_task().unwrap();

        let ready = ReadinessFlags::READ | ReadinessFlags::WRITE;
        write_event(&child, child_fd, 2);
        assert_eq!(take_republished(&parent_sink), [(event, ready)]);
        assert_eq!(take_republished(&child_sink), [(child_event, ready)]);
        // Adding nothing changes nothing, so it wakes no one.
        write_event(&parent, parent_fd, 0);
        assert_eq!(parent.check_readiness(event), Ok(ready));
        assert_eq!(take_republished(&parent_sink), []);
        let mut bytes = [0; 8];
        assert_eq!(
            read_fd(&parent, parent_fd, &mut bytes),
            Ok(FdResponse::Io(8))
        );
        assert_eq!(u64::from_ne_bytes(bytes), 2);
        assert_eq!(
            take_republished(&parent_sink),
            [(event, ReadinessFlags::WRITE)]
        );
        assert_eq!(
            take_republished(&child_sink),
            [(child_event, ReadinessFlags::WRITE)]
        );

        // Status flags belong to the event, so the parent sees the child's change.
        cancel_blocked_io(&parent, read_fd(&parent, parent_fd, &mut bytes), event, 0);
        let nonblocking = FileOpenFlags::NONBLOCKING;
        assert_eq!(
            child.fd_status(child_fd, Some((nonblocking, nonblocking, false))),
            Ok(FdResponse::Done)
        );
        assert_eq!(
            parent.fd_status(parent_fd, None),
            Ok(FdResponse::Status(FileStatusFlags {
                access: FileAccessMode::ReadWrite,
                flags: nonblocking,
            }))
        );
        assert_eq!(
            read_fd(&parent, parent_fd, &mut bytes),
            Err(BrokerError::NonBlockingWouldBlock)
        );

        assert_eq!(parent.close_fd(parent_fd), Ok(Some(event)));
        assert_eq!(*parent_sink.retired.lock().unwrap(), [event]);
        write_event(&child, child_fd, 1);
        assert_eq!(child.check_readiness(child_event), Ok(ready));
        assert_eq!(take_republished(&parent_sink), []);
        assert_eq!(child.close_fd(child_fd), Ok(Some(child_event)));
        assert_eq!(*child_sink.retired.lock().unwrap(), [child_event]);
    }

    #[test]
    fn private_mount_view_is_released_before_child_is_reaped() {
        use crate::fs::{self, composer::Composer, in_mem::InMem, resolver::Resolver};

        let fs = Composer::<TestPlatform>::builder()
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_file_service(Arc::new(Resolver::<TestPlatform, _>::new(fs)))
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        let child_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        parent
            .create_namespaces(CreateNamespacesRequest {
                process_id: child_id,
                copy_mount_view: true,
                ..Default::default()
            })
            .unwrap();
        let child = parent.take_child_process(child_id).unwrap();
        child.complete_start().unwrap();
        fs::create_node(
            &parent,
            None,
            "/container",
            ROOT,
            FileMode::RWXU,
            FileType::Directory,
        )
        .unwrap()
        .unwrap();
        fs::create_node(
            &parent,
            None,
            "/container/data",
            ROOT,
            FileMode::RWXU,
            FileType::Directory,
        )
        .unwrap()
        .unwrap();
        fs::mount_in_mem(&child, "/container/data", ROOT)
            .unwrap()
            .unwrap();
        assert_eq!(
            fs::rename(&parent, None, "/container", None, "/moved", ROOT),
            Ok(Err(FileError::Busy))
        );
        assert_eq!(
            fs::rmdir(&parent, None, "/container/data", ROOT),
            Ok(Err(FileError::Busy))
        );
        child.complete_exit(EXITED, CpuTime::default()).unwrap();
        assert!(broker.pid_namespace.is_registered(child.id()));
        fs::rename(&parent, None, "/container", None, "/moved", ROOT)
            .unwrap()
            .unwrap();
        fs::rmdir(&parent, None, "/moved/data", ROOT)
            .unwrap()
            .unwrap();
    }

    #[test]
    fn process_copies_its_own_mount_view() {
        use crate::fs::{self, composer::Composer, in_mem::InMem, resolver::Resolver};

        let fs = Composer::<TestPlatform>::builder()
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_file_service(Arc::new(Resolver::<TestPlatform, _>::new(fs)))
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        let child_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        let child = parent.take_child_process(child_id).unwrap();
        child.complete_start().unwrap();
        for dir in ["/shared", "/private"] {
            fs::create_node(
                &parent,
                None,
                dir,
                ROOT,
                FileMode::RWXU,
                FileType::Directory,
            )
            .unwrap()
            .unwrap();
        }
        fs::mount_in_mem(&parent, "/shared", ROOT).unwrap().unwrap();
        child
            .create_namespaces(CreateNamespacesRequest {
                process_id: child.id(),
                children_pid_namespace: Some(PidNamespaceOptions::default()),
                copy_mount_view: true,
                ..Default::default()
            })
            .unwrap();
        assert!(!Arc::ptr_eq(
            &child.children_namespace(),
            child.pid_namespace()
        ));
        fs::mount_in_mem(&child, "/private", ROOT).unwrap().unwrap();
        fs::create_node(
            &child,
            None,
            "/private/child",
            ROOT,
            FileMode::RWXU,
            FileType::Directory,
        )
        .unwrap()
        .unwrap();
        fs::create_node(
            &parent,
            None,
            "/shared/parent",
            ROOT,
            FileMode::RWXU,
            FileType::Directory,
        )
        .unwrap()
        .unwrap();
        // The copy keeps the earlier mount shared, and the later one only in the child's view.
        assert!(
            fs::path_status(&child, None, "/shared/parent", ROOT, true)
                .unwrap()
                .is_ok()
        );
        assert_eq!(
            fs::path_status(&parent, None, "/private/child", ROOT, true)
                .unwrap()
                .err(),
            Some(FileError::NoSuchFileOrDirectory)
        );
    }

    #[test]
    fn exited_child_remains_until_its_exit_is_collected() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .with_limits(BrokerCoreLimits::DEFAULT.with_process_limit(2))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let (signals, sink) = open_signals(&root);
        let child = child_of(&root);
        let child_id = child.id();
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::WouldBlock)
        );
        assert_eq!(root.check_readiness(signals), Ok(ReadinessFlags::default()));
        child.complete_start().unwrap();
        let (read, write) = crate::pipe::create(&root, 1, 1, FileOpenFlags::NONE).unwrap();
        root.duplicate_object_reference_to(write, &child, ObjectRights::WRITE)
            .unwrap();
        root.close_object_reference(write).unwrap();

        child.retire(true);
        child.complete_exit(EXITED, CpuTime::default()).unwrap();
        child.complete_exit(SIGNALED, CpuTime::default()).unwrap();
        drop(child);

        assert_eq!(
            *sink.republished.lock().unwrap(),
            [(signals, ReadinessFlags::READ)]
        );
        assert_eq!(
            crate::signal::take(&root, signals),
            Ok(SignalEvent::ChildExited(ChildExit {
                process_id: child_id,
                exit_status: EXITED,
                cpu_time: CpuTime::default(),
                children_cpu_time: CpuTime::default(),
            }))
        );
        assert!(
            root.check_readiness(read)
                .unwrap()
                .contains(ReadinessFlags::CLOSED)
        );
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 1);
        assert!(broker.pid_namespace.is_registered(child_id));
        assert!(matches!(
            broker.create_process(CallerCredential::Unauthenticated),
            Err(BrokerError::ResourceExhausted)
        ));
        assert_eq!(
            root.process_info(child_id).map(|info| info.parent),
            Ok(Some(root.id()))
        );

        assert_eq!(
            root.collect_child_exit(ChildSelector::Process(child_id)),
            Ok(ChildExit {
                process_id: child_id,
                exit_status: EXITED,
                cpu_time: CpuTime::default(),
                children_cpu_time: CpuTime::default(),
            })
        );

        assert!(!broker.pid_namespace.is_registered(child_id));
        assert_eq!(root.process_info(child_id), Err(BrokerError::UnknownObject));
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::UnknownObject)
        );
        assert!(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .is_ok()
        );
    }

    #[test]
    fn collection_selects_the_oldest_exited_matching_child() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let first = child_of(&root);
        let second = child_of(&root);
        let third = child_of(&root);
        let pending = child_of(&root);
        crate::process_group::set(&root, third.id(), third.id().into()).unwrap();
        let other = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let collect = |selector| root.collect_child_exit(selector);

        // A child that has not started counts as live.
        assert_eq!(collect(ChildSelector::Any), Err(BrokerError::WouldBlock));
        run_to_exit(&third, SIGNALED);
        run_to_exit(&second, EXITED);
        run_to_exit(&first, EXITED);
        assert_eq!(
            collect(ChildSelector::Process(other.id())),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            collect(ChildSelector::ProcessGroup(other.id().into())),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            collect(ChildSelector::ProcessGroup(third.id().into())),
            Ok(child_exit(&third, SIGNALED))
        );
        assert_eq!(
            collect(ChildSelector::ProcessGroup(third.id().into())),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            collect(ChildSelector::Process(second.id())),
            Ok(child_exit(&second, EXITED))
        );
        assert_eq!(
            collect(ChildSelector::ProcessGroup(root.id().into())),
            Ok(child_exit(&first, EXITED))
        );
        assert_eq!(
            collect(ChildSelector::Process(pending.id())),
            Err(BrokerError::WouldBlock)
        );
        assert_eq!(collect(ChildSelector::Any), Err(BrokerError::WouldBlock));

        // Only a running process collects exits.
        assert_eq!(
            pending.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::PeerClosed)
        );
        run_to_exit(&pending, EXITED);
        assert_eq!(
            collect(ChildSelector::Any),
            Ok(child_exit(&pending, EXITED))
        );
        assert_eq!(collect(ChildSelector::Any), Err(BrokerError::UnknownObject));
    }

    #[test]
    fn orphans_move_to_the_nearest_adopting_ancestor() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let adopter = child_of(&root);
        adopter.complete_start().unwrap();
        let middle = child_of(&adopter);
        middle.complete_start().unwrap();
        let exiting = child_of(&middle);
        exiting.complete_start().unwrap();
        let running = child_of(&exiting);
        running.complete_start().unwrap();
        let exited_child = child_of(&exiting);
        run_to_exit(&exited_child, SIGNALED);
        root.set_orphan_adoption(true).unwrap();
        adopter.set_orphan_adoption(true).unwrap();
        let (signals, _) = open_signals(&adopter);

        run_to_exit(&exiting, EXITED);

        // The adopter learns of the adopted child's exit, and collects it
        // after its own children's.
        assert_eq!(parent_id(&running), Some(adopter.id()));
        assert_eq!(parent_id(&exited_child), Some(adopter.id()));
        assert_eq!(
            crate::signal::take(&adopter, signals),
            Ok(child_exited(&exited_child, SIGNALED))
        );
        assert_eq!(
            middle.collect_child_exit(ChildSelector::Any),
            Ok(child_exit(&exiting, EXITED))
        );
        assert_eq!(
            adopter.collect_child_exit(ChildSelector::Any),
            Ok(child_exit(&exited_child, SIGNALED))
        );
        assert_eq!(
            adopter.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::WouldBlock)
        );
        let info = root.process_info(running.id()).unwrap();
        assert_eq!(info.creator, Some(exiting.id()));
        assert_eq!(info.parent, Some(adopter.id()));

        // Once the adopter exits, the next adopting ancestor adopts.
        run_to_exit(&adopter, EXITED);
        assert_eq!(parent_id(&running), Some(root.id()));
        assert_eq!(parent_id(&middle), Some(root.id()));
        run_to_exit(&running, EXITED);
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Ok(child_exit(&adopter, EXITED))
        );
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Ok(child_exit(&running, EXITED))
        );
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::WouldBlock)
        );
    }

    #[test]
    fn orphans_skip_exiting_adopters() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let adopter = child_of(&root);
        adopter.complete_start().unwrap();
        let middle = child_of(&adopter);
        middle.complete_start().unwrap();
        let exiting = child_of(&middle);
        exiting.complete_start().unwrap();
        let running = child_of(&exiting);
        running.complete_start().unwrap();
        let exited_child = child_of(&exiting);
        run_to_exit(&exited_child, SIGNALED);
        adopter.set_orphan_adoption(true).unwrap();
        middle.set_orphan_adoption(true).unwrap();
        middle.set_child_exit_retention(false).unwrap();
        let (signals, _) = open_signals(&adopter);
        // Another caller has claimed the middle process's exit.
        middle.state.lock().status = ProcessStatus::Exiting;

        run_to_exit(&exiting, EXITED);

        // The exiting middle process would have discarded the exit at once.
        assert_eq!(parent_id(&running), Some(adopter.id()));
        assert_eq!(parent_id(&exited_child), Some(adopter.id()));
        assert_eq!(
            crate::signal::take(&adopter, signals),
            Ok(child_exited(&exited_child, SIGNALED))
        );
        assert_eq!(
            adopter.collect_child_exit(ChildSelector::Any),
            Ok(child_exit(&exited_child, SIGNALED))
        );
    }

    #[test]
    fn orphans_without_an_adopter_are_discarded_when_they_exit() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let exited_child = child_of(&root);
        let exited_child_id = exited_child.id();
        run_to_exit(&exited_child, EXITED);
        drop(exited_child);
        let running = child_of(&root);
        let running_id = running.id();
        running.complete_start().unwrap();

        root.handle_owner_death();
        root.complete_exit(EXITED, CpuTime::default()).unwrap();

        // The exited root and its exited child no longer exist.
        assert!(!broker.pid_namespace.is_registered(exited_child_id));
        assert_eq!(
            running.process_info(root.id()),
            Err(BrokerError::UnknownObject)
        );
        let info = running.process_info(running_id).unwrap();
        assert_eq!(info.creator, Some(root.id()));
        assert_eq!(info.parent, None);
        running.retire(true);
        running.complete_exit(EXITED, CpuTime::default()).unwrap();
        drop(running);
        assert!(!broker.pid_namespace.is_registered(running_id));
    }

    /// Returns the event of signal 10 sent to a process from `sender`.
    fn signal_from(sender: ProcessId) -> SignalEvent {
        SignalEvent::Signal(PendingSignal {
            thread: None,
            signal: 10,
            sender,
        })
    }

    #[test]
    fn parent_exit_signal_follows_the_move() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        // The root doesn't adopt orphans, so the parent's children are left
        // without a parent, like the children of a host namespace's root.
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let parent = child_of(&root);
        parent.complete_start().unwrap();
        let nested_namespace = PidNamespace::new_child(
            parent.pid_namespace(),
            &parent,
            PidNamespaceOptions::default(),
        )
        .unwrap();
        let child = child_of(&parent);
        let nested_child = parent.create_test_child(&nested_namespace, false).unwrap();
        let signals = [&child, &nested_child].map(|process| {
            process.complete_start().unwrap();
            open_signals(process).0
        });
        for process in [&child, &nested_child] {
            process.set_parent_exit_signal(process.id(), 10).unwrap();
        }

        run_to_exit(&parent, EXITED);

        // The children got the signal from the parent, or from 0 in a
        // namespace that doesn't see it, and keep their settings.
        for process in [&child, &nested_child] {
            assert_eq!(parent_id(process), None);
        }
        assert_eq!(
            crate::signal::take(&child, signals[0]),
            Ok(signal_from(parent.id()))
        );
        assert_eq!(
            crate::signal::take(&nested_child, signals[1]),
            Ok(signal_from(ProcessId(0)))
        );
        assert_eq!(child.get_parent_exit_signal(child.id()), Ok(10));
    }

    #[test]
    fn parent_exit_signal_reaches_a_starting_sibling() {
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
        let creator = child_of(&parent);
        creator.complete_start().unwrap();
        let sibling_id = creator
            .allocate_child_process(AllocateChildRequest {
                sibling: true,
                ..AllocateChildRequest::new(creator.initial_thread_id())
            })
            .unwrap()
            .process_id;
        creator.set_parent_exit_signal(sibling_id, 10).unwrap();

        // The parent's exit moves the sibling while it is still starting.
        run_to_exit(&parent, EXITED);
        let sibling = creator.take_child_process(sibling_id).unwrap();
        assert_eq!(parent_id(&sibling), None);
        sibling.complete_start().unwrap();

        let (signals, _) = open_signals(&sibling);
        assert_eq!(
            crate::signal::take(&sibling, signals),
            Ok(signal_from(parent.id()))
        );
    }

    #[test]
    fn parent_exit_signal_skips_an_ending_namespace() {
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let first_id = root
            .allocate_child_process(AllocateChildRequest {
                new_pid_namespace: Some(PidNamespaceOptions::new(true, true)),
                ..AllocateChildRequest::new(root.initial_thread_id())
            })
            .unwrap()
            .process_id;
        let first = root.take_child_process(first_id).unwrap();
        first.complete_start().unwrap();
        let child = child_of(&first);
        child.complete_start().unwrap();
        let (signals, _) = open_signals(&child);
        child.set_parent_exit_signal(child.id(), 10).unwrap();

        run_to_exit(&first, EXITED);

        // The child has no adopter and shuts down with the namespace instead.
        assert_eq!(parent_id(&child), None);
        assert!(child.shutdown_was_expected());
        assert_eq!(
            crate::signal::take(&child, signals),
            Err(BrokerError::WouldBlock)
        );
    }

    #[test]
    fn parent_exit_signal_is_set_only_for_the_caller_or_its_pending_child() {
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
        let parent_id = parent.id();
        parent
            .set_parent_exit_signal(parent_id, MAX_SIGNAL)
            .unwrap();
        assert_eq!(
            parent.set_parent_exit_signal(parent_id, MAX_SIGNAL + 1),
            Err(BrokerError::UnsupportedOperation)
        );
        assert_eq!(parent.get_parent_exit_signal(parent_id), Ok(MAX_SIGNAL));

        // A new process has none.
        let child_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        assert_eq!(parent.get_parent_exit_signal(child_id), Ok(0));

        // Once started, only the child reaches its setting.
        let child = parent.take_child_process(child_id).unwrap();
        child.complete_start().unwrap();
        assert_eq!(
            parent.set_parent_exit_signal(child_id, 1),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            child.get_parent_exit_signal(parent_id),
            Err(BrokerError::UnknownObject)
        );
    }

    #[test]
    fn exit_in_progress_is_neither_observable_nor_repeated() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let (signals, sink) = open_signals(&root);
        let child = child_of(&root);
        child.complete_start().unwrap();
        let (read, write) = crate::pipe::create(&root, 1, 1, FileOpenFlags::NONE).unwrap();
        root.duplicate_object_reference_to(write, &child, ObjectRights::WRITE)
            .unwrap();
        root.close_object_reference(write).unwrap();
        // Another caller has claimed the exit and is still releasing resources.
        child.state.lock().status = ProcessStatus::Exiting;

        child.complete_exit(EXITED, CpuTime::default()).unwrap();

        assert_eq!(child.state.lock().status, ProcessStatus::Exiting);
        assert!(
            !root
                .check_readiness(read)
                .unwrap()
                .contains(ReadinessFlags::CLOSED)
        );
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::WouldBlock)
        );
        assert_eq!(root.check_readiness(signals), Ok(ReadinessFlags::default()));
        assert!(sink.republished.lock().unwrap().is_empty());
    }

    #[test]
    fn reported_exit_status_replaces_runner_status() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let child = child_of(&root);
        assert_eq!(
            child.report_exit_status(SIGNALED),
            Err(BrokerError::PeerClosed)
        );
        child.complete_start().unwrap();

        child.report_exit_status(SIGNALED).unwrap();
        child.retire(true);
        child.complete_exit(EXITED, CpuTime::default()).unwrap();

        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Ok(child_exit(&child, SIGNALED))
        );
    }

    #[test]
    fn collected_exits_accumulate_cpu_time_up_the_tree() {
        let cpu_time = |user, system| CpuTime {
            user: core::time::Duration::from_millis(user),
            system: core::time::Duration::from_millis(system),
        };
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let child = child_of(&root);
        child.complete_start().unwrap();
        let grandchild = child_of(&child);
        let discarded = child_of(&child);
        for process in [&grandchild, &discarded] {
            process.complete_start().unwrap();
            process.retire(true);
        }

        grandchild.complete_exit(EXITED, cpu_time(1, 2)).unwrap();
        assert_eq!(
            child.collect_child_exit(ChildSelector::Any),
            Ok(ChildExit {
                process_id: grandchild.id(),
                exit_status: EXITED,
                cpu_time: cpu_time(1, 2),
                children_cpu_time: CpuTime::default(),
            })
        );
        // A discarded exit is not counted.
        child.set_child_exit_retention(false).unwrap();
        discarded.complete_exit(EXITED, cpu_time(100, 100)).unwrap();
        assert_eq!(child.children_cpu_time(), Ok(cpu_time(1, 2)));
        child.retire(true);
        child.complete_exit(EXITED, cpu_time(10, 20)).unwrap();

        assert_eq!(child.children_cpu_time(), Err(BrokerError::PeerClosed));
        let exit = ChildExit {
            process_id: child.id(),
            exit_status: EXITED,
            cpu_time: cpu_time(10, 20),
            children_cpu_time: cpu_time(1, 2),
        };
        assert_eq!(root.try_wait_child(ChildSelector::Any, Peek), Ok(exit));
        assert_eq!(root.children_cpu_time(), Ok(CpuTime::default()));
        assert_eq!(root.collect_child_exit(ChildSelector::Any), Ok(exit));
        assert_eq!(root.children_cpu_time(), Ok(cpu_time(11, 22)));
    }

    #[test]
    fn a_released_exit_is_reported_once_published_with_its_cpu_time() {
        let used = CpuTime {
            user: core::time::Duration::from_millis(3),
            system: core::time::Duration::from_millis(4),
        };
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let child = child_of(&root);
        child.complete_start().unwrap();
        child.retire(true);

        let released = child.release_exit(EXITED).unwrap().unwrap();
        let none = root.collect_child_exit(ChildSelector::Any);
        assert!(none.is_err(), "{none:?}");
        child.publish_exit(released, used).unwrap();
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Ok(ChildExit {
                process_id: child.id(),
                exit_status: EXITED,
                cpu_time: used,
                children_cpu_time: CpuTime::default(),
            })
        );
    }

    #[test]
    fn children_apply_exit_retention_setting_when_they_terminate() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let (signals, sink) = open_signals(&root);
        let retained = child_of(&root);
        let discarded = child_of(&root);
        let failed = child_of(&root);
        assert_eq!(
            retained.set_child_exit_retention(false),
            Err(BrokerError::PeerClosed)
        );

        run_to_exit(&retained, EXITED);
        root.set_child_exit_retention(false).unwrap();
        run_to_exit(&discarded, SIGNALED);
        assert_eq!(
            failed.fail_start(BrokerError::PeerClosed, false, true),
            Err(BrokerError::PeerClosed)
        );

        // Both exits are notified, coalescing into the first, but only the
        // one before retention was disabled is kept. A failed child is
        // removed.
        assert_eq!(
            *sink.republished.lock().unwrap(),
            [
                (signals, ReadinessFlags::READ),
                (signals, ReadinessFlags::READ)
            ]
        );
        assert_eq!(
            crate::signal::take(&root, signals),
            Ok(child_exited(&retained, EXITED))
        );
        assert_eq!(
            crate::signal::take(&root, signals),
            Ok(SignalEvent::ChildRemoved)
        );
        assert_eq!(
            crate::signal::take(&root, signals),
            Err(BrokerError::WouldBlock)
        );
        for child in [&discarded, &failed] {
            assert_eq!(
                root.process_info(child.id()),
                Err(BrokerError::UnknownObject)
            );
        }
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Ok(child_exit(&retained, EXITED))
        );
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::UnknownObject)
        );
    }

    #[test]
    fn startup_failure_is_not_published_as_process_exit() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let (signals, sink) = open_signals(&root);
        let child = child_of(&root);
        let child_id = child.id();

        assert_eq!(
            child.fail_start(BrokerError::PeerClosed, false, false),
            Err(BrokerError::PeerClosed)
        );
        assert_eq!(
            child.complete_exit(EXITED, CpuTime::default()),
            Err(BrokerError::PeerClosed)
        );
        assert_eq!(
            child.state.lock().status,
            ProcessStatus::Failed(BrokerError::PeerClosed)
        );
        // The parent learns the child is gone, but not that it exited.
        assert_eq!(sink.republished.lock().unwrap().len(), 1);
        assert_eq!(
            crate::signal::take(&root, signals),
            Ok(SignalEvent::ChildRemoved)
        );
        assert_eq!(
            crate::signal::take(&root, signals),
            Err(BrokerError::WouldBlock)
        );
        assert_eq!(
            root.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(root.process_info(child_id), Err(BrokerError::UnknownObject));
        child.retire(true);
        drop(child);

        assert!(!broker.pid_namespace.is_registered(child_id));
    }

    #[test]
    fn child_process_allocation_is_policy_gated() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        assert_eq!(
            parent.allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id())),
            Err(BrokerError::PolicyDenied)
        );
    }

    #[test]
    fn child_process_allocation_allows_pending_children_up_to_the_limit() {
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_limits(
            BrokerCoreLimits::DEFAULT
                .with_process_limit(4)
                .with_pending_child_limit(2),
        )
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        let first = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap();
        let second = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap();
        assert_ne!(first.process_id, second.process_id);
        assert_eq!(
            parent.allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id())),
            Err(BrokerError::WouldBlock)
        );
        assert_eq!(parent.references.lock().handles, []);
        assert!(matches!(
            parent.take_child_process(parent.id()),
            Err(BrokerError::UnknownObject)
        ));

        // Taking the earlier child must leave the later one selectable.
        for identity in [first, second] {
            let child = parent.take_child_process(identity.process_id).unwrap();
            assert_eq!(child.id(), identity.process_id);
            assert_eq!(child.initial_thread_id(), identity.initial_thread_id);
            assert_eq!(parent_id(&child), Some(parent.id()));
            assert_eq!(child.startup_result(), None);
            child.complete_start().unwrap();
            assert!(child.is_running());
        }
        assert!(matches!(
            parent.take_child_process(first.process_id),
            Err(BrokerError::UnknownObject)
        ));
        // Started children no longer count against the pending limit.
        parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap();
    }

    #[test]
    fn resource_limits_are_inherited_and_hard_limits_only_lowered() {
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
        let parent_id = parent.id();
        for (resource, default) in [
            (ResourceKind::CpuTime, ResourceLimit::UNLIMITED),
            (ResourceKind::Tasks, ResourceLimit::UNLIMITED),
            (
                ResourceKind::OpenFiles,
                ResourceLimit::new(1024, 4096).unwrap(),
            ),
        ] {
            assert_eq!(parent.get_resource_limit(parent_id, resource), Ok(default));
        }
        let limit = ResourceLimit::new(2, 5).unwrap();
        assert_eq!(
            parent.set_resource_limit(parent_id, ResourceKind::Tasks, limit),
            Ok(ResourceLimit::UNLIMITED)
        );
        assert_eq!(
            parent.set_resource_limit(
                parent_id,
                ResourceKind::Tasks,
                ResourceLimit::new(2, 6).unwrap()
            ),
            Err(BrokerError::PolicyDenied)
        );
        let raised_soft = ResourceLimit::new(5, 5).unwrap();
        assert_eq!(
            parent.set_resource_limit(parent_id, ResourceKind::Tasks, raised_soft),
            Ok(limit)
        );

        // A pending child starts with its creator's limits, which its creator
        // can change separately from its own.
        let child_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        assert_eq!(
            parent.get_resource_limit(child_id, ResourceKind::Tasks),
            Ok(raised_soft)
        );
        let child_limit = ResourceLimit::new(1, 1).unwrap();
        assert_eq!(
            parent.set_resource_limit(child_id, ResourceKind::CpuTime, child_limit),
            Ok(ResourceLimit::UNLIMITED)
        );
        assert_eq!(
            parent.get_resource_limit(parent_id, ResourceKind::CpuTime),
            Ok(ResourceLimit::UNLIMITED)
        );
        assert_eq!(
            parent.get_resource_limit(ProcessId(child_id.0 + 1), ResourceKind::CpuTime),
            Err(BrokerError::UnknownObject)
        );

        // Once started, only the child reaches its limits.
        let child = parent.take_child_process(child_id).unwrap();
        child.complete_start().unwrap();
        assert_eq!(
            parent.get_resource_limit(child_id, ResourceKind::CpuTime),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            child.get_resource_limit(parent_id, ResourceKind::CpuTime),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            child.get_resource_limit(child_id, ResourceKind::CpuTime),
            Ok(child_limit)
        );
    }

    fn host_name(bytes: &[u8]) -> HostName {
        HostName::new(bytes).unwrap()
    }

    #[test]
    fn failed_pid_namespace_reservation_keeps_other_namespaces_shared() {
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_limits(BrokerCoreLimits {
            max_pid_namespaces_per_process: 0,
            ..BrokerCoreLimits::DEFAULT
        })
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let child_id = root
            .allocate_child_process(AllocateChildRequest::new(root.initial_thread_id()))
            .unwrap()
            .process_id;
        assert_eq!(
            root.create_namespaces(CreateNamespacesRequest {
                process_id: root.id(),
                children_pid_namespace: Some(PidNamespaceOptions::default()),
                new_segment_namespace: true,
                copy_host_names: true,
                ..Default::default()
            }),
            Err(BrokerError::ResourceExhausted),
        );
        root.set_host_name(root.id(), HostNameKind::Host, host_name(b"still shared"))
            .unwrap();
        assert_eq!(
            root.get_host_names(child_id).unwrap().host,
            host_name(b"still shared"),
        );
        assert!(Arc::ptr_eq(
            &root.children_namespace(),
            root.pid_namespace()
        ));
        let child = root.take_child_process(child_id).unwrap();
        assert!(
            root.segments
                .lock()
                .shares_namespace_with(&child.segments.lock())
        );
        // Without the PID namespace, the same request succeeds.
        root.create_namespaces(CreateNamespacesRequest {
            process_id: root.id(),
            new_segment_namespace: true,
            copy_host_names: true,
            ..Default::default()
        })
        .unwrap();
        assert!(
            !root
                .segments
                .lock()
                .shares_namespace_with(&child.segments.lock())
        );
    }

    #[test]
    fn host_names_come_from_the_creator() {
        let root_names = HostNames {
            host: host_name(b"root"),
            domain: host_name(b"example"),
        };
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_host_names(root_names.clone())
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let root_id = root.id();
        assert_eq!(root.get_host_names(root_id), Ok(root_names.clone()));

        // A pending child shares its creator's names until it takes a copy.
        let child_id = root
            .allocate_child_process(AllocateChildRequest::new(root.initial_thread_id()))
            .unwrap()
            .process_id;
        assert_eq!(root.get_host_names(child_id), Ok(root_names));
        root.set_host_name(child_id, HostNameKind::Host, host_name(b"shared"))
            .unwrap();
        assert_eq!(
            root.get_host_names(root_id).unwrap().host,
            host_name(b"shared")
        );
        root.create_namespaces(CreateNamespacesRequest {
            process_id: child_id,
            copy_host_names: true,
            ..Default::default()
        })
        .unwrap();
        root.set_host_name(child_id, HostNameKind::Host, host_name(b"child"))
            .unwrap();
        assert_eq!(
            root.get_host_names(root_id).unwrap().host,
            host_name(b"shared")
        );
        assert_eq!(
            root.get_host_names(child_id).unwrap().host,
            host_name(b"child")
        );

        // A sibling shares its creator's names, not its parent's.
        let child = root.take_child_process(child_id).unwrap();
        child.complete_start().unwrap();
        let sibling_id = child
            .allocate_child_process(AllocateChildRequest {
                sibling: true,
                ..AllocateChildRequest::new(child.initial_thread_id())
            })
            .unwrap()
            .process_id;
        child
            .set_host_name(sibling_id, HostNameKind::Domain, host_name(b"sibling"))
            .unwrap();
        let child_names = child.get_host_names(child.id()).unwrap();
        assert_eq!(child_names.host, host_name(b"child"));
        assert_eq!(child_names.domain, host_name(b"sibling"));
        assert_eq!(
            root.get_host_names(root_id).unwrap().domain,
            host_name(b"example")
        );
    }

    #[test]
    fn task_limit_bounds_thread_and_child_creation() {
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
        let parent_id = parent.id();
        let hard = ResourceLimit::UNLIMITED.hard();
        parent
            .set_resource_limit(
                parent_id,
                ResourceKind::Tasks,
                ResourceLimit::new(2, hard).unwrap(),
            )
            .unwrap();
        let thread = parent.create_thread(parent.initial_thread_id()).unwrap();
        assert_eq!(
            parent.create_thread(parent.initial_thread_id()),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(
            parent
                .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
                .err(),
            Some(BrokerError::ResourceExhausted)
        );

        parent.exit_thread(thread).unwrap();
        let child_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        assert_eq!(
            parent.create_thread(parent.initial_thread_id()),
            Err(BrokerError::ResourceExhausted)
        );
        parent.cancel_child_process(child_id).unwrap();
        parent
            .set_resource_limit(parent_id, ResourceKind::Tasks, ResourceLimit::UNLIMITED)
            .unwrap();
        parent.create_thread(parent.initial_thread_id()).unwrap();
        parent.create_thread(parent.initial_thread_id()).unwrap();
    }

    #[test]
    fn resource_limit_enforcement_follows_limits_until_retirement() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let process_id = process.id();
        let cpu_limit = ResourceLimit::new(3, 4).unwrap();
        process
            .set_resource_limit(process_id, ResourceKind::CpuTime, cpu_limit)
            .unwrap();
        let enforced = Arc::new(spin::Mutex::new(Vec::new()));
        process.enforce_resource_limits({
            let enforced = Arc::clone(&enforced);
            Arc::new(move |resource, limit| enforced.lock().push((resource, limit)))
        });
        {
            let initial = enforced.lock();
            let expected = [
                (ResourceKind::CpuTime, cpu_limit),
                (ResourceKind::Tasks, ResourceLimit::UNLIMITED),
                (
                    ResourceKind::OpenFiles,
                    ResourceKind::OpenFiles.default_limit(),
                ),
                (ResourceKind::FileSize, ResourceLimit::UNLIMITED),
            ];
            for pair in initial.iter() {
                assert!(expected.contains(pair), "unexpected initial limit {pair:?}");
            }
            for pair in expected {
                assert!(initial.contains(&pair), "missing initial limit {pair:?}");
            }
        }

        enforced.lock().clear();
        let task_limit = ResourceLimit::new(5, 6).unwrap();
        process
            .set_resource_limit(process_id, ResourceKind::Tasks, task_limit)
            .unwrap();
        let raised_soft = ResourceLimit::new(6, 6).unwrap();
        assert_eq!(
            process.set_resource_limit(process_id, ResourceKind::Tasks, raised_soft),
            Ok(task_limit)
        );
        assert_eq!(
            process.set_resource_limit(process_id, ResourceKind::Tasks, ResourceLimit::UNLIMITED),
            Err(BrokerError::PolicyDenied)
        );
        assert_eq!(
            *enforced.lock(),
            [
                (ResourceKind::Tasks, task_limit),
                (ResourceKind::Tasks, raised_soft),
            ]
        );

        enforced.lock().clear();
        process.retire(true);
        process
            .set_resource_limit(
                process_id,
                ResourceKind::CpuTime,
                ResourceLimit::new(1, 1).unwrap(),
            )
            .unwrap();
        assert!(enforced.lock().is_empty());
    }

    #[test]
    fn cancelled_child_process_vanishes() {
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_limits(BrokerCoreLimits::DEFAULT.with_pending_child_limit(1))
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        let (signals, _) = open_signals(&parent);
        let process_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        let child = parent.with_pending_child(process_id, Arc::clone).unwrap();
        assert_eq!(
            parent
                .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
                .map(|_| ()),
            Err(BrokerError::WouldBlock)
        );
        assert_eq!(
            parent.cancel_child_process(ProcessId(process_id.0 + 1)),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            parent.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::WouldBlock)
        );

        parent.cancel_child_process(process_id).unwrap();

        // A parent that found the child live while collecting learns it is
        // gone.
        assert_eq!(
            crate::signal::take(&parent, signals),
            Ok(SignalEvent::ChildRemoved)
        );
        assert_eq!(child.startup_result(), Some(Err(BrokerError::PeerClosed)));
        assert_eq!(
            parent.process_info(process_id),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            parent.collect_child_exit(ChildSelector::Any),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            parent.cancel_child_process(process_id),
            Err(BrokerError::UnknownObject)
        );
        drop(child);
        assert!(!broker.pid_namespace.is_registered(process_id));
        // The pending slot is free again.
        parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap();
    }

    #[test]
    fn detached_pending_child_is_discarded_once_its_last_call_ends() {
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
        let creator = parent.create_thread(parent.initial_thread_id()).unwrap();
        let allocate = || {
            parent
                .allocate_child_process(AllocateChildRequest::new(creator))
                .unwrap()
                .process_id
        };
        let process_id = allocate();
        let idle_id = allocate();
        let child = parent.with_pending_child(process_id, Arc::clone).unwrap();
        let idle = parent.with_pending_child(idle_id, Arc::clone).unwrap();

        parent
            .with_fd_target(IoTarget::PendingChild(process_id), |_| {
                parent
                    .with_fd_target(IoTarget::PendingChild(process_id), |_| {
                        parent.exit_thread(creator).unwrap();
                        Ok::<_, BrokerError>(())
                    })
                    .unwrap();
                // The outer call keeps the child pending, though no pending-child request
                // reaches it, while its idle sibling is discarded.
                assert_eq!(child.startup_result(), None);
                assert!(child.is_pending());
                assert_eq!(idle.startup_result(), Some(Err(BrokerError::PeerClosed)));
                assert!(idle.is_released());
                assert_eq!(
                    parent.take_child_process(process_id).err(),
                    Some(BrokerError::UnknownObject)
                );
                assert_eq!(
                    parent.with_fd_target(IoTarget::PendingChild(process_id), |_| Ok::<
                        _,
                        BrokerError,
                    >(
                        ()
                    )),
                    Err(BrokerError::UnknownObject)
                );
                Ok::<_, BrokerError>(())
            })
            .unwrap();

        assert_eq!(child.startup_result(), Some(Err(BrokerError::PeerClosed)));
        assert!(child.is_released());
        assert!(parent.state.lock().pending_children.is_empty());
        drop(child);
        assert!(
            !broker
                .pid_namespace
                .id_allocator
                .lock()
                .is_allocated(process_id.0)
        );
    }

    #[test]
    fn owner_death_fails_and_retires_pending_child_processes() {
        use crate::fs::{composer::Composer, in_mem::InMem, resolver::Resolver};
        let fs = Composer::<TestPlatform>::builder()
            .mount("/", InMem::<TestPlatform>::new)
            .build()
            .unwrap();
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_file_service(Arc::new(Resolver::<TestPlatform, _>::new(fs)))
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        let process_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        parent
            .create_namespaces(CreateNamespacesRequest {
                process_id,
                copy_mount_view: true,
                ..Default::default()
            })
            .unwrap();
        let child = broker.pid_namespace.registered_process(process_id).unwrap();

        let fs = Arc::downgrade(&child.file_service().unwrap());
        let second_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        let second = broker.pid_namespace.registered_process(second_id).unwrap();
        parent.handle_owner_death();

        assert!(fs.upgrade().is_none());
        for child in [&child, &second] {
            assert_eq!(child.startup_result(), Some(Err(BrokerError::PeerClosed)));
            assert!(child.is_released());
        }
        assert!(parent.tree_node.lock().children.is_empty());
        for process_id in [process_id, second_id] {
            assert!(matches!(
                parent.take_child_process(process_id),
                Err(BrokerError::PeerClosed)
            ));
        }
        drop((child, second));
        for process_id in [process_id, second_id] {
            assert!(
                !broker
                    .pid_namespace
                    .id_allocator
                    .lock()
                    .is_allocated(process_id.0)
            );
        }
    }

    #[test]
    fn pending_child_exit_leaves_collectable_exit_without_starting() {
        let lifecycle = Arc::new(TestProcessLifecycleSink::default());
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_process_lifecycle_sink(lifecycle.clone())
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        let (signals, sink) = open_signals(&parent);
        let process_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        let changes = lifecycle.changes.load(Ordering::Relaxed);
        let threads = broker.core.active_thread_count.load(Ordering::Relaxed);

        assert_eq!(parent.exit_child_process(process_id, EXITED), Ok(()));

        let exit = ChildExit {
            process_id,
            exit_status: EXITED,
            cpu_time: CpuTime::default(),
            children_cpu_time: CpuTime::default(),
        };
        assert_eq!(
            crate::signal::take(&parent, signals),
            Ok(SignalEvent::ChildExited(exit))
        );
        assert_eq!(lifecycle.changes.load(Ordering::Relaxed), changes + 1);
        assert_eq!(
            *sink.republished.lock().unwrap(),
            [(signals, ReadinessFlags::READ)]
        );
        assert_eq!(
            broker.core.active_thread_count.load(Ordering::Relaxed),
            threads - 1
        );
        assert_eq!(
            parent.exit_child_process(process_id, SIGNALED),
            Err(BrokerError::UnknownObject)
        );

        // The exited child stays until its exit is collected.
        assert!(broker.pid_namespace.is_registered(process_id));
        assert_eq!(parent.collect_child_exit(ChildSelector::Any), Ok(exit));
        assert!(!broker.pid_namespace.is_registered(process_id));
    }

    #[test]
    fn pending_child_connection_is_replaced_taken_or_dropped_with_child() {
        struct Connection(u32, Arc<AtomicUsize>);

        impl Drop for Connection {
            fn drop(&mut self) {
                self.1.fetch_add(1, Ordering::Relaxed);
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
        let dropped = Arc::new(AtomicUsize::new(0));
        let connect = |process_id, tag| {
            parent.attach_child_connection(process_id, || {
                Ok::<_, BrokerError>((Connection(tag, Arc::clone(&dropped)), tag))
            })
        };

        let process_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        assert_eq!(
            connect(ProcessId(process_id.0 + 1), 1),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            parent.attach_child_connection(process_id, || Err::<(Connection, ()), _>(
                BrokerError::ResourceExhausted
            )),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(connect(process_id, 2), Ok(2));
        assert_eq!(dropped.load(Ordering::Relaxed), 0);
        assert_eq!(connect(process_id, 3), Ok(3));
        assert_eq!(
            dropped.load(Ordering::Relaxed),
            1,
            "the replaced connection"
        );
        // A connection of another type is never taken, and its child stays pending.
        assert!(matches!(
            parent.take_child_process_with_connection::<u32>(process_id),
            Err(BrokerError::Internal)
        ));
        let (child, connection) = parent
            .take_child_process_with_connection::<Connection>(process_id)
            .unwrap();
        let connection = connection.unwrap();
        assert_eq!(connection.0, 3);
        drop(connection);
        child.complete_start().unwrap();

        // A child cancelled or started without its connection drops it.
        for cancel in [true, false] {
            let process_id = parent
                .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
                .unwrap()
                .process_id;
            connect(process_id, 4).unwrap();
            let before = dropped.load(Ordering::Relaxed);
            if cancel {
                parent.cancel_child_process(process_id).unwrap();
            } else {
                parent
                    .take_child_process_with_image(process_id)
                    .unwrap()
                    .0
                    .complete_start()
                    .unwrap();
            }
            assert_eq!(dropped.load(Ordering::Relaxed), before + 1);
            assert_eq!(connect(process_id, 5), Err(BrokerError::UnknownObject));
        }
    }

    #[test]
    fn pending_child_memory_image_is_created_once_and_taken_with_child() {
        type Writes = Arc<std::sync::Mutex<Vec<(u64, Vec<u8>)>>>;
        struct TestImage(Writes);

        impl ProcessImage for TestImage {
            fn write(&mut self, offset: u64, data: &[u8]) -> Result<()> {
                self.0.lock().unwrap().push((offset, data.to_vec()));
                Ok(())
            }

            fn as_any(&self) -> &dyn Any {
                self
            }
        }

        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_limits(BrokerCoreLimits::DEFAULT.with_child_image_size_limits(8, 8))
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        let process_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let created = AtomicUsize::new(0);
        let create = |capacity| {
            assert_eq!(capacity, 8);
            created.fetch_add(1, Ordering::Relaxed);
            Ok(Box::new(TestImage(Arc::clone(&writes))) as Box<dyn ProcessImage>)
        };
        let write = |process_id, offset, data: &[u8]| {
            parent.write_child_memory(process_id, offset, data.len() as u64, create, |image| {
                image.write(offset, data)
            })
        };

        assert_eq!(
            write(ProcessId(process_id.0 + 1), 0, &[1]),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            write(process_id, 7, &[1, 2]),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(
            write(process_id, u64::MAX, &[1]),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(created.load(Ordering::Relaxed), 0);
        assert_eq!(write(process_id, 6, &[1, 2]), Ok(()));
        assert_eq!(write(process_id, 0, &[3]), Ok(()));
        assert_eq!(created.load(Ordering::Relaxed), 1);
        assert_eq!(
            broker
                .core
                .reserved_child_image_size
                .load(Ordering::Relaxed),
            8
        );

        let (child, image) = parent.take_child_process_with_image(process_id).unwrap();
        assert_eq!(child.id(), process_id);
        let image = image.unwrap();
        assert!(image.image().as_any().downcast_ref::<TestImage>().is_some());
        drop(image);
        assert_eq!(*writes.lock().unwrap(), [(6, vec![1, 2]), (0, vec![3])]);
        assert_eq!(Arc::strong_count(&writes), 1);
        assert_eq!(
            broker
                .core
                .reserved_child_image_size
                .load(Ordering::Relaxed),
            0
        );
        assert_eq!(write(process_id, 0, &[1]), Err(BrokerError::UnknownObject));
        child.complete_start().unwrap();
    }

    #[test]
    fn child_images_share_the_broker_image_budget() {
        struct TestImage;

        impl ProcessImage for TestImage {
            fn write(&mut self, _offset: u64, _data: &[u8]) -> Result<()> {
                Ok(())
            }

            fn as_any(&self) -> &dyn Any {
                self
            }
        }

        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_limits(BrokerCoreLimits::DEFAULT.with_child_image_size_limits(8, 12))
        .build()
        .unwrap();
        let pending_child = || {
            let parent = broker
                .create_process(CallerCredential::Unauthenticated)
                .unwrap();
            parent.complete_start().unwrap();
            let child = parent
                .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
                .unwrap()
                .process_id;
            (parent, child)
        };
        let write = |parent: &BrokerProcess, child, offset, length| {
            parent.write_child_memory::<BrokerError>(
                child,
                offset,
                length,
                |_| Ok(Box::new(TestImage)),
                |_| Ok(()),
            )
        };
        let reserved = || {
            broker
                .core
                .reserved_child_image_size
                .load(Ordering::Relaxed)
        };
        let (first, first_child) = pending_child();
        let (second, second_child) = pending_child();

        assert_eq!(write(&first, first_child, 0, 8), Ok(()));
        // Rewriting bytes the image already holds takes no more of the budget.
        assert_eq!(write(&first, first_child, 2, 4), Ok(()));
        assert_eq!(write(&second, second_child, 0, 4), Ok(()));
        assert_eq!(
            write(&second, second_child, 4, 1),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(reserved(), 12);

        // A taken image keeps its share until it is dropped.
        let (child, image) = first.take_child_process_with_image(first_child).unwrap();
        assert_eq!(
            write(&second, second_child, 4, 1),
            Err(BrokerError::ResourceExhausted)
        );
        drop(image);
        assert_eq!(reserved(), 4);
        assert_eq!(write(&second, second_child, 4, 4), Ok(()));
        assert_eq!(reserved(), 8);
        child.complete_start().unwrap();

        second.exit_child_process(second_child, EXITED).unwrap();
        assert_eq!(reserved(), 0);
    }

    #[test]
    fn pending_child_exit_after_owner_death_is_rejected() {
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
        let identity = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap();

        parent.handle_owner_death();

        assert_eq!(
            parent.exit_child_process(identity.process_id, EXITED),
            Err(BrokerError::PeerClosed)
        );
        assert!(parent.tree_node.lock().children.is_empty());
    }

    #[test]
    fn pending_child_receives_references_until_it_terminates() {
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
        let child_id = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap()
            .process_id;
        let child = broker
            .pid_namespace
            .processes
            .read()
            .get(&child_id)
            .and_then(alloc::sync::Weak::upgrade)
            .unwrap();
        let sink: Arc<dyn ReadinessSink> = readiness_sink();
        let first = create_event(&parent, 1, FileOpenFlags::NONE, false).unwrap();
        let second = create_event(&parent, 0, FileOpenFlags::NONE, false).unwrap();

        assert_eq!(
            parent.duplicate_object_references_to_child(ProcessId(child_id.0 + 1), &[first], &sink),
            Err(BrokerError::UnknownObject)
        );
        // A signals reference is not duplicable, so the child receives nothing.
        let signals = crate::signal::open(&parent, readiness_sink()).unwrap();
        assert_eq!(
            parent.duplicate_object_references_to_child(child_id, &[first, signals], &sink),
            Err(BrokerError::UnsupportedOperation)
        );
        assert_eq!(child.references.lock().handles, []);

        let duplicates = parent
            .duplicate_object_references_to_child(child_id, &[first, second], &sink)
            .unwrap();
        assert_eq!(child.references.lock().handles, duplicates);
        assert_eq!(
            child.check_readiness(duplicates[0]),
            Ok(ReadinessFlags::READ | ReadinessFlags::WRITE)
        );
        assert_eq!(
            child.check_readiness(duplicates[1]),
            Ok(ReadinessFlags::WRITE)
        );

        parent.exit_child_process(child_id, EXITED).unwrap();
        assert_eq!(child.references.lock().handles, []);
        assert_eq!(
            parent.duplicate_object_references_to_child(child_id, &[first], &sink),
            Err(BrokerError::UnknownObject)
        );

        // A child that fails to start also releases them while its parent still holds it.
        let identity = parent
            .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
            .unwrap();
        parent
            .duplicate_object_references_to_child(identity.process_id, &[first], &sink)
            .unwrap();
        let failed = parent.take_child_process(identity.process_id).unwrap();
        assert_eq!(
            failed.fail_start(BrokerError::PeerClosed, false, true),
            Err(BrokerError::PeerClosed)
        );
        assert_eq!(failed.references.lock().handles, []);
        assert_eq!(
            parent.check_readiness(first),
            Ok(ReadinessFlags::READ | ReadinessFlags::WRITE)
        );
    }

    #[test]
    fn process_and_thread_ids_share_one_numeric_namespace() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let first = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let thread = first.create_thread(first.initial_thread_id()).unwrap();
        let second = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();

        assert_eq!(first.id().0, 1);
        assert_eq!(first.initial_thread_id().0, 2);
        assert_eq!(thread.0, 3);
        assert_eq!(second.id().0, 4);
    }

    #[test]
    fn parent_teardown_fails_a_starting_child() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        let child = parent
            .create_test_child(parent.pid_namespace(), false)
            .unwrap();
        let shutdowns = Arc::new(AtomicUsize::new(0));
        let shutdown_count = Arc::clone(&shutdowns);
        child.install_shutdown(Arc::new(move || {
            shutdown_count.fetch_add(1, Ordering::Relaxed);
        }));

        parent.handle_owner_death();

        assert_eq!(child.startup_result(), Some(Err(BrokerError::PeerClosed)));
        assert_eq!(child.complete_start(), Err(BrokerError::PeerClosed));
        assert_eq!(shutdowns.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn owner_death_rejects_new_children() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();

        parent.handle_owner_death();

        assert!(matches!(
            parent.create_test_child(parent.pid_namespace(), false),
            Err(BrokerError::PeerClosed)
        ));
    }

    #[test]
    fn owner_death_locks_only_direct_children() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let parent = root.create_test_child(root.pid_namespace(), false).unwrap();
        parent.complete_start().unwrap();

        let (locked_sender, locked_receiver) = std::sync::mpsc::sync_channel(0);
        let (release_sender, release_receiver) = std::sync::mpsc::sync_channel(0);
        let locked_root = Arc::clone(&root);
        let lock_thread = std::thread::spawn(move || {
            let _state = locked_root.state.lock();
            locked_sender.send(()).unwrap();
            release_receiver.recv().unwrap();
        });
        locked_receiver.recv().unwrap();

        let (done_sender, done_receiver) = std::sync::mpsc::sync_channel(1);
        let dying_parent = Arc::clone(&parent);
        let owner_death_thread = std::thread::spawn(move || {
            dying_parent.handle_owner_death();
            done_sender.send(()).unwrap();
        });
        let completed_without_non_child = done_receiver
            .recv_timeout(std::time::Duration::from_secs(1))
            .is_ok();

        release_sender.send(()).unwrap();
        lock_thread.join().unwrap();
        owner_death_thread.join().unwrap();
        assert!(completed_without_non_child);
    }

    #[test]
    fn retirement_waits_for_the_final_process_owner() {
        let sink = Arc::new(TestProcessLifecycleSink::default());
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .with_limits(BrokerCoreLimits::DEFAULT.with_process_limit(1))
        .with_process_lifecycle_sink(sink.clone())
        .build()
        .unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let retained = Arc::clone(&process);
        process.complete_start().unwrap();
        assert_eq!(
            process.fail_start(BrokerError::PeerClosed, true, true),
            Ok(())
        );
        assert!(!process.shutdown_was_expected());
        process.retire(true);
        assert_eq!(process.complete_start(), Err(BrokerError::PeerClosed));
        drop(process);

        assert!(matches!(
            broker.create_process(CallerCredential::Unauthenticated),
            Err(BrokerError::ResourceExhausted)
        ));
        assert_eq!(sink.changes.load(Ordering::Relaxed), 1);

        drop(retained);

        assert_eq!(sink.changes.load(Ordering::Relaxed), 2);
        assert!(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .is_ok()
        );
    }

    #[test]
    fn failed_reference_inheritance_rolls_back_target_references() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let source = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let target = broker.create_process(source.caller_credential()).unwrap();
        let source_handle = create_event(&source, 1, FileOpenFlags::NONE, false).unwrap();

        assert_eq!(
            source
                .duplicate_object_references_to(&[source_handle, ObjectHandle(u64::MAX)], &target,),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(target.references.lock().handles, []);
        assert_eq!(
            source.check_readiness(source_handle).unwrap(),
            ReadinessFlags::READ | ReadinessFlags::WRITE
        );
    }

    #[test]
    fn released_thread_id_is_reused_after_rotation() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        *broker.pid_namespace.id_allocator.lock() = crate::id::IdAllocator::new(3).unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let first = process.create_thread(process.initial_thread_id()).unwrap();
        let namespace = process.pid_namespace();
        let held = process.worker_key(namespace, first).unwrap();
        assert_eq!(process.worker_id(held, namespace), Some(first));

        process.exit_thread(first).unwrap();
        assert!(process.workers(namespace).is_empty());

        assert_eq!(
            process.create_thread(process.initial_thread_id()).unwrap(),
            first
        );
        assert_eq!(process.worker_id(held, namespace), None);
    }

    #[test]
    fn process_cannot_release_another_process_thread_id() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let first = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let second = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let thread = first.create_thread(first.initial_thread_id()).unwrap();

        assert_eq!(second.exit_thread(thread), Err(BrokerError::UnknownObject));
        assert_eq!(first.exit_thread(thread), Ok(()));
    }

    #[test]
    fn thread_info_names_the_owning_process() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        let child = child_of(&root);
        let thread = child.create_thread(child.initial_thread_id()).unwrap();

        assert_eq!(
            root.thread_info(root.initial_thread_id()),
            Ok(ThreadInfo {
                process_id: root.id(),
                initial: true,
            })
        );
        assert_eq!(
            root.thread_info(thread),
            Ok(ThreadInfo {
                process_id: child.id(),
                initial: false,
            })
        );
        // A process ID names no thread.
        assert_eq!(
            root.thread_info(ThreadId(root.id().0)),
            Err(BrokerError::UnknownObject)
        );
        child.exit_thread(thread).unwrap();
        assert_eq!(root.thread_info(thread), Err(BrokerError::UnknownObject));
        run_to_exit(&child, EXITED);
        assert_eq!(
            root.thread_info(child.initial_thread_id()),
            Err(BrokerError::UnknownObject)
        );

        // Threads of a process that exits without clean retirement end too,
        // though their IDs stay allocated.
        let child = child_of(&root);
        let thread = child.create_thread(child.initial_thread_id()).unwrap();
        child.complete_start().unwrap();
        child.retire(false);
        child.complete_exit(EXITED, CpuTime::default()).unwrap();
        assert_eq!(root.thread_info(thread), Err(BrokerError::UnknownObject));
    }

    #[test]
    fn thread_quotas_are_global_and_per_process() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .with_limits(BrokerCoreLimits::DEFAULT.with_thread_quotas(4, 2))
        .build()
        .unwrap();
        let first = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let second = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let first_thread = first.create_thread(first.initial_thread_id()).unwrap();
        assert_eq!(
            first.create_thread(first.initial_thread_id()),
            Err(BrokerError::ResourceExhausted)
        );

        let second_thread = second.create_thread(second.initial_thread_id()).unwrap();
        assert!(matches!(
            broker.create_process(CallerCredential::Unauthenticated),
            Err(BrokerError::ResourceExhausted)
        ));

        first.exit_thread(first_thread).unwrap();
        assert!(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .is_ok()
        );
        second.exit_thread(second_thread).unwrap();
    }

    #[test]
    fn process_limit_is_released_after_normal_teardown() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .with_limits(BrokerCoreLimits::DEFAULT.with_process_limit(1))
        .build()
        .unwrap();
        let first = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();

        assert!(matches!(
            broker.create_process(CallerCredential::Unauthenticated),
            Err(BrokerError::ResourceExhausted)
        ));

        first.cleanup(true);
        assert!(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .is_ok()
        );
    }

    #[test]
    fn finish_removes_process_and_releases_owned_ids() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        *broker.pid_namespace.id_allocator.lock() = crate::id::IdAllocator::new(3).unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let process_id = process.id();
        let thread_id = process.create_thread(process.initial_thread_id()).unwrap();
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 2);
        let registered = broker
            .pid_namespace
            .processes
            .read()
            .get(&process_id)
            .and_then(alloc::sync::Weak::upgrade)
            .unwrap();
        assert!(Arc::ptr_eq(&process, &registered));
        drop(registered);

        process.cleanup(true);
        assert!(!broker.pid_namespace.is_registered(process_id));
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 0);

        let replacement = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        assert_eq!(replacement.id(), process_id);
        assert_eq!(
            replacement
                .create_thread(replacement.initial_thread_id())
                .unwrap(),
            thread_id
        );
    }

    #[test]
    fn fallback_drop_retains_process_and_thread_ids_and_quota() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .with_limits(BrokerCoreLimits::DEFAULT.with_thread_quotas(3, 2))
        .build()
        .unwrap();
        *broker.pid_namespace.id_allocator.lock() = crate::id::IdAllocator::new(8).unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let process_id = process.id();
        let thread_id = process.create_thread(process.initial_thread_id()).unwrap();

        drop(process);
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 2);

        let replacement = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        assert_eq!(
            replacement.create_thread(replacement.initial_thread_id()),
            Err(BrokerError::ResourceExhausted)
        );
        // Their IDs are never reused.
        let mut ids = broker.pid_namespace.id_allocator.lock();
        while let Ok(id) = ids.allocate() {
            assert_ne!(id, process_id.0);
            assert_ne!(id, thread_id.0);
        }
    }

    #[test]
    fn abnormal_end_releases_thread_quota_but_retains_thread_ids() {
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .with_limits(BrokerCoreLimits::DEFAULT.with_thread_quotas(3, 3))
        .build()
        .unwrap();
        *broker.pid_namespace.id_allocator.lock() = crate::id::IdAllocator::new(16).unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        process.complete_start().unwrap();
        let thread_id = process.create_thread(process.initial_thread_id()).unwrap();
        let child_id = process
            .allocate_child_process(AllocateChildRequest::new(process.initial_thread_id()))
            .unwrap()
            .process_id;
        let child = process.with_pending_child(child_id, Arc::clone).unwrap();
        let child_thread_id = *child.threads.lock().keys().next().unwrap();
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 3);

        // Runners that die abnormally, as at their CPU time limits, end their
        // processes' threads, whether or not the processes started.
        let _ = child.fail_start(BrokerError::PeerClosed, true, false);
        child.retire(false);
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 2);
        process.retire(false);
        process.complete_exit(SIGNALED, CpuTime::default()).unwrap();
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 0);
        assert_eq!(
            process.exit_thread(thread_id),
            Err(BrokerError::UnknownObject)
        );
        drop(child);
        drop(process);
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 0);

        let replacement = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        replacement
            .create_thread(replacement.initial_thread_id())
            .unwrap();
        replacement
            .create_thread(replacement.initial_thread_id())
            .unwrap();
        // Their IDs are never reused.
        let mut ids = broker.pid_namespace.id_allocator.lock();
        while let Ok(id) = ids.allocate() {
            assert_ne!(id, thread_id.0);
            assert_ne!(id, child_thread_id.0);
        }
    }

    #[test]
    fn parent_death_ends_starting_child_threads() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let parent = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        parent.complete_start().unwrap();
        let child = parent
            .create_test_child(parent.pid_namespace(), false)
            .unwrap();
        let thread_id = child.create_thread(child.initial_thread_id()).unwrap();
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 3);

        parent.handle_owner_death();
        // Only the parent's initial thread remains.
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 1);
        assert_eq!(
            child.exit_thread(thread_id),
            Err(BrokerError::UnknownObject)
        );

        // Even if its runner then dies abnormally.
        let _ = child.fail_start(BrokerError::PeerClosed, true, false);
        child.retire(false);
        drop(child);
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn exit_before_retirement_leaves_thread_id_release_to_cleanup() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        *broker.pid_namespace.id_allocator.lock() = crate::id::IdAllocator::new(3).unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        process.complete_start().unwrap();
        process.create_thread(process.initial_thread_id()).unwrap();

        process.complete_exit(EXITED, CpuTime::default()).unwrap();
        assert_eq!(broker.core.active_thread_count.load(Ordering::Relaxed), 0);
        process.retire(true);
        drop(process);

        // Both the process's and its thread's IDs are free again.
        let replacement = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        replacement
            .create_thread(replacement.initial_thread_id())
            .unwrap();
    }

    #[test]
    fn drop_sweeps_unindexed_references_and_leaves_id_occupied() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .build()
        .unwrap();
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let process_id = process.id();
        create_event(&process, 1, FileOpenFlags::NONE, false).unwrap();
        process.references.lock().handles.clear();

        drop(process);

        assert!(broker.core.references.read().is_empty());
        let replacement = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        assert_ne!(replacement.id(), process_id);
    }

    #[test]
    fn pending_reference_release_checks_both_counters() {
        let core_pending_references = AtomicUsize::new(1);
        let mut process_references = ProcessReferences {
            handles: Vec::new(),
            pending_handles: 1,
        };
        assert!(release_pending_reference(
            &core_pending_references,
            &mut process_references
        ));
        assert_eq!(core_pending_references.load(Ordering::Relaxed), 0);
        assert_eq!(process_references.pending_handles, 0);

        assert!(!release_pending_reference(
            &core_pending_references,
            &mut process_references
        ));
        assert_eq!(core_pending_references.load(Ordering::Relaxed), 0);
        assert_eq!(process_references.pending_handles, 0);
    }

    fn check_supported_references_duplicate_between_processes(broker: &TestBroker) {
        let source = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let target = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let denied_target = broker
            .create_process(CallerCredential::HostGuaranteed)
            .unwrap();

        let event = create_event(&source, 2, FileOpenFlags::NONE, true).unwrap();
        let duplicated_event = source
            .duplicate_object_reference_to(event, &target, ObjectRights::WAIT)
            .unwrap();
        assert_ne!(duplicated_event, event);
        assert_eq!(
            source.duplicate_object_reference_to(event, &denied_target, ObjectRights::WAIT),
            Err(BrokerError::PolicyDenied)
        );
        let write_only_event = source
            .duplicate_object_reference_to(event, &target, ObjectRights::WRITE)
            .unwrap();
        assert_eq!(source.close_object_reference(event), Ok(()));
        let [reader, writer] = install_fds(
            &target,
            [
                (duplicated_event, FdKind::Event),
                (write_only_event, FdKind::Event),
            ],
        );
        let target = target.initial_task().unwrap();
        let mut bytes = [0; 8];
        assert_eq!(
            write_fd(&target, reader, &mut 1u64.to_ne_bytes()),
            Err(BrokerError::InvalidRights)
        );
        assert_eq!(
            read_fd(&target, writer, &mut bytes),
            Err(BrokerError::InvalidRights)
        );
        write_event(&target, writer, 1);
        assert_eq!(read_fd(&target, reader, &mut bytes), Ok(FdResponse::Io(8)));
        assert_eq!(u64::from_ne_bytes(bytes), 1);
        assert_eq!(
            target.check_readiness(duplicated_event),
            Ok(ReadinessFlags::READ | ReadinessFlags::WRITE)
        );
        assert_eq!(
            target.duplicate_object_reference_to(duplicated_event, &source, ObjectRights::WRITE),
            Err(BrokerError::InvalidRights)
        );
        target.close_fd(reader).unwrap();
        target.close_fd(writer).unwrap();

        let (reader, writer) = crate::pipe::create(&source, 4, 2, FileOpenFlags::NONE).unwrap();
        let duplicated_writer = source
            .duplicate_object_reference_to(writer, &target, ObjectRights::WRITE)
            .unwrap();
        assert_eq!(source.close_object_reference(writer), Ok(()));
        let [reader_fd] = install_fds(&source, [(reader, FdKind::PipeRead)]);
        let [writer_fd] = install_fds(&target, [(duplicated_writer, FdKind::PipeWrite)]);
        let source = source.initial_task().unwrap();
        assert_eq!(
            write_fd(&target, writer_fd, &mut [1]),
            Ok(FdResponse::Io(1))
        );
        assert_eq!(read_pipe(&source, reader_fd, 1), [1]);

        let event = create_event(&target, 0, FileOpenFlags::NONE, false).unwrap();
        assert_eq!(
            source.duplicate_object_reference_to(reader, &target, ObjectRights::WAIT),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(broker.core.references.read().len(), 3);

        assert_eq!(target.close_object_reference(event), Ok(()));
        assert_eq!(target.close_fd(writer_fd), Ok(Some(duplicated_writer)));
        assert_eq!(source.close_fd(reader_fd), Ok(Some(reader)));
        assert!(broker.core.references.read().is_empty());
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            0
        );
    }

    fn check_shared_file_mapping_follows_reference_rights(broker: &TestBroker) {
        let source = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let target = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let readiness: Arc<dyn ReadinessSink> = readiness_sink();
        let file = crate::fs::open(
            &source,
            None,
            "/mapped",
            ROOT,
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
            FileMode::from_bits(0o600).unwrap(),
            &readiness,
        )
        .unwrap()
        .unwrap();
        let install = |process: &BrokerProcess, handle| {
            let ([info], _) = process
                .initial_task()
                .unwrap()
                .reserve_fds::<1>(false)
                .unwrap()
                .install(process, process, [(handle, FdKind::File)], &readiness)
                .unwrap();
            info
        };
        let source_fd = install(&source, file);
        let mapping = crate::fs::fd_map_shared(&source.initial_task().unwrap(), source_fd, 0, true)
            .unwrap()
            .unwrap();
        assert!(mapping.writable);

        // A reference that grants only reading maps the same memory, by the same ID, but only
        // read-only, even though the file is open for writing.
        let reader = source
            .duplicate_object_reference_to(file, &target, ObjectRights::WAIT)
            .unwrap();
        let reader = install(&target, reader);
        let shared = crate::fs::fd_map_shared(&target.initial_task().unwrap(), reader, 0, false)
            .unwrap()
            .unwrap();
        assert!(!shared.writable);
        assert_eq!(shared.memory_id, mapping.memory_id);
        // One that grants only writing cannot read the file through a mapping either.
        let writer = source
            .duplicate_object_reference_to(file, &target, ObjectRights::WRITE)
            .unwrap();
        let writer = install(&target, writer);
        assert_eq!(
            crate::fs::fd_map_shared(&target.initial_task().unwrap(), writer, 0, false)
                .map(|r| r.map(|_| ())),
            Ok(Err(FileError::AccessNotAllowed))
        );

        for (process, fd) in [(&source, source_fd), (&target, reader), (&target, writer)] {
            process.initial_task().unwrap().close_fd(fd).unwrap();
        }
        assert_eq!(
            crate::fs::unlink(&source, None, "/mapped", ROOT),
            Ok(Ok(()))
        );
    }

    fn check_file_reference_lifecycle(broker: &TestBroker, stdio_provider: &TestStdioProvider) {
        let source = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let target = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let mode = FileMode::from_bits(0o600).unwrap();
        let sink = readiness_sink();
        let readiness: Arc<dyn ReadinessSink> = sink.clone();
        let file = crate::fs::open(
            &source,
            None,
            "/file",
            ROOT,
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
            mode,
            &readiness,
        )
        .unwrap()
        .unwrap();

        assert_eq!(crate::fs::write(&source, file, b"abcdef", None), Ok(Ok(6)));
        assert_eq!(
            crate::fs::seek(&source, file, 0, FileSeekWhence::RelativeToBeginning),
            Ok(Ok(0))
        );

        let event = create_event(&source, 0, FileOpenFlags::NONE, false).unwrap();
        let mut byte = [0];
        assert_eq!(
            crate::fs::read(&source, event, &mut byte, None),
            Err(BrokerError::InvalidRights)
        );
        let [file_fd] = install_fds_with_sink(&source, [(file, FdKind::File)], &readiness);
        let source = source.initial_task().unwrap();
        // Plain fd reads accept regular files, so use the eventfd-only word mode to
        // check that the wrong fd kind is rejected.
        assert_eq!(
            source.fd_io(
                file_fd.into(),
                &mut [0; 8][..],
                FdIoMode::EventWords { fault: false },
                false
            ),
            Err(BrokerError::InvalidArgument)
        );
        assert_eq!(
            source.check_readiness(file),
            Err(BrokerError::InvalidRights)
        );
        assert_eq!(
            crate::fs::open(
                &source,
                None,
                "/uncommitted",
                ROOT,
                FileAccessMode::ReadWrite,
                FileOpenFlags::CREATE,
                mode,
                &readiness,
            ),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(source.close_object_reference(event), Ok(()));
        assert_eq!(
            crate::fs::path_status(&source, None, "/uncommitted", ROOT, true),
            Ok(Err(FileError::NoSuchFileOrDirectory))
        );

        let mut first = [0; 2];
        assert_eq!(crate::fs::read(&source, file, &mut first, None), Ok(Ok(2)));
        assert_eq!(&first, b"ab");

        let duplicate = source
            .duplicate_object_reference_to(file, &target, ObjectRights::WAIT)
            .unwrap();
        let mut second = [0; 2];
        assert_eq!(
            crate::fs::read(&target, duplicate, &mut second, None),
            Ok(Ok(2))
        );
        assert_eq!(&second, b"cd");

        let mut explicit = [0; 2];
        assert_eq!(
            crate::fs::read(&source, file, &mut explicit, Some(0)),
            Ok(Ok(2))
        );
        assert_eq!(&explicit, b"ab");
        let mut final_bytes = [0; 2];
        assert_eq!(
            crate::fs::read(&source, file, &mut final_bytes, None),
            Ok(Ok(2))
        );
        assert_eq!(&final_bytes, b"ef");

        let status = crate::fs::handle_status(&target, duplicate)
            .unwrap()
            .unwrap();
        assert_eq!(status.file_type, FileType::RegularFile);
        assert_eq!(status.size, 6);
        assert_eq!(source.close_fd(file_fd), Ok(Some(file)));
        assert_eq!(
            crate::fs::seek(&target, duplicate, 0, FileSeekWhence::RelativeToBeginning),
            Ok(Ok(0))
        );
        assert_eq!(
            crate::fs::read(&target, duplicate, &mut byte, None),
            Ok(Ok(1))
        );
        assert_eq!(&byte, b"a");
        assert_eq!(target.close_object_reference(duplicate), Ok(()));
        assert_eq!(crate::fs::unlink(&source, None, "/file", ROOT), Ok(Ok(())));

        let list = |access, mut page: &mut [u8]| {
            let directory = crate::fs::open(
                &source,
                None,
                "/",
                ROOT,
                access,
                FileOpenFlags::DIRECTORY,
                FileMode::default(),
                &readiness,
            )
            .unwrap()
            .unwrap();
            let task = source.initial_task().unwrap();
            let ([fd], _) = task
                .reserve_fds::<1>(false)
                .unwrap()
                .install(&source, &source, [(directory, FdKind::File)], &readiness)
                .unwrap();
            let operation = FdFileOperation::Directory {
                buffer: SharedBufferSequence::new(
                    &[SharedBufferSlotIndex(0)],
                    page.len().try_into().unwrap(),
                )
                .unwrap(),
                mode: DirectoryReadMode::List(0),
            };
            let result = crate::fs::fd_operation(&task, fd, operation, Some(&mut page));
            assert_eq!(task.close_fd(fd), Ok(Some(directory)));
            result
        };
        let mut page = [0; 512];
        let FdResponse::Directory(response) = list(FileAccessMode::ReadOnly, &mut page).unwrap()
        else {
            panic!("expected a directory listing");
        };
        let entries = decode_directory_entries(&page[..response.length as usize]).unwrap();
        assert!(entries.iter().any(|entry| entry.name == "."));
        assert!(entries.iter().any(|entry| entry.name == "dev"));
        assert_eq!(
            list(FileAccessMode::WriteOnly, &mut page),
            Ok(FdResponse::FileFailed(FileError::NotForReading))
        );

        let random = crate::fs::open(
            &source,
            None,
            "/dev/urandom",
            ROOT,
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
            FileMode::default(),
            &readiness,
        )
        .unwrap()
        .unwrap();
        let mut random_bytes =
            vec![0; litebox_broker_protocol::random::MAX_RANDOM_TRANSFER_SIZE as usize + 1];
        assert_eq!(
            crate::fs::read(&source, random, &mut random_bytes, None),
            Ok(Ok(random_bytes.len()))
        );
        assert!(random_bytes.iter().all(|byte| *byte == 0x5a));
        assert_eq!(source.close_object_reference(random), Ok(()));

        let write_only_random = Arc::clone(&broker.fs)
            .open(
                None,
                "/dev/urandom",
                ROOT.into(),
                FileAccessMode::WriteOnly,
                FileOpenFlags::NONE,
                FileMode::default(),
                &|| None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            write_only_random
                .into_file()
                .unwrap()
                .file
                .read(&mut [0], None),
            Ok(Err(FileError::NotForReading))
        );

        let read_only_null = Arc::clone(&broker.fs)
            .open(
                None,
                "/dev/null",
                ROOT.into(),
                FileAccessMode::ReadOnly,
                FileOpenFlags::NONE,
                FileMode::default(),
                &|| None,
            )
            .unwrap()
            .unwrap();
        assert_eq!(
            read_only_null
                .into_file()
                .unwrap()
                .file
                .write(&[0], None, None),
            Ok(Err(FileError::NotForWriting))
        );

        let stdout = crate::fs::open(
            &source,
            None,
            "/dev/stdout",
            ROOT,
            FileAccessMode::WriteOnly,
            FileOpenFlags::NONE,
            FileMode::default(),
            &readiness,
        )
        .unwrap()
        .unwrap();
        let duplicated_stdout = source
            .duplicate_object_reference_to(stdout, &target, ObjectRights::WRITE)
            .unwrap();
        assert_eq!(
            crate::fs::write(&source, stdout, b"source", None),
            Ok(Ok(6))
        );
        assert_eq!(
            crate::fs::write(&target, duplicated_stdout, b"target", None),
            Ok(Ok(6))
        );
        assert_eq!(
            stdio_provider.writes(),
            vec![
                (StdioOutputStream::Stdout, b"source".to_vec()),
                (StdioOutputStream::Stdout, b"target".to_vec()),
            ]
        );
        assert_eq!(source.close_object_reference(stdout), Ok(()));
        assert_eq!(target.close_object_reference(duplicated_stdout), Ok(()));

        let stdin = crate::fs::open(
            &source,
            None,
            "/dev/stdin",
            ROOT,
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
            FileMode::default(),
            &readiness,
        )
        .unwrap()
        .unwrap();
        let duplicated_stdin = source
            .duplicate_object_reference_to(stdin, &target, ObjectRights::WAIT)
            .unwrap();
        let target_sink = readiness_sink();
        target
            .register_readiness(&(target_sink.clone() as Arc<dyn ReadinessSink>))
            .unwrap();
        assert_eq!(
            crate::fs::read(&source, stdin, &mut byte, None),
            Err(BrokerError::WouldBlock)
        );
        assert_eq!(source.check_readiness(stdin), Ok(ReadinessFlags::default()));
        take_republished(&sink);
        stdio_provider.push_input(b"x");
        assert_eq!(take_republished(&sink), [(stdin, ReadinessFlags::READ)]);
        assert_eq!(
            take_republished(&target_sink),
            [(duplicated_stdin, ReadinessFlags::READ)]
        );
        assert_eq!(
            target.check_readiness(duplicated_stdin),
            Ok(ReadinessFlags::READ)
        );
        assert_eq!(
            crate::fs::read(&target, duplicated_stdin, &mut byte, None),
            Ok(Ok(1))
        );
        assert_eq!(&byte, b"x");
        stdio_provider.close_input();
        assert_eq!(crate::fs::read(&source, stdin, &mut byte, None), Ok(Ok(0)));
        assert_eq!(source.close_object_reference(stdin), Ok(()));
        assert_eq!(target.close_object_reference(duplicated_stdin), Ok(()));
        assert!(sink.retired.lock().unwrap().contains(&stdin));
        assert!(
            target_sink
                .retired
                .lock()
                .unwrap()
                .contains(&duplicated_stdin)
        );
    }

    #[test]
    fn object_reference_lifecycle_uses_public_core_constructor_once() {
        let socket_provider = Arc::new(crate::socket::tests::TestSocketProvider::default());
        let stdio_provider = Arc::new(TestStdioProvider::default().with_open_input());
        let fs = crate::fs::composer::Composer::<TestPlatform>::builder()
            .mount("/", |allocator| {
                crate::fs::in_mem::InMem::<TestPlatform>::new(allocator).with_shared_memory(
                    Arc::new(crate::fs::shared_storage::test_memory::VecMemoryProvider::new(false)),
                    Arc::new(crate::fs::shared_storage::SharedFileLimit::new(
                        crate::fs::shared_storage::DEFAULT_MAX_SHARED_FILES,
                    )),
                )
            })
            .mount("/dev", |allocator| {
                crate::fs::devices::Devices::new(
                    allocator,
                    stdio_provider.clone(),
                    Arc::new(crate::random::TestRandomProvider),
                )
            })
            .build()
            .unwrap();
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_socket_policy(SocketPolicy::guest_network()),
        )
        .with_limits(
            BrokerCoreLimits::new_with_all_limits(
                TEST_MAX_REFERENCES,
                TEST_MAX_PIPE_CAPACITY,
                2,
                1,
            )
            .with_process_quotas(
                TEST_MAX_REFERENCES_PER_PROCESS,
                TEST_MAX_PIPE_CAPACITY_PER_PROCESS,
            ),
        )
        .with_socket_provider(socket_provider.clone())
        .with_random_provider(Arc::new(crate::random::TestRandomProvider))
        .with_file_service(Arc::new(
            crate::fs::resolver::Resolver::<TestPlatform, _>::new(fs),
        ))
        .build()
        .unwrap();

        check_event_reference_lifecycle(&broker);
        check_process_drop_releases_references(&broker);
        check_pipe_lifecycle(&broker);
        check_pipe_reader_closure(&broker);
        check_corrupt_index_fails_without_mutation(&broker);
        check_corrupt_index_does_not_break_teardown(&broker);
        check_reference_quota_is_per_process(&broker);
        check_pending_references_count_toward_process_quota(&broker);
        check_pipe_capacity_quota_is_per_process(&broker);
        check_pipe_capacity_outlives_process_for_in_flight_object(&broker);
        check_supported_references_duplicate_between_processes(&broker);
        check_file_reference_lifecycle(&broker, &stdio_provider);
        check_shared_file_mapping_follows_reference_rights(&broker);
        crate::socket::tests::check_socket_lifecycle(&broker, &socket_provider);
        check_pair_handle_exhaustion(&broker);

        assert!(broker.core.references.read().is_empty());
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            0
        );
    }

    fn check_event_reference_lifecycle(broker: &TestBroker) {
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let other = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let handle = create_event(&process, 0, FileOpenFlags::NONE, false).unwrap();
        let unknown_handle = ObjectHandle(handle.0.checked_add(1).unwrap());

        assert_ne!(unknown_handle, handle);
        assert_eq!(
            process.check_readiness(unknown_handle),
            Err(BrokerError::UnknownObject)
        );

        assert_eq!(
            other.close_object_reference(handle),
            Err(BrokerError::UnknownObject)
        );

        // Keep the original handle in the raw reference table to test its removal below.
        let duplicate = process
            .duplicate_object_reference_to(handle, &other, ObjectRights::WAIT | ObjectRights::WRITE)
            .unwrap();
        let [fd] = install_fds(&other, [(duplicate, FdKind::Event)]);
        let other = other.initial_task().unwrap();
        assert_eq!(process.check_readiness(handle), Ok(ReadinessFlags::WRITE));
        write_event(&other, fd, 1);
        assert_eq!(
            process.check_readiness(handle),
            Ok(ReadinessFlags::READ | ReadinessFlags::WRITE)
        );
        let mut bytes = [0; 8];
        assert_eq!(read_fd(&other, fd, &mut bytes), Ok(FdResponse::Io(8)));
        assert_eq!(u64::from_ne_bytes(bytes), 1);
        assert_eq!(process.check_readiness(handle), Ok(ReadinessFlags::WRITE));
        assert_eq!(other.close_fd(fd), Ok(Some(duplicate)));
        let second_handle = create_event(&process, 0, FileOpenFlags::NONE, false).unwrap();
        assert_eq!(
            create_event(&process, 0, FileOpenFlags::NONE, false),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(
            crate::pipe::create(&process, 4, 2, FileOpenFlags::NONE),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(process.reserved_pipe_capacity.load(Ordering::Relaxed), 0);
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            0
        );
        // Closing the older handle exercises swap-removing a non-last entry.
        assert_eq!(process.close_object_reference(handle), Ok(()));
        assert_eq!(
            process.close_object_reference(handle),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(process.close_object_reference(second_handle), Ok(()));
        assert!(broker.core.references.read().is_empty());
    }

    fn check_process_drop_releases_references(broker: &TestBroker) {
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let first = create_event(&process, 0, FileOpenFlags::NONE, false).unwrap();
        let second = create_event(&process, 0, FileOpenFlags::NONE, false).unwrap();
        assert_ne!(first, second);
        {
            let references = broker.core.references.read();
            assert_eq!(references.len(), 2);
        }

        drop(process);

        {
            let references = broker.core.references.read();
            assert!(references.is_empty());
        }
    }

    fn check_pipe_lifecycle(broker: &TestBroker) {
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        assert_eq!(
            crate::pipe::create(&process, 5, 2, FileOpenFlags::NONE),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            0
        );
        let (reader, writer) = crate::pipe::create(&process, 4, 2, FileOpenFlags::NONE).unwrap();
        let [reader_fd, writer_fd] = install_fds(
            &process,
            [(reader, FdKind::PipeRead), (writer, FdKind::PipeWrite)],
        );
        let process = process.initial_task().unwrap();
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            4
        );
        assert_eq!(
            process.check_readiness(reader),
            Ok(ReadinessFlags::default())
        );
        cancel_blocked_io(&process, read_fd(&process, reader_fd, &mut [0]), reader, 0);
        assert_eq!(
            write_fd(&process, writer_fd, &mut [1, 2]),
            Ok(FdResponse::Io(2))
        );
        cancel_blocked_io(
            &process,
            write_fd(&process, writer_fd, &mut [3, 4, 5]),
            writer,
            2,
        );
        cancel_blocked_io(&process, write_fd(&process, writer_fd, &mut [5]), writer, 0);
        assert_eq!(read_pipe(&process, reader_fd, 3), [1, 2, 3]);
        assert_eq!(
            write_fd(&process, writer_fd, &mut [5, 6]),
            Ok(FdResponse::Io(2))
        );
        assert_eq!(process.close_fd(writer_fd), Ok(Some(writer)));
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            4
        );
        assert_eq!(
            process.check_readiness(reader),
            Ok(ReadinessFlags::READ | ReadinessFlags::CLOSED)
        );
        assert_eq!(read_pipe(&process, reader_fd, 4), [4, 5, 6]);
        assert_eq!(read_pipe(&process, reader_fd, 1), []);
        assert_eq!(process.close_fd(reader_fd), Ok(Some(reader)));
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            0
        );
    }

    fn check_pipe_reader_closure(broker: &TestBroker) {
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let (reader, writer) = crate::pipe::create(&process, 4, 2, FileOpenFlags::NONE).unwrap();
        let [reader_fd, writer_fd] = install_fds(
            &process,
            [(reader, FdKind::PipeRead), (writer, FdKind::PipeWrite)],
        );
        let process = process.initial_task().unwrap();
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            4
        );
        assert_eq!(process.close_fd(reader_fd), Ok(Some(reader)));
        assert_eq!(
            write_fd(&process, writer_fd, &mut []),
            Ok(FdResponse::Io(0))
        );
        assert_eq!(
            write_fd(&process, writer_fd, &mut [1]),
            Ok(FdResponse::WriteClosed)
        );
        assert_eq!(
            process.check_readiness(writer),
            Ok(ReadinessFlags::WRITE | ReadinessFlags::ERROR)
        );
        assert_eq!(process.close_fd(writer_fd), Ok(Some(writer)));
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            0
        );
    }

    fn check_corrupt_index_fails_without_mutation(broker: &TestBroker) {
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let older = create_event(&process, 0, FileOpenFlags::NONE, false).unwrap();
        let newer = create_event(&process, 0, FileOpenFlags::NONE, false).unwrap();
        {
            let mut references = broker.core.references.write();
            references.get_mut(&older).unwrap().process_reference_index = usize::MAX;
        }

        assert_eq!(
            process.close_object_reference(older),
            Err(BrokerError::Internal)
        );
        {
            let mut references = broker.core.references.write();
            references.get_mut(&older).unwrap().process_reference_index = 0;
        }
        assert_eq!(process.close_object_reference(older), Ok(()));
        assert_eq!(process.close_object_reference(newer), Ok(()));
    }

    fn check_corrupt_index_does_not_break_teardown(broker: &TestBroker) {
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let _older = create_event(&process, 0, FileOpenFlags::NONE, false).unwrap();
        let newer = create_event(&process, 0, FileOpenFlags::NONE, false).unwrap();
        broker
            .core
            .references
            .write()
            .get_mut(&newer)
            .unwrap()
            .process_reference_index = usize::MAX;

        drop(process);

        assert!(broker.core.references.read().is_empty());
    }

    fn check_reference_quota_is_per_process(broker: &TestBroker) {
        let greedy = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let neighbor = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();

        let greedy_first = create_event(&greedy, 0, FileOpenFlags::NONE, false).unwrap();
        let greedy_second = create_event(&greedy, 0, FileOpenFlags::NONE, false).unwrap();
        assert_eq!(
            create_event(&greedy, 0, FileOpenFlags::NONE, false),
            Err(BrokerError::ResourceExhausted)
        );

        let neighbor_first = create_event(&neighbor, 0, FileOpenFlags::NONE, false).unwrap();
        let neighbor_second = create_event(&neighbor, 0, FileOpenFlags::NONE, false).unwrap();
        assert_eq!(broker.core.references.read().len(), TEST_MAX_REFERENCES);

        let latecomer = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        assert_eq!(
            create_event(&latecomer, 0, FileOpenFlags::NONE, false),
            Err(BrokerError::ResourceExhausted)
        );

        assert_eq!(greedy.close_object_reference(greedy_first), Ok(()));
        let latecomer_handle = create_event(&latecomer, 0, FileOpenFlags::NONE, false).unwrap();

        assert_eq!(greedy.close_object_reference(greedy_second), Ok(()));
        assert_eq!(neighbor.close_object_reference(neighbor_first), Ok(()));
        assert_eq!(neighbor.close_object_reference(neighbor_second), Ok(()));
        assert_eq!(latecomer.close_object_reference(latecomer_handle), Ok(()));
        assert!(broker.core.references.read().is_empty());
    }

    fn check_pending_references_count_toward_process_quota(broker: &TestBroker) {
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let neighbor = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();

        let first = process
            .reserve_object_reference(ObjectRights::WAIT)
            .unwrap();
        let second = process
            .reserve_object_reference(ObjectRights::WAIT)
            .unwrap();
        assert!(matches!(
            process.reserve_object_reference(ObjectRights::WAIT),
            Err(BrokerError::ResourceExhausted)
        ));

        let neighbor_handle = create_event(&neighbor, 0, FileOpenFlags::NONE, false).unwrap();
        drop(first);
        drop(second);
        assert_eq!(neighbor.close_object_reference(neighbor_handle), Ok(()));
        assert!(broker.core.references.read().is_empty());
        assert_eq!(broker.core.pending_references.load(Ordering::Relaxed), 0);
    }

    fn check_pipe_capacity_quota_is_per_process(broker: &TestBroker) {
        let greedy = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let neighbor = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();

        let (greedy_reader, greedy_writer) = crate::pipe::create(
            &greedy,
            TEST_MAX_PIPE_CAPACITY_PER_PROCESS as u64,
            2,
            FileOpenFlags::NONE,
        )
        .unwrap();
        assert_eq!(
            crate::pipe::create(&greedy, 1, 1, FileOpenFlags::NONE),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(
            greedy.reserved_pipe_capacity.load(Ordering::Relaxed),
            TEST_MAX_PIPE_CAPACITY_PER_PROCESS
        );

        let (neighbor_reader, neighbor_writer) = crate::pipe::create(
            &neighbor,
            TEST_MAX_PIPE_CAPACITY_PER_PROCESS as u64,
            2,
            FileOpenFlags::NONE,
        )
        .unwrap();
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            TEST_MAX_PIPE_CAPACITY
        );

        let latecomer = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        assert_eq!(
            crate::pipe::create(&latecomer, 1, 1, FileOpenFlags::NONE),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(latecomer.reserved_pipe_capacity.load(Ordering::Relaxed), 0);

        assert_eq!(greedy.close_object_reference(greedy_reader), Ok(()));
        assert_eq!(greedy.close_object_reference(greedy_writer), Ok(()));
        assert_eq!(greedy.reserved_pipe_capacity.load(Ordering::Relaxed), 0);

        assert_eq!(neighbor.close_object_reference(neighbor_reader), Ok(()));
        assert_eq!(neighbor.close_object_reference(neighbor_writer), Ok(()));
        assert_eq!(neighbor.reserved_pipe_capacity.load(Ordering::Relaxed), 0);
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            0
        );
    }

    fn check_pipe_capacity_outlives_process_for_in_flight_object(broker: &TestBroker) {
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let (reader, _writer) = crate::pipe::create(
            &process,
            TEST_MAX_PIPE_CAPACITY_PER_PROCESS as u64,
            2,
            FileOpenFlags::NONE,
        )
        .unwrap();
        let object = process
            .authorized_object(reader, ObjectRights::WAIT)
            .unwrap();
        let process_capacity = Arc::clone(&process.reserved_pipe_capacity);

        drop(process);

        assert!(broker.core.references.read().is_empty());
        assert_eq!(
            process_capacity.load(Ordering::Relaxed),
            TEST_MAX_PIPE_CAPACITY_PER_PROCESS
        );
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            TEST_MAX_PIPE_CAPACITY_PER_PROCESS
        );

        drop(object);

        assert_eq!(process_capacity.load(Ordering::Relaxed), 0);
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            0
        );
    }

    fn check_pair_handle_exhaustion(broker: &TestBroker) {
        let process = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        {
            let mut next_reference_handle = broker.core.next_reference_handle.write();
            *next_reference_handle = u64::MAX - 1;
        }
        assert_eq!(
            crate::pipe::create(&process, 4, 2, FileOpenFlags::NONE),
            Err(BrokerError::ResourceExhausted)
        );
        assert_eq!(*broker.core.next_reference_handle.read(), u64::MAX - 1);
        assert_eq!(
            broker.core.reserved_pipe_capacity.load(Ordering::Relaxed),
            0
        );
        let handle = create_event(&process, 0, FileOpenFlags::NONE, false).unwrap();
        assert_eq!(handle, ObjectHandle(u64::MAX - 1));
        assert_eq!(process.close_object_reference(handle), Ok(()));
        assert_eq!(
            create_event(&process, 0, FileOpenFlags::NONE, false),
            Err(BrokerError::ResourceExhausted)
        );
    }

    const HANDLE_EXITED: ReadinessFlags = ReadinessFlags::READ;
    const HANDLE_RELEASED: ReadinessFlags =
        ReadinessFlags(ReadinessFlags::READ.0 | ReadinessFlags::CLOSED.0);

    fn process_handle_broker() -> TestBroker {
        TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all())
                .with_process_duplication_enabled(true),
        )
        .build()
        .unwrap()
    }

    /// Creates and starts a root process.
    fn started_root(broker: &TestBroker) -> Arc<BrokerProcess> {
        let root = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        root.complete_start().unwrap();
        root
    }

    /// Opens a pidfd and returns it with the sink its readiness goes to.
    fn open_pidfd(
        process: &BrokerProcess,
        target: &BrokerProcess,
    ) -> (GuestFd, Arc<crate::readiness::tests::TestReadinessSink>) {
        let sink = readiness_sink();
        let process_id = target
            .process_id_in_namespace(process.pid_namespace())
            .unwrap();
        let FdResponse::Installed { first, .. } = process
            .initial_task()
            .unwrap()
            .create_pidfd(
                process,
                OpenProcessHandleRequest {
                    process_id,
                    flags: FileOpenFlags::NONE,
                },
                true,
                &(sink.clone() as Arc<dyn ReadinessSink>),
            )
            .unwrap()
        else {
            panic!("expected a pidfd")
        };
        (first, sink)
    }

    /// Returns the readiness published to `sink`, in order.
    fn published(sink: &crate::readiness::tests::TestReadinessSink) -> Vec<ReadinessFlags> {
        sink.published
            .lock()
            .unwrap()
            .iter()
            .map(|(_, readiness)| *readiness)
            .collect()
    }

    #[test]
    fn process_handles_become_readable_at_exit_and_closed_at_collection() {
        let broker = process_handle_broker();
        let root = started_root(&broker);
        let child = child_of(&root);
        let (pidfd, root_sink) = open_pidfd(&root, &child);
        let handle = root.fd_handle(pidfd).unwrap();
        // A duplicate in another process and a readiness queue entry see the
        // same changes.
        let other = started_root(&broker);
        let other_sink = readiness_sink();
        let duplicate = root
            .duplicate_object_reference_to(handle, &other, ObjectRights::WAIT)
            .unwrap();
        other
            .register_readiness(&(other_sink.clone() as Arc<dyn ReadinessSink>))
            .unwrap();
        let queue =
            crate::readiness_queue::create(&root, &(readiness_sink() as Arc<dyn ReadinessSink>))
                .unwrap();
        let interest = ReadinessQueueInterest {
            readiness: ReadinessFlags::READ,
            flags: ReadinessQueueEntryFlags::empty(),
            token: 7,
        };
        crate::readiness_queue::add(&root, queue, handle, 0, interest)
            .unwrap()
            .unwrap();
        // Every reference shares the status flags.
        let root = root.initial_task().unwrap();
        root.fd_status(
            pidfd,
            Some((
                FileOpenFlags::NONBLOCKING,
                FileOpenFlags::NONBLOCKING,
                false,
            )),
        )
        .unwrap();
        assert_eq!(
            other.get_status_flags(duplicate),
            Ok(FileStatusFlags {
                access: FileAccessMode::ReadWrite,
                flags: FileOpenFlags::NONBLOCKING,
            })
        );

        let poll = || root.fd_poll(1, &[1 << pidfd.0]).unwrap()[0].state;
        let ready = |flags| FdPollState::Ready {
            object: handle,
            flags,
        };
        assert_eq!(poll(), ready(ReadinessFlags::default()));
        run_to_exit(&child, EXITED);
        assert_eq!(other.check_readiness(duplicate), Ok(HANDLE_EXITED));
        assert_eq!(
            crate::readiness_queue::take_ready(&root, queue, 1),
            Ok(alloc::vec![ReadyEvent {
                token: 7,
                readiness: HANDLE_EXITED,
            }])
        );
        root.collect_child_exit(ChildSelector::Process(child.id()))
            .unwrap();
        assert_eq!(poll(), ready(HANDLE_RELEASED));
        for sink in [&root_sink, &other_sink] {
            assert_eq!(published(sink), [HANDLE_EXITED, HANDLE_RELEASED]);
        }
    }

    #[test]
    fn process_handles_close_when_their_process_goes_away_uncollected() {
        let broker = process_handle_broker();
        let root = started_root(&broker);
        let observer = started_root(&broker);

        // An exit the parent discards.
        root.set_child_exit_retention(false).unwrap();
        let discarded = child_of(&root);
        let (_, discarded_sink) = open_pidfd(&observer, &discarded);
        run_to_exit(&discarded, EXITED);
        assert_eq!(published(&discarded_sink), [HANDLE_EXITED, HANDLE_RELEASED]);
        root.set_child_exit_retention(true).unwrap();

        // A pending child that its creator cancels.
        let identity = root
            .allocate_child_process(AllocateChildRequest::new(root.initial_thread_id()))
            .unwrap();
        let cancelled = root
            .with_pending_child(identity.process_id, Arc::clone)
            .unwrap();
        let (_, cancelled_sink) = open_pidfd(&observer, &cancelled);
        root.cancel_child_process(identity.process_id).unwrap();
        assert_eq!(published(&cancelled_sink), [HANDLE_RELEASED]);

        // A starting child whose creator dies.
        let failed = child_of(&root);
        let (_, failed_sink) = open_pidfd(&observer, &failed);
        root.handle_owner_death();
        assert_eq!(published(&failed_sink), [HANDLE_RELEASED]);

        // A process torn down while still held.
        let torn_down = started_root(&broker);
        let (torn_down_fd, torn_down_sink) = open_pidfd(&observer, &torn_down);
        torn_down.cleanup(true);
        assert_eq!(published(&torn_down_sink), [HANDLE_RELEASED]);
        assert_eq!(
            crate::signal::send_pidfd(&observer.initial_task().unwrap(), torn_down_fd, 0),
            Err(BrokerError::PeerClosed)
        );

        // A process dropped without ever exiting.
        let (_, root_sink) = open_pidfd(&observer, &root);
        drop(root);
        assert_eq!(published(&root_sink), [HANDLE_RELEASED]);
    }

    #[test]
    fn a_process_handle_sees_a_withheld_exit_once_its_namespace_is_gone() {
        let broker = process_handle_broker();
        let root = started_root(&broker);
        let identity = root
            .allocate_child_process(AllocateChildRequest {
                new_pid_namespace: Some(PidNamespaceOptions::new(true, false)),
                ..AllocateChildRequest::new(root.initial_thread_id())
            })
            .unwrap();
        let first = root.take_child_process(identity.process_id).unwrap();
        let other = child_of(&first);
        other.complete_start().unwrap();
        let (pidfd, sink) = open_pidfd(&root, &first);

        run_to_exit(&first, EXITED);
        assert_eq!(
            root.initial_task()
                .unwrap()
                .fd_poll(1, &[1 << pidfd.0])
                .unwrap()[0]
                .state,
            FdPollState::Ready {
                object: root.fd_handle(pidfd).unwrap(),
                flags: ReadinessFlags::default(),
            }
        );
        run_to_exit(&other, EXITED);
        assert_eq!(published(&sink), [HANDLE_EXITED]);
    }

    #[test]
    fn a_process_handle_keeps_neither_its_process_nor_its_id() {
        let broker = process_handle_broker();
        // With four IDs, the next child gets the first child's ID.
        *broker.pid_namespace.id_allocator.lock() = crate::id::IdAllocator::new(4).unwrap();
        let root = started_root(&broker);
        let child = child_of(&root);
        let child_id = child.id();
        let (pidfd, _) = open_pidfd(&root, &child);
        run_to_exit(&child, EXITED);
        root.collect_child_exit(ChildSelector::Process(child_id))
            .unwrap();
        // The process is gone for its handles, even while still held.
        assert_eq!(
            crate::signal::send_pidfd(&root.initial_task().unwrap(), pidfd, 0),
            Err(BrokerError::PeerClosed)
        );
        drop(child);

        assert!(!broker.pid_namespace.is_registered(child_id));
        assert!(
            !broker
                .pid_namespace
                .id_allocator
                .lock()
                .is_allocated(child_id.0)
        );
        // The handle never reaches the process that reuses the ID.
        let reused = child_of(&root);
        assert_eq!(reused.id(), child_id);
        let signals = crate::signal::open(&reused, readiness_sink()).unwrap();
        assert_eq!(
            crate::signal::send_pidfd(&root.initial_task().unwrap(), pidfd, 15),
            Err(BrokerError::PeerClosed)
        );
        assert_eq!(
            crate::signal::take(&reused, signals),
            Err(BrokerError::WouldBlock)
        );
        run_to_exit(&reused, EXITED);
        assert_eq!(
            root.initial_task().unwrap().fd_pidfd_wait(
                &root,
                PidfdWaitTarget::Number(pidfd),
                true,
                Collect
            ),
            Ok(FdResponse::PidfdMissing { thread: false })
        );
        assert_eq!(
            root.collect_child_exit(ChildSelector::Process(child_id))
                .map(|exit| exit.process_id),
            Ok(child_id)
        );
    }

    #[test]
    fn a_process_handle_inherited_into_a_nested_namespace_cannot_signal_outside_it() {
        let broker = process_handle_broker();
        let root = started_root(&broker);
        let target = child_of(&root);
        let (pidfd, _) = open_pidfd(&root, &target);
        let identity = root
            .allocate_child_process(AllocateChildRequest {
                new_pid_namespace: Some(PidNamespaceOptions::default()),
                ..AllocateChildRequest::new(root.initial_thread_id())
            })
            .unwrap();
        let nested = root.take_child_process(identity.process_id).unwrap();
        let nested_sink = readiness_sink();
        nested
            .register_readiness(&(nested_sink.clone() as Arc<dyn ReadinessSink>))
            .unwrap();

        for signal in [0, 15] {
            assert_eq!(
                crate::signal::send_pidfd(&nested.initial_task().unwrap(), pidfd, signal),
                Err(BrokerError::PeerClosed)
            );
        }
        run_to_exit(&target, EXITED);
        assert_eq!(published(&nested_sink), [HANDLE_EXITED]);
    }

    #[test]
    fn a_process_handle_signals_its_process_and_selects_it_only_as_a_child() {
        let broker = process_handle_broker();
        let root = started_root(&broker);
        let child = child_of(&root);
        child.complete_start().unwrap();
        let sibling = child_of(&root);
        let grandchild = child_of(&child);
        let (pidfd, _) = open_pidfd(&root, &child);
        let (to_sibling, _) = open_pidfd(&child, &sibling);
        let (to_itself, _) = open_pidfd(&child, &child);
        let signals = crate::signal::open(&child, readiness_sink()).unwrap();

        let root = root.initial_task().unwrap();
        let child = child.initial_task().unwrap();
        crate::signal::send_pidfd(&root, pidfd, 15).unwrap();
        assert_eq!(
            crate::signal::take(&child, signals),
            Ok(SignalEvent::Signal(PendingSignal {
                thread: None,
                signal: 15,
                sender: root.id(),
            }))
        );
        assert_eq!(
            root.fd_pidfd_wait(&root, PidfdWaitTarget::Number(pidfd), true, Collect),
            Ok(FdResponse::Done)
        );
        // Neither a sibling nor the caller is a child, even with an exited
        // child of the caller to collect.
        run_to_exit(&sibling, EXITED);
        run_to_exit(&grandchild, EXITED);
        for selected in [to_sibling, to_itself] {
            assert_eq!(
                child.fd_pidfd_wait(&child, PidfdWaitTarget::Number(selected), true, Collect),
                Ok(FdResponse::PidfdMissing { thread: false })
            );
        }
        run_to_exit(&child, EXITED);
        assert!(matches!(
            root.fd_pidfd_wait(&root, PidfdWaitTarget::Number(pidfd), true, Collect),
            Ok(FdResponse::ChildExit(exit)) if exit.process_id == child.id()
        ));
    }

    #[test]
    fn pidfd_wait_retries_on_the_original_child_after_fd_reuse() {
        let broker = process_handle_broker();
        let root = started_root(&broker);
        let child = child_of(&root);
        let other = child_of(&root);
        let (pidfd, _) = open_pidfd(&root, &child);
        let root = root.initial_task().unwrap();
        let waits = [Peek, Collect].map(|mode| {
            let FdResponse::WouldBlock { retry, .. } = root
                .fd_pidfd_wait(&root, PidfdWaitTarget::Number(pidfd), false, mode)
                .unwrap()
            else {
                panic!("expected to wait for the original child")
            };
            (PidfdWaitTarget::Retry(retry), mode)
        });
        root.close_fd(pidfd).unwrap();
        let (replacement, _) = open_pidfd(&root, &other);
        assert_eq!(replacement, pidfd);
        run_to_exit(&child, EXITED);
        for (target, mode) in waits {
            assert!(matches!(
                root.fd_pidfd_wait(&root, target, false, mode),
                Ok(FdResponse::ChildExit(exit)) if exit.process_id == child.id()
            ));
            assert_eq!(child.is_released(), mode == Collect);
        }
        assert_eq!(
            root.fd_pidfd_wait(&root, PidfdWaitTarget::Number(replacement), true, Collect),
            Ok(FdResponse::Done)
        );
    }

    #[test]
    fn opening_a_process_handle_requires_the_wait_right() {
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::WRITE,
        ))
        .build()
        .unwrap();
        let root = started_root(&broker);
        let sink = readiness_sink();

        assert_eq!(
            root.open_process_handle(
                root.id(),
                FileOpenFlags::NONE,
                &(sink.clone() as Arc<dyn ReadinessSink>),
            ),
            Err(BrokerError::PolicyDenied)
        );
        assert!(sink.retired.lock().unwrap().is_empty());
    }
}
