// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker authority core independent of protocol envelopes and channels.
//!
//! `litebox_broker_core` owns broker-side object identity, reference lifetime,
//! rights checks, handle validity checks, and policy calls. It may use
//! shared semantic DTOs from `litebox_broker_protocol` for values that both the
//! local core and broker understand, such as handles and readiness state. It
//! deliberately has no dependency on protocol envelopes, channel traits, wire
//! codecs, Unix-socket transports, shared-memory rings, kernel traps, or any
//! other channel implementation.

#![no_std]
#![cfg_attr(verus_only, feature(proc_macro_hygiene))]
#![cfg_attr(verus_only, verifier::assume(externals_available_without_declaration))]

extern crate alloc;

#[cfg(any(test, feature = "test-std-platform"))]
extern crate std;

mod channel;
pub mod credential;
mod error;
pub mod event;
mod fd;
pub mod fs;
mod id;
pub mod job;
pub mod key;
mod object;
pub mod pid_namespace;
pub mod pipe;
mod policy;
mod process;
pub mod process_group;
mod pseudo_terminal;
mod quota;
pub mod random;
pub mod readiness;
pub mod readiness_queue;
pub mod security;
pub mod segment;
pub mod shared_futex;
pub mod signal;
pub mod signal_file;
pub mod socket;
pub mod stdio;
pub mod terminal;
pub mod timer;
pub mod transfer;
pub mod unix_socket;
pub mod vsock_socket;

#[cfg(any(test, feature = "test-std-platform"))]
pub mod test_platform;
#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use hashbrown::HashMap;
use litebox_broker_protocol::process::HostNames;
use litebox_broker_protocol::security::{CredentialVersion, Launch};
use litebox_broker_protocol::{ObjectHandle, ProcessId};
use spin::{Mutex, rwlock::RwLock};
use vlitebox_externals as _;
use vstd::prelude::*;

#[cfg(verus_only)]
#[path = "specs/external/core_s.rs"]
mod external_specs;

use credential::CredentialObject;
pub use error::BrokerError;
use fs::FileService;
use job::Job;
use object::ObjectReference;
pub use object::ObjectRights;
use pid_namespace::{PerNamespaceIds, PidNamespace};
pub use policy::{
    DestinationPortRange, DestinationRule, Ipv4Cidr, MAX_DESTINATION_RULES, PolicyEngine,
    PolicyProfile, SocketPolicy, SocketPolicyError, VsockPolicy, VsockPortRange,
};
use process::SharedHostNames;
pub use process::{
    AssociationCancellation, BrokerProcess, BrokerTask, CallerCredential, ChildImage, ProcessImage,
    ProcessKey, ProcessLifecycleSink, ProcessShutdown, ReleasedExit, ResourceLimitEnforcement,
};
use random::RandomProvider;
use socket::{BrokerSocketPorts, SocketAddressing, SocketProvider};
use timer::TimerProvider;
use vsock_socket::VsockProvider;

/// BrokerCore result type.
pub type Result<T> = core::result::Result<T, BrokerError>;

/// Broker-wide ceilings and per-process quotas for broker-owned authority state.
///
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
#[verus_verify]
pub struct BrokerCoreLimits {
    /// Maximum broker processes, across every PID namespace, that have not
    /// completed core teardown.
    pub max_processes: usize,
    /// Maximum live object references across all processes.
    pub max_references: usize,
    /// Maximum live object references owned by one process.
    pub max_references_per_process: usize,
    /// Maximum total capacity in bytes reserved by live pipes across all processes.
    pub max_total_pipe_capacity: usize,
    /// Maximum capacity in bytes reserved by live pipes created by one process.
    pub max_pipe_capacity_per_process: usize,
    /// Maximum total bytes queued in Unix sockets across all processes.
    pub max_total_unix_socket_bytes: usize,
    /// Maximum bytes queued in Unix sockets created by one process.
    pub max_unix_socket_bytes_per_process: usize,
    /// Maximum live platform socket resources across all processes.
    pub max_sockets: usize,
    /// Maximum live platform socket resources charged to one process: those it
    /// creates and those accepted through its listeners.
    pub max_sockets_per_process: usize,
    /// Maximum readiness queue entries across all processes.
    pub max_readiness_queue_entries: usize,
    /// Maximum readiness queue entries added by one process.
    pub max_readiness_queue_entries_per_process: usize,
    /// Maximum live broker-allocated thread IDs.
    pub max_threads: usize,
    /// Maximum live broker-allocated thread IDs owned by one process.
    pub max_threads_per_process: usize,
    /// Maximum children one process retains pending startup, in-place exit, or cancellation.
    pub max_pending_children_per_process: usize,
    /// Maximum size in bytes of one pending child's memory image.
    pub max_child_image_size: u64,
    /// Maximum total size in bytes of child memory images held by the broker.
    pub max_total_child_image_size: u64,
    /// Maximum files whose contents are in host shared memory at once.
    ///
    /// Each such file holds a broker descriptor or handle until it is deleted,
    /// so the limit is broker-wide only. Zero keeps every file in broker memory.
    pub max_shared_files: usize,
    /// Maximum live keyed shared segments, across all jobs. Zero disables
    /// segments.
    pub max_segments: usize,
    /// Maximum live keyed shared segments created by the processes of one job.
    pub max_segments_per_job: usize,
    /// Maximum size in bytes of one keyed shared segment.
    pub max_segment_size: u64,
    /// Maximum total page-rounded bytes of live keyed shared segments, across
    /// all jobs.
    pub max_total_segment_bytes: u64,
    /// Maximum total page-rounded bytes of live keyed shared segments created
    /// by the processes of one job.
    pub max_segment_bytes_per_job: u64,
    /// Maximum attachments of keyed shared segments that one process has at
    /// once.
    pub max_segment_attachments_per_process: u64,
    /// Maximum PID namespaces that processes have created, across all jobs.
    pub max_pid_namespaces: usize,
    /// Maximum PID namespaces created by the processes of one job.
    pub max_pid_namespaces_per_job: usize,
    /// Maximum PID namespaces created by one process.
    pub max_pid_namespaces_per_process: usize,
    /// Maximum bytes of keyring names, key names, payloads and entry overhead across all jobs.
    pub max_total_key_bytes: u64,
    pub max_key_bytes_per_job: u64,
    /// Maximum keys in one keyring, also capped so all IDs fit in one read.
    pub max_keys_per_keyring: usize,
    /// Maximum combined bytes of key names and payloads in one keyring.
    pub max_key_bytes_per_keyring: usize,
}

impl BrokerCoreLimits {
    /// Conservative default authority-state limits.
    pub const DEFAULT: Self = Self {
        max_processes: 1024,
        max_references: 4096,
        max_references_per_process: 1024,
        max_total_pipe_capacity: 64 * 1024 * 1024,
        max_pipe_capacity_per_process: 16 * 1024 * 1024,
        max_total_unix_socket_bytes: 64 * 1024 * 1024,
        max_unix_socket_bytes_per_process: 16 * 1024 * 1024,
        max_sockets: 1024,
        max_sockets_per_process: 256,
        max_readiness_queue_entries: 16384,
        max_readiness_queue_entries_per_process: 4096,
        max_threads: 4096,
        max_threads_per_process: 1024,
        max_pending_children_per_process: 1024,
        max_child_image_size: 1024 * 1024 * 1024,
        max_total_child_image_size: 4 * 1024 * 1024 * 1024,
        max_shared_files: fs::shared_storage::DEFAULT_MAX_SHARED_FILES,
        max_segments: 256,
        max_segments_per_job: 128,
        max_segment_size: 64 * 1024 * 1024,
        max_total_segment_bytes: 4 * 1024 * 1024 * 1024,
        max_segment_bytes_per_job: 1024 * 1024 * 1024,
        max_segment_attachments_per_process: 65_536,
        max_pid_namespaces: 1024,
        max_pid_namespaces_per_job: 256,
        max_pid_namespaces_per_process: 64,
        max_total_key_bytes: 16 * 1024 * 1024,
        max_key_bytes_per_job: 4 * 1024 * 1024,
        max_keys_per_keyring: 200,
        max_key_bytes_per_keyring: 256 * 1024,
    };

    /// Creates a broker core limit set.
    ///
    /// The reference and pipe-capacity process quotas initially match their
    /// broker-wide limits. Use [`Self::with_process_quotas`] to override them.
    pub const fn new(max_references: usize, max_total_pipe_capacity: usize) -> Self {
        Self {
            max_processes: Self::DEFAULT.max_processes,
            max_references,
            max_references_per_process: max_references,
            max_total_pipe_capacity,
            max_pipe_capacity_per_process: max_total_pipe_capacity,
            max_total_unix_socket_bytes: Self::DEFAULT.max_total_unix_socket_bytes,
            max_unix_socket_bytes_per_process: Self::DEFAULT.max_unix_socket_bytes_per_process,
            max_sockets: Self::DEFAULT.max_sockets,
            max_sockets_per_process: Self::DEFAULT.max_sockets_per_process,
            max_readiness_queue_entries: Self::DEFAULT.max_readiness_queue_entries,
            max_readiness_queue_entries_per_process: Self::DEFAULT
                .max_readiness_queue_entries_per_process,
            max_threads: Self::DEFAULT.max_threads,
            max_threads_per_process: Self::DEFAULT.max_threads_per_process,
            max_pending_children_per_process: Self::DEFAULT.max_pending_children_per_process,
            max_child_image_size: Self::DEFAULT.max_child_image_size,
            max_total_child_image_size: Self::DEFAULT.max_total_child_image_size,
            max_shared_files: Self::DEFAULT.max_shared_files,
            max_segments: Self::DEFAULT.max_segments,
            max_segments_per_job: Self::DEFAULT.max_segments_per_job,
            max_segment_size: Self::DEFAULT.max_segment_size,
            max_total_segment_bytes: Self::DEFAULT.max_total_segment_bytes,
            max_segment_bytes_per_job: Self::DEFAULT.max_segment_bytes_per_job,
            max_segment_attachments_per_process: Self::DEFAULT.max_segment_attachments_per_process,
            max_pid_namespaces: Self::DEFAULT.max_pid_namespaces,
            max_pid_namespaces_per_job: Self::DEFAULT.max_pid_namespaces_per_job,
            max_pid_namespaces_per_process: Self::DEFAULT.max_pid_namespaces_per_process,
            max_total_key_bytes: Self::DEFAULT.max_total_key_bytes,
            max_key_bytes_per_job: Self::DEFAULT.max_key_bytes_per_job,
            max_keys_per_keyring: Self::DEFAULT.max_keys_per_keyring,
            max_key_bytes_per_keyring: Self::DEFAULT.max_key_bytes_per_keyring,
        }
    }

    /// Creates a broker core limit set with explicit socket limits.
    ///
    /// The reference and pipe-capacity process quotas initially match their
    /// broker-wide limits. Use [`Self::with_process_quotas`] to override them.
    pub const fn new_with_all_limits(
        max_references: usize,
        max_total_pipe_capacity: usize,
        max_sockets: usize,
        max_sockets_per_process: usize,
    ) -> Self {
        Self {
            max_processes: Self::DEFAULT.max_processes,
            max_references,
            max_references_per_process: max_references,
            max_total_pipe_capacity,
            max_pipe_capacity_per_process: max_total_pipe_capacity,
            max_total_unix_socket_bytes: Self::DEFAULT.max_total_unix_socket_bytes,
            max_unix_socket_bytes_per_process: Self::DEFAULT.max_unix_socket_bytes_per_process,
            max_sockets,
            max_sockets_per_process,
            max_readiness_queue_entries: Self::DEFAULT.max_readiness_queue_entries,
            max_readiness_queue_entries_per_process: Self::DEFAULT
                .max_readiness_queue_entries_per_process,
            max_threads: Self::DEFAULT.max_threads,
            max_threads_per_process: Self::DEFAULT.max_threads_per_process,
            max_pending_children_per_process: Self::DEFAULT.max_pending_children_per_process,
            max_child_image_size: Self::DEFAULT.max_child_image_size,
            max_total_child_image_size: Self::DEFAULT.max_total_child_image_size,
            max_shared_files: Self::DEFAULT.max_shared_files,
            max_segments: Self::DEFAULT.max_segments,
            max_segments_per_job: Self::DEFAULT.max_segments_per_job,
            max_segment_size: Self::DEFAULT.max_segment_size,
            max_total_segment_bytes: Self::DEFAULT.max_total_segment_bytes,
            max_segment_bytes_per_job: Self::DEFAULT.max_segment_bytes_per_job,
            max_segment_attachments_per_process: Self::DEFAULT.max_segment_attachments_per_process,
            max_pid_namespaces: Self::DEFAULT.max_pid_namespaces,
            max_pid_namespaces_per_job: Self::DEFAULT.max_pid_namespaces_per_job,
            max_pid_namespaces_per_process: Self::DEFAULT.max_pid_namespaces_per_process,
            max_total_key_bytes: Self::DEFAULT.max_total_key_bytes,
            max_key_bytes_per_job: Self::DEFAULT.max_key_bytes_per_job,
            max_keys_per_keyring: Self::DEFAULT.max_keys_per_keyring,
            max_key_bytes_per_keyring: Self::DEFAULT.max_key_bytes_per_keyring,
        }
    }

    /// Returns these limits with explicit per-process reference and pipe-capacity quotas.
    ///
    /// A quota above its broker-wide limit is accepted; the broker-wide limit
    /// still applies, so the effective limit is the smaller value.
    #[must_use]
    pub const fn with_process_quotas(
        self,
        max_references_per_process: usize,
        max_pipe_capacity_per_process: usize,
    ) -> Self {
        Self {
            max_references_per_process,
            max_pipe_capacity_per_process,
            ..self
        }
    }

    #[must_use]
    pub const fn with_key_limits(
        self,
        (max_total_key_bytes, max_key_bytes_per_job): (u64, u64),
        max_keys_per_keyring: usize,
        max_key_bytes_per_keyring: usize,
    ) -> Self {
        Self {
            max_total_key_bytes,
            max_key_bytes_per_job,
            max_keys_per_keyring,
            max_key_bytes_per_keyring,
            ..self
        }
    }

    /// Returns these limits with explicit broker-wide and per-process quotas
    /// for bytes queued in Unix sockets.
    ///
    /// A per-process quota above the broker-wide limit is accepted; the
    /// broker-wide limit still applies.
    #[must_use]
    pub const fn with_unix_socket_limits(
        self,
        max_total_unix_socket_bytes: usize,
        max_unix_socket_bytes_per_process: usize,
    ) -> Self {
        Self {
            max_total_unix_socket_bytes,
            max_unix_socket_bytes_per_process,
            ..self
        }
    }

    /// Returns these limits with explicit broker-wide and per-process quotas
    /// for readiness queue entries.
    ///
    /// A per-process quota above the broker-wide limit is accepted; the
    /// broker-wide limit still applies.
    #[must_use]
    pub const fn with_readiness_queue_limits(
        self,
        max_readiness_queue_entries: usize,
        max_readiness_queue_entries_per_process: usize,
    ) -> Self {
        Self {
            max_readiness_queue_entries,
            max_readiness_queue_entries_per_process,
            ..self
        }
    }

    /// Returns these limits with an explicit broker process limit.
    #[must_use]
    pub const fn with_process_limit(self, max_processes: usize) -> Self {
        Self {
            max_processes,
            ..self
        }
    }

    /// Returns these limits with explicit broker-wide and per-process thread quotas.
    ///
    /// A per-process quota above the broker-wide limit is accepted; the
    /// broker-wide limit still applies.
    #[must_use]
    pub const fn with_thread_quotas(
        self,
        max_threads: usize,
        max_threads_per_process: usize,
    ) -> Self {
        Self {
            max_threads,
            max_threads_per_process,
            ..self
        }
    }

    /// Returns these limits with an explicit quota of children one process retains pending
    /// startup, in-place exit, or cancellation.
    #[must_use]
    pub const fn with_pending_child_limit(self, max_pending_children_per_process: usize) -> Self {
        Self {
            max_pending_children_per_process,
            ..self
        }
    }

    /// Returns these limits with explicit per-child and broker-wide child
    /// memory image size limits.
    ///
    /// A per-child limit above the broker-wide limit is accepted; the
    /// broker-wide limit still applies.
    #[must_use]
    pub const fn with_child_image_size_limits(
        self,
        max_child_image_size: u64,
        max_total_child_image_size: u64,
    ) -> Self {
        Self {
            max_child_image_size,
            max_total_child_image_size,
            ..self
        }
    }

    /// Returns these limits with an explicit limit on files in host shared memory.
    #[must_use]
    pub const fn with_shared_file_limit(self, max_shared_files: usize) -> Self {
        Self {
            max_shared_files,
            ..self
        }
    }

    /// Returns these limits with explicit broker-wide and per-job limits on
    /// keyed shared segments: their number and their page-rounded bytes, and
    /// the size of one.
    ///
    /// A per-job limit above its broker-wide limit is accepted; the
    /// broker-wide limit still applies.
    #[must_use]
    pub const fn with_segment_limits(
        self,
        (max_segments, max_segments_per_job): (usize, usize),
        (max_total_segment_bytes, max_segment_bytes_per_job): (u64, u64),
        max_segment_size: u64,
    ) -> Self {
        Self {
            max_segments,
            max_segments_per_job,
            max_segment_size,
            max_total_segment_bytes,
            max_segment_bytes_per_job,
            ..self
        }
    }
}

impl Default for BrokerCoreLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// The broker's kernel: the state that every process shares, whatever its PID
/// namespace, file service or job. It holds the policy, limits and service
/// providers, the object table, the process tree lock, and the counters behind
/// broker-wide limits.
///
/// A broker process may construct only one core for its process lifetime.
/// [`Self::new`] returns [`BrokerError::BrokerCoreAlreadyExists`] if a core has
/// already been constructed.
#[verus_verify]
pub struct BrokerCore {
    pub(crate) policy: PolicyEngine,
    pub(crate) limits: BrokerCoreLimits,
    /// The next [`ProcessKey`] to allocate.
    pub(crate) next_process_key: AtomicU64,
    pub(crate) key_ids: Arc<Mutex<id::IdAllocator>>,
    pub(crate) key_bytes: Arc<AtomicU64>,
    pub(crate) system_keys: spin::Once<key::SystemKeys>,
    /// The next credential version to allocate.
    pub(crate) next_credential_version: AtomicU64,
    /// Keyed shared segment IDs, byte usage and storage.
    pub(crate) segments: segment::SegmentService,
    /// The next [`PidNamespaceId`](pid_namespace::PidNamespaceId) to allocate.
    pub(crate) next_pid_namespace_id: AtomicU64,
    /// Broker-wide identities for procfs fd links and nonleader task entries.
    pub(crate) next_procfs_id: AtomicU64,
    /// PID namespaces that processes have created and that still exist.
    pub(crate) pid_namespaces: Arc<AtomicUsize>,
    /// Number of processes registered in any PID namespace.
    pub(crate) live_processes: AtomicUsize,
    /// Serializes changes to the process tree, namely parent and child links,
    /// exits and their collection, and process group and session membership,
    /// and selections over it.
    ///
    /// Lock order: a PID namespace's root lock, then this lock, then process
    /// state locks, then a PID namespace's registry and ID allocator, then
    /// process tree nodes.
    pub(crate) process_tree_lock: Arc<Mutex<()>>,
    /// Number of broker threads created and not normally retired.
    pub(crate) active_thread_count: AtomicUsize,
    pub(crate) next_reference_handle: RwLock<u64>,
    pub(crate) references: RwLock<HashMap<ObjectHandle, ObjectReference>>,
    pub(crate) pending_references: AtomicUsize,
    pub(crate) reserved_pipe_capacity: Arc<AtomicUsize>,
    pub(crate) reserved_sockets: Arc<AtomicUsize>,
    pub(crate) readiness_queue_entries: Arc<AtomicUsize>,
    pub(crate) unix_sockets: Arc<unix_socket::UnixSockets>,
    /// Futex wait queues in shared memory, across every process.
    pub(crate) shared_futexes: Arc<shared_futex::SharedFutexes>,
    /// Bytes of child memory images held by the broker.
    pub(crate) reserved_child_image_size: Arc<AtomicU64>,
    pub(crate) random_provider: Arc<dyn RandomProvider>,
    pub(crate) socket_provider: Arc<dyn SocketProvider>,
    /// How [`Self::socket_provider`] addresses sockets, read once at start.
    pub(crate) socket_addressing: SocketAddressing,
    pub(crate) vsock_provider: Option<Arc<dyn VsockProvider>>,
    pub(crate) timer_provider: Arc<dyn TimerProvider>,
    pub(crate) socket_ports: BrokerSocketPorts,
    pub(crate) tcp_interception: socket::TcpInterception,
}

static BROKER_CORE_CREATED: AtomicBool = AtomicBool::new(false);

impl BrokerCore {
    /// Creates the broker core with broker-wide limits and service providers.
    ///
    /// Without a `vsock_provider`, creating a vsock socket fails as unsupported
    /// before the policy is checked, so it reports `EAFNOSUPPORT` as Linux
    /// without vsock does (a stand-in provider would report `EACCES` first).
    /// Without a `segment_memory_provider`, keyed shared segments cannot be
    /// created.
    pub fn new(
        mut policy: PolicyEngine,
        limits: BrokerCoreLimits,
        socket_provider: Arc<dyn SocketProvider>,
        vsock_provider: Option<Arc<dyn VsockProvider>>,
        random_provider: Arc<dyn RandomProvider>,
        timer_provider: Arc<dyn TimerProvider>,
        segment_memory_provider: Option<Arc<dyn fs::shared_storage::SharedFileMemoryProvider>>,
    ) -> Result<Arc<Self>> {
        let segments = segment::SegmentService::new(&limits, segment_memory_provider)?;
        BROKER_CORE_CREATED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| BrokerError::BrokerCoreAlreadyExists)?;

        policy.guest = socket_provider.guest_ipv4();
        Ok(Arc::new(Self {
            socket_ports: BrokerSocketPorts::new(policy.guest),
            policy,
            limits,
            next_process_key: AtomicU64::new(1),
            key_ids: Arc::new(Mutex::new(id::IdAllocator::new(id::MAX_ALLOCATED_ID)?)),
            key_bytes: Arc::default(),
            system_keys: spin::Once::new(),
            next_credential_version: AtomicU64::new(1),
            segments,
            next_pid_namespace_id: AtomicU64::new(1),
            next_procfs_id: AtomicU64::new(1),
            pid_namespaces: Arc::new(AtomicUsize::new(0)),
            live_processes: AtomicUsize::new(0),
            process_tree_lock: Arc::new(Mutex::new(())),
            active_thread_count: AtomicUsize::new(0),
            next_reference_handle: RwLock::new(1),
            references: RwLock::new(HashMap::new()),
            pending_references: AtomicUsize::new(0),
            reserved_pipe_capacity: Arc::new(AtomicUsize::new(0)),
            reserved_sockets: Arc::new(AtomicUsize::new(0)),
            readiness_queue_entries: Arc::new(AtomicUsize::new(0)),
            unix_sockets: Arc::new(unix_socket::UnixSockets::new(&limits)),
            shared_futexes: Arc::default(),
            reserved_child_image_size: Arc::new(AtomicU64::new(0)),
            random_provider,
            socket_addressing: socket_provider.addressing(),
            socket_provider,
            vsock_provider,
            timer_provider,
            tcp_interception: socket::TcpInterception::default(),
        }))
    }

    /// Returns the configured authority-state limits.
    #[must_use]
    pub const fn limits(&self) -> BrokerCoreLimits {
        self.limits
    }

    /// Takes a credential version that no other credential state has had.
    pub(crate) fn allocate_credential_version(&self) -> Result<CredentialVersion> {
        credential::allocate_version(&self.next_credential_version)
    }

    pub(crate) fn allocate_reference_handle(&self) -> Result<ObjectHandle> {
        let mut next_reference_handle = self.next_reference_handle.write();
        let handle = ObjectHandle(*next_reference_handle);
        *next_reference_handle = handle
            .0
            .checked_add(1)
            .ok_or(BrokerError::ResourceExhausted)?;
        Ok(handle)
    }

    pub(crate) fn allocate_reference_handle_pair(&self) -> Result<(ObjectHandle, ObjectHandle)> {
        let mut next_reference_handle = self.next_reference_handle.write();
        let first = ObjectHandle(*next_reference_handle);
        let second = ObjectHandle(
            first
                .0
                .checked_add(1)
                .ok_or(BrokerError::ResourceExhausted)?,
        );
        *next_reference_handle = second
            .0
            .checked_add(1)
            .ok_or(BrokerError::ResourceExhausted)?;
        Ok((first, second))
    }

    /// Creates a root process, one with no parent, and its initial thread. The
    /// process is in `pid_namespace` and `job`, opens files through `fs`, and
    /// starts with the host names `host_names`, which no other root shares; its
    /// descendants share `job`, `fs` and those host names (until one takes a
    /// copy, see [`BrokerProcess::create_namespaces`], or moves a mount onto
    /// its root, see [`crate::fs::move_mount`]), and are in
    /// `pid_namespace` or in namespaces nested in it.
    ///
    /// `launch` comes from the host's trusted launch channel. The initial
    /// thread holds a credential with its term, user and native data, and its
    /// subject as the only slot. The process receives its presentation map
    /// unchanged, and each child its creator's map (see
    /// [`BrokerProcess::presentation`]).
    ///
    /// If `pid_namespace` has no first process yet, this process becomes it
    /// once its creation succeeds (see [`BrokerProcess::is_first_process`]);
    /// a process whose creation fails never does.
    ///
    /// The new process leads its own session and process group. If `terminal`
    /// is given, the session acquires it as its controlling terminal (see
    /// [`process_group`]).
    ///
    /// Returns `InvalidLaunch` if the model refuses `launch` (see
    /// [`Launch::validate`]), or `ResourceExhausted` if no credential version
    /// remains, both before creating anything. Returns `PeerClosed` if `job` is
    /// terminating. Returns `PolicyDenied` if
    /// `terminal` already controls another session or is assigned to another
    /// PID namespace. It also does so if `terminal` is a pseudo-terminal
    /// manager, which never becomes a controlling terminal. If the process
    /// gets no initial thread or can't acquire `terminal`, it is discarded
    /// before the error is returned.
    ///
    /// # Panics
    ///
    /// Panics if the namespace's ID allocator violates its range or
    /// uniqueness invariants.
    #[allow(clippy::too_many_arguments)]
    pub fn create_process(
        self: &Arc<Self>,
        caller_credential: CallerCredential,
        pid_namespace: &Arc<PidNamespace>,
        fs: &Arc<dyn FileService>,
        job: &Arc<Job>,
        host_names: HostNames,
        terminal: Option<Arc<dyn terminal::TerminalEndpoint>>,
        launch: Launch,
    ) -> Result<Arc<BrokerProcess>> {
        launch.validate().map_err(BrokerError::InvalidLaunch)?;
        let (credential, presentation) = launch.into_parts();
        let credential = CredentialObject::new(self, Arc::new(credential))?;
        let presentation = Arc::<[u8]>::from(presentation);
        let host_names = Arc::new(SharedHostNames::new(host_names));
        // Roots in a namespace are created one at a time, so the first one
        // registered is the first to start, which makes it the first process.
        let roots = pid_namespace.roots.lock();
        let process = {
            let _tree = self.process_tree_lock.lock();
            self.register_process(
                caller_credential,
                pid_namespace,
                fs,
                job,
                &host_names,
                &presentation,
                None,
                None,
            )?
        };
        // Acquire the terminal after everything else that can fail, so that
        // no later failure leaves it assigned to this namespace. Acquire it
        // before recording the first process, so that a root doesn't become the
        // first process if it can't acquire the terminal.
        let started = process.create_initial_thread(credential).and_then(|()| {
            terminal.map_or(Ok(()), |terminal| {
                process_group::acquire(&process, &terminal)
            })
        });
        if started.is_ok() {
            pid_namespace.record_first_process(&process);
        }
        drop(roots);
        if let Err(error) = started {
            process.discard(error);
            return Err(error);
        }
        Ok(process)
    }

    /// Counts and registers one process, without an initial thread, in
    /// `pid_namespace` and `job`, opening files through `fs` and using the
    /// host names `host_names` and presentation map `presentation`. With
    /// `parent`, the process is its child, `parent` must have the same `job`,
    /// and `pid_namespace` is `parent`'s namespace or one nested in it. `fs` is
    /// the creator's, which may differ from `parent`'s.
    ///
    /// This publishes the process before its creation is final: a caller whose
    /// later step fails undoes the registration by discarding the process. So
    /// everything done here must be undone by discarding it; anything that
    /// can't be, such as recording a namespace's first process, happens only
    /// once creation succeeds.
    ///
    /// The caller holds the process tree lock, which orders a new child link
    /// against the parent's exit. Returns `PeerClosed` if `job` is
    /// terminating.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn register_process(
        self: &Arc<Self>,
        caller_credential: CallerCredential,
        pid_namespace: &Arc<PidNamespace>,
        fs: &Arc<dyn FileService>,
        job: &Arc<Job>,
        host_names: &Arc<SharedHostNames>,
        presentation: &Arc<[u8]>,
        parent: Option<&Arc<BrokerProcess>>,
        creator: Option<&Arc<BrokerProcess>>,
    ) -> Result<Arc<BrokerProcess>> {
        // An ended namespace takes no new process. Callers hold the tree
        // lock, under which a namespace ends.
        if pid_namespace.has_ended() {
            return Err(BrokerError::PeerClosed);
        }
        // Counts the process until cleanup removes it from the registry.
        self.live_processes
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |live| {
                (live < self.limits.max_processes).then_some(live + 1)
            })
            .map_err(|_| BrokerError::ResourceExhausted)?;
        // A process is registered in its namespace and every namespace above,
        // whose registries are locked top level first.
        let chain = pid_namespace.chain();
        let mut registries = chain
            .iter()
            .rev()
            .map(|namespace| namespace.processes.write())
            .collect::<Vec<_>>();
        let process = job.add(|| {
            for registry in &mut registries {
                registry
                    .try_reserve(1)
                    .map_err(|_| BrokerError::OutOfMemory)?;
            }
            let key = ProcessKey::allocate(&self.next_process_key)?;
            if let Some(parent) = parent {
                parent.reserve_child()?;
            }
            let ids = Arc::new(PerNamespaceIds::create(pid_namespace)?);
            let process = Arc::new(BrokerProcess::new(
                Arc::clone(self),
                Arc::clone(fs),
                Arc::clone(job),
                Arc::clone(host_names),
                Arc::clone(presentation),
                Arc::clone(&ids),
                key,
                parent,
                creator,
                caller_credential,
            ));
            for (registry, (_, id)) in registries.iter_mut().zip(ids.iter().rev()) {
                assert!(
                    registry
                        .insert(ProcessId(id), Arc::downgrade(&process))
                        .is_none(),
                    "the ID allocator returned an occupied process ID"
                );
            }
            if let Some(parent) = parent {
                parent.add_child(Arc::clone(&process));
            }
            Ok(process)
        });
        if process.is_err() {
            self.live_processes.fetch_sub(1, Ordering::Relaxed);
        }
        process
    }
}
