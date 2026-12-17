// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Process/thread related syscalls.

use crate::syscalls::signal::{
    PendingSignals, SignalHandlersInner, SignalState, child_termination, siginfo_child,
    siginfo_kill_from, siginfo_tkill_from,
};
use crate::{ShimPlatform, Task, UserPtr, UserPtrMut};
use alloc::boxed::Box;
use alloc::collections::btree_map::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::cell::Cell;
use core::mem::offset_of;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::time::Duration;
#[cfg(target_arch = "aarch64")]
use litebox::arch::aarch64::vector::SveVectorLength;
use litebox::event::observer::Observer;
use litebox::event::polling::{Pollee, TryOpError};
use litebox::event::wait::WaitError;
use litebox::event::{Events, IOPollable as _};
use litebox::mm::page::{NonZeroAddress, NonZeroPageSize};
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use litebox::platform::ArchSpecificRegister;
use litebox::platform::RawConstPointer as _;
use litebox::platform::TimerHandle;
use litebox::platform::{ForkError, ForkResult, ProcessHandle, ProcessProvider};
use litebox::process::{PendingChild, ProcessError};
use litebox::sync::{Mutex, RwLock};
use litebox::utils::TruncateExt as _;
use litebox_broker_protocol::fd::{FdOperation, FdResponse, GuestFd, IoTarget, PidfdWaitTarget};
use litebox_broker_protocol::process::MAX_CHILD_MEMORY_WRITE_SIZE;
use litebox_broker_protocol::process::{
    AllocateChildRequest, ChildExit, ChildSelector, ChildWaitMode, CloneIo,
    CreateNamespacesRequest, PidNamespaceOptions, ProcessExitStatus, ResourceKind, ResourceLimit,
    ThreadInfo,
};
use litebox_broker_protocol::process_group::ProcessGroupMembership;
use litebox_broker_protocol::signal::{SignalEvent, SignalTarget};
use litebox_broker_protocol::{ProcessGroupId, ProcessId, ThreadId};
#[cfg(target_arch = "aarch64")]
use litebox_common_linux::SveSetVlFlags;
use litebox_common_linux::program_startup::{ForkMemoryRegion, LinuxForkStartup};
use litebox_common_linux::signal::{CLD_EXITED, Siginfo, SiginfoChild, Signal};
use litebox_common_linux::vmem::VmFlags;
use litebox_common_linux::{
    ArchPrctlArg, CloneFlags, IntervalTimer, ItimerVal, PrctlArg, ResourceLimitValues, Rlimit,
    Rusage, SchedParam, SchedPolicy, TimeParam, Tms, WaitIdType, WaitOptions, clock_ticks,
    errno::Errno, program_startup::LinuxProgramStartup,
};
use litebox_common_linux::{
    PAGE_SIZE,
    vmem::{CreatePagesFlags, MappingError},
};
use litebox_common_linux::{ProtFlags, SetIds};
use litebox_platform::sync::{RawMutex as _, RawMutexProvider};
use litebox_platform::time::{Instant as _, SystemTime as _, TimeProvider};
use zerocopy::{FromZeros as _, IntoBytes as _};

/// Whether `fork` copies the process into a fresh runner where it cannot fork natively.
///
/// On AArch64 this needs the `aarch64_copy_based_fork` feature: the fresh runner's new
/// pointer-authentication keys cannot authenticate return addresses the parent signed, so runners
/// must disable pointer authentication if this is set.
pub const COPY_BASED_FORK: bool = cfg!(any(
    not(target_arch = "aarch64"),
    feature = "aarch64_copy_based_fork"
));

/// Writes the resource usage of the child whose exit is `exit` to `rusage`, if given.
///
/// Like Linux, the child's usage includes that of the children it waited for.
fn write_child_rusage<Platform: ShimPlatform>(
    rusage: Option<UserPtrMut<Rusage>>,
    exit: &ChildExit,
) -> Result<(), Errno> {
    if let Some(rusage) = rusage {
        let cpu_time = exit.cpu_time.saturating_add(exit.children_cpu_time);
        let usage = Rusage::from_cpu_time(cpu_time.user, cpu_time.system);
        rusage
            .write_at_offset::<Platform>(0, usage)
            .ok_or(Errno::EFAULT)?;
    }
    Ok(())
}

trait StartRunner: Send + Sync {
    /// Requires the same guarantees as [`ForkLauncher::start`].
    unsafe fn start(
        &self,
        child: &PendingChild,
        startup: &[u8],
    ) -> Result<(), ForkError<ProcessError>>;
}

/// Runner-specific transport and bootstrap operations used by [`ForkLauncher`].
pub trait ForkRunner<Platform: ProcessProvider>: Send + Sync + 'static {
    /// Per-child state that the child's runner uses to reach the broker.
    ///
    /// The parent drops its copy once it has encoded the runner descriptor, before the broker
    /// waits for the child, and the child receives its own copy in [`Self::run_child`].
    type ControlChannel;

    /// Creates the control channel for `child` immediately before forking.
    ///
    /// Returning [`ForkError::Unsupported`] requests copy-based startup instead, which fails the
    /// fork without [`COPY_BASED_FORK`].
    fn create_control_channel(
        &self,
        child: &PendingChild,
    ) -> Result<Self::ControlChannel, ForkError<ProcessError>>;

    /// Encodes the child runner's host identity, and its control endpoint where the platform
    /// needs one, for broker adoption.
    ///
    /// Host process identity lookup failures must return [`ProcessError::ServiceFailed`].
    fn encode_runner_descriptor(
        &self,
        process: &Platform::ProcessHandle,
        channel: &Self::ControlChannel,
    ) -> Result<Vec<u8>, ProcessError>;

    /// Rebuilds the child's runtime and resumes the guest without returning or unwinding.
    ///
    /// # Safety
    ///
    /// The caller must be the sole thread in a newly forked process and must never return through
    /// the copied guest-thread stack. Inherited runtime state must not be used until rebuilt.
    unsafe fn run_child(&self, channel: Self::ControlChannel) -> !;
}

struct RunnerLauncher<Platform, Runner> {
    runner: Runner,
    _platform: core::marker::PhantomData<fn() -> Platform>,
}

impl<Platform: ProcessProvider, Runner: ForkRunner<Platform>> StartRunner
    for RunnerLauncher<Platform, Runner>
{
    unsafe fn start(
        &self,
        child: &PendingChild,
        startup: &[u8],
    ) -> Result<(), ForkError<ProcessError>> {
        let control_channel = self.runner.create_control_channel(child)?;
        // TODO: Quiesce runner helper threads, such as the broker notification receiver, across
        // the clone so the child never inherits a lock one of them held mid-update.
        // SAFETY: The caller keeps sibling guest threads paused. ForkLauncher::new guarantees
        // a clone-safe runner whose child bootstrap never returns or unwinds.
        match unsafe { Platform::fork_process() } {
            Ok(ForkResult::Parent(process)) => {
                let descriptor = self
                    .runner
                    .encode_runner_descriptor(&process, &control_channel);
                // Only the child keeps the channel: the broker relies on EOF to notice the
                // child's exit during setup.
                drop(control_channel);
                // The broker waits for the clone to associate before answering, so the clone is
                // resumed first.
                let result = descriptor.and_then(|descriptor| {
                    process.resume().map_err(|error| {
                        litebox_util_log::error!("failed to resume native fork child: {error}");
                        ProcessError::ServiceFailed
                    })?;
                    child.start_with_existing_runner(&descriptor, startup)
                });
                if result.is_err()
                    && let Err(error) = process.terminate()
                {
                    litebox_util_log::error!("failed to terminate native fork child: {error}");
                }
                result.map_err(ForkError::Failed)
            }
            // SAFETY: This is the new child, under the bootstrap contract of ForkLauncher::new.
            Ok(ForkResult::Child) => unsafe { self.runner.run_child(control_channel) },
            Err(error) => {
                drop(control_channel);
                match error {
                    ForkError::Unsupported => Err(ForkError::Unsupported),
                    ForkError::Failed(error) => {
                        litebox_util_log::error!("native process cloning failed: {error}");
                        Err(ForkError::Failed(ProcessError::Unavailable))
                    }
                }
            }
        }
    }
}

/// Launcher for native fork children.
pub struct ForkLauncher {
    runner: Box<dyn StartRunner>,
}

impl ForkLauncher {
    /// Creates a launcher using the runner's transport and bootstrap operations.
    ///
    /// The parent encodes the child runner's descriptor and resumes a suspended child before the
    /// broker adopts it. The child receives its copy of the control channel and the runner's
    /// inherited state.
    ///
    /// # Safety
    ///
    /// The runner and its control-channel state must be clone-safe for
    /// [`ForkRunner::run_child`] immediately after [`ProcessProvider::fork_process`], with
    /// only the calling thread present. The bootstrap must rebuild the child's runtime state and
    /// must neither return nor unwind through the copied shim task.
    pub unsafe fn new<Platform: ProcessProvider + 'static>(
        runner: impl ForkRunner<Platform>,
    ) -> Self {
        Self {
            runner: Box::new(RunnerLauncher::<Platform, _> {
                runner,
                _platform: core::marker::PhantomData,
            }),
        }
    }

    /// Starts `child` from the finalized Linux startup payload.
    ///
    /// `Unsupported` requests copy-based startup, or fails the fork without [`COPY_BASED_FORK`],
    /// before any native child is created. A control connection the runner already obtained for
    /// the pending child stays attached to it, and copy-based startup discards it. Other failures
    /// propagate without retrying.
    ///
    /// # Safety
    ///
    /// All other relevant guest threads must remain paused until this call returns. Exited
    /// threads' host state must be quiescent for cloning. The startup payload must describe the
    /// calling thread and its process's current, stable guest state.
    /// Any memory state retained by the runner must describe the same process and have no held
    /// locks or users that survive only in the copied runtime.
    pub unsafe fn start(
        &self,
        child: &PendingChild,
        startup: &[u8],
    ) -> Result<(), ForkError<ProcessError>> {
        // SAFETY: The caller supplies the pause and snapshot guarantees required by start.
        unsafe { self.runner.start(child, startup) }
    }
}

/// Process-management-related state on [`Task`].
pub(crate) struct ThreadState<Platform: ShimPlatform> {
    init_state: Cell<ThreadInitState>,
    process: Arc<ProcessState<Platform>>,
    /// Thread state that can be accessed from a remote thread.
    remote: Arc<ThreadRemote<Platform>>,
    tid: Cell<Option<i32>>,
    /// When a thread whose `clear_child_tid` is not `None` terminates, and it shares memory with other threads,
    /// the kernel writes 0 to the address specified by `clear_child_tid` and then executes:
    ///
    /// futex(clear_child_tid, FUTEX_WAKE, 1, NULL, NULL, 0);
    ///
    /// This operation wakes a single thread waiting on the specified memory location via futex.
    /// Any errors from the futex wake operation are ignored.
    clear_child_tid: Cell<Option<UserPtrMut<i32>>>,
    /// The purpose of the robust futex list is to ensure that if a thread accidentally fails to unlock a futex before
    /// terminating or calling execve(2), another thread that is waiting on that futex is notified that the former owner
    /// of the futex has died. This notification consists of two pieces: the FUTEX_OWNER_DIED bit is set in the futex word,
    /// and the kernel performs a futex(2) FUTEX_WAKE operation on one of the threads waiting on the futex.
    robust_list: Cell<Option<UserPtr<litebox_common_linux::RobustListHead>>>,
    /// What `restart_syscall` resumes, like Linux's `restart_block`.
    restart_block: Cell<Option<RestartBlock<<Platform as TimeProvider>::Instant>>>,
    /// Linux `no_new_privs` (`PR_SET_NO_NEW_PRIVS`), which can't be cleared once set. Threads and
    /// processes created by this thread start with a copy, and `execve` keeps it. Nothing else
    /// reads it yet, as LiteBox has no `execve` that grants privileges.
    pub(crate) no_new_privs: Cell<bool>,
    /// Linux `TIF_SVE_VL_INHERIT`: whether the last `PR_SVE_SET_VL` set `PR_SVE_VL_INHERIT`.
    /// Threads and processes created by this thread start with a copy, and `execve` keeps it.
    #[cfg(target_arch = "aarch64")]
    pub(crate) sve_vl_inherit: Cell<bool>,
}

// TODO: remove once we figure out how to handle Send/Sync for raw pointers.
unsafe impl<Platform: ShimPlatform> Send for ThreadState<Platform> {}

/// The state of a syscall interrupted with [`Errno::ERESTART_RESTARTBLOCK`], which
/// `restart_syscall` resumes.
#[derive(Clone, Copy)]
pub(super) enum RestartBlock<Instant> {
    Nanosleep {
        deadline: Instant,
        remain: TimeParam,
    },
    Futex {
        addr: UserPtrMut<u32>,
        flags: litebox_common_linux::FutexFlags,
        val: u32,
        bitset: Option<core::num::NonZeroU32>,
        deadline: Instant,
    },
    Poll {
        fds: UserPtrMut<litebox_common_linux::Pollfd>,
        nfds: usize,
        deadline: Option<Instant>,
    },
}

/// The UTS and IPC namespace flags, which need the permission check.
const UTS_AND_IPC_NAMESPACE_FLAGS: CloneFlags = CloneFlags::NEWUTS.union(CloneFlags::NEWIPC);

/// The flags Linux's `setns` accepts with a pidfd (`check_setns_flags`).
const SETNS_PIDFD_FLAGS: CloneFlags = CloneFlags::NEWNS
    .union(CloneFlags::NEWUTS)
    .union(CloneFlags::NEWIPC)
    .union(CloneFlags::NEWNET)
    .union(CloneFlags::NEWTIME)
    .union(CloneFlags::NEWUSER)
    .union(CloneFlags::NEWPID)
    .union(CloneFlags::NEWCGROUP);

/// How a new child process relates to the process creating it.
#[derive(Clone, Copy)]
struct ChildRelation {
    /// Whether the child is the first process of a new PID namespace, with
    /// `PidNamespaceOptions::INIT`.
    new_pid_namespace: bool,
    /// Whether the child's parent is the creating process's parent.
    sibling: bool,
    /// Which of its creator's UTS, IPC, and mount namespaces the child does not share.
    new_namespaces: CloneFlags,
    share_io: CloneFlags,
}

impl ChildRelation {
    /// A plain child, in the PID namespace for the creating process's children, sharing its UTS,
    /// IPC, and mount namespaces.
    const CHILD: Self = Self {
        new_pid_namespace: false,
        sibling: false,
        new_namespaces: CloneFlags::empty(),
        share_io: CloneFlags::empty(),
    };
}

/// The latest time since boot a sleep or wait can last until, like Linux's `KTIME_MAX`.
const MAX_SLEEP_SINCE_BOOT: Duration = Duration::from_nanos(i64::MAX.cast_unsigned());

impl<Platform: ShimPlatform> ThreadState<Platform> {
    /// Creates the main thread of a new process with resource `limits`, which holds the broker's
    /// `initial_thread` for it, if any.
    pub fn new_process(
        pid: i32,
        initial_thread: Option<litebox::thread::Thread>,
        signals: &SignalState<Platform>,
        limits: ResourceLimitValues,
    ) -> Self {
        let remote = Arc::new(ThreadRemote::new(signals.active_pending_queue(), ALL_CPUS));
        Self {
            init_state: Cell::new(ThreadInitState::None),
            process: Arc::new(ProcessState::new(
                pid,
                remote.clone(),
                initial_thread,
                limits,
            )),
            remote,
            tid: Cell::new(Some(pid)),
            clear_child_tid: Cell::new(None),
            robust_list: Cell::new(None),
            restart_block: Cell::new(None),
            no_new_privs: Cell::new(false),
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit: Cell::new(false),
        }
    }

    pub(crate) fn new_thread(&self, tid: i32, signals: &SignalState<Platform>) -> Option<Self> {
        let remote =
            self.process
                .attach_thread(tid, signals.active_pending_queue(), self.cpu_affinity())?;
        Some(Self {
            init_state: Cell::new(ThreadInitState::None),
            process: self.process.clone(),
            remote,
            tid: Cell::new(Some(tid)),
            clear_child_tid: Cell::new(None),
            robust_list: Cell::new(None),
            // Like Linux, a new thread starts with a copy of the creating thread's.
            restart_block: Cell::new(self.restart_block.get()),
            no_new_privs: Cell::new(self.no_new_privs.get()),
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit: Cell::new(self.sve_vl_inherit.get()),
        })
    }

    /// Returns the CPUs this thread may run on.
    fn cpu_affinity(&self) -> u32 {
        self.remote.cpu_affinity.load(Ordering::Relaxed)
    }

    /// Sets the CPUs this thread may run on to those in `cpus` that exist, unless none do.
    pub(crate) fn set_cpu_affinity(&self, cpus: u32) {
        if cpus & ALL_CPUS != 0 {
            self.remote
                .cpu_affinity
                .store(cpus & ALL_CPUS, Ordering::Relaxed);
        }
    }

    /// The private signal queue that remains attached to this thread across exec rebinding.
    pub(super) fn thread_pending_queue(&self) -> &Arc<Mutex<Platform, PendingSignals>> {
        &self.remote.pending_signals
    }

    /// Prepares the initial thread of a process duplicated by `fork` to return zero from the
    /// `fork` with the rest of `registers`, `vector_state`, and `thread_pointer` as its thread
    /// pointer (the FS base on x86-64, `TPIDR_EL0` on AArch64, `tp` on RISC-V), storing its
    /// thread ID at `set_child_tid` and clearing `clear_child_tid` when it exits, unless they are
    /// zero.
    pub(crate) fn set_forked_init_state(
        &self,
        mut registers: litebox_common_linux::PtRegs,
        vector_state: Box<litebox_common_linux::GuestVectorState>,
        thread_pointer: usize,
        set_child_tid: usize,
        clear_child_tid: usize,
    ) {
        registers.set_syscall_result(0);
        let user_ptr = |address: usize| (address != 0).then(|| UserPtrMut::from_usize(address));
        self.init_state.set(ThreadInitState::Forked {
            registers: Box::new(registers),
            vector_state,
            thread_pointer,
            set_child_tid: user_ptr(set_child_tid),
        });
        self.clear_child_tid.set(user_ptr(clear_child_tid));
    }

    /// Saves what `restart_syscall` resumes, returning [`Errno::ERESTART_RESTARTBLOCK`] for the
    /// interrupted syscall to fail with, like Linux's `set_restart_fn`.
    pub(super) fn save_restart_block(
        &self,
        block: RestartBlock<<Platform as TimeProvider>::Instant>,
    ) -> Errno {
        self.restart_block.set(Some(block));
        Errno::ERESTART_RESTARTBLOCK
    }

    /// Discards what `restart_syscall` would resume.
    pub(crate) fn discard_restart_block(&self) {
        self.restart_block.set(None);
    }

    /// Removes this thread's ID and returns whether it was the last attached thread.
    /// The process keeps counting the thread until this state is dropped.
    pub(crate) fn remove_thread_id(&self) -> bool {
        self.tid
            .take()
            .is_some_and(|tid| self.process.remove_thread(tid))
    }

    fn tid(&self) -> i32 {
        self.tid
            .get()
            .expect("an active task must be attached to its process")
    }

    /// Rebinds the sole surviving exec caller to the process leader ID.
    ///
    /// Returns the former nonleader thread ID, or `None` if the caller was
    /// already the process leader.
    fn rebind_for_exec(&self, pid: i32) -> Option<i32> {
        let old_tid = self.tid();
        if old_tid == pid {
            return None;
        }

        self.process.rebind_thread(old_tid, pid);
        assert_eq!(
            self.tid.replace(Some(pid)),
            Some(old_tid),
            "exec caller must remain attached during identity rebinding"
        );
        Some(old_tid)
    }
}

impl<Platform: ShimPlatform> Drop for ThreadState<Platform> {
    fn drop(&mut self) {
        // Every thread state is counted by its process from creation until now.
        self.remove_thread_id();
        self.process.complete_thread_detach();
    }
}

/// The children a wait considers.
enum WaitTarget {
    /// The children a selector matches.
    Children(ChildSelector),
    /// The child process a pidfd refers to.
    Pidfd(PidfdWaitTarget),
}

/// Keeps the other threads of a process paused for `fork` until dropped.
struct ForkPause<'a, Platform: ShimPlatform> {
    process: &'a ProcessState<Platform>,
}

impl<Platform: ShimPlatform> Drop for ForkPause<'_, Platform> {
    fn drop(&mut self) {
        let mut inner = self.process.inner.lock();
        inner.pausing_thread = None;
        self.process
            .fork_pause
            .underlying_atomic()
            .store(0, Ordering::Release);
        drop(inner);
        self.process.fork_pause.wake_all();
    }
}

/// Thread state that can be accessed from a remote thread.
struct ThreadRemote<Platform: ShimPlatform> {
    /// Always set under the process `inner` lock, but can be read without
    /// locking.
    is_exiting: AtomicBool,
    /// Handle to interrupt waits on this thread.
    handle: once_cell::race::OnceBox<litebox::event::wait::ThreadHandle<Platform>>,
    pending_signals: Arc<Mutex<Platform, PendingSignals>>,
    /// The CPUs `sched_setaffinity` last allowed this thread, a nonempty subset of [`ALL_CPUS`].
    cpu_affinity: AtomicU32,
}

impl<Platform: ShimPlatform> ThreadRemote<Platform> {
    fn new(pending_signals: Arc<Mutex<Platform, PendingSignals>>, cpu_affinity: u32) -> Self {
        Self {
            is_exiting: AtomicBool::new(false),
            handle: once_cell::race::OnceBox::new(),
            pending_signals,
            cpu_affinity: AtomicU32::new(cpu_affinity),
        }
    }

    fn interrupt(&self) {
        if let Some(handle) = self.handle.get() {
            handle.interrupt();
        }
    }
}

/// A Linux process, which may have multiple threads.
pub(crate) struct ProcessState<Platform: ShimPlatform> {
    /// Number of threads in this process. Always updated under the `inner`
    /// mutex lock.
    nr_threads: <Platform as RawMutexProvider>::RawMutex,
    /// One while a thread pauses the others for `fork`, which block on it. Always updated under
    /// the `inner` mutex lock.
    fork_pause: <Platform as RawMutexProvider>::RawMutex,
    inner: Arc<Mutex<Platform, ProcessInner<Platform>>>,
    /// Notified when a child's exit or removal is taken from `signals`, waking the threads waiting
    /// for a child.
    child_exits: Pollee<Platform>,
    /// Whether this process is a child subreaper (`PR_SET_CHILD_SUBREAPER`). Held while the
    /// broker is updated, so concurrent changes apply in order.
    child_subreaper: Mutex<Platform, bool>,
    /// Whether this process's children go into a PID namespace other than its own (Linux's
    /// `pid_ns_for_children`), which survives `execve`.
    children_pid_namespace_nested: AtomicBool,
    /// Whether this process is an init process: the first process of a PID namespace that ends
    /// with it, as the namespaces this shim creates do. Like Linux (`SIGNAL_UNKILLABLE`), an init
    /// process is exempt from default actions: a signal it has no handler for is dropped, except
    /// `SIGKILL` and `SIGSTOP` sent from outside its namespace. A fault it doesn't handle ends the
    /// exemption, clearing this.
    pub(crate) init_process: AtomicBool,
    /// Whether this process is dumpable (`PR_SET_DUMPABLE`). As in Linux, which keeps this with
    /// the address space, a `vfork` child shares its parent's, `fork` copies it, and `execve` sets
    /// it back to true. Nothing else reads it yet, as LiteBox has no core dumps or `ptrace`.
    pub(crate) dumpable: AtomicBool,
    /// Signals other processes send to this process and its children's exits, once opened.
    signals: once_cell::race::OnceBox<litebox::process::Signals<Platform>>,
    /// Watcher of `signals`.
    signal_watcher: Arc<SignalWatcher<Platform>>,
    /// Resource limits for this process.
    pub(crate) limits: ResourceLimits<Platform>,
    /// Process-wide alarm timer.
    pub(crate) alarm_timer: Mutex<Platform, Alarm<Platform>>,
    /// The page whose code returns from a signal handler, which a handler returns to without
    /// `SA_RESTORER`.
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    pub(crate) sigreturn_trampoline: Mutex<Platform, Option<usize>>,
    /// The broker thread created with this process, held until the process ends to keep the broker
    /// from giving its ID to another of this process's threads.
    initial_thread: Option<litebox::thread::Thread>,
}

/// A thread of another process that `tkill` or `tgkill` signals.
pub(super) struct RemoteThread {
    /// The thread, or `None` for a main thread that its process has yet to create or that has
    /// ended.
    pub(super) target: Option<SignalTarget>,
    /// Whether the thread is its process's main thread.
    pub(super) is_main: bool,
}

/// Watcher of the signals other processes send to a process and its children's exits, which
/// interrupts its threads to take them.
struct SignalWatcher<Platform: ShimPlatform> {
    /// Set when a signal or child exit may have arrived since signals were last taken.
    changed: AtomicBool,
    /// Held while taking signals, so a forced take waits for one in progress to queue the
    /// signals it took.
    taking: Mutex<Platform, ()>,
    /// The process's locked state, to interrupt its threads.
    process: Arc<Mutex<Platform, ProcessInner<Platform>>>,
}

impl<Platform: ShimPlatform> Observer<Events> for SignalWatcher<Platform> {
    fn on_events(&self, events: &Events) {
        if events.is_empty() {
            return;
        }
        self.changed.store(true, Ordering::SeqCst);
        interrupt_threads(&self.process, None);
    }
}

pub(crate) struct Alarm<Platform: ShimPlatform> {
    /// Handle for the alarm timer.
    pub(crate) handle: Option<<Platform as litebox::platform::TimerProvider>::TimerHandle>,
    /// The deadline for the alarm.
    pub(crate) deadline: Option<<Platform as TimeProvider>::Instant>,
}

impl<Platform: ShimPlatform> Alarm<Platform> {
    /// Returns the time remaining until [`Self::deadline`], or zero if the
    /// alarm is not armed or its deadline has already passed.
    pub(crate) fn remaining(&self, now: <Platform as TimeProvider>::Instant) -> Duration {
        self.deadline
            .as_ref()
            .and_then(|d| d.checked_duration_since(&now))
            .unwrap_or(Duration::ZERO)
    }
}

/// Interrupts every thread of the process with locked state `inner`, other than `except`, so it
/// rechecks pending signals, whether sleeping or in guest code.
fn interrupt_threads<Platform: ShimPlatform>(
    inner: &Mutex<Platform, ProcessInner<Platform>>,
    except: Option<i32>,
) {
    let threads: Vec<_> = inner
        .lock()
        .threads
        .iter()
        .filter(|&(&tid, _)| Some(tid) != except)
        .map(|(_, thread)| thread.clone())
        .collect();
    for thread in threads {
        thread.interrupt();
    }
}

/// The locked portion of the process state.
struct ProcessInner<Platform: ShimPlatform> {
    /// If true, the whole process is exiting.
    group_exit: bool,
    /// If true, one thread is waiting for other threads to exit.
    is_killing_other_threads: bool,
    /// The exit code of the last exited thread in the process. Not updated once
    /// `group_exit` is set.
    exit_status: ExitStatus,
    /// The thread list for the process, mapped by thread ID.
    threads: BTreeMap<i32, Arc<ThreadRemote<Platform>>>,
    leader_tid: i32,
    /// Linux keeps the exited leader's affinity accessible by PID until group exit or exec.
    exited_leader_affinity: Option<AtomicU32>,
    /// The thread pausing the others for `fork`, if any.
    pausing_thread: Option<Arc<ThreadRemote<Platform>>>,
    /// Number of threads paused for `fork`, which each count themselves until no thread pauses
    /// them.
    paused_threads: u32,
}

impl<Platform: ShimPlatform> ProcessInner<Platform> {
    /// Keep the lookup and access under the same lock as the leader's removal.
    fn thread_affinity(&self, tid: i32) -> Option<&AtomicU32> {
        match self.threads.get(&tid) {
            Some(thread) => Some(&thread.cpu_affinity),
            None if tid == self.leader_tid => self.exited_leader_affinity.as_ref(),
            None => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum ExitStatus {
    Exit(i8),
    Signal(litebox_common_linux::signal::Signal),
}

impl<Platform: ShimPlatform> ProcessState<Platform> {
    /// Creates a new process with the given initial thread.
    fn new(
        pid: i32,
        remote: Arc<ThreadRemote<Platform>>,
        initial_thread: Option<litebox::thread::Thread>,
        limits: ResourceLimitValues,
    ) -> Self {
        let nr_threads = <Platform as RawMutexProvider>::RawMutex::INIT;
        nr_threads.underlying_atomic().store(1, Ordering::Relaxed);
        let inner = Arc::new(Mutex::new(ProcessInner {
            exit_status: ExitStatus::Exit(0),
            group_exit: false,
            is_killing_other_threads: false,
            threads: BTreeMap::from_iter([(pid, remote)]),
            leader_tid: pid,
            exited_leader_affinity: None,
            pausing_thread: None,
            paused_threads: 0,
        }));
        Self {
            nr_threads,
            fork_pause: <Platform as RawMutexProvider>::RawMutex::INIT,
            child_exits: Pollee::new(),
            child_subreaper: Mutex::new(false),
            children_pid_namespace_nested: AtomicBool::new(false),
            init_process: AtomicBool::new(false),
            dumpable: AtomicBool::new(true),
            signals: once_cell::race::OnceBox::new(),
            // Signals sent before they are opened are taken at the first check.
            signal_watcher: Arc::new(SignalWatcher {
                changed: AtomicBool::new(true),
                taking: Mutex::new(()),
                process: inner.clone(),
            }),
            inner,
            limits: ResourceLimits::new(limits),
            alarm_timer: Mutex::new(Alarm {
                handle: None,
                deadline: None,
            }),
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            sigreturn_trampoline: Mutex::new(None),
            initial_thread,
        }
    }

    /// Returns the current number of threads in this process.
    pub fn nr_threads(&self) -> u32 {
        self.nr_threads.underlying_atomic().load(Ordering::Relaxed)
    }

    /// Returns whether `tid` is the ID of one of this process's threads.
    pub(crate) fn has_thread(&self, tid: i32) -> bool {
        self.inner.lock().threads.contains_key(&tid)
    }

    /// Queues `signal` with `siginfo` on the private queue of this process's thread `tid`, unless
    /// `handlers` ignore it and the thread does not block it, applying init's signal rules if this
    /// process is an init process, then interrupts the thread so it takes the signal.
    ///
    /// Fails with `ESRCH` if there is no such thread, or like [`PendingSignals::push_unless_ignored`]. During a
    /// `vfork` window, the queue of the suspended parent's thread is the parent's.
    pub(super) fn signal_thread(
        &self,
        tid: i32,
        signal: Signal,
        siginfo: litebox_common_linux::signal::Siginfo,
        handlers: &SignalHandlersInner,
    ) -> Result<(), Errno> {
        let thread = self
            .inner
            .lock()
            .threads
            .get(&tid)
            .cloned()
            .ok_or(Errno::ESRCH)?;
        let max_queued = self.max_queued_signals();
        let queued = thread.pending_signals.lock().push_unless_ignored(
            max_queued,
            signal,
            siginfo,
            handlers,
            self.init_process.load(Ordering::Relaxed),
        )?;
        if queued {
            // Publish before waking, so the thread finds the signal when it rechecks.
            thread.interrupt();
        }
        Ok(())
    }

    /// Returns the number of queued signals past which `RLIMIT_SIGPENDING` applies.
    pub(super) fn max_queued_signals(&self) -> usize {
        self.limits
            .get_rlimit_cur(litebox_common_linux::RlimitResource::SIGPENDING)
    }

    /// Discards thread-directed instances while the caller holds the signal disposition lock.
    /// Lock order is dispositions, process thread map, then private queue.
    pub(super) fn discard_thread_signals(&self, signal: Signal) {
        for thread in self.inner.lock().threads.values() {
            thread.pending_signals.lock().discard(signal);
        }
    }

    /// Whether there is a pending alarm.
    fn has_default_alarm_state(&self) -> bool {
        self.alarm_timer.lock().deadline.is_none()
    }

    /// Waits for all threads in this process to exit, returning the exit code.
    pub fn wait_for_exit(&self) -> ExitStatus {
        loop {
            let n = self.nr_threads.underlying_atomic().load(Ordering::Acquire);
            if n == 0 {
                break;
            }
            let _ = self.nr_threads.block(n);
        }
        self.inner.lock().exit_status
    }

    /// Attaches a new thread to this process, returning a new remote state for
    /// the thread.
    fn attach_thread(
        &self,
        tid: i32,
        pending_signals: Arc<Mutex<Platform, PendingSignals>>,
        cpu_affinity: u32,
    ) -> Option<Arc<ThreadRemote<Platform>>> {
        // Allocate outside the lock.
        let remote = Arc::new(ThreadRemote::new(pending_signals, cpu_affinity));
        let mut inner = self.inner.lock();
        if inner.group_exit || inner.is_killing_other_threads {
            return None;
        }
        let old_thread = inner.threads.insert(tid, remote.clone());
        assert!(old_thread.is_none(), "thread ID {tid} already exists");
        let nr_threads = self.nr_threads.underlying_atomic();
        nr_threads.store(nr_threads.load(Ordering::Relaxed) + 1, Ordering::Release);
        Some(remote)
    }

    /// Removes a detaching thread's local identity from this process.
    ///
    /// # Panics
    /// Panics if the thread ID does not exist in this process.
    fn remove_thread(&self, tid: i32) -> bool {
        let mut inner = self.inner.lock();
        let data = inner.threads.remove(&tid).expect("thread must be attached");
        let last = inner.threads.is_empty();
        if tid == inner.leader_tid && !last {
            inner.exited_leader_affinity =
                Some(AtomicU32::new(data.cpu_affinity.load(Ordering::Relaxed)));
        }
        drop(inner);
        last
    }

    /// Stops counting a thread whose `ThreadState` is being dropped, after the rest of its task.
    fn complete_thread_detach(&self) {
        let notify = {
            let mut inner = self.inner.lock();
            let nr_threads = self.nr_threads.underlying_atomic();
            let n = nr_threads.load(Ordering::Relaxed);
            let new_count = n.checked_sub(1).expect("decrementing from zero threads");
            nr_threads.store(new_count, Ordering::Release);
            if new_count == 0 {
                assert!(inner.threads.is_empty());
                // The last thread exited. Prevent new threads.
                inner.group_exit = true;
            }
            // A thread pausing the others for `fork` waits for this one to pause or detach.
            if let Some(pausing_thread) = &inner.pausing_thread {
                pausing_thread.interrupt();
            }

            // Notify waiters if this is the last thread of the process
            // (`wait_for_exit`) or if this is the last thread being killed
            // during an exec (`kill_other_threads`).
            new_count == 0 || (new_count == 1 && inner.is_killing_other_threads)
        };
        if notify {
            self.nr_threads.wake_all();
        }
    }

    /// Rekeys the sole surviving thread without changing the thread count.
    fn rebind_thread(&self, old_tid: i32, new_tid: i32) {
        let mut inner = self.inner.lock();
        assert_eq!(
            self.nr_threads.underlying_atomic().load(Ordering::Relaxed),
            1,
            "exec identity rebinding requires one surviving thread"
        );
        assert_eq!(
            inner.threads.len(),
            1,
            "exec identity rebinding requires one thread entry"
        );
        assert!(
            !inner.threads.contains_key(&new_tid),
            "process leader ID {new_tid} must be vacant before exec rebinding"
        );
        let remote = inner
            .threads
            .remove(&old_tid)
            .expect("exec caller must be attached under its old thread ID");
        inner.exited_leader_affinity = None;
        assert!(inner.threads.insert(new_tid, remote).is_none());
    }
}

impl<Platform: ShimPlatform> Task<Platform> {
    pub(crate) fn tid(&self) -> i32 {
        self.thread.tid()
    }

    /// Returns the ID of the broker thread this task acts as: its own, or, for the main thread,
    /// whose thread ID is the process ID, the process's initial broker thread.
    pub(crate) fn broker_thread_id(&self) -> u32 {
        let own = self.litebox_thread.take();
        let id = own.as_ref().map(litebox::thread::Thread::id);
        self.litebox_thread.set(own);
        id.or_else(|| {
            self.thread
                .process
                .initial_thread
                .as_ref()
                .map(litebox::thread::Thread::id)
        })
        .expect("a task acts as its own broker thread or as the process's initial thread")
    }

    /// Recheck shared pending signals on siblings, whether sleeping or in guest code.
    pub(crate) fn interrupt_siblings(&self) {
        interrupt_threads(&self.thread.process.inner, Some(self.tid()));
    }

    /// Opens the signals other processes send to this process and its children's exits, so its
    /// threads take them.
    pub(crate) fn open_signals(&self) {
        let process = &self.thread.process;
        // Failure means the process service is unavailable or has failed, so no signal can be
        // received.
        let Ok(signals) = self.global.litebox.open_signals() else {
            return;
        };
        signals.register_observer(
            Arc::downgrade(&process.signal_watcher) as Weak<dyn Observer<Events>>,
            Events::IN,
        );
        assert!(
            process.signals.set(Box::new(signals)).is_ok(),
            "process signals were already opened"
        );
    }

    /// Queues the signals other processes sent, and `SIGCHLD` for the children that exited, since
    /// signals were last taken, waking the threads waiting for a child.
    ///
    /// Unless `force` is set, this only takes signals after being notified of them. A forced take
    /// does not wait for the notification, so, like Linux, a process that signals its own process
    /// group handles the signal before `kill` returns, and a parent queues `SIGCHLD` for a
    /// reported exit before `wait4` or `waitid` returns.
    ///
    /// During a `vfork` window the signal state is the child's, so the parent takes the signals
    /// once it resumes.
    pub(crate) fn take_signals(&self, force: bool) {
        let process = &self.thread.process;
        if self.vfork.borrow().is_some() {
            return;
        }
        let Some(signals) = process.signals.get() else {
            return;
        };
        let watcher = &process.signal_watcher;
        if !force && !watcher.changed.load(Ordering::SeqCst) {
            return;
        }
        // A forced take waits here for a take in progress to queue the signals it took.
        let _taking = watcher.taking.lock();
        if !watcher.changed.swap(false, Ordering::SeqCst) && !force {
            return;
        }
        loop {
            let event = match signals.take() {
                Ok(Some(event)) => event,
                Ok(None) => break,
                // Failure means the process service failed, so no more signals can be taken.
                // Wake the threads waiting for a child, so they retry and see the failure.
                Err(_) => {
                    process.child_exits.notify_observers(Events::ERR);
                    break;
                }
            };
            match event {
                SignalEvent::Terminal(events) => {
                    use litebox_broker_protocol::terminal::TerminalEvents;
                    for (event, signal) in [
                        (TerminalEvents::INTERRUPT, Signal::SIGINT),
                        (TerminalEvents::QUIT, Signal::SIGQUIT),
                        (TerminalEvents::RESIZE, Signal::SIGWINCH),
                        (TerminalEvents::HANGUP, Signal::SIGHUP),
                    ] {
                        if events.contains(event) {
                            let mut info = siginfo_kill_from(signal, 0, 0);
                            info.code = litebox_common_linux::signal::SI_KERNEL;
                            self.send_shared_signal(signal, info);
                        }
                    }
                }
                SignalEvent::Signal(received) => {
                    let Ok(signal) = Signal::try_from(received.signal.cast_signed()) else {
                        continue;
                    };
                    let sender = received.sender.0.cast_signed();
                    let uid = self.credentials.uid;
                    match received.thread {
                        None => {
                            self.send_shared_signal(signal, siginfo_kill_from(signal, sender, uid));
                        }
                        Some(thread) => {
                            // The broker reported success to the sender before this process
                            // takes the signal. A thread that has exited since drops it, as Linux
                            // drops the pending signals of a thread that exits.
                            //
                            // TODO: queue real-time signals like Linux. Here, unlike Linux, where
                            // the sender would have failed with `EAGAIN`, a real-time signal that
                            // finds the queue full is dropped, since the broker cannot check this
                            // queue's room when the signal is sent. Also unlike Linux, the broker
                            // keeps one instance of each signal per thread until this process
                            // takes it, so a real-time signal sent again meanwhile arrives once.
                            let _ = self.send_thread_signal(
                                self.tid_of_broker_thread(thread),
                                signal,
                                siginfo_tkill_from(signal, sender, uid),
                            );
                        }
                    }
                }
                SignalEvent::ChildExited(exit) => {
                    // Like Linux, a child terminating while `SIGCHLD` is set to `SIG_IGN` sends
                    // no signal, even if `SIGCHLD` is blocked. The broker coalesces exits, so one
                    // `SIGCHLD` may stand for several, as when a pending `SIGCHLD` absorbs others.
                    if !self.signals.ignored().contains(Signal::SIGCHLD) {
                        self.send_shared_signal(
                            Signal::SIGCHLD,
                            siginfo_child(
                                exit.process_id.0.cast_signed(),
                                self.credentials.uid,
                                exit.exit_status,
                                exit.cpu_time,
                            ),
                        );
                    }
                    process.child_exits.notify_observers(Events::IN);
                }
                // A child that never started sends no `SIGCHLD`, but waits for it must end.
                SignalEvent::ChildRemoved => process.child_exits.notify_observers(Events::IN),
            }
        }
    }

    /// Makes this process adopt the orphans of its descendants if it is its PID namespace's first
    /// process, like Linux init.
    pub(crate) fn adopt_orphans_if_first(&self) {
        // Failure means the process service is unavailable or has failed, so no child can be
        // created.
        if self.is_first_process() {
            let _ = self.global.litebox.set_orphan_adoption(true);
        }
    }

    /// Returns whether this process is its PID namespace's first process, like Linux init.
    ///
    /// Having a creator outside the namespace isn't enough: after `unshare(CLONE_NEWPID)`, every
    /// child of the caller has its creator outside the new namespace, but only the first child is
    /// its first process.
    fn is_first_process(&self) -> bool {
        self.global
            .litebox
            .process_info(ProcessId(self.pid.cast_unsigned()))
            .is_ok_and(|info| info.first_in_namespace.is_some())
    }

    /// Records whether this process is an init process (see `ProcessState::init_process`),
    /// before it takes signals.
    pub(crate) fn record_init_process(&self) {
        let init = self.process_is_init(ProcessId(self.pid.cast_unsigned()));
        self.process().init_process.store(init, Ordering::Relaxed);
    }

    /// Asks the broker whether `process` is an init process: the first process of a PID namespace
    /// that ends with it.
    fn process_is_init(&self, process: ProcessId) -> bool {
        self.global.litebox.process_info(process).is_ok_and(|info| {
            // Set only for a namespace's first process; it holds the namespace's options.
            info.first_in_namespace
                .is_some_and(|namespace| namespace.ends_with_first_process)
        })
    }

    /// Allocates a pending child of this process, as `relation` describes. With
    /// `inherit_segment_attachments`, the child, which inherits this address space, starts with
    /// this process's SysV attachments.
    fn allocate_child_process(
        &self,
        relation: ChildRelation,
        inherit_segment_attachments: bool,
        vfork: bool,
    ) -> Result<PendingChild, Errno> {
        let child = self
            .global
            .litebox
            .allocate_child_process(AllocateChildRequest {
                creator: ThreadId(self.broker_thread_id()),
                new_pid_namespace: relation
                    .new_pid_namespace
                    .then_some(PidNamespaceOptions::INIT),
                sibling: relation.sibling,
                inherit_segment_attachments,
                vfork,
                io: CloneIo {
                    source: self.io_target(),
                    share_files: relation.share_io.contains(CloneFlags::FILES),
                    share_fs: relation.share_io.contains(CloneFlags::FS),
                },
            })
            .map_err(|error| match error {
                // The child's namespace ended with its first process, as Linux's `alloc_pid`
                // fails in a namespace whose init exited. The error also stands for refusals
                // where the errno doesn't matter, such as one to a process that is exiting.
                ProcessError::InvalidChild => Errno::ENOMEM,
                // A new namespace's nesting or count limit, like Linux's, rather than a process
                // limit, which the broker doesn't tell apart.
                ProcessError::ResourceExhausted if relation.new_pid_namespace => Errno::ENOSPC,
                error => error.into(),
            })?;
        // On failure, dropping the child cancels it.
        if !relation.new_namespaces.is_empty() {
            self.global
                .litebox
                .create_namespaces(CreateNamespacesRequest {
                    process_id: child.identity().process_id,
                    children_pid_namespace: None,
                    new_segment_namespace: relation.new_namespaces.contains(CloneFlags::NEWIPC),
                    copy_host_names: relation.new_namespaces.contains(CloneFlags::NEWUTS),
                    copy_mount_view: relation.new_namespaces.contains(CloneFlags::NEWNS),
                    ..CreateNamespacesRequest::default()
                })?;
        }
        Ok(child)
    }

    /// See `ProcessState::children_pid_namespace_nested`.
    fn children_pid_namespace_nested(&self) -> bool {
        self.thread
            .process
            .children_pid_namespace_nested
            .load(Ordering::Relaxed)
    }

    /// Checks that this process has `CAP_SYS_ADMIN`, which for now means the effective root user,
    /// failing with `EPERM` otherwise.
    ///
    /// Guest user IDs exist only in the shim today, so the broker doesn't enforce this; whether it
    /// should is not yet decided.
    pub(super) fn check_admin(&self) -> Result<(), Errno> {
        if self.credentials.euid != 0 {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Checks Linux's rules for whether this process may create a PID namespace, for a new child
    /// (`CLONE_NEWPID`) or for its children (`unshare`).
    fn check_can_create_pid_namespace(&self) -> Result<(), Errno> {
        self.check_admin()?;
        // Like Linux, a new namespace nests only directly in the caller's own. After
        // `unshare(CLONE_NEWPID)` or `setns`, the caller's children already go into a namespace it
        // isn't in, which a new one would have to nest in.
        if self.children_pid_namespace_nested() {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    /// Returns whether clone `flags` make the child the first process of a new PID namespace,
    /// after checking that this process may create one.
    fn clone_creates_pid_namespace(&self, flags: CloneFlags) -> Result<bool, Errno> {
        if !flags.contains(CloneFlags::NEWPID) {
            return Ok(false);
        }
        self.check_can_create_pid_namespace()?;
        Ok(true)
    }

    /// Handles syscall `unshare` for descriptor tables, cwd and namespaces.
    ///
    /// Unlike Linux, `CLONE_NEWNS` and `CLONE_NEWPID` fail in a `vfork` child, whose requests are
    /// made as its parent's, and in a process with more than one thread, since LiteBox keeps a
    /// process's mount view and its children's PID namespace per process rather than per thread.
    /// UTS and IPC namespace changes likewise move all threads in the process, not just the
    /// calling thread.
    pub(crate) fn sys_unshare(&self, flags: CloneFlags) -> Result<usize, Errno> {
        if flags.is_empty() {
            return Ok(0);
        }
        let namespaces = CloneFlags::NEWNS | CloneFlags::NEWPID | UTS_AND_IPC_NAMESPACE_FLAGS;
        let supported = namespaces | CloneFlags::FILES | CloneFlags::FS;
        if flags.intersects(!supported) {
            log_unsupported!("unshare with flags: {:?}", flags);
            return Err(Errno::EINVAL);
        }
        if flags.intersects(namespaces) {
            self.check_admin()?;
        }
        let new_pid = flags.contains(CloneFlags::NEWPID);
        let copy_mount_view = flags.contains(CloneFlags::NEWNS);
        if new_pid || copy_mount_view {
            // A `vfork` child makes its requests as its parent, so its lookups and mounts would
            // still use the parent's mount view, and its children the parent's PID namespace for
            // children.
            if self.vfork.borrow().is_some() {
                log_unsupported!("unshare with flags {:?} in a vfork child", flags);
                return Err(Errno::EINVAL);
            }
            if new_pid {
                self.check_can_create_pid_namespace()?;
            }
            // As the only thread, the caller is the only one that could create threads or change
            // this process's state, so nothing changes what was checked until this returns.
            if self.thread.process.nr_threads() > 1 {
                return Err(Errno::EINVAL);
            }
        }
        // NEWNS implies FS. Snapshot the shim's umask without holding a lock across the call.
        let unshare_fs = copy_mount_view || flags.contains(CloneFlags::FS);
        let fs =
            unshare_fs.then(|| Arc::new(crate::syscalls::file::FsState::clone(&self.fs.borrow())));
        // One request, so that a failure leaves all state unchanged.
        match self
            .global
            .litebox
            .create_namespaces(CreateNamespacesRequest {
                process_id: ProcessId(self.own_pid_for_requests().cast_unsigned()),
                children_pid_namespace: new_pid.then_some(PidNamespaceOptions::INIT),
                new_segment_namespace: flags.contains(CloneFlags::NEWIPC),
                copy_host_names: flags.contains(CloneFlags::NEWUTS),
                copy_mount_view,
                io: self.io_target(),
                unshare_files: flags.contains(CloneFlags::FILES),
                unshare_fs,
            }) {
            Ok(()) => {}
            // The namespace limits, like Linux's nesting and count limits.
            Err(ProcessError::ResourceExhausted) => return Err(Errno::ENOSPC),
            Err(error) => return Err(error.into()),
        }
        if let Some(fs) = fs {
            self.fs.replace(fs);
        }
        if new_pid {
            self.thread
                .process
                .children_pid_namespace_nested
                .store(true, Ordering::Relaxed);
        }
        Ok(0)
    }

    /// Handles syscall `setns`. Only a pidfd with `CLONE_NEWPID`, `CLONE_NEWNS`, or both is
    /// supported; LiteBox has no namespace files. As in Linux, joining a mount namespace resets the
    /// working directory to its root.
    ///
    /// Unlike Linux:
    /// - As in `sys_unshare`, it fails in a `vfork` child, whose requests are made as its
    ///   parent's, and in a process with other threads, since the broker keeps the children's PID
    ///   namespace per process.
    /// - There is no `ptrace_may_access` check, so a target without namespaces fails with `ESRCH`
    ///   where Linux may first fail with `EPERM`.
    ///
    /// XXX: A process whose thread-group leader exited while other threads run still has
    /// namespaces to join, where Linux fails with `ESRCH`. The broker doesn't learn of the
    /// leader's exit, since the shim keeps its initial broker thread until the process ends.
    /// XXX: Release the leader's I/O state on local exit, even while keeping its broker ID for
    /// exec and signals. A private-table worker can close its pipe writer and still leave a reader
    /// waiting for EOF because the leader's retained table holds another writer.
    pub(crate) fn sys_setns(&self, fd: i32, nstype: CloneFlags) -> Result<usize, Errno> {
        let fd = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        // XXX: Linux checks the fd (EBADF) and its type before the flags; here an invalid fd with
        // invalid flags fails with EINVAL.
        if nstype.is_empty() || nstype.intersects(!SETNS_PIDFD_FLAGS) {
            return Err(Errno::EINVAL);
        }
        if nstype.intersects(!(CloneFlags::NEWPID | CloneFlags::NEWNS)) {
            log_unsupported!("setns with flags {:?}", nstype);
            return Err(Errno::EINVAL);
        }
        let local_check = (|| {
            self.check_admin()?;
            if self.vfork.borrow().is_some() {
                log_unsupported!("setns in a vfork child");
                return Err(Errno::EINVAL);
            }
            // As the only thread, nothing changes what was checked until this returns.
            if self.thread.process.nr_threads() > 1 {
                return Err(Errno::EINVAL);
            }
            Ok(())
        })();
        // Like Linux, a target without namespaces fails with `ESRCH` first.
        let join = local_check.is_ok();
        let joined = match self.fd_request(FdOperation::PidfdJoin {
            fd,
            children_pid_namespace: join && nstype.contains(CloneFlags::NEWPID),
            mount_view: join && nstype.contains(CloneFlags::NEWNS),
        })? {
            FdResponse::JoinedNamespaces(joined) => joined,
            FdResponse::PidfdMissing { .. } => return Err(Errno::ESRCH),
            _ => return Err(Errno::EIO),
        };
        local_check?;
        self.thread
            .process
            .children_pid_namespace_nested
            .store(joined.children_pid_namespace_nested, Ordering::Relaxed);
        Ok(0)
    }

    /// Updates the process exit status for a thread exit.
    fn exit_thread(&self, code: i8) {
        let mut inner = self.thread.process.inner.lock();
        if self.is_exiting() {
            return;
        }
        inner.exit_status = ExitStatus::Exit(code);
        self.thread.remote.is_exiting.store(true, Ordering::Relaxed);
    }

    /// Updates the process exit status for a group exit and signals all threads
    /// to exit.
    pub(crate) fn exit_group(&self, status: ExitStatus) {
        let mut inner = self.thread.process.inner.lock();
        if self.is_exiting() {
            return;
        }
        assert!(!inner.group_exit);
        inner.exit_status = status;
        inner.group_exit = true;
        for thread in inner.threads.values() {
            thread.is_exiting.store(true, Ordering::Relaxed);
            thread.interrupt();
        }
    }

    /// Kills all other threads in the process, waiting for them to exit.
    ///
    /// Returns false if this thread is already exiting.
    #[must_use]
    fn kill_other_threads(&self) -> bool {
        {
            let mut inner = self.thread.process.inner.lock();
            if self.is_exiting() {
                return false;
            }
            for (&tid, thread) in &inner.threads {
                if tid == self.tid() {
                    continue;
                }
                thread.is_exiting.store(true, Ordering::Relaxed);
                thread.interrupt();
            }
            assert!(!inner.is_killing_other_threads);
            inner.is_killing_other_threads = true;
        }
        // Wait for other threads to exit.
        loop {
            let n = self
                .thread
                .process
                .nr_threads
                .underlying_atomic()
                .load(Ordering::Acquire);
            if n == 1 {
                break;
            }
            let _ = self.thread.process.nr_threads.block(n);
        }
        self.thread.process.inner.lock().is_killing_other_threads = false;
        true
    }

    /// Blocks while another thread pauses this process's other threads for `fork`.
    ///
    /// Threads pause as they start to wait or are about to run guest code, where they hold no
    /// state the pausing thread snapshots.
    pub(crate) fn wait_while_paused(&self) {
        let process = &self.thread.process;
        {
            let mut inner = process.inner.lock();
            match &inner.pausing_thread {
                Some(pausing_thread) if !Arc::ptr_eq(pausing_thread, &self.thread.remote) => {
                    pausing_thread.interrupt();
                }
                _ => return,
            }
            inner.paused_threads += 1;
        }
        // Stay paused, and counted, until no thread pauses the others, even if another thread
        // starts pausing them as soon as this one stops.
        loop {
            let _ = process.fork_pause.block(1);
            let mut inner = process.inner.lock();
            if inner.pausing_thread.is_none() {
                inner.paused_threads -= 1;
                return;
            }
        }
    }

    /// Pauses this process's other threads until the returned guard drops, so they neither
    /// change the memory nor the state `fork` snapshots.
    ///
    /// Fails with `ERESTARTNOINTR` if a signal or an exit interrupts the wait for them to pause,
    /// so `fork` restarts once the signal is handled, as Linux's does if a signal arrives while
    /// it duplicates the process.
    fn pause_other_threads(&self) -> Result<ForkPause<'_, Platform>, Errno> {
        let process = &self.thread.process;
        loop {
            let mut inner = process.inner.lock();
            if inner.pausing_thread.is_none() {
                inner.pausing_thread = Some(self.thread.remote.clone());
                process
                    .fork_pause
                    .underlying_atomic()
                    .store(1, Ordering::Release);
                for (&tid, thread) in &inner.threads {
                    if tid != self.tid() {
                        thread.interrupt();
                    }
                }
                break;
            }
            drop(inner);
            // Another thread pauses this one for its own `fork`.
            self.wait_while_paused();
        }
        let pause = ForkPause { process };
        // Each thread that pauses or detaches interrupts this wait to reevaluate it.
        self.wait_cx()
            .wait_until(|| {
                let inner = process.inner.lock();
                inner.paused_threads + 1 == process.nr_threads()
            })
            .map_err(|_| Errno::ERESTARTNOINTR)?;
        // The other threads may have paused as they exit the whole process.
        if self.is_exiting() {
            return Err(Errno::ERESTARTNOINTR);
        }
        Ok(pause)
    }

    /// Transfers a surviving nonleader exec caller to the process leader
    /// identity, releasing its former thread ID as Linux does. The process's
    /// initial broker thread, which the leader identity acts as, takes the
    /// caller's credential.
    fn rebind_exec_identity(&self) {
        let Some(old_tid) = self.thread.rebind_for_exec(self.pid) else {
            return;
        };

        let thread = self
            .litebox_thread
            .take()
            .expect("a nonleader task must own a LiteBox thread");
        assert_eq!(
            i32::try_from(thread.id()).expect("broker thread ID must fit Linux pid_t"),
            old_tid,
            "LiteBox thread ownership must match the old Linux thread ID"
        );
        let thread_id = thread.id();
        if let Err(error) = thread.take_over_initial() {
            litebox_util_log::error!(
                error:% = error,
                thread_id;
                "failed to record the initial thread's takeover"
            );
        }
    }

    /// Returns true if the task is exiting and should not continue running
    /// guest code.
    pub fn is_exiting(&self) -> bool {
        self.thread.remote.is_exiting.load(Ordering::Relaxed)
    }
}

#[derive(Default)]
enum ThreadInitState {
    #[default]
    None,
    NewProcess(crate::loader::elf::ElfLoadInfo),
    NewThread {
        stack: Option<usize>,
        tls: Option<ThreadLocalDescriptor>,
        set_child_tid: Option<UserPtrMut<i32>>,
    },
    Forked {
        registers: Box<litebox_common_linux::PtRegs>,
        vector_state: Box<litebox_common_linux::GuestVectorState>,
        thread_pointer: usize,
        set_child_tid: Option<UserPtrMut<i32>>,
    },
}

/// Credentials of a process
#[derive(Clone)]
pub(crate) struct Credentials {
    pub uid: u32,
    pub euid: u32,
    pub gid: u32,
    pub egid: u32,
}

impl<Platform: ShimPlatform> Task<Platform> {
    pub(crate) fn process(&self) -> &Arc<ProcessState<Platform>> {
        &self.thread.process
    }

    /// Set the current task's command name.
    pub(crate) fn set_task_comm(&self, comm: &[u8]) {
        let mut new_comm = [0u8; litebox_common_linux::TASK_COMM_LEN];
        let comm = &comm[..comm.len().min(litebox_common_linux::TASK_COMM_LEN - 1)];
        new_comm[..comm.len()].copy_from_slice(comm);
        self.comm.set(new_comm);
    }

    /// Handle syscall `prctl`.
    pub(crate) fn sys_prctl(&self, arg: PrctlArg) -> Result<usize, Errno> {
        match arg {
            PrctlArg::SetPDeathSig(signal) => {
                // Like Linux, any signal number, or 0 for none.
                if signal > litebox_common_linux::signal::NSIG {
                    return Err(Errno::EINVAL);
                }
                self.set_parent_death_signal(u32::try_from(signal).unwrap())?;
                Ok(0)
            }
            PrctlArg::GetPDeathSig(signal) => {
                let value = self.get_parent_death_signal()?;
                signal
                    .write_at_offset::<Platform>(0, value.cast_signed())
                    .ok_or(Errno::EFAULT)
                    .map(|()| 0)
            }
            PrctlArg::GetName(name) => name
                .write_slice_at_offset::<Platform>(0, &self.comm.get())
                .ok_or(Errno::EFAULT)
                .map(|()| 0),
            PrctlArg::SetName(name) => {
                let mut name_buf = [0u8; litebox_common_linux::TASK_COMM_LEN - 1];
                // strncpy
                for (i, byte) in name_buf.iter_mut().enumerate() {
                    let b = name
                        .read_at_offset::<Platform>(isize::try_from(i).unwrap())
                        .ok_or(Errno::EFAULT)?;
                    if b == 0 {
                        break;
                    }
                    *byte = b;
                }
                self.set_task_comm(&name_buf);
                Ok(0)
            }
            PrctlArg::CapBSetRead(cap) => {
                // Return 1 if the capability specified in cap is in the calling
                // thread's capability bounding set, or 0 if it is not.
                if cap
                    > litebox_common_linux::CapSet::LAST_CAP
                        .bits()
                        .trailing_zeros() as usize
                {
                    return Err(Errno::EINVAL);
                }
                // Note we don't support capabilities in LiteBox, so we always return 0.
                Ok(0)
            }
            PrctlArg::SetChildSubreaper(enabled) => {
                let enabled = enabled != 0;
                let mut subreaper = self.thread.process.child_subreaper.lock();
                // A namespace's first process adopts orphans regardless, like Linux init.
                match self
                    .global
                    .litebox
                    .set_orphan_adoption(enabled || self.is_first_process())
                {
                    Ok(()) | Err(ProcessError::Unavailable) => {}
                    Err(error) => return Err(error.into()),
                }
                *subreaper = enabled;
                Ok(0)
            }
            PrctlArg::GetChildSubreaper(subreaper) => {
                let enabled = *self.thread.process.child_subreaper.lock();
                subreaper
                    .write_at_offset::<Platform>(0, i32::from(enabled))
                    .ok_or(Errno::EFAULT)
                    .map(|()| 0)
            }
            PrctlArg::GetDumpable => Ok(usize::from(
                self.thread.process.dumpable.load(Ordering::Relaxed),
            )),
            PrctlArg::SetDumpable(dumpable) => {
                self.thread
                    .process
                    .dumpable
                    .store(dumpable, Ordering::Relaxed);
                Ok(0)
            }
            PrctlArg::SetNoNewPrivs => {
                match self.vfork.borrow_mut().as_mut() {
                    Some(vfork) => vfork.no_new_privs = true,
                    None => self.thread.no_new_privs.set(true),
                }
                Ok(0)
            }
            PrctlArg::GetNoNewPrivs => Ok(usize::from(self.no_new_privs())),
            #[cfg(target_arch = "aarch64")]
            PrctlArg::SveGetVl => {
                let flags = if self.thread.sve_vl_inherit.get() {
                    SveSetVlFlags::INHERIT
                } else {
                    SveSetVlFlags::empty()
                };
                Ok(sve_vl_status(self.guest_sve_vl()?, flags))
            }
            #[cfg(target_arch = "aarch64")]
            PrctlArg::SveSetVl { vl, flags } => {
                let status = sve_set_vl_status(self.guest_sve_vl()?, vl, flags)?;
                self.thread
                    .sve_vl_inherit
                    .set(flags.contains(SveSetVlFlags::INHERIT));
                Ok(status)
            }
            _ => {
                log_unsupported!("prctl operation {arg:?}");
                Err(Errno::EINVAL)
            }
        }
    }

    /// Returns the guest's SVE vector length, or `EINVAL` if the guest has no SVE.
    #[cfg(target_arch = "aarch64")]
    fn guest_sve_vl(&self) -> Result<SveVectorLength, Errno> {
        self.global.platform.get_guest_sve_vl().ok_or(Errno::EINVAL)
    }

    /// Returns whether this thread has `no_new_privs` set, which a `vfork` child keeps its own
    /// copy of.
    fn no_new_privs(&self) -> bool {
        match &*self.vfork.borrow() {
            Some(vfork) => vfork.no_new_privs,
            None => self.thread.no_new_privs.get(),
        }
    }

    /// Returns the signal this process receives when its parent exits, or 0 for none.
    fn get_parent_death_signal(&self) -> Result<u32, Errno> {
        let process_id = ProcessId(self.own_pid_for_requests().cast_unsigned());
        Ok(self.global.litebox.get_parent_exit_signal(process_id)?)
    }

    /// Sets the signal this process receives when its parent exits, or clears it if `signal`
    /// is 0. A `vfork` child sets its own. `fork` children start with none, and `execve` keeps
    /// it.
    ///
    /// Linux keeps this per thread: new threads start with none, and the signal is sent when the
    /// thread that created the caller's process exits, even while other threads of the parent
    /// live on. LiteBox keeps one setting for the whole process, which all its threads share,
    /// and sends it only when the parent process exits.
    fn set_parent_death_signal(&self, signal: u32) -> Result<(), Errno> {
        let process_id = ProcessId(self.own_pid_for_requests().cast_unsigned());
        Ok(self
            .global
            .litebox
            .set_parent_exit_signal(process_id, signal)?)
    }

    /// Handle syscall `arch_prctl`.
    pub(crate) fn sys_arch_prctl(&self, arg: ArchPrctlArg) -> Result<(), Errno> {
        match arg {
            #[cfg(target_arch = "x86_64")]
            ArchPrctlArg::SetFs(addr) => self
                .global
                .platform
                .set_arch_specific_register(&ArchSpecificRegister::FsBase, addr)
                .map_err(Errno::from),
            #[cfg(target_arch = "x86_64")]
            ArchPrctlArg::GetFs(addr) => {
                let fsbase = self
                    .global
                    .platform
                    .get_arch_specific_register(&ArchSpecificRegister::FsBase)?;
                addr.write_at_offset::<Platform>(0, fsbase)
                    .ok_or(Errno::EFAULT)?;
                Ok(())
            }
            ArchPrctlArg::CETStatus | ArchPrctlArg::CETDisable | ArchPrctlArg::CETLock => {
                Err(Errno::EINVAL)
            }
            _ => {
                log_unsupported!("arch_prctl operation {arg:?}");
                Err(Errno::EINVAL)
            }
        }
    }
}

/// Returns Linux `vec_prctl_status` for a thread at `vl` with `flags`: the VL, with
/// `PR_SVE_VL_INHERIT` if `flags` has it.
#[cfg(target_arch = "aarch64")]
fn sve_vl_status(vl: SveVectorLength, flags: SveSetVlFlags) -> usize {
    usize::from(vl.bytes()) | (flags & SveSetVlFlags::INHERIT).bits()
}

/// Returns the result of `PR_SVE_SET_VL` requesting `requested` bytes with `flags` from a thread
/// at the fixed VL `current`.
///
/// For `sve_vl_valid` requests, Linux picks the largest supported VL that does not exceed the
/// request, and raises a request below the smallest supported VL to that VL. LiteBox cannot
/// change the VL, so a request below `current` fails with `EINVAL`, and any other returns
/// `current`, with or without `ONEXEC`: the VL after `execve` also stays `current`. Linux could
/// pick a larger VL than `current` on a CPU that supports one.
#[cfg(target_arch = "aarch64")]
fn sve_set_vl_status(
    current: SveVectorLength,
    requested: u16,
    flags: SveSetVlFlags,
) -> Result<usize, Errno> {
    let valid = requested.is_multiple_of(16) && (16..=8192).contains(&requested);
    if !valid || requested < current.bytes() {
        return Err(Errno::EINVAL);
    }
    Ok(sve_vl_status(current, flags))
}

const ROBUST_LIST_LIMIT: isize = 2048;

/// The register holding a thread's thread pointer, which `fork` copies to the child. RISC-V
/// keeps its thread pointer, `tp`, in `PtRegs` instead.
#[cfg(target_arch = "x86_64")]
const THREAD_POINTER_REGISTER: ArchSpecificRegister = ArchSpecificRegister::FsBase;
#[cfg(target_arch = "aarch64")]
const THREAD_POINTER_REGISTER: ArchSpecificRegister = ArchSpecificRegister::TpidrEl0;

/*
 * Process a futex-list entry, check whether it's owned by the
 * dying task, and do notification if so:
 */
fn handle_futex_death(futex_addr: UserPtr<u32>, _pi: bool, _pending_op: bool) -> Result<(), Errno> {
    if !futex_addr.as_usize().is_multiple_of(4) {
        return Err(Errno::EINVAL);
    }

    log_unsupported!("robust futex cleanup");
    Err(Errno::ENOSYS)
}

fn fetch_robust_entry(
    head: UserPtr<litebox_common_linux::RobustList>,
) -> (UserPtr<litebox_common_linux::RobustList>, bool) {
    let next = head.as_usize();
    (UserPtr::from_usize(next & !1), next & 1 != 0)
}

fn wake_robust_list<Platform: ShimPlatform>(
    head: UserPtr<litebox_common_linux::RobustListHead>,
) -> Result<(), Errno> {
    let mut limit = ROBUST_LIST_LIMIT;
    let head_ptr = head.as_usize();
    let head = head.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
    let (mut entry, mut pi) = fetch_robust_entry(UserPtr::from_usize(head.list.next));
    let (pending, ppi) = fetch_robust_entry(UserPtr::from_usize(head.list_op_pending));
    let futex_offset = head.futex_offset;
    let entry_head = head_ptr + offset_of!(litebox_common_linux::RobustListHead, list);
    while entry.as_usize() != entry_head && limit > 0 {
        let nxt = entry
            .read_at_offset::<Platform>(0)
            .map(|e| fetch_robust_entry(UserPtr::from_usize(e.next)));
        if entry.as_usize() != pending.as_usize() {
            handle_futex_death(
                UserPtr::from_usize(entry.as_usize().wrapping_add(futex_offset)),
                pi,
                false,
            )?;
        }
        let Some((next_entry, next_pi)) = nxt else {
            return Err(Errno::EFAULT);
        };

        entry = next_entry;
        pi = next_pi;
        limit -= 1;
    }

    if pending.as_usize() != 0 {
        let _ = handle_futex_death(
            UserPtr::from_usize(pending.as_usize().wrapping_add(futex_offset)),
            ppi,
            true,
        );
    }
    Ok(())
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Called when the task is exiting.
    pub(crate) fn prepare_for_exit(&mut self) {
        if let Some(clear_child_tid) = self.thread.clear_child_tid.take() {
            // Clear the child TID if requested
            // TODO: if we are the last thread, we don't need to clear it
            let _ = clear_child_tid.write_at_offset::<Platform>(0, 0);
            // Cast from *i32 to *u32
            let clear_child_tid = UserPtrMut::from_usize(clear_child_tid.as_usize());
            // Linux wakes the word as a shared futex.
            let _ = self.sys_futex(litebox_common_linux::FutexArgs::Wake {
                addr: clear_child_tid,
                flags: litebox_common_linux::FutexFlags::empty(),
                count: 1,
            });
        }
        if let Some(robust_list) = self.thread.robust_list.take() {
            let _ = wake_robust_list::<Platform>(robust_list);
        }
    }

    pub(crate) fn sys_exit(&self, status: i32) {
        // The `Task` will be dropped on the way out of the shim, which will
        // call `self.prepare_for_exit()`.
        self.exit_thread(status.trunc());
    }

    pub(crate) fn sys_exit_group(&self, status: i32) {
        // Tear down occurs similarly to `sys_exit`.
        self.exit_group(ExitStatus::Exit(status.trunc()));
    }

    /// Ends the constrained `vfork` child before it starts its own runner.
    ///
    /// The child becomes a zombie reporting `exit_status`, and the suspended
    /// parent resumes with the child's PID. The child shares the parent's
    /// thread state, so the parent's `clear_child_tid` and robust futex list
    /// are left untouched.
    pub(crate) fn exit_vfork_child(
        &self,
        exit_status: ProcessExitStatus,
        ctx: &mut litebox_common_linux::PtRegs,
    ) -> usize {
        let exited = self
            .vfork
            .borrow()
            .as_ref()
            .expect("vfork child exit lost its child")
            .child
            .exit(exit_status);
        if exited.is_err() {
            return self.abort_vfork_window();
        }
        self.resume_vfork_parent(ctx)
    }

    /// Ends the `vfork` window after the child exits or starts its own runner,
    /// restoring the parent's context and returning the child's PID to it.
    fn resume_vfork_parent(&self, ctx: &mut litebox_common_linux::PtRegs) -> usize {
        let state = self
            .vfork
            .borrow_mut()
            .take()
            .expect("completed vfork window lost its parent context");
        self.fs.replace(state.parent_fs);
        self.signals.restore_vfork_parent(state.parent_signals);
        *ctx = state.parent_context;
        self.global
            .platform
            .set_guest_vector_state(&state.parent_vector_state);
        state.child_pid.cast_unsigned() as usize
    }

    /// Terminates the shared runner when the constrained `vfork` window cannot continue.
    pub(crate) fn abort_vfork_window(&self) -> usize {
        self.sys_exit_group(127);
        0
    }
}

/// A descriptor for thread-local storage (TLS).
///
/// On `x86_64`, this is represented as a `*mut u8`. The TLS pointer can point to
/// an arbitrary-sized memory region.
/// On AArch64, it is the `TPIDR_EL0` value.
type ThreadLocalDescriptor = UserPtrMut<u8>;

struct NewThreadArgs<Platform: ShimPlatform> {
    /// Task struct that maintains all per-thread data
    task: Task<Platform>,
    /// LiteBox thread retained by the caller until host spawn succeeds.
    litebox_thread: Arc<Mutex<Platform, Option<litebox::thread::Thread>>>,
    /// Prevents guest execution until the parent publishes `PARENT_SETTID`.
    start: Option<Arc<AtomicBool>>,
}

impl<Platform: ShimPlatform> litebox::shim::InitThread for NewThreadArgs<Platform> {
    type ExecutionContext = litebox_common_linux::PtRegs;

    fn init(
        self: alloc::boxed::Box<Self>,
    ) -> alloc::boxed::Box<dyn litebox::shim::EnterShim<ExecutionContext = Self::ExecutionContext>>
    {
        let Self {
            task,
            litebox_thread,
            start,
        } = *self;
        if let Some(start) = start {
            while !start.load(Ordering::Acquire) {
                core::hint::spin_loop();
            }
        }
        let litebox_thread = litebox_thread
            .lock()
            .take()
            .expect("a spawned task must receive its LiteBox thread");
        task.litebox_thread.set(Some(litebox_thread));

        Box::new(crate::LinuxShimEntrypoints {
            task,
            _not_send: core::marker::PhantomData,
        })
    }
}

/// Reads `clone3`'s `args`, which, like Linux, may be as small as the first version of the
/// structure, whose missing fields are zero, or as large as a page, if the bytes past the fields
/// this knows are zero.
// Not inlined, so that the page-sized buffer is not on the stack during the clone.
#[inline(never)]
fn read_clone3_args<Platform: ShimPlatform>(
    args: UserPtr<litebox_common_linux::CloneArgs>,
    size: usize,
) -> Result<litebox_common_linux::CloneArgs, Errno> {
    use litebox_common_linux::{CloneArgs, PAGE_SIZE};
    /// The size of the first version of `struct clone_args`, before `set_tid`.
    const CLONE_ARGS_SIZE_VER0: usize = 64;
    if size < CLONE_ARGS_SIZE_VER0 {
        return Err(Errno::EINVAL);
    }
    if size > PAGE_SIZE {
        return Err(Errno::E2BIG);
    }
    let bytes = args.cast::<u8>();
    let known_len = size.min(size_of::<CloneArgs>());
    // Like Linux, check the unknown tail before copying the known prefix.
    if size > known_len {
        let mut buffer = [0u8; PAGE_SIZE];
        let tail = &mut buffer[..size - known_len];
        bytes
            .copy_to_slice::<Platform>(known_len, tail)
            .ok_or(Errno::EFAULT)?;
        if tail.iter().any(|byte| *byte != 0) {
            return Err(Errno::E2BIG);
        }
    }
    let mut clone_args = CloneArgs::new_zeroed();
    bytes
        .copy_to_slice::<Platform>(0, &mut clone_args.as_mut_bytes()[..known_len])
        .ok_or(Errno::EFAULT)?;
    Ok(clone_args)
}

impl<Platform: ShimPlatform> Task<Platform> {
    pub(crate) fn sys_clone(
        &self,
        ctx: &mut litebox_common_linux::PtRegs,
        args: &litebox_common_linux::CloneArgs,
    ) -> Result<usize, Errno> {
        self.do_clone(ctx, args, false)
    }

    /// Handles syscall `clone3`.
    pub(crate) fn sys_clone3(
        &self,
        ctx: &mut litebox_common_linux::PtRegs,
        args: UserPtr<litebox_common_linux::CloneArgs>,
        size: usize,
    ) -> Result<usize, Errno> {
        let clone_args = read_clone3_args::<Platform>(args, size)?;
        self.do_clone(ctx, &clone_args, true)
    }

    /// Handles `vfork`; see [`Self::begin_vfork`].
    pub(crate) fn sys_vfork(&self, ctx: &mut litebox_common_linux::PtRegs) -> Result<usize, Errno> {
        self.begin_vfork(ctx, None, false, None, ChildRelation::CHILD)
    }

    /// Handle syscall `fork`.
    pub(crate) fn sys_fork(&self, ctx: &litebox_common_linux::PtRegs) -> Result<usize, Errno> {
        self.fork(ctx, 0, 0, None, None, ChildRelation::CHILD)
    }

    /// Duplicates this process in a fresh runner, which continues the child at the parent's
    /// addresses, as `fork`, or `clone` or `clone3` without `CLONE_VM`, do.
    ///
    /// The child stores its thread ID at `set_child_tid` and clears `clear_child_tid` when it
    /// exits, unless they are zero, and continues on `child_stack`, if given, rather than on the
    /// parent's stack. It relates to this process as `relation` describes. If `pidfd` is given
    /// (`CLONE_PIDFD`), the parent gets a close-on-exec pidfd for the child, which the child sees
    /// only with `CLONE_FILES`, and stores its number at `pidfd` before the child starts. Unlike Linux, which
    /// stores it after copying the parent's memory, the child finds the number there too.
    ///
    /// The child gets a copy of the parent's memory, program break, registers, and thread
    /// pointer, credentials, command name, umask, signal dispositions, blocked mask, and
    /// alternate stack, but none of its pending signals, timers, or robust futex list. It copies
    /// the descriptors (sharing their open file descriptions) and cwd, unless `CLONE_FILES`
    /// or `CLONE_FS` requests that the corresponding state be shared.
    /// Copy-based fork copies file-backed regions as anonymous memory; native fork preserves
    /// host-shared file backing. `MADV_DONTFORK` regions are copied too. Like Linux, the child
    /// has a single thread, a copy of the calling one; the parent's other threads pause while the
    /// parent is copied.
    ///
    /// A process in a `vfork` window cannot fork (`EAGAIN`), nor can one whose mapped code still
    /// needs ELF patch state when it would fork by copy, which does not carry that state.
    /// Without [`COPY_BASED_FORK`], a process that cannot fork natively fails with `ENOSYS`.
    /// A process with shared mappings additionally needs a native launcher, through which the
    /// child shares them and keeps read-only copies of files read-only; otherwise this fails with
    /// `EAGAIN`.
    fn fork(
        &self,
        ctx: &litebox_common_linux::PtRegs,
        set_child_tid: usize,
        clear_child_tid: usize,
        child_stack: Option<usize>,
        pidfd: Option<UserPtrMut<i32>>,
        relation: ChildRelation,
    ) -> Result<usize, Errno> {
        if self.vfork.borrow().is_some() {
            return Err(Errno::EAGAIN);
        }
        let pause = self.pause_other_threads()?;
        // Copying would silently unshare shared memory, and turn a read-only copy of a file into
        // private memory that `mprotect` could make writable, so only a native child may inherit
        // shared mappings. A copy would also lose the SysV attachments the broker counts for the
        // child, even those whose areas are gone, so only a native child may inherit them.
        let has_shared_mappings = self.global.mm.has_shared_mappings();
        let inherit_segments = self.global.mm.has_sysv_attachments();
        let native_only = has_shared_mappings || inherit_segments;
        if native_only && self.global.fork_launcher.is_none() {
            return Err(Errno::EAGAIN);
        }
        if has_shared_mappings {
            // A native child inherits this process's memory manager, so name its shared memory
            // now, for both to key futexes in it alike. Other threads are paused.
            self.global
                .mm
                .name_shared_memory(|| self.issue_shared_memory_id())
                .map_err(|_| Errno::EAGAIN)?;
        }
        // XXX: Move umask into cross-runner fs state for sys_umask and mode calculation. Copy
        // it when CLONE_FS is absent or on unshare.
        let umask = u32::from(self.fs.borrow().umask().bits());
        let (blocked_signals, signal_actions, alternate_signal_stack) = self.signals.fork_state();
        let startup = LinuxForkStartup {
            uid: self.credentials.uid,
            euid: self.credentials.euid,
            gid: self.credentials.gid,
            egid: self.credentials.egid,
            umask,
            resource_limits: self.thread.process.limits.get(),
            dumpable: self.thread.process.dumpable.load(Ordering::Relaxed),
            no_new_privs: self.thread.no_new_privs.get(),
            cpu_affinity: self.thread.cpu_affinity(),
            comm: self.comm.get(),
            blocked_signals,
            signal_actions,
            alternate_signal_stack,
            registers: {
                let mut registers = ctx.clone();
                if let Some(child_stack) = child_stack {
                    registers.set_stack_pointer(child_stack);
                }
                registers
            },
            vector_state: self.global.platform.get_guest_vector_state(),
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit: self.thread.sve_vl_inherit.get(),
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            thread_pointer: self
                .global
                .platform
                .get_arch_specific_register(&THREAD_POINTER_REGISTER)?,
            #[cfg(target_arch = "riscv64")]
            thread_pointer: ctx.tp,
            syscall_entry_point: self.global.platform.get_syscall_entry_point(),
            set_child_tid,
            clear_child_tid,
            initial_program_break: 0,
            program_break: 0,
            regions: Vec::new(),
        };
        startup.encode().map_err(|_| Errno::ENOMEM)?;

        // Dropping the pending child on failure discards it, releasing any attachments it
        // inherited, so a child with attachments starts natively or not at all.
        let child = self.allocate_child_process(relation, inherit_segments, false)?;
        let child_pid = i32::try_from(child.identity().process_id.0)
            .expect("broker process IDs must fit Linux pid_t");
        // Install the pidfd after selecting the child's descriptor table. Other local threads are
        // paused, but another process sharing the table can replace the slot during startup.
        let pidfd = pidfd
            .map(|dest| self.install_child_pidfd(&child, dest))
            .transpose()?;
        let started = self.start_forked_child(&child, startup, native_only);
        if started.is_err()
            && let Some((pidfd, installed)) = pidfd
        {
            self.rollback_fds(pidfd, None, installed);
        }
        drop(pause);
        started.map(|()| child_pid.cast_unsigned() as usize)
    }

    /// Starts the pending `child` [`Self::fork`] prepared from `startup`, natively if possible,
    /// or else from a copy of this process's memory, while the other threads are paused.
    fn start_forked_child(
        &self,
        child: &PendingChild,
        mut startup: LinuxForkStartup,
        native_only: bool,
    ) -> Result<(), Errno> {
        if let Some(launcher) = &self.global.fork_launcher {
            let payload = startup
                .encode()
                .expect("the startup fit with placeholder handles");
            self.global.platform.wait_for_thread_teardown();
            // SAFETY: Sibling guest threads remain paused, and the payload snapshots this
            // calling thread and the stable process state.
            match unsafe { launcher.start(child, &payload) } {
                Ok(()) => return Ok(()),
                Err(litebox::platform::ForkError::Unsupported) if native_only => {
                    return Err(Errno::EAGAIN);
                }
                Err(litebox::platform::ForkError::Unsupported) => {}
                Err(litebox::platform::ForkError::Failed(error)) => {
                    return Err(Errno::from(error));
                }
            }
        }
        if !COPY_BASED_FORK {
            log_unsupported!(
                "fork without native fork; copy-based fork needs the aarch64_copy_based_fork feature"
            );
            return Err(Errno::ENOSYS);
        }
        if self.elf_patch_state_holds_off_fork() {
            litebox_util_log::warn!(
                "fork refused: runtime-patched ELF code is mapped; \
                 copy-based fork does not inherit patch state"
            );
            return Err(Errno::EAGAIN);
        }
        (startup.initial_program_break, startup.program_break) = self.global.mm.program_break();
        startup.regions = self
            .global
            .mm
            .mappings()
            .into_iter()
            .map(|(range, flags)| ForkMemoryRegion { range, flags })
            .collect();
        let payload = startup.encode().map_err(|_| Errno::ENOMEM)?;
        self.write_fork_image(child, &startup.regions)?;
        child.start(&payload).map_err(Errno::from)
    }

    /// Writes the contents of each of `regions` that has contents to the pending `child`'s
    /// process image, back to back, skipping zero-filled pages at the ends of each chunk.
    fn write_fork_image(
        &self,
        child: &litebox::process::PendingChild,
        regions: &[ForkMemoryRegion],
    ) -> Result<(), Errno> {
        const CHUNK_SIZE: usize = MAX_CHILD_MEMORY_WRITE_SIZE as usize;
        // Folding a page vectorizes, unlike stopping at its first nonzero byte.
        let has_data = |page: &[u8]| page.iter().fold(0, |acc, &byte| acc | byte) != 0;
        let mut image_offset = 0u64;
        for region in regions.iter().filter(|region| region.has_contents()) {
            let write_region = || -> Result<(), Errno> {
                for start in region.range.clone().step_by(CHUNK_SIZE) {
                    let len = CHUNK_SIZE.min(region.range.end - start);
                    let chunk = UserPtr::<u8>::from_usize(start)
                        .to_owned_slice::<Platform>(len)
                        .ok_or(Errno::ENOMEM)?;
                    let Some(first) = chunk.chunks(PAGE_SIZE).position(has_data) else {
                        continue;
                    };
                    let last = chunk.chunks(PAGE_SIZE).rposition(has_data).unwrap();
                    let data = &chunk[first * PAGE_SIZE..(last + 1) * PAGE_SIZE];
                    let offset =
                        image_offset + (start - region.range.start + first * PAGE_SIZE) as u64;
                    child.write_memory(offset, data).map_err(Errno::from)?;
                }
                Ok(())
            };
            // Regions without read access, such as inaccessible ones that may hold data and
            // execute-only ones that host protection keys can make unreadable, are readable only
            // while copied.
            if region.flags.contains(VmFlags::VM_READ) {
                write_region()?;
            } else {
                let start = UserPtrMut::from_usize(region.range.start);
                let len = region.range.len();
                let prot = super::mm::prot_flags_from_permissions(region.flags.into());
                self.sys_mprotect_raw(start, len, prot | ProtFlags::PROT_READ)?;
                let written = write_region();
                self.sys_mprotect_raw(start, len, prot)?;
                written?;
            }
            image_offset += region.range.len() as u64;
        }
        Ok(())
    }

    /// Maps each of `regions` at its address in `mm`, filling those that have contents from the
    /// process image [`Self::write_fork_image`] wrote, which `load_image` loads from an offset
    /// into a region's pages.
    ///
    /// Restoring fails if any region's address is in use.
    pub(crate) fn restore_fork_image(
        mm: &crate::MemoryManager<Platform>,
        regions: &[ForkMemoryRegion],
        mut load_image: impl FnMut(u64, &mut [u8]) -> Result<(), Errno>,
    ) -> Result<(), crate::ForkRestoreError> {
        let mut image_offset = 0u64;
        for region in regions {
            let (Some(address), Some(length)) = (
                NonZeroAddress::<PAGE_SIZE>::new(region.range.start),
                NonZeroPageSize::<PAGE_SIZE>::new(region.range.len()),
            ) else {
                return Err(crate::ForkRestoreError::Memory(
                    region.range.start,
                    MappingError::UnAligned,
                ));
            };
            let mut flags = CreatePagesFlags::FIXED_ADDR | CreatePagesFlags::NOREPLACE;
            if region.flags.contains(VmFlags::VM_GROWSDOWN) {
                flags |= CreatePagesFlags::IS_STACK;
            }
            let has_contents = region.has_contents();
            let mut image_error = None;
            let created = if has_contents {
                // SAFETY: `NOREPLACE` fails rather than replacing any existing mapping.
                unsafe {
                    mm.create_pages_with_permissions(
                        Some(address),
                        length,
                        flags,
                        region.flags.into(),
                        None,
                        |pages| {
                            // SAFETY: The pages were just mapped readable and writable, and
                            // nothing else uses them until this function returns.
                            let pages = core::slice::from_raw_parts_mut(
                                pages.as_usize() as *mut u8,
                                length.as_usize(),
                            );
                            if let Err(error) = load_image(image_offset, pages) {
                                image_error = Some(error);
                                return Err(MappingError::OutOfMemory);
                            }
                            Ok(0)
                        },
                    )
                }
            } else {
                // A region without contents is never accessible, so creating it inaccessible
                // keeps it marked as holding no data.
                // SAFETY: `NOREPLACE` fails rather than replacing any existing mapping.
                unsafe { mm.create_inaccessible_pages(Some(address), length, flags, |_| Ok(0)) }
            };
            created.map_err(|error| match image_error {
                Some(error) => crate::ForkRestoreError::Image(error),
                None => crate::ForkRestoreError::Memory(region.range.start, error),
            })?;
            if has_contents {
                image_offset += length.as_usize() as u64;
            }
        }
        Ok(())
    }

    /// Begins a constrained `vfork` child in the current runner, as `vfork`, or `clone` or
    /// `clone3` with `CLONE_VM | CLONE_VFORK`, do.
    ///
    /// The child continues from the syscall on `child_stack` if given, or else on the parent's
    /// stack. If `clear_signal_handlers` is set (`CLONE_CLEAR_SIGHAND`), the child's handled
    /// signals start with their default action. If `pidfd` is given (`CLONE_PIDFD`), the parent
    /// gets a close-on-exec pidfd for the child, which the child does not get, and stores its
    /// number at `pidfd`. The child relates to this process as `relation` describes.
    ///
    /// Only processes with default alarm state are admitted. The child gets its own copy of the
    /// parent's resource limits, working directory, umask, and `no_new_privs`, of its descriptor
    /// table, sharing its open file descriptions, and of its signal dispositions, blocked mask, and
    /// alternate stack, but none of its pending signals. When the parent resumes, the child's
    /// descriptors are closed and the parent's filesystem, descriptor, and signal state are
    /// restored. The parent remains suspended until the child exits, is killed by a signal, or
    /// successfully transfers to a fresh runner through `execve`; an `execve` that fails before the
    /// transfer returns its error to the child. The parent's other threads keep running, but they
    /// cannot wait for the child until the parent resumes, and the child ends if one of them ends
    /// the process or execs.
    ///
    /// The parent's registers and vector state are restored when it resumes; the child must not
    /// change other platform-managed architectural state.
    fn begin_vfork(
        &self,
        ctx: &mut litebox_common_linux::PtRegs,
        child_stack: Option<usize>,
        clear_signal_handlers: bool,
        pidfd: Option<UserPtrMut<i32>>,
        relation: ChildRelation,
    ) -> Result<usize, Errno> {
        if self.vfork.borrow().is_some() || !self.thread.process.has_default_alarm_state() {
            return Err(Errno::EAGAIN);
        }
        // A vfork child shares this address space, so it maps no SysV attachments of its own.
        let child = self.allocate_child_process(relation, false, true)?;
        let child_pid = i32::try_from(child.identity().process_id.0)
            .expect("broker process IDs must fit Linux pid_t");
        let child_own_pid = (relation.new_pid_namespace || self.children_pid_namespace_nested())
            .then(|| {
                i32::try_from(child.identity().own_process_id.0)
                    .expect("broker process IDs must fit Linux pid_t")
            });
        let mut parent_context = ctx.clone();
        parent_context.set_syscall_result(child_pid.cast_unsigned() as usize);
        let resource_limits = self.thread.process.limits.get();
        // CLONE_PIDFD installs into the parent only, after the broker copied its table.
        if let Some(dest) = pidfd {
            self.install_child_pidfd(&child, dest)?;
        }
        let child_fs = crate::syscalls::file::FsState::clone(&self.fs.borrow());
        let parent_fs = self.fs.replace(Arc::new(child_fs));
        let child_init_process = self.process_is_init(child.identity().process_id);
        self.vfork.replace(Some(crate::VforkState {
            child,
            child_pid,
            child_own_pid,
            child_init_process,
            resource_limits,
            no_new_privs: self.thread.no_new_privs.get(),
            cpu_affinity: self.thread.cpu_affinity(),
            parent_context,
            // Callers may keep values in callee-saved vector registers across the call.
            parent_vector_state: self.global.platform.get_guest_vector_state(),
            parent_fs,
            parent_signals: self.signals.begin_vfork_child(clear_signal_handlers),
        }));
        if let Some(child_stack) = child_stack {
            ctx.set_stack_pointer(child_stack);
        }
        Ok(0)
    }

    /// Creates a new thread, a child process without `CLONE_VM`, or a `vfork` child for
    /// `CLONE_VM | CLONE_VFORK`.
    ///
    /// Among other flags, a child process supports `CLONE_PARENT` and the namespace flags
    /// `CLONE_NEWNS`, `CLONE_NEWPID`, `CLONE_NEWUTS`, and `CLONE_NEWIPC`. A `vfork` child supports
    /// `CLONE_CLEAR_SIGHAND` and the same namespace flags except `CLONE_NEWNS`, since until exec
    /// it resolves paths through its parent's `LiteBox`. Both support `CLONE_PIDFD`, but threads
    /// don't, since thread pidfds are unsupported. Both support only `SIGCHLD` as the exit
    /// signal, as `posix_spawn` uses, except that, like Linux, a sibling (`CLONE_PARENT`) gets this
    /// process's exit signal instead. Other process creation is unsupported.
    fn do_clone(
        &self,
        ctx: &mut litebox_common_linux::PtRegs,
        args: &litebox_common_linux::CloneArgs,
        clone3: bool,
    ) -> Result<usize, Errno> {
        const MAX_SIGNAL_NUMBER: u64 = 64;

        let litebox_common_linux::CloneArgs {
            mut flags,
            pidfd,
            child_tid,
            parent_tid,
            exit_signal,
            stack,
            stack_size,
            tls,
            set_tid,
            set_tid_size,
            cgroup,
        } = *args;

        // `CLONE_DETACHED` is ignored but has been reserved for reuse with
        // `clone3` or in combination with `CLONE_PIDFD`.
        if !clone3 && !flags.contains(CloneFlags::PIDFD) {
            flags.remove(CloneFlags::DETACHED);
        }

        // Like Linux, `CLONE_PIDFD` refuses `CLONE_DETACHED` and a destination shared with
        // `CLONE_PARENT_SETTID`, as `clone`'s always is.
        if flags.contains(CloneFlags::PIDFD)
            && (flags.contains(CloneFlags::DETACHED)
                || (flags.contains(CloneFlags::PARENT_SETTID) && pidfd == parent_tid))
        {
            return Err(Errno::EINVAL);
        }
        let pidfd = flags
            .contains(CloneFlags::PIDFD)
            .then(|| UserPtrMut::<i32>::from_usize(pidfd.trunc()));

        if cgroup != 0 {
            log_unsupported!("clone with cgroup");
            return Err(Errno::EINVAL);
        }

        if set_tid != 0 || set_tid_size != 0 {
            log_unsupported!("clone with set_tid");
            return Err(Errno::EINVAL);
        }

        // Note `exit_signal` is ignored for threads; we just validate it.
        if exit_signal > MAX_SIGNAL_NUMBER {
            return Err(Errno::EINVAL);
        }

        if (stack == 0 && stack_size != 0) || (stack != 0 && clone3 && stack_size == 0) {
            return Err(Errno::EINVAL);
        }
        let sp = if stack == 0 {
            None
        } else if clone3 {
            let stack = usize::try_from(stack).map_err(|_| Errno::EINVAL)?;
            let size = usize::try_from(stack_size).map_err(|_| Errno::EINVAL)?;
            Some(
                stack
                    .checked_add(size)
                    .filter(|&end| end <= Platform::TASK_ADDR_MAX)
                    .ok_or(Errno::EINVAL)?,
            )
        } else {
            Some(stack.trunc())
        };
        let set_parent_tid = if flags.contains(CloneFlags::PARENT_SETTID) && parent_tid != 0 {
            Some(UserPtrMut::<i32>::from_usize(parent_tid.trunc()))
        } else {
            None
        };

        if !flags.intersects(CloneFlags::VM | CloneFlags::THREAD | CloneFlags::VFORK) {
            let supported_fork_flags = CloneFlags::CHILD_SETTID
                | CloneFlags::CHILD_CLEARTID
                | CloneFlags::PARENT_SETTID
                | CloneFlags::PARENT
                | CloneFlags::PIDFD
                | CloneFlags::NEWPID
                | CloneFlags::NEWNS
                | CloneFlags::FILES
                | CloneFlags::FS
                | UTS_AND_IPC_NAMESPACE_FLAGS;
            if flags.contains(CloneFlags::NEWNS | CloneFlags::FS) {
                return Err(Errno::EINVAL);
            }
            if flags.intersects(!supported_fork_flags) {
                log_unsupported!("fork clone with flags: {:?}", flags);
                return Err(Errno::EINVAL);
            }
            let sibling = flags.contains(CloneFlags::PARENT);
            let sigchld = litebox_common_linux::signal::Signal::SIGCHLD.as_i32();
            if sibling {
                // Like Linux, a sibling takes this process's exit signal, `SIGCHLD`, so `clone`
                // ignores the requested one and `clone3` refuses one.
                if clone3 && exit_signal != 0 {
                    return Err(Errno::EINVAL);
                }
            } else if exit_signal != u64::from(sigchld.cast_unsigned()) {
                log_unsupported!("fork clone with exit signal {exit_signal}");
                return Err(Errno::EINVAL);
            }
            // Like Linux, a namespace's first process can't create siblings, since it has no
            // parent in its namespace to collect them.
            if sibling && self.is_first_process() {
                return Err(Errno::EINVAL);
            }
            if flags.intersects(UTS_AND_IPC_NAMESPACE_FLAGS | CloneFlags::NEWNS) {
                self.check_admin()?;
            }
            let relation = ChildRelation {
                new_pid_namespace: self.clone_creates_pid_namespace(flags)?,
                sibling,
                new_namespaces: flags & (UTS_AND_IPC_NAMESPACE_FLAGS | CloneFlags::NEWNS),
                share_io: flags & (CloneFlags::FILES | CloneFlags::FS),
            };
            let child_tid: usize = child_tid.trunc();
            let tid_if = |flag| if flags.contains(flag) { child_tid } else { 0 };
            let child = self.fork(
                ctx,
                tid_if(CloneFlags::CHILD_SETTID),
                tid_if(CloneFlags::CHILD_CLEARTID),
                sp,
                pidfd,
                relation,
            )?;
            // Like Linux, the parent stores the child's ID in its own memory after the copy, and
            // the child exists whether or not the store succeeds.
            if let Some(parent_tid_ptr) = set_parent_tid {
                let pid = i32::try_from(child).expect("process IDs fit Linux pid_t");
                let _ = parent_tid_ptr.write_at_offset::<Platform>(0, pid);
            }
            return Ok(child);
        }

        if flags.contains(CloneFlags::VFORK) {
            let supported_vfork_flags = CloneFlags::VM
                | CloneFlags::VFORK
                | CloneFlags::CLEAR_SIGHAND
                | CloneFlags::PIDFD
                | CloneFlags::NEWPID
                | UTS_AND_IPC_NAMESPACE_FLAGS;
            if flags.intersects(!supported_vfork_flags) || !flags.contains(CloneFlags::VM) {
                log_unsupported!("vfork clone with flags: {:?}", flags);
                return Err(Errno::EINVAL);
            }
            let sigchld = litebox_common_linux::signal::Signal::SIGCHLD.as_i32();
            if exit_signal != u64::from(sigchld.cast_unsigned()) {
                log_unsupported!("vfork clone with exit signal {exit_signal}");
                return Err(Errno::EINVAL);
            }
            if flags.intersects(UTS_AND_IPC_NAMESPACE_FLAGS) {
                self.check_admin()?;
            }
            let relation = ChildRelation {
                new_pid_namespace: self.clone_creates_pid_namespace(flags)?,
                sibling: false,
                new_namespaces: flags & UTS_AND_IPC_NAMESPACE_FLAGS,
                share_io: CloneFlags::empty(),
            };
            return self.begin_vfork(
                ctx,
                sp,
                flags.contains(CloneFlags::CLEAR_SIGHAND),
                pidfd,
                relation,
            );
        }

        // Like Linux, refuse a new thread with `CLONE_NEWPID` or while this process's children go
        // into another PID namespace.
        // Linux numbers every new task, threads included, in the PID namespace for the creator's
        // children, so such a thread would be in a different namespace from the rest of its
        // process.
        if flags.contains(CloneFlags::THREAD)
            && (flags.contains(CloneFlags::NEWPID) || self.children_pid_namespace_nested())
        {
            return Err(Errno::EINVAL);
        }

        let required_clone_flags = CloneFlags::VM | CloneFlags::THREAD | CloneFlags::SIGHAND;

        let supported_clone_flags = CloneFlags::VM
            | CloneFlags::FS
            | CloneFlags::FILES
            | CloneFlags::SIGHAND
            | CloneFlags::PARENT
            | CloneFlags::THREAD
            | CloneFlags::SETTLS
            | CloneFlags::PARENT_SETTID
            | CloneFlags::CHILD_CLEARTID
            | CloneFlags::CHILD_SETTID
            // Ignored since we don't support sysv semaphores anyway.
            | CloneFlags::SYSVSEM;

        if flags.intersects(!supported_clone_flags) {
            log_unsupported!(
                "clone with unsupported flags: {:?}",
                flags & !supported_clone_flags
            );
            return Err(Errno::EINVAL);
        }
        if !flags.contains(required_clone_flags) {
            log_unsupported!(
                "clone with missing required flags: {:?}",
                required_clone_flags & !flags
            );
            return Err(Errno::EINVAL);
        }
        // Like Linux, a namespace's first process can't use `CLONE_PARENT`, even for a thread.
        if flags.contains(CloneFlags::PARENT) && self.is_first_process() {
            return Err(Errno::EINVAL);
        }

        if self.vfork.borrow().is_some() {
            return Err(Errno::EAGAIN);
        }

        let explicit_tls = if flags.contains(CloneFlags::SETTLS) {
            let addr = tls.trunc();
            // Validate the user-controlled TLS base before spawning the thread.
            #[cfg(target_arch = "x86_64")]
            let valid = litebox::arch::x86_64::is_valid_user_fs_base(addr);
            #[cfg(target_arch = "aarch64")]
            let valid = litebox_common_linux::arch::is_valid_user_tls_base(addr);
            // Like Linux, RISC-V takes any `tp`: it is an ordinary guest register.
            #[cfg(target_arch = "riscv64")]
            let valid = true;
            if !valid {
                return Err(Errno::EPERM);
            }
            Some(addr)
        } else {
            None
        };
        // AArch64 inherits live TPIDR_EL0 unless CLONE_SETTLS replaces it.
        #[cfg(target_arch = "aarch64")]
        let tls_value = Some(match explicit_tls {
            Some(addr) => addr,
            None => self
                .global
                .platform
                .get_arch_specific_register(&ArchSpecificRegister::TpidrEl0)
                .map_err(|_| Errno::EPERM)?,
        });
        // RISC-V threads inherit `tp` with the rest of the registers.
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        let tls_value = explicit_tls;
        let tls: Option<ThreadLocalDescriptor> = tls_value.map(UserPtrMut::from_usize);

        let child_tid = if child_tid == 0 {
            None
        } else {
            Some(UserPtrMut::from_usize(child_tid.trunc()))
        };
        let set_child_tid = if flags.contains(CloneFlags::CHILD_SETTID) {
            child_tid
        } else {
            None
        };
        let clear_child_tid = if flags.contains(CloneFlags::CHILD_CLEARTID) {
            child_tid
        } else {
            None
        };

        let share_fs = flags.contains(CloneFlags::FS);
        let fs = if share_fs {
            self.fs.borrow().clone()
        } else {
            Arc::new(crate::syscalls::file::FsState::clone(&self.fs.borrow()))
        };
        let litebox_thread = self
            .create_thread(CloneIo {
                source: self.io_target(),
                share_files: flags.contains(CloneFlags::FILES),
                share_fs,
            })
            .map_err(|_| Errno::EAGAIN)?;
        let child_tid = i32::try_from(litebox_thread.id())
            .expect("the assigned thread ID must fit Linux pid_t");

        let signals = self.signals.clone_for_new_task();
        let Some(thread) = self.thread.new_thread(child_tid, &signals) else {
            let thread_id = litebox_thread.id();
            if let Err(error) = litebox_thread.exit() {
                litebox_util_log::error!(
                    error:% = error,
                    thread_id;
                    "failed to record thread exit during rollback"
                );
            }
            return Err(Errno::EBUSY);
        };
        thread.init_state.set(ThreadInitState::NewThread {
            stack: sp,
            tls,
            set_child_tid,
        });
        thread.clear_child_tid.set(clear_child_tid);
        let child_start = set_parent_tid.map(|_| Arc::new(AtomicBool::new(false)));
        let litebox_thread = Arc::new(Mutex::new(Some(litebox_thread)));
        let r = unsafe {
            self.global.platform.spawn_thread(
                ctx,
                Box::new(NewThreadArgs {
                    task: Task {
                        global: self.global.clone(),
                        litebox_thread: Cell::new(None),
                        wait_state: crate::wait::WaitState::new(self.global.platform),
                        shared_futex_waiter: core::cell::OnceCell::new(),
                        thread,
                        vfork: core::cell::RefCell::new(None),
                        pid: self.pid,
                        credentials: self.credentials.clone(),
                        comm: self.comm.clone(),
                        fs: fs.into(),
                        signals,
                    },
                    litebox_thread: Arc::clone(&litebox_thread),
                    start: child_start.clone(),
                }),
            )
        };
        if let Err(err) = r {
            litebox_util_log::error!(err:% = err; "failed to spawn thread");
            let litebox_thread = litebox_thread
                .lock()
                .take()
                .expect("failed host spawn must return the LiteBox thread");
            let thread_id = litebox_thread.id();
            if let Err(error) = litebox_thread.exit() {
                litebox_util_log::error!(
                    error:% = error,
                    thread_id;
                    "failed to record thread exit during rollback"
                );
            }
            // Treat all spawn errors as `ENOMEM`. `EAGAIN` and other errors are
            // for conditions the user can control (such as "in-shim" rlimit
            // violations).
            return Err(Errno::ENOMEM);
        }
        if let Some(parent_tid_ptr) = set_parent_tid {
            let _ = parent_tid_ptr.write_at_offset::<Platform>(0, child_tid);
        }
        if let Some(child_start) = child_start {
            child_start.store(true, Ordering::Release);
        }

        Ok(usize::try_from(child_tid).unwrap())
    }

    /// Handle syscall `set_tid_address`.
    pub(crate) fn sys_set_tid_address(&self, tidptr: UserPtrMut<i32>) -> i32 {
        self.thread.clear_child_tid.set(Some(tidptr));
        self.tid()
    }

    /// Handle syscall `gettid`.
    pub(crate) fn sys_gettid(&self) -> i32 {
        self.vfork.borrow().as_ref().map_or_else(
            || self.tid(),
            |state| state.child_own_pid.unwrap_or(state.child_pid),
        )
    }
}

pub(crate) const RLIMIT_NOFILE_MAX: usize = ResourceLimit::MAX_OPEN_FILES;
/// The default soft and hard limits on queued signals, which Linux scales with memory size.
const RLIMIT_SIGPENDING: usize = 4096;

/// A process's resource limits.
pub(crate) struct ResourceLimits<Platform: ShimPlatform> {
    limits: RwLock<Platform, ResourceLimitValues>,
}

impl<Platform: ShimPlatform> ResourceLimits<Platform> {
    /// Returns the limits of a process that inherits none.
    pub(crate) fn default_values() -> ResourceLimitValues {
        use litebox_common_linux::{RlimitResource, rlim_t};
        let mut limits = [Rlimit {
            rlim_cur: rlim_t::MAX,
            rlim_max: rlim_t::MAX,
        }; RlimitResource::RLIM_NLIMITS - 1];
        for (resource, rlim_cur, rlim_max) in [
            (
                RlimitResource::STACK,
                crate::loader::DEFAULT_STACK_SIZE,
                rlim_t::MAX,
            ),
            (RlimitResource::CORE, 0, rlim_t::MAX),
            (RlimitResource::NICE, 0, 0),
            (RlimitResource::RTPRIO, 0, 0),
            (
                RlimitResource::SIGPENDING,
                RLIMIT_SIGPENDING,
                RLIMIT_SIGPENDING,
            ),
        ] {
            limits[resource.shim_limit_index().unwrap()] = Rlimit { rlim_cur, rlim_max };
        }
        limits
    }

    fn new(limits: ResourceLimitValues) -> Self {
        Self {
            limits: RwLock::new(limits),
        }
    }

    /// Returns every limit.
    pub(crate) fn get(&self) -> ResourceLimitValues {
        *self.limits.read()
    }

    pub(crate) fn get_rlimit_cur(&self, resource: litebox_common_linux::RlimitResource) -> usize {
        self.limits.read()[resource.shim_limit_index().unwrap()].rlim_cur
    }
}

/// Returns the resource LiteBox limits in place of `resource`, if any.
fn litebox_resource_kind(resource: litebox_common_linux::RlimitResource) -> Option<ResourceKind> {
    use litebox_common_linux::RlimitResource;
    match resource {
        RlimitResource::CPU => Some(ResourceKind::CpuTime),
        RlimitResource::NPROC => Some(ResourceKind::Tasks),
        RlimitResource::NOFILE => Some(ResourceKind::OpenFiles),
        RlimitResource::FSIZE => Some(ResourceKind::FileSize),
        _ => None,
    }
}

/// Converts a Linux limit to LiteBox's, preserving `RLIM_INFINITY`.
fn rlim_to_litebox(value: litebox_common_linux::rlim_t) -> u64 {
    if value == litebox_common_linux::rlim_t::MAX {
        ResourceLimit::INFINITY
    } else {
        value as u64
    }
}

/// Converts a LiteBox limit to Linux's, saturating at `RLIM_INFINITY`.
fn rlim_from_litebox(value: u64) -> litebox_common_linux::rlim_t {
    litebox_common_linux::rlim_t::try_from(value).unwrap_or(litebox_common_linux::rlim_t::MAX)
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Returns the limit on `resource`, which a `vfork` child keeps its own copy of.
    pub(crate) fn rlimit(&self, resource: litebox_common_linux::RlimitResource) -> Rlimit {
        let index = resource.shim_limit_index().unwrap();
        match &*self.vfork.borrow() {
            Some(vfork) => vfork.resource_limits[index],
            None => self.thread.process.limits.limits.read()[index],
        }
    }

    /// Get resource limits, and optionally set new limits.
    pub(crate) fn do_prlimit(
        &self,
        resource: litebox_common_linux::RlimitResource,
        new_limit: Option<Rlimit>,
    ) -> Result<Rlimit, Errno> {
        if let Some(resource) = litebox_resource_kind(resource) {
            let new_limit = new_limit
                .map(|limit| {
                    ResourceLimit::new(
                        rlim_to_litebox(limit.rlim_cur),
                        rlim_to_litebox(limit.rlim_max),
                    )
                    .ok_or(Errno::EINVAL)
                })
                .transpose()?;
            let litebox = &self.global.litebox;
            // The process is the `vfork` child running on this thread, if any.
            let target = ProcessId(self.own_pid_for_requests().cast_unsigned());
            let old_limit = match new_limit {
                None => litebox.get_resource_limit(target, resource),
                Some(new_limit) => litebox.set_resource_limit(target, resource, new_limit),
            };
            match old_limit {
                Ok(old_limit) => {
                    return Ok(Rlimit {
                        rlim_cur: rlim_from_litebox(old_limit.soft()),
                        rlim_max: rlim_from_litebox(old_limit.hard()),
                    });
                }
                // Without LiteBox's process service, this process keeps the limit itself.
                Err(ProcessError::Unavailable) if resource != ResourceKind::OpenFiles => {}
                Err(error) => return Err(error.into()),
            }
        }
        let Some(new_limit) = new_limit else {
            return Ok(self.rlimit(resource));
        };
        if new_limit.rlim_cur > new_limit.rlim_max {
            return Err(Errno::EINVAL);
        }
        let mut vfork = self.vfork.borrow_mut();
        let mut process_limits;
        let limits = if let Some(vfork) = vfork.as_mut() {
            &mut vfork.resource_limits
        } else {
            process_limits = self.thread.process.limits.limits.write();
            &mut *process_limits
        };
        let index = resource.shim_limit_index().ok_or(Errno::EIO)?;
        let old_limit = limits[index];
        // Note process with `CAP_SYS_RESOURCE` can increase the hard limit, but we don't
        // support capabilities in LiteBox, so we don't check for that here.
        if new_limit.rlim_max > old_limit.rlim_max {
            return Err(Errno::EPERM);
        }
        limits[index] = new_limit;
        Ok(old_limit)
    }

    /// Handle syscall `prlimit64`.
    ///
    /// Unlike Linux, the limits of another process cannot be read or changed.
    pub(crate) fn sys_prlimit(
        &self,
        pid: i32,
        resource: litebox_common_linux::RlimitResource,
        new_rlim: Option<UserPtr<litebox_common_linux::Rlimit64>>,
        old_rlim: Option<UserPtrMut<litebox_common_linux::Rlimit64>>,
    ) -> Result<(), Errno> {
        let new_limit = match new_rlim {
            Some(rlim) => {
                let rlim = rlim.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
                Some(litebox_common_linux::rlimit64_to_rlimit(rlim))
            }
            None => None,
        };
        // Like Linux, any of this process's thread IDs selects this process.
        if pid != 0 && pid != self.pid && !self.process().has_thread(pid) {
            return Err(self.unreachable_target_error(pid));
        }
        let old_limit =
            litebox_common_linux::rlimit_to_rlimit64(self.do_prlimit(resource, new_limit)?);
        if let Some(old_rlim) = old_rlim {
            old_rlim
                .write_at_offset::<Platform>(0, old_limit)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(())
    }

    /// Handle syscall `getrlimit`.
    pub(crate) fn sys_getrlimit(
        &self,
        resource: litebox_common_linux::RlimitResource,
        rlim: UserPtrMut<Rlimit>,
    ) -> Result<(), Errno> {
        let old_limit = self.do_prlimit(resource, None)?;
        rlim.write_at_offset::<Platform>(0, old_limit)
            .ok_or(Errno::EFAULT)
    }

    /// Handle syscall `setrlimit`.
    pub(crate) fn sys_setrlimit(
        &self,
        resource: litebox_common_linux::RlimitResource,
        rlim: UserPtr<Rlimit>,
    ) -> Result<(), Errno> {
        let new_limit = rlim.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?;
        let _ = self.do_prlimit(resource, Some(new_limit))?;
        Ok(())
    }

    /// Handle syscall `set_robust_list`.
    pub(crate) fn sys_set_robust_list(&self, head: usize) {
        let head = UserPtr::from_usize(head);
        self.thread.robust_list.set(Some(head));
    }

    /// Handle syscall `get_robust_list`.
    ///
    /// Unlike Linux, only the calling thread's list can be read.
    pub(crate) fn sys_get_robust_list(
        &self,
        pid: Option<i32>,
        head_ptr: UserPtrMut<usize>,
    ) -> Result<(), Errno> {
        if let Some(pid) = pid.filter(|&pid| pid != self.tid()) {
            return Err(self.unreachable_target_error(pid));
        }
        let head = self
            .thread
            .robust_list
            .get()
            .map_or(0, |ptr| ptr.as_usize());
        head_ptr
            .write_at_offset::<Platform>(0, head)
            .ok_or(Errno::EFAULT)
    }

    pub(super) fn real_time_as_duration_since_epoch(&self) -> core::time::Duration {
        let now = self.global.platform.current_time();
        let unix_epoch = <Platform as TimeProvider>::SystemTime::UNIX_EPOCH;
        now.duration_since(&unix_epoch)
            .expect("must be after unix epoch")
    }

    /// Handle syscall `clock_gettime`.
    pub(crate) fn sys_clock_gettime(
        &self,
        clockid: litebox_common_linux::ClockId,
        tp: TimeParam,
    ) -> Result<(), Errno> {
        let duration = self.gettime_as_duration(clockid)?;
        tp.write::<Platform>(duration)
    }

    fn gettime_as_duration(
        &self,
        clockid: litebox_common_linux::ClockId,
    ) -> Result<core::time::Duration, Errno> {
        let duration = match clockid {
            litebox_common_linux::ClockId::RealTime
            | litebox_common_linux::ClockId::RealTimeCoarse => {
                // glibc's AArch64 `time` reads CLOCK_REALTIME_COARSE.
                self.real_time_as_duration_since_epoch()
            }
            litebox_common_linux::ClockId::Monotonic
            | litebox_common_linux::ClockId::MonotonicRaw
            | litebox_common_linux::ClockId::BootTime => {
                // We do not currently model the suspend-aware behavior needed for CLOCK_BOOTTIME.
                // We do not currently model CLOCK_MONOTONIC_RAW's immunity to NTP/adjtime adjustments.
                self.global
                    .platform
                    .now()
                    .duration_since(&self.global.boot_time)
            }
            litebox_common_linux::ClockId::MonotonicCoarse => {
                // CLOCK_MONOTONIC_COARSE - provides faster but less precise monotonic time
                // For simplicity, we can reuse the same monotonic time as CLOCK_MONOTONIC
                // In a real implementation, this would typically have lower resolution
                self.global
                    .platform
                    .now()
                    .duration_since(&self.global.boot_time)
            }
            litebox_common_linux::ClockId::Cpu(clock) => self.cpu_clock_time(clock)?,
            _ => {
                log_unsupported!("gettime for {clockid:?}");
                return Err(Errno::EINVAL);
            }
        };
        Ok(duration)
    }

    /// Convert an absolute time, specified as a duration since the epoch of the
    /// given clock, to a `Platform::Instant` suitable for use as a deadline.
    ///
    /// Like Linux, the deadline is no later than [`MAX_SLEEP_SINCE_BOOT`]. If
    /// the time occurs in the past, returns the current time.
    pub(super) fn duration_since_epoch_to_deadline(
        &self,
        clock_id: litebox_common_linux::ClockId,
        duration: Duration,
    ) -> Result<<Platform as TimeProvider>::Instant, Errno> {
        let deadline = match clock_id {
            litebox_common_linux::ClockId::Monotonic
            | litebox_common_linux::ClockId::MonotonicRaw
            | litebox_common_linux::ClockId::MonotonicCoarse
            | litebox_common_linux::ClockId::BootTime => {
                // No need to compute the current time since the offset from the
                // request to `Instant` is known.
                self.global.boot_time.saturating_add(duration)
            }
            _ => {
                // Convert between time domains. If the requested time is in the past,
                // return the current time.
                let current_time = self.gettime_as_duration(clock_id)?;
                self.global
                    .platform
                    .now()
                    .saturating_add(duration.saturating_sub(current_time))
            }
        };
        Ok(self.cap_at_max_sleep_since_boot(deadline))
    }

    /// Handle syscall `clock_getres`.
    pub(crate) fn sys_clock_getres(
        &self,
        clockid: litebox_common_linux::ClockId,
        res: TimeParam,
    ) -> Result<(), Errno> {
        // Return the resolution of the clock
        let resolution = match clockid {
            litebox_common_linux::ClockId::RealTimeCoarse
            | litebox_common_linux::ClockId::MonotonicCoarse => {
                // Coarse clocks typically have lower resolution (e.g., 4 millisecond)
                Duration::from_millis(4)
            }
            litebox_common_linux::ClockId::RealTime
            | litebox_common_linux::ClockId::Monotonic
            | litebox_common_linux::ClockId::MonotonicRaw
            | litebox_common_linux::ClockId::BootTime => {
                // For most modern systems, the resolution is typically 1 nanosecond
                // This is a reasonable default for high-resolution timers
                Duration::from_nanos(1)
            }
            litebox_common_linux::ClockId::Cpu(clock) => {
                // Like Linux, which reports nanoseconds for the CPU clocks it names by default;
                // LiteBox measures every CPU clock alike.
                self.cpu_clock_time(clock)?;
                Duration::from_nanos(1)
            }
            _ => {
                log_unsupported!("clock_getres clock {clockid:?}");
                return Err(Errno::EINVAL);
            }
        };

        res.write::<Platform>(resolution)
    }

    /// Returns the time CPU clock `clock` reads, or `EINVAL` if it measures another process or
    /// thread, or the platform does not measure CPU time.
    fn cpu_clock_time(&self, clock: litebox_common_linux::CpuClock) -> Result<Duration, Errno> {
        use litebox_common_linux::{CpuClockKind, CpuClockTarget};
        let platform = self.global.platform;
        let cpu_time = match clock.target {
            CpuClockTarget::Process(pid) if pid == 0 || pid == self.sys_getpid() => {
                platform.process_cpu_time()
            }
            CpuClockTarget::Thread(tid) if tid == 0 || tid == self.sys_gettid() => {
                platform.thread_cpu_time()
            }
            _ => None,
        };
        let Some(cpu_time) = cpu_time else {
            log_unsupported!("{clock:?}");
            return Err(Errno::EINVAL);
        };
        Ok(match clock.kind {
            CpuClockKind::Virt => cpu_time.user,
            CpuClockKind::Prof | CpuClockKind::Sched => {
                cpu_time.user.saturating_add(cpu_time.system)
            }
        })
    }

    /// Handle syscall `clock_nanosleep`.
    pub(crate) fn sys_clock_nanosleep(
        &self,
        clockid: litebox_common_linux::ClockId,
        flags: litebox_common_linux::TimerFlags,
        request: TimeParam,
        remain: TimeParam,
    ) -> Result<(), Errno> {
        if clockid == litebox_common_linux::ClockId::MonotonicRaw {
            return Err(Errno::EOPNOTSUPP);
        }
        if let litebox_common_linux::ClockId::Cpu(_) = clockid {
            log_unsupported!("clock_nanosleep on {clockid:?}");
            return Err(Errno::EINVAL);
        }
        let request = request.read::<Platform>()?.ok_or(Errno::EFAULT)?;
        if flags.intersects(litebox_common_linux::TimerFlags::ABSTIME.complement()) {
            return Err(Errno::EINVAL);
        }
        let is_abs = flags.contains(litebox_common_linux::TimerFlags::ABSTIME);
        // Like Linux, a new sleep leaves nothing for `restart_syscall` to resume until it is
        // interrupted.
        self.thread.discard_restart_block();

        if is_abs {
            let deadline = self.duration_since_epoch_to_deadline(clockid, request)?;
            return match self.wait_cx().with_deadline(deadline).sleep() {
                WaitError::TimedOut => Ok(()),
                // Like Linux, an absolute sleep restarts with its deadline unless a handler runs.
                WaitError::Interrupted => Err(Errno::ERESTARTNOHAND),
            };
        }
        // Relative. Treat all clocks the same. TODO: handle the different clocks differently.
        self.nanosleep_until(self.relative_deadline(request), remain)
    }

    /// Returns when a sleep or wait of `duration` from now ends, which, like Linux, is no later
    /// than [`MAX_SLEEP_SINCE_BOOT`].
    pub(super) fn relative_deadline(
        &self,
        duration: Duration,
    ) -> <Platform as TimeProvider>::Instant {
        self.relative_deadline_from(self.global.platform.now(), duration)
    }

    /// Returns when a sleep or wait of `duration` from `start` ends, like
    /// [`Self::relative_deadline`].
    pub(super) fn relative_deadline_from(
        &self,
        start: <Platform as TimeProvider>::Instant,
        duration: Duration,
    ) -> <Platform as TimeProvider>::Instant {
        self.cap_at_max_sleep_since_boot(start.saturating_add(duration))
    }

    /// Returns `deadline`, or the instant [`MAX_SLEEP_SINCE_BOOT`] after boot if that is earlier.
    fn cap_at_max_sleep_since_boot(
        &self,
        deadline: <Platform as TimeProvider>::Instant,
    ) -> <Platform as TimeProvider>::Instant {
        deadline.min(self.global.boot_time.saturating_add(MAX_SLEEP_SINCE_BOOT))
    }

    /// Sleeps until `deadline`, for a relative `clock_nanosleep`.
    ///
    /// Like Linux, an interrupted sleep reports the time left to `remain`, then resumes through
    /// `restart_syscall` until `deadline` unless a handler runs. Restarting the syscall instead
    /// would sleep its whole duration again.
    fn nanosleep_until(
        &self,
        deadline: <Platform as TimeProvider>::Instant,
        remain: TimeParam,
    ) -> Result<(), Errno> {
        let wait_cx = self.wait_cx().with_deadline(deadline);
        match wait_cx.sleep() {
            WaitError::TimedOut => Ok(()),
            WaitError::Interrupted => {
                let Some(remaining_timeout) = wait_cx.remaining_timeout() else {
                    // Time ran out after getting interrupted. Treat this as a timeout.
                    return Ok(());
                };
                remain.write::<Platform>(remaining_timeout)?;
                Err(self
                    .thread
                    .save_restart_block(RestartBlock::Nanosleep { deadline, remain }))
            }
        }
    }

    /// Handle syscall `restart_syscall`, which resumes the syscall a signal interrupted with
    /// [`Errno::ERESTART_RESTARTBLOCK`].
    pub(crate) fn sys_restart_syscall(&self) -> Result<usize, Errno> {
        match self.thread.restart_block.get() {
            Some(RestartBlock::Nanosleep { deadline, remain }) => {
                self.nanosleep_until(deadline, remain).map(|()| 0)
            }
            Some(RestartBlock::Futex {
                addr,
                flags,
                val,
                bitset,
                deadline,
            }) => {
                // Like Linux, a resumed futex wait leaves nothing to resume once it ends.
                self.thread.discard_restart_block();
                self.futex_wait_until(addr, flags, val, bitset, deadline)
                    .map(|()| 0)
            }
            Some(RestartBlock::Poll {
                fds,
                nfds,
                deadline,
            }) => self.poll_until(fds, nfds, deadline),
            // Like Linux, nothing is saved unless an interrupted syscall saved its state.
            None => Err(Errno::EINTR),
        }
    }

    /// Handle syscall `gettimeofday`.
    pub(crate) fn sys_gettimeofday(
        &self,
        tv: Option<UserPtrMut<litebox_common_linux::TimeVal>>,
        tz: Option<UserPtrMut<litebox_common_linux::TimeZone>>,
    ) -> Result<(), Errno> {
        if let Some(tz) = tz {
            // `man 2 gettimeofday`: The use of the timezone structure is obsolete; the tz argument
            // should normally be specified as NULL. Linux still accepts a non-NULL tz and fills it
            // in (typically with zeros for UTC systems) rather than returning an error.
            let utc_tz = litebox_common_linux::TimeZone::new(0, 0);
            tz.write_at_offset::<Platform>(0, utc_tz)
                .ok_or(Errno::EFAULT)?;
        }
        if let Some(tv) = tv {
            tv.write_at_offset::<Platform>(0, self.real_time_as_duration_since_epoch().into())
                .ok_or(Errno::EFAULT)?;
        }
        Ok(())
    }

    /// Handle syscall `getrusage`.
    ///
    /// Only CPU time is reported, as zero where the platform or broker does not measure it.
    pub(crate) fn sys_getrusage(&self, who: i32, usage: UserPtrMut<Rusage>) -> Result<(), Errno> {
        const RUSAGE_SELF: i32 = 0;
        const RUSAGE_CHILDREN: i32 = -1;
        const RUSAGE_THREAD: i32 = 1;

        let cpu_time = match who {
            RUSAGE_SELF => self.global.platform.process_cpu_time().unwrap_or_default(),
            RUSAGE_CHILDREN => self.children_cpu_time()?,
            RUSAGE_THREAD => self.global.platform.thread_cpu_time().unwrap_or_default(),
            _ => return Err(Errno::EINVAL),
        };
        usage
            .write_at_offset::<Platform>(0, Rusage::from_cpu_time(cpu_time.user, cpu_time.system))
            .ok_or(Errno::EFAULT)
    }

    /// Handle syscall `times`.
    ///
    /// CPU time the platform or broker does not measure is reported as zero.
    pub(crate) fn sys_times(&self, buf: Option<UserPtrMut<Tms>>) -> Result<usize, Errno> {
        if let Some(buf) = buf {
            let own = self.global.platform.process_cpu_time().unwrap_or_default();
            let children = self.children_cpu_time()?;
            let tms = Tms {
                tms_utime: clock_ticks(own.user),
                tms_stime: clock_ticks(own.system),
                tms_cutime: clock_ticks(children.user),
                tms_cstime: clock_ticks(children.system),
            };
            buf.write_at_offset::<Platform>(0, tms)
                .ok_or(Errno::EFAULT)?;
        }
        let uptime = self
            .global
            .platform
            .now()
            .duration_since(&self.global.boot_time);
        Ok(clock_ticks(uptime).cast_unsigned().trunc())
    }

    /// Returns the CPU time used by this process's children whose exits it collected and by
    /// their collected descendants.
    fn children_cpu_time(&self) -> Result<litebox_platform::time::CpuTime, Errno> {
        match self.global.litebox.children_cpu_time() {
            Ok(cpu_time) => Ok(litebox_platform::time::CpuTime {
                user: cpu_time.user,
                system: cpu_time.system,
            }),
            // Without a process service, this process has no children.
            Err(ProcessError::Unavailable) => Ok(litebox_platform::time::CpuTime::default()),
            Err(error) => Err(error.into()),
        }
    }

    /// Handle syscall `time`.
    pub(crate) fn sys_time(
        &self,
        tloc: Option<UserPtrMut<litebox_common_linux::time_t>>,
    ) -> Result<litebox_common_linux::time_t, Errno> {
        let time = self.real_time_as_duration_since_epoch();
        let seconds: u64 = time.as_secs();
        let seconds: litebox_common_linux::time_t = seconds.try_into().or(Err(Errno::EOVERFLOW))?;
        if let Some(tloc) = tloc {
            tloc.write_at_offset::<Platform>(0, seconds)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(seconds)
    }

    /// Handle syscall `alarm`.
    ///
    /// Sets a process-wide timer to deliver SIGALRM after `seconds` seconds. If
    /// `seconds` is 0, any pending alarm is cancelled. Returns the number of
    /// seconds remaining on a previously set alarm (rounded up), or 0 if none
    /// was set.
    ///
    /// The alarm is per-process: all threads share the same alarm timer.
    pub(crate) fn sys_alarm(&self, seconds: u32) -> Result<u32, Errno> {
        let prev = self.arm_real_timer(Duration::from_secs(u64::from(seconds)))?;
        // Round remaining time up to whole seconds, saturating to u32::MAX.
        if prev.is_zero() {
            Ok(0)
        } else {
            let extra = u64::from(prev.subsec_nanos() > 0);
            Ok(u32::try_from(prev.as_secs() + extra).unwrap_or(u32::MAX))
        }
    }

    /// Arm or disarm the per-process `ITIMER_REAL` timer. Returns the raw
    /// `Duration` remaining on the previous arming; zero means "was not
    /// armed". `delay = 0` disarms.
    fn arm_real_timer(&self, delay: Duration) -> Result<Duration, Errno> {
        let mut alarm = self.process().alarm_timer.lock();
        let now = self.global.platform.now();
        let prev = alarm.remaining(now);
        let new_deadline = if delay.is_zero() {
            None
        } else {
            Some(now.checked_add(delay).ok_or(Errno::EINVAL)?)
        };
        if alarm.handle.is_none() {
            match self
                .global
                .platform
                .create_timer(litebox_common_linux::signal::Signal::SIGALRM)
            {
                Ok(handle) => alarm.handle = Some(handle),
                Err(litebox::platform::TimerCreationError::Unsupported) => {}
                Err(error) => {
                    log_unsupported!("alarm timer creation failed: {error:?}");
                    return Err(Errno::EIO);
                }
            }
        }
        if let Some(handle) = &alarm.handle {
            handle.set_timer(delay);
        }
        alarm.deadline = new_deadline;
        Ok(prev)
    }

    /// Handle syscall `setitimer`.
    pub(crate) fn sys_setitimer(
        &self,
        which: IntervalTimer,
        new_value: Option<UserPtr<ItimerVal>>,
        old_value: Option<UserPtrMut<ItimerVal>>,
    ) -> Result<(), Errno> {
        let new = match new_value {
            Some(ptr) => ptr.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)?,
            // Linux supports NULL `new_value` but says it would be removed in the future.
            None => ItimerVal::default(),
        };
        // tv_usec range check is performed by `Duration::try_from(TimeVal)`.
        let new_interval = Duration::try_from(new.it_interval())?;
        let new_remaining = Duration::try_from(new.it_value())?;

        let prev = match which {
            IntervalTimer::Real => {
                if new_remaining.is_zero() {
                    ItimerVal::single_shot(self.arm_real_timer(Duration::ZERO)?)
                } else if !new_interval.is_zero() {
                    // TODO: support periodic timers
                    log_unsupported!("setitimer: nonzero it_interval not supported");
                    return Err(Errno::ENOSYS);
                } else {
                    ItimerVal::single_shot(self.arm_real_timer(new_remaining)?)
                }
            }
            IntervalTimer::Virtual | IntervalTimer::Prof => {
                log_unsupported!("setitimer: ITIMER_VIRTUAL/PROF not supported");
                return Err(Errno::ENOSYS);
            }
        };

        if let Some(out) = old_value {
            out.write_at_offset::<Platform>(0, prev)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(())
    }

    /// Handle syscall `getitimer`.
    pub(crate) fn sys_getitimer(
        &self,
        which: IntervalTimer,
        curr_value: UserPtrMut<ItimerVal>,
    ) -> Result<(), Errno> {
        let value = match which {
            IntervalTimer::Real => {
                let alarm = self.process().alarm_timer.lock();
                let now = self.global.platform.now();
                alarm.remaining(now)
            }
            IntervalTimer::Virtual | IntervalTimer::Prof => {
                log_unsupported!("getitimer: ITIMER_VIRTUAL/PROF not supported");
                Duration::ZERO
            }
        };
        curr_value
            .write_at_offset::<Platform>(0, ItimerVal::single_shot(value))
            .ok_or(Errno::EFAULT)
    }

    /// Handle syscall `pause`.
    pub(crate) fn sys_pause(&self) -> Result<(), Errno> {
        match self.wait_cx().sleep() {
            // Like Linux, `pause` returns only once a handler runs.
            WaitError::Interrupted => Err(Errno::ERESTARTNOHAND),
            WaitError::TimedOut => unreachable!("pause sleep has no deadline"),
        }
    }

    /// Handle syscall `wait4`.
    ///
    /// Only terminated children are reported. Like Linux, children that terminate while
    /// `SIGCHLD` is ignored or has `SA_NOCLDWAIT` are reaped instead of reported, and `pid == 0`
    /// waits for the children in the process group this process is in when it starts waiting.
    /// Resource usage reports only the CPU time of the child and the descendants it waited for.
    /// A child without an observable termination status is reported as killed by `SIGSEGV`.
    /// Children belong to the process rather than the creating thread, so `__WNOTHREAD` is
    /// accepted but does not restrict which children match.
    pub(crate) fn sys_wait4(
        &self,
        pid: i32,
        wstatus: Option<UserPtrMut<i32>>,
        options: WaitOptions,
        rusage: Option<UserPtrMut<Rusage>>,
    ) -> Result<usize, Errno> {
        if !(WaitOptions::WNOHANG
            | WaitOptions::WUNTRACED
            | WaitOptions::WCONTINUED
            | WaitOptions::WNOTHREAD
            | WaitOptions::WALL
            | WaitOptions::WCLONE)
            .contains(options)
        {
            return Err(Errno::EINVAL);
        }
        let selector = match pid {
            -1 => ChildSelector::Any,
            1.. => ChildSelector::Process(ProcessId(pid.cast_unsigned())),
            i32::MIN => return Err(Errno::ESRCH),
            0 => self.own_process_group_selector()?,
            _ => ChildSelector::ProcessGroup(ProcessGroupId(pid.unsigned_abs())),
        };
        let Some(exit) = self.wait_child_exit(WaitTarget::Children(selector), options)? else {
            return Ok(0);
        };
        let (code, status) = child_termination(exit.exit_status);
        let status = if code == CLD_EXITED {
            status << 8
        } else {
            status
        };
        if let Some(wstatus) = wstatus {
            wstatus
                .write_at_offset::<Platform>(0, status)
                .ok_or(Errno::EFAULT)?;
        }
        write_child_rusage::<Platform>(rusage, &exit)?;
        Ok(exit.process_id.0 as usize)
    }

    /// Handle syscall `waitid`.
    pub(crate) fn sys_waitid(
        &self,
        idtype: i32,
        id: i32,
        infop: Option<UserPtrMut<Siginfo>>,
        options: WaitOptions,
        rusage: Option<UserPtrMut<Rusage>>,
    ) -> Result<usize, Errno> {
        let exited = self.wait_child_exit_by_id(idtype, id, options);
        if let Ok(Some(exit)) = &exited {
            write_child_rusage::<Platform>(rusage, exit)?;
        }
        if let Some(infop) = infop {
            // Like Linux, even on failures other than storing the usage, only the signal number,
            // errno, code, PID, UID, and status are written, all zero unless a child is reported.
            let (header, child) = match &exited {
                Ok(Some(exit)) => {
                    let (code, status) = child_termination(exit.exit_status);
                    (
                        [Signal::SIGCHLD.as_i32(), 0, code],
                        [
                            exit.process_id.0,
                            self.credentials.uid,
                            status.cast_unsigned(),
                        ],
                    )
                }
                _ => ([0; 3], [0; 3]),
            };
            for (offset, values) in [
                (offset_of!(Siginfo, signo), header.map(i32::cast_unsigned)),
                (
                    offset_of!(Siginfo, data) + offset_of!(SiginfoChild, pid),
                    child,
                ),
            ] {
                let address = infop.as_usize().checked_add(offset).ok_or(Errno::EFAULT)?;
                UserPtrMut::<u32>::from_usize(address)
                    .write_slice_at_offset::<Platform>(0, &values)
                    .ok_or(Errno::EFAULT)?;
            }
        }
        exited.map(|_| 0)
    }

    /// Waits like `waitid` for a child that `idtype` and `id` select to terminate, or returns
    /// `None` if `options` has `WNOHANG` and none has terminated yet.
    ///
    /// Only terminated children are reported, so `WEXITED` is required. A nonblocking pidfd
    /// (`P_PIDFD`) gives `EAGAIN` for a live child unless `options` has `WNOHANG`.
    fn wait_child_exit_by_id(
        &self,
        idtype: i32,
        id: i32,
        options: WaitOptions,
    ) -> Result<Option<ChildExit>, Errno> {
        let reported = WaitOptions::WUNTRACED | WaitOptions::WEXITED | WaitOptions::WCONTINUED;
        let valid = reported
            | WaitOptions::WNOHANG
            | WaitOptions::WNOWAIT
            | WaitOptions::WNOTHREAD
            | WaitOptions::WALL
            | WaitOptions::WCLONE;
        if !valid.contains(options) || !options.intersects(reported) {
            return Err(Errno::EINVAL);
        }
        let target = match WaitIdType::try_from(idtype).map_err(|_| Errno::EINVAL)? {
            WaitIdType::All => WaitTarget::Children(ChildSelector::Any),
            WaitIdType::Pid if id > 0 => {
                WaitTarget::Children(ChildSelector::Process(ProcessId(id.cast_unsigned())))
            }
            WaitIdType::Pgid if id > 0 => WaitTarget::Children(ChildSelector::ProcessGroup(
                ProcessGroupId(id.cast_unsigned()),
            )),
            WaitIdType::Pgid if id == 0 => WaitTarget::Children(self.own_process_group_selector()?),
            WaitIdType::Pidfd if id >= 0 => {
                WaitTarget::Pidfd(PidfdWaitTarget::Number(GuestFd(id.cast_unsigned())))
            }
            WaitIdType::Pid | WaitIdType::Pgid | WaitIdType::Pidfd => return Err(Errno::EINVAL),
        };
        if !options.contains(WaitOptions::WEXITED) {
            log_unsupported!("waitid without WEXITED");
            return Err(Errno::ENOSYS);
        }
        self.wait_child_exit(target, options)
    }

    /// Returns the selector of the children in the process group this process is in now.
    fn own_process_group_selector(&self) -> Result<ChildSelector, Errno> {
        match self.process_group_membership(0) {
            Ok(membership) => Ok(ChildSelector::ProcessGroup(membership.process_group)),
            // Without a process service, this process has no children.
            Err(ProcessError::Unavailable) => Err(Errno::ECHILD),
            Err(error) => Err(error.into()),
        }
    }

    /// Waits for a matching child to terminate, collecting its exit unless `WNOWAIT` is set.
    /// Returns `None` for `WNOHANG` if no matching child has terminated yet.
    fn wait_child_exit(
        &self,
        mut target: WaitTarget,
        options: WaitOptions,
    ) -> Result<Option<ChildExit>, Errno> {
        // Every child is created with the default exit signal, so only __WALL selects it
        // together with __WCLONE.
        if options.contains(WaitOptions::WCLONE) && !options.contains(WaitOptions::WALL) {
            return Err(Errno::ECHILD);
        }
        let mode = if options.contains(WaitOptions::WNOWAIT) {
            ChildWaitMode::Peek
        } else {
            ChildWaitMode::Collect
        };
        let mut try_wait = |nohang| match &mut target {
            WaitTarget::Children(selector) => {
                match self.global.litebox.try_wait_child(*selector, mode) {
                    Ok(Some(exit)) => Ok(exit),
                    Ok(None) => Err(TryOpError::TryAgain),
                    // Without a process service, or a matching child, there is nothing to wait for.
                    Err(ProcessError::Unavailable | ProcessError::NoSuchProcess) => {
                        Err(TryOpError::Other(Errno::ECHILD))
                    }
                    Err(error) => Err(TryOpError::Other(error.into())),
                }
            }
            WaitTarget::Pidfd(target) => match self
                .fd_request(FdOperation::PidfdWait {
                    target: *target,
                    nohang,
                    mode,
                })
                .map_err(TryOpError::Other)?
            {
                FdResponse::ChildExit(exit) => Ok(exit),
                FdResponse::Done => Err(TryOpError::TryAgain),
                FdResponse::WouldBlock { retry, .. } => {
                    *target = PidfdWaitTarget::Retry(retry);
                    Err(TryOpError::TryAgain)
                }
                FdResponse::PidfdMissing { .. } => Err(TryOpError::Other(Errno::ECHILD)),
                _ => Err(TryOpError::Other(Errno::EIO)),
            },
        };
        let nohang = options.contains(WaitOptions::WNOHANG);
        let process = &self.thread.process;
        let exited = match process
            .child_exits
            .wait(&self.wait_cx(), nohang, Events::IN, || try_wait(nohang))
        {
            // Report a child whose termination queued the interrupting `SIGCHLD`. If the child
            // hasn't exited, this last attempt consumes the retry without retaining the pidfd.
            Err(TryOpError::WaitError(WaitError::Interrupted)) => match try_wait(true) {
                Err(TryOpError::TryAgain) => Err(TryOpError::WaitError(WaitError::Interrupted)),
                result => result,
            },
            result => result,
        };
        // The broker posts the child's exit before a wait can observe it, but the readiness
        // notification may arrive later. Drain it even on ECHILD: an automatically reaped
        // child's notification must be handled under the current SIGCHLD disposition.
        self.take_signals(true);
        match exited {
            Ok(exit) => Ok(Some(exit)),
            Err(TryOpError::TryAgain) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Returns the process group and session of process `pid`, or of this process if `pid` is
    /// zero.
    ///
    /// Like Linux, the ID of any of a process's threads selects the process.
    ///
    /// IDs are the ones broker requests use (see [`Self::translate_id_for_requests`]).
    pub(super) fn process_group_membership(
        &self,
        pid: i32,
    ) -> Result<ProcessGroupMembership, ProcessError> {
        let pid = match pid {
            0 => self.own_pid_for_requests(),
            1.. => pid,
            _ => return Err(ProcessError::NoSuchProcess),
        };
        let litebox = &self.global.litebox;
        match litebox.process_info(ProcessId(pid.cast_unsigned())) {
            Err(ProcessError::NoSuchProcess) => litebox.process_info(self.thread_owner(pid)?),
            result => result,
        }
        .map(|info| info.membership)
    }

    /// Resolves thread `tid` of another process, requiring it to belong to `pid` if given.
    ///
    /// If no non-main thread has the ID, it names the main thread of the process with that ID,
    /// which is the process's initial broker thread.
    pub(super) fn remote_thread(
        &self,
        pid: Option<i32>,
        tid: i32,
    ) -> Result<RemoteThread, ProcessError> {
        let in_pid = |process: ProcessId| pid.is_none_or(|pid| pid.cast_unsigned() == process.0);
        match self.thread_owner(tid) {
            Ok(process) if in_pid(process) => Ok(RemoteThread {
                target: Some(SignalTarget::Thread {
                    process,
                    thread: ThreadId(tid.cast_unsigned()),
                }),
                is_main: false,
            }),
            Err(ProcessError::NoSuchProcess) if in_pid(ProcessId(tid.cast_unsigned())) => {
                let process = ProcessId(tid.cast_unsigned());
                let info = self.global.litebox.process_info(process)?;
                Ok(RemoteThread {
                    target: info
                        .initial_thread
                        .map(|thread| SignalTarget::Thread { process, thread }),
                    is_main: true,
                })
            }
            Ok(_) | Err(ProcessError::NoSuchProcess) => Err(ProcessError::NoSuchProcess),
            Err(error) => Err(error),
        }
    }

    /// Converts the broker's TID to the TID recognized by the guest.
    ///
    /// For the main thread, its guest TID is the process ID.
    /// For non-main threads, the guest TID is the same as the broker's TID.
    fn tid_of_broker_thread(&self, thread: ThreadId) -> i32 {
        let initial = &self.thread.process.initial_thread;
        if initial
            .as_ref()
            .is_some_and(|initial| initial.id() == thread.0)
        {
            self.pid
        } else {
            thread.0.cast_signed()
        }
    }

    /// Returns the process that has a thread with ID `tid` other than its main thread, whose
    /// thread ID is the process ID.
    ///
    /// Returns [`ProcessError::NoSuchProcess`] if there is no such thread.
    pub(super) fn thread_owner(&self, tid: i32) -> Result<ProcessId, ProcessError> {
        let tid = u32::try_from(tid).map_err(|_| ProcessError::NoSuchProcess)?;
        // The main thread's ID is the process ID rather than its initial broker thread's.
        match self.global.litebox.thread_info(ThreadId(tid))? {
            ThreadInfo {
                process_id,
                initial: false,
            } => Ok(process_id),
            ThreadInfo { initial: true, .. } => Err(ProcessError::NoSuchProcess),
        }
    }

    /// Returns the error for targeting the process or thread `pid` whose state lives beyond this
    /// thread's reach: `EPERM` if a process or thread has the ID, or else `ESRCH`.
    fn unreachable_target_error(&self, pid: i32) -> Errno {
        match self.has_process_or_thread(pid) {
            Ok(true) => Errno::EPERM,
            Ok(false) => Errno::ESRCH,
            Err(error) => error,
        }
    }

    /// Whether a process or thread has the ID `pid`.
    fn has_process_or_thread(&self, pid: i32) -> Result<bool, Errno> {
        if pid > 0 && (pid == self.pid || self.process().has_thread(pid)) {
            return Ok(true);
        }
        Ok(self.broker_target_owner(pid)?.is_some())
    }

    /// Resolves a process or thread ID to its owning process in the broker.
    fn broker_target_owner(&self, pid: i32) -> Result<Option<ProcessId>, Errno> {
        if pid <= 0 {
            return Ok(None);
        }
        let process = ProcessId(pid.cast_unsigned());
        let owner = match self.global.litebox.process_info(process) {
            Err(ProcessError::NoSuchProcess) => self.thread_owner(pid),
            result => result.map(|_| process),
        };
        match owner {
            Ok(owner) => Ok(Some(owner)),
            // Without a process service, no other process exists.
            Err(ProcessError::NoSuchProcess | ProcessError::Unavailable) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    /// Handle syscall `setpgid`.
    ///
    /// Unlike Linux, a child that already called `execve` can still be moved.
    pub(crate) fn sys_setpgid(&self, pid: i32, process_group: i32) -> Result<usize, Errno> {
        let pid = if pid == 0 { self.sys_getpid() } else { pid };
        let process_group = if process_group == 0 {
            pid
        } else {
            process_group
        };
        if process_group < 0 {
            return Err(Errno::EINVAL);
        }
        // A `vfork` child makes its requests as its parent, so it must not reach the parent or
        // the parent's other children, which it cannot on Linux.
        if pid < 0 || (self.vfork.borrow().is_some() && pid != self.sys_getpid()) {
            return Err(Errno::ESRCH);
        }
        let pid = self.translate_id_for_requests(pid)?;
        // Like Linux, a group the caller can't see doesn't exist in its session.
        let process_group = self
            .translate_id_for_requests(process_group)
            .map_err(|_| Errno::EPERM)?;
        match self.global.litebox.set_process_group(
            ProcessId(pid.cast_unsigned()),
            ProcessGroupId(process_group.cast_unsigned()),
        ) {
            Ok(()) => Ok(0),
            // Like Linux, a thread other than a main thread cannot be moved.
            Err(ProcessError::NoSuchProcess) => match self.thread_owner(pid) {
                Ok(_) => Err(Errno::EINVAL),
                Err(ProcessError::NoSuchProcess) => Err(Errno::ESRCH),
                Err(error) => Err(error.into()),
            },
            Err(error) => Err(error.into()),
        }
    }

    /// Handle syscall `getpgid`.
    pub(crate) fn sys_getpgid(&self, pid: i32) -> Result<usize, Errno> {
        let membership = self.process_group_membership(self.translate_id_for_requests(pid)?)?;
        let process_group =
            self.translate_id_from_requests(membership.process_group.0.cast_signed());
        Ok(process_group.cast_unsigned() as usize)
    }

    /// Handle syscall `getpgrp`.
    pub(crate) fn sys_getpgrp(&self) -> Result<usize, Errno> {
        self.sys_getpgid(0)
    }

    /// Handle syscall `setsid`.
    pub(crate) fn sys_setsid(&self) -> Result<usize, Errno> {
        self.global
            .litebox
            .create_session(ProcessId(self.own_pid_for_requests().cast_unsigned()))?;
        Ok(self.sys_getpid().cast_unsigned() as usize)
    }

    /// Handle syscall `getsid`.
    pub(crate) fn sys_getsid(&self, pid: i32) -> Result<usize, Errno> {
        let membership = self.process_group_membership(self.translate_id_for_requests(pid)?)?;
        let session = self.translate_id_from_requests(membership.session.0.cast_signed());
        Ok(session.cast_unsigned() as usize)
    }

    /// Handle syscall `getpid`.
    ///
    /// In a `vfork` window, this is the child's ID in its own PID namespace.
    pub(crate) fn sys_getpid(&self) -> i32 {
        self.vfork.borrow().as_ref().map_or(self.pid, |state| {
            state.child_own_pid.unwrap_or(state.child_pid)
        })
    }

    /// Returns the ID that broker requests use for the process this task runs as: this process's
    /// ID, or, in a `vfork` window, the child's ID in its parent's PID namespace, since the child's
    /// requests go to the broker as its parent's.
    pub(super) fn own_pid_for_requests(&self) -> i32 {
        self.vfork
            .borrow()
            .as_ref()
            .map_or(self.pid, |state| state.child_pid)
    }

    /// Translates `id`, a process, process group or session ID as the guest sees it, where 0
    /// stands for the caller, into the ID that broker requests use.
    ///
    /// The two differ only for a `vfork` child in a PID namespace other than its parent's, whose
    /// requests go to the broker as its parent's: the child names itself, and the group and
    /// session it leads, by its own ID. The shim doesn't know which process has any other ID in
    /// the child's namespace, so this fails with `ESRCH` for those, even for processes of a
    /// namespace joined with `setns`.
    pub(super) fn translate_id_for_requests(&self, id: i32) -> Result<i32, Errno> {
        match &*self.vfork.borrow() {
            Some(crate::VforkState {
                child_own_pid: Some(own_pid),
                child_pid,
                ..
            }) if id != 0 => {
                if id == *own_pid {
                    Ok(*child_pid)
                } else {
                    Err(Errno::ESRCH)
                }
            }
            _ => Ok(id),
        }
    }

    /// Translates `id`, a process, process group or session ID from a broker reply, into the ID
    /// the guest sees: the inverse of [`Self::translate_id_for_requests`]. For a `vfork` child in a
    /// PID namespace other than its parent's, any other ID becomes 0, as Linux shows an ID from
    /// outside the caller's namespace.
    fn translate_id_from_requests(&self, id: i32) -> i32 {
        match &*self.vfork.borrow() {
            Some(crate::VforkState {
                child_own_pid: Some(own_pid),
                child_pid,
                ..
            }) => {
                if id == *child_pid {
                    *own_pid
                } else {
                    0
                }
            }
            _ => id,
        }
    }

    /// Handle syscall `getppid`.
    ///
    /// Like Linux, a process without a parent, such as the first process, has parent ID zero, as
    /// does one whose parent is outside its PID namespace.
    pub(crate) fn sys_getppid(&self) -> i32 {
        if let Some(state) = &*self.vfork.borrow() {
            return if state.child_own_pid.is_some() {
                0
            } else {
                self.pid
            };
        }
        // Failure means the process service is unavailable or has failed, so the process tree
        // cannot be read.
        self.global
            .litebox
            .process_info(ProcessId(self.pid.cast_unsigned()))
            .ok()
            .and_then(|info| info.parent)
            .map_or(0, |parent| parent.0.cast_signed())
    }

    /// Handle syscall `getuid`.
    pub(crate) fn sys_getuid(&self) -> u32 {
        self.credentials.uid
    }

    /// Handle syscall `geteuid`.
    pub(crate) fn sys_geteuid(&self) -> u32 {
        self.credentials.euid
    }

    /// Handle syscall `getgid`.
    pub(crate) fn sys_getgid(&self) -> u32 {
        self.credentials.gid
    }

    /// Handle syscall `getegid`.
    pub(crate) fn sys_getegid(&self) -> u32 {
        self.credentials.egid
    }

    /// Handle syscalls `setuid`, `setreuid` and `setresuid`.
    pub(crate) fn sys_set_user_ids(&self, ids: SetIds) -> Result<usize, Errno> {
        let credentials = &self.credentials;
        let current = [credentials.uid, credentials.euid, credentials.euid];
        set_ids(current, ids, credentials.euid == 0)
    }

    /// Handle syscalls `setgid`, `setregid` and `setresgid`.
    pub(crate) fn sys_set_group_ids(&self, ids: SetIds) -> Result<usize, Errno> {
        let credentials = &self.credentials;
        let current = [credentials.gid, credentials.egid, credentials.egid];
        set_ids(current, ids, credentials.euid == 0)
    }

    /// Handle syscalls `getresuid` and `getresgid`, given the IDs to report.
    pub(crate) fn sys_getres_ids(
        real: u32,
        effective: u32,
        pointers: [UserPtrMut<u32>; 3],
    ) -> Result<usize, Errno> {
        // The saved ID is the effective one; see `set_ids`.
        for (pointer, id) in pointers.into_iter().zip([real, effective, effective]) {
            pointer
                .write_at_offset::<Platform>(0, id)
                .ok_or(Errno::EFAULT)?;
        }
        Ok(0)
    }
}

/// Only requests that leave every ID unchanged succeed.
///
/// Guest credentials stay fixed for their lifetime, so the saved ID is always the effective one.
fn set_ids(current: [u32; 3], request: SetIds, privileged: bool) -> Result<usize, Errno> {
    const UNCHANGED: u32 = u32::MAX;
    let [real, effective, saved] = current;
    let held = |id: u32| id == UNCHANGED || id == real || id == effective || id == saved;
    let new = match request {
        SetIds::Id(UNCHANGED) => return Err(Errno::EINVAL),
        SetIds::Id(id) if privileged => [id; 3],
        SetIds::Id(id) if id == real || id == saved => [real, id, saved],
        SetIds::Id(_) => return Err(Errno::EPERM),
        SetIds::RealEffective(new_real, new_effective) => {
            if !privileged
                && (![UNCHANGED, real, effective].contains(&new_real) || !held(new_effective))
            {
                return Err(Errno::EPERM);
            }
            let real_after = if new_real == UNCHANGED {
                real
            } else {
                new_real
            };
            let effective_after = if new_effective == UNCHANGED {
                effective
            } else {
                new_effective
            };
            let saved_after =
                if new_real != UNCHANGED || (new_effective != UNCHANGED && new_effective != real) {
                    effective_after
                } else {
                    saved
                };
            [real_after, effective_after, saved_after]
        }
        SetIds::RealEffectiveSaved(new_real, new_effective, new_saved) => {
            let requested = [new_real, new_effective, new_saved];
            if !privileged && !requested.into_iter().all(held) {
                return Err(Errno::EPERM);
            }
            core::array::from_fn(|i| {
                if requested[i] == UNCHANGED {
                    current[i]
                } else {
                    requested[i]
                }
            })
        }
    };
    if new == current {
        Ok(0)
    } else {
        log_unsupported!("changing IDs {current:?} to {new:?}");
        Err(Errno::ENOSYS)
    }
}

/// Number of CPUs
const NR_CPUS: u32 = 2;

/// The affinity mask of every CPU.
const ALL_CPUS: u32 = (1 << NR_CPUS) - 1;

/// The size of an affinity mask in guest memory, which is a whole number of words, as on Linux.
const CPU_MASK_SIZE: usize = size_of::<usize>();

impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscall `sched_getaffinity`, returning the number of bytes written to `mask`.
    ///
    /// Report every CPU for targets whose mask is unavailable to this runner.
    pub(crate) fn sys_sched_getaffinity(
        &self,
        pid: i32,
        len: u32,
        mask: UserPtrMut<u8>,
    ) -> Result<usize, Errno> {
        // Linux computes the bit count in the syscall's unsigned 32-bit length type.
        if len.wrapping_mul(u8::BITS) < NR_CPUS || !(len as usize).is_multiple_of(CPU_MASK_SIZE) {
            return Err(Errno::EINVAL);
        }
        let pid = self.sched_target_tid(pid)?;
        let cpus = if pid == 0 {
            self.cpu_affinity()
        } else {
            let local = self
                .process()
                .inner
                .lock()
                .thread_affinity(pid)
                .map(|mask| mask.load(Ordering::Relaxed));
            if let Some(cpus) = local {
                cpus
            } else {
                self.check_remote_affinity_target(pid)?;
                ALL_CPUS
            }
        };
        mask.copy_from_slice::<Platform>(0, &(cpus as usize).to_ne_bytes())
            .ok_or(Errno::EFAULT)?;
        Ok(CPU_MASK_SIZE)
    }

    /// Handle syscall `sched_setaffinity`.
    ///
    /// The mask is recorded for `sched_getaffinity` but does not affect scheduling, which is up to
    /// the host.
    pub(crate) fn sys_sched_setaffinity(
        &self,
        pid: i32,
        len: u32,
        mask: UserPtr<u8>,
    ) -> Result<(), Errno> {
        // Like Linux, a short mask is zero-extended and the excess of a long one is ignored.
        let mut bytes = [0; CPU_MASK_SIZE];
        let len = (len as usize).min(CPU_MASK_SIZE);
        mask.copy_to_slice::<Platform>(0, &mut bytes[..len])
            .ok_or(Errno::EFAULT)?;
        let cpus = u32::try_from(usize::from_ne_bytes(bytes) & ALL_CPUS as usize)
            .expect("the mask of every CPU fits");

        let pid = self.sched_target_tid(pid)?;
        let cpus = (cpus != 0).then_some(cpus).ok_or(Errno::EINVAL);
        if pid != 0 {
            let inner = self.process().inner.lock();
            let Some(affinity) = inner.thread_affinity(pid) else {
                drop(inner);
                self.check_remote_affinity_target(pid)?;
                return Err(Errno::EPERM);
            };
            affinity.store(cpus?, Ordering::Relaxed);
        } else if let Some(vfork) = self.vfork.borrow_mut().as_mut() {
            vfork.cpu_affinity = cpus?;
        } else {
            self.thread.set_cpu_affinity(cpus?);
        }
        Ok(())
    }

    /// After a local miss, only another process's threads qualify for the remote fallback.
    /// A detached worker can still be registered with the broker until its exit completes.
    fn check_remote_affinity_target(&self, tid: i32) -> Result<(), Errno> {
        match self.broker_target_owner(tid)? {
            Some(owner) if owner.0 != self.pid.cast_unsigned() => Ok(()),
            _ => Err(Errno::ESRCH),
        }
    }

    /// Returns zero for the caller, or a TID visible to it before looking in the parent's thread
    /// map during `vfork`.
    fn sched_target_tid(&self, pid: i32) -> Result<i32, Errno> {
        if pid == 0 || pid == self.sys_gettid() {
            Ok(0)
        } else {
            self.translate_id_for_requests(pid)
        }
    }

    /// Returns the CPUs the calling thread may run on, which a `vfork` child keeps its own copy of.
    fn cpu_affinity(&self) -> u32 {
        match self.vfork.borrow().as_ref() {
            Some(vfork) => vfork.cpu_affinity,
            None => self.thread.cpu_affinity(),
        }
    }

    /// Handle syscall `sched_getscheduler`.
    ///
    /// Every thread runs under the default `SCHED_OTHER` policy, the only one that can be set.
    pub(crate) fn sys_sched_getscheduler(&self, pid: i32) -> Result<usize, Errno> {
        self.check_sched_target(pid)?;
        Ok(SchedPolicy::Other as usize)
    }

    /// Handle syscall `sched_getparam`.
    ///
    /// Like Linux, threads under the `SCHED_OTHER` policy have static priority zero.
    pub(crate) fn sys_sched_getparam(
        &self,
        pid: i32,
        param: Option<UserPtrMut<SchedParam>>,
    ) -> Result<(), Errno> {
        let param = param.ok_or(Errno::EINVAL)?;
        self.check_sched_target(pid)?;
        param
            .write_at_offset::<Platform>(0, SchedParam::default())
            .ok_or(Errno::EFAULT)
    }

    /// Handle syscall `sched_setscheduler`, or `sched_setparam` if `policy` is `None`.
    ///
    /// Only the policy and priority every thread already has can be set, since scheduling is up to
    /// the host.
    pub(crate) fn sys_sched_setscheduler(
        &self,
        pid: i32,
        policy: Option<i32>,
        param: Option<UserPtr<SchedParam>>,
    ) -> Result<(), Errno> {
        let param = param.ok_or(Errno::EINVAL)?;
        if pid < 0 || policy.is_some_and(|policy| policy < 0) {
            return Err(Errno::EINVAL);
        }
        let priority = param
            .read_at_offset::<Platform>(0)
            .ok_or(Errno::EFAULT)?
            .sched_priority;
        self.check_sched_target(pid)?;
        let policy = match policy {
            Some(raw) => SchedPolicy::try_from(raw).map_err(|_| Errno::EINVAL)?,
            None => SchedPolicy::Other,
        };
        if !usize::try_from(priority).is_ok_and(|priority| policy.priorities().contains(&priority))
        {
            return Err(Errno::EINVAL);
        }
        match policy {
            SchedPolicy::Other => Ok(()),
            SchedPolicy::Fifo | SchedPolicy::RoundRobin => Err(Errno::EPERM),
            SchedPolicy::Batch | SchedPolicy::Idle => {
                log_unsupported!("sched_setscheduler(policy = {})", policy as i32);
                Err(Errno::ENOSYS)
            }
        }
    }

    /// Checks that `pid` names a thread, with zero naming the calling thread.
    fn check_sched_target(&self, pid: i32) -> Result<(), Errno> {
        if pid < 0 {
            return Err(Errno::EINVAL);
        }
        let pid = self.sched_target_tid(pid)?;
        if pid == 0 || self.has_process_or_thread(pid)? {
            Ok(())
        } else {
            Err(Errno::ESRCH)
        }
    }
}

const MAX_VEC: usize = 4096; // limit count
const MAX_TOTAL_BYTES: usize = 256 * 1024; // size cap

/// Maximum shebang (#!) recursion depth (from Linux's `exec_binprm`)
const SHEBANG_MAX_RECURSION: u32 = 6;

/// Maximum length of a shebang line that we inspect. Matches Linux `BINPRM_BUF_SIZE`.
const SHEBANG_MAX_LINE: usize = 256;

/// Parse a `#!interpreter [optional-arg]` line from a file header buffer.
///
/// Returns `Some((interpreter, optional_arg))` when `buf` starts with `#!` and
/// contains a non-empty interpreter path. The optional argument, if present, is everything
/// between the first whitespace after the interpreter and the end of the line
/// (trimmed), treated as a single token — matching Linux kernel semantics.
fn parse_shebang(buf: &[u8]) -> Option<(&str, Option<&str>)> {
    if buf.len() < 2 || buf[0] != b'#' || buf[1] != b'!' {
        return None;
    }
    let line_end = buf[2..]
        .iter()
        .position(|&b| b == b'\n')
        .map_or(buf.len(), |p| p + 2);
    let line = core::str::from_utf8(&buf[2..line_end]).ok()?;
    let line = line.trim();
    if line.is_empty() {
        return None;
    }
    match line.find([' ', '\t']) {
        Some(i) => {
            let arg = line[i..].trim();
            Some((&line[..i], if arg.is_empty() { None } else { Some(arg) }))
        }
        None => Some((line, None)),
    }
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Resolve shebang (`#!`) chains for the given path and argv if the file starts with a shebang line.
    /// Otherwise, returns the original path and argv.
    pub(crate) fn resolve_shebang(
        &self,
        mut path: alloc::string::String,
        mut argv: alloc::vec::Vec<alloc::ffi::CString>,
    ) -> Result<(alloc::string::String, alloc::vec::Vec<alloc::ffi::CString>), Errno> {
        for _ in 0..SHEBANG_MAX_RECURSION {
            let file = self.open_program_file(&path)?;
            let mut header = [0u8; SHEBANG_MAX_LINE];
            let n = file.read(&mut header, Some(0), None)?;
            drop(file);

            match parse_shebang(&header[..n]) {
                Some((interp, opt_arg)) => {
                    let mut new_argv = alloc::vec::Vec::new();
                    new_argv.push(alloc::ffi::CString::new(interp).map_err(|_| Errno::EINVAL)?);
                    if let Some(arg) = opt_arg {
                        new_argv.push(alloc::ffi::CString::new(arg).map_err(|_| Errno::EINVAL)?);
                    }
                    new_argv
                        .push(alloc::ffi::CString::new(path.as_str()).map_err(|_| Errno::EINVAL)?);
                    if argv.len() > 1 {
                        new_argv.extend_from_slice(&argv[1..]);
                    }
                    path = alloc::string::String::from(interp);
                    argv = new_argv;
                }
                None => return Ok((path, argv)),
            }
        }
        Err(Errno::ELOOP)
    }

    /// Starts the `vfork` child's new program in a fresh runner and resumes the parent.
    ///
    /// The runner inherits the descriptors not marked close-on-exec and the child's pending
    /// signals. Failures before the transfer return to the child, which may retry or exit.
    fn transfer_vfork_child(
        &self,
        path: alloc::string::String,
        execfn: alloc::string::String,
        argv: alloc::vec::Vec<alloc::ffi::CString>,
        envp: alloc::vec::Vec<alloc::ffi::CString>,
        ctx: &mut litebox_common_linux::PtRegs,
    ) -> Result<usize, Errno> {
        let fs = self.fs.borrow();
        let umask = u32::from(fs.umask().bits());
        drop(fs);
        let resource_limits = self
            .vfork
            .borrow()
            .as_ref()
            .expect("vfork transfer lost its child")
            .resource_limits;
        let startup = LinuxProgramStartup {
            uid: self.credentials.uid,
            euid: self.credentials.euid,
            gid: self.credentials.gid,
            egid: self.credentials.egid,
            blocked_signals: self.signals.blocked(),
            ignored_signals: self.signals.ignored(),
            pending_signals: self.signals.vfork_child_pending_signals(),
            umask,
            resource_limits,
            no_new_privs: self.no_new_privs(),
            cpu_affinity: self.cpu_affinity(),
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit: self.thread.sve_vl_inherit.get(),
            path,
            execfn,
            argv,
            envp,
        };
        let payload = startup.encode().map_err(|_| Errno::E2BIG)?;
        let vfork = self.vfork.borrow();
        let child = &vfork.as_ref().expect("vfork transfer lost its child").child;
        // The broker already owns the child's cwd and descriptors. Failure after commit is fatal.
        let started = match self.fd_request(FdOperation::Exec) {
            Ok(FdResponse::Done) => child.start(&payload),
            _ => Err(ProcessError::Unavailable),
        };
        drop(vfork);
        if started.is_err() {
            // The broker no longer holds a pending child that could retry or exit.
            return Ok(self.abort_vfork_window());
        }
        Ok(self.resume_vfork_parent(ctx))
    }

    /// Handle syscall `execve`.
    pub(crate) fn sys_execve(
        &self,
        pathname: UserPtr<core::ffi::c_char>,
        argv: UserPtr<UserPtr<core::ffi::c_char>>,
        envp: UserPtr<UserPtr<core::ffi::c_char>>,
        ctx: &mut litebox_common_linux::PtRegs,
    ) -> Result<usize, Errno> {
        fn copy_vector<Platform: ShimPlatform>(
            mut base: UserPtr<UserPtr<core::ffi::c_char>>,
            _which: &str,
        ) -> Result<alloc::vec::Vec<alloc::ffi::CString>, Errno> {
            let mut out = alloc::vec::Vec::new();
            let mut total = 0usize;
            for _ in 0..MAX_VEC {
                let p: UserPtr<core::ffi::c_char> = {
                    // read pointer-sized entries
                    match base.read_at_offset::<Platform>(0) {
                        Some(ptr) => ptr,
                        None => return Err(Errno::EFAULT),
                    }
                };
                if p.as_usize() == 0 {
                    break;
                }
                let Some(cs) = p.to_cstring::<Platform>() else {
                    return Err(Errno::EFAULT);
                };
                total += cs.as_bytes().len() + 1;
                if total > MAX_TOTAL_BYTES {
                    return Err(Errno::E2BIG);
                }
                out.push(cs);
                // advance to next pointer
                base = UserPtr::from_usize(base.as_usize() + core::mem::size_of::<usize>());
            }
            Ok(out)
        }

        // Copy pathname
        let Some(path_cstr) = pathname.to_cstring::<Platform>() else {
            return Err(Errno::EFAULT);
        };
        let path = path_cstr.to_str().map_err(|_| Errno::ENOENT)?;

        // Copy argv and envp vectors
        let argv_vec = if argv.as_usize() == 0 {
            alloc::vec::Vec::new()
        } else {
            copy_vector::<Platform>(argv, "argv")?
        };
        let envp_vec = if envp.as_usize() == 0 {
            alloc::vec::Vec::new()
        } else {
            copy_vector::<Platform>(envp, "envp")?
        };

        let is_vfork_child = self.vfork.borrow().is_some();
        let (resolved_path, argv_vec) =
            self.resolve_shebang(alloc::string::String::from(path), argv_vec)?;
        let loader = crate::loader::elf::ElfLoader::new(self, &resolved_path, &path_cstr)?;
        if is_vfork_child {
            drop(loader);
            return self.transfer_vfork_child(
                resolved_path,
                alloc::string::String::from(path),
                argv_vec,
                envp_vec,
                ctx,
            );
        }

        // After this point, the old program is torn down and failures must terminate the process.

        // Kill all the other threads in this process and wait for them to exit.
        if !self.kill_other_threads() {
            // Another thread is already in the process of execve. This thread
            // will exit; return any error code.
            return Err(Errno::EBUSY);
        }

        // Record the new executable and close CLOEXEC descriptors in one broker request.
        if loader
            .executable_file()
            .set_process_executable(true, self.io_target())
            .is_err()
        {
            self.sys_exit_group(127);
            return Ok(0);
        }

        // unmmap all memory mappings and reset brk
        if let Some(robust_list) = self.thread.robust_list.take() {
            let _ = wake_robust_list::<Platform>(robust_list);
        }
        self.thread.clear_child_tid.set(None);
        self.rebind_exec_identity();
        // The new program is dumpable. Linux makes it non-dumpable instead if the caller can't
        // read its file, or if the caller's real and effective IDs differ, which they don't in
        // LiteBox.
        self.thread.process.dumpable.store(true, Ordering::Relaxed);

        let reaped_before_exec = self.signals.reaps_children();
        self.signals.reset_for_exec();
        // Resetting a `SIGCHLD` handler clears `SA_NOCLDWAIT`.
        let reaps_children = self.signals.reaps_children();
        if reaps_children != reaped_before_exec {
            self.set_child_reaping(reaps_children);
        }

        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        {
            *self.process().sigreturn_trampoline.lock() = None;
        }

        unsafe { self.global.mm.release_memory() }.expect("failed to release memory mappings");
        self.release_ended_sysv(self.global.mm.take_sysv_attachments());

        self.global.elf_patch_cache.lock().clear();

        // TODO: on AArch64 and RISC-V, clear the platform's cached syscall
        // return path (AArch64's outbound stub, RISC-V's gate continuation)
        // and PC here. They address the discarded image, but the core platform
        // API exposes no address-space-reset hook for transition metadata.

        // RISC-V's `tp` is cleared with the other registers when the new image starts.
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        self.global
            .platform
            .set_arch_specific_register(&THREAD_POINTER_REGISTER, 0)
            .expect("failed to clear guest TLS on execve");

        self.load_program(loader, argv_vec, envp_vec, false)
            .expect("TODO: terminate the process cleanly");

        self.init_thread_context(ctx);
        Ok(0)
    }

    /// Loads the specified program into the process's address space and prepares the thread
    /// to start executing it.
    pub(crate) fn load_program(
        &self,
        mut loader: crate::loader::elf::ElfLoader<'_, Platform>,
        argv: Vec<alloc::ffi::CString>,
        envp: Vec<alloc::ffi::CString>,
        record_executable: bool,
    ) -> Result<(), crate::loader::elf::ElfLoaderError> {
        let load_info = loader.load(argv, envp, self.init_auxv())?;
        if record_executable {
            loader
                .executable_file()
                .set_process_executable(false, IoTarget::Caller)
                .map_err(Errno::from)?;
        }
        self.set_task_comm(loader.comm());

        self.thread
            .init_state
            .set(ThreadInitState::NewProcess(load_info));
        Ok(())
    }

    pub(crate) fn handle_init_request(&self, ctx: &mut litebox_common_linux::PtRegs) {
        self.init_thread_context(ctx);
        // Attach the thread handle so that the thread can be interrupted.
        self.thread
            .remote
            .handle
            .set(Box::new(self.wait_state.thread_handle()))
            .ok();
    }

    /// Initialize the thread context for a new process or thread, and perform any
    /// other initial setup required.
    fn init_thread_context(&self, ctx: &mut litebox_common_linux::PtRegs) {
        match self.thread.init_state.take() {
            ThreadInitState::None => {}
            ThreadInitState::NewProcess(load_info) => {
                #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
                self.global
                    .platform
                    .set_guest_vector_state(&litebox_common_linux::GuestVectorState::default());
                #[cfg(target_arch = "x86_64")]
                {
                    *ctx = litebox_common_linux::PtRegs {
                        r15: 0,
                        r14: 0,
                        r13: 0,
                        r12: 0,
                        rbp: 0,
                        rbx: 0,
                        r11: 0,
                        r10: 0,
                        r9: 0,
                        r8: 0,
                        rax: 0,
                        rcx: 0,
                        rdx: 0,
                        rsi: 0,
                        rdi: 0,
                        orig_rax: 0,
                        rip: load_info.entry_point,
                        cs: 0x33, // __USER_CS
                        eflags: 0,
                        rsp: load_info.user_stack_top,
                        ss: 0x2b, // __USER_DS
                    };
                }
                #[cfg(target_arch = "aarch64")]
                {
                    // The arm64 kernel's `start_thread` zeroes every GPR and
                    // PSTATE (EL0t, all interrupts unmasked) before entering the
                    // new image; only PC and SP carry information.
                    *ctx = litebox_common_linux::PtRegs {
                        regs: [0; litebox::arch::aarch64::GENERAL_REGISTER_COUNT],
                        sp: load_info.user_stack_top,
                        pc: load_info.entry_point,
                        pstate: 0,
                        orig_x0: 0,
                        syscallno: litebox_common_linux::arch::NO_SYSCALL,
                        unused2: 0,
                    };
                }
                #[cfg(target_arch = "riscv64")]
                {
                    // Every other register, including `tp`, starts zeroed.
                    *ctx = litebox_common_linux::PtRegs {
                        pc: load_info.entry_point,
                        sp: load_info.user_stack_top,
                        ..Default::default()
                    };
                }
            }
            ThreadInitState::NewThread {
                tls,
                stack,
                set_child_tid,
            } => {
                // Set the stack and the return value from clone().
                if let Some(stack) = stack {
                    ctx.set_stack_pointer(stack);
                }
                ctx.set_syscall_result(0);

                // Set the TLS for the new thread.
                if let Some(tls) = tls {
                    #[cfg(target_arch = "x86_64")]
                    {
                        self.sys_arch_prctl(ArchPrctlArg::SetFs(tls.as_usize()))
                            .unwrap();
                    }
                    #[cfg(target_arch = "aarch64")]
                    {
                        self.global
                            .platform
                            .set_arch_specific_register(
                                &ArchSpecificRegister::TpidrEl0,
                                tls.as_usize(),
                            )
                            .expect("failed to set guest TLS for the new thread");
                    }
                    #[cfg(target_arch = "riscv64")]
                    {
                        ctx.tp = tls.as_usize();
                    }
                }

                if let Some(child_tid_ptr) = set_child_tid {
                    // Set the child TID if requested.
                    let _ = child_tid_ptr.write_at_offset::<Platform>(0, self.tid());
                }
            }
            ThreadInitState::Forked {
                registers,
                vector_state,
                thread_pointer,
                set_child_tid,
            } => {
                *ctx = *registers;
                self.global.platform.set_guest_vector_state(&vector_state);
                #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
                self.global
                    .platform
                    .set_arch_specific_register(&THREAD_POINTER_REGISTER, thread_pointer)
                    .expect("failed to restore the forked thread's thread pointer");
                #[cfg(target_arch = "riscv64")]
                {
                    ctx.tp = thread_pointer;
                }
                if let Some(child_tid_ptr) = set_child_tid {
                    let _ = child_tid_ptr.write_at_offset::<Platform>(0, self.tid());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{UserPtr, UserPtrMut};

    extern crate std;

    use std::sync::{Mutex as StdMutex, mpsc};
    use std::time::Duration;

    use litebox_broker_host::in_process::InProcessBrokerChannel;
    use litebox_broker_protocol::message::{
        BrokerOperation, BrokerRequest, BrokerResponse, BrokerResult, ThreadRequest,
    };
    use litebox_broker_protocol::process::CloneIo;
    use litebox_broker_transport::{channel::LocalCallChannel, shared_memory::HeapSharedMemory};

    struct ForkRecordingChannel {
        inner: InProcessBrokerChannel<HeapSharedMemory>,
        requests: alloc::sync::Arc<
            StdMutex<alloc::vec::Vec<litebox_broker_protocol::message::ProcessRequest>>,
        >,
    }

    impl LocalCallChannel for ForkRecordingChannel {
        type Error = <InProcessBrokerChannel<HeapSharedMemory> as LocalCallChannel>::Error;

        fn call(&self, request: BrokerRequest) -> Result<BrokerResponse, Self::Error> {
            use litebox_broker_protocol::message::{ProcessRequest, ProcessResponse};

            if let BrokerOperation::Process(operation) = &request.operation {
                self.requests.lock().unwrap().push(operation.clone());
                if matches!(operation, ProcessRequest::WriteChildMemory(_)) {
                    // The in-process broker has no image launcher; acknowledge the observed write.
                    return Ok(BrokerResponse {
                        request_id: request.request_id,
                        result: BrokerResult::Process(ProcessResponse::WriteChildMemory),
                    });
                }
                if matches!(operation, ProcessRequest::StartChild(_)) {
                    // Observe copy-based startup without launching a real runner.
                    return Ok(BrokerResponse {
                        request_id: request.request_id,
                        result: BrokerResult::Error(
                            litebox_broker_protocol::error::ErrorCode::PolicyDenied,
                        ),
                    });
                }
            }
            self.inner.call(request)
        }
    }

    #[derive(Clone, Copy)]
    enum ForkLauncherMode {
        Default,
        Native,
        Unsupported,
        Failure,
    }

    fn check_fork_launcher_fallback(mode: ForkLauncherMode, shared: bool) {
        use crate::syscalls::tests::TestPlatform;
        use alloc::sync::Arc;
        use litebox::platform::ThreadProvider;
        use litebox_broker_core::BrokerCoreLimits;
        use litebox_broker_protocol::message::ProcessRequest;
        use litebox_common_linux::{MapFlags, PAGE_SIZE, ProtFlags, PtRegs, errno::Errno};

        // Without copy-based fork, falling back fails as a launcher failure does.
        let copies_memory = super::COPY_BASED_FORK
            && !shared
            && matches!(
                mode,
                ForkLauncherMode::Default | ForkLauncherMode::Unsupported
            );
        let platform = crate::syscalls::tests::test_platform();
        TestPlatform::run_test_thread(|| {
            let requests = Arc::new(StdMutex::new(alloc::vec::Vec::new()));
            let observer = Arc::clone(&requests);
            let limits = BrokerCoreLimits::new(
                super::super::test_broker::MAX_TEST_BROKER_REFERENCES,
                BrokerCoreLimits::DEFAULT.max_total_pipe_capacity,
            );
            let (litebox, process_id, initial_thread) =
                super::super::test_broker::litebox_with_channel(platform, limits, |inner| {
                    ForkRecordingChannel {
                        inner,
                        requests: observer,
                    }
                });
            let builder = crate::LinuxShimBuilder::new_with_litebox(platform, litebox, process_id);
            let builder = match mode {
                ForkLauncherMode::Default => builder,
                ForkLauncherMode::Native => {
                    builder.with_fork_launcher(super::fork_tests::checking_native_launcher())
                }
                ForkLauncherMode::Unsupported => {
                    builder.with_fork_launcher(super::fork_tests::failing_launcher(true))
                }
                ForkLauncherMode::Failure => {
                    builder.with_fork_launcher(super::fork_tests::failing_launcher(false))
                }
            };
            let shim = builder.build();
            assert_eq!(
                shim.0.fork_launcher.is_some(),
                !matches!(mode, ForkLauncherMode::Default)
            );
            let task = shim.0.new_test_task(initial_thread);
            let mapping = task
                .sys_mmap(
                    0,
                    PAGE_SIZE,
                    ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                    if shared {
                        MapFlags::MAP_SHARED | MapFlags::MAP_ANONYMOUS
                    } else {
                        MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS
                    },
                    -1,
                    0,
                )
                .unwrap();
            mapping.write_at_offset::<TestPlatform>(0, 42).unwrap();
            let program_break = (mapping.as_usize() + 64, mapping.as_usize() + 128);
            task.global
                .mm
                .restore_program_break(program_break.0, program_break.1);
            assert_eq!(task.global.mm.has_shared_mappings(), shared);

            let result = task.sys_fork(&PtRegs::default());
            // Only a native child, which shares the pages, may inherit shared memory.
            if shared && matches!(mode, ForkLauncherMode::Native) {
                result.unwrap();
                // The child inherits the memory's name, so the parent named it before forking.
                assert!(
                    task.global
                        .mm
                        .shared_futex_key(mapping.as_usize(), || unreachable!(
                            "fork names shared memory"
                        ))
                        .unwrap()
                        .is_some()
                );
            } else if shared {
                assert_eq!(result, Err(Errno::EAGAIN));
            } else if matches!(mode, ForkLauncherMode::Native) {
                result.unwrap();
            } else {
                assert_eq!(
                    result,
                    Err(if copies_memory {
                        Errno::EPERM
                    } else {
                        Errno::ENOSYS
                    }),
                );
            }
            let requests = requests.lock().unwrap();
            // Without a launcher, shared memory is refused before a child exists.
            if shared && matches!(mode, ForkLauncherMode::Default) {
                assert_eq!(*requests, []);
            }
            let writes = requests
                .iter()
                .filter(|request| matches!(request, ProcessRequest::WriteChildMemory(_)))
                .count();
            let starts = requests
                .iter()
                .filter(|request| matches!(request, ProcessRequest::StartChild(_)))
                .count();
            assert_eq!(writes, usize::from(copies_memory));
            assert_eq!(starts, usize::from(copies_memory));
            assert_eq!(task.global.mm.program_break(), program_break);
            drop(requests);
            task.sys_munmap(mapping, PAGE_SIZE).unwrap();
        });
    }

    #[test]
    fn fork_launcher_default_copies_memory_if_copy_based_fork() {
        check_fork_launcher_fallback(ForkLauncherMode::Default, false);
    }

    #[test]
    fn fork_launcher_unsupported_copies_memory_if_copy_based_fork() {
        check_fork_launcher_fallback(ForkLauncherMode::Unsupported, false);
    }

    #[test]
    fn fork_launcher_failure_does_not_copy_memory_or_retry_startup() {
        check_fork_launcher_fallback(ForkLauncherMode::Failure, false);
    }

    #[test]
    fn fork_launcher_native_omits_memory_metadata() {
        check_fork_launcher_fallback(ForkLauncherMode::Native, false);
    }

    #[test]
    fn fork_launcher_native_shares_shared_memory() {
        check_fork_launcher_fallback(ForkLauncherMode::Native, true);
    }

    #[test]
    fn fork_launcher_default_rejects_shared_memory() {
        check_fork_launcher_fallback(ForkLauncherMode::Default, true);
    }

    #[test]
    fn fork_launcher_unsupported_rejects_shared_memory() {
        check_fork_launcher_fallback(ForkLauncherMode::Unsupported, true);
    }

    /// A broker channel that holds each call `blocks` selects until the test releases it, and
    /// shows `observe` each broker response's result.
    struct BlockingCallChannel {
        inner: InProcessBrokerChannel<HeapSharedMemory>,
        blocks: alloc::boxed::Box<dyn Fn(&BrokerOperation) -> bool + Send + Sync>,
        observe: alloc::boxed::Box<dyn Fn(&BrokerResult) + Send + Sync>,
        call_started: mpsc::SyncSender<()>,
        call_release: StdMutex<mpsc::Receiver<()>>,
    }

    impl LocalCallChannel for BlockingCallChannel {
        type Error = <InProcessBrokerChannel<HeapSharedMemory> as LocalCallChannel>::Error;

        fn call(
            &self,
            request: BrokerRequest,
        ) -> core::result::Result<BrokerResponse, Self::Error> {
            // Once the test has failed and dropped its ends, calls go through rather than
            // panicking again in the drops that follow, which would abort the test process.
            if (self.blocks)(&request.operation) && self.call_started.send(()).is_ok() {
                let _ = self
                    .call_release
                    .lock()
                    .expect("blocked-call release mutex poisoned")
                    .recv();
            }
            let response = self.inner.call(request)?;
            (self.observe)(&response.result);
            Ok(response)
        }
    }

    /// Builds a leader task over a broker whose calls `blocks` selects wait for the test, and
    /// another task of its process, returning the call-start notification receiver and release
    /// sender. `observe` receives each broker response's result.
    fn tasks_with_blocking_calls(
        blocks: impl Fn(&BrokerOperation) -> bool + Send + Sync + 'static,
        observe: impl Fn(&BrokerResult) + Send + Sync + 'static,
    ) -> (TestTask, TestTask, mpsc::Receiver<()>, mpsc::SyncSender<()>) {
        use litebox_broker_core::BrokerCoreLimits;

        let platform = crate::syscalls::tests::test_platform();
        let limits = BrokerCoreLimits::new(
            super::super::test_broker::MAX_TEST_BROKER_REFERENCES,
            BrokerCoreLimits::DEFAULT.max_total_pipe_capacity,
        )
        .with_thread_quotas(2, 2);
        let (call_started_tx, call_started_rx) = mpsc::sync_channel(1);
        let (call_release_tx, call_release_rx) = mpsc::sync_channel(1);
        let (litebox, process_id, initial_thread) =
            super::super::test_broker::litebox_with_channel(platform, limits, move |inner| {
                BlockingCallChannel {
                    inner,
                    blocks: alloc::boxed::Box::new(blocks),
                    observe: alloc::boxed::Box::new(observe),
                    call_started: call_started_tx,
                    call_release: StdMutex::new(call_release_rx),
                }
            });
        let shim_builder = crate::LinuxShimBuilder::new_with_litebox(platform, litebox, process_id);
        let leader = shim_builder.build().0.new_test_task(initial_thread);
        let task = leader
            .clone_for_test()
            .expect("the broker thread slot must be available");
        (leader, task, call_started_rx, call_release_tx)
    }

    type TestTask = crate::Task<crate::syscalls::tests::TestPlatform>;

    /// Opens `task`'s process signals without registering their watcher, so the process is never
    /// notified of the signals the broker queues for it.
    fn open_unwatched_signals(task: &TestTask) {
        assert!(
            task.process()
                .signals
                .set(alloc::boxed::Box::new(
                    task.global.litebox.open_signals().unwrap()
                ))
                .is_ok(),
            "process signals were already opened"
        );
    }

    /// Runs `test` on a new task that blocks `blocked` and whose process signals are opened
    /// unwatched, as by [`open_unwatched_signals`].
    fn run_with_unwatched_signals(
        blocked: litebox_common_linux::signal::SigSet,
        test: impl FnOnce(&TestTask),
    ) {
        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            open_unwatched_signals(&task);
            crate::syscalls::tests::sigprocmask(
                &task,
                litebox_common_linux::signal::SigmaskHow::SIG_BLOCK,
                blocked,
            );
            test(&task);
        });
    }

    /// Makes `task`'s process forget it was notified of signals, as when the broker queued them
    /// but their readiness notification has not arrived yet.
    fn forget_signal_notification(task: &TestTask) {
        task.process()
            .signal_watcher
            .changed
            .store(false, core::sync::atomic::Ordering::SeqCst);
    }

    /// Sends `signal` to `task`'s process through the broker, leaving it unnotified.
    fn send_unnotified_process_signal(
        task: &TestTask,
        signal: litebox_common_linux::signal::Signal,
    ) {
        use litebox_broker_protocol::{ProcessId, signal::SignalTarget};

        task.global
            .litebox
            .send_signal(
                SignalTarget::Process(ProcessId(task.sys_getpid().cast_unsigned())),
                signal.as_i32().cast_unsigned(),
            )
            .unwrap();
        forget_signal_notification(task);
    }

    /// Calls `rt_sigtimedwait` to take a signal in `set` within `timeout`, writing its siginfo to
    /// `info`, if given.
    fn sigtimedwait(
        task: &TestTask,
        set: litebox_common_linux::signal::SigSet,
        info: Option<&mut litebox_common_linux::signal::Siginfo>,
        mut timeout: litebox_common_linux::Timespec,
    ) -> Result<usize, litebox_common_linux::errno::Errno> {
        task.sys_rt_sigtimedwait(
            UserPtr::from_ptr(&raw const set),
            info.map(|info| UserPtrMut::from_ptr(core::ptr::from_mut(info))),
            litebox_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut timeout)),
            core::mem::size_of::<litebox_common_linux::signal::SigSet>(),
        )
    }

    /// Returns `signal`'s number, which `rt_sigtimedwait` returns when it takes `signal`.
    fn number(signal: litebox_common_linux::signal::Signal) -> usize {
        usize::try_from(signal.as_i32()).unwrap()
    }

    #[test]
    fn sigtimedwait_takes_unnotified_broker_signal_once_and_keeps_others() {
        use litebox_common_linux::{
            Timespec,
            errno::Errno,
            signal::{SI_USER, SigSet, Siginfo, Signal},
        };
        use zerocopy::FromZeros as _;

        let waited = Signal::SIGUSR1;
        let other = Signal::SIGUSR2;
        let set = SigSet::empty().with(waited);
        run_with_unwatched_signals(set.with(other), |task| {
            send_unnotified_process_signal(task, waited);
            send_unnotified_process_signal(task, other);

            let mut info = Siginfo::new_zeroed();
            assert_eq!(
                sigtimedwait(task, set, Some(&mut info), Timespec::default()),
                Ok(number(waited)),
            );
            assert_eq!(info.signo, waited.as_i32());
            assert_eq!(info.code, SI_USER);
            assert_eq!(
                sigtimedwait(task, set, None, Timespec::default()),
                Err(Errno::EAGAIN)
            );
            assert_eq!(
                sigtimedwait(task, SigSet::empty().with(other), None, Timespec::default()),
                Ok(number(other)),
                "the signal the wait took from the broker outside its set must stay pending"
            );
        });
    }

    #[test]
    fn sigtimedwait_is_interrupted_by_unnotified_broker_signal_outside_its_set() {
        use litebox_common_linux::{
            Timespec,
            errno::Errno,
            signal::{SigSet, Signal},
        };

        let waited = SigSet::empty().with(Signal::SIGUSR1);
        let other = Signal::SIGUSR2;
        run_with_unwatched_signals(waited, |task| {
            task.set_test_signal_action(other, 0x1000);
            send_unnotified_process_signal(task, other);

            // Unnotified, the signal can end the wait only if the wait took it from the broker.
            let five_seconds = Timespec {
                tv_sec: 5,
                tv_nsec: 0,
            };
            assert_eq!(
                sigtimedwait(task, waited, None, five_seconds),
                Err(Errno::EINTR)
            );
            assert!(task.pending_signal_set().contains(other));
        });
    }

    #[test]
    fn sigpending_reports_unnotified_broker_signal() {
        use litebox_common_linux::signal::{SigSet, Signal};

        let signal = Signal::SIGUSR1;
        run_with_unwatched_signals(SigSet::empty().with(signal), |task| {
            send_unnotified_process_signal(task, signal);

            let mut pending = SigSet::empty();
            task.sys_rt_sigpending(
                UserPtrMut::from_ptr(&raw mut pending),
                core::mem::size_of::<SigSet>(),
            )
            .unwrap();
            assert!(pending.contains(signal));
        });
    }

    #[test]
    fn sigprocmask_unblock_takes_unnotified_broker_signal() {
        use litebox_common_linux::signal::{SigSet, SigmaskHow, Signal};

        let signal = Signal::SIGUSR1;
        let set = SigSet::empty().with(signal);
        run_with_unwatched_signals(set, |task| {
            task.set_test_signal_action(signal, 0x1000);
            send_unnotified_process_signal(task, signal);

            crate::syscalls::tests::sigprocmask(task, SigmaskHow::SIG_UNBLOCK, set);
            assert!(task.pending_signal_set().contains(signal));
        });
    }

    #[test]
    fn temporary_signal_mask_and_its_restoration_take_unnotified_broker_signals() {
        use litebox_common_linux::signal::{SigSet, Signal};

        // Blocked except during the call.
        let unblocked = Signal::SIGUSR1;
        // Blocked only during the call.
        let restored = Signal::SIGUSR2;
        run_with_unwatched_signals(SigSet::empty().with(unblocked), |task| {
            task.set_test_signal_action(unblocked, 0x1000);
            task.set_test_signal_action(restored, 0x1000);
            send_unnotified_process_signal(task, unblocked);

            let mask = SigSet::empty().with(restored);
            task.set_user_signal_mask(
                Some(UserPtr::from_ptr(&raw const mask)),
                core::mem::size_of::<SigSet>(),
            )
            .unwrap();
            assert!(
                task.pending_signal_set().contains(unblocked),
                "setting the temporary mask should take the signal it unblocks"
            );

            send_unnotified_process_signal(task, restored);
            task.restore_signal_mask_unless(false);
            assert!(
                task.pending_signal_set().contains(restored),
                "restoring the original mask should take the signal it unblocks"
            );
        });
    }

    #[test]
    fn processing_signals_that_restores_temporary_mask_takes_unnotified_broker_signal() {
        use litebox_common_linux::signal::{SigSet, Signal};

        const HANDLER: usize = 0x1000;
        let signal = Signal::SIGUSR1;
        // SIGCHLD, ignored by default, interrupts a call whose temporary mask blocks `signal`.
        run_with_unwatched_signals(SigSet::empty().with(Signal::SIGCHLD), |task| {
            let act = handler_action(HANDLER);
            task.sys_rt_sigaction(
                signal,
                Some(UserPtr::from_ptr(&raw const act)),
                None,
                core::mem::size_of::<SigSet>(),
            )
            .unwrap();
            task.sys_tkill(task.tid(), Signal::SIGCHLD.as_i32())
                .unwrap();
            let mask = SigSet::empty().with(signal);
            task.set_user_signal_mask(
                Some(UserPtr::from_ptr(&raw const mask)),
                core::mem::size_of::<SigSet>(),
            )
            .unwrap();
            task.restore_signal_mask_unless(true);
            send_unnotified_process_signal(task, signal);

            // Once SIGCHLD is discarded, restoring the original mask unblocks `signal`.
            let mut stack = [0u8; 2 * litebox_common_linux::PAGE_SIZE];
            let mut regs = interrupted_syscall_regs(&mut stack);
            task.process_signals(&mut regs, None);
            assert_eq!(regs.get_ip(), HANDLER, "the handler should run at once");
        });
    }

    #[test]
    fn signalfd_reads_both_signal_queues_during_descriptor_replacement() {
        use litebox_broker_protocol::fd::{DupTarget, FdOperation, FdResponse, GuestFd};
        use litebox_common_linux::{
            EfdFlags, Pollfd, SfdFlags, TimeParam,
            errno::Errno,
            signal::{SigSet, Signal, SignalfdSiginfo},
        };
        use zerocopy::IntoBytes as _;

        let set = SigSet::empty().with(Signal::SIGUSR1).with(Signal::SIGUSR2);
        run_with_unwatched_signals(set, |task| {
            let event = task.sys_eventfd2(0, EfdFlags::NONBLOCK).unwrap();
            let signal = task
                .sys_signalfd4(
                    -1,
                    UserPtr::from_ptr(&raw const set),
                    size_of::<SigSet>(),
                    SfdFlags::NONBLOCK,
                )
                .unwrap();
            // Model dup2 after the broker replaces the file but before the shim caches its reply.
            let response = task
                .fd_request(FdOperation::Duplicate {
                    fd: GuestFd(signal),
                    target: DupTarget::Exact {
                        number: GuestFd(event),
                        distinct: false,
                    },
                    cloexec: false,
                })
                .unwrap();
            assert!(matches!(response, FdResponse::Duplicated { .. }));
            let fd = event.cast_signed();
            let mut records = [SignalfdSiginfo::default(), SignalfdSiginfo::default()];
            assert_eq!(
                task.sys_read(fd, records.as_mut_bytes(), None),
                Err(Errno::EAGAIN)
            );
            task.sys_tkill(task.tid(), Signal::SIGUSR2.as_i32())
                .unwrap();
            let mut poll = Pollfd {
                fd,
                events: 1,
                revents: 0,
            };
            assert_eq!(
                task.sys_poll(
                    UserPtrMut::from_ptr(&raw mut poll),
                    1,
                    TimeParam::Milliseconds(0)
                ),
                Ok(1)
            );
            assert_eq!(poll.revents, 1);
            send_unnotified_process_signal(task, Signal::SIGUSR1);
            assert_eq!(
                task.sys_read(fd, records.as_mut_bytes(), None),
                Ok(size_of_val(&records))
            );
            assert_eq!(
                records[0].ssi_signo,
                Signal::SIGUSR2.as_i32().cast_unsigned()
            );
            assert_eq!(
                records[1].ssi_signo,
                Signal::SIGUSR1.as_i32().cast_unsigned()
            );
        });
    }

    #[test]
    fn signalfd_poll_rechecks_mask_before_sleep() {
        use crate::syscalls::epoll::PollSet;
        use crate::syscalls::tests::{TestPlatform, block_and_raise};
        use litebox::event::Events;
        use litebox::platform::ThreadProvider as _;
        use litebox_broker_protocol::fd::GuestFd;
        use litebox_common_linux::{
            SfdFlags,
            signal::{SigSet, Signal},
        };

        let leader = crate::syscalls::tests::init_platform();
        let (checked, started) = mpsc::sync_channel(1);
        let (release, resume) = mpsc::sync_channel(1);
        let set_mask = |fd, signal| {
            let set = SigSet::empty().with(signal);
            leader
                .sys_signalfd4(
                    fd,
                    UserPtr::from_ptr(&raw const set),
                    size_of::<SigSet>(),
                    SfdFlags::empty(),
                )
                .unwrap()
                .cast_signed()
        };
        let fd = set_mask(-1, Signal::SIGUSR1);
        let worker = leader.spawn_clone_for_test(move |poller| {
            TestPlatform::run_test_thread(|| {
                poller.handle_init_request(&mut litebox_common_linux::PtRegs::default());
                block_and_raise(&poller, Signal::SIGUSR2);
                let check = FirstCheck {
                    task: &poller,
                    first: core::cell::Cell::new(true),
                    checked,
                    resume,
                };
                let cx = poller
                    .wait_cx()
                    .with_check_for_interrupt(&check)
                    .with_timeout(Duration::from_secs(30));
                let mut poll = PollSet::with_capacity(1).unwrap();
                let fd = GuestFd::try_from(fd).unwrap();
                poll.add_fd(Some(fd), Events::IN).unwrap();
                poll.wait(&cx, &poller, 1).unwrap();
                assert_eq!(poll.revents().next(), Some((Some(fd), Events::IN)));
            });
        });
        started
            .recv_timeout(Duration::from_secs(30))
            .expect("poll did not enter wait");
        assert_eq!(set_mask(fd, Signal::SIGUSR2), fd);
        release.send(()).unwrap();
        worker.join().unwrap();
    }

    #[test]
    fn signalfd_short_reads_release_the_retained_file() {
        use litebox_common_linux::{
            SfdFlags,
            errno::Errno,
            signal::{SigSet, Signal},
        };

        let task = crate::syscalls::tests::init_platform();
        let set = SigSet::empty().with(Signal::SIGUSR1);
        let fd = task
            .sys_signalfd4(
                -1,
                UserPtr::from_ptr(&raw const set),
                size_of::<SigSet>(),
                SfdFlags::empty(),
            )
            .unwrap()
            .cast_signed();
        for _ in 0..=crate::syscalls::test_broker::MAX_TEST_BROKER_REFERENCES {
            assert_eq!(task.sys_read(fd, &mut [0u8; 1], None), Err(Errno::EINVAL));
        }
    }

    #[test]
    fn signalfd_blocked_read_survives_dup2() {
        use crate::syscalls::tests::{TestPlatform, sigprocmask};
        use litebox::platform::ThreadProvider as _;
        use litebox_common_linux::{
            EfdFlags, SfdFlags,
            signal::{SigSet, SigmaskHow, Signal, SignalfdSiginfo},
        };
        use zerocopy::IntoBytes as _;

        let leader = crate::syscalls::tests::init_platform();
        let set = SigSet::empty().with(Signal::SIGUSR1);
        let fd = leader
            .sys_signalfd4(
                -1,
                UserPtr::from_ptr(&raw const set),
                size_of::<SigSet>(),
                SfdFlags::empty(),
            )
            .unwrap()
            .cast_signed();
        let replacement = leader
            .sys_eventfd2(0, EfdFlags::NONBLOCK)
            .unwrap()
            .cast_signed();
        let (ready, started) = mpsc::channel();
        let (done, result) = mpsc::channel();
        let worker = leader.spawn_clone_for_test(move |reader| {
            TestPlatform::run_test_thread(|| {
                reader.handle_init_request(&mut litebox_common_linux::PtRegs::default());
                sigprocmask(&reader, SigmaskHow::SIG_BLOCK, set);
                let mut record = SignalfdSiginfo::default();
                ready.send(reader.tid()).unwrap();
                let n = reader.sys_read(fd, record.as_mut_bytes(), None);
                done.send((n, record.ssi_signo)).unwrap();
            });
        });
        let timeout = Duration::from_secs(30);
        let tid = started.recv_timeout(timeout).expect("reader did not start");
        TestPlatform::run_test_thread(|| {
            leader.handle_init_request(&mut litebox_common_linux::PtRegs::default());
            // The reader can acknowledge the pause only once it reaches the read's wait.
            let _pause = leader.pause_other_threads().unwrap();
            leader.sys_dup(replacement, Some(fd), None).unwrap();
            leader.sys_tkill(tid, Signal::SIGUSR1.as_i32()).unwrap();
        });
        assert_eq!(
            result.recv_timeout(timeout).unwrap(),
            (
                Ok(size_of::<SignalfdSiginfo>()),
                Signal::SIGUSR1.as_i32().cast_unsigned()
            )
        );
        worker.join().unwrap();
    }

    #[test]
    fn sigtimedwait_takes_thread_signal_before_unnotified_process_signal() {
        use litebox_common_linux::{
            Timespec,
            signal::{SigSet, Signal},
        };

        let process_signal = Signal::SIGUSR1;
        let thread_signal = Signal::SIGUSR2;
        let set = SigSet::empty().with(process_signal).with(thread_signal);
        run_with_unwatched_signals(set, |task| {
            send_unnotified_process_signal(task, process_signal);
            task.sys_tkill(task.tid(), thread_signal.as_i32()).unwrap();

            // Like Linux's `dequeue_signal`, a thread's own signals come before its process's,
            // even lower-numbered ones.
            assert_eq!(
                sigtimedwait(task, set, None, Timespec::default()),
                Ok(number(thread_signal))
            );
            assert_eq!(
                sigtimedwait(task, set, None, Timespec::default()),
                Ok(number(process_signal))
            );
        });
    }

    #[test]
    fn wait4_echild_drains_unnotified_ignored_child_exit() {
        use litebox_broker_protocol::ThreadId;
        use litebox_broker_protocol::process::{AllocateChildRequest, ProcessExitStatus};
        use litebox_common_linux::{
            errno::Errno,
            signal::{SIG_IGN, SigSet, SigmaskHow, Signal},
        };

        let blocked = SigSet::empty().with(Signal::SIGCHLD);
        run_with_unwatched_signals(blocked, |task| {
            task.set_test_signal_action(Signal::SIGCHLD, SIG_IGN);
            let child = task
                .global
                .litebox
                .allocate_child_process(AllocateChildRequest::new(ThreadId(
                    task.broker_thread_id(),
                )))
                .unwrap();
            child.exit(ProcessExitStatus::Exited { code: 11 }).unwrap();
            forget_signal_notification(task);
            assert_eq!(
                task.sys_wait4(-1, None, litebox_common_linux::WaitOptions::empty(), None),
                Err(Errno::ECHILD)
            );

            task.set_test_signal_action(Signal::SIGCHLD, 0x1000);
            task.take_signals(true);
            crate::syscalls::tests::sigprocmask(task, SigmaskHow::SIG_UNBLOCK, blocked);
            assert!(
                !task.pending_signal_set().contains(Signal::SIGCHLD),
                "an ignored child's exit must not reach the replacement handler"
            );
        });
    }

    #[test]
    fn closing_a_pidfd_releases_its_broker_reference() {
        use litebox_common_linux::PidfdFlags;
        use litebox_common_linux::signal::SigSet;

        run_with_unwatched_signals(SigSet::empty(), |task| {
            // Without the release, these would exhaust the broker's references.
            for _ in 0..=crate::syscalls::test_broker::MAX_TEST_BROKER_REFERENCES {
                let fd = task
                    .sys_pidfd_open(task.sys_getpid(), PidfdFlags::empty())
                    .unwrap();
                task.do_close(super::GuestFd(fd)).unwrap();
            }
        });
    }

    #[test]
    fn pidfd_send_signal_takes_a_signal_it_sends_to_this_process() {
        use litebox_common_linux::PidfdFlags;
        use litebox_common_linux::signal::{SigSet, Signal};

        let signal = Signal::SIGUSR1;
        run_with_unwatched_signals(SigSet::empty(), |task| {
            task.set_test_signal_action(signal, 0x1000);
            let fd = task
                .sys_pidfd_open(task.sys_getpid(), PidfdFlags::empty())
                .unwrap();
            let fd = i32::try_from(fd).unwrap();
            assert_eq!(
                task.sys_pidfd_send_signal(fd, signal.as_i32(), None, 0),
                Ok(0)
            );
            // The signal is pending though its notification has not arrived.
            assert!(task.pending_signal_set().contains(signal));
        });
    }

    #[test]
    fn affinity_rejects_a_detached_worker_before_broker_exit() {
        use litebox_common_linux::errno::Errno;

        let (leader, worker, call_started, call_release) = tasks_with_blocking_calls(
            |op| matches!(op, BrokerOperation::Thread(ThreadRequest::Exit(_))),
            |_| {},
        );
        let tid = worker.tid();
        let exiting = std::thread::spawn(move || drop(worker));
        call_started
            .recv_timeout(Duration::from_secs(30))
            .expect("worker did not begin broker thread exit");

        let mut output = [0; super::CPU_MASK_SIZE];
        let input = 1usize.to_ne_bytes();
        let len = u32::try_from(input.len()).unwrap();
        let get = leader.sys_sched_getaffinity(tid, len, UserPtrMut::from_ptr(output.as_mut_ptr()));
        let set = leader.sys_sched_setaffinity(tid, len, UserPtr::from_ptr(input.as_ptr()));

        call_release.send(()).unwrap();
        exiting.join().unwrap();
        assert_eq!((get, set), (Err(Errno::ESRCH), Err(Errno::ESRCH)));
    }

    #[test]
    fn thread_stays_counted_until_its_broker_state_is_released() {
        use litebox_broker_protocol::ObjectHandle;
        use litebox_broker_protocol::message::SharedFutexResponse;
        use std::sync::Arc;

        // The task's shared futex waiter is a broker object its thread holds, closed while the
        // task drops.
        let waiter = Arc::new(StdMutex::new(None::<ObjectHandle>));
        let created = Arc::clone(&waiter);
        let closing = Arc::clone(&waiter);
        let (leader, task, call_started, call_release) = tasks_with_blocking_calls(
            move |op| match op {
                BrokerOperation::Thread(ThreadRequest::Exit(_)) => true,
                BrokerOperation::CloseObject(handle) => *closing.lock().unwrap() == Some(*handle),
                _ => false,
            },
            move |result| {
                if let BrokerResult::SharedFutex(SharedFutexResponse::CreateWaiter(response)) =
                    result
                {
                    *created.lock().unwrap() = Some(response.handle);
                }
            },
        );
        task.shared_futex_waiter
            .set(
                litebox::sync::futex::shared::SharedFutexWaiter::new(&task.global.litebox).unwrap(),
            )
            .unwrap_or_else(|_| unreachable!("a new task has no shared futex waiter"));
        assert!(waiter.lock().unwrap().is_some());
        let exiting_tid = task.tid();
        let process = task.process().clone();
        drop(leader);

        let timeout = Duration::from_secs(30);
        let (exit_completed_tx, exit_completed_rx) = mpsc::channel();
        let exiting = std::thread::spawn(move || {
            drop(task);
            exit_completed_tx
                .send(())
                .expect("test stopped waiting for task teardown");
        });
        call_started
            .recv_timeout(timeout)
            .expect("task did not begin broker thread exit");
        assert_eq!(
            process.nr_threads(),
            1,
            "local process completion preceded broker thread exit"
        );
        assert!(
            !process
                .inner
                .try_lock()
                .expect("task retained the process lock across broker exit")
                .threads
                .contains_key(&exiting_tid),
            "exiting thread identity remained available for a broker-reused ID"
        );
        call_release
            .send(())
            .expect("exiting task must still be waiting");

        // A runner ends once its process has no threads, so broker calls still in flight when
        // the last one is uncounted would be cut off.
        call_started
            .recv_timeout(timeout)
            .expect("task did not close its shared futex waiter");
        assert_eq!(
            process.nr_threads(),
            1,
            "local process completion preceded closing the thread's shared futex waiter"
        );
        call_release
            .send(())
            .expect("exiting task must still be waiting");
        exit_completed_rx
            .recv_timeout(timeout)
            .expect("task teardown did not finish after both broker calls were released");
        exiting.join().expect("exiting task panicked");
        assert_eq!(process.nr_threads(), 0);
    }

    #[test]
    fn nonleader_exec_rebinds_identity_and_releases_old_thread_id() {
        use litebox::thread::CreateError;
        use litebox_broker_core::BrokerCoreLimits;
        use litebox_broker_protocol::ThreadId;
        use litebox_broker_protocol::security::{CommitScope, CredentialRef};

        let platform = crate::syscalls::tests::test_platform();
        let limits = BrokerCoreLimits::new(
            super::super::test_broker::MAX_TEST_BROKER_REFERENCES,
            BrokerCoreLimits::DEFAULT.max_total_pipe_capacity,
        )
        .with_thread_quotas(2, 2);
        let (litebox, process_id, initial_thread) =
            crate::syscalls::test_broker::litebox_with_limits(platform, limits);
        let shim_builder = crate::LinuxShimBuilder::new_with_litebox(platform, litebox, process_id);
        let leader = shim_builder.build().0.new_test_task(initial_thread);
        let task = leader
            .clone_for_test()
            .expect("the thread slot after the negotiated initial thread must be available");
        let old_tid = task.sys_gettid();
        let process = task.process().clone();

        assert_ne!(old_tid, process_id);
        assert_eq!(task.sys_getpgid(old_tid), task.sys_getpgid(0));
        assert!(matches!(
            task.create_thread(CloneIo::SHARE),
            Err(CreateError::ResourceExhausted)
        ));

        // The caller's own credential differs from the initial thread's.
        let litebox = &task.global.litebox;
        let own = CredentialRef::Thread(ThreadId(task.broker_thread_id()));
        let initial = CredentialRef::Thread(ThreadId(leader.broker_thread_id()));
        let (version, mut credential) = litebox.read_credential(own).unwrap();
        credential.native = alloc::vec![1];
        litebox
            .commit_credential(own, version, CommitScope::Holder, &credential)
            .unwrap()
            .unwrap();

        let signal = litebox_common_linux::signal::Signal::SIGUSR1;
        task.send_signal(signal, crate::syscalls::signal::siginfo_kill(signal));
        drop(leader);
        task.rebind_exec_identity();
        task.signals.reset_for_exec();
        assert!(task.pending_signal_set().contains(signal));
        // The initial thread took the caller's credential.
        assert_eq!(litebox.read_credential(initial).unwrap().1, credential);

        task.set_test_signal_action(signal, litebox_common_linux::signal::SIG_IGN);
        assert!(!task.pending_signal_set().contains(signal));

        assert_eq!(task.sys_getpid(), process_id);
        assert_eq!(task.sys_gettid(), process_id);
        {
            let inner = process.inner.lock();
            assert_eq!(inner.threads.len(), 1);
            assert!(inner.threads.contains_key(&process_id));
            assert!(!inner.threads.contains_key(&old_tid));
        }
        // Like Linux, the old thread ID no longer names a thread.
        assert_eq!(
            task.sys_getpgid(old_tid),
            Err(litebox_common_linux::errno::Errno::ESRCH)
        );

        let replacement = task
            .create_thread(CloneIo::SHARE)
            .expect("exec must release the old broker thread slot");
        replacement
            .exit()
            .expect("the replacement broker thread must exit");
    }

    #[test]
    fn nonleader_threads_and_children_take_its_credential() {
        use litebox_broker_protocol::ThreadId;
        use litebox_broker_protocol::security::{CommitScope, CredentialRef};

        let platform = crate::syscalls::tests::test_platform();
        let (litebox, process_id, initial_thread) = crate::syscalls::test_broker::litebox(platform);
        let shim_builder = crate::LinuxShimBuilder::new_with_litebox(platform, litebox, process_id);
        let leader = shim_builder.build().0.new_test_task(initial_thread);
        let task = leader.clone_for_test().unwrap();

        // The creating thread's credential differs from the leader's.
        let litebox = &task.global.litebox;
        let own = CredentialRef::Thread(ThreadId(task.broker_thread_id()));
        let (version, mut credential) = litebox.read_credential(own).unwrap();
        credential.native = alloc::vec![1];
        litebox
            .commit_credential(own, version, CommitScope::Holder, &credential)
            .unwrap()
            .unwrap();

        let new_thread = task.clone_for_test().unwrap();
        let shared = CredentialRef::Thread(ThreadId(new_thread.broker_thread_id()));
        assert_eq!(litebox.read_credential(shared).unwrap().1, credential);

        let child = task
            .allocate_child_process(super::ChildRelation::CHILD, false, false)
            .unwrap();
        let pending = CredentialRef::PendingChild(child.identity().process_id);
        assert_eq!(litebox.read_credential(pending).unwrap().1, credential);
    }

    #[test]
    fn resource_limit_cur_never_exceeds_max() {
        use crate::syscalls::tests::init_platform;
        use litebox_common_linux::{Rlimit, RlimitResource, errno::Errno};
        use std::sync::{Arc, Barrier};

        const ITERATIONS: usize = 20_000;

        let task = init_platform();
        let barrier = Arc::new(Barrier::new(3));
        let writer = |offset: usize| {
            let barrier = barrier.clone();
            task.spawn_clone_for_test(move |task| {
                for iteration in 0..ITERATIONS {
                    let value = super::RLIMIT_NOFILE_MAX - (iteration * 2 + offset);
                    barrier.wait();
                    let result = task.do_prlimit(
                        RlimitResource::NOFILE,
                        Some(Rlimit {
                            rlim_cur: value,
                            rlim_max: value,
                        }),
                    );
                    assert!(matches!(result, Ok(_) | Err(Errno::EPERM)));
                    barrier.wait();
                }
            })
        };
        let writer_a = writer(1);
        let writer_b = writer(2);

        for _ in 0..ITERATIONS {
            barrier.wait();
            let limit = task.do_prlimit(RlimitResource::NOFILE, None).unwrap();
            assert!(
                limit.rlim_cur <= limit.rlim_max,
                "resource limit cur ({}) exceeds max ({})",
                limit.rlim_cur,
                limit.rlim_max
            );
            barrier.wait();
        }

        writer_a.join().unwrap();
        writer_b.join().unwrap();
    }

    #[test]
    fn realtime_coarse_clock_reads_wall_clock_time() {
        use crate::syscalls::tests::init_platform;
        use litebox_common_linux::{ClockId, TimeParam, Timespec};

        let task = init_platform();
        let read = |clock_id| {
            let mut time = Timespec {
                tv_sec: -1,
                tv_nsec: 0,
            };
            task.sys_clock_gettime(
                clock_id,
                TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut time)),
            )
            .expect("clock_gettime failed");
            time.tv_sec
        };
        // glibc's `time` reads CLOCK_REALTIME_COARSE on AArch64.
        let precise = read(ClockId::RealTime);
        let coarse = read(ClockId::RealTimeCoarse);
        assert!(coarse.abs_diff(precise) <= 1, "{coarse} vs {precise}");
    }

    #[test]
    fn cpu_time_follows_the_work_done() {
        use crate::syscalls::tests::init_platform;
        use litebox_common_linux::{
            CLOCK_MONOTONIC, CLOCK_PROCESS_CPUTIME_ID, CLOCK_THREAD_CPUTIME_ID, ClockId, TimeParam,
            TimerFlags, Timespec, Tms, errno::Errno,
        };

        const RUSAGE_SELF: i32 = 0;
        const RUSAGE_CHILDREN: i32 = -1;
        const RUSAGE_THREAD: i32 = 1;
        // Encodes the CPU clock of kind `kind` for process or thread `id`.
        let cpu_clock =
            |id: i32, thread: bool, kind: i32| (!id << 3) | (i32::from(thread) << 2) | kind;
        let (prof, virt, sched) = (0, 1, 2);

        let task = init_platform();
        let clock = |clock_id: i32| ClockId::try_from(clock_id).map_err(|_| Errno::EINVAL);
        let try_read = |clock_id| {
            let mut time = Timespec::default();
            task.sys_clock_gettime(
                clock(clock_id)?,
                TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut time)),
            )
            .map(|()| {
                Duration::new(
                    time.tv_sec.cast_unsigned(),
                    u32::try_from(time.tv_nsec).unwrap(),
                )
            })
        };
        let read = |clock_id| try_read(clock_id).expect("clock_gettime failed");
        let resolution = |clock_id| {
            let mut time = Timespec::default();
            task.sys_clock_getres(
                clock(clock_id)?,
                TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut time)),
            )
            .map(|()| time.tv_nsec)
        };
        let usage = |who| {
            // `struct rusage` begins with the user and system `timeval`s.
            let mut usage = [0i64; 18];
            task.sys_getrusage(who, UserPtrMut::from_ptr(usage.as_mut_ptr().cast()))
                .map(|()| {
                    let time = |sec: i64, usec: i64| {
                        Duration::from_secs(sec.cast_unsigned())
                            + Duration::from_micros(usec.cast_unsigned())
                    };
                    time(usage[0], usage[1]) + time(usage[2], usage[3])
                })
        };

        let work = Duration::from_millis(20);
        let start = read(CLOCK_THREAD_CPUTIME_ID);
        let deadline = read(CLOCK_MONOTONIC) + Duration::from_secs(10);
        while read(CLOCK_THREAD_CPUTIME_ID).saturating_sub(start) < work {
            assert!(
                read(CLOCK_MONOTONIC) < deadline,
                "the thread CPU-time clock must advance"
            );
        }
        assert!(read(CLOCK_PROCESS_CPUTIME_ID) >= work);
        assert!(usage(RUSAGE_THREAD).unwrap() >= work);
        assert!(usage(RUSAGE_SELF).unwrap() >= work);
        assert_eq!(usage(RUSAGE_CHILDREN), Ok(Duration::ZERO));
        assert_eq!(usage(2), Err(Errno::EINVAL));

        // Encoded clocks measure the caller's process and thread, by ID or as 0.
        let (pid, tid) = (task.sys_getpid(), task.sys_gettid());
        for clock_id in [
            cpu_clock(0, false, sched),
            cpu_clock(pid, false, sched),
            cpu_clock(0, true, sched),
            cpu_clock(tid, true, prof),
        ] {
            assert!(read(clock_id) >= work, "{clock_id}");
            assert_eq!(resolution(clock_id), Ok(1));
        }
        let user = read(cpu_clock(0, false, virt));
        assert!(user <= read(cpu_clock(0, false, prof)));
        // Other processes and threads are not measured.
        for clock_id in [
            cpu_clock(pid + 1, false, sched),
            cpu_clock(tid + 1, true, sched),
        ] {
            assert_eq!(try_read(clock_id), Err(Errno::EINVAL));
            assert_eq!(resolution(clock_id), Err(Errno::EINVAL));
        }
        // A clock backed by a file descriptor is not a CPU clock.
        assert_eq!(clock(cpu_clock(3, false, 3)), Err(Errno::EINVAL));

        let mut tms = Tms::default();
        task.sys_times(Some(UserPtrMut::from_ptr(&raw mut tms)))
            .unwrap();
        // Each truncated field loses less than a tick of the work's two.
        assert!(tms.tms_utime + tms.tms_stime >= 1);
        assert_eq!((tms.tms_cutime, tms.tms_cstime), (0, 0));
        assert!(task.sys_times(None).is_ok());

        let mut request = Timespec::default();
        assert_eq!(
            task.sys_clock_nanosleep(
                clock(CLOCK_THREAD_CPUTIME_ID).unwrap(),
                TimerFlags::empty(),
                TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut request)),
                TimeParam::None,
            ),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn vfork_rejects_invalid_io_sharing_and_thread_sources() {
        use crate::syscalls::tests::{TestPlatform, init_platform};
        use litebox::platform::ThreadProvider;
        use litebox::process::ProcessError;
        use litebox::thread::CreateError;
        use litebox_broker_protocol::process::AllocateChildRequest;
        use litebox_common_linux::{CloneArgs, CloneFlags, PtRegs, errno::Errno};
        use zerocopy::FromZeros as _;

        let task = init_platform();
        let litebox = &task.global.litebox;
        for (share_files, share_fs) in [(true, false), (false, true)] {
            assert!(matches!(
                litebox.allocate_child_process(AllocateChildRequest {
                    vfork: true,
                    io: CloneIo {
                        share_files,
                        share_fs,
                        ..CloneIo::default()
                    },
                    ..AllocateChildRequest::new(litebox_broker_protocol::ThreadId(
                        task.broker_thread_id()
                    ))
                }),
                Err(ProcessError::InvalidArgument)
            ));
        }

        TestPlatform::run_test_thread(|| {
            let mut ctx = PtRegs::default();
            assert_eq!(task.sys_vfork(&mut ctx), Ok(0));
            assert!(matches!(
                task.create_thread(CloneIo {
                    source: task.io_target(),
                    ..CloneIo::SHARE
                }),
                Err(CreateError::InvalidArgument)
            ));
            let mut args = CloneArgs::new_zeroed();
            args.flags = CloneFlags::VM | CloneFlags::SIGHAND | CloneFlags::THREAD;
            assert_eq!(task.sys_clone(&mut ctx, &args), Err(Errno::EAGAIN));
        });
    }

    #[test]
    fn vfork_child_has_its_own_resource_limits() {
        use crate::syscalls::tests::{TestPlatform, init_platform};
        use litebox::platform::ThreadProvider;
        use litebox_common_linux::{PtRegs, Rlimit, RlimitResource, errno::Errno};

        let task = init_platform();
        // Saving the parent's vector state needs a LiteBox-managed thread.
        TestPlatform::run_test_thread(|| {
            let core = |rlim_cur| Rlimit {
                rlim_cur,
                rlim_max: 10,
            };
            task.do_prlimit(RlimitResource::CORE, Some(core(1)))
                .unwrap();
            // LiteBox keeps the limit on CPU time, separately for the child.
            task.do_prlimit(RlimitResource::CPU, Some(core(1))).unwrap();
            let nofile = task.do_prlimit(RlimitResource::NOFILE, None).unwrap();
            let probe_fd = task.sys_dup(0, None, None).unwrap();
            task.do_prlimit(
                RlimitResource::NOFILE,
                Some(Rlimit {
                    rlim_cur: probe_fd as usize + 1,
                    rlim_max: nofile.rlim_max,
                }),
            )
            .unwrap();

            let mut ctx = PtRegs::default();
            assert_eq!(task.sys_vfork(&mut ctx), Ok(0));
            // The child starts with the parent's limits, including on its descriptor table.
            assert_eq!(task.do_prlimit(RlimitResource::CORE, None), Ok(core(1)));
            assert_eq!(task.sys_dup(0, None, None), Err(Errno::EMFILE));
            assert_eq!(
                task.do_prlimit(RlimitResource::CORE, Some(core(2))),
                Ok(core(1))
            );
            assert_eq!(task.do_prlimit(RlimitResource::CORE, None), Ok(core(2)));
            assert_eq!(
                task.process().limits.get_rlimit_cur(RlimitResource::CORE),
                1
            );
            assert_eq!(
                task.do_prlimit(RlimitResource::CPU, Some(core(2))),
                Ok(core(1))
            );
            assert_eq!(task.do_prlimit(RlimitResource::CPU, None), Ok(core(2)));

            task.exit_vfork_child(
                litebox_broker_protocol::process::ProcessExitStatus::Exited { code: 0 },
                &mut ctx,
            );
            assert!(task.vfork.borrow().is_none());
            assert_eq!(task.do_prlimit(RlimitResource::CORE, None), Ok(core(1)));
            assert_eq!(task.do_prlimit(RlimitResource::CPU, None), Ok(core(1)));
        });
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn test_arch_prctl() {
        use crate::syscalls::tests::init_platform;
        use litebox_common_linux::ArchPrctlArg;

        let task = init_platform();

        // Save old FS base
        let mut old_fs_base: usize = 0;
        let ptr = UserPtrMut::from_ptr(&raw mut old_fs_base);
        task.sys_arch_prctl(ArchPrctlArg::GetFs(ptr))
            .expect("Failed to get FS base");

        // Set new FS base
        let mut new_fs_base: [u8; 16] = [0; 16];
        let ptr = UserPtrMut::from_ptr(new_fs_base.as_mut_ptr());
        task.sys_arch_prctl(ArchPrctlArg::SetFs(ptr.as_usize()))
            .expect("Failed to set FS base");

        // Verify new FS base
        let mut current_fs_base: usize = 0;
        let ptr = UserPtrMut::from_ptr(&raw mut current_fs_base);
        task.sys_arch_prctl(ArchPrctlArg::GetFs(ptr))
            .expect("Failed to get FS base");
        assert_eq!(current_fs_base, new_fs_base.as_ptr() as usize);

        // Restore old FS base
        let ptr: UserPtrMut<u8> = UserPtrMut::from_usize(old_fs_base);
        task.sys_arch_prctl(ArchPrctlArg::SetFs(ptr.as_usize()))
            .expect("Failed to restore FS base");
    }

    #[test]
    fn test_sched_getscheduler_and_getparam() {
        use litebox_common_linux::{SchedParam, errno::Errno};

        let task = crate::syscalls::tests::init_platform();

        for pid in [0, task.tid()] {
            assert_eq!(task.sys_sched_getscheduler(pid), Ok(0));
            let mut param = SchedParam { sched_priority: -1 };
            task.sys_sched_getparam(pid, Some(UserPtrMut::from_ptr(&raw mut param)))
                .expect("sched_getparam of an existing thread succeeds");
            assert_eq!(param.sched_priority, 0);
        }

        assert_eq!(task.sys_sched_getscheduler(-1), Err(Errno::EINVAL));
        assert_eq!(task.sys_sched_getparam(0, None), Err(Errno::EINVAL));
        assert_eq!(task.sys_sched_getscheduler(i32::MAX), Err(Errno::ESRCH));
        let mut param = SchedParam::default();
        assert_eq!(
            task.sys_sched_getparam(i32::MAX, Some(UserPtrMut::from_ptr(&raw mut param))),
            Err(Errno::ESRCH)
        );
    }

    #[test]
    fn test_prctl_set_get_name() {
        let task = crate::syscalls::tests::init_platform();

        // Prepare a null-terminated name to set
        let name: &[u8] = b"litebox-test\0";

        // Call prctl(PR_SET_NAME, set_buf)
        let set_ptr = UserPtr::from_ptr(name.as_ptr());
        task.sys_prctl(litebox_common_linux::PrctlArg::SetName(set_ptr))
            .expect("sys_prctl SetName failed");

        // Prepare buffer for prctl(PR_GET_NAME, get_buf)
        let mut get_buf = [0u8; litebox_common_linux::TASK_COMM_LEN];
        let get_ptr = UserPtrMut::from_ptr(get_buf.as_mut_ptr());

        task.sys_prctl(litebox_common_linux::PrctlArg::GetName(get_ptr))
            .expect("sys_prctl GetName failed");
        assert_eq!(
            &get_buf[..name.len()],
            name,
            "prctl get_name returned unexpected comm"
        );

        // Test too long name
        let long_name = [b'a'; litebox_common_linux::TASK_COMM_LEN + 10];
        let long_name_ptr = UserPtr::from_ptr(long_name.as_ptr());
        task.sys_prctl(litebox_common_linux::PrctlArg::SetName(long_name_ptr))
            .expect("sys_prctl SetName failed");

        // Get the name again
        let mut get_buf = [0u8; litebox_common_linux::TASK_COMM_LEN];
        let get_ptr = UserPtrMut::from_ptr(get_buf.as_mut_ptr());
        task.sys_prctl(litebox_common_linux::PrctlArg::GetName(get_ptr))
            .expect("sys_prctl GetName failed");
        assert_eq!(
            get_buf[litebox_common_linux::TASK_COMM_LEN - 1],
            0,
            "prctl get_name did not null-terminate the comm"
        );
        assert_eq!(
            &get_buf[..litebox_common_linux::TASK_COMM_LEN - 1],
            &long_name[..litebox_common_linux::TASK_COMM_LEN - 1],
            "prctl get_name returned unexpected comm for too long name"
        );
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn test_prctl_sve_vector_length() {
        use litebox::platform::GuestVectorStateProvider as _;
        use litebox_common_linux::{PrctlArg, SveSetVlFlags, errno::Errno};

        let task = crate::syscalls::tests::init_platform();
        let set = |vl, flags| task.sys_prctl(PrctlArg::SveSetVl { vl, flags });
        let Some(vl) = task.global.platform.get_guest_sve_vl() else {
            assert_eq!(task.sys_prctl(PrctlArg::SveGetVl), Err(Errno::EINVAL));
            assert_eq!(set(16, SveSetVlFlags::empty()), Err(Errno::EINVAL));
            return;
        };
        let get = || task.sys_prctl(PrctlArg::SveGetVl);
        let current = usize::from(vl.bytes());
        let inherit = current | SveSetVlFlags::INHERIT.bits();
        assert_eq!(get(), Ok(current));
        // `PR_SVE_VL_INHERIT` is recorded, reported, and copied to new threads.
        assert_eq!(set(8192, SveSetVlFlags::all()), Ok(inherit));
        assert_eq!(get(), Ok(inherit));
        assert!(task.clone_for_test().unwrap().thread.sve_vl_inherit.get());
        // An invalid request keeps it; a valid one without it clears it.
        assert_eq!(set(0, SveSetVlFlags::empty()), Err(Errno::EINVAL));
        assert_eq!(get(), Ok(inherit));
        assert_eq!(set(8192, SveSetVlFlags::ONEXEC), Ok(current));
        assert_eq!(get(), Ok(current));
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn sve_set_vl_never_returns_more_than_requested() {
        use super::sve_set_vl_status;
        use litebox::arch::aarch64::vector::SveVectorLength;
        use litebox_common_linux::{SveSetVlFlags, errno::Errno};

        let vl = SveVectorLength::new(32).unwrap();
        let set = |requested| sve_set_vl_status(vl, requested, SveSetVlFlags::empty());
        assert_eq!(set(32), Ok(32));
        assert_eq!(set(8192), Ok(32));
        for invalid in [0, 33, 8192 + 16] {
            assert_eq!(set(invalid), Err(Errno::EINVAL), "vl {invalid}");
        }
    }

    /// Installing a custom handler for SIGINT: a background OS thread sends
    /// a real SIGINT via `libc::kill`, which should interrupt a blocking sleep
    /// (`EINTR` once the handler runs).
    /// Target Linux only because it use tgkill syscall to send signal to specific thread.
    #[cfg(all(target_os = "linux", debug_assertions))]
    #[test]
    fn test_sigint_with_custom_handler() {
        use litebox_common_linux::signal::{SigSet, Signal};
        use litebox_common_linux::{ClockId, TimerFlags, Timespec};

        let callback_addr = 0x1000usize; // dummy non-null address for the callback
        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            let act = handler_action(callback_addr);
            let act_ptr = UserPtr::from_ptr(&raw const act);
            task.sys_rt_sigaction(
                Signal::SIGINT,
                Some(act_ptr),
                None,
                core::mem::size_of::<SigSet>(),
            )
            .expect("rt_sigaction failed");

            // Spawn a plain OS thread that sends a real SIGINT to this
            // specific thread after a short delay, giving it time to enter nanosleep.
            let pid = unsafe { libc::getpid() };
            let tid = unsafe { libc::syscall(libc::SYS_gettid) };
            let handle = std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(200));
                // Safety: sending a signal to a thread in our own process is always valid.
                let ret = unsafe { libc::syscall(libc::SYS_tgkill, pid, tid, libc::SIGINT) };
                assert_eq!(ret, 0, "tgkill failed");
            });

            let mut request = Timespec {
                tv_sec: 10,
                tv_nsec: 0,
            };
            let result = task.sys_clock_nanosleep(
                ClockId::Monotonic,
                TimerFlags::empty(),
                litebox_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(
                    &raw mut request,
                )),
                litebox_common_linux::TimeParam::None,
            );
            assert_eq!(
                result,
                Err(litebox_common_linux::errno::Errno::ERESTART_RESTARTBLOCK),
                "nanosleep should be interrupted by SIGINT from background thread"
            );

             // `process_signals` is called when about to switch back to userspace, so simulate that here.
            let mut stack = [0u8; 2 * litebox_common_linux::PAGE_SIZE];
             #[cfg(target_arch = "x86_64")]
             let mut regs = litebox_common_linux::PtRegs { rsp: stack.as_mut_ptr() as usize + stack.len(), ..Default::default() };
             #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
             let mut regs = litebox_common_linux::PtRegs { sp: stack.as_mut_ptr() as usize + stack.len(), ..Default::default() };
             task.process_signals(&mut regs, None);
            assert_eq!(
                regs.get_ip(), callback_addr,
                "after processing signals, execution should be redirected to the custom handler"
            );

            handle.join().expect("background thread panicked");
        });
    }

    /// After the alarm deadline passes, a blocking operation should be
    /// interrupted and SIGALRM should be pending.
    #[test]
    fn test_alarm_fires_after_deadline() {
        use core::time::Duration;
        use litebox_common_linux::{ClockId, TimerFlags, Timespec, signal::Signal};
        use litebox_platform::time::{Instant as _, TimeProvider};

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            let platform = task.global.platform;

            // Measure from before arming, including any scheduling delay.
            let start = platform.now();
            assert_eq!(task.sys_alarm(1).unwrap(), 0);

            // Block in a nanosleep longer than the alarm
            let mut remain = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let mut request = Timespec {
                tv_sec: 3,
                tv_nsec: 0,
            };
            let result = task.sys_clock_nanosleep(
                ClockId::Monotonic,
                TimerFlags::empty(),
                litebox_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut request)),
                litebox_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut remain)),
            );

            let elapsed = platform.now().duration_since(&start);

            // The nanosleep should have been interrupted by SIGALRM.
            assert_eq!(
                result,
                Err(litebox_common_linux::errno::Errno::ERESTART_RESTARTBLOCK),
                "nanosleep should have been interrupted"
            );
            assert!(task.pending_signal_set().contains(Signal::SIGALRM));
            // Allow extra scheduling delay for macOS's timer worker on CI.
            let late_tolerance_ms = if cfg!(target_os = "macos") { 500 } else { 100 };
            assert!(
                (Duration::from_millis(900)..=Duration::from_millis(1000 + late_tolerance_ms)).contains(&elapsed),
                "expected alarm after ~1s, got {elapsed:?}"
            );
            let remaining = Duration::try_from(remain).unwrap();
            assert!(
                (Duration::from_millis(2000 - late_tolerance_ms)..=Duration::from_millis(2100)).contains(&remaining),
                "expected ~2s remaining, got {remaining:?}"
            );
            let requested = Duration::try_from(request).unwrap();
            assert!(
                remaining + elapsed >= requested,
                "inconsistent remaining time: {remaining:?}, elapsed: {elapsed:?}"
            );

            // The alarm should be consumed (deadline cleared).
            let remaining = task.sys_alarm(0).unwrap();
            assert_eq!(remaining, 0, "alarm should have been cleared by check");
        });
    }

    /// Interrupt check that holds a waiting thread just after its first check found nothing
    /// pending, until resumed, so a signal published meanwhile must wake the thread.
    struct FirstCheck<'a> {
        task: &'a crate::Task<crate::syscalls::tests::TestPlatform>,
        first: core::cell::Cell<bool>,
        checked: std::sync::mpsc::SyncSender<()>,
        resume: std::sync::mpsc::Receiver<()>,
    }

    impl litebox::event::wait::CheckForInterrupt for FirstCheck<'_> {
        fn check_for_interrupt(&self) -> bool {
            let pending = self.task.check_for_interrupt();
            if self.first.replace(false) {
                assert!(!pending);
                self.checked.send(()).unwrap();
                self.resume
                    .recv_timeout(core::time::Duration::from_secs(5))
                    .unwrap();
            }
            pending
        }
    }

    /// A sibling of a test task, held in a wait just after its first interrupt check found nothing
    /// pending.
    struct HeldSibling {
        tid: i32,
        resume: std::sync::mpsc::SyncSender<()>,
        thread: std::thread::JoinHandle<()>,
    }

    impl HeldSibling {
        /// Clones `task` into a sibling that waits until `expected` interrupts it.
        fn spawn(
            task: &crate::Task<crate::syscalls::tests::TestPlatform>,
            expected: litebox_common_linux::signal::Signal,
        ) -> Self {
            use crate::syscalls::tests::TestPlatform;
            use core::{cell::Cell, time::Duration};
            use litebox::event::wait::WaitError;
            use litebox::platform::ThreadProvider as _;
            use std::sync::mpsc;

            let (tid_tx, tid_rx) = mpsc::sync_channel(1);
            let (checked_tx, checked_rx) = mpsc::sync_channel(0);
            let (resume_tx, resume_rx) = mpsc::sync_channel(0);
            let thread = task.spawn_clone_for_test(move |sibling| {
                TestPlatform::run_test_thread(|| {
                    sibling.handle_init_request(&mut litebox_common_linux::PtRegs::default());
                    tid_tx.send(sibling.tid()).unwrap();
                    let check = FirstCheck {
                        task: &sibling,
                        first: Cell::new(true),
                        checked: checked_tx,
                        resume: resume_rx,
                    };
                    let result = sibling
                        .wait_cx()
                        .with_check_for_interrupt(&check)
                        .with_timeout(Duration::from_secs(5))
                        .sleep();
                    assert!(matches!(result, WaitError::Interrupted), "{result:?}");
                    assert!(sibling.pending_signal_set().contains(expected));
                });
            });
            let tid = tid_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            checked_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            Self {
                tid,
                resume: resume_tx,
                thread,
            }
        }

        /// Resumes the wait, which must end interrupted, and joins the sibling.
        fn resume_and_join(self) {
            self.resume.send(()).unwrap();
            self.thread.join().unwrap();
        }
    }

    #[test]
    fn test_shared_signal_wakes_unblocked_sibling_after_queueing() {
        use crate::syscalls::tests::TestPlatform;
        use litebox::platform::ThreadProvider as _;
        use litebox_common_linux::signal::{SigSet, SigmaskHow, Signal};

        // Hold the sibling just after it checked an empty queue. A wake issued
        // before queue_signals publishes SIGALRM cannot substitute for the
        // required wake after publication.
        let task = crate::syscalls::tests::init_platform();
        TestPlatform::run_test_thread(|| {
            // Clone before blocking SIGALRM so the sibling remains eligible.
            let sibling = HeldSibling::spawn(&task, Signal::SIGALRM);
            let blocked = SigSet::empty().with(Signal::SIGALRM);
            task.sys_rt_sigprocmask(
                SigmaskHow::SIG_BLOCK,
                Some(UserPtr::from_ptr(&raw const blocked)),
                None,
                core::mem::size_of::<SigSet>(),
            )
            .unwrap();
            // Simulate this thread draining the platform timer notification.
            // It blocks SIGALRM, so the sibling must be interrupted after the
            // notification has been transferred into the shared pending queue.
            task.queue_signals(Signal::SIGALRM);
            assert!(!task.has_pending_signals());
            sibling.resume_and_join();
        });
    }

    #[test]
    fn test_tgkill_wakes_sibling_with_thread_directed_signal() {
        use crate::syscalls::tests::TestPlatform;
        use litebox::platform::ThreadProvider as _;
        use litebox_common_linux::signal::Signal;

        // Hold the sibling after it checked an empty queue, so the interrupt must be retained
        // until it resumes its wait.
        let task = crate::syscalls::tests::init_platform();
        TestPlatform::run_test_thread(|| {
            let sibling = HeldSibling::spawn(&task, Signal::SIGUSR1);
            assert_eq!(
                task.sys_tgkill(task.pid, sibling.tid, Signal::SIGUSR1.as_i32()),
                Ok(0)
            );
            sibling.resume_and_join();
        });
    }

    /// Cancelling an alarm before it fires should prevent signal delivery
    /// even if a blocking operation runs past the original deadline.
    #[test]
    fn test_alarm_cancel_prevents_signal() {
        use litebox_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            assert_eq!(task.sys_alarm(1).unwrap(), 0);
            // Cancel before it fires.
            let remaining = task.sys_alarm(0).unwrap();
            assert!(remaining >= 1, "alarm should still have had time remaining");

            // A short nanosleep past the original deadline should complete
            // normally — no signal should interrupt it.
            let mut request = Timespec {
                tv_sec: 2,
                tv_nsec: 0,
            };
            let result = task.sys_clock_nanosleep(
                ClockId::Monotonic,
                TimerFlags::empty(),
                litebox_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut request)),
                litebox_common_linux::TimeParam::None,
            );
            assert_eq!(result, Ok(()), "nanosleep should not have been interrupted");

            assert!(
                !task.has_pending_signals(),
                "cancelled alarm should not produce SIGALRM"
            );
        });
    }

    #[test]
    fn test_sigkill_and_sigstop_are_never_blocked() {
        use crate::syscalls::signal::SignalState;
        use litebox_common_linux::signal::{SigSet, SigmaskHow, Signal};

        let requested = SigSet::empty()
            .with(Signal::SIGKILL)
            .with(Signal::SIGSTOP)
            .with(Signal::SIGUSR1);
        let expected = SigSet::empty().with(Signal::SIGUSR1);
        assert_eq!(
            SignalState::<crate::syscalls::tests::TestPlatform>::inherited(
                requested,
                SigSet::empty(),
                litebox_common_linux::program_startup::PendingSignalQueues::default(),
            )
            .blocked(),
            expected
        );

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            task.sys_rt_sigprocmask(
                SigmaskHow::SIG_SETMASK,
                Some(UserPtr::from_ptr(&raw const requested)),
                None,
                core::mem::size_of::<SigSet>(),
            )
            .unwrap();
            assert_eq!(task.signals.blocked(), expected);
        });
    }

    #[test]
    fn test_pause_wakes_on_pending_signal() {
        use litebox_common_linux::{
            PtRegs,
            errno::Errno,
            signal::{SigSet, SigmaskHow, Signal},
        };

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            let block_set = SigSet::empty().with(Signal::SIGUSR1);
            task.sys_rt_sigprocmask(
                SigmaskHow::SIG_BLOCK,
                Some(UserPtr::from_ptr(&raw const block_set)),
                None,
                core::mem::size_of::<SigSet>(),
            )
            .expect("block SIGUSR1 failed");

            assert_eq!(task.sys_alarm(1).unwrap(), 0);
            task.sys_tkill(task.tid(), Signal::SIGUSR1.as_i32())
                .expect("tkill failed");
            assert!(!task.has_pending_signals(), "blocked SIGUSR1 should not be deliverable");

            let mut regs = PtRegs::default();
            task.process_signals(&mut regs, None);
            assert!(!task.has_pending_signals(), "blocked SIGUSR1 should remain undeliverable");

            task.sys_rt_sigprocmask(
                SigmaskHow::SIG_UNBLOCK,
                Some(UserPtr::from_ptr(&raw const block_set)),
                None,
                core::mem::size_of::<SigSet>(),
            )
            .expect("unblock SIGUSR1 failed");

            assert_eq!(task.sys_pause(), Err(Errno::ERESTARTNOHAND));
            task.sys_alarm(0).unwrap();

            let pending = task.pending_signal_set();
            assert!(pending.contains(Signal::SIGUSR1), "expected SIGUSR1 pending");
            assert!(
                !pending.contains(Signal::SIGALRM),
                "SIGALRM must not be what woke pause()"
            );
        });
    }

    /// Returns an action that runs `handler`, with a null `SA_RESTORER` where the ABI has one.
    fn handler_action(handler: usize) -> litebox_common_linux::signal::SigAction {
        use zerocopy::FromZeros as _;
        litebox_common_linux::signal::SigAction {
            sigaction: handler,
            #[cfg(not(target_arch = "riscv64"))]
            flags: litebox_common_linux::signal::SaFlags::RESTORER,
            ..litebox_common_linux::signal::SigAction::new_zeroed()
        }
    }

    const SYSCALL_RETURN_IP: usize = 0x5000;
    const SYSCALL_ARG0: usize = 7;

    /// Returns the registers of a syscall returning to [`SYSCALL_RETURN_IP`] with the provisional
    /// `EINTR` of an interrupted syscall, using `stack`.
    fn interrupted_syscall_regs(stack: &mut [u8]) -> litebox_common_linux::PtRegs {
        use litebox_common_linux::errno::Errno;

        let eintr = (Errno::EINTR.as_neg() as isize).cast_unsigned();
        let sp = stack.as_mut_ptr() as usize + stack.len();
        #[cfg(target_arch = "x86_64")]
        let regs = litebox_common_linux::PtRegs {
            rip: SYSCALL_RETURN_IP,
            rsp: sp,
            rax: eintr,
            orig_rax: 0, // read
            rdi: SYSCALL_ARG0,
            ..Default::default()
        };
        #[cfg(target_arch = "aarch64")]
        let regs = {
            let mut regs = litebox_common_linux::PtRegs {
                pc: SYSCALL_RETURN_IP,
                sp,
                orig_x0: SYSCALL_ARG0,
                ..Default::default()
            };
            regs.regs[0] = eintr;
            regs
        };
        #[cfg(target_arch = "riscv64")]
        let regs = litebox_common_linux::PtRegs {
            pc: SYSCALL_RETURN_IP,
            sp,
            a0: eintr,
            orig_a0: SYSCALL_ARG0,
            ..Default::default()
        };
        regs
    }

    /// Returns the syscall's instruction pointer and return (or first argument) register.
    fn syscall_state(regs: &litebox_common_linux::PtRegs) -> (usize, usize) {
        #[cfg(target_arch = "x86_64")]
        return (regs.rip, regs.rax);
        #[cfg(target_arch = "aarch64")]
        return (regs.pc, regs.regs[0]);
        #[cfg(target_arch = "riscv64")]
        return (regs.pc, regs.a0);
    }

    /// Returns the number of the syscall the guest issues with `regs`.
    fn syscall_number(regs: &litebox_common_linux::PtRegs) -> usize {
        #[cfg(target_arch = "x86_64")]
        return regs.rax;
        #[cfg(target_arch = "aarch64")]
        return regs.regs[8];
        #[cfg(target_arch = "riscv64")]
        return regs.a7;
    }

    /// Returns the registers of a syscall that restarts. The test platforms enter syscalls through
    /// the rewriter's trampolines: x86-64's 6-byte `JMP [RIP + disp32]`, AArch64's 4-byte `B` or
    /// RV64's 4-byte `jal`.
    fn restarted_state() -> (usize, usize) {
        #[cfg(target_arch = "x86_64")]
        let (entry_len, reissued) = (6, 0); // read
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        let (entry_len, reissued) = (4, SYSCALL_ARG0);
        (SYSCALL_RETURN_IP - entry_len, reissued)
    }

    fn interrupted_state() -> (usize, usize) {
        (
            SYSCALL_RETURN_IP,
            (litebox_common_linux::errno::Errno::EINTR.as_neg() as isize).cast_unsigned(),
        )
    }

    /// An interrupted syscall restarts when signal processing runs no handler.
    #[test]
    fn test_syscall_restarts_without_handler() {
        use crate::syscalls::signal::SyscallRestart;

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            let mut stack = [0u8; 2 * litebox_common_linux::PAGE_SIZE];
            for restart in [
                None,
                Some(SyscallRestart::Sys),
                Some(SyscallRestart::NoIntr),
                Some(SyscallRestart::NoHandler),
            ] {
                crate::syscalls::tests::queue_ignored_sigchld(&task);

                let mut regs = interrupted_syscall_regs(&mut stack);
                task.process_signals(&mut regs, restart);
                assert!(!task.has_pending_signals(), "SIGCHLD should be consumed");
                let expected = if restart.is_some() {
                    restarted_state()
                } else {
                    interrupted_state()
                };
                assert_eq!(syscall_state(&regs), expected, "{restart:?}");
            }
        });
    }

    #[test]
    fn test_relative_nanosleep_resumes_through_restart_syscall() {
        use crate::syscalls::signal::SyscallRestart;
        use litebox_common_linux::errno::Errno;
        use litebox_common_linux::{ClockId, TimeParam, TimerFlags, Timespec};
        use litebox_platform::time::{Instant as _, TimeProvider as _};

        const SLEEP: Duration = Duration::from_secs(3600);

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            let saved_sleep = || {
                let Some(super::RestartBlock::Nanosleep { deadline, remain }) =
                    task.thread.restart_block.get()
                else {
                    panic!("no sleep saved for restart_syscall");
                };
                (deadline, remain)
            };

            // Nothing to resume yet.
            assert_eq!(task.sys_restart_syscall(), Err(Errno::EINTR));

            crate::syscalls::tests::queue_ignored_sigchld(&task);
            let mut request = Timespec::from(SLEEP);
            let mut remain = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let before = task.global.platform.now();
            let result = task.sys_clock_nanosleep(
                ClockId::Monotonic,
                TimerFlags::empty(),
                TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut request)),
                TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut remain)),
            );
            let after = task.global.platform.now();
            assert_eq!(result, Err(Errno::ERESTART_RESTARTBLOCK));
            let first = Duration::try_from(remain).expect("remain should be written");
            assert!(!first.is_zero() && first <= SLEEP, "{first:?}");
            // The sleep saved when it ends, not how long it lasts.
            let (deadline, saved_remain) = saved_sleep();
            let earliest = before.checked_add(SLEEP).expect("an hour from now");
            let latest = after.checked_add(SLEEP).expect("an hour from now");
            assert!(earliest <= deadline && deadline <= latest);

            // Discarding SIGCHLD runs no handler, so the guest issues `restart_syscall` in
            // place of the sleep.
            let mut stack = [0u8; 2 * litebox_common_linux::PAGE_SIZE];
            let mut regs = interrupted_syscall_regs(&mut stack);
            task.process_signals(&mut regs, Some(SyscallRestart::RestartBlock));
            assert!(!task.has_pending_signals(), "SIGCHLD should be consumed");
            assert_eq!(syscall_state(&regs).0, restarted_state().0);
            assert_eq!(
                syscall_number(&regs),
                syscalls::Sysno::restart_syscall.id().cast_unsigned() as usize
            );

            // Interrupted again, the resumed sleep keeps when it ends, rather than sleeping its
            // whole duration again, and reports less time left.
            crate::syscalls::tests::queue_ignored_sigchld(&task);
            assert_eq!(
                task.sys_restart_syscall(),
                Err(Errno::ERESTART_RESTARTBLOCK)
            );
            assert!(saved_sleep().0 == deadline);
            let second = Duration::try_from(remain).expect("remain should be written");
            assert!(second <= first, "{second:?} after {first:?}");
            task.process_signals(&mut regs, None);

            // Once its deadline passes, the resumed sleep ends, and resuming it again returns at
            // once. A deadline from before the sleep stands in for waiting an hour.
            task.thread
                .restart_block
                .set(Some(super::RestartBlock::Nanosleep {
                    deadline: before,
                    remain: saved_remain,
                }));
            assert_eq!(task.sys_restart_syscall(), Ok(0));
            assert_eq!(task.sys_restart_syscall(), Ok(0));

            // A new sleep leaves nothing to resume.
            let mut request = Timespec::from(Duration::from_micros(1));
            let result = task.sys_clock_nanosleep(
                ClockId::Monotonic,
                TimerFlags::empty(),
                TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut request)),
                TimeParam::None,
            );
            assert_eq!(result, Ok(()));
            assert_eq!(task.sys_restart_syscall(), Err(Errno::EINTR));
        });
    }

    #[test]
    fn test_signal_unblocked_by_restored_mask_is_delivered_before_reissue() {
        use crate::syscalls::signal::SyscallRestart;
        use litebox_common_linux::errno::Errno;
        use litebox_common_linux::signal::{SigSet, Signal};

        const HANDLER: usize = 0x1000;

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            let act = handler_action(HANDLER);
            task.sys_rt_sigaction(
                Signal::SIGUSR2,
                Some(UserPtr::from_ptr(&raw const act)),
                None,
                core::mem::size_of::<SigSet>(),
            )
            .expect("rt_sigaction failed");
            // SIGCHLD, ignored by default, stays pending while blocked. SIGUSR2 is pending
            // unblocked, as if it came during the call.
            let original = SigSet::empty().with(Signal::SIGCHLD);
            crate::syscalls::tests::block_and_raise(&task, Signal::SIGCHLD);
            task.sys_tkill(task.tid(), Signal::SIGUSR2.as_i32())
                .expect("tkill failed");

            // The call's mask unblocks SIGCHLD, which interrupts the call, and blocks SIGUSR2.
            let call_mask = SigSet::empty().with(Signal::SIGUSR2);
            let sigsetpack = litebox_common_linux::SigSetPack {
                sigset: UserPtr::from_ptr(&raw const call_mask),
                size: core::mem::size_of::<SigSet>(),
            };
            let (idle, _writer) = task
                .do_pipe2(litebox_common_linux::OFlags::empty(), |_, _| Ok(()))
                .expect("pipe2 failed");
            let mut readfds = [1usize << idle.0];
            let mut timeout = litebox_common_linux::Timespec::from(Duration::from_secs(3600));
            assert_eq!(
                task.sys_pselect(
                    idle.0 + 1,
                    Some(UserPtrMut::from_ptr(readfds.as_mut_ptr())),
                    None,
                    None,
                    litebox_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(
                        &raw mut timeout
                    )),
                    Some(UserPtr::from_ptr(&raw const sigsetpack)),
                ),
                Err(Errno::ERESTARTNOHAND)
            );
            assert_eq!(
                task.signals.blocked(),
                call_mask,
                "the call's mask should stay until its signals are processed"
            );

            // SIGCHLD is discarded, then SIGUSR2's handler runs, its frame resuming the reissued
            // call.
            let mut stack = [0u8; 2 * litebox_common_linux::PAGE_SIZE];
            let mut regs = interrupted_syscall_regs(&mut stack);
            task.process_signals(&mut regs, Some(SyscallRestart::NoHandler));
            assert!(!task.has_pending_signals(), "SIGUSR2 should be delivered");
            assert_eq!(regs.get_ip(), HANDLER);
            assert_eq!(
                task.signals.blocked(),
                original.with(Signal::SIGUSR2),
                "the handler should run with the restored mask"
            );
        });
    }

    #[test]
    fn test_absolute_deadline_is_at_most_max_sleep_since_boot() {
        use super::MAX_SLEEP_SINCE_BOOT;
        use litebox_common_linux::ClockId;
        use litebox_platform::time::Instant as _;

        let task = crate::syscalls::tests::init_platform();
        let latest = task
            .global
            .boot_time
            .checked_add(MAX_SLEEP_SINCE_BOOT)
            .expect("the platform can represent the latest deadline");
        for duration in [Duration::from_secs(i64::MAX.cast_unsigned()), Duration::MAX] {
            for (name, clock_id) in [
                ("monotonic", ClockId::Monotonic),
                ("realtime", ClockId::RealTime),
            ] {
                assert!(
                    task.duration_since_epoch_to_deadline(clock_id, duration) == Ok(latest),
                    "{name} {duration:?}"
                );
            }
        }
    }

    /// Like Linux, a relative sleep too long to end ends at [`MAX_SLEEP_SINCE_BOOT`], so an
    /// interruption still reports the time left, and so does interrupting it again once resumed
    /// (see the `nanosleep_restart.c` runner test).
    #[test]
    fn test_unbounded_relative_nanosleep_reports_time_left() {
        use super::MAX_SLEEP_SINCE_BOOT;
        use litebox_common_linux::errno::Errno;
        use litebox_common_linux::{ClockId, TimeParam, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            let mut remain = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            let remain_param = TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut remain));
            let mut request = Timespec {
                tv_sec: i64::MAX,
                tv_nsec: 999_999_999,
            };
            crate::syscalls::tests::queue_ignored_sigchld(&task);
            let result = task.sys_clock_nanosleep(
                ClockId::Monotonic,
                TimerFlags::empty(),
                TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut request)),
                remain_param,
            );
            assert_eq!(result, Err(Errno::ERESTART_RESTARTBLOCK));
            let left = |remain: Timespec| Duration::try_from(remain).expect("remain is valid");
            let first = left(remain);
            // The test has run for well under an hour since boot.
            let earliest = MAX_SLEEP_SINCE_BOOT.saturating_sub(Duration::from_secs(3600));
            assert!(
                (earliest..=MAX_SLEEP_SINCE_BOOT).contains(&first),
                "{first:?}"
            );

            let mut regs = litebox_common_linux::PtRegs::default();
            task.process_signals(&mut regs, None);
            remain = Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            crate::syscalls::tests::queue_ignored_sigchld(&task);
            assert_eq!(task.sys_restart_syscall(), Err(Errno::ERESTART_RESTARTBLOCK));
            let second = left(remain);
            assert!((earliest..=first).contains(&second), "{second:?}");
            task.process_signals(&mut regs, None);
        });
    }

    /// Setting alarm with SIG_IGN for SIGALRM: a blocking operation is still
    /// interrupted, but `process_signals` discards the signal.
    #[test]
    fn test_alarm_with_sigign() {
        use litebox_common_linux::signal::{SIG_IGN, Signal};
        use litebox_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            // Install SIG_IGN for SIGALRM.
            task.set_test_signal_action(Signal::SIGALRM, SIG_IGN);

            // Set a 1-second alarm and block in a short nanosleep.
            assert_eq!(task.sys_alarm(1).unwrap(), 0);
            let mut request = Timespec {
                tv_sec: 3,
                tv_nsec: 0,
            };
            let result = task.sys_clock_nanosleep(
                ClockId::Monotonic,
                TimerFlags::empty(),
                litebox_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(&raw mut request)),
                litebox_common_linux::TimeParam::None,
            );

            // With SIG_IGN, nanosleep should NOT be interrupted — matching real
            // Linux behaviour where ignored signals are silently dropped at
            // send time and never make blocking syscalls return EINTR.
            assert_eq!(
                result,
                Ok(()),
                "nanosleep should complete normally when SIGALRM is ignored"
            );

            // No pending signals because the ignored SIGALRM was silently dropped.
            assert!(
                !task.has_pending_signals(),
                "SIG_IGN should cause SIGALRM to be silently dropped"
            );
        });
    }

    #[test]
    fn test_timer_delivers_correct_signal() {
        use litebox::platform::{TimerHandle as _, TimerProvider as _};
        use litebox_common_linux::signal::Signal;
        use litebox_common_linux::{ClockId, TimerFlags, Timespec};

        let task = crate::syscalls::tests::init_platform();
        <crate::syscalls::tests::TestPlatform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            let platform = task.global.platform;

            // Create a timer that requests SIGUSR1
            let handle = platform
                .create_timer(Signal::SIGUSR1)
                .expect("create_timer failed");
            handle.set_timer(core::time::Duration::from_secs(1));

            // Block in a nanosleep longer than the timer.
            let mut request = Timespec {
                tv_sec: 5,
                tv_nsec: 0,
            };
            let result = task.sys_clock_nanosleep(
                ClockId::Monotonic,
                TimerFlags::empty(),
                litebox_common_linux::TimeParam::Timespec64(UserPtrMut::from_ptr(
                    &raw mut request,
                )),
                litebox_common_linux::TimeParam::None,
            );
            // The nanosleep should have been interrupted.
            assert_eq!(
                result,
                Err(litebox_common_linux::errno::Errno::ERESTART_RESTARTBLOCK),
                "nanosleep should be interrupted by the timer"
            );

            // Verify that SIGUSR1 (not SIGALRM) is the pending signal.
            let pending = task.pending_signal_set();
            assert!(
                pending.contains(Signal::SIGUSR1),
                "expected SIGUSR1 pending"
            );
            assert!(
                !pending.contains(Signal::SIGALRM),
                "SIGALRM should NOT be pending — the timer should have delivered SIGUSR1 instead"
            );

            // Clean up the timer.
            handle.delete_timer();
        });
    }

    #[test]
    fn test_parse_shebang_basic() {
        use super::parse_shebang;

        // Basic interpreter only
        assert_eq!(
            parse_shebang(b"#!/bin/bash\necho hello\n"),
            Some(("/bin/bash", None))
        );

        // Interpreter with single argument
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env python3\nimport sys\n"),
            Some(("/usr/bin/env", Some("python3")))
        );

        // Leading spaces after #!
        assert_eq!(parse_shebang(b"#!  /bin/sh\n"), Some(("/bin/sh", None)));

        // Trailing spaces
        assert_eq!(parse_shebang(b"#!/bin/sh  \n"), Some(("/bin/sh", None)));

        // Argument with extra whitespace
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env  -S python3\n"),
            Some(("/usr/bin/env", Some("-S python3")))
        );

        // No newline (truncated line — still valid)
        assert_eq!(parse_shebang(b"#!/bin/bash"), Some(("/bin/bash", None)));

        // Not a shebang
        assert_eq!(parse_shebang(b"\x7fELF"), None);

        // Empty after #!
        assert_eq!(parse_shebang(b"#!\n"), None);

        // Too short
        assert_eq!(parse_shebang(b"#"), None);
        assert_eq!(parse_shebang(b""), None);

        // Tab separator
        assert_eq!(
            parse_shebang(b"#!/usr/bin/env\tpython3\n"),
            Some(("/usr/bin/env", Some("python3")))
        );
    }
}

#[cfg(test)]
mod fork_tests {
    extern crate std;

    use super::*;
    use alloc::vec;
    use litebox_broker_core::BrokerCoreLimits;
    use litebox_broker_host::in_process::InProcessBrokerChannel;
    use litebox_broker_protocol::message::{
        BrokerOperation, BrokerRequest, BrokerResponse, BrokerResult, ProcessRequest,
        ProcessResponse,
    };
    use litebox_broker_transport::{channel::LocalCallChannel, shared_memory::HeapSharedMemory};

    #[test]
    fn native_fork_retains_memory_manager() {
        use crate::syscalls::tests::{TestPlatform, test_platform};
        use litebox::platform::ThreadProvider;
        use litebox_common_linux::{MapFlags, ProtFlags};

        let platform = test_platform();
        TestPlatform::run_test_thread(|| {
            let (litebox, process_id, initial_thread) =
                crate::syscalls::test_broker::litebox(platform);
            let builder = crate::LinuxShimBuilder::new_with_litebox(platform, litebox, process_id);
            let memory = Arc::clone(&builder.memory_manager);
            let parent = builder.build();
            assert!(Arc::ptr_eq(&memory, &parent.0.mm));
            let task = parent.0.clone().new_test_task(initial_thread);
            let mapping = task
                .sys_mmap(
                    0,
                    2 * PAGE_SIZE,
                    ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                    MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS,
                    -1,
                    0,
                )
                .unwrap();
            mapping.write_at_offset::<TestPlatform>(0, 42).unwrap();
            let initial_break = mapping.as_usize() + 64;
            parent.0.mm.set_initial_brk(initial_break);
            // SAFETY: The requested break remains inside the exclusively owned first page.
            unsafe { parent.0.mm.brk(initial_break + 64) }
                .without_sysv()
                .unwrap();
            let mappings = parent.0.mm.mappings();
            drop(task);
            drop(parent);

            let (litebox, process_id, _initial_thread) =
                crate::syscalls::test_broker::litebox(platform);
            // SAFETY: The old task and shim are gone, no locks are held, and this test transfers
            // the manager to a single fresh shim using the same live platform.
            let builder = unsafe {
                crate::LinuxShimBuilder::new_for_native_fork(
                    platform,
                    litebox,
                    process_id,
                    Arc::clone(&memory),
                )
            };
            assert!(Arc::ptr_eq(&memory, &builder.memory_manager));
            let child = builder.build();
            assert!(Arc::ptr_eq(&memory, &child.0.mm));
            assert_eq!(child.0.mm.mappings(), mappings);
            assert_eq!(
                child.0.mm.program_break(),
                (initial_break, initial_break + 64)
            );
            assert_eq!(mapping.read_at_offset::<TestPlatform>(0), Some(42));
            child
                .memory_manager()
                .sys_mprotect(mapping, PAGE_SIZE, ProtFlags::PROT_READ)
                .unwrap();
            child
                .memory_manager()
                .sys_munmap(mapping, 2 * PAGE_SIZE)
                .without_sysv()
                .unwrap();
            assert_eq!(child.0.mm.mappings(), vec![]);
        });
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn fork_restore_rejects_another_sve_vector_length() {
        use litebox::arch::aarch64::vector::{SveVectorLength, VectorArea};
        use litebox::platform::{GuestVectorStateProvider as _, SystemInfoProvider as _};

        let task = crate::syscalls::tests::init_platform();
        let platform = task.global.platform;
        let runner_vl = platform.get_guest_sve_vl();
        let (blocked_signals, signal_actions, alternate_signal_stack) = task.signals.fork_state();
        for parent_vl in [None, SveVectorLength::new(16), SveVectorLength::new(32)] {
            if parent_vl == runner_vl {
                continue;
            }
            let startup = LinuxForkStartup {
                uid: 0,
                euid: 0,
                gid: 0,
                egid: 0,
                umask: 0o022,
                resource_limits: task.process().limits.get(),
                dumpable: true,
                no_new_privs: false,
                cpu_affinity: super::ALL_CPUS,
                comm: [0; litebox_common_linux::TASK_COMM_LEN],
                blocked_signals,
                signal_actions,
                alternate_signal_stack,
                registers: litebox_common_linux::PtRegs::default(),
                vector_state: VectorArea::initial(parent_vl),
                sve_vl_inherit: false,
                thread_pointer: 0,
                syscall_entry_point: platform.get_syscall_entry_point(),
                set_child_tid: 0,
                clear_child_tid: 0,
                initial_program_break: 0,
                program_break: 0,
                regions: Vec::new(),
            };
            let shim = crate::LinuxShim(task.global.clone());
            let thread = task
                .global
                .litebox
                .create_thread(task.broker_thread_id())
                .unwrap();
            assert!(
                matches!(
                    shim.restore_fork(startup, thread, |_, _| unreachable!()),
                    Err(crate::ForkRestoreError::SveVectorLengthMismatch)
                ),
                "parent {parent_vl:?}, runner {runner_vl:?}"
            );
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Stage {
        Channel,
        Fork,
        Identify,
        Encode,
        DropChannel,
        Resume,
        Start,
        Terminate,
        DropHandle,
    }

    struct State {
        unsupported: bool,
        failure: Option<Stage>,
        events: Vec<Stage>,
    }

    std::thread_local! {
        // Per-thread state keeps concurrently running tests from observing each other's events.
        static STATE: core::cell::RefCell<State> = const {
            core::cell::RefCell::new(State {
                unsupported: false,
                failure: None,
                events: Vec::new(),
            })
        };
    }

    fn reset_state(unsupported: bool, failure: Option<Stage>) {
        STATE.with_borrow_mut(|state| {
            *state = State {
                unsupported,
                failure,
                events: Vec::new(),
            };
        });
    }

    fn record(event: Stage) -> Result<(), ProcessError> {
        STATE.with_borrow_mut(|state| {
            state.events.push(event);
            if state.failure == Some(event) {
                Err(ProcessError::OutOfMemory)
            } else {
                Ok(())
            }
        })
    }

    struct MockPlatform;
    struct MockHandle;

    impl ProcessProvider for MockPlatform {
        type ProcessHandle = MockHandle;
        type ProcessError = ProcessError;

        unsafe fn fork_process() -> Result<ForkResult<MockHandle>, ForkError<ProcessError>> {
            record(Stage::Fork).map_err(ForkError::Failed)?;
            if STATE.with_borrow(|state| state.unsupported) {
                Err(ForkError::Unsupported)
            } else {
                Ok(ForkResult::Parent(MockHandle))
            }
        }

        unsafe fn prepare_fork_child() -> Result<(), ProcessError> {
            unreachable!("the mock does not create a child")
        }
    }

    impl ProcessHandle for MockHandle {
        type Error = ProcessError;

        fn process_id(&self) -> Result<u32, ProcessError> {
            record(Stage::Identify)?;
            Ok(123)
        }

        fn resume(&self) -> Result<(), ProcessError> {
            record(Stage::Resume)
        }

        fn terminate(&self) -> Result<(), ProcessError> {
            record(Stage::Terminate)
        }
    }

    impl Drop for MockHandle {
        fn drop(&mut self) {
            record(Stage::DropHandle).unwrap();
        }
    }

    struct StartChannel(InProcessBrokerChannel<HeapSharedMemory>);

    impl LocalCallChannel for StartChannel {
        type Error = <InProcessBrokerChannel<HeapSharedMemory> as LocalCallChannel>::Error;

        fn call(&self, request: BrokerRequest) -> Result<BrokerResponse, Self::Error> {
            if matches!(
                request.operation,
                BrokerOperation::Process(ProcessRequest::StartChildWithExistingRunner(_))
            ) {
                let result = if record(Stage::Start).is_ok() {
                    BrokerResult::Process(ProcessResponse::StartChildWithExistingRunner)
                } else {
                    BrokerResult::Error(litebox_broker_protocol::error::ErrorCode::PolicyDenied)
                };
                return Ok(BrokerResponse {
                    request_id: request.request_id,
                    result,
                });
            }
            self.0.call(request)
        }
    }

    struct MockRunner {
        channel: u32,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct MockChannel(u32);

    impl Drop for MockChannel {
        fn drop(&mut self) {
            record(Stage::DropChannel).unwrap();
        }
    }

    impl ForkRunner<MockPlatform> for MockRunner {
        type ControlChannel = MockChannel;

        fn create_control_channel(
            &self,
            _child: &litebox::process::PendingChild,
        ) -> Result<MockChannel, ForkError<ProcessError>> {
            // A runner that cannot create the control channel requests copy-based startup, if
            // available.
            record(Stage::Channel).map_err(|_| ForkError::Unsupported)?;
            Ok(MockChannel(self.channel))
        }

        fn encode_runner_descriptor(
            &self,
            process: &MockHandle,
            channel: &MockChannel,
        ) -> Result<Vec<u8>, ProcessError> {
            let process_id = process
                .process_id()
                .map_err(|_| ProcessError::ServiceFailed)?;
            record(Stage::Encode)?;
            assert_eq!(process_id, 123);
            assert_eq!(channel.0, self.channel);
            Ok(vec![1, 2, 3])
        }

        unsafe fn run_child(&self, _channel: MockChannel) -> ! {
            unreachable!("the mock does not create a child")
        }
    }

    fn launcher() -> ForkLauncher {
        // SAFETY: The mock platform never creates a child, so the bootstrap cannot run.
        unsafe { ForkLauncher::new::<MockPlatform>(MockRunner { channel: 456 }) }
    }

    pub(super) fn failing_launcher(unsupported: bool) -> ForkLauncher {
        reset_state(
            unsupported,
            if unsupported { None } else { Some(Stage::Fork) },
        );
        launcher()
    }

    struct NativeStartupRunner;

    impl StartRunner for NativeStartupRunner {
        unsafe fn start(
            &self,
            _child: &PendingChild,
            startup: &[u8],
        ) -> Result<(), ForkError<ProcessError>> {
            let native = crate::decode_native_fork_startup(startup).unwrap();
            assert_eq!(native.regions, vec![]);
            assert_eq!(native.initial_program_break, 0);
            assert_eq!(native.program_break, 0);
            // Copy-based state must never be mistaken for native startup.
            let mut copy_based = native;
            copy_based.program_break = PAGE_SIZE;
            assert!(matches!(
                crate::decode_native_fork_startup(&copy_based.encode().unwrap()),
                Err(crate::ForkRestoreError::InvalidStartup)
            ));
            assert!(matches!(
                crate::decode_native_fork_startup(b"not a startup"),
                Err(crate::ForkRestoreError::InvalidStartup)
            ));
            Ok(())
        }
    }

    pub(super) fn checking_native_launcher() -> ForkLauncher {
        ForkLauncher {
            runner: Box::new(NativeStartupRunner),
        }
    }

    fn check_start(
        unsupported: bool,
        failure: Option<Stage>,
        expected_events: &[Stage],
    ) -> Result<(), ForkError<ProcessError>> {
        reset_state(unsupported, failure);
        let platform = crate::syscalls::tests::test_platform();
        let limits = BrokerCoreLimits::new(
            crate::syscalls::test_broker::MAX_TEST_BROKER_REFERENCES,
            BrokerCoreLimits::DEFAULT.max_total_pipe_capacity,
        );
        let (litebox, _, initial_thread) =
            crate::syscalls::test_broker::litebox_with_channel(platform, limits, StartChannel);
        let child = litebox
            .allocate_child_process(AllocateChildRequest::new(ThreadId(initial_thread.id())))
            .unwrap();
        let launcher = launcher();
        // SAFETY: No native child is created and no guest threads or guest startup state exist.
        let result = unsafe { launcher.start(&child, b"startup") };
        STATE.with_borrow(|state| assert_eq!(state.events, expected_events));
        result
    }

    #[test]
    fn native_fork_starts_existing_runner_and_releases_handle() {
        check_start(
            false,
            None,
            &[
                Stage::Channel,
                Stage::Fork,
                Stage::Identify,
                Stage::Encode,
                Stage::DropChannel,
                Stage::Resume,
                Stage::Start,
                Stage::DropHandle,
            ],
        )
        .unwrap();
    }

    #[test]
    fn native_fork_unsupported_has_no_child_startup_side_effects() {
        assert!(matches!(
            check_start(
                true,
                None,
                &[Stage::Channel, Stage::Fork, Stage::DropChannel]
            ),
            Err(ForkError::Unsupported)
        ));
    }

    #[test]
    fn native_fork_unavailable_control_channel_requests_fallback_without_cloning() {
        assert!(matches!(
            check_start(false, Some(Stage::Channel), &[Stage::Channel]),
            Err(ForkError::Unsupported)
        ));
    }

    #[test]
    fn native_fork_failure_does_not_request_fallback() {
        assert!(matches!(
            check_start(
                false,
                Some(Stage::Fork),
                &[Stage::Channel, Stage::Fork, Stage::DropChannel]
            ),
            Err(ForkError::Failed(ProcessError::Unavailable))
        ));
    }

    #[test]
    fn native_fork_identity_failure_terminates_child() {
        assert!(matches!(
            check_start(
                false,
                Some(Stage::Identify),
                &[
                    Stage::Channel,
                    Stage::Fork,
                    Stage::Identify,
                    Stage::DropChannel,
                    Stage::Terminate,
                    Stage::DropHandle,
                ],
            ),
            Err(ForkError::Failed(ProcessError::ServiceFailed))
        ));
    }

    #[test]
    fn native_fork_descriptor_failure_terminates_child() {
        assert!(matches!(
            check_start(
                false,
                Some(Stage::Encode),
                &[
                    Stage::Channel,
                    Stage::Fork,
                    Stage::Identify,
                    Stage::Encode,
                    Stage::DropChannel,
                    Stage::Terminate,
                    Stage::DropHandle,
                ],
            ),
            Err(ForkError::Failed(ProcessError::OutOfMemory))
        ));
    }

    #[test]
    fn native_fork_resume_failure_terminates_child() {
        assert!(matches!(
            check_start(
                false,
                Some(Stage::Resume),
                &[
                    Stage::Channel,
                    Stage::Fork,
                    Stage::Identify,
                    Stage::Encode,
                    Stage::DropChannel,
                    Stage::Resume,
                    Stage::Terminate,
                    Stage::DropHandle,
                ],
            ),
            Err(ForkError::Failed(ProcessError::ServiceFailed))
        ));
    }

    #[test]
    fn native_fork_broker_start_failure_terminates_child() {
        assert!(matches!(
            check_start(
                false,
                Some(Stage::Start),
                &[
                    Stage::Channel,
                    Stage::Fork,
                    Stage::Identify,
                    Stage::Encode,
                    Stage::DropChannel,
                    Stage::Resume,
                    Stage::Start,
                    Stage::Terminate,
                    Stage::DropHandle,
                ],
            ),
            Err(ForkError::Failed(ProcessError::PolicyDenied))
        ));
    }
}
