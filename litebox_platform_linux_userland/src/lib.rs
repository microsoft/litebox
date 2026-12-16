// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A [LiteBox platform](../litebox/platform/index.html) for running LiteBox on userland Linux.
//!
//! The guest shares the host process's address space, so this platform does not isolate host
//! memory from the guest: guest code or fixed-address mappings can read or overwrite it.

#![cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )
))]

use litebox::mm::vmap::VmapManager;
use litebox::platform::page_mgmt::{FixedAddressBehavior, MemoryRegionPermissions};
use litebox::shim::ContinueOperation;
use litebox::utils::{ReinterpretSignedExt, ReinterpretUnsignedExt as _, TruncateExt};
use litebox_common_linux::{MRemapFlags, MapFlags, ProtFlags};
use litebox_platform::sync::{
    ImmediatelyWokenUp, RawMutex as RawMutexTrait, RawMutexProvider, UnblockedOrTimedOut,
    WaitWakerProvider,
};
use litebox_platform::time::{
    CpuTime, Instant as InstantTrait, SystemTime as SystemTimeTrait, TimeProvider,
};
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::time::Duration;

use zerocopy::{FromBytes, IntoBytes};

extern crate alloc;

#[cfg_attr(target_arch = "aarch64", path = "aarch64.rs")]
#[cfg_attr(target_arch = "x86_64", path = "x86_64.rs")]
#[cfg_attr(target_arch = "riscv64", path = "riscv64.rs")]
mod arch;
mod guest_threads;
mod page_mgmt;
pub mod process;
pub mod shared_objects;

#[cfg(target_arch = "aarch64")]
use arch::{
    Aarch64GateSignalResult, GateInterruption, assert_tls_block_placement,
    canonicalize_runtime_aarch64_gate_signal_context, fatal_aarch64_runtime_state,
    signal_handler_capture_guest_vector_state, signal_handler_set_interrupt,
    sync_instruction_stream,
};
#[cfg(target_arch = "riscv64")]
use arch::{
    GateInterruption, assert_tls_block_placement, copy_signal_context, exception_from_signal,
    signal_handler_exit_guest, sync_instruction_stream,
};
#[cfg(target_arch = "x86_64")]
use arch::{copy_signal_context, interrupt_callback_no_xsave, signal_handler_exit_guest};
use arch::{
    exception_callback, exception_entry, interrupt_callback, interrupt_entry,
    is_guest_thread_from_signal_context, prepare_guest_vector_state, replace_guest_thread_marker,
    run_thread_arch, set_guest_thread_marker, set_signal_return, switch_to_guest,
};

#[cfg(all(test, any(target_arch = "aarch64", target_arch = "riscv64")))]
const AT_FDCWD: usize = (litebox_common_linux::AT_FDCWD as isize).cast_unsigned();

/// The userland Linux platform.
///
/// This implements the main [`litebox::platform::Provider`] trait, i.e., implements all platform
/// traits.
pub struct LinuxUserland {
    /// If [`Self::initialize_boot_specific_kdf_support`] has been run, this is set to a value that
    /// is persistent across multiple process executions, however, it is ephemeral across true
    /// reboots.
    boot_id: std::sync::OnceLock<Vec<u8>>,
    /// Receives the host shared objects that the broker delivers, once the runner installs it.
    shared_objects: std::sync::OnceLock<shared_objects::SharedObjectChannel>,
    /// Reads the broker's clocks once the host clocks turn out to be unreadable, see
    /// [`Self::vdso_clock_needs_syscall`]. Installed by the runner.
    broker_clocks: std::sync::OnceLock<BrokerClockReader>,
    /// Whether the vDSO reads clocks through the `clock_gettime` system call, which the seccomp
    /// filter forbids, as when the host clock source has no vDSO support. Set on the first failed
    /// read rather than probed up front, so hosts with a usable vDSO pay nothing.
    vdso_clock_needs_syscall: AtomicBool,
    guest_threads: guest_threads::GuestThreads,
}

type BrokerClockReader = Box<dyn Fn() -> Option<(Duration, Duration)> + Send + Sync>;

/// Determines how an x86-64 guest accesses its thread-local storage.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestTlsMode {
    /// A Linux guest uses FS as its TLS base.
    Linux = 1,
    /// A Windows guest uses GS as its TEB base.
    Windows = 2,
}

#[cfg(target_arch = "x86_64")]
const GUEST_TLS_MODE_UNCONFIGURED: u8 = 0;

#[cfg(target_arch = "x86_64")]
#[unsafe(no_mangle)]
static GUEST_TLS_MODE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(GUEST_TLS_MODE_UNCONFIGURED);

impl core::fmt::Debug for LinuxUserland {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("LinuxUserland").finish_non_exhaustive()
    }
}

impl LinuxUserland {
    /// Create a new userland-Linux platform for use in `LiteBox`.
    pub fn new() -> &'static Self {
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        assert_tls_block_placement();

        register_exception_handlers();

        let platform = Self {
            boot_id: std::sync::OnceLock::new(),
            shared_objects: std::sync::OnceLock::new(),
            broker_clocks: std::sync::OnceLock::new(),
            vdso_clock_needs_syscall: AtomicBool::new(false),
            guest_threads: guest_threads::GuestThreads::default(),
        };
        Box::leak(Box::new(platform))
    }

    /// Creates a fresh platform around signal handlers inherited by a native process clone.
    ///
    /// # Safety
    ///
    /// The caller must be the sole thread in a process cloned from an initialized
    /// [`LinuxUserland`] runner. The child must not use or destroy the copied platform instance.
    pub unsafe fn new_after_process_clone() -> &'static Self {
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        assert_tls_block_placement();
        // Independently usable bootstrap: prepare_fork_child need not have run.
        // SAFETY: sole surviving clone thread; copied guest guards cannot resume.
        unsafe {
            arch::reset_after_fork();
        }

        Box::leak(Box::new(Self {
            boot_id: std::sync::OnceLock::new(),
            shared_objects: std::sync::OnceLock::new(),
            broker_clocks: std::sync::OnceLock::new(),
            vdso_clock_needs_syscall: AtomicBool::new(false),
            guest_threads: guest_threads::GuestThreads::default(),
        }))
    }

    /// Installs the socket over which the broker delivers host objects that this process must
    /// hold itself, such as memfds. See [`shared_objects`].
    ///
    /// # Panics
    ///
    /// Panics if a socket was already installed.
    pub fn set_shared_object_channel(&self, socket: std::os::fd::OwnedFd) {
        assert!(
            self.shared_objects
                .set(shared_objects::SharedObjectChannel::new(socket))
                .is_ok(),
            "shared-object channel already installed"
        );
    }

    /// Installs the reader of the broker's monotonic and wall-clock times, in that order, through
    /// which this platform reads time once the host clocks turn out to need a system call the
    /// seccomp filter forbids. It must be installed before the filter is enabled.
    ///
    /// # Panics
    ///
    /// Panics if a reader was already installed.
    pub fn set_broker_clock_reader(
        &self,
        reader: impl Fn() -> Option<(Duration, Duration)> + Send + Sync + 'static,
    ) {
        assert!(
            self.broker_clocks.set(Box::new(reader)).is_ok(),
            "broker clock reader already installed"
        );
    }

    /// Takes the descriptor that the broker delivered under `token`, waiting for it if it has
    /// not arrived yet. See [`shared_objects::SharedObjectChannel::take`].
    pub fn take_shared_object(&self, token: u64) -> std::io::Result<std::os::fd::OwnedFd> {
        self.shared_objects
            .get()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "no shared-object channel is installed",
                )
            })?
            .take(token)
    }

    /// Configures the process-wide guest TLS mode.
    ///
    /// # Panics
    ///
    /// Panics if a different mode has already been configured.
    #[cfg(target_arch = "x86_64")]
    pub fn set_guest_tls_mode(&self, mode: GuestTlsMode) {
        let mode = mode as u8;
        if let Err(configured_mode) = GUEST_TLS_MODE.compare_exchange(
            GUEST_TLS_MODE_UNCONFIGURED,
            mode,
            Ordering::Release,
            Ordering::Acquire,
        ) {
            assert_eq!(
                configured_mode, mode,
                "guest TLS mode is already configured"
            );
        }
    }

    #[cfg(target_arch = "x86_64")]
    fn guest_tls_mode() -> GuestTlsMode {
        match GUEST_TLS_MODE.load(Ordering::Relaxed) {
            mode if mode == GuestTlsMode::Linux as u8 => GuestTlsMode::Linux,
            mode if mode == GuestTlsMode::Windows as u8 => GuestTlsMode::Windows,
            GUEST_TLS_MODE_UNCONFIGURED => panic!("guest TLS mode is not configured"),
            _ => unreachable!("invalid guest TLS mode"),
        }
    }

    /// Initializes support for KDFs by using boot-specific uniqueness.
    ///
    /// NOTE: The boot-specific uniqueness is NOT secure against an adversary with code execution or
    /// file read permissions on the host file system, since other processes on the same system can
    /// also derive the exact same keys.
    ///
    /// # Panics
    ///
    /// Panics if some standard Linux kernel-provided files are not available/accessible.
    ///
    /// Panics if run more than once on the same platform instance.
    pub fn initialize_boot_specific_kdf_support(&self) {
        let parsed: Vec<u8> = std::fs::read("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim_ascii()
            .split(|&x| x == b'-')
            .flat_map(|chunk| {
                chunk
                    .chunks(2)
                    .map(|t| u8::from_str_radix(str::from_utf8(t).unwrap(), 16).unwrap())
            })
            .collect();
        assert_eq!(parsed.len(), 16);
        self.boot_id.set(parsed).unwrap();
    }

    #[allow(
        clippy::missing_panics_doc,
        reason = "the seccomp filter rules are hardcoded and not expected to fail"
    )]
    /// Installs the runner seccomp filter on the threads selected by `scope`.
    ///
    /// A confined runner cannot signal or inspect other processes, except to kill a clone of
    /// itself that its broker did not adopt, and every process it creates is a broker child.
    ///
    /// Broker transport exceptions are restricted to the supplied descriptors. If
    /// `native_fork_stream_fd` is given, the runner may natively clone itself, and the clone
    /// negotiates its broker association over a socket it places at that descriptor number. If
    /// `shared_object_fd` is given, the runner may receive the host shared objects the broker
    /// delivers over that socket (see [`Self::set_shared_object_channel`]).
    pub fn enable_seccomp_filter(
        positional_io_fds: &[std::os::fd::RawFd],
        shutdown_fds: &[std::os::fd::RawFd],
        scope: SeccompScope,
        native_fork_stream_fd: Option<std::os::fd::RawFd>,
        shared_object_fd: Option<std::os::fd::RawFd>,
    ) {
        Self::install_seccomp_filter(
            positional_io_fds,
            shutdown_fds,
            scope,
            native_fork_stream_fd,
            shared_object_fd,
            cfg!(debug_assertions),
        );
    }

    /// Installs the runner seccomp filter of a debug build if `debug`, or of a release build.
    ///
    /// The debug filter traps denied calls to log them. The trap kills the process if `SIGSYS` is
    /// blocked, which glibc does around its `tgkill` calls.
    fn install_seccomp_filter(
        positional_io_fds: &[std::os::fd::RawFd],
        shutdown_fds: &[std::os::fd::RawFd],
        scope: SeccompScope,
        native_fork_stream_fd: Option<std::os::fd::RawFd>,
        shared_object_fd: Option<std::os::fd::RawFd>,
        debug: bool,
    ) {
        use seccompiler::{
            BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition,
            SeccompFilter, SeccompRule,
        };
        /// The flags with which glibc's `pthread_create` clones threads.
        const PTHREAD_CLONE_FLAGS: i32 = libc::CLONE_VM
            | libc::CLONE_FS
            | libc::CLONE_FILES
            | libc::CLONE_SYSVSEM
            | libc::CLONE_SIGHAND
            | libc::CLONE_THREAD
            | libc::CLONE_SETTLS
            | libc::CLONE_PARENT_SETTID
            | libc::CLONE_CHILD_CLEARTID;

        let arg_eq = |index, value: u64| {
            SeccompCondition::new(index, SeccompCmpArgLen::Dword, SeccompCmpOp::Eq, value).unwrap()
        };
        let as_arg = |value: i32| {
            u64::from(u32::try_from(value).expect("syscall argument must be non-negative"))
        };
        // The calling thread, for calls that take a process or thread ID.
        let calling_thread = || vec![SeccompRule::new(vec![arg_eq(0, 0)]).unwrap()];
        let target_arch = if cfg!(target_arch = "x86_64") {
            seccompiler::TargetArch::x86_64
        } else if cfg!(target_arch = "riscv64") {
            seccompiler::TargetArch::riscv64
        } else {
            seccompiler::TargetArch::aarch64
        };

        let mut rules = vec![
            // Terminal and broker I/O
            (libc::SYS_read, vec![]),
            (libc::SYS_write, vec![]),
            // AArch64 and RV64 use the asm-generic syscall table, which has no
            // `poll`; glibc implements `poll(3)` there with `ppoll`.
            #[cfg(target_arch = "x86_64")]
            (libc::SYS_poll, vec![]),
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            (libc::SYS_ppoll, vec![]),
            // memory management
            (libc::SYS_mmap, vec![]),
            (libc::SYS_mprotect, vec![]),
            (libc::SYS_munmap, vec![]),
            (libc::SYS_mremap, vec![]),
            // signal
            (libc::SYS_rt_sigreturn, vec![]),
            (libc::SYS_sigaltstack, vec![]),
            // Other clocks include other processes' CPU-time clocks, which the kernel lets any
            // process measure.
            (
                libc::SYS_timer_create,
                vec![SeccompRule::new(vec![arg_eq(0, as_arg(libc::CLOCK_MONOTONIC))]).unwrap()],
            ),
            (libc::SYS_timer_settime, vec![]),
            (libc::SYS_timer_delete, vec![]),
            // Blocks signals, also to make faults fatal (see `terminate_on_host_signal`).
            (libc::SYS_rt_sigprocmask, vec![]),
            // thread management
            (libc::SYS_exit, vec![]),
            (libc::SYS_exit_group, vec![]),
            // Threads, created with the flags of glibc's `pthread_create`, are the only children
            // besides native fork clones (allowed below), which the broker adopts.
            (
                libc::SYS_clone,
                vec![SeccompRule::new(vec![arg_eq(0, as_arg(PTHREAD_CLONE_FLAGS))]).unwrap()],
            ),
            // The `ENOSYS` filter fails `clone3`, whose flags a filter cannot inspect, and libc
            // falls back to `clone`. Allowing it here lets that error take precedence.
            (libc::SYS_clone3, vec![]),
            // sync: only commands that don't name an owner thread. The PI commands look up the
            // owner whose ID is in the futex word, so they would reveal whether any thread exists.
            (
                libc::SYS_futex,
                [
                    libc::FUTEX_WAIT,
                    libc::FUTEX_WAKE,
                    libc::FUTEX_REQUEUE,
                    libc::FUTEX_CMP_REQUEUE,
                    libc::FUTEX_WAKE_OP,
                    libc::FUTEX_WAIT_BITSET,
                    libc::FUTEX_WAKE_BITSET,
                ]
                .into_iter()
                .map(|command| {
                    SeccompRule::new(vec![
                        SeccompCondition::new(
                            1,
                            SeccompCmpArgLen::Dword,
                            // The kernel's `FUTEX_CMD_MASK`.
                            SeccompCmpOp::MaskedEq(u64::from(
                                (!(libc::FUTEX_PRIVATE_FLAG | libc::FUTEX_CLOCK_REALTIME))
                                    .cast_unsigned(),
                            )),
                            as_arg(command),
                        )
                        .unwrap(),
                    ])
                    .unwrap()
                })
                .collect(),
            ),
            // misc
            (libc::SYS_getrandom, vec![]),
            // CPU-time accounting
            (libc::SYS_getrusage, vec![]),
            // required by std spawn
            (libc::SYS_rseq, vec![]),
            (libc::SYS_set_robust_list, vec![]),
            (libc::SYS_get_robust_list, calling_thread()),
            // The `ENOSYS` filter fails queries of other threads. That includes glibc's
            // `pthread_getattr_np`, which names the calling thread by its ID but tolerates
            // `ENOSYS`.
            (libc::SYS_sched_getaffinity, vec![]),
            (libc::SYS_gettid, vec![]),
            (libc::SYS_madvise, vec![]),
            // required by libc allocator
            (libc::SYS_brk, vec![]),
            (libc::SYS_getpid, vec![]),
            // Connected UnixStream I/O may use sendto/recvfrom rather than raw
            // read/write. Limit these rules to connected-socket calls that do
            // not name a peer address.
            (
                libc::SYS_sendto,
                vec![
                    SeccompRule::new(vec![
                        SeccompCondition::new(4, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0)
                            .unwrap(),
                        SeccompCondition::new(5, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0)
                            .unwrap(),
                    ])
                    .unwrap(),
                ],
            ),
            (
                libc::SYS_recvfrom,
                vec![
                    SeccompRule::new(vec![
                        SeccompCondition::new(4, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0)
                            .unwrap(),
                        SeccompCondition::new(5, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0)
                            .unwrap(),
                    ])
                    .unwrap(),
                ],
            ),
            (libc::SYS_close, vec![]),
        ];
        arch::add_seccomp_rules(&mut rules);
        if let Some(stream_fd) = native_fork_stream_fd {
            // The clone's descriptor-specific rules are confined to its control socket.
            let stream = as_arg(stream_fd);
            let socket_timeouts = [libc::SO_RCVTIMEO, libc::SO_SNDTIMEO]
                .into_iter()
                .map(|option| {
                    SeccompRule::new(vec![
                        arg_eq(0, stream),
                        arg_eq(1, as_arg(libc::SOL_SOCKET)),
                        arg_eq(2, as_arg(option)),
                    ])
                    .unwrap()
                })
                .collect::<Vec<_>>();

            rules.extend([
                // Parent: the clone, and cleanup of a clone the broker did not adopt.
                (
                    libc::SYS_clone,
                    vec![
                        SeccompRule::new(vec![arg_eq(
                            0,
                            as_arg(libc::CLONE_PARENT | libc::CLONE_PIDFD | libc::SIGCHLD),
                        )])
                        .unwrap(),
                    ],
                ),
                (
                    libc::SYS_pidfd_send_signal,
                    vec![
                        SeccompRule::new(vec![
                            arg_eq(1, as_arg(libc::SIGKILL)),
                            SeccompCondition::new(2, SeccompCmpArgLen::Qword, SeccompCmpOp::Eq, 0)
                                .unwrap(),
                            arg_eq(3, 0),
                        ])
                        .unwrap(),
                    ],
                ),
                // Child: descriptor cleanup, placing the control socket, and negotiation over it.
                (libc::SYS_close_range, vec![]),
                (
                    libc::SYS_recvmsg,
                    vec![SeccompRule::new(vec![arg_eq(0, stream)]).unwrap()],
                ),
                (libc::SYS_getsockopt, socket_timeouts.clone()),
                (libc::SYS_setsockopt, socket_timeouts),
                // Duplicates the process's own descriptors to the lowest free number at or above
                // `stream_fd`: the clone moves its socket there once the descriptors above the
                // standard streams are closed, and the transport duplicates the socket into its
                // shutdown handle.
                (
                    libc::SYS_fcntl,
                    vec![
                        SeccompRule::new(vec![
                            arg_eq(1, as_arg(libc::F_DUPFD_CLOEXEC)),
                            arg_eq(2, stream),
                        ])
                        .unwrap(),
                    ],
                ),
            ]);
        }
        if !positional_io_fds.is_empty() {
            // Broker shared memory uses positional descriptor I/O.
            let fd_rules = || {
                positional_io_fds
                    .iter()
                    .map(|fd| SeccompRule::new(vec![arg_eq(0, as_arg(*fd))]).unwrap())
                    .collect()
            };
            rules.push((libc::SYS_pread64, fd_rules()));
            rules.push((libc::SYS_pwrite64, fd_rules()));
        }
        if !shutdown_fds.is_empty() {
            // Association failure shuts down the control socket in both
            // directions to interrupt local and peer liveness waits.
            let shutdown_rules = shutdown_fds
                .iter()
                .map(|fd| {
                    SeccompRule::new(vec![
                        arg_eq(0, as_arg(*fd)),
                        arg_eq(1, as_arg(libc::SHUT_RDWR)),
                    ])
                    .unwrap()
                })
                .collect();
            rules.push((libc::SYS_shutdown, shutdown_rules));
        }
        if let Some(fd) = shared_object_fd {
            rules.push((
                libc::SYS_recvmsg,
                vec![SeccompRule::new(vec![arg_eq(0, as_arg(fd))]).unwrap()],
            ));
        }
        // A syscall may have rules from more than one source, such as `recvmsg` on both the
        // native fork socket and the shared-object socket; any of them allows it.
        let mut rule_map = std::collections::BTreeMap::<i64, Vec<SeccompRule>>::new();
        for (syscall, syscall_rules) in rules {
            match rule_map.entry(syscall) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(syscall_rules);
                }
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    // An empty rule list allows the syscall unconditionally.
                    if !entry.get().is_empty() && !syscall_rules.is_empty() {
                        entry.get_mut().extend(syscall_rules);
                    } else {
                        entry.get_mut().clear();
                    }
                }
            }
        }
        let filter = SeccompFilter::new(
            rule_map,
            // In debug builds, log violations instead of silently returning an error so that
            // it won't fail silently during development (which may be hard to debug).
            if debug {
                SeccompAction::Trap
            } else {
                SeccompAction::Errno(libc::EINVAL.cast_unsigned())
            },
            SeccompAction::Allow,
            target_arch,
        )
        .unwrap();
        // TODO: bpf program can be compiled offline
        let bpf_prog: BpfProgram = filter.try_into().unwrap();

        // A separate filter fails these calls with `ENOSYS`, which callers treat as the call
        // being unsupported. Across filters, an error takes precedence over allowing a call but
        // not over trapping it, so the main filter allows these calls. This filter is installed
        // first, as the main filter denies installing filters.
        let enosys_filter = SeccompFilter::new(
            std::collections::BTreeMap::from([
                (libc::SYS_clone3, vec![]),
                (
                    libc::SYS_sched_getaffinity,
                    vec![
                        SeccompRule::new(vec![
                            SeccompCondition::new(0, SeccompCmpArgLen::Dword, SeccompCmpOp::Ne, 0)
                                .unwrap(),
                        ])
                        .unwrap(),
                    ],
                ),
            ]),
            SeccompAction::Allow,
            SeccompAction::Errno(libc::ENOSYS.cast_unsigned()),
            target_arch,
        )
        .unwrap();
        let enosys_prog: BpfProgram = enosys_filter.try_into().unwrap();

        SECCOMP_FILTERED.store(true, Ordering::Relaxed);
        for prog in [&enosys_prog, &bpf_prog] {
            match scope {
                SeccompScope::CallingThread => seccompiler::apply_filter(prog),
                SeccompScope::AllThreads => seccompiler::apply_filter_all_threads(prog),
            }
            .unwrap();
        }
    }
}

/// Threads confined by [`LinuxUserland::enable_seccomp_filter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeccompScope {
    /// The calling thread and threads it creates afterward.
    CallingThread,
    /// All threads of the process including pre-existing ones.
    AllThreads,
}

impl litebox::platform::Provider for LinuxUserland {}

impl litebox::platform::SignalProvider for LinuxUserland {
    type Signal = litebox_common_linux::signal::Signal;

    fn take_pending_signals(&self, mut f: impl FnMut(Self::Signal)) {
        let sigs = take_pending_host_signals();
        for sig in sigs {
            f(sig);
        }
    }
}

/// Atomically takes the per-thread pending host signal bitmask.
fn take_pending_host_signals() -> litebox_common_linux::signal::SigSet {
    // Atomically swap the per-thread pending signals with zero.
    // Only the low 32 bits are used (covers traditional signals 1-31).
    let lo = arch::take_pending_host_signals_bits();
    litebox_common_linux::signal::SigSet::from_u64(u64::from(lo))
}

/// Runs a guest thread using the provided shim and the given initial context.
///
/// This will run until the thread terminates or returns.
///
/// # Safety
/// The context must be valid guest context.
pub unsafe fn run_thread<T>(shim: T, ctx: &mut litebox_common_linux::PtRegs)
where
    T: litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
{
    run_thread_inner(&shim, ctx, GuestVectorStateMode::Fresh);
}

impl LinuxUserland {
    /// Runs the initial guest on the calling thread, synchronizing shim teardown with native fork.
    ///
    /// # Safety
    /// The context must be valid guest context.
    pub unsafe fn run_initial_thread<T>(&self, shim: T, ctx: &mut litebox_common_linux::PtRegs)
    where
        T: litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
    {
        self.guest_threads.with_initial(shim, |shim| {
            run_thread_inner(shim, ctx, GuestVectorStateMode::Fresh);
        });
    }
}

/// Run a guest thread using a reference to the shim.
///
/// Unlike `run_thread`, this version takes a reference instead of ownership,
/// avoiding struct moves that could invalidate internal state.
///
/// # Safety
/// The context must be valid guest context.
pub unsafe fn run_thread_ref<T>(shim: &T, ctx: &mut litebox_common_linux::PtRegs)
where
    T: litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
{
    run_thread_inner(shim, ctx, GuestVectorStateMode::Fresh);
}

/// Re-enter a guest thread using a reference to the shim.
///
/// This version takes a reference instead of ownership, avoiding struct moves
/// that could invalidate internal state.
///
/// # Safety
/// The context must be valid guest context.
pub unsafe fn reenter_thread<T>(shim: &T, ctx: &mut litebox_common_linux::PtRegs)
where
    T: litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
{
    run_thread_inner(shim, ctx, GuestVectorStateMode::Resume);
}

enum GuestVectorStateMode {
    Fresh,
    Resume,
    Inherited(Box<litebox_common_linux::GuestVectorState>),
}

struct ThreadContext<'a> {
    shim: &'a dyn litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
    ctx: &'a mut litebox_common_linux::PtRegs,
}

fn run_thread_inner(
    shim: &dyn litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
    ctx: &mut litebox_common_linux::PtRegs,
    vector_state_mode: GuestVectorStateMode,
) {
    prepare_guest_vector_state(match &vector_state_mode {
        GuestVectorStateMode::Inherited(state) => Some(state.as_ref()),
        GuestVectorStateMode::Fresh | GuestVectorStateMode::Resume => None,
    });
    process::record_first_guest_entry_depth();
    let ctx_ptr = core::ptr::from_mut(ctx);
    let mut thread_ctx = ThreadContext { shim, ctx };
    let _guest_thread = GuestThreadMarker::enter();
    ThreadHandle::run_with_handle(|| {
        with_signal_alt_stack(|| unsafe {
            run_thread_arch(
                &mut thread_ctx,
                ctx_ptr,
                u8::from(matches!(vector_state_mode, GuestVectorStateMode::Resume)),
            );
        });
    });
}

/// Tracks the whole guest-thread lifetime and preserves nested-entry state.
struct GuestThreadMarker {
    previous: bool,
    _tp_registration: arch::Registration,
}

impl GuestThreadMarker {
    fn enter() -> Self {
        let registration = arch::Registration::enter();
        Self {
            previous: replace_guest_thread_marker(true),
            _tp_registration: registration,
        }
    }
}

impl Drop for GuestThreadMarker {
    fn drop(&mut self) {
        set_guest_thread_marker(self.previous);
    }
}

/// Non-guest threads (e.g., network workers, background tasks) should call this
/// function at the start of their execution so the kernel only delivers
/// `SIGALRM` / `SIGINT` to guest threads, which have the proper signal-handler
/// context to re-enter the shim.
fn guest_signal_set() -> libc::sigset_t {
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut set);
        libc::sigaddset(&raw mut set, libc::SIGALRM);
        libc::sigaddset(&raw mut set, libc::SIGINT);
        let interrupt_signal = INTERRUPT_SIGNAL_NUMBER.load(Ordering::Relaxed);
        if interrupt_signal != 0 {
            libc::sigaddset(&raw mut set, interrupt_signal);
        }
        set
    }
}

struct GuestSignalMaskGuard {
    previous: libc::sigset_t,
}

impl Drop for GuestSignalMaskGuard {
    fn drop(&mut self) {
        // SAFETY: `previous` was populated by `pthread_sigmask` for this
        // thread and remains valid for the lifetime of the guard.
        let result = unsafe {
            libc::pthread_sigmask(
                libc::SIG_SETMASK,
                &raw const self.previous,
                std::ptr::null_mut(),
            )
        };
        debug_assert_eq!(result, 0, "failed to restore the thread signal mask");
    }
}

/// Runs `f` while blocking signals reserved for delivery to guest threads.
///
/// Threads spawned by `f` inherit the blocked mask. The calling thread's
/// previous mask is restored when `f` returns or unwinds.
///
/// # Panics
///
/// Panics if the calling thread's signal mask cannot be changed.
pub fn with_guest_signals_blocked<T>(f: impl FnOnce() -> T) -> T {
    let set = guest_signal_set();
    let mut previous = unsafe { std::mem::zeroed() };
    // SAFETY: `set` and `previous` are valid signal sets owned by this thread.
    let result =
        unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, &raw mut previous) };
    assert_eq!(result, 0, "failed to block guest signals");
    let _guard = GuestSignalMaskGuard { previous };
    f()
}

/// Unblocks signals reserved for delivery to guest threads on the calling thread.
///
/// # Panics
///
/// Panics if the calling thread's signal mask cannot be changed.
pub fn unblock_guest_signals() {
    let set = guest_signal_set();
    // SAFETY: `set` is a valid signal set and the null third argument means
    // the previous mask is not requested.
    let result =
        unsafe { libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, std::ptr::null_mut()) };
    assert_eq!(result, 0, "failed to unblock guest signals");
}

/// Spawn a non-guest ("host") thread that automatically blocks guest interrupt
/// signals before running `f`.
///
/// Every background thread created by a runner (network workers, I/O helpers,
/// etc.) should use this function instead of [`std::thread::spawn`] to ensure
/// that `SIGALRM` and `SIGINT` are only delivered to guest threads.
///
/// # Example
///
/// ```ignore
/// let handle = litebox_platform_linux_userland::spawn_host_thread(move || {
///     // This thread will never receive SIGALRM or SIGINT.
///     do_background_work();
/// });
/// ```
pub fn spawn_host_thread<F, T>(f: F) -> std::thread::JoinHandle<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    with_guest_signals_blocked(|| std::thread::spawn(f))
}

fn thread_start(
    init_thread: Box<
        dyn litebox::shim::InitThread<ExecutionContext = litebox_common_linux::PtRegs>,
    >,
    mut ctx: litebox_common_linux::PtRegs,
    vector_state: Box<litebox_common_linux::GuestVectorState>,
    exit_guard: guest_threads::ThreadExitGuard,
) {
    exit_guard.with_shim(init_thread.init(), |shim| {
        run_thread_inner(
            shim.as_ref(),
            &mut ctx,
            GuestVectorStateMode::Inherited(vector_state),
        );
    });
    // TODO: have syscall_callback return if we need to terminate the process.
    // We should return this value to the caller so load_program can return it
    // to the user.
}

// A handle to a platform thread.
//
// A registered thread owns the interrupt sender that `interrupt` uses.
#[derive(Clone)]
pub struct ThreadHandle(std::sync::Arc<std::sync::Mutex<Option<InterruptSender>>>);

thread_local! {
    static CURRENT_THREAD: std::cell::RefCell<Option<ThreadHandle>> = const { std::cell::RefCell::new(None) };
}

/// Clears inherited guest-thread registration in the fork child, and hands the alternate signal
/// stack of the abandoned guest-thread call to the clone's next one.
///
/// # Panics
///
/// Panics if copied platform thread state is borrowed or poisoned.
///
/// # Safety
///
/// The caller must be the sole thread in a newly cloned process and must never return through the
/// copied guest-thread stack after calling this function.
pub unsafe fn reset_current_thread_after_process_clone() {
    // SAFETY: sole surviving clone thread; caller never resumes copied guards.
    unsafe {
        arch::reset_after_fork();
    }
    let current = CURRENT_THREAD.take();
    if let Some(current) = current {
        let sender = current
            .0
            .lock()
            .expect("thread handle mutex poisoned")
            .take();
        if let Some(sender) = sender {
            sender.abandon_in_process_clone();
        }
    }
    if let SignalAltStack::Active(record) = SIGNAL_ALT_STACK.get() {
        SIGNAL_ALT_STACK.set(SignalAltStack::Orphaned(record));
    }
    replace_guest_thread_marker(false);
}

impl ThreadHandle {
    /// Runs `f`, ensuring that [`ThreadHandle::current`] can be called within `f`.
    fn run_with_handle<R>(f: impl FnOnce() -> R) -> R {
        let sender = InterruptSender::for_current_thread();
        let handle = ThreadHandle(std::sync::Arc::new(std::sync::Mutex::new(sender)));
        CURRENT_THREAD.with_borrow_mut(|current| {
            assert!(
                current.is_none(),
                "nested with_thread_handle calls are not supported"
            );
            *current = Some(handle);
        });
        let _guard = litebox::utils::defer(|| {
            let current = CURRENT_THREAD.take().unwrap();
            *current.0.lock().unwrap() = None;
        });
        f()
    }

    /// Returns the current thread handle.
    fn current() -> Self {
        CURRENT_THREAD.with_borrow(|thread| {
            thread
                .clone()
                .expect("current_thread called outside of a LiteBox thread")
        })
    }

    /// Interrupts the thread, delivering a signal to it.
    fn interrupt(&self) {
        // Holding the registration lock keeps the thread from dropping its sender meanwhile.
        if let Some(sender) = self.0.lock().unwrap().as_ref() {
            sender.send();
        }
    }
}

/// Sends the interrupt signal to one thread of this process.
///
/// This is a POSIX timer that signals only the thread that created it, which the kernel checks is
/// in this process when creating it. Unlike with `tgkill`, sending names no thread by ID, which
/// the runner seccomp filter could not confine to this process.
///
/// Each sender holds one of the user's queued signals, counted against `RLIMIT_SIGPENDING`, for
/// as long as it lives, and creating one panics once they run out.
struct InterruptSender(TimerHandle);

impl InterruptSender {
    /// Creates a sender for the calling thread, or returns `None` without registered exception
    /// handlers, which leave no interrupt signal to send.
    fn for_current_thread() -> Option<Self> {
        let interrupt_signal = INTERRUPT_SIGNAL_NUMBER.load(Ordering::Relaxed);
        if interrupt_signal == 0 {
            return None;
        }
        // A raw clone does not update libc's cached pthread TID, so query the kernel directly.
        // SAFETY: gettid takes no arguments and always returns the calling thread's ID.
        let thread_id = unsafe { libc::syscall(libc::SYS_gettid) };
        // SAFETY: An all-zero `sigevent` is a valid value.
        let mut event: libc::sigevent = unsafe { core::mem::zeroed() };
        event.sigev_notify = libc::SIGEV_THREAD_ID;
        event.sigev_signo = interrupt_signal;
        event.sigev_notify_thread_id =
            libc::pid_t::try_from(thread_id).expect("kernel thread ID fits pid_t");
        let timer = TimerHandle::new(&mut event)
            .unwrap_or_else(|error| panic!("failed to create interrupt timer: {error}"));
        Some(Self(timer))
    }

    /// Sends the interrupt signal to the thread, coalescing with one still pending.
    fn send(&self) {
        // An absolute expiry in the past expires the timer at once. A zero expiry would disarm it.
        let expiry = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: libc::timespec {
                tv_sec: 0,
                tv_nsec: 1,
            },
        };
        // SAFETY: The timer is live, and `expiry` is valid for the call.
        let ret = unsafe {
            libc::timer_settime(
                self.0.0,
                libc::TIMER_ABSTIME,
                &raw const expiry,
                std::ptr::null_mut(),
            )
        };
        assert!(
            ret == 0,
            "failed to send interrupt: {}",
            std::io::Error::last_os_error()
        );
    }

    /// Discards the sender copied into a process clone without deleting its timer.
    ///
    /// POSIX timers are not inherited, and the clone may give a timer of its own the same ID.
    fn abandon_in_process_clone(self) {
        core::mem::forget(self);
    }
}

impl litebox::platform::ThreadProvider for LinuxUserland {
    type ExecutionContext = litebox_common_linux::PtRegs;
    type ThreadSpawnError = std::io::Error;
    type ThreadHandle = ThreadHandle;

    unsafe fn spawn_thread(
        &self,
        ctx: &litebox_common_linux::PtRegs,
        init_thread: Box<
            dyn litebox::shim::InitThread<ExecutionContext = litebox_common_linux::PtRegs>,
        >,
    ) -> Result<(), Self::ThreadSpawnError> {
        let ctx = ctx.clone();
        let vector_state =
            Box::new(litebox::platform::GuestVectorStateProvider::get_guest_vector_state(self));
        self.guest_threads
            .spawn(move |exit_guard| thread_start(init_thread, ctx, vector_state, exit_guard))
    }

    fn wait_for_thread_teardown(&self) {
        self.guest_threads.join_exiting();
    }

    fn current_thread(&self) -> Self::ThreadHandle {
        ThreadHandle::current()
    }

    fn interrupt_thread(&self, thread: &Self::ThreadHandle) {
        thread.interrupt();
    }

    fn rewind_syscall(&self, ctx: &mut litebox_common_linux::PtRegs) {
        arch::rewind_syscall(ctx);
    }

    #[cfg(debug_assertions)]
    fn run_test_thread<R>(f: impl FnOnce() -> R) -> R {
        // Sets `gsbase = fsbase` (x86_64) on the current thread
        // to mirror the TLS base used in guest context, so that test threads can use the
        // same TLS access code as guest threads.
        #[cfg(target_arch = "x86_64")]
        if GUEST_TLS_MODE.load(Ordering::Relaxed) == GuestTlsMode::Linux as u8 {
            unsafe {
                core::arch::asm!(
                    "rdfsbase {tmp}",
                    "wrgsbase {tmp}",
                    tmp = out(reg) _,
                    options(nostack, preserves_flags),
                );
            }
        }

        let _guest_thread = GuestThreadMarker::enter();

        ThreadHandle::run_with_handle(f)
    }
}

impl litebox::platform::TimerProvider for LinuxUserland {
    type TimerHandle = TimerHandle;
    type Signal = litebox_common_linux::signal::Signal;

    fn create_timer(
        &self,
        signal: Self::Signal,
    ) -> Result<Self::TimerHandle, litebox::platform::TimerCreationError> {
        // Create a POSIX per-process timer.  We always deliver via SIGALRM at
        // the kernel level (whose handler is already registered) and encode the
        // *desired* guest signal in `sigev_value.sival_int`.  The signal handler
        // reads `si_value` when `si_code == SI_TIMER` to determine which guest
        // signal to record.
        let mut sev: libc::sigevent = unsafe { core::mem::zeroed() };
        sev.sigev_notify = libc::SIGEV_SIGNAL;
        sev.sigev_signo = libc::SIGALRM;
        sev.sigev_value.sival_ptr = signal.as_i32() as *mut libc::c_void;

        let timer = TimerHandle::new(&mut sev);
        Ok(timer.unwrap_or_else(|error| panic!("timer_create failed: {error}")))
    }
}

/// A timer handle backed by POSIX `timer_create` / `timer_settime`.
///
/// Each handle owns an independent kernel timer, so multiple timers can
/// coexist without interfering with each other.
pub struct TimerHandle(libc::timer_t);

impl TimerHandle {
    /// Creates a disarmed `CLOCK_MONOTONIC` timer that notifies as `event` specifies.
    fn new(event: &mut libc::sigevent) -> std::io::Result<Self> {
        let mut timer_id: libc::timer_t = std::ptr::null_mut();
        // SAFETY: `event` and `timer_id` are valid for the call, which retains neither.
        let ret = unsafe { libc::timer_create(libc::CLOCK_MONOTONIC, event, &raw mut timer_id) };
        if ret == 0 {
            Ok(Self(timer_id))
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

// Safety: `timer_t` is an opaque kernel handle safe to send across threads.
unsafe impl Send for TimerHandle {}
unsafe impl Sync for TimerHandle {}

impl Drop for TimerHandle {
    fn drop(&mut self) {
        // Safety: we own the timer and it will not be used after drop.
        unsafe {
            libc::timer_delete(self.0);
        }
    }
}

impl litebox::platform::TimerHandle for TimerHandle {
    fn set_timer(&self, duration: core::time::Duration) {
        let its = libc::itimerspec {
            it_interval: libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            it_value: libc::timespec {
                tv_sec: duration.as_secs().cast_signed().trunc(),
                tv_nsec: duration.subsec_nanos().cast_signed().into(),
            },
        };
        // Safety: valid timer id and itimerspec.
        let ret = unsafe { libc::timer_settime(self.0, 0, &raw const its, std::ptr::null_mut()) };
        assert!(
            ret == 0,
            "timer_settime failed: {}",
            std::io::Error::last_os_error()
        );
    }
}

impl RawMutexProvider for LinuxUserland {
    type RawMutex = RawMutex;
}

impl WaitWakerProvider for LinuxUserland {
    fn update_waker(&self, waker: Option<core::task::Waker>) {
        let waker_ptr = waker.map_or(std::ptr::null_mut(), |w| Box::into_raw(Box::new(w)));
        let waker_ptr = arch::swap_wait_waker_addr(waker_ptr as usize) as *mut core::task::Waker;
        if !waker_ptr.is_null() {
            // SAFETY: old waker_ptr was created by Box::into_raw in a previous call to update_waker.
            unsafe { drop(Box::from_raw(waker_ptr)) };
        }
    }
}

pub struct RawMutex {
    // The `inner` is the value shown to the outside world as an underlying atomic.
    inner: AtomicU32,
}

impl RawMutex {
    const fn new() -> Self {
        Self {
            inner: AtomicU32::new(0),
        }
    }

    fn block_or_maybe_timeout(
        &self,
        val: u32,
        timeout: Option<Duration>,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        // We wait on the futex, with a timeout if needed
        match futex_timeout(
            &self.inner,
            FutexOperation::Wait,
            /* expected value */ val,
            timeout,
            /* ignored */ None,
        ) {
            Ok(0) | Err(syscalls::Errno::EINTR) => Ok(UnblockedOrTimedOut::Unblocked),
            Err(syscalls::Errno::EAGAIN) => Err(ImmediatelyWokenUp),
            Err(syscalls::Errno::ETIMEDOUT) => Ok(UnblockedOrTimedOut::TimedOut),
            Err(e) => {
                panic!("Unexpected errno={e} for FUTEX_WAIT")
            }
            _ => unreachable!(),
        }
    }
}

impl RawMutexTrait for RawMutex {
    const INIT: Self = Self::new();

    fn underlying_atomic(&self) -> &AtomicU32 {
        &self.inner
    }

    fn wake_many(&self, n: usize) -> usize {
        assert!(n > 0);
        let n: u32 = n.try_into().unwrap();

        futex_val2(
            &self.inner,
            FutexOperation::Wake,
            /* number to wake up */ n,
            /* val2: ignored */ 0,
            /* uaddr2: ignored */ None,
        )
        .expect("failed to wake up waiters")
    }

    fn block(&self, val: u32) -> Result<(), ImmediatelyWokenUp> {
        match self.block_or_maybe_timeout(val, None) {
            Ok(UnblockedOrTimedOut::Unblocked) => Ok(()),
            Ok(UnblockedOrTimedOut::TimedOut) => unreachable!(),
            Err(ImmediatelyWokenUp) => Err(ImmediatelyWokenUp),
        }
    }

    fn block_or_timeout(
        &self,
        val: u32,
        timeout: Duration,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        self.block_or_maybe_timeout(val, Some(timeout))
    }
}

impl LinuxUserland {
    /// Reads `clock`, either `CLOCK_MONOTONIC` or `CLOCK_REALTIME`, from the host or, once the
    /// host clocks turn out to need a forbidden system call, from the broker. See
    /// [`Self::vdso_clock_needs_syscall`].
    fn read_clock(&self, clock: libc::clockid_t) -> Duration {
        if !self.vdso_clock_needs_syscall.load(Ordering::Relaxed) {
            let mut t = core::mem::MaybeUninit::<libc::timespec>::uninit();
            // SAFETY: `t` is a valid output buffer, initialized when the call succeeds.
            if unsafe { libc::clock_gettime(clock, t.as_mut_ptr()) } == 0 {
                let t = unsafe { t.assume_init() };
                #[expect(clippy::useless_conversion)]
                return Duration::new(
                    t.tv_sec.reinterpret_as_unsigned().into(),
                    t.tv_nsec.reinterpret_as_unsigned().trunc(),
                );
            }
            self.vdso_clock_needs_syscall.store(true, Ordering::Relaxed);
        }
        let (monotonic, realtime) = self
            .broker_clocks
            .get()
            .and_then(|reader| reader())
            .expect("the host clocks are unreadable and the broker clock is unavailable");
        if clock == libc::CLOCK_MONOTONIC {
            monotonic
        } else {
            realtime
        }
    }
}

impl TimeProvider for LinuxUserland {
    type Instant = Instant;
    type SystemTime = SystemTime;

    fn now(&self) -> Self::Instant {
        Instant {
            inner: self.read_clock(libc::CLOCK_MONOTONIC),
        }
    }

    fn current_time(&self) -> Self::SystemTime {
        SystemTime {
            inner: self.read_clock(libc::CLOCK_REALTIME),
        }
    }

    fn thread_cpu_time(&self) -> Option<CpuTime> {
        host_cpu_time(libc::RUSAGE_THREAD)
    }

    fn process_cpu_time(&self) -> Option<CpuTime> {
        host_cpu_time(libc::RUSAGE_SELF)
    }
}

/// Returns the CPU time the host reports for `who`, a `getrusage` target.
fn host_cpu_time(who: libc::c_int) -> Option<CpuTime> {
    // SAFETY: A zeroed `rusage` is valid output storage for `getrusage`.
    let mut usage = unsafe { core::mem::zeroed::<libc::rusage>() };
    // SAFETY: `usage` is writable storage for one `rusage`.
    if unsafe { libc::getrusage(who, &raw mut usage) } != 0 {
        return None;
    }
    let duration = |time: libc::timeval| {
        Duration::from_secs(u64::try_from(time.tv_sec).ok()?)
            .checked_add(Duration::from_micros(u64::try_from(time.tv_usec).ok()?))
    };
    Some(CpuTime {
        user: duration(usage.ru_utime)?,
        system: duration(usage.ru_stime)?,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant {
    inner: Duration,
}

impl InstantTrait for Instant {
    fn checked_duration_since(&self, earlier: &Self) -> Option<Duration> {
        self.inner.checked_sub(earlier.inner)
    }
    fn checked_add(&self, duration: core::time::Duration) -> Option<Self> {
        Some(Self {
            inner: self.inner.checked_add(duration)?,
        })
    }
    fn saturating_add(&self, duration: Duration) -> Self {
        Self {
            inner: self.inner.saturating_add(duration),
        }
    }
}

pub struct SystemTime {
    inner: Duration,
}

impl SystemTimeTrait for SystemTime {
    const UNIX_EPOCH: Self = SystemTime {
        inner: Duration::ZERO,
    };

    fn duration_since(&self, earlier: &Self) -> Result<core::time::Duration, core::time::Duration> {
        self.inner
            .checked_sub(earlier.inner)
            .ok_or_else(|| earlier.inner.checked_sub(self.inner).unwrap())
    }
}

type UserMutPtr<T> = litebox::platform::common_providers::userspace_pointers::UserMutPtr<
    litebox::platform::common_providers::userspace_pointers::NoValidation,
    T,
>;
type UserConstPtr<T> = litebox::platform::common_providers::userspace_pointers::UserConstPtr<
    litebox::platform::common_providers::userspace_pointers::NoValidation,
    T,
>;
impl litebox::platform::RawPointerProvider for LinuxUserland {
    type RawConstPointer<T: FromBytes> = UserConstPtr<T>;
    type RawMutPointer<T: FromBytes + IntoBytes> = UserMutPtr<T>;
}

/// Operations currently supported by the safer variants of the Linux futex syscall
/// ([`futex_timeout`] and [`futex_val2`]).
#[repr(i32)]
enum FutexOperation {
    Wait = litebox_common_linux::FUTEX_WAIT,
    Wake = litebox_common_linux::FUTEX_WAKE,
}

/// Safer invocation of the Linux futex syscall, with the "timeout" variant of the arguments.
#[expect(clippy::similar_names, reason = "sec/nsec are as needed by libc")]
fn futex_timeout(
    uaddr: &AtomicU32,
    futex_op: FutexOperation,
    val: u32,
    timeout: Option<Duration>,
    uaddr2: Option<&AtomicU32>,
) -> Result<usize, syscalls::Errno> {
    let uaddr: *const AtomicU32 = std::ptr::from_ref(uaddr);
    let futex_op: i32 = futex_op as _;
    let timeout = timeout.map(|t| {
        const TEN_POWER_NINE: u128 = 1_000_000_000;
        let nanos: u128 = t.as_nanos();
        // Linux saturates a relative timeout anyway, so a longer one waits as long as it can.
        let tv_sec = nanos
            .checked_div(TEN_POWER_NINE)
            .unwrap()
            .try_into()
            .unwrap_or(i64::MAX);
        let tv_nsec = nanos
            .checked_rem(TEN_POWER_NINE)
            .unwrap()
            .try_into()
            .unwrap();
        litebox_common_linux::Timespec { tv_sec, tv_nsec }
    });
    let uaddr2: *const AtomicU32 = uaddr2.map_or(std::ptr::null(), |u| u);
    unsafe {
        syscalls::syscall6(
            syscalls::Sysno::futex,
            uaddr as usize,
            usize::try_from(futex_op).unwrap(),
            val as usize,
            if let Some(t) = timeout.as_ref() {
                core::ptr::from_ref(t) as usize
            } else {
                0 // No timeout
            },
            uaddr2 as usize,
            // argument `val3` is ignored for this futex operation;
            0,
        )
    }
}

/// Safer invocation of the Linux futex syscall, with the "val2" variant of the arguments.
fn futex_val2(
    uaddr: &AtomicU32,
    futex_op: FutexOperation,
    val: u32,
    val2: u32,
    uaddr2: Option<&AtomicU32>,
) -> Result<usize, syscalls::Errno> {
    let uaddr: *const AtomicU32 = std::ptr::from_ref(uaddr);
    let futex_op: i32 = futex_op as _;
    let uaddr2: *const AtomicU32 = uaddr2.map_or(std::ptr::null(), |u| u);
    unsafe {
        syscalls::syscall6(
            syscalls::Sysno::futex,
            uaddr as usize,
            usize::try_from(futex_op).unwrap(),
            val as usize,
            val2 as usize,
            uaddr2 as usize,
            // argument `val3` is ignored for this futex operation;
            0,
        )
    }
}

/// Whether `pc` is inside a sequence switching this thread to guest state.
///
/// From the store that sets `in_guest` to the final branch into the guest,
/// neither the host's nor the guest's register state is self-consistent, so a
/// signal arriving there must not be attributed to the guest; each caller
/// decides what to do instead.
///
/// AArch64 has two such sequences to x86-64's one, in separate functions, so
/// this is a union of two ranges: one span would depend on link order.
fn in_switch_to_guest(pc: usize) -> bool {
    arch::in_switch_to_guest(pc)
}

/// Whether `ip` is inside `syscall_callback`'s prologue, i.e. before the guest
/// has been fully accounted for but after control has left the guest.
///
/// This is `interrupt_signal_handler` case 1. Getting the bound wrong is not a
/// benign off-by-one: an `ip` past the bound but still before `in_guest` is
/// cleared falls through to case 4, where `copy_signal_context`
/// overwrites the guest `PtRegs` with *host* state — a runtime pc, the gate
/// frame's shifted sp, and `syscallno = NO_SYSCALL` — silently dropping the
/// in-flight guest syscall.
fn in_syscall_callback_prologue(ip: usize) -> bool {
    arch::in_syscall_callback_prologue(ip)
}

unsafe extern "C-unwind" fn init_handler(thread_ctx: &mut ThreadContext) {
    thread_ctx.call_shim(|shim, ctx| shim.init(ctx));
}

unsafe extern "C-unwind" fn reenter_handler(thread_ctx: &mut ThreadContext) {
    thread_ctx.call_shim(|shim, ctx| shim.reenter(ctx));
}

/// Handles Linux syscalls and dispatches them to LiteBox implementations.
///
/// Returns only if the guest thread is exiting. Otherwise, resumes the guest
/// without returning.
///
/// # Safety
///
/// - The `ctx` pointer must be valid pointer to a `litebox_common_linux::PtRegs` structure.
/// - If any syscall argument is a pointer, it must be valid.
///
/// # Panics
///
/// Unsupported syscalls or arguments would trigger a panic for development
/// purposes.
#[allow(clippy::cast_sign_loss)]
unsafe extern "C-unwind" fn syscall_handler(thread_ctx: &mut ThreadContext) {
    thread_ctx.call_shim(|shim, ctx| shim.syscall(ctx));
}

/// Handles a host exception signal raised by guest code, which `exception_signal_handler`
/// forwards with the host `signal` number and, on x86-64, the hardware trap number and error
/// code, or, on RV64, the exception code recovered from the signal.
extern "C-unwind" fn exception_handler(
    thread_ctx: &mut ThreadContext,
    trapno: usize,
    error: usize,
    cr2: usize,
    signal: usize,
) {
    let signal = i32::try_from(signal).unwrap_or(0);
    let bus_error = signal == libc::SIGBUS;
    #[cfg(target_arch = "x86_64")]
    let info = litebox::shim::ExceptionInfo {
        exception: litebox::shim::Exception(trapno.try_into().unwrap()),
        error_code: error.try_into().unwrap(),
        cr2,
        kernel_mode: false,
        bus_error,
    };
    // On AArch64 the hardware trap number and error code are not visible to
    // userspace, so the exception class is recovered from the signal.
    #[cfg(target_arch = "aarch64")]
    let info = {
        let _ = (trapno, error);
        let exception = match signal {
            libc::SIGILL => litebox::shim::Exception::INSTRUCTION_ABORT_LOWER_EL,
            libc::SIGTRAP => litebox::shim::Exception::BRK64,
            // Everything else reaching this handler -- SIGSEGV, SIGBUS and
            // SIGFPE -- is reported as a data abort. SIGFPE does have a class
            // of its own, 0x2c, but the shim cannot deliver SIGFPE yet; see
            // its `handle_exception_request`.
            _ => litebox::shim::Exception::DATA_ABORT_LOWER_EL,
        };
        litebox::shim::ExceptionInfo {
            exception,
            fault_address: cr2,
            // The real ESR_EL1 is not exposed to userspace — the arm64 signal
            // frame carries no syndrome register — so synthesize one holding
            // just the exception class in bits 31:26. The instruction-specific
            // syndrome (ISS) bits 24:0 are unavoidably zero.
            esr: u64::from(exception.0) << 26,
            kernel_mode: false,
            bus_error,
        }
    };
    // On RV64 `exception_signal_handler` recovers the `scause` exception code
    // from the signal; see `arch::exception_from_signal`. A misaligned access
    // the kernel does not emulate, such as an AMO, also raises SIGBUS, but it
    // is not a bus error: its memory could service it.
    #[cfg(target_arch = "riscv64")]
    let info = {
        use litebox::shim::Exception;
        let _ = error;
        let exception = Exception(trapno);
        let misaligned = matches!(
            exception,
            Exception::LOAD_ADDRESS_MISALIGNED | Exception::STORE_ADDRESS_MISALIGNED
        );
        litebox::shim::ExceptionInfo {
            exception,
            fault_address: cr2,
            kernel_mode: false,
            bus_error: bus_error && !misaligned,
        }
    };
    thread_ctx.call_shim(|shim, ctx| shim.exception(ctx, &info));
}

extern "C-unwind" fn interrupt_handler(thread_ctx: &mut ThreadContext) {
    thread_ctx.call_shim(|shim, ctx| shim.interrupt(ctx));
}

/// Calls `f` in order to call into a shim entrypoint.
impl ThreadContext<'_> {
    fn call_shim(
        &mut self,
        f: impl FnOnce(
            &dyn litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
            &mut litebox_common_linux::PtRegs,
        ) -> ContinueOperation,
    ) {
        // Clear the interrupt flag before calling the shim, since we've handled it
        // now (by calling into the shim), and it might be set again by the shim
        // before returning.
        arch::clear_interrupt();
        let op = f(self.shim, self.ctx);
        match op {
            ContinueOperation::Resume => unsafe { switch_to_guest(self.ctx) },
            ContinueOperation::Terminate => {}
        }
    }
}

impl litebox::platform::SystemInfoProvider for LinuxUserland {
    fn get_syscall_entry_point(&self) -> usize {
        arch::syscall_entry_point()
    }

    fn get_vdso_address(&self) -> Option<usize> {
        // Enabling VDSO on x86 causes glibc to not set a restorer in signal
        // handlers, which we do not currently support. Disable VDSO for
        // now.
        //
        // TODO: implement VDSO in the shim, don't try to pass through the
        // platform VDSO.
        None
    }

    #[cfg(target_arch = "aarch64")]
    fn guest_thread_pointer_offset(&self) -> Option<usize> {
        arch::tp::guest_thread_pointer_offset()
    }
}

thread_local! {
    // Use `ManuallyDrop` for more efficient TLS accesses, since this is always
    // dropped manually before the thread exits.
    static PLATFORM_TLS: Cell<*mut ()> = const { Cell::new(core::ptr::null_mut()) };
}

/// LinuxUserland platform's thread-local storage implementation.
unsafe impl litebox::platform::ThreadLocalStorageProvider for LinuxUserland {
    fn get_thread_local_storage() -> *mut () {
        PLATFORM_TLS.get()
    }

    unsafe fn replace_thread_local_storage(value: *mut ()) -> *mut () {
        PLATFORM_TLS.replace(value)
    }
}

static mut NEXT_SA: [libc::sigaction; 64] = unsafe { core::mem::zeroed() };
static INTERRUPT_SIGNAL_NUMBER: AtomicI32 = AtomicI32::new(0);
/// Whether [`LinuxUserland::enable_seccomp_filter`] confined this process, after which a chained
/// handler may be unable to change a signal's disposition.
static SECCOMP_FILTERED: AtomicBool = AtomicBool::new(false);

fn register_exception_handlers() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        fn sigaction(sig: i32, sa: Option<&libc::sigaction>, old_sa: &mut libc::sigaction) {
            unsafe {
                let r = libc::sigaction(
                    sig,
                    sa.map_or(std::ptr::null(), |sa| &raw const *sa),
                    &raw mut *old_sa,
                );
                assert!(
                    r >= 0,
                    "failed to query existing signal handler for signal {}: {}",
                    sig,
                    std::io::Error::last_os_error()
                );
            }
        }

        let interrupt_signal = {
            // Find an RT signal number for interrupt handling.
            let sig = (libc::SIGRTMIN()..=libc::SIGRTMAX())
                .find(|&i| {
                    let mut old_sa = unsafe { core::mem::zeroed() };
                    sigaction(i, None, &mut old_sa);
                    old_sa.sa_sigaction == libc::SIG_DFL
                })
                .expect("no available real-time signal for interrupt handling");

            let mut sa: libc::sigaction = unsafe { core::mem::zeroed() };
            sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
            sa.sa_sigaction = interrupt_entry as *const () as usize;
            let mut old_sa = unsafe { core::mem::zeroed() };
            sigaction(sig, Some(&sa), &mut old_sa);
            assert_eq!(
                old_sa.sa_sigaction,
                libc::SIG_DFL,
                "signal {sig} handler already installed",
            );
            INTERRUPT_SIGNAL_NUMBER.store(sig, Ordering::Relaxed);
            sig
        };

        let exception_signals = &[
            libc::SIGSEGV,
            libc::SIGBUS,
            libc::SIGFPE,
            libc::SIGILL,
            libc::SIGTRAP,
            // We'd like to log forbidden syscalls in debug mode
            #[cfg(debug_assertions)]
            libc::SIGSYS,
        ];
        for &sig in exception_signals {
            unsafe {
                let mut sa: libc::sigaction = core::mem::zeroed();
                // Keep signal frames off gate scratch storage below guest SP.
                sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
                // `SA_NODEFER`: the gate classifier, and on RV64 the exception
                // classifier, probe memory around a guest PC that may be
                // unmapped, and reaching the exception-table fixup for such a
                // probe needs this handler to be re-entrant.
                // Without it the kernel force-kills on the nested fault, so a
                // guest jumping to a bad pointer would take the host with it.
                // Nothing on the x86-64 path probes guest memory, so leaving
                // the flag off there keeps the kernel's recursion backstop.
                #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
                {
                    sa.sa_flags |= libc::SA_NODEFER;
                }
                sa.sa_sigaction = exception_entry as *const () as usize;
                // Block the interrupt signal while handling exceptions to avoid
                // saving the exception signal handler state as guest state.
                libc::sigaddset(&raw mut sa.sa_mask, interrupt_signal);
                // Note: the handler could start running before this call even
                // returns, so pass `&mut NEXT_SA` directly.
                sigaction(
                    sig,
                    Some(&sa),
                    &mut NEXT_SA[sig.reinterpret_as_unsigned() as usize],
                );
            }
        }

        // Note that non-guest threads should block these signals, so it always fires on a guest thread.
        let traditional_signals = &[libc::SIGINT, libc::SIGALRM];
        for &sig in traditional_signals {
            unsafe {
                let mut sa: libc::sigaction = core::mem::zeroed();
                sa.sa_flags = libc::SA_SIGINFO | libc::SA_ONSTACK;
                sa.sa_sigaction = interrupt_entry as *const () as usize;
                // Block the interrupt signal while handling signals
                libc::sigaddset(&raw mut sa.sa_mask, interrupt_signal);
                let mut old_sa = core::mem::zeroed();
                sigaction(sig, Some(&sa), &mut old_sa);
                // Launchers may hand down `SIG_IGN` (e.g., to background jobs). Replacing it is
                // fine because the guest's own disposition decides whether to ignore the signal.
                assert!(
                    old_sa.sa_sigaction == libc::SIG_DFL || old_sa.sa_sigaction == libc::SIG_IGN,
                    "signal {sig} handler already installed",
                );
            }
        }
    });
}

/// An anonymous read-write stack mapping with an inaccessible guard below it, which overflows of
/// the stack fault on. Dropping it unmaps the whole mapping.
struct GuardedStack(GuardedStackParts);

/// The mapping a [`GuardedStack`] owns, without ownership.
#[derive(Clone, Copy)]
struct GuardedStackParts {
    mapping: core::ptr::NonNull<libc::c_void>,
    guard_size: usize,
    size: usize,
}

impl GuardedStack {
    /// Maps `size` usable bytes above a `guard_size`-byte guard, both multiples of the page size.
    fn map(guard_size: usize, size: usize) -> std::io::Result<Self> {
        // SAFETY: An anonymous private mapping at a kernel-chosen address affects no existing
        // memory.
        let mapping = unsafe {
            libc::mmap(
                core::ptr::null_mut(),
                guard_size + size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if mapping == libc::MAP_FAILED {
            return Err(std::io::Error::last_os_error());
        }
        let Some(mapping) = core::ptr::NonNull::new(mapping) else {
            return Err(std::io::Error::other("mmap returned a null stack"));
        };
        let stack = Self(GuardedStackParts {
            mapping,
            guard_size,
            size,
        });
        // SAFETY: The guard lies within the mapping this function just created.
        if unsafe { libc::mprotect(mapping.as_ptr(), guard_size, libc::PROT_NONE) } < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(stack)
    }

    /// Takes ownership of the mapping `parts` describes.
    ///
    /// # Safety
    ///
    /// `parts` must describe a mapping a [`GuardedStack`] created, which nothing else owns.
    unsafe fn from_parts(parts: GuardedStackParts) -> Self {
        Self(parts)
    }

    /// Describes the mapping, without giving up ownership.
    fn parts(&self) -> GuardedStackParts {
        self.0
    }

    /// Lowest usable address, just above the guard.
    fn bottom(&self) -> *mut libc::c_void {
        self.0.mapping.as_ptr().wrapping_byte_add(self.0.guard_size)
    }

    /// Usable size, above the guard.
    fn size(&self) -> usize {
        self.0.size
    }
}

impl Drop for GuardedStack {
    fn drop(&mut self) {
        let GuardedStackParts {
            mapping,
            guard_size,
            size,
        } = self.0;
        // SAFETY: This value exclusively owns the mapping, which nothing runs on once it drops.
        let result = unsafe { libc::munmap(mapping.as_ptr(), guard_size + size) };
        assert_eq!(
            result,
            0,
            "failed to free memory for alternate signal stack: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// A [`with_signal_alt_stack`] call's alternate signal stack, and the stack it restores.
#[derive(Clone, Copy)]
struct SignalAltStackRecord {
    stack: GuardedStackParts,
    previous: libc::stack_t,
}

/// This thread's [`with_signal_alt_stack`] state.
#[derive(Clone, Copy, Default)]
enum SignalAltStack {
    #[default]
    None,
    /// Owned by a running [`with_signal_alt_stack`] call.
    Active(SignalAltStackRecord),
    /// Owned by a call whose frames a process clone abandoned, for the clone's next call to adopt.
    Orphaned(SignalAltStackRecord),
}

thread_local! {
    static SIGNAL_ALT_STACK: Cell<SignalAltStack> = const { Cell::new(SignalAltStack::None) };
}

/// Runs `f` with an alternate signal stack set up.
///
/// In a process clone, this adopts the stack the cloned thread had, so a fork chain keeps one.
fn with_signal_alt_stack<R>(f: impl FnOnce() -> R) -> R {
    let (stack, previous) = match SIGNAL_ALT_STACK.take() {
        SignalAltStack::None => {
            let stack = GuardedStack::map(0x1000, libc::SIGSTKSZ * 2).unwrap_or_else(|error| {
                panic!("failed to allocate memory for alternate signal stack: {error}")
            });
            let alt_stack = libc::stack_t {
                ss_sp: stack.bottom(),
                ss_flags: 0,
                ss_size: stack.size(),
            };
            let mut oss = libc::stack_t {
                ss_sp: std::ptr::null_mut(),
                ss_flags: 0,
                ss_size: 0,
            };
            // SAFETY: `alt_stack` describes the usable part of `stack`, which this call owns and
            // keeps mapped until it restores `oss`, and `oss` is writable.
            let r = unsafe { libc::sigaltstack(&raw const alt_stack, &raw mut oss) };
            assert!(
                r >= 0,
                "failed to set up alternate signal stack: {}",
                std::io::Error::last_os_error(),
            );
            (stack, oss)
        }
        // A process clone inherits its thread's alternate signal stack setting, so the adopted
        // stack is still installed. Restore what the call that mapped it replaced.
        SignalAltStack::Orphaned(record) => {
            // SAFETY: Only `reset_current_thread_after_process_clone` orphans a record, once the
            // call that owned its stack is abandoned, and taking it leaves this call the only owner.
            let stack = unsafe { GuardedStack::from_parts(record.stack) };
            (stack, record.previous)
        }
        SignalAltStack::Active(_) => panic!("nested with_signal_alt_stack calls are not supported"),
    };
    SIGNAL_ALT_STACK.set(SignalAltStack::Active(SignalAltStackRecord {
        stack: stack.parts(),
        previous,
    }));
    let _restore_guard = litebox::utils::defer(|| {
        SIGNAL_ALT_STACK.set(SignalAltStack::None);
        // SAFETY: `previous` is the setting `stack` replaced, and `stack` stays mapped until
        // after this guard drops.
        let r = unsafe { libc::sigaltstack(&raw const previous, std::ptr::null_mut()) };
        assert!(
            r >= 0,
            "failed to restore original signal stack: {}",
            std::io::Error::last_os_error()
        );
    });
    f()
}

fn is_synchronous_memory_fault(signum: libc::c_int, code: libc::c_int) -> bool {
    match signum {
        // SEGV_MTEAERR (8) is asynchronous; the other currently defined
        // positive Linux SIGSEGV codes identify the faulting instruction.
        libc::SIGSEGV => (1..=7).contains(&code) || code == 9,
        // BUS_MCEERR_AO (5) is explicitly asynchronous.
        libc::SIGBUS => (1..=libc::BUS_MCEERR_AR).contains(&code),
        _ => false,
    }
}

#[cfg(target_arch = "aarch64")]
fn gate_interruption(signum: libc::c_int, code: libc::c_int) -> GateInterruption {
    if is_synchronous_memory_fault(signum, code) {
        GateInterruption::Synchronous
    } else if signum == libc::SIGTRAP && code == libc::TRAP_BRKPT {
        GateInterruption::Breakpoint
    } else {
        GateInterruption::Asynchronous
    }
}

#[cfg(target_arch = "riscv64")]
fn gate_interruption(signum: libc::c_int, code: libc::c_int) -> GateInterruption {
    if is_synchronous_memory_fault(signum, code) {
        GateInterruption::Synchronous
    } else {
        GateInterruption::Asynchronous
    }
}

/// Updates guest registers; returns true when the gate consumes the signal.
#[cfg(target_arch = "aarch64")]
fn update_aarch64_guest_signal_context(
    context: &libc::ucontext_t,
    regs: &mut litebox_common_linux::PtRegs,
    interruption: GateInterruption,
) -> bool {
    let (result, interrupted) =
        canonicalize_runtime_aarch64_gate_signal_context(context, regs, interruption);
    match result {
        Aarch64GateSignalResult::NotGate => *regs = interrupted,
        Aarch64GateSignalResult::Canonicalized(canonical) => *regs = canonical,
        Aarch64GateSignalResult::ResumeGuest(canonical) => {
            *regs = canonical;
            return true;
        }
        Aarch64GateSignalResult::PreserveSavedContext => {
            // Saved registers are authoritative, but the outbound stub leaves a stale syscall number.
            regs.syscallno = litebox_common_linux::arch::NO_SYSCALL;
        }
        Aarch64GateSignalResult::InvalidRuntimeState => fatal_aarch64_runtime_state(),
    }
    false
}

/// Returns the exception-table fixup for a synchronous memory fault at `pc`, if any.
///
/// Signals sent by a process, and asynchronous faults, never take a fixup: their PC is wherever
/// the thread happened to be, so a fixup would fail an access that did not fault and consume the
/// signal.
fn signal_exception_fixup(signum: libc::c_int, code: libc::c_int, pc: usize) -> Option<usize> {
    // x86-64 reports a general-protection fault, such as an access to a non-canonical address,
    // as SIGSEGV with `SI_KERNEL`, which only the kernel can send to another process.
    let general_protection_fault =
        cfg!(target_arch = "x86_64") && signum == libc::SIGSEGV && code == libc::SI_KERNEL;
    (is_synchronous_memory_fault(signum, code) || general_protection_fault)
        .then(|| litebox::mm::exception_table::search_exception_tables(pc))
        .flatten()
}

/// Signal handler for hardware exceptions (SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGTRAP).
unsafe fn exception_signal_handler(
    signum: libc::c_int,
    info: &mut libc::siginfo_t,
    context: &mut libc::ucontext_t,
    #[cfg(target_arch = "aarch64")] entry: arch::tp::SignalEntry,
) {
    #[cfg(target_arch = "aarch64")]
    let faulting_pc: usize = context.uc_mcontext.pc.trunc();
    #[cfg(target_arch = "x86_64")]
    let faulting_pc: usize = context.uc_mcontext.gregs[libc::REG_RIP as usize]
        .reinterpret_as_unsigned()
        .trunc();
    #[cfg(target_arch = "riscv64")]
    let faulting_pc: usize = context.uc_mcontext.__gregs[libc::REG_PC].trunc();

    // Staging can raise SIGSEGV/SIGBUS with `in_guest` set; fix up before checking it.
    #[cfg(target_arch = "aarch64")]
    if let Some(fixup_addr) = signal_exception_fixup(signum, info.si_code, faulting_pc) {
        // The staging-store assembly fixup clears `in_guest` on resumption.
        context.uc_mcontext.pc = fixup_addr as u64;
        return;
    }

    #[cfg(target_arch = "aarch64")]
    {
        if arch::tp::SignalEntry::in_exception_prologue(faulting_pc) {
            if is_synchronous_memory_fault(signum, info.si_code) {
                fatal_aarch64_runtime_state();
            }
            // User-generated exception signals still belong to the host
            // disposition. Do not copy a wrapper/prologue PC/SP into guest state.
            if info.si_code <= 0 {
                return unsafe { next_signal_handler(signum, info, context) };
            }
            signal_handler_set_interrupt();
            return;
        }
        entry.capture_guest_tp(faulting_pc);
    }

    // Transition faults are host faults: `in_guest` and SP may be inconsistent.
    if in_switch_to_guest(faulting_pc) {
        return unsafe { next_signal_handler(signum, info, context) };
    }

    // Nested faults in the handler must be classified as host faults.
    #[cfg(target_arch = "aarch64")]
    let interrupted_guest = entry.take_guest();

    #[cfg(debug_assertions)]
    if signum == libc::SIGSYS {
        use core::fmt::Write as _;
        #[cfg(target_arch = "x86_64")]
        let (sysno, arg0, arg1) = {
            let sysno = context.uc_mcontext.gregs[libc::REG_RAX as usize];
            context.uc_mcontext.gregs[libc::REG_RAX as usize] = i64::from(-libc::EINVAL);
            (
                sysno,
                context.uc_mcontext.gregs[libc::REG_RDI as usize],
                context.uc_mcontext.gregs[libc::REG_RSI as usize] as *const core::ffi::c_char,
            )
        };
        #[cfg(target_arch = "aarch64")]
        let (sysno, arg0, arg1) = {
            let sysno = context.uc_mcontext.regs[8].cast_signed();
            let arg0 = context.uc_mcontext.regs[0].cast_signed();
            context.uc_mcontext.regs[0] = i64::from(-libc::EINVAL).cast_unsigned();
            (
                sysno,
                arg0,
                context.uc_mcontext.regs[1] as *const core::ffi::c_char,
            )
        };
        #[cfg(target_arch = "riscv64")]
        let (sysno, arg0, arg1) = {
            let gregs = &mut context.uc_mcontext.__gregs;
            let sysno = gregs[17].cast_signed();
            let arg0 = gregs[10].cast_signed();
            gregs[10] = i64::from(-libc::EINVAL).cast_unsigned();
            (sysno, arg0, gregs[11] as *const core::ffi::c_char)
        };
        // Signal-safe: format on the stack via arrayvec (no heap allocation).
        let mut buf = arrayvec::ArrayString::<320>::new();
        if sysno == libc::SYS_openat {
            let c_path = unsafe { core::ffi::CStr::from_ptr(arg1) };
            // libc may call `openat` for certain files that we can ignore, e.g., /proc/sys/vm/overcommit_memory.
            // Log the paths in case we need to allow some of them in the future.
            let _ = writeln!(buf, "INFO: openat with {c_path:?} is not allowed");
        } else if sysno == libc::SYS_clock_gettime
            && [libc::CLOCK_MONOTONIC, libc::CLOCK_REALTIME]
                .contains(&i32::try_from(arg0).unwrap_or(-1))
        {
            // Expected for the clocks `read_clock` reads when the vDSO needs the system call;
            // it then reads time from the broker instead.
        } else {
            let _ = writeln!(buf, "WARNING: disallowed syscall invoked: {sysno}");
        }
        let _ = unsafe {
            syscalls::syscall3(
                syscalls::Sysno::write,
                libc::STDERR_FILENO as usize,
                buf.as_ptr() as usize,
                buf.len(),
            )
        };
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        return;
        #[cfg(target_arch = "aarch64")]
        {
            // Resume through host code without re-arming `in_guest` here.
            if let Some(regs) = interrupted_guest {
                signal_handler_capture_guest_vector_state(context);
                update_aarch64_guest_signal_context(
                    context,
                    unsafe { &mut *regs },
                    gate_interruption(signum, info.si_code),
                );
                set_signal_return(context, interrupt_callback, 0, 0, 0, 0);
            }
            return;
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
    let Some(regs) = signal_handler_exit_guest(context, false) else {
        return unsafe { next_signal_handler(signum, info, context) };
    };
    #[cfg(target_arch = "aarch64")]
    let Some(regs) = interrupted_guest else {
        return unsafe { next_signal_handler(signum, info, context) };
    };
    #[cfg(target_arch = "x86_64")]
    copy_signal_context(unsafe { &mut *regs }, context);
    #[cfg(target_arch = "riscv64")]
    copy_signal_context(
        unsafe { &mut *regs },
        context,
        gate_interruption(signum, info.si_code),
    );
    #[cfg(target_arch = "aarch64")]
    {
        signal_handler_capture_guest_vector_state(context);
        if update_aarch64_guest_signal_context(
            context,
            unsafe { &mut *regs },
            gate_interruption(signum, info.si_code),
        ) {
            set_signal_return(context, interrupt_callback, 0, 0, 0, 0);
            return;
        }
    }

    let _ = run_thread_arch as *const () as usize;

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let sigctx = &context.uc_mcontext;
    #[cfg(target_arch = "x86_64")]
    let (trapno, err, cr2) =
        if signum == libc::SIGTRAP && matches!(info.si_code, libc::SI_KERNEL | libc::TRAP_BRKPT) {
            // Linux can deliver int3 with stale REG_TRAPNO and REG_ERR. #BP has no error code.
            (isize::from(litebox::shim::Exception::BREAKPOINT.0), 0, 0)
        } else {
            (
                sigctx.gregs[libc::REG_TRAPNO as usize].trunc(),
                sigctx.gregs[libc::REG_ERR as usize].trunc(),
                sigctx.gregs[libc::REG_CR2 as usize].trunc(),
            )
        };
    // AArch64 exposes no trap number or error code to userspace, so both are
    // zero; `exception_handler` recovers an exception class from the signal.
    //
    // The fault address comes from `uc_mcontext.fault_address`, not
    // `siginfo.si_addr`. That field is what the arm64 kernel copies out of
    // `current->thread.fault_address`, i.e. FAR_EL1 — exactly what
    // `ExceptionInfo::fault_address` is documented to carry. `si_addr` is a
    // per-signal derived value and for SIGILL is the faulting *PC*, which
    // would put a program counter in a field named `fault_address`.
    #[cfg(target_arch = "aarch64")]
    let (trapno, err, cr2) = (
        0isize,
        0isize,
        TruncateExt::<usize>::trunc(sigctx.fault_address).reinterpret_as_signed(),
    );
    // RV64 exposes no `scause` to userspace either, so the exception code is
    // recovered from the signal, using the faulting instruction itself, not a
    // canonicalized pc. Only memory faults the kernel generates carry a fault
    // address: SIGILL and SIGTRAP carry the pc, and a sent signal
    // (`si_code <= 0`) the sender's pid and uid. For a misaligned access,
    // Linux reports the pc rather than the data address, so no fault address
    // is available.
    #[cfg(target_arch = "riscv64")]
    let (trapno, err, cr2) = {
        let si_addr = if matches!(signum, libc::SIGSEGV | libc::SIGBUS) && info.si_code > 0 {
            // SAFETY: the kernel fills `si_addr` for the memory faults it
            // generates.
            unsafe { info.si_addr() }.addr()
        } else {
            0
        };
        let exception = exception_from_signal(signum, info.si_code, faulting_pc, si_addr);
        let address = if signum == libc::SIGBUS && info.si_code == libc::BUS_ADRALN {
            0
        } else {
            si_addr
        };
        (
            exception.0.reinterpret_as_signed(),
            0isize,
            address.reinterpret_as_signed(),
        )
    };
    // The host signal tells the shim what the trap cannot, such as whether a page fault was a
    // bus error. Widen infallibly: a panic is not async-signal-safe.
    let signal = TruncateExt::<isize>::trunc(i64::from(signum));
    set_signal_return(context, exception_callback, signal, trapno, err, cr2);
}

/// Returns the PC at which the interrupted thread resumes.
fn context_ip(context: &libc::ucontext_t) -> usize {
    #[cfg(target_arch = "x86_64")]
    {
        context.uc_mcontext.gregs[libc::REG_RIP as usize]
            .reinterpret_as_unsigned()
            .trunc()
    }
    #[cfg(target_arch = "aarch64")]
    {
        context.uc_mcontext.pc.trunc()
    }
    #[cfg(target_arch = "riscv64")]
    {
        context.uc_mcontext.__gregs[libc::REG_PC].trunc()
    }
}

/// Runs the next signal handler in the chain.
unsafe fn next_signal_handler(
    signum: libc::c_int,
    info: &mut libc::siginfo_t,
    context: &mut libc::ucontext_t,
) {
    let ip = context_ip(context);
    // A guest access LiteBox makes can fault with SIGBUS too, such as past the end of a mapped
    // file.
    if let Some(fixup_addr) = signal_exception_fixup(signum, info.si_code, ip) {
        #[cfg(target_arch = "x86_64")]
        {
            context.uc_mcontext.gregs[libc::REG_RIP as usize] =
                fixup_addr.reinterpret_as_signed() as i64;
        }
        #[cfg(target_arch = "aarch64")]
        {
            context.uc_mcontext.pc = fixup_addr as u64;
        }
        #[cfg(target_arch = "riscv64")]
        {
            context.uc_mcontext.__gregs[libc::REG_PC] = fixup_addr as u64;
        }
        return;
    }

    unsafe {
        let next_sa = &NEXT_SA[signum.reinterpret_as_unsigned() as usize];
        match next_sa.sa_sigaction {
            libc::SIG_DFL => terminate_on_host_signal(signum, info, context),
            // Without LiteBox's handler, the kernel would deliver the fault despite the ignored
            // disposition by resetting it to the default; returning would repeat the fault.
            libc::SIG_IGN if is_synchronous_fault(signum, info.si_code) => {
                terminate_on_host_signal(signum, info, context);
            }
            libc::SIG_IGN => {}
            _ => {
                // Call the next handler
                if next_sa.sa_flags & libc::SA_SIGINFO == 0 {
                    let handler: extern "C" fn(libc::c_int) =
                        core::mem::transmute(next_sa.sa_sigaction);
                    handler(signum);
                } else {
                    let handler: extern "C" fn(
                        libc::c_int,
                        *mut libc::siginfo_t,
                        *mut libc::ucontext_t,
                    ) = core::mem::transmute(next_sa.sa_sigaction);
                    handler(signum, info, context);
                }
                // A handler that returns from a fault without moving past the faulting
                // instruction, such as Rust's for faults outside a stack guard, may rely on having
                // reset the signal's disposition to the default, which the runner seccomp filter
                // denies; the fault would then repeat forever. A returning handler of any other
                // signal, such as a trap it resolved or a signal another process sent, or one that
                // moved the PC, has handled it. A handler that repaired the fault to retry the
                // instruction, such as by changing a page's protection, would leave the signal
                // blocked on this thread, so its next such fault kills the process; no runner
                // chains such a handler.
                if SECCOMP_FILTERED.load(Ordering::Relaxed)
                    && is_recurring_fault(signum, info.si_code)
                    && context_ip(context) == ip
                {
                    terminate_on_host_signal(signum, info, context);
                }
            }
        }
    }
}

/// Returns whether an exception signal with code `code` reports a fault of the interrupted
/// instruction, for which the kernel delivers the signal even if it is blocked or ignored, by
/// resetting it to its default action.
///
/// Signals sent by a process have nonpositive codes, and asynchronous MTE tag-check and
/// machine-check faults are reported after the fact. Unlike `is_synchronous_memory_fault`, which
/// accepts only the codes of memory faults, this admits codes such as `SI_KERNEL`, with which
/// x86-64 general-protection faults and `int3` arrive.
fn is_synchronous_fault(signum: libc::c_int, code: libc::c_int) -> bool {
    const SEGV_MTEAERR: libc::c_int = 8;
    code > 0
        && !matches!(
            (signum, code),
            (libc::SIGSEGV, SEGV_MTEAERR) | (libc::SIGBUS, libc::BUS_MCEERR_AO)
        )
}

/// Returns whether an exception signal with code `code` reports a fault that recurs when its
/// handler returns, because the saved PC is the faulting instruction.
fn is_recurring_fault(signum: libc::c_int, code: libc::c_int) -> bool {
    matches!(
        signum,
        libc::SIGSEGV | libc::SIGBUS | libc::SIGILL | libc::SIGFPE
    ) && is_synchronous_fault(signum, code)
}

/// Terminates the process for a host exception signal that no handler resolved.
///
/// A runner should die by the signal: the broker counts a runner's death by a signal, but not its
/// exit status, as a crash, and a guest parent sees the signal. The runner seccomp filter denies
/// `tgkill` and `rt_sigaction`, so this instead faults with the signal blocked, which the kernel
/// turns into death by that signal.
///
/// # Safety
///
/// Must be called from the handler of `signum` with the kernel's `info` and `context`.
unsafe fn terminate_on_host_signal(
    signum: libc::c_int,
    info: &libc::siginfo_t,
    context: &mut libc::ucontext_t,
) {
    // The fault recurs once the handler returns with the signal blocked.
    if is_recurring_fault(signum, info.si_code) {
        // SAFETY: `uc_sigmask` is a valid signal set, which the kernel restores on return.
        unsafe { libc::sigaddset(&raw mut context.uc_sigmask, signum) };
        return;
    }
    // Returning from a trap may resume after the instruction that raised it, as for x86-64
    // `int3`, so raise a breakpoint with the signal blocked here instead.
    if signum == libc::SIGTRAP && is_synchronous_fault(signum, info.si_code) {
        // SAFETY: `set` is a valid signal set for the duration of the calls, and
        // `pthread_sigmask` does not retain it.
        unsafe {
            let mut set: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            libc::sigaddset(&raw mut set, libc::SIGTRAP);
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, core::ptr::null_mut());
        }
        // SAFETY: The breakpoint terminates the process, as SIGTRAP is blocked.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("int3", options(nomem, nostack));
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("brk #0", options(nomem, nostack));
            #[cfg(target_arch = "riscv64")]
            core::arch::asm!("ebreak", options(nomem, nostack));
        }
    }
    // Otherwise, the signal reports no fault that recurs: another process sent it, as the seccomp
    // filter keeps a runner from signaling itself, or the kernel detected a fault asynchronously.
    // Exit with the status a shell reports for death by the signal, which, unlike the death
    // itself, the broker does not count as a crash.
    // SAFETY: `_exit` is async-signal-safe and does not return.
    unsafe { libc::_exit(128 + signum) };
}

/// Records a pending host signal in the TLS bitmask and wakes any condvar the
/// thread is blocked on.
///
/// # Safety
///
/// Must be called from a signal handler on a guest thread.
///
/// On x86-64, host TLS must be accessible through GS in Linux guest mode or
/// through FS in Windows guest mode.
unsafe fn record_pending_signal(signal: litebox_common_linux::signal::Signal) {
    let mask: u32 = 1u32 << (signal.as_i32() - 1);
    // SAFETY: the caller satisfies the architecture-specific TLS access
    // requirements documented above.
    let waker_addr = unsafe { arch::record_pending_signal(mask) };
    if waker_addr == 0 {
        return;
    }
    // SAFETY: if `waker_addr` is not zero, that means the current thread is suspended
    // to handle this signal and it points to a valid Waker whose lifetime spans the
    // entire interruptible wait, set by [`WaitWakerProvider::update_waker`].
    let waker = unsafe { &*(waker_addr as *const core::task::Waker) };
    waker.wake_by_ref();
}

/// Signal handler for interrupt signals.
unsafe fn interrupt_signal_handler(
    signum: libc::c_int,
    info: &mut libc::siginfo_t,
    context: &mut libc::ucontext_t,
    #[cfg(target_arch = "aarch64")] entry: arch::tp::SignalEntry,
) {
    #[cfg(target_arch = "aarch64")]
    let interrupted_guest = entry.take_interrupted_guest(context.uc_mcontext.pc.trunc());
    #[cfg(target_arch = "riscv64")]
    let mut set_interrupt = true;

    #[cfg(debug_assertions)]
    let raise_signal = |signum: libc::c_int, info: &libc::siginfo_t| {
        // Block the signal on this non-guest thread so the kernel won't
        // deliver it here again, then re-raise as process-directed so a
        // guest thread picks it up.
        //
        // This should only be called by test threads (spawned via cargo test).
        // Other non-guest threads like network worker threads should have already blocked these signals.
        unsafe {
            let mut set: libc::sigset_t = core::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            libc::sigaddset(&raw mut set, signum);
            libc::pthread_sigmask(libc::SIG_BLOCK, &raw const set, std::ptr::null_mut());
            let val = info.si_value();
            libc::sigqueue(libc::getpid(), signum, val);
        }
    };

    // Record host-originated signals (SIGINT, SIGALRM, etc.) in the
    // per-thread pending bitmask so the shim can forward them to the guest.
    // TODO: no realtime signal support for now.
    if signum > 0 && signum < 32 {
        // For timer-originated signals (and their re-raises via `sigqueue`),
        // the desired guest signal is encoded in `si_value.sival_ptr`
        // (set by `create_timer`).  For other sources (e.g. `kill()`), use
        // the signal number directly.
        let guest_signum = if info.si_code == libc::SI_TIMER || info.si_code == libc::SI_QUEUE {
            unsafe { info.si_value().sival_ptr as libc::c_int }
        } else {
            signum
        };

        if let Ok(signal) = litebox_common_linux::signal::Signal::try_from(guest_signum) {
            // Check whether this is a guest thread. If not, re-raise the signal
            // process-wide.
            if is_guest_thread_from_signal_context() {
                // SAFETY: we verified above that this is a guest thread.
                unsafe { record_pending_signal(signal) };
            } else {
                #[cfg(debug_assertions)]
                raise_signal(signum, info);
                return;
            }
        } else {
            // Unknown signals are dropped, but an interrupted guest must exit through
            // `interrupt_callback`: aarch64 has already cleared `in_guest`, and on riscv64
            // a nested SIGINT or SIGALRM may have set `interrupt` and left the guest to this
            // handler.
            #[cfg(target_arch = "x86_64")]
            return;
            #[cfg(target_arch = "aarch64")]
            if interrupted_guest.is_none() {
                return;
            }
            #[cfg(target_arch = "riscv64")]
            {
                set_interrupt = false;
            }
        }
    }

    // Note that the interrupt signal can't arrive while in an exception signal
    // handler since we mask it while handling exceptions, but SIGINT and
    // SIGALRM can, as they can in each other's handlers. On riscv64,
    // `signal_handler_exit_guest` recognizes such a nested signal from its
    // context: it sets `interrupt` but leaves the guest to the outer handler.

    #[cfg(target_arch = "x86_64")]
    let ip = context.uc_mcontext.gregs[libc::REG_RIP as usize]
        .reinterpret_as_unsigned()
        .trunc();
    #[cfg(target_arch = "aarch64")]
    let ip = context.uc_mcontext.pc.trunc();
    #[cfg(target_arch = "riscv64")]
    let ip = context.uc_mcontext.__gregs[libc::REG_PC].trunc();

    // FUTURE: handle trampoline code, too. This is somewhat less important
    // because it's probably fine for the shim to observe a guest context that
    // is inside the trampoline.
    if in_syscall_callback_prologue(ip) {
        return;
    }

    let in_switch_to_guest = in_switch_to_guest(ip);
    #[cfg(target_arch = "x86_64")]
    let Some(regs) = signal_handler_exit_guest(context, true) else {
        return;
    };
    #[cfg(target_arch = "riscv64")]
    let Some(regs) = signal_handler_exit_guest(context, set_interrupt) else {
        return;
    };
    #[cfg(target_arch = "aarch64")]
    signal_handler_set_interrupt();
    #[cfg(target_arch = "aarch64")]
    // No guest to resume: the signal interrupted host code or a signal transition.
    let Some(regs) = interrupted_guest else {
        return;
    };
    #[cfg(target_arch = "aarch64")]
    if !in_switch_to_guest {
        signal_handler_capture_guest_vector_state(context);
    }

    if in_switch_to_guest {
        // The saved guest context remains authoritative during restoration.
    } else {
        #[cfg(target_arch = "x86_64")]
        copy_signal_context(unsafe { &mut *regs }, context);
        #[cfg(target_arch = "riscv64")]
        copy_signal_context(
            unsafe { &mut *regs },
            context,
            GateInterruption::Asynchronous,
        );
        #[cfg(target_arch = "aarch64")]
        update_aarch64_guest_signal_context(
            context,
            unsafe { &mut *regs },
            GateInterruption::Asynchronous,
        );
    }
    // Cases 3 and 4: jump to interrupt handler.
    #[cfg(target_arch = "x86_64")]
    let callback = if in_switch_to_guest {
        interrupt_callback_no_xsave
    } else {
        interrupt_callback
    };
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    let callback = interrupt_callback;
    set_signal_return(context, callback, 0, 0, 0, 0);
}

impl litebox::platform::DerivedKeyProvider for LinuxUserland {
    fn derive_key<E>(
        &self,
        shim_kdf: Option<fn(&[u8], litebox::platform::KDFParams) -> Result<(), E>>,
        params: litebox::platform::KDFParams,
    ) -> Result<(), litebox::platform::DerivedKeyError<E>> {
        let Some(boot_id) = self.boot_id.get() else {
            return Err(litebox::platform::DerivedKeyError::UnsupportedRebootPersistentKey);
        };
        match shim_kdf {
            None => {
                // TODO: Ideally, we'd use something like argon2 or such here to support more shims,
                // but for now, we just return an error.
                Err(litebox::platform::DerivedKeyError::ShimKDFRequired)
            }
            Some(shim_kdf) => {
                // We trust the shim in this platform, since it is in the same trust boundary as us.
                // Thus (unlike some other platforms) we do not need to manually hide the "key", and
                // can just run the KDF as-is.
                //
                // Our key is actually just the boot ID itself.
                Ok(shim_kdf(boot_id, params)?)
            }
        }
    }

    fn compute_with_derived_key<E, const KEY_LEN: usize>(
        &self,
        root: litebox::platform::RootKey,
        shim_kdf: fn(&[u8], litebox::platform::KDFParams) -> Result<(), E>,
        key_context: &[u8],
        op: fn(&[u8], litebox::platform::ComputeParams) -> Result<(), E>,
        params: litebox::platform::ComputeParams,
    ) -> Result<(), litebox::platform::DerivedKeyError<E>> {
        // Only per-boot keys: the boot ID changes on every reboot.
        if root != litebox::platform::RootKey::PerBoot {
            return Err(litebox::platform::DerivedKeyError::UnsupportedRebootPersistentKey);
        }
        let Some(boot_id) = self.boot_id.get() else {
            return Err(litebox::platform::DerivedKeyError::UnsupportedPerBootKey);
        };
        let mut key = [0u8; KEY_LEN];
        shim_kdf(
            boot_id,
            litebox::platform::KDFParams {
                context: key_context,
                output: &mut key,
            },
        )?;
        Ok(op(&key, params)?)
    }
}

/// Dummy `VmapManager`.
///
/// In general, userland platforms do not support `vmap` and `vunmap` (which are kernel functions).
/// We might need to emulate these functions' behaviors using virtual addresses for development or
/// testing, or use a kernel module to provide this functionality (if needed).
unsafe impl<const ALIGN: usize> VmapManager<ALIGN> for LinuxUserland {
    type MapInfo = litebox::mm::vmap::NoopPhysPageMapInfo;

    fn validate_unowned(
        &self,
        _pages: &litebox::mm::vmap::PhysPageAddrArray<ALIGN>,
    ) -> Result<(), litebox::mm::vmap::PhysPointerError> {
        Err(litebox::mm::vmap::PhysPointerError::UnsupportedOperation)
    }

    unsafe fn protect(
        &self,
        _pages: &litebox::mm::vmap::PhysPageAddrArray<ALIGN>,
        _perms: litebox::mm::vmap::PhysPageMapPermissions,
    ) -> Result<(), litebox::mm::vmap::PhysPointerError> {
        Err(litebox::mm::vmap::PhysPointerError::UnsupportedOperation)
    }
}

/// Dummy `VmemPageFaultHandler`.
///
/// Page faults are handled transparently by the host Linux kernel.
/// Provided to satisfy trait bounds for `MemoryManager::handle_page_fault`.
impl litebox_common_linux::vmem::VmemPageFaultHandler for LinuxUserland {
    unsafe fn handle_page_fault(
        &self,
        _fault_addr: usize,
        _flags: litebox_common_linux::vmem::VmFlags,
        _error_code: u64,
    ) -> Result<(), litebox_common_linux::vmem::PageFaultError> {
        unreachable!("host kernel handles page faults for Linux userland")
    }

    fn access_error(_error_code: u64, _flags: litebox_common_linux::vmem::VmFlags) -> bool {
        unreachable!("host kernel handles page faults for Linux userland")
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicU32;
    use std::net::Shutdown;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    use std::thread::sleep;

    use litebox_common_linux::OFlags;
    use litebox_platform::sync::RawMutex;

    use crate::LinuxUserland;

    extern crate std;

    // Re-exec exactly one test to isolate raw clone, signal actions, table
    // exhaustion and TSYNC from unrelated harness threads and allocator locks.
    // Returns true in the parent, where the test has already run in the child.
    pub(crate) fn reexec_test_if_needed(name: &str) -> bool {
        if std::env::var(TEST_CHILD).ok().as_deref() == Some(name) {
            return false;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(TEST_CHILD, name)
            .output()
            .unwrap();
        assert!(output.status.success(), "{name}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{output:?}"
        );
        true
    }

    const TEST_CHILD: &str = "LITEBOX_PLATFORM_TEST_CHILD";

    /// Like [`reexec_test_if_needed`], but returns how the child ended, killing it if it does not
    /// end promptly, or `None` in the child.
    fn reexec_test_for_status(name: &str) -> Option<std::process::ExitStatus> {
        if std::env::var(TEST_CHILD).ok().as_deref() == Some(name) {
            return None;
        }
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(TEST_CHILD, name)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + core::time::Duration::from_secs(30);
        loop {
            if let Some(status) = child.try_wait().unwrap() {
                return Some(status);
            }
            if std::time::Instant::now() > deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("{name} did not end");
            }
            sleep(core::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn native_clone_thread_can_be_interrupted() {
        if reexec_test_if_needed("tests::native_clone_thread_can_be_interrupted") {
            return;
        }
        // SAFETY: A null stack creates a fork-like clone. Only the child uses the copied
        // runtime below, and it exits without returning through the test harness.
        let child = unsafe {
            libc::syscall(
                libc::SYS_clone,
                libc::SIGCHLD,
                0usize,
                core::ptr::null_mut::<libc::pid_t>(),
                core::ptr::null_mut::<libc::pid_t>(),
                0usize,
            )
        };
        assert!(
            child >= 0,
            "clone failed: {}",
            std::io::Error::last_os_error()
        );
        if child == 0 {
            // SAFETY: The child is the only surviving thread and never returns to copied state.
            unsafe { super::reset_current_thread_after_process_clone() };
            super::INTERRUPT_SIGNAL_NUMBER
                .store(libc::SIGUSR1, core::sync::atomic::Ordering::Relaxed);
            // SAFETY: A zero-initialized sigset_t is valid storage for sigemptyset.
            let mut signals = unsafe { core::mem::zeroed::<libc::sigset_t>() };
            // SAFETY: `signals` is writable, and pthread_sigmask copies it before returning.
            let blocked = unsafe {
                libc::sigemptyset(&raw mut signals) == 0
                    && libc::sigaddset(&raw mut signals, libc::SIGUSR1) == 0
                    && libc::pthread_sigmask(
                        libc::SIG_BLOCK,
                        &raw const signals,
                        core::ptr::null_mut(),
                    ) == 0
            };
            let interrupted = blocked
                && super::ThreadHandle::run_with_handle(|| {
                    let thread = super::ThreadHandle::current();
                    let Ok(sender) = std::thread::Builder::new().spawn(move || thread.interrupt())
                    else {
                        return false;
                    };
                    let timeout = libc::timespec {
                        tv_sec: 2,
                        tv_nsec: 0,
                    };
                    // SAFETY: The signal is blocked in both threads, and the set and timeout
                    // are valid for the bounded wait. No signal handler runs in the child.
                    let signal = unsafe {
                        libc::sigtimedwait(
                            &raw const signals,
                            core::ptr::null_mut(),
                            &raw const timeout,
                        )
                    };
                    sender.join().is_ok() && signal == libc::SIGUSR1
                });
            // SAFETY: Do not unwind through or destroy the copied test runtime.
            unsafe { libc::_exit(i32::from(!interrupted)) };
        }
        let child = libc::pid_t::try_from(child).expect("clone returned a valid process ID");
        let mut status = 0;
        loop {
            // SAFETY: This test owns the clone, and `status` is writable.
            let waited = unsafe { libc::waitpid(child, &raw mut status, 0) };
            if waited == child {
                break;
            }
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EINTR),
                "waitpid failed"
            );
        }
        assert!(
            libc::WIFEXITED(status),
            "clone did not exit normally: {status}"
        );
        assert_eq!(libc::WEXITSTATUS(status), 0, "clone was not interrupted");
    }

    #[test]
    fn process_clone_adopts_the_alternate_signal_stack_it_inherited() {
        const MAPPED_NEW_STACK: i32 = 1;
        const DID_NOT_RESTORE_PREDECESSOR: i32 = 2;
        const KEPT_ADOPTED_STACK_MAPPED: i32 = 3;
        fn current_alt_stack() -> *mut libc::c_void {
            // SAFETY: A zeroed stack_t is valid output storage for sigaltstack.
            let mut current = unsafe { core::mem::zeroed::<libc::stack_t>() };
            // SAFETY: A null new stack only queries the current one into `current`.
            assert_eq!(
                unsafe { libc::sigaltstack(core::ptr::null(), &raw mut current) },
                0
            );
            current.ss_sp
        }
        fn is_mapped(address: *mut libc::c_void) -> bool {
            // SAFETY: `msync` only queries the page, which it rejects with ENOMEM if unmapped.
            unsafe { libc::msync(address, 1, libc::MS_ASYNC) == 0 }
        }

        let predecessor = current_alt_stack();
        super::with_signal_alt_stack(|| {
            let inherited = current_alt_stack();
            // SAFETY: A null stack creates a fork-like clone. Only the child uses the copied
            // runtime below, and it exits without returning through the test harness.
            let child = unsafe {
                libc::syscall(
                    libc::SYS_clone,
                    libc::SIGCHLD,
                    0usize,
                    core::ptr::null_mut::<libc::pid_t>(),
                    core::ptr::null_mut::<libc::pid_t>(),
                    0usize,
                )
            };
            assert!(
                child >= 0,
                "clone failed: {}",
                std::io::Error::last_os_error()
            );
            if child == 0 {
                // SAFETY: The child is the only surviving thread and never returns to copied
                // state.
                unsafe { super::reset_current_thread_after_process_clone() };
                let adopted = super::with_signal_alt_stack(|| current_alt_stack() == inherited);
                let code = if !adopted {
                    MAPPED_NEW_STACK
                } else if current_alt_stack() != predecessor {
                    DID_NOT_RESTORE_PREDECESSOR
                } else if is_mapped(inherited) {
                    KEPT_ADOPTED_STACK_MAPPED
                } else {
                    0
                };
                // SAFETY: Do not unwind through or destroy the copied test runtime.
                unsafe { libc::_exit(code) };
            }
            let child = libc::pid_t::try_from(child).expect("clone returned a valid process ID");
            let mut status = 0;
            // SAFETY: This test owns the clone, and `status` is writable.
            while unsafe { libc::waitpid(child, &raw mut status, 0) } != child {
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::EINTR),
                    "waitpid failed"
                );
            }
            let failure = match libc::WIFEXITED(status).then(|| libc::WEXITSTATUS(status)) {
                Some(0) => return,
                Some(MAPPED_NEW_STACK) => "the clone mapped a new alternate signal stack",
                Some(DID_NOT_RESTORE_PREDECESSOR) => {
                    "the clone did not restore the stack the parent's call replaced"
                }
                Some(KEPT_ADOPTED_STACK_MAPPED) => "the clone did not unmap the adopted stack",
                _ => "the clone did not exit normally",
            };
            panic!("{failure} (status {status:#x})");
        });
    }

    /// An interrupt pending at guest entry diverts to the interrupt handler
    /// without entering the guest, so a further interrupt taken while that
    /// handler runs host code must not be treated as a guest interrupt, which
    /// would re-enter the handler.
    #[test]
    fn interrupt_in_diverted_interrupt_handler_is_not_a_guest_interrupt() {
        use litebox::shim::{ContinueOperation, EnterShim, ExceptionInfo};
        use litebox_common_linux::PtRegs;

        // The signal is delivered to the calling thread before `pthread_kill` returns.
        fn interrupt_current_thread() {
            let signal = super::INTERRUPT_SIGNAL_NUMBER.load(core::sync::atomic::Ordering::Relaxed);
            // SAFETY: `pthread_self` is a live thread with the interrupt handler installed.
            assert_eq!(
                unsafe { libc::pthread_kill(libc::pthread_self(), signal) },
                0
            );
        }

        #[derive(Default)]
        struct Shim {
            interrupts: core::cell::Cell<u32>,
        }

        impl EnterShim for Shim {
            type ExecutionContext = PtRegs;

            fn init(&self, _ctx: &mut PtRegs) -> ContinueOperation {
                interrupt_current_thread();
                ContinueOperation::Resume
            }

            fn syscall(&self, _ctx: &mut PtRegs) -> ContinueOperation {
                unreachable!()
            }

            fn exception(&self, _ctx: &mut PtRegs, _info: &ExceptionInfo) -> ContinueOperation {
                unreachable!()
            }

            fn interrupt(&self, _ctx: &mut PtRegs) -> ContinueOperation {
                self.interrupts.set(self.interrupts.get() + 1);
                if self.interrupts.get() == 1 {
                    interrupt_current_thread();
                }
                ContinueOperation::Terminate
            }
        }

        let _platform = LinuxUserland::new();
        let shim = Shim::default();
        // SAFETY: the shim terminates the thread before it enters the guest.
        unsafe { super::run_thread_ref(&shim, &mut PtRegs::default()) };
        assert_eq!(shim.interrupts.get(), 1);
    }

    #[test]
    fn test_raw_mutex() {
        let mutex = std::sync::Arc::new(super::RawMutex {
            inner: AtomicU32::new(0),
        });

        let copied_mutex = mutex.clone();
        std::thread::spawn(move || {
            sleep(core::time::Duration::from_millis(500));
            copied_mutex
                .inner
                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            copied_mutex.wake_many(10);
        });

        assert!(mutex.block(0).is_ok());
    }

    #[test]
    fn test_seccomp_filter() {
        fn test_memfd(name: &std::ffi::CStr) -> OwnedFd {
            // SAFETY: `name` is a valid C string and the returned descriptor is
            // transferred immediately into `OwnedFd`.
            let fd = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
            assert!(fd >= 0);
            // SAFETY: `fd` was just returned as an owned descriptor.
            unsafe { OwnedFd::from_raw_fd(fd) }
        }

        if reexec_test_if_needed("tests::test_seccomp_filter") {
            return;
        }
        let _platform: &LinuxUserland = LinuxUserland::new();
        let allowed = test_memfd(c"seccomp-allowed-positional-io");
        let denied = test_memfd(c"seccomp-denied-positional-io");
        let (allowed_shutdown, _allowed_peer) = UnixStream::pair().unwrap();
        let (denied_shutdown, _denied_peer) = UnixStream::pair().unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let worker_barrier = barrier.clone();
        // Spawned before the filter is installed.
        let worker = super::spawn_host_thread(move || {
            worker_barrier.wait();
            worker_barrier.wait();
            assert_seccomp_filter();
        });
        barrier.wait();
        LinuxUserland::enable_seccomp_filter(
            &[allowed.as_raw_fd()],
            &[allowed_shutdown.as_raw_fd()],
            super::SeccompScope::AllThreads,
            None,
            None,
        );
        barrier.wait();

        let written = [7_u8];
        // SAFETY: The buffers are valid for their lengths, and both descriptors
        // remain open for the calls.
        assert_eq!(
            unsafe {
                libc::pwrite(
                    allowed.as_raw_fd(),
                    written.as_ptr().cast(),
                    written.len(),
                    0,
                )
            },
            1
        );
        let mut read = [0_u8];
        // SAFETY: See the `pwrite` call above.
        assert_eq!(
            unsafe { libc::pread(allowed.as_raw_fd(), read.as_mut_ptr().cast(), read.len(), 0,) },
            1
        );
        assert_eq!(read, written);
        // SAFETY: See the allowed `pwrite` call above.
        assert_eq!(
            unsafe {
                libc::pwrite(
                    denied.as_raw_fd(),
                    written.as_ptr().cast(),
                    written.len(),
                    0,
                )
            },
            -1
        );
        assert_eq!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::EINVAL)
        );
        let error = allowed_shutdown.shutdown(Shutdown::Write).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));
        allowed_shutdown.shutdown(Shutdown::Both).unwrap();
        let error = denied_shutdown.shutdown(Shutdown::Both).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::EINVAL));

        assert_seccomp_filter();
        worker.join().unwrap();
    }

    fn assert_seccomp_filter() {
        let pathname = c"/tmp/test_seccomp";
        #[cfg(target_arch = "x86_64")]
        let mkdir_res = unsafe {
            syscalls::syscall2(syscalls::Sysno::mkdir, pathname.as_ptr() as usize, 0o755)
        };
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        let mkdir_res = unsafe {
            syscalls::syscall3(
                syscalls::Sysno::mkdirat,
                super::AT_FDCWD,
                pathname.as_ptr() as usize,
                0o755,
            )
        };
        assert_eq!(
            mkdir_res.unwrap_err(),
            syscalls::Errno::EINVAL,
            "mkdir/mkdirat should be blocked by seccomp filter"
        );

        let pathname =
            std::ffi::CString::new(format!("{}/Cargo.toml", env!("CARGO_MANIFEST_DIR"))).unwrap();

        // The runner opens no host files, so even a read-only open is denied.
        for flags in [OFlags::RDONLY, OFlags::RDWR] {
            #[cfg(target_arch = "x86_64")]
            let open_res = unsafe {
                syscalls::syscall2(
                    syscalls::Sysno::open,
                    pathname.as_ptr() as usize,
                    flags.bits() as usize,
                )
            };
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            let open_res = unsafe {
                syscalls::syscall4(
                    syscalls::Sysno::openat,
                    super::AT_FDCWD,
                    pathname.as_ptr() as usize,
                    flags.bits() as usize,
                    0,
                )
            };
            assert_eq!(
                open_res.unwrap_err(),
                syscalls::Errno::EINVAL,
                "open with {flags:?} should be blocked by seccomp filter"
            );
        }
    }

    #[test]
    fn seccomp_filter_confines_process() {
        assert_seccomp_filter_confines_process("tests::seccomp_filter_confines_process", false);
    }

    #[test]
    fn seccomp_filter_with_native_fork_confines_process() {
        assert_seccomp_filter_confines_process(
            "tests::seccomp_filter_with_native_fork_confines_process",
            true,
        );
    }

    /// Checks that a filtered process can neither signal nor query another process, nor create
    /// one other than a native fork clone, but can still create and interrupt threads.
    fn assert_seccomp_filter_confines_process(name: &str, native_fork: bool) {
        fn error(result: libc::c_long) -> i32 {
            assert_eq!(result, -1);
            std::io::Error::last_os_error().raw_os_error().unwrap()
        }

        if reexec_test_if_needed(name) {
            return;
        }
        let _platform = LinuxUserland::new();
        // SAFETY: `getppid` has no preconditions.
        let parent = unsafe { libc::getppid() };
        let (stream, _peer) = UnixStream::pair().unwrap();
        LinuxUserland::enable_seccomp_filter(
            &[],
            &[],
            super::SeccompScope::AllThreads,
            native_fork.then(|| stream.as_raw_fd()),
            None,
        );

        // SAFETY: Signal 0 only checks that the thread exists.
        let result = unsafe { libc::syscall(libc::SYS_tgkill, parent, parent, 0) };
        assert_eq!(error(result), libc::EINVAL);

        // SAFETY: An all-zero CPU set is a valid value.
        let mut cpus = unsafe { core::mem::zeroed::<libc::cpu_set_t>() };
        let size = core::mem::size_of_val(&cpus);
        // SAFETY: `cpus` is writable for `size` bytes.
        let result = unsafe { libc::syscall(libc::SYS_sched_getaffinity, 0, size, &raw mut cpus) };
        assert!(result > 0, "{}", std::io::Error::last_os_error());
        // SAFETY: As above.
        let result =
            unsafe { libc::syscall(libc::SYS_sched_getaffinity, parent, size, &raw mut cpus) };
        assert_eq!(error(result), libc::ENOSYS);

        let mut head = core::ptr::null_mut::<libc::c_void>();
        let mut length = 0_usize;
        // SAFETY: `head` and `length` are writable.
        let result =
            unsafe { libc::syscall(libc::SYS_get_robust_list, 0, &raw mut head, &raw mut length) };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
        // SAFETY: As above.
        let result = unsafe {
            libc::syscall(
                libc::SYS_get_robust_list,
                parent,
                &raw mut head,
                &raw mut length,
            )
        };
        assert_eq!(error(result), libc::EINVAL);

        // `MAKE_PROCESS_CPUCLOCK(parent, CPUCLOCK_SCHED)`, the parent's CPU-time clock.
        let clock: libc::clockid_t = (!parent << 3) | 2;
        // SAFETY: An all-zero `sigevent` is a valid value.
        let mut event = unsafe { core::mem::zeroed::<libc::sigevent>() };
        event.sigev_notify = libc::SIGEV_NONE;
        let mut timer: libc::timer_t = core::ptr::null_mut();
        // SAFETY: `event` is readable and `timer` is writable.
        let result = unsafe {
            libc::syscall(
                libc::SYS_timer_create,
                clock,
                &raw mut event,
                &raw mut timer,
            )
        };
        assert_eq!(error(result), libc::EINVAL);

        // A futex word owned by the parent, as if it held a PI lock.
        let word = core::sync::atomic::AtomicU32::new(parent.cast_unsigned());
        // SAFETY: `word` is a valid futex word, and the other arguments are unused.
        let result = unsafe {
            libc::syscall(
                libc::SYS_futex,
                word.as_ptr(),
                libc::FUTEX_TRYLOCK_PI | libc::FUTEX_PRIVATE_FLAG,
                0,
                core::ptr::null::<libc::timespec>(),
                core::ptr::null::<u32>(),
                0,
            )
        };
        assert_eq!(error(result), libc::EINVAL);

        // SAFETY: The kernel rejects a zero-sized argument without creating a process.
        let result = unsafe { libc::syscall(libc::SYS_clone3, core::ptr::null::<u8>(), 0_usize) };
        assert_eq!(error(result), libc::ENOSYS);
        if native_fork {
            // Only a plain `SIGKILL` reaches the kernel, which rejects the invalid descriptor.
            // SAFETY: An all-zero `siginfo_t` is a valid value.
            let info = unsafe { core::mem::zeroed::<libc::siginfo_t>() };
            for (info, expected) in [
                (core::ptr::null(), libc::EBADF),
                (&raw const info, libc::EINVAL),
            ] {
                // SAFETY: `info` is null or readable, and the descriptor names no process.
                let result = unsafe {
                    libc::syscall(libc::SYS_pidfd_send_signal, -1, libc::SIGKILL, info, 0)
                };
                assert_eq!(error(result), expected);
            }
        }
        let forks: &[i32] = if native_fork {
            &[libc::SIGCHLD]
        } else {
            &[
                libc::SIGCHLD,
                libc::CLONE_PARENT | libc::CLONE_PIDFD | libc::SIGCHLD,
            ]
        };
        for &flags in forks {
            let mut pidfd: libc::c_int = -1;
            // SAFETY: A null stack creates a fork-like clone, which exits at once.
            let child = unsafe {
                libc::syscall(
                    libc::SYS_clone,
                    flags,
                    0_usize,
                    &raw mut pidfd,
                    core::ptr::null_mut::<libc::pid_t>(),
                    0_usize,
                )
            };
            if child == 0 {
                // SAFETY: Do not unwind through or destroy the copied test runtime.
                unsafe { libc::_exit(0) };
            }
            assert_eq!(error(child), libc::EINVAL, "clone with flags {flags:#x}");
        }

        // Threads use `clone` once `clone3` fails.
        assert_eq!(std::thread::spawn(|| 7).join().unwrap(), 7);

        let (handle_sender, handle) = std::sync::mpsc::channel();
        let (result_sender, result) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let interrupted = super::ThreadHandle::run_with_handle(|| {
                handle_sender.send(super::ThreadHandle::current()).unwrap();
                let word = AtomicU32::new(0);
                let timeout = libc::timespec {
                    tv_sec: 10,
                    tv_nsec: 0,
                };
                loop {
                    // SAFETY: `word` and `timeout` are valid for the wait.
                    let result = unsafe {
                        libc::syscall(
                            libc::SYS_futex,
                            word.as_ptr(),
                            libc::FUTEX_WAIT | libc::FUTEX_PRIVATE_FLAG,
                            0,
                            &raw const timeout,
                        )
                    };
                    if result == -1 {
                        match std::io::Error::last_os_error().raw_os_error() {
                            Some(libc::EINTR) => return true,
                            Some(libc::ETIMEDOUT) => return false,
                            _ => {}
                        }
                    }
                }
            });
            result_sender.send(interrupted).unwrap();
        });
        let thread = handle.recv().unwrap();
        // Interrupts that arrive before the wait do not end it. The filter denies `sleep`.
        let interrupted = loop {
            thread.interrupt();
            match result.recv_timeout(core::time::Duration::from_millis(1)) {
                Ok(interrupted) => break interrupted,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(error) => panic!("{error}"),
            }
        };
        assert!(interrupted, "the interrupt did not end the wait");
    }

    /// Asserts that `fault` kills a process under the seccomp filter of a release build, which
    /// denies changing signal actions, by `signal`.
    fn assert_fault_kills_process(name: &str, signal: libc::c_int, fault: impl FnOnce()) {
        use std::os::unix::process::ExitStatusExt as _;

        if let Some(status) = reexec_test_for_status(name) {
            assert_eq!(status.signal(), Some(signal), "{name}: {status:?}");
            return;
        }
        let _platform = LinuxUserland::new();
        // SAFETY: Only keeps the expected crash from dumping core.
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0) }, 0);
        LinuxUserland::install_seccomp_filter(
            &[],
            &[],
            super::SeccompScope::AllThreads,
            None,
            None,
            false,
        );
        fault();
        // SAFETY: Do not unwind through the test harness, so the parent sees the exit status.
        unsafe { libc::_exit(0) };
    }

    /// Loads a byte from `address`, which the compiler cannot assume to be invalid.
    fn load(address: usize) {
        // SAFETY: The callers expect the load to fault, and the fault to kill the process.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!(
                "mov {0:l}, byte ptr [{0}]",
                inout(reg) address => _,
                options(nostack, readonly),
            );
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!(
                "ldrb {0:w}, [{0}]",
                inout(reg) address => _,
                options(nostack, readonly),
            );
            #[cfg(target_arch = "riscv64")]
            core::arch::asm!(
                "lb {0}, 0({0})",
                inout(reg) address => _,
                options(nostack, readonly),
            );
        }
    }

    #[test]
    fn abort_kills_filtered_process_by_signal() {
        // Unable to raise `SIGABRT`, glibc executes an instruction that faults.
        let signal = if cfg!(target_arch = "x86_64") {
            libc::SIGSEGV
        } else {
            libc::SIGTRAP
        };
        assert_fault_kills_process(
            "tests::abort_kills_filtered_process_by_signal",
            signal,
            || {
                // SAFETY: The test expects `abort` to kill the process.
                unsafe { libc::abort() }
            },
        );
    }

    #[test]
    fn segmentation_fault_kills_filtered_process_by_signal() {
        assert_fault_kills_process(
            "tests::segmentation_fault_kills_filtered_process_by_signal",
            libc::SIGSEGV,
            || load(0),
        );
    }

    /// A general-protection fault reports `SIGSEGV` with `SI_KERNEL`.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn non_canonical_access_kills_filtered_process_by_signal() {
        assert_fault_kills_process(
            "tests::non_canonical_access_kills_filtered_process_by_signal",
            libc::SIGSEGV,
            || load(0x8000_0000_0000_0000),
        );
    }

    /// Fallible copies recover from the faults the kernel raises for them, including for an
    /// address past the end of the address space: a general-protection fault, reported with
    /// `SI_KERNEL`, on x86-64, and a translation fault on AArch64 and a page fault on RV64, both
    /// reported with `SEGV_MAPERR`.
    #[test]
    fn fallible_copies_recover_from_faults() {
        let _platform = LinuxUserland::new();
        let mut byte = 0u8;
        // Non-canonical on x86-64 and RV64, and beyond the largest, 52-bit, address space on
        // AArch64, whose top byte, which AArch64 ignores, is zero.
        let beyond_address_space: usize = if cfg!(target_arch = "aarch64") {
            0x0080_0000_0000_0000
        } else {
            0x8000_0000_0000_0000
        };
        for source in [0, beyond_address_space] {
            // SAFETY: Nothing is mapped at `source`, which the copy reports instead of reading.
            let copied = unsafe {
                litebox::mm::exception_table::memcpy_fallible(&raw mut byte, source as *const u8, 1)
            };
            assert!(copied.is_err(), "{source:#x}");
        }
    }

    /// Returns an address in an exception-table range, and the range's fixup.
    fn exception_table_address_and_fixup() -> (usize, usize) {
        let (address, fixup): (usize, usize);
        // SAFETY: Only takes the addresses of instructions, and jumps over them.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!(
                "lea {address}, [rip + 2f]",
                "lea {fixup}, [rip + 4f]",
                "jmp 4f",
                "2:",
                "nop",
                "3:",
                "4:",
                litebox::ex_table_entry!("2b", "3b", "4b"),
                address = out(reg) address,
                fixup = out(reg) fixup,
                options(nomem, nostack, preserves_flags),
            );
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!(
                "adr {address}, 2f",
                "adr {fixup}, 4f",
                "b 4f",
                "2:",
                "nop",
                "3:",
                "4:",
                litebox::ex_table_entry!("2b", "3b", "4b"),
                address = out(reg) address,
                fixup = out(reg) fixup,
                options(nomem, nostack, preserves_flags),
            );
            #[cfg(target_arch = "riscv64")]
            core::arch::asm!(
                "lla {address}, 2f",
                "lla {fixup}, 4f",
                "j 4f",
                "2:",
                "nop",
                "3:",
                "4:",
                litebox::ex_table_entry!("2b", "3b", "4b"),
                address = out(reg) address,
                fixup = out(reg) fixup,
                options(nomem, nostack, preserves_flags),
            );
        }
        (address, fixup)
    }

    /// A signal some process sent never takes a fixup, even if it interrupts an exception-table
    /// range, where it would fail an access that did not fault and be lost.
    #[test]
    fn only_faults_take_exception_fixups() {
        // Linux's `SEGV_MAPERR`, which `libc` lacks.
        const SEGV_MAPERR: libc::c_int = 1;
        let (address, fixup) = exception_table_address_and_fixup();
        assert_eq!(
            super::signal_exception_fixup(libc::SIGSEGV, SEGV_MAPERR, address),
            Some(fixup)
        );
        for signal in [libc::SIGSEGV, libc::SIGBUS] {
            for code in [libc::SI_USER, libc::SI_TKILL, libc::SI_QUEUE] {
                assert_eq!(
                    super::signal_exception_fixup(signal, code, address),
                    None,
                    "{signal} {code}"
                );
            }
        }
    }

    /// Raises a breakpoint.
    fn breakpoint() {
        // SAFETY: The callers expect the breakpoint's `SIGTRAP`.
        unsafe {
            #[cfg(target_arch = "x86_64")]
            core::arch::asm!("int3", options(nomem, nostack));
            #[cfg(target_arch = "aarch64")]
            core::arch::asm!("brk #0", options(nomem, nostack));
            #[cfg(target_arch = "riscv64")]
            core::arch::asm!(
                ".option push",
                ".option norvc",
                "ebreak",
                ".option pop",
                options(nomem, nostack)
            );
        }
    }

    #[test]
    fn breakpoint_kills_filtered_process_by_signal() {
        assert_fault_kills_process(
            "tests::breakpoint_kills_filtered_process_by_signal",
            libc::SIGTRAP,
            breakpoint,
        );
    }

    /// A process that ignored `SIGTRAP` before LiteBox registered its handlers, as if inherited,
    /// still dies by it, as without LiteBox.
    #[test]
    fn breakpoint_kills_filtered_process_ignoring_signal() {
        const NAME: &str = "tests::breakpoint_kills_filtered_process_ignoring_signal";
        if std::env::var(TEST_CHILD).ok().as_deref() == Some(NAME) {
            // SAFETY: The re-executed child runs only this test, before registering handlers.
            let previous = unsafe { libc::signal(libc::SIGTRAP, libc::SIG_IGN) };
            assert_ne!(previous, libc::SIG_ERR);
        }
        assert_fault_kills_process(NAME, libc::SIGTRAP, breakpoint);
    }

    /// Traps and faults that a chained handler resolves don't kill a filtered process, including
    /// a repeated fault.
    #[test]
    fn chained_handler_resolves_traps_and_faults_in_filtered_process() {
        extern "C" fn skip_instruction(
            signum: libc::c_int,
            _: *mut libc::siginfo_t,
            context: *mut libc::c_void,
        ) {
            // `int3` traps with the PC after it; `ud2`, `brk`, `udf`, `ebreak` and `unimp` with the
            // PC at them. The RV64 ones are 4-byte encodings here.
            let length = if cfg!(any(target_arch = "aarch64", target_arch = "riscv64")) {
                4
            } else if signum == libc::SIGILL {
                2
            } else {
                0
            };
            // SAFETY: The kernel passes the valid context of the interrupted thread.
            let context = unsafe { &mut *context.cast::<libc::ucontext_t>() };
            #[cfg(target_arch = "x86_64")]
            {
                context.uc_mcontext.gregs[libc::REG_RIP as usize] += length;
            }
            #[cfg(target_arch = "aarch64")]
            {
                context.uc_mcontext.pc += length;
            }
            #[cfg(target_arch = "riscv64")]
            {
                context.uc_mcontext.__gregs[libc::REG_PC] += length;
            }
        }

        /// Executes an undefined instruction.
        fn undefined_instruction() {
            // SAFETY: The test's handler skips the instruction.
            unsafe {
                #[cfg(target_arch = "x86_64")]
                core::arch::asm!("ud2", options(nomem, nostack));
                #[cfg(target_arch = "aarch64")]
                core::arch::asm!("udf #0", options(nomem, nostack));
                #[cfg(target_arch = "riscv64")]
                core::arch::asm!(
                    ".option push",
                    ".option norvc",
                    "unimp",
                    ".option pop",
                    options(nomem, nostack)
                );
            }
        }

        const NAME: &str = "tests::chained_handler_resolves_traps_and_faults_in_filtered_process";
        if let Some(status) = reexec_test_for_status(NAME) {
            assert_eq!(status.code(), Some(0), "{status:?}");
            return;
        }
        for signum in [libc::SIGTRAP, libc::SIGILL] {
            // SAFETY: `action` is a valid action whose handler is async-signal-safe. The platform
            // chains to it.
            unsafe {
                let mut action: libc::sigaction = core::mem::zeroed();
                action.sa_flags = libc::SA_SIGINFO;
                action.sa_sigaction = skip_instruction as *const () as usize;
                assert_eq!(
                    libc::sigaction(signum, &raw const action, core::ptr::null_mut()),
                    0
                );
            }
        }
        let _platform = LinuxUserland::new();
        LinuxUserland::install_seccomp_filter(
            &[],
            &[],
            super::SeccompScope::AllThreads,
            None,
            None,
            false,
        );
        breakpoint();
        undefined_instruction();
        undefined_instruction();
        // SAFETY: Do not unwind through the test harness, so the parent sees the exit status.
        unsafe { libc::_exit(0) };
    }
}
