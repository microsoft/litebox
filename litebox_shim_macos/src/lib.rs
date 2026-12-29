// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Darwin BSD and Mach shim for AArch64 Mach-O guests.
//!
//! Guest mappings and file operations use LiteBox. A runtime provider may
//! supply dyld for dynamically linked programs, which then run their own
//! libSystem against this shim on a guest-private instance of the platform's
//! host dyld shared cache.
//!
//! Mach IPC is emulated per guest: the task has its own port name space,
//! messages between its ports queue in the shim, and its kernel objects
//! (task, thread, host, clocks, semaphores) are served by a typed MIG server.
//! No host Mach right is ever exposed to or used on behalf of the guest.
//!
//! Each guest thread runs on its own host thread. Networking, workqueue (GCD) threads and
//! signal delivery are not implemented; unimplemented calls fail closed with XNU's error,
//! logged once.

#![no_std]
#![cfg(target_arch = "aarch64")]

extern crate alloc;

use alloc::{collections::BTreeMap, ffi::CString, sync::Arc, vec, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use litebox::shim::{ContinueOperation, EnterShim, ExceptionInfo};
use litebox::{
    LiteBox,
    platform::PageManagementProvider,
    sync::{Mutex, RawSyncPrimitivesProvider},
};
use litebox_common_linux::{PtRegs, mm::VmemManager, vmem::VmFlags};
use litebox_common_macos::{
    KernReturn, PAGE_SIZE, SIGINT, SIGSEGV, STACK_ALIGNMENT, SyscallRequest, TaskParams,
    errno::Errno,
    loader::MachoLoaderError,
    shared_cache::{CacheDependency, HostSharedCache},
};
use litebox_platform::time::TimeProvider;

use syscalls::{HOST_SYSCTL_NAMES, HostSysctl};

const fn aarch64_rewrite_options() -> litebox_syscall_rewriter::RewriteOptions {
    #[cfg(target_os = "macos")]
    let host = litebox_trampoline::TargetHost::MacOs;
    #[cfg(not(target_os = "macos"))]
    let host = litebox_trampoline::TargetHost::Linux;
    litebox_syscall_rewriter::RewriteOptions::new(host, false)
}

mod loader;
pub mod shared_cache;
pub mod syscalls;
#[cfg(all(test, target_os = "macos"))]
mod tests;
mod thread;
mod wait;

/// Platform capabilities required for descriptor, page, gate, and wait management.
pub trait ShimPlatform:
    PageManagementProvider<PAGE_SIZE, Reservations = <Self as ShimPlatform>::VmemReservations>
    + RawSyncPrimitivesProvider
    + TimeProvider
    + litebox::platform::SignalProvider
    + litebox::platform::SystemInfoProvider
    + litebox::platform::ArchSpecificProvider
    + litebox::platform::ThreadProvider<ExecutionContext = PtRegs>
    + litebox_common_macos::MachClock
    + 'static
    + Sized
{
    type VmemReservations: litebox_common_linux::vmem::LinuxReservationStore<Self, PAGE_SIZE>;
}
impl<P> ShimPlatform for P
where
    P: PageManagementProvider<PAGE_SIZE>
        + RawSyncPrimitivesProvider
        + TimeProvider
        + litebox::platform::SignalProvider
        + litebox::platform::SystemInfoProvider
        + litebox::platform::ArchSpecificProvider
        + litebox::platform::ThreadProvider<ExecutionContext = PtRegs>
        + litebox_common_macos::MachClock
        + 'static
        + Sized,
    P::Reservations: litebox_common_linux::vmem::LinuxReservationStore<P, PAGE_SIZE>,
{
    type VmemReservations = P::Reservations;
}

/// XNU's default soft `RLIMIT_NOFILE` (`NOFILE`, bsd/sys/param.h).
pub const DEFAULT_OPEN_FILE_LIMIT: u32 = 256;

pub struct MacosShimBuilder<P: ShimPlatform> {
    platform: &'static P,
    litebox: LiteBox<P>,
    host_sysctls: Vec<HostSysctl>,
    random_source: bool,
}

impl<P: ShimPlatform> MacosShimBuilder<P> {
    /// Build a shim without a broker, so without file I/O or a random source:
    /// only static executables load, without the apple[] entropy keys.
    pub fn new(platform: &'static P) -> Self {
        Self::with_litebox(platform, LiteBox::new(platform), false)
    }

    /// Build a shim around an existing broker-backed LiteBox instance.
    /// `platform` must be the same platform used to construct `litebox`. The runner
    /// configures the broker process's `OpenFiles` limit and inherited descriptors.
    ///
    /// Loading requests the apple[] entropy keys from the broker's random
    /// source and fails with [`MachoLoaderError::Entropy`] if it cannot supply
    /// them.
    pub fn new_with_litebox(platform: &'static P, litebox: LiteBox<P>) -> Self {
        Self::with_litebox(platform, litebox, true)
    }

    fn with_litebox(platform: &'static P, litebox: LiteBox<P>, random_source: bool) -> Self {
        Self {
            platform,
            litebox,
            host_sysctls: Vec::new(),
            random_source,
        }
    }

    /// Mirror host sysctl nodes read-only into the guest. Each name must be
    /// in [`HOST_SYSCTL_NAMES`] and appear once.
    pub fn host_sysctls(mut self, sysctls: Vec<HostSysctl>) -> Result<Self, Errno> {
        for (index, sysctl) in sysctls.iter().enumerate() {
            if !HOST_SYSCTL_NAMES.contains(&sysctl.name)
                || !(2..=litebox_common_macos::CTL_MAXNAME).contains(&sysctl.mib.len())
                || sysctls[..index]
                    .iter()
                    .any(|other| other.name == sysctl.name)
            {
                return Err(Errno::EINVAL);
            }
        }
        self.host_sysctls = sysctls;
        Ok(self)
    }

    pub fn litebox(&self) -> &LiteBox<P> {
        &self.litebox
    }

    /// Open a runner-provided file directly in the guest's broker fd table, without
    /// exposing its name to guest path lookups by descriptor.
    pub fn inherit_file(
        &self,
        path: &str,
        access: litebox_broker_protocol::fs::FileAccessMode,
    ) -> Result<u32, Errno> {
        use litebox_broker_protocol::fs::{FileMode, FileOpenFlags};
        let mut context = litebox::fs::Context::new();
        context.set_acting_user(litebox_broker_protocol::fs::FileUser::ROOT);
        syscalls::file::open_fd(
            &self.litebox,
            &context,
            path,
            access,
            FileOpenFlags::HIDE_PATH,
            FileMode::empty(),
            false,
        )
    }

    pub fn build(self) -> MacosShim<P> {
        MacosShim {
            global: Arc::new(GlobalState {
                platform: self.platform,
                mm: VmemManager::new(self.platform),
                litebox: self.litebox,
                macho_mappings: Mutex::new(BTreeMap::new()),
                macho_patch_cache: Mutex::new(syscalls::mm::MachoPatchCache::default()),
                macho_trampolines: Mutex::new(BTreeMap::new()),
                maximum_protections: Mutex::new(syscalls::mm::MaximumProtections::default()),
                shared_cache_base: AtomicUsize::new(0),
                shared_cache_reservation: Mutex::new(None),
                shared_cache: Mutex::new(None),
                host_sysctls: self.host_sysctls,
                ipc: Mutex::new(syscalls::mach_ipc::IpcSpace::default()),
                restartable_ranges: Mutex::new(None),
                restartable_synchronizing: AtomicBool::new(false),
                reported_unsupported: Mutex::new(alloc::collections::BTreeSet::new()),
                reported_syscalls: Mutex::new(ReportedSyscalls::default()),
                next_thread_id: AtomicU64::new(FIRST_THREAD_ID),
                pthread_registration: Mutex::new(None),
                ulocks: Mutex::new(syscalls::ulock::UlockTable::default()),
                psynch: Mutex::new(syscalls::psynch::PsynchTable::default()),
                semaphores: Mutex::new(syscalls::semaphore::SemaphoreTable::default()),
                #[cfg(all(test, target_os = "macos"))]
                mapping_hook: syscalls::mm::hook::Slot::default(),
                #[cfg(all(test, target_os = "macos"))]
                waited_deadlines: Mutex::new(Vec::new()),
            }),
            random_source: self.random_source,
        }
    }
}

/// One guest address space. Loading consumes the shim; the entrypoints retain
/// its shared global state for the guest's lifetime.
pub struct MacosShim<P: ShimPlatform> {
    global: Arc<GlobalState<P>>,
    random_source: bool,
}

impl<P: ShimPlatform> MacosShim<P> {
    /// Load a self-contained static executable from the guest filesystem.
    /// Dynamic executables require [`Self::load_program_with_dyld`].
    ///
    /// `path` also supplies the startup apple vector's `executable_path` entry,
    /// independently of `argv[0]`. Requires read access; execute permissions are not checked.
    pub fn load_program(
        self,
        params: TaskParams,
        path: &str,
        argv: Vec<CString>,
        envp: Vec<CString>,
    ) -> Result<LoadedProgram<P>, MachoLoaderError> {
        self.load(params, path, None, None, argv, envp)
            .map(|(program, _)| program)
    }

    /// Load a dynamically linked executable with a runtime-provided dyld image.
    /// Like every other guest image, an unrewritten dyld is rewritten during
    /// loading and an AOT-rewritten dyld must carry valid rewrite metadata.
    ///
    /// Without `image`, the executable is read from `path` in the guest
    /// filesystem. Installs a guest-private instance of the platform's verified
    /// host shared cache.
    pub fn load_program_with_dyld(
        self,
        params: TaskParams,
        path: &str,
        image: Option<&[u8]>,
        dyld: &[u8],
        argv: Vec<CString>,
        envp: Vec<CString>,
    ) -> Result<LoadedProgram<P>, MachoLoaderError>
    where
        P: HostSharedCache,
    {
        let host_cache = self.global.platform.host_shared_cache().map_err(|error| {
            MachoLoaderError::SharedCache(error.context("preparing the guest shared cache"))
        })?;
        let (program, dependencies) = self.load(params, path, image, Some(dyld), argv, envp)?;
        program
            .install_host_shared_cache(host_cache, &dependencies)
            .map_err(MachoLoaderError::SharedCache)?;
        Ok(program)
    }

    /// Load a self-contained static executable snapshot without file I/O.
    ///
    /// `path` supplies only the startup apple vector's `executable_path` entry;
    /// it is not opened and need not match `argv[0]`.
    pub fn load_program_from_bytes(
        self,
        params: TaskParams,
        path: &str,
        image: &[u8],
        argv: Vec<CString>,
        envp: Vec<CString>,
    ) -> Result<LoadedProgram<P>, MachoLoaderError> {
        self.load(params, path, Some(image), None, argv, envp)
            .map(|(program, _)| program)
    }

    fn load(
        self,
        params: TaskParams,
        path: &str,
        image: Option<&[u8]>,
        dyld: Option<&[u8]>,
        argv: Vec<CString>,
        envp: Vec<CString>,
    ) -> Result<(LoadedProgram<P>, Vec<CacheDependency>), MachoLoaderError> {
        let random_source = self.random_source;
        let process = Process::new();
        let task = Task::new_main(self.global, params, process.clone());
        let (initial_ctx, dependencies) =
            loader::load(&task, path, image, dyld, random_source, &argv, &envp)?;
        let program = LoadedProgram {
            entrypoints: MacosShimEntrypoints {
                task,
                _not_send: core::marker::PhantomData,
            },
            process,
            initial_ctx,
        };
        Ok((program, dependencies))
    }
}

/// A guest process; it can outlive the task without retaining its mappings or FDs.
pub struct Process<P: ShimPlatform>(Arc<ProcessState<P>>);

impl<P: ShimPlatform> Clone for Process<P> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<P: ShimPlatform> Process<P> {
    fn new() -> Self {
        Self(Arc::new(ProcessState {
            exit_status: AtomicI32::new(-1),
            live_threads: <P::RawMutex as litebox_platform::sync::RawMutex>::INIT,
            threads: Mutex::new(BTreeMap::new()),
            pausing: <P::RawMutex as litebox_platform::sync::RawMutex>::INIT,
            unpaused_threads: <P::RawMutex as litebox_platform::sync::RawMutex>::INIT,
        }))
    }

    pub fn exit_status(&self) -> Option<i32> {
        let status = self.0.exit_status.load(Ordering::Acquire);
        (status >= 0).then_some(status)
    }

    pub fn wait_for_exit(&self) -> Option<i32> {
        use litebox_platform::sync::RawMutex as _;
        let live = &self.0.live_threads;
        loop {
            let count = live.underlying_atomic().load(Ordering::Acquire);
            if count == 0 {
                return self.exit_status();
            }
            let _ = live.block(count);
        }
    }

    fn record_exit(&self, status: i32) -> bool {
        self.0
            .exit_status
            .compare_exchange(-1, status, Ordering::SeqCst, Ordering::Acquire)
            .is_ok()
    }
}

struct ProcessState<P: ShimPlatform> {
    /// -1 until the process exits.
    exit_status: AtomicI32,
    /// Guest threads that have not left the task; changed only under `threads`.
    live_threads: P::RawMutex,
    threads: Mutex<P, BTreeMap<ThreadId, Arc<GuestThread<P>>>>,
    /// 1 while a thread pauses the others ([`Task::pause_other_threads`]), which block on it;
    /// changed only under `threads`.
    pausing: P::RawMutex,
    /// Live threads not paused, which a pausing thread waits to be only itself; changed only
    /// under `threads`.
    unpaused_threads: P::RawMutex,
}

pub struct LoadedProgram<P: ShimPlatform> {
    // Private: guest code runs only after `into_parts` consumes the program.
    entrypoints: MacosShimEntrypoints<P>,
    pub process: Process<P>,
    pub initial_ctx: PtRegs,
}

impl<P: ShimPlatform> LoadedProgram<P> {
    /// Take the program apart to run it.
    pub fn into_parts(self) -> (MacosShimEntrypoints<P>, Process<P>, PtRegs) {
        (self.entrypoints, self.process, self.initial_ctx)
    }
}

pub struct MacosShimEntrypoints<P: ShimPlatform> {
    task: Task<P>,
    // A bound task cannot be moved to another host thread.
    _not_send: core::marker::PhantomData<*const ()>,
}

/// The shim's lock order (a lock is taken only under locks earlier in the list):
///
/// 1. a pause of the other threads ([`Task::pause_other_threads`]), begun holding no lock: a
///    sibling may hold any lock until its pause point, where it holds none;
/// 2. `macho_mappings`, XNU's map lock: held across a whole address-space change;
/// 3. `ulocks`, then `psynch`;
/// 4. `macho_trampolines`, then `shared_cache`, then `shared_cache_reservation`;
///    `maximum_protections`, only under `macho_mappings`;
/// 5. the page manager's vmem lock (`mm`), released before a mapping's initializer runs;
/// 6. `ipc` (taken under `ulocks` to resolve an owner), then `semaphores` (a semaphore trap
///    locks the table before it releases `ipc`);
/// 7. leaves: each [`GuestThread`]'s `abort` (taken under `ulocks`, `ipc` and `semaphores` to
///    pass by a queued waiter whose abort is pending), `ProcessState::threads`,
///    `restartable_ranges`, `pthread_registration`, `reported_unsupported`,
///    `reported_syscalls`, and each [`GuestThread`]'s `interrupt`.
///
/// Under any of these a thread may wake another (platform wait-state locks). Exit and a
/// pause copy threads out of the registry and lock each `interrupt` without it.
struct GlobalState<P: ShimPlatform> {
    platform: &'static P,
    litebox: LiteBox<P>,
    mm: VmemManager<P, PAGE_SIZE>,
    macho_mappings: Mutex<P, BTreeMap<usize, syscalls::mm::MachoMapping>>,
    macho_patch_cache: Mutex<P, syscalls::mm::MachoPatchCache>,
    macho_trampolines: Mutex<P, BTreeMap<usize, syscalls::mm::MachoRuntimeTrampoline>>,
    maximum_protections: Mutex<P, syscalls::mm::MaximumProtections>,
    /// Base of the installed shared cache for `shared_region_check_np`; 0 before installation.
    shared_cache_base: AtomicUsize,
    shared_cache_reservation: Mutex<P, Option<core::ops::Range<usize>>>,
    shared_cache: Mutex<P, Option<shared_cache::SharedCacheState>>,
    host_sysctls: Vec<HostSysctl>,
    ipc: Mutex<P, syscalls::mach_ipc::IpcSpace>,
    /// `task_restartable_ranges_register` state.
    restartable_ranges: Mutex<P, Option<Vec<syscalls::mig::RestartableRange>>>,
    /// `task_rr_in_flight`: a restartable-ranges synchronize is in flight.
    restartable_synchronizing: AtomicBool,
    /// `(feature, id)` pairs [`Task::log_unsupported_once`] logged.
    reported_unsupported: Mutex<P, alloc::collections::BTreeSet<(&'static str, i64)>>,
    reported_syscalls: Mutex<P, ReportedSyscalls>,
    next_thread_id: AtomicU64,
    pthread_registration: Mutex<P, Option<syscalls::thread::PthreadRegistration>>,
    ulocks: Mutex<P, syscalls::ulock::UlockTable<P>>,
    psynch: Mutex<P, syscalls::psynch::PsynchTable<P>>,
    semaphores: Mutex<P, syscalls::semaphore::SemaphoreTable<P>>,
    /// Test hook run at each [`syscalls::mm::hook::Point`] on the thread that set it.
    #[cfg(all(test, target_os = "macos"))]
    mapping_hook: syscalls::mm::hook::Slot,
    /// The deadline each guest wait past [`syscalls::mm::hook::Point::GuestWaiting`] was given.
    #[cfg(all(test, target_os = "macos"))]
    waited_deadlines: Mutex<P, Vec<Option<P::Instant>>>,
}

/// `thread_tid`: a system-wide unique 64-bit thread ID.
pub(crate) type ThreadId = u64;

const FIRST_THREAD_ID: ThreadId = 1 << 32;

/// Fixed-size record of the unsupported syscall selectors already logged, so a
/// guest cycling through selectors cannot grow host memory: one bit per BSD
/// number and Mach trap in XNU's tables, and one flag shared by all others.
#[derive(Default)]
struct ReportedSyscalls {
    bsd: [u64; Self::BSD_SELECTORS / 64],
    mach: [u64; Self::MACH_TRAPS / 64],
    other: bool,
}

impl ReportedSyscalls {
    /// Covers XNU's `nsysent` (about 560) with room to grow.
    const BSD_SELECTORS: usize = 1024;
    /// `MACH_TRAP_TABLE_COUNT`.
    const MACH_TRAPS: usize = 128;

    /// Records `selector` (x16) and returns whether it was not yet reported.
    /// Selectors outside both tables share one report.
    fn first_report(&mut self, selector: usize) -> bool {
        let low = selector & 0xffff_ffff;
        let (bits, index) = if litebox_common_macos::syscall::is_mach_trap_selector(selector) {
            (&mut self.mach[..], low.wrapping_neg() & 0xffff_ffff)
        } else {
            (&mut self.bsd[..], low)
        };
        let Some(word) = bits.get_mut(index / 64) else {
            return !core::mem::replace(&mut self.other, true);
        };
        let bit = 1u64 << (index % 64);
        let first = *word & bit == 0;
        *word |= bit;
        first
    }
}

impl<P: ShimPlatform> Drop for GlobalState<P> {
    fn drop(&mut self) {
        // SAFETY: the last task/loader owner is gone, so none of these mappings
        // are executing or borrowed. Vmem's platform reservations have empty
        // flags; our anonymous mappings have VM_MAY_ACCESS_FLAGS, even guards.
        for (range, flags) in self.mm.mappings() {
            if !flags.intersects(VmFlags::VM_MAY_ACCESS_FLAGS) {
                continue;
            }
            let ptr = litebox_common_macos::user_pointers::UserPtrMut::from_usize(range.start)
                .to_platform_ptr::<P>();
            // Best effort during Drop, including unwinding: a failed unmap
            // must not cause a second panic or prevent releasing later ranges.
            if let Err(error) = unsafe { self.mm.remove_pages(ptr, range.len()) } {
                litebox_util_log::warn!(error:? = error; "failed to release macOS guest mapping");
            }
        }
    }
}

/// XNU's `thread` and `uthread` state that other threads reach.
struct GuestThread<P: ShimPlatform> {
    id: ThreadId,
    port: syscalls::mach_ipc::PortId,
    /// `uu_sigmask`; guest signals are never delivered.
    signal_mask: AtomicU32,
    /// `uu_flag`'s signal and cancellation bits ([`syscalls::cancel::ut`]); other threads set
    /// bits with atomic read-modify-writes.
    flags: AtomicU32,
    /// `TH_SFLAG_ABORTSAFELY`, with the instant it was posted: ends abort-safe waits until it
    /// is taken or the thread returns to the guest. Only this thread clears it, never while
    /// queued, so wakers that read it under the queue's lock pass the waiter by.
    abort: Mutex<P, Option<P::Instant>>,
    /// `machine.cthread_self`: the TSD base.
    tsd_base: AtomicUsize,
    /// Set when the thread first enters the shim.
    interrupt: Mutex<P, Option<litebox::event::wait::ThreadHandle<P>>>,
    /// `AST_RESET_PCS`: reset the PC before the thread next returns to the guest.
    reset_pcs: AtomicBool,
}

/// A guest thread's own state, used only by that thread.
struct ThreadState<P: ShimPlatform> {
    guest: Arc<GuestThread<P>>,
    wait_state: litebox::event::wait::WaitState<P>,
    /// Set by `bsdthread_create`; installed when the thread first enters the shim.
    start: core::cell::Cell<Option<usize>>,
    /// Set when the thread first enters the shim.
    started: core::cell::Cell<bool>,
    /// Set by `bsdthread_terminate`: the thread never returns to the guest.
    terminated: core::cell::Cell<bool>,
    /// `uus_bsdthread_terminate`: the join ulock's address and the thread's port name.
    join_ulock: core::cell::Cell<Option<(usize, litebox_common_macos::syscall::MachPortName)>>,
    /// Bits a failing syscall returns above its errno in x0 (`ECVCLEARED`, `ECVPREPOST`).
    error_bits: core::cell::Cell<u32>,
}

struct Task<P: ShimPlatform> {
    global: Arc<GlobalState<P>>,
    params: TaskParams,
    process: Process<P>,
    thread: ThreadState<P>,
    /// `None` once the thread has left the task.
    live: Option<thread::LiveThread<P>>,
}

impl<P: ShimPlatform> Task<P> {
    /// Interrupted by process exit, a host signal (Ctrl-C) and a pending safe abort (XNU's
    /// `PCATCH`). A pause holds the wait in its interrupt check without ending it.
    fn wait_cx(&self) -> litebox::event::wait::WaitContext<'_, P> {
        self.thread
            .wait_state
            .context()
            .with_check_for_interrupt(self)
    }

    /// A host signal ends the guest like `SIGINT`: the shim does not deliver signals to guest handlers.
    fn take_host_signal(&self) -> bool {
        let mut pending = false;
        self.global
            .platform
            .take_pending_signals(|_| pending = true);
        if pending {
            self.exit_process(128 + SIGINT);
        }
        pending
    }
}

impl<P: ShimPlatform> litebox::event::wait::CheckForInterrupt for Task<P> {
    fn check_for_interrupt(&self) -> bool {
        self.wait_while_paused();
        self.take_host_signal()
            || self.process.exit_status().is_some()
            || self.thread.guest.abort_pending()
    }
}

const MAX_KERNEL_BUF_SIZE: usize = 64 * 1024;

// Normalize typed syscall handler results for register write-back.
trait ToSyscallResult {
    fn to_syscall_result(self) -> Result<usize, Errno>;
}
impl ToSyscallResult for Result<(), Errno> {
    fn to_syscall_result(self) -> Result<usize, Errno> {
        self.map(|()| 0)
    }
}
impl ToSyscallResult for Result<usize, Errno> {
    fn to_syscall_result(self) -> Result<usize, Errno> {
        self
    }
}
impl ToSyscallResult for Result<u32, Errno> {
    fn to_syscall_result(self) -> Result<usize, Errno> {
        self.map(|v| v as usize)
    }
}

impl<P: ShimPlatform> Task<P> {
    fn handle_syscall_request(&self, ctx: &mut PtRegs) {
        // BSD calls report errno through carry. Mach traps update x0 without
        // changing condition flags.
        const CARRY: u64 = 1 << 29;
        if litebox_common_macos::syscall::is_platform_syscall_selector(ctx.regs[16]) {
            self.handle_platform_syscall(ctx);
            return;
        }
        let is_mach = litebox_common_macos::syscall::is_mach_trap_selector(ctx.regs[16]);
        if !is_mach {
            self.enter_bsd_call();
        }
        let result = self.do_syscall(ctx);
        if !is_mach {
            self.leave_bsd_call();
        }
        let error_bits = self.thread.error_bits.take();
        litebox_util_log::trace!(
            number:? = ctx.regs[16].cast_signed(),
            args:? = format_args!("{:x?}", &ctx.regs[..6]),
            pc:? = format_args!("{:#x}", ctx.pc),
            lr:? = format_args!("{:#x}", ctx.regs[30]),
            result:? = result;
            "Darwin syscall"
        );
        match result {
            Ok(value) => {
                ctx.regs[0] = value;
                if !is_mach {
                    ctx.pstate &= !CARRY;
                }
            }
            Err(error) => {
                if is_mach {
                    // A trap XNU has but the shim does not implement reports
                    // KERN_NOT_SUPPORTED; malformed arguments are invalid.
                    ctx.regs[0] = if error == Errno::ENOSYS {
                        KernReturn::NOT_SUPPORTED
                    } else {
                        KernReturn::INVALID_ARGUMENT
                    }
                    .into();
                } else {
                    ctx.regs[0] = error.raw() | error_bits as usize;
                    ctx.pstate |= CARRY;
                }
            }
        }
    }

    /// XNU's AArch64 `platform_syscall`: only the get path writes x0, and no
    /// path changes the condition flags.
    fn handle_platform_syscall(&self, ctx: &mut PtRegs) {
        use litebox::platform::ArchSpecificRegister;
        use litebox_common_macos::syscall::PlatformSyscall;

        let platform = self.global.platform;
        match PlatformSyscall::from_args(ctx.regs[0], ctx.regs[3]) {
            PlatformSyscall::SetCthreadSelf { tsd_base } => {
                // machine_thread_set_tsd_base: addresses beyond the map become 0.
                let tsd_base = if tsd_base > P::TASK_ADDR_MAX {
                    0
                } else {
                    tsd_base
                };
                if let Err(error) =
                    platform.set_arch_specific_register(&ArchSpecificRegister::TpidrroEl0, tsd_base)
                {
                    litebox_util_log::error!(error:?; "cannot set the guest TSD base");
                    self.exit_process(128 + SIGSEGV);
                } else {
                    self.thread
                        .guest
                        .tsd_base
                        .store(tsd_base, Ordering::Relaxed);
                }
            }
            PlatformSyscall::GetCthreadSelf => {
                match platform.get_arch_specific_register(&ArchSpecificRegister::TpidrroEl0) {
                    Ok(tsd_base) => ctx.regs[0] = tsd_base,
                    Err(error) => {
                        litebox_util_log::error!(error:?; "cannot read the guest TSD base");
                        self.exit_process(128 + SIGSEGV);
                    }
                }
            }
            PlatformSyscall::Ignored { code } => {
                litebox_util_log::debug!(code:?; "ignored Darwin platform syscall");
            }
        }
    }

    fn do_syscall(&self, ctx: &PtRegs) -> Result<usize, Errno> {
        if litebox_common_macos::syscall::is_cancelable_bsd(ctx.regs[16]) {
            self.testcancel()?;
        }
        let request = SyscallRequest::try_from_raw(ctx.regs[16], ctx, |args| {
            if self
                .global
                .reported_syscalls
                .lock()
                .first_report(ctx.regs[16])
            {
                litebox_util_log::warn!(feature:% = args; "unsupported");
            }
        })?;
        match request {
            SyscallRequest::Exit { status } => {
                self.sys_exit(status);
                Ok(0)
            }
            SyscallRequest::Read { fd, buf, count } => {
                let fd = self.guest_fd(fd)?;
                let length = Self::io_length(count)?;
                let mut bytes = vec![0; length];
                let size = self.do_read(fd, &mut bytes, None)?;
                if size != 0 {
                    buf.copy_from_slice::<P>(0, &bytes[..size])
                        .ok_or(Errno::EFAULT)?;
                }
                Ok(size)
            }
            SyscallRequest::Write { fd, buf, count } => {
                let fd = self.guest_fd(fd)?;
                let length = Self::io_length(count)?;
                if length == 0 {
                    return self.do_write(fd, &[]);
                }
                let bytes = buf.to_owned_slice::<P>(length).ok_or(Errno::EFAULT)?;
                self.do_write(fd, &bytes)
            }
            SyscallRequest::Open { path, flags, mode } => {
                let path = Self::read_path(path)?;
                self.sys_open(&path, flags, mode).to_syscall_result()
            }
            SyscallRequest::Openat {
                dirfd,
                path,
                flags,
                mode,
            } => {
                let path = Self::read_path(path)?;
                self.sys_openat(dirfd, &path, flags, mode)
                    .to_syscall_result()
            }
            SyscallRequest::Ioctl { fd, arg } => self.sys_ioctl(fd, arg).to_syscall_result(),
            SyscallRequest::Close { fd } => self.sys_close(fd).to_syscall_result(),
            SyscallRequest::Dup { fd } => self.sys_dup(fd).to_syscall_result(),
            SyscallRequest::Dup2 { old, new } => self.sys_dup2(old, new).to_syscall_result(),
            SyscallRequest::Fcntl { fd, arg } => self.sys_fcntl(fd, arg),
            SyscallRequest::Sysctl {
                name,
                name_length,
                old_value,
                old_length,
                new_value,
                new_length,
            } => self.sys_sysctl(
                name,
                name_length,
                old_value,
                old_length,
                new_value,
                new_length,
            ),
            SyscallRequest::Fsctl {
                path,
                command,
                data,
                options,
            } => {
                let path = Self::read_path(path)?;
                self.sys_fsctl(&path, command, data, options)
                    .to_syscall_result()
            }
            SyscallRequest::Mmap {
                address,
                length,
                protection,
                flags,
                fd,
                offset,
            } => self
                .sys_mmap(address, length, protection, flags, fd, offset)
                .to_syscall_result(),
            SyscallRequest::Munmap { address, length } => {
                self.sys_munmap(address, length).to_syscall_result()
            }
            SyscallRequest::Mprotect {
                address,
                length,
                protection,
            } => self
                .sys_mprotect(address, length, protection)
                .to_syscall_result(),
            SyscallRequest::Access { path, mode } => {
                let path = Self::read_path(path)?;
                self.sys_access(&path, mode).to_syscall_result()
            }
            SyscallRequest::CrossarchTrap { name } => {
                Self::sys_crossarch_trap(name).to_syscall_result()
            }
            SyscallRequest::Sigprocmask {
                how,
                mask,
                old_mask,
            } => self
                .sys_sigprocmask(how, mask, old_mask)
                .to_syscall_result(),
            SyscallRequest::DisableThreadsignal => {
                self.sys_disable_threadsignal();
                Ok(0)
            }
            SyscallRequest::PthreadMarkcancel { thread } => {
                self.sys_pthread_markcancel(thread).to_syscall_result()
            }
            SyscallRequest::PthreadCanceled { action } => {
                self.sys_pthread_canceled(action).to_syscall_result()
            }
            SyscallRequest::SemwaitSignal {
                cancelable,
                semaphore,
                signal,
                timeout,
            } => self
                .sys_semwait_signal(cancelable, semaphore, signal, timeout)
                .to_syscall_result(),
            SyscallRequest::BsdthreadRegister {
                threadstart,
                pthread_size,
                data,
                data_size,
            } => self
                .sys_bsdthread_register(threadstart, pthread_size, data, data_size)
                .to_syscall_result(),
            SyscallRequest::BsdthreadCreate {
                function,
                argument,
                stack,
                pthread,
                flags,
            } => self.sys_bsdthread_create(function, argument, stack, pthread, flags),
            SyscallRequest::BsdthreadTerminate {
                stack,
                size,
                port,
                sema_or_ulock,
            } => {
                self.sys_bsdthread_terminate(stack, size, port, sema_or_ulock);
                Ok(0)
            }
            SyscallRequest::UlockWait {
                opcode,
                flags,
                address,
                value,
                timeout,
            } => self.sys_ulock_wait(opcode, flags, address, value, timeout),
            SyscallRequest::UlockWake {
                opcode,
                flags,
                address,
                wake_value,
            } => self.sys_ulock_wake(opcode, flags, address, wake_value),
            SyscallRequest::PsynchMutex {
                drop,
                mutex,
                mgen,
                ugen,
                flags,
            } => self.sys_psynch_mutex(drop, mutex, mgen, ugen, flags),
            SyscallRequest::PsynchCvsignal {
                cv,
                cvlsgen,
                cvudgen,
                thread_port,
                flags,
            } => self.sys_psynch_cvsignal(
                cv,
                cvlsgen,
                cvudgen,
                thread_port.map(|port| port.0),
                flags,
            ),
            SyscallRequest::PsynchCvwait {
                cv,
                cvlsgen,
                cvugen,
                mutex,
                mugen,
                flags,
                seconds,
                nanoseconds,
            } => self
                .sys_psynch_cvwait(
                    cv,
                    cvlsgen,
                    cvugen,
                    mutex,
                    mugen,
                    flags,
                    seconds,
                    nanoseconds,
                )
                .map_err(|(error, bits)| {
                    self.thread.error_bits.set(bits);
                    error
                }),
            SyscallRequest::PsynchCvclrprepost {
                cv,
                cvgen,
                cvugen,
                cvsgen,
                preposeq,
                flags,
            } => self.sys_psynch_cvclrprepost(cv, cvgen, cvugen, cvsgen, preposeq, flags),
            SyscallRequest::Csops {
                pid,
                operation,
                buffer,
                size,
                audit_token,
            } => self
                .sys_csops(pid, operation, buffer, size, audit_token)
                .to_syscall_result(),
            SyscallRequest::Issetugid => Ok(Self::sys_issetugid()),
            SyscallRequest::Stat64 {
                path,
                buffer,
                follow,
            } => {
                let path = Self::read_path(path)?;
                self.sys_stat64(&path, buffer, follow).to_syscall_result()
            }
            SyscallRequest::Fstat64 { fd, buffer } => {
                self.sys_fstat64(fd, buffer).to_syscall_result()
            }
            SyscallRequest::MacSyscall {
                policy,
                call,
                argument: _,
            } => Self::sys_mac_syscall(policy, call).to_syscall_result(),
            SyscallRequest::Csrctl {
                operation,
                buffer,
                size,
            } => Self::sys_csrctl(operation, buffer, size).to_syscall_result(),
            SyscallRequest::AbortWithPayload {
                reason_namespace,
                reason_code,
                reason_string,
            } => {
                self.sys_abort_with_payload(reason_namespace, reason_code, reason_string);
                Ok(0)
            }
            SyscallRequest::TerminateWithPayload {
                pid,
                reason_namespace,
                reason_code,
                reason_string,
            } => self
                .sys_terminate_with_payload(pid, reason_namespace, reason_code, reason_string)
                .to_syscall_result(),
            SyscallRequest::MapWithLinkingNp => {
                // XNU fails this with EINVAL once dyld disabled it or when no
                // page-in linking pager is available; dyld then applies the
                // fixups itself.
                Err(Errno::EINVAL)
            }
            SyscallRequest::Getpid => Ok(self.sys_getpid().cast_unsigned() as usize),
            SyscallRequest::Getppid => Ok(self.sys_getppid().cast_unsigned() as usize),
            SyscallRequest::Getuid => Ok(self.sys_getuid() as usize),
            SyscallRequest::Geteuid => Ok(self.sys_geteuid() as usize),
            SyscallRequest::Getgid => Ok(self.sys_getgid() as usize),
            SyscallRequest::Getegid => Ok(self.sys_getegid() as usize),
            SyscallRequest::ThreadSelfid => {
                Ok(usize::try_from(self.thread.guest.id).expect("AArch64 thread IDs fit in usize"))
            }
            SyscallRequest::Gettimeofday {
                time,
                zone,
                mach_absolute_time,
            } => self
                .sys_gettimeofday(time, zone, mach_absolute_time)
                .to_syscall_result(),
            SyscallRequest::Getentropy { buffer, count } => self.sys_getentropy(buffer, count),
            SyscallRequest::MachVmAllocate {
                target,
                address,
                size,
                flags,
            } => Ok(self
                .sys_mach_vm_allocate(target, address, size, flags)
                .into()),
            SyscallRequest::MachVmDeallocate {
                target,
                address,
                size,
            } => Ok(self.sys_mach_vm_deallocate(target, address, size).into()),
            SyscallRequest::MachVmProtect {
                target,
                address,
                size,
                set_maximum,
                protection,
            } => Ok(self
                .sys_mach_vm_protect(target, address, size, set_maximum, protection)
                .into()),
            SyscallRequest::MachVmMap {
                target,
                address,
                size,
                mask,
                flags,
                current_protection,
            } => Ok(self
                .sys_mach_vm_map(target, address, size, mask, flags, current_protection)
                .into()),
            SyscallRequest::MachTaskSelf => Ok(self.sys_task_self()),
            SyscallRequest::MachThreadSelf => Ok(self.sys_thread_self()),
            SyscallRequest::MachHostSelf => Ok(self.sys_host_self()),
            SyscallRequest::MachReplyPort => Ok(self.sys_mach_reply_port()),
            SyscallRequest::MachPortAllocate {
                target,
                right,
                name,
            } => Ok(self.sys_mach_port_allocate(target, right, name).into()),
            SyscallRequest::MachPortDeallocate { target, name } => {
                Ok(self.sys_mach_port_deallocate(target, name).into())
            }
            SyscallRequest::MachPortModRefs {
                target,
                name,
                right,
                delta,
            } => Ok(self
                .sys_mach_port_mod_refs(target, name, right, delta)
                .into()),
            SyscallRequest::MachPortInsertRight {
                target,
                name,
                poly,
                poly_disposition,
            } => Ok(self
                .sys_mach_port_insert_right(target, name, poly, poly_disposition)
                .into()),
            SyscallRequest::MachPortConstruct {
                target,
                options,
                context,
                name,
            } => Ok(self
                .sys_mach_port_construct(target, options, context, name)
                .into()),
            SyscallRequest::MachPortDestruct {
                target,
                name,
                send_right_delta,
                guard,
            } => Ok(self
                .sys_mach_port_destruct(target, name, send_right_delta, guard)
                .into()),
            SyscallRequest::MachMsg2 {
                data,
                options,
                header,
                send_size,
                descriptor_count,
                receive_name,
                receive_size,
                priority: _,
                timeout,
            } => Ok(self.sys_mach_msg2(
                data,
                options,
                header,
                send_size,
                descriptor_count,
                receive_name,
                receive_size,
                timeout,
            ) as usize),
            SyscallRequest::SemaphoreSignal { semaphore } => {
                Ok(self.sys_semaphore_signal(semaphore).into())
            }
            SyscallRequest::SemaphoreWait { semaphore, timeout } => {
                Ok(self.sys_semaphore_wait(semaphore, timeout).into())
            }
            SyscallRequest::SharedRegionCheckNp { start_address } => self
                .sys_shared_region_check_np(start_address)
                .to_syscall_result(),
            SyscallRequest::SharedRegionMapAndSlide2Np {
                files_count,
                files,
                mappings_count,
                mappings,
            } => self
                .sys_shared_region_map_and_slide_2_np(files_count, files, mappings_count, mappings)
                .to_syscall_result(),
            SyscallRequest::MachAbsoluteTime => Ok(self.sys_mach_absolute_time()),
            SyscallRequest::MachTimebaseInfo { info } => {
                Ok(self.sys_mach_timebase_info(info).into())
            }
            SyscallRequest::MachWaitUntil { deadline } => {
                Ok(self.sys_mach_wait_until(deadline).into())
            }
        }
    }

    fn io_length(count: usize) -> Result<usize, Errno> {
        // XNU limits each read/write request to INT_MAX bytes.
        if count > core::ffi::c_int::MAX.cast_unsigned() as usize {
            return Err(Errno::EINVAL);
        }
        Ok(count.min(MAX_KERNEL_BUF_SIZE))
    }

    fn leave_guest(&self) {
        self.thread.wait_state.finish_running_guest();
    }

    /// Arms interruption of guest execution, so a process exit or a pause from here on
    /// reaches the thread at its next shim entry.
    fn continuation(&self, ctx: &mut PtRegs) -> ContinueOperation {
        if self.thread.terminated.get() {
            return ContinueOperation::Terminate;
        }
        if !ctx.pc.is_multiple_of(size_of::<u32>()) || !ctx.sp.is_multiple_of(STACK_ALIGNMENT) {
            self.exit_process(128 + SIGSEGV);
            return ContinueOperation::Terminate;
        }
        // Checked once interruptible: a pausing thread either interrupts this one or is seen.
        let resume = self.thread.wait_state.prepare_to_run_guest(|| {
            self.wait_while_paused();
            self.reset_pcs(ctx);
            self.clear_abort();
            #[cfg(all(test, target_os = "macos"))]
            self.global
                .mapping_hook
                .reach(syscalls::mm::hook::Point::PauseChecked);
            !self.take_host_signal() && self.process.exit_status().is_none()
        });
        if resume {
            ContinueOperation::Resume
        } else {
            ContinueOperation::Terminate
        }
    }
}

impl<P: ShimPlatform> EnterShim for MacosShimEntrypoints<P> {
    type ExecutionContext = PtRegs;

    fn init(&self, ctx: &mut PtRegs) -> ContinueOperation {
        self.task.start_thread();
        self.task.continuation(ctx)
    }

    fn syscall(&self, ctx: &mut PtRegs) -> ContinueOperation {
        self.task.leave_guest();
        // An interrupt for a recorded exit can be delivered as a racing syscall instead.
        if self.task.process.exit_status().is_none() {
            self.task.handle_syscall_request(ctx);
        }
        self.task.continuation(ctx)
    }

    fn exception(&self, ctx: &mut PtRegs, info: &ExceptionInfo) -> ContinueOperation {
        self.task.leave_guest();
        if self.task.process.exit_status().is_some() {
            return self.task.continuation(ctx);
        }
        if info.exception == litebox::shim::Exception::DATA_ABORT_LOWER_EL
            && (self.task.page_in_shared_cache(info.fault_address)
                || self
                    .task
                    .shared_cache_fault_resolved(info.fault_address, info.esr))
        {
            // Retry the access, like a page fault resolved by the kernel.
            return self.task.continuation(ctx);
        }
        // Syscalls enter through the rewriter's direct callback.
        let in_shared_cache = |address: usize| {
            let cache = self.task.global.shared_cache.lock();
            let range = &cache.as_ref()?.range;
            range
                .contains(&address)
                .then(|| alloc::format!("shared cache +{:#x}", address - range.start))
        };
        litebox_util_log::error!(
            exception:? = info,
            pc:? = ctx.pc,
            lr:? = ctx.regs[30],
            fault_in:? = in_shared_cache(info.fault_address),
            pc_in:? = in_shared_cache(ctx.pc),
            lr_in:? = in_shared_cache(ctx.regs[30]);
            "unhandled macOS guest exception"
        );
        self.task.exit_process(128 + SIGSEGV);
        ContinueOperation::Terminate
    }

    fn interrupt(&self, ctx: &mut PtRegs) -> ContinueOperation {
        self.task.leave_guest();
        self.task.continuation(ctx)
    }
}
