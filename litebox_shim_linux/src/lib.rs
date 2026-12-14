// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A shim that provides a Linux-compatible ABI via LiteBox.
//!
//! This shim is generic over the choice of [LiteBox platform](../litebox/platform/index.html).
//! The concrete platform is threaded in by the runner via [`LinuxShimBuilder::new`].

#![no_std]
#![expect(
    clippy::unused_self,
    reason = "by convention, syscalls and related methods take &self even if unused"
)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use core::cell::{Cell, RefCell};
use core::ops::Deref;
use guest_buffer::{GuestReadBuffer, GuestWriteBuffer};
use litebox::mm::page::{NonZeroAddress, NonZeroPageSize};
use litebox::{
    LiteBox,
    platform::{RawConstPointer, RawPointerProvider},
    shim::ContinueOperation,
    sync::Mutex,
    sync::futex::FutexManager,
    user_pointers::{UserPtr, UserPtrMut},
    utils::{ReinterpretSignedExt as _, ReinterpretUnsignedExt as _},
};
use litebox_broker_protocol::process::ProcessExitStatus;
use litebox_common_linux::{
    FcntlArg, IoReadVec, IoWriteVec, IoctlArg, PAGE_SIZE, PrctlArg, SyscallRequest,
    errno::Errno,
    mm::VmemManager,
    vmem::{CreatePagesFlags, MappingError, VmemUnmapError},
};
use litebox_platform::time::TimeProvider;
use syscalls::signal::SyscallRestart;

#[cfg(all(
    target_os = "linux",
    target_arch = "aarch64",
    feature = "aarch64_pacga",
    feature = "aarch64_virtualize_x18"
))]
compile_error!("aarch64_pacga is incompatible with aarch64_virtualize_x18 on Linux AArch64");

#[cfg(target_arch = "aarch64")]
const fn aarch64_rewrite_options() -> litebox_syscall_rewriter::RewriteOptions {
    #[cfg(target_os = "macos")]
    let host = litebox_trampoline::TargetHost::MacOs;
    #[cfg(not(target_os = "macos"))]
    let host = litebox_trampoline::TargetHost::Linux;
    let options = litebox_syscall_rewriter::RewriteOptions::new(
        host,
        cfg!(feature = "aarch64_virtualize_x18"),
    );
    #[cfg(all(target_os = "linux", feature = "aarch64_pacga"))]
    let options = options.with_native_tpidr_el0();
    options
}

/// On debug builds, logs that the user attempted to use an unsupported feature.
// DEVNOTE: this is before the `mod` declarations so that it can be used within them.
macro_rules! log_unsupported {
    ($($arg:tt)*) => {
        $crate::log_unsupported_fmt(core::format_args!($($arg)*));
    };
}

pub(crate) mod guest_buffer;
pub mod loader;
pub(crate) mod stdio;
mod subject;
pub mod syscalls;
mod wait;

use syscalls::process::ForkLauncher;

/// Aggregate bound capturing everything the shim requires of a platform.
///
/// This exists so that the (many) `impl` blocks throughout the shim can be written
/// as `impl<Platform: ShimPlatform, ..>` rather than repeating a large `where` clause.
pub trait ShimPlatform:
    litebox::platform::RawPointerProvider
    + TimeProvider
    + litebox::platform::PageManagementProvider<
        { PAGE_SIZE },
        Reservations = <Self as ShimPlatform>::VmemReservations,
    >
    + litebox::platform::SharedObjectProvider<{ PAGE_SIZE }>
    + litebox_common_linux::vmem::VmemPageFaultHandler
    + litebox_platform::sync::RawMutexProvider
    + litebox::sync::RawSyncPrimitivesProvider
    + litebox::platform::SystemInfoProvider
    + litebox::platform::ArchSpecificProvider
    + litebox::platform::GuestVectorStateProvider<
        GuestVectorState = litebox_common_linux::GuestVectorState,
    >
    + litebox::platform::ThreadProvider<ExecutionContext = litebox_common_linux::PtRegs>
    + litebox::platform::TimerProvider<Signal = litebox_common_linux::signal::Signal>
    + litebox::platform::SignalProvider<Signal = litebox_common_linux::signal::Signal>
    + 'static
    + Sized
{
    type VmemReservations: litebox_common_linux::vmem::LinuxReservationStore<Self, PAGE_SIZE>;
}

impl<T> ShimPlatform for T
where
    T: litebox::platform::RawPointerProvider
        + TimeProvider
        + litebox::platform::PageManagementProvider<{ PAGE_SIZE }>
        + litebox::platform::SharedObjectProvider<{ PAGE_SIZE }>
        + litebox_common_linux::vmem::VmemPageFaultHandler
        + litebox_platform::sync::RawMutexProvider
        + litebox::sync::RawSyncPrimitivesProvider
        + litebox::platform::SystemInfoProvider
        + litebox::platform::ArchSpecificProvider
        + litebox::platform::GuestVectorStateProvider<
            GuestVectorState = litebox_common_linux::GuestVectorState,
        >
        + litebox::platform::ThreadProvider<ExecutionContext = litebox_common_linux::PtRegs>
        + litebox::platform::TimerProvider<Signal = litebox_common_linux::signal::Signal>
        + litebox::platform::SignalProvider<Signal = litebox_common_linux::signal::Signal>
        + 'static
        + Sized,
    <T as litebox::platform::PageManagementProvider<{ PAGE_SIZE }>>::Reservations:
        litebox_common_linux::vmem::LinuxReservationStore<T, PAGE_SIZE>,
{
    type VmemReservations =
        <T as litebox::platform::PageManagementProvider<{ PAGE_SIZE }>>::Reservations;
}

// Linux-specific memory manager state and behavior.

struct ProgramBreakState {
    initial: usize,
    current: usize,
}

/// Linux memory manager.
pub struct MemoryManager<Platform: ShimPlatform> {
    vmem: VmemManager<Platform, PAGE_SIZE>,
    brk: Mutex<Platform, ProgramBreakState>,
    /// Patch state for the mappings, held here so a native fork child inherits it with them.
    elf_patch_cache: Arc<Mutex<Platform, loader::patch::ElfPatchCache>>,
}

impl<Platform: ShimPlatform> MemoryManager<Platform> {
    fn new(platform: &'static Platform) -> Self {
        Self {
            vmem: VmemManager::new(platform),
            brk: Mutex::new(ProgramBreakState {
                initial: 0,
                current: 0,
            }),
            elf_patch_cache: Arc::new(Mutex::new(alloc::collections::BTreeMap::new())),
        }
    }

    /// Sets the initial program break address.
    ///
    /// # Panics
    ///
    /// Panics if the initial program break has already been set or cannot be rounded up to a page
    /// boundary.
    fn set_initial_brk(&self, brk: usize) {
        let mut state = self.brk.lock();
        assert_eq!(state.initial, 0, "initial brk is already set");
        assert!(
            brk.checked_next_multiple_of(PAGE_SIZE).is_some(),
            "initial brk is too large"
        );
        state.initial = brk;
        state.current = brk;
    }

    /// Returns the initial and current program break.
    fn program_break(&self) -> (usize, usize) {
        let state = self.brk.lock();
        (state.initial, state.current)
    }

    /// Restores the program break of a process duplicated by `fork`, whose memory already
    /// covers it.
    ///
    /// # Panics
    ///
    /// Panics if the initial program break has already been set.
    fn restore_program_break(&self, initial: usize, current: usize) {
        let mut state = self.brk.lock();
        assert_eq!(state.initial, 0, "initial brk is already set");
        state.initial = initial;
        state.current = current;
    }

    /// Sets or queries the Linux program break.
    ///
    /// Also returns the SysV attachments it ended.
    ///
    /// # Panics
    ///
    /// Panics if the initial program break has not been set.
    ///
    /// # Safety
    ///
    /// If shrinking the program break, the caller must ensure that the released region is no
    /// longer used.
    unsafe fn brk(
        &self,
        requested: usize,
    ) -> litebox_common_linux::mm::EndedSysv<Result<usize, MappingError>> {
        let mut state = self.brk.lock();
        let old_page_end = state.current.next_multiple_of(PAGE_SIZE);
        // SAFETY: The caller's guarantee covers the released region.
        let result = unsafe { self.brk_locked(&mut state, requested) };
        let new_page_end = state.current.next_multiple_of(PAGE_SIZE);
        // Unlike Linux's, shrinking removes whatever is mapped above the new break, SysV
        // attachments included.
        let ended = if new_page_end < old_page_end {
            self.vmem.end_vacated_sysv(new_page_end..old_page_end)
        } else {
            litebox_common_linux::mm::EndedSysv::none(())
        };
        ended.map(|()| result)
    }

    /// Does [`Self::brk`]'s work, with `state` locked.
    ///
    /// # Safety
    ///
    /// As for [`Self::brk`].
    unsafe fn brk_locked(
        &self,
        state: &mut ProgramBreakState,
        requested: usize,
    ) -> Result<usize, MappingError> {
        assert_ne!(state.initial, 0, "initial brk is not set yet");
        if requested == 0 {
            return Ok(state.current);
        }
        if requested < state.initial {
            return Ok(state.current);
        }

        let old_page_end = state.current.next_multiple_of(PAGE_SIZE);
        let Some(new_page_end) = requested.checked_next_multiple_of(PAGE_SIZE) else {
            return Ok(state.current);
        };
        if new_page_end > Platform::TASK_ADDR_MAX {
            return Ok(state.current);
        }
        if state.current >= requested {
            if let Some(length) = NonZeroPageSize::<PAGE_SIZE>::new(old_page_end - new_page_end) {
                let ptr =
                    <Platform as RawPointerProvider>::RawMutPointer::<u8>::from_usize(new_page_end);
                if unsafe { self.vmem.remove_pages(ptr, length.as_usize()) }.is_err() {
                    return Ok(state.current);
                }
            }
            state.current = requested;
            return Ok(requested);
        }

        if let (Some(address), Some(length)) = (
            NonZeroAddress::new(old_page_end),
            NonZeroPageSize::new(new_page_end - old_page_end),
        ) {
            unsafe {
                self.vmem.create_writable_pages(
                    Some(address),
                    length,
                    CreatePagesFlags::FIXED_ADDR
                        | CreatePagesFlags::NOREPLACE
                        | CreatePagesFlags::POPULATE_PAGES_IMMEDIATELY,
                    |_| Ok(0),
                )
            }?;
        }
        state.current = requested;
        Ok(requested)
    }

    /// Releases all mappings and resets Linux program-break state.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the released regions are no longer used.
    pub unsafe fn release_memory(&self) -> Result<(), VmemUnmapError> {
        let mut state = self.brk.lock();
        unsafe { self.vmem.release_memory() }?;
        state.initial = 0;
        state.current = 0;
        Ok(())
    }
}

impl<Platform: ShimPlatform> Deref for MemoryManager<Platform> {
    type Target = VmemManager<Platform, PAGE_SIZE>;

    fn deref(&self) -> &Self::Target {
        &self.vmem
    }
}

/// On debug builds, logs that the user attempted to use an unsupported feature.
fn log_unsupported_fmt(args: core::fmt::Arguments<'_>) {
    if cfg!(debug_assertions) {
        litebox_util_log::warn!(feature:% = args; "unsupported");
    }
}

#[cfg(target_pointer_width = "64")]
fn preadv_pwritev_offset(pos_l: usize, _pos_h: usize) -> i64 {
    pos_l.reinterpret_as_signed() as i64
}

#[cfg(target_pointer_width = "32")]
fn preadv_pwritev_offset(pos_l: usize, pos_h: usize) -> i64 {
    ((pos_h as u64) << 32 | pos_l as u64).reinterpret_as_signed()
}

pub struct LinuxShimEntrypoints<Platform: ShimPlatform> {
    task: Task<Platform>,
    // The task should not be moved once it's bound to a platform thread so that
    // we preserve the ability to use TLS in the future.
    _not_send: core::marker::PhantomData<*const ()>,
}

impl<Platform: ShimPlatform> litebox::shim::EnterShim for LinuxShimEntrypoints<Platform> {
    type ExecutionContext = litebox_common_linux::PtRegs;

    fn init(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        self.enter_shim(true, ctx, |task, ctx| {
            task.handle_init_request(ctx);
            None
        })
    }

    fn syscall(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        self.enter_shim(false, ctx, Task::handle_syscall_request)
    }

    fn exception(
        &self,
        ctx: &mut Self::ExecutionContext,
        info: &litebox::shim::ExceptionInfo,
    ) -> ContinueOperation {
        #[cfg(target_arch = "x86_64")]
        if info.kernel_mode && info.exception == litebox::shim::Exception::PAGE_FAULT {
            if unsafe {
                self.task
                    .global
                    .mm
                    .handle_page_fault(info.cr2, info.error_code.into())
            }
            .is_ok()
            {
                return ContinueOperation::Resume;
            } else {
                return ContinueOperation::Terminate;
            }
        }
        #[cfg(target_arch = "aarch64")]
        if info.kernel_mode
            && (info.exception == litebox::shim::Exception::DATA_ABORT_CURRENT_EL
                || info.exception == litebox::shim::Exception::INSTRUCTION_ABORT_CURRENT_EL)
        {
            unimplemented!(
                "aarch64: kernel-mode demand paging needs the ESR_EL1 ISS access bits, \
                 which no aarch64 platform currently supplies (esr={:#x}, far={:#x})",
                info.esr,
                info.fault_address
            );
        }
        self.enter_shim(false, ctx, |task, ctx| {
            task.handle_exception_request(info, ctx);
            None
        })
    }

    fn interrupt(&self, ctx: &mut Self::ExecutionContext) -> ContinueOperation {
        self.enter_shim(false, ctx, |_, _| None)
    }
}

impl<Platform: ShimPlatform> LinuxShimEntrypoints<Platform> {
    /// Runs `f`, which returns how an interrupted syscall restarts, then prepares to resume the
    /// guest.
    fn enter_shim(
        &self,
        is_init: bool,
        ctx: &mut litebox_common_linux::PtRegs,
        f: impl FnOnce(&Task<Platform>, &mut litebox_common_linux::PtRegs) -> Option<SyscallRestart>,
    ) -> ContinueOperation {
        if !is_init {
            self.task.enter_from_guest();
        }
        let restart = f(&self.task, ctx);
        if self.task.prepare_to_run_guest(ctx, restart) {
            ContinueOperation::Resume
        } else {
            ContinueOperation::Terminate
        }
    }
}

/// The shim entry point structure.
pub struct LinuxShimBuilder<Platform: ShimPlatform> {
    platform: &'static Platform,
    litebox: LiteBox<Platform>,
    process_id: i32,
    identity_domains: litebox_common_linux::IdentityDomains,
    fork_launcher: Option<ForkLauncher>,
    memory_manager: Arc<MemoryManager<Platform>>,
}

impl<Platform: ShimPlatform> LinuxShimBuilder<Platform> {
    /// Returns a new shim builder using the given platform, whose user and group ids name
    /// principals in `identity_domains`.
    pub fn new(
        platform: &'static Platform,
        process_id: i32,
        identity_domains: litebox_common_linux::IdentityDomains,
    ) -> Self {
        Self::new_with_litebox(
            platform,
            LiteBox::new(platform),
            process_id,
            identity_domains,
        )
    }

    /// Returns a new shim builder using an already-created LiteBox instance.
    pub fn new_with_litebox(
        platform: &'static Platform,
        litebox: LiteBox<Platform>,
        process_id: i32,
        identity_domains: litebox_common_linux::IdentityDomains,
    ) -> Self {
        Self {
            platform,
            litebox,
            process_id,
            identity_domains,
            fork_launcher: None,
            memory_manager: Arc::new(MemoryManager::new(platform)),
        }
    }

    /// Returns a new shim builder using a native fork child's inherited memory manager.
    ///
    /// # Safety
    ///
    /// The manager must have no held locks, and `platform` must be able to manage
    /// all inherited mappings and reservations. Only this shim may use the manager; the copied
    /// parent runtime must never use or release it again.
    pub unsafe fn new_for_native_fork(
        platform: &'static Platform,
        litebox: LiteBox<Platform>,
        process_id: i32,
        identity_domains: litebox_common_linux::IdentityDomains,
        memory: Arc<MemoryManager<Platform>>,
    ) -> Self {
        // SAFETY: The caller guarantees exclusive use, unlocked state, and compatibility with
        // the fresh platform. No operations use the copied platform after rebinding.
        unsafe { memory.rebind_platform_after_clone(platform) };
        Self {
            platform,
            litebox,
            process_id,
            identity_domains,
            fork_launcher: None,
            memory_manager: memory,
        }
    }

    /// Starts native fork children with the runner `make_runner` creates, ahead of copy-based
    /// fork, if available ([`COPY_BASED_FORK`](syscalls::process::COPY_BASED_FORK)).
    ///
    /// `make_runner` receives this shim's memory manager, which a native child inherits and must
    /// pass to [`Self::new_for_native_fork`].
    ///
    /// # Safety
    ///
    /// The runner must satisfy the clone-safety contract of [`ForkLauncher::new`].
    #[must_use]
    pub unsafe fn with_native_fork_runner<Runner>(
        self,
        make_runner: impl FnOnce(Arc<MemoryManager<Platform>>) -> Runner,
    ) -> Self
    where
        Platform: litebox::platform::ProcessProvider + 'static,
        Runner: syscalls::process::ForkRunner<Platform>,
    {
        let runner = make_runner(Arc::clone(&self.memory_manager));
        // SAFETY: The caller guarantees the runner's clone-safety contract.
        let launcher = unsafe { ForkLauncher::new::<Platform>(runner) };
        self.with_fork_launcher(launcher)
    }

    /// Uses `launcher` to start native fork children, ahead of copy-based fork, if available.
    #[must_use]
    pub(crate) fn with_fork_launcher(mut self, launcher: ForkLauncher) -> Self {
        self.fork_launcher = Some(launcher);
        self
    }

    /// Returns the litebox object for the shim.
    pub fn litebox(&self) -> &LiteBox<Platform> {
        &self.litebox
    }

    /// Build the shim.
    pub fn build(self) -> LinuxShim<Platform> {
        let litebox = Arc::new(self.litebox);
        let elf_patch_cache = Arc::clone(&self.memory_manager.elf_patch_cache);
        let global = Arc::new(GlobalState {
            platform: self.platform,
            mm: self.memory_manager,
            futex_manager: FutexManager::new(),
            boot_time: self.platform.now(),
            process_id: self.process_id,
            litebox,
            subjects: subject::Subjects::new(self.identity_domains),
            fork_launcher: self.fork_launcher,
            elf_patch_cache,
        });
        LinuxShim(global)
    }
}

pub struct LinuxShim<Platform: ShimPlatform>(Arc<GlobalState<Platform>>);
impl<Platform: ShimPlatform> Clone for LinuxShim<Platform> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<Platform: ShimPlatform> LinuxShim<Platform> {
    /// Loads a program using the initial thread allocated during broker negotiation.
    pub fn load_program(
        &self,
        task: litebox_common_linux::TaskParams,
        initial_thread: litebox::thread::Thread,
        path: &str,
        argv: Vec<alloc::ffi::CString>,
        envp: Vec<alloc::ffi::CString>,
    ) -> Result<LoadedProgram<Platform>, loader::elf::ElfLoaderError> {
        let litebox_common_linux::TaskParams {
            pid,
            uid,
            euid,
            gid,
            egid,
            groups,
            blocked_signals,
            ignored_signals,
            pending_signals,
            inherited,
            cwd,
            umask,
            resource_limits,
            no_new_privs,
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit,
            execfn,
        } = task;
        if pid != self.0.process_id {
            return Err(loader::elf::ElfLoaderError::InvalidProcessId);
        }
        let resource_limits = resource_limits
            .unwrap_or_else(syscalls::process::ResourceLimits::<Platform>::default_values);

        let credentials = syscalls::credentials::Credentials::new([uid, euid], [gid, egid], groups);
        self.0
            .start_authority(&credentials)
            .map_err(loader::elf::ElfLoaderError::OpenError)?;
        let context = self
            .0
            .fs_context_for(&credentials)
            .map_err(loader::elf::ElfLoaderError::OpenError)?;
        let files = Arc::new(
            if inherited {
                syscalls::file::FilesState::from_broker(&self.0, None)
            } else {
                let files = syscalls::file::FilesState::new();
                files.initialize_stdio(&self.0, &context).map(|()| files)
            }
            .map_err(loader::elf::ElfLoaderError::OpenError)?,
        );
        if let Some(litebox_common_linux::program_startup::InheritedCwd::Path(path)) = cwd {
            if !path.starts_with('/') {
                return Err(loader::elf::ElfLoaderError::OpenError(Errno::EINVAL));
            }
            self.0
                .litebox
                .chdir(&context, None, None, &path)
                .map_err(|error| loader::elf::ElfLoaderError::OpenError(error.into()))?;
        }
        let fs_state = syscalls::file::FsState::new();
        if let Some(umask) = umask {
            fs_state.set_umask(umask);
        }
        let fs_state = Arc::new(fs_state);

        let signals = syscalls::signal::SignalState::inherited(
            blocked_signals,
            ignored_signals,
            pending_signals,
        );
        let entrypoints = crate::LinuxShimEntrypoints {
            _not_send: core::marker::PhantomData,
            task: Task {
                global: self.0.clone(),
                litebox_thread: Cell::new(None),
                thread: syscalls::process::ThreadState::new_process(
                    pid,
                    Some(initial_thread),
                    &signals,
                    resource_limits,
                ),
                wait_state: wait::WaitState::new(self.0.platform),
                shared_futex_waiter: core::cell::OnceCell::new(),
                vfork: RefCell::new(None),
                pid,
                credentials: RefCell::new(Arc::new(credentials)),
                fs_context: RefCell::new(Some(context)),
                comm: [0; litebox_common_linux::TASK_COMM_LEN].into(), // set at load time
                fs: fs_state.into(),
                files: files.into(),
                signals,
            },
        };
        entrypoints.task.thread.no_new_privs.set(no_new_privs);
        // As after `execve`, a program whose real and effective IDs differ is not dumpable.
        entrypoints.task.process().dumpable.store(
            uid == euid && gid == egid,
            core::sync::atomic::Ordering::Relaxed,
        );
        #[cfg(target_arch = "aarch64")]
        entrypoints.task.thread.sve_vl_inherit.set(sve_vl_inherit);
        // A program started by `execve` keeps an ignored `SIGCHLD`, while the broker starts
        // each process without child reaping.
        if entrypoints.task.signals.reaps_children() {
            entrypoints.task.set_child_reaping(true);
        }
        entrypoints.task.adopt_orphans_if_first();
        entrypoints.task.record_init_process();
        entrypoints.task.open_signals();

        // Capture the filename before shebang resolution replaces the path with the interpreter.
        let execfn = alloc::ffi::CString::new(execfn.as_deref().unwrap_or(path))
            .map_err(|_| loader::elf::ElfLoaderError::OpenError(Errno::EINVAL))?;
        let (path, argv) = entrypoints
            .task
            .resolve_shebang(alloc::string::String::from(path), argv)
            .map_err(loader::elf::ElfLoaderError::OpenError)?;

        entrypoints.task.load_program(
            loader::elf::ElfLoader::new(&entrypoints.task, &path, &execfn)?,
            argv,
            envp,
        )?;
        let process = LinuxShimProcess(entrypoints.task.process().clone());
        Ok(LoadedProgram {
            entrypoints,
            process,
        })
    }

    /// Continues a process duplicated by `fork` using the initial thread allocated during broker
    /// negotiation.
    ///
    /// `load_image` fills page-aligned whole pages with the parent's process image from an
    /// offset, possibly by mapping the image over them privately. The pages start zero-filled,
    /// so ranges the image does not hold may be left untouched.
    ///
    /// Each memory region is restored at the parent's address and fails if the address is in
    /// use. Regions formerly backed by files are restored as anonymous memory.
    pub fn restore_fork(
        &self,
        startup: litebox_common_linux::program_startup::LinuxForkStartup,
        initial_thread: litebox::thread::Thread,
        load_image: impl FnMut(u64, &mut [u8]) -> Result<(), Errno>,
    ) -> Result<LoadedProgram<Platform>, ForkRestoreError> {
        self.restore_fork_with_memory(startup, initial_thread, |mm, regions| {
            Task::restore_fork_image(mm, regions, load_image)
        })
    }

    /// Continues a process whose address space was duplicated natively by the host, from the
    /// encoded fork startup payload its parent sent through the broker.
    ///
    /// The shim must reuse the inherited memory manager through
    /// [`LinuxShimBuilder::new_for_native_fork`]. Guest mappings and memory-management state are
    /// retained without rebuilding their metadata, so a payload that carries memory regions or a
    /// program break, as copy-based startup does, is rejected.
    ///
    /// # Safety
    ///
    /// The memory manager must be the one inherited with `startup` by a native clone. The copied
    /// parent runtime must never use or release that manager or its mappings again.
    pub unsafe fn restore_fork_from_native_clone(
        &self,
        startup: &[u8],
        initial_thread: litebox::thread::Thread,
    ) -> Result<LoadedProgram<Platform>, ForkRestoreError> {
        let startup = decode_native_fork_startup(startup)?;
        self.restore_fork_with_memory(startup, initial_thread, |_mm, _regions| Ok(()))
    }

    fn restore_fork_with_memory(
        &self,
        startup: litebox_common_linux::program_startup::LinuxForkStartup,
        initial_thread: litebox::thread::Thread,
        restore_memory: impl FnOnce(
            &MemoryManager<Platform>,
            &[litebox_common_linux::program_startup::ForkMemoryRegion],
        ) -> Result<(), ForkRestoreError>,
    ) -> Result<LoadedProgram<Platform>, ForkRestoreError> {
        let litebox_common_linux::program_startup::LinuxForkStartup {
            uids,
            gids,
            groups,
            permitted,
            effective_fs,
            effective_other,
            umask,
            resource_limits,
            dumpable,
            no_new_privs,
            comm,
            blocked_signals,
            signal_actions,
            alternate_signal_stack,
            registers,
            vector_state,
            #[cfg(target_arch = "aarch64")]
            sve_vl_inherit,
            thread_pointer,
            syscall_entry_point,
            set_child_tid,
            clear_child_tid,
            initial_program_break,
            program_break,
            regions,
        } = startup;
        let pid = self.0.process_id;
        if syscall_entry_point != self.0.platform.get_syscall_entry_point() {
            return Err(ForkRestoreError::IncompatibleRunner);
        }
        // Restoring keeps this runner's VL, but the duplicated guest code runs at the parent's.
        #[cfg(target_arch = "aarch64")]
        if vector_state.sve_vl() != self.0.platform.get_guest_sve_vl() {
            return Err(ForkRestoreError::SveVectorLengthMismatch);
        }

        restore_memory(&self.0.mm, &regions)?;
        if initial_program_break != 0 {
            self.0
                .mm
                .restore_program_break(initial_program_break, program_break);
        }

        let files = syscalls::file::FilesState::from_broker(&self.0, None)
            .map_err(ForkRestoreError::Descriptors)?;
        let ids = |[real, effective, saved, fs]: [u32; 4]| syscalls::credentials::Ids {
            real,
            effective,
            saved,
            fs,
        };
        let credentials = syscalls::credentials::Credentials {
            user: ids(uids),
            group: ids(gids),
            groups,
            permitted,
            effective_fs,
            effective_other,
        };
        self.0
            .start_authority(&credentials)
            .map_err(ForkRestoreError::Credentials)?;
        let context = self
            .0
            .fs_context_for(&credentials)
            .map_err(ForkRestoreError::Credentials)?;
        let fs_state = syscalls::file::FsState::new();
        fs_state.set_umask(umask);

        let signals = syscalls::signal::SignalState::forked(
            blocked_signals,
            &signal_actions,
            alternate_signal_stack,
        );
        let thread = syscalls::process::ThreadState::new_process(
            pid,
            Some(initial_thread),
            &signals,
            resource_limits,
        );
        thread.no_new_privs.set(no_new_privs);
        #[cfg(target_arch = "aarch64")]
        thread.sve_vl_inherit.set(sve_vl_inherit);
        thread.set_forked_init_state(
            registers,
            alloc::boxed::Box::new(vector_state),
            thread_pointer,
            set_child_tid,
            clear_child_tid,
        );
        let entrypoints = crate::LinuxShimEntrypoints {
            _not_send: core::marker::PhantomData,
            task: Task {
                global: self.0.clone(),
                litebox_thread: Cell::new(None),
                thread,
                wait_state: wait::WaitState::new(self.0.platform),
                shared_futex_waiter: core::cell::OnceCell::new(),
                vfork: RefCell::new(None),
                pid,
                credentials: RefCell::new(Arc::new(credentials)),
                fs_context: RefCell::new(Some(context)),
                comm: comm.into(),
                fs: Arc::new(fs_state).into(),
                files: Arc::new(files).into(),
                signals,
            },
        };
        entrypoints
            .task
            .process()
            .dumpable
            .store(dumpable, core::sync::atomic::Ordering::Relaxed);
        // The broker starts each process without child reaping.
        if entrypoints.task.signals.reaps_children() {
            entrypoints.task.set_child_reaping(true);
        }
        entrypoints.task.record_init_process();
        entrypoints.task.open_signals();
        let process = LinuxShimProcess(entrypoints.task.process().clone());
        Ok(LoadedProgram {
            entrypoints,
            process,
        })
    }

    /// Returns the global memory manager.
    pub fn memory_manager(&self) -> &MemoryManager<Platform> {
        &self.0.mm
    }

    pub fn litebox(&self) -> &LiteBox<Platform> {
        self.0.litebox.as_ref()
    }

    /// Returns the platform this shim was built with.
    pub fn platform(&self) -> &'static Platform {
        self.0.platform
    }
}

pub struct LoadedProgram<Platform: ShimPlatform> {
    pub entrypoints: LinuxShimEntrypoints<Platform>,
    pub process: LinuxShimProcess<Platform>,
}

/// Decodes native fork startup state, which leaves memory state to the inherited manager.
fn decode_native_fork_startup(
    startup: &[u8],
) -> Result<litebox_common_linux::program_startup::LinuxForkStartup, ForkRestoreError> {
    use litebox_common_linux::program_startup::LinuxProcessStartup;

    match LinuxProcessStartup::decode(startup) {
        Ok(LinuxProcessStartup::Fork(startup))
            if startup.regions.is_empty()
                && startup.initial_program_break == 0
                && startup.program_break == 0 =>
        {
            Ok(*startup)
        }
        _ => Err(ForkRestoreError::InvalidStartup),
    }
}

/// A failure to continue a process duplicated by `fork`.
#[derive(Debug, thiserror::Error)]
pub enum ForkRestoreError {
    /// The startup payload is not native fork startup state.
    #[error("invalid native fork startup")]
    InvalidStartup,
    /// The runner's code addresses differ from the parent's runner.
    #[error("the runner's address layout differs from the parent's")]
    IncompatibleRunner,
    /// The runner's SVE vector length differs from the parent's.
    #[cfg(target_arch = "aarch64")]
    #[error("the runner's SVE vector length differs from the parent's")]
    SveVectorLengthMismatch,
    /// A memory region could not be restored at its address.
    #[error("failed to restore the memory region at {0:#x}")]
    Memory(usize, #[source] MappingError),
    /// The process image could not be read.
    #[error("failed to read the process image")]
    Image(#[source] Errno),
    /// The broker descriptor table could not be read.
    #[error("failed to read the broker descriptor table")]
    Descriptors(#[source] Errno),
    /// The process's credentials could not be set up with the broker.
    #[error("failed to set up the process's credentials")]
    Credentials(#[source] Errno),
}

/// A handle to a process loaded via [`LinuxShim::load_program`].
///
/// This can be used to wait for the process to exit.
pub struct LinuxShimProcess<Platform: ShimPlatform>(Arc<syscalls::process::ProcessState<Platform>>);

impl<Platform: ShimPlatform> LinuxShimProcess<Platform> {
    /// Wait for the process to exit, returning its exit code.
    pub fn wait(&self) -> i32 {
        match self.0.wait_for_exit() {
            syscalls::process::ExitStatus::Exit(v) => v.into(),
            // TODO: return the enum instead of just a code?
            syscalls::process::ExitStatus::Signal(signal) => signal.as_i32() + 256,
        }
    }

    /// Wait for the process to exit, returning its termination status.
    pub fn wait_for_exit_status(&self) -> ProcessExitStatus {
        match self.0.wait_for_exit() {
            syscalls::process::ExitStatus::Exit(v) => ProcessExitStatus::Exited {
                code: u32::from(v.cast_unsigned()),
            },
            syscalls::process::ExitStatus::Signal(signal) => ProcessExitStatus::Signaled {
                signal: signal.as_i32().cast_unsigned(),
            },
        }
    }

    /// Wait for the process to exit, returning an exit code suitable for a Unix shell.
    pub fn wait_for_unix_shell_exit_code(&self) -> i32 {
        match self.0.wait_for_exit() {
            syscalls::process::ExitStatus::Exit(v) => i32::from(v) & 0xff,
            syscalls::process::ExitStatus::Signal(signal) => signal.as_i32() + 128,
        }
    }
}

// This places size limits on maximum read/write sizes that might occur; it exists primarily to
// prevent OOM due to the user asking for a _massive_ read or such at once. Keeping this too small
// has the downside of requiring too many syscalls, while having it be too large allows for massive
// allocations to be triggered by the userland program. For now, this is set to a
// hopefully-reasonable middle ground.
const MAX_KERNEL_BUF_SIZE: usize = 0x80_000;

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

impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscalls `readlink` and `readlinkat`, copying the target into the guest's `buf`.
    fn readlink_to_user(
        &self,
        dirfd: i32,
        pathname: UserPtr<core::ffi::c_char>,
        buf: UserPtrMut<u8>,
        bufsiz: i32,
    ) -> Result<usize, Errno> {
        // Like Linux, which checks the size before the path.
        let bufsiz = usize::try_from(bufsiz)
            .ok()
            .filter(|&size| size > 0)
            .ok_or(Errno::EINVAL)?;
        let path = pathname.to_cstring::<Platform>().ok_or(Errno::EFAULT)?;
        let path = path.to_str().map_err(|_| Errno::EINVAL)?;
        let mut kernel_buf = vec![0u8; bufsiz.min(MAX_KERNEL_BUF_SIZE)];
        let size = self.sys_readlinkat(dirfd, path, &mut kernel_buf)?;
        buf.copy_from_slice::<Platform>(0, &kernel_buf[..size])
            .ok_or(Errno::EFAULT)?;
        Ok(size)
    }

    /// Handle Linux syscalls and dispatch them to LiteBox implementations.
    ///
    /// # Panics
    ///
    /// Unsupported syscalls or arguments would trigger a panic for development purposes.
    ///
    /// Returns how the syscall restarts if a signal interrupted it. Its return value is then
    /// `EINTR` until signal delivery decides.
    fn handle_syscall_request(
        &self,
        ctx: &mut litebox_common_linux::PtRegs,
    ) -> Option<SyscallRestart> {
        let result = self.do_syscall(ctx);
        let restart = result.err().and_then(SyscallRestart::from_errno);
        let return_value = match result {
            Ok(v) => v,
            Err(err) => (err.without_restart().as_neg() as isize).reinterpret_as_unsigned(),
        };
        ctx.set_syscall_result(return_value);
        restart
    }

    fn do_syscall(&self, ctx: &mut litebox_common_linux::PtRegs) -> Result<usize, Errno> {
        // Helper macro to unify the return value from `sys_*`.
        macro_rules! syscall {
            ($func:ident($($args:expr),*)) => {
                self.$func($($args),*).to_syscall_result()
            };
        }

        let syscall_number = ctx.syscall_number();
        let request = SyscallRequest::try_from_raw(syscall_number, ctx, log_unsupported_fmt)?;
        // A vfork child runs in its parent's runner and makes broker requests as the parent, so it
        // may only make syscalls known to behave as they would for the child. Any other request
        // might act on the parent's state, so it terminates the shared runner instead. A request
        // that fails to decode has already returned its error above, since nothing ran.
        let is_vfork_child = self.vfork.borrow().is_some();
        if is_vfork_child
            && !matches!(
                &request,
                SyscallRequest::Exit { .. }
                    | SyscallRequest::ExitGroup { .. }
                    | SyscallRequest::Execve { .. }
                    | SyscallRequest::Getpid
                    | SyscallRequest::Getppid
                    | SyscallRequest::Gettid
                    // The child's credential changes stay in the shim until it calls `execve`.
                    | SyscallRequest::Getuid
                    | SyscallRequest::Geteuid
                    | SyscallRequest::Getgid
                    | SyscallRequest::Getegid
                    | SyscallRequest::Getgroups { .. }
                    | SyscallRequest::Getresuid { .. }
                    | SyscallRequest::Getresgid { .. }
                    | SyscallRequest::SetUserIds { .. }
                    | SyscallRequest::SetGroupIds { .. }
                    | SyscallRequest::Setgroups { .. }
                    | SyscallRequest::CapGet { .. }
                    | SyscallRequest::Setpgid { .. }
                    | SyscallRequest::Getpgid { .. }
                    | SyscallRequest::Getpgrp
                    | SyscallRequest::Setsid
                    | SyscallRequest::Getsid { .. }
                    | SyscallRequest::Unshare { .. }
                    | SyscallRequest::Shmget { .. }
                    | SyscallRequest::Shmat { .. }
                    | SyscallRequest::Shmdt { .. }
                    | SyscallRequest::Shmctl { .. }
                    | SyscallRequest::Setns { .. }
                    | SyscallRequest::Uname { .. }
                    | SyscallRequest::Sethostname { .. }
                    | SyscallRequest::Setdomainname { .. }
                    | SyscallRequest::Ioctl {
                        arg: IoctlArg::TIOCSCTTY(_) | IoctlArg::TIOCSPGRP(_),
                        ..
                    }
                    | SyscallRequest::Getrlimit { .. }
                    | SyscallRequest::Setrlimit { .. }
                    | SyscallRequest::Prlimit { pid: 0, .. }
                    | SyscallRequest::Prctl {
                        args: PrctlArg::GetDumpable
                            | PrctlArg::SetDumpable(_)
                            | PrctlArg::GetNoNewPrivs
                            | PrctlArg::SetNoNewPrivs
                            | PrctlArg::GetPDeathSig(_)
                            | PrctlArg::SetPDeathSig(_),
                    }
                    | SyscallRequest::Kill { .. }
                    | SyscallRequest::PidfdOpen { .. }
                    | SyscallRequest::PidfdSendSignal { .. }
                    | SyscallRequest::RtSigaction { .. }
                    | SyscallRequest::RtSigprocmask { .. }
                    | SyscallRequest::RtSigreturn
                    | SyscallRequest::Sigaltstack { .. }
                    | SyscallRequest::Close { .. }
                    | SyscallRequest::CloseRange { .. }
                    | SyscallRequest::Dup { .. }
                    | SyscallRequest::Fcntl {
                        arg: FcntlArg::GETFD | FcntlArg::SETFD(_) | FcntlArg::DUPFD { .. },
                        ..
                    }
                    | SyscallRequest::Openat { .. }
                    | SyscallRequest::Pipe2 { .. }
                    | SyscallRequest::Socket { .. }
                    | SyscallRequest::Socketpair { .. }
                    | SyscallRequest::Accept { .. }
                    | SyscallRequest::Eventfd2 { .. }
                    | SyscallRequest::TimerfdCreate { .. }
                    | SyscallRequest::EpollCreate { .. }
                    | SyscallRequest::Write { .. }
                    | SyscallRequest::Chdir { .. }
                    | SyscallRequest::Fchdir { .. }
                    | SyscallRequest::Getcwd { .. }
                    | SyscallRequest::Readlink { .. }
                    | SyscallRequest::Readlinkat { .. }
                    | SyscallRequest::Umask { .. }
            )
        {
            log_unsupported!("syscall {syscall_number} in vfork child: {request:?}");
            return Ok(self.abort_vfork_window());
        }

        match request {
            // The vfork child is the only thread of its process, so `exit` also ends the process.
            SyscallRequest::Exit { status } | SyscallRequest::ExitGroup { status }
                if is_vfork_child =>
            {
                // Like Linux, only the low byte of the status is reported.
                let code = status.cast_unsigned() & 0xff;
                Ok(self.exit_vfork_child(ProcessExitStatus::Exited { code }, ctx))
            }
            SyscallRequest::Exit { status } => {
                self.sys_exit(status);
                Ok(0)
            }
            SyscallRequest::ExitGroup { status } => {
                self.sys_exit_group(status);
                Ok(0)
            }
            SyscallRequest::Execve {
                pathname,
                argv,
                envp,
            } => self.sys_execve(pathname, argv, envp, ctx),
            SyscallRequest::Read { fd, buf, count } => {
                let iov = IoReadVec {
                    iov_base: buf,
                    iov_len: count,
                };
                self.sys_read(fd, GuestReadBuffer::<Platform>::single(&iov), None)
            }
            SyscallRequest::Write { fd, buf, count } => {
                let iov = IoWriteVec {
                    iov_base: buf,
                    iov_len: count,
                };
                self.sys_write(fd, GuestWriteBuffer::<Platform>::single(&iov), None)
            }
            SyscallRequest::Close { fd } => syscall!(sys_close(fd)),
            SyscallRequest::CloseRange { first, last, flags } => {
                syscall!(sys_close_range(first, last, flags))
            }
            SyscallRequest::Lseek { fd, offset, whence } => {
                use litebox::utils::TruncateExt as _;
                syscalls::file::try_into_whence(whence.trunc())
                    .map_err(|_| Errno::EINVAL)
                    .and_then(|seekwhence| self.sys_lseek(fd, offset, seekwhence))
            }
            SyscallRequest::Mkdirat {
                dirfd,
                pathname,
                mode,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                    syscall!(sys_mkdirat(dirfd, path, mode))
                }),
            SyscallRequest::Mount {
                source,
                target,
                filesystemtype,
                mountflags,
                data,
            } => {
                // Like Linux, read the options whether or not the operation uses them.
                let options = match data {
                    Some(data) => data.read_at_offset::<Platform>(0).ok_or(Errno::EFAULT)? != 0,
                    None => false,
                };
                let target = target.to_cstring::<Platform>().ok_or(Errno::EFAULT)?;
                let filesystemtype = filesystemtype
                    .map(|filesystemtype| {
                        filesystemtype
                            .to_cstring::<Platform>()
                            .ok_or(Errno::EFAULT)?
                            .into_string()
                            .map_err(|_| Errno::EINVAL)
                    })
                    .transpose()?;
                // Only a bind or a move uses the source, which must then be UTF-8.
                let source = source
                    .map(|source| source.to_cstring::<Platform>().ok_or(Errno::EFAULT))
                    .transpose()?
                    .and_then(|source| source.into_string().ok());
                let target = target.to_str().map_err(|_| Errno::EINVAL)?;
                syscall!(sys_mount(
                    source.as_deref(),
                    target,
                    filesystemtype.as_deref(),
                    mountflags,
                    options
                ))
            }
            SyscallRequest::Symlinkat {
                target,
                dirfd,
                linkpath,
            } => {
                let target = target.to_cstring::<Platform>().ok_or(Errno::EFAULT)?;
                let linkpath = linkpath.to_cstring::<Platform>().ok_or(Errno::EFAULT)?;
                let target = target.to_str().map_err(|_| Errno::EINVAL)?;
                let linkpath = linkpath.to_str().map_err(|_| Errno::EINVAL)?;
                syscall!(sys_symlinkat(target, dirfd, linkpath))
            }
            SyscallRequest::Fchmod { fd, mode } => syscall!(sys_fchmod(fd, mode)),
            SyscallRequest::Fchmodat {
                dirfd,
                pathname,
                mode,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                    syscall!(sys_fchmodat(dirfd, path, mode))
                }),
            SyscallRequest::Utimensat {
                dirfd,
                pathname,
                times,
                flags,
            } => {
                syscall!(sys_utimensat(dirfd, pathname, times, flags))
            }
            #[cfg(target_arch = "x86_64")]
            SyscallRequest::Utime { pathname, times } => syscall!(sys_utime(pathname, times)),
            #[cfg(target_arch = "x86_64")]
            SyscallRequest::Utimes { pathname, times } => {
                syscall!(sys_futimesat(
                    litebox_common_linux::AT_FDCWD,
                    Some(pathname),
                    times
                ))
            }
            #[cfg(target_arch = "x86_64")]
            SyscallRequest::Futimesat {
                dirfd,
                pathname,
                times,
            } => {
                syscall!(sys_futimesat(dirfd, pathname, times))
            }
            SyscallRequest::Fchown { fd, owner, group } => syscall!(sys_fchown(fd, owner, group)),
            SyscallRequest::Fchownat {
                dirfd,
                pathname,
                owner,
                group,
                flags,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                    syscall!(sys_fchownat(dirfd, path, owner, group, flags))
                }),
            SyscallRequest::Chdir { pathname } => {
                pathname
                    .to_cstring::<Platform>()
                    .map_or(Err(Errno::EINVAL), |path| {
                        let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                        syscall!(sys_chdir(path))
                    })
            }
            SyscallRequest::Fchdir { fd } => syscall!(sys_fchdir(fd)),
            SyscallRequest::RtSigprocmask {
                how,
                set,
                oldset,
                sigsetsize,
            } => self.sys_rt_sigprocmask(how, set, oldset, sigsetsize),
            SyscallRequest::RtSigpending { set, sigsetsize } => {
                self.sys_rt_sigpending(set, sigsetsize)
            }
            SyscallRequest::RtSigtimedwait {
                set,
                info,
                timeout,
                sigsetsize,
            } => self.sys_rt_sigtimedwait(set, info, timeout, sigsetsize),
            SyscallRequest::RtSigsuspend { mask, sigsetsize } => {
                self.sys_rt_sigsuspend(mask, sigsetsize)
            }
            SyscallRequest::RtSigaction {
                signum,
                act,
                oldact,
                sigsetsize,
            } => self.sys_rt_sigaction(signum, act, oldact, sigsetsize),
            SyscallRequest::RtSigreturn => Ok(self.sys_rt_sigreturn(ctx)),
            SyscallRequest::Ioctl { fd, arg } => syscall!(sys_ioctl(fd, arg)),
            SyscallRequest::Pread64 {
                fd,
                buf,
                count,
                offset,
            } => {
                let iov = IoReadVec {
                    iov_base: buf,
                    iov_len: count,
                };
                self.sys_pread64(fd, GuestReadBuffer::<Platform>::single(&iov), offset)
            }
            SyscallRequest::Pwrite64 {
                fd,
                buf,
                count,
                offset,
            } => {
                let iov = IoWriteVec {
                    iov_base: buf,
                    iov_len: count,
                };
                self.sys_pwrite64(fd, GuestWriteBuffer::<Platform>::single(&iov), offset)
            }
            SyscallRequest::Sendfile {
                out_fd,
                in_fd,
                offset,
                count,
            } => syscall!(sys_sendfile(out_fd, in_fd, offset, count)),
            SyscallRequest::Mmap {
                addr,
                length,
                prot,
                flags,
                fd,
                offset,
            } => self
                .sys_mmap(addr, length, prot, flags, fd, offset)
                .map(|ptr| ptr.as_usize()),
            SyscallRequest::Mprotect { addr, length, prot } => {
                syscall!(sys_mprotect(addr, length, prot))
            }
            SyscallRequest::Mremap {
                old_addr,
                old_size,
                new_size,
                flags,
                new_addr,
            } => self
                .sys_mremap(old_addr, old_size, new_size, flags, new_addr)
                .map(|ptr| ptr.as_usize()),
            SyscallRequest::Munmap { addr, length } => syscall!(sys_munmap(addr, length)),
            SyscallRequest::Shmget { key, size, shmflg } => syscall!(sys_shmget(key, size, shmflg)),
            SyscallRequest::Shmat {
                shmid,
                shmaddr,
                shmflg,
            } => self
                .sys_shmat(shmid, shmaddr, shmflg)
                .map(|ptr| ptr.as_usize()),
            SyscallRequest::Shmdt { shmaddr } => syscall!(sys_shmdt(shmaddr)),
            SyscallRequest::Shmctl { shmid, cmd, buf } => syscall!(sys_shmctl(shmid, cmd, buf)),
            SyscallRequest::Brk { addr } => self.sys_brk(addr),
            SyscallRequest::Readv { fd, iovec, iovcnt } => self.sys_readv(fd, iovec, iovcnt),
            SyscallRequest::Writev { fd, iovec, iovcnt } => self.sys_writev(fd, iovec, iovcnt),
            SyscallRequest::Preadv {
                fd,
                iovec,
                iovcnt,
                pos_l,
                pos_h,
            } => self.sys_preadv(fd, iovec, iovcnt, preadv_pwritev_offset(pos_l, pos_h)),
            SyscallRequest::Pwritev {
                fd,
                iovec,
                iovcnt,
                pos_l,
                pos_h,
            } => self.sys_pwritev(fd, iovec, iovcnt, preadv_pwritev_offset(pos_l, pos_h)),
            SyscallRequest::Faccessat {
                dirfd,
                pathname,
                mode,
                flags,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                    syscall!(sys_faccessat(dirfd, path, mode, flags))
                }),
            SyscallRequest::Madvise {
                addr,
                length,
                behavior,
            } => syscall!(sys_madvise(addr, length, behavior)),
            SyscallRequest::Msync {
                addr,
                length,
                flags,
            } => syscall!(sys_msync(addr, length, flags)),
            SyscallRequest::Dup {
                oldfd,
                newfd,
                flags,
            } => syscall!(sys_dup(oldfd, newfd, flags)),
            SyscallRequest::Socket {
                domain,
                type_and_flags,
                protocol,
            } => syscall!(sys_socket(domain, type_and_flags, protocol)),
            SyscallRequest::Socketpair {
                domain,
                type_and_flags,
                protocol,
                sockvec,
            } => syscall!(sys_socketpair(domain, type_and_flags, protocol, sockvec)),
            SyscallRequest::Connect {
                sockfd,
                sockaddr,
                addrlen,
            } => syscall!(sys_connect(sockfd, sockaddr, addrlen)),
            SyscallRequest::Accept {
                sockfd,
                addr,
                addrlen,
                flags,
            } => syscall!(sys_accept(sockfd, addr, addrlen, flags)),
            SyscallRequest::Sendto {
                sockfd,
                buf,
                len,
                flags,
                addr,
                addrlen,
            } => self.sys_sendto(sockfd, buf, len, flags, addr, addrlen),
            SyscallRequest::Sendmsg { sockfd, msg, flags } => self.sys_sendmsg(sockfd, msg, flags),
            SyscallRequest::Sendmmsg {
                sockfd,
                msgvec,
                vlen,
                flags,
            } => self.sys_sendmmsg(sockfd, msgvec, vlen, flags),
            SyscallRequest::Recvfrom {
                sockfd,
                buf,
                len,
                flags,
                addr,
                addrlen,
            } => self.sys_recvfrom(sockfd, buf, len, flags, addr, addrlen),
            SyscallRequest::Recvmsg { sockfd, msg, flags } => self.sys_recvmsg(sockfd, msg, flags),
            SyscallRequest::Recvmmsg {
                sockfd,
                msgvec,
                vlen,
                flags,
                timeout,
            } => self.sys_recvmmsg(sockfd, msgvec, vlen, flags, timeout),
            SyscallRequest::Shutdown { sockfd, how } => syscall!(sys_shutdown(sockfd, how)),
            SyscallRequest::Bind {
                sockfd,
                sockaddr,
                addrlen,
            } => syscall!(sys_bind(sockfd, sockaddr, addrlen)),
            SyscallRequest::Listen { sockfd, backlog } => {
                syscall!(sys_listen(sockfd, backlog))
            }
            SyscallRequest::Setsockopt {
                sockfd,
                level,
                optname,
                optval,
                optlen,
            } => syscall!(sys_setsockopt(sockfd, level, optname, optval, optlen)),
            SyscallRequest::Getsockopt {
                sockfd,
                level,
                optname,
                optval,
                optlen,
            } => syscall!(sys_getsockopt(sockfd, level, optname, optval, optlen)),
            SyscallRequest::Getsockname {
                sockfd,
                addr,
                addrlen,
            } => syscall!(sys_getsockname(sockfd, addr, addrlen)),
            SyscallRequest::Getpeername {
                sockfd,
                addr,
                addrlen,
            } => syscall!(sys_getpeername(sockfd, addr, addrlen)),
            SyscallRequest::Uname { buf } => syscall!(sys_uname(buf)),
            SyscallRequest::Sethostname { name, len } => syscall!(sys_sethostname(name, len)),
            SyscallRequest::Setdomainname { name, len } => {
                syscall!(sys_setdomainname(name, len))
            }
            SyscallRequest::Statfs { pathname, buf } => {
                pathname
                    .to_cstring::<Platform>()
                    .map_or(Err(Errno::EFAULT), |path| {
                        let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                        self.sys_statfs(path).and_then(|statfs| {
                            buf.write_at_offset::<Platform>(0, statfs)
                                .ok_or(Errno::EFAULT)
                                .map(|()| 0)
                        })
                    })
            }
            SyscallRequest::Fstatfs { fd, buf } => self.sys_fstatfs(fd).and_then(|statfs| {
                buf.write_at_offset::<Platform>(0, statfs)
                    .ok_or(Errno::EFAULT)
                    .map(|()| 0)
            }),
            SyscallRequest::Fcntl { fd, arg } => syscall!(sys_fcntl(fd, arg)),
            SyscallRequest::Flock { fd, operation } => syscall!(sys_flock(fd, operation)),
            SyscallRequest::Getcwd { buf, size: count } => {
                let mut kernel_buf = vec![0u8; count.min(MAX_KERNEL_BUF_SIZE)];
                self.sys_getcwd(&mut kernel_buf).and_then(|size| {
                    buf.copy_from_slice::<Platform>(0, &kernel_buf[..size])
                        .map(|()| size)
                        .ok_or(Errno::EFAULT)
                })
            }
            SyscallRequest::EpollCtl {
                epfd,
                op,
                fd,
                event,
            } => syscall!(sys_epoll_ctl(epfd, op, fd, event)),
            SyscallRequest::EpollCreate { size, flags } => {
                // the `size` argument is ignored, but must be greater than zero;
                if size > 0 {
                    syscall!(sys_epoll_create(flags))
                } else {
                    Err(Errno::EINVAL)
                }
            }
            SyscallRequest::EpollPwait {
                epfd,
                events,
                maxevents,
                timeout,
                sigmask,
                sigsetsize,
            } => self.sys_epoll_pwait(epfd, events, maxevents, timeout, sigmask, sigsetsize),
            SyscallRequest::Prctl { args } => self.sys_prctl(args),
            SyscallRequest::ArchPrctl { arg } => syscall!(sys_arch_prctl(arg)),
            SyscallRequest::Readlink {
                pathname,
                buf,
                bufsiz,
            } => self.readlink_to_user(litebox_common_linux::AT_FDCWD, pathname, buf, bufsiz),
            SyscallRequest::Poll { fds, nfds, timeout } => self.sys_poll(fds, nfds, timeout),
            SyscallRequest::Ppoll {
                fds,
                nfds,
                timeout,
                sigmask,
                sigsetsize,
            } => self.sys_ppoll(fds, nfds, timeout, sigmask, sigsetsize),
            SyscallRequest::Pselect {
                nfds,
                readfds,
                writefds,
                exceptfds,
                timeout,
                sigsetpack,
            } => self.sys_pselect(nfds, readfds, writefds, exceptfds, timeout, sigsetpack),
            SyscallRequest::Readlinkat {
                dirfd,
                pathname,
                buf,
                bufsiz,
            } => self.readlink_to_user(dirfd, pathname, buf, bufsiz),
            SyscallRequest::Gettimeofday { tv, tz } => syscall!(sys_gettimeofday(tv, tz)),
            SyscallRequest::ClockGettime { clockid, tp } => {
                litebox_common_linux::ClockId::try_from(clockid)
                    .map_err(|_| {
                        log_unsupported!("clock_gettime(clockid = {clockid})");
                        Errno::EINVAL
                    })
                    .and_then(|clock_id| syscall!(sys_clock_gettime(clock_id, tp)))
            }
            SyscallRequest::ClockGetres { clockid, res } => {
                litebox_common_linux::ClockId::try_from(clockid)
                    .map_err(|_| {
                        log_unsupported!("clock_getres(clockid = {clockid})");
                        Errno::EINVAL
                    })
                    .and_then(|clock_id| syscall!(sys_clock_getres(clock_id, res)))
            }
            SyscallRequest::ClockNanosleep {
                clockid,
                flags,
                request,
                remain,
            } => litebox_common_linux::ClockId::try_from(clockid)
                .map_err(|_| {
                    log_unsupported!("clock_nanosleep(clockid = {clockid})");
                    Errno::EINVAL
                })
                .and_then(|clock_id| {
                    syscall!(sys_clock_nanosleep(clock_id, flags, request, remain))
                }),
            SyscallRequest::Getrusage { who, usage } => syscall!(sys_getrusage(who, usage)),
            SyscallRequest::Times { buf } => syscall!(sys_times(buf)),
            SyscallRequest::Time { tloc } => self
                .sys_time(tloc)
                .and_then(|second| usize::try_from(second).or(Err(Errno::EOVERFLOW))),
            SyscallRequest::Openat {
                dirfd,
                pathname,
                flags,
                mode,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                    syscall!(sys_openat(dirfd, path, flags, mode))
                }),
            SyscallRequest::Ftruncate { fd, length } => syscall!(sys_ftruncate(fd, length)),
            SyscallRequest::Fsync { fd, data_only } => syscall!(sys_fsync(fd, data_only)),
            SyscallRequest::Mknodat {
                dirfd,
                pathname,
                mode_and_type,
                dev,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                    syscall!(sys_mknodat(dirfd, path, mode_and_type, dev))
                }),
            SyscallRequest::Renameat2 {
                olddirfd,
                oldpath,
                newdirfd,
                newpath,
                flags,
            } => {
                let oldpath = oldpath.to_cstring::<Platform>().ok_or(Errno::EFAULT)?;
                let newpath = newpath.to_cstring::<Platform>().ok_or(Errno::EFAULT)?;
                let oldpath = oldpath.to_str().map_err(|_| Errno::EINVAL)?;
                let newpath = newpath.to_str().map_err(|_| Errno::EINVAL)?;
                syscall!(sys_renameat2(olddirfd, oldpath, newdirfd, newpath, flags))
            }
            SyscallRequest::Unlinkat {
                dirfd,
                pathname,
                flags,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                    syscall!(sys_unlinkat(dirfd, path, flags))
                }),
            SyscallRequest::Stat { pathname, buf } => {
                pathname
                    .to_cstring::<Platform>()
                    .map_or(Err(Errno::EFAULT), |path| {
                        let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                        self.sys_stat(path).and_then(|stat| {
                            buf.write_at_offset::<Platform>(0, stat)
                                .ok_or(Errno::EFAULT)
                                .map(|()| 0)
                        })
                    })
            }
            SyscallRequest::Lstat { pathname, buf } => {
                pathname
                    .to_cstring::<Platform>()
                    .map_or(Err(Errno::EFAULT), |path| {
                        let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                        self.sys_lstat(path).and_then(|stat| {
                            buf.write_at_offset::<Platform>(0, stat)
                                .ok_or(Errno::EFAULT)
                                .map(|()| 0)
                        })
                    })
            }
            SyscallRequest::Fstat { fd, buf } => self.sys_fstat(fd).and_then(|stat| {
                buf.write_at_offset::<Platform>(0, stat)
                    .ok_or(Errno::EFAULT)
                    .map(|()| 0)
            }),
            SyscallRequest::Newfstatat {
                dirfd,
                pathname,
                buf,
                flags,
            } => pathname
                .to_cstring::<Platform>()
                .map_or(Err(Errno::EFAULT), |path| {
                    let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                    self.sys_newfstatat(dirfd, path, flags).and_then(|stat| {
                        buf.write_at_offset::<Platform>(0, stat)
                            .ok_or(Errno::EFAULT)
                            .map(|()| 0)
                    })
                }),
            SyscallRequest::Statx {
                dirfd,
                pathname,
                flags,
                mask,
                statxbuf,
            } => {
                let (path, flags) = match pathname {
                    // Linux 6.11+ treats a NULL statx path as a request to stat dirfd.
                    None => (
                        Ok(c"".into()),
                        flags | litebox_common_linux::AtFlags::AT_EMPTY_PATH,
                    ),
                    Some(p) => (p.to_cstring::<Platform>().ok_or(Errno::EFAULT), flags),
                };
                path.and_then(|path| {
                    let path = path.to_str().map_err(|_| Errno::EINVAL)?;
                    self.sys_statx(dirfd, path, flags, mask).and_then(|sx| {
                        statxbuf
                            .write_at_offset::<Platform>(0, sx)
                            .ok_or(Errno::EFAULT)
                            .map(|()| 0)
                    })
                })
            }
            SyscallRequest::Eventfd2 { initval, flags } => {
                syscall!(sys_eventfd2(initval, flags))
            }
            SyscallRequest::TimerfdCreate { clockid, flags } => {
                syscall!(sys_timerfd_create(clockid, flags))
            }
            SyscallRequest::TimerfdSettime {
                fd,
                flags,
                new_value,
                old_value,
            } => syscall!(sys_timerfd_settime(fd, flags, new_value, old_value)),
            SyscallRequest::TimerfdGettime { fd, curr_value } => {
                syscall!(sys_timerfd_gettime(fd, curr_value))
            }
            SyscallRequest::Pipe2 { pipefd, flags } => syscall!(sys_pipe2(pipefd, flags)),
            SyscallRequest::Clone { args } => self.sys_clone(ctx, &args),
            SyscallRequest::Clone3 { args, size } => self.sys_clone3(ctx, args, size),
            SyscallRequest::Fork => self.sys_fork(ctx),
            SyscallRequest::Vfork => self.sys_vfork(ctx),
            SyscallRequest::SetThreadArea { user_desc } => {
                // Neither x86-64 nor AArch64 supports `set_thread_area`.
                let _ = user_desc;
                Err(Errno::ENOSYS)
            }
            SyscallRequest::SetTidAddress { tidptr } => {
                Ok(self.sys_set_tid_address(tidptr).reinterpret_as_unsigned() as usize)
            }
            SyscallRequest::Gettid => Ok(self.sys_gettid().reinterpret_as_unsigned() as usize),
            SyscallRequest::Getrlimit { resource, rlim } => {
                syscall!(sys_getrlimit(resource, rlim))
            }
            SyscallRequest::Setrlimit { resource, rlim } => {
                syscall!(sys_setrlimit(resource, rlim))
            }
            SyscallRequest::Prlimit {
                pid,
                resource,
                new_limit,
                old_limit,
            } => syscall!(sys_prlimit(pid, resource, new_limit, old_limit)),
            SyscallRequest::SetRobustList { head } => {
                self.sys_set_robust_list(head);
                Ok(0)
            }
            SyscallRequest::GetRobustList { pid, head, len } => self
                .sys_get_robust_list(pid, head)
                .and_then(|()| {
                    len.write_at_offset::<Platform>(
                        0,
                        size_of::<litebox_common_linux::RobustListHead>(),
                    )
                    .ok_or(Errno::EFAULT)
                })
                .map(|()| 0),
            SyscallRequest::GetRandom { buf, count, flags } => {
                self.sys_getrandom(buf, count, flags)
            }
            SyscallRequest::Wait4 {
                pid,
                wstatus,
                options,
                rusage,
            } => self.sys_wait4(pid, wstatus, options, rusage),
            SyscallRequest::Waitid {
                idtype,
                id,
                infop,
                options,
                rusage,
            } => self.sys_waitid(idtype, id, infop, options, rusage),
            SyscallRequest::Getpid => Ok(self.sys_getpid().reinterpret_as_unsigned() as usize),
            SyscallRequest::Getppid => Ok(self.sys_getppid().reinterpret_as_unsigned() as usize),
            SyscallRequest::Setpgid { pid, pgid } => self.sys_setpgid(pid, pgid),
            SyscallRequest::Getpgid { pid } => self.sys_getpgid(pid),
            SyscallRequest::Getpgrp => self.sys_getpgrp(),
            SyscallRequest::Setsid => self.sys_setsid(),
            SyscallRequest::Unshare { flags } => self.sys_unshare(flags),
            SyscallRequest::Setns { fd, nstype } => self.sys_setns(fd, nstype),
            SyscallRequest::Getsid { pid } => self.sys_getsid(pid),
            SyscallRequest::Getuid => Ok(self.sys_getuid() as usize),
            SyscallRequest::Getgid => Ok(self.sys_getgid() as usize),
            SyscallRequest::Geteuid => Ok(self.sys_geteuid() as usize),
            SyscallRequest::Getegid => Ok(self.sys_getegid() as usize),
            SyscallRequest::SetUserIds { ids } => syscall!(sys_set_user_ids(ids)),
            SyscallRequest::SetGroupIds { ids } => syscall!(sys_set_group_ids(ids)),
            SyscallRequest::Getresuid { ruid, euid, suid } => {
                self.sys_getres_ids(false, [ruid, euid, suid])
            }
            SyscallRequest::Getresgid { rgid, egid, sgid } => {
                self.sys_getres_ids(true, [rgid, egid, sgid])
            }
            SyscallRequest::Getgroups { size, list } => self.sys_getgroups(size, list),
            SyscallRequest::Setgroups { size, list } => self.sys_setgroups(size, list),
            SyscallRequest::Sysinfo { buf } => {
                let sysinfo = self.sys_sysinfo();
                buf.write_at_offset::<Platform>(0, sysinfo)
                    .ok_or(Errno::EFAULT)
                    .map(|()| 0)
            }
            SyscallRequest::CapGet { header, data } => syscall!(sys_capget(header, data)),
            SyscallRequest::GetDirent64 { fd, dirp, count } => {
                self.sys_getdirent64(fd, dirp, count)
            }
            SyscallRequest::SchedGetAffinity { pid, len, mask } => {
                let cpuset = self.sys_sched_getaffinity(pid);
                let raw_bytes = cpuset.as_bytes();
                if len < raw_bytes.len() || len & (core::mem::size_of::<usize>() - 1) != 0 {
                    Err(Errno::EINVAL)
                } else {
                    mask.copy_from_slice::<Platform>(0, raw_bytes)
                        .map(|()| raw_bytes.len())
                        .ok_or(Errno::EFAULT)
                }
            }
            SyscallRequest::SchedGetParam { pid, param } => {
                syscall!(sys_sched_getparam(pid, param))
            }
            SyscallRequest::SchedGetScheduler { pid } => syscall!(sys_sched_getscheduler(pid)),
            SyscallRequest::SchedYield => {
                // Do nothing until we have more scheduler integration with the
                // platform.
                Ok(0)
            }
            SyscallRequest::Futex { args } => self.sys_futex(args),
            SyscallRequest::Umask { mask } => {
                let old_mask = self.sys_umask(mask);
                Ok(old_mask.bits() as usize)
            }
            SyscallRequest::Kill { pid, sig } => self.sys_kill(pid, sig),
            SyscallRequest::Tkill { tid, sig } => self.sys_tkill(tid, sig),
            SyscallRequest::Tgkill { tgid, tid, sig } => self.sys_tgkill(tgid, tid, sig),
            SyscallRequest::PidfdOpen { pid, flags } => syscall!(sys_pidfd_open(pid, flags)),
            SyscallRequest::PidfdSendSignal {
                pidfd,
                sig,
                info,
                flags,
            } => self.sys_pidfd_send_signal(pidfd, sig, info, flags),
            SyscallRequest::Sigaltstack { ss, old_ss } => self.sys_sigaltstack(ss, old_ss, ctx),
            SyscallRequest::Alarm { seconds } => syscall!(sys_alarm(seconds)),
            SyscallRequest::Pause => syscall!(sys_pause()),
            SyscallRequest::RestartSyscall => syscall!(sys_restart_syscall()),
            SyscallRequest::GetITimer { which, curr_value } => {
                syscall!(sys_getitimer(which, curr_value))
            }
            SyscallRequest::SetITimer {
                which,
                new_value,
                old_value,
            } => syscall!(sys_setitimer(which, new_value, old_value)),
            _ => {
                log_unsupported!("{request:?}");
                Err(Errno::ENOSYS)
            }
        }
    }
}

/// Global shim state, shared across all tasks.
struct GlobalState<Platform: ShimPlatform> {
    /// The platform instance used throughout the shim.
    platform: &'static Platform,
    /// The LiteBox instance used throughout the shim.
    litebox: Arc<litebox::LiteBox<Platform>>,
    /// The memory manager for managing virtual memory.
    mm: Arc<MemoryManager<Platform>>,
    /// The futex manager for handling futex operations.
    futex_manager: FutexManager<Platform>,
    /// The time when the shim was started.
    boot_time: <Platform as TimeProvider>::Instant,
    /// Process ID assigned to this shim.
    process_id: i32,
    /// The subjects this process acts as.
    subjects: subject::Subjects<Platform>,
    /// Native fork launcher, or `None` to use only copy-based fork, if available.
    fork_launcher: Option<ForkLauncher>,
    /// Per-process collection of ELF patching state for runtime syscall rewriting, owned by
    /// the memory manager.
    elf_patch_cache: Arc<Mutex<Platform, loader::patch::ElfPatchCache>>,
}

struct Task<Platform: ShimPlatform> {
    global: Arc<GlobalState<Platform>>,
    /// The broker thread whose ID is this task's thread ID. The main thread has none, since its
    /// thread ID is the process ID.
    litebox_thread: Cell<Option<litebox::thread::Thread>>,
    wait_state: wait::WaitState<Platform>,
    /// This thread's waiter for futexes in shared memory, created on first use.
    shared_futex_waiter:
        core::cell::OnceCell<litebox::sync::futex::shared::SharedFutexWaiter<Platform>>,
    vfork: RefCell<Option<VforkState<Platform>>>,
    /// Process ID
    pid: i32,
    /// This thread's credentials, shared with the threads it created until either changes them.
    credentials: RefCell<Arc<syscalls::credentials::Credentials>>,
    /// The filesystem context of this thread's file requests, which act as its credentials;
    /// `None` once the thread exits.
    fs_context: RefCell<Option<litebox::fs::Context>>,
    /// Command name (usually the executable name, excluding the path)
    comm: Cell<[u8; litebox_common_linux::TASK_COMM_LEN]>,
    /// Filesystem state. `RefCell` to support `unshare` in the future.
    fs: RefCell<Arc<syscalls::file::FsState>>,
    /// File descriptors. `RefCell` to support `unshare` in the future.
    files: RefCell<Arc<syscalls::file::FilesState<Platform>>>,
    /// Signal state
    signals: syscalls::signal::SignalState<Platform>,
    /// Declared last so a runner waiting for process completion cannot cut off the other
    /// fields' broker teardown calls, even when those calls return errors.
    thread: syscalls::process::ThreadState<Platform>,
}

struct VforkState<Platform: ShimPlatform> {
    child: litebox::process::PendingChild,
    /// The child's ID in its parent's PID namespace. The child's requests go to the broker as its
    /// parent's, so they name the child by this ID.
    child_pid: i32,
    /// The child's ID in its own PID namespace, if that differs from its parent's. The child
    /// sees itself, and the group and session it leads, under this ID instead of `child_pid`.
    child_own_pid: Option<i32>,
    /// Whether the child is an init process (see `ProcessState::init_process`). While the child
    /// runs, its exemption from default actions follows this rather than the parent's flag.
    child_init_process: bool,
    /// The child's resource limits.
    resource_limits: litebox_common_linux::ResourceLimitValues,
    /// The child's `no_new_privs`, which starts as the calling thread's.
    no_new_privs: bool,
    parent_context: litebox_common_linux::PtRegs,
    /// The parent's floating-point and vector state, which the child may change.
    parent_vector_state: litebox_common_linux::GuestVectorState,
    parent_fs: Arc<syscalls::file::FsState>,
    parent_files: Arc<syscalls::file::FilesState<Platform>>,
    /// The parent's credentials, which the child's credential changes don't commit to the
    /// broker, and which this thread's term stands for until the parent resumes.
    parent_credentials: Arc<syscalls::credentials::Credentials>,
    parent_fs_context: litebox::fs::Context,
    parent_signals: syscalls::signal::VforkParentSignals<Platform>,
}

impl<Platform: ShimPlatform> GlobalState<Platform> {
    fn create_thread(&self) -> Result<litebox::thread::Thread, litebox::thread::CreateError> {
        self.litebox.create_thread()
    }
}

impl<Platform: ShimPlatform> Drop for Task<Platform> {
    fn drop(&mut self) {
        // Cancel the pending child and let the broker release its table.
        let committed = match self.vfork.get_mut().take() {
            Some(vfork) => vfork.parent_credentials,
            None => Arc::clone(self.credentials.get_mut()),
        };
        // Drop this thread's term before its exit wakes anyone. Nothing below acts as its subject.
        self.global.release_credentials(&committed);
        self.prepare_for_exit();
        // Remove the local identity before the broker can release it for reuse.
        if self.thread.remove_thread_id() {
            self.global.elf_patch_cache.lock().clear();
        }
        if let Some(thread) = self.litebox_thread.take() {
            let thread_id = thread.id();
            if let Err(error) = thread.exit() {
                litebox_util_log::error!(
                    error:% = error,
                    thread_id;
                    "failed to record thread exit"
                );
            }
        }
        drop(self.fs_context.get_mut().take());
        self.global.release_unused_subjects();
    }
}

#[cfg(test)]
mod test_utils {
    extern crate std;
    use super::*;

    impl<Platform: ShimPlatform> GlobalState<Platform> {
        /// Make a new task with default values for testing.
        pub(crate) fn new_test_task(self: Arc<Self>) -> Task<Platform> {
            let pid = self.process_id;
            let files = Arc::new(syscalls::file::FilesState::new());
            let credentials = syscalls::credentials::Credentials::new([0; 2], [0; 2], Vec::new());
            self.start_authority(&credentials).unwrap();
            let context = self.fs_context_for(&credentials).unwrap();
            files.initialize_stdio(&self, &context).unwrap();
            let signals = syscalls::signal::SignalState::new_process();
            Task {
                wait_state: wait::WaitState::new(self.platform),
                shared_futex_waiter: core::cell::OnceCell::new(),
                litebox_thread: Cell::new(None),
                thread: syscalls::process::ThreadState::new_process(
                    pid,
                    None,
                    &signals,
                    syscalls::process::ResourceLimits::<Platform>::default_values(),
                ),
                vfork: RefCell::new(None),
                pid,
                credentials: RefCell::new(Arc::new(credentials)),
                fs_context: RefCell::new(Some(context)),
                comm: Cell::new(*b"test\0\0\0\0\0\0\0\0\0\0\0\0"),
                fs: Arc::new(syscalls::file::FsState::new()).into(),
                files: files.into(),
                signals,
                global: self,
            }
        }
    }

    impl<Platform: ShimPlatform> Task<Platform> {
        /// Returns a clone of this task with a new TID for testing.
        pub(crate) fn clone_for_test(&self) -> Option<Self> {
            let litebox_thread = self.global.create_thread().ok()?;
            let tid = i32::try_from(litebox_thread.id())
                .expect("the assigned thread ID must fit Linux pid_t");
            let signals = self.signals.clone_for_new_task();
            let Some(thread) = self.thread.new_thread(tid, &signals) else {
                let _ = litebox_thread.exit();
                return None;
            };
            let credentials = Arc::clone(&self.credentials.borrow());
            self.global.hold_credentials(&credentials);
            let task = Task {
                wait_state: wait::WaitState::new(self.global.platform),
                shared_futex_waiter: core::cell::OnceCell::new(),
                global: self.global.clone(),
                litebox_thread: Cell::new(Some(litebox_thread)),
                thread,
                vfork: RefCell::new(None),
                pid: self.pid,
                credentials: RefCell::new(credentials),
                fs_context: RefCell::new(self.fs_context.borrow().clone()),
                comm: self.comm.clone(),
                fs: self.fs.clone(),
                files: self.files.clone(),
                signals,
            };
            Some(task)
        }

        /// Spawns a thread that runs with a clone of this task and a new TID.
        ///
        /// # Panics
        /// Panics if the test process is already terminating.
        #[must_use]
        pub(crate) fn spawn_clone_for_test<R>(
            &self,
            f: impl 'static + Send + FnOnce(Task<Platform>) -> R,
        ) -> std::thread::JoinHandle<R>
        where
            R: 'static + Send,
        {
            let task = self.clone_for_test().unwrap();
            std::thread::spawn(move || f(task))
        }
    }
}
