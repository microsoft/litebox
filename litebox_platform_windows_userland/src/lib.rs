// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A [LiteBox platform](../litebox/platform/index.html) for running LiteBox on userland Windows.
//!
//! The guest shares the host process's address space, so this platform does not isolate host
//! memory from the guest: guest code or fixed-address mappings can read or overwrite it.

// Restrict this crate to only work on Windows. For now, we are restricting this to only x86-64
// Windows, but we _may_ allow for more in the future, if we find it useful to do so.
#![cfg(all(target_os = "windows", target_arch = "x86_64"))]

use core::cell::{Cell, UnsafeCell};
use core::panic;
use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};
use core::time::Duration;
use std::cell::RefCell;
use std::os::raw::c_void;
use std::os::windows::io::AsRawHandle as _;
use std::sync::{Arc, Mutex, OnceLock};

use litebox::arch::x86_64::xstate::{
    XFeatureMask, XSAVE_HEADER_OFFSET, XsaveArea, XsaveChunk, XsaveHeader, XsaveLayout,
    XsaveLegacyArea,
};
use litebox::platform::page_mgmt::{
    AllocationError, FixedAddressBehavior, MemoryRegionPermissions,
};
use litebox::shim::{ContinueOperation, Exception};
use litebox::utils::TruncateExt as _;
use litebox_platform::sync::{
    ImmediatelyWokenUp, RawMutex as RawMutexTrait, RawMutexProvider, UnblockedOrTimedOut,
    WaitWakerProvider,
};
use litebox_platform::time::{
    CpuTime, Instant as InstantTrait, SystemTime as SystemTimeTrait, TimeProvider,
};

use windows_sys::Win32::Foundation::{self as Win32_Foundation, FILETIME};
use windows_sys::Win32::{
    Foundation::GetLastError,
    System::Diagnostics::Debug::{
        AddVectoredExceptionHandler, EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_CONTINUE_SEARCH,
        EXCEPTION_POINTERS, EXCEPTION_RECORD,
    },
    System::Memory::{
        self as Win32_Memory, PrefetchVirtualMemory, VirtualAlloc2, VirtualFree, VirtualProtect,
    },
    System::SystemInformation::{self as Win32_SysInfo, GetSystemTimePreciseAsFileTime},
    System::SystemServices::MEM_TOP_DOWN,
    System::Threading::{self as Win32_Threading, GetCurrentProcess},
    System::WindowsProgramming::QueryUnbiasedInterruptTimePrecise,
};
use zerocopy::{FromBytes, IntoBytes};

extern crate alloc;

pub mod process;
mod teb;

use teb::{
    GUEST_TEB_SIZE, TEB_RUNTIME_TLS_OFFSET, get_tls_ptr, install_guest_teb, install_tls,
    restore_host_teb, uninstall_tls,
};

const PF_RDWRFSGSBASE_AVAILABLE: u32 = 22;

/// Determines how the guest accesses its thread-local storage.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestTlsMode {
    /// A Linux guest uses FS as its TLS base.
    Linux = 1,
    /// A Windows guest uses native GS with exchanged host/guest TEB state.
    Windows = 2,
}

const PAGE_SIZE: usize = 4096;

mod page_mgmt;

const GUEST_TLS_MODE_UNCONFIGURED: u8 = 0;
static GUEST_TLS_MODE: AtomicU8 = AtomicU8::new(GUEST_TLS_MODE_UNCONFIGURED);

/// The userland Windows platform.
///
/// This implements the main [`litebox::platform::Provider`] trait, i.e., implements all platform
/// traits.
pub struct WindowsUserland<const ALIGN: usize = PAGE_SIZE> {
    sys_info: std::sync::RwLock<Win32_SysInfo::SYSTEM_INFO>,
    use_placeholders: bool,
}

impl<const ALIGN: usize> core::fmt::Debug for WindowsUserland<ALIGN> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WindowsUserland").finish_non_exhaustive()
    }
}

// Safety: Given that SYSTEM_INFO is not Send/Sync (it contains *mut c_void), we use RwLock to
// ensure that the sys_info is only accessed in a thread-safe manner.
// Moreover, SYSTEM_INFO is only initialized once during platform creation, and it is read-only
// after that.
unsafe impl<const ALIGN: usize> Send for WindowsUserland<ALIGN> {}
unsafe impl<const ALIGN: usize> Sync for WindowsUserland<ALIGN> {}

impl<const ALIGN: usize> WindowsUserland<ALIGN> {
    /// Configures the process-wide guest TLS mode.
    ///
    /// # Panics
    ///
    /// Panics if a different mode has already been configured.
    pub fn set_guest_tls_mode(guest_tls_mode: GuestTlsMode) {
        let guest_tls_mode = guest_tls_mode as u8;
        if let Err(configured_mode) = GUEST_TLS_MODE.compare_exchange(
            GUEST_TLS_MODE_UNCONFIGURED,
            guest_tls_mode,
            Ordering::Release,
            Ordering::Acquire,
        ) {
            assert_eq!(
                configured_mode, guest_tls_mode,
                "guest TLS mode is already configured",
            );
        }
    }

    fn set_guest_teb(teb: usize) {
        // SAFETY: Called on a managed thread while host TEB state is installed.
        let tls = unsafe { &*get_tls_ptr().expect("TLS not initialized") };
        tls.guest_teb.set(teb);
    }

    fn set_thread_fs_base(fs_base: usize) {
        if let Some(tls) = get_tls_ptr() {
            unsafe {
                (*tls).guest_fs_base.set(fs_base);
            }
        }
        unsafe { litebox::arch::x86_64::wrfsbase(fs_base) };
    }

    fn get_thread_fs_base() -> usize {
        get_tls_ptr().map_or_else(
            || unsafe { litebox::arch::x86_64::rdfsbase() },
            |tls| unsafe { &*tls }.guest_fs_base.get(),
        )
    }

    fn restore_thread_fs_base(tls: &TlsState) {
        unsafe { litebox::arch::x86_64::wrfsbase(tls.guest_fs_base.get()) };
    }
}

fn guest_tls_mode() -> GuestTlsMode {
    match GUEST_TLS_MODE.load(Ordering::Relaxed) {
        mode if mode == GuestTlsMode::Linux as u8 => GuestTlsMode::Linux,
        mode if mode == GuestTlsMode::Windows as u8 => GuestTlsMode::Windows,
        GUEST_TLS_MODE_UNCONFIGURED => panic!("guest TLS mode is not configured"),
        _ => unreachable!("invalid guest TLS mode"),
    }
}

/// Clears the x87 exception flags and restores the Windows ABI's host x87 control word and MXCSR.
///
/// Requires `HOST_X87_CONTROL_WORD` and `HOST_MXCSR` symbol operands.
macro_rules! restore_host_fp_controls {
    () => {
        "
    fnclex
    fldcw WORD PTR [rip + {HOST_X87_CONTROL_WORD}]
    ldmxcsr DWORD PTR [rip + {HOST_MXCSR}]
"
    };
}

/// Runs the Rust handler with host FP controls
#[unsafe(naked)]
unsafe extern "system" fn vectored_exception_handler(
    exception_info: *mut EXCEPTION_POINTERS,
) -> i32 {
    core::arch::naked_asm!(
        ".seh_proc vectored_exception_entry",
        "sub rsp, 40",
        ".seh_stackalloc 40",
        ".seh_endprologue",
        "fnstcw WORD PTR [rsp + 32]",
        "stmxcsr DWORD PTR [rsp + 36]",
        restore_host_fp_controls!(),
        "call {handler}",
        "fldcw WORD PTR [rsp + 32]",
        "ldmxcsr DWORD PTR [rsp + 36]",
        "add rsp, 40",
        "ret",
        ".seh_endproc",
        HOST_X87_CONTROL_WORD = sym HOST_X87_CONTROL_WORD,
        HOST_MXCSR = sym HOST_MXCSR,
        handler = sym vectored_exception_handler_inner,
    );
}

unsafe extern "system" fn vectored_exception_handler_inner(
    exception_info: *mut EXCEPTION_POINTERS,
) -> i32 {
    // SAFETY: The owning thread keeps an installed `TlsState` alive until it clears the slot.
    let tls = get_tls_ptr().map(|tls| unsafe { &*tls });
    let (info, exception_record, context);
    unsafe {
        info = *exception_info;
        exception_record = &*info.ExceptionRecord;
        context = &mut *info.ContextRecord;
    }
    let is_access_violation =
        exception_record.ExceptionCode == Win32_Foundation::EXCEPTION_ACCESS_VIOLATION;
    let retry_after_shared_view_split = || {
        is_access_violation
            && page_mgmt::retry_after_shared_view_split(
                exception_record.ExceptionInformation[1],
                exception_record.ExceptionInformation[0],
            )
    };

    // A thread without TLS is outside the guest too: LiteBox can access guest memory before
    // a thread installs TLS or after it uninstalls it, as when the shim is dropped.
    let Some(tls) = tls.filter(|tls| tls.is_in_guest.get()) else {
        if retry_after_shared_view_split() {
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        // This might be a faulting guest memory access in LiteBox code. Try to
        // recover.
        if is_access_violation
            && let Some(recover) =
                litebox::mm::exception_table::search_exception_tables(context.Rip.trunc())
        {
            // Found a matching exception table entry.
            context.Rip = recover as u64;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        // Not one of our exceptions; let other handlers process it.
        return EXCEPTION_CONTINUE_SEARCH;
    };

    // `ThreadHandle::interrupt` suspended this thread while the kernel was still dispatching a
    // guest exception, saved the guest context, and redirected the thread to
    // `interrupt_callback`; the kernel then dispatched the exception with that redirected
    // context. The saved guest context is already correct, so resume at the callback without
    // overwriting it. The faulting guest instruction runs again after the interrupt.
    if context.Rip == interrupt_callback as *const () as usize as u64 {
        return EXCEPTION_CONTINUE_EXECUTION;
    }

    // Leave the guest before calling anything outside ntdll and this module, so that
    // `ThreadHandle::interrupt` does not mistake host code for guest code.
    tls.is_in_guest.set(false);

    let regs = unsafe { &mut *tls.guest_context_top.get().wrapping_sub(1) };
    save_guest_context(tls, regs, context);

    // If the fault hit a shared view that a concurrent split briefly unmapped, or if it looks
    // like fs base was cleared, then go through the interrupt path instead of the exception
    // path to retry the faulting instruction (restoring fs base on the way).
    //
    // This is done instead of just returning to the guest here to avoid missing a real
    // interrupt that arrives while resuming the guest. Go through the interrupt path to ensure
    // that any pending interrupts are also handled.
    if retry_after_shared_view_split()
        || (is_access_violation
            && guest_tls_mode() == GuestTlsMode::Linux
            && unsafe { litebox::arch::x86_64::rdfsbase() } == 0
            && tls.guest_fs_base.get() != 0)
    {
        set_context_to_interrupt_callback(context);
    } else {
        // Push the exception record onto the host stack.
        let exception_record_ptr = tls.host_sp.get().cast::<EXCEPTION_RECORD>().wrapping_sub(1);
        assert!(exception_record_ptr.is_aligned());
        unsafe { exception_record_ptr.write(*exception_record) };

        // Re-align the stack pointer.
        let rsp = exception_record_ptr as usize & !15;

        // Ensure that `run_thread_arch` is linked in so that `exception_callback` is visible.
        let _ = run_thread_arch as *const () as usize;

        // Update the thread context to jump to the exception handler.
        context.Rip = exception_callback as *const () as usize as u64;
        context.Rsp = rsp as u64;
        context.Rbp = tls.host_bp.get() as u64;
        // `host_sp` points at the slot where `run_thread_arch` saved its
        // `ThreadContext` argument. Set it to `rcx` (i.e., the first argument) so
        // that [`exception_handler`] can access it.
        context.Rcx = unsafe { tls.host_sp.get().cast::<usize>().read() } as u64;
        context.Rdx = exception_record_ptr as u64;
    }

    EXCEPTION_CONTINUE_EXECUTION
}

fn save_guest_context(
    tls: &TlsState,
    guest_context: &mut litebox_common_linux::PtRegs,
    context: &windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
) {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT_FLOATING_POINT_AMD64, CONTEXT_XSTATE_AMD64, CopyContext,
    };

    let litebox_common_linux::PtRegs {
        r15,
        r14,
        r13,
        r12,
        rbp,
        rbx,
        r11,
        r10,
        r9,
        r8,
        rax,
        rcx,
        rdx,
        rsi,
        rdi,
        orig_rax,
        rip,
        cs: _,
        eflags,
        rsp,
        ss: _,
    } = guest_context;
    *r15 = context.R15.trunc();
    *r14 = context.R14.trunc();
    *r13 = context.R13.trunc();
    *r12 = context.R12.trunc();
    *rbp = context.Rbp.trunc();
    *rbx = context.Rbx.trunc();
    *r11 = context.R11.trunc();
    *r10 = context.R10.trunc();
    *r9 = context.R9.trunc();
    *r8 = context.R8.trunc();
    *rax = context.Rax.trunc();
    *rcx = context.Rcx.trunc();
    *rdx = context.Rdx.trunc();
    *rsi = context.Rsi.trunc();
    *rdi = context.Rdi.trunc();
    *orig_rax = context.Rax.trunc();
    *rip = context.Rip.trunc();
    *eflags = context.EFlags as usize;
    *rsp = context.Rsp.trunc();

    // SAFETY: the current thread is outside the guest, or the target thread is
    // suspended, so no other code can access `continue_context` concurrently.
    let ok = unsafe {
        CopyContext(
            (*tls.continue_context.get()).as_ptr(),
            CONTEXT_FLOATING_POINT_AMD64 | CONTEXT_XSTATE_AMD64,
            context,
        )
    };
    assert_ne!(ok, 0, "CopyContext failed");
    tls.guest_xstate_format.set(GuestXstateFormat::Windows);
}

impl<const ALIGN: usize> WindowsUserland<ALIGN> {
    /// Create a new userland-Windows platform for use in `LiteBox`.
    ///
    /// # Panics
    ///
    /// Panics if Windows has not enabled user-mode FSGSBASE instructions.
    pub fn new() -> &'static Self {
        Self::new_with_placeholders(true)
    }

    /// Create a platform with an immutable placeholder reservation policy.
    ///
    /// Enable placeholders to support shared pages. Disabling them reduces ordinary reservation
    /// and committed allocation to one native allocation call and makes shared pages
    /// unsupported. Mergeable reservations always use placeholders.
    /// [`Self::new`] enables placeholders by default.
    ///
    /// # Panics
    ///
    /// Panics if Windows has not enabled user-mode FSGSBASE instructions.
    pub fn new_with_placeholders(use_placeholders: bool) -> &'static Self {
        assert!(
            // SAFETY: `IsProcessorFeaturePresent` accepts any feature identifier and has no
            // pointer or lifetime requirements.
            unsafe { Win32_Threading::IsProcessorFeaturePresent(PF_RDWRFSGSBASE_AVAILABLE) != 0 },
            "Windows has not enabled user-mode FSGSBASE instructions",
        );

        let mut sys_info = Win32_SysInfo::SYSTEM_INFO::default();
        Self::get_system_information(&mut sys_info);

        // TODO(chuqi): Currently we just print system information for
        // `TASK_ADDR_MIN` and `TASK_ADDR_MAX`.
        // Will remove these prints once we have a better way to replace
        // the current `const` values in PageManagementProvider.
        #[cfg(debug_assertions)]
        {
            println!("System information.");
            println!(
                "=> Max user address: {:#x}",
                sys_info.lpMaximumApplicationAddress as usize
            );
            println!(
                "=> Min user address: {:#x}",
                sys_info.lpMinimumApplicationAddress as usize
            );
        }

        let platform = Self {
            sys_info: std::sync::RwLock::new(sys_info),
            use_placeholders,
        };

        // Windows sets FS_BASE to 0 regularly upon scheduling; we register an exception handler
        // to set FS_BASE back to a "stored" value whenever we notice that it has become 0.
        unsafe {
            let _ = AddVectoredExceptionHandler(0, Some(vectored_exception_handler));
        }

        // Register a console control handler to receive Ctrl+C
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(
                Some(ctrl_c_handler),
                1, // TRUE — add the handler
            );
        }

        Box::leak(Box::new(platform))
    }

    /// Retrieves information about the host platform (Windows).
    fn get_system_information(sys_info: &mut Win32_SysInfo::SYSTEM_INFO) {
        unsafe {
            Win32_SysInfo::GetSystemInfo(sys_info);
        }
    }
}

impl litebox::platform::Provider for WindowsUserland {}

impl<const ALIGN: usize> litebox::platform::SignalProvider for WindowsUserland<ALIGN> {
    type Signal = litebox_common_linux::signal::Signal;

    fn take_pending_signals(&self, mut f: impl FnMut(Self::Signal)) {
        let bits = get_tls_ptr().map_or(0, |p| {
            unsafe { &*p }
                .pending_host_signals
                .swap(0, Ordering::SeqCst)
        });
        let sigs = litebox_common_linux::signal::SigSet::from_u64(u64::from(bits));
        for signal in sigs {
            f(signal);
        }
    }
}

/// Runs a guest thread using the provided shim and the given initial context.
///
/// This will run until the thread terminates.
///
/// # Safety
/// The context must be valid guest context.
pub unsafe fn run_thread(
    shim: impl litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
    ctx: &mut litebox_common_linux::PtRegs,
) {
    run_thread_inner(&shim, ctx);
}

/// Clears inherited managed-thread registration in the fork child.
///
/// # Panics
///
/// Panics if copied platform thread-state locks are poisoned.
///
/// # Safety
///
/// The caller must be the sole thread in a newly cloned process and must never return through the
/// copied guest-thread stack after calling this function.
pub unsafe fn reset_current_thread_after_process_clone() {
    // The clone inherits no handles, so copied `OwnedHandle`s name handles this process does not
    // own. Leak them rather than close whatever their values may refer to here.
    let current = CURRENT_THREAD_HANDLE.take();
    core::mem::forget(core::mem::take(
        &mut *ACTIVE_THREADS
            .lock()
            .expect("active thread registry mutex poisoned"),
    ));
    if let Some(current) = current
        && let Some(inner) = current
            .0
            .lock()
            .expect("thread handle mutex poisoned")
            .take()
    {
        core::mem::forget(inner.handle);
    }
    uninstall_tls();
}

fn run_thread_inner(
    shim: &dyn litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
    ctx: &mut litebox_common_linux::PtRegs,
) {
    run_thread_inner_with_xstate(shim, ctx, XsaveArea::initial(XsaveLayout::get()));
}

fn run_thread_inner_with_xstate(
    shim: &dyn litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
    ctx: &mut litebox_common_linux::PtRegs,
    guest_xsave_area: XsaveArea,
) {
    process::record_first_guest_entry_depth();
    let tls_state = TlsState::with_guest_xsave_area(guest_xsave_area);
    tls_state
        .guest_context_top
        .set(std::ptr::from_mut(ctx).wrapping_add(1));

    let mut thread_ctx = ThreadContext {
        shim,
        ctx,
        tls: &tls_state,
    };
    ThreadHandle::run_with_handle(&tls_state, || {
        debug_assert_host_fx_control_state();
        unsafe { run_thread_arch(&mut thread_ctx, &tls_state) };
    });
}

/// Windows x64 ABI default: all x87 exceptions masked, 53-bit precision, round to nearest.
/// Unlike the guest's architectural initial value (0x037f), this selects double precision.
/// See <https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention#fpcsr>.
static HOST_X87_CONTROL_WORD: u16 = 0x027f;
static HOST_MXCSR: u32 = core::arch::x86_64::_MM_MASK_MASK;

#[inline]
fn debug_assert_host_fx_control_state() {
    #[cfg(debug_assertions)]
    {
        use litebox::arch::x86_64::xstate::Mxcsr;
        const HOST_MXCSR_CONTROL_MASK: u32 = Mxcsr::all().difference(Mxcsr::EXCEPTION_FLAGS).bits();
        let mut x87_control_word = 0_u16;
        let mut mxcsr = 0_u32;
        unsafe {
            core::arch::asm!(
                "fnstcw WORD PTR [{x87_control_word}]",
                "stmxcsr DWORD PTR [{mxcsr}]",
                x87_control_word = in(reg) &raw mut x87_control_word,
                mxcsr = in(reg) &raw mut mxcsr,
                options(nostack, preserves_flags),
            );
        }
        debug_assert_eq!(x87_control_word, HOST_X87_CONTROL_WORD);
        debug_assert_eq!(mxcsr & HOST_MXCSR_CONTROL_MASK, HOST_MXCSR);
    }
}

const _: () = assert!(
    size_of::<windows_sys::Win32::System::Diagnostics::Debug::XSAVE_FORMAT>()
        == size_of::<XsaveLegacyArea>()
);

fn restore_xsave_to_context(
    xsave: &XsaveArea,
    context: &mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
) {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT_XSTATE_AMD64, LocateXStateFeature, SetXStateFeaturesMask, XSAVE_FORMAT,
    };

    let legacy_state = xsave.sanitized_legacy_area();
    context.MxCsr = legacy_state.mxcsr;
    // SAFETY: XSAVE_FORMAT is Windows' representation of the architectural
    // legacy area, and its size is checked above.
    context.Anonymous.FltSave = unsafe {
        core::ptr::from_ref(&legacy_state)
            .cast::<XSAVE_FORMAT>()
            .read_unaligned()
    };
    if context.ContextFlags & CONTEXT_XSTATE_AMD64 != CONTEXT_XSTATE_AMD64 {
        return;
    }

    let layout = XsaveLayout::get();
    let xstate_bv = xsave.xstate_bv();
    for component in &layout.components {
        if xstate_bv & (1 << component.id) == 0 {
            continue;
        }
        let mut length = 0;
        // SAFETY: The context has initialized XSTATE storage, checked above.
        let destination =
            unsafe { LocateXStateFeature(context, component.id, &raw mut length).cast::<u8>() };
        assert!(!destination.is_null());
        assert_eq!(length as usize, component.size);
        // SAFETY: The component fits both disjoint buffers and is marked valid.
        unsafe {
            destination
                .copy_from_nonoverlapping(xsave.as_ptr().add(component.offset), component.size);
        }
    }
    // SAFETY: The context owns initialized XSTATE storage for the enabled features.
    let ok = unsafe { SetXStateFeaturesMask(context, xstate_bv & layout.mask) };
    assert_ne!(ok, 0, "SetXStateFeaturesMask failed");
}

/// Converts the FP state in a Windows context to a standard-layout XSAVE area,
/// the inverse of [`restore_xsave_to_context`].
fn xsave_from_context(
    context: &windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
) -> XsaveArea {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        CONTEXT_XSTATE_AMD64, GetXStateFeaturesMask, LocateXStateFeature,
    };

    let layout = XsaveLayout::get();
    let mut bytes = vec![0_u8; layout.size];
    // SAFETY: FltSave is Windows' representation of the architectural legacy
    // area, whose size is checked above, and `bytes` holds at least that much.
    unsafe {
        core::ptr::from_ref(&context.Anonymous.FltSave)
            .cast::<u8>()
            .copy_to_nonoverlapping(bytes.as_mut_ptr(), size_of::<XsaveLegacyArea>());
    }
    // Windows contexts always hold materialized x87 and SSE state.
    let mut xstate_bv = XFeatureMask::LEGACY.bits();
    if context.ContextFlags & CONTEXT_XSTATE_AMD64 == CONTEXT_XSTATE_AMD64 {
        let mut features = 0;
        // SAFETY: The context has initialized XSTATE storage, checked above.
        let ok = unsafe { GetXStateFeaturesMask(context, &raw mut features) };
        assert_ne!(ok, 0, "GetXStateFeaturesMask failed");
        for component in &layout.components {
            if features & (1 << component.id) == 0 {
                continue;
            }
            let mut length = 0;
            // SAFETY: The context has initialized XSTATE storage, checked above.
            let source =
                unsafe { LocateXStateFeature(context, component.id, &raw mut length).cast::<u8>() };
            assert!(!source.is_null());
            assert_eq!(length as usize, component.size);
            bytes[component.offset..component.offset + component.size]
                // SAFETY: Windows reports `length` valid bytes at `source`.
                .copy_from_slice(unsafe { core::slice::from_raw_parts(source, component.size) });
            xstate_bv |= 1 << component.id;
        }
    }
    let header = XsaveHeader {
        xstate_bv,
        ..Default::default()
    };
    bytes[XSAVE_HEADER_OFFSET..][..size_of::<XsaveHeader>()].copy_from_slice(header.as_bytes());
    XsaveArea::from_bytes(&bytes, layout).expect("Windows captured restorable XSAVE state")
}

/// Represents an extended CPU context, including the XSAVE area.
struct ExtendedContext {
    /// Storage for the Windows context, including the XSAVE area.
    _storage: Box<[XsaveChunk]>,
    /// Pointer to the Windows context (i.e., `_storage`)
    context: *mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
}

impl ExtendedContext {
    fn new() -> Self {
        static CONTEXT_LENGTH: OnceLock<u32> = OnceLock::new();

        use windows_sys::Win32::System::Diagnostics::Debug::{
            CONTEXT_ALL_AMD64, CONTEXT_XSTATE_AMD64, InitializeContext, SetXStateFeaturesMask,
        };

        let flags = CONTEXT_ALL_AMD64 | CONTEXT_XSTATE_AMD64;
        let mut context_length = *CONTEXT_LENGTH.get_or_init(|| {
            let mut context_length = 0;
            let mut context = core::ptr::null_mut();
            let ok = unsafe {
                InitializeContext(
                    core::ptr::null_mut(),
                    flags,
                    &raw mut context,
                    &raw mut context_length,
                )
            };
            assert_eq!(ok, 0);
            assert_ne!(context_length, 0);
            context_length
        });

        let chunk_count = (context_length as usize).div_ceil(size_of::<XsaveChunk>());
        let mut storage = vec![XsaveChunk([0; 64]); chunk_count].into_boxed_slice();
        let mut context = core::ptr::null_mut();
        let ok = unsafe {
            InitializeContext(
                storage.as_mut_ptr().cast(),
                flags,
                &raw mut context,
                &raw mut context_length,
            )
        };
        assert_ne!(ok, 0, "InitializeContext failed");
        let ok = unsafe { SetXStateFeaturesMask(context, XsaveLayout::get().mask) };
        assert_ne!(ok, 0, "SetXStateFeaturesMask failed");
        Self {
            _storage: storage,
            context,
        }
    }

    fn as_ptr(&self) -> *mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT {
        self.context
    }

    fn context_mut(&mut self) -> &mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT {
        unsafe { &mut *self.context }
    }

    fn prepare_for_capture(
        &mut self,
    ) -> &mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            CONTEXT_ALL_AMD64, CONTEXT_XSTATE_AMD64, SetXStateFeaturesMask,
        };

        let context = self.context_mut();
        context.ContextFlags = CONTEXT_ALL_AMD64 | CONTEXT_XSTATE_AMD64;
        // SAFETY: The context retains its initialized extended storage across captures.
        let ok = unsafe { SetXStateFeaturesMask(context, XsaveLayout::get().mask) };
        assert_ne!(ok, 0, "SetXStateFeaturesMask failed");
        context
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum GuestXstateFormat {
    Native,
    Windows,
}

struct TlsState {
    host_sp: Cell<*mut u128>,
    host_bp: Cell<*mut u128>,
    guest_context_top: Cell<*mut litebox_common_linux::PtRegs>,
    scratch: Cell<usize>,
    is_in_guest: Cell<bool>,
    interrupt: Cell<bool>,
    continue_context: UnsafeCell<ExtendedContext>,
    /// Scratch storage used exclusively under the target thread-handle mutex.
    interrupt_context: UnsafeCell<ExtendedContext>,
    guest_xsave_ptr: Cell<*mut u8>,
    guest_xsave_area: UnsafeCell<XsaveArea>,
    guest_xsave_mask: u64,
    guest_xstate_format: Cell<GuestXstateFormat>,
    guest_fs_base: Cell<usize>,
    guest_teb: Cell<usize>,
    host_teb: Cell<*mut u8>,
    host_teb_shadow: Box<UnsafeCell<[usize; GUEST_TEB_SIZE / size_of::<usize>()]>>,
    /// Bitmask of pending host-originated signals for this thread.
    pending_host_signals: AtomicU32,
    /// Pointer to the `Waker` currently being waited on, or null if not
    /// waiting.
    waiting_waker: std::sync::atomic::AtomicPtr<core::task::Waker>,
}

impl TlsState {
    /// Creates a new `TlsState` with all fields zeroed / defaulted.
    fn new() -> Self {
        Self::with_guest_xsave_area(XsaveArea::initial(XsaveLayout::get()))
    }

    fn with_guest_xsave_area(mut guest_xsave_area: XsaveArea) -> Self {
        let guest_xsave_ptr = guest_xsave_area.as_mut_ptr();
        Self {
            host_sp: Cell::new(core::ptr::null_mut()),
            host_bp: Cell::new(core::ptr::null_mut()),
            guest_context_top: core::ptr::null_mut::<litebox_common_linux::PtRegs>().into(),
            scratch: 0.into(),
            is_in_guest: false.into(),
            interrupt: false.into(),
            continue_context: UnsafeCell::new(ExtendedContext::new()),
            interrupt_context: UnsafeCell::new(ExtendedContext::new()),
            guest_xsave_ptr: Cell::new(guest_xsave_ptr),
            guest_xsave_area: UnsafeCell::new(guest_xsave_area),
            guest_xsave_mask: XsaveLayout::get().mask,
            guest_xstate_format: Cell::new(GuestXstateFormat::Native),
            guest_fs_base: Cell::new(0),
            guest_teb: Cell::new(0),
            host_teb: Cell::new(core::ptr::null_mut()),
            host_teb_shadow: Box::new(UnsafeCell::new([0; GUEST_TEB_SIZE / size_of::<usize>()])),
            pending_host_signals: AtomicU32::new(0),
            waiting_waker: std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()),
        }
    }
}

/// Runs the guest thread until it terminates.
///
/// This saves all non-volatile register state then switches to the guest
/// context. When the guest makes a syscall, it jumps back into the middle of
/// this routine, at `syscall_callback`. This code then updates the guest
/// context structure, switches back to the host stack, and calls the syscall
/// handler.
///
/// When the guest thread terminates, this function returns after restoring
/// non-volatile register state.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
unsafe extern "C-unwind" fn run_thread_arch(thread_ctx: &mut ThreadContext, tls_state: &TlsState) {
    core::arch::naked_asm!(
    "
    .seh_proc run_thread
    // Push all non-volatiles
    push rbp
    .seh_pushreg rbp
    mov rbp, rsp
    .seh_setframe rbp, 0
    push rbx
    .seh_pushreg rbx
    push rdi
    .seh_pushreg rdi
    push rsi
    .seh_pushreg rsi
    push r12
    .seh_pushreg r12
    push r13
    .seh_pushreg r13
    push r14
    .seh_pushreg r14
    push r15
    .seh_pushreg r15
    sub rsp, 168 // align + space for xmm6-xmm15
    .seh_stackalloc 168
    movdqa [rsp + 0*16], xmm6
    .seh_savexmm xmm6, 0*16
    movdqa [rsp + 1*16], xmm7
    .seh_savexmm xmm7, 1*16
    movdqa [rsp + 2*16], xmm8
    .seh_savexmm xmm8, 2*16
    movdqa [rsp + 3*16], xmm9
    .seh_savexmm xmm9, 3*16
    movdqa [rsp + 4*16], xmm10
    .seh_savexmm xmm10, 4*16
    movdqa [rsp + 5*16], xmm11
    .seh_savexmm xmm11, 5*16
    movdqa [rsp + 6*16], xmm12
    .seh_savexmm xmm12, 6*16
    movdqa [rsp + 7*16], xmm13
    .seh_savexmm xmm13, 7*16
    movdqa [rsp + 8*16], xmm14
    .seh_savexmm xmm14, 8*16
    movdqa [rsp + 9*16], xmm15
    .seh_savexmm xmm15, 9*16
    .seh_endprologue

    push    rcx // Alignment
    push    rcx // Save thread_ctx

    // Save the host rsp and rbp into the TLS state.
    mov     QWORD PTR [rdx + {HOST_SP}], rsp
    mov     QWORD PTR [rdx + {HOST_BP}], rbp

    call {init_handler}
    jmp .Ldone

    // This entry point is called from the guest when it issues a syscall
    // instruction.
    //
    // At entry, the register context is the guest context with the
    // return address in rcx. r11 is an available scratch register (it would
    // contain rflags if the syscall instruction had actually been issued).
    .globl  syscall_callback
syscall_callback:
    // Get the TLS state from the TLS slot and clear the in-guest flag.
    mov     r11, QWORD PTR gs:[{TEB_RUNTIME_TLS_OFFSET}]
    mov     BYTE PTR [r11 + {IS_IN_GUEST}], 0
    // Set rsp to the top of the guest context.
    mov     QWORD PTR [r11 + {SCRATCH}], rsp
    mov     rsp, QWORD PTR [r11 + {GUEST_CONTEXT_TOP}]

    // Save caller-saved registers
    push    0x2b       // pt_regs->ss = __USER_DS
    push    QWORD PTR [r11 + {SCRATCH}] // pt_regs->sp
    pushfq             // pt_regs->eflags
    push    0x33       // pt_regs->cs = __USER_CS
    push    rcx        // pt_regs->ip
    push    rax        // pt_regs->orig_ax

    push    rdi         // pt_regs->di
    push    rsi         // pt_regs->si
    push    rdx         // pt_regs->dx
    push    rcx         // pt_regs->cx
    push    -38         // pt_regs->ax = ENOSYS
    push    r8          // pt_regs->r8
    push    r9          // pt_regs->r9
    push    r10         // pt_regs->r10
    push    [rsp + 88]  // pt_regs->r11 = rflags
    push    rbx         // pt_regs->bx
    push    rbp         // pt_regs->bp
    push    r12
    push    r13
    push    r14
    push    r15

    // Save guest XSTATE now that the guest GPRs are preserved.
    mov     eax, DWORD PTR [r11 + {XSAVE_MASK}]
    mov     edx, DWORD PTR [r11 + {XSAVE_MASK} + 4]
    mov     r10, QWORD PTR [r11 + {GUEST_XSAVE_PTR}]
    xsave64 [r10]
    mov     BYTE PTR [r11 + {GUEST_XSTATE_FORMAT}], 0
",
    restore_host_fp_controls!(),
"
    /// Reestablish the stack and frame pointers.
    mov     rsp, [r11 + {HOST_SP}]
    mov     rbp, [r11 + {HOST_BP}]
    cmp     BYTE PTR [rip + {GUEST_TLS_MODE}], {WINDOWS_TLS_MODE}
    jne     2f
    mov     rcx, r11
    sub     rsp, 32
    call    {restore_host_teb}
    add     rsp, 32
2:

    // Handle the syscall. This will jump back to the guest but
    // will return if the thread is exiting.
    mov  rcx, QWORD PTR [rsp] // thread_ctx
    call {syscall_handler}
    jmp .Ldone

exception_callback:
",
    restore_host_fp_controls!(),
"
    // Handle the exception. The stack and frame pointers are already restored,
    // and the guest context is up to date. rcx contains a pointer to the
    // guest pt_regs, and rdx contains a pointer to the exception record.
    mov  r11, QWORD PTR gs:[{TEB_RUNTIME_TLS_OFFSET}]
    cmp  BYTE PTR [rip + {GUEST_TLS_MODE}], {WINDOWS_TLS_MODE}
    jne  2f
    sub  rsp, 48
    mov  [rsp + 32], rcx
    mov  [rsp + 40], rdx
    mov  rcx, r11
    call {restore_host_teb}
    mov  rcx, [rsp + 32]
    mov  rdx, [rsp + 40]
    add  rsp, 48
2:
    call {exception_handler}
    jmp .Ldone

    .globl  interrupt_callback
interrupt_callback:
    mov  r11, QWORD PTR gs:[{TEB_RUNTIME_TLS_OFFSET}]
    mov  BYTE PTR [r11 + {IS_IN_GUEST}], 0
    mov     rsp, [r11 + {HOST_SP}]
    mov     rbp, [r11 + {HOST_BP}]
",
    restore_host_fp_controls!(),
"
    cmp  BYTE PTR [rip + {GUEST_TLS_MODE}], {WINDOWS_TLS_MODE}
    jne  2f
    mov  rcx, r11
    sub  rsp, 32
    call {restore_host_teb}
    add  rsp, 32
2:
    mov  rcx, QWORD PTR [rsp] // thread_ctx
    call {interrupt_handler}
    jmp .Ldone

.Ldone:
    // Restore non-volatile registers and return.
    lea  rsp, [rbp - (168 + 56)]
    movdqa xmm6, [rsp + 0*16]
    movdqa xmm7, [rsp + 1*16]
    movdqa xmm8, [rsp + 2*16]
    movdqa xmm9, [rsp + 3*16]
    movdqa xmm10, [rsp + 4*16]
    movdqa xmm11, [rsp + 5*16]
    movdqa xmm12, [rsp + 6*16]
    movdqa xmm13, [rsp + 7*16]
    movdqa xmm14, [rsp + 8*16]
    movdqa xmm15, [rsp + 9*16]
    add rsp, 168 // 10 * 16 + 8 (for stack alignment)
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rsi
    pop  rdi
    pop  rbx
    pop  rbp
    ret
    .seh_endproc
    ",
    init_handler = sym init_handler,
    syscall_handler = sym syscall_handler,
    exception_handler = sym exception_handler,
    interrupt_handler = sym interrupt_handler,
    TEB_RUNTIME_TLS_OFFSET = const TEB_RUNTIME_TLS_OFFSET,
    HOST_SP = const core::mem::offset_of!(TlsState, host_sp),
    HOST_BP = const core::mem::offset_of!(TlsState, host_bp),
    GUEST_TLS_MODE = sym GUEST_TLS_MODE,
    WINDOWS_TLS_MODE = const GuestTlsMode::Windows as u8,
    restore_host_teb = sym restore_host_teb,
    GUEST_CONTEXT_TOP = const core::mem::offset_of!(TlsState, guest_context_top),
    SCRATCH = const core::mem::offset_of!(TlsState, scratch),
    IS_IN_GUEST = const core::mem::offset_of!(TlsState, is_in_guest),
    HOST_X87_CONTROL_WORD = sym HOST_X87_CONTROL_WORD,
    HOST_MXCSR = sym HOST_MXCSR,
    GUEST_XSAVE_PTR = const core::mem::offset_of!(TlsState, guest_xsave_ptr),
    XSAVE_MASK = const core::mem::offset_of!(TlsState, guest_xsave_mask),
    GUEST_XSTATE_FORMAT = const core::mem::offset_of!(TlsState, guest_xstate_format),
    );
}

/// Switches to the provided guest context.
///
/// # Safety
/// The context must be valid guest context. This can only be called if
/// `run_thread_arch` is on the stack; after the guest exits, it will return to
/// the interior of `run_thread_arch`.
///
/// Do not call this at a point where the stack needs to be unwound to run
/// destructors.
///
unsafe extern "C" fn switch_to_guest(ctx: &litebox_common_linux::PtRegs) -> ! {
    #[unsafe(naked)]
    extern "C" fn switch_to_guest_sysret(ctx: &litebox_common_linux::PtRegs, tls: &TlsState) -> ! {
        // Set `in_guest` now, then check if there is a pending interrupt. If
        // so, jump to the interrupt handler.
        //
        // If an interrupt arrives after the check, then the signal handler will
        // see that the IP is between `switch_to_guest_start` and
        // `switch_to_guest_end` and will set the `interrupt` and jump to
        // `interrupt_callback`.
        core::arch::naked_asm!(
            "cmp BYTE PTR [rip + {GUEST_TLS_MODE}], {WINDOWS_TLS_MODE}",
            "jne 3f",
            "sub rsp, 56",
            "mov [rsp + 32], rcx",
            "mov [rsp + 40], rdx",
            "mov rcx, rdx",
            "call {install_guest_teb}",
            "mov rcx, [rsp + 32]",
            "mov rdx, [rsp + 40]",
            "add rsp, 56",
            "3:",
            "switch_to_guest_start:",
            "mov BYTE PTR [rdx + {IS_IN_GUEST}], 1",
            "cmp BYTE PTR [rdx + {INTERRUPT}], 0",
            "je 2f",
            "jmp {interrupt_callback}",
            "2:",
            "mov r10, [rdx + {GUEST_XSAVE_PTR}]",
            "mov eax, DWORD PTR [rdx + {XSAVE_MASK}]",
            "mov edx, DWORD PTR [rdx + {XSAVE_MASK} + 4]",
            "xrstor64 [r10]",
            // Load all registers from the guest context structure.
            "mov rsp, rcx",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            "pop r11",
            "pop r10",
            "pop r9",
            "pop r8",
            "pop rax",
            "pop rcx",
            "pop rdx",
            "pop rsi",
            "pop rdi",
            "pop rcx",    // skip orig_rax
            "pop rcx",    // read rip into rcx
            "add rsp, 8", // skip cs
            "popfq",
            "pop rsp",
            "jmp rcx", // jump to the entry point of the thread
            "switch_to_guest_end:",
            IS_IN_GUEST = const core::mem::offset_of!(TlsState, is_in_guest),
            INTERRUPT = const core::mem::offset_of!(TlsState, interrupt),
            GUEST_XSAVE_PTR = const core::mem::offset_of!(TlsState, guest_xsave_ptr),
            XSAVE_MASK = const core::mem::offset_of!(TlsState, guest_xsave_mask),
            GUEST_TLS_MODE = sym GUEST_TLS_MODE,
            WINDOWS_TLS_MODE = const GuestTlsMode::Windows as u8,
            install_guest_teb = sym install_guest_teb,
            interrupt_callback = sym interrupt_callback,
        );
    }

    fn switch_to_guest_ntcontinue(tls: &TlsState, ctx: &litebox_common_linux::PtRegs) -> ! {
        use litebox::utils::ReinterpretSignedExt;
        use windows_sys::Win32::System::Diagnostics::Debug::{
            CONTEXT, CONTEXT_CONTROL_AMD64, CONTEXT_FLOATING_POINT_AMD64, CONTEXT_INTEGER_AMD64,
        };
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtContinue(
                ctx: *const CONTEXT,
                raise_alert: u8,
            ) -> windows_sys::Win32::Foundation::NTSTATUS;
        }
        let win_ctx = unsafe { (*tls.continue_context.get()).as_ptr() };
        let native_xstate = tls.guest_xstate_format.get() == GuestXstateFormat::Native;
        // SAFETY: no other code accesses `continue_context` while `is_in_guest` is false.
        unsafe {
            let win_ctx = &mut *win_ctx;
            win_ctx.ContextFlags = CONTEXT_CONTROL_AMD64
                | CONTEXT_INTEGER_AMD64
                | CONTEXT_FLOATING_POINT_AMD64
                | windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_XSTATE_AMD64;
            win_ctx.EFlags = ctx.eflags.trunc();
            win_ctx.Rax = ctx.rax as u64;
            win_ctx.Rcx = ctx.rcx as u64;
            win_ctx.Rdx = ctx.rdx as u64;
            win_ctx.Rbx = ctx.rbx as u64;
            win_ctx.Rsp = ctx.rsp as u64;
            win_ctx.Rbp = ctx.rbp as u64;
            win_ctx.Rsi = ctx.rsi as u64;
            win_ctx.Rdi = ctx.rdi as u64;
            win_ctx.R8 = ctx.r8 as u64;
            win_ctx.R9 = ctx.r9 as u64;
            win_ctx.R10 = ctx.r10 as u64;
            win_ctx.R11 = ctx.r11 as u64;
            win_ctx.R12 = ctx.r12 as u64;
            win_ctx.R13 = ctx.r13 as u64;
            win_ctx.R14 = ctx.r14 as u64;
            win_ctx.R15 = ctx.r15 as u64;
            win_ctx.Rip = ctx.rip as u64;
            if native_xstate {
                restore_xsave_to_context(&*tls.guest_xsave_area.get(), win_ctx);
            }
        }
        tls.guest_xstate_format.set(GuestXstateFormat::Windows);
        // Ensure the context is written before we set `is_in_guest` so that
        // `ThreadHandle::interrupt` can see a consistent state.
        std::sync::atomic::compiler_fence(Ordering::Release);
        let windows_guest = guest_tls_mode() == GuestTlsMode::Windows;
        // SAFETY: This thread owns both TEB states. Only the transition assembly
        // and the native NtContinue stub run before control reaches the guest.
        if windows_guest {
            unsafe { install_guest_teb(tls) };
        }
        unsafe {
            core::arch::asm!(
                "mov BYTE PTR [{tls} + {IS_IN_GUEST}], 1",
                "cmp BYTE PTR [{tls} + {INTERRUPT}], 0",
                "je 2f",
                "jmp {interrupt_callback}",
                "2:",
                tls = in(reg) tls,
                IS_IN_GUEST = const core::mem::offset_of!(TlsState, is_in_guest),
                INTERRUPT = const core::mem::offset_of!(TlsState, interrupt),
                interrupt_callback = sym interrupt_callback,
            );
        }
        unsafe {
            let status = NtContinue(win_ctx, 0);
            tls.is_in_guest.set(false);
            if windows_guest {
                restore_host_teb(tls);
            }
            panic!(
                "NtContinue failed: {}",
                std::io::Error::from_raw_os_error(
                    windows_sys::Win32::Foundation::RtlNtStatusToDosError(status)
                        .reinterpret_as_signed(),
                ),
            );
        }
    }

    let tls = unsafe { &*get_tls_ptr().expect("TLS not initialized") };
    assert!(!tls.is_in_guest.get());
    // Resuming the guest at `interrupt_callback` would re-enter the interrupt path forever
    // instead of running the guest.
    assert_ne!(
        ctx.rip, interrupt_callback as *const () as usize,
        "guest RIP is interrupt_callback"
    );
    match guest_tls_mode() {
        GuestTlsMode::Linux => WindowsUserland::<PAGE_SIZE>::restore_thread_fs_base(tls),
        GuestTlsMode::Windows => {
            debug_assert_ne!(tls.guest_teb.get(), 0, "guest TEB is not configured");
        }
    }

    // The fast path for switching to the guest relies on rcx == rip. This is
    // the common case, because the syscall instruction sets rcx to rip at entry
    // to the kernel. When this is not the case, we use NtContinue to jump to
    // the guest with the full register state.
    //
    // This is much slower, but it is only used for things like signal handlers,
    // so it should not be on the critical path.
    if tls.guest_xstate_format.get() == GuestXstateFormat::Native && ctx.rcx == ctx.rip {
        switch_to_guest_sysret(ctx, tls)
    } else {
        switch_to_guest_ntcontinue(tls, ctx)
    }
}

fn thread_start(
    init_thread: Box<
        dyn litebox::shim::InitThread<ExecutionContext = litebox_common_linux::PtRegs>,
    >,
    mut ctx: litebox_common_linux::PtRegs,
    guest_xsave_area: XsaveArea,
) {
    // Allow caller to run some code before we return to the new thread.
    let shim = init_thread.init();

    run_thread_inner_with_xstate(shim.as_ref(), &mut ctx, guest_xsave_area);
}

impl<const ALIGN: usize> litebox::platform::GuestVectorStateProvider for WindowsUserland<ALIGN> {
    type GuestVectorState = XsaveArea;

    fn get_guest_vector_state(&self) -> Self::GuestVectorState {
        let tls = get_tls_ptr().expect("current thread is not managed by LiteBox");
        // SAFETY: managed threads own their TLS until `run_thread_arch` returns,
        // and guest state is accessed only while execution is on the host.
        let tls = unsafe { &*tls };
        match tls.guest_xstate_format.get() {
            // SAFETY: the guest XSAVE area has no overlapping access while on the host.
            GuestXstateFormat::Native => unsafe { (&*tls.guest_xsave_area.get()).clone() },
            // Exceptions and interrupts capture the live state in `continue_context`.
            // SAFETY: no other code accesses `continue_context` while on the host.
            GuestXstateFormat::Windows => {
                xsave_from_context(unsafe { &*(*tls.continue_context.get()).as_ptr() })
            }
        }
    }

    fn set_guest_vector_state(&self, state: &Self::GuestVectorState) {
        let tls = get_tls_ptr().expect("current thread is not managed by LiteBox");
        // SAFETY: managed threads own their TLS until `run_thread_arch` returns,
        // and guest state is accessed only while execution is on the host.
        let tls = unsafe { &*tls };
        // SAFETY: the guest XSAVE area has no overlapping access while on the host.
        unsafe { *tls.guest_xsave_area.get() = state.clone() };
        // Replacing `XsaveArea` changes its backing allocation.
        let pointer = unsafe { (&mut *tls.guest_xsave_area.get()).as_mut_ptr() };
        tls.guest_xsave_ptr.set(pointer);
        tls.guest_xstate_format.set(GuestXstateFormat::Native);
    }
}

impl<const ALIGN: usize> litebox::platform::ThreadProvider for WindowsUserland<ALIGN> {
    // TODO: Implement wait_for_thread_teardown and synchronize the runner's initial-thread teardown.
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
        let guest_xsave_area =
            litebox::platform::GuestVectorStateProvider::get_guest_vector_state(self);
        let _handle = std::thread::Builder::new()
            .spawn(move || thread_start(init_thread, ctx, guest_xsave_area))?;

        Ok(())
    }

    fn current_thread(&self) -> Self::ThreadHandle {
        CURRENT_THREAD_HANDLE.with_borrow(|current| {
            current
                .clone()
                .expect("current thread is not managed by LiteBox")
        })
    }

    fn interrupt_thread(&self, thread: &Self::ThreadHandle) {
        CURRENT_THREAD_HANDLE.with_borrow(|current| {
            thread.interrupt(current.as_ref());
        });
    }

    /// Moves `ctx` back over the rewriter trampoline's `JMP [RIP + disp32]` into
    /// `syscall_callback`, through which every guest syscall reaches the shim.
    fn rewind_syscall(&self, ctx: &mut litebox_common_linux::PtRegs) {
        ctx.rip = ctx
            .rip
            .wrapping_sub(litebox_trampoline::SYSCALL_ENTRY_INSTRUCTION_LEN);
    }

    fn process_memory_barrier(&self) -> bool {
        // SAFETY: This takes no arguments and only orders memory accesses.
        unsafe { Win32_Threading::FlushProcessWriteBuffers() };
        true
    }

    #[cfg(debug_assertions)]
    fn run_test_thread<R>(f: impl FnOnce() -> R) -> R {
        let tls = TlsState::new();
        ThreadHandle::run_with_handle(&tls, f)
    }
}

impl<const ALIGN: usize> litebox::platform::TimerProvider for WindowsUserland<ALIGN> {
    type TimerHandle = TimerHandle;
    type Signal = litebox_common_linux::signal::Signal;

    fn create_timer(
        &self,
        signal: Self::Signal,
    ) -> Result<Self::TimerHandle, litebox::platform::TimerCreationError> {
        let ctx = Box::new(TimerCallbackContext { signal });

        // Create a threadpool timer with the callback registered up-front.
        // The callback fires whenever the timer is armed via
        // `SetThreadpoolTimer` and the due time elapses.
        //
        // Safety: We pass a raw pointer to `ctx` which is heap-allocated via
        // `Box` and lives as long as the `TimerHandle`. The `Drop` impl
        // cancels and waits for all in-flight callbacks before the `Box` is
        // dropped, so the pointer remains valid for every callback invocation.
        let tp_timer = unsafe {
            Win32_Threading::CreateThreadpoolTimer(
                Some(threadpool_timer_callback),
                &raw const *ctx as *mut c_void,
                std::ptr::null(),
            )
        };
        assert!(
            tp_timer != 0,
            "CreateThreadpoolTimer failed: {}",
            std::io::Error::last_os_error()
        );
        Ok(TimerHandle {
            tp_timer,
            _ctx: ctx,
        })
    }
}

pub struct TimerHandle {
    tp_timer: Win32_Threading::PTP_TIMER,
    /// Prevent the context from being dropped while the timer is alive.
    /// The raw pointer passed to the threadpool callback points into this box.
    _ctx: Box<TimerCallbackContext>,
}

impl Drop for TimerHandle {
    fn drop(&mut self) {
        // Cancel any pending callback, wait for in-flight callbacks to
        // complete, then close the threadpool timer.
        //
        // After this sequence completes the callback will never run again, so
        // it is safe to let `self.ctx` (the `Box`) drop normally.
        unsafe {
            Win32_Threading::SetThreadpoolTimer(self.tp_timer, std::ptr::null(), 0, 0);
            Win32_Threading::WaitForThreadpoolTimerCallbacks(self.tp_timer, 1);
            Win32_Threading::CloseThreadpoolTimer(self.tp_timer);
        }
    }
}

impl litebox::platform::TimerHandle for TimerHandle {
    fn set_timer(&self, duration: core::time::Duration) {
        if duration.is_zero() {
            // A zero duration cancels the timer without firing.
            // Passing NULL as the due-time pointer tells Windows to cancel
            // the pending callback.
            unsafe {
                Win32_Threading::SetThreadpoolTimer(self.tp_timer, std::ptr::null(), 0, 0);
            }
            return;
        }

        // Due time is in 100 ns intervals; negative means relative.
        // Pack into a FILETIME for SetThreadpoolTimer.
        let due_time_100ns: i64 = {
            let intervals = duration.as_nanos() / 100;
            -(i64::try_from(intervals).unwrap_or(i64::MAX))
        };
        let due_time = FILETIME {
            dwLowDateTime: due_time_100ns.cast_unsigned().trunc(),
            dwHighDateTime: (due_time_100ns >> 32).cast_unsigned().trunc(),
        };

        // Arm the threadpool timer. The callback registered at creation
        // time will fire after `duration` elapses.
        unsafe {
            Win32_Threading::SetThreadpoolTimer(
                self.tp_timer,
                &raw const due_time,
                0, // no repeat
                0, // no window
            );
        }
    }
}

/// Context shared between the `TimerHandle` and the threadpool timer callback.
struct TimerCallbackContext {
    signal: litebox_common_linux::signal::Signal,
}

/// Threadpool timer callback registered via `CreateThreadpoolTimer`.
///
/// Picks an arbitrary active thread and delivers the signal.
unsafe extern "system" fn threadpool_timer_callback(
    _instance: Win32_Threading::PTP_CALLBACK_INSTANCE,
    context: *mut c_void,
    _timer: Win32_Threading::PTP_TIMER,
) {
    // Safety: `context` points to the `TimerCallbackContext` owned by the
    // `TimerHandle`. The handle's `Drop` impl waits for all in-flight
    // callbacks before dropping the context, so this reference is valid.
    let ctx = unsafe { &*context.cast::<TimerCallbackContext>() };
    let thread = ACTIVE_THREADS.lock().unwrap().first().cloned();
    if let Some(thread) = thread {
        thread.deliver_signal(ctx.signal);
    }
}

/// Console control handler registered via `SetConsoleCtrlHandler`.
///
/// When the user presses Ctrl+C, this sets the SIGINT bit on every active
/// managed thread and interrupts them so the shim can deliver the signal.
unsafe extern "system" fn ctrl_c_handler(ctrl_type: u32) -> i32 {
    if ctrl_type != windows_sys::Win32::System::Console::CTRL_C_EVENT {
        return 0; // FALSE — let the next handler deal with it
    }

    // Pick one arbitrary thread to deliver the signal to.
    let thread = ACTIVE_THREADS.lock().unwrap().first().cloned();

    if let Some(thread) = thread {
        thread.deliver_signal(litebox_common_linux::signal::Signal::SIGINT);
    }

    1 // TRUE — we handled it
}

#[derive(Clone)]
pub struct ThreadHandle(Arc<Mutex<Option<ThreadHandleInner>>>);

struct ThreadHandleInner {
    handle: std::os::windows::io::OwnedHandle,
    tls: SendConstPtr<TlsState>,
}

struct SendConstPtr<T>(*const T);
unsafe impl<T> Send for SendConstPtr<T> {}

thread_local! {
    static CURRENT_THREAD_HANDLE: RefCell<Option<ThreadHandle>> = const { RefCell::new(None) };
}

/// Global registry of all active managed thread handles.
///
/// Threads are registered in [`ThreadHandle::run_with_handle`] and
/// removed when the guard drops.
///
/// TODO: This global list only works when we support a single process. For
/// multi-process support, each process (or `WindowsUserland` instance) should
/// track its own thread list.
static ACTIVE_THREADS: Mutex<alloc::vec::Vec<ThreadHandle>> = Mutex::new(alloc::vec::Vec::new());

impl ThreadHandle {
    /// Creates a [`ThreadHandle`] referencing the calling OS thread.
    fn for_current_thread(tls: &TlsState) -> ThreadHandle {
        let win_handle = unsafe {
            std::os::windows::io::BorrowedHandle::borrow_raw(
                windows_sys::Win32::System::Threading::GetCurrentThread(),
            )
        };
        ThreadHandle(Arc::new(Mutex::new(Some(ThreadHandleInner {
            handle: win_handle
                .try_clone_to_owned()
                .expect("failed to clone current thread handle"),
            tls: SendConstPtr(tls),
        }))))
    }

    /// Runs `f`, ensuring that [`CURRENT_THREAD_HANDLE`] is set while in the call to `f`.
    fn run_with_handle<R>(tls: &TlsState, f: impl FnOnce() -> R) -> R {
        // Safety: `tls_state` lives for the duration of this call.
        unsafe { install_tls(tls) };

        let handle = Self::for_current_thread(tls);
        ACTIVE_THREADS.lock().unwrap().push(handle.clone());
        CURRENT_THREAD_HANDLE.with_borrow_mut(|current| {
            assert!(
                current.is_none(),
                "thread is already registered with LiteBox",
            );
            *current = Some(handle.clone());
        });
        let _guard = litebox::utils::defer(move || {
            let current = CURRENT_THREAD_HANDLE.take().unwrap();
            // Remove from the global registry.
            ACTIVE_THREADS
                .lock()
                .unwrap()
                .retain(|h| !Arc::ptr_eq(&h.0, &current.0));
            *current.0.lock().unwrap() = None;
            uninstall_tls();
        });
        f()
    }

    /// Sets a pending signal on this thread, wakes it from any condvar wait,
    /// and interrupts it so the shim processes the signal promptly.
    fn deliver_signal(&self, signal: litebox_common_linux::signal::Signal) {
        let bit: u32 = 1 << (signal.as_i32() - 1);

        // Set the pending signal bit and wake the condvar in one lock scope.
        {
            let inner = self.0.lock().unwrap();
            if let Some(inner) = inner.as_ref() {
                // Safety: the TLS pointer is valid as long as the thread is
                // alive, and we hold the thread handle lock.
                let tls = unsafe { &*inner.tls.0 };
                tls.pending_host_signals.fetch_or(bit, Ordering::SeqCst);

                let waker = tls.waiting_waker.load(Ordering::Acquire);
                if !waker.is_null() {
                    // SAFETY: `waker` was heap-allocated via `Box::into_raw` in
                    // `update_waker`. It remains valid here because
                    // `update_waker` acquires this same `ThreadHandleInner`
                    // mutex before freeing the old pointer, and we hold that
                    // mutex now.
                    let waker = unsafe { &*waker };
                    waker.wake_by_ref();
                }
            }
        }

        self.interrupt(None);
    }

    /// Interrupt the thread represented by this handle, where `current` is the
    /// current thread's handle if it is managed by LiteBox.
    ///
    /// The basic strategy is this:
    /// 1. Suspend the target thread.
    /// 2. Access its TLS state to check if it's in the guest.
    /// 3. If it's not actually in the guest, set the interrupt flag and resume,
    ///    with some careful handling to make sure the interrupt flag is
    ///    evaluated upon return to the guest in all cases.
    /// 4. If it is in the guest, save the guest context and set the thread
    ///    context to resume at the interrupt callback.
    /// 5. Resume the target thread.
    fn interrupt(&self, current: Option<&ThreadHandle>) {
        /// Helper to lock two mutexes in address order, to prevent deadlock.
        fn lock_two<'a, T, U>(
            left: &'a Mutex<T>,
            right: &'a Mutex<U>,
        ) -> (std::sync::MutexGuard<'a, T>, std::sync::MutexGuard<'a, U>) {
            if std::ptr::from_ref(left).addr() < std::ptr::from_ref(right).addr() {
                let l = left.lock().unwrap();
                let r = right.lock().unwrap();
                (l, r)
            } else {
                let r = right.lock().unwrap();
                let l = left.lock().unwrap();
                (l, r)
            }
        }

        let (_current_guard, target) = if let Some(current) = current {
            if Arc::ptr_eq(&current.0, &self.0) {
                // Interrupting self; just set the flag.
                (unsafe { &*get_tls_ptr().unwrap() }).interrupt.set(true);
                return;
            }

            // Lock both the current and target thread handles so that this
            // thread is not suspended while holding the target thread lock.
            let (c, t) = lock_two(&current.0, &self.0);
            (Some(c), t)
        } else {
            // The current thread can't be suspended since it's not managed by LiteBox.
            (None, self.0.lock().unwrap())
        };
        let Some(inner) = target.as_ref() else {
            // The target is no longer managed by LiteBox.
            return;
        };

        // Suspend the target thread.
        unsafe {
            windows_sys::Win32::System::Threading::SuspendThread(inner.handle.as_raw_handle());
        }
        let _resume_guard = litebox::utils::defer(|| unsafe {
            windows_sys::Win32::System::Threading::ResumeThread(inner.handle.as_raw_handle());
        });

        // SAFETY: The target TLS state is accessible while the thread is
        // suspended.
        let target_tls = unsafe { &*inner.tls.0 };

        // Write the target interrupt flag.
        target_tls.interrupt.set(true);

        if !target_tls.is_in_guest.get() {
            // Not running in the guest. The interrupt flag will be checked
            // before returning to the guest, so just resume.
            return;
        }

        let guest_context = target_tls.guest_context_top.get().wrapping_sub(1);

        // Running in the guest. There are multiple possibilities:
        //
        // 1. The thread is in the middle of returning to the guest via the
        //    register pop path. Don't save context but do jump to the interrupt
        //    callback.
        // 2. The thread is in the middle of returning to the guest via the
        //    NtContinue path. Update the NtContinue context to point to the
        //    interrupt callback.
        // 3. The thread is beginning to handle an exception. Don't do anything;
        //    this path will check the interrupt flag.
        // 4. In the guest. Save the guest context and jump to the interrupt callback.

        // Get the current register context.
        // SAFETY: The target thread-handle mutex serializes all users of this
        // scratch buffer. It is separate from the saved guest continue_context.
        let extended_context = unsafe { &mut *target_tls.interrupt_context.get() };
        let context = extended_context.prepare_for_capture();
        let r = unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::GetThreadContext(
                inner.handle.as_raw_handle(),
                context,
            )
        };
        assert_ne!(
            r,
            0,
            "GetThreadContext failed: {}",
            std::io::Error::last_os_error()
        );

        let run_interrupt_callback = if (switch_to_guest_start as *const () as usize
            ..switch_to_guest_end as *const () as usize)
            .contains(&(context.Rip.trunc()))
        {
            // Case 1: jump to interrupt callback without saving the guest
            // context, since it's already saved.
            true
        } else if is_in_ntdll_or_this(context.Rip.trunc()) {
            // Case 2/3: we can't distinguish between them. For case 3 we don't
            // need to do anything, but for case 2 we need to update the
            // NtContinue context to point to the interrupt callback (the guest
            // context is already up to date).
            //
            // In case 3, the NtContinue context is not being used, so it is
            // safe to update it anyway.

            // SAFETY: `continue_context` is not accessed by user-mode code
            // while `is_in_guest` is true.
            let continue_context = unsafe { (*target_tls.continue_context.get()).as_ptr() };
            set_context_to_interrupt_callback(unsafe { &mut *continue_context });
            false
        } else {
            // Case 4: save the guest context and jump to interrupt callback.
            save_guest_context(target_tls, unsafe { &mut *guest_context }, context);
            true
        };
        if run_interrupt_callback {
            set_context_to_interrupt_callback(context);
            context.ContextFlags =
                windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_CONTROL_AMD64;
            // SAFETY: The target is suspended and only its control state is changed.
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::SetThreadContext(
                    inner.handle.as_raw_handle(),
                    context,
                );
            }
        }
    }
}

/// Updates `context` to jump to the interrupt callback, which restores the host stack.
fn set_context_to_interrupt_callback(
    context: &mut windows_sys::Win32::System::Diagnostics::Debug::CONTEXT,
) {
    let required_flags = windows_sys::Win32::System::Diagnostics::Debug::CONTEXT_CONTROL_AMD64;
    assert_eq!(context.ContextFlags & required_flags, required_flags);
    context.Rip = interrupt_callback as *const () as usize as u64;
}

/// Returns true if the given instruction pointer is in ntdll.dll or this module.
fn is_in_ntdll_or_this(ip: usize) -> bool {
    static BOUNDS: OnceLock<[std::ops::Range<usize>; 2]> = const { OnceLock::new() };

    let bounds = BOUNDS.get_or_init(|| {
        unsafe extern "C" {
            safe static __ImageBase: c_void;
        }
        fn module_bounds(module: *const c_void) -> std::ops::Range<usize> {
            let mut module_info = windows_sys::Win32::System::ProcessStatus::MODULEINFO::default();
            let r = unsafe {
                windows_sys::Win32::System::ProcessStatus::GetModuleInformation(
                    windows_sys::Win32::System::Threading::GetCurrentProcess(),
                    module.cast_mut(),
                    &raw mut module_info,
                    size_of_val(&module_info).try_into().unwrap(),
                )
            };
            assert_ne!(
                r,
                0,
                "GetModuleInformation failed: {}",
                std::io::Error::last_os_error()
            );
            let start = module_info.lpBaseOfDll.addr();
            let end = start + module_info.SizeOfImage as usize;
            start..end
        }

        let ntdll = unsafe {
            windows_sys::Win32::System::LibraryLoader::GetModuleHandleW(windows_sys::w!(
                "ntdll.dll"
            ))
        };
        [module_bounds(ntdll), module_bounds(&raw const __ImageBase)]
    });

    bounds.iter().any(|b| b.contains(&ip))
}

impl RawMutexProvider for WindowsUserland {
    type RawMutex = RawMutex;
}

impl WaitWakerProvider for WindowsUserland {
    fn update_waker(&self, waker: Option<core::task::Waker>) {
        if let Some(tls) = get_tls_ptr().map(|p| unsafe { &*p }) {
            let waker_ptr = waker.map_or(std::ptr::null_mut(), |w| Box::into_raw(Box::new(w)));
            let old = tls.waiting_waker.swap(waker_ptr, Ordering::AcqRel);
            if !old.is_null() {
                // Synchronize with `deliver_signal`, which may be concurrently
                // reading the old waker pointer on another thread while holding
                // the `ThreadHandleInner` mutex. Acquiring the same mutex here
                // ensures that `deliver_signal` has finished using the pointer
                // before we free it.
                CURRENT_THREAD_HANDLE.with_borrow(|handle| {
                    let _guard = handle.as_ref().map(|handle| handle.0.lock().unwrap());
                    // SAFETY: old pointer was created by Box::into_raw in a previous
                    // call to update_waker. No other thread can be accessing it now
                    // because we synchronized via the ThreadHandleInner mutex above.
                    unsafe { drop(Box::from_raw(old)) };
                });
            }
        }
    }
}

// A skeleton of a raw mutex for Windows.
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

    #[expect(clippy::unnecessary_wraps)]
    fn block_or_maybe_timeout(
        &self,
        val: u32,
        timeout: Option<Duration>,
    ) -> Result<UnblockedOrTimedOut, ImmediatelyWokenUp> {
        // Compute timeout in ms
        let timeout_ms = match timeout {
            None => Win32_Threading::INFINITE, // no timeout
            Some(timeout) => {
                let ms = timeout.as_millis();
                ms.min(u128::from(Win32_Threading::INFINITE - 1)).trunc()
            }
        };

        let ok = unsafe {
            Win32_Threading::WaitOnAddress(
                (&raw const self.inner).cast::<c_void>(),
                (&raw const val).cast::<c_void>(),
                std::mem::size_of::<u32>(),
                timeout_ms,
            ) != 0
        };

        if ok {
            Ok(UnblockedOrTimedOut::Unblocked)
        } else {
            // Check why WaitOnAddress failed
            let err = unsafe { GetLastError() };
            match err {
                Win32_Foundation::ERROR_TIMEOUT => Ok(UnblockedOrTimedOut::TimedOut),
                e => panic!("Unexpected error={e} for WaitOnAddress"),
            }
        }
    }
}

impl RawMutexTrait for RawMutex {
    const INIT: Self = Self::new();

    fn underlying_atomic(&self) -> &AtomicU32 {
        &self.inner
    }

    fn wake_many(&self, n: usize) -> usize {
        assert!(n > 0, "wake_many should be called with n > 0");
        let n: u32 = n.try_into().unwrap();

        let mutex = core::ptr::from_ref(self.underlying_atomic()).cast::<c_void>();
        unsafe {
            if n == 1 {
                Win32_Threading::WakeByAddressSingle(mutex);
            } else if n >= i32::MAX as u32 {
                Win32_Threading::WakeByAddressAll(mutex);
            } else {
                // Wake up `n` threads iteratively
                for _ in 0..n {
                    Win32_Threading::WakeByAddressSingle(mutex);
                }
            }
        }

        // For windows, the OS kernel does not tell us how many threads were actually woken up,
        // so we return zero to indicate that the count is unknown.
        0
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

impl<const ALIGN: usize> TimeProvider for WindowsUserland<ALIGN> {
    type Instant = Instant;
    type SystemTime = SystemTime;

    fn now(&self) -> Self::Instant {
        let mut ts = 0;
        unsafe { QueryUnbiasedInterruptTimePrecise(&raw mut ts) };
        Instant(ts)
    }

    fn current_time(&self) -> Self::SystemTime {
        let mut filetime = FILETIME {
            dwLowDateTime: 0,
            dwHighDateTime: 0,
        };
        unsafe {
            GetSystemTimePreciseAsFileTime(&raw mut filetime);
        }
        let FILETIME {
            dwLowDateTime: low,
            dwHighDateTime: high,
        } = filetime;
        let filetime = (u64::from(high) << 32) | u64::from(low);
        SystemTime { filetime }
    }

    fn thread_cpu_time(&self) -> Option<CpuTime> {
        let [mut creation, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
        // SAFETY: The current-thread pseudo handle has query access and every output is
        // writable.
        let result = unsafe {
            Win32_Threading::GetThreadTimes(
                Win32_Threading::GetCurrentThread(),
                &raw mut creation,
                &raw mut exit,
                &raw mut kernel,
                &raw mut user,
            )
        };
        (result != 0).then(|| filetimes_cpu_time(kernel, user))
    }

    fn process_cpu_time(&self) -> Option<CpuTime> {
        let [mut creation, mut exit, mut kernel, mut user] = [FILETIME::default(); 4];
        // SAFETY: The current-process pseudo handle has query access and every output is
        // writable.
        let result = unsafe {
            Win32_Threading::GetProcessTimes(
                GetCurrentProcess(),
                &raw mut creation,
                &raw mut exit,
                &raw mut kernel,
                &raw mut user,
            )
        };
        (result != 0).then(|| filetimes_cpu_time(kernel, user))
    }
}

/// Converts kernel and user `FILETIME` intervals, counted in 100ns units, to a CPU time.
fn filetimes_cpu_time(kernel: FILETIME, user: FILETIME) -> CpuTime {
    const UNITS_PER_SECOND: u64 = 10_000_000;
    let duration = |time: FILETIME| {
        let units = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
        Duration::from_secs(units / UNITS_PER_SECOND)
            + Duration::from_nanos(units % UNITS_PER_SECOND * 100)
    };
    CpuTime {
        user: duration(user),
        system: duration(kernel),
    }
}

/// 100ns units returned by `QueryUnbiasedInterruptTimePrecise`.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Instant(u64);

impl InstantTrait for Instant {
    fn checked_duration_since(&self, earlier: &Self) -> Option<core::time::Duration> {
        let diff = self.0.checked_sub(earlier.0)?;
        // Convert from 100ns intervals to nanoseconds. This won't overflow in
        // our lifetimes.
        Some(Duration::from_nanos(diff * 100))
    }

    fn checked_add(&self, duration: core::time::Duration) -> Option<Self> {
        let duration_100ns: u64 = (duration.as_nanos() / 100).try_into().ok()?;
        let new = self.0.checked_add(duration_100ns)?;
        Some(Instant(new))
    }

    fn saturating_add(&self, duration: core::time::Duration) -> Self {
        let duration_100ns = u64::try_from(duration.as_nanos() / 100).unwrap_or(u64::MAX);
        Instant(self.0.saturating_add(duration_100ns))
    }
}

pub struct SystemTime {
    // 100ns intervals since Windows epoch
    filetime: u64,
}

impl SystemTimeTrait for SystemTime {
    // Windows epoch: Jan 1, 1601
    // Unix epoch: Jan 1, 1970
    // Difference: 11644473600 seconds
    // Intervals: 100ns intervals
    // Seconds per interval: 10^-7
    const UNIX_EPOCH: Self = SystemTime {
        filetime: 11_644_473_600 * 10_000_000,
    };

    fn duration_since(&self, earlier: &Self) -> Result<core::time::Duration, core::time::Duration> {
        if self.filetime >= earlier.filetime {
            let diff_100ns = self.filetime - earlier.filetime;
            let nanos = diff_100ns * 100;
            let secs = nanos / 1_000_000_000;
            let remaining_nanos = nanos % 1_000_000_000;
            Ok(core::time::Duration::new(secs, remaining_nanos as u32))
        } else {
            let diff_100ns = earlier.filetime - self.filetime;
            let nanos = diff_100ns * 100;
            let secs = nanos / 1_000_000_000;
            let remaining_nanos = nanos % 1_000_000_000;
            Err(core::time::Duration::new(secs, remaining_nanos as u32))
        }
    }
}

impl<const ALIGN: usize> litebox::platform::ArchSpecificProvider for WindowsUserland<ALIGN> {
    fn set_arch_specific_register(
        &self,
        reg: &litebox::platform::ArchSpecificRegister,
        val: usize,
    ) -> Result<(), litebox::platform::ArchSpecificError> {
        match reg {
            litebox::platform::ArchSpecificRegister::FsBase => {
                if litebox::arch::x86_64::is_valid_user_fs_base(val) {
                    Self::set_thread_fs_base(val);
                    Ok(())
                } else {
                    Err(litebox::platform::ArchSpecificError::RegisterUnpermittedValue)
                }
            }
            litebox::platform::ArchSpecificRegister::GsBase
                if guest_tls_mode() == GuestTlsMode::Windows =>
            {
                if val != 0 && litebox::arch::x86_64::is_valid_user_fs_base(val) {
                    Self::set_guest_teb(val);
                    Ok(())
                } else {
                    Err(litebox::platform::ArchSpecificError::RegisterUnpermittedValue)
                }
            }
            litebox::platform::ArchSpecificRegister::GsBase => {
                // Windows uses GS for its own thread environment block
                // (TEB); the host platform does not expose a safe way for
                // the guest to program gs base without breaking the host.
                Err(litebox::platform::ArchSpecificError::RegisterReserved)
            }
            _ => Err(litebox::platform::ArchSpecificError::RegisterUnsupported),
        }
    }

    fn get_arch_specific_register(
        &self,
        reg: &litebox::platform::ArchSpecificRegister,
    ) -> Result<usize, litebox::platform::ArchSpecificError> {
        match reg {
            litebox::platform::ArchSpecificRegister::FsBase => Ok(Self::get_thread_fs_base()),
            litebox::platform::ArchSpecificRegister::GsBase
                if guest_tls_mode() == GuestTlsMode::Windows =>
            {
                get_tls_ptr()
                    .map(|tls| unsafe { &*tls }.guest_teb.get())
                    .ok_or(litebox::platform::ArchSpecificError::RegisterUnsupported)
            }
            litebox::platform::ArchSpecificRegister::GsBase => {
                // See note above: gs base is reserved by the Windows host.
                Err(litebox::platform::ArchSpecificError::RegisterReserved)
            }
            _ => Err(litebox::platform::ArchSpecificError::RegisterUnsupported),
        }
    }
}

type UserConstPtr<T> = litebox::platform::common_providers::userspace_pointers::UserConstPtr<
    litebox::platform::common_providers::userspace_pointers::NoValidation,
    T,
>;
type UserMutPtr<T> = litebox::platform::common_providers::userspace_pointers::UserMutPtr<
    litebox::platform::common_providers::userspace_pointers::NoValidation,
    T,
>;

impl<const ALIGN: usize> litebox::platform::RawPointerProvider for WindowsUserland<ALIGN> {
    type RawConstPointer<T: FromBytes> = UserConstPtr<T>;
    type RawMutPointer<T: FromBytes + IntoBytes> = UserMutPtr<T>;
}

unsafe extern "C" {
    // Defined in asm blocks above
    fn syscall_callback() -> isize;
    fn exception_callback() -> isize;
    fn interrupt_callback();
    fn switch_to_guest_start();
    fn switch_to_guest_end();
}

unsafe extern "C-unwind" fn init_handler(thread_ctx: &mut ThreadContext<'_>) {
    thread_ctx.call_shim(|shim, ctx, _interrupt| shim.init(ctx));
}

unsafe extern "C-unwind" fn syscall_handler(thread_ctx: &mut ThreadContext<'_>) {
    thread_ctx.call_shim(|shim, ctx, _interrupt| shim.syscall(ctx));
}

unsafe extern "C-unwind" fn exception_handler(
    thread_ctx: &mut ThreadContext<'_>,
    exception_record: &EXCEPTION_RECORD,
) {
    let (exception, error_code, cr2) = match exception_record.ExceptionCode {
        Win32_Foundation::EXCEPTION_ACCESS_VIOLATION => {
            let info = exception_record.ExceptionInformation;
            let read_write_flag = info[0];
            let faulting_address = info[1];
            if read_write_flag == 0 && faulting_address == !0 {
                // This is probably a #GP, not a #PF.
                (Exception::GENERAL_PROTECTION_FAULT, 0, 0)
            } else {
                // The flag is 0 for a read, 1 for a write, and 8 for an execution prevented by
                // DEP, which become page fault error code bits 1 (write) and 4 (fetch).
                let access = match read_write_flag {
                    0 => 0,
                    8 => 1 << 4,
                    _ => 1 << 1,
                };
                let error_code = 4 | access; // bit 2: user mode
                (Exception::PAGE_FAULT, error_code, faulting_address)
            }
        }
        Win32_Foundation::EXCEPTION_ILLEGAL_INSTRUCTION => (Exception::INVALID_OPCODE, 0, 0),
        Win32_Foundation::EXCEPTION_BREAKPOINT => (Exception::BREAKPOINT, 0, 0),
        Win32_Foundation::EXCEPTION_INT_DIVIDE_BY_ZERO => (Exception::DIVIDE_ERROR, 0, 0),
        code => panic!("Unhandled Win32 exception code: {code:#x}"),
    };

    let info = litebox::shim::ExceptionInfo {
        exception,
        error_code,
        cr2,
        kernel_mode: false,
        bus_error: false,
    };

    thread_ctx.call_shim(|shim, ctx, _interrupt| shim.exception(ctx, &info));
}

unsafe extern "C-unwind" fn interrupt_handler(thread_ctx: &mut ThreadContext<'_>) {
    thread_ctx.call_shim(|shim, ctx, interrupt| {
        if interrupt {
            shim.interrupt(ctx)
        } else {
            // We likely got here just to restore fsbase, so don't bother the
            // shim.
            ContinueOperation::Resume
        }
    });
}

struct ThreadContext<'a> {
    shim: &'a dyn litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
    ctx: &'a mut litebox_common_linux::PtRegs,
    tls: &'a TlsState,
}

impl ThreadContext<'_> {
    /// Calls `f` in order to call into a shim entrypoint.
    fn call_shim(
        &mut self,
        f: impl FnOnce(
            &dyn litebox::shim::EnterShim<ExecutionContext = litebox_common_linux::PtRegs>,
            &mut litebox_common_linux::PtRegs,
            bool,
        ) -> ContinueOperation,
    ) {
        // Clear the interrupt flag before calling the shim, since we've handled it
        // now (by calling into the shim), and it might be set again by the shim
        // before returning.
        let op = f(self.shim, self.ctx, self.tls.interrupt.replace(false));
        match op {
            ContinueOperation::Resume => unsafe { switch_to_guest(self.ctx) },
            ContinueOperation::Terminate => {}
        }
    }
}

impl<const ALIGN: usize> litebox::platform::SystemInfoProvider for WindowsUserland<ALIGN> {
    fn get_syscall_entry_point(&self) -> usize {
        syscall_callback as *const () as usize
    }

    fn get_vdso_address(&self) -> Option<usize> {
        // Windows doesn't have VDSO equivalent, return None
        None
    }
}

thread_local! {
    // Use `ManuallyDrop` for more efficient TLS accesses, since this is always
    // dropped manually before the thread exits.
    static PLATFORM_TLS: Cell<*mut ()> = const { Cell::new(core::ptr::null_mut()) };
}

/// WindowsUserland platform's thread-local storage implementation.
unsafe impl<const ALIGN: usize> litebox::platform::ThreadLocalStorageProvider
    for WindowsUserland<ALIGN>
{
    fn get_thread_local_storage() -> *mut () {
        PLATFORM_TLS.get()
    }

    unsafe fn replace_thread_local_storage(new_tls: *mut ()) -> *mut () {
        PLATFORM_TLS.replace(new_tls)
    }
}

/// Dummy `VmemPageFaultHandler`.
///
/// Page faults are handled transparently by the host Windows kernel.
/// Provided to satisfy trait bounds for `MemoryManager::handle_page_fault`.
impl<const ALIGN: usize> litebox_common_linux::vmem::VmemPageFaultHandler
    for WindowsUserland<ALIGN>
{
    unsafe fn handle_page_fault(
        &self,
        _fault_addr: usize,
        _flags: litebox_common_linux::vmem::VmFlags,
        _error_code: u64,
    ) -> Result<(), litebox_common_linux::vmem::PageFaultError> {
        unreachable!("host kernel handles page faults for Windows userland")
    }

    fn access_error(_error_code: u64, _flags: litebox_common_linux::vmem::VmFlags) -> bool {
        unreachable!("host kernel handles page faults for Windows userland")
    }
}

#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicU32;
    use std::thread::sleep;

    use crate::{PAGE_SIZE, XsaveArea, XsaveLayout};
    use litebox_platform::sync::RawMutex;

    #[test]
    fn interrupt_capture_preserves_xstate_on_reuse() {
        use litebox::shim::{ContinueOperation, EnterShim, ExceptionInfo};
        use litebox_common_linux::PtRegs;
        use std::cell::Cell;
        use std::sync::atomic::Ordering;
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_READWRITE, VirtualAlloc,
            VirtualFree, VirtualProtect,
        };

        const TEST_VECTOR_QWORD: u64 = 0x5a5a_5a5a_5a5a_5a5a;
        const TEST_NEXT_VECTOR_QWORD: u64 = 0x3c3c_3c3c_3c3c_3c3c;
        const TEST_MXCSR: u32 = 0x3f80;

        #[unsafe(naked)]
        unsafe extern "C" fn guest_entry() {
            core::arch::naked_asm!(
                "sub rsp, 40",
                "mov DWORD PTR [rsp + 32], {mxcsr}",
                "mov rax, {vector}",
                "mov QWORD PTR [rsp], rax",
                "mov QWORD PTR [rsp + 8], rax",
                "mov QWORD PTR [rsp + 16], rax",
                "mov QWORD PTR [rsp + 24], rax",
                "ldmxcsr [rsp + 32]",
                "movdqu xmm0, [rsp]",
                "test rsi, rsi",
                "jz 2f",
                "vmovdqu ymm0, [rsp]",
                "2:",
                "add rsp, 40",
                "jmp rbx",
                mxcsr = const TEST_MXCSR,
                vector = const TEST_VECTOR_QWORD,
            );
        }

        #[unsafe(naked)]
        unsafe extern "C" fn guest_after_interrupt() {
            core::arch::naked_asm!(
                // Change the state before reusing the interrupt capture buffer.
                "sub rsp, 32",
                "mov rax, {vector}",
                "mov QWORD PTR [rsp], rax",
                "mov QWORD PTR [rsp + 8], rax",
                "mov QWORD PTR [rsp + 16], rax",
                "mov QWORD PTR [rsp + 24], rax",
                "movdqu xmm0, [rsp]",
                "test rsi, rsi",
                "jz 2f",
                "vmovdqu ymm0, [rsp]",
                "2:",
                "add rsp, 32",
                "jmp rbx",
                vector = const TEST_NEXT_VECTOR_QWORD,
            );
        }

        #[unsafe(naked)]
        unsafe extern "C" fn guest_stop() {
            core::arch::naked_asm!(
                "jmp {syscall_callback}",
                syscall_callback = sym crate::syscall_callback,
            );
        }

        struct InterruptShim {
            count: Cell<usize>,
            avx: bool,
        }

        impl EnterShim for InterruptShim {
            type ExecutionContext = PtRegs;

            fn init(&self, _ctx: &mut PtRegs) -> ContinueOperation {
                ContinueOperation::Resume
            }

            fn syscall(&self, _ctx: &mut PtRegs) -> ContinueOperation {
                ContinueOperation::Terminate
            }

            fn exception(&self, _ctx: &mut PtRegs, info: &ExceptionInfo) -> ContinueOperation {
                panic!("unexpected guest exception: {info:?}");
            }

            fn interrupt(&self, ctx: &mut PtRegs) -> ContinueOperation {
                let expected = [0x5a, 0x3c][self.count.get()];
                // SAFETY: The target has returned to the host; its saved context
                // is not concurrently accessible while is_in_guest is false.
                let context = unsafe {
                    &mut *(*(*crate::get_tls_ptr().unwrap()).continue_context.get()).as_ptr()
                };
                assert_eq!(context.MxCsr, TEST_MXCSR);
                // SAFETY: GetThreadContext and CopyContext initialized FltSave.
                let legacy = unsafe { context.Anonymous.FltSave };
                assert_eq!(
                    legacy.XmmRegisters[0].Low,
                    u64::from_le_bytes([expected; 8])
                );
                assert_eq!(
                    legacy.XmmRegisters[0].High.cast_unsigned(),
                    u64::from_le_bytes([expected; 8])
                );
                if self.avx {
                    let mut length = 0;
                    // SAFETY: The saved context has initialized AVX storage.
                    let upper = unsafe {
                        windows_sys::Win32::System::Diagnostics::Debug::LocateXStateFeature(
                            context,
                            2,
                            &raw mut length,
                        )
                        .cast::<u8>()
                    };
                    assert!(!upper.is_null() && length >= 16);
                    // SAFETY: The AVX component contains at least 16 initialized bytes.
                    assert_eq!(
                        unsafe { core::slice::from_raw_parts(upper, 16) },
                        [expected; 16]
                    );
                }
                let count = self.count.get() + 1;
                self.count.set(count);
                if count == 2 {
                    return ContinueOperation::Terminate;
                }
                ctx.rip = ctx.r12;
                ContinueOperation::Resume
            }
        }

        crate::GUEST_TLS_MODE.store(
            crate::GuestTlsMode::Linux as u8,
            core::sync::atomic::Ordering::Release,
        );

        // Place the spin loop outside this module so `is_in_ntdll_or_this`
        // classifies its RIP as guest code and `interrupt` exercises case 4,
        // which captures the live guest context and XSTATE.
        // SAFETY: Allocate a private page, populate it while writable, then make
        // it executable before starting the worker. The page outlives the worker.
        let code = unsafe {
            VirtualAlloc(
                core::ptr::null(),
                PAGE_SIZE,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        assert!(!code.is_null());
        let _free = litebox::utils::defer(|| {
            // SAFETY: The worker is joined before the uniquely owned page is freed.
            assert_ne!(unsafe { VirtualFree(code, 0, MEM_RELEASE) }, 0);
        });
        // mov dword ptr [rdi], 1; pause; cmp dword ptr [r14], 0; je pause; jmp r13.
        let instructions = [
            0xc7_u8, 0x07, 1, 0, 0, 0, 0xf3, 0x90, 0x41, 0x83, 0x3e, 0, 0x74, 0xf8, 0x41, 0xff,
            0xe5,
        ];
        // SAFETY: The page is writable and large enough for these instructions.
        unsafe {
            code.cast::<u8>()
                .copy_from_nonoverlapping(instructions.as_ptr(), instructions.len());
        };
        let mut old_protection = 0;
        // SAFETY: The page is exclusively owned and the worker has not started.
        assert_ne!(
            unsafe { VirtualProtect(code, PAGE_SIZE, PAGE_EXECUTE_READ, &raw mut old_protection) },
            0
        );
        // SAFETY: Flush the newly populated executable page before running it.
        assert_ne!(
            unsafe {
                windows_sys::Win32::System::Diagnostics::Debug::FlushInstructionCache(
                    crate::GetCurrentProcess(),
                    code,
                    instructions.len(),
                )
            },
            0
        );

        let code_address = code.addr();
        // Capture 0x5a and then 0x3c into the same interrupt scratch context.
        let ready = AtomicU32::new(0);
        let stop = AtomicU32::new(0);
        std::thread::scope(|scope| {
            let _stop_worker = litebox::utils::defer(|| stop.store(1, Ordering::Release));
            let timeout = std::time::Duration::from_secs(5);
            let deadline = std::time::Instant::now() + timeout;
            let (sender, receiver) = std::sync::mpsc::sync_channel(1);
            let ready_ref = &ready;
            let stop_ref = &stop;
            let worker = scope.spawn(move || {
                let shim = InterruptShim {
                    count: Cell::new(0),
                    avx: std::is_x86_feature_detected!("avx"),
                };
                let mut stack = [0_u128; 256];
                let entry = guest_entry as *const () as usize;
                let mut ctx = PtRegs {
                    rip: entry,
                    rcx: entry,
                    rbx: code_address,
                    rdi: core::ptr::from_ref(ready_ref).addr(),
                    rsi: usize::from(shim.avx),
                    r12: guest_after_interrupt as *const () as usize,
                    r13: guest_stop as *const () as usize,
                    r14: core::ptr::from_ref(stop_ref).addr(),
                    rsp: stack.as_mut_ptr().wrapping_add(stack.len()).addr(),
                    eflags: 0x202,
                    ..Default::default()
                };
                let tls = crate::TlsState::new();
                tls.guest_context_top
                    .set(core::ptr::from_mut(&mut ctx).wrapping_add(1));
                let mut thread_ctx = crate::ThreadContext {
                    shim: &shim,
                    ctx: &mut ctx,
                    tls: &tls,
                };
                crate::ThreadHandle::run_with_handle(&tls, || {
                    sender
                        .send(
                            crate::CURRENT_THREAD_HANDLE
                                .with_borrow(|handle| handle.clone().unwrap()),
                        )
                        .unwrap();
                    // SAFETY: The worker owns a live guest stack and TLS until termination.
                    unsafe { crate::run_thread_arch(&mut thread_ctx, &tls) };
                });
                shim.count.get()
            });
            let handle = receiver.recv_timeout(timeout).expect("guest did not start");
            for _ in 0..2 {
                // The trampoline publishes readiness only after the new XSTATE
                // value is live, so each capture has a deterministic expectation.
                while ready.swap(0, Ordering::Acquire) == 0 {
                    assert!(
                        !worker.is_finished(),
                        "guest exited before signaling readiness"
                    );
                    assert!(
                        std::time::Instant::now() < deadline,
                        "guest readiness timed out"
                    );
                    std::thread::yield_now();
                }
                handle.interrupt(None);
            }
            while !worker.is_finished() {
                assert!(std::time::Instant::now() < deadline, "guest exit timed out");
                std::thread::yield_now();
            }
            assert_eq!(worker.join().unwrap(), 2);
        });
    }

    #[test]
    fn exception_after_interrupt_redirect_keeps_saved_guest_context() {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            CONTEXT, CONTEXT_CONTROL_AMD64, EXCEPTION_POINTERS, EXCEPTION_RECORD,
        };

        const GUEST_RIP: usize = 0x418e1f;

        crate::GUEST_TLS_MODE.store(
            crate::GuestTlsMode::Linux as u8,
            core::sync::atomic::Ordering::Release,
        );
        std::thread::spawn(|| {
            let mut regs = litebox_common_linux::PtRegs {
                rip: GUEST_RIP,
                ..Default::default()
            };
            let tls = crate::TlsState::new();
            tls.guest_context_top
                .set(core::ptr::from_mut(&mut regs).wrapping_add(1));
            // SAFETY: `tls` outlives its installation on this thread.
            unsafe { crate::teb::install_tls(&tls) };
            tls.is_in_guest.set(true);

            // An interrupt saved the guest context and redirected the thread while the kernel
            // was dispatching a guest access violation.
            let callback = crate::interrupt_callback as *const () as usize as u64;
            let mut context = CONTEXT {
                ContextFlags: CONTEXT_CONTROL_AMD64,
                Rip: callback,
                ..Default::default()
            };
            let mut record = EXCEPTION_RECORD {
                ExceptionCode: windows_sys::Win32::Foundation::EXCEPTION_ACCESS_VIOLATION,
                NumberParameters: 2,
                ..Default::default()
            };
            record.ExceptionInformation[1] = 0x2d0;
            let mut pointers = EXCEPTION_POINTERS {
                ExceptionRecord: &raw mut record,
                ContextRecord: &raw mut context,
            };
            // SAFETY: The exception pointers reference live records for the call.
            let result = unsafe { crate::vectored_exception_handler_inner(&raw mut pointers) };

            let in_guest = tls.is_in_guest.replace(false);
            crate::teb::uninstall_tls();
            assert_eq!(result, crate::EXCEPTION_CONTINUE_EXECUTION);
            assert!(in_guest);
            assert_eq!(context.Rip, callback);
            assert_eq!(regs.rip, GUEST_RIP);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn xsave_syscalls_preserve_state_across_resume_paths() {
        use litebox::shim::{ContinueOperation, EnterShim, ExceptionInfo};
        use litebox_common_linux::PtRegs;
        use std::cell::Cell;

        const TEST_CW: u16 = 0x077e;
        const TEST_MXCSR: u32 = 0x3f80;
        const TEST_VECTOR_QWORD: u64 = 0x5a5a_5a5a_5a5a_5a5a;
        const X87_STATUS_INVALID_OPERATION: u16 = 1 << 0;
        const X87_STATUS_EXCEPTION_SUMMARY: u16 = 1 << 7;

        #[unsafe(naked)]
        unsafe extern "C" fn guest_entry() {
            core::arch::naked_asm!(
                "stmxcsr [rsi]",
                "fnstcw [rsi + 4]",
                "sub rsp, 40",
                "mov WORD PTR [rsp + 32], {control_word}",
                "mov DWORD PTR [rsp + 36], {mxcsr}",
                "mov rax, {vector}",
                "mov QWORD PTR [rsp], rax",
                "mov QWORD PTR [rsp + 8], rax",
                "mov QWORD PTR [rsp + 16], rax",
                "mov QWORD PTR [rsp + 24], rax",
                "fldcw [rsp + 32]",
                "ldmxcsr [rsp + 36]",
                "movdqu xmm0, [rsp]",
                "test rdi, rdi",
                "jz 2f",
                "vmovdqu ymm0, [rsp]",
                "2:",
                // Leave an unmasked invalid-operation exception pending.
                "fldz",
                "fldz",
                "fdivp st(1), st(0)",
                "add rsp, 40",
                "lea rcx, [rip + 3f]",
                "jmp {syscall_callback}",
                "3:",
                "lea rcx, [rip + 4f]",
                "jmp {syscall_callback}",
                "4:",
                "lea rcx, [rip + 5f]",
                "jmp {syscall_callback}",
                "5:",
                "pxor xmm0, xmm0",
                "test rdi, rdi",
                "jz 6f",
                "vzeroall",
                "6:",
                "lea rcx, [rip + 7f]",
                "jmp {syscall_callback}",
                "7:",
                "lea rcx, [rip + 8f]",
                "jmp {syscall_callback}",
                "8:",
                "lea rcx, [rip + 9f]",
                "jmp {syscall_callback}",
                "9:",
                "ud2",
                control_word = const TEST_CW,
                mxcsr = const TEST_MXCSR,
                vector = const TEST_VECTOR_QWORD,
                syscall_callback = sym crate::syscall_callback,
            );
        }

        struct StateShim {
            calls: Cell<usize>,
            avx: bool,
        }

        impl EnterShim for StateShim {
            type ExecutionContext = PtRegs;

            fn init(&self, _ctx: &mut PtRegs) -> ContinueOperation {
                ContinueOperation::Resume
            }

            fn syscall(&self, ctx: &mut PtRegs) -> ContinueOperation {
                let pending_status = X87_STATUS_INVALID_OPERATION | X87_STATUS_EXCEPTION_SUMMARY;
                let host_status: u16;
                // SAFETY: FNSTSW only reads the current thread's x87 status word.
                unsafe {
                    core::arch::asm!(
                        "fnstsw ax",
                        lateout("ax") host_status,
                        options(nomem, nostack, preserves_flags),
                    );
                }
                assert_eq!(host_status & pending_status, 0);

                let call = self.calls.get() + 1;
                self.calls.set(call);
                // SAFETY: This is the active guest's host callback; capture has finished.
                let area = unsafe { &*(*crate::get_tls_ptr().unwrap()).guest_xsave_area.get() };
                let legacy = area.sanitized_legacy_area();
                assert_eq!(legacy.control_word, TEST_CW);
                assert_eq!(legacy.status_word & pending_status, pending_status);
                assert_eq!(legacy.mxcsr, TEST_MXCSR);
                let expected = if call >= 4 { 0 } else { 0x5a };
                assert_eq!(legacy.xmm_registers[0], [expected; 16]);
                if self.avx {
                    let component = XsaveLayout::get()
                        .components
                        .iter()
                        .find(|component| component.id == 2)
                        .unwrap();
                    if area.xstate_bv() & 4 != 0 {
                        // SAFETY: The enabled AVX component contains YMM0's upper 16 bytes.
                        let upper = unsafe {
                            core::slice::from_raw_parts(area.as_ptr().add(component.offset), 16)
                        };
                        assert_eq!(upper, [expected; 16]);
                    } else {
                        assert_eq!(expected, 0);
                    }
                }
                if call == 2 || call == 4 {
                    // Force the guest to take the slower `NtContinue` resume path.
                    ctx.rcx = 0;
                }
                if call == 6 {
                    ContinueOperation::Terminate
                } else {
                    ContinueOperation::Resume
                }
            }

            fn exception(&self, _ctx: &mut PtRegs, info: &ExceptionInfo) -> ContinueOperation {
                panic!("unexpected guest exception: {info:?}");
            }

            fn interrupt(&self, _ctx: &mut PtRegs) -> ContinueOperation {
                ContinueOperation::Resume
            }
        }

        crate::GUEST_TLS_MODE.store(
            crate::GuestTlsMode::Linux as u8,
            core::sync::atomic::Ordering::Release,
        );
        for fast_entry in [false, true] {
            let shim = StateShim {
                calls: Cell::new(0),
                avx: std::is_x86_feature_detected!("avx"),
            };
            let mut stack = [0_u128; 256];
            let mut initial_controls = [0_u32; 2];
            let entry = guest_entry as *const () as usize;
            let mut ctx = PtRegs {
                rip: entry,
                rcx: if fast_entry { entry } else { 0 },
                rsp: stack.as_mut_ptr().wrapping_add(stack.len()).addr(),
                rsi: initial_controls.as_mut_ptr().addr(),
                rdi: usize::from(shim.avx),
                eflags: 0x202,
                ..Default::default()
            };
            crate::run_thread_inner(&shim, &mut ctx);
            assert_eq!(shim.calls.get(), 6);
            assert_eq!(
                initial_controls,
                [
                    XsaveArea::GUEST_INITIAL_MXCSR,
                    u32::from(XsaveArea::GUEST_INITIAL_X87_CONTROL_WORD)
                ]
            );
        }
    }

    #[test]
    fn fallible_access_recovers_on_thread_without_tls() {
        use windows_sys::Win32::System::Memory::{
            MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, VirtualAlloc, VirtualFree,
        };

        let _ = crate::WindowsUserland::<PAGE_SIZE>::new();
        assert!(crate::get_tls_ptr().is_none());
        // SAFETY: Reserving address space has no preconditions.
        let reserved =
            unsafe { VirtualAlloc(core::ptr::null(), PAGE_SIZE, MEM_RESERVE, PAGE_NOACCESS) };
        assert!(!reserved.is_null());
        let _free = litebox::utils::defer(|| {
            // SAFETY: The reservation is uniquely owned and no longer accessed.
            assert_ne!(unsafe { VirtualFree(reserved, 0, MEM_RELEASE) }, 0);
        });

        // SAFETY: `reserved` is non-Rust memory that outlives the read.
        let result = unsafe { litebox::mm::exception_table::read_u64_fallible(reserved.cast()) };
        assert!(result.is_err());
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
}
