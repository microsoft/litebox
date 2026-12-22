// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest execution on the runner's threads (e.g. a TA and `ldelf`, or a Linux
//! program's threads). Switching is a jump: both run in ring 3.
//!
//! Entries from the guest, all producing the same `PtRegs`:
//! - `vmu_syscall_callback`: rewritten syscalls; return address in `rcx`.
//! - `upcall_entry`: from the kernel, for unmodified syscalls and unresolved
//!   exceptions.
//!
//! Each thread has its own switch state, at its GS base: the runner's thread
//! pointer, which the kernel keeps per thread, and which the guest is assumed
//! to leave alone (see the crate docs).
//! The main thread's is static, set by `VmUserland::new` and again after
//! each wait for a request, which resets the GS base, and in a process clone
//! (see [`crate::process`]); other threads' come
//! from [`ThreadProvider::spawn_thread`](litebox::platform::ThreadProvider::spawn_thread),
//! which the kernel starts with theirs.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use litebox::shim::{ContinueOperation, EnterShim, Exception, ExceptionInfo, InitThread};
use litebox::utils::TruncateExt as _;
use litebox_common_linux::PtRegs;
use litebox_common_vm_abi::{
    NewThread, Registers, Status, UpcallFlags, UpcallFrame, UpcallKind, UserRange,
};
use zerocopy::TryFromBytes as _;

use crate::kcall;

/// A thread's, at its GS base; accessed from assembly by field offset.
#[repr(C)]
pub(crate) struct SwitchState {
    /// Valid while `run_thread_arch` is active.
    host_sp: AtomicUsize,
    /// Valid while `run_thread_arch` is active.
    host_bp: AtomicUsize,
    /// End of the guest `PtRegs`, which entries push below it.
    guest_context_top: AtomicUsize,
    /// Scratch for [`restore_context`].
    resume_rip: AtomicUsize,
    /// Set while guest code runs, and while `vmu_enter_guest` switches to it;
    /// decides who an upcall is for.
    in_guest: AtomicBool,
    /// An interrupt upcall arrived while the runner ran, or was due while it
    /// was on its upcall stack, where the kernel sets this instead; the next
    /// guest entry handles it (it may be due to the guest).
    pending_interrupt: AtomicBool,
    /// The kernel's ID of the thread.
    thread: AtomicU64,
    /// In an interruptible wait (see [`crate::RawMutex`]).
    interruptible: AtomicBool,
    /// The expired platform timer deadline (nanoseconds) the thread's waits
    /// already ended for, if any (see [`crate::RawMutex`]).
    noticed_timer: AtomicU64,
    /// Length of the instruction through which the guest made the syscall
    /// being handled: the rewriter trampoline's jump into
    /// `vmu_syscall_callback`, or a `syscall` the kernel reflected (see
    /// [`rewind_syscall`]).
    syscall_len: AtomicUsize,
}

impl SwitchState {
    const fn new() -> Self {
        Self {
            host_sp: AtomicUsize::new(0),
            host_bp: AtomicUsize::new(0),
            guest_context_top: AtomicUsize::new(0),
            resume_rip: AtomicUsize::new(0),
            in_guest: AtomicBool::new(false),
            pending_interrupt: AtomicBool::new(false),
            thread: AtomicU64::new(litebox_common_vm_abi::MAIN_THREAD),
            interruptible: AtomicBool::new(false),
            noticed_timer: AtomicU64::new(0),
            syscall_len: AtomicUsize::new(0),
        }
    }

    /// As [`Self::new`] makes it.
    fn reset(&self) {
        let Self {
            host_sp,
            host_bp,
            guest_context_top,
            resume_rip,
            in_guest,
            pending_interrupt,
            thread,
            interruptible,
            noticed_timer,
            syscall_len,
        } = self;
        for word in [host_sp, host_bp, guest_context_top, resume_rip, syscall_len] {
            word.store(0, Ordering::Relaxed);
        }
        for flag in [in_guest, pending_interrupt, interruptible] {
            flag.store(false, Ordering::Relaxed);
        }
        thread.store(litebox_common_vm_abi::MAIN_THREAD, Ordering::Relaxed);
        noticed_timer.store(0, Ordering::Relaxed);
    }
}

/// The main thread, which joins the others (see [`join_all`]).
struct MainThread {
    state: SwitchState,
    /// Every thread from `spawn` that may not have been reaped. Futex-based
    /// (unlike the timers' lock, which waits take): a thread may be preempted
    /// holding it.
    others: litebox_platform::sync::Mutex<crate::VmUserland, Vec<Arc<ThreadRecord>>>,
    /// In a process clone made from a thread from `spawn`, that thread's
    /// record, kept until [`run_on_main_stack`] leaves its stack.
    forked: litebox_platform::sync::Mutex<crate::VmUserland, Option<Arc<ThreadRecord>>>,
}

static MAIN: MainThread = MainThread {
    state: SwitchState::new(),
    others: litebox_platform::sync::Mutex::new(Vec::new()),
    forked: litebox_platform::sync::Mutex::new(None),
};

/// The calling thread's switch state. A GS base of zero is the main
/// thread's, before it starts and after each wait for a request (see
/// `kcall::ready`), which reset it; this sets it.
pub(crate) fn current() -> &'static SwitchState {
    // Safety: the kernel enables FSGSBASE; the runner owns GS.
    match unsafe { litebox::arch::x86_64::rdgsbase() } {
        0 => {
            // Safety: as above.
            unsafe { litebox::arch::x86_64::wrgsbase(&raw const MAIN.state as usize) };
            &MAIN.state
        }
        // Safety: set above, or by the kernel to the thread's own (see
        // `spawn`), which lives as long as the thread.
        base => unsafe { &*(base as *const SwitchState) },
    }
}

/// Address of the main thread's [`SwitchState::pending_interrupt`], for the
/// kernel.
pub(crate) fn main_pending_interrupt_addr() -> u64 {
    MAIN.state.pending_interrupt.as_ptr() as u64
}

/// The kernel's ID of the calling thread.
pub(crate) fn current_id() -> u64 {
    current().thread.load(Ordering::Relaxed)
}

/// Whether the calling thread is in an interruptible wait (see
/// `WaitWakerProvider::update_waker`).
pub(crate) fn interruptible() -> bool {
    current().interruptible.load(Ordering::Relaxed)
}

pub(crate) fn set_interruptible(interruptible: bool) {
    current()
        .interruptible
        .store(interruptible, Ordering::Relaxed);
}

/// The expired platform timer deadline the calling thread's waits already
/// ended for, if any.
pub(crate) fn noticed_timer() -> Option<crate::Instant> {
    match current().noticed_timer.load(Ordering::Relaxed) {
        0 => None,
        nanos => Some(crate::Instant::from_nanos(nanos)),
    }
}

pub(crate) fn notice_timer(deadline: crate::Instant) {
    current()
        .noticed_timer
        .store(deadline.as_nanos(), Ordering::Relaxed);
}

type DynShim<'a> = &'a dyn EnterShim<ExecutionContext = PtRegs>;

struct ThreadContext<'a> {
    shim: DynShim<'a>,
    ctx: *mut PtRegs,
}

impl ThreadContext<'_> {
    fn call_shim(&mut self, f: impl FnOnce(DynShim<'_>, &mut PtRegs) -> ContinueOperation) {
        // Safety: `ctx` outlives `run_thread_arch`, and no other reference
        // to it is live while the shim runs.
        let op = f(self.shim, unsafe { &mut *self.ctx });
        if let ContinueOperation::Resume = op {
            // Safety: the shim prepared a guest context.
            unsafe { switch_to_guest(self.ctx) }
        }
    }
}

/// Returns when the shim terminates the guest.
///
/// # Safety
///
/// No other `run_thread_ref`/`reenter_thread_ref` may be active on the
/// calling thread.
pub unsafe fn run_thread_ref<T>(shim: &T, ctx: &mut PtRegs)
where
    T: EnterShim<ExecutionContext = PtRegs>,
{
    run_thread_inner(shim, ctx, false);
}

/// Returns when the shim terminates the guest.
///
/// # Safety
///
/// As for [`run_thread_ref`].
pub unsafe fn reenter_thread_ref<T>(shim: &T, ctx: &mut PtRegs)
where
    T: EnterShim<ExecutionContext = PtRegs>,
{
    run_thread_inner(shim, ctx, true);
}

fn run_thread_inner(shim: DynShim<'_>, ctx: &mut PtRegs, reenter: bool) {
    // The assembly finds it at the GS base.
    current();
    let ctx = core::ptr::from_mut(ctx);
    let mut thread_ctx = ThreadContext { shim, ctx };
    // Safety: `ctx` is valid for the call, which returns exactly once.
    unsafe { run_thread_arch(&mut thread_ctx, ctx, u8::from(reenter)) };
}

unsafe extern "C" fn init_handler(thread_ctx: &mut ThreadContext) {
    thread_ctx.call_shim(|shim, ctx| shim.init(ctx));
}

unsafe extern "C" fn reenter_handler(thread_ctx: &mut ThreadContext) {
    thread_ctx.call_shim(|shim, ctx| shim.reenter(ctx));
}

/// A syscall the guest made through the rewriter's trampoline.
unsafe extern "C" fn syscall_handler(thread_ctx: &mut ThreadContext) {
    handle_syscall(
        thread_ctx,
        litebox_trampoline::SYSCALL_ENTRY_INSTRUCTION_LEN,
    );
}

/// A `syscall` the guest made itself, which the kernel reflected.
unsafe extern "C" fn reflected_syscall_handler(thread_ctx: &mut ThreadContext) {
    handle_syscall(thread_ctx, SYSCALL_INSTRUCTION_LEN);
}

/// Length of the `syscall` instruction (`0F 05`).
const SYSCALL_INSTRUCTION_LEN: usize = 2;

/// Passes the guest's syscall, made through an instruction `len` bytes long,
/// to the shim.
fn handle_syscall(thread_ctx: &mut ThreadContext, len: usize) {
    current().syscall_len.store(len, Ordering::Relaxed);
    thread_ctx.call_shim(|shim, ctx| shim.syscall(ctx));
}

/// Moves `ctx` back over the instruction through which the calling thread's
/// guest made the syscall being handled (see
/// [`ThreadProvider::rewind_syscall`](litebox::platform::ThreadProvider::rewind_syscall)).
pub(crate) fn rewind_syscall(ctx: &mut PtRegs) {
    let len = current().syscall_len.load(Ordering::Relaxed);
    debug_assert_ne!(len, 0, "no syscall to rewind");
    ctx.rip = ctx.rip.wrapping_sub(len);
}

unsafe extern "C" fn guest_exception_handler(
    thread_ctx: &mut ThreadContext,
    vector: u64,
    error_code: u64,
    fault_address: u64,
    flags: u64,
) {
    let flags = UpcallFlags::from_bits_retain(u32::try_from(flags).unwrap_or(0));
    let info = ExceptionInfo {
        exception: Exception(u8::try_from(vector).unwrap_or(u8::MAX)),
        error_code: u32::try_from(error_code).unwrap_or(u32::MAX),
        cr2: usize::try_from(fault_address).unwrap_or(usize::MAX),
        kernel_mode: false,
        bus_error: flags.contains(UpcallFlags::BUS_ERROR),
    };
    thread_ctx.call_shim(|shim, ctx| shim.exception(ctx, &info));
}

unsafe extern "C" fn guest_interrupt_handler(thread_ctx: &mut ThreadContext) {
    crate::drain_notifications();
    if crate::interrupts_for_shim() {
        thread_ctx.call_shim(|shim, ctx| shim.interrupt(ctx));
    } else {
        // Nothing the shim set up is behind it (e.g., notifications with no
        // receiver): just resume, as shims need not support interrupts.
        thread_ctx.call_shim(|_, _| ContinueOperation::Resume);
    }
}

/// Guest entries switch back to the host stack saved here and finish at
/// `vmu_thread_done`; the function returns once, when the guest terminates.
#[unsafe(naked)]
unsafe extern "C" fn run_thread_arch(
    thread_ctx: &mut ThreadContext,
    ctx: *mut PtRegs,
    reenter: u8,
) {
    core::arch::naked_asm!(
        "push rbp",
        "mov rbp, rsp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "push rdi", // `thread_ctx`; also aligns the stack
        "mov gs:[{host_sp}], rsp",
        "mov gs:[{host_bp}], rbp",
        "lea r8, [rsi + {CTX_SIZE}]",
        "mov gs:[{guest_context_top}], r8",
        "test dl, dl",
        "jnz 2f",
        "call {init_handler}",
        "jmp vmu_thread_done",
        "2:",
        "call {reenter_handler}",
        "jmp vmu_thread_done",

        // Guest registers; return address in `rcx`; `r11` is free, as after
        // a real `syscall`. Clearing `in_guest` must come first.
        ".globl vmu_syscall_callback",
        "vmu_syscall_callback:",
        "mov byte ptr gs:[{in_guest}], 0",
        "mov r11, rsp",
        "mov rsp, gs:[{guest_context_top}]",
        "push 0x2b",       // ss
        "push r11",        // rsp
        "pushfq",          // rflags
        "push 0x33",       // cs
        "push rcx",        // rip
        "push rax",        // orig_rax
        "push rdi",
        "push rsi",
        "push rdx",
        "push rcx",
        "push -38",        // rax = -ENOSYS
        "push r8",
        "push r9",
        "push r10",
        "push [rsp + 88]", // r11 = rflags
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov rsp, gs:[{host_sp}]",
        "mov rbp, gs:[{host_bp}]",
        "mov rdi, [rsp]",
        "cld", // the guest may have left DF set
        "call {syscall_handler}",
        "jmp vmu_thread_done",

        // From `upcall_dispatch`, guest state already in the guest context.
        ".globl vmu_guest_syscall_upcall",
        "vmu_guest_syscall_upcall:",
        "mov rsp, gs:[{host_sp}]",
        "mov rbp, gs:[{host_bp}]",
        "mov rdi, [rsp]",
        "call {reflected_syscall_handler}",
        "jmp vmu_thread_done",

        // From `upcall_dispatch`, guest state already in the guest context.
        ".globl vmu_guest_interrupt_upcall",
        "vmu_guest_interrupt_upcall:",
        "mov rsp, gs:[{host_sp}]",
        "mov rbp, gs:[{host_bp}]",
        "mov rdi, [rsp]",
        "call {guest_interrupt_handler}",
        "jmp vmu_thread_done",

        // As above; rdi = vector, rsi = error code, rdx = fault address,
        // rcx = flags.
        ".globl vmu_guest_exception_callback",
        "vmu_guest_exception_callback:",
        "mov r8, rcx",
        "mov rcx, rdx",
        "mov rdx, rsi",
        "mov rsi, rdi",
        "mov rsp, gs:[{host_sp}]",
        "mov rbp, gs:[{host_bp}]",
        "mov rdi, [rsp]",
        "call {guest_exception_handler}",

        "vmu_thread_done:",
        "lea rsp, [rbp - 5 * 8]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
        host_sp = const core::mem::offset_of!(SwitchState, host_sp),
        host_bp = const core::mem::offset_of!(SwitchState, host_bp),
        guest_context_top = const core::mem::offset_of!(SwitchState, guest_context_top),
        in_guest = const core::mem::offset_of!(SwitchState, in_guest),
        CTX_SIZE = const size_of::<PtRegs>(),
        init_handler = sym init_handler,
        reenter_handler = sym reenter_handler,
        syscall_handler = sym syscall_handler,
        reflected_syscall_handler = sym reflected_syscall_handler,
        guest_exception_handler = sym guest_exception_handler,
        guest_interrupt_handler = sym guest_interrupt_handler,
    );
}

unsafe extern "C" {
    fn vmu_syscall_callback();
    fn vmu_guest_syscall_upcall() -> !;
    fn vmu_guest_interrupt_upcall() -> !;
    fn vmu_guest_exception_callback(
        vector: u64,
        error_code: u64,
        fault_address: u64,
        flags: u64,
    ) -> !;
}

pub(crate) fn syscall_callback_address() -> usize {
    vmu_syscall_callback as *const () as usize
}

/// # Safety
///
/// `ctx` must be a valid guest context, and `run_thread_arch` must be active.
unsafe fn switch_to_guest(ctx: *const PtRegs) -> ! {
    // Safety: forwarded to the caller; `PtRegs` and `Registers` share a layout.
    unsafe { vmu_enter_guest(ctx.cast()) }
}

/// `PtRegs` and `Registers` share a layout, field by field.
const _: () = {
    assert!(size_of::<PtRegs>() == size_of::<Registers>());
    assert!(core::mem::offset_of!(PtRegs, r15) == core::mem::offset_of!(Registers, r15));
    assert!(core::mem::offset_of!(PtRegs, r14) == core::mem::offset_of!(Registers, r14));
    assert!(core::mem::offset_of!(PtRegs, r13) == core::mem::offset_of!(Registers, r13));
    assert!(core::mem::offset_of!(PtRegs, r12) == core::mem::offset_of!(Registers, r12));
    assert!(core::mem::offset_of!(PtRegs, rbp) == core::mem::offset_of!(Registers, rbp));
    assert!(core::mem::offset_of!(PtRegs, rbx) == core::mem::offset_of!(Registers, rbx));
    assert!(core::mem::offset_of!(PtRegs, r11) == core::mem::offset_of!(Registers, r11));
    assert!(core::mem::offset_of!(PtRegs, r10) == core::mem::offset_of!(Registers, r10));
    assert!(core::mem::offset_of!(PtRegs, r9) == core::mem::offset_of!(Registers, r9));
    assert!(core::mem::offset_of!(PtRegs, r8) == core::mem::offset_of!(Registers, r8));
    assert!(core::mem::offset_of!(PtRegs, rax) == core::mem::offset_of!(Registers, rax));
    assert!(core::mem::offset_of!(PtRegs, rcx) == core::mem::offset_of!(Registers, rcx));
    assert!(core::mem::offset_of!(PtRegs, rdx) == core::mem::offset_of!(Registers, rdx));
    assert!(core::mem::offset_of!(PtRegs, rsi) == core::mem::offset_of!(Registers, rsi));
    assert!(core::mem::offset_of!(PtRegs, rdi) == core::mem::offset_of!(Registers, rdi));
    assert!(core::mem::offset_of!(PtRegs, orig_rax) == core::mem::offset_of!(Registers, orig_rax));
    assert!(core::mem::offset_of!(PtRegs, rip) == core::mem::offset_of!(Registers, rip));
    assert!(core::mem::offset_of!(PtRegs, cs) == core::mem::offset_of!(Registers, cs));
    assert!(core::mem::offset_of!(PtRegs, eflags) == core::mem::offset_of!(Registers, rflags));
    assert!(core::mem::offset_of!(PtRegs, rsp) == core::mem::offset_of!(Registers, rsp));
    assert!(core::mem::offset_of!(PtRegs, ss) == core::mem::offset_of!(Registers, ss));
};

unsafe extern "C" {
    /// Enters the guest at `ctx` (the guest context), unless an interrupt is
    /// pending, which it handles first. From its start to `vmu_restore_end`,
    /// `in_guest` is set but the guest is not running yet: an interrupt there
    /// leaves `ctx` (still the guest's) as it was.
    fn vmu_enter_guest(ctx: *const Registers) -> !;
    /// [`restore_context`]'s final jump, to [`SwitchState::resume_rip`].
    fn vmu_restore_jmp();
    fn vmu_restore_end();
}

/// Also holds `vmu_enter_guest`, which falls into the restore.
///
/// # Safety
///
/// `regs` must be a valid ring-3 context for this process.
#[unsafe(naked)]
unsafe extern "C" fn restore_context(regs: *const Registers) -> ! {
    core::arch::naked_asm!(
        "jmp 4f",
        ".globl vmu_enter_guest",
        "vmu_enter_guest:",
        "mov byte ptr gs:[{in_guest}], 1",
        "cmp byte ptr gs:[{pending}], 0",
        "je 4f",
        "mov byte ptr gs:[{in_guest}], 0",
        "mov byte ptr gs:[{pending}], 0",
        "jmp vmu_guest_interrupt_upcall",
        "4:",
        "mov rsp, rdi",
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
        "add rsp, 8", // orig_rax
        "pop qword ptr gs:[{resume_rip}]",
        "add rsp, 8", // cs
        "popfq",
        "pop rsp",
        ".globl vmu_restore_jmp",
        "vmu_restore_jmp:",
        "jmp qword ptr gs:[{resume_rip}]",
        ".globl vmu_restore_end",
        "vmu_restore_end:",
        resume_rip = const core::mem::offset_of!(SwitchState, resume_rip),
        in_guest = const core::mem::offset_of!(SwitchState, in_guest),
        pending = const core::mem::offset_of!(SwitchState, pending_interrupt),
    );
}

/// `rdi`: the [`UpcallFrame`] at the top of the thread's upcall stack. An
/// upcall for the runner itself is fatal, except for an exception-table
/// fixup.
#[unsafe(naked)]
pub(crate) unsafe extern "C" fn upcall_entry() -> ! {
    core::arch::naked_asm!(
        "and rsp, -16",
        "cld", // the interrupted code may have left DF set
        "call {dispatch}",
        "ud2",
        dispatch = sym upcall_dispatch,
    );
}

extern "C" fn upcall_dispatch(frame: *const UpcallFrame) -> ! {
    // Safety: the kernel wrote a frame there and does not touch it again.
    let bytes =
        unsafe { core::slice::from_raw_parts(frame.cast::<u8>(), size_of::<UpcallFrame>()) };
    let frame = UpcallFrame::try_read_from_bytes(bytes).expect("malformed upcall frame");
    let state = current();
    let rip = usize::try_from(frame.regs.rip).unwrap_or(usize::MAX);
    let entering = (vmu_enter_guest as *const () as usize..vmu_restore_end as *const () as usize)
        .contains(&rip);
    if state.in_guest.load(Ordering::Relaxed) && entering && frame.kind == UpcallKind::Interrupt {
        // Interrupted on the way into the guest: the guest context is intact,
        // unlike the registers, which are partly the runner's.
        state.in_guest.store(false, Ordering::Relaxed);
        // The kernel may just have set it, too: only before handling the
        // interrupt, which then also handles that one's cause.
        state.pending_interrupt.store(false, Ordering::Relaxed);
        // Safety: `run_thread_arch` is active (the guest was being entered).
        unsafe { vmu_guest_interrupt_upcall() }
    }
    if frame.kind == UpcallKind::Interrupt && rip == vmu_syscall_callback as *const () as usize {
        // On the callback's first instruction, which clears `in_guest`: the
        // guest made its (rewritten) syscall, and must not see the callback's
        // address as its own. As for the runner's code below: after the
        // syscall, at the next guest entry.
        state.in_guest.store(false, Ordering::Relaxed);
    }
    if state.in_guest.swap(false, Ordering::Relaxed) {
        let top = state.guest_context_top.load(Ordering::Relaxed);
        let ctx = (top - size_of::<PtRegs>()) as *mut Registers;
        // Safety: `run_thread_arch` is active (the guest was running), so
        // `ctx` is its guest context.
        unsafe { ctx.write(frame.regs) };
        match frame.kind {
            // Safety: as above; this abandons the upcall stack.
            UpcallKind::Syscall => unsafe { vmu_guest_syscall_upcall() },
            // Safety: as above.
            UpcallKind::Exception => unsafe {
                vmu_guest_exception_callback(
                    frame.vector,
                    frame.error_code,
                    frame.fault_address,
                    u64::from(frame.flags.bits()),
                )
            },
            // Safety: as above.
            UpcallKind::Interrupt => unsafe { vmu_guest_interrupt_upcall() },
        }
    }
    if frame.kind == UpcallKind::Interrupt {
        // The runner's own code ran, not the guest: leave the interrupt to
        // the next guest entry, and resume exactly where it was.
        state.pending_interrupt.store(true, Ordering::Relaxed);
        let mut regs = frame.regs;
        if rip == vmu_restore_jmp as *const () as usize {
            // Its target is only in the scratch, which resuming overwrites.
            regs.rip = state.resume_rip.load(Ordering::Relaxed) as u64;
        }
        // Safety: the runner's own state at the interrupt.
        unsafe { restore_context(&raw const regs) }
    }
    if frame.kind == UpcallKind::Exception
        && let Some(fixup) = litebox::mm::exception_table::search_exception_tables(rip)
    {
        let mut regs = frame.regs;
        regs.rip = fixup as u64;
        // Safety: the runner's own state at the fault, redirected to its
        // registered fixup.
        unsafe { restore_context(&raw const regs) }
    }
    panic!(
        "unhandled {:?} upcall from the runner (vector {}, error {:#x}) at {:#x}, address {:#x}",
        frame.kind, frame.vector, frame.error_code, frame.regs.rip, frame.fault_address
    );
}

/// A runner thread's stack: 1 MiB, as the main thread's.
const STACK_SIZE: usize = 1 << 20;
/// A runner thread's upcall stack, as the main thread's.
const UPCALL_STACK_SIZE: usize = 64 << 10;

/// Page-aligned heap memory, which the kernel may use (as an upcall stack).
struct Pages {
    start: *mut u8,
    layout: core::alloc::Layout,
}

impl Pages {
    fn new(len: usize) -> Option<Self> {
        let layout = core::alloc::Layout::from_size_align(len, 4096).ok()?;
        // Safety: nonzero size.
        let start = unsafe { alloc::alloc::alloc(layout) };
        // Not `then_some`, which would build (and drop, so free) one for a
        // failed allocation.
        (!start.is_null()).then(|| Self { start, layout })
    }

    fn end(&self) -> usize {
        self.start as usize + self.layout.size()
    }

    /// For the kernel, which the runner never reads it through: it may be
    /// uninitialized.
    fn range(&self) -> UserRange {
        UserRange {
            start: self.start as u64,
            len: self.layout.size() as u64,
        }
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        // Safety: allocated with this layout.
        unsafe { alloc::alloc::dealloc(self.start, self.layout) };
    }
}

/// A thread from [`spawn`]: what it runs on, kept until it exits.
struct ThreadRecord {
    /// At its GS base.
    state: SwitchState,
    /// One until the kernel clears it, once the thread exited.
    alive: AtomicU32,
    stack: Pages,
    upcall_stack: Pages,
}

// Safety: the stacks are the thread's alone, then the reaper's, once the
// kernel says it exited.
unsafe impl Send for ThreadRecord {}
// Safety: as above; `state` is the thread's alone.
unsafe impl Sync for ThreadRecord {}

/// What a new thread starts with, at its entry.
struct ThreadStart {
    init: Box<dyn InitThread<ExecutionContext = PtRegs>>,
    ctx: PtRegs,
    record: *const ThreadRecord,
}

/// Starts a runner thread that runs the guest at `ctx` with the shim from
/// `init` (see [`litebox::platform::ThreadProvider::spawn_thread`]), and
/// exits once the shim terminates it. It has the caller's FS base, which the
/// guest owns.
///
/// # Errors
///
/// [`Status::NoMemory`] if the stacks cannot be allocated; otherwise the
/// kernel's.
pub(crate) fn spawn(
    ctx: &PtRegs,
    init: Box<dyn InitThread<ExecutionContext = PtRegs>>,
) -> Result<(), Status> {
    reap();
    let stack = Pages::new(STACK_SIZE).ok_or(Status::NoMemory)?;
    let upcall_stack = Pages::new(UPCALL_STACK_SIZE).ok_or(Status::NoMemory)?;
    let record = Arc::new(ThreadRecord {
        state: SwitchState::new(),
        alive: AtomicU32::new(1),
        stack,
        upcall_stack,
    });
    let start = Box::into_raw(Box::new(ThreadStart {
        init,
        ctx: ctx.clone(),
        record: Arc::as_ptr(&record),
    }));
    let regs = Registers {
        rip: thread_entry as *const () as u64,
        rsp: record.stack.end() as u64,
        rdi: start as u64,
        ..Registers::default()
    };
    let thread = NewThread {
        regs,
        // The guest's, as Linux's `clone` keeps it (but for `CLONE_SETTLS`,
        // which the shim applies).
        // Safety: the kernel enables FSGSBASE; no memory access.
        fs_base: unsafe { litebox::arch::x86_64::rdfsbase() } as u64,
        gs_base: core::ptr::from_ref(&record.state) as u64,
        upcall_stack: record.upcall_stack.range(),
        pending_interrupt_addr: record.state.pending_interrupt.as_ptr() as u64,
    };
    match kcall::clone_thread(thread) {
        Ok(_) => {
            MAIN.others.lock().push(record);
            Ok(())
        }
        Err(status) => {
            // Safety: from `Box::into_raw` above; the thread never started.
            drop(unsafe { Box::from_raw(start) });
            Err(status)
        }
    }
}

/// The kernel starts a thread here: `rdi` is its [`ThreadStart`], `rax` its
/// ID, and the GS base its switch state.
#[unsafe(naked)]
unsafe extern "C" fn thread_entry() -> ! {
    core::arch::naked_asm!(
        "mov rsi, rax",
        "and rsp, -16",
        "xor ebp, ebp",
        "call {main}",
        "ud2",
        main = sym thread_main,
    );
}

extern "C" fn thread_main(start: *mut ThreadStart, id: u64) -> ! {
    // Safety: `spawn` leaves it to the thread.
    let ThreadStart {
        init,
        mut ctx,
        record,
    } = *unsafe { Box::from_raw(start) };
    // Safety: `MAIN.others` keeps it until the kernel clears `alive`, after
    // this thread is gone.
    let record = unsafe { &*record };
    record.state.thread.store(id, Ordering::Relaxed);
    let shim = init.init();
    run_thread_inner(&*shim, &mut ctx, false);
    drop(shim);
    kcall::exit_thread(&record.alive)
}

/// Frees what exited threads ran on.
fn reap() {
    MAIN.others
        .lock()
        .retain(|record| record.alive.load(Ordering::Acquire) != 0);
}

/// The records of the threads from [`spawn`], locked across a process clone
/// (see [`crate::process`]), which has only the calling thread.
pub(crate) struct Threads(
    litebox_platform::sync::MutexGuard<'static, crate::VmUserland, Vec<Arc<ThreadRecord>>>,
);

pub(crate) fn lock_threads() -> Threads {
    Threads(MAIN.others.lock())
}

impl Threads {
    /// In a process clone, whose one thread is its main thread: forgets the
    /// threads from [`spawn`], which it does not have, for the next [`reap`]
    /// to free what they ran on, but for the stack the calling thread still
    /// runs on, which [`run_on_main_stack`] frees once off it. The calling
    /// thread gets a new main thread's switch state.
    pub(crate) fn forget(mut self) {
        // Safety: the kernel enables FSGSBASE; no memory access.
        let current = unsafe { litebox::arch::x86_64::rdgsbase() };
        let forking = self
            .0
            .iter()
            .position(|record| core::ptr::from_ref(&record.state) as usize == current);
        // Zero is the main thread's too (see `current`).
        debug_assert!(
            forking.is_some() || [0, &raw const MAIN.state as usize].contains(&current),
            "a process clone of a thread neither main nor from `spawn`"
        );
        if let Some(index) = forking {
            *MAIN.forked.lock() = Some(self.0.swap_remove(index));
        }
        for record in self.0.iter() {
            record.alive.store(0, Ordering::Release);
        }
        MAIN.state.reset();
        // Safety: the kernel enables FSGSBASE; the runner owns GS.
        unsafe { litebox::arch::x86_64::wrgsbase(&raw const MAIN.state as usize) };
    }
}

/// Continues the calling thread with `f` on `stack`, the process's main stack
/// ([`StartupInfo::stack`](litebox_common_vm_abi::StartupInfo::stack)), once
/// what exited threads ran on is freed (as [`join_all`] does), including, in a
/// process clone (see [`crate::process`]), the stack it was made on, if another
/// thread's.
///
/// # Safety
///
/// The calling thread must be the main thread, and the only one (e.g., in a
/// process clone, before it spawns threads), and nothing on `stack` may be in
/// use: the calling frames are abandoned.
pub unsafe fn run_on_main_stack(stack: UserRange, f: Box<dyn FnOnce() -> Infallible>) -> ! {
    let top: usize = stack.end().trunc();
    // A thin pointer, for the assembly.
    let f = Box::into_raw(Box::new(f));
    // Safety: the stack's end is page-aligned, and nothing on it is in use.
    unsafe { switch_to_main_stack(top, f) }
}

#[unsafe(naked)]
unsafe extern "C" fn switch_to_main_stack(
    top: usize,
    f: *mut Box<dyn FnOnce() -> Infallible>,
) -> ! {
    core::arch::naked_asm!(
        "mov rsp, rdi",
        "xor ebp, ebp",
        "mov rdi, rsi",
        "call {main}",
        "ud2",
        main = sym on_main_stack,
    );
}

extern "C" fn on_main_stack(f: *mut Box<dyn FnOnce() -> Infallible>) -> ! {
    // Safety: from `Box::into_raw` in `run_on_main_stack`.
    let f = unsafe { Box::from_raw(f) };
    // Off the stack a process clone was made on (see `Threads::forget`).
    let forked = MAIN.forked.lock().take();
    drop(forked);
    reap();
    match f() {}
}

/// Waits until every thread the guest created has exited, as the main thread
/// must before it replies (see `litebox_common_vm_abi`, Threads); frees what
/// they ran on.
///
/// # Panics
///
/// If the kernel rejects the wait.
pub fn join_all() {
    loop {
        let Some(record) = MAIN
            .others
            .lock()
            .iter()
            .find(|record| record.alive.load(Ordering::Acquire) != 0)
            .cloned()
        else {
            break;
        };
        match kcall::futex_wait(&record.alive, 1, None) {
            Ok(()) => {}
            Err(Status::Interrupted) => crate::drain_notifications(),
            Err(status) => panic!("joining threads: {status:?}"),
        }
    }
    reap();
}
