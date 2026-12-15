// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Running the guest thread: switching to guest code, entering the runtime
//! from `ecall` gates, and the loop that hands syscalls to the shim.
//!
//! Magnetar has no privilege levels or traps, so the guest runs as ordinary
//! code of the image. The guest program is rewritten ahead of time (see
//! `litebox_trampoline::riscv64`): each `ecall` becomes a jump to a gate that
//! enters the runtime through [`GateTls::syscall_entry`], with physical `gp`
//! pointing to a [`GateBlock`]. The entry saves the guest registers and
//! returns from [`litebox_magnetar_enter_guest`] to the run loop, which calls
//! the shim. `gp` belongs to the runtime, as rewritten guests never use it, so
//! a guest context reports it as 0 and resuming one ignores it.
//!
//! Resuming the guest takes a register to jump through, since Magnetar code
//! cannot jump to an arbitrary address without one, and every register but
//! `gp` belongs to the guest. The run loop jumps through `t0`:
//!
//! - A resume at the return site of the syscall that entered the runtime last,
//!   through its gate, jumps back into that gate, which reloads the guest `t0`
//!   and continues, so the guest sees every register as the shim left it.
//! - A resume at the site of that syscall, which the shim rewinds to restart
//!   it, enters the shim again as the gate would, without running the guest,
//!   so the guest `t0` stays as it was.
//! - A resume at any other pc jumps there directly, so the guest sees `t0`
//!   holding that pc instead of the value the shim left in it. That is
//!   harmless at the guest's first instruction, where `t0` holds nothing the
//!   guest relies on. Elsewhere the guest's `t0` is lost: at a context that a
//!   direct `rt_sigreturn` restores, at the return site of an earlier syscall,
//!   and after the guest entered the runtime other than through a gate.
//!   Keeping it would take another register that the guest does not use.

use alloc::boxed::Box;
use core::mem::offset_of;

use litebox::shim::{ContinueOperation, EnterShim};
use litebox_common_linux::PtRegs;
use litebox_trampoline::riscv64::GateTls;
use litebox_trampoline::riscv64::recovery::syscall_return_pc;

use crate::platform::MagnetarPlatform;

/// `-ENOSYS`, which `a0` holds while a syscall has not set its result.
const ENOSYS_RESULT: usize = (-38_isize).cast_unsigned();

/// Per-thread state that physical `gp` points to while the guest runs.
#[repr(C)]
struct GateBlock {
    /// The gate ABI's fields, which must come first.
    tls: GateTls,
    /// The run loop's stack pointer while the guest runs.
    host_sp: usize,
    /// Where the syscall entry saves the guest registers.
    guest_context: *mut PtRegs,
    /// The continuation of the gate that entered the runtime last, or zero
    /// once it cannot be used to resume.
    continuation: usize,
    /// The pc after the site of that gate's `ecall`.
    next_pc: usize,
}

core::arch::global_asm!(
    "
    .option push
    .option norvc
    .option norelax
    .section .text.litebox_magnetar_gate,\"ax\",@progbits

    // fn(ctx: *mut PtRegs, target: usize, block: *mut GateBlock)
    //
    // Saves the run loop's callee-saved registers, then jumps to `target`
    // with every register but `t0` and `gp` from `ctx`, and `gp` = `block`.
    // Returns when the guest enters the syscall entry below.
    .globl litebox_magnetar_enter_guest
    .type litebox_magnetar_enter_guest,@function
litebox_magnetar_enter_guest:
    addi sp, sp, -128
    sd   ra, 0(sp)
    sd   s0, 8(sp)
    sd   s1, 16(sp)
    sd   s2, 24(sp)
    sd   s3, 32(sp)
    sd   s4, 40(sp)
    sd   s5, 48(sp)
    sd   s6, 56(sp)
    sd   s7, 64(sp)
    sd   s8, 72(sp)
    sd   s9, 80(sp)
    sd   s10, 88(sp)
    sd   s11, 96(sp)
    sd   gp, 104(sp)
    sd   tp, 112(sp)
    mv   gp, a2
    sd   sp, {host_sp}(gp)
    sd   a0, {guest_context}(gp)
    mv   t0, a1
    // Magnetar refuses loads into `sp`, so go through `t1`.
    ld   t1, {sp}(a0)
    mv   sp, t1
    ld   ra, {ra}(a0)
    ld   tp, {tp}(a0)
    ld   t1, {t1}(a0)
    ld   t2, {t2}(a0)
    ld   s0, {s0}(a0)
    ld   s1, {s1}(a0)
    ld   a1, {a1}(a0)
    ld   a2, {a2}(a0)
    ld   a3, {a3}(a0)
    ld   a4, {a4}(a0)
    ld   a5, {a5}(a0)
    ld   a6, {a6}(a0)
    ld   a7, {a7}(a0)
    ld   s2, {s2}(a0)
    ld   s3, {s3}(a0)
    ld   s4, {s4}(a0)
    ld   s5, {s5}(a0)
    ld   s6, {s6}(a0)
    ld   s7, {s7}(a0)
    ld   s8, {s8}(a0)
    ld   s9, {s9}(a0)
    ld   s10, {s10}(a0)
    ld   s11, {s11}(a0)
    ld   t3, {t3}(a0)
    ld   t4, {t4}(a0)
    ld   t5, {t5}(a0)
    ld   t6, {t6}(a0)
    ld   a0, {a0}(a0)
    jr   t0
    .size litebox_magnetar_enter_guest, .-litebox_magnetar_enter_guest

    // Entered by `jalr t0, 0(t0)` from an `ecall` gate: `gp` is the block,
    // `t0` the continuation, the guest `t0` is in the block's spill, and every
    // other register holds its guest value. Saves the guest registers as a
    // syscall context, with `gp` as 0 and the continuation as a provisional
    // pc, and returns from `litebox_magnetar_enter_guest`.
    .globl litebox_magnetar_syscall_entry
    .type litebox_magnetar_syscall_entry,@function
litebox_magnetar_syscall_entry:
    sd   t0, {continuation}(gp)
    ld   t0, {guest_context}(gp)
    sd   ra, {ra}(t0)
    sd   sp, {sp}(t0)
    sd   tp, {tp}(t0)
    sd   t1, {t1}(t0)
    sd   t2, {t2}(t0)
    sd   s0, {s0}(t0)
    sd   s1, {s1}(t0)
    sd   a1, {a1}(t0)
    sd   a2, {a2}(t0)
    sd   a3, {a3}(t0)
    sd   a4, {a4}(t0)
    sd   a5, {a5}(t0)
    sd   a6, {a6}(t0)
    sd   a7, {a7}(t0)
    sd   s2, {s2}(t0)
    sd   s3, {s3}(t0)
    sd   s4, {s4}(t0)
    sd   s5, {s5}(t0)
    sd   s6, {s6}(t0)
    sd   s7, {s7}(t0)
    sd   s8, {s8}(t0)
    sd   s9, {s9}(t0)
    sd   s10, {s10}(t0)
    sd   s11, {s11}(t0)
    sd   t3, {t3}(t0)
    sd   t4, {t4}(t0)
    sd   t5, {t5}(t0)
    sd   t6, {t6}(t0)
    sd   a0, {orig_a0}(t0)
    li   a0, {enosys}
    sd   a0, {a0}(t0)
    ld   a0, {spill}(gp)
    sd   a0, {t0}(t0)
    sd   zero, {gp}(t0)
    ld   a0, {continuation}(gp)
    sd   a0, {pc}(t0)
    ld   t1, {host_sp}(gp)
    mv   sp, t1
    ld   ra, 0(sp)
    ld   s0, 8(sp)
    ld   s1, 16(sp)
    ld   s2, 24(sp)
    ld   s3, 32(sp)
    ld   s4, 40(sp)
    ld   s5, 48(sp)
    ld   s6, 56(sp)
    ld   s7, 64(sp)
    ld   s8, 72(sp)
    ld   s9, 80(sp)
    ld   s10, 88(sp)
    ld   s11, 96(sp)
    ld   tp, 112(sp)
    ld   gp, 104(sp)
    addi sp, sp, 128
    ret
    .size litebox_magnetar_syscall_entry, .-litebox_magnetar_syscall_entry
    .option pop
    ",
    host_sp = const offset_of!(GateBlock, host_sp),
    guest_context = const offset_of!(GateBlock, guest_context),
    continuation = const offset_of!(GateBlock, continuation),
    spill = const offset_of!(GateBlock, tls) + offset_of!(GateTls, spill),
    enosys = const ENOSYS_RESULT.cast_signed(),
    pc = const offset_of!(PtRegs, pc),
    ra = const offset_of!(PtRegs, ra),
    sp = const offset_of!(PtRegs, sp),
    gp = const offset_of!(PtRegs, gp),
    tp = const offset_of!(PtRegs, tp),
    t0 = const offset_of!(PtRegs, t0),
    t1 = const offset_of!(PtRegs, t1),
    t2 = const offset_of!(PtRegs, t2),
    s0 = const offset_of!(PtRegs, s0),
    s1 = const offset_of!(PtRegs, s1),
    a0 = const offset_of!(PtRegs, a0),
    a1 = const offset_of!(PtRegs, a1),
    a2 = const offset_of!(PtRegs, a2),
    a3 = const offset_of!(PtRegs, a3),
    a4 = const offset_of!(PtRegs, a4),
    a5 = const offset_of!(PtRegs, a5),
    a6 = const offset_of!(PtRegs, a6),
    a7 = const offset_of!(PtRegs, a7),
    s2 = const offset_of!(PtRegs, s2),
    s3 = const offset_of!(PtRegs, s3),
    s4 = const offset_of!(PtRegs, s4),
    s5 = const offset_of!(PtRegs, s5),
    s6 = const offset_of!(PtRegs, s6),
    s7 = const offset_of!(PtRegs, s7),
    s8 = const offset_of!(PtRegs, s8),
    s9 = const offset_of!(PtRegs, s9),
    s10 = const offset_of!(PtRegs, s10),
    s11 = const offset_of!(PtRegs, s11),
    t3 = const offset_of!(PtRegs, t3),
    t4 = const offset_of!(PtRegs, t4),
    t5 = const offset_of!(PtRegs, t5),
    t6 = const offset_of!(PtRegs, t6),
    orig_a0 = const offset_of!(PtRegs, orig_a0),
);

// SAFETY: The assembly above defines both symbols:
// `litebox_magnetar_enter_guest` with this signature and the C calling
// convention, and `litebox_magnetar_syscall_entry`, which is only taken by
// address, as gates jump to it rather than call it.
unsafe extern "C" {
    fn litebox_magnetar_enter_guest(ctx: *mut PtRegs, target: usize, block: *mut GateBlock);
    fn litebox_magnetar_syscall_entry();
}

/// The address of the runtime's syscall entry, for [`GateTls::syscall_entry`].
pub(crate) fn syscall_entry() -> usize {
    litebox_magnetar_syscall_entry as *const () as usize
}

/// Runs the guest thread of `shim` from `ctx` until the shim terminates it.
///
/// # Safety
///
/// As for [`MagnetarPlatform::run_thread`].
pub(crate) unsafe fn run_thread(
    platform: &MagnetarPlatform,
    shim: &dyn EnterShim<ExecutionContext = PtRegs>,
    ctx: &mut PtRegs,
) {
    let mut block = Box::new(GateBlock {
        tls: GateTls {
            spill: 0,
            syscall_entry: syscall_entry() as u64,
        },
        host_sp: 0,
        guest_context: core::ptr::null_mut(),
        continuation: 0,
        next_pc: 0,
    });
    let mut operation = shim.init(ctx);
    while operation == ContinueOperation::Resume {
        if platform.take_interrupt() {
            operation = shim.interrupt(ctx);
            continue;
        }
        let continuation = core::mem::take(&mut block.continuation);
        if continuation != 0
            && ctx.pc == block.next_pc - litebox_trampoline::SYSCALL_ENTRY_INSTRUCTION_LEN
        {
            // The shim rewound the syscall to restart it. Its site only jumps
            // to the gate, which would enter the runtime again with the same
            // registers, so enter the syscall here as the entry would.
            block.continuation = continuation;
            ctx.orig_a0 = ctx.a0;
            ctx.a0 = ENOSYS_RESULT;
            ctx.pc = block.next_pc;
            operation = shim.syscall(ctx);
            continue;
        }
        // Only the last gate can restore the guest `t0`; a resume anywhere else
        // clobbers it with `target` (see the module docs).
        let target = if continuation != 0 && ctx.pc == block.next_pc {
            continuation
        } else {
            ctx.pc
        };
        block.tls.spill = ctx.t0 as u64;
        // SAFETY: `ctx` is the guest context the shim resumes, `target`
        // continues it (see the module docs), and the block outlives the call.
        // The guest runs on its own stack and enters the runtime only through
        // gates, whose entry returns here with the callee-saved registers.
        unsafe { litebox_magnetar_enter_guest(ctx, target, &raw mut *block) };
        let next = syscall_return_pc(ctx.pc, |address, output| {
            platform.read_code(address, output)
        });
        if let Some(next) = next {
            ctx.pc = next;
            block.next_pc = next;
        } else {
            // The guest entered the runtime without an `ecall` gate; resume at
            // the continuation, with the guest `t0` lost.
            block.continuation = 0;
        }
        operation = shim.syscall(ctx);
    }
}
