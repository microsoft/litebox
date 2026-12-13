// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Partial implementation of the RV64 Linux signal-frame ABI.
//!
//! RV64 Linux has no `SA_RESTORER`: handlers return through the vDSO. LiteBox exposes no guest
//! vDSO, so it maps its own restorer.

use crate::syscalls::signal::{DeliverFault, SignalState};
use crate::{ShimPlatform, Task, UserPtrMut};
use alloc::vec::Vec;
use core::mem::offset_of;
use litebox::utils::ReinterpretUnsignedExt as _;
use litebox_common_linux::PAGE_SIZE;
use litebox_common_linux::{
    MapFlags, ProtFlags, PtRegs,
    signal::{SigAction, Siginfo, Ucontext, riscv64::Sigcontext},
};
use litebox_trampoline::riscv64::gate;
use zerocopy::{FromBytes, IntoBytes};

/// Linux `rt_sigframe`.
#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
struct SignalFrame {
    siginfo: Siginfo,
    ucontext: Ucontext,
}

/// The integer registers Linux saves in `sc_regs`: the PC, then `x1`-`x31`.
type Registers = [u64; 32];

// `PtRegs` begins with `sc_regs`.
const _: () = assert!(offset_of!(PtRegs, orig_a0) == size_of::<Registers>());

pub(super) fn uctx_addr(ctx: &PtRegs) -> usize {
    ctx.sp.wrapping_add(offset_of!(SignalFrame, ucontext))
}

pub(super) fn sp(ctx: &PtRegs) -> usize {
    ctx.sp
}

pub(super) fn pc(ctx: &PtRegs) -> usize {
    ctx.pc
}

/// Restores the first argument in `ctx`, a syscall's return, to make the syscall again.
pub(super) fn restore_syscall_registers(ctx: &mut PtRegs) {
    ctx.a0 = ctx.orig_a0;
}

/// Sets the number of the syscall `ctx` issues.
pub(super) fn set_syscall_number(ctx: &mut PtRegs, sysno: syscalls::Sysno) {
    ctx.a7 = sysno.id().cast_unsigned() as usize;
}

/// RV64 has no red zone below the stack pointer.
pub(super) const RED_ZONE_SIZE: usize = 0;

/// Returns the most stack `deliver_signal` can use, reported as `AT_MINSIGSTKSZ`.
pub(crate) fn max_signal_frame_size() -> usize {
    // Worst-case alignment in `get_signal_frame`.
    (size_of::<SignalFrame>() + 15).next_multiple_of(16)
}

pub(super) fn get_signal_frame(sp: usize, _action: &SigAction) -> Option<usize> {
    let frame_addr = sp.checked_sub(size_of::<SignalFrame>())?;
    // The RISC-V psABI requires a 16-byte-aligned stack pointer.
    Some(frame_addr & !15)
}

/// `addi a7, zero, NR`, which loads the `rt_sigreturn` syscall number.
const LOAD_RT_SIGRETURN: u32 = {
    let nr = syscalls::Sysno::rt_sigreturn.id().cast_unsigned();
    assert!(
        nr < 1 << 11,
        "the syscall number must fit an `addi` immediate"
    );
    nr << 20 | 17 << 7 | 0x13
};
const ECALL: u32 = 0x0000_0073;
/// `unimp`, which traps.
const UNIMP: u32 = 0xc000_1073;

/// Returns the restorer for loading at `base`: `li a7, NR; ecall`, like the Linux vDSO's, with the
/// `ecall` rewritten to enter LiteBox through a gate. An `unimp` follows the `ecall`, so if
/// `rt_sigreturn` fails and the guest resumes after it, the guest traps.
fn restorer_code(base: u64) -> litebox_trampoline::Result<Vec<u8>> {
    let mut ecall = ECALL.to_le_bytes();
    let mut gates = Vec::new();
    // The `ecall` is the second of three words, and its gate follows them.
    gate::emit(&mut ecall, base + 4, base + 12, &mut gates)?;
    let code = [LOAD_RT_SIGRETURN.to_le_bytes(), ecall, UNIMP.to_le_bytes()];
    Ok([code.as_flattened(), &gates].concat())
}

/// Returns a cached synthetic `rt_sigreturn` guest mapping.
/// The cache is reset on `execve`; guest VM operations can invalidate it.
pub(super) fn sigreturn_trampoline<Platform: ShimPlatform>(
    task: &Task<Platform>,
    _action: &SigAction,
) -> Result<usize, DeliverFault> {
    let mut cached = task.process().sigreturn_trampoline.lock();
    if let Some(addr) = *cached {
        return Ok(addr);
    }

    let page = task
        .do_mmap(
            None,
            PAGE_SIZE,
            ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
            MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS,
            |_| Ok(0),
        )
        .map_err(|_| DeliverFault)?;

    let code = restorer_code(page.as_usize() as u64).map_err(|_| DeliverFault)?;
    page.copy_from_slice::<Platform>(0, &code)
        .ok_or(DeliverFault)?;

    // Drop write before execute; the guest never needs write access.
    task.sys_mprotect_raw(page, PAGE_SIZE, ProtFlags::PROT_READ | ProtFlags::PROT_EXEC)
        .map_err(|_| DeliverFault)?;

    let addr = page.as_usize();
    *cached = Some(addr);
    Ok(addr)
}

impl<Platform: ShimPlatform> SignalState<Platform> {
    pub(super) fn write_signal_frame(
        &self,
        platform: &Platform,
        frame_addr: usize,
        siginfo: &Siginfo,
        action: &SigAction,
        ctx: &mut PtRegs,
        sigreturn_trampoline: usize,
    ) -> Result<(), DeliverFault> {
        let (regs, _) = Registers::read_from_prefix(ctx.as_bytes())
            .expect("`PtRegs` begins with the saved registers");
        let frame = SignalFrame {
            siginfo: siginfo.clone(),
            ucontext: Ucontext {
                flags: 0,
                link: 0, // core::ptr::null_mut(),
                stack: self.altstack.get(),
                sigmask: self.mask_to_save(),
                __unused: [0; _],
                __align_pad: [0; _],
                mcontext: Sigcontext::new(regs, platform.get_guest_vector_state()),
            },
        };

        let frame_ptr = UserPtrMut::from_usize(frame_addr);
        frame_ptr
            .write_at_offset::<Platform>(0, frame)
            .ok_or(DeliverFault)?;

        // Unlike AArch64, RV64 Linux passes the `siginfo` and `ucontext` even without
        // `SA_SIGINFO`.
        ctx.sp = frame_addr;
        ctx.pc = action.sigaction;
        ctx.a0 = usize::try_from(siginfo.signo.reinterpret_as_unsigned())
            .expect("a u32 always fits in a 64-bit usize");
        ctx.a1 = frame_addr.wrapping_add(offset_of!(SignalFrame, siginfo));
        ctx.a2 = frame_addr.wrapping_add(offset_of!(SignalFrame, ucontext));
        ctx.ra = sigreturn_trampoline;
        Ok(())
    }
}

/// Restores `ctx` and the guest FP state from `sigctx`, which `rt_sigreturn` read from the
/// signal frame at `ctx.sp`, returning the restored `a0`. Returns `None` if Linux would refuse
/// `sigctx`; like Linux, the registers and FP state are then still restored. `gp` belongs to
/// LiteBox, so it stays 0, as guest contexts report it.
pub(super) fn restore_sigcontext<Platform: ShimPlatform>(
    platform: &Platform,
    ctx: &mut PtRegs,
    sigctx: &Sigcontext,
) -> Option<usize> {
    ctx.as_mut_bytes()[..size_of::<Registers>()].copy_from_slice(sigctx.regs.as_bytes());
    ctx.gp = 0;
    platform.set_guest_vector_state(&sigctx.fp);
    sigctx.is_restorable().then_some(ctx.a0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use litebox_common_linux::signal::{SigSet, Signal};

    /// A handler is entered with Linux's arguments and `ra` pointing at the restorer, and
    /// `rt_sigreturn` restores the handler's edits to the frame's registers and FP state. If the
    /// frame's extension list holds a record Linux would refuse, `rt_sigreturn` still restores
    /// them, then forces `SIGSEGV`.
    #[test]
    fn signal_frames_round_trip() {
        use crate::syscalls::tests::{TestPlatform, init_platform};
        use litebox::arch::riscv64::fp::FpState;
        use litebox::platform::{GuestVectorStateProvider as _, ThreadProvider as _};
        use zerocopy::FromZeros as _;

        let task = init_platform();
        let platform = task.global.platform;
        TestPlatform::run_test_thread(|| {
            let act = SigAction {
                sigaction: 0x1000,
                ..SigAction::new_zeroed()
            };
            task.sys_rt_sigaction(
                Signal::SIGUSR1,
                Some(crate::UserPtr::from_ptr(&raw const act)),
                None,
                size_of::<SigSet>(),
            )
            .unwrap();
            let fp = FpState::new(core::array::from_fn(|index| index as u64), 0x1f);

            for corrupt in [false, true] {
                platform.set_guest_vector_state(&fp);
                task.send_signal(
                    Signal::SIGUSR1,
                    crate::syscalls::signal::siginfo_kill(Signal::SIGUSR1),
                );
                let mut stack = alloc::vec![0u8; PAGE_SIZE];
                let stack_top = stack.as_mut_ptr() as usize + stack.len();
                let mut ctx = PtRegs {
                    pc: 0x2000,
                    sp: stack_top,
                    a0: 7,
                    ..PtRegs::default()
                };
                task.process_signals(&mut ctx, None);
                assert_eq!(ctx.pc, act.sigaction, "the handler must be entered");
                assert_eq!(ctx.sp % 16, 0);
                assert!(ctx.sp < stack_top);
                assert_eq!(
                    ctx.a0,
                    Signal::SIGUSR1.as_i32().reinterpret_as_unsigned() as usize
                );
                assert_eq!(ctx.a1, ctx.sp + offset_of!(SignalFrame, siginfo));
                assert_eq!(ctx.a2, uctx_addr(&ctx));
                assert_eq!(Some(ctx.ra), *task.process().sigreturn_trampoline.lock());

                // SAFETY: `ctx.a2` addresses the frame's ucontext in `stack`.
                let mcontext = unsafe { &mut (*(ctx.a2 as *mut Ucontext)).mcontext };
                assert_eq!(mcontext.fp, fp);
                mcontext.regs[0] = 0x3000;
                mcontext.regs[3] = 0x6770;
                let mut expected_fp = fp;
                expected_fp.f[1] = u64::MAX;
                mcontext.fp = expected_fp;
                if corrupt {
                    // The first extension header, at the end of the context, now has a nonzero
                    // magic.
                    let bytes = mcontext.as_mut_bytes();
                    let first_record = bytes.len() - 8;
                    bytes[first_record] = 1;
                }

                platform.set_guest_vector_state(&FpState::default());
                let result = task.sys_rt_sigreturn(&mut ctx);
                assert_eq!(ctx.pc, 0x3000);
                assert_eq!(ctx.sp, stack_top);
                assert_eq!(ctx.gp, 0);
                assert_eq!(platform.get_guest_vector_state(), expected_fp);
                let segv = task
                    .signals
                    .pending
                    .borrow()
                    .lock()
                    .pending
                    .contains(Signal::SIGSEGV);
                assert_eq!(segv, corrupt);
                if !corrupt {
                    assert_eq!(result, 7);
                }
            }
        });
    }
}
