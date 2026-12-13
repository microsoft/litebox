// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! RV64 Linux gate ABI shared by the rewriter and platform runtimes.
//!
//! `gp` belongs to the runtime: during guest execution physical `gp` points to
//! a runtime-owned per-thread block that starts with [`GateTls`], while
//! physical `tp` belongs to the guest. Rewritten guests never use `gp`. The
//! rewriter replaces with a NOP of the same size each instruction that writes
//! `gp` and is an integer computation, `lui`, `auipc`, `fmv.x.{w,d}` or
//! `fclass.{s,d}`, such as the `auipc` and `addi` of the startup code's
//! `lla gp, __global_pointer$`. Hints and integer computations into x0 have
//! no architectural effect, so they stay native whatever registers they name.
//! The rewriter refuses any other use of `gp`. Linker gp relaxation turns
//! global accesses into uses of `gp`, so guests must be linked without it:
//! GNU ld relaxes gp unless given `--no-relax-gp` or `--no-relax`, and LLD
//! only with `--relax-gp`.
//!
//! The rewriter also replaces every `ecall` with a `jal x0` to a gate that
//! [`gate::emit`] appends to the trampoline. A gate borrows `t0`, which it
//! saves in [`GateTls::spill`] first and reloads last. `SPILL` and `ENTRY` are
//! the offsets of the [`GateTls`] fields:
//!
//! ```text
//! sd   t0, SPILL(gp)
//! ld   t0, ENTRY(gp)
//! jalr t0, 0(t0)
//! ld   t0, SPILL(gp)
//! jal  x0, next        next = site + 4
//! ```
//!
//! The `jalr` enters the runtime with `t0` holding the continuation, the
//! address of the reload. A runtime either returns there, with `t0` equal to
//! the continuation and the guest `t0` in [`GateTls::spill`], or resumes the
//! guest from a full register context.
//!
//! [`recovery`] maps a context interrupted inside a gate, or while a gate
//! enters the runtime, back to an architectural guest context, without
//! allocating, using caller-supplied fallible reads.

pub mod gate;
pub mod recovery;

/// Shared layout for emitted code and the Linux userland entry assembly.
#[derive(Default)]
#[repr(C)]
pub struct GateTls {
    /// Original value of `t0` while a gate is active.
    /// A runtime must finish or canonicalize a gate before reentering guest code.
    pub spill: u64,
    /// Assembly entry address, not a C function. On entry t0 is the return
    /// continuation and the guest t0 is in `spill`; all other registers,
    /// including ra, sp, tp, a0..a5 and a7, are unchanged.
    pub syscall_entry: u64,
}
