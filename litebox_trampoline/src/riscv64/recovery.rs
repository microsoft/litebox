// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Host-independent recovery of interrupted RV64 gates.
//!
//! Platforms keep their OS context types and supply the integer registers in
//! Linux `sc_regs` order: index 0 is the pc and index `i` is `x<i>`. Recovery
//! never touches index 3, physical gp, which is the runtime's.
//!
//! Apart from `t0`, saved in `spill`, a gate changes guest-visible state only
//! by its `jalr` into the runtime, which returns to the reload only after
//! completing the syscall. So a context interrupted before the reload
//! restarts the `ecall`, and one at or after the reload completes it:
//!
//! | Interrupted at     | `t0`      | pc         |
//! | ------------------ | --------- | ---------- |
//! | `sd t0, SPILL(gp)` | unchanged | `next - 4` |
//! | `ld t0, ENTRY(gp)` | `spill`   | `next - 4` |
//! | `jalr t0, 0(t0)`   | `spill`   | `next - 4` |
//! | `ld t0, SPILL(gp)` | `spill`   | `next`     |
//! | `jal x0, next`     | unchanged | `next`     |
//!
//! A fault of a gate's own [`GateTls`](super::GateTls) access is not mapped
//! this way; [`canonicalize`] reports it instead.
//!
//! The `ecall` site is always the four bytes before `next`, so recovery reads
//! only the gate, which is in the readable trampoline; guest code may be
//! execute-only. [`canonicalize_syscall_entry`] handles a context interrupted
//! when entering the runtime, before the syscall.
//!
//! Gates are recognized by their exact form, which opens with a store based
//! on gp. Guest code never contains one, as the rewriter admits no guest load
//! or store based on gp.

use super::gate;

const T0: usize = 5;

/// Recovery outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateSignalResult {
    /// The pc is not inside a gate; the registers are unchanged.
    NotGate,
    /// The registers now hold the architectural guest context.
    Canonicalized,
    /// A gate's own access to the runtime's [`GateTls`](super::GateTls)
    /// faulted, so physical gp does not point at it. The registers are
    /// unchanged.
    InvalidRuntimeState,
}

/// How the signal being handled relates to the interrupted instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateInterruption {
    /// A memory fault raised by the interrupted instruction's own data
    /// access, which inside a gate is an access to the runtime's
    /// [`GateTls`](super::GateTls).
    Synchronous,
    /// Any other signal, even a trap raised by the interrupted instruction,
    /// such as an illegal instruction or a breakpoint.
    Asynchronous,
}

/// The position of a pc in a gate, and the pc the gate's return `jal` jumps
/// to.
struct Located {
    index: usize,
    next: usize,
}

/// Finds the gate containing `pc`.
fn locate(pc: usize, read: &mut impl FnMut(usize, &mut [u8]) -> bool) -> Option<Located> {
    if !pc.is_multiple_of(4) {
        return None;
    }
    // Try `pc` as each word of a gate in turn, from the first. Only a gate's
    // first word is `sd t0, SPILL(gp)`, so a try with too small an index
    // fails after reading one word of the gate, and no read goes past the
    // gate's end, after which memory may be unmapped.
    (0..gate::WORDS).find_map(|index| {
        let start = pc.checked_sub(index * 4)?;
        let next = gate::decode(start, |addr| {
            let mut bytes = [0; 4];
            read(addr, &mut bytes).then(|| u32::from_le_bytes(bytes))
        })?;
        Some(Located { index, next })
    })
}

/// Maps a context interrupted inside a gate to the guest context it stands
/// for, given the interrupted thread's [`GateTls::spill`](super::GateTls::spill).
/// A [`GateInterruption::Synchronous`] fault of a gate's own [`GateTls`]
/// access is [`GateSignalResult::InvalidRuntimeState`]; every other
/// interruption is canonicalized the same way, whether synchronous or not.
///
/// `read(addr, buf)` must fill `buf` from guest memory at `addr`, returning
/// false instead of faulting. Recovery does not allocate. Platform-specific
/// bookkeeping such as Linux `orig_a0` is not handled here.
///
/// [`GateTls`]: super::GateTls
pub fn canonicalize(
    regs: &mut [usize; 32],
    spill: usize,
    interruption: GateInterruption,
    mut read: impl FnMut(usize, &mut [u8]) -> bool,
) -> GateSignalResult {
    let Some(Located { index, next }) = locate(regs[0], &mut read) else {
        return GateSignalResult::NotGate;
    };
    if interruption == GateInterruption::Synchronous && gate::accesses_gate_tls(index) {
        return GateSignalResult::InvalidRuntimeState;
    }
    if (1..=gate::RELOAD).contains(&index) {
        regs[T0] = spill;
    }
    regs[0] = if index < gate::RELOAD {
        next.wrapping_sub(4)
    } else {
        next
    };
    GateSignalResult::Canonicalized
}

/// Maps a context interrupted at the runtime's syscall entry, before the
/// entry has saved or changed anything, to the guest context it stands for,
/// given the interrupted thread's [`GateTls::spill`](super::GateTls::spill).
///
/// The gate's `jalr` has run, so `t0` holds the continuation and `spill` the
/// guest `t0`. The syscall has not run, so the context restarts the `ecall`.
/// If the continuation is not a gate's reload, the guest entered the runtime
/// itself; the context then resumes at the continuation, as the runtime does
/// after such a syscall.
pub fn canonicalize_syscall_entry(
    regs: &mut [usize; 32],
    spill: usize,
    mut read: impl FnMut(usize, &mut [u8]) -> bool,
) {
    let continuation = regs[T0];
    regs[T0] = spill;
    regs[0] = syscall_return_pc(continuation, &mut read)
        .map_or(continuation, |next| next.wrapping_sub(4));
}

/// Returns the pc after the `ecall` site of the gate whose runtime entry
/// linked `continuation`, or `None` if `continuation` is not a gate's reload.
/// Reads only the gate: the site is the four bytes before the result.
pub fn syscall_return_pc(
    continuation: usize,
    mut read: impl FnMut(usize, &mut [u8]) -> bool,
) -> Option<usize> {
    let gate = locate(continuation, &mut read)?;
    (gate.index == gate::RELOAD).then_some(gate.next)
}

#[cfg(test)]
mod tests {
    use super::super::gate::{RD, RS1, RS2, emit, jal_x0_offset, reg};
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::vec::Vec;

    const CODE: usize = 0x1_0000;
    const BASE: usize = 0x1_0100;
    const BLOCK: usize = 0x2_0000;
    const ENTRY: usize = 0x3_0000;
    const SPILL: usize = BLOCK;
    const GATE_BYTES: usize = 4 * gate::WORDS;

    const A0: usize = 10;
    const A7: usize = 17;
    const ECALL: u32 = 0x73;

    #[derive(Clone, PartialEq, Eq, Debug)]
    struct Machine {
        pc: usize,
        x: [usize; 32],
        mem: BTreeMap<usize, u8>,
        /// Whether the guest code, below the trampoline, is execute-only.
        execute_only: bool,
    }

    impl Machine {
        /// Reads memory as a load, or recovery, does.
        fn read(&self, addr: usize, buf: &mut [u8]) -> bool {
            let hidden = |a: &usize| self.execute_only && (CODE..BASE).contains(a);
            !(addr..addr + buf.len()).any(|a| hidden(&a)) && self.fetch(addr, buf)
        }

        /// Reads memory as instruction fetch does.
        fn fetch(&self, addr: usize, buf: &mut [u8]) -> bool {
            for (i, byte) in buf.iter_mut().enumerate() {
                let Some(&value) = self.mem.get(&(addr + i)) else {
                    return false;
                };
                *byte = value;
            }
            true
        }

        fn load(&self, addr: usize) -> usize {
            let mut bytes = [0; 8];
            assert!(self.read(addr, &mut bytes), "load from {addr:#x}");
            usize::from_le_bytes(bytes)
        }

        fn store(&mut self, addr: usize, value: usize) {
            for (i, byte) in value.to_le_bytes().into_iter().enumerate() {
                *self
                    .mem
                    .get_mut(&(addr + i))
                    .expect("store to mapped memory") = byte;
            }
        }

        fn map(&mut self, addr: usize, bytes: &[u8]) {
            for (i, &byte) in bytes.iter().enumerate() {
                self.mem.insert(addr + i, byte);
            }
        }

        /// Executes the instruction at `pc`, or at the runtime's syscall
        /// entry, runs the syscall on the guest context and returns to the
        /// continuation in t0. Supports the instructions gates use; `ecall` is
        /// the fake syscall `a0 ^= a7`.
        fn step(&mut self) {
            if self.pc == ENTRY {
                self.x[A0] ^= self.x[A7];
                self.pc = self.x[T0];
                return;
            }
            let mut word = [0; 4];
            assert!(self.fetch(self.pc, &mut word));
            let word = u32::from_le_bytes(word);
            let rs1 = self.x[reg(word, RS1) as usize];
            let rs2 = self.x[reg(word, RS2) as usize];
            let i_imm = ((word.cast_signed() >> 20) as isize).cast_unsigned();
            let s_imm = (((word.cast_signed() >> 25) << 5) as isize).cast_unsigned()
                | reg(word, RD) as usize;
            let mut next = self.pc + 4;
            let value = match word & 0x7f {
                0x03 if word >> 12 & 7 == 3 => Some(self.load(rs1.wrapping_add(i_imm))),
                0x23 if word >> 12 & 7 == 3 => {
                    self.store(rs1.wrapping_add(s_imm), rs2);
                    None
                }
                0x6f => {
                    let offset = jal_x0_offset(word & !0xf80).unwrap();
                    next = self.pc.wrapping_add_signed(offset as isize);
                    Some(self.pc + 4)
                }
                0x67 if word & 0x7000 == 0 => {
                    next = rs1.wrapping_add(i_imm) & !1;
                    Some(self.pc + 4)
                }
                0x73 if word == ECALL => {
                    self.x[A0] ^= self.x[A7];
                    None
                }
                _ => panic!("unsupported instruction {word:#010x}"),
            };
            if let Some(value) = value
                && reg(word, RD) != 0
            {
                self.x[reg(word, RD) as usize] = value;
            }
            self.pc = next;
        }

        /// The guest context the physical state stands for when outside a gate.
        fn guest(&self) -> Self {
            let mut guest = self.clone();
            for addr in BLOCK..BLOCK + size_of::<super::super::GateTls>() {
                guest.mem.remove(&addr);
            }
            guest
        }

        /// Applies `recover` to the integer registers in `sc_regs` order.
        fn recover<R>(&self, recover: impl FnOnce(&mut [usize; 32]) -> R) -> (R, Self) {
            let mut regs = self.x;
            regs[0] = self.pc;
            let result = recover(&mut regs);
            let mut canonical = self.clone();
            canonical.pc = regs[0];
            canonical.x[1..].copy_from_slice(&regs[1..]);
            (result, canonical)
        }

        fn canonicalize(&self, interruption: GateInterruption) -> (GateSignalResult, Self) {
            self.recover(|regs| {
                canonicalize(regs, self.load(SPILL), interruption, |a, b| self.read(a, b))
            })
        }
    }

    /// Rewrites `sites` consecutive `ecall`s at [`CODE`] with their gates in
    /// one trampoline at [`BASE`], as the rewriter does. Returns the machine
    /// and each site and gate.
    fn rewrite(sites: usize) -> (Machine, Vec<(usize, usize)>) {
        let mut code = Vec::new();
        let mut gates = Vec::new();
        let mut rewritten = Vec::new();
        for _ in 0..sites {
            let pc = CODE + code.len();
            let gate = BASE + gates.len();
            let mut site = ECALL.to_le_bytes();
            emit(&mut site, pc as u64, BASE as u64, &mut gates).unwrap();
            code.extend_from_slice(&site);
            rewritten.push((pc, gate));
        }
        let mut m = Machine {
            pc: 0,
            x: core::array::from_fn(|i| if i == 0 { 0 } else { 0x0100_0000 + i * 0x1111 }),
            mem: BTreeMap::new(),
            execute_only: false,
        };
        m.map(CODE, &code);
        m.map(BASE, &gates);
        m.map(BLOCK, &[0; size_of::<super::super::GateTls>()]);
        m.x[3] = BLOCK;
        m.store(BLOCK + 8, ENTRY);
        (m, rewritten)
    }

    /// The guest context after resuming the context that `canonical` stands
    /// for, with the original `ecall` at the site, or else with the gate,
    /// until `next`.
    fn resume(site: usize, next: usize, canonical: &Machine) -> Machine {
        let mut m = canonical.clone();
        if m.pc == site {
            m.x[A0] ^= m.x[A7];
            m.pc = next;
        }
        while m.pc != next {
            m.step();
        }
        m.guest()
    }

    /// Runs each rewritten site, checking the canonical context at every gate
    /// instruction and at the runtime's syscall entry: resuming it must reach
    /// the same guest context as running the gate to completion. Recovery
    /// must not depend on reading the guest code, which may be execute-only.
    #[test]
    fn canonicalization_at_every_gate_instruction_resumes_equivalently() {
        let (machine, rewritten) = rewrite(2);
        for execute_only in [false, true] {
            for &(site, gate) in &rewritten {
                let name = (site, execute_only);
                let next = site + 4;
                let mut m = machine.clone();
                m.execute_only = execute_only;
                m.pc = site;
                let expected = resume(site, next, &m);
                let mut visited = 0;
                while m.pc != next {
                    if m.pc == ENTRY {
                        let return_pc = syscall_return_pc(m.x[T0], |a, b| m.read(a, b));
                        assert_eq!(return_pc, Some(next), "{name:?}");
                        let ((), entered) = m.recover(|regs| {
                            canonicalize_syscall_entry(regs, m.load(SPILL), |a, b| m.read(a, b));
                        });
                        assert_eq!(entered.pc, site, "{name:?}");
                        assert_eq!(resume(site, next, &entered), expected, "{name:?}");
                    } else if m.pc >= BASE {
                        assert_eq!(m.pc, gate + 4 * visited, "{name:?}");
                        visited += 1;
                        let (result, canonical) = m.canonicalize(GateInterruption::Asynchronous);
                        assert_eq!(result, GateSignalResult::Canonicalized, "{name:?}");
                        assert!([site, next].contains(&canonical.pc), "{name:?}");
                        assert_eq!(
                            resume(site, next, &canonical),
                            expected,
                            "{name:?} interrupted at {:#x}",
                            m.pc
                        );

                        let mut word = [0; 4];
                        assert!(m.read(m.pc, &mut word));
                        let word = u32::from_le_bytes(word);
                        let tls = matches!(word & 0x7f, 0x03 | 0x23) && reg(word, RS1) == 3;
                        let (result, synchronous) = m.canonicalize(GateInterruption::Synchronous);
                        if tls {
                            assert_eq!(result, GateSignalResult::InvalidRuntimeState);
                            assert_eq!(synchronous, m, "{name:?}");
                        } else {
                            assert_eq!(synchronous, canonical, "{name:?}");
                        }
                    } else {
                        assert_eq!(m.pc, site, "{name:?}");
                        let (result, _) = m.canonicalize(GateInterruption::Asynchronous);
                        assert_eq!(result, GateSignalResult::NotGate, "{name:?}");
                    }
                    m.step();
                }
                assert_eq!(m.guest(), expected, "{name:?}");
                assert_eq!(visited, gate::WORDS, "{name:?}");
            }
        }
    }

    #[test]
    fn a_syscall_entry_without_a_gate_continuation_resumes_there() {
        let (mut m, rewritten) = rewrite(1);
        // The gate's `jalr`, not its reload.
        let continuation = rewritten[0].1 + 8;
        m.pc = ENTRY;
        m.x[T0] = continuation;
        m.store(SPILL, 0x7470);
        let ((), entered) = m.recover(|regs| {
            canonicalize_syscall_entry(regs, m.load(SPILL), |a, b| m.read(a, b));
        });
        assert_eq!((entered.pc, entered.x[T0]), (continuation, 0x7470));
    }

    /// The gate ends its trampoline here, and reading past it would fault.
    #[test]
    fn a_final_gate_is_recovered_without_reading_past_it() {
        let (m, rewritten) = rewrite(1);
        let [(site, gate)] = rewritten[..] else {
            unreachable!()
        };
        let end = gate + GATE_BYTES;
        let mut past_end = false;
        let mut read = |addr: usize, buf: &mut [u8]| {
            past_end |= addr + buf.len() > end;
            m.read(addr, buf)
        };
        for index in 0..gate::WORDS {
            let mut regs = m.x;
            regs[0] = gate + index * 4;
            let result = canonicalize(
                &mut regs,
                m.load(SPILL),
                GateInterruption::Asynchronous,
                &mut read,
            );
            assert_eq!(result, GateSignalResult::Canonicalized);
            let pc = if index < gate::RELOAD { site } else { site + 4 };
            assert_eq!(regs[0], pc, "at {index}");
        }
        assert_eq!(
            syscall_return_pc(gate + gate::RELOAD * 4, &mut read),
            Some(site + 4)
        );
        assert!(!past_end);
    }

    #[test]
    fn a_misaligned_gate_is_refused_before_changing_anything() {
        let mut site = ECALL.to_le_bytes();
        let mut gates = Vec::from([0; 2]);
        let result = emit(&mut site, CODE as u64, BASE as u64, &mut gates);
        assert!(result.is_err() && gates == [0; 2] && site == ECALL.to_le_bytes());
    }

    #[test]
    fn only_an_ecall_continuation_has_a_syscall_return_pc() {
        let (m, rewritten) = rewrite(2);
        let read = |a: usize, b: &mut [u8]| m.read(a, b);
        for pc in (BASE..BASE + 2 * GATE_BYTES).step_by(4) {
            let expected = rewritten
                .iter()
                .find(|&&(_, gate)| pc == gate + gate::RELOAD * 4)
                .map(|&(site, _)| site + 4);
            assert_eq!(syscall_return_pc(pc, read), expected, "{pc:#x}");
        }
    }
}
