// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The RV64 `ecall` gate: emission for the rewriter and decoding for
//! [`recovery`](super::recovery). See the [module docs](super) for its form.

use super::GateTls;
use crate::{Error, Result};
use alloc::{format, vec::Vec};
use core::mem::offset_of;

/// Register number of `gp` (x3).
pub const GP: u32 = 3;
const T0: u32 = 5;
/// Bit position of an instruction's `rd` field.
pub const RD: u32 = 7;
/// Bit position of an instruction's `rs1` field.
pub const RS1: u32 = 15;
/// Bit position of an instruction's `rs2` field.
pub const RS2: u32 = 20;

const fn tls_offset(offset: usize) -> u32 {
    assert!(offset < 2048);
    #[allow(
        clippy::cast_possible_truncation,
        reason = "checked signed 12-bit offset"
    )]
    {
        offset as u32
    }
}
const SPILL: u32 = tls_offset(offset_of!(GateTls, spill));
const ENTRY: u32 = tls_offset(offset_of!(GateTls, syscall_entry));

/// Returns the 5-bit register field of `insn` at bit `shift`.
pub const fn reg(insn: u32, shift: u32) -> u32 {
    (insn >> shift) & 31
}

const fn ld(rd: u32, offset: u32) -> u32 {
    offset << 20 | GP << RS1 | 3 << 12 | rd << RD | 0x03
}

const fn sd(rs: u32, offset: u32) -> u32 {
    (offset >> 5) << 25 | rs << RS2 | GP << RS1 | 3 << 12 | (offset & 31) << RD | 0x23
}

/// The gate's words before its return `jal`. The `jalr` links `t0` to the
/// reload, preserving the guest's `ra`.
const BODY: [u32; 4] = [
    sd(T0, SPILL),
    ld(T0, ENTRY),
    T0 << RS1 | T0 << RD | 0x67,
    ld(T0, SPILL),
];
/// Word index of the reload, `ld t0, SPILL(gp)`.
pub(super) const RELOAD: usize = 3;
/// Number of words in a gate, including its return `jal`.
pub(super) const WORDS: usize = BODY.len() + 1;

/// Whether the gate's word at `index` accesses the runtime's [`GateTls`].
pub(super) const fn accesses_gate_tls(index: usize) -> bool {
    matches!(index, 0 | 1 | RELOAD)
}

fn checked_add(base: u64, addend: u64, context: &str) -> Result<u64> {
    base.checked_add(addend)
        .ok_or_else(|| Error::AddressOverflow(format!("{context} address overflow")))
}

fn jal(pc: u64, target: u64) -> Result<u32> {
    let delta = i128::from(target) - i128::from(pc);
    if delta & 1 != 0 || !(-(1 << 20)..1 << 20).contains(&delta) {
        return Err(Error::UnsupportedExecutable(format!(
            "RV64 at {pc:#x}: trampoline branch out of range"
        )));
    }
    let d = i32::try_from(delta).unwrap().cast_unsigned();
    Ok(((d >> 20) & 1) << 31 | (d & 0x7fe) << 20 | (d & 0x800) << 9 | d & 0xff000 | 0x6f)
}

/// The displacement of a `jal x0`, or `None` for any other instruction.
pub(super) const fn jal_x0_offset(word: u32) -> Option<i32> {
    if word & 0xfff != 0x6f {
        return None;
    }
    let imm = ((word >> 31) & 1) << 20
        | ((word >> 21) & 0x3ff) << 1
        | ((word >> 20) & 1) << 11
        | word & 0xff000;
    // Sign-extend the 21-bit immediate.
    Some((imm << 11).cast_signed() >> 11)
}

/// Appends a gate to `gates`, which will be loaded at `base`, and overwrites
/// `site`, the `ecall` at `pc`, with a jump to it.
///
/// # Errors
/// Fails without changing anything if the gate would not be 4-byte aligned
/// (recovery requires it), if a jump is out of range or if an address
/// overflows.
pub fn emit(site: &mut [u8; 4], pc: u64, base: u64, gates: &mut Vec<u8>) -> Result<()> {
    let start = checked_add(base, gates.len() as u64, "RV64 gate")?;
    if !start.is_multiple_of(4) {
        return Err(Error::TrampolinePatchFailure(format!(
            "RV64 gate at {start:#x} is not 4-byte aligned"
        )));
    }
    let next = checked_add(pc, 4, "RV64 resume PC")?;
    let jump = checked_add(start, 4 * BODY.len() as u64, "RV64 return jump")?;
    let back = jal(jump, next)?;
    *site = jal(pc, start)?.to_le_bytes();
    for word in BODY.into_iter().chain([back]) {
        gates.extend_from_slice(&word.to_le_bytes());
    }
    Ok(())
}

/// Recognizes a gate at `start`, returning the pc its return `jal` jumps to,
/// or `None` if the words there are not a gate or cannot be read.
/// `read(addr)` fetches the word at `addr`, or returns `None` if it cannot.
/// Reading stops at the first word that differs from the gate, so it never
/// reads more words than a gate has.
pub(super) fn decode(start: usize, mut read: impl FnMut(usize) -> Option<u32>) -> Option<usize> {
    let mut addr = start;
    for word in BODY {
        if read(addr)? != word {
            return None;
        }
        addr = addr.checked_add(4)?;
    }
    let offset = jal_x0_offset(read(addr)?)?;
    Some(addr.wrapping_add_signed(offset as isize))
}
