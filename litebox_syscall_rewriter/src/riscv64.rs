// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Ahead-of-time RV64 Linux rewriting for ELF executables, PIEs, shared
//! objects and the dynamic linker. It decodes the integer register operands
//! of RV64GC exactly, as well as of extensions such as Zba and Zbb that share
//! its integer opcodes and operand layouts. Rather than leave a native syscall
//! or a physical-gp access behind, it refuses any other instruction, a jump
//! into the middle of an instruction and a site that cannot reach its gate.
//! It also refuses a gp gate inside a constrained LR/SC loop, since the gate's
//! stores and jumps would break the loop's guarantee that it eventually
//! succeeds. An ecall gate is allowed there, as the ecall already broke that
//! guarantee: the ISA excludes it from such loops, and Linux clears the
//! reservation whenever it returns from a trap.
//!
//! # Finding code
//!
//! With compressed instructions, where instructions start is only known from
//! where code starts, so the rewriter decodes only bytes it knows to be code:
//!
//! 1. If the file's executable sections have RISC-V ELF mapping symbols, the
//!    ranges they mark as code, skipping `$d` data such as literal pools,
//!    along with any executable bytes before a section's first mapping symbol,
//!    which binutils takes as code too, such as the PLT entries the linker
//!    adds without one. Mapping symbols elsewhere, even absolute ones, count
//!    for nothing.
//! 2. Otherwise, as in a stripped distro file, the functions that `.eh_frame`
//!    describes, from the start of each FDE to its end.
//! 3. Then, still without mapping symbols, the code that control flow reaches
//!    from addresses certain to hold code:
//!    - the entry point and `.dynsym` functions;
//!    - the IFUNC resolvers that `R_RISCV_IRELATIVE` relocations name;
//!    - `DT_INIT`, `DT_FINI`, and the entries of the init, fini and preinit
//!      arrays, which section types or dynamic tags locate, as relocations
//!      fill them or, in an `ET_EXEC` file, as the file holds them;
//!    - the targets of direct jumps and branches, and of `auipc` and `jalr`
//!      pairs, in any code found.
//!
//!    Each run of instructions follows the fall-through path, into the next
//!    executable section as the same instruction stream if one starts where its
//!    own ends, and ends at a jump that does not link, such as a return, at a
//!    trap, where other code starts, or at the end of executable code.
//!
//! The targets of other relocations are never taken as code: libcrypto, for
//! one, keeps the SHA-2 and SM3 constants in `.text` right after a return,
//! referenced through GOT entries, and some of their words decode as ecalls or
//! gp accesses that patching would corrupt. A run that meets an encoding the
//! rewriter does not know, or overlaps other code, is refused rather than cut
//! short: either it uses an unknown extension, or the run has strayed into
//! data, and its earlier instructions may then be data that patching would
//! corrupt.
//!
//! Bytes that no tier reaches stay untouched. A stripped file's code that has
//! no unwind information and is reached only through jumps via a register,
//! other than `auipc` and `jalr` pairs, such as calls through function
//! pointers, is not yet supported: its sites stay native, as they do in
//! hand-written libcrypto code. The second tier takes every byte of an FDE's range as
//! code, decoded in one sweep from its start, so data embedded in such a
//! function, such as an inline-assembly `.word`, is misread as instructions,
//! and may be patched or desynchronize the decoding of the code after it.
//! That tier rewrites no code outside FDE ranges; only the third tier may
//! reach it.
//!
//! # Jump targets
//!
//! A widened site moves a compressed neighbor into its gate, which breaks a
//! jump to the site or the neighbor. So the rewriter never widens across an
//! address that code may jump to: a symbol, the entry point, an FDE start, an
//! IFUNC resolver, an init or fini entry, a direct or `auipc`-pair jump target,
//! an address that any other dynamic relocation names, an address computed from
//! an `auipc` or `lui`, or a landing pad that the LSDA of a C++ function names.
//! It never widens anywhere in a function whose landing pads it cannot read,
//! nor anywhere at all if an LSDA gives its own landing-pad base, as LLVM does
//! for a function split into fragments, since its pads may then lie outside the
//! function. Jump tables of PC-relative offsets and addresses that non-PIE data
//! holds without a relocation are not yet tracked, nor is a computed address
//! along control flow: register values are followed down the instruction
//! stream, not merged where branches join, so an address computed only on a
//! path that jumps past later code is missed.
//!
//! A target inside a 32-bit instruction is refused if code certainly jumps
//! there. Other relocations' addresses, computed addresses, landing pads and,
//! in an `ET_DYN` file, absolute symbols and symbol-index-0 addends, which
//! glibc and musl relocate differently, only stop widening.
//!
//! # Trampoline placement
//!
//! A site becomes a `jal` to its gate, which returns with another, so each site
//! must lie within ±1 MiB of its gate. A compressed site becomes a `c.j` if its
//! gate is within ±2 KiB, and is otherwise widened over a compressed neighbor
//! into a `jal`'s word; one with no neighbor to widen it over reaches only a
//! gate within `c.j` reach. An `ET_DYN` file gets a single trampoline right
//! below its lowest `PT_LOAD` page if every site reaches it there, else past
//! its end, as a non-PIE `ET_EXEC` file always does (see
//! [`litebox_trampoline::TrampolineHeader64`]). Failing both, as for a libc
//! whose sites span more than 1 MiB, it gets both trampolines, described by a
//! [`litebox_trampoline::TRAMPOLINE_PAIR_MAGIC`] footer: each site's gate goes
//! below the image if the site reaches it there, and past the end otherwise.
//! The lower trampoline's size, which decides where it starts, follows from its
//! gates, which may in turn depend on where it starts, so the rewriter tries
//! ever larger lower trampolines until its gates fit. A site out of reach of
//! both trampolines is not yet supported, nor is a non-PIE file with a site too
//! far from its end, such as one with a large `.bss`.
//!
//! # Operands
//!
//! Only integer register fields can name gp; `f3` is not gp. Single- and
//! double-precision floating-point arithmetic, such as fused multiply-add,
//! sign injection or conversion between FP formats, has no integer operands
//! and stays native whatever its other fields hold. So do the vector (V) and
//! vector crypto (Zvk*) instructions, fences, including `pause`, and the
//! Zicbom and Zicboz cache-block operations, except that the rewriter refuses
//! one with gp as a scalar operand: a base address, stride, scalar source or
//! destination, or vector length. Hints that use a register field to choose
//! the hint, such as `add x0, x0, rs2`, stay native, though a widened site may
//! move one. Moving a cache-locality hint away from the access it applies to
//! may make it ineffective, as it already is on hardware that ignores the
//! hint.

use super::{Error, Result, TextSectionInfo, append_trampoline_footer, checked_add_u64};
use crate::eh_frame::{self, Fde};
use alloc::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    format,
    string::{String, ToString},
    vec::Vec,
};
use core::ops::Range;
use litebox_trampoline::riscv64::gate::{self, GP, GateKind, Neighbor, RD, RS1, RS2, reg};
use litebox_trampoline::{TRAMPOLINE_FILE_ALIGNMENT, TRAMPOLINE_PAIR_MAGIC, TrampolineHeader64};
use object::read::elf::{
    FileHeader as _, ProgramHeader as _, Rela as _, SectionHeader as _, Sym as _,
};
use object::{Object, ObjectSection, ObjectSymbol};
use zerocopy::IntoBytes as _;

fn unsupported(pc: u64, reason: &str) -> Error {
    Error::UnsupportedExecutable(format!("RV64 at {pc:#x}: {reason}"))
}

enum Site {
    Native,
    Gate(GateKind),
}

fn operands(word: u32, fields: &'static [u32]) -> Site {
    if fields.iter().any(|&field| reg(word, field) == GP) {
        Site::Gate(GateKind::Gp { word, fields })
    } else {
        Site::Native
    }
}

/// An instruction the rewriter never relocates: no compiler emits one with a
/// gp operand, and relocating one that writes gp would not be restart-safe
/// (see [`GateKind::Gp`]).
fn native_without_gp(word: u32, fields: &[u32], pc: u64, what: &str) -> Result<Site> {
    if fields.iter().any(|&field| reg(word, field) == GP) {
        return Err(unsupported(pc, &format!("{what} using gp")));
    }
    Ok(Site::Native)
}

/// `funct5` of `lr`, which loads and acquires a reservation.
const LR: u32 = 0x02;
/// `funct5` of `sc`.
const SC: u32 = 0x03;
/// The stack pointer, the base of compressed stack accesses.
const SP: u32 = 2;

/// Whether the AMO `word` is an RV64A instruction.
const fn is_rv64a(word: u32) -> bool {
    matches!(word >> 12 & 7, 2 | 3)
        && match word >> 27 {
            LR => reg(word, RS2) == 0,
            SC | 0x00 | 0x01 | 0x04 | 0x08 | 0x0c | 0x10 | 0x14 | 0x18 | 0x1c => true,
            _ => false,
        }
}

/// Whether the floating-point instruction `word` operates on single- or
/// double-precision values, as F and D define.
const fn is_f_or_d(word: u32) -> bool {
    word >> 25 & 3 <= 1
}

/// The integer register fields of the single- or double-precision OP-FP
/// instruction `word`, or `None` if its operand layout is unknown. Zfa reuses
/// some `funct5` values: those with FP operands only (`fminm`, `fround`) are
/// treated as arithmetic, while the exact `funct3` and rs2 checks reject those
/// with an immediate in rs1 (`fli`) or an integer result (`fmvh.x.d`).
fn op_fp_integer_fields(word: u32) -> Option<&'static [u32]> {
    if !is_f_or_d(word) {
        return None;
    }
    let funct3 = word >> 12 & 7;
    let rs2 = reg(word, RS2);
    Some(match word >> 27 {
        // Arithmetic, sign injection, minimum/maximum, conversion between
        // FP formats and square root: FP operands only, whatever their
        // rounding mode or other fields hold.
        0x00..=0x05 | 0x08 | 0x0b => &[],
        0x14 if funct3 <= 2 => &[RD],              // fle, flt, feq
        0x18 if rs2 <= 3 => &[RD],                 // fcvt.{w,wu,l,lu}.{s,d}
        0x1a if rs2 <= 3 => &[RS1],                // fcvt.{s,d}.{w,wu,l,lu}
        0x1c if rs2 == 0 && funct3 <= 1 => &[RD],  // fmv.x.{w,d}, fclass
        0x1e if rs2 == 0 && funct3 == 0 => &[RS1], // fmv.{w,d}.x
        _ => return None,
    })
}

/// The integer register fields of the vector load (if `load`) or store
/// `word`, or `None` if its encoding is reserved. Strided accesses take their
/// stride from rs2; indexed ones hold a vector register there.
fn vector_memory_fields(word: u32, load: bool) -> Option<&'static [u32]> {
    let nf = word >> 29;
    let masked = word >> 25 & 1 == 0;
    let bytes = matches!(word >> 12 & 7, 0);
    // mew selects element widths above 64 bits, which are reserved.
    if word >> 28 & 1 != 0 {
        return None;
    }
    match (word >> 26 & 3, reg(word, RS2)) {
        // Unit-stride, and fault-only-first loads.
        (0, 0) => Some(&[RS1]),
        (0, 0x10) if load => Some(&[RS1]),
        // 1, 2, 4 or 8 whole registers; stores move them as bytes.
        (0, 8) if !masked && matches!(nf, 0 | 1 | 3 | 7) && (load || bytes) => Some(&[RS1]),
        // vlm.v and vsm.v
        (0, 0xb) if !masked && nf == 0 && bytes => Some(&[RS1]),
        (0, _) => None,
        (2, _) => Some(&[RS1, RS2]),
        _ => Some(&[RS1]),
    }
}

/// The integer register fields of the OP-V instruction `word`, or `None` if
/// its encoding is reserved. Only the OPIVX and OPMVX forms, which take a
/// scalar operand from rs1, the moves and mask counts to an integer rd, and
/// the vset{i}vl{i} configuration instructions have any.
fn vector_fields(word: u32) -> Option<&'static [u32]> {
    Some(match word >> 12 & 7 {
        4 | 6 => &[RS1],
        // VWXUNARY0: vmv.x.s, vcpop.m and vfirst.m.
        2 if word >> 26 == 0x10 => match reg(word, RS1) {
            0 | 0x10 | 0x11 => &[RD],
            _ => return None,
        },
        7 if word >> 31 == 0 => &[RD, RS1],         // vsetvli
        7 if word >> 30 == 3 => &[RD],              // vsetivli, with an immediate AVL
        7 if word >> 25 == 0x40 => &[RD, RS1, RS2], // vsetvl
        7 => return None,
        // Vector, FP and immediate operands only.
        _ => &[],
    })
}

fn word_site(word: u32, pc: u64) -> Result<Site> {
    let opcode = word & 0x7f;
    let funct3 = word >> 12 & 7;
    let unknown = || unsupported(pc, &format!("unsupported instruction {word:#010x}"));
    let site = match opcode {
        0x73 if word == 0x73 => Site::Gate(GateKind::Ecall),
        0x73 if word == 0x0010_0073 => Site::Native, // ebreak
        0x03 | 0x13 | 0x1b => operands(word, &[RD, RS1]),
        0x23 => operands(word, &[RS1, RS2]),
        // FLW, FLD, FSW and FSD: only the base address is an integer register.
        0x07 | 0x27 if matches!(funct3, 2 | 3) => operands(word, &[RS1]),
        0x07 | 0x27 if matches!(funct3, 0 | 5..=7) => native_without_gp(
            word,
            vector_memory_fields(word, opcode == 0x07).ok_or_else(unknown)?,
            pc,
            "vector load or store",
        )?,
        0x57 => native_without_gp(
            word,
            vector_fields(word).ok_or_else(unknown)?,
            pc,
            "vector instruction",
        )?,
        // The vector crypto extensions (Zvk*): vector operands and immediates.
        0x77 if funct3 == 2 => Site::Native,
        // ADD x0,x0,rs2 encodes hints such as NTL.PALL, not a read of gp.
        0x33 if word & !(31 << RS2) == 0x33 => Site::Native,
        0x33 | 0x3b => operands(word, &[RD, RS1, RS2]),
        0x37 => operands(word, &[RD]),
        0x17 if reg(word, RD) == GP => Site::Gate(GateKind::AuipcGp(word & 0xffff_f000)),
        0x17 => Site::Native,
        // Fused multiply-add: FP operands only.
        0x43 | 0x47 | 0x4b | 0x4f if is_f_or_d(word) => Site::Native,
        // Comparisons and conversions to integers also set FP exception flags,
        // so a gate cannot safely restart one that writes gp.
        0x53 if matches!(word >> 27, 0x14 | 0x18) => native_without_gp(
            word,
            op_fp_integer_fields(word).ok_or_else(unknown)?,
            pc,
            "FP comparison or conversion",
        )?,
        0x53 => operands(word, op_fp_integer_fields(word).ok_or_else(unknown)?),
        0x2f if is_rv64a(word) => native_without_gp(word, &[RD, RS1, RS2], pc, "AMO")?,
        // Zicsr: CSRRW, CSRRS and CSRRC read rs1; the immediate forms hold a
        // constant in that field instead.
        0x73 if matches!(funct3, 1..=3) => native_without_gp(word, &[RD, RS1], pc, "CSR access")?,
        0x73 if matches!(funct3, 5..=7) => native_without_gp(word, &[RD], pc, "CSR access")?,
        0x63 | 0x67 | 0x6f => {
            let fields: &[u32] = match opcode {
                0x63 => &[RS1, RS2],
                0x67 => &[RD, RS1],
                _ => &[RD],
            };
            if fields.iter().any(|&field| reg(word, field) == GP) {
                return Err(unsupported(pc, "control transfer using gp"));
            }
            Site::Native
        }
        // FENCE, whatever its fm, pred and succ, as for PAUSE, and FENCE.I.
        0x0f if funct3 <= 1 => native_without_gp(word, &[RD, RS1], pc, "fence")?,
        // Zicbom's cbo.inval, cbo.clean and cbo.flush, and Zicboz's cbo.zero.
        0x0f if funct3 == 2 && reg(word, RD) == 0 && matches!(word >> 20, 0..=2 | 4) => {
            native_without_gp(word, &[RS1], pc, "cache-block operation")?
        }
        _ => return Err(unknown()),
    };
    Ok(site)
}

fn compressed_site(half: u16, pc: u64) -> Result<Site> {
    let h = u32::from(half);
    let rd = reg(h, RD);
    let rs = reg(h, 2);
    let group = (h & 3, h >> 13);
    // Prime-register forms use only x8..x15 (plus implicit sp/x0).
    match group {
        (0, 0..=3 | 5..=7) | (1, 4..=7) | (2, 1 | 5) => return Ok(Site::Native),
        (1, 0..=3) | (2, 0 | 2 | 3) if rd != GP => return Ok(Site::Native),
        (2, 6 | 7) if rs != GP => return Ok(Site::Native),
        (2, 4) if rd == 0 && rs != 0 => return Ok(Site::Native), // C.MV/C.ADD hints
        (2, 4) if rd != GP && rs != GP => return Ok(Site::Native),
        _ => (),
    }
    let imm6 = (h >> 12 & 1) << 5 | (h >> 2 & 31);
    let imm12 = if imm6 & 32 == 0 { imm6 } else { imm6 | 0xfc0 };
    let word = match group {
        (1, 0) => imm12 << 20 | rd << RS1 | rd << RD | 0x13, // c.addi
        (1, 1) => imm12 << 20 | rd << RS1 | rd << RD | 0x1b, // c.addiw
        (1, 2) => imm12 << 20 | rd << RD | 0x13,             // c.li
        // c.lui: sign-extend the six-bit upper immediate. Zero is reserved.
        (1, 3) if imm6 != 0 => ((imm12 << 20).cast_signed() >> 8).cast_unsigned() | rd << RD | 0x37,
        (2, 0) => imm6 << 20 | rd << RS1 | 1 << 12 | rd << RD | 0x13, // c.slli
        // c.lwsp and c.ldsp; rd = x0 is reserved.
        (2, 2) if rd != 0 => {
            let offset = (h >> 12 & 1) << 5 | (h >> 4 & 7) << 2 | (h >> 2 & 3) << 6;
            offset << 20 | SP << RS1 | 2 << 12 | rd << RD | 0x03
        }
        (2, 3) if rd != 0 => {
            let offset = (h >> 12 & 1) << 5 | (h >> 5 & 3) << 3 | (h >> 2 & 7) << 6;
            offset << 20 | SP << RS1 | 3 << 12 | rd << RD | 0x03
        }
        // c.swsp and c.sdsp
        (2, 6 | 7) => {
            let offset = if group.1 == 6 {
                (h >> 9 & 15) << 2 | (h >> 7 & 3) << 6
            } else {
                (h >> 10 & 7) << 3 | (h >> 7 & 7) << 6
            };
            let funct3 = group.1 - 4;
            (offset >> 5) << 25 | rs << RS2 | SP << RS1 | funct3 << 12 | (offset & 31) << RD | 0x23
        }
        (2, 4) if rs != 0 => {
            // c.mv / c.add
            let lhs = if h & (1 << 12) == 0 { 0 } else { rd };
            rs << RS2 | lhs << RS1 | rd << RD | 0x33
        }
        _ => {
            return Err(unsupported(
                pc,
                &format!("unsupported compressed instruction {half:#06x}"),
            ));
        }
    };
    word_site(word, pc)
}

/// The maximum length, in instructions, of a constrained LR/SC loop: one the
/// ISA guarantees will eventually succeed. A gate's stores and jumps anywhere
/// in such a loop would void that guarantee.
const LR_SC_LOOP_LIMIT: u32 = 16;

/// Whether the compressed instruction `half`, which [`compressed_site`]
/// classifies as native, behaves the same at any pc and falls through, so a
/// widened site may absorb it: it is not a control transfer, a breakpoint or
/// a reserved encoding.
fn movable(half: u16) -> bool {
    let h = u32::from(half);
    match (h & 3, h >> 13) {
        (1, 5..=7) => false,      // c.j, c.beqz, c.bnez
        (2, 4) => reg(h, 2) != 0, // c.jr, c.jalr, c.ebreak
        // Reserved: c.addi4spn with a zero immediate, as c.unimp (0) is;
        // c.addiw, c.lwsp and c.ldsp with rd = x0; c.lui and c.addi16sp with
        // a zero immediate; and two RV64 C.MISC-ALU forms.
        (0, 0) => h & 0x1fe0 != 0,
        (1, 1) | (2, 2 | 3) => reg(h, RD) != 0,
        (1, 3) => h & 0x107c != 0,
        (1, 4) => h & 0x1c40 != 0x1c40,
        _ => true,
    }
}

/// Sign-extends the low `bits` bits of `value`.
fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 32 - bits;
    i64::from((value << shift).cast_signed() >> shift)
}

/// The target of the instruction at `pc` if it is a direct jump or branch.
fn direct_target(bytes: &[u8], pc: u64) -> Option<u64> {
    let &low = bytes.first_chunk()?;
    let offset = if low[0] & 3 == 3 {
        let word = u32::from_le_bytes(*bytes.first_chunk()?);
        let bit = |from: u32, to: u32| (word >> from & 1) << to;
        match word & 0x7f {
            // Conditional branches
            0x63 => sign_extend(
                bit(31, 12) | bit(7, 11) | (word >> 25 & 0x3f) << 5 | (word >> 8 & 15) << 1,
                13,
            ),
            // jal
            0x6f => sign_extend(
                bit(31, 20) | word & 0xff000 | bit(20, 11) | (word >> 21 & 0x3ff) << 1,
                21,
            ),
            _ => return None,
        }
    } else {
        let half = u32::from(u16::from_le_bytes(low));
        let bit = |from: u32, to: u32| (half >> from & 1) << to;
        match (half & 3, half >> 13) {
            // c.j
            (1, 5) => sign_extend(
                bit(12, 11)
                    | bit(11, 4)
                    | (half >> 9 & 3) << 8
                    | bit(8, 10)
                    | bit(7, 6)
                    | bit(6, 7)
                    | (half >> 3 & 7) << 1
                    | bit(2, 5),
                12,
            ),
            // c.beqz, c.bnez
            (1, 6 | 7) => sign_extend(
                bit(12, 8)
                    | (half >> 10 & 3) << 3
                    | (half >> 5 & 3) << 6
                    | (half >> 3 & 3) << 1
                    | bit(2, 5),
                9,
            ),
            _ => return None,
        }
    };
    Some(pc.wrapping_add_signed(offset))
}

/// Whether control never falls through the instruction `bytes` start with:
/// it is a jump that does not link, such as a return, or a trap.
fn ends_flow(bytes: &[u8]) -> bool {
    let Some(&low) = bytes.first_chunk() else {
        return true;
    };
    let half = u16::from_le_bytes(low);
    if half & 3 != 3 {
        let h = u32::from(half);
        return match (h & 3, h >> 13) {
            (0, 0) => half == 0,                                             // c.unimp
            (1, 5) => true,                                                  // c.j
            (2, 4) if reg(h, 2) == 0 => h & 1 << 12 == 0 || reg(h, RD) == 0, // c.jr, c.ebreak
            _ => false,
        };
    }
    let Some(&word) = bytes.first_chunk() else {
        return true;
    };
    let word = u32::from_le_bytes(word);
    match word & 0x7f {
        0x67 | 0x6f => reg(word, RD) == 0,
        _ => matches!(word, 0x0010_0073 | 0xc000_1073), // ebreak, unimp
    }
}

/// What a linear pass over code learns about where it jumps and what
/// addresses it computes.
#[derive(Default)]
struct Scan {
    /// The targets of direct jumps and branches, and of `auipc` and `jalr`
    /// pairs, including compressed `jalr`s.
    targets: BTreeSet<u64>,
    /// Addresses computed from a known register value, such as that of a
    /// function that code calls, or stores to call through later, with bit 0
    /// clear.
    materialized: BTreeSet<u64>,
    /// The known value of each register: that an `auipc` or `lui` wrote, or
    /// the return address that a `jal`, `jalr` or `c.jalr` links, then carried
    /// through `addi`, `addiw`, their compressed forms (with `c.addi4spn` and
    /// `c.addi16sp`) and `c.mv` (`mv` is an `addi`). A return address follows
    /// a call, which is neither a site nor a compressed neighbor that a widened
    /// site absorbs, so it is never the second half of a widened pair. It may
    /// start one, where a return runs the `jal` to the gate as it should.
    /// Other writes that the scanner decodes make a value unknown; one it
    /// overlooks, such as an `fmv.x.d`, leaves a stale value, which only adds
    /// spurious addresses.
    upper: [Option<u64>; 32],
    /// The register that the previous instruction wrote, if an `auipc`.
    auipc: Option<u32>,
}

impl Scan {
    /// Starts a new instruction stream.
    fn restart(&mut self) {
        self.upper = [None; 32];
        self.auipc = None;
    }

    /// Scans the code `bytes` at `pc` as one instruction stream.
    fn range(&mut self, bytes: &[u8], pc: u64) {
        self.restart();
        self.resume(bytes, pc);
    }

    /// Scans the code `bytes` at `pc` as the continuation of the instruction
    /// stream scanned last.
    fn resume(&mut self, mut bytes: &[u8], mut pc: u64) {
        while let [lo, ..] = *bytes {
            self.step(bytes, pc);
            let width = if lo & 3 == 3 { 4 } else { 2 };
            bytes = bytes.get(width..).unwrap_or_default();
            pc = pc.wrapping_add(width as u64);
        }
    }

    /// Scans the instruction `bytes` start with, at `pc`. Returns the target
    /// of a direct jump or branch, or of the `jalr`, `c.jr` or `c.jalr` of an
    /// `auipc` and `jalr` pair.
    fn step(&mut self, bytes: &[u8], pc: u64) -> Option<u64> {
        let pair = self.auipc.take();
        let target = match direct_target(bytes, pc) {
            Some(target) => {
                // A `jal` links the address of the next instruction.
                if let Some(word) = bytes.first_chunk().map(|word| u32::from_le_bytes(*word))
                    && word & 0x7f == 0x6f
                {
                    self.set(reg(word, RD), Some(pc.wrapping_add(4)));
                }
                Some(target)
            }
            None => self.track(bytes, pc, pair),
        };
        self.targets.extend(target);
        target
    }

    fn set(&mut self, rd: u32, value: Option<u64>) {
        if rd != 0 {
            self.upper[rd as usize] = value;
        }
    }

    /// Adds `offset` to the known value of `rs1`, if any, and records the sum
    /// as materialized, with bit 0 clear, as a `jalr` to it would clear it.
    /// Returns the sum.
    fn materialize(&mut self, rs1: u32, offset: i64) -> Option<u64> {
        let address = self.upper[rs1 as usize]?.wrapping_add_signed(offset);
        self.materialized.insert(address & !1);
        Some(address)
    }

    /// Like [`Self::materialize`], for an `addiw` or `c.addiw`, which
    /// sign-extends the low 32 bits of the sum, as `li` does for a `lui`.
    fn materialize_word(&mut self, rs1: u32, offset: i64) -> Option<u64> {
        let sum = self.upper[rs1 as usize]?.wrapping_add_signed(offset);
        let address = ((sum << 32).cast_signed() >> 32).cast_unsigned();
        self.materialized.insert(address & !1);
        Some(address)
    }

    /// Tracks the instruction `bytes` start with, at `pc`, which follows an
    /// `auipc` of `pair` if any. Returns the target of a `jalr`, `c.jr` or
    /// `c.jalr` through `pair`. Overlooking a write only adds spurious
    /// addresses.
    fn track(&mut self, bytes: &[u8], pc: u64, pair: Option<u32>) -> Option<u64> {
        let &low = bytes.first_chunk::<2>()?;
        if low[0] & 3 != 3 {
            return self.compressed(u32::from(u16::from_le_bytes(low)), pc, pair);
        }
        let word = u32::from_le_bytes(*bytes.first_chunk()?);
        let (opcode, funct3, rd, rs1) =
            (word & 0x7f, word >> 12 & 7, reg(word, RD), reg(word, RS1));
        let upper = i64::from((word & 0xffff_f000).cast_signed()).cast_unsigned();
        let i_imm = sign_extend(word >> 20, 12);
        let s_imm = sign_extend((word >> 25) << 5 | (word >> 7 & 31), 12);
        match opcode {
            0x17 => {
                self.set(rd, Some(pc.wrapping_add(upper)));
                self.auipc = Some(rd).filter(|&rd| rd != 0);
                return None;
            }
            0x37 => {
                self.set(rd, Some(upper));
                return None;
            }
            0x67 => {
                let address = self.materialize(rs1, i_imm).map(|address| address & !1);
                self.set(rd, Some(pc.wrapping_add(4)));
                return address.filter(|_| pair == Some(rs1));
            }
            0x03 => _ = self.materialize(rs1, i_imm),
            // addi and addiw (and mv) carry a known value into rd.
            0x13 if funct3 == 0 => {
                let sum = self.materialize(rs1, i_imm);
                self.set(rd, sum);
                return None;
            }
            0x1b if funct3 == 0 => {
                let sum = self.materialize_word(rs1, i_imm);
                self.set(rd, sum);
                return None;
            }
            0x07 if matches!(funct3, 2 | 3) => _ = self.materialize(rs1, i_imm),
            0x23 => _ = self.materialize(rs1, s_imm),
            0x27 if matches!(funct3, 2 | 3) => _ = self.materialize(rs1, s_imm),
            _ => (),
        }
        if matches!(opcode, 0x03 | 0x13 | 0x1b | 0x2f | 0x33 | 0x3b | 0x73) {
            self.set(rd, None);
        }
        None
    }

    /// Tracks the compressed instruction `h` at `pc`, which follows an `auipc`
    /// of `pair` if any. Returns the target of a `c.jr` or `c.jalr` through
    /// `pair`.
    fn compressed(&mut self, h: u32, pc: u64, pair: Option<u32>) -> Option<u64> {
        let rd = reg(h, RD);
        let prime = |at: u32| 8 + (h >> at & 7);
        let imm6 = sign_extend((h >> 12 & 1) << 5 | (h >> 2 & 31), 6);
        match (h & 3, h >> 13) {
            (0, 0) => {
                // c.addi4spn
                let imm =
                    (h >> 11 & 3) << 4 | (h >> 7 & 15) << 6 | (h >> 6 & 1) << 2 | (h >> 5 & 1) << 3;
                let sum = self.materialize(SP, i64::from(imm));
                self.set(prime(2), sum);
            }
            // c.fld, c.lw, c.ld, c.fsd, c.sw and c.sd
            (0, funct3 @ (1..=3 | 5..=7)) => {
                let scaled = if funct3 & 3 == 2 {
                    (h >> 6 & 1) << 2 | (h >> 5 & 1) << 6
                } else {
                    (h >> 5 & 3) << 6
                };
                self.materialize(prime(7), i64::from((h >> 10 & 7) << 3 | scaled));
                if matches!(funct3, 2 | 3) {
                    self.set(prime(2), None);
                }
            }
            (1, 0) => {
                let sum = self.materialize(rd, imm6); // c.addi
                self.set(rd, sum);
            }
            (1, 1) => {
                let sum = self.materialize_word(rd, imm6); // c.addiw
                self.set(rd, sum);
            }
            (1, 3) if rd != SP => self.set(rd, Some((imm6 << 12).cast_unsigned())), // c.lui
            (1, 3) => {
                // c.addi16sp
                let imm = (h >> 12 & 1) << 9
                    | (h >> 3 & 3) << 7
                    | (h >> 5 & 1) << 6
                    | (h >> 2 & 1) << 5
                    | (h >> 6 & 1) << 4;
                let sum = self.materialize(SP, sign_extend(imm, 10));
                self.set(SP, sum);
            }
            (1, 4) => self.set(prime(7), None),
            // c.jr, c.jalr and c.ebreak
            (2, 4) if reg(h, 2) == 0 => {
                let address = self.materialize(rd, 0).map(|address| address & !1);
                if h & 1 << 12 != 0 && rd != 0 {
                    self.set(1, Some(pc.wrapping_add(2))); // c.jalr links ra
                }
                return address.filter(|_| pair == Some(rd));
            }
            (2, 4) if h & 1 << 12 == 0 => {
                let value = self.materialize(reg(h, 2), 0); // c.mv
                self.set(rd, value);
            }
            // c.li, c.slli, c.lwsp, c.ldsp and c.add
            (1, 2) | (2, 0 | 2 | 3 | 4) => self.set(rd, None),
            _ => (),
        }
        None
    }
}

/// What an instruction does in an LR/SC loop.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    Lr,
    Sc,
    Gate,
    /// A direct jump or branch back to the given pc.
    Back(u64),
    Other,
}

/// Finds gates that may run inside a constrained LR/SC loop, looking only at
/// the latest [`LR_SC_LOOP_LIMIT`] instructions of a code stream. Such a loop
/// is an LR, its SC and the code that retries them, all within the limit.
///
/// A backward jump or branch covers the instructions from its target up to
/// itself. A gate counts as inside such a loop if it lies between an LR and a
/// later SC, or if a backward jump or branch covers it and one covers an LR
/// (possibly the same one), all within the limit. Any loop through both the
/// gate and the LR needs such jumps or branches.
#[derive(Default)]
struct LrSc {
    /// The latest instructions' pcs and roles, oldest first.
    recent: VecDeque<(u64, Role)>,
}

impl LrSc {
    /// Adds the instruction at `pc`, which has `role`, and refuses a gate in
    /// any loop that the instruction may complete.
    fn push(&mut self, pc: u64, role: Role) -> Result<()> {
        if self.recent.len() == LR_SC_LOOP_LIMIT as usize {
            self.recent.pop_front();
        }
        self.recent.push_back((pc, role));
        let end = self.recent.len() - 1;
        let gate = match role {
            Role::Sc => self
                .recent
                .iter()
                .position(|&(_, role)| role == Role::Lr)
                .and_then(|lr| self.gate(&(lr + 1..end))),
            Role::Back(_) => self.closed(end),
            _ => None,
        };
        match gate {
            Some(gate) => Err(unsupported(gate, "gate inside an LR/SC loop")),
            None => Ok(()),
        }
    }

    /// A gate that may share a loop with an LR, where the loop runs through
    /// the backward jump or branch at `end` and perhaps one other recent one.
    fn closed(&self, end: usize) -> Option<u64> {
        let this = self.covered(end)?;
        for other in (0..=end).filter_map(|at| self.covered(at)) {
            for (gates, lrs) in [(&this, &other), (&other, &this)] {
                if self
                    .recent
                    .range(lrs.clone())
                    .any(|&(_, role)| role == Role::Lr)
                    && let Some(gate) = self.gate(gates)
                {
                    return Some(gate);
                }
            }
        }
        None
    }

    /// The recent instructions that the instruction at `at` covers, if it is a
    /// backward jump or branch: from the one holding its target up to itself.
    /// `None` if it is not one, or if its target lies before the recent
    /// instructions.
    fn covered(&self, at: usize) -> Option<Range<usize>> {
        let Role::Back(target) = self.recent[at].1 else {
            return None;
        };
        let after = self.recent.partition_point(|&(pc, _)| pc <= target);
        Some(after.checked_sub(1)?..at)
    }

    /// The pc of the first gate among the recent instructions in `range`.
    fn gate(&self, range: &Range<usize>) -> Option<u64> {
        self.recent
            .range(range.clone())
            .find(|&&(_, role)| role == Role::Gate)
            .map(|&(pc, _)| pc)
    }
}

/// The distance between a site and the start of its gate must leave room
/// for the rest of the gate, at most eight words with a widened neighbor, for
/// the `jal`s between them to reach both ways.
const GATE_SLACK: i64 = 64;

/// Whether the site at `pc` and its gate at `gate` reach each other.
fn in_reach(pc: u64, gate: u64) -> bool {
    const JAL_REACH: i64 = 1 << 20;
    (GATE_SLACK - JAL_REACH..JAL_REACH - GATE_SLACK).contains(&gate.wrapping_sub(pc).cast_signed())
}

/// Why rewriting with the trampolines at some addresses failed.
#[derive(Debug)]
enum Failure {
    /// The site at `site` cannot jump to the gate it would get at `gates[i]`
    /// in any trampoline `i`: it is out of `jal` reach, or, for a compressed
    /// site with no neighbor to widen it over, out of `c.j` reach, or, for an
    /// `auipc`, the gate cannot recompute its result. Other trampoline
    /// addresses may serve.
    Far { site: u64, gates: Vec<u64> },
    /// Rewriting fails for a reason that does not depend on where the
    /// trampolines go.
    Refused(Error),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Refused(error)
    }
}

impl From<litebox_trampoline::Error> for Failure {
    fn from(error: litebox_trampoline::Error) -> Self {
        Self::Refused(error.into())
    }
}

/// A trampoline being filled with gates.
struct Trampoline {
    /// Where it is loaded.
    base: u64,
    gates: Vec<u8>,
}

impl Trampoline {
    fn at(base: u64) -> Self {
        Self {
            base,
            gates: Vec::new(),
        }
    }

    /// Where its next gate goes.
    fn next_gate(&self) -> u64 {
        self.base.wrapping_add(self.gates.len() as u64)
    }
}

/// Rewrites the code `bytes` at `start`, continuing the code stream whose
/// latest instructions `lr_sc` holds, with each site's gate in the first of
/// `trampolines` that it can jump to, given its encoding. This refuses a
/// certain jump target in the middle of an instruction, where it would start
/// an instruction stream this pass never decodes, and never widens a site
/// over a possible one.
fn rewrite_range(
    bytes: &mut [u8],
    start: u64,
    targets: &Targets,
    lr_sc: &mut LrSc,
    trampolines: &mut [Trampoline],
) -> core::result::Result<(), Failure> {
    if start & 1 != 0 {
        return Err(unsupported(start, "unaligned code range").into());
    }
    // The offset of the previous instruction, if a widened site may absorb it.
    let mut neighbor: Option<usize> = None;
    let mut offset = 0;
    while offset < bytes.len() {
        let pc = checked_add_u64(start, offset as u64, "RV64 code PC")?;
        let truncated = || unsupported(pc, "truncated instruction");
        let rest = &bytes[offset..];
        let half = u16::from_le_bytes(*rest.first_chunk().ok_or_else(truncated)?);
        let target = direct_target(rest, pc);
        let (width, site, reservation) = if half & 3 == 3 {
            let word = u32::from_le_bytes(*rest.first_chunk().ok_or_else(truncated)?);
            if targets.certain.contains(&(pc + 2)) {
                return Err(unsupported(pc, "jump target inside an instruction").into());
            }
            let reservation = (word & 0x7f == 0x2f).then_some(word >> 27);
            (4, word_site(word, pc)?, reservation)
        } else {
            (2, compressed_site(half, pc)?, None)
        };
        let role = match (&site, reservation) {
            // The ecall it replaces already broke any loop around it.
            (Site::Gate(GateKind::Ecall), _) => Role::Other,
            (Site::Gate(_), _) => Role::Gate,
            (_, Some(LR)) => Role::Lr,
            (_, Some(SC)) => Role::Sc,
            _ => target
                .filter(|&target| target <= pc)
                .map_or(Role::Other, Role::Back),
        };
        lr_sc.push(pc, role)?;
        let mut end = offset + width;
        let previous = neighbor.take();
        match site {
            Site::Gate(kind) => {
                // How the site would jump to its gate at `gate`: directly
                // (`Some(None)`), widened over a neighbor (`Some(Some(_))`),
                // or not at all. This covers every constraint on where a gate
                // may go, so emitting it cannot then fail for want of reach.
                let jump = |gate: u64| {
                    if !in_reach(pc, gate) || !gate::relocates(kind, pc, gate) {
                        None
                    } else if width == 4 || gate::compressed_jump_reaches(pc, gate) {
                        Some(None)
                    } else {
                        widening(bytes, offset, pc, previous, targets, gate).map(Some)
                    }
                };
                let Some((trampoline, widened)) =
                    trampolines.iter().enumerate().find_map(|(i, trampoline)| {
                        jump(trampoline.next_gate()).map(|widened| (i, widened))
                    })
                else {
                    let gates = trampolines.iter().map(Trampoline::next_gate).collect();
                    return Err(Failure::Far { site: pc, gates });
                };
                let Trampoline { base, gates } = &mut trampolines[trampoline];
                if let Some((at, window_pc, neighbor)) = widened {
                    let window = (&mut bytes[at..at + 4]).try_into().unwrap();
                    gate::emit_widened(window, window_pc, kind, neighbor, *base, gates)?;
                    end = at + 4;
                } else {
                    gate::emit(&mut bytes[offset..end], pc, kind, *base, gates)?;
                }
            }
            Site::Native if width == 2 && movable(half) => neighbor = Some(offset),
            Site::Native => (),
        }
        if end > offset + width {
            // The site's window absorbed the next instruction.
            lr_sc.push(pc + 2, Role::Other)?;
        }
        offset = end;
    }
    Ok(())
}

/// How to widen the compressed site at `offset`, whose gate at `gate` a
/// `c.j` cannot reach: with the compressed instruction before it, at
/// `previous`, or else the one after it. As for x86 sites widened over their
/// neighbors, nothing may jump between the two instructions, and, as
/// [`gate::emit_widened`] requires, a `c.j` at the site must not reach the
/// gate proper, past a neighbor before it. Returns the offset and pc of the
/// window and the neighbor's side for [`gate::emit_widened`], or `None` if
/// neither neighbor qualifies.
fn widening(
    bytes: &[u8],
    offset: usize,
    pc: u64,
    previous: Option<usize>,
    targets: &Targets,
    gate: u64,
) -> Option<(usize, u64, Neighbor)> {
    let before = previous
        .filter(|_| {
            !targets.may_jump_to(pc) && !gate::compressed_jump_reaches(pc, gate.wrapping_add(4))
        })
        .map(|at| (at, pc - 2, Neighbor::Before));
    let after = || {
        let next = pc + 2;
        let half = u16::from_le_bytes(bytes.get(offset + 2..offset + 4)?.try_into().unwrap());
        (half & 3 != 3
            && matches!(compressed_site(half, next), Ok(Site::Native))
            && movable(half)
            && !targets.may_jump_to(next))
        .then_some((offset, pc, Neighbor::After))
    };
    before.or_else(after)
}

/// Addresses that code may jump to.
#[derive(Default)]
struct Targets {
    /// Addresses that code certainly jumps to, with bit 0 clear: symbols, the
    /// entry point, FDE starts, init and fini entries, and the targets of
    /// direct jumps and branches and of `auipc` and `jalr` pairs. One inside
    /// a 32-bit instruction is refused.
    certain: BTreeSet<u64>,
    /// A superset of the addresses that code may jump to, indirectly or by
    /// unwinding, including `certain`. A widened site never absorbs a
    /// neighbor across one.
    possible: BTreeSet<u64>,
    /// Sorted, disjoint ranges in which any address may be a target: the
    /// functions whose landing pads are unknown, or all executable sections if
    /// an LSDA may put them anywhere.
    opaque: Vec<Range<u64>>,
}

impl Targets {
    fn may_jump_to(&self, address: u64) -> bool {
        self.possible.contains(&address) || {
            let at = self.opaque.partition_point(|range| range.end <= address);
            self.opaque
                .get(at)
                .is_some_and(|range| range.contains(&address))
        }
    }
}

/// An executable's code.
struct Code {
    /// The instruction ranges, sorted and coalesced.
    ranges: Vec<TextSectionInfo>,
    targets: Targets,
}

/// The bytes of an executable section.
struct Executable<'data> {
    index: object::SectionIndex,
    vaddr: u64,
    file_offset: u64,
    bytes: &'data [u8],
}

impl Executable<'_> {
    fn end(&self) -> u64 {
        self.vaddr + self.bytes.len() as u64
    }

    fn info(&self, range: &Range<u64>) -> TextSectionInfo {
        TextSectionInfo {
            vaddr: range.start,
            file_offset: self.file_offset + (range.start - self.vaddr),
            size: range.end - range.start,
        }
    }
}

/// The section of `sections`, sorted by address, that holds `address`.
fn section_of<'a, 'data>(
    sections: &'a [Executable<'data>],
    address: u64,
) -> Option<&'a Executable<'data>> {
    let at = sections.partition_point(|section| section.end() <= address);
    sections.get(at).filter(|section| section.vaddr <= address)
}

/// The allocated, executable sections of `file`, sorted by address. Fails if
/// any overlap.
fn executable_sections<'data>(file: &object::File<'data>) -> Result<Vec<Executable<'data>>> {
    let mut sections = Vec::new();
    for section in file.sections() {
        let object::SectionFlags::Elf { sh_flags } = section.flags() else {
            continue;
        };
        let flags = u64::from(object::elf::SHF_ALLOC | object::elf::SHF_EXECINSTR);
        if sh_flags & flags != flags || section.size() == 0 {
            continue;
        }
        let (file_offset, size) = section
            .file_range()
            .ok_or_else(|| unsupported(section.address(), "missing section bytes"))?;
        checked_add_u64(section.address(), size, "RV64 section end")?;
        let bytes = section
            .data()
            .map_err(|error| Error::ParseError(error.to_string()))?;
        sections.push(Executable {
            index: section.index(),
            vaddr: section.address(),
            file_offset,
            bytes,
        });
    }
    sections.sort_unstable_by_key(|section| section.vaddr);
    if let Some(pair) = sections
        .windows(2)
        .find(|pair| pair[1].vaddr < pair[0].end())
    {
        return Err(unsupported(
            pair[1].vaddr,
            "overlapping executable sections",
        ));
    }
    Ok(sections)
}

/// Whether the ELF `symbol` is a mapping symbol, and if so, whether code
/// rather than data follows it. Mapping symbols are local and untyped, named
/// `$d`, `$x` or `$xrv64…`, optionally followed by `.` and any suffix. Names
/// are compared as bytes, so one that is not UTF-8 is classified all the same.
fn mapping(symbol: &object::read::elf::ElfSymbol64<'_, '_>) -> Option<bool> {
    let elf_symbol = symbol.elf_symbol();
    if elf_symbol.st_bind() != object::elf::STB_LOCAL
        || elf_symbol.st_type() != object::elf::STT_NOTYPE
    {
        return None;
    }
    let name = symbol.name_bytes().unwrap_or_default();
    match name.split(|&b| b == b'.').next().unwrap_or(name) {
        b"$d" => Some(false),
        b"$x" => Some(true),
        stem if stem.starts_with(b"$xrv64") => Some(true),
        _ => None,
    }
}

/// The code ranges that mapping symbols mark in `sections`, skipping `$d`
/// data such as literal pools. As in binutils, bytes before a section's first
/// mapping symbol are code, such as the PLT entries the linker adds without
/// one.
fn mapped_ranges(
    elf: &object::read::elf::ElfFile64<'_>,
    sections: &[Executable<'_>],
) -> Result<Vec<TextSectionInfo>> {
    let mut ranges = Vec::new();
    for section in sections {
        let end = section.end();
        let mut marks: Vec<_> = elf
            .symbols()
            .filter(|s| s.section_index() == Some(section.index))
            .filter_map(|s| Some((s.address(), mapping(&s)?)))
            .collect();
        marks.sort_unstable();
        marks.dedup();
        if marks.first().map(|m| m.0) != Some(section.vaddr) {
            marks.insert(0, (section.vaddr, true));
        }
        marks.push((end, false));
        for pair in marks.windows(2) {
            let [(from, code), (to, _)] = *pair else {
                unreachable!()
            };
            if from >= to || to > end {
                return Err(unsupported(from, "invalid mapping symbols"));
            }
            if code {
                ranges.push(section.info(&(from..to)));
            }
        }
    }
    Ok(ranges)
}

/// The FDEs of `file`'s `.eh_frame`, refusing a malformed one.
fn fdes(file: &object::File<'_>) -> Result<Vec<Fde>> {
    let Some(section) = file.section_by_name(".eh_frame") else {
        return Ok(Vec::new());
    };
    let data = section
        .uncompressed_data()
        .map_err(|error| Error::ParseError(error.to_string()))?;
    let address = |name| file.section_by_name(name).map(|s| s.address());
    let (fdes, complete) =
        eh_frame::fdes(&data, section.address(), address(".text"), address(".got"));
    if !complete {
        return Err(unsupported(section.address(), "malformed .eh_frame"));
    }
    Ok(fdes)
}

/// The code ranges of `fdes` within `sections`, sorted and disjoint, each
/// within one section.
fn fde_ranges(fdes: &[Fde], sections: &[Executable<'_>]) -> Vec<Range<u64>> {
    let mut merged: Vec<Range<u64>> = Vec::new();
    for section in sections {
        let mut ranges: Vec<_> = fdes
            .iter()
            .map(|fde| fde.start.max(section.vaddr)..fde.end.min(section.end()))
            .filter(|range| !range.is_empty())
            .collect();
        ranges.sort_unstable_by_key(|range| range.start);
        let first = merged.len();
        for range in ranges {
            match merged[first..].last_mut() {
                Some(last) if range.start <= last.end => last.end = last.end.max(range.end),
                _ => merged.push(range),
            }
        }
    }
    merged
}

/// A dynamic relocation, reduced to the address it names.
struct Relocation {
    /// Where it applies.
    offset: u64,
    /// The address in the file that it names, relative to the load bias in an
    /// `ET_DYN` file, if any: not for a symbol that another file defines, an
    /// IFUNC's result, or an [`uncertain`](Self::uncertain) value, nor for a
    /// relocation of another kind.
    value: Option<u64>,
    /// The address in the file that it names under some dynamic linkers only,
    /// so one that code may jump to but not certainly code: in an `ET_DYN`
    /// file, S + A for symbol index 0, where S is 0, or for an absolute
    /// (`SHN_ABS`) symbol. glibc stores the load bias plus the addend for
    /// symbol index 0, as for the object's own local symbol, but an absolute
    /// symbol's value plus the addend as is; musl adds the load bias to an
    /// absolute symbol's value, but stores the bare addend for symbol index 0.
    uncertain: Option<u64>,
    /// Whether `value` is an `R_RISCV_IRELATIVE` relocation's IFUNC resolver,
    /// which the dynamic linker calls and whose result it stores, rather than
    /// the address it stores.
    resolver: bool,
}

/// The file bytes at `address` in `elf`'s image, up to the end of the
/// file-backed part of its segment.
fn image_bytes<'data>(
    elf: &object::read::elf::ElfFile64<'data>,
    address: u64,
) -> Option<&'data [u8]> {
    let endian = elf.endian();
    elf.elf_program_headers().iter().find_map(|header| {
        if header.p_type(endian) != object::elf::PT_LOAD {
            return None;
        }
        let offset = address.checked_sub(header.p_vaddr(endian))?;
        let size = header.p_filesz(endian);
        if offset >= size {
            return None;
        }
        let start = usize::try_from(header.p_offset(endian).checked_add(offset)?).ok()?;
        let end = usize::try_from(header.p_offset(endian).checked_add(size)?).ok()?;
        elf.data().get(start..end)
    })
}

/// The dynamic relocations of `elf`, sorted by offset, but for
/// `R_RISCV_NONE`, which writes nothing. Those that name an address are
/// relative ones, those of `R_RISCV_IRELATIVE` resolvers, and `R_RISCV_64`
/// and `R_RISCV_JUMP_SLOT` against symbol index 0 or a defined symbol other
/// than an IFUNC, whose slot holds its resolver's result instead. In an
/// `ET_DYN` file, the address is [uncertain](Relocation::uncertain) for
/// symbol index 0 or an absolute symbol.
fn relocations(elf: &object::read::elf::ElfFile64<'_>) -> Result<Vec<Relocation>> {
    use object::elf::{
        R_RISCV_64, R_RISCV_IRELATIVE, R_RISCV_JUMP_SLOT, R_RISCV_NONE, R_RISCV_RELATIVE,
    };
    let endian = elf.endian();
    let data = elf.data();
    let parse = |error: object::read::Error| Error::ParseError(error.to_string());
    let symbols = elf.elf_dynamic_symbol_table();
    let fixed = elf.elf_header().e_type(endian) == object::elf::ET_EXEC;
    let mut relocations = Vec::new();
    for header in elf.elf_section_table().iter() {
        if header.sh_flags(endian) & u64::from(object::elf::SHF_ALLOC) == 0 {
            continue;
        }
        for rela in header
            .rela(endian, data)
            .map_err(parse)?
            .map_or(&[][..], |r| r.0)
        {
            let addend = rela.r_addend(endian).cast_unsigned();
            let kind = rela.r_type(endian, false);
            let (value, uncertain) = match kind {
                R_RISCV_NONE => continue,
                R_RISCV_RELATIVE | R_RISCV_IRELATIVE => (Some(addend), None),
                R_RISCV_64 | R_RISCV_JUMP_SLOT => {
                    // S, if this file defines it, and whether dynamic linkers
                    // disagree on adding the load bias to it.
                    let symbol = match rela.symbol(endian, false) {
                        None => Some((0, true)),
                        // The value for an IFUNC is what its resolver returns.
                        Some(index) => symbols
                            .symbol(index)
                            .ok()
                            .filter(|symbol| {
                                !symbol.is_undefined(endian)
                                    && symbol.st_type() != object::elf::STT_GNU_IFUNC
                            })
                            .map(|symbol| (symbol.st_value(endian), symbol.is_absolute(endian))),
                    };
                    match symbol {
                        Some((value, true)) if !fixed => (None, Some(value.wrapping_add(addend))),
                        Some((value, _)) => (Some(value.wrapping_add(addend)), None),
                        None => (None, None),
                    }
                }
                _ => (None, None),
            };
            relocations.push(Relocation {
                offset: rela.r_offset(endian),
                value,
                uncertain,
                resolver: kind == R_RISCV_IRELATIVE,
            });
        }
        if header.sh_type(endian) != object::elf::SHT_RELR {
            continue;
        }
        for offset in relr_offsets(header.data(endian, data).map_err(parse)?)? {
            let value = image_bytes(elf, offset).and_then(<[u8]>::first_chunk);
            relocations.push(Relocation {
                offset,
                value: value.map(|&value| u64::from_le_bytes(value)),
                uncertain: None,
                resolver: false,
            });
        }
    }
    relocations.sort_unstable_by_key(|r| r.offset);
    Ok(relocations)
}

/// The addresses that the `SHT_RELR` section `bytes` relocates: an even word
/// is one, and an odd word is a bitmap of the 63 words after the last one
/// relocated or covered by a bitmap. Unlike `object`'s iterator, this refuses
/// addresses that overflow rather than wrapping or panicking.
fn relr_offsets(bytes: &[u8]) -> Result<Vec<u64>> {
    const WORD: u64 = 8;
    let malformed = || Error::ParseError("malformed SHT_RELR section".into());
    let (words, []) = bytes.as_chunks() else {
        return Err(malformed());
    };
    let mut offsets = Vec::new();
    // Where the next bitmap starts, if anywhere.
    let mut next: Option<u64> = None;
    for &word in words {
        let word = u64::from_le_bytes(word);
        if word & 1 == 0 {
            offsets.push(word);
            next = word.checked_add(WORD);
        } else {
            let base = next.ok_or_else(malformed)?;
            for bit in (1..64).filter(|bit| (word >> bit) & 1 != 0) {
                offsets.push(base.checked_add((bit - 1) * WORD).ok_or_else(malformed)?);
            }
            next = base.checked_add(63 * WORD);
        }
    }
    Ok(offsets)
}

/// The code that the dynamic linker or C runtime calls at startup and exit: the
/// IFUNC resolvers of `R_RISCV_IRELATIVE` relocations, the entries of the init,
/// fini and preinit arrays, and `DT_INIT` and `DT_FINI`. The arrays are the
/// sections of their types, which a static file's C runtime runs, and in a file
/// with a dynamic table those that its `DT_INIT_ARRAY`, `DT_FINI_ARRAY` and
/// `DT_PREINIT_ARRAY` locate, which the dynamic linker runs. As in the dynamic
/// linker, the dynamic table is the image's bytes at the last `PT_DYNAMIC`
/// segment, whatever the section headers say, and the last of each tag before
/// the first `DT_NULL` counts. The dynamic linker calls an array entry at the
/// address its slot holds after relocation, as is: unlike `DT_INIT` and
/// `DT_FINI`, no load bias is added. So a slot names the address that a
/// relocation of it names, if any. A slot that no relocation fills names the
/// word it holds, unless 0, only in an `ET_EXEC` file, which loads at its link
/// addresses. In an `ET_DYN` file, such a word is an absolute address, not one
/// of the file's own. `relocations` are sorted by offset.
fn startup_code(
    elf: &object::read::elf::ElfFile64<'_>,
    relocations: &[Relocation],
) -> Result<Vec<u64>> {
    use object::elf::{
        DT_FINI, DT_FINI_ARRAY, DT_FINI_ARRAYSZ, DT_INIT, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_NULL,
        DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ,
    };
    let endian = elf.endian();
    let data = elf.data();
    let parse = |error: object::read::Error| Error::ParseError(error.to_string());
    let fixed = elf.elf_header().e_type(endian) == object::elf::ET_EXEC;
    let mut entries: Vec<u64> = relocations
        .iter()
        .filter(|r| r.resolver)
        .filter_map(|r| r.value)
        .collect();
    // The address and bytes of each array.
    let mut arrays = Vec::new();
    for header in elf.elf_section_table().iter() {
        if matches!(
            header.sh_type(endian),
            object::elf::SHT_INIT_ARRAY
                | object::elf::SHT_FINI_ARRAY
                | object::elf::SHT_PREINIT_ARRAY
        ) {
            arrays.push((
                header.sh_addr(endian),
                header.data(endian, data).map_err(parse)?,
            ));
        }
    }
    let table = elf
        .elf_program_headers()
        .iter()
        .rev()
        .find(|header| header.p_type(endian) == object::elf::PT_DYNAMIC);
    if let Some(header) = table {
        let address = header.p_vaddr(endian);
        let table = image_bytes(elf, address).ok_or_else(|| {
            Error::ParseError(format!("dynamic table at {address:#x} outside the image"))
        })?;
        // Entries past the first DT_NULL are unused, maybe stale. Memory
        // past the file's bytes is zero, a DT_NULL.
        let dynamic: Vec<_> = table
            .as_chunks::<16>()
            .0
            .iter()
            .map(|entry| entry.split_at(8))
            .map(|(tag, value)| {
                let word = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap());
                (word(tag), word(value))
            })
            .take_while(|&(tag, _)| tag != u64::from(DT_NULL))
            .collect();
        let value = |wanted: u32| {
            dynamic
                .iter()
                .rev()
                .find(|&&(tag, _)| tag == u64::from(wanted))
                .map(|&(_, value)| value)
        };
        entries.extend([DT_INIT, DT_FINI].into_iter().filter_map(value));
        for (array, size) in [
            (DT_INIT_ARRAY, DT_INIT_ARRAYSZ),
            (DT_FINI_ARRAY, DT_FINI_ARRAYSZ),
            (DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ),
        ] {
            let Some(start) = value(array) else {
                continue;
            };
            let malformed = || Error::ParseError(format!("malformed dynamic array at {start:#x}"));
            let size = value(size).ok_or_else(malformed)?;
            if size == 0 {
                continue;
            }
            let bytes = usize::try_from(size)
                .ok()
                .filter(|size| size % 8 == 0)
                .and_then(|size| image_bytes(elf, start)?.get(..size))
                .ok_or_else(malformed)?;
            arrays.push((start, bytes));
        }
    }
    // A section and a dynamic tag usually locate the same array.
    arrays.sort_unstable_by_key(|&(start, bytes)| (start, bytes.len()));
    arrays.dedup_by_key(|&mut (start, bytes)| (start, bytes.len()));
    for (start, bytes) in arrays {
        let end = start.saturating_add(bytes.len() as u64);
        let relocated = &relocations[relocations.partition_point(|r| r.offset < start)
            ..relocations.partition_point(|r| r.offset < end)];
        entries.extend(
            relocated
                .iter()
                .filter(|r| !r.resolver)
                .filter_map(|r| r.value),
        );
        let words = if fixed { bytes.as_chunks().0 } else { &[] };
        for (slot, &word) in (0..).zip(words) {
            let Some(offset) = start.checked_add(slot * 8) else {
                break;
            };
            let word = u64::from_le_bytes(word);
            if word != 0
                && relocated
                    .binary_search_by_key(&offset, |r| r.offset)
                    .is_err()
            {
                entries.push(word);
            }
        }
    }
    Ok(entries.into_iter().map(|address| address & !1).collect())
}

/// Reads an LSDA value in the DWARF exception-header `encoding`, which must
/// be absolute and direct.
fn read_encoded(
    reader: &mut gimli::EndianSlice<'_, gimli::LittleEndian>,
    encoding: u8,
) -> Option<u64> {
    use gimli::Reader as _;
    if encoding & 0xf0 != 0 {
        return None;
    }
    match encoding {
        0x00 | 0x04 => reader.read_u64().ok(),
        0x01 => reader.read_uleb128().ok(),
        0x02 => reader.read_u16().ok().map(u64::from),
        0x03 => reader.read_u32().ok().map(u64::from),
        0x09 => reader.read_sleb128().ok().map(i64::cast_unsigned),
        0x0a => reader.read_i16().ok().map(|v| i64::from(v).cast_unsigned()),
        0x0b => reader.read_i32().ok().map(|v| i64::from(v).cast_unsigned()),
        0x0c => reader.read_i64().ok().map(i64::cast_unsigned),
        _ => None,
    }
}

/// Where an LSDA puts its function's landing pads.
#[derive(Clone, Debug, PartialEq, Eq)]
enum LandingPads {
    /// At these addresses.
    At(Vec<u64>),
    /// Somewhere in the function, relative to whose start the LSDA names
    /// them, in a way this does not read: the LSDA is truncated or encodes
    /// its call-site table otherwise.
    InFunction,
    /// Anywhere: the LSDA gives its own landing-pad base, as LLVM does for a
    /// function split into fragments with an FDE each.
    Anywhere,
}

/// The DWARF exception-header encoding of an omitted value.
const OMIT: u8 = 0xff;

/// Where the LSDA `bytes` put the landing pads of the function at `start`.
fn landing_pads(bytes: &[u8], start: u64) -> LandingPads {
    use gimli::Reader as _;
    let mut lsda = gimli::EndianSlice::new(bytes, gimli::LittleEndian);
    match lsda.read_u8() {
        Ok(OMIT) => call_sites(lsda, start).map_or(LandingPads::InFunction, LandingPads::At),
        Ok(_) => LandingPads::Anywhere,
        Err(_) => LandingPads::InFunction,
    }
}

/// The landing pads that the rest of an LSDA, after its omitted landing-pad
/// base, names for the function at `start`, if this reads them.
fn call_sites(
    mut lsda: gimli::EndianSlice<'_, gimli::LittleEndian>,
    start: u64,
) -> Option<Vec<u64>> {
    use gimli::Reader as _;
    if lsda.read_u8().ok()? != OMIT {
        lsda.read_uleb128().ok()?;
    }
    let encoding = lsda.read_u8().ok()?;
    let length = usize::try_from(lsda.read_uleb128().ok()?).ok()?;
    let mut table = lsda.split(length).ok()?;
    let mut pads = Vec::new();
    while !table.is_empty() {
        read_encoded(&mut table, encoding)?;
        read_encoded(&mut table, encoding)?;
        let pad = read_encoded(&mut table, encoding)?;
        table.read_uleb128().ok()?;
        if pad != 0 {
            pads.push(start.wrapping_add(pad));
        }
    }
    Some(pads)
}

/// The landing pads of `functions`, each a range and where its LSDA puts
/// them, and the sorted, disjoint ranges in which any address may be one:
/// the functions whose pads are unknown, or all executable `sections` if an
/// LSDA may put them anywhere.
fn unwind_targets(
    functions: impl IntoIterator<Item = (Range<u64>, LandingPads)>,
    sections: &[Executable<'_>],
) -> (Vec<u64>, Vec<Range<u64>>) {
    let mut pads = Vec::new();
    let mut opaque = Vec::new();
    for (function, landing_pads) in functions {
        match landing_pads {
            LandingPads::At(at) => pads.extend(at),
            LandingPads::InFunction => opaque.push(function),
            LandingPads::Anywhere => {
                return (
                    pads,
                    sections
                        .iter()
                        .map(|section| section.vaddr..section.end())
                        .collect(),
                );
            }
        }
    }
    opaque.sort_unstable_by_key(|range| range.start);
    opaque.dedup_by(|next, previous| {
        let overlapping = next.start <= previous.end;
        if overlapping {
            previous.end = previous.end.max(next.end);
        }
        overlapping
    });
    (pads, opaque)
}

/// The code that control flow reaches outside the FDEs, from addresses known
/// to hold code.
struct Descent<'a, 'data> {
    sections: &'a [Executable<'data>],
    /// The FDEs' code ranges, sorted and disjoint.
    fdes: &'a [Range<u64>],
    /// The runs of instructions decoded so far, from their starts to their
    /// ends: each from an entry until control flow ends or reaches other code.
    runs: BTreeMap<u64, u64>,
    /// The starts of the instructions in `runs`.
    starts: BTreeSet<u64>,
}

impl Descent<'_, '_> {
    /// Decodes the code that control flow reaches from `entries`, following
    /// the direct targets in it, and scans it with `scan`.
    fn run(&mut self, entries: impl IntoIterator<Item = u64>, scan: &mut Scan) -> Result<()> {
        let mut work: Vec<u64> = entries.into_iter().collect();
        work.reverse();
        while let Some(entry) = work.pop() {
            self.descend(entry, scan, &mut work)?;
        }
        Ok(())
    }

    /// Decodes the code that flow reaches from `entry` without jumping,
    /// unless other code already covers it, adding the direct targets in it to
    /// `work`.
    fn descend(&mut self, entry: u64, scan: &mut Scan, work: &mut Vec<u64>) -> Result<()> {
        scan.restart();
        let mut start = entry;
        // Flow that falls off the end of a section continues in the next one,
        // if one starts there, as the same instruction stream. Past the end of
        // executable code it is dead: it follows a call that does not return,
        // an exit syscall, or the `jalr t1` of a PLT entry, whose padding `nop`
        // ends the code when lld places `.plt` last.
        while let Some(end) = self.decode(start, entry, scan, work)? {
            start = end;
        }
        Ok(())
    }

    /// Decodes the run of instructions from `start`, in flow from `entry`,
    /// unless other code already covers it, adding the direct targets in it to
    /// `work`. Returns the end of its section if flow falls through it.
    fn decode(
        &mut self,
        start: u64,
        entry: u64,
        scan: &mut Scan,
        work: &mut Vec<u64>,
    ) -> Result<Option<u64>> {
        let Some(section) = section_of(self.sections, start) else {
            return Ok(None);
        };
        let fde = self.fdes.partition_point(|range| range.end <= start);
        let next_fde = match self.fdes.get(fde) {
            Some(range) if range.start <= start => return Ok(None),
            Some(range) => range.start,
            None => u64::MAX,
        };
        if start & 1 != 0 || self.starts.contains(&start) {
            return Ok(None);
        }
        if self
            .runs
            .range(..start)
            .next_back()
            .is_some_and(|(_, &end)| start < end)
        {
            return Err(unsupported(start, "jump target inside an instruction"));
        }
        let next_run = self
            .runs
            .range(start..)
            .next()
            .map_or(u64::MAX, |(&start, _)| start);
        let limit = section.end().min(next_fde).min(next_run);
        let context = |error| match error {
            Error::UnsupportedExecutable(reason) => Error::UnsupportedExecutable(format!(
                "{reason}, in code without unwind information reached from {entry:#x}"
            )),
            error => error,
        };
        let mut pc = start;
        let mut falls_through = true;
        while pc < limit {
            let rest = &section.bytes[usize::try_from(pc - section.vaddr).unwrap()..];
            let width = match *rest {
                [lo, _, ..] if lo & 3 != 3 => 2,
                [_, _, _, _, ..] => 4,
                _ => 5,
            };
            if width > limit - pc {
                let reason = if limit == section.end() {
                    "truncated instruction"
                } else {
                    "instruction overlapping other code"
                };
                return Err(context(unsupported(pc, reason)));
            }
            let site = if width == 4 {
                word_site(u32::from_le_bytes(*rest.first_chunk().unwrap()), pc)
            } else {
                compressed_site(u16::from_le_bytes(*rest.first_chunk().unwrap()), pc)
            };
            site.map_err(context)?;
            self.starts.insert(pc);
            work.extend(scan.step(rest, pc));
            pc += width;
            if ends_flow(rest) {
                falls_through = false;
                break;
            }
        }
        self.runs.insert(start, pc);
        Ok((falls_through && pc == section.end()).then_some(pc))
    }
}

/// Sorts `ranges` by address and merges those adjacent both in memory and in
/// the file: they are one instruction stream, so rewriting tracks an LR/SC
/// loop across them and a widened site may absorb a neighbor across them.
fn coalesce(mut ranges: Vec<TextSectionInfo>) -> Vec<TextSectionInfo> {
    ranges.sort_unstable_by_key(|range| range.vaddr);
    ranges.dedup_by(|next, previous| {
        let contiguous = previous.vaddr.checked_add(previous.size) == Some(next.vaddr)
            && previous.file_offset.checked_add(previous.size) == Some(next.file_offset);
        if contiguous {
            previous.size += next.size;
        }
        contiguous
    });
    ranges
}

/// The code ranges of `file` and the addresses code may jump to, as the
/// [module docs](self) describe.
fn code(file: &object::File<'_>) -> Result<Code> {
    let object::File::Elf64(elf) = file else {
        unreachable!()
    };
    let endian = elf.endian();
    let e_type = elf.elf_header().e_type(endian);
    if !matches!(e_type, object::elf::ET_EXEC | object::elf::ET_DYN) {
        return Err(Error::UnsupportedExecutable(format!(
            "RV64 ELF type {e_type:#x} is neither ET_EXEC nor ET_DYN"
        )));
    }
    let sections = executable_sections(file)?;
    let fdes = fdes(file)?;
    let relocations = relocations(elf)?;
    let startup = startup_code(elf, &relocations)?;
    // An entry point of 0 means there is none, as in most shared objects.
    let entry = Some(file.entry())
        .filter(|&entry| entry != 0)
        .map(|entry| entry & !1);
    // Any defined symbol but a mapping symbol, a file or a TLS offset may name
    // code, whatever section defines it, and a jump to it clears bit 0. An
    // absolute symbol in an `ET_DYN` file names an address in it only under
    // musl, which adds the load bias to its value, unlike glibc.
    let fixed = e_type == object::elf::ET_EXEC;
    let (uncertain, symbols): (Vec<_>, Vec<_>) = elf
        .symbols()
        .chain(elf.dynamic_symbols())
        .filter(|s| {
            !s.is_undefined()
                && !matches!(s.kind(), object::SymbolKind::File | object::SymbolKind::Tls)
                && mapping(s).is_none()
        })
        .partition(|s| !fixed && s.section() == object::SymbolSection::Absolute);
    let mut scan = Scan::default();
    // A mapping symbol outside the executable sections, even an absolute
    // one, marks no code there.
    let mapped = elf.symbols().any(|s| {
        mapping(&s).is_some()
            && sections
                .iter()
                .any(|section| s.section_index() == Some(section.index))
    });
    let ranges = if mapped {
        let ranges = coalesce(mapped_ranges(elf, &sections)?);
        let mut end = None;
        for range in &ranges {
            // Code runs on into a range that starts where the last one ends,
            // though not next to it in the file.
            if end != Some(range.vaddr) {
                scan.restart();
            }
            scan.resume(super::section_slice(elf.data(), range)?, range.vaddr);
            end = range.vaddr.checked_add(range.size);
        }
        ranges
    } else {
        let fde_ranges = fde_ranges(&fdes, &sections);
        for range in &fde_ranges {
            let section = section_of(&sections, range.start).unwrap();
            let offset = usize::try_from(range.start - section.vaddr).unwrap();
            let size = usize::try_from(range.end - range.start).unwrap();
            scan.range(&section.bytes[offset..offset + size], range.start);
        }
        let functions = symbols.iter().filter(|s| {
            matches!(
                s.elf_symbol().st_type(),
                object::elf::STT_FUNC | object::elf::STT_GNU_IFUNC
            )
        });
        let entries: BTreeSet<u64> = functions
            .map(|s| s.address() & !1)
            .chain(entry)
            .chain(startup.iter().copied())
            .chain(scan.targets.iter().copied())
            .collect();
        let mut descent = Descent {
            sections: &sections,
            fdes: &fde_ranges,
            runs: BTreeMap::new(),
            starts: BTreeSet::new(),
        };
        descent.run(entries, &mut scan)?;
        let runs = descent.runs.into_iter().map(|(start, end)| start..end);
        coalesce(
            fde_ranges
                .iter()
                .cloned()
                .chain(runs)
                .map(|range| section_of(&sections, range.start).unwrap().info(&range))
                .collect(),
        )
    };
    if ranges.is_empty() {
        return Err(Error::UnsupportedExecutable(
            "missing RV64 code sections".into(),
        ));
    }
    let mut certain = scan.targets;
    certain.extend(symbols.iter().map(|s| s.address() & !1));
    certain.extend(entry);
    certain.extend(startup);
    certain.extend(fdes.iter().map(|fde| fde.start));
    let mut possible = scan.materialized;
    possible.extend(certain.iter().copied());
    possible.extend(uncertain.iter().map(|s| s.address() & !1));
    possible.extend(
        relocations
            .iter()
            .filter_map(|r| r.value.or(r.uncertain))
            .map(|value| value & !1),
    );
    // An LSDA this cannot find is taken to name pads in its function, as
    // every LSDA that GCC emits does.
    let functions = fdes.iter().map(|fde| {
        let pads = match fde.lsda {
            None => LandingPads::At(Vec::new()),
            Some(gimli::Pointer::Direct(lsda)) => image_bytes(elf, lsda)
                .map_or(LandingPads::InFunction, |bytes| {
                    landing_pads(bytes, fde.start)
                }),
            Some(gimli::Pointer::Indirect(_)) => LandingPads::InFunction,
        };
        (fde.start..fde.end, pads)
    });
    let (pads, opaque) = unwind_targets(functions, &sections);
    possible.extend(pads);
    Ok(Code {
        ranges,
        targets: Targets {
            certain,
            possible,
            opaque,
        },
    })
}

/// Rewrites `code` in `buf` with trampolines at `bases`, in the order that
/// [`rewrite_range`] prefers them, returning them.
fn gates_at(
    buf: &mut [u8],
    code: &Code,
    bases: &[u64],
) -> core::result::Result<Vec<Trampoline>, Failure> {
    let mut trampolines: Vec<_> = bases.iter().copied().map(Trampoline::at).collect();
    let mut lr_sc = LrSc::default();
    let mut previous_end = None;
    for range in &code.ranges {
        // An LR/SC loop may continue into code adjacent in memory.
        if previous_end != Some(range.vaddr) {
            lr_sc = LrSc::default();
        }
        previous_end = range.vaddr.checked_add(range.size);
        rewrite_range(
            super::section_slice_mut(buf, range)?,
            range.vaddr,
            &code.targets,
            &mut lr_sc,
            &mut trampolines,
        )?;
    }
    Ok(trampolines)
}

/// A rewritten image and its trampolines.
struct Rewritten {
    image: Vec<u8>,
    trampolines: Vec<Trampoline>,
}

/// Rewrites `code` in a copy of `image` with a trampoline in the pages right
/// below `image_start`, so that it ends there. Given `upper`, a second
/// trampoline there takes the sites that the lower one does not reach.
///
/// The gates may depend on the lower trampoline's address: a compressed site
/// within `c.j` reach of its gate needs no widening, and with an upper
/// trampoline, which sites the lower one reaches. So this tries a one-page
/// lower trampoline, then as many pages as its gates last needed until they
/// fit. The number of pages only grows, and no larger than the gates with
/// every site widened, so this ends, usually at the first or second try.
/// Gates that need fewer pages than were tried are padded to fill them. A
/// site out of reach of a gate within the pages tried rules out more pages
/// too, as they only move the lower gates further away; one whose lower gate
/// overflowed them into the image instead asks for enough pages to hold that
/// gate.
fn below_image(
    image: &[u8],
    code: &Code,
    image_start: u64,
    upper: Option<u64>,
) -> core::result::Result<Rewritten, Failure> {
    let page = super::TRAMPOLINE_PAGE_SIZE;
    let mut pages = 1;
    loop {
        let base = image_start.wrapping_sub(pages * page);
        let bases: Vec<_> = core::iter::once(base).chain(upper).collect();
        let mut rewritten = image.to_vec();
        let mut trampolines = match gates_at(&mut rewritten, code, &bases) {
            Err(Failure::Far { gates, .. }) if gates[0].wrapping_sub(base) >= pages * page => {
                pages = gates[0].wrapping_sub(base) / page + 1;
                continue;
            }
            result => result?,
        };
        let lower = &mut trampolines[0].gates;
        let needed = (lower.len() as u64).div_ceil(page);
        if needed <= pages {
            if needed != 0 {
                lower.resize(usize::try_from(pages * page).unwrap(), 0);
            }
            return Ok(Rewritten {
                image: rewritten,
                trampolines,
            });
        }
        pages = needed;
    }
}

/// Formats an address relative to an `ET_DYN` file's load bias, which may be
/// negative.
fn relative(address: u64) -> String {
    let signed = address.cast_signed();
    if signed < 0 {
        format!("-{:#x}", signed.unsigned_abs())
    } else {
        format!("{signed:#x}")
    }
}

/// How far a site may be from its gate, for errors.
const REACH: &str = "the ±1 MiB jal reach, or the ±2 KiB c.j reach for a compressed site with no \
                   neighbor to widen it over";

/// Rewrites the RV64 ELF `file`, parsed from `input_binary` with its program
/// headers perhaps realigned, placing its trampoline where every site
/// reaches it: right below the image for an `ET_DYN` file if possible, else
/// past the image's end. An `ET_DYN` file whose sites neither placement
/// serves alone gets both trampolines.
pub(super) fn rewrite_elf(input_binary: &[u8], file: &object::File<'_>) -> Result<Vec<u8>> {
    let object::File::Elf64(elf) = file else {
        unreachable!()
    };
    let code = code(file)?;
    let image = elf.data();
    let past_end =
        super::find_addr_for_trampoline_code(file, litebox_trampoline::TargetHost::Linux)?.addr();
    let image_start = if elf.elf_header().e_type(elf.endian()) == object::elf::ET_DYN {
        let image_start = super::elf_load_segments(file)
            .iter()
            .map(|segment| segment.vaddr)
            .min()
            .ok_or_else(|| Error::ParseError("no PT_LOAD segments found".into()))?
            & !(super::TRAMPOLINE_PAGE_SIZE - 1);
        match below_image(image, &code, image_start, None) {
            Ok(rewritten) => return Ok(footer(input_binary, rewritten)),
            Err(Failure::Refused(error)) => return Err(error),
            Err(Failure::Far { .. }) => Some(image_start),
        }
    } else {
        None
    };
    let mut rewritten = image.to_vec();
    let far = match gates_at(&mut rewritten, &code, &[past_end]) {
        Ok(trampolines) => {
            return Ok(footer(
                input_binary,
                Rewritten {
                    image: rewritten,
                    trampolines,
                },
            ));
        }
        Err(Failure::Refused(error)) => return Err(error),
        Err(Failure::Far { site, gates }) => (site, gates[0]),
    };
    let Some(image_start) = image_start else {
        let (site, gate) = far;
        return Err(Error::UnsupportedExecutable(format!(
            "RV64 at {site:#x}: out of reach of its gate at {gate:#x} past the image's end \
             ({REACH}); sites that far from a non-PIE executable's end are not yet supported"
        )));
    };
    match below_image(image, &code, image_start, Some(past_end)) {
        Ok(rewritten) => Ok(footer(input_binary, rewritten)),
        Err(Failure::Refused(error)) => Err(error),
        Err(Failure::Far { site, gates }) => Err(Error::UnsupportedExecutable(format!(
            "RV64 at {site:#x}: out of reach of both its gate at {} in the trampoline below the \
             image and its gate at {:#x} in the one past the image's end ({REACH}); sites that far \
             from both ends of an image are not yet supported",
            relative(gates[0]),
            gates[1]
        ))),
    }
}

/// The rewritten ELF with `rewritten`'s nonempty trampolines appended, or the
/// original one with an empty footer if there are none.
fn footer(input_binary: &[u8], rewritten: Rewritten) -> Vec<u8> {
    let Rewritten {
        mut image,
        mut trampolines,
    } = rewritten;
    trampolines.retain(|trampoline| !trampoline.gates.is_empty());
    match &mut trampolines[..] {
        [] => return super::elf_with_empty_footer(input_binary),
        [single] => append_trampoline_footer(&mut image, &mut single.gates, single.base, false),
        [lower, upper] => {
            // Each code block starts on a page of its own, the lower one first,
            // and the headers follow in the same order.
            let headers = [lower, upper].map(|trampoline| {
                image.resize(image.len().next_multiple_of(TRAMPOLINE_FILE_ALIGNMENT), 0);
                let header = TrampolineHeader64 {
                    magic: *TRAMPOLINE_PAIR_MAGIC,
                    file_offset: (image.len() as u64).into(),
                    vaddr: trampoline.base.into(),
                    trampoline_size: (trampoline.gates.len() as u64).into(),
                };
                image.extend_from_slice(&trampoline.gates);
                header
            });
            for header in headers {
                image.extend_from_slice(header.as_bytes());
            }
        }
        _ => unreachable!("at most two trampolines"),
    }
    image
}

#[cfg(test)]
mod tests {
    use super::*;

    const A0: u32 = 10;
    const A1: u32 = 11;
    const A2: u32 = 12;
    /// An FP register numbered like gp.
    const F3: u32 = 3;
    const ADDI_A0_GP: u32 = i_type(0, GP, 0, A0, 0x13);

    const fn r_type(funct7: u32, rs2: u32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
        funct7 << 25 | rs2 << RS2 | rs1 << RS1 | funct3 << 12 | rd << RD | opcode
    }

    const fn i_type(imm: u32, rs1: u32, funct3: u32, rd: u32, opcode: u32) -> u32 {
        imm << 20 | rs1 << RS1 | funct3 << 12 | rd << RD | opcode
    }

    const fn s_type(imm: u32, rs2: u32, rs1: u32, funct3: u32, opcode: u32) -> u32 {
        (imm >> 5) << 25 | rs2 << RS2 | rs1 << RS1 | funct3 << 12 | (imm & 31) << RD | opcode
    }

    #[derive(Debug, PartialEq)]
    enum Class {
        Native,
        Gate(&'static [u32]),
        Rejected,
    }

    fn class(word: u32) -> Class {
        match word_site(word, 0) {
            Ok(Site::Native) => Class::Native,
            Ok(Site::Gate(GateKind::Gp { fields, .. })) => Class::Gate(fields),
            Ok(Site::Gate(kind)) => panic!("{word:#010x}: {kind:?}"),
            Err(_) => Class::Rejected,
        }
    }

    type Rewrite<T> = core::result::Result<T, Failure>;

    /// [`rewrite_range`] with a single trampoline at `base`, holding `gates`.
    fn rewrite_at(
        bytes: &mut [u8],
        start: u64,
        base: u64,
        targets: &Targets,
        lr_sc: &mut LrSc,
        gates: &mut Vec<u8>,
    ) -> Rewrite<()> {
        let mut trampolines = [Trampoline {
            base,
            gates: core::mem::take(gates),
        }];
        let result = rewrite_range(bytes, start, targets, lr_sc, &mut trampolines);
        *gates = core::mem::take(&mut trampolines[0].gates);
        result
    }

    /// Certain jump targets.
    fn targets(addresses: &[u64]) -> Targets {
        let certain: BTreeSet<u64> = addresses.iter().copied().collect();
        Targets {
            possible: certain.clone(),
            certain,
            opaque: Vec::new(),
        }
    }

    fn rewrite(words: &[u32]) -> Rewrite<Vec<u32>> {
        let mut code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut gates = Vec::new();
        rewrite_at(
            &mut code,
            0,
            0x1000,
            &Targets::default(),
            &mut LrSc::default(),
            &mut gates,
        )?;
        Ok(gates
            .as_chunks()
            .0
            .iter()
            .map(|&w| u32::from_le_bytes(w))
            .collect())
    }

    #[test]
    fn floating_point_gp_operands_are_integer_fields() {
        use Class::{Gate, Native, Rejected};
        for (instruction, word, expected) in [
            ("fld f3, 8(gp)", i_type(8, GP, 3, F3, 0x07), Gate(&[RS1])),
            ("fsw f3, 8(gp)", s_type(8, F3, GP, 2, 0x27), Gate(&[RS1])),
            ("flh f3, 8(a0)", i_type(8, A0, 1, F3, 0x07), Rejected),
            (
                "fadd.d f3, f3, f3",
                r_type(0x01, F3, F3, 7, F3, 0x53),
                Native,
            ),
            ("fsqrt.d f3, f3", r_type(0x2d, 0, F3, 7, F3, 0x53), Native),
            (
                "fmadd.d f3, f3, f3, f3",
                r_type(F3 << 2 | 1, F3, F3, 7, F3, 0x43),
                Native,
            ),
            (
                "fadd.h f3, f3, f3",
                r_type(0x02, F3, F3, 7, F3, 0x53),
                Rejected,
            ),
            (
                "feq.d gp, f3, f3",
                r_type(0x51, F3, F3, 2, GP, 0x53),
                Rejected,
            ),
            (
                "fcvt.l.d gp, f3",
                r_type(0x61, 2, F3, 1, GP, 0x53),
                Rejected,
            ),
            ("fcvt.l.d a0, f3", r_type(0x61, 2, F3, 1, A0, 0x53), Native),
            (
                "fcvt.d.l f3, gp",
                r_type(0x69, 2, GP, 7, F3, 0x53),
                Gate(&[RS1]),
            ),
            (
                "fmv.x.d gp, f3",
                r_type(0x71, 0, F3, 0, GP, 0x53),
                Gate(&[RD]),
            ),
            (
                "fclass.d gp, f3",
                r_type(0x71, 0, F3, 1, GP, 0x53),
                Gate(&[RD]),
            ),
            (
                "fmv.d.x f3, gp",
                r_type(0x79, 0, GP, 0, F3, 0x53),
                Gate(&[RS1]),
            ),
            // Zfa: fli.d's rs1 field is an immediate, here 3.
            ("fli.d f3, 3", r_type(0x79, 1, 3, 0, F3, 0x53), Rejected),
            (
                "fmvh.x.d a0, f3",
                r_type(0x71, 1, F3, 0, A0, 0x53),
                Rejected,
            ),
        ] {
            assert_eq!(class(word), expected, "{instruction}");
        }
    }

    #[test]
    fn amos_and_csr_accesses_run_natively_without_gp() {
        use Class::{Native, Rejected};
        for (instruction, word, expected) in [
            (
                "amoadd.w a0, a1, (a2)",
                r_type(0, A1, A2, 2, A0, 0x2f),
                Native,
            ),
            (
                "amoswap.d.aqrl a0, a1, (a2)",
                r_type(0x07, A1, A2, 3, A0, 0x2f),
                Native,
            ),
            ("lr.d a0, (a2)", r_type(LR << 2, 0, A2, 3, A0, 0x2f), Native),
            (
                "sc.d a0, a1, (a2)",
                r_type(SC << 2, A1, A2, 3, A0, 0x2f),
                Native,
            ),
            (
                "amoadd.w gp, a1, (a2)",
                r_type(0, A1, A2, 2, GP, 0x2f),
                Rejected,
            ),
            (
                "amoadd.w a0, gp, (a2)",
                r_type(0, GP, A2, 2, A0, 0x2f),
                Rejected,
            ),
            (
                "lr.w a0, (gp)",
                r_type(LR << 2, 0, GP, 2, A0, 0x2f),
                Rejected,
            ),
            (
                "lr.w with rs2",
                r_type(LR << 2, A1, A2, 2, A0, 0x2f),
                Rejected,
            ),
            (
                "amocas.w a0, a1, (a2)",
                r_type(0x05 << 2, A1, A2, 2, A0, 0x2f),
                Rejected,
            ),
            (
                "amoadd.b a0, a1, (a2)",
                r_type(0, A1, A2, 0, A0, 0x2f),
                Rejected,
            ),
            ("frcsr a0", i_type(3, 0, 2, A0, 0x73), Native),
            // The immediate forms hold a constant, here 3, in rs1.
            ("csrrwi a0, fcsr, 3", i_type(3, 3, 5, A0, 0x73), Native),
            ("frcsr gp", i_type(3, 0, 2, GP, 0x73), Rejected),
            ("fscsr gp", i_type(3, GP, 1, 0, 0x73), Rejected),
            ("wfi", 0x1050_0073, Rejected),
        ] {
            assert_eq!(class(word), expected, "{instruction}");
        }
    }

    const NOP: u32 = 0x13;
    const ECALL: u32 = 0x73;
    const LR_W: u32 = r_type(LR << 2, 0, A2, 2, A0, 0x2f);
    const SC_W: u32 = r_type(SC << 2, A1, A2, 2, A0, 0x2f);

    const fn bnez_a0(offset: i32) -> u32 {
        let imm = offset.cast_unsigned();
        (imm >> 12 & 1) << 31
            | (imm >> 5 & 0x3f) << 25
            | A0 << RS1
            | 1 << 12
            | (imm >> 1 & 15) << 8
            | (imm >> 11 & 1) << 7
            | 0x63
    }

    #[test]
    fn gates_stay_outside_constrained_lr_sc_loops() {
        let (lr, sc) = (LR_W, SC_W);
        // A gate between an LR and an SC is refused, even when another SC lies
        // between them, since a branch may skip that one.
        assert!(rewrite(&[lr, ADDI_A0_GP, sc]).is_err());
        assert!(rewrite(&[lr, sc, ADDI_A0_GP, sc]).is_err());
        assert!(rewrite(&[lr, sc, ADDI_A0_GP]).is_ok());
        // A gate covered by a backward jump or branch to the LR, or to before
        // it, may run when the loop retries, whether the gate lies before the
        // LR or after the SC.
        assert!(rewrite(&[lr, sc, ADDI_A0_GP, bnez_a0(-12)]).is_err());
        assert!(rewrite(&[ADDI_A0_GP, lr, sc, bnez_a0(-12)]).is_err());
        assert!(rewrite(&[ADDI_A0_GP, lr, sc, bnez_a0(-8), ADDI_A0_GP]).is_ok());
        assert!(rewrite(&[NOP, lr, sc, bnez_a0(-8), ADDI_A0_GP, bnez_a0(-20)]).is_err());
        // So may a gate reached through a chain of backward jumps or branches.
        let chained = [lr, bnez_a0(8), bnez_a0(-8), sc, ADDI_A0_GP, bnez_a0(-12)];
        assert!(rewrite(&chained).is_err());
        let chained = [NOP, ADDI_A0_GP, bnez_a0(-8), lr, sc, bnez_a0(-12)];
        assert!(rewrite(&chained).is_err());
        // Loops that never reach the LR don't retry it.
        assert!(rewrite(&[lr, sc, ADDI_A0_GP, bnez_a0(-4)]).is_ok());
        // The ecall that a gate replaces already broke any loop around it.
        assert!(rewrite(&[lr, ECALL, sc, bnez_a0(-12)]).is_ok());
        // A constrained loop spans at most 16 instructions, so a longer one
        // may contain a gate.
        let mut words = [NOP; 17];
        words[12..].copy_from_slice(&[lr, sc, ADDI_A0_GP, bnez_a0(-60), NOP]);
        assert!(rewrite(&words[..16]).is_err());
        words[12..].copy_from_slice(&[NOP, lr, sc, ADDI_A0_GP, bnez_a0(-64)]);
        assert!(rewrite(&words).is_ok());
        let mut words = [NOP; 17];
        words[0] = lr;
        words[14..16].copy_from_slice(&[ADDI_A0_GP, sc]);
        assert!(rewrite(&words[..16]).is_err());
        words[14..].copy_from_slice(&[NOP, ADDI_A0_GP, sc]);
        assert!(rewrite(&words).is_ok());
        // An instruction absorbed by a widened site counts toward the 16 too.
        let site = u32::from(C_MV_GP_A5) | u32::from(C_LI_A0) << 16;
        let mut words = [NOP; 16];
        words[..4].copy_from_slice(&[lr, sc, bnez_a0(-8), site]);
        words[14] = bnez_a0(-56);
        assert!(rewrite(&words[..15]).is_err());
        words[14] = NOP;
        words[15] = bnez_a0(-60);
        assert!(rewrite(&words).is_ok());
    }

    #[test]
    fn lr_sc_loops_continue_into_virtually_adjacent_code() {
        // The loop's LR ends one range, and the rest of it starts another.
        let words = [LR_W, NOP, ADDI_A0_GP, SC_W, bnez_a0(-12)];
        let buf: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let rewrite = |vaddr| {
            let range = |file_offset, vaddr, size| TextSectionInfo {
                vaddr,
                file_offset,
                size,
            };
            let code = Code {
                ranges: alloc::vec![range(0, 0x1000, 4), range(8, vaddr, 12)],
                targets: Targets::default(),
            };
            gates_at(&mut buf.clone(), &code, &[0x2000])
        };
        // Ranges adjacent in memory, though not in the file, form one stream;
        // a gap in memory ends it.
        assert!(rewrite(0x1004).is_err());
        assert!(rewrite(0x1008).is_ok());
    }

    #[test]
    fn jumps_into_instructions_are_refused() {
        let code = NOP.to_le_bytes();
        let rewrite = |target| {
            rewrite_at(
                &mut code.clone(),
                0,
                0x1000,
                &targets(&[target]),
                &mut LrSc::default(),
                &mut Vec::new(),
            )
        };
        // The nop's upper half may start an instruction stream of its own.
        assert!(rewrite(2).is_err());
        assert!(rewrite(0).is_ok());
    }

    #[test]
    fn non_temporal_hints_stay_native() {
        assert!(matches!(word_site(0x0030_0033, 0), Ok(Site::Native))); // ntl.pall
        assert!(matches!(compressed_site(0x900e, 0), Ok(Site::Native))); // c.ntl.pall
    }

    #[test]
    fn compressed_stack_accesses_through_gp_expand_exactly() {
        for (instruction, half, expanded) in [
            ("c.lwsp gp, 164(sp)", 0x519a, 0x0a41_2183),
            ("c.ldsp gp, 360(sp)", 0x71b6, 0x1681_3183),
            ("c.swsp gp, 196(sp)", 0xc38e, 0x0c31_2223),
            ("c.sdsp gp, 328(sp)", 0xe68e, 0x1431_3423),
        ] {
            let Ok(Site::Gate(GateKind::Gp { word, .. })) = compressed_site(half, 0) else {
                panic!("{instruction} is not a gp site");
            };
            assert_eq!(word, expanded, "{instruction}");
        }
    }

    #[test]
    fn compressed_gate_reach_ends_at_2046_bytes() {
        let mut code = [0x0e, 0x85, 0x82, 0x80]; // c.mv a0,gp; ret
        let mut out_of_range = code;
        // Gates are 4-byte aligned, so the site is not.
        rewrite_at(
            &mut code,
            2,
            2048,
            &Targets::default(),
            &mut LrSc::default(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(code[2..], [0x82, 0x80]);
        assert!(
            rewrite_at(
                &mut out_of_range,
                0,
                2048,
                &Targets::default(),
                &mut LrSc::default(),
                &mut Vec::new()
            )
            .is_err()
        );
    }

    #[test]
    fn direct_targets_decode_every_jump_and_branch_form() {
        for (instruction, pc, encoding, target) in [
            ("beq a0, a1, +0x16", 0x800, 0x00b5_0b63, Some(0x816)),
            ("bne a0, a1, -4", 0x804, 0xfeb5_1ee3, Some(0x800)),
            ("jal ra, +0x27f8", 0x808, 0x7f80_20ef, Some(0x3000)),
            ("jal zero, -0x1800", 0x2000, 0x801f_e06f, Some(0x800)),
            ("c.j -0xc", 0x80c, 0xbfd5, Some(0x800)),
            ("c.beqz a5, -0xe", 0x80e, 0xdbed, Some(0x800)),
            ("c.bnez a5, +6", 0x810, 0xe399, Some(0x816)),
            ("jalr ra, 0(a0)", 0x800, 0x0005_00e7, None),
            ("c.jr ra", 0x800, 0x8082, None),
        ] {
            let bytes = u32::to_le_bytes(encoding);
            assert_eq!(direct_target(&bytes, pc), target, "{instruction}");
        }
    }

    const C_LD_A5: u16 = 0x679c; // c.ld a5, 8(a5)
    const C_MV_GP_A5: u16 = 0x81be; // c.mv gp, a5
    const C_LI_A0: u16 = 0x4505; // c.li a0, 1
    /// Out of `c.j` reach of every site.
    const FAR: u64 = 0x1000;

    /// Rewrites the code `halves` at pc 0 with the gates at [`FAR`], returning
    /// the code and gates.
    fn widen(halves: &[u16], targets: &Targets) -> Rewrite<(Vec<u8>, Vec<u8>)> {
        let mut code: Vec<u8> = halves.iter().flat_map(|h| h.to_le_bytes()).collect();
        let mut gates = Vec::new();
        rewrite_at(&mut code, 0, FAR, targets, &mut LrSc::default(), &mut gates)?;
        Ok((code, gates))
    }

    #[test]
    fn out_of_range_compressed_sites_absorb_a_neighbor() {
        let padded = |half: u16| u32::from(half) | 1 << 16; // the neighbor; c.nop
        let word = |bytes: &[u8]| u32::from_le_bytes(bytes[..4].try_into().unwrap());
        // The neighbor before the site runs first in the trampoline.
        let (code, gates) = widen(&[C_LD_A5, C_MV_GP_A5], &Targets::default()).unwrap();
        assert_eq!(direct_target(&code, 0), Some(FAR));
        assert_eq!(word(&gates), padded(C_LD_A5));
        // A jump to the site rules that out, so the trampoline runs the
        // neighbor after the site once the gate is done, then jumps back past
        // the original neighbor.
        let (code, gates) = widen(&[C_LD_A5, C_MV_GP_A5, C_LI_A0], &targets(&[2])).unwrap();
        assert_eq!(code[..2], C_LD_A5.to_le_bytes());
        assert_eq!(direct_target(&code[2..], 2), Some(FAR));
        let tail = gates.len() - 8;
        assert_eq!(word(&gates[tail..]), padded(C_LI_A0));
        assert_eq!(
            direct_target(&gates[tail + 4..], FAR + tail as u64 + 4),
            Some(6)
        );
        // With jumps to both the site and the instruction after it, neither
        // neighbor can be absorbed.
        assert!(widen(&[C_LD_A5, C_MV_GP_A5, C_LI_A0], &targets(&[2, 4])).is_err());
    }

    #[test]
    fn compressed_sites_take_a_trampoline_they_can_jump_to() {
        let rewrite = |halves: &[u16], start: u64, bases: &[u64]| {
            let mut code: Vec<u8> = halves.iter().flat_map(|h| h.to_le_bytes()).collect();
            let mut trampolines: Vec<_> = bases.iter().copied().map(Trampoline::at).collect();
            let targets = Targets::default();
            rewrite_range(
                &mut code,
                start,
                &targets,
                &mut LrSc::default(),
                &mut trampolines,
            )
            .map(|()| (code, trampolines))
        };
        // With no neighbor to widen it over, a site reaches only a gate
        // within `c.j` reach.
        let (code, trampolines) = rewrite(&[C_MV_GP_A5], 0, &[FAR, 0x100]).unwrap();
        assert_eq!(trampolines[0].gates.len(), 0);
        assert_eq!(direct_target(&code, 0), Some(0x100));
        assert!(matches!(
            rewrite(&[C_MV_GP_A5], 0, &[FAR]),
            Err(Failure::Far { site: 0, .. })
        ));
        // A `c.j` at the site would reach the gate proper past a neighbor
        // before it, so the neighbor after it is absorbed instead.
        let (code, trampolines) =
            rewrite(&[C_LD_A5, C_MV_GP_A5, C_LI_A0], 0x1000, &[0x800]).unwrap();
        assert_eq!(code[..2], C_LD_A5.to_le_bytes());
        assert_eq!(direct_target(&code[2..], 0x1002), Some(0x800));
        let gates = &trampolines[0].gates;
        let tail = gates.len() - 8;
        assert_eq!(gates[tail..tail + 2], C_LI_A0.to_le_bytes());
        assert_eq!(
            direct_target(&gates[tail + 4..], 0x800 + tail as u64 + 4),
            Some(0x1006)
        );
    }

    #[test]
    fn widening_absorbs_only_movable_compressed_neighbors() {
        const RET: u16 = 0x8082;
        const C_J: u16 = 0xa001;
        const C_UNIMP: u16 = 0;
        const C_EBREAK: u16 = 0x9002;
        for (case, halves) in [
            ("control transfers", &[C_J, C_MV_GP_A5, RET][..]),
            ("traps", &[C_EBREAK, C_MV_GP_A5, C_UNIMP]),
            // c.lwsp x0, 0(sp); c.addi16sp sp, 0
            (
                "reserved loads and immediates",
                &[0x4002, C_MV_GP_A5, 0x6101],
            ),
            // c.addiw x0, 1; the reserved C.MISC-ALU form 0x9c41
            ("other reserved encodings", &[0x2005, C_MV_GP_A5, 0x9c41]),
            ("adjacent sites", &[C_MV_GP_A5, C_MV_GP_A5]),
            // addi a0, sp, 0, whose upper half alone would be c.nop, and the
            // end of the code.
            ("no compressed neighbors", &[0x0513, 0x0001, C_MV_GP_A5]),
        ] {
            assert!(widen(halves, &Targets::default()).is_err(), "{case}");
        }
    }

    #[test]
    fn direct_targets_are_collected_across_mixed_widths() {
        // c.li a0, 1; c.bnez a5, -2; jal zero, +6
        let code = [0x05, 0x45, 0xfd, 0xff, 0x6f, 0x00, 0x60, 0x00];
        let mut scan = Scan::default();
        scan.range(&code, 0x100);
        assert_eq!(scan.targets, BTreeSet::from([0x100, 0x10a]));
    }

    #[test]
    fn rejects_truncated_code_and_unsupported_gp_control_transfers() {
        for (instruction, bytes) in [
            ("truncated ecall", &mut [0x73, 0x00][..]),
            ("c.jr gp", &mut [0x82, 0x81]),
            ("jalr ra, 0(gp)", &mut [0xe7, 0x80, 0x01, 0x00]),
        ] {
            assert!(
                rewrite_at(
                    bytes,
                    0,
                    0x100,
                    &Targets::default(),
                    &mut LrSc::default(),
                    &mut Vec::new()
                )
                .is_err(),
                "{instruction}"
            );
        }
    }

    /// A vector instruction, or with `funct6` holding nf, mew and mop, a
    /// vector load or store.
    const fn v_type(
        funct6: u32,
        vm: u32,
        vs2: u32,
        rs1: u32,
        funct3: u32,
        vd: u32,
        opcode: u32,
    ) -> u32 {
        funct6 << 26 | vm << 25 | vs2 << RS2 | rs1 << RS1 | funct3 << 12 | vd << RD | opcode
    }

    #[test]
    fn vector_fence_and_cache_block_operands_exclude_gp() {
        use Class::{Native, Rejected};
        // Vector register v3 and f3 are numbered like gp.
        const V3: u32 = 3;
        for (instruction, word, expected) in [
            ("vle8.v v3, (a0)", v_type(0, 1, 0, A0, 0, V3, 0x07), Native),
            ("vle8.v v1, (gp)", v_type(0, 1, 0, GP, 0, 1, 0x07), Rejected),
            (
                "vle64ff.v v1, (a0)",
                v_type(0, 1, 0x10, A0, 7, 1, 0x07),
                Native,
            ),
            ("vse64ff.v", v_type(0, 1, 0x10, A0, 7, 1, 0x27), Rejected),
            (
                "vlse32.v v1, (a0), a1",
                v_type(2, 1, A1, A0, 6, 1, 0x07),
                Native,
            ),
            (
                "vsse32.v v1, (a0), gp",
                v_type(2, 1, GP, A0, 6, 1, 0x27),
                Rejected,
            ),
            (
                "vluxei16.v v1, (a0), v3",
                v_type(1, 1, V3, A0, 5, 1, 0x07),
                Native,
            ),
            (
                "vl2re16.v v2, (a0)",
                v_type(1 << 3, 1, 8, A0, 5, 2, 0x07),
                Native,
            ),
            (
                "vs2r.v v2, (a0)",
                v_type(1 << 3, 1, 8, A0, 0, 2, 0x27),
                Native,
            ),
            (
                "vs2r.v with EEW 16",
                v_type(1 << 3, 1, 8, A0, 5, 2, 0x27),
                Rejected,
            ),
            ("vl3re8.v", v_type(2 << 3, 1, 8, A0, 0, 2, 0x07), Rejected),
            ("vlm.v v1, (a0)", v_type(0, 1, 0xb, A0, 0, 1, 0x07), Native),
            (
                "vle8.v with mew",
                v_type(1 << 2, 1, 0, A0, 0, 1, 0x07),
                Rejected,
            ),
            (
                "vadd.vv v1, v2, v3",
                v_type(0, 1, 2, V3, 0, 1, 0x57),
                Native,
            ),
            (
                "vadd.vx v1, v2, a0",
                v_type(0, 1, 2, A0, 4, 1, 0x57),
                Native,
            ),
            (
                "vadd.vx v1, v2, gp",
                v_type(0, 1, 2, GP, 4, 1, 0x57),
                Rejected,
            ),
            (
                "vmv.s.x v1, gp",
                v_type(0x10, 1, 0, GP, 6, 1, 0x57),
                Rejected,
            ),
            (
                "vfadd.vf v1, v2, f3",
                v_type(0, 1, 2, F3, 5, 1, 0x57),
                Native,
            ),
            (
                "vmv.x.s a0, v3",
                v_type(0x10, 1, V3, 0, 2, A0, 0x57),
                Native,
            ),
            (
                "vcpop.m gp, v3",
                v_type(0x10, 1, V3, 0x10, 2, GP, 0x57),
                Rejected,
            ),
            (
                "VWXUNARY0 with vs1 1",
                v_type(0x10, 1, V3, 1, 2, A0, 0x57),
                Rejected,
            ),
            (
                "vfmv.f.s f3, v3",
                v_type(0x10, 1, V3, 0, 1, F3, 0x57),
                Native,
            ),
            ("vsetvli a0, a1, e32", i_type(0x10, A1, 7, A0, 0x57), Native),
            (
                "vsetvli gp, a1, e32",
                i_type(0x10, A1, 7, GP, 0x57),
                Rejected,
            ),
            (
                "vsetvli a0, gp, e32",
                i_type(0x10, GP, 7, A0, 0x57),
                Rejected,
            ),
            // The AVL, here 3, is an immediate in rs1.
            ("vsetivli a0, 3, e32", i_type(0xc10, 3, 7, A0, 0x57), Native),
            (
                "vsetivli gp, 3, e32",
                i_type(0xc10, 3, 7, GP, 0x57),
                Rejected,
            ),
            (
                "vsetvl a0, a1, a2",
                r_type(0x40, A2, A1, 7, A0, 0x57),
                Native,
            ),
            (
                "vsetvl a0, a1, gp",
                r_type(0x40, GP, A1, 7, A0, 0x57),
                Rejected,
            ),
            (
                "vsetvl with funct7 0x41",
                r_type(0x41, A2, A1, 7, A0, 0x57),
                Rejected,
            ),
            (
                "vaesem.vv v1, v3",
                v_type(0x28, 1, V3, 2, 2, 1, 0x77),
                Native,
            ),
            ("OP-VE OPIVI", v_type(0x28, 1, V3, 2, 3, 1, 0x77), Rejected),
            ("pause", 0x0100_000f, Native),
            ("fence.tso", 0x8330_000f, Native),
            ("fence.i", 0x0000_100f, Native),
            ("fence with rs1 gp", i_type(0x33, GP, 0, 0, 0x0f), Rejected),
            ("cbo.zero (a0)", i_type(4, A0, 2, 0, 0x0f), Native),
            ("cbo.flush (gp)", i_type(2, GP, 2, 0, 0x0f), Rejected),
            ("cbo with function 3", i_type(3, A0, 2, 0, 0x0f), Rejected),
        ] {
            assert_eq!(class(word), expected, "{instruction}");
        }
    }

    #[test]
    fn possible_targets_only_rule_out_widening() {
        let possible = |addresses: &[u64], opaque: Vec<Range<u64>>| Targets {
            possible: addresses.iter().copied().collect(),
            opaque,
            ..Targets::default()
        };
        // A possible target inside an instruction is no error.
        let mut nop = NOP.to_le_bytes();
        let targets = possible(&[2], Vec::new());
        rewrite_at(
            &mut nop,
            0,
            FAR,
            &targets,
            &mut LrSc::default(),
            &mut Vec::new(),
        )
        .unwrap();
        // A possible jump to the site rules out absorbing the neighbor before
        // it, so the site absorbs the one after it, as for a certain target.
        let halves = [C_LD_A5, C_MV_GP_A5, C_LI_A0];
        let (code, _) = widen(&halves, &targets).unwrap();
        assert_eq!(code[..2], C_LD_A5.to_le_bytes());
        assert!(widen(&halves, &possible(&[2, 4], Vec::new())).is_err());
        // Any address in a function with unknown landing pads may be one.
        assert!(widen(&halves, &possible(&[], alloc::vec![0..6])).is_err());
        assert!(widen(&halves, &possible(&[], alloc::vec![6..8])).is_ok());
    }

    #[test]
    fn sites_out_of_jal_reach_fail_as_far() {
        let reach = |base: u64| {
            let mut code = ECALL.to_le_bytes();
            let mut gates = Vec::new();
            match rewrite_at(
                &mut code,
                0x10_0000,
                base,
                &Targets::default(),
                &mut LrSc::default(),
                &mut gates,
            ) {
                Ok(()) => {
                    assert_eq!(direct_target(&code, 0x10_0000), Some(base));
                    true
                }
                Err(Failure::Far { site, gates }) => {
                    assert_eq!((site, gates), (0x10_0000, alloc::vec![base]));
                    false
                }
                Err(Failure::Refused(error)) => panic!("{error}"),
            }
        };
        // The gate's return jump must reach back too.
        assert!(reach(0x1f_ff80));
        assert!(!reach(0x1f_ffc0));
        assert!(reach(0x40));
        assert!(!reach(0));
        // A trampoline below an image at 0 has a wrapped address.
        let mut code = ECALL.to_le_bytes();
        let below = 0u64.wrapping_sub(0x1000);
        rewrite_at(
            &mut code,
            0x100,
            below,
            &Targets::default(),
            &mut LrSc::default(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(direct_target(&code, 0x100), Some(below));
    }

    #[test]
    fn auipc_jalr_pairs_are_jump_targets() {
        // auipc ra, 0x1; jalr ra, 16(ra); auipc t1, 0; addi t1, t1, 8; jalr t1
        let words: [u32; 5] = [
            0x0000_1097,
            0x0100_80e7,
            0x0000_0317,
            0x0083_0313,
            0x0003_0067,
        ];
        let code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut scan = Scan::default();
        scan.range(&code, 0x100);
        assert_eq!(scan.targets, BTreeSet::from([0x1110]));
        // The jump through t1 does not follow its auipc, but the address it
        // computes may be a target.
        assert!(
            scan.materialized
                .is_superset(&BTreeSet::from([0x1110, 0x110]))
        );
        let words_le =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        // auipc t1, 0; addi t1, t1, 9; jalr t1: the jump clears bit 0.
        let mut scan = Scan::default();
        scan.range(&words_le(&[0x0000_0317, 0x0093_0313, 0x0003_0067]), 0x100);
        assert!(scan.materialized.contains(&0x108));
        // auipc t0, 0x1; c.jr t0; auipc t0, 0x1; c.jalr t0
        let mut scan = Scan::default();
        let mut code = words_le(&[0x0000_1297]);
        code.extend_from_slice(&0x8282u16.to_le_bytes());
        code.extend_from_slice(&words_le(&[0x0000_1297]));
        code.extend_from_slice(&0x9282u16.to_le_bytes());
        scan.range(&code, 0x100);
        assert_eq!(scan.targets, BTreeSet::from([0x1100, 0x1106]));
        // lui a0, 0x12; addiw a0, a0, 0x345; lui a0, 0x80000; addiw a0, a0,
        // -2, which wraps to a positive word; c.lui a1, 1; c.addiw a1, 5
        let mut scan = Scan::default();
        let mut code = words_le(&[0x0001_2537, 0x3455_051b, 0x8000_0537, 0xffe5_051b]);
        code.extend([0x6585u16, 0x2595].map(u16::to_le_bytes).concat());
        scan.range(&code, 0x100);
        assert_eq!(
            scan.materialized,
            BTreeSet::from([0x12344, 0x7fff_fffe, 0x1004])
        );
    }

    #[test]
    fn known_values_propagate_through_adds_and_moves() {
        let words_le =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        // lla t0, 0x108; jalr zero, 2(t0); addi t0, t0, 4; addi t0, t0, 4
        let mut scan = Scan::default();
        let code = [
            0x0000_0297,
            0x0082_8293,
            0x0022_8067,
            0x0042_8293,
            0x0042_8293,
        ];
        scan.range(&words_le(&code), 0x100);
        assert_eq!(
            scan.materialized,
            BTreeSet::from([0x108, 0x10a, 0x10c, 0x110])
        );
        // li a0, 0x12345 (lui and addiw); addi a1, a0, 3
        let mut scan = Scan::default();
        scan.range(&words_le(&[0x0001_2537, 0x3455_051b, 0x0035_0593]), 0x100);
        assert_eq!(scan.materialized, BTreeSet::from([0x12344, 0x12348]));
        // auipc t0, 0; c.mv a0, t0; c.jr a0; c.add a0, t0; c.jr a0
        let mut scan = Scan::default();
        let mut code = words_le(&[0x0000_0297]);
        code.extend(
            [0x8516u16, 0x8502, 0x9516, 0x8502]
                .map(u16::to_le_bytes)
                .concat(),
        );
        scan.range(&code, 0x100);
        assert_eq!(scan.materialized, BTreeSet::from([0x100]));
        // lui t0, 0x20; c.mv a0, t0; ret: the move computes an address, as mv
        // does.
        let mut scan = Scan::default();
        let mut code = words_le(&[0x0002_02b7]);
        code.extend([0x8516u16, 0x8082].map(u16::to_le_bytes).concat());
        scan.range(&code, 0x100);
        assert_eq!(scan.materialized, BTreeSet::from([0x20000]));
        // auipc sp, 0; c.addi4spn a0, sp, 16; c.jr a0
        let mut scan = Scan::default();
        let mut code = words_le(&[0x0000_0117]);
        code.extend([0x0808u16, 0x8502].map(u16::to_le_bytes).concat());
        scan.range(&code, 0x100);
        assert_eq!(scan.materialized, BTreeSet::from([0x110]));
        // auipc sp, 0; c.addi16sp sp, -64; c.addi16sp sp, 32
        let mut scan = Scan::default();
        let mut code = words_le(&[0x0000_0117]);
        code.extend([0x7139u16, 0x6105].map(u16::to_le_bytes).concat());
        scan.range(&code, 0x100);
        assert_eq!(scan.materialized, BTreeSet::from([0xc0, 0xe0]));
    }

    #[test]
    fn links_are_known_values() {
        let words_le =
            |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|w| w.to_le_bytes()).collect() };
        // jal t0, 0x104; jalr zero, 12(t0)
        let mut scan = Scan::default();
        scan.range(&words_le(&[0x0040_02ef, 0x00c2_8067]), 0x100);
        assert_eq!(scan.materialized, BTreeSet::from([0x110]));
        // lla ra, 0x108; jal ra, 0x118; addi a0, ra, 8: the jal replaces ra.
        let mut scan = Scan::default();
        let code = [0x0000_0097, 0x0080_8093, 0x0100_00ef, 0x0080_8513];
        scan.range(&words_le(&code), 0x100);
        assert_eq!(scan.materialized, BTreeSet::from([0x108, 0x114]));
        assert_eq!(scan.targets, BTreeSet::from([0x118]));
        // auipc t0, 0; jalr t0, 16(t0), which jumps through the old t0; mv a0, t0
        let mut scan = Scan::default();
        scan.range(&words_le(&[0x0000_0297, 0x0102_82e7, 0x0002_8513]), 0x100);
        assert_eq!(scan.materialized, BTreeSet::from([0x108, 0x110]));
        assert_eq!(scan.targets, BTreeSet::from([0x110]));
        // auipc t0, 0; c.jalr t0; c.mv a0, ra
        let mut scan = Scan::default();
        let mut code = words_le(&[0x0000_0297]);
        code.extend([0x9282u16, 0x8506].map(u16::to_le_bytes).concat());
        scan.range(&code, 0x100);
        assert_eq!(scan.materialized, BTreeSet::from([0x100, 0x106]));
    }

    /// A section of a test file: its type, flags, address and bytes.
    type Section<'a> = (u32, u32, u64, &'a [u8]);

    /// The code of a minimal RV64 file of type `e_type`, entered at `entry`,
    /// with `sections`, a segment loading each allocated one, and `PT_DYNAMIC`
    /// for a dynamic one. Each section links to the section-name string table,
    /// so a symbol named 0 is unnamed and one named 17 is `$x`.
    fn code_in(e_type: u16, entry: u64, sections: &[Section<'_>]) -> Result<Code> {
        let file = file_in(e_type, entry, sections);
        code(&object::File::parse(file.as_bytes()).unwrap())
    }

    /// The file whose code [`code_in`] finds, in words, since `object` reads
    /// 64-bit fields in place, so they must be aligned.
    fn file_in(e_type: u16, entry: u64, sections: &[Section<'_>]) -> Vec<u64> {
        let count = u16::try_from(sections.len()).unwrap() + 2;
        let header =
            |name: u32, kind: u32, flags: u32, address: u64, offset: usize, size: usize| {
                [
                    &name.to_le_bytes()[..],
                    &kind.to_le_bytes(),
                    &u64::from(flags).to_le_bytes(),
                    &address.to_le_bytes(),
                    &(offset as u64).to_le_bytes(),
                    &(size as u64).to_le_bytes(),
                    &u32::from(count - 1).to_le_bytes(), // sh_link
                    &[0; 4],
                    &1u64.to_le_bytes(),
                    &[0; 8],
                ]
                .concat()
            };
        let names = b"\0.text\0.shstrtab\0$x\0";
        let mut elf = alloc::vec![0; 64];
        let mut headers = alloc::vec![0; 64];
        let mut segments = Vec::new();
        for &(kind, flags, address, bytes) in sections {
            // Keep code contiguous in the file, and tables aligned.
            if kind != object::elf::SHT_PROGBITS {
                elf.resize(elf.len().next_multiple_of(8), 0);
            }
            headers.extend(header(1, kind, flags, address, elf.len(), bytes.len()));
            let mut segment = |kind: u32| {
                let size = bytes.len() as u64;
                segments.extend(kind.to_le_bytes());
                segments.extend([0; 4]);
                segments.extend(
                    [elf.len() as u64, address, address, size, size, 1]
                        .map(u64::to_le_bytes)
                        .concat(),
                );
            };
            if flags & object::elf::SHF_ALLOC != 0 {
                segment(object::elf::PT_LOAD);
            }
            if kind == object::elf::SHT_DYNAMIC {
                segment(object::elf::PT_DYNAMIC);
            }
            elf.extend_from_slice(bytes);
        }
        headers.extend(header(
            7,
            object::elf::SHT_STRTAB,
            0,
            0,
            elf.len(),
            names.len(),
        ));
        elf.extend_from_slice(names);
        elf.resize(elf.len().next_multiple_of(8), 0);
        let section_headers = elf.len() as u64;
        elf.extend(headers);
        let program_headers = elf.len() as u64;
        let segment_count = u16::try_from(segments.len() / 56).unwrap();
        elf.extend(segments);
        elf[..8].copy_from_slice(b"\x7fELF\x02\x01\x01\0");
        for (at, field) in [
            (16, &e_type.to_le_bytes()[..]),
            (18, &object::elf::EM_RISCV.to_le_bytes()),
            (20, &1u32.to_le_bytes()),
            (24, &entry.to_le_bytes()),
            (32, &program_headers.to_le_bytes()),
            (40, &section_headers.to_le_bytes()),
            (52, &64u16.to_le_bytes()),
            (54, &56u16.to_le_bytes()),
            (56, &segment_count.to_le_bytes()),
            (58, &64u16.to_le_bytes()),
            (60, &count.to_le_bytes()),
            (62, &(count - 1).to_le_bytes()),
        ] {
            elf[at..at + field.len()].copy_from_slice(field);
        }
        let mut aligned = alloc::vec![0u64; elf.len() / 8];
        aligned.as_mut_bytes().copy_from_slice(&elf);
        aligned
    }

    /// The code of a minimal stripped RV64 `ET_EXEC` file, entered at `entry`,
    /// with an executable section, and a segment loading it, at each of
    /// `sections`' addresses holding its bytes.
    fn code_of(entry: u64, sections: &[(u64, &[u8])]) -> Result<Code> {
        let flags = object::elf::SHF_ALLOC | object::elf::SHF_EXECINSTR;
        let sections: Vec<Section<'_>> = sections
            .iter()
            .map(|&(address, bytes)| (object::elf::SHT_PROGBITS, flags, address, bytes))
            .collect();
        code_in(object::elf::ET_EXEC, entry, &sections)
    }

    #[test]
    fn malformed_executable_sections_are_refused() {
        let refused = |entry, sections: &[(u64, &[u8])], reason: &str| {
            assert!(
                matches!(
                    code_of(entry, sections).err(),
                    Some(Error::UnsupportedExecutable(error)) if error.contains(reason)
                ),
                "{reason}"
            );
        };
        // Flow may fall off the end of executable code, as after the last
        // PLT entry when lld places `.plt` last.
        let nops = [0x13, 0, 0, 0].repeat(4);
        assert!(code_of(0x1000, &[(0x1000, &nops)]).is_ok());
        refused(
            0x1000,
            &[(0x1000, &nops), (0x1008, &nops)],
            "overlapping executable sections",
        );
        // A nop truncated at the top of the address space.
        refused(
            0u64.wrapping_sub(4),
            &[(0u64.wrapping_sub(4), &[0x13, 0, 0])],
            "truncated instruction",
        );
    }

    #[test]
    fn descent_follows_control_flow_outside_fdes() {
        // c.bnez a5, +6; ecall; ret; a reserved word; nop, in an FDE.
        let bytes = [
            0x99, 0xe3, 0x73, 0, 0, 0, 0x82, 0x80, 0xff, 0xff, 0xff, 0xff, 0x13, 0, 0, 0,
        ];
        let sections = [Executable {
            index: object::SectionIndex(1),
            vaddr: 0x1000,
            file_offset: 0,
            bytes: &bytes,
        }];
        let fdes = [Range {
            start: 0x100c,
            end: 0x1010,
        }];
        let descend = |entries: &[u64]| {
            let mut descent = Descent {
                sections: &sections,
                fdes: &fdes,
                runs: BTreeMap::new(),
                starts: BTreeSet::new(),
            };
            let mut scan = Scan::default();
            descent
                .run(entries.iter().copied(), &mut scan)
                .map(|()| (descent.runs, scan.targets))
        };
        // The run ends at the return, and the branch target is in it. The FDE,
        // and addresses outside the section, are left alone.
        let (runs, targets) = descend(&[0x1000, 0x100c, 0x2000]).unwrap();
        assert_eq!(runs, BTreeMap::from([(0x1000, 0x1008)]));
        assert_eq!(targets, BTreeSet::from([0x1006]));
        for (entry, reason) in [
            (0x1008, "unsupported instruction"),
            (0x100a, "instruction overlapping other code"),
            (0x1004, "jump target inside an instruction"),
        ] {
            let Err(Error::UnsupportedExecutable(error)) = descend(&[0x1000, entry]) else {
                panic!("{entry:#x}");
            };
            assert!(error.contains(reason), "{error}");
        }
    }

    #[test]
    fn descent_falls_through_into_the_next_section() {
        let nop = [0x13, 0, 0, 0];
        let ecall_ret = [0x73, 0, 0, 0, 0x82, 0x80];
        let sections =
            [(0x1000, &nop[..]), (0x1004, &ecall_ret), (0x2000, &nop)].map(|(vaddr, bytes)| {
                Executable {
                    index: object::SectionIndex(1),
                    vaddr,
                    file_offset: 0,
                    bytes,
                }
            });
        let mut descent = Descent {
            sections: &sections,
            fdes: &[],
            runs: BTreeMap::new(),
            starts: BTreeSet::new(),
        };
        descent.run([0x1000, 0x2000], &mut Scan::default()).unwrap();
        assert_eq!(
            descent.runs,
            BTreeMap::from([(0x1000, 0x1004), (0x1004, 0x100a), (0x2000, 0x2004)])
        );
    }

    #[test]
    fn auipc_pairs_span_a_fall_through_into_the_next_section() {
        // auipc t0, 0; then, in the next section, jalr ra, 12(t0); ret; c.nop;
        // and only that pair reaches ecall; ret.
        let auipc = 0x0000_0297u32.to_le_bytes();
        let mut next = 0x00c2_80e7u32.to_le_bytes().to_vec();
        next.extend([0x82, 0x80, 0x01, 0x00, 0x73, 0, 0, 0, 0x82, 0x80]);
        let code = code_of(0x1000, &[(0x1000, &auipc), (0x1004, &next)]).unwrap();
        assert!(
            code.ranges
                .iter()
                .any(|range| (range.vaddr..range.vaddr + range.size).contains(&0x100c))
        );
    }

    #[test]
    fn auipc_pairs_span_mapped_ranges_adjacent_only_in_memory() {
        use object::elf::{ET_EXEC, SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS, SHT_SYMTAB};
        let flags = SHF_ALLOC | SHF_EXECINSTR;
        // auipc t0, 0; then, in the next section, jalr ra, 12(t0); ret; c.nop;
        // ecall; ret
        let auipc = 0x0000_0297u32.to_le_bytes();
        let mut next = 0x00c2_80e7u32.to_le_bytes().to_vec();
        next.extend([0x82, 0x80, 0x01, 0x00, 0x73, 0, 0, 0, 0x82, 0x80]);
        // A `$x` at the first section's start. Between the sections in the
        // file, the symbol table keeps their ranges apart.
        let mut symbols = alloc::vec![0; 24];
        symbols.extend([17, 0, 0, 0, 0, 0, 1, 0]);
        symbols.extend([0x1000u64, 0].map(u64::to_le_bytes).concat());
        let sections = [
            (SHT_PROGBITS, flags, 0x1000, &auipc[..]),
            (SHT_SYMTAB, 0, 0, &symbols[..]),
            (SHT_PROGBITS, flags, 0x1004, &next[..]),
        ];
        let code = code_in(ET_EXEC, 0x1000, &sections).unwrap();
        assert_eq!(code.ranges.len(), 2);
        assert!(code.targets.certain.contains(&0x100c));
    }

    #[test]
    fn a_zero_entry_point_is_no_entry() {
        // A word that decodes as an ecall, then a return, at 0 in a file that
        // has no entry point and nothing else naming code.
        let flags = object::elf::SHF_ALLOC | object::elf::SHF_EXECINSTR;
        let bytes = [0x73, 0, 0, 0, 0x82, 0x80];
        for e_type in [object::elf::ET_DYN, object::elf::ET_EXEC] {
            let sections = [(object::elf::SHT_PROGBITS, flags, 0, &bytes[..])];
            let Err(Error::UnsupportedExecutable(error)) = code_in(e_type, 0, &sections) else {
                panic!("entered at 0");
            };
            assert!(error.contains("missing RV64 code sections"), "{error}");
        }
    }

    #[test]
    fn dynamic_entries_end_at_the_first_null() {
        use object::elf::{DT_INIT, DT_NULL, ET_DYN, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE};
        let ecall_ret = [0x73, 0, 0, 0, 0x82, 0x80];
        let text = (
            object::elf::SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            0x1000,
            &ecall_ret[..],
        );
        let dynamic = |entries: [(u32, u64); 2]| {
            entries
                .map(|(tag, value)| [u64::from(tag), value].map(u64::to_le_bytes).concat())
                .concat()
        };
        let code = |entries| {
            let dynamic = dynamic(entries);
            let table = (
                object::elf::SHT_DYNAMIC,
                SHF_ALLOC | SHF_WRITE,
                0x2000,
                &dynamic[..],
            );
            code_in(ET_DYN, 0, &[text, table])
        };
        let code_at_init = code([(DT_INIT, 0x1000), (DT_NULL, 0)]).unwrap();
        assert_eq!(code_at_init.ranges[0].vaddr, 0x1000);
        // A stale DT_INIT in the unused entries after the terminator.
        let Err(Error::UnsupportedExecutable(error)) = code([(DT_NULL, 0), (DT_INIT, 0x1000)])
        else {
            panic!("an entry past DT_NULL taken as code");
        };
        assert!(error.contains("missing RV64 code sections"), "{error}");
    }

    #[test]
    fn descent_starts_at_resolvers_and_init_array_entries() {
        use object::elf::{
            ET_DYN, R_RISCV_64, R_RISCV_IRELATIVE, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_DYNSYM,
            SHT_INIT_ARRAY, SHT_PROGBITS, SHT_RELA,
        };
        let rela = |offset: u64, symbol: u64, kind: u32, addend: u64| {
            [offset, symbol << 32 | u64::from(kind), addend]
                .map(u64::to_le_bytes)
                .concat()
        };
        let ecall_ret = [0x73, 0, 0, 0, 0x82, 0x80];
        let text = (
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            0x1000,
            &ecall_ret[..],
        );
        let ranges = |sections: &[Section<'_>]| {
            code_in(ET_DYN, 0, sections).map(|code| {
                code.ranges
                    .iter()
                    .map(|range| (range.vaddr, range.size))
                    .collect::<Vec<_>>()
            })
        };
        // A private IFUNC resolver, named by no symbol.
        let resolver = rela(0x3000, 0, R_RISCV_IRELATIVE, 0x1000);
        let relocations = (SHT_RELA, SHF_ALLOC, 0x3000, &resolver[..]);
        assert_eq!(ranges(&[text, relocations]).unwrap(), [(0x1000, 6)]);
        // An init-array entry relocated against a global symbol that is not
        // a function, so neither a relative relocation nor `.dynsym` names it.
        let mut symbols = alloc::vec![0; 24];
        symbols.extend([0, 0, 0, 0, 0x10, 0, 1, 0]); // STB_GLOBAL, STT_NOTYPE, in section 1
        symbols.extend([0x1000u64, 0].map(u64::to_le_bytes).concat());
        let symbols = (SHT_DYNSYM, SHF_ALLOC, 0x2000, &symbols[..]);
        let array = (SHT_INIT_ARRAY, SHF_ALLOC | SHF_WRITE, 0x3000, &[0; 8][..]);
        let entry = rela(0x3000, 1, R_RISCV_64, 0);
        let relocations = (SHT_RELA, SHF_ALLOC, 0x4000, &entry[..]);
        assert_eq!(
            ranges(&[text, symbols, array, relocations]).unwrap(),
            [(0x1000, 6)]
        );
        // Other relocations do not name code, even against the same symbol.
        let data = rela(0x3008, 1, R_RISCV_64, 0);
        let relocations = (SHT_RELA, SHF_ALLOC, 0x4000, &data[..]);
        let Err(Error::UnsupportedExecutable(error)) = ranges(&[text, symbols, array, relocations])
        else {
            panic!("data relocations taken as code");
        };
        assert!(error.contains("missing RV64 code sections"), "{error}");
    }

    #[test]
    fn array_entries_are_relocated_values_or_exec_words() {
        use object::elf::{
            ET_DYN, ET_EXEC, R_RISCV_64, R_RISCV_NONE, R_RISCV_RELATIVE, SHF_ALLOC, SHF_EXECINSTR,
            SHF_WRITE, SHT_DYNSYM, SHT_INIT_ARRAY, SHT_PROGBITS, SHT_RELA,
        };
        let ecall_ret = [0x73, 0, 0, 0, 0x82, 0x80];
        // An undefined global symbol, an absolute one at 0x1000, and an IFUNC
        // whose resolver is at 0xff8.
        let mut symbols = alloc::vec![0; 24];
        symbols.extend([0, 0, 0, 0, 0x10, 0, 0, 0]);
        symbols.extend([0; 16]);
        symbols.extend([0, 0, 0, 0, 0x10, 0, 0xf1, 0xff]);
        symbols.extend(0x1000u64.to_le_bytes());
        symbols.extend([0; 8]);
        symbols.extend([0, 0, 0, 0, 0x1a, 0, 1, 0]);
        symbols.extend(0xff8u64.to_le_bytes());
        symbols.extend([0; 8]);
        // Where code is found in a file with `ecall; ret` at `text` and an init
        // array holding `word`, whose slot a relocation of `kind` against
        // `symbol`, with `addend`, fills, if any.
        let found = |e_type, text: u64, word: u64, relocation: Option<(u32, u64, u64)>| {
            let word = word.to_le_bytes();
            let rela = relocation.map_or(Vec::new(), |(kind, symbol, addend)| {
                [0x3000, symbol << 32 | u64::from(kind), addend]
                    .map(u64::to_le_bytes)
                    .concat()
            });
            let sections = [
                (
                    SHT_PROGBITS,
                    SHF_ALLOC | SHF_EXECINSTR,
                    text,
                    &ecall_ret[..],
                ),
                (SHT_DYNSYM, SHF_ALLOC, 0x2000, &symbols[..]),
                (SHT_INIT_ARRAY, SHF_ALLOC | SHF_WRITE, 0x3000, &word[..]),
                (SHT_RELA, SHF_ALLOC, 0x4000, &rela[..]),
            ];
            match code_in(e_type, 0, &sections) {
                Ok(code) => Some(code.ranges[0].vaddr),
                Err(Error::UnsupportedExecutable(error))
                    if error.contains("missing RV64 code sections") =>
                {
                    None
                }
                Err(error) => panic!("{error:?}"),
            }
        };
        let relative = |addend| Some((R_RISCV_RELATIVE, 0, addend));
        // A zero-filled slot that a dynamic relocation fills, in an ET_EXEC.
        assert_eq!(found(ET_EXEC, 0x1000, 0, relative(0x1000)), Some(0x1000));
        // A slot that no relocation fills names its word only in an ET_EXEC.
        assert_eq!(found(ET_EXEC, 0x1000, 0x1000, None), Some(0x1000));
        assert_eq!(found(ET_DYN, 0x1000, 0x1000, None), None);
        // A relocation replaces the word in its slot, even one against a
        // symbol that another file defines.
        assert_eq!(found(ET_EXEC, 0x1000, 0x1000, relative(0x5000)), None);
        let undefined = Some((R_RISCV_64, 1, 0));
        assert_eq!(found(ET_EXEC, 0x1000, 0x1000, undefined), None);
        // An absolute symbol certainly names an address in an ET_EXEC only.
        let absolute = Some((R_RISCV_64, 2, 0));
        assert_eq!(found(ET_EXEC, 0x1000, 0, absolute), Some(0x1000));
        assert_eq!(found(ET_DYN, 0x1000, 0, absolute), None);
        // Symbol index 0 makes the addend the value, certainly an address in
        // the file only in an ET_EXEC.
        let addend = Some((R_RISCV_64, 0, 0x1000));
        assert_eq!(found(ET_EXEC, 0x1000, 0, addend), Some(0x1000));
        assert_eq!(found(ET_DYN, 0x1000, 0, addend), None);
        // An IFUNC's value is its resolver's result.
        let ifunc = Some((R_RISCV_64, 3, 8));
        assert_eq!(found(ET_EXEC, 0x1000, 0, ifunc), None);
        // R_RISCV_NONE writes nothing.
        let none = Some((R_RISCV_NONE, 0, 0));
        assert_eq!(found(ET_EXEC, 0x1000, 0x1000, none), Some(0x1000));
        // A zero word names no function, even with code at 0.
        assert_eq!(found(ET_EXEC, 0, 0, None), None);
    }

    #[test]
    fn dynamic_arrays_are_the_dynamic_linkers() {
        use object::elf::{
            DT_FINI_ARRAY, DT_FINI_ARRAYSZ, DT_INIT_ARRAY, DT_INIT_ARRAYSZ, DT_NULL,
            DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ, ET_DYN, ET_EXEC, R_RISCV_RELATIVE, SHF_ALLOC,
            SHF_EXECINSTR, SHF_WRITE, SHT_DYNAMIC, SHT_PROGBITS, SHT_RELA,
        };
        let ecall_ret = [0x73, 0, 0, 0, 0x82, 0x80];
        // Where code is found in a file with `ecall; ret` at 0x1000, dynamic
        // `tags`, and plain data at 0x3000 holding `word`, which a relative
        // relocation fills with `relocated`, if any.
        let found = |e_type, tags: &[(u32, u64)], word: u64, relocated: Option<u64>| {
            let dynamic: Vec<u8> = tags
                .iter()
                .chain(&[(DT_NULL, 0)])
                .flat_map(|&(tag, value)| [u64::from(tag), value].map(u64::to_le_bytes))
                .flatten()
                .collect();
            let word = word.to_le_bytes();
            let rela = relocated.map_or(Vec::new(), |addend| {
                [0x3000, u64::from(R_RISCV_RELATIVE), addend]
                    .map(u64::to_le_bytes)
                    .concat()
            });
            let sections = [
                (
                    SHT_PROGBITS,
                    SHF_ALLOC | SHF_EXECINSTR,
                    0x1000,
                    &ecall_ret[..],
                ),
                (SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, 0x2000, &dynamic[..]),
                (SHT_PROGBITS, SHF_ALLOC | SHF_WRITE, 0x3000, &word[..]),
                (SHT_RELA, SHF_ALLOC, 0x4000, &rela[..]),
            ];
            match code_in(e_type, 0, &sections) {
                Ok(code) => Ok(Some(code.ranges[0].vaddr)),
                Err(Error::UnsupportedExecutable(error))
                    if error.contains("missing RV64 code sections") =>
                {
                    Ok(None)
                }
                Err(Error::ParseError(error)) => Err(error),
                Err(error) => panic!("{error:?}"),
            }
        };
        for (array, size) in [
            (DT_INIT_ARRAY, DT_INIT_ARRAYSZ),
            (DT_FINI_ARRAY, DT_FINI_ARRAYSZ),
            (DT_PREINIT_ARRAY, DT_PREINIT_ARRAYSZ),
        ] {
            let tags = [(array, 0x3000), (size, 8)];
            assert_eq!(found(ET_EXEC, &tags, 0x1000, None), Ok(Some(0x1000)));
            assert_eq!(found(ET_DYN, &tags, 0, Some(0x1000)), Ok(Some(0x1000)));
        }
        // The last of a tag counts.
        let tags = [
            (DT_INIT_ARRAY, 0x5000),
            (DT_INIT_ARRAY, 0x3000),
            (DT_INIT_ARRAYSZ, 8),
        ];
        assert_eq!(found(ET_EXEC, &tags, 0x1000, None), Ok(Some(0x1000)));
        // A partial slot, an array outside the image, and one without a size.
        for tags in [
            &[(DT_INIT_ARRAY, 0x3000), (DT_INIT_ARRAYSZ, 4)][..],
            &[(DT_INIT_ARRAY, 0x5000), (DT_INIT_ARRAYSZ, 8)],
            &[(DT_INIT_ARRAY, 0x3000)],
        ] {
            assert!(found(ET_EXEC, tags, 0x1000, None).is_err(), "{tags:x?}");
        }
    }

    #[test]
    fn mapping_symbols_mark_code_only_in_executable_sections() {
        use object::elf::{ET_EXEC, SHF_ALLOC, SHF_EXECINSTR, SHN_ABS, SHT_PROGBITS, SHT_SYMTAB};
        // c.ret, then a word that decodes as an ecall.
        let ret_ecall = [0x82, 0x80, 0x73, 0, 0, 0];
        // A `$x` that is absolute, or in the symbol table's own section.
        for section in [SHN_ABS, 2] {
            let mut symbols = alloc::vec![0; 24];
            symbols.extend([17, 0, 0, 0, 0, 0]);
            symbols.extend(section.to_le_bytes());
            symbols.extend([0x1000u64, 0].map(u64::to_le_bytes).concat());
            let sections = [
                (
                    SHT_PROGBITS,
                    SHF_ALLOC | SHF_EXECINSTR,
                    0x1000,
                    &ret_ecall[..],
                ),
                (SHT_SYMTAB, 0, 0, &symbols[..]),
            ];
            let code = code_in(ET_EXEC, 0x1000, &sections).unwrap();
            let ranges: Vec<_> = code.ranges.iter().map(|r| (r.vaddr, r.size)).collect();
            assert_eq!(ranges, [(0x1000, 2)], "{section:#x}");
        }
    }

    #[test]
    fn unreadable_arrays_are_refused() {
        use object::elf::{
            ET_EXEC, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE, SHT_INIT_ARRAY, SHT_PROGBITS,
        };
        let ecall_ret = [0x73, 0, 0, 0, 0x82, 0x80];
        let word = 0x1000u64.to_le_bytes();
        let sections = [
            (
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
                0x1000,
                &ecall_ret[..],
            ),
            (SHT_INIT_ARRAY, SHF_ALLOC | SHF_WRITE, 0x3000, &word[..]),
        ];
        let mut file = file_in(ET_EXEC, 0x1000, &sections);
        assert!(code(&object::File::parse(file.as_bytes()).unwrap()).is_ok());
        // Move the array's bytes past the end of the file.
        let bytes = file.as_mut_bytes();
        let headers = usize::try_from(u64::from_le_bytes(bytes[40..48].try_into().unwrap()));
        let sh_offset = headers.unwrap() + 2 * 64 + 24;
        bytes[sh_offset..sh_offset + 8].copy_from_slice(&0x10_0000u64.to_le_bytes());
        assert!(matches!(
            code(&object::File::parse(file.as_bytes()).unwrap()),
            Err(Error::ParseError(_))
        ));
    }

    #[test]
    fn absolute_values_are_only_possible_targets_in_a_shared_object() {
        use object::elf::{
            ET_DYN, ET_EXEC, R_RISCV_64, SHF_ALLOC, SHF_EXECINSTR, SHT_DYNSYM, SHT_PROGBITS,
            SHT_RELA,
        };
        let nop_ecall_ret = [0x13, 0, 0, 0, 0x73, 0, 0, 0, 0x82, 0x80];
        // An absolute global symbol at 0x1002, inside the nop.
        let mut symbols = alloc::vec![0; 24];
        symbols.extend([0, 0, 0, 0, 0x10, 0, 0xf1, 0xff]);
        symbols.extend(0x1002u64.to_le_bytes());
        symbols.extend([0; 8]);
        // Data relocations naming 0x1004 through symbol index 0 and 0x1008
        // through the absolute symbol.
        let rela = [
            [0x3000, u64::from(R_RISCV_64), 0x1005],
            [0x3008, 1 << 32 | u64::from(R_RISCV_64), 6],
        ]
        .map(|entry| entry.map(u64::to_le_bytes).concat())
        .concat();
        let targets = |e_type| {
            let sections = [
                (
                    SHT_PROGBITS,
                    SHF_ALLOC | SHF_EXECINSTR,
                    0x1000,
                    &nop_ecall_ret[..],
                ),
                (SHT_DYNSYM, SHF_ALLOC, 0x2000, &symbols[..]),
                (SHT_RELA, SHF_ALLOC, 0x4000, &rela[..]),
            ];
            code_in(e_type, 0x1000, &sections).unwrap().targets
        };
        // glibc and musl disagree on adding the load bias to these.
        let shared = targets(ET_DYN);
        for address in [0x1002, 0x1004, 0x1008] {
            assert!(!shared.certain.contains(&address), "{address:#x}");
            assert!(shared.possible.contains(&address), "{address:#x}");
        }
        let fixed = targets(ET_EXEC);
        assert!(fixed.certain.contains(&0x1002));
        assert!(
            fixed
                .possible
                .is_superset(&BTreeSet::from([0x1004, 0x1008]))
        );
    }

    #[test]
    fn the_dynamic_table_is_the_segments() {
        use object::elf::{DT_INIT, DT_NULL, ET_DYN, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE};
        use object::elf::{SHT_DYNAMIC, SHT_PROGBITS};
        let ecall_ret = [0x73, 0, 0, 0, 0x82, 0x80];
        let dynamic = [u64::from(DT_INIT), 0x1000, u64::from(DT_NULL), 0]
            .map(u64::to_le_bytes)
            .concat();
        let sections = [
            (
                SHT_PROGBITS,
                SHF_ALLOC | SHF_EXECINSTR,
                0x1000,
                &ecall_ret[..],
            ),
            (SHT_DYNAMIC, SHF_ALLOC | SHF_WRITE, 0x2000, &dynamic[..]),
        ];
        let mut file = file_in(ET_DYN, 0, &sections);
        // Retype the dynamic section, as if the section headers had none.
        let bytes = file.as_mut_bytes();
        let headers = usize::try_from(u64::from_le_bytes(bytes[40..48].try_into().unwrap()));
        let sh_type = headers.unwrap() + 2 * 64 + 4;
        bytes[sh_type..sh_type + 4].copy_from_slice(&SHT_PROGBITS.to_le_bytes());
        let code = code(&object::File::parse(file.as_bytes()).unwrap()).unwrap();
        assert_eq!(code.ranges[0].vaddr, 0x1000);
    }

    #[test]
    fn relr_sections_are_decoded_without_overflow() {
        let words = |words: &[u64]| {
            words
                .iter()
                .flat_map(|w| w.to_le_bytes())
                .collect::<Vec<_>>()
        };
        // An address, a bitmap of the words after it, and one of the 63 after
        // those.
        assert_eq!(
            relr_offsets(&words(&[0x1000, 0b1011, 0b11])).unwrap(),
            [0x1000, 0x1008, 0x1018, 0x1200]
        );
        let malformed = |words: &[u8]| matches!(relr_offsets(words), Err(Error::ParseError(_)));
        assert!(malformed(&words(&[0b11])));
        assert!(malformed(&words(&[0x1000])[..4]));
        assert!(malformed(&words(&[0xffff_ffff_ffff_fff0, 0b101])));
        // A bitmap after the last address cannot start in the address space,
        // which `object`'s iterator overflows on.
        let relr = words(&[0xffff_ffff_ffff_fff8, 0b11]);
        let sections = [
            (
                object::elf::SHT_PROGBITS,
                object::elf::SHF_ALLOC | object::elf::SHF_EXECINSTR,
                0x1000,
                &[0x82, 0x80][..],
            ),
            (object::elf::SHT_RELR, object::elf::SHF_ALLOC, 0x2000, &relr),
        ];
        assert!(matches!(
            code_in(object::elf::ET_DYN, 0x1000, &sections),
            Err(Error::ParseError(_))
        ));
    }

    #[test]
    fn landing_pads_come_from_call_site_tables() {
        // No landing-pad base or type table; two uleb128 call sites, one with
        // a landing pad at 0x40.
        let lsda = [0xff, 0xff, 0x01, 8, 0x10, 8, 0x40, 1, 0x20, 4, 0, 0];
        assert_eq!(
            landing_pads(&lsda, 0x1000),
            LandingPads::At(alloc::vec![0x1040])
        );
        // With a type table and udata4 call sites.
        let mut udata4 = alloc::vec![0xff, 0x9b, 0x05, 0x03, 13];
        for value in [0u32, 4, 0x80] {
            udata4.extend(value.to_le_bytes());
        }
        udata4.push(0);
        assert_eq!(
            landing_pads(&udata4, 0x1000),
            LandingPads::At(alloc::vec![0x1080])
        );
        // A PC-relative call-site table, and a truncated one, are not read.
        assert_eq!(
            landing_pads(&[0xff, 0xff, 0x1b, 4, 0, 0, 0, 0], 0),
            LandingPads::InFunction
        );
        assert_eq!(landing_pads(&lsda[..10], 0), LandingPads::InFunction);
    }

    #[test]
    fn a_landing_pad_base_makes_all_code_opaque() {
        let bytes = [0; 0x100];
        let sections = [0x1000, 0x2000].map(|vaddr| Executable {
            index: object::SectionIndex(1),
            vaddr,
            file_offset: 0,
            bytes: &bytes,
        });
        let unknown = landing_pads(&[0xff, 0xff, 0x1b, 4, 0, 0, 0, 0], 0x1010);
        let functions = [
            (0x1000..0x1010, LandingPads::At(alloc::vec![0x1008])),
            (0x1010..0x1020, unknown),
        ];
        assert_eq!(
            unwind_targets(functions.clone(), &sections),
            (alloc::vec![0x1008], alloc::vec![0x1010..0x1020])
        );
        // An absolute landing-pad base, in a fragment of the function at
        // 0x1020, may put its pads in either section.
        let based = landing_pads(&[0x00, 0, 0x20, 0, 0, 0, 0, 0, 0], 0x1020);
        assert_eq!(based, LandingPads::Anywhere);
        let functions = functions.into_iter().chain([(0x1020..0x1030, based)]);
        assert_eq!(
            unwind_targets(functions, &sections).1,
            [0x1000..0x1100, 0x2000..0x2100]
        );
    }

    #[test]
    fn below_image_trampolines_grow_to_fit_their_gates() {
        let per_ecall = rewrite(&[ECALL]).unwrap().len() * 4;
        let count = 0x1000 / per_ecall + 1;
        let image: Vec<u8> = core::iter::repeat_n(ECALL.to_le_bytes(), count)
            .flatten()
            .collect();
        let code = Code {
            ranges: alloc::vec![TextSectionInfo {
                vaddr: 0,
                file_offset: 0,
                size: image.len() as u64,
            }],
            targets: Targets::default(),
        };
        let Rewritten {
            image: rewritten,
            trampolines,
        } = below_image(&image, &code, 0, None).unwrap_or_else(|_| panic!());
        let [Trampoline { base, gates }] = &trampolines[..] else {
            panic!()
        };
        let base = *base;
        assert_eq!(base, 0u64.wrapping_sub(0x2000));
        assert!((0x1001..=0x2000).contains(&gates.len()));
        assert_eq!(direct_target(&rewritten, 0), Some(base));
        // A far site found while the gates overflow a one-page trampoline
        // names its gate in a trampoline large enough to hold it.
        let far = 1 << 20;
        let mut image = image;
        image.resize(far + 4, 0);
        image[far..].copy_from_slice(&ECALL.to_le_bytes());
        let range = |vaddr: u64, size: u64| TextSectionInfo {
            vaddr,
            file_offset: vaddr,
            size,
        };
        let code = Code {
            ranges: alloc::vec![range(0, count as u64 * 4), range(far as u64, 4)],
            targets: Targets::default(),
        };
        let Err(Failure::Far { site, gates }) = below_image(&image, &code, 0, None) else {
            panic!()
        };
        assert_eq!(site, far as u64);
        assert!(
            (0u64.wrapping_sub(0x2000)..).contains(&gates[0]),
            "{gates:#x?}"
        );
    }

    #[test]
    fn paired_trampolines_take_the_sites_the_lower_one_misses() {
        // Sites at 0 and 0x8_0000 reach a trampoline below an image at 0,
        // which the latter prefers to the one at `upper`; those at 1 MiB and
        // beyond reach only the latter.
        let upper = 0x1c_1000;
        let sites = [0, 0x8_0000, 0x10_0000, 0x1c_0000];
        let mut image = alloc::vec![0; 0x1c_0004];
        for site in sites {
            image[site..site + 4].copy_from_slice(&ECALL.to_le_bytes());
        }
        let code = Code {
            ranges: sites
                .iter()
                .map(|&site| TextSectionInfo {
                    vaddr: site as u64,
                    file_offset: site as u64,
                    size: 4,
                })
                .collect(),
            targets: Targets::default(),
        };
        let Rewritten {
            image: rewritten,
            trampolines,
        } = below_image(&image, &code, 0, Some(upper)).unwrap_or_else(|_| panic!());
        let lower = 0u64.wrapping_sub(0x1000);
        assert_eq!(
            trampolines.iter().map(|t| t.base).collect::<Vec<_>>(),
            [lower, upper]
        );
        let per_ecall = rewrite(&[ECALL]).unwrap().len() as u64 * 4;
        assert_eq!(trampolines[0].gates.len(), 0x1000);
        assert_eq!(trampolines[1].gates.len() as u64, 2 * per_ecall);
        for (site, gate) in
            sites
                .into_iter()
                .zip([lower, lower + per_ecall, upper, upper + per_ecall])
        {
            assert_eq!(
                direct_target(&rewritten[site..], site as u64),
                Some(gate),
                "{site:#x}"
            );
        }
    }
}
