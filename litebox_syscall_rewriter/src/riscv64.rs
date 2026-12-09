// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Ahead-of-time RV64 Linux rewriting for static, symbolized ELFs. The
//! rewriter scans only the instruction ranges that RISC-V ELF mapping symbols
//! mark as code, along with any executable bytes before a section's first
//! mapping symbol, which binutils takes as code too. It decodes the integer
//! register operands of RV64GC exactly, as well as of extensions such as Zba
//! and Zbb that share its integer opcodes and operand layouts. Rather than
//! leave a native syscall or a physical-gp access behind, it refuses any other
//! instruction, a jump into the middle of an instruction and a site that
//! cannot reach its gate. It also refuses a gp gate inside a constrained LR/SC
//! loop, since the gate's stores and jumps would break the loop's guarantee
//! that it eventually succeeds. An ecall gate is allowed there, as the ecall
//! already broke that guarantee: the ISA excludes it from such loops, and
//! Linux clears the reservation whenever it returns from a trap.
//!
//! Only integer register fields can name gp; `f3` is not gp. Single- and
//! double-precision floating-point arithmetic, such as fused multiply-add,
//! sign injection or conversion between FP formats, has no integer operands
//! and stays native whatever its other fields hold. Hints that use a register
//! field to choose the hint, such as `add x0, x0, rs2`, stay native, though a
//! widened site may move one. Moving a cache-locality hint away from the
//! access it applies to may make it ineffective, as it already is on hardware
//! that ignores the hint.

use super::{Error, Result, TextSectionInfo, append_trampoline_footer, checked_add_u64};
use alloc::{
    collections::{BTreeSet, VecDeque},
    format,
    vec::Vec,
};
use core::ops::Range;
use litebox_trampoline::riscv64::gate::{self, GP, GateKind, Neighbor, RD, RS1, RS2, reg};
use object::{Object, ObjectSection, ObjectSymbol};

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
        0x0f if reg(word, RD) == 0 && reg(word, RS1) == 0 => Site::Native,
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

/// Adds the targets of the direct jumps and branches in `bytes` at `pc`.
fn add_direct_targets(mut bytes: &[u8], mut pc: u64, targets: &mut BTreeSet<u64>) {
    while let [lo, ..] = *bytes {
        targets.extend(direct_target(bytes, pc));
        let width = if lo & 3 == 3 { 4 } else { 2 };
        bytes = bytes.get(width..).unwrap_or_default();
        pc = pc.wrapping_add(width as u64);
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

/// Rewrites the code `bytes` at `start`, continuing the code stream whose
/// latest instructions `lr_sc` holds. `targets` holds every address code is
/// known to jump to. This refuses a target in the middle of an instruction,
/// where it would start an instruction stream this pass never decodes, and
/// never widens a site over a target.
fn rewrite_range(
    bytes: &mut [u8],
    start: u64,
    base: u64,
    targets: &BTreeSet<u64>,
    lr_sc: &mut LrSc,
    gates: &mut Vec<u8>,
) -> Result<()> {
    if start & 1 != 0 {
        return Err(unsupported(start, "unaligned code range"));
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
            if targets.contains(&(pc + 2)) {
                return Err(unsupported(pc, "jump target inside an instruction"));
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
                let gate = checked_add_u64(base, gates.len() as u64, "RV64 gate")?;
                if width == 4 || gate::compressed_jump_reaches(pc, gate) {
                    gate::emit(&mut bytes[offset..end], pc, kind, base, gates)?;
                } else {
                    let (at, window_pc, neighbor) = widening(bytes, offset, pc, previous, targets)
                        .ok_or_else(|| {
                            unsupported(
                                pc,
                                "compressed site out of c.j range, without a neighbor to widen it",
                            )
                        })?;
                    let window = (&mut bytes[at..at + 4]).try_into().unwrap();
                    gate::emit_widened(window, window_pc, kind, neighbor, base, gates)?;
                    end = at + 4;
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

/// How to widen the compressed site at `offset`, whose gate a `c.j` cannot
/// reach: with the compressed instruction before it, at `previous`, or else
/// the one after it. As for x86 sites widened over their neighbors, nothing
/// may jump between the two instructions. Returns the offset and pc of the
/// window and the neighbor's side for [`gate::emit_widened`], or `None` if
/// neither neighbor qualifies.
fn widening(
    bytes: &[u8],
    offset: usize,
    pc: u64,
    previous: Option<usize>,
    targets: &BTreeSet<u64>,
) -> Option<(usize, u64, Neighbor)> {
    let before = previous
        .filter(|_| !targets.contains(&pc))
        .map(|at| (at, pc - 2, Neighbor::Before));
    let after = || {
        let next = pc + 2;
        let half = u16::from_le_bytes(bytes.get(offset + 2..offset + 4)?.try_into().unwrap());
        (half & 3 != 3
            && matches!(compressed_site(half, next), Ok(Site::Native))
            && movable(half)
            && !targets.contains(&next))
        .then_some((offset, pc, Neighbor::After))
    };
    before.or_else(after)
}

/// An executable's code.
pub(super) struct Code {
    /// The instruction ranges.
    ranges: Vec<TextSectionInfo>,
    /// The entry point and the symbols that may name code, with bit 0 clear:
    /// addresses code may jump to indirectly.
    entries: BTreeSet<u64>,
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

/// The code ranges of `file` and the addresses code may jump to indirectly.
/// Code ranges come from `$x` mapping symbols, skipping `$d` data such as
/// literal pools: without them, where instructions start is unknown,
/// especially with compressed instructions. As in binutils, bytes before an
/// executable section's first mapping symbol are code, such as the PLT
/// entries the linker adds without one. A file without any mapping symbols is
/// refused.
pub(super) fn code(file: &object::File<'_>) -> Result<Code> {
    let object::File::Elf64(elf) = file else {
        unreachable!()
    };
    if file.kind() != object::ObjectKind::Executable
        || elf.elf_program_headers().iter().any(|s| {
            matches!(
                s.p_type.get(elf.endian()),
                object::elf::PT_INTERP | object::elf::PT_DYNAMIC
            )
        })
    {
        return Err(Error::UnsupportedExecutable(
            "RV64 bring-up requires a static ET_EXEC".into(),
        ));
    }
    let mut ranges = Vec::new();
    // Any defined symbol but a mapping symbol, a file or a TLS offset may name
    // code, whatever section defines it, and a jump to it clears bit 0.
    let entries = elf
        .symbols()
        .chain(elf.dynamic_symbols())
        .filter(|s| {
            !s.is_undefined()
                && !matches!(s.kind(), object::SymbolKind::File | object::SymbolKind::Tls)
                && mapping(s).is_none()
        })
        .map(|s| s.address())
        .chain([file.entry()])
        .map(|address| address & !1)
        .collect();
    let marked = elf.symbols().any(|s| mapping(&s).is_some());
    for section in file.sections() {
        let object::SectionFlags::Elf { sh_flags } = section.flags() else {
            continue;
        };
        let flags = u64::from(object::elf::SHF_ALLOC | object::elf::SHF_EXECINSTR);
        if sh_flags & flags != flags || section.size() == 0 {
            continue;
        }
        let (offset, size) = section
            .file_range()
            .ok_or_else(|| unsupported(section.address(), "missing section bytes"))?;
        let end = checked_add_u64(section.address(), size, "RV64 section end")?;
        let mut marks: Vec<_> = elf
            .symbols()
            .filter(|s| s.section_index() == Some(section.index()))
            .filter_map(|s| Some((s.address(), mapping(&s)?)))
            .collect();
        marks.sort_unstable();
        marks.dedup();
        if marks.first().map(|m| m.0) != Some(section.address()) {
            if !marked {
                return Err(unsupported(
                    section.address(),
                    "missing RISC-V ELF mapping symbols",
                ));
            }
            marks.insert(0, (section.address(), true));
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
                ranges.push(TextSectionInfo {
                    file_offset: checked_add_u64(
                        offset,
                        from - section.address(),
                        "RV64 code file offset",
                    )?,
                    vaddr: from,
                    size: to - from,
                });
            }
        }
    }
    if ranges.is_empty() {
        return Err(Error::UnsupportedExecutable(
            "missing RV64 code sections".into(),
        ));
    }
    // Sort by address, so rewriting tracks an LR/SC loop across ranges that
    // are adjacent in memory. Merge ranges adjacent both in memory and in the
    // file: they are one instruction stream, so a widened site may absorb a
    // neighbor across a mapping symbol.
    ranges.sort_unstable_by_key(|range| range.vaddr);
    ranges.dedup_by(|next, previous| {
        let contiguous = previous.vaddr.checked_add(previous.size) == Some(next.vaddr)
            && previous.file_offset.checked_add(previous.size) == Some(next.file_offset);
        if contiguous {
            previous.size += next.size;
        }
        contiguous
    });
    Ok(Code { ranges, entries })
}

pub(super) fn rewrite_elf(
    input_binary: &[u8],
    buf: &mut [u8],
    code: &Code,
    base: u64,
) -> Result<Vec<u8>> {
    let mut targets = code.entries.clone();
    for range in &code.ranges {
        add_direct_targets(super::section_slice(buf, range)?, range.vaddr, &mut targets);
    }
    let mut gates = Vec::new();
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
            base,
            &targets,
            &mut lr_sc,
            &mut gates,
        )?;
    }
    if gates.is_empty() {
        return Ok(super::elf_with_empty_footer(input_binary));
    }
    let mut out = buf.to_vec();
    append_trampoline_footer(&mut out, &mut gates, base, false);
    Ok(out)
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

    fn rewrite(words: &[u32]) -> Result<Vec<u32>> {
        let mut code: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let mut gates = Vec::new();
        rewrite_range(
            &mut code,
            0,
            0x1000,
            &BTreeSet::new(),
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
                entries: BTreeSet::new(),
            };
            rewrite_elf(&[], &mut buf.clone(), &code, 0x2000)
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
            rewrite_range(
                &mut code.clone(),
                0,
                0x1000,
                &BTreeSet::from([target]),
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
        rewrite_range(
            &mut code,
            2,
            2048,
            &BTreeSet::new(),
            &mut LrSc::default(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(code[2..], [0x82, 0x80]);
        assert!(
            rewrite_range(
                &mut out_of_range,
                0,
                2048,
                &BTreeSet::new(),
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
    fn widen(halves: &[u16], targets: &[u64]) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut code: Vec<u8> = halves.iter().flat_map(|h| h.to_le_bytes()).collect();
        let mut gates = Vec::new();
        let targets = targets.iter().copied().collect();
        rewrite_range(
            &mut code,
            0,
            FAR,
            &targets,
            &mut LrSc::default(),
            &mut gates,
        )?;
        Ok((code, gates))
    }

    #[test]
    fn out_of_range_compressed_sites_absorb_a_neighbor() {
        let padded = |half: u16| u32::from(half) | 1 << 16; // the neighbor; c.nop
        let word = |bytes: &[u8]| u32::from_le_bytes(bytes[..4].try_into().unwrap());
        // The neighbor before the site runs first in the trampoline.
        let (code, gates) = widen(&[C_LD_A5, C_MV_GP_A5], &[]).unwrap();
        assert_eq!(direct_target(&code, 0), Some(FAR));
        assert_eq!(word(&gates), padded(C_LD_A5));
        // A jump to the site rules that out, so the trampoline runs the
        // neighbor after the site once the gate is done, then jumps back past
        // the original neighbor.
        let (code, gates) = widen(&[C_LD_A5, C_MV_GP_A5, C_LI_A0], &[2]).unwrap();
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
        assert!(widen(&[C_LD_A5, C_MV_GP_A5, C_LI_A0], &[2, 4]).is_err());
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
            assert!(widen(halves, &[]).is_err(), "{case}");
        }
    }

    #[test]
    fn direct_targets_are_collected_across_mixed_widths() {
        // c.li a0, 1; c.bnez a5, -2; jal zero, +6
        let code = [0x05, 0x45, 0xfd, 0xff, 0x6f, 0x00, 0x60, 0x00];
        let mut targets = BTreeSet::new();
        add_direct_targets(&code, 0x100, &mut targets);
        assert_eq!(targets, BTreeSet::from([0x100, 0x10a]));
    }

    #[test]
    fn rejects_truncated_code_and_unsupported_gp_control_transfers() {
        for (instruction, bytes) in [
            ("truncated ecall", &mut [0x73, 0x00][..]),
            ("c.jr gp", &mut [0x82, 0x81]),
            ("jalr ra, 0(gp)", &mut [0xe7, 0x80, 0x01, 0x00]),
        ] {
            assert!(
                rewrite_range(
                    bytes,
                    0,
                    0x100,
                    &BTreeSet::new(),
                    &mut LrSc::default(),
                    &mut Vec::new()
                )
                .is_err(),
                "{instruction}"
            );
        }
    }
}
