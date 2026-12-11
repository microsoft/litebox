// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Ahead-of-time RV64 Linux rewriting for static, symbolized ELFs. The
//! rewriter scans only the instruction ranges that RISC-V ELF mapping symbols
//! mark as code, along with any executable bytes before a section's first
//! mapping symbol, which binutils takes as code too. It decodes the integer
//! register operands of RV64GC exactly, as well as of extensions such as Zba
//! and Zbb that share its integer opcodes and operand layouts, and replaces
//! every `ecall` with a jump to a gate (see [`litebox_trampoline::riscv64`]).
//!
//! LiteBox reserves gp, so guests may only set it, as `_start` does with
//! `lla gp, __global_pointer$`, and must be linked without gp relaxation (GNU
//! ld `--no-relax-gp`; LLD relaxes gp only with `--relax-gp`). The rewriter
//! replaces with a NOP of the same size each instruction that writes gp and is
//! an integer computation, `lui` or `auipc`, or a move or classification from
//! an FP register; none of these has another effect, as the last two set no FP
//! exception flags. It does not check the function fields of integer
//! computations, so a reserved encoding that writes gp, whose behavior the ISA
//! leaves unspecified, becomes a NOP too. Rather than leave a native syscall
//! or another use of gp behind, it refuses any other instruction that names
//! gp, any instruction it does not know, a jump into the middle of an
//! instruction and a site that cannot reach its gate.
//! Neither replacement voids the forward-progress guarantee of a constrained
//! LR/SC loop: a NOP is allowed in one, and an `ecall` already voided it, as
//! the ISA excludes `ecall` from such loops and Linux clears the reservation
//! whenever it returns from a trap.
//!
//! Only integer register fields can name gp; `f3` is not gp. Single- and
//! double-precision floating-point arithmetic, such as fused multiply-add,
//! sign injection or conversion between FP formats, has no integer operands
//! and stays native whatever its other fields hold. Hints have no
//! architectural effect, so they stay native whatever registers they name:
//! integer computations into x0, such as `ntl.pall` (`add x0, x0, gp`) or a
//! Zicbop prefetch (`ori x0, rs1, imm`), and their compressed forms;
//! `c.addi rd, 0` and `c.slli rd, 0`; and fences with `fm` 0 and an empty
//! predecessor or successor set.

use super::{Error, Result, TextSectionInfo, append_trampoline_footer, checked_add_u64};
use alloc::{collections::BTreeSet, format, vec::Vec};
use litebox_trampoline::riscv64::gate::{self, GP, RD, RS1, RS2, reg};
use object::{Object, ObjectSection, ObjectSymbol};

fn unsupported(pc: u64, reason: &str) -> Error {
    Error::UnsupportedExecutable(format!("RV64 at {pc:#x}: {reason}"))
}

/// What becomes of an instruction.
enum Site {
    /// It stays as is.
    Native,
    /// It only writes gp, so it becomes a NOP.
    Nop,
    /// It is an `ecall`, so it becomes a jump to a gate.
    Ecall,
}

/// `addi x0, x0, 0`.
const NOP: u32 = 0x13;
/// `c.addi x0, 0`.
const C_NOP: u16 = 0x0001;

/// An instruction whose integer register operands are at `fields`, which
/// must not name gp. `what` describes it.
fn without_gp(word: u32, fields: &[u32], pc: u64, what: &str) -> Result<Site> {
    if fields.iter().any(|&field| reg(word, field) == GP) {
        return Err(unsupported(
            pc,
            &format!(
                "{what} uses gp, which LiteBox reserves; link without gp relaxation (--no-relax-gp)"
            ),
        ));
    }
    Ok(Site::Native)
}

/// An instruction whose only effect is writing its integer `rd`, with integer
/// register operands at `fields`. One that writes gp becomes a NOP and one
/// that writes x0 stays native, whatever they read, as writing x0 has no
/// effect; any other must not name gp.
fn writes_rd(word: u32, fields: &[u32], pc: u64, what: &str) -> Result<Site> {
    match reg(word, RD) {
        GP => Ok(Site::Nop),
        0 => Ok(Site::Native),
        _ => without_gp(word, fields, pc, what),
    }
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

/// Whether the FENCE `word` has `fm` 0 and an empty predecessor or successor
/// set: it orders nothing, so it is a hint whatever rd and rs1 hold.
const fn is_fence_hint(word: u32) -> bool {
    let pred = word >> 24 & 15;
    let succ = word >> 20 & 15;
    word >> 28 == 0 && (pred == 0 || succ == 0)
}

fn word_site(word: u32, pc: u64) -> Result<Site> {
    let opcode = word & 0x7f;
    let funct3 = word >> 12 & 7;
    let unknown = || unsupported(pc, &format!("unsupported instruction {word:#010x}"));
    let computation = "integer computation";
    match opcode {
        0x73 if word == 0x73 => Ok(Site::Ecall),
        0x73 if word == 0x0010_0073 => Ok(Site::Native), // ebreak
        0x03 => without_gp(word, &[RD, RS1], pc, "load"),
        0x23 => without_gp(word, &[RS1, RS2], pc, "store"),
        // FLW, FLD, FSW and FSD: only the base address is an integer register.
        0x07 | 0x27 if matches!(funct3, 2 | 3) => without_gp(word, &[RS1], pc, "FP load or store"),
        0x13 | 0x1b => writes_rd(word, &[RD, RS1], pc, computation),
        0x33 | 0x3b => writes_rd(word, &[RD, RS1, RS2], pc, computation),
        0x37 | 0x17 => writes_rd(word, &[RD], pc, computation), // lui, auipc
        // Fused multiply-add: FP operands only.
        0x43 | 0x47 | 0x4b | 0x4f if is_f_or_d(word) => Ok(Site::Native),
        // Moves and classifications from FP to integer registers set no FP
        // exception flags, unlike comparisons and conversions.
        0x53 => {
            let fields = op_fp_integer_fields(word).ok_or_else(unknown)?;
            if word >> 27 == 0x1c {
                writes_rd(word, fields, pc, "FP move or classification")
            } else {
                without_gp(word, fields, pc, "FP comparison, conversion or move")
            }
        }
        0x2f if is_rv64a(word) => without_gp(word, &[RD, RS1, RS2], pc, "LR, SC or AMO"),
        // Zicsr: CSRRW, CSRRS and CSRRC read rs1; the immediate forms hold a
        // constant in that field instead.
        0x73 if matches!(funct3, 1..=3) => without_gp(word, &[RD, RS1], pc, "CSR access"),
        0x73 if matches!(funct3, 5..=7) => without_gp(word, &[RD], pc, "CSR access"),
        0x63 => without_gp(word, &[RS1, RS2], pc, "control transfer"),
        0x67 => without_gp(word, &[RD, RS1], pc, "control transfer"),
        0x6f => without_gp(word, &[RD], pc, "control transfer"),
        0x0f if funct3 == 0 && is_fence_hint(word) => Ok(Site::Native),
        0x0f if reg(word, RD) == 0 && reg(word, RS1) == 0 => Ok(Site::Native),
        _ => Err(unknown()),
    }
}

fn compressed_site(half: u16, pc: u64) -> Result<Site> {
    let h = u32::from(half);
    let rd = reg(h, RD);
    let rs = reg(h, 2);
    let group = (h & 3, h >> 13);
    let imm6 = (h >> 12 & 1) << 5 | (h >> 2 & 31);
    // Prime-register forms use only x8..x15 (plus implicit sp/x0).
    match group {
        (0, 0..=3 | 5..=7) | (1, 4..=7) | (2, 1 | 5) => return Ok(Site::Native),
        (1 | 2, 0) if imm6 == 0 => return Ok(Site::Native), // C.ADDI/C.SLLI hints
        (1, 0..=3) | (2, 0 | 2 | 3) if rd != GP => return Ok(Site::Native),
        (2, 6 | 7) if rs != GP => return Ok(Site::Native),
        (2, 4) if rd == 0 && rs != 0 => return Ok(Site::Native), // C.MV/C.ADD hints
        (2, 4) if rd != GP && rs != GP => return Ok(Site::Native),
        _ => (),
    }
    // Expand the instruction, which names gp, for `word_site` to classify.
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
        // c.jr and c.jalr, which links ra
        (2, 4) if rs == 0 => rd << RS1 | (h >> 12 & 1) << RD | 0x67,
        (2, 4) => {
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

/// Rewrites the code `bytes` at `start`, appending gates to `gates`, which
/// will be loaded at `base`. `targets` holds every address code is known to
/// jump to. This refuses a target in the middle of an instruction, where it
/// would start an instruction stream this pass never decodes.
fn rewrite_range(
    bytes: &mut [u8],
    start: u64,
    base: u64,
    targets: &BTreeSet<u64>,
    gates: &mut Vec<u8>,
) -> Result<()> {
    if start & 1 != 0 {
        return Err(unsupported(start, "unaligned code range"));
    }
    let mut offset = 0;
    while offset < bytes.len() {
        let pc = checked_add_u64(start, offset as u64, "RV64 code PC")?;
        let truncated = || unsupported(pc, "truncated instruction");
        let rest = &mut bytes[offset..];
        let half = u16::from_le_bytes(*rest.first_chunk().ok_or_else(truncated)?);
        if half & 3 != 3 {
            if matches!(compressed_site(half, pc)?, Site::Nop) {
                rest[..2].copy_from_slice(&C_NOP.to_le_bytes());
            }
            offset += 2;
            continue;
        }
        let site = rest.first_chunk_mut().ok_or_else(truncated)?;
        if targets.contains(&(pc + 2)) {
            return Err(unsupported(pc, "jump target inside an instruction"));
        }
        match word_site(u32::from_le_bytes(*site), pc)? {
            Site::Native => (),
            Site::Nop => *site = NOP.to_le_bytes(),
            Site::Ecall => gate::emit(site, pc, base, gates)?,
        }
        offset += 4;
    }
    Ok(())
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
    // Gates follow in address order, so the farthest sites get the nearest.
    ranges.sort_unstable_by_key(|range| range.vaddr);
    if ranges.is_empty() {
        return Err(Error::UnsupportedExecutable(
            "missing RV64 code sections".into(),
        ));
    }
    Ok(Code { ranges, entries })
}

/// Rewrites the code of the ELF `buf` in place, returning it with the gates
/// at `base` appended, or with an empty footer if there are none.
pub(super) fn rewrite_elf(buf: &mut [u8], code: &Code, base: u64) -> Result<Vec<u8>> {
    let mut targets = code.entries.clone();
    for range in &code.ranges {
        add_direct_targets(super::section_slice(buf, range)?, range.vaddr, &mut targets);
    }
    let mut gates = Vec::new();
    for range in &code.ranges {
        rewrite_range(
            super::section_slice_mut(buf, range)?,
            range.vaddr,
            base,
            &targets,
            &mut gates,
        )?;
    }
    if gates.is_empty() {
        // `buf` may still have NOPs for gp writes.
        return Ok(super::elf_with_empty_footer(buf));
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
        Nop,
        /// Refused for using gp.
        Reserved,
        /// Refused for any other reason.
        Unsupported,
    }

    /// Rewrites the single instruction `code`.
    fn class(code: &[u8]) -> Class {
        let mut rewritten = code.to_vec();
        match rewrite_range(&mut rewritten, 0, 0x1000, &BTreeSet::new(), &mut Vec::new()) {
            Ok(()) if rewritten == code => Class::Native,
            Ok(()) if [&NOP.to_le_bytes()[..], &C_NOP.to_le_bytes()].contains(&&*rewritten) => {
                assert_eq!(rewritten.len(), code.len());
                Class::Nop
            }
            Ok(()) => panic!("{code:02x?} became {rewritten:02x?}"),
            Err(Error::UnsupportedExecutable(reason)) if reason.contains("--no-relax-gp") => {
                Class::Reserved
            }
            Err(_) => Class::Unsupported,
        }
    }

    fn word(word: u32) -> Class {
        class(&word.to_le_bytes())
    }

    fn half(half: u16) -> Class {
        class(&half.to_le_bytes())
    }

    #[test]
    fn gp_writes_become_nops_and_other_gp_uses_are_refused() {
        use Class::{Nop, Reserved};
        for (instruction, class, expected) in [
            ("auipc gp, 2", word(0x0000_2197), Nop),
            (
                "addi gp, gp, -2048",
                word(i_type(0x800, GP, 0, GP, 0x13)),
                Nop,
            ),
            ("lui gp, 1", word(0x0000_11b7), Nop),
            ("addw gp, a0, a1", word(r_type(0, A1, A0, 0, GP, 0x3b)), Nop),
            ("c.mv gp, a5", half(0x81be), Nop),
            ("c.add gp, a0", half(0x91aa), Nop),
            ("c.li gp, 1", half(0x4185), Nop),
            ("c.lui gp, 1", half(0x6185), Nop),
            ("c.addi gp, -1", half(0x11fd), Nop),
            (
                "addi a0, gp, 16",
                word(i_type(16, GP, 0, A0, 0x13)),
                Reserved,
            ),
            ("c.mv a0, gp", half(0x850e), Reserved),
            ("ld gp, 8(sp)", word(i_type(8, SP, 3, GP, 0x03)), Reserved),
            ("c.ldsp gp, 360(sp)", half(0x71b6), Reserved),
            ("sd gp, 8(sp)", word(s_type(8, GP, SP, 3, 0x23)), Reserved),
            ("c.sdsp gp, 328(sp)", half(0xe68e), Reserved),
            ("lw a0, 8(gp)", word(i_type(8, GP, 2, A0, 0x03)), Reserved),
            ("jal gp, 0", word(GP << RD | 0x6f), Reserved),
            ("jalr ra, 0(gp)", word(0x0001_80e7), Reserved),
            ("c.jr gp", half(0x8182), Reserved),
            (
                "beq gp, a0, 0",
                word(r_type(0, A0, GP, 0, 0, 0x63)),
                Reserved,
            ),
        ] {
            assert_eq!(class, expected, "{instruction}");
        }
    }

    #[test]
    fn floating_point_gp_operands_are_integer_fields() {
        use Class::{Native, Nop, Reserved, Unsupported};
        for (instruction, word, expected) in [
            ("fld f3, 8(gp)", i_type(8, GP, 3, F3, 0x07), Reserved),
            ("fsw f3, 8(gp)", s_type(8, F3, GP, 2, 0x27), Reserved),
            ("fld f3, 8(a0)", i_type(8, A0, 3, F3, 0x07), Native),
            ("flh f3, 8(a0)", i_type(8, A0, 1, F3, 0x07), Unsupported),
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
                Unsupported,
            ),
            // Comparisons and conversions to integers also set FP exception
            // flags.
            (
                "feq.d gp, f3, f3",
                r_type(0x51, F3, F3, 2, GP, 0x53),
                Reserved,
            ),
            (
                "fcvt.l.d gp, f3",
                r_type(0x61, 2, F3, 1, GP, 0x53),
                Reserved,
            ),
            ("fcvt.l.d a0, f3", r_type(0x61, 2, F3, 1, A0, 0x53), Native),
            (
                "fcvt.d.l f3, gp",
                r_type(0x69, 2, GP, 7, F3, 0x53),
                Reserved,
            ),
            ("fmv.x.d gp, f3", r_type(0x71, 0, F3, 0, GP, 0x53), Nop),
            ("fclass.d gp, f3", r_type(0x71, 0, F3, 1, GP, 0x53), Nop),
            ("fmv.d.x f3, gp", r_type(0x79, 0, GP, 0, F3, 0x53), Reserved),
            // Zfa: fli.d's rs1 field is an immediate, here 3.
            ("fli.d f3, 3", r_type(0x79, 1, 3, 0, F3, 0x53), Unsupported),
            (
                "fmvh.x.d gp, f3",
                r_type(0x71, 1, F3, 0, GP, 0x53),
                Unsupported,
            ),
        ] {
            assert_eq!(self::word(word), expected, "{instruction}");
        }
    }

    #[test]
    fn amos_and_csr_accesses_run_natively_without_gp() {
        use Class::{Native, Reserved, Unsupported};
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
                Reserved,
            ),
            (
                "amoadd.w a0, gp, (a2)",
                r_type(0, GP, A2, 2, A0, 0x2f),
                Reserved,
            ),
            (
                "lr.w a0, (gp)",
                r_type(LR << 2, 0, GP, 2, A0, 0x2f),
                Reserved,
            ),
            (
                "lr.w with rs2",
                r_type(LR << 2, A1, A2, 2, A0, 0x2f),
                Unsupported,
            ),
            (
                "amocas.w a0, a1, (a2)",
                r_type(0x05 << 2, A1, A2, 2, A0, 0x2f),
                Unsupported,
            ),
            (
                "amoadd.b a0, a1, (a2)",
                r_type(0, A1, A2, 0, A0, 0x2f),
                Unsupported,
            ),
            ("frcsr a0", i_type(3, 0, 2, A0, 0x73), Native),
            // The immediate forms hold a constant, here 3, in rs1.
            ("csrrwi a0, fcsr, 3", i_type(3, 3, 5, A0, 0x73), Native),
            ("frcsr gp", i_type(3, 0, 2, GP, 0x73), Reserved),
            ("fscsr gp", i_type(3, GP, 1, 0, 0x73), Reserved),
            ("wfi", 0x1050_0073, Unsupported),
        ] {
            assert_eq!(self::word(word), expected, "{instruction}");
        }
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
                &mut Vec::new(),
            )
        };
        // The nop's upper half may start an instruction stream of its own.
        assert!(rewrite(2).is_err());
        assert!(rewrite(0).is_ok());
    }

    #[test]
    fn hints_naming_gp_stay_native() {
        assert_eq!(word(0x0030_0033), Class::Native); // ntl.pall
        assert_eq!(word(r_type(0, A0, GP, 0, 0, 0x33)), Class::Native); // add x0, gp, a0
        assert_eq!(word(i_type(1, GP, 6, 0, 0x13)), Class::Native); // prefetch.r 0(gp)
        assert_eq!(word(i_type(0, GP, 0, 0, 0x0f)), Class::Native); // fence 0, 0 with rs1 = gp
        assert_eq!(half(0x900e), Class::Native); // c.ntl.pall
        assert_eq!(half(0x0181), Class::Native); // c.addi gp, 0
        assert_eq!(half(0x0182), Class::Native); // c.slli gp, 0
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

    #[test]
    fn direct_targets_are_collected_across_mixed_widths() {
        // c.li a0, 1; c.bnez a5, -2; jal zero, +6
        let code = [0x05, 0x45, 0xfd, 0xff, 0x6f, 0x00, 0x60, 0x00];
        let mut targets = BTreeSet::new();
        add_direct_targets(&code, 0x100, &mut targets);
        assert_eq!(targets, BTreeSet::from([0x100, 0x10a]));
    }

    #[test]
    fn rejects_truncated_code() {
        assert_eq!(class(&[0x73, 0x00]), Class::Unsupported); // half an ecall
    }

    #[test]
    fn gp_writes_are_replaced_without_any_gates() {
        // c.mv gp, a5; ret
        let mut buf = [0xbe, 0x81, 0x82, 0x80];
        let code = Code {
            ranges: alloc::vec![TextSectionInfo {
                file_offset: 0,
                vaddr: 0x1000,
                size: 4,
            }],
            entries: BTreeSet::new(),
        };
        let out = rewrite_elf(&mut buf, &code, 0x2000).unwrap();
        assert_eq!(
            out,
            super::super::elf_with_empty_footer(&[0x01, 0, 0x82, 0x80])
        );
    }
}
