// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Integration tests for the AArch64 (Linux) rewriter, exercised through the
//! public [`hook_syscalls_in_elf`] entry point.
//!
//! These assert byte-level invariants rather than an objdump snapshot: an
//! aarch64 objdump is not reliably available on the (x86) test host, and the
//! emitted trampoline is a clean reimplementation whose exact bytes differ from
//! the reference implementation.

// Deliberate, range-checked casts on a 64-bit host throughout this test.
#![allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]

use litebox_syscall_rewriter::{
    Error, RewriteOptions, hook_syscalls_in_elf, hook_syscalls_in_elf_with_options,
    rewrite_binary_with_options,
};
use litebox_trampoline::{TRAMPOLINE_MAGIC, TargetHost};

const HELLO_AARCH64: &[u8] = include_bytes!("hello-aarch64");

/// `SVC #0`.
const SVC_0: u32 = 0xD400_0001;

/// `MSR TPIDR_EL0, Xt` / `MRS Xd, TPIDR_EL0`: the low 5 bits select the register,
/// so mask them off to match the opcode.
const TPIDR_REG_MASK: u32 = 0xFFFF_FFE0;
const MSR_TPIDR_BITS: u32 = 0xD51B_D040;
const MRS_TPIDR_BITS: u32 = 0xD53B_D040;

#[test]
fn big_endian_aarch64_is_rejected() {
    let mut elf = HELLO_AARCH64.to_vec();
    elf[5] = object::elf::ELFDATA2MSB;
    elf[18..20].copy_from_slice(&object::elf::EM_AARCH64.to_be_bytes());

    assert!(matches!(
        hook_syscalls_in_elf(&elf, Some(0)),
        Err(Error::UnsupportedExecutable(reason)) if reason.contains("big-endian AArch64")
    ));
}

fn read_u16(data: &[u8], off: usize) -> u16 {
    u16::from_le_bytes(data[off..off + 2].try_into().unwrap())
}
fn read_u32(data: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
}
fn read_u64(data: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(data[off..off + 8].try_into().unwrap())
}

/// Minimal ELF64 section-header walk: returns `(file_offset, vaddr, size)` for
/// every executable (`SHF_EXECINSTR`) `PROGBITS` section.
fn exec_sections(data: &[u8]) -> Vec<(usize, u64, usize)> {
    let e_shoff = read_u64(data, 40) as usize;
    let e_shentsize = read_u16(data, 58) as usize;
    let e_shnum = read_u16(data, 60) as usize;
    let mut out = Vec::new();
    for i in 0..e_shnum {
        let base = e_shoff + i * e_shentsize;
        let sh_type = read_u32(data, base + 4);
        let sh_flags = read_u64(data, base + 8);
        let sh_addr = read_u64(data, base + 16);
        let sh_offset = read_u64(data, base + 24) as usize;
        let sh_size = read_u64(data, base + 32) as usize;
        // SHT_PROGBITS = 1, SHF_EXECINSTR = 0x4.
        if sh_type == 1 && (sh_flags & 0x4) != 0 {
            out.push((sh_offset, sh_addr, sh_size));
        }
    }
    out
}

/// File offsets and virtual addresses of every `SVC #0` in the executable
/// sections of `data`.
fn svc_sites(data: &[u8]) -> Vec<(usize, u64)> {
    let mut sites = Vec::new();
    for (file_off, vaddr, size) in exec_sections(data) {
        let mut i = 0;
        while i + 4 <= size {
            if read_u32(data, file_off + i) == SVC_0 {
                sites.push((file_off + i, vaddr + i as u64));
            }
            i += 4;
        }
    }
    sites
}

/// File offset of the first instruction in `data`'s executable sections whose
/// bits satisfy `(insn & mask) == bits`, if any.
fn first_site(data: &[u8], mask: u32, bits: u32) -> Option<usize> {
    for (file_off, _vaddr, size) in exec_sections(data) {
        let mut i = 0;
        while i + 4 <= size {
            if read_u32(data, file_off + i) & mask == bits {
                return Some(file_off + i);
            }
            i += 4;
        }
    }
    None
}

/// Decode the trailing [`TrampolineHeader64`]: `(file_offset, vaddr, size)`.
fn trampoline_header(out: &[u8]) -> (u64, u64, u64) {
    let header = &out[out.len() - 32..];
    assert_eq!(&header[..8], TRAMPOLINE_MAGIC, "trampoline magic mismatch");
    (
        read_u64(header, 8),
        read_u64(header, 16),
        read_u64(header, 24),
    )
}

#[test]
fn aarch64_hello_world_is_hooked() {
    let original_sites = svc_sites(HELLO_AARCH64);
    assert_eq!(original_sites.len(), 3, "expected 3 SVC sites in fixture");

    let callback = 0xDEAD_0000u64;
    let out = hook_syscalls_in_elf(HELLO_AARCH64, Some(callback)).unwrap();

    // Output grew: original (patched, same length) + padding + trampoline + header.
    assert!(out.len() > HELLO_AARCH64.len());

    // --- Trailing header invariants ---
    let (file_offset, vaddr, size) = trampoline_header(&out);
    assert!(
        size != 0,
        "fixture has SVC sites, so a trampoline is emitted"
    );
    assert_eq!(
        file_offset % 0x1000,
        0,
        "trampoline file offset page-aligned"
    );
    assert_eq!(vaddr % 0x1000, 0, "trampoline vaddr page-aligned");
    assert_eq!(
        file_offset + size,
        (out.len() - 32) as u64,
        "trampoline must end right before the 32-byte header"
    );

    // --- Trampoline prologue invariants ---
    let tramp = &out[file_offset as usize..(file_offset + size) as usize];
    // Offset 0: callback slot holds the value we passed in.
    assert_eq!(read_u64(tramp, 0), callback, "callback slot");
    // Offset 8: deterministic NOP padding; each SVC slot dispatches through
    // the single callback pointer directly.
    assert_eq!(read_u32(tramp, 8), 0xD503_201F, "header NOP padding");
    assert_eq!(read_u32(tramp, 12), 0xD503_201F, "header NOP padding");

    // --- Every SVC became a branch into the trampoline region ---
    let tramp_range = vaddr..(vaddr + size);
    for (file_off, site_vaddr) in &original_sites {
        let word = read_u32(&out, *file_off);
        assert_eq!(
            word & 0xFC00_0000,
            0x1400_0000,
            "SVC at {site_vaddr:#x} should be rewritten to B"
        );
        // Reconstruct the branch target and confirm it lands in the trampoline.
        let imm26 = i64::from(word & 0x03FF_FFFF);
        // Sign-extend the 26-bit immediate, then scale by 4.
        let disp = (imm26 << 38) >> 38 << 2;
        let target = site_vaddr.wrapping_add(disp as u64);
        assert!(
            tramp_range.contains(&target),
            "branch target {target:#x} not in trampoline range {tramp_range:?}"
        );
    }

    // --- Thread-pointer handling ---
    // The `MSR TPIDR_EL0` write is virtualized: rewritten to a branch into the
    // trampoline's MSR gate.
    let msr_off = first_site(HELLO_AARCH64, TPIDR_REG_MASK, MSR_TPIDR_BITS)
        .expect("fixture has an MSR TPIDR_EL0 write");
    assert_eq!(
        read_u32(&out, msr_off) & 0xFC00_0000,
        0x1400_0000,
        "MSR TPIDR_EL0 should be rewritten to B"
    );

    // The `MRS TPIDR_EL0` read is virtualized: rewritten to a branch into the
    // MRS gate.
    let mrs_off = first_site(HELLO_AARCH64, TPIDR_REG_MASK, MRS_TPIDR_BITS)
        .expect("fixture has an MRS TPIDR_EL0 read");
    assert_eq!(
        read_u32(&out, mrs_off) & 0xFC00_0000,
        0x1400_0000,
        "MRS TPIDR_EL0 should be rewritten to B"
    );
}

#[test]
fn aarch64_rx_segment_padding_is_not_scanned_when_sections_exist() {
    let mut elf = HELLO_AARCH64.to_vec();
    let padding = 0x100;
    assert!(
        exec_sections(&elf)
            .iter()
            .all(|(offset, _, size)| !(padding >= *offset && padding < offset + size))
    );
    elf[padding..padding + 4].copy_from_slice(&SVC_0.to_le_bytes());

    let out = hook_syscalls_in_elf(&elf, Some(0)).unwrap();

    assert_eq!(read_u32(&out, padding), SVC_0);
}

#[test]
fn aarch64_metadata_projects_text_into_file_mapping() {
    let mut aligned = vec![0u64; HELLO_AARCH64.len().div_ceil(8)];
    zerocopy::IntoBytes::as_mut_bytes(aligned.as_mut_slice())[..HELLO_AARCH64.len()]
        .copy_from_slice(HELLO_AARCH64);
    let metadata = litebox_syscall_rewriter::aarch64::ElfCodeMetadata::parse_aligned_in_place(
        &mut aligned,
        HELLO_AARCH64.len(),
    )
    .unwrap();
    let ranges = metadata.ranges_for_mapping(0, 0x140).unwrap();

    assert_eq!(ranges.executable().len(), 1);
    assert_eq!(ranges.executable()[0], 0x110..0x140);
    assert_eq!(ranges.identified().len(), 1);
    assert_eq!(ranges.identified()[0], 0x110..0x140);

    let mut ranges = metadata.ranges_for_mapping(0x100, 0x40).unwrap();
    assert_eq!(ranges.executable().len(), 1);
    assert_eq!(ranges.executable()[0], 0x10..0x40);
    assert_eq!(ranges.identified().len(), 1);
    assert_eq!(ranges.identified()[0], 0x10..0x40);

    ranges.append_at(0x1000, &ranges.clone());
    assert_eq!(ranges.executable(), [0x10..0x40, 0x1010..0x1040]);
    assert_eq!(ranges.identified(), [0x10..0x40, 0x1010..0x1040]);
}

#[test]
fn aarch64_trampoline_size_bound_covers_emitted_fixture() {
    let mut aligned = vec![0u64; HELLO_AARCH64.len().div_ceil(8)];
    zerocopy::IntoBytes::as_mut_bytes(aligned.as_mut_slice())[..HELLO_AARCH64.len()]
        .copy_from_slice(HELLO_AARCH64);
    let metadata = litebox_syscall_rewriter::aarch64::ElfCodeMetadata::parse_aligned_in_place(
        &mut aligned,
        HELLO_AARCH64.len(),
    )
    .unwrap();
    let bound = metadata
        .trampoline_size_upper_bound(
            &zerocopy::IntoBytes::as_bytes(aligned.as_slice())[..HELLO_AARCH64.len()],
            RewriteOptions::default(),
        )
        .unwrap();

    let out = hook_syscalls_in_elf(HELLO_AARCH64, Some(0)).unwrap();
    let (_, _, emitted) = trampoline_header(&out);
    assert!(emitted > 0, "fixture must emit a trampoline");
    assert!(emitted <= bound as u64, "{emitted:#x} > {bound:#x}");
}

#[test]
fn aarch64_metadata_falls_back_to_executable_segments_without_sections() {
    let mut elf = HELLO_AARCH64.to_vec();
    elf[40..48].fill(0); // e_shoff
    elf[58..64].fill(0); // e_shentsize, e_shnum, e_shstrndx
    let mut aligned = vec![0u64; elf.len().div_ceil(8)];
    zerocopy::IntoBytes::as_mut_bytes(aligned.as_mut_slice())[..elf.len()].copy_from_slice(&elf);

    let metadata = litebox_syscall_rewriter::aarch64::ElfCodeMetadata::parse_aligned_in_place(
        &mut aligned,
        elf.len(),
    )
    .unwrap();
    let (executable, identified) = metadata.coverage_bytes();
    assert!(executable > 0);
    assert_eq!(identified, executable);
    assert!(
        metadata
            .trampoline_size_upper_bound(
                &zerocopy::IntoBytes::as_bytes(aligned.as_slice())[..elf.len()],
                RewriteOptions::default(),
            )
            .unwrap()
            > 0
    );
}

#[test]
fn aarch64_text_section_confirms_x18_code_without_symbols_or_fdes() {
    let mut elf = HELLO_AARCH64.to_vec();
    let sections = exec_sections(&elf);
    assert_eq!(sections.len(), 1, "fixture should contain only .text");
    let (text_offset, _, _) = sections[0];
    let mov_x0_x18 = 0xAA12_03E0u32;
    elf[text_offset..text_offset + 4].copy_from_slice(&mov_x0_x18.to_le_bytes());

    let out = hook_syscalls_in_elf_with_options(
        &elf,
        Some(0),
        RewriteOptions::new(TargetHost::Linux, true),
    )
    .unwrap();

    assert_eq!(read_u32(&out, text_offset) & 0xFC00_0000, 0x1400_0000);
}

#[test]
fn aarch64_rehooking_is_idempotent() {
    let out = hook_syscalls_in_elf(HELLO_AARCH64, Some(0)).unwrap();
    // Running the rewriter on an already-hooked binary returns it unchanged.
    let again = hook_syscalls_in_elf(&out, Some(0)).unwrap();
    assert_eq!(
        again, out,
        "already-hooked binary must be returned unchanged"
    );
}

fn native_tpidr_el0() -> RewriteOptions {
    RewriteOptions::default().with_native_tpidr_el0()
}

/// Every instruction word in `data`'s executable sections matching `bits`
/// under `mask`, as `(file_offset, word)`.
fn sites(data: &[u8], mask: u32, bits: u32) -> Vec<(usize, u32)> {
    let mut found = Vec::new();
    for (file_off, _vaddr, size) in exec_sections(data) {
        for i in (0..size - size % 4).step_by(4) {
            let word = read_u32(data, file_off + i);
            if word & mask == bits {
                found.push((file_off + i, word));
            }
        }
    }
    found
}

#[test]
fn aarch64_native_tpidr_el0_rewrites_svc_and_leaves_thread_pointer_native() {
    let msr = sites(HELLO_AARCH64, TPIDR_REG_MASK, MSR_TPIDR_BITS);
    let mrs = sites(HELLO_AARCH64, TPIDR_REG_MASK, MRS_TPIDR_BITS);
    assert!(
        !msr.is_empty() && !mrs.is_empty(),
        "fixture has TP accesses"
    );

    let out =
        hook_syscalls_in_elf_with_options(HELLO_AARCH64, Some(0), native_tpidr_el0()).unwrap();

    let header = &out[out.len() - 32..];
    assert_eq!(&header[..8], TRAMPOLINE_MAGIC);
    let (vaddr, size) = (read_u64(header, 16), read_u64(header, 24));
    assert!(size != 0);
    for (file_off, site_vaddr) in svc_sites(HELLO_AARCH64) {
        let word = read_u32(&out, file_off);
        assert_eq!(word & 0xFC00_0000, 0x1400_0000, "SVC at {site_vaddr:#x}");
        let disp = ((i64::from(word & 0x03FF_FFFF) << 38) >> 38) << 2;
        assert!((vaddr..vaddr + size).contains(&site_vaddr.wrapping_add(disp as u64)));
    }
    for (file_off, word) in msr.into_iter().chain(mrs) {
        assert_eq!(read_u32(&out, file_off), word, "TP access at {file_off:#x}");
    }

    // The native trampoline holds only SVC gates, so it is smaller than the
    // default one, and the size bound accounts for the same sites.
    let (_, _, default_size) =
        trampoline_header(&hook_syscalls_in_elf(HELLO_AARCH64, Some(0)).unwrap());
    assert!(size < default_size);
    let mut aligned = vec![0u64; HELLO_AARCH64.len().div_ceil(8)];
    zerocopy::IntoBytes::as_mut_bytes(aligned.as_mut_slice())[..HELLO_AARCH64.len()]
        .copy_from_slice(HELLO_AARCH64);
    let metadata = litebox_syscall_rewriter::aarch64::ElfCodeMetadata::parse_aligned_in_place(
        &mut aligned,
        HELLO_AARCH64.len(),
    )
    .unwrap();
    let bound = metadata
        .trampoline_size_upper_bound(
            &zerocopy::IntoBytes::as_bytes(aligned.as_slice())[..HELLO_AARCH64.len()],
            native_tpidr_el0(),
        )
        .unwrap();
    assert!(size <= bound as u64, "{size:#x} > {bound:#x}");
    assert!(
        metadata
            .trampoline_size_upper_bound(
                HELLO_AARCH64,
                RewriteOptions::new(TargetHost::Linux, true).with_native_tpidr_el0(),
            )
            .is_err()
    );
}

#[test]
fn aarch64_native_tpidr_el0_without_svc_leaves_code_unchanged() {
    let mut elf = HELLO_AARCH64.to_vec();
    for (file_off, _) in svc_sites(HELLO_AARCH64) {
        elf[file_off..file_off + 4].copy_from_slice(&0xD503_201Fu32.to_le_bytes()); // NOP
    }

    let out = hook_syscalls_in_elf_with_options(&elf, Some(0), native_tpidr_el0()).unwrap();

    assert_eq!(&out[..elf.len()], elf, "nothing is rewritten");
    assert_eq!(out.len(), elf.len() + 32);
    let header = &out[elf.len()..];
    assert_eq!(&header[..8], TRAMPOLINE_MAGIC);
    assert!(header[8..].iter().all(|&byte| byte == 0), "size-0 sentinel");
    assert_eq!(
        hook_syscalls_in_elf_with_options(&out, Some(0), native_tpidr_el0()).unwrap(),
        out
    );
}

#[test]
fn native_tpidr_el0_rejects_unsupported_targets_and_x18_policy() {
    for options in [
        RewriteOptions::new(TargetHost::Linux, true),
        RewriteOptions::new(TargetHost::MacOs, false),
        RewriteOptions::new(TargetHost::Windows, false),
    ] {
        assert!(
            matches!(
                rewrite_binary_with_options(
                    HELLO_AARCH64,
                    Some(0),
                    options.with_native_tpidr_el0()
                ),
                Err(Error::UnsupportedExecutable(reason)) if reason.contains("native TPIDR_EL0")
            ),
            "{options:?}"
        );
    }
}
