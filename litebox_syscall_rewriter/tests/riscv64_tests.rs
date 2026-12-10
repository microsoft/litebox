// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_syscall_rewriter::{Error, hook_syscalls_in_elf};
use litebox_trampoline::{
    TRAMPOLINE_FOOTER_MAX_SIZE, TRAMPOLINE_HEADER_SIZE, TrampolineFooter, TrampolineHeader64,
    decode_trampoline_footer, decode_trampoline_header, riscv64::GateTls,
};
use object::{Object as _, ObjectSection as _, ObjectSegment as _, ObjectSymbol as _};
use std::{
    fs,
    mem::offset_of,
    path::{Path, PathBuf},
    process::Command,
};

fn run(dir: &Path, tool: &str, args: &[&str]) {
    let status = Command::new(tool)
        .current_dir(dir)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "{tool} {args:?}: {status}");
}

/// The footer of the rewritten `hooked`, whose trampoline ends right before
/// it.
fn footer(hooked: &[u8]) -> TrampolineHeader64 {
    let start = hooked.len() - TRAMPOLINE_HEADER_SIZE;
    let footer = decode_trampoline_header(&hooked[start..]).unwrap().unwrap();
    assert_eq!(
        footer.file_offset.get() + footer.trampoline_size.get(),
        start as u64
    );
    footer
}

/// The start of the first page of the image of the ELF `elf`.
fn image_start(elf: &[u8]) -> u64 {
    let file = object::File::parse(elf).unwrap();
    file.segments().map(|s| s.address()).min().unwrap() & !0xfff
}

/// The end of the image of the ELF `elf`.
fn image_end(elf: &[u8]) -> u64 {
    let file = object::File::parse(elf).unwrap();
    file.segments()
        .map(|s| s.address() + s.size())
        .max()
        .unwrap()
}

/// The lower and upper headers of the pair footer of `hooked`, rewritten from
/// the ELF `elf`, which follow the layout that
/// [`litebox_trampoline::TRAMPOLINE_PAIR_MAGIC`] describes: the lower
/// trampoline's pages end where the image starts, and the upper one's start
/// past its end.
fn pair(elf: &[u8], hooked: &[u8]) -> [TrampolineHeader64; 2] {
    let footer_start = hooked.len() - TRAMPOLINE_FOOTER_MAX_SIZE;
    let Some(TrampolineFooter::Pair([lower, upper])) =
        decode_trampoline_footer(&hooked[footer_start..]).unwrap()
    else {
        panic!("no pair footer")
    };
    let page = 0x1000;
    let [lower_offset, upper_offset] = [lower, upper].map(|h| h.file_offset.get());
    let [lower_size, upper_size] = [lower, upper].map(|h| h.trampoline_size.get());
    assert!(lower_size > 0 && upper_size > 0);
    assert_eq!(lower_offset, (elf.len() as u64).next_multiple_of(page));
    assert_eq!(
        upper_offset,
        lower_offset + lower_size.next_multiple_of(page)
    );
    assert_eq!(upper_offset + upper_size, footer_start as u64);
    let padding = usize::try_from(lower_offset + lower_size).unwrap();
    assert!(
        hooked[padding..usize::try_from(upper_offset).unwrap()]
            .iter()
            .all(|&b| b == 0)
    );
    assert_eq!(
        lower
            .vaddr
            .get()
            .wrapping_add(lower_size.next_multiple_of(page)),
        image_start(elf)
    );
    let end = image_end(elf);
    assert!((end..end + 0x2000).contains(&upper.vaddr.get()));
    [lower, upper]
}

/// Where the `jal zero` at `pc` in `code` jumps.
fn jump(code: &[u8], pc: u64) -> u64 {
    let word = u32::from_le_bytes(code[..4].try_into().unwrap());
    assert_eq!(word & 0xfff, 0x6f, "{word:#010x} at {pc:#x}");
    let imm = (word >> 31) << 20
        | (word >> 12 & 0xff) << 12
        | (word >> 20 & 1) << 11
        | (word >> 21 & 0x3ff) << 1;
    pc.wrapping_add_signed(((imm << 11).cast_signed() >> 11).into())
}

#[test]
fn big_endian_riscv_rejects_only_rv64_executables() {
    let mut elf = [0u8; 64];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x02\x01");
    elf[18..20].copy_from_slice(&object::elf::EM_RISCV.to_be_bytes());
    elf[16..18].copy_from_slice(&object::elf::ET_EXEC.to_be_bytes());
    assert!(matches!(
        hook_syscalls_in_elf(&elf, None),
        Err(Error::UnsupportedExecutable(reason)) if reason.contains("big-endian RISC-V")
    ));
    elf[16..18].copy_from_slice(&object::elf::ET_REL.to_be_bytes());
    assert_eq!(hook_syscalls_in_elf(&elf, None).unwrap(), elf);
    elf[16..18].copy_from_slice(&object::elf::ET_EXEC.to_be_bytes());
    elf[4] = object::elf::ELFCLASS32;
    assert_eq!(hook_syscalls_in_elf(&elf, None).unwrap(), elf);
}

#[test]
#[ignore = "requires GNU RISC-V binutils and qemu-riscv64; run in RV64 CI"]
fn executes_rewritten_gp_tls_and_ecall() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let asm = "riscv64-linux-gnu-as";
    let link = "riscv64-linux-gnu-ld";
    fs::write(dir.join("guest.s"), include_bytes!("riscv64/guest.S")).unwrap();
    run(dir, asm, &["-march=rv64gc", "guest.s", "-o", "guest.o"]);
    // The gates follow the text's page.
    run(
        dir,
        link,
        &["-Ttext=0x20000000", "guest.o", "-o", "guest.elf"],
    );
    let original = fs::read(dir.join("guest.elf")).unwrap();
    let hooked = hook_syscalls_in_elf(&original, None).unwrap();
    assert_eq!(hook_syscalls_in_elf(&hooked, None).unwrap(), hooked);
    // An absolute symbol at the first site, with bit 0 set as a `jalr` target
    // may have, makes the site a jump target, so it cannot absorb the
    // instruction before it. The instruction after it is another gp site, so
    // rewriting fails.
    run(
        dir,
        link,
        &[
            "-Ttext=0x20000000",
            "--defsym=inside=0x20000003",
            "guest.o",
            "-o",
            "inside.elf",
        ],
    );
    assert!(matches!(
        hook_syscalls_in_elf(&fs::read(dir.join("inside.elf")).unwrap(), None),
        Err(Error::UnsupportedExecutable(reason)) if reason.contains("RV64 at 0x20000002")
    ));
    let footer_start = hooked.len() - TRAMPOLINE_HEADER_SIZE;
    let footer = decode_trampoline_header(&hooked[footer_start..])
        .unwrap()
        .unwrap();
    let offset = usize::try_from(footer.file_offset.get()).unwrap();
    let size = usize::try_from(footer.trampoline_size.get()).unwrap();
    assert_ne!(size, 0);
    let end = offset.checked_add(size).unwrap();
    assert_eq!(end, footer_start);
    fs::write(dir.join("gates.bin"), &hooked[offset..end]).unwrap();
    let file = object::File::parse(&*hooked).unwrap();
    let text = file.section_by_name(".text").unwrap();
    fs::write(dir.join("text.bin"), text.data().unwrap()).unwrap();
    fs::write(dir.join("harness.s"), include_bytes!("riscv64/harness.S")).unwrap();
    run(
        dir,
        asm,
        &[
            "-march=rv64gc",
            "--defsym",
            &format!("ENTRY={}", offset_of!(GateTls, syscall_entry)),
            "--defsym",
            &format!("GUEST_GP={}", offset_of!(GateTls, guest_gp)),
            "--defsym",
            &format!("BLOCK_SIZE={}", size_of::<GateTls>()),
            "harness.s",
            "-o",
            "harness.o",
        ],
    );
    run(
        dir,
        link,
        &[
            &format!("--section-start=.guest={:#x}", text.address()),
            &format!("--section-start=.gates={:#x}", footer.vaddr.get()),
            "harness.o",
            "-o",
            "harness",
        ],
    );
    run(
        dir,
        &std::env::var("QEMU_RISCV64").unwrap_or_else(|_| "qemu-riscv64".into()),
        &["./harness"],
    );
}

#[test]
#[ignore = "requires GNU RISC-V binutils; run in RV64 CI"]
fn rewrites_code_before_the_first_mapping_symbol() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let link = "riscv64-linux-gnu-ld";
    fs::write(dir.join("ifunc.s"), include_bytes!("riscv64/ifunc.S")).unwrap();
    run(
        dir,
        "riscv64-linux-gnu-as",
        &["-march=rv64gc", "ifunc.s", "-o", "ifunc.o"],
    );
    run(dir, link, &["-static", "ifunc.o", "-o", "ifunc"]);
    let original = fs::read(dir.join("ifunc")).unwrap();
    let file = object::File::parse(&*original).unwrap();
    let plt = file.section_by_name(".plt").unwrap().address();
    assert!(
        !file
            .symbols()
            .any(|s| s.address() == plt && s.name().is_ok_and(|n| n.starts_with('$'))),
        "the PLT starts with a mapping symbol"
    );
    let hooked = hook_syscalls_in_elf(&original, None).unwrap();
    // Without any mapping symbols, control flow from the entry point finds
    // the same code: through the call into the PLT entry, on to the ecall and
    // into `select`.
    run(dir, link, &["-static", "-s", "ifunc.o", "-o", "stripped"]);
    let stripped = hook_syscalls_in_elf(&fs::read(dir.join("stripped")).unwrap(), None).unwrap();
    let trampoline = |hooked: &[u8]| {
        let footer = footer(hooked);
        let offset = usize::try_from(footer.file_offset.get()).unwrap();
        (footer.vaddr.get(), hooked[offset..].to_vec())
    };
    assert_ne!(footer(&hooked).trampoline_size.get(), 0);
    assert_eq!(trampoline(&stripped), trampoline(&hooked));
    let stripped = object::File::parse(&*stripped).unwrap();
    let hooked = object::File::parse(&*hooked).unwrap();
    for name in [".text", ".plt"] {
        let stripped = stripped.section_by_name(name).unwrap().data().unwrap();
        assert_eq!(
            stripped,
            hooked.section_by_name(name).unwrap().data().unwrap(),
            "{name}"
        );
    }
}

#[test]
#[ignore = "requires GNU RISC-V binutils; run in RV64 CI"]
fn rewrites_a_stripped_shared_object_below_its_image() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("dyn.s"), include_bytes!("riscv64/dyn.S")).unwrap();
    run(
        dir,
        "riscv64-linux-gnu-as",
        &["-march=rv64gcv", "dyn.s", "-o", "dyn.o"],
    );
    run(
        dir,
        "riscv64-linux-gnu-ld",
        &["-shared", "-s", "dyn.o", "-o", "dyn.so"],
    );
    let original = fs::read(dir.join("dyn.so")).unwrap();
    let hooked = hook_syscalls_in_elf(&original, None).unwrap();
    assert_eq!(hook_syscalls_in_elf(&hooked, None).unwrap(), hooked);
    // The trampoline's pages end where the image, at 0, starts.
    let footer = footer(&hooked);
    let (vaddr, size) = (footer.vaddr.get(), footer.trampoline_size.get());
    assert_eq!(image_start(&original), 0);
    assert_eq!(vaddr.wrapping_add(size.next_multiple_of(0x1000)), 0);
    assert!(vaddr.cast_signed() < 0);
    // Only the ecalls in the functions that unwind information and .dynsym
    // describe become jumps to their gates. The constants after `vectors` and
    // the function that only a pointer in .data reaches stay as they are.
    let file = object::File::parse(&*original).unwrap();
    let text = file.section_by_name(".text").unwrap();
    let offset = |address: u64| {
        usize::try_from(address - text.address() + text.file_range().unwrap().0).unwrap()
    };
    let sites: Vec<_> = ["with_cfi", "vectors"]
        .into_iter()
        .map(|name| {
            let symbol = file
                .dynamic_symbols()
                .find(|s| s.name() == Ok(name))
                .unwrap();
            (symbol.address()..symbol.address() + symbol.size())
                .step_by(2)
                .find(|&pc| original[offset(pc)..].starts_with(&[0x73, 0, 0, 0]))
                .unwrap()
        })
        .collect();
    for (at, (old, new)) in original.iter().zip(&hooked).enumerate() {
        assert!(
            old == new
                || sites
                    .iter()
                    .any(|&pc| (offset(pc)..offset(pc) + 4).contains(&at)),
            "changed byte at {at:#x}"
        );
    }
    for pc in sites {
        let gate = jump(&hooked[offset(pc)..], pc);
        assert!(gate.wrapping_sub(vaddr) < size, "gate {gate:#x} of {pc:#x}");
    }
}

#[test]
#[ignore = "requires GNU RISC-V binutils; run in RV64 CI"]
fn shared_objects_fall_back_to_a_trampoline_past_their_end() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    // A site 1.5 MiB into the image is out of reach of a trampoline below it.
    let far = "
        .section .text.padding, \"ax\"
        .space 0x180000
        .section .text.far, \"ax\"
        .global far
        .type far, %function
        far:
        .cfi_startproc
        ecall
        ret
        .cfi_endproc
    ";
    fs::write(dir.join("far.s"), far).unwrap();
    run(
        dir,
        "riscv64-linux-gnu-as",
        &["-march=rv64gc", "far.s", "-o", "far.o"],
    );
    run(
        dir,
        "riscv64-linux-gnu-ld",
        &["-shared", "-s", "far.o", "-o", "far.so"],
    );
    let original = fs::read(dir.join("far.so")).unwrap();
    let hooked = hook_syscalls_in_elf(&original, None).unwrap();
    let end = image_end(&original);
    let vaddr = footer(&hooked).vaddr.get();
    assert!((end..end + 0x2000).contains(&vaddr), "{vaddr:#x}");
}

#[test]
#[ignore = "requires GNU RISC-V binutils; run in RV64 CI"]
fn shared_objects_with_distant_sites_get_a_trampoline_pair() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    // `low` and `middle` reach a trampoline below the image, which they
    // prefer; `high`, 1.5 MiB in, reaches only one past its end, which `low`
    // does not.
    let distant = "
        .macro function name
        .global \\name
        .type \\name, %function
        \\name:
        .cfi_startproc
        ecall
        ret
        .cfi_endproc
        .size \\name, . - \\name
        .endm
        function low
        .space 0xc0000
        function middle
        .space 0xc0000
        function high
    ";
    fs::write(dir.join("distant.s"), distant).unwrap();
    run(
        dir,
        "riscv64-linux-gnu-as",
        &["-march=rv64gc", "distant.s", "-o", "distant.o"],
    );
    run(
        dir,
        "riscv64-linux-gnu-ld",
        &["-shared", "-s", "distant.o", "-o", "distant.so"],
    );
    let original = fs::read(dir.join("distant.so")).unwrap();
    let hooked = hook_syscalls_in_elf(&original, None).unwrap();
    assert_eq!(hook_syscalls_in_elf(&hooked, None).unwrap(), hooked);
    let [lower, upper] = pair(&original, &hooked);
    let file = object::File::parse(&*original).unwrap();
    let sites = ["low", "middle", "high"].map(|name| {
        let pc = file
            .dynamic_symbols()
            .find(|s| s.name() == Ok(name))
            .unwrap()
            .address();
        let text = file.section_by_name(".text").unwrap();
        let at = usize::try_from(pc - text.address() + text.file_range().unwrap().0).unwrap();
        assert_eq!(original[at..at + 4], [0x73, 0, 0, 0]);
        (pc, at)
    });
    for (at, (old, new)) in original.iter().zip(&hooked).enumerate() {
        assert!(
            old == new
                || sites
                    .iter()
                    .any(|&(_, site)| (site..site + 4).contains(&at)),
            "changed byte at {at:#x}"
        );
    }
    for ((pc, at), trampoline) in sites.into_iter().zip([lower, lower, upper]) {
        let gate = jump(&hooked[at..], pc);
        let offset = gate.wrapping_sub(trampoline.vaddr.get());
        assert!(
            offset < trampoline.trampoline_size.get(),
            "gate {gate:#x} of {pc:#x}"
        );
    }
}

#[test]
#[ignore = "requires GNU RISC-V binutils; run in RV64 CI"]
fn compressed_sites_without_a_neighbor_take_a_trampoline_in_c_j_reach() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    // A compressed gp site at the image's last word, with no neighbor to
    // widen it over, is out of `c.j` reach of a trampoline below the image
    // but next to one past its end.
    let late = "
        .section .late, \"ax\"
        .global late
        .type late, %function
        late:
        .cfi_startproc
        c.mv a0, gp
        ret
        .cfi_endproc
    ";
    fs::write(dir.join("late.s"), late).unwrap();
    run(
        dir,
        "riscv64-linux-gnu-as",
        &["-march=rv64gc", "late.s", "-o", "late.o"],
    );
    run(
        dir,
        "riscv64-linux-gnu-ld",
        &[
            "-shared",
            "-s",
            "--section-start=.late=0x10ffc",
            "late.o",
            "-o",
            "late.so",
        ],
    );
    let original = fs::read(dir.join("late.so")).unwrap();
    assert_eq!(image_end(&original), 0x11000);
    let hooked = hook_syscalls_in_elf(&original, None).unwrap();
    assert_eq!(footer(&hooked).vaddr.get(), 0x11000);
    let file = object::File::parse(&*original).unwrap();
    let at = usize::try_from(
        file.section_by_name(".late")
            .unwrap()
            .file_range()
            .unwrap()
            .0,
    )
    .unwrap();
    // `c.j .+4`
    assert_eq!(hooked[at..at + 4], [0x11, 0xa0, 0x82, 0x80]);
    assert_eq!(hooked[..at], original[..at]);
    assert_eq!(hooked[at + 4..original.len()], original[at + 4..]);
}

#[test]
#[ignore = "requires GNU RISC-V binutils; run in RV64 CI"]
fn refuses_non_pie_sites_out_of_reach_of_the_image_end() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    // The trampoline follows 2 MiB of .bss.
    let far = "
        .global _start
        _start:
        li a7, 93
        ecall
        .bss
        .space 0x200000
    ";
    fs::write(dir.join("far.s"), far).unwrap();
    run(
        dir,
        "riscv64-linux-gnu-as",
        &["-march=rv64gc", "far.s", "-o", "far.o"],
    );
    run(dir, "riscv64-linux-gnu-ld", &["far.o", "-o", "far"]);
    assert!(matches!(
        hook_syscalls_in_elf(&fs::read(dir.join("far")).unwrap(), None),
        Err(Error::UnsupportedExecutable(reason))
            if reason.contains("±1 MiB jal reach") && reason.contains("not yet supported")
    ));
}

#[test]
#[ignore = "requires a GNU RISC-V C toolchain with glibc; run in RV64 CI"]
fn rewrites_a_pie_and_the_cross_glibc() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let gcc = "riscv64-linux-gnu-gcc";
    fs::write(dir.join("glibc.c"), include_bytes!("riscv64/glibc.c")).unwrap();
    run(
        dir,
        gcc,
        &[
            "-O2", "-fPIE", "-pie", "-pthread", "glibc.c", "-o", "pie", "-lm",
        ],
    );
    let library = |name: &str| {
        let output = Command::new(gcc)
            .arg(format!("-print-file-name={name}"))
            .output()
            .unwrap();
        PathBuf::from(String::from_utf8(output.stdout).unwrap().trim())
    };
    let below_image = |path: &Path, hooked: &[u8]| {
        let footer = footer(hooked);
        let (vaddr, size) = (footer.vaddr.get(), footer.trampoline_size.get());
        assert_ne!(size, 0, "{path:?}");
        let image_start = image_start(&fs::read(path).unwrap());
        assert_eq!(
            vaddr.wrapping_add(size.next_multiple_of(0x1000)),
            image_start,
            "{path:?}"
        );
    };
    for path in [dir.join("pie"), library("ld-linux-riscv64-lp64d.so.1")] {
        below_image(
            &path,
            &hook_syscalls_in_elf(&fs::read(&path).unwrap(), None).unwrap(),
        );
    }
    // Whether glibc needs a trampoline at each end of its image depends on
    // where its build puts its sites: Ubuntu 24.04's 2.39 does, Debian
    // trixie's does not.
    let libc = fs::read(library("libc.so.6")).unwrap();
    let hooked = hook_syscalls_in_elf(&libc, None).unwrap();
    let tail = &hooked[hooked.len() - TRAMPOLINE_FOOTER_MAX_SIZE..];
    match decode_trampoline_footer(tail).unwrap().unwrap() {
        TrampolineFooter::Single(_) => {
            let footer = footer(&hooked);
            let (offset, vaddr, size) = (
                footer.file_offset.get(),
                footer.vaddr.get(),
                footer.trampoline_size.get(),
            );
            assert_ne!(size, 0);
            assert_eq!(offset, (libc.len() as u64).next_multiple_of(0x1000));
            assert!(vaddr.is_multiple_of(0x1000), "{vaddr:#x}");
            let end = image_end(&libc);
            assert!(
                vaddr.wrapping_add(size.next_multiple_of(0x1000)) == image_start(&libc)
                    || (end..end + 0x2000).contains(&vaddr),
                "{vaddr:#x}"
            );
        }
        TrampolineFooter::Pair(_) => {
            pair(&libc, &hooked);
        }
    }
    assert_eq!(hook_syscalls_in_elf(&hooked, None).unwrap(), hooked);
}

#[test]
#[ignore = "requires a GNU RISC-V C toolchain with static glibc; run in RV64 CI"]
fn rewrites_a_static_glibc_program() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("glibc.c"), include_bytes!("riscv64/glibc.c")).unwrap();
    run(
        dir,
        "riscv64-linux-gnu-gcc",
        &[
            "-static", "-O2", "-pthread", "glibc.c", "-o", "glibc", "-lm",
        ],
    );
    let hooked = hook_syscalls_in_elf(&fs::read(dir.join("glibc")).unwrap(), None).unwrap();
    let footer = decode_trampoline_header(&hooked[hooked.len() - TRAMPOLINE_HEADER_SIZE..])
        .unwrap()
        .unwrap();
    assert_ne!(footer.trampoline_size.get(), 0);
}
