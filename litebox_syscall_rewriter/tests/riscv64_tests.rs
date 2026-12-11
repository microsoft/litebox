// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_syscall_rewriter::{Error, hook_syscalls_in_elf};
use litebox_trampoline::{TRAMPOLINE_HEADER_SIZE, decode_trampoline_header, riscv64::GateTls};
use object::{Object as _, ObjectSection as _, ObjectSymbol as _};
use std::{fs, mem::offset_of, path::Path, process::Command};

fn run(dir: &Path, tool: &str, args: &[&str]) {
    let status = Command::new(tool)
        .current_dir(dir)
        .args(args)
        .status()
        .unwrap();
    assert!(status.success(), "{tool} {args:?}: {status}");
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
fn executes_a_rewritten_guest_without_its_gp_writes() {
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
        &[
            "-Ttext=0x20000000",
            "--no-relax-gp",
            "guest.o",
            "-o",
            "guest.elf",
        ],
    );
    let original = fs::read(dir.join("guest.elf")).unwrap();
    let hooked = hook_syscalls_in_elf(&original, None).unwrap();
    assert_eq!(hook_syscalls_in_elf(&hooked, None).unwrap(), hooked);
    // An absolute symbol inside the first, four-byte instruction, with bit 0
    // set as a `jalr` target may have, is a jump into the instruction.
    run(
        dir,
        link,
        &[
            "-Ttext=0x20000000",
            "--no-relax-gp",
            "--defsym=inside=0x20000003",
            "guest.o",
            "-o",
            "inside.elf",
        ],
    );
    assert!(matches!(
        hook_syscalls_in_elf(&fs::read(dir.join("inside.elf")).unwrap(), None),
        Err(Error::UnsupportedExecutable(reason))
            if reason == "RV64 at 0x20000000: jump target inside an instruction"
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
    hook_syscalls_in_elf(&original, None).unwrap();
    // Without any mapping symbols, where code lies is unknown.
    run(dir, link, &["-static", "-s", "ifunc.o", "-o", "stripped"]);
    assert!(matches!(
        hook_syscalls_in_elf(&fs::read(dir.join("stripped")).unwrap(), None),
        Err(Error::UnsupportedExecutable(reason)) if reason.contains("missing RISC-V ELF mapping symbols")
    ));
}

#[test]
#[ignore = "requires a GNU RISC-V C toolchain with static glibc; run in RV64 CI"]
fn rewrites_a_static_glibc_program() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    fs::write(dir.join("glibc.c"), include_bytes!("riscv64/glibc.c")).unwrap();
    let gcc = |output, flags: &[&str]| {
        let args = ["-static", "-O2", "-pthread", "glibc.c", "-o", output, "-lm"];
        run(dir, "riscv64-linux-gnu-gcc", &[&args[..], flags].concat());
        fs::read(dir.join(output)).unwrap()
    };
    let hooked = hook_syscalls_in_elf(&gcc("glibc", &["-Wl,--no-relax-gp"]), None).unwrap();
    let footer = decode_trampoline_header(&hooked[hooked.len() - TRAMPOLINE_HEADER_SIZE..])
        .unwrap()
        .unwrap();
    assert_ne!(footer.trampoline_size.get(), 0);
    // With gp relaxation, global accesses use gp.
    assert!(matches!(
        hook_syscalls_in_elf(&gcc("relaxed", &["-Wl,--relax-gp"]), None),
        Err(Error::UnsupportedExecutable(reason)) if reason.contains("--no-relax-gp")
    ));
}
