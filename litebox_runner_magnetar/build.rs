// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Prepares the program that the image runs, for Magnetar builds.
//!
//! The image embeds the root file system archive `LITEBOX_MAGNETAR_ROOTFS`, a
//! tar archive that the broker can mount (`TarRo`), and runs its program
//! `LITEBOX_MAGNETAR_PROGRAM`, an absolute path in it that reaches a regular
//! file, or a hard link to one, without symbolic links. That program must be
//! an RV64IM ELF executable rewritten by `litebox_syscall_rewriter`, with a
//! single executable segment, not writable, holding its entry point, in the
//! platform's guest code window, since Magnetar fixes all code before the run and cannot load code
//! at run time, and its other segments in task RAM.
//!
//! This script builds the image's guest code, `$OUT_DIR/xip.bin`: the code
//! window from its start through the program's executable segment and
//! trampoline, each at its address, with every other word `jal x0, 0`, which
//! key generation accepts as an instruction. The image places it at the start
//! of its text and keeps a readable copy, from which the platform serves it to
//! the loader as pre-placed code.

use std::borrow::Cow;
use std::collections::HashMap;
use std::env::VarError;
use std::ops::Range;
use std::path::PathBuf;

use elf::ElfBytes;
use elf::abi::{EM_RISCV, PF_W, PF_X, PT_LOAD};
use elf::endian::LittleEndian;
use elf::file::Class;
use litebox_broker_core::fs::inode_allocator::InodeAllocators;
use litebox_broker_core::fs::tar_ro::{TarRo, archive_entries};
use litebox_common_linux::loader::parse_trampoline_header;
use litebox_trampoline::TRAMPOLINE_HEADER_SIZE;
use tar_core::EntryType;

const PAGE_BYTES: usize = 4096;
/// The longest path that the shim opens (`litebox_shim_linux`'s `PATH_MAX`).
const PATH_MAX: usize = 4096;
/// `jal x0, 0`.
const FILL_INSTRUCTION: u32 = 0x0000_006f;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-env-changed=LITEBOX_MAGNETAR_ROOTFS");
    println!("cargo::rerun-if-env-changed=LITEBOX_MAGNETAR_PROGRAM");
    println!("cargo::rustc-check-cfg=cfg(target_vendor, values(\"magnetar\"))");
    if std::env::var("CARGO_CFG_TARGET_VENDOR").as_deref() != Ok("magnetar") {
        return;
    }

    let script = env("DEP_LITEBOX_PLATFORM_MAGNETAR_LINKER_SCRIPT");
    println!("cargo::rustc-link-arg-bins=--script={script}");
    // Cargo does not track the linker script, as it is not a Rust source.
    println!("cargo::rerun-if-changed={script}");
    let window_start = env_usize("DEP_LITEBOX_PLATFORM_MAGNETAR_XIP_START");
    let window_end = window_start + env_usize("DEP_LITEBOX_PLATFORM_MAGNETAR_XIP_WINDOW_BYTES");
    let ram = env_usize("DEP_LITEBOX_PLATFORM_MAGNETAR_TASK_RAM_START")
        ..env_usize("DEP_LITEBOX_PLATFORM_MAGNETAR_TASK_RAM_END");

    let rootfs = std::path::absolute(env("LITEBOX_MAGNETAR_ROOTFS"))
        .expect("the root file system path is valid");
    // Cargo's directive that tracks the archive is a line of text, which
    // Cargo trims.
    let name = rootfs.to_str().unwrap_or_else(|| {
        panic!(
            "the root file system path {} must be UTF-8",
            rootfs.display()
        )
    });
    assert!(
        !name.contains('\n') && !name.ends_with(char::is_whitespace),
        "LITEBOX_MAGNETAR_ROOTFS must not contain a newline or end in whitespace, as {name:?} does"
    );
    println!("cargo::rerun-if-changed={name}");
    let program = env("LITEBOX_MAGNETAR_PROGRAM");
    assert!(
        program.starts_with('/'),
        "LITEBOX_MAGNETAR_PROGRAM must be an absolute path, not {program:?}"
    );
    // The image opens the path as given.
    assert!(
        program.len() <= PATH_MAX,
        "LITEBOX_MAGNETAR_PROGRAM must be at most {PATH_MAX} bytes long, not {}",
        program.len()
    );
    let archive = std::fs::read(&rootfs)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", rootfs.display()));
    // The image mounts the archive at startup, which panics if it cannot.
    std::panic::catch_unwind(|| {
        TarRo::new(Cow::Owned(archive.clone()), InodeAllocators::new().next())
    })
    .unwrap_or_else(|_| panic!("the image cannot mount {}", rootfs.display()));
    let wanted = path_components(&program).unwrap_or_else(|| {
        panic!("LITEBOX_MAGNETAR_PROGRAM must not contain `..`, as {program:?} does")
    });
    // The image's devices, at `/dev`, hide the archive's files there.
    assert!(
        wanted.first() != Some(&"dev"),
        "LITEBOX_MAGNETAR_PROGRAM must not be in /dev, as {program:?} is"
    );
    // The image opens the path as given, which then names a directory.
    assert!(
        !matches!(program.rsplit('/').next(), Some("" | ".")),
        "LITEBOX_MAGNETAR_PROGRAM must name a file, not a directory as {program:?} does"
    );
    let file = tar_file(&archive, &wanted)
        .unwrap_or_else(|| panic!("{} holds no regular file {program}", rootfs.display()));

    let code = guest_code(file, window_start..window_end, &ram)
        .unwrap_or_else(|error| panic!("cannot execute {program} in place: {error}"));
    let out_dir = PathBuf::from(env("OUT_DIR"));
    let xip = out_dir.join("xip.bin");
    std::fs::write(&xip, code).unwrap();
    // The image embeds the archive that the guest code came from, whatever
    // happens to the original, and files rather than directives, which are
    // lines, pass the archive and the program's path, which may be any.
    std::fs::write(out_dir.join("rootfs.tar"), &archive).unwrap();
    std::fs::write(out_dir.join("program"), &program).unwrap();

    // Cargo reads directives as lines of UTF-8.
    let xip = xip
        .to_str()
        .filter(|xip| !xip.contains('\n'))
        .expect("the target directory must be UTF-8 without newlines");
    println!("cargo::rustc-env=LITEBOX_MAGNETAR_XIP={xip}");
    println!(
        "cargo::rustc-env=LITEBOX_MAGNETAR_XIP_ASM={}",
        assembler_string(xip)
    );
}

/// The contents of an assembler string literal that holds `text`: printable
/// ASCII other than `"` and `\` as itself, and every other byte as an octal
/// escape.
fn assembler_string(text: &str) -> String {
    use std::fmt::Write as _;
    let mut escaped = String::new();
    for byte in text.bytes() {
        match byte {
            b'"' | b'\\' => write!(escaped, "\\{}", char::from(byte)),
            b' '..=b'~' => write!(escaped, "{}", char::from(byte)),
            _ => write!(escaped, "\\{byte:03o}"),
        }
        .unwrap();
    }
    escaped
}

fn env(name: &str) -> String {
    match std::env::var(name) {
        Ok(value) => value,
        Err(VarError::NotPresent) => panic!("{name} must be set (see README.md)"),
        Err(VarError::NotUnicode(value)) => panic!("{name} must be UTF-8, not {}", value.display()),
    }
}

fn env_usize(name: &str) -> usize {
    env(name).parse().unwrap()
}

/// Returns the contents of the regular file whose path has the components
/// `wanted` (see [`path_components`]) in the tar archive `archive`, which the
/// broker can mount (`TarRo`), and so names each path at most once.
///
/// A hard link is that file too if it names one, as the broker resolves hard
/// links: it has the contents of the regular file, or hard link to one, at
/// its target path earlier in the archive, and is skipped otherwise.
fn tar_file<'a>(archive: &'a [u8], wanted: &[&str]) -> Option<&'a [u8]> {
    fn path_of(path: &[u8]) -> Option<Vec<&str>> {
        str::from_utf8(path).ok().and_then(path_components)
    }
    // The contents of the regular files so far, by their components joined
    // with `/`, for the hard links to them.
    let mut files = HashMap::new();
    for entry in archive_entries(archive) {
        let (entry, data) = entry.expect("the archive is well-formed, as the broker mounts it");
        let contents = match entry.entry_type {
            EntryType::Regular | EntryType::Continuous => Some(&archive[data]),
            EntryType::Link => entry
                .link_target
                .as_deref()
                .and_then(path_of)
                .and_then(|target| files.get(&target.join("/")).copied()),
            _ => None,
        };
        // A path that is not UTF-8 cannot be `wanted`, so its entry is
        // skipped, as are paths with `..`, like the broker skips them.
        if let Some(contents) = contents
            && let Some(path) = path_of(&entry.path)
        {
            if path == wanted {
                return Some(contents);
            }
            files.insert(path.join("/"), contents);
        }
    }
    None
}

/// The components of the archive path `path`, relative to the root, by the
/// broker's rules for tar paths (`TarRo`'s `path_components`): empty and `.`
/// components are dropped, so `/bin/hello`, `./bin/hello` and `bin//hello`
/// are all `["bin", "hello"]`; `None` if `path` contains `..`.
fn path_components(path: &str) -> Option<Vec<&str>> {
    path.split('/')
        .filter(|component| !matches!(*component, "" | "."))
        .map(|component| (component != "..").then_some(component))
        .collect()
}

/// Builds the guest code for `program`, which must execute in `window`, with
/// its other segments in `ram`.
fn guest_code(program: &[u8], window: Range<usize>, ram: &Range<usize>) -> Result<Vec<u8>, String> {
    let elf =
        ElfBytes::<LittleEndian>::minimal_parse(program).map_err(|error| error.to_string())?;
    if elf.ehdr.class != Class::ELF64 || elf.ehdr.e_machine != EM_RISCV {
        return Err("not an RV64 ELF file".into());
    }
    let segments = elf.segments().ok_or("no program headers")?;
    for segment in segments
        .iter()
        .filter(|segment| segment.p_type == PT_LOAD && segment.p_flags & PF_X == 0)
    {
        let (start, size) = (segment.p_vaddr, segment.p_memsz);
        let in_ram = usize::try_from(start)
            .ok()
            .zip(usize::try_from(size).ok())
            .and_then(|(start, size)| Some((start, start.checked_add(size)?)))
            .is_some_and(|(start, end)| ram.start <= start && end <= ram.end);
        if !in_ram {
            return Err(format!(
                "the segment at {start:#x} of {size:#x} bytes is outside task RAM, {ram:#x?}"
            ));
        }
    }
    let mut executable = segments
        .iter()
        .filter(|segment| segment.p_type == PT_LOAD && segment.p_flags & PF_X != 0);
    let (Some(text), None) = (executable.next(), executable.next()) else {
        return Err("Magnetar runs a single executable segment".into());
    };
    if text.p_memsz != text.p_filesz {
        return Err("the executable segment needs zero-fill".into());
    }
    if text.p_flags & PF_W != 0 {
        return Err("the executable segment is writable, as code in Magnetar cannot be".into());
    }
    // Magnetar has no faults, so a program that starts elsewhere would run
    // the padding around its code instead of failing.
    let entry = elf.ehdr.e_entry;
    if !(entry.is_multiple_of(4)
        && entry
            .checked_sub(text.p_vaddr)
            .is_some_and(|offset| offset < text.p_memsz))
    {
        return Err(format!(
            "its entry point {entry:#x} is not an instruction of the executable segment"
        ));
    }
    let mut parts = vec![(
        "executable segment",
        usize::try_from(text.p_vaddr).unwrap(),
        file_range(program, text.p_offset, text.p_filesz)?,
    )];

    // The trampoline, as the loader reads it.
    let footer_offset = program
        .len()
        .checked_sub(TRAMPOLINE_HEADER_SIZE)
        .ok_or("it is not rewritten by litebox_syscall_rewriter")?;
    let trampoline = parse_trampoline_header(
        program[footer_offset..].try_into().unwrap(),
        footer_offset as u64,
    )
    .map_err(|error| format!("its trampoline is invalid: {error:?}"))?
    .ok_or("it is not rewritten by litebox_syscall_rewriter")?;
    if trampoline.size != 0 {
        parts.push((
            "trampoline",
            trampoline.vaddr,
            file_range(program, trampoline.file_offset, trampoline.size as u64)?,
        ));
    }

    let mut end = window.start;
    for &(what, address, bytes) in &parts {
        let range = address
            .checked_add(bytes.len())
            .map(|end| address..end)
            .ok_or_else(|| format!("the {what} at {address:#x} ends past the address space"))?;
        if !(address.is_multiple_of(4) && bytes.len().is_multiple_of(4)) {
            return Err(format!(
                "the {what} at {range:#x?} is not whole instructions"
            ));
        }
        if range.start < window.start || range.end > window.end {
            return Err(format!("the {what} at {range:#x?} is outside {window:#x?}"));
        }
        end = end.max(range.end.next_multiple_of(PAGE_BYTES));
    }
    let mut code = FILL_INSTRUCTION
        .to_le_bytes()
        .repeat((end - window.start) / 4);
    let mut placed = vec![false; code.len()];
    for (what, address, bytes) in parts {
        let start = address - window.start;
        let range = start..start + bytes.len();
        if placed[range.clone()].iter().any(|&placed| placed) {
            return Err(format!("the {what} overlaps other code"));
        }
        placed[range.clone()].fill(true);
        code[range].copy_from_slice(bytes);
    }
    Ok(code)
}

fn file_range(file: &[u8], offset: u64, size: u64) -> Result<&[u8], String> {
    usize::try_from(offset)
        .ok()
        .zip(usize::try_from(size).ok())
        .and_then(|(offset, size)| file.get(offset..offset.checked_add(size)?))
        .ok_or_else(|| "a segment lies outside the file".into())
}
