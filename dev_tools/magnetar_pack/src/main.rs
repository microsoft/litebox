// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Links `litebox_runner_magnetar` with a Linux program and its root file
//! system into a Magnetar zkVM guest image.
//!
//! The runner is a static library that holds no program. This tool checks
//! that the broker can mount the root file system, a tar archive, and that the
//! program's code fits the image's layout for executing in place, then links
//! the runner with an object that
//! holds the program's guest code and the package that the runner reads
//! (`litebox_runner_magnetar::Package`), by the platform's linker script
//! (`litebox_platform_magnetar::linker_script`). See
//! `litebox_runner_magnetar/README.md` for what a program must be.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsString;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use clap::Parser;
use elf::ElfBytes;
use elf::abi::{EM_RISCV, PF_W, PF_X, PT_LOAD};
use elf::endian::LittleEndian;
use elf::file::Class;
use litebox_broker_core::fs::identity::{FileServiceSetting, NumericIdentityMap, Ownership};
use litebox_broker_core::fs::inode_allocator::InodeAllocators;
use litebox_broker_core::fs::tar_ro::{TarRo, archive_entries};
use litebox_broker_protocol::authority::DomainId;
use litebox_common_linux::loader::parse_trampoline_header;
use litebox_platform_magnetar::layout::{
    PAGE_BYTES, TASK_RAM_END, TASK_RAM_START, TEXT_START, XIP_WINDOW_BYTES,
};
use litebox_trampoline::TRAMPOLINE_HEADER_SIZE;
use object::write::{Object, Relocation, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, FileFlags, RelocationFlags, SectionKind, SymbolFlags,
    SymbolKind, SymbolScope,
};
use tar_core::EntryType;

/// The longest path that the shim opens (`litebox_shim_linux`'s `PATH_MAX`).
const PATH_MAX: usize = 4096;
/// The file service the image mounts the archive with
/// (`litebox_runner_magnetar`'s), whose ownership does not decide whether the
/// archive mounts.
const FILE_SERVICE: FileServiceSetting = {
    let identities = NumericIdentityMap::new(DomainId(1), DomainId(2)).expect("the domains differ");
    FileServiceSetting {
        identities,
        system: Ownership {
            owner: identities.owner(0),
            group: identities.group(0),
        },
        empty_archive: Ownership {
            owner: identities.owner(1000),
            group: identities.group(1000),
        },
    }
};
/// `jal x0, 0`.
const FILL_INSTRUCTION: u32 = 0x0000_006f;
/// The input section that the linker script places at the start of the text.
const GUEST_CODE_SECTION: &[u8] = b".text.magnetar_xip";
/// The input section of the package, among the image's read-only data.
const PACKAGE_SECTION: &[u8] = b".rodata.litebox_magnetar_package";
/// The package, which the runner reads.
const PACKAGE_SYMBOL: &[u8] = b"LITEBOX_MAGNETAR_PACKAGE";

/// Links `litebox_runner_magnetar` with a Linux program and its root file
/// system into a Magnetar guest image.
#[derive(Parser)]
struct Args {
    /// The runner, `liblitebox_runner_magnetar.a` built for the Magnetar target.
    #[arg(long)]
    runner: PathBuf,
    /// The root file system, a tar archive that the broker can mount.
    #[arg(long)]
    rootfs: PathBuf,
    /// The program's absolute path in the root file system.
    #[arg(long)]
    program: String,
    /// Where to write the image.
    #[arg(short, long)]
    output: PathBuf,
    /// The LLD to link with, as `LLD -flavor gnu`; by default the `rust-lld`
    /// of the host Rust toolchain (`$RUSTC`, or `rustc`).
    #[arg(long)]
    lld: Option<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let components = path_components_checked(&args.program)?;
    let archive = std::fs::read(&args.rootfs)
        .with_context(|| format!("cannot read {}", args.rootfs.display()))?;
    check_mountable(&archive)
        .with_context(|| format!("the image cannot mount {}", args.rootfs.display()))?;
    let file = tar_file(&archive, &components).with_context(|| {
        format!(
            "{} holds no regular file {}",
            args.rootfs.display(),
            args.program
        )
    })?;
    let code = guest_code(
        file,
        TEXT_START..TEXT_START + XIP_WINDOW_BYTES,
        &(TASK_RAM_START..TASK_RAM_END),
    )
    .with_context(|| format!("cannot execute {} in place", args.program))?;
    let object = package_object(&code, &archive, args.program.as_bytes())?;

    let lld = match args.lld {
        Some(lld) => lld,
        None => rust_lld()?,
    };
    let dir = tempfile::tempdir().context("cannot create a temporary directory")?;
    let package = dir.path().join("package.o");
    std::fs::write(&package, object)
        .with_context(|| format!("cannot write {}", package.display()))?;
    let script = dir.path().join("magnetar.ld");
    std::fs::write(
        &script,
        litebox_platform_magnetar::linker_script::generate(),
    )
    .with_context(|| format!("cannot write {}", script.display()))?;
    link(&lld, &script, &package, &args.runner, &args.output)
}

/// The components of `program`, an absolute path in the root file system
/// (see [`path_components`]), if the image can open it as the program's
/// path.
fn path_components_checked(program: &str) -> Result<Vec<&str>> {
    ensure!(
        program.starts_with('/'),
        "the program path must be absolute, not {program:?}"
    );
    // The image opens the path as given.
    ensure!(
        program.len() <= PATH_MAX,
        "the program path must be at most {PATH_MAX} bytes long, not {}",
        program.len()
    );
    let components = path_components(program)
        .with_context(|| format!("the program path must not contain `..`, as {program:?} does"))?;
    // The image's devices, at `/dev`, hide the archive's files there.
    ensure!(
        components.first() != Some(&"dev"),
        "the program must not be in /dev, as {program:?} is"
    );
    // The image opens the path as given, which then names a directory.
    ensure!(
        !matches!(program.rsplit('/').next(), Some("" | ".")),
        "the program path must name a file, not a directory as {program:?} does"
    );
    Ok(components)
}

/// Checks that the image can mount the tar archive `archive`, as it does at
/// startup.
fn check_mountable(archive: &[u8]) -> Result<()> {
    // `TarRo` panics if it cannot mount the archive.
    std::panic::catch_unwind(|| {
        TarRo::new(
            Cow::Owned(archive.to_vec()),
            InodeAllocators::new(FILE_SERVICE).next(),
        )
    })
    .map(drop)
    .map_err(|_| anyhow!("the broker cannot mount it (`TarRo` panicked)"))
}

/// Returns the contents of the regular file whose path has the components
/// `wanted` (see [`path_components`]) in the tar archive `archive`, which the
/// broker can mount (`TarRo`). Apart from entries that the broker skips, which
/// this function skips too, such an archive has at most one entry for each
/// path that is not a directory.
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
/// its other segments in `ram`: the window from its start through the
/// program's executable segment and trampoline, each at its address, with
/// every other word `jal x0, 0`, which key generation accepts as an
/// instruction.
fn guest_code(program: &[u8], window: Range<usize>, ram: &Range<usize>) -> Result<Vec<u8>> {
    let elf = ElfBytes::<LittleEndian>::minimal_parse(program)?;
    if elf.ehdr.class != Class::ELF64 || elf.ehdr.e_machine != EM_RISCV {
        bail!("not an RV64 ELF file");
    }
    let segments = elf.segments().context("no program headers")?;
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
            bail!("the segment at {start:#x} of {size:#x} bytes is outside task RAM, {ram:#x?}");
        }
    }
    let mut executable = segments
        .iter()
        .filter(|segment| segment.p_type == PT_LOAD && segment.p_flags & PF_X != 0);
    let (Some(text), None) = (executable.next(), executable.next()) else {
        bail!("Magnetar runs a single executable segment");
    };
    if text.p_memsz != text.p_filesz {
        bail!("the executable segment needs zero-fill");
    }
    if text.p_flags & PF_W != 0 {
        bail!("the executable segment is writable, as code in Magnetar cannot be");
    }
    // The loader compares whole pages of the code with the file.
    if !(text.p_vaddr.is_multiple_of(PAGE_BYTES as u64)
        && text.p_filesz.is_multiple_of(PAGE_BYTES as u64))
    {
        bail!("the executable segment is not whole pages: pad its code to a page boundary");
    }
    // The entry must be an instruction of the program's own code: Magnetar
    // has no faults, so an entry elsewhere could run padding or other code
    // instead of failing.
    let entry = elf.ehdr.e_entry;
    if !(entry.is_multiple_of(4)
        && entry
            .checked_sub(text.p_vaddr)
            .is_some_and(|offset| offset < text.p_memsz))
    {
        bail!("its entry point {entry:#x} is not an instruction of the executable segment");
    }
    let mut parts = vec![(
        "executable segment",
        usize::try_from(text.p_vaddr)?,
        file_range(program, text.p_offset, text.p_filesz)?,
    )];

    // The trampoline, as the loader reads it.
    let footer_offset = program
        .len()
        .checked_sub(TRAMPOLINE_HEADER_SIZE)
        .context("it is not rewritten by litebox_syscall_rewriter")?;
    let trampoline = parse_trampoline_header(
        program[footer_offset..].try_into().unwrap(),
        footer_offset as u64,
    )
    .map_err(|error| anyhow!("its trampoline is invalid: {error:?}"))?
    .context("it is not rewritten by litebox_syscall_rewriter")?;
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
            .with_context(|| format!("the {what} at {address:#x} ends past the address space"))?;
        if !(address.is_multiple_of(4) && bytes.len().is_multiple_of(4)) {
            bail!("the {what} at {range:#x?} is not whole instructions");
        }
        if range.start < window.start || range.end > window.end {
            bail!("the {what} at {range:#x?} is outside {window:#x?}");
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
            bail!("the {what} overlaps other code");
        }
        placed[range.clone()].fill(true);
        code[range].copy_from_slice(bytes);
    }
    Ok(code)
}

fn file_range(file: &[u8], offset: u64, size: u64) -> Result<&[u8]> {
    usize::try_from(offset)
        .ok()
        .zip(usize::try_from(size).ok())
        .and_then(|(offset, size)| file.get(offset..offset.checked_add(size)?))
        .context("a segment lies outside the file")
}

/// Returns a relocatable RV64 object that places `guest_code` at the start of
/// the image's text and defines the package, which points at a readable copy
/// of `guest_code`, at `rootfs`, the root file system, and at `program`, the
/// program's path in it.
fn package_object(guest_code: &[u8], rootfs: &[u8], program: &[u8]) -> Result<Vec<u8>> {
    let mut object = Object::new(BinaryFormat::Elf, Architecture::Riscv64, Endianness::Little);
    // The runner's ABI: LP64 with soft floats, without compressed
    // instructions.
    object.flags = FileFlags::Elf {
        os_abi: object::elf::ELFOSABI_NONE,
        abi_version: 0,
        e_flags: 0,
    };
    let text = object.add_section(Vec::new(), GUEST_CODE_SECTION.to_vec(), SectionKind::Text);
    object.append_section_data(text, guest_code, 4);

    // The bytes, then the package: for each, its address, which the link
    // fills in, and its length, as `u64`s, the runner's `Bytes`.
    let data = object.add_section(
        Vec::new(),
        PACKAGE_SECTION.to_vec(),
        SectionKind::ReadOnlyData,
    );
    let parts = [guest_code, rootfs, program];
    let offsets = parts.map(|bytes| object.append_section_data(data, bytes, 8));
    let package: Vec<u8> = parts
        .iter()
        .flat_map(|bytes| [0, bytes.len() as u64])
        .flat_map(u64::to_le_bytes)
        .collect();
    let package_offset = object.append_section_data(data, &package, 8);
    let data_symbol = object.section_symbol(data);
    for (index, offset) in offsets.into_iter().enumerate() {
        object.add_relocation(
            data,
            Relocation {
                offset: package_offset + 16 * index as u64,
                symbol: data_symbol,
                addend: offset.try_into()?,
                flags: RelocationFlags::Elf {
                    r_type: object::elf::R_RISCV_64,
                },
            },
        )?;
    }
    object.add_symbol(Symbol {
        name: PACKAGE_SYMBOL.to_vec(),
        value: package_offset,
        size: package.len() as u64,
        kind: SymbolKind::Data,
        scope: SymbolScope::Linkage,
        weak: false,
        section: SymbolSection::Section(data),
        flags: SymbolFlags::None,
    });
    object.write().context("cannot write the package object")
}

/// Links the image `output` from the package object `package` and the runner
/// library `runner` by the linker script `script`, as rustc links images for
/// the Magnetar target.
fn link(lld: &Path, script: &Path, package: &Path, runner: &Path, output: &Path) -> Result<()> {
    // `--no-relax` and `--orphan-handling=error` are the Magnetar target's
    // `pre-link-args`, which rustc passes too.
    let status = Command::new(lld)
        .args(["-flavor", "gnu", "--no-relax", "--orphan-handling=error"])
        .args(["--gc-sections", "-static", "-T"])
        .arg(script)
        .arg(package)
        .arg(runner)
        .arg("-o")
        .arg(output)
        .status()
        .with_context(|| format!("cannot run {}", lld.display()))?;
    ensure!(status.success(), "{} failed: {status}", lld.display());
    Ok(())
}

/// The `rust-lld` of the host Rust toolchain.
fn rust_lld() -> Result<PathBuf> {
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| OsString::from("rustc"));
    let output = Command::new(&rustc)
        .args(["--print", "target-libdir"])
        .output()
        .with_context(|| format!("cannot run {}", rustc.display()))?;
    if !output.status.success() {
        bail!(
            "{} --print target-libdir failed: {}",
            rustc.display(),
            String::from_utf8_lossy(&output.stderr).trim_end()
        );
    }
    let libdir = String::from_utf8(output.stdout).context("the toolchain path is not UTF-8")?;
    let libdir = Path::new(libdir.trim_end_matches(['\r', '\n']));
    // `<sysroot>/lib/rustlib/<host>/lib` holds the libraries and
    // `<sysroot>/lib/rustlib/<host>/bin` the tools.
    let lld = libdir
        .with_file_name("bin")
        .join(format!("rust-lld{}", std::env::consts::EXE_SUFFIX));
    ensure!(
        lld.is_file(),
        "{} does not exist; install the toolchain's LLD or pass --lld",
        lld.display()
    );
    Ok(lld)
}
