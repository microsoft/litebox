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
//!
//! The program and its arguments are given on the command line, with
//! `PATH=/bin` as its environment and `/` as its working directory, or all
//! four come from the OCI image configuration that `litebox_packager` stores
//! in the root file system, except that any arguments after `--` replace its
//! command. The tool finds the program's file, and checks the working
//! directory, with the broker's resolver over the root file system as the
//! image mounts it, as the program's user, so as the image will at run time.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ffi::OsString;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use clap::Parser;
use elf::ElfBytes;
use elf::abi::{EM_RISCV, PF_W, PF_X, PT_LOAD};
use elf::endian::LittleEndian;
use elf::file::Class;
use litebox_broker_core::fs::composer::Composer;
use litebox_broker_core::fs::devices::Devices;
use litebox_broker_core::fs::resolver::Resolver;
use litebox_broker_core::fs::tar_ro::TarRo;
use litebox_broker_core::fs::{FileStatus, FileType, Mode, OFlags, UserInfo};
use litebox_broker_core::random::{RandomProvider, RandomProviderError};
use litebox_broker_core::stdio::UnsupportedStdioProvider;
use litebox_broker_core::test_platform::TestPlatform;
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
use oci_spec::image::ImageConfiguration;

/// The longest path that the shim opens (`litebox_shim_linux`'s `PATH_MAX`).
const PATH_MAX: usize = 4096;
/// The user and group that the image runs the program as
/// (`litebox_runner_magnetar`'s `GUEST_UID` and `GUEST_GID`).
const GUEST: UserInfo = UserInfo {
    user: 1000,
    group: 1000,
};
/// The image configuration that `litebox_packager` stores in the root file
/// system, an OCI image configuration.
const IMAGE_CONFIG: &str = "/litebox/config.json";
/// Docker's `PATH` for an image that sets none.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
/// `jal x0, 0`.
const FILL_INSTRUCTION: u32 = 0x0000_006f;
/// The input section that the linker script places at the start of the text.
const GUEST_CODE_SECTION: &[u8] = b".text.magnetar_xip";
/// The input section of the package, among the image's read-only data.
const PACKAGE_SECTION: &[u8] = b".rodata.litebox_magnetar_package";
/// The package, which the runner reads (`litebox_runner_magnetar`'s
/// `LITEBOX_MAGNETAR_PACKAGE_V1`).
const PACKAGE_SYMBOL: &[u8] = b"LITEBOX_MAGNETAR_PACKAGE_V1";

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
    /// The program's absolute path in the root file system, which runs with
    /// that path and ARGS as its arguments, `PATH=/bin` as its environment,
    /// and `/` as its working directory. Without it, the root file system
    /// must hold the image configuration that litebox_packager stores,
    /// `litebox/config.json`, and the program runs as Docker runs the image,
    /// with ARGS, if any, replacing the image's command.
    #[arg(long)]
    program: Option<String>,
    /// Where to write the image.
    #[arg(short, long)]
    output: PathBuf,
    /// The LLD to link with, as `LLD -flavor gnu`; by default the `rust-lld`
    /// of the host Rust toolchain (`$RUSTC`, or `rustc`).
    #[arg(long)]
    lld: Option<PathBuf>,
    /// The program's arguments after its path, or, without `--program`, its
    /// arguments after the image's entrypoint (see `--program`).
    #[arg(last = true, value_name = "ARGS")]
    arguments: Vec<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let archive = std::fs::read(&args.rootfs)
        .with_context(|| format!("cannot read {}", args.rootfs.display()))?;
    let root = RootFs::mount(&archive)
        .with_context(|| format!("the image cannot mount {}", args.rootfs.display()))?;
    let launch = match args.program {
        Some(program) => Launch::program(program, args.arguments),
        None => Launch::image(&root, args.arguments).with_context(|| {
            format!(
                "cannot run the image configured in {}",
                args.rootfs.display()
            )
        })?,
    };
    launch.check(&root)?;
    let file = root.regular_file(&launch.program).with_context(|| {
        format!(
            "the image cannot load {} from {}",
            launch.program,
            args.rootfs.display()
        )
    })?;
    let code = guest_code(
        &file,
        TEXT_START..TEXT_START + XIP_WINDOW_BYTES,
        &(TASK_RAM_START..TASK_RAM_END),
    )
    .with_context(|| format!("cannot execute {} in place", launch.program))?;
    let object = package_object(&code, &archive, &launch)?;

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

/// How the image starts the program.
#[derive(Debug, PartialEq)]
struct Launch {
    /// The program's absolute path in the root file system, which the image
    /// loads, following symbolic links.
    program: String,
    /// Its arguments.
    argv: Vec<String>,
    /// Its environment, of `NAME=value` strings.
    envp: Vec<String>,
    /// Its working directory, an absolute path.
    cwd: String,
}

impl Launch {
    /// Runs `program` with its path and `arguments` as its arguments,
    /// `PATH=/bin` as its environment, and `/` as its working directory.
    fn program(program: String, arguments: Vec<String>) -> Self {
        Self {
            argv: std::iter::once(program.clone()).chain(arguments).collect(),
            envp: vec!["PATH=/bin".into()],
            cwd: "/".into(),
            program,
        }
    }

    /// Runs the image whose root file system is `root`, as Docker runs it by
    /// its configuration, [`IMAGE_CONFIG`], with `command`, unless empty,
    /// replacing its own: the arguments are its entrypoint, unless that is
    /// one empty string, which Docker reads as none, and then its command,
    /// the environment its own as Docker gives it (see [`environment`]), and
    /// the working directory its own, or `/`. The program is found as
    /// `execvp` finds it (see [`find_program`]). Only images whose user is
    /// unset or root are supported; [`GUEST`], which owns every file of a
    /// root file system that `litebox_packager` makes, stands in for root.
    fn image(root: &RootFs, command: Vec<String>) -> Result<Self> {
        let config = root.regular_file(IMAGE_CONFIG).with_context(|| {
            format!("it holds no image configuration {IMAGE_CONFIG}: without one, pass --program")
        })?;
        let config = ImageConfiguration::from_reader(&config[..])
            .with_context(|| format!("{IMAGE_CONFIG} is invalid"))?
            .config()
            .clone()
            .unwrap_or_default();
        let user = config.user().as_deref().unwrap_or_default();
        let is_root = |id| matches!(id, "0" | "root");
        ensure!(
            match user.split_once(':') {
                Some((user, group)) => is_root(user) && is_root(group),
                None => user.is_empty() || is_root(user),
            },
            "the image runs as user {user:?}, but only root is supported"
        );
        let mut argv = match config.entrypoint() {
            Some(entrypoint) if *entrypoint != [""] => entrypoint.clone(),
            _ => Vec::new(),
        };
        if command.is_empty() {
            argv.extend(config.cmd().iter().flatten().cloned());
        } else {
            argv.extend(command);
        }
        let name = argv
            .first()
            .context("the image has no entrypoint or command")?;
        let envp = environment(config.env().as_deref().unwrap_or_default())?;
        let cwd = match config.working_dir().as_deref() {
            None | Some("") => "/".to_owned(),
            Some(cwd) => cwd.to_owned(),
        };
        ensure!(
            cwd.starts_with('/'),
            "the working directory {cwd:?} is not absolute"
        );
        let path = envp
            .iter()
            .find_map(|variable| variable.strip_prefix("PATH="));
        Ok(Self {
            program: find_program(root, name, path, &cwd)?,
            argv,
            envp,
            cwd,
        })
    }

    /// Checks that the image can start the program in `root` as `self` says,
    /// apart from loading its file.
    fn check(&self, root: &RootFs) -> Result<()> {
        // The image opens these paths as given.
        check_path("program path", &self.program)?;
        check_path("working directory", &self.cwd)?;
        for string in self.argv.iter().chain(&self.envp) {
            ensure!(
                !string.contains('\0'),
                "the argument or environment variable {string:?} holds NUL"
            );
        }
        root.check_directory(&self.cwd)
            .with_context(|| format!("cannot enter the working directory {}", self.cwd))
    }
}

/// Checks that the image can open `path`, the `what`: that it is absolute, at
/// most [`PATH_MAX`] bytes long, and without NUL.
fn check_path(what: &str, path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/'),
        "the {what} must be absolute, not {path:?}"
    );
    ensure!(
        path.len() <= PATH_MAX,
        "the {what} must be at most {PATH_MAX} bytes long, not {}",
        path.len()
    );
    ensure!(!path.contains('\0'), "the {what} {path:?} holds NUL");
    Ok(())
}

/// The environment that Docker gives the program of an image whose
/// environment is `env`, but without the `HOSTNAME` that Docker adds, or the
/// `HOME` that runc adds, unless `env` has them: of each name, the last
/// variable, in the order of those, and then Docker's [`DEFAULT_PATH`] if
/// `env` sets no `PATH`. Docker drops an entry without `=`, which unsets
/// `PATH` or `HOSTNAME`, the variables that Docker gives defaults, if no
/// later entry sets it again, and no other variable; runc rejects a variable
/// with an empty name.
fn environment(env: &[String]) -> Result<Vec<String>> {
    const DEFAULTS: [&str; 2] = ["PATH", "HOSTNAME"];
    let mut names = HashSet::new();
    let mut envp = Vec::new();
    for variable in env.iter().rev() {
        match variable.split_once('=') {
            Some(("", _)) => bail!("the environment variable {variable:?} has no name"),
            Some((name, _)) => {
                if names.insert(name) {
                    envp.push(variable.clone());
                }
            }
            None => {
                if DEFAULTS.contains(&variable.as_str()) {
                    names.insert(variable.as_str());
                }
            }
        }
    }
    envp.reverse();
    if !names.contains("PATH") {
        envp.push(format!("PATH={DEFAULT_PATH}"));
    }
    Ok(envp)
}

/// The path of the program `name` in `root`, as `execvp` finds it with `path`
/// as `PATH` and `cwd` as the working directory. A `name` with a `/` is that
/// path, from `cwd` if relative. Otherwise it is the first file `name`, in
/// the directories of `path` (relative ones from `cwd`, an empty one meaning
/// `cwd`), that is a regular file that the program's user may execute (see
/// [`can_execute`]). Without `PATH`, as under runc, only a `name` with a `/`
/// is found.
fn find_program(root: &RootFs, name: &str, path: Option<&str>, cwd: &str) -> Result<String> {
    if name.contains('/') {
        return Ok(join(cwd, name));
    }
    ensure!(!name.is_empty(), "the program's name is empty");
    let path = path.with_context(|| format!("no PATH to find the program {name:?} in"))?;
    for dir in path.split(':') {
        let program = join(&join(cwd, dir), name);
        if root
            .status(&program)
            .is_ok_and(|status| status.file_type == FileType::RegularFile && can_execute(&status))
        {
            return Ok(program);
        }
    }
    bail!("no directory of PATH {path:?} holds the program {name:?}")
}

/// Whether the program's user, [`GUEST`], who is not root, may execute what
/// has the status `status`, as Linux checks it: by the execute permission of
/// the file's owner if the user owns it, else of its group if the user's
/// group owns it, else of others.
fn can_execute(status: &FileStatus) -> bool {
    let permission = if status.owner.user == GUEST.user {
        Mode::XUSR
    } else if status.owner.group == GUEST.group {
        Mode::XGRP
    } else {
        Mode::XOTH
    };
    status.mode.contains(permission)
}

/// `path` relative to the directory `dir`.
fn join(dir: &str, path: &str) -> String {
    if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("{}/{path}", dir.trim_end_matches('/'))
    }
}

/// The image's root file system as the broker mounts it at startup
/// (`litebox_broker_in_process`), the archive at `/` and the devices at `/dev`,
/// in which paths resolve with the broker's resolver as the program's user,
/// [`GUEST`].
struct RootFs(Resolver<TestPlatform, Composer<TestPlatform>>);

impl RootFs {
    /// Mounts the tar archive `archive`, or fails if the broker cannot.
    fn mount(archive: &[u8]) -> Result<Self> {
        let archive = archive.to_vec();
        // `TarRo` panics if it cannot mount the archive. Nothing opens the
        // devices for I/O, so they need no standard streams or randomness.
        let composer = std::panic::catch_unwind(|| {
            Composer::builder()
                .mount("/", |allocator| TarRo::new(Cow::Owned(archive), allocator))
                .mount("/dev", |allocator| {
                    Devices::new(
                        allocator,
                        Arc::new(UnsupportedStdioProvider),
                        Arc::new(NoRandomness),
                    )
                })
                .build()
        })
        .map_err(|_| anyhow!("the broker cannot mount it (`TarRo` panicked)"))??;
        Ok(Self(Resolver::new(composer)))
    }

    /// The status of what `path` names, following symbolic links.
    fn status(&self, path: &str) -> Result<FileStatus> {
        Ok(self.0.file_status(GUEST, None, path, true)?)
    }

    /// Checks that `path` names a directory, which the broker opens as it
    /// does to change the working directory.
    fn check_directory(&self, path: &str) -> Result<()> {
        self.0.open(
            GUEST,
            None,
            path,
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )?;
        Ok(())
    }

    /// The contents of the regular file that `path` names, which the program's
    /// user must be able to read, as the image does to load a program.
    fn regular_file(&self, path: &str) -> Result<Vec<u8>> {
        let status = self.status(path)?;
        ensure!(
            status.file_type == FileType::RegularFile,
            "it is not a regular file"
        );
        let mut file = self.0.open(
            GUEST,
            None,
            path,
            OFlags::RDONLY | OFlags::NOCTTY,
            Mode::empty(),
        )?;
        let mut contents = vec![0; usize::try_from(status.size)?];
        let mut read = 0;
        while read < contents.len() {
            let mut rest = &mut contents[read..];
            let count = self.0.read(&mut file, &mut rest, Some(read))?;
            ensure!(count != 0, "it is shorter than its size");
            read += count;
        }
        Ok(contents)
    }
}

/// The devices' randomness, which nothing reads.
struct NoRandomness;

impl RandomProvider for NoRandomness {
    fn fill(&self, _output: &mut [u8]) -> Result<(), RandomProviderError> {
        Err(RandomProviderError)
    }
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
/// of `guest_code`, at `rootfs`, the root file system, and at how `launch`
/// starts the program in it: its path, its arguments and its environment,
/// each argument and variable followed by NUL, and its working directory.
fn package_object(guest_code: &[u8], rootfs: &[u8], launch: &Launch) -> Result<Vec<u8>> {
    fn c_strings(strings: &[String]) -> Vec<u8> {
        strings
            .iter()
            .flat_map(|string| string.bytes().chain([0]))
            .collect()
    }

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
    let (argv, envp) = (c_strings(&launch.argv), c_strings(&launch.envp));
    let parts = [
        guest_code,
        rootfs,
        launch.program.as_bytes(),
        &argv,
        &envp,
        launch.cwd.as_bytes(),
    ];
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

#[cfg(test)]
mod tests {
    use super::*;

    enum Entry<'e> {
        File(&'e [u8], u32),
        /// A file that the user and group `.2` own.
        Owned(&'e [u8], u32, (u32, u32)),
        Symlink(&'e str),
    }

    /// The root file system of a tar archive of `entries`, which the
    /// program's user owns, as `litebox_packager` makes them, unless they say
    /// otherwise.
    fn root(entries: &[(&str, Entry)]) -> RootFs {
        let mut builder = tar::Builder::new(Vec::new());
        for (path, entry) in entries {
            let mut header = tar::Header::new_ustar();
            header.set_uid(GUEST.user.into());
            header.set_gid(GUEST.group.into());
            match entry {
                Entry::Owned(contents, mode, (user, group)) => {
                    header.set_uid((*user).into());
                    header.set_gid((*group).into());
                    header.set_size(contents.len() as u64);
                    header.set_mode(*mode);
                    builder.append_data(&mut header, path, *contents).unwrap();
                }
                Entry::File(contents, mode) => {
                    header.set_size(contents.len() as u64);
                    header.set_mode(*mode);
                    builder.append_data(&mut header, path, *contents).unwrap();
                }
                Entry::Symlink(target) => {
                    header.set_entry_type(tar::EntryType::Symlink);
                    header.set_mode(0o777);
                    builder.append_link(&mut header, path, target).unwrap();
                }
            }
        }
        RootFs::mount(&builder.into_inner().unwrap()).unwrap()
    }

    /// A root file system with `config` as its image configuration and
    /// `entries`.
    fn image(config: &str, entries: Vec<(&str, Entry)>) -> RootFs {
        let config = format!(
            concat!(
                r#"{{"architecture":"riscv64","os":"linux","#,
                r#""rootfs":{{"type":"layers","diff_ids":[]}},"config":{config}}}"#,
            ),
            config = config
        );
        let mut entries = entries;
        entries.push(("litebox/config.json", Entry::File(config.as_bytes(), 0o644)));
        root(&entries)
    }

    fn strings(strings: &[&str]) -> Vec<String> {
        strings.iter().map(|&string| string.to_owned()).collect()
    }

    #[test]
    fn programs_are_readable_regular_files_outside_dev() {
        let root = root(&[
            ("bin/busybox", Entry::File(b"busybox", 0o755)),
            ("bin/sh", Entry::Symlink("busybox")),
            ("usr/bin/sh", Entry::Symlink("../../bin/sh")),
            ("bin/null", Entry::Symlink("/dev/null")),
            ("dev/hidden", Entry::File(b"hidden", 0o755)),
            ("bin/secret", Entry::File(b"secret", 0o055)),
        ]);
        assert_eq!(root.regular_file("/usr/bin/sh").unwrap(), b"busybox");
        for path in ["/bin/null", "/dev/hidden", "/bin/secret", "/bin"] {
            assert!(root.regular_file(path).is_err(), "{path}");
        }
    }

    #[test]
    fn image_runs_entrypoint_then_command_or_arguments() {
        let root = image(
            r#"{
                "Entrypoint": ["/bin/busybox"],
                "Cmd": ["sh", "-c", "true"],
                "Env": ["A=1"],
                "WorkingDir": "/etc"
            }"#,
            vec![
                ("bin/busybox", Entry::File(b"busybox", 0o755)),
                ("etc/os-release", Entry::File(b"", 0o644)),
            ],
        );
        let launch = Launch::image(&root, Vec::new()).unwrap();
        assert_eq!(
            launch,
            Launch {
                program: "/bin/busybox".into(),
                argv: strings(&["/bin/busybox", "sh", "-c", "true"]),
                envp: strings(&["A=1", &format!("PATH={DEFAULT_PATH}")]),
                cwd: "/etc".into(),
            }
        );
        launch.check(&root).unwrap();
        let launch = Launch::image(&root, strings(&["echo", "hi"])).unwrap();
        assert_eq!(launch.argv, strings(&["/bin/busybox", "echo", "hi"]));
    }

    #[test]
    fn image_finds_its_program_in_path() {
        let root = image(
            r#"{"Cmd":["sh"],"Env":["PATH=/missing:/dev:/usr/bin:/bin"]}"#,
            vec![
                ("bin/busybox", Entry::File(b"busybox", 0o755)),
                ("bin/sh", Entry::Symlink("busybox")),
                ("dev/sh", Entry::File(b"hidden", 0o755)),
                ("usr/bin/sh", Entry::File(b"not executable", 0o644)),
            ],
        );
        assert_eq!(
            Launch::image(&root, Vec::new()).unwrap(),
            Launch {
                program: "/bin/sh".into(),
                argv: strings(&["sh"]),
                envp: strings(&["PATH=/missing:/dev:/usr/bin:/bin"]),
                cwd: "/".into(),
            }
        );
        let launch = Launch::image(&root, strings(&["bin/sh"])).unwrap();
        assert_eq!(launch.program, "/bin/sh");
        assert!(find_program(&root, "sh", None, "/").is_err());
    }

    #[test]
    fn path_search_needs_execute_permission_for_the_users_class() {
        let root = root(&[
            (
                "owner/sh",
                Entry::Owned(b"", 0o677, (GUEST.user, GUEST.group)),
            ),
            ("group/sh", Entry::Owned(b"", 0o707, (0, GUEST.group))),
            ("other/sh", Entry::Owned(b"", 0o770, (0, 0))),
            ("bin/sh", Entry::Owned(b"", 0o001, (0, 0))),
        ]);
        let path = "/owner:/group:/other:/bin";
        assert_eq!(
            find_program(&root, "sh", Some(path), "/").unwrap(),
            "/bin/sh"
        );
        let path = "/owner:/group:/other";
        assert!(find_program(&root, "sh", Some(path), "/").is_err());
    }

    #[test]
    fn image_environment_keeps_the_last_variable_of_each_name() {
        let root = image(
            r#"{
                "Cmd": ["sh"],
                "Env": ["A=1", "PATH=/missing", "B=2", "A=3", "PATH=/bin", "C", "HOSTNAME=h", "HOSTNAME"]
            }"#,
            vec![("bin/sh", Entry::File(b"sh", 0o755))],
        );
        let launch = Launch::image(&root, Vec::new()).unwrap();
        assert_eq!(launch.program, "/bin/sh");
        assert_eq!(launch.envp, strings(&["B=2", "A=3", "PATH=/bin"]));

        let environment = |env: &[&str]| environment(&strings(env));
        assert_eq!(environment(&["PATH=/bin", "PATH"]).unwrap(), strings(&[]));
        assert_eq!(
            environment(&["PATH", "PATH=/bin"]).unwrap(),
            strings(&["PATH=/bin"])
        );
        assert_eq!(
            environment(&["C=1", "C"]).unwrap(),
            strings(&["C=1", &format!("PATH={DEFAULT_PATH}")])
        );
        assert!(environment(&["=1"]).is_err());
    }

    #[test]
    fn image_entrypoint_of_one_empty_string_is_none() {
        let root = image(
            r#"{"Entrypoint": [""], "Cmd": ["/bin/sh", "-c", "true"]}"#,
            vec![("bin/sh", Entry::File(b"sh", 0o755))],
        );
        let launch = Launch::image(&root, Vec::new()).unwrap();
        assert_eq!(launch.argv, strings(&["/bin/sh", "-c", "true"]));
        let launch = Launch::image(&root, strings(&["sh"])).unwrap();
        assert_eq!(
            (&*launch.program, launch.argv),
            ("/bin/sh", strings(&["sh"]))
        );
    }
}
