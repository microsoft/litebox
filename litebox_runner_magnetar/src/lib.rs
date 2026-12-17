// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The library of a Magnetar zkVM guest image that runs one Linux program
//! under LiteBox.
//!
//! The image holds LiteBox with the Linux shim, an in-image broker serving a
//! read-only root file system, and the program to run, a file of that root
//! file system rewritten ahead of time by `litebox_syscall_rewriter`. The
//! crate holds no program: linking it with one makes an image, and the link
//! must define [`LITEBOX_MAGNETAR_PACKAGE_V1`] (see `README.md`). Magnetar fixes
//! all code before a run, so that link places the program's code in the
//! image's text, and LiteBox executes it in place (see
//! `litebox_platform_magnetar`).
//!
//! The program runs with the arguments, environment and working directory that
//! the package holds, an empty standard input, and wall-clock time starting at
//! the Unix epoch. Its standard output and error go to the console, which the
//! host can read from the final memory; when it exits, the output frame
//! attests its exit status and the length and SHA-256 of its standard output
//! (see `README.md`). If it cannot be started, the image exits with status
//! 127.

#![cfg(all(target_arch = "riscv64", target_vendor = "magnetar"))]
#![no_std]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::ffi::CString;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::CStr;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;

use litebox_broker_core::random::{RandomProvider, RandomProviderError};
use litebox_broker_core::stdio::{StdioOutputStream, StdioProvider, StdioProviderError};
use litebox_broker_core::{ObjectRights, PolicyEngine};
use litebox_broker_in_process::InProcessBrokerBuilder;
use litebox_common_linux::launch::{self, GuestFlavor, PosixDomains};
use litebox_common_linux::program_startup::{InheritedCwd, PendingSignalQueues};
use litebox_common_linux::signal::SigSet;
use litebox_common_linux::{PtRegs, TaskParams};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use litebox_platform::sync::Mutex;
use litebox_platform_magnetar::layout::{MAX_FRAME_PAYLOAD, TEXT_START};
use litebox_platform_magnetar::platform::MagnetarPlatform;
use litebox_platform_magnetar::sha256::Sha256;
use litebox_platform_magnetar::xip::XipRegion;

/// The user that the program runs as, which owns every file of a root file
/// system that `litebox_packager` makes, as `litebox_runner_linux_userland`'s
/// guest does.
const GUEST_UID: u32 = 1000;
/// The program's group, which owns those files too.
const GUEST_GID: u32 = 1000;

/// The program, how to start it, and its root file system, which the image's
/// link provides.
#[repr(C)]
pub struct Package {
    /// A readable copy of the guest code, which starts the image's text at
    /// `TEXT_START`: the program's executable segment and trampoline, each at
    /// its address, with every other word `jal x0, 0`.
    pub guest_code: Bytes,
    /// The root file system, a tar archive that the broker can mount (`TarRo`).
    pub rootfs: Bytes,
    /// The program's absolute path in the root file system, in UTF-8; it may
    /// name the program through symbolic links.
    pub program: Bytes,
    /// The program's arguments, at least one: each string followed by a NUL.
    pub argv: Bytes,
    /// The program's environment: each string followed by a NUL.
    pub envp: Bytes,
    /// The program's working directory, an absolute path in UTF-8.
    pub cwd: Bytes,
}

/// Bytes in the image's read-only data.
#[repr(C)]
pub struct Bytes {
    /// The first byte.
    pub start: *const u8,
    /// How many bytes there are.
    pub len: usize,
}

impl Bytes {
    fn get(&self) -> &'static [u8] {
        // SAFETY: The image's link points each `Bytes` of the package at `len`
        // bytes of the image's read-only data, which nothing writes.
        unsafe { core::slice::from_raw_parts(self.start, self.len) }
    }
}

// SAFETY: The image's link defines the package as a `Package`, in the image's
// read-only data, which nothing writes.
unsafe extern "C" {
    /// The package, which the image's link must define. The suffix versions
    /// [`Package`]'s layout, so that a link with a package of another layout
    /// fails: change it whenever the layout changes.
    pub safe static LITEBOX_MAGNETAR_PACKAGE_V1: Package;
}

/// Exit status when the program cannot be started.
const START_FAILED: u32 = 127;

/// Bytes of the output frame's payload when the program exits.
const EXIT_PAYLOAD_BYTES: usize = 4 + 8 + 32;

const _: () = assert!(EXIT_PAYLOAD_BYTES <= MAX_FRAME_PAYLOAD);

#[unsafe(no_mangle)]
extern "C" fn litebox_magnetar_main() -> ! {
    let package = &LITEBOX_MAGNETAR_PACKAGE_V1;
    let xip = Box::leak(Box::new([XipRegion {
        start: TEXT_START,
        mirror: package.guest_code.get(),
    }]));
    let platform = MagnetarPlatform::new(xip, Duration::ZERO);
    let console = Arc::new(Console {
        platform,
        stdout: Mutex::new(Sha256::new()),
    });
    let status = run(platform, package, console.clone()).unwrap_or_else(|error| {
        platform.write_console(format!("litebox_runner_magnetar: {error}\n").as_bytes());
        START_FAILED
    });
    let stdout = core::mem::take(&mut *console.stdout.lock());
    platform.halt_with_output(&exit_payload(status, stdout))
}

/// The output frame's payload when the program exits with `status` after
/// writing the standard output that `stdout` hashed: the status as a
/// little-endian `u32`, the length of standard output as a little-endian
/// `u64`, and its SHA-256.
fn exit_payload(status: u32, stdout: Sha256) -> [u8; EXIT_PAYLOAD_BYTES] {
    let mut payload = [0; EXIT_PAYLOAD_BYTES];
    payload[..4].copy_from_slice(&status.to_le_bytes());
    payload[4..12].copy_from_slice(&stdout.len().to_le_bytes());
    payload[12..].copy_from_slice(&stdout.finalize());
    payload
}

/// Runs the program until it exits, returning its exit status as a shell
/// reports it.
fn run(
    platform: &'static MagnetarPlatform,
    package: &Package,
    console: Arc<Console>,
) -> Result<u32, String> {
    let program =
        str::from_utf8(package.program.get()).map_err(|_| "the program path is not UTF-8")?;
    if !program.starts_with('/') || program.contains('\0') {
        return Err(format!(
            "the program path {program:?} is not an absolute path"
        ));
    }
    let argv = strings(package.argv.get()).ok_or("the arguments do not end with NUL")?;
    if argv.is_empty() {
        return Err("the program has no arguments".into());
    }
    let envp = strings(package.envp.get()).ok_or("the environment does not end with NUL")?;
    let cwd = str::from_utf8(package.cwd.get())
        .map_err(|_| "the working directory is not UTF-8")?
        .to_string();
    if !cwd.starts_with('/') || cwd.contains('\0') {
        return Err(format!(
            "the working directory {cwd:?} is not an absolute path"
        ));
    }
    let broker = InProcessBrokerBuilder::new(
        PolicyEngine::with_host_guaranteed_rights(ObjectRights::all()),
        package.rootfs.get(),
        console,
        Arc::new(Randomness::default()),
    )
    .build(platform)
    .map_err(|error| describe("cannot start the broker", &error))?;
    let launch = launch::posix_launch(
        GuestFlavor::Linux,
        PosixDomains::DEFAULT,
        GUEST_UID,
        GUEST_GID,
        &[],
    )
    .map_err(|error| describe("cannot build the launch", &error))?;
    let (litebox, process_id, initial_thread) = broker
        .create_root_process(launch)
        .map_err(|error| describe("cannot create the process", &error))?;
    let pid = i32::try_from(process_id.0).map_err(|_| "the process ID is not a pid_t")?;
    let shim =
        litebox_shim_linux::LinuxShimBuilder::new_with_litebox(platform, litebox, pid).build();
    let task = TaskParams {
        pid,
        uid: GUEST_UID,
        euid: GUEST_UID,
        gid: GUEST_GID,
        egid: GUEST_GID,
        blocked_signals: SigSet::empty(),
        ignored_signals: SigSet::empty(),
        pending_signals: PendingSignalQueues::default(),
        inherited: false,
        cwd: Some(InheritedCwd::Path(cwd)),
        umask: None,
        resource_limits: None,
        no_new_privs: false,
        execfn: None,
    };
    let program = shim
        .load_program(task, initial_thread, program, argv, envp)
        .map_err(|error| describe(&format!("cannot load {program}"), &error))?;
    // SAFETY: The shim loaded the program, rewritten for the gate ABI, and
    // the image was built to run it, trusting it not to corrupt the runtime.
    unsafe { platform.run_thread(program.entrypoints, &mut PtRegs::default()) };
    let status = program.process.wait_for_exit_status();
    let _ = shim.litebox().report_exit_status(status);
    Ok(program
        .process
        .wait_for_unix_shell_exit_code()
        .cast_unsigned())
}

/// The strings of `bytes`, each followed by a NUL, or `None` if `bytes` is
/// not empty and does not end with NUL.
fn strings(bytes: &[u8]) -> Option<Vec<CString>> {
    bytes
        .split_inclusive(|&byte| byte == 0)
        .map(|string| CStr::from_bytes_with_nul(string).ok().map(CString::from))
        .collect()
}

/// `context`, then `error` and each error that caused it, leaving out a
/// cause whose effect's message already ends with it, as some errors print
/// their sources.
fn describe(context: &str, error: &dyn core::error::Error) -> String {
    let mut message = format!("{context}: {error}");
    let mut effect = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        let text = error.to_string();
        if effect != text && !effect.ends_with(&format!(": {text}")) {
            write!(message, ": {text}").unwrap();
        }
        effect = text;
        cause = error.source();
    }
    message
}

/// The program's standard streams: an empty input, and outputs to the
/// platform's console, with standard output also hashed for the output frame.
struct Console {
    platform: &'static MagnetarPlatform,
    /// The hash of the standard output written so far.
    stdout: Mutex<MagnetarPlatform, Sha256>,
}

impl StdioProvider for Console {
    fn read(&self, _output: &mut dyn ReadBuffer) -> Result<usize, StdioProviderError> {
        Ok(0)
    }

    fn write(
        &self,
        stream: StdioOutputStream,
        input: &dyn WriteBuffer,
    ) -> Result<usize, StdioProviderError> {
        let mut chunk = [0; 256];
        let mut written = 0;
        while written < input.len() {
            let part = &mut chunk[..(input.len() - written).min(256)];
            if let Err(fault) = input.copy_to_slice_at(written, part) {
                return if written == 0 {
                    Err(fault.into())
                } else {
                    Ok(written)
                };
            }
            self.platform.write_console(part);
            if let StdioOutputStream::Stdout = stream {
                self.stdout.lock().update(part);
            }
            written += part.len();
        }
        Ok(written)
    }
}

/// Randomness that every run reproduces: SHA-256 of a counter.
///
/// The runner has no secret to seed it with, and Magnetar's proofs are not
/// zero-knowledge, so nothing a run computes, random bytes included, is
/// secret from the verifier. These bytes are unpredictable to no one and
/// meet only the shape, not the security, of the [`RandomProvider`]
/// contract.
#[derive(Default)]
struct Randomness {
    counter: AtomicU64,
}

impl RandomProvider for Randomness {
    fn fill(&self, output: &mut [u8]) -> Result<(), RandomProviderError> {
        for chunk in output.chunks_mut(32) {
            let mut hasher = Sha256::new();
            hasher.update(b"litebox_runner_magnetar randomness");
            hasher.update(&self.counter.fetch_add(1, Ordering::Relaxed).to_le_bytes());
            chunk.copy_from_slice(&hasher.finalize()[..chunk.len()]);
        }
        Ok(())
    }
}
