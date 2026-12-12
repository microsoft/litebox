// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A Magnetar zkVM guest image that runs one Linux program under LiteBox.
//!
//! The image holds LiteBox with the Linux shim, an in-image broker serving a
//! read-only root file system, and the program to run, a file of that root
//! file system rewritten ahead of time by `litebox_syscall_rewriter`. Magnetar
//! fixes all code before a run, so `build.rs` places the program's code in the
//! image's text, and LiteBox executes it in place (see
//! `litebox_platform_magnetar`).
//!
//! The program runs with only its path as its argument, `PATH=/bin` as its
//! environment, an empty standard input, and wall-clock time starting at the
//! Unix epoch. Its standard output and error go to the console, which the
//! host can read from the final memory; when it exits, the output frame
//! attests its exit status and the SHA-256 of its standard output (see
//! `litebox_platform_magnetar::frame`). If it cannot be started, the image
//! exits with status 127.

#![cfg(all(target_arch = "riscv64", target_vendor = "magnetar"))]
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

use alloc::ffi::CString;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;

use litebox_broker_core::random::{RandomProvider, RandomProviderError};
use litebox_broker_core::stdio::{StdioOutputStream, StdioProvider, StdioProviderError};
use litebox_broker_core::{ObjectRights, PolicyEngine};
use litebox_broker_in_process::InProcessBrokerBuilder;
use litebox_common_linux::program_startup::PendingSignalQueues;
use litebox_common_linux::signal::SigSet;
use litebox_common_linux::{PtRegs, TaskParams};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use litebox_platform_magnetar::layout::TEXT_START;
use litebox_platform_magnetar::platform::MagnetarPlatform;
use litebox_platform_magnetar::sha256::Sha256;
use litebox_platform_magnetar::xip::XipRegion;

// The program's code, at the start of the text (see the platform's linker
// script). The build script escapes the path for the assembler string, and
// `raw` keeps any braces in it from being read as operands.
core::arch::global_asm!(
    ".pushsection .text.magnetar_xip,\"ax\",@progbits",
    concat!(".incbin \"", env!("LITEBOX_MAGNETAR_XIP_ASM"), "\""),
    ".popsection",
    options(raw),
);

/// The program's code where it executes, and its readable copy.
const XIP: &[XipRegion] = &[XipRegion {
    start: TEXT_START,
    mirror: include_bytes!(env!("LITEBOX_MAGNETAR_XIP")),
}];

const ROOTFS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rootfs.tar"));

const PROGRAM: &str = include_str!(concat!(env!("OUT_DIR"), "/program"));

/// Exit status when the program cannot be started.
const START_FAILED: u32 = 127;

#[unsafe(no_mangle)]
extern "C" fn litebox_magnetar_main() -> ! {
    let platform = MagnetarPlatform::new(XIP, Duration::ZERO);
    let status = run(platform).unwrap_or_else(|error| {
        platform.write_stderr(format!("litebox_runner_magnetar: {error}\n").as_bytes());
        START_FAILED
    });
    platform.exit(status)
}

/// Runs the program until it exits, returning its exit status as a shell
/// reports it.
fn run(platform: &'static MagnetarPlatform) -> Result<u32, String> {
    let broker = InProcessBrokerBuilder::new(
        PolicyEngine::with_host_guaranteed_rights(ObjectRights::all()),
        ROOTFS,
        Arc::new(Console(platform)),
        Arc::new(Randomness::default()),
    )
    .build(platform)
    .map_err(|error| describe("cannot start the broker", &error))?;
    let (litebox, process_id, initial_thread) = broker
        .create_root_process()
        .map_err(|error| describe("cannot create the process", &error))?;
    let pid = i32::try_from(process_id.0).map_err(|_| "the process ID is not a pid_t")?;
    let shim =
        litebox_shim_linux::LinuxShimBuilder::new_with_litebox(platform, litebox, pid).build();
    let task = TaskParams {
        pid,
        uid: 0,
        euid: 0,
        gid: 0,
        egid: 0,
        blocked_signals: SigSet::empty(),
        ignored_signals: SigSet::empty(),
        pending_signals: PendingSignalQueues::default(),
        inherited: false,
        cwd: None,
        umask: None,
        resource_limits: None,
        no_new_privs: false,
        execfn: None,
    };
    let argv = vec![CString::new(PROGRAM).map_err(|_| "the program path holds NUL")?];
    let envp = vec![CString::from(c"PATH=/bin")];
    let program = shim
        .load_program(task, initial_thread, PROGRAM, argv, envp)
        .map_err(|error| describe(&format!("cannot load {PROGRAM}"), &error))?;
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
/// platform's console.
struct Console(&'static MagnetarPlatform);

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
            match stream {
                StdioOutputStream::Stdout => self.0.write_stdout(part),
                StdioOutputStream::Stderr => self.0.write_stderr(part),
            }
            written += part.len();
        }
        Ok(written)
    }
}

/// Randomness that every run reproduces: SHA-256 of a counter.
///
/// A proof attests a run that anyone can check by repeating it, so the run
/// cannot depend on a secret, and nothing it computes, random bytes
/// included, is secret from the verifier. These bytes are unpredictable to
/// no one and meet only the shape, not the security, of the
/// [`RandomProvider`] contract.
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
