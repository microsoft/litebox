// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Runs init, the guest's process 1, until it exits.

use alloc::ffi::CString;
use alloc::vec::Vec;
use core::time::Duration;
use litebox_broker_vm_kernel::BrokerHandle;
use litebox_common_vm_abi::program::{self, ExitStatus, Program};
use litebox_hal::serial_println;
use litebox_platform::time::{Instant as _, TimeProvider as _};
use litebox_platform_vm_kernel::{VmKernel, cpu};
use litebox_shim_vm_kernel::driver::{DriverProcess, Endpoint};
use litebox_shim_vm_kernel::sched::Scheduler;
use litebox_shim_vm_kernel::{Dead, MAX_MESSAGE_LEN, Process, ProcessConfig};

/// The command line's key for init's path.
pub const PATH_KEY: &str = "litebox.init";

/// Init's path without [`PATH_KEY`]: the guest service.
pub const DEFAULT_PATH: &str = "/.litebox/guest-service";

/// The command line's keys for the POSIX user and group IDs of a POSIX guest's init, which go
/// together, and which the kernel passes to init's runner as `--guest-uid` and `--guest-gid`;
/// without them, the runner chooses.
pub const GUEST_UID_KEY: &str = "litebox.guest_uid";
pub const GUEST_GID_KEY: &str = "litebox.guest_gid";

/// The command line's key that, set to `1`, makes `rootfs.tar` a pod's archive (see
/// `litebox_broker_vm_kernel::Config::pod_archive`).
pub const POD_ARCHIVE_KEY: &str = "litebox.pod_archive";

/// The command line's key that, set to `0`, runs init as an ordinary process, which other
/// processes can kill.
#[cfg(debug_assertions)]
pub const AS_INIT_KEY: &str = "litebox.root_process_as_init";

/// The command line's key that, set to `1`, sets [`ProcessConfig::give_up_once`].
#[cfg(debug_assertions)]
pub const REPLAY_KEY: &str = "litebox.replay";

/// The payload's file with the runner of init and its descendants.
pub const RUNNER: &str = "linux-runner.elf";

/// The payload's `policy` (see `litebox_broker_vm_kernel`'s docs); without
/// it, sockets reach only the guest network.
pub const POLICY: &str = "policy";

/// The payload's `binds` (see `litebox_broker_vm_kernel`'s docs): the
/// directories of the virtio-fs devices' exports that processes see.
pub const BINDS: &str = "binds";

/// Why init did not run to completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunError {
    /// The request does not encode or does not fit the message window.
    BadProgram,
    Console,
    Dead(Dead),
}

/// An image and its kernel-owned mailbox. No address space, ELF mappings
/// or user stack exist until the endpoint publishes its first work.
pub struct Driver {
    pub name: &'static str,
    pub image: &'static [u8],
    pub endpoint: &'static dyn Endpoint,
}

pub struct Init {
    process: Process,
    config: ProcessConfig<'static>,
    waiting: Vec<Driver>,
}

pub fn spawn(
    scheduler: &Scheduler,
    devices: &'static crate::devices::Devices,
    broker: &BrokerHandle,
    config: &ProcessConfig<'static>,
    waiting: Vec<Driver>,
) -> Init {
    let platform = devices.platform;
    // No runner has been published yet, even on SMP. The only kernel
    // thread is the shared broker source, regardless of driver count.
    debug_assert_eq!(broker.threads(), 0, "drivers created broker associations");
    debug_assert_eq!(
        litebox_platform_vm_kernel::kthread::stacks(),
        1,
        "drivers allocated broker stacks"
    );
    let process = Process::spawn(scheduler, platform, broker, config)
        .unwrap_or_else(|error| panic!("failed to spawn init's runner: {error}"));
    Init {
        process,
        config: config.clone(),
        waiting,
    }
}

pub fn run(
    scheduler: &Scheduler,
    devices: &'static crate::devices::Devices,
    broker: &BrokerHandle,
    init: Init,
    path: &str,
    runner_args: Vec<CString>,
    #[cfg(debug_assertions)] hooks: &crate::test_hooks::Boot,
) -> Result<ExitStatus, RunError> {
    let Init {
        mut process,
        config,
        mut waiting,
    } = init;
    let platform = devices.platform;
    let mut drivers: Vec<DriverProcess> = Vec::new();
    // Only the boot CPU loads driver ELFs, between scheduler steps. Remove
    // each entry exactly once; no retry or privileged fallback on failure.
    let mut activate = || {
        for driver in waiting.extract_if(.., |d| d.endpoint.pending()) {
            let config = ProcessConfig {
                runner: driver.image,
                started_runner: None,
                ..config.clone()
            };
            match Process::spawn_driver(scheduler, platform, broker, &config, driver.endpoint) {
                Ok(process) => {
                    serial_println!("[litebox] loaded {}", driver.name);
                    drivers.push(process);
                }
                Err(error) => {
                    litebox_util_log::warn!(driver = driver.name, error:% = error; "virtio driver unavailable");
                    driver.endpoint.stopped();
                    broker.wake_source();
                }
            }
        }
    };
    let mut status = program_request(
        path,
        runner_args,
        #[cfg(debug_assertions)]
        hooks,
    )
    .and_then(|request| {
        process.start_with(&mut activate).map_err(RunError::Dead)?;
        process.submit(&request).map_err(RunError::Dead)?;
        scheduler.run_until(|| {
            activate();
            process.is_stopped()
        });
        let reply = process.reply().map_err(RunError::Dead)?;
        program::decode_reply(&reply)
            .ok_or_else(|| RunError::Dead(process.kill("malformed program reply")))
    });
    if let Some(proxy) = devices.console_driver() {
        // A final write can race init's exit. Recheck pending work after
        // synchronizing with the writer, before dropping the driver handles.
        if !proxy.close_if_unused() {
            activate();
            if !proxy.flush(scheduler, platform) {
                status = Err(RunError::Console);
            }
        }
    }
    drop(drivers);
    process.finish();
    // Before the debug checks, which a descendant that never ends blocks.
    report(status);
    if cfg!(debug_assertions) {
        scheduler.run_until_idle();
        #[cfg(debug_assertions)]
        hooks.check();
        drop(process);
        check_released(scheduler, platform);
        // The broker's source thread frees the frames of shared memory freed
        // in kernel context, maybe on another CPU, which the scheduler's
        // idleness misses.
        let deadline = platform
            .now()
            .checked_add(Duration::from_secs(5))
            .expect("the clock is far from overflowing");
        let done = || broker.reaped() || platform.now() >= deadline;
        while !done() {
            scheduler.run_until(done);
            cpu::relax();
        }
        assert!(
            broker.reaped(),
            "ended processes left shared memory to free"
        );
    }
    status
}

/// Prints init's outcome for the test scripts.
fn report(status: Result<ExitStatus, RunError>) {
    match status {
        Ok(ExitStatus::Exited { code }) => {
            serial_println!("[litebox] init exit status: exited {code}");
        }
        Ok(ExitStatus::Signaled { signal }) => {
            serial_println!("[litebox] init exit status: signaled {signal}");
        }
        Ok(ExitStatus::Unknown) => serial_println!("[litebox] init exit status: unknown"),
        Err(RunError::Console) => {
            serial_println!("[litebox] init exit status: console driver failed");
        }
        Err(RunError::BadProgram) => {
            serial_println!("[litebox] init exit status: not run (bad program)");
        }
        Err(RunError::Dead(dead)) => {
            serial_println!("[litebox] init exit status: its runner died ({dead:?})");
        }
    }
}

fn program_request(
    path: &str,
    runner_args: Vec<CString>,
    #[cfg(debug_assertions)] hooks: &crate::test_hooks::Boot,
) -> Result<Vec<u8>, RunError> {
    let argv0 = CString::new(path).map_err(|_| RunError::BadProgram)?;
    #[cfg(debug_assertions)]
    let argv = core::iter::once(Ok(argv0))
        .chain(hooks.args.iter().map(|&arg| CString::new(arg)))
        .collect::<Result<_, _>>()
        .map_err(|_| RunError::BadProgram)?;
    #[cfg(not(debug_assertions))]
    let argv = alloc::vec![argv0];
    program::encode_request(&Program {
        path: path.into(),
        argv,
        envp: alloc::vec![],
        runner_args,
    })
    .filter(|request| request.len() as u64 <= MAX_MESSAGE_LEN)
    .ok_or(RunError::BadProgram)
}

fn check_released(scheduler: &Scheduler, platform: &VmKernel) {
    const TIMEOUT: Duration = Duration::from_secs(5);
    /// Between looks, which take the locks that releases take.
    const BACKOFF: Duration = Duration::from_micros(100);
    // The shared frames' count, which reads every frame's, only after the
    // cheap checks: a table may still be dropping once it is unregistered, or
    // once the association thread's stack that held its last pins is freed.
    let released = || {
        scheduler.reap();
        platform.address_space_count() == 0
            && litebox_platform_vm_kernel::kthread::stacks() == 1
            && platform.shared_frame_count() == 0
    };
    let after = |duration| {
        platform
            .now()
            .checked_add(duration)
            .expect("the clock is far from overflowing")
    };
    let deadline = after(TIMEOUT);
    while !released() && platform.now() < deadline {
        let next = after(BACKOFF);
        while platform.now() < next {
            cpu::relax();
        }
    }
    assert_eq!(
        platform.address_space_count(),
        0,
        "ended processes left address spaces, after waiting {TIMEOUT:?} for the other CPUs"
    );
    assert_eq!(
        platform.shared_frame_count(),
        0,
        "ended processes left shared frames, after waiting {TIMEOUT:?} for the other CPUs"
    );
    assert_eq!(
        litebox_platform_vm_kernel::kthread::stacks(),
        1,
        "ended processes left broker stacks"
    );
}
