// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest kernel of a QEMU or Cloud Hypervisor VM, hosting ring-3 runner
//! processes, chosen by the payload:
//! - With [`init::RUNNER`]: [`init`], e.g., the guest service.
//! - Otherwise, with the `optee` feature: OP-TEE TAs, one per TA instance
//!   (`service::optee`), driven by a test client (`client::script`).
//!
//! The VM exits ([`power::exit`]) with success if init exits with 0 or the
//! OP-TEE tests pass. Runner processes' standard streams are the VM's console
//! device, if there is one, their sockets reach the VM's network device, if
//! there is one, with the payload's IPv4 settings ([`init::NETWORK`]).
//! Its clients reach them as the payload's `policy`
//! allows ([`init::POLICY`]), and their vsock sockets the host through the
//! VM's socket device, if there is one; programs also see directories of the
//! virtio-fs devices' exports, read-only or writable, where the payload's
//! `binds` puts them ([`init::BINDS`]).
//!
//! Every CPU runs the processes ([`litebox_shim_vm_kernel::sched`],
//! [`cpu_main`]).

#![cfg(target_arch = "x86_64")]
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

#[cfg(feature = "optee")]
mod client;
mod devices;
mod init;
mod payload;
#[cfg(debug_assertions)]
mod self_check;
#[cfg(feature = "optee")]
mod service;
#[cfg(debug_assertions)]
mod test_hooks;

use alloc::ffi::CString;
use alloc::string::ToString as _;
use alloc::vec::Vec;
use core::panic::PanicInfo;
use litebox_bootloader::Kernel;
use litebox_broker_protocol::process::PidNamespaceOptions;
use litebox_broker_protocol::security::RootSecurity;
use litebox_broker_smoltcp::Ipv4Config;
use litebox_broker_vm_kernel::{policy, share};
use litebox_common_linux::root_security::{self, GuestFlavor, PosixDomains};
use litebox_common_vm_abi::program::ExitStatus;
use litebox_hal::{power, serial, serial_println};
use litebox_platform_vm_kernel::VmKernel;
use litebox_platform_vm_kernel::cpu::CpuId;
use litebox_platform_vm_kernel::providers::set_platform_root_key;
use litebox_shim_vm_kernel::ProcessConfig;
use litebox_shim_vm_kernel::sched::Scheduler;

litebox_bootloader::entry!(kernel_main, &SerialLogger);

/// The kernel's one scheduler, which every runner process runs in, on every
/// CPU; published before the other CPUs start.
static SCHEDULER: spin::Once<Scheduler> = spin::Once::new();

fn kernel_main(kernel: Kernel) -> ! {
    set_platform_root_key(&litebox_hal::prk::development());
    let payload =
        payload::Payload::read(kernel.boot_info).unwrap_or_else(|e| panic!("payload: {e}"));
    let devices = devices::Devices::init(kernel.platform, kernel.clock);
    let scheduler = SCHEDULER.call_once(|| Scheduler::new(devices, devices, kernel.platform));
    litebox_platform_vm_kernel::kthread::set_preemption(scheduler);
    #[cfg(debug_assertions)]
    self_check::kthreads(devices);
    devices::init_steal_clock(kernel.platform);
    kernel.start_cpus(devices, cpu_main);
    let wall_clock = devices::wall_clock(kernel.platform, kernel.clock);
    let Some(runner) = payload.file(init::RUNNER) else {
        #[cfg(feature = "optee")]
        run_optee(&kernel, &payload, devices, scheduler, wall_clock);
        #[cfg(not(feature = "optee"))]
        panic!(
            "payload has no {}, and the kernel has no OP-TEE support",
            init::RUNNER
        );
    };
    let path = kernel
        .boot_info
        .cmdline_value(init::PATH_KEY)
        .unwrap_or(init::DEFAULT_PATH);
    #[cfg(debug_assertions)]
    let as_init = kernel.boot_info.cmdline_value(init::AS_INIT_KEY) != Some("0");
    #[cfg(not(debug_assertions))]
    let as_init = true;
    let pid_namespace = if as_init {
        PidNamespaceOptions::INIT
    } else {
        PidNamespaceOptions::default()
    };
    let guest_ids = guest_ids(&kernel);
    // Init's runner still takes the IDs too, until the shims read the broker's credential.
    let runner_args = guest_user_args(guest_ids);
    let root_security = guest_root_security(guest_ids, &guest_groups(&kernel));
    let pod_archive = kernel.boot_info.cmdline_value(init::POD_ARCHIVE_KEY) == Some("1");
    let network = devices.network();
    let ipv4 = payload
        .file(init::NETWORK)
        .map_or_else(Ipv4Config::default, |text| {
            if pod_archive && network.is_none() {
                serial_println!("[litebox] configured pod network device unavailable");
                power::exit(false);
            }
            init::network(text)
                .expect("network: expected ipv4 ADDRESS/PREFIX GATEWAY with an on-link gateway")
        });
    let policy = payload
        .file(init::POLICY)
        .map_or_else(policy::Policy::default, |text| {
            policy::parse(text).unwrap_or_else(|error| panic!("{}: {error}", init::POLICY))
        });
    let mut binds = payload.file(init::BINDS).map_or_else(Vec::new, |text| {
        share::parse(text).unwrap_or_else(|error| panic!("{}: {error}", init::BINDS))
    });
    let shares: Vec<share::Share> = (devices.shares().into_iter())
        .map(|(tag, transport)| share::Share {
            binds: binds.extract_if(.., |bind| bind.tag == tag).collect(),
            tag,
            transport,
        })
        .collect();
    if let Some(bind) = binds.first() {
        panic!("{}: no virtio-fs device is {:?}", init::BINDS, bind.tag);
    }
    // Before any broker thread exists: a share's connection (FUSE's init) halts.
    let broker = litebox_broker_vm_kernel::Broker::new(litebox_broker_vm_kernel::Config {
        platform: kernel.platform,
        console: devices,
        root: payload.file("rootfs.tar"),
        pod_archive,
        shares,
        network,
        socket_policy: policy.sockets,
        outbound_interception: policy.outbound_interception,
        publishing: policy.publishing,
        ipv4,
        vsock: devices.vsock(),
        allow_process_duplication: true,
        pid_namespace,
        wall_clock,
        events: devices,
        root_security,
    });
    scheduler.start_broker(&broker);
    #[cfg(debug_assertions)]
    let hooks = test_hooks::Boot::set(kernel.boot_info, scheduler);
    let config = ProcessConfig {
        runner,
        images: &[],
        identity: [0; litebox_common_vm_abi::IDENTITY_LEN],
        clock_khz: kernel.clock.khz(),
        wall_clock,
        timer: devices,
        started_runner: Some(runner),
        #[cfg(debug_assertions)]
        give_up_once: kernel.boot_info.cmdline_value(init::REPLAY_KEY) == Some("1"),
    };
    let status = init::run(
        scheduler,
        kernel.platform,
        &broker.handle(),
        &config,
        path,
        runner_args,
        #[cfg(debug_assertions)]
        &hooks,
    );
    // Release builds power off without draining broker work.
    if cfg!(debug_assertions) {
        scheduler.shut_down_broker(broker);
    }
    print_slices(scheduler);
    devices.drain_console();
    power::exit(status == Ok(ExitStatus::Exited { code: 0 }))
}

/// The POSIX user and group IDs of init that the command line gives, if any (see
/// [`init::GUEST_UID_KEY`]).
///
/// # Panics
///
/// If the command line gives only one of the IDs, or one that is not a number below `u32::MAX`.
fn guest_ids(kernel: &Kernel) -> Option<(u32, u32)> {
    let id = |key: &str| {
        let value = kernel.boot_info.cmdline_value(key)?;
        Some(parse_id(value).unwrap_or_else(|| panic!("{key}={value}: not a valid ID")))
    };
    match (id(init::GUEST_UID_KEY), id(init::GUEST_GID_KEY)) {
        (Some(uid), Some(gid)) => Some((uid, gid)),
        (None, None) => None,
        _ => panic!(
            "{} and {} go together",
            init::GUEST_UID_KEY,
            init::GUEST_GID_KEY
        ),
    }
}

/// The POSIX supplementary groups of init that the command line gives (see
/// [`init::GUEST_GROUPS_KEY`]); none without the key or with an empty value.
///
/// # Panics
///
/// If a group is not a number below `u32::MAX`.
fn guest_groups(kernel: &Kernel) -> Vec<u32> {
    match kernel.boot_info.cmdline_value(init::GUEST_GROUPS_KEY) {
        None | Some("") => Vec::new(),
        Some(value) => value
            .split(',')
            .map(|group| {
                parse_id(group).unwrap_or_else(|| {
                    panic!(
                        "{}={value}: {group:?} is not a valid ID",
                        init::GUEST_GROUPS_KEY
                    )
                })
            })
            .collect(),
    }
}

/// A POSIX ID: a decimal number below `u32::MAX`, which POSIX reserves.
fn parse_id(value: &str) -> Option<u32> {
    value.parse::<u32>().ok().filter(|&id| id != u32::MAX)
}

/// The arguments of init's runner for the guest IDs `ids`, if any.
fn guest_user_args(ids: Option<(u32, u32)>) -> Vec<CString> {
    let Some((uid, gid)) = ids else {
        return Vec::new();
    };
    [("--guest-uid", uid), ("--guest-gid", gid)]
        .into_iter()
        .flat_map(|(option, id)| [option.into(), id.to_string()])
        .map(|arg| CString::new(arg).expect("an option or a number has no NUL"))
        .collect()
}

/// The security of init's process, a Linux guest's, which runs as `ids` (by default
/// [`root_security::DEFAULT_UID`] and [`root_security::DEFAULT_GID`]) with the supplementary
/// groups `groups`.
///
/// # Panics
///
/// If the security is invalid, e.g., with more than [`root_security::MAX_GROUPS`] distinct groups.
fn guest_root_security(ids: Option<(u32, u32)>, groups: &[u32]) -> RootSecurity {
    let (uid, gid) = ids.unwrap_or((root_security::DEFAULT_UID, root_security::DEFAULT_GID));
    root_security::posix_root_security(GuestFlavor::Linux, PosixDomains::DEFAULT, uid, gid, groups)
        .unwrap_or_else(|error| panic!("init's root security: {error}"))
}

/// Runs the OP-TEE tests of `payload` (see the crate's docs), and powers off.
#[cfg(feature = "optee")]
fn run_optee(
    kernel: &Kernel,
    payload: &payload::Payload,
    devices: &'static devices::Devices,
    scheduler: &'static Scheduler,
    wall_clock: litebox_common_vm_abi::WallClock,
) -> ! {
    let broker = litebox_broker_vm_kernel::Broker::new(litebox_broker_vm_kernel::Config {
        platform: kernel.platform,
        console: devices,
        root: None,
        pod_archive: false,
        shares: alloc::vec::Vec::new(),
        network: devices.network(),
        ipv4: Ipv4Config::default(),
        socket_policy: litebox_broker_core::SocketPolicy::guest_network(),
        outbound_interception: None,
        publishing: litebox_broker_smoltcp::Publishing::default(),
        vsock: devices.vsock(),
        allow_process_duplication: false,
        pid_namespace: PidNamespaceOptions::default(),
        wall_clock,
        events: devices,
        root_security: root_security::default_posix_root_security(GuestFlavor::Linux),
    });
    scheduler.start_broker(&broker);
    let mut service = service::optee::Optee::new(
        scheduler.clone(),
        kernel.platform,
        kernel.clock,
        wall_clock,
        devices,
        payload,
        broker.handle(),
    );
    client::script::run(payload, &mut service);
    drop(service);
    scheduler.shut_down_broker(broker);
    print_slices(scheduler);
    // Whatever the log level, for the test scripts.
    serial_println!("[litebox] ALL TESTS PASSED");
    devices.drain_console();
    power::exit(true)
}

/// Prints what each CPU ran, for the test scripts.
fn print_slices(scheduler: &Scheduler) {
    serial_println!("[litebox] slices run per CPU: {:?}", scheduler.slices());
    serial_println!("[litebox] threads parked per CPU: {:?}", scheduler.parks());
}

/// Each other CPU's kernel, once online: it runs the processes.
fn cpu_main(_platform: &'static VmKernel, _cpu: CpuId) -> ! {
    SCHEDULER
        .get()
        .expect("the scheduler is published before the CPUs start")
        .run()
}

struct SerialLogger;

impl log::Log for SerialLogger {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        let mut buf: arrayvec::ArrayString<1024> = arrayvec::ArrayString::new();
        let _ = litebox_util_log::format_record(&mut buf, record);
        serial::print_str(&buf);
    }

    fn flush(&self) {}
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    // So that nothing preempts a panicking kernel thread; not a `NoPreempt`,
    // as a panic may come on the user's GS.
    // Safety: only disables interrupts.
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    serial::panic_print(format_args!("[litebox] PANIC: {info}\n"));
    power::exit(false)
}
