// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! LiteBox's stacked runners in Hyper-V's VTL1 (LVBS): the VM kernel
//! (`litebox_platform_vm_kernel`) as the VTL1 kernel, which VTL0 boots
//! (`litebox_bootloader`'s `vtl1` front end), and enters with VTL calls, on
//! any of its CPUs, each returning to VTL0 with its result. VTL1 has no
//! interrupts and no timer: it runs only inside VTL calls.
//!
//! - [`vtl`]: each CPU's Hyper-V setup (`litebox_hal::hyperv`), VTL switches,
//!   and loop over VTL calls.
//! - [`vsm`]: the VTL calls (VSM functions).
//! - [`optee`]: OP-TEE, with a ring-3 runner process per TA instance, each
//!   running only in the VTL calls that need it, on their CPUs
//!   (cooperatively).
//! - [`hyperv`]: VTL1's interrupt controller, which only flushes TLBs.
//! - [`crashlog`]: VTL1's log, which VTL0 can recover.
//!
//! VTL0's memory is foreign to the kernel (see
//! `litebox_platform_vm_kernel::foreign`): VTL1 reads its requests from it,
//! and writes its results to it, by copy only, and hides its own memory from
//! VTL0.

#![cfg(target_arch = "x86_64")]
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]
// Proving the OP-TEE service `Sync` (see `vsm::State`) goes deeper than the
// default.
#![recursion_limit = "256"]

extern crate alloc;

mod crashlog;
mod hyperv;
mod idk;
mod optee;
#[cfg(feature = "qemu-test")]
mod qemu_test;
mod vsm;
mod vtl;

use core::panic::PanicInfo;
use litebox_hal::serial;
use litebox_platform_vm_kernel::VmKernel;
use litebox_platform_vm_kernel::cpu::CpuId;

litebox_bootloader::entry!(kernel_main, &crashlog::Logger);

/// The boot CPU's kernel, once the platform is up (see
/// `litebox_bootloader::vtl1`).
fn kernel_main(kernel: litebox_bootloader::Kernel) -> ! {
    let platform = kernel.platform;
    vsm::set_clock_khz(kernel.clock.khz());
    // Before VTL0 brings up the other CPUs.
    platform.set_interrupt_controller(&hyperv::Vtl1Controller);
    vtl::init_cpu(platform);
    litebox_util_log::info!("VTL1 is up");
    #[cfg(feature = "qemu-test")]
    let serve = qemu_test::run;
    #[cfg(not(feature = "qemu-test"))]
    let serve = vtl::serve;
    serve(platform)
}

/// Each other CPU's kernel, once online: VTL0 enabled VTL1 on it (see
/// `vsm::boot_aps`), and then entered it.
fn cpu_main(platform: &'static VmKernel, cpu: CpuId) -> ! {
    vtl::init_cpu(platform);
    litebox_util_log::info!(cpu:% = cpu; "CPU up");
    vtl::serve(platform)
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    serial::panic_print(format_args!("[litebox] PANIC: {info}\n"));
    vtl::panic_to_vtl0()
}
