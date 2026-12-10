// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! LiteBox's stacked runners in Hyper-V's VTL1 (LVBS): the VM kernel
//! (`litebox_platform_vm_kernel`) as the VTL1 kernel, which VTL0 enters with
//! VTL calls, one CPU at a time, each returning to VTL0 with its result.
//! VTL1 has no interrupts and no timer: it runs only inside VTL calls.
//!
//! - [`boot`]: VTL1's boot, on the boot CPU, from VTL0's first VTL call.
//! - [`hyperv`]: Hyper-V's hypercalls, registers, and VTL1's setup.
//! - [`vtl`]: each CPU's VTL switches, and its loop over VTL calls.
//! - [`vsm`]: the VTL calls (VSM functions).
//!
//! VTL0's memory is foreign to the kernel (see
//! `litebox_platform_vm_kernel::foreign`): VTL1 reads its requests from it,
//! and writes its results to it, by copy only, and hides its own memory from
//! VTL0.

#![cfg(target_arch = "x86_64")]
#![no_std]
#![no_main]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

mod boot;
mod heap;
mod hyperv;
mod layout;
mod vsm;
mod vtl;

use core::panic::PanicInfo;
use litebox_hal::serial;
use litebox_platform_vm_kernel::VmKernel;
use litebox_platform_vm_kernel::cpu::CpuId;

/// The boot CPU's kernel, once the platform is up (see [`boot`]).
fn kernel_main(platform: &'static VmKernel) -> ! {
    vtl::init_cpu(platform);
    litebox_util_log::info!("VTL1 is up");
    vtl::serve(platform)
}

/// Each other CPU's kernel, once online: VTL0 enabled VTL1 on it (see
/// `vsm::boot_aps`), and then entered it.
fn cpu_main(platform: &'static VmKernel, cpu: CpuId) -> ! {
    vtl::init_cpu(platform);
    litebox_util_log::info!(cpu:% = cpu; "CPU up");
    vtl::serve(platform)
}

struct SerialLogger;

impl log::Log for SerialLogger {
    fn enabled(&self, _metadata: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        let mut buf: arrayvec::ArrayString<1024> = arrayvec::ArrayString::new();
        let _ = litebox_util_log::format_record(&mut buf, record);
        serial::print_str(&buf);
    }

    fn flush(&self) {}
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    serial::panic_print(format_args!("[litebox] PANIC: {info}\n"));
    vtl::panic_to_vtl0()
}
