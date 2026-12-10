// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Boots a LiteBox kernel-mode runner: takes the handoff from a boot front
//! end, brings up a `VmKernel` (heap, interrupts, TSC) on the boot CPU, and
//! runs the runner's `entry!` function.
//!
//! Front ends, one per kernel, by feature:
//!
//! - `pvh` (the default): a VM's direct kernel boot (e.g., QEMU's or Cloud
//!   Hypervisor's), with its firmware's ACPI tables for the CPUs, which the
//!   runner may start (`Kernel::start_cpus`), and to power off (see
//!   `firmware`).
//! - `vtl1`: Hyper-V's VTL1, which VTL0 boots, and whose CPUs VTL0 brings
//!   up (see [`vtl1`]).
//!
//! The runner provides the panic handler and, through `entry!`, the logger.
//!
//! Requirements: link with the front end's linker script, `x86_64_kernel.ld`
//! or `x86_64_vtl1.ld` (its path is in `DEP_LITEBOX_BOOTLOADER_LINKER_SCRIPT`
//! for build scripts). Hardware is reached through `litebox_hal`.

// Bare-metal only: defines `_start` and the global allocator, and needs the
// kernel's `entry!` symbols. Elsewhere (host builds of the workspace) the crate
// is empty.
#![cfg(all(target_arch = "x86_64", target_os = "none"))]
#![no_std]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

#[cfg(all(feature = "pvh", feature = "vtl1"))]
compile_error!("a kernel has one boot front end: `pvh` or `vtl1`");
#[cfg(not(any(feature = "pvh", feature = "vtl1")))]
compile_error!("a kernel needs a boot front end: `pvh` or `vtl1`");

#[cfg(feature = "pvh")]
mod firmware;
#[cfg(feature = "pvh")]
pub mod handoff;
mod heap;
mod layout;
#[cfg(feature = "pvh")]
mod pvh;
#[cfg(feature = "vtl1")]
pub mod vtl1;

#[cfg(feature = "pvh")]
use handoff::BootInfo;
use litebox_hal::clock::Clock;
use litebox_platform_vm_kernel::VmKernel;

pub struct Kernel {
    pub platform: &'static VmKernel,
    /// Boot modules stay mapped at `PA + KERNEL_OFFSET`, in the platform's
    /// RAM ([`VmKernel::contains_ram`]), for the kernel's lifetime.
    #[cfg(feature = "pvh")]
    pub boot_info: &'static BootInfo,
    #[cfg(feature = "vtl1")]
    pub vtl1: &'static vtl1::Vtl1,
    pub clock: Clock,
}

/// Declares the kernel's `fn(Kernel) -> !`, run on the kernel stack once the
/// platform is up, and its `&'static dyn log::Log`, installed before the
/// bootloader logs anything. Exactly one per kernel; the kernel must depend
/// on `log`.
#[macro_export]
macro_rules! entry {
    ($main:path, $logger:expr) => {
        #[unsafe(no_mangle)]
        fn __litebox_kernel_main(kernel: $crate::Kernel) -> ! {
            $main(kernel)
        }

        #[unsafe(no_mangle)]
        fn __litebox_kernel_logger() -> &'static dyn ::log::Log {
            $logger
        }
    };
}

unsafe extern "Rust" {
    pub(crate) safe fn __litebox_kernel_main(kernel: Kernel) -> !;
    safe fn __litebox_kernel_logger() -> &'static dyn log::Log;
}

pub(crate) fn early_console_init() {
    let _ = log::set_logger(__litebox_kernel_logger());
    log::set_max_level(log::LevelFilter::Info);

    litebox_hal::serial_println!("=====================");
    litebox_hal::serial_println!(" Hello from LiteBox! ");
    litebox_hal::serial_println!("=====================");
}
