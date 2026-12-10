// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Boots a LiteBox kernel-mode runner: takes the handoff from a boot front
//! end, finds the CPUs and how to power off (ACPI), brings up a `VmKernel`
//! (heap, interrupts, TSC) on the boot CPU, and runs the runner's `entry!`
//! function, which may start the others (`Kernel::start_cpus`).
//!
//! Front ends: PVH.
//!
//! The runner provides the panic handler and, through `entry!`, the logger.
//!
//! Requirements: link with this crate's `x86_64_kernel.ld` (its path is in
//! `DEP_LITEBOX_BOOTLOADER_LINKER_SCRIPT` for build scripts). Hardware is
//! reached through `litebox_hal`.

// Bare-metal only: defines `_start` and the global allocator, and needs the
// kernel's `entry!` symbols. Elsewhere (host builds of the workspace) the crate
// is empty.
#![cfg(all(target_arch = "x86_64", target_os = "none"))]
#![no_std]
#![warn(clippy::undocumented_unsafe_blocks)]

extern crate alloc;

pub mod handoff;
mod heap;
mod layout;
mod pvh;

use handoff::{BootInfo, PAGE_SIZE};
use layout::{
    image_end_address, rodata_end_address, rodata_start_address, text_end_address,
    text_start_address,
};
use litebox_hal::acpi::{self, MappedMemory};
use litebox_hal::clock::Clock;
use litebox_platform_vm_kernel::cpu::{CpuEntry, InterruptController, MAX_CPUS};
use litebox_platform_vm_kernel::{
    BootConfig, DIRECT_MAP_LIMIT, KERNEL_IMAGE_OFFSET, KERNEL_OFFSET, VmKernel, Xcr0,
};
use x86_64::PhysAddr;

pub struct Kernel {
    pub platform: &'static VmKernel,
    /// Boot modules stay mapped at `PA + KERNEL_OFFSET`, in the platform's
    /// RAM ([`VmKernel::contains_ram`]), for the kernel's lifetime.
    pub boot_info: &'static BootInfo,
    pub clock: Clock,
}

impl Kernel {
    /// Starts the other CPUs that the bootloader found (in the ACPI MADT,
    /// at most `litebox.cpus` on the command line), each running `entry`
    /// once online; see [`VmKernel::start_cpus`]. Call once, when
    /// `controller`'s wake IPI is handled, even with one CPU. `controller`'s
    /// IPIs start the CPUs, and just those (its trait's safety contract
    /// guarantees it: see [`InterruptController`]).
    ///
    /// # Panics
    ///
    /// On a second call, or off the boot CPU.
    pub fn start_cpus(&self, controller: &'static dyn InterruptController, entry: CpuEntry) {
        let (_, _, cpus) = BOOT.get().expect("boot info captured");
        litebox_util_log::info!(
            count:% = cpus.apic_ids.len(),
            apic_ids:? = cpus.apic_ids,
            trampoline:? = cpus.trampoline;
            "CPUs found"
        );
        // Safety: from the bootloader's own record, which nothing else makes
        // or changes: the trampoline's page is usable, unreserved RAM below
        // the image (see `find_cpus`), so never the heap's, and the
        // bootloader uses it for nothing else; the CPUs are the MADT's,
        // without repeats, and nothing started them (the platform panics on a
        // second call). `controller` sends the IPIs it is told to (its
        // trait's contract).
        unsafe {
            self.platform.start_cpus(
                &cpus.apic_ids,
                cpus.limit,
                cpus.trampoline,
                controller,
                entry,
            );
        }
    }
}

/// The CPUs found at boot, for [`Kernel::start_cpus`].
struct Cpus {
    /// Local APIC IDs: the enabled processors in the ACPI MADT (only the
    /// boot CPU without a usable one), the boot CPU first.
    apic_ids: alloc::vec::Vec<u32>,
    /// How many to run at most: `litebox.cpus` on the command line, if set.
    limit: usize,
    /// The page for the trampoline that starts the others, if there is one.
    trampoline: Option<PhysAddr>,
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
    safe fn __litebox_kernel_main(kernel: Kernel) -> !;
    safe fn __litebox_kernel_logger() -> &'static dyn log::Log;
}

static BOOT: spin::Once<(BootInfo, Clock, Cpus)> = spin::Once::new();

fn early_console_init() {
    let _ = log::set_logger(__litebox_kernel_logger());
    log::set_max_level(log::LevelFilter::Info);

    litebox_hal::serial_println!("=====================");
    litebox_hal::serial_println!(" Hello from LiteBox! ");
    litebox_hal::serial_println!("=====================");
}

/// The front ends' entry; see [`handoff`].
fn kernel_start(boot_info: impl FnOnce() -> BootInfo) -> ! {
    early_console_init();
    let info = boot_info();
    if let Some(level) = info.cmdline_value("litebox.log") {
        log::set_max_level(level.parse().unwrap_or(log::LevelFilter::Info));
    }
    litebox_util_log::info!(cmdline:% = info.cmdline.as_str(); "boot");

    // Only the boot mapping's RAM until the permanent page table maps the
    // rest (see `seed_above_boot_mapping`), which also keeps the heap below
    // 4 GiB until then, as `BootConfig::page_allocator` requires.
    assert!(
        info.mapped_limit.as_u64() <= 1 << 32,
        "the boot mapping extends past 4 GiB"
    );
    let ram_end = ram_end(&info);
    // Safety: the front end maps RAM below `mapped_limit`; the heap is empty.
    let bytes = unsafe { seed_heap(&info, PhysAddr::zero()..info.mapped_limit.min(ram_end)) };
    litebox_util_log::info!(mib:% = bytes >> 20; "heap seeded from the boot mapping");
    // ACPI tables are reachable only through the boot mapping.
    let cpus = find_cpus(&info);
    find_soft_off(&info);
    report_unused_ram(&info, ram_end);
    let ram: arrayvec::ArrayVec<_, { handoff::MAX_RAM_REGIONS }> = info
        .usable
        .iter()
        .filter(|r| r.start < ram_end)
        .map(|r| r.start..r.end.min(ram_end))
        .collect();
    let to_pa = |va: u64| PhysAddr::new(va - KERNEL_IMAGE_OFFSET);
    litebox_hal::interrupt::init_legacy_pics();
    let clock = Clock::measure();
    BOOT.call_once(|| (info, clock, cpus));
    let clock = alloc::boxed::Box::leak(alloc::boxed::Box::new(clock));
    // Safety: the front end established the direct and image mappings with
    // IRQs off on one CPU. The heap contains only `ram` above the image and
    // below `mapped_limit`, which the boot mapping maps, and
    // `seed_above_boot_mapping` adds only the rest of `ram`; image bounds come
    // from the linker, and no live resource needs the boot stack after the
    // handoff.
    unsafe {
        VmKernel::boot(
            BootConfig {
                page_allocator: &heap::KernelPages,
                clock,
                ram: &ram,
                image: to_pa(text_start_address())..to_pa(image_end_address()),
                image_offset: KERNEL_IMAGE_OFFSET,
                text: to_pa(text_start_address())..to_pa(text_end_address()),
                read_only: to_pa(rodata_start_address())..to_pa(rodata_end_address()),
                ignored_vectors: &litebox_hal::interrupt::SPURIOUS_VECTORS,
                xcr0: Xcr0::Guest,
            },
            seed_above_boot_mapping,
            kernel_main,
        )
    }
}

/// [`VmKernel::boot`]'s `seed`.
fn seed_above_boot_mapping() {
    let (boot_info, _, _) = BOOT.get().expect("boot info captured");
    // Safety: the permanent page table maps `BootConfig::ram`, which ends at
    // `ram_end`; `kernel_start` seeded only below `mapped_limit`.
    let bytes = unsafe { seed_heap(boot_info, boot_info.mapped_limit..ram_end(boot_info)) };
    litebox_util_log::info!(mib:% = bytes >> 20; "heap seeded above the boot mapping");
}

fn kernel_main(platform: &'static VmKernel) -> ! {
    let (boot_info, clock, _) = BOOT.get().expect("boot info captured");
    for m in &boot_info.modules {
        assert!(
            platform.contains_ram(m.clone()),
            "boot module {:#x}..{:#x} lies outside kernel-managed RAM",
            m.start.as_u64(),
            m.end.as_u64()
        );
    }
    __litebox_kernel_main(Kernel {
        platform,
        boot_info,
        clock: *clock,
    })
}

/// See [`Cpus`]. Logs only what goes wrong: a runner may start no CPUs.
fn find_cpus(info: &BootInfo) -> Cpus {
    let boot = litebox_hal::interrupt::initial_apic_id();
    let rsdp = info.rsdp.map(PhysAddr::as_u64);
    // Safety: the front end maps physical memory below `mapped_limit` at
    // `PA + KERNEL_OFFSET`, in the kernel half (so nonzero addresses), until
    // `VmKernel::boot` replaces its page table, after `memory` is gone; the
    // parser reads the firmware's tables and areas, which nothing writes,
    // and which the firmware is trusted to point only at.
    let memory = unsafe { MappedMemory::new(KERNEL_OFFSET, info.mapped_limit.as_u64()) };
    let apic_ids = acpi::cpus(&memory, rsdp, boot).unwrap_or_else(|error| {
        litebox_util_log::warn!(error:% = error; "no CPUs from ACPI: only the boot CPU runs");
        alloc::vec![boot]
    });
    let limit = info.cpu_limit().unwrap_or_else(|value| {
        litebox_util_log::warn!(value:% = value; "litebox.cpus is not a positive number: ignored");
        MAX_CPUS
    });
    if apic_ids.len() > MAX_CPUS {
        litebox_util_log::warn!(
            count:% = apic_ids.len(),
            max:% = MAX_CPUS;
            "more CPUs than supported: not all used"
        );
    }
    Cpus {
        apic_ids,
        limit,
        // Below the image, so the heap never gets it (see `seed_heap`).
        trampoline: info.trampoline_page(PhysAddr::new(text_start_address() - KERNEL_IMAGE_OFFSET)),
    }
}

/// For `litebox_hal::power::exit` where the VMM has no debug-exit device
/// (e.g., Cloud Hypervisor).
fn find_soft_off(info: &BootInfo) {
    // Safety: as in `find_cpus`.
    let memory = unsafe { MappedMemory::new(KERNEL_OFFSET, info.mapped_limit.as_u64()) };
    match acpi::soft_off(&memory, info.rsdp.map(PhysAddr::as_u64)) {
        Ok(soft_off) => {
            litebox_util_log::debug!(soft_off:? = soft_off; "ACPI soft-off");
            // Safety: from the firmware's FADT and DSDT, which it is trusted for.
            unsafe { litebox_hal::power::set_soft_off(soft_off) };
        }
        Err(error) => litebox_util_log::warn!(
            error:% = error;
            "no ACPI soft-off: without a debug-exit device, exits reset the machine"
        ),
    }
}

/// The end of `BootConfig::ram`: usable RAM up to the direct map's limit.
fn ram_end(info: &BootInfo) -> PhysAddr {
    let limit = PhysAddr::new(DIRECT_MAP_LIMIT);
    info.usable
        .iter()
        .filter(|r| r.start < limit)
        .map(|r| r.end.min(limit))
        .max()
        .expect("no usable RAM")
        .align_down(PAGE_SIZE)
}

fn report_unused_ram(info: &BootInfo, ram_end: PhysAddr) {
    let unused: u64 = info
        .usable
        .iter()
        .map(|r| r.end.as_u64().saturating_sub(r.start.max(ram_end).as_u64()))
        .sum();
    if unused != 0 {
        litebox_util_log::warn!(
            unused_mib:% = unused >> 20,
            limit:% = format_args!("{:#x}", ram_end.as_u64());
            "RAM above the kernel's limit is unused"
        );
    }
}

/// Adds the free RAM ([`BootInfo::free_ranges`]) in `window` above the image
/// to the heap; returns how many bytes.
///
/// # Safety
///
/// `window` must end at or below [`ram_end`], and the free RAM in it must be
/// mapped read/write at `PA + KERNEL_OFFSET` and not yet in the heap.
unsafe fn seed_heap(info: &BootInfo, window: core::ops::Range<PhysAddr>) -> u64 {
    let heap_floor = PhysAddr::new(image_end_address() - KERNEL_IMAGE_OFFSET);
    let mut total = 0;
    for r in &info.free_ranges(window.start.max(heap_floor)..window.end) {
        let start = r.start.align_up(PAGE_SIZE);
        let end = r.end.align_down(PAGE_SIZE);
        if start >= end {
            continue;
        }
        let va = usize::try_from(start.as_u64() + KERNEL_OFFSET).unwrap();
        let len = usize::try_from(end - start).unwrap();
        // Safety: free RAM above the image, in `window`, so mapped and not yet
        // in the heap (the caller's).
        unsafe { heap::add_memory(va, len) };
        total += end - start;
        litebox_util_log::debug!(
            start:% = format_args!("{:#x}", start.as_u64()),
            end:% = format_args!("{:#x}", end.as_u64());
            "heap"
        );
    }
    total
}
