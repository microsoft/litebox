// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! VTL1's interrupt controller (see `litebox_platform_vm_kernel::cpu`): VTL1
//! sends no IPI, as VTL0 lends it each CPU only for a VTL call, and no other
//! CPU would answer one. It flushes other CPUs' TLBs with Hyper-V's flush
//! hypercalls instead, as the legacy LVBS runner does, which flush VPs
//! whatever they run.

use crate::vtl;
use litebox_hal::hyperv::VpSet;
use litebox_platform_vm_kernel::cpu::{self, InterruptController, Ipi};
use x86_64::structures::paging::page::PageRange;
use x86_64::structures::paging::{PhysFrame, Size4KiB};

/// Above this many pages, flushing everything is cheaper (Linux's
/// `tlb_single_page_flush_ceiling`).
const SINGLE_PAGE_FLUSH_CEILING: u64 = 33;

pub(crate) struct Vtl1Controller;

// Safety: it sends no IPI, and touches no interrupt controller.
unsafe impl InterruptController for Vtl1Controller {
    fn init_cpu(&self) {}

    /// None: a host-launched CPU needs no startup IPI, and the kernel never
    /// wakes VTL1's CPUs, which never halt.
    unsafe fn send_ipi(&self, _vp: u32, ipi: Ipi) -> bool {
        debug_assert!(false, "VTL1 sends no IPI, as {ipi:?}");
        false
    }

    /// The CPUs' VP indexes are their "APIC IDs" (see `vsm::boot_aps`).
    ///
    /// # Panics
    ///
    /// If Hyper-V refuses both the flush and a flush of everything: their
    /// translations would be stale.
    fn flush_tlbs(&self, cpus: u64, _root: PhysFrame, pages: PageRange<Size4KiB>) -> bool {
        let mut vps = VpSet::default();
        for target in cpu::online().filter(|target| cpus & (1 << target.index()) != 0) {
            vps.insert(cpu::apic_id(target));
        }
        let count = pages.end - pages.start;
        let start = pages.start.start_address().as_u64();
        vtl::with_hypercalls(|hypercalls| {
            let flushed = if count <= SINGLE_PAGE_FLUSH_CEILING {
                hypercalls.flush_pages(&vps, start, count)
            } else {
                hypercalls.flush_all(&vps)
            };
            if let Err(status) = flushed {
                litebox_util_log::warn!(status:? = status; "TLB flush hypercall failed");
                hypercalls
                    .flush_all(&vps)
                    .expect("a TLB flush of everything");
            }
        });
        true
    }
}
