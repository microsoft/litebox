// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Steal time from KVM's paravirtual interface, as Linux reads it as a KVM
//! guest (`kvm_steal_clock`): per vCPU, how long the host kept it from
//! running while it was runnable (e.g., running other work on its physical
//! CPU). Each vCPU registers a record in guest memory
//! (`MSR_KVM_STEAL_TIME`), which KVM updates as it next enters the vCPU.
//! There is none without KVM's steal time (e.g., under QEMU's TCG).

use crate::dma::{DmaRegion, Hal};
use core::arch::x86_64::__cpuid_count as cpuid;
use core::sync::atomic::{Ordering, fence};
use x86_64::registers::model_specific::Msr;

const MSR_KVM_STEAL_TIME: u32 = 0x4b56_4d03;
/// In the MSR's value: KVM keeps the record updated.
const KVM_MSR_ENABLED: u64 = 1;
/// CPUID `0x4000_0001` EAX: the MSR above.
const KVM_FEATURE_STEAL_TIME: u32 = 1 << 5;

/// `struct kvm_steal_time`, which KVM requires 64-byte aligned.
#[repr(C, align(64))]
struct Record {
    /// Nanoseconds, since the record was registered.
    steal: u64,
    /// Odd while KVM updates the record.
    version: u32,
    flags: u32,
    preempted: u8,
    u8_pad: [u8; 3],
    pad: [u32; 11],
}

const _: () = assert!(size_of::<Record>() == 64);

/// The records of up to `cpus` CPUs, one each, indexed by the caller's CPU
/// numbering. Kept for good: KVM writes a registered record until its CPU
/// resets, so its memory is never freed.
pub struct StealTime {
    region: DmaRegion,
    cpus: usize,
}

impl StealTime {
    /// Records for CPUs `0..cpus`, none registered yet; `None` without KVM's
    /// steal time or memory for them.
    pub fn new(hal: &'static dyn Hal, cpus: usize) -> Option<&'static Self> {
        let has_steal_time = crate::kvmclock::kvm_leaves()
            .is_some_and(|base| cpuid(base + 1, 0).eax & KVM_FEATURE_STEAL_TIME != 0);
        if !has_steal_time {
            return None;
        }
        let region = DmaRegion::new(hal, cpus.checked_mul(size_of::<Record>())?)?;
        Some(alloc::boxed::Box::leak(alloc::boxed::Box::new(Self {
            region,
            cpus,
        })))
    }

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the region is page-aligned, and the records' offsets are aligned"
    )]
    fn record(&self, cpu: usize) -> *const Record {
        assert!(cpu < self.cpus, "no steal-time record for CPU {cpu}");
        self.region
            .ptr(cpu * size_of::<Record>(), size_of::<Record>())
            .cast::<Record>()
            .cast_const()
    }

    /// Has KVM update CPU `cpu`'s record for the calling CPU, from zero. Once
    /// per CPU, with its own index.
    ///
    /// # Panics
    ///
    /// If `cpu` has no record.
    pub fn register(&self, cpu: usize) {
        assert!(cpu < self.cpus, "no steal-time record for CPU {cpu}");
        let pa = self.region.pa() + (cpu * size_of::<Record>()) as u64;
        // Safety: KVM writes only the record, which is in the region, aligned,
        // and never freed (see the type's docs); no one else writes it.
        unsafe { Msr::new(MSR_KVM_STEAL_TIME).write(pa | KVM_MSR_ENABLED) };
    }

    /// The steal time of CPU `cpu` (from any CPU), in nanoseconds since it
    /// registered; zero before. KVM adds to it only as it enters the CPU, so
    /// it lags while the CPU waits for the host.
    ///
    /// # Panics
    ///
    /// If `cpu` has no record.
    pub fn stolen(&self, cpu: usize) -> u64 {
        let record = self.record(cpu);
        loop {
            // Safety: the record is in the region, aligned, and KVM only
            // writes it, as the version tells.
            let (before, steal, after) = unsafe {
                let before = (&raw const (*record).version).read_volatile();
                fence(Ordering::Acquire);
                let steal = (&raw const (*record).steal).read_volatile();
                fence(Ordering::Acquire);
                (
                    before,
                    steal,
                    (&raw const (*record).version).read_volatile(),
                )
            };
            if before % 2 == 0 && before == after {
                return steal;
            }
            core::hint::spin_loop();
        }
    }
}
