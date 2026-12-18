// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Restartable ranges (`osfmk/kern/restartable.c`).

use super::mig::RestartableRange;
use crate::{ShimPlatform, Task};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use litebox_common_linux::PtRegs;
use litebox_common_macos::KernReturn;

/// `_ranges_lookup`: only a PC strictly inside a range is recovered.
fn recovery_address(ranges: &[RestartableRange], pc: u64) -> Option<u64> {
    let index = ranges.partition_point(|range| range.location < pc);
    let range = ranges.get(index.checked_sub(1)?)?;
    (pc < range.location + u64::from(range.length))
        .then(|| range.location + u64::from(range.recovery_offset))
}

struct InFlight<'a>(&'a AtomicBool);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

impl<P: ShimPlatform> Task<P> {
    pub(crate) fn register_restartable_ranges(&self, ranges: Vec<RestartableRange>) -> KernReturn {
        // Only this thread can create another, so the count cannot change before the ranges
        // are set.
        if self.process.0.threads.lock().len() > 1 {
            return KernReturn::NOT_SUPPORTED;
        }
        let mut registered = self.global.restartable_ranges.lock();
        if registered.is_some() {
            // Release kernels allow one registration per task.
            return KernReturn::NOT_SUPPORTED;
        }
        *registered = Some(ranges);
        KernReturn::SUCCESS
    }

    /// `task_restartable_ranges_synchronize`: by return, every sibling has paused since the call
    /// began, and each resets its PC before it next runs guest code.
    pub(crate) fn synchronize_restartable_ranges(&self) -> KernReturn {
        if self.global.restartable_ranges.lock().is_none() {
            return KernReturn::SUCCESS;
        }
        let in_flight = &self.global.restartable_synchronizing;
        if in_flight.swap(true, Ordering::Acquire) {
            return KernReturn::ALREADY_WAITING;
        }
        let _in_flight = InFlight(in_flight);
        // Each sibling reads its mark once the pause ends.
        let _paused = self.pause_other_threads();
        self.for_each_thread(|thread| {
            if thread.id != self.thread.guest.id {
                thread.reset_pcs.store(true, Ordering::Relaxed);
            }
        });
        KernReturn::SUCCESS
    }

    /// `thread_reset_pcs_ast`; runs on each guest entry, after any pause.
    pub(crate) fn reset_pcs(&self, ctx: &mut PtRegs) {
        let guest = &self.thread.guest;
        if !guest.reset_pcs.load(Ordering::Relaxed) {
            return;
        }
        guest.reset_pcs.store(false, Ordering::Relaxed);
        if let Some(recovery) = self
            .global
            .restartable_ranges
            .lock()
            .as_deref()
            .and_then(|ranges| recovery_address(ranges, ctx.pc as u64))
        {
            ctx.pc = usize::try_from(recovery).expect("AArch64 addresses fit in usize");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{RestartableRange, recovery_address};

    #[test]
    fn recovery_addresses_cover_pcs_strictly_inside_a_range() {
        let range = |location, length, recovery_offset| RestartableRange {
            location,
            length,
            recovery_offset,
            flags: 0,
        };
        let ranges = [range(0x1000, 0x20, 0x18), range(0x2000, 0x10, 0)];
        let lookups = [0x1000, 0x1004, 0x1020, 0x2008].map(|pc| recovery_address(&ranges, pc));
        assert_eq!(lookups, [None, Some(0x1018), None, Some(0x2000)]);
    }
}
