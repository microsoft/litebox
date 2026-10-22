// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Restartable ranges (`osfmk/kern/restartable.c`): a task registers code
//! ranges once, while it has one thread, and
//! `task_restartable_ranges_synchronize` makes every other thread whose PC
//! is strictly inside a range resume at that range's recovery address
//! before it runs more guest code (`AST_RESET_PCS`).
//!
//! The synchronizer marks every sibling, interrupts those running guest
//! code, and waits until each of them has left the guest (its IPI
//! acknowledgement) or terminated. A marked thread resets its PC when it
//! next returns to the guest, so one blocked in a syscall needs no wait.

use super::mig::RestartableRange;
use crate::{ShimPlatform, Task};
use alloc::vec::Vec;
use core::sync::atomic::Ordering;
use litebox::event::wait::Waker;
use litebox_common_macos::KernReturn;

/// A task's restartable ranges and its synchronize call in flight.
pub(crate) struct RestartableRanges<P: ShimPlatform> {
    /// Sorted and non-overlapping; set once, while the task has one thread.
    ranges: Option<Vec<RestartableRange>>,
    /// The thread in `task_restartable_ranges_synchronize`
    /// (`task_rr_in_flight`), woken by each acknowledgement.
    synchronizer: Option<Waker<P>>,
}

impl<P: ShimPlatform> Default for RestartableRanges<P> {
    fn default() -> Self {
        Self {
            ranges: None,
            synchronizer: None,
        }
    }
}

impl<P: ShimPlatform> RestartableRanges<P> {
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn synchronizer_is_waiting(&self) -> bool {
        self.synchronizer.is_some()
    }
}

/// `_ranges_lookup`: the recovery address for a PC strictly inside a range.
fn recovery_address(ranges: &[RestartableRange], pc: u64) -> Option<u64> {
    let index = ranges.partition_point(|range| range.location < pc);
    let range = ranges.get(index.checked_sub(1)?)?;
    (pc < range.location + u64::from(range.length))
        .then(|| range.location + u64::from(range.recovery_offset))
}

impl<P: ShimPlatform> Task<P> {
    /// `task_restartable_ranges_register` with validated, sorted `ranges`.
    pub(crate) fn register_restartable_ranges(&self, ranges: Vec<RestartableRange>) -> KernReturn {
        // Only this thread can create another, so the count cannot change
        // before the ranges are set.
        if self.process.0.threads.lock().len() > 1 {
            return KernReturn::NOT_SUPPORTED;
        }
        let mut state = self.global.restartable_ranges.lock();
        if state.ranges.is_some() {
            // Release kernels allow one registration per task.
            return KernReturn::NOT_SUPPORTED;
        }
        state.ranges = Some(ranges);
        self.global
            .restartable_ranges_registered
            .store(true, Ordering::Relaxed);
        KernReturn::SUCCESS
    }

    /// `task_restartable_ranges_synchronize`.
    pub(crate) fn synchronize_restartable_ranges(&self) -> KernReturn {
        {
            let mut state = self.global.restartable_ranges.lock();
            if state.ranges.is_none() {
                return KernReturn::SUCCESS;
            }
            if state.synchronizer.is_some() {
                return KernReturn::ALREADY_WAITING;
            }
            state.synchronizer = Some(self.wait_cx().waker().clone());
        }
        let mut waited = Vec::new();
        for thread in self.sibling_threads() {
            // Pairs with the thread's SeqCst `in_guest` store before its
            // `reset_pcs` check (`Task::continuation`) and with every
            // `in_guest` clear before `acknowledge_reset_pcs`: if this load
            // sees `in_guest`, the thread acknowledges when it next clears it
            // (the interrupt finds it in the guest, or it took the request in
            // the check before entering and is interrupted right after), or
            // already did at an earlier exit and checks `reset_pcs` before it
            // runs; otherwise it sees `reset_pcs` in that check before it
            // enters the guest. A thread that leaves the guest between this
            // load and the interrupt can have its next wait woken to
            // re-check, never ended: the interrupt sets nothing
            // `CheckForInterrupt` reads.
            thread.reset_pcs.store(true, Ordering::SeqCst);
            thread.reset_pcs_ack.store(true, Ordering::SeqCst);
            if thread.in_guest.load(Ordering::SeqCst) {
                // A cleared ack means this request was already acknowledged;
                // a later guest entry checks `reset_pcs` before running.
                if thread.reset_pcs_ack.load(Ordering::Acquire)
                    && let Some(handle) = &*thread.interrupt.lock()
                {
                    handle.interrupt();
                }
                waited.push(thread);
            } else {
                thread.reset_pcs_ack.store(false, Ordering::Relaxed);
            }
        }
        let result = self.wait_cx().wait_until(|| {
            let acknowledged = waited
                .iter()
                .all(|thread| !thread.reset_pcs_ack.load(Ordering::Acquire));
            #[cfg(all(test, target_os = "macos"))]
            if !acknowledged {
                self.global
                    .mapping_hook
                    .reach(crate::syscalls::mm::hook::Point::SynchronizeWaiting);
            }
            acknowledged
        });
        self.global.restartable_ranges.lock().synchronizer = None;
        match result {
            Ok(()) => KernReturn::SUCCESS,
            // The process is exiting; this thread never returns to the guest.
            Err(_) => KernReturn::ABORTED,
        }
    }

    /// The thread cleared `in_guest` (it left the guest, will not enter it, or
    /// terminated): acknowledge a pending synchronize interrupt
    /// (`thread_reset_pcs_ack_IPI`).
    pub(crate) fn acknowledge_reset_pcs(&self) {
        if !self
            .global
            .restartable_ranges_registered
            .load(Ordering::Relaxed)
        {
            return;
        }
        // Orders the `in_guest` clear before the `reset_pcs_ack` read.
        core::sync::atomic::fence(Ordering::SeqCst);
        let guest = &self.thread.guest;
        if guest.reset_pcs_ack.load(Ordering::Relaxed)
            && guest.reset_pcs_ack.swap(false, Ordering::AcqRel)
            && let Some(synchronizer) = &self.global.restartable_ranges.lock().synchronizer
        {
            synchronizer.wake();
        }
    }

    /// `thread_reset_pcs_ast`: before returning to the guest, a thread a
    /// synchronize marked resumes at the recovery address of the range its
    /// PC is in. Runs after the thread set `in_guest`.
    pub(crate) fn reset_pcs(&self, ctx: &mut litebox_common_linux::PtRegs) {
        let guest = &self.thread.guest;
        if !guest.reset_pcs.load(Ordering::SeqCst)
            || !guest.reset_pcs.swap(false, Ordering::Acquire)
        {
            return;
        }
        let state = self.global.restartable_ranges.lock();
        if let Some(recovery) = state
            .ranges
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
        let lookups: alloc::vec::Vec<_> = [
            0xfff, 0x1000, 0x1004, 0x101c, 0x1020, 0x1ffc, 0x2000, 0x2008, 0x2010, 0x3000,
        ]
        .iter()
        .map(|&pc| recovery_address(&ranges, pc))
        .collect();
        assert_eq!(
            lookups,
            [
                None,
                None,
                Some(0x1018),
                Some(0x1018),
                None,
                None,
                None,
                Some(0x2000),
                None,
                None
            ]
        );
    }
}
