// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Mach semaphores, after XNU's `osfmk/kern/sync_sema.c`, and `__semwait_signal`, after
//! `bsd/kern/kern_sig.c`.
//!
//! A count of -1 means threads may be waiting. A prepost past `INT_MAX` wraps to `INT_MIN` as
//! XNU's release kernel's `count++` does, so the next wait blocks and the next signal resets it.

use crate::{
    ShimPlatform, Task,
    syscalls::mach_ipc::IpcSpace,
    wait::{QueueEntry as _, WaitEnds, WaitQueue, WaitResult, Waiter},
};
use alloc::collections::BTreeMap;
use core::time::Duration;
use litebox::{sync::MutexGuard, utils::TruncateExt as _};
use litebox_common_macos::{
    KernReturn,
    errno::Errno,
    syscall::{MachPortName, MachTimespec, SemwaitTimeout},
};

pub(crate) type SemaphoreId = u64;

const NSEC_PER_SEC: i64 = 1_000_000_000;

struct Semaphore<P: ShimPlatform> {
    count: i32,
    waiters: WaitQueue<Waiter<P>>,
}

/// Each semaphore has a port, so the port budget bounds the table.
pub(crate) struct SemaphoreTable<P: ShimPlatform> {
    semaphores: BTreeMap<SemaphoreId, Semaphore<P>>,
    next: SemaphoreId,
    /// `KERN_SUCCESS` for a signaled waiter, `KERN_TERMINATED` (`THREAD_RESTART`) for one a
    /// destroy dequeued.
    ends: WaitEnds<KernReturn>,
}

impl<P: ShimPlatform> Default for SemaphoreTable<P> {
    fn default() -> Self {
        Self {
            semaphores: BTreeMap::new(),
            next: 0,
            ends: WaitEnds::default(),
        }
    }
}

impl<P: ShimPlatform> SemaphoreTable<P> {
    /// `semaphore_create` with a validated value; `lifo` for `SYNC_POLICY_REVERSED`.
    pub(crate) fn create(&mut self, value: i32, lifo: bool) -> SemaphoreId {
        let id = self.next;
        self.next += 1;
        self.semaphores.insert(
            id,
            Semaphore {
                count: value,
                waiters: if lifo {
                    WaitQueue::lifo()
                } else {
                    WaitQueue::default()
                },
            },
        );
        id
    }

    /// `semaphore_destroy_internal`: waiters wake with `THREAD_RESTART`.
    pub(crate) fn destroy(&mut self, id: SemaphoreId) {
        if let Some(mut semaphore) = self.semaphores.remove(&id) {
            let ends = &mut self.ends;
            semaphore
                .waiters
                .wake_all(|waiter| ends.record(waiter.thread(), KernReturn::TERMINATED));
        }
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn live_count(&self) -> usize {
        self.semaphores.len()
    }

    /// Entries the semaphores' wait queues hold room for.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn waiter_capacity(&self) -> usize {
        self.semaphores
            .values()
            .map(|semaphore| semaphore.waiters.capacity())
            .sum()
    }

    /// `semaphore_signal_internal`: wakes one waiter or preposts; `false` if the semaphore is gone.
    fn signal(&mut self, id: SemaphoreId) -> bool {
        let Some(semaphore) = self.semaphores.get_mut(&id) else {
            return false;
        };
        if semaphore.count < 0 {
            if let Some(waiter) = semaphore.waiters.wake_one() {
                self.ends.record(waiter.thread(), KernReturn::SUCCESS);
                return true;
            }
            // Every waiter left or is leaving (timed out or aborted).
            semaphore.count = 0;
        }
        semaphore.count = semaphore.count.wrapping_add(1);
        true
    }
}

/// XNU returns a blocked wait's result through a continuation.
struct WaitOutcome {
    result: KernReturn,
    blocked: bool,
}

impl<P: ShimPlatform> Task<P> {
    /// Mach 33.
    pub(crate) fn sys_semaphore_signal(&self, semaphore: MachPortName) -> KernReturn {
        let mut ipc = self.global.ipc.lock();
        let id = match ipc.semaphore_for_name(semaphore) {
            Ok(id) => id,
            Err(error) => return error,
        };
        let mut table = self.semaphore_table(ipc);
        if table.signal(id) {
            KernReturn::SUCCESS
        } else {
            KernReturn::TERMINATED
        }
    }

    /// Mach 36 and 38.
    pub(crate) fn sys_semaphore_wait(
        &self,
        semaphore: MachPortName,
        timeout: Option<MachTimespec>,
    ) -> KernReturn {
        self.semaphore_wait_trap(semaphore, None, timeout).result
    }

    /// A `{0, 0}` timeout does not block.
    fn semaphore_wait_trap(
        &self,
        semaphore: MachPortName,
        signal: Option<MachPortName>,
        timeout: Option<MachTimespec>,
    ) -> WaitOutcome {
        let not_blocked = |result| WaitOutcome {
            result,
            blocked: false,
        };
        if let Some(timeout) = timeout
            && !(0..1_000_000_000).contains(&timeout.nanoseconds)
        {
            // BAD_MACH_TIMESPEC
            return not_blocked(KernReturn::INVALID_VALUE);
        }
        let mut ipc = self.global.ipc.lock();
        let signal = match signal.map(|name| ipc.semaphore_for_name(name)).transpose() {
            Ok(signal) => signal,
            Err(error) => return not_blocked(error),
        };
        let id = match ipc.semaphore_for_name(semaphore) {
            Ok(id) => id,
            Err(error) => return not_blocked(error),
        };
        let table = self.semaphore_table(ipc);
        let timeout = timeout.map(|timeout| {
            Duration::new(
                u64::from(timeout.seconds),
                timeout.nanoseconds.cast_unsigned(),
            )
        });
        self.semaphore_wait(table, id, signal, timeout)
    }

    /// The semaphore table, locked before `ipc` is released: semaphores found through `ipc`
    /// stay unreclaimed until the table is released, as `convert_port_to_semaphore`'s
    /// reference keeps them. Lock order: `ipc`, then `semaphores`.
    fn semaphore_table<'a>(
        &'a self,
        ipc: MutexGuard<'a, P, IpcSpace>,
    ) -> MutexGuard<'a, P, SemaphoreTable<P>> {
        let table = self.global.semaphores.lock();
        drop(ipc);
        #[cfg(all(test, target_os = "macos"))]
        self.global
            .mapping_hook
            .reach(crate::syscalls::mm::hook::Point::SemaphoreFound);
        table
    }

    /// `semaphore_wait_internal`; signals `signal` once queued. `Some(Duration::ZERO)` does
    /// not block (`SEMAPHORE_TIMEOUT_NOBLOCK`).
    fn semaphore_wait(
        &self,
        mut table: MutexGuard<'_, P, SemaphoreTable<P>>,
        id: SemaphoreId,
        signal: Option<SemaphoreId>,
        timeout: Option<Duration>,
    ) -> WaitOutcome {
        let deadline = timeout.and_then(|timeout| self.deadline_after(timeout));
        let thread = self.thread.guest.id;
        let mut registered = None;
        let mut result = match table.semaphores.get_mut(&id) {
            None => KernReturn::TERMINATED,
            Some(semaphore) if semaphore.count > 0 => {
                semaphore.count -= 1;
                KernReturn::SUCCESS
            }
            Some(_) if timeout == Some(Duration::ZERO) => KernReturn::OPERATION_TIMED_OUT,
            Some(semaphore) => {
                semaphore.count = -1;
                // thread_mark_wait_locked: aborted before queueing, so a signal below preposts.
                if self.thread.guest.take_abort() {
                    KernReturn::ABORTED
                } else {
                    let (waiter, instant) = self.new_waiter(deadline);
                    semaphore.waiters.push(waiter);
                    registered = Some(instant);
                    KernReturn::SUCCESS
                }
            }
        };
        // A failed signal ends only a wait still outstanding (`clear_wait`). The table lock is
        // held since queueing, so nothing woke the waiter.
        if let Some(signal) = signal
            && !table.signal(signal)
            && registered.is_some()
        {
            if let Some(semaphore) = table.semaphores.get_mut(&id) {
                semaphore.waiters.withdraw(thread);
            }
            registered = None;
            result = KernReturn::TERMINATED;
        }
        drop(table);
        let Some(registered) = registered else {
            return WaitOutcome {
                result,
                blocked: false,
            };
        };
        let ended = self.wait_for_wakeup(registered, deadline, || {
            !self.global.semaphores.lock().ends.contains(thread)
        });
        let mut table = self.global.semaphores.lock();
        let result = table.ends.take(thread).unwrap_or_else(|| {
            if let Some(semaphore) = table.semaphores.get_mut(&id) {
                semaphore.waiters.withdraw(thread);
            }
            match ended {
                WaitResult::Awakened => unreachable!("an awakened wait has a recorded end"),
                WaitResult::TimedOut => KernReturn::OPERATION_TIMED_OUT,
                WaitResult::Interrupted => KernReturn::ABORTED,
            }
        });
        WaitOutcome {
            result,
            blocked: true,
        }
    }

    /// `__semwait_signal` (BSD 334, a cancellation point when `cancelable`) and
    /// `__semwait_signal_nocancel` (BSD 423).
    pub(crate) fn sys_semwait_signal(
        &self,
        cancelable: bool,
        semaphore: MachPortName,
        signal: MachPortName,
        timeout: Option<SemwaitTimeout>,
    ) -> Result<(), Errno> {
        if cancelable {
            self.testcancel_wait();
        }
        let signal = (signal != MachPortName::NULL).then_some(signal);
        let mut truncated = false;
        let timeout = timeout.map(|timeout| {
            let (seconds, nanoseconds) = if timeout.seconds.cast_unsigned() >> 32 != 0 {
                // Mach timeouts have 32-bit seconds.
                truncated = true;
                (0xffff_ffff, 0)
            } else {
                (timeout.seconds, timeout.nanoseconds)
            };
            if timeout.relative {
                return MachTimespec {
                    seconds: seconds.cast_unsigned().trunc(),
                    nanoseconds,
                };
            }
            let (now_seconds, now_nanoseconds) = self.realtime();
            let passed = if now_seconds == seconds {
                now_nanoseconds > i64::from(nanoseconds)
            } else {
                now_seconds > seconds
            };
            if passed {
                return MachTimespec {
                    seconds: 0,
                    nanoseconds: 0,
                };
            }
            let mut left_seconds = seconds - now_seconds;
            let mut left_nanoseconds = i64::from(nanoseconds) - now_nanoseconds;
            if left_nanoseconds < 0 {
                left_nanoseconds += NSEC_PER_SEC;
                left_seconds -= 1;
            }
            MachTimespec {
                seconds: left_seconds.cast_unsigned().trunc(),
                nanoseconds: left_nanoseconds.trunc(),
            }
        });
        let outcome = self.semaphore_wait_trap(semaphore, signal, timeout);
        match outcome.result {
            // Mach cannot wait that long; a wait that ended without blocking reports it.
            KernReturn::SUCCESS if truncated && !outcome.blocked => Err(Errno::EINTR),
            KernReturn::SUCCESS => Ok(()),
            KernReturn::ABORTED => Err(Errno::EINTR),
            KernReturn::OPERATION_TIMED_OUT => Err(Errno::ETIMEDOUT),
            _ => Err(Errno::EINVAL),
        }
    }

    /// `nanotime`.
    fn realtime(&self) -> (i64, i64) {
        use litebox_platform::time::{SystemTime as _, TimeProvider};
        let since_epoch = self
            .global
            .platform
            .current_time()
            .duration_since(&<P as TimeProvider>::SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        (
            i64::try_from(since_epoch.as_secs()).unwrap_or(i64::MAX),
            i64::from(since_epoch.subsec_nanos()),
        )
    }
}
