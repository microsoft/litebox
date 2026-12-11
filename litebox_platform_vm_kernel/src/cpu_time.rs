// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Per-CPU clocks for CPU time, as Linux's `rq->clock_task` and its
//! user-time accounting.
//!
//! [`VmKernel::cpu_clock`] is the kernel clock less the hypervisor's steal
//! time ([`StealClock`]). [`VmKernel::user_clock`] is the part of it spent in
//! user mode, which stops at each kernel entry from user mode (for an external
//! interrupt, at `external_interrupt_handler_impl`, before its handling).
//!
//! Only a CPU touches its own clocks, and interrupt handlers only those of
//! user mode, which interrupt no reading of them.

use crate::VmKernel;
use crate::clock::ClockSource;
use crate::cpu::{self, CpuId};
use crate::preempt::NoPreempt;
use core::sync::atomic::{AtomicU64, Ordering};

/// Per CPU, how long the hypervisor kept it from running while it was
/// runnable, as Linux's `paravirt_steal_clock`.
pub trait StealClock: Sync {
    /// On `cpu`, the calling one, before it runs anything.
    fn init_cpu(&self, cpu: CpuId);

    /// Nanoseconds. May lag: KVM adds to it only as it next runs the CPU.
    fn stolen(&self, cpu: CpuId) -> u64;
}

impl StealClock for litebox_hal::steal_time::StealTime {
    fn init_cpu(&self, cpu: CpuId) {
        self.register(cpu.index());
    }

    fn stolen(&self, cpu: CpuId) -> u64 {
        self.stolen(cpu.index())
    }
}

/// # Panics
///
/// On a second call, if not called by the boot CPU, or once
/// [`VmKernel::start_cpus`] was called.
pub fn set_steal_clock(clock: &'static dyn StealClock) {
    assert!(cpu::current() == CpuId::BOOT, "set by the boot CPU");
    assert!(
        crate::boot::started().is_none(),
        "set before the other CPUs start"
    );
    let mut installed = false;
    cpu::steal_clock().call_once(|| {
        installed = true;
        clock
    });
    assert!(installed, "the steal clock is already set");
    clock.init_cpu(CpuId::BOOT);
}

pub(crate) fn init_cpu() {
    if let Some(clock) = cpu::steal_clock().get() {
        clock.init_cpu(cpu::current());
    }
}

fn stolen(cpu: CpuId) -> u64 {
    cpu::steal_clock()
        .get()
        .map_or(0, |clock| clock.stolen(cpu))
}

pub(crate) struct Clocks {
    ran: AtomicU64,
    user: AtomicU64,
    user_since: AtomicU64,
}

impl Clocks {
    pub(crate) const fn new() -> Self {
        Self {
            ran: AtomicU64::new(0),
            user: AtomicU64::new(0),
            user_since: AtomicU64::new(0),
        }
    }

    /// Never less than the last reading: the steal time can grow by more than
    /// the kernel clock did (they are measured apart); the clock then holds
    /// until the kernel clock catches up, as Linux defers such steal time.
    fn read(&self, unstolen: u64) -> u64 {
        let ran = unstolen.max(self.ran.load(Ordering::Relaxed));
        self.ran.store(ran, Ordering::Relaxed);
        ran
    }

    fn entered_user(&self, now: u64) {
        self.user_since.store(now, Ordering::Relaxed);
    }

    fn left_user(&self, now: u64) {
        let since = self.user_since.load(Ordering::Relaxed);
        self.user
            .fetch_add(now.saturating_sub(since), Ordering::Relaxed);
    }
}

fn clocks() -> &'static Clocks {
    cpu::clocks(cpu::current())
}

/// Keeps `rdtsc` between the loads around it.
fn lfence() {
    // Safety: LFENCE only orders instructions (every x86-64 CPU has it); not
    // `nomem`, so the compiler does not move memory accesses across it either.
    unsafe { core::arch::asm!("lfence", options(nostack, preserves_flags)) };
}

/// `now` less `stolen`, as one sample: if the hypervisor paused the CPU
/// between the reads, it added the pause to the steal time as it resumed the
/// CPU, so the two steal reads differ, and it reads again.
fn unstolen(mut now: impl FnMut() -> u64, mut stolen: impl FnMut() -> u64) -> u64 {
    loop {
        let before = stolen();
        lfence();
        let now = now();
        lfence();
        let after = stolen();
        if before == after {
            return now.saturating_sub(after);
        }
    }
}

/// As the platform is initialized: before any user mode, so on a boot CPU
/// alone too (without `start_cpus`).
pub(crate) fn init(clock: &'static dyn ClockSource) {
    cpu::time_clock().call_once(|| clock);
}

fn cpu_clock(clock: &dyn ClockSource) -> u64 {
    let cpu = cpu::current();
    let unstolen = unstolen(|| clock.monotonic_nanos(), || stolen(cpu));
    cpu::clocks(cpu).read(unstolen)
}

impl VmKernel {
    /// The calling CPU's clock, in nanoseconds. Per CPU: in a preemptible
    /// context (e.g., a kernel thread), only two readings without a
    /// preemption between them make a duration.
    pub fn cpu_clock(&self) -> u64 {
        let _no_preempt = NoPreempt::new();
        cpu_clock(self.clock)
    }

    /// The part of [`Self::cpu_clock`] the calling CPU spent in user mode, up
    /// to its last kernel entry from it.
    pub fn user_clock(&self) -> u64 {
        let _no_preempt = NoPreempt::new();
        clocks().user.load(Ordering::Relaxed)
    }
}

pub(crate) fn entered_user() {
    if let Some(clock) = cpu::time_clock().get() {
        clocks().entered_user(cpu_clock(*clock));
    }
}

pub(crate) fn left_user() {
    if let Some(clock) = cpu::time_clock().get() {
        clocks().left_user(cpu_clock(*clock));
    }
}

#[cfg(test)]
mod tests {
    use super::unstolen;
    use core::cell::Cell;

    fn reads<'a>(values: &'a [u64], at: &'a Cell<usize>) -> impl FnMut() -> u64 + 'a {
        move || {
            let value = values[at.get()];
            at.set(at.get() + 1);
            value
        }
    }

    #[test]
    fn a_pause_between_the_reads_is_read_again() {
        let (now, stolen) = (Cell::new(0), Cell::new(0));
        // Paused after the first clock read: the steal time grew by 40.
        let value = unstolen(
            reads(&[1_000, 1_050], &now),
            reads(&[0, 40, 40, 40], &stolen),
        );
        assert_eq!(value, 1_010);
    }
}
