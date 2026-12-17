// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The CPU time runner processes report, unlike the scheduler's
//! [`Thread::cpu_time`], which is capped per run and raised to the run
//! queue's floor.
//!
//! A run is user time in ring 3 and system time otherwise. The broker's work
//! (on the association's kernel thread) is its process's system time, no
//! thread's, as the userland broker's is not its runners'.
//!
//! A run in progress on another CPU counts as far as that CPU confirmed it at
//! the end of the thread's last kernel entry: it cannot read that CPU's clock,
//! and so the reading never exceeds what the run is charged once it ends, nor
//! falls below what the thread read of itself in that entry.

use crate::Inner;
use crate::thread::Thread;
use core::cell::Cell;
use core::sync::atomic::Ordering;
use core::time::Duration;
use litebox_broker_protocol::process::CpuTime;
use litebox_common_vm_abi::{Resource, ResourceUsage, ResourceUsageRequest, Status, UsageTarget};
use litebox_platform_vm_kernel::VmKernel;
use litebox_platform_vm_kernel::cpu::{self, CpuId};

/// CPU time, in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CpuUsage {
    pub(crate) user: u64,
    pub(crate) system: u64,
}

/// The calling CPU's clocks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sample {
    clock: u64,
    user: u64,
}

impl Sample {
    pub(crate) fn now(platform: &VmKernel) -> Self {
        Self {
            clock: platform.cpu_clock(),
            user: platform.user_clock(),
        }
    }

    pub(crate) fn since(self, start: Self) -> RunTime {
        RunTime {
            elapsed: self.clock.saturating_sub(start.clock),
            user: self.user.saturating_sub(start.user),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RunTime {
    pub(crate) elapsed: u64,
    /// Of `elapsed`.
    user: u64,
}

impl RunTime {
    fn usage(self) -> CpuUsage {
        CpuUsage {
            user: self.user,
            system: self.elapsed.saturating_sub(self.user),
        }
    }
}

/// Under its process's claim.
#[derive(Default)]
pub(crate) struct ThreadUsage {
    done: Cell<CpuUsage>,
    /// Until a parked run finishes, too (see `sched::finish_parked`).
    run: Cell<Option<(CpuId, Sample)>>,
    /// The run in progress, as of its last entry's end.
    confirmed: Cell<RunTime>,
}

fn add(a: CpuUsage, b: CpuUsage) -> CpuUsage {
    CpuUsage {
        user: a.user.saturating_add(b.user),
        system: a.system.saturating_add(b.system),
    }
}

impl ThreadUsage {
    pub(crate) fn start_run(&self, cpu: CpuId, start: Sample) {
        self.run.set(Some((cpu, start)));
        self.confirmed.set(RunTime::default());
    }

    pub(crate) fn end_run(&self, run: RunTime) {
        self.done.set(add(self.done.get(), run.usage()));
        self.run.set(None);
    }

    /// At the end of an entry of the run in progress, on its CPU.
    pub(crate) fn confirm(&self, now: Sample) {
        if let Some((_, start)) = self.run.get() {
            self.confirmed.set(now.since(start));
        }
    }

    /// `local`: the reader's clocks, if on the CPU running it (as the thread
    /// itself, in an entry). `parked`: its run in progress, if that ended
    /// without the claim.
    fn at(&self, local: impl FnOnce(CpuId) -> Option<Sample>, parked: Option<RunTime>) -> CpuUsage {
        let done = self.done.get();
        let Some((cpu, start)) = self.run.get() else {
            return done;
        };
        let run = parked
            .or_else(|| local(cpu).map(|now| now.since(start)))
            .unwrap_or_else(|| self.confirmed.get());
        add(done, run.usage())
    }
}

impl Thread {
    fn usage(&self, platform: &VmKernel) -> CpuUsage {
        let parked = self.parked.lock().as_ref().map(crate::sched::Parked::run);
        let local = |cpu| (cpu == cpu::current()).then(|| Sample::now(platform));
        self.usage.at(local, parked)
    }
}

impl Inner {
    #[expect(
        clippy::unnecessary_wraps,
        reason = "matches `respond`'s signature, which fallible handlers need"
    )]
    pub(crate) fn resource_usage(
        &self,
        thread: &Thread,
        r: ResourceUsageRequest,
    ) -> Result<ResourceUsage, Status> {
        match r.resource {
            Resource::CpuTime => {
                let CpuUsage { user, system } = match r.target {
                    UsageTarget::Thread => thread.usage(self.platform),
                    UsageTarget::Process => self.usage(),
                };
                Ok(ResourceUsage {
                    values: [user, system, 0, 0],
                })
            }
        }
    }

    fn usage(&self) -> CpuUsage {
        let broker = CpuUsage {
            user: 0,
            system: match &self.profile {
                crate::Profile::Runner { usage, .. } => usage.load(Ordering::Relaxed),
                crate::Profile::Driver { .. } => 0,
            },
        };
        self.threads
            .borrow()
            .iter()
            .fold(add(self.reaped_usage.get(), broker), |usage, thread| {
                add(usage, thread.usage(self.platform))
            })
    }

    /// Kills the process once its CPU time reaches its hard `RLIMIT_CPU`, as
    /// the host kills a runner process: see [`Self::die`] for what the caller
    /// must not do afterward.
    pub(crate) fn enforce_cpu_time_limit(&self) {
        let Some(association) = self.association() else {
            return;
        };
        let seconds = association.cpu_time_limit();
        if seconds == u64::MAX || self.is_dead() {
            return;
        }
        let CpuUsage { user, system } = self.usage();
        if user.saturating_add(system) >= seconds.saturating_mul(1_000_000_000) {
            self.die(crate::Dead::Killed("CPU time limit"));
        }
    }

    /// As `thread` is reaped, after its last run.
    pub(crate) fn keep_usage(&self, thread: &Thread) {
        let usage = thread.usage(self.platform);
        self.reaped_usage.set(add(self.reaped_usage.get(), usage));
    }

    /// Gives the broker the process's final CPU time, once nothing more can
    /// be charged to it: it is dead, no thread of it runs, and its
    /// association's thread awaits it, parked (which the scheduler commits
    /// only after charging its run).
    pub(crate) fn report_final_usage(&self, running: bool) {
        let Some(association) = self.association() else {
            return;
        };
        if running || !self.is_dead() || !association.awaits_usage() {
            return;
        }
        let usage = self.usage();
        association.used(CpuTime {
            user: Duration::from_nanos(usage.user),
            system: Duration::from_nanos(usage.system),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(clock: u64, user: u64) -> Sample {
        Sample { clock, user }
    }

    fn used(user: u64, system: u64) -> CpuUsage {
        CpuUsage { user, system }
    }

    #[test]
    fn other_cpus_read_what_its_cpu_confirmed() {
        let usage = ThreadUsage::default();
        usage.start_run(CpuId::BOOT, at(0, 0));
        assert_eq!(usage.at(|_| None, None), used(0, 0));
        // It read itself in an entry, which then ended.
        assert_eq!(usage.at(|_| Some(at(40, 30)), None), used(30, 10));
        usage.confirm(at(45, 30));
        assert_eq!(usage.at(|_| None, None), used(30, 15));
        // A parked run counts until it parked.
        let parked = at(60, 40).since(at(0, 0));
        assert_eq!(usage.at(|_| None, Some(parked)), used(40, 20));
        usage.end_run(parked);
        assert_eq!(usage.at(|_| None, None), used(40, 20));
    }
}
