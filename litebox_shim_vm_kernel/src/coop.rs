// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Cooperative execution: a process that runs only in its service's calls
//! ([`crate::Process::start`], [`crate::Process::call`]), on the calling CPU,
//! until it stops: no other process runs meanwhile, nothing preempts it, and
//! the CPU never halts; while its threads all wait, it polls for what may end
//! a wait (e.g., a timer of the broker's, or a deadline). For a kernel whose
//! CPUs only run what their callers have them run (e.g., in VTL1, which runs
//! only in VTL0's calls), as OP-TEE OS runs TAs. Its broker serves its calls
//! (see `crate::broker`), and it cannot fork.
//!
//! Its service's calls take turns (a [`crate::Process`]'s methods take
//! `&mut self`), so its claim is never contended.

use crate::Inner;
use crate::claim::Owned;
use crate::run::{RunHooks, Turn, finish_parked, run_slice};
use crate::sched::CpuCounts;
use alloc::sync::Arc;
use litebox_platform_vm_kernel::cpu::{self, CpuId, MAX_CPUS};

/// A cooperative process's.
struct Hooks;

impl RunHooks for Hooks {
    fn gave_up(&self, _cpu: CpuId) {}

    fn own(&self, clone: Inner) -> Arc<Owned> {
        owned(clone)
    }

    fn add(&self, _clone: Arc<Owned>) {
        unreachable!("a cooperative process cannot fork");
    }
}

/// `inner`, owned, for cooperative execution.
pub(crate) fn owned(inner: Inner) -> Arc<Owned> {
    let counts = Arc::new(core::array::from_fn::<_, MAX_CPUS, _>(|_| {
        CpuCounts::default()
    }));
    Arc::new(Owned::new(inner, 0, counts))
}

/// Runs `process` on the calling CPU until it stops (see the module docs):
/// its first runnable thread each time, until it stops or blocks. A process
/// none of whose threads can run or wait is killed.
pub(crate) fn run(process: &Arc<Owned>) {
    let cpu = cpu::current();
    loop {
        let claim = process.claim();
        if claim.is_stopped() {
            return;
        }
        claim.begin_poll();
        finish_parked(&claim);
        claim.shut_down_if_requested();
        claim.enforce_cpu_time_limit();
        if claim.broker.has_failed() {
            claim.kill("broker association failed");
        }
        let threads = claim.threads.borrow().clone();
        let alone = claim.live_threads() == 1;
        let mut blocked = false;
        let mut runnable = None;
        for thread in &threads {
            match claim.turn(thread, alone) {
                Turn::Runnable => {
                    runnable = Some(thread);
                    break;
                }
                Turn::Blocked(_) => blocked = true,
                Turn::Running | Turn::Stopped | Turn::InBroker => {}
            }
        }
        if let Some(thread) = runnable {
            // Parked, the next turn finishes its run.
            let _ = run_slice(&Hooks, cpu, claim, thread, None);
            continue;
        }
        if claim.is_stopped() {
            return;
        }
        if !blocked {
            claim.kill("no thread can run or wait");
            continue;
        }
        claim.broker.poll_events();
        drop(claim);
        // Takes the interrupts (e.g., a device's), if any.
        cpu::relax();
    }
}
