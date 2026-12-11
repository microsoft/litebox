// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A process's threads' runs, which its drivers share: the preemptive
//! scheduler ([`crate::sched`]) and cooperative execution ([`crate::coop`]).
//! A run takes a thread of a claimed process to ring 3 until it stops,
//! blocks, or its slice ends ([`run_slice`]); between runs, [`Inner::turn`]
//! tells what the thread can do.

use crate::claim::{Claim, Owned};
use crate::sched::charged;
use crate::thread::{FutexState, Thread};
use crate::usage::{RunTime, Sample};
use crate::{BrokerCall, Ended, Inner, Running, Suspended, Unclaimed};
use alloc::sync::Arc;
use litebox_broker_vm_kernel::{EnterError, WaitState};
use litebox_platform_vm_kernel::Instant;
use litebox_platform_vm_kernel::cpu::CpuId;

/// What a run's driver does as the run ends (see [`run_slice`]).
pub(crate) trait RunHooks {
    /// A run's entry on `cpu` gave up on the process's claim (see
    /// `Running::entry`), which parks its thread.
    fn gave_up(&self, cpu: CpuId);

    /// Owns a process clone the thread made (see `crate::fork`).
    fn own(&self, clone: Inner) -> Arc<Owned>;

    /// Adds the owned clone, for its threads to run.
    fn add(&self, clone: Arc<Owned>);
}

/// The rest of a run that ended without its process's claim, which only its
/// CPU had, for the claim's next holder to finish the run with
/// ([`finish_parked`]).
pub(crate) struct Parked {
    /// Why the run ended without the claim.
    unclaimed: Unclaimed,
    /// The FS base the thread left, unchecked.
    fs_base: usize,
    run: RunTime,
}

impl Parked {
    pub(crate) fn run(&self) -> RunTime {
        self.run
    }
}

/// How a run of a thread ended (see [`run_slice`]).
pub(crate) enum Slice<'a> {
    /// Under its process's claim.
    Claimed(Claim<'a>),
    /// Without it: the thread is parked, and `cpu_time` is its CPU time once
    /// that run is charged.
    Parked { cpu_time: u64 },
    /// Without it, which another CPU held after the handoff.
    Released { cpu_time: u64 },
}

/// A thread's state for one scheduling round.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Turn {
    Runnable,
    /// On a CPU: neither runnable nor blocked.
    Running,
    /// Exited, waits for a request, or its process is dead.
    Stopped,
    /// In a broker or futex wait, until an event or the wake, if any.
    Blocked(Option<Instant>),
    InBroker,
}

impl Inner {
    pub(crate) fn turn(&self, thread: &Thread, alone: bool) -> Turn {
        if thread.running.get().is_some() {
            return Turn::Running;
        }
        // Before polling a wait, which a stopped process's threads have none
        // of to end. A clone that was not adopted runs nothing, and a thread
        // is made a process clone of once its run ends, never later.
        if thread.exited.get()
            || self.is_stopped()
            || self.is_cloned()
            || matches!(thread.suspended.get(), Suspended::Forking { .. })
        {
            return Turn::Stopped;
        }
        let wait = match thread.suspended.get() {
            Suspended::InBroker(BrokerCall::Wake(ticket)) => {
                // It ends once its handoff did; if the association failed, the process dies
                // instead, as a handoff does not look.
                if !self.broker.handed_off(ticket) {
                    return Turn::InBroker;
                }
                if self.broker.has_failed() {
                    self.kill("broker association failed");
                    return Turn::Stopped;
                }
                thread.suspended.set(Suspended::Woken(Ok(())));
                None
            }
            Suspended::InBroker(BrokerCall::Handshake { slot }) => {
                if !self.broker.has_handshake_reply() {
                    return Turn::InBroker;
                }
                if self.broker.has_failed() {
                    self.kill("broker association failed");
                    return Turn::Stopped;
                }
                thread.suspended.set(Suspended::Handshaken { slot });
                None
            }
            Suspended::Waiting(wait) => Some(wait),
            _ => None,
        };
        let woken = match (wait, thread.suspended.get()) {
            (Some(wait), _) => match self.broker.poll_wait(&wait, alone) {
                WaitState::Blocked { wake } => {
                    thread.suspended.set(Suspended::Waiting(wait));
                    return Turn::Blocked(wake);
                }
                WaitState::Ended(Ok(())) => Some(Ok(())),
                WaitState::Ended(Err(EnterError::Status(status))) => Some(Err(status)),
                WaitState::Ended(Err(EnterError::Failed)) => {
                    self.kill("broker association failed");
                    return Turn::Stopped;
                }
            },
            (None, Suspended::Futex(wait)) => match self.poll_futex(thread, &wait) {
                FutexState::Blocked { wake } => return Turn::Blocked(wake),
                FutexState::Ended(result) => Some(result),
            },
            _ => None,
        };
        if let Some(woken) = woken {
            thread.suspended.set(Suspended::Woken(woken));
        }
        if self.is_stopped() {
            // Polling killed it.
            return Turn::Stopped;
        }
        // After the call's end, which a handoff publishes once it charged the caller.
        thread.fold_broker_time();
        Turn::Runnable
    }
}

/// Runs `thread` of `claim`'s process on `cpu`, the calling one, until it
/// stops, blocks, or `slice_end` passes (none: until it stops or blocks),
/// handing the claim to the run (see `Running`). Adds the process clone
/// the thread made, if any (see `crate::fork`), at once: another CPU may
/// adopt it as the thread runs on. If the run ended without the claim, the
/// CPU parks the thread ([`Parked`]) rather than wait for the claim, which
/// its holder may keep for long: the thread counts as running (so no other
/// CPU runs or polls it) until a step that claims the process finishes the
/// run ([`finish_parked`]).
pub(crate) fn run_slice<'a>(
    hooks: &impl RunHooks,
    cpu: CpuId,
    claim: Claim<'a>,
    thread: &Thread,
    slice_end: Option<Instant>,
) -> Slice<'a> {
    let platform = claim.platform;
    let start = Sample::now(platform);
    thread.slice_end.set(slice_end);
    let new = claim.is_new();
    let resume = thread.suspended.get() != Suspended::No;
    // Read under the claim, which a run that parks the thread ends
    // without.
    let cpu_time = thread.cpu_time.get();
    claim.set_running(thread, Some(cpu));
    thread.usage.start_run(cpu, start);
    let space = claim.activate_thread(thread);
    let running = Running::new(claim, thread);
    let run_end = {
        let mut ctx = thread.ctx_mut();
        let mut state = thread.user_state_mut();
        let (ctx, state) = (&mut *ctx, &mut *state);
        // Safety: the thread runs on this CPU alone (see
        // `Thread::running`), where no other thread runs; `ctx` is its
        // context.
        unsafe {
            if new {
                litebox_platform_vm_kernel::run_thread_ref(&running, ctx, state)
            } else if resume {
                litebox_platform_vm_kernel::resume_thread_ref(&running, ctx, state)
            } else {
                litebox_platform_vm_kernel::reenter_thread_ref(&running, ctx, state)
            }
        }
    };
    // How the run ended first: without the claim, it reads none of the thread's
    // state, which the claim's holder may write meanwhile.
    let claim = match running.end(run_end) {
        Ended::Claimed(claim) => claim,
        Ended::Unclaimed(unclaimed) => {
            let fs_base = space.end(false);
            if let Unclaimed::GaveUp(_) = unclaimed {
                hooks.gave_up(cpu);
            }
            let run = Sample::now(platform).since(start);
            *thread.parked.lock() = Some(Parked {
                unclaimed,
                fs_base,
                run,
            });
            return Slice::Parked {
                cpu_time: cpu_time.saturating_add(charged(run.elapsed)),
            };
        }
    };
    let fs_base = space.end(matches!(thread.suspended.get(), Suspended::InBroker(_)));
    claim.save_fs_base(thread, fs_base);
    // Once the run saved the thread's state.
    if let Suspended::Forking { slot } = thread.suspended.get()
        && let Some(clone) = claim.fork(thread, slot, |clone| hooks.own(clone))
    {
        hooks.add(clone);
    }
    // After the run's last kernel work (e.g., the process clone's address
    // space), its system time.
    let run = Sample::now(platform).since(start);
    thread.charge(run.elapsed);
    thread.usage.end_run(run);
    claim.set_running(thread, None);
    if thread.exited.get() {
        claim.reap(thread);
    } else if thread.suspended.get() == Suspended::No && !claim.is_stopped() {
        claim.kill("returned to the kernel without waiting");
    }
    // Before the release publishes the process as stopped, if it is: no
    // step polls it then.
    claim.enforce_cpu_time_limit();
    Slice::Claimed(claim)
}

/// Finishes the runs of the claimed process's parked threads, as
/// [`run_slice`] finishes the others: charges the CPU time, saves the
/// FS base, and has the thread replay the entry that gave up on the claim,
/// unless the process stopped; or, if the platform could not return to the
/// thread, kills the process. Only between runs: killing may free a process
/// clone, which leaves the kernel's address space current (see
/// `fork::end_pending`).
pub(crate) fn finish_parked(claim: &Claim<'_>) {
    for thread in claim.threads.borrow().iter() {
        if thread.running.get().is_none() {
            continue;
        }
        // Not parked yet: its CPU then wakes the idle CPUs, and steps itself
        // (see `Shared::run_best`).
        let Some(parked) = thread.parked.lock().take() else {
            continue;
        };
        claim.set_running(thread, None);
        thread.charge(parked.run.elapsed);
        thread.usage.end_run(parked.run);
        match parked.unclaimed {
            Unclaimed::GaveUp(entry) => {
                if !claim.is_stopped() {
                    thread.suspended.set(Suspended::Replay(entry));
                }
            }
            // Nothing to replay: the shim never saw the entry, or handled it.
            Unclaimed::InvalidContext => claim.kill("invalid user return context"),
        }
        claim.save_fs_base(thread, parked.fs_base);
    }
}
