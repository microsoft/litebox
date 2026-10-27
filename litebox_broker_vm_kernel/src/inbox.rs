// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A lane's inbox: where the lane's worker waits for what the kernel posts
//! (END, and on lane zero the handshake or, once its process ended, USAGE: the
//! CPU time the process used, to complete its exit with) or for a runner's
//! Wake of a ring word. Lane zero's inbox also holds the association's flags:
//! whether it is ending, its process stopped, and its work unpolled.
//!
//! No wakeup is lost, and the parked worker's handle has one owner. The worker
//! looks for a post and reads its word, then parks; its runner, off its stack,
//! commits the park under the slot's lock: it bounces (the thread runs on) if
//! a post is pending or the word no longer equals the value the thread read,
//! else installs the handle. A runner Wakes after it publishes: a Wake that
//! takes the lock before the commit makes the commit's re-read see the
//! publication, and one after finds the handle. Posts likewise, so nothing is
//! banked. Only what unparks the worker takes the handle.
//!
//! A handoff (the run of the worker in the call that unparked it) advances the
//! handoff count as its stop is published, before anything can take the thread
//! again: a runner's Wake ends once the count differs from its ticket.

use crate::{CONTROL_RING_LAYOUT, Runtime};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use litebox::utils::TruncateExt as _;
use litebox_broker_protocol::process::{CpuTime, ProcessExitStatus};
use litebox_common_vm_abi::{Status, WireFrame};
use litebox_platform_vm_kernel::cpu;
use litebox_platform_vm_kernel::kthread::{self, Kthread};
use litebox_platform_vm_kernel::preempt::KernelMutex;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Watched {
    Requests,
    Capacity,
}

impl Watched {
    pub(crate) const fn offset(self, lane: usize) -> usize {
        match self {
            Self::Requests => CONTROL_RING_LAYOUT.requests(lane).producer_wake_offset(),
            Self::Capacity => CONTROL_RING_LAYOUT.responses(lane).consumer_wake_offset(),
        }
    }

    pub(crate) fn at(offset: usize) -> Option<(usize, Self)> {
        let lane = CONTROL_RING_LAYOUT.call_lane_for_wake(offset)?;
        [Self::Requests, Self::Capacity]
            .into_iter()
            .find(|watched| watched.offset(lane) == offset)
            .map(|word| (lane, word))
    }

    const fn bit(self) -> u64 {
        match self {
            Self::Requests => ON_REQUESTS,
            Self::Capacity => ON_CAPACITY,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RingWait {
    pub(crate) watched: Watched,
    pub(crate) expected: u32,
}

impl RingWait {
    fn record(wait: Option<Self>) -> u64 {
        wait.map_or(0, |wait| {
            (wait.watched.bit() << 32) | u64::from(wait.expected)
        })
    }

    fn recorded(record: u64) -> Option<Self> {
        [Watched::Requests, Watched::Capacity]
            .into_iter()
            .find(|watched| watched.bit() == record >> 32)
            .map(|watched| Self {
                watched,
                expected: record.trunc(),
            })
    }
}

const HANDSHAKE: u64 = 1 << 0;
const HANDSHAKEN: u64 = 1 << 1;
const ENDING: u64 = 1 << 2;
const PARKED: u64 = 1 << 3;
const ON_REQUESTS: u64 = 1 << 4;
const ON_CAPACITY: u64 = 1 << 5;
const EXITED: u64 = 1 << 6;
const UNTHREADED: u64 = 1 << 7;
const ACTIVE: u64 = 1 << 8;
const AWAITING_USAGE: u64 = 1 << 9;
const USAGE: u64 = 1 << 10;
/// The unit of the handoff count, in the bits above the flags.
const HANDOFF: u64 = 1 << 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State(u64);

impl State {
    fn has(self, bits: u64) -> bool {
        self.0 & bits != 0
    }

    fn is_parked_on(self, watched: Watched) -> bool {
        self.has(PARKED) && self.has(watched.bit())
    }

    fn is_idle(self) -> bool {
        self.has(EXITED) || (self.has(PARKED | UNTHREADED) && !self.has(ENDING))
    }

    fn handoffs(self) -> u64 {
        self.0 / HANDOFF
    }
}

pub(crate) struct Slot<T> {
    state: State,
    parked: Option<T>,
    request: Option<WireFrame>,
    reply: Option<Result<WireFrame, Status>>,
    status: Option<ProcessExitStatus>,
    cpu_time: Option<CpuTime>,
}

impl<T> Slot<T> {
    const fn new() -> Self {
        Self {
            state: State(UNTHREADED),
            parked: None,
            request: None,
            reply: None,
            status: None,
            cpu_time: None,
        }
    }

    fn start(&mut self, thread: T) {
        debug_assert_eq!(self.state, State(UNTHREADED), "a thread starts once");
        self.state = State(PARKED);
        self.parked = Some(thread);
    }

    fn adopt(&mut self) {
        debug_assert_eq!(self.state, State(UNTHREADED), "a clone is adopted once");
        self.state.0 &= !UNTHREADED;
    }

    fn unpark(&mut self) -> Option<T> {
        let thread = self.parked.take()?;
        self.state.0 &= !(PARKED | ON_REQUESTS | ON_CAPACITY);
        Some(thread)
    }

    fn store_handshake(&mut self, request: WireFrame) -> Result<(), Status> {
        if self.state.has(HANDSHAKEN | ENDING) {
            return Err(Status::Denied);
        }
        self.request = Some(request);
        Ok(())
    }

    fn post_handshake(&mut self) -> Option<T> {
        if self.state.has(HANDSHAKEN | ENDING) || self.request.is_none() {
            return None;
        }
        self.state.0 |= HANDSHAKE | HANDSHAKEN;
        self.unpark()
    }

    fn wake(&mut self, watched: Watched) -> Option<T> {
        if self.state.is_parked_on(watched) {
            self.unpark()
        } else {
            None
        }
    }

    fn end(&mut self, status: ProcessExitStatus) -> Option<T> {
        if self.state.has(ENDING) {
            return None;
        }
        self.state.0 |= ENDING;
        self.status = Some(status);
        self.unpark()
    }

    fn post_usage(&mut self, cpu_time: CpuTime) -> Option<T> {
        if self.state.has(USAGE) {
            return None;
        }
        self.state.0 |= USAGE;
        self.cpu_time = Some(cpu_time);
        if self.state.has(AWAITING_USAGE) {
            self.unpark()
        } else {
            None
        }
    }

    fn take_handshake(&mut self) -> Option<WireFrame> {
        if !self.state.has(HANDSHAKE) {
            return None;
        }
        self.state.0 &= !HANDSHAKE;
        self.request.take()
    }

    fn commit(
        &mut self,
        thread: T,
        wait: Option<RingWait>,
        handoff: bool,
        differs: impl FnOnce(RingWait) -> bool,
    ) -> Result<(), T> {
        if handoff {
            self.count_handoff();
        }
        let bounce = if self.state.has(AWAITING_USAGE) {
            self.state.has(USAGE)
        } else {
            self.state.has(HANDSHAKE | ENDING) || wait.is_some_and(differs)
        };
        if bounce {
            return Err(thread);
        }
        self.state.0 |= PARKED | wait.map_or(0, |wait| wait.watched.bit());
        self.parked = Some(thread);
        Ok(())
    }

    fn count_handoff(&mut self) {
        self.state.0 = self.state.0.wrapping_add(HANDOFF);
    }

    fn exit(&mut self) {
        self.state.0 |= EXITED;
    }
}

pub(crate) struct Inbox {
    slot: KernelMutex<Slot<Kthread>>,
    state: AtomicU64,
    wait: AtomicU64,
    mismatched: AtomicBool,
    stopped: AtomicBool,
    /// See [`crate::Association::set_unpolled`].
    unpolled: AtomicBool,
    runtime: Arc<Runtime>,
}

impl Inbox {
    pub(crate) fn new(runtime: Arc<Runtime>) -> Self {
        Self {
            slot: KernelMutex::new(Slot::new()),
            state: AtomicU64::new(UNTHREADED),
            wait: AtomicU64::new(0),
            mismatched: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            unpolled: AtomicBool::new(false),
            runtime,
        }
    }

    fn locked<R>(&self, transition: impl FnOnce(&mut Slot<Kthread>) -> R) -> R {
        let mut slot = self.slot.lock();
        let result = transition(&mut slot);
        self.state.store(slot.state.0, Ordering::SeqCst);
        result
    }

    fn state(&self) -> State {
        State(self.state.load(Ordering::SeqCst))
    }

    /// Under the slot's lock, so counted before the state shows it.
    fn busy(&self) {
        self.runtime.busy.fetch_add(1, Ordering::SeqCst);
    }

    pub(crate) fn start(&self, thread: Kthread) {
        self.runtime.threads.fetch_add(1, Ordering::SeqCst);
        self.locked(|slot| slot.start(thread));
    }

    pub(crate) fn adopt(&self) {
        self.runtime.threads.fetch_add(1, Ordering::SeqCst);
        self.locked(|slot| {
            self.busy();
            slot.adopt();
        });
    }

    pub(crate) fn store_handshake(&self, request: WireFrame) -> Result<(), Status> {
        self.locked(|slot| slot.store_handshake(request))
    }

    pub(crate) fn post_handshake(&self) -> Option<Kthread> {
        self.locked(|slot| slot.post_handshake().inspect(|_| self.busy()))
    }

    /// Lock-free if parked; else under the lock, which orders the look with a
    /// commit.
    pub(crate) fn parked_on(&self, watched: Watched) -> bool {
        self.state().is_parked_on(watched) || self.locked(|slot| slot.state.is_parked_on(watched))
    }

    pub(crate) fn wake(&self, watched: Watched) -> Option<Kthread> {
        self.locked(|slot| slot.wake(watched).inspect(|_| self.busy()))
    }

    pub(crate) fn end(&self, status: ProcessExitStatus) -> Option<Kthread> {
        self.locked(|slot| slot.end(status).inspect(|_| self.busy()))
    }

    /// Only the first counts.
    pub(crate) fn post_usage(&self, cpu_time: CpuTime) -> Option<Kthread> {
        self.locked(|slot| slot.post_usage(cpu_time).inspect(|_| self.busy()))
    }

    /// Parked: its runs were charged before the park was committed.
    pub(crate) fn awaits_usage(&self) -> bool {
        let state = self.state();
        state.has(AWAITING_USAGE) && state.has(PARKED) && !state.has(USAGE)
    }

    pub(crate) fn wait_for_usage(&self) -> CpuTime {
        debug_assert!(
            kthread::in_kthread(),
            "only a lane's worker waits on its inbox"
        );
        loop {
            let posted = self.locked(|slot| {
                slot.state.0 |= AWAITING_USAGE;
                slot.cpu_time
            });
            if let Some(cpu_time) = posted {
                return cpu_time;
            }
            self.wait.store(RingWait::record(None), Ordering::Relaxed);
            kthread::park();
        }
    }

    pub(crate) fn exit_unthreaded(&self) {
        self.locked(Slot::exit);
    }

    pub(crate) fn wait(&self, ring: Option<RingWait>, differs: impl FnOnce(RingWait) -> bool) {
        debug_assert!(
            kthread::in_kthread(),
            "only a lane's worker waits on its inbox"
        );
        if self.state().has(HANDSHAKE | ENDING) {
            return;
        }
        if ring.is_some_and(differs) {
            self.mismatched.store(true, Ordering::Relaxed);
            return;
        }
        // The runner reads it after the park, on this CPU or on one that took the
        // thread from the run queue, whose lock orders the two.
        self.wait.store(RingWait::record(ring), Ordering::Relaxed);
        kthread::park();
    }

    /// Once parked, `epoch`, then the thread is retired from `busy`: what reads
    /// the thread parked, then the epoch, sees what it wrote. `primary` is lane
    /// zero's inbox, which holds the association's flags.
    pub(crate) fn commit(
        &self,
        primary: &Self,
        thread: Kthread,
        handoff: bool,
        differs: impl FnOnce(RingWait) -> bool,
        epoch: impl FnOnce(),
    ) -> Result<(), Kthread> {
        let wait = RingWait::recorded(self.wait.load(Ordering::Relaxed));
        self.locked(|slot| {
            slot.commit(thread, wait, handoff, |wait| {
                // The thread reads `mismatched` once run on, which follows.
                let moved = differs(wait);
                self.mismatched.store(moved, Ordering::Relaxed);
                moved
            })
        })?;
        // Run from the queue, not by a call that then retakes its claim: a step
        // must poll what it ended (e.g., the call). After the park, which a
        // step that cleared the flag before may miss.
        if !handoff {
            primary.set_unpolled(true);
        }
        epoch();
        // The boot CPU sets the flag, then reads `busy`; this writes `busy`, then
        // reads the flag (all sequentially consistent): it sees no work, or is
        // woken.
        let last = self.runtime.busy.fetch_sub(1, Ordering::SeqCst) == 1;
        if (last && self.runtime.idle_waiter.load(Ordering::SeqCst))
            || primary.stopped.load(Ordering::SeqCst)
        {
            cpu::wake(cpu::CpuId::BOOT);
        }
        Ok(())
    }

    pub(crate) fn count_handoff(&self) {
        self.locked(Slot::count_handoff);
    }

    pub(crate) fn exit(&self, handoff: bool, epoch: impl FnOnce()) {
        epoch();
        self.runtime.busy.fetch_sub(1, Ordering::SeqCst);
        self.runtime.threads.fetch_sub(1, Ordering::SeqCst);
        self.locked(|slot| {
            if handoff {
                slot.count_handoff();
            }
            slot.exit();
        });
        cpu::wake(cpu::CpuId::BOOT);
    }

    pub(crate) fn set_stopped(&self, stopped: bool) {
        debug_assert!(
            !kthread::in_kthread(),
            "a broker thread mirrors whether a process stopped"
        );
        self.stopped.store(stopped, Ordering::SeqCst);
    }

    pub(crate) fn set_unpolled(&self, unpolled: bool) {
        self.unpolled.store(unpolled, Ordering::SeqCst);
    }

    pub(crate) fn is_unpolled(&self) -> bool {
        self.unpolled.load(Ordering::SeqCst)
    }

    pub(crate) fn take_mismatched(&self) -> bool {
        self.mismatched.swap(false, Ordering::Relaxed)
    }

    pub(crate) fn take_handshake(&self) -> Option<WireFrame> {
        if !self.state().has(HANDSHAKE) {
            return None;
        }
        self.locked(Slot::take_handshake)
    }

    pub(crate) fn reply(&self, reply: Result<WireFrame, Status>) {
        self.slot.lock().reply = Some(reply);
    }

    pub(crate) fn activate(&self) {
        self.locked(|slot| slot.state.0 |= ACTIVE);
    }

    pub(crate) fn ending(&self) -> Option<ProcessExitStatus> {
        if !self.is_ending() {
            return None;
        }
        self.slot.lock().status
    }

    pub(crate) fn take_reply(&self) -> Option<Result<WireFrame, Status>> {
        self.slot.lock().reply.take()
    }

    pub(crate) fn has_reply(&self) -> bool {
        self.slot.lock().reply.is_some()
    }

    pub(crate) fn handoffs(&self) -> u64 {
        self.state().handoffs()
    }

    pub(crate) fn is_active(&self) -> bool {
        self.state().has(ACTIVE)
    }

    pub(crate) fn is_ending(&self) -> bool {
        self.state().has(ENDING)
    }

    pub(crate) fn is_handshaken(&self) -> bool {
        self.state().has(HANDSHAKEN)
    }

    pub(crate) fn is_parked(&self) -> bool {
        self.state().has(PARKED)
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.state().is_idle()
    }

    pub(crate) fn exited(&self) -> bool {
        self.state().has(EXITED)
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        debug_assert!(
            self.state().has(EXITED),
            "an inbox drops once its lane's worker exited"
        );
    }
}

/// The thread's waits at one cursor that returned in a row as their word had
/// moved: an honest runner, which publishes before its counter, causes at most
/// one; after the fourth, a read that finds no progress fails the association.
#[derive(Default)]
pub(crate) struct Mismatches(u8);

impl Mismatches {
    const LIMIT: u8 = 4;

    pub(crate) fn returned(&mut self, mismatched: bool) {
        self.0 = if mismatched { self.0 + 1 } else { 0 };
    }

    pub(crate) fn exhausted(&self) -> bool {
        self.0 >= Self::LIMIT
    }
}
