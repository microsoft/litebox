// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A runner process's threads (see `litebox_common_vm_abi`, Threads): what
//! each keeps apart from the process, and the calls on them.
//!
//! Every thread shares its process's [`Inner`]; only its registers, FS base,
//! platform state (extended state and GS base), upcall stack, and how it
//! stopped are its own. The main thread serves the process's requests. The
//! threads of a process run in parallel, each on at most one CPU at a time
//! (see `sched`).

use crate::memory::{checked_range, copy_from_user, copy_to_user};
use crate::sched::Parked;
use crate::usage::ThreadUsage;
use crate::{BrokerCall, Flow, Inner, State, Suspended, layout, new_thread, respond, sched};
use alloc::sync::Arc;
use core::cell::{Cell, RefCell, RefMut};
use core::sync::atomic::{AtomicU64, Ordering};
use litebox::utils::TruncateExt as _;
use litebox_broker_vm_kernel::{CONTROL_RING_LAYOUT, EnterError, WaitState};
use litebox_common_linux::PtRegs;
use litebox_common_vm_abi::{
    CloneReply, CloneRequest, FutexOp, FutexReply, FutexRequest, InterruptThreadRequest, NewThread,
    RUNNER_MANAGED_MIN, Registers, Status, USER_END, UserRange,
};
use litebox_platform::time::TimeProvider as _;
use litebox_platform_vm_kernel::cpu::{self, CpuId};
use litebox_platform_vm_kernel::{Instant, UserThreadState};
use spin::mutex::SpinMutex;
use zerocopy::IntoBytes as _;

pub(crate) use litebox_common_vm_abi::MAIN_THREAD as MAIN;

/// Threads a process may have at once, including the main thread; a bound
/// on the kernel memory a process takes for them.
const MAX_THREADS: usize = 256;

pub(crate) struct Thread {
    pub(crate) id: u64,
    /// Borrowed only by the thread's run.
    ctx: RefCell<PtRegs>,
    /// Saved while it does not run.
    pub(crate) fs_base: Cell<usize>,
    /// Borrowed only by the thread's run.
    user_state: RefCell<UserThreadState>,
    /// The CPU running it, which alone touches `ctx` and `user_state`
    /// meanwhile, without the claim; set under the claim that hands it the
    /// thread, and cleared under the one that ends its run, or that finishes
    /// it parked (see `sched`): a parked thread keeps it, though that CPU
    /// moved on.
    pub(crate) running: Cell<Option<CpuId>>,
    /// The rest of its run, if that ended without the claim (see
    /// `sched::Parked`): left by its CPU, holding no claim, for the claim's
    /// next holder. Locked briefly: to move it, or to see whether it is there
    /// ([`Self::cpu_to_interrupt`]).
    pub(crate) parked: SpinMutex<Option<Parked>>,
    pub(crate) slice_end: Cell<Option<Instant>>,
    pub(crate) slice_start: Cell<Instant>,
    pub(crate) upcall_stack: UserRange,
    /// See `litebox_common_vm_abi`, Upcalls. The main thread's comes with
    /// [`CallId::Ready`](litebox_common_vm_abi::CallId::Ready).
    pub(crate) pending_interrupt_addr: Cell<u64>,
    pub(crate) suspended: Cell<Suspended>,
    /// [`CallId::InterruptThread`](litebox_common_vm_abi::CallId::InterruptThread):
    /// deliver an interrupt once it runs.
    pub(crate) kicked: Cell<bool>,
    /// The deadline its timer was to be armed for as it resumed ring 3 had
    /// passed (see `Inner::arm_timer`): its run takes that interrupt at once.
    /// Set under the claim, then, like `ctx`, touched only by its CPU.
    pub(crate) timer_due: Cell<bool>,
    /// [`CallId::ExitThread`](litebox_common_vm_abi::CallId::ExitThread);
    /// never runs again.
    pub(crate) exited: Cell<bool>,
    /// Nanoseconds, for `sched` to pick the thread that used the least.
    pub(crate) cpu_time: Cell<u64>,
    /// Added without the claim, for the claim's holder to fold into `cpu_time`.
    pub(crate) broker_time: Arc<AtomicU64>,
    /// Unlike `cpu_time`, its CPU time as reported (see `usage`).
    pub(crate) usage: ThreadUsage,
}

impl Thread {
    pub(crate) fn main(upcall_stack: UserRange) -> Self {
        Self::new(
            MAIN,
            PtRegs::default(),
            UserThreadState::default(),
            &NewThread {
                upcall_stack,
                ..NewThread::default()
            },
        )
    }

    /// A process clone's main thread (see `crate::fork`): a copy of
    /// `thread`, whose run ended in its `Clone`, on the main thread's upcall
    /// stack, which returns from the call too, with its reply at `slot`.
    /// `pending_interrupt_addr` is the main thread's.
    pub(crate) fn cloned(thread: &Self, slot: u64, pending_interrupt_addr: u64) -> Self {
        let clone = Self::new(
            MAIN,
            thread.ctx_mut().clone(),
            thread.user_state_mut().duplicate(),
            &NewThread {
                fs_base: thread.fs_base.get() as u64,
                upcall_stack: layout::UPCALL_STACK,
                pending_interrupt_addr,
                ..NewThread::default()
            },
        );
        clone
            .suspended
            .set(Suspended::Cloned { slot, thread: MAIN });
        clone
    }

    fn new(id: u64, ctx: PtRegs, user_state: UserThreadState, thread: &NewThread) -> Self {
        Self {
            id,
            ctx: RefCell::new(ctx),
            fs_base: Cell::new(thread.fs_base.trunc()),
            user_state: RefCell::new(user_state),
            running: Cell::new(None),
            parked: SpinMutex::new(None),
            slice_end: Cell::new(None),
            slice_start: Cell::new(Instant::from_nanos(0)),
            upcall_stack: thread.upcall_stack,
            pending_interrupt_addr: Cell::new(thread.pending_interrupt_addr),
            suspended: Cell::new(Suspended::No),
            kicked: Cell::new(false),
            timer_due: Cell::new(false),
            exited: Cell::new(false),
            cpu_time: Cell::new(0),
            broker_time: Arc::default(),
            usage: ThreadUsage::default(),
        }
    }

    pub(crate) fn is_main(&self) -> bool {
        self.id == MAIN
    }

    /// Its registers, for the CPU running it, which alone touches them
    /// meanwhile, without the claim (see [`Self::running`]), or, while none
    /// does, for the claim's holder.
    ///
    /// # Panics
    ///
    /// If another CPU runs it, even in release builds: the borrow would race
    /// that CPU's, as a `RefCell`'s borrow flag is not atomic.
    pub(crate) fn ctx_mut(&self) -> RefMut<'_, PtRegs> {
        self.assert_not_run_elsewhere();
        self.ctx.borrow_mut()
    }

    /// Its platform state, as [`Self::ctx_mut`] its registers.
    pub(crate) fn user_state_mut(&self) -> RefMut<'_, UserThreadState> {
        self.assert_not_run_elsewhere();
        self.user_state.borrow_mut()
    }

    /// See [`Self::ctx_mut`]'s panics.
    fn assert_not_run_elsewhere(&self) {
        assert!(
            self.running.get().is_none_or(|cpu| cpu == cpu::current()),
            "another CPU runs thread {}",
            self.id
        );
    }

    /// The CPU to interrupt for the thread to enter the kernel: the one
    /// running it, unless parked there. Under the claim, so only its CPU
    /// parking it races this, harmlessly: then that CPU, moved on, takes the
    /// interrupt needlessly.
    pub(crate) fn cpu_to_interrupt(&self) -> Option<CpuId> {
        self.running.get().filter(|_| self.parked.lock().is_none())
    }

    pub(crate) fn charge(&self, elapsed: u64) {
        let used = sched::charged(elapsed);
        self.cpu_time.set(self.cpu_time.get().saturating_add(used));
    }

    pub(crate) fn fold_broker_time(&self) {
        let used = self.broker_time.swap(0, Ordering::Relaxed);
        self.cpu_time.set(self.cpu_time.get().saturating_add(used));
    }

    pub(crate) fn add_broker_time(&self, used: u64) {
        self.broker_time.fetch_add(used, Ordering::Relaxed);
    }

    pub(crate) fn start_slice(&self, platform: &litebox_platform_vm_kernel::VmKernel) -> Instant {
        let now = platform.now();
        self.slice_start.set(now);
        now
    }
}

/// A [`FutexOp::Wait`] that did not end at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FutexWait {
    addr: u64,
    deadline: Option<Instant>,
    /// When it began (see [`wake_earliest`]).
    since: Instant,
}

/// Where a [`FutexWait`] stands.
pub(crate) enum FutexState {
    Ended(Result<(), Status>),
    /// Until a wake, an interrupt, or `wake`, if any.
    Blocked {
        wake: Option<Instant>,
    },
}

fn waits_on(thread: &Thread, offset: usize) -> bool {
    matches!(thread.suspended.get(), Suspended::Waiting(wait) if wait.offset() == offset)
}

/// The reply first: the call may read a word the slot overlaps.
fn block(thread: &Thread, slot: u64, suspended: Suspended) -> Flow {
    match copy_to_user(slot, FutexReply { woken: 0 }.as_bytes()) {
        Ok(()) => {
            thread.suspended.set(suspended);
            Flow::Stop
        }
        Err(status) => Flow::Return(Err(status)),
    }
}

/// Ends the waits on `addr` of up to `count` of `threads`, the earliest
/// [`FutexWait::since`] first (ties in any order), whatever the threads'
/// order; how many.
fn wake_earliest(threads: &[Arc<Thread>], addr: u64, count: u64) -> u64 {
    let waiters = || {
        threads
            .iter()
            .filter_map(move |thread| match thread.suspended.get() {
                Suspended::Futex(wait) if wait.addr == addr => Some((wait.since, thread)),
                _ => None,
            })
    };
    let mut woken = 0;
    if count >= threads.len() as u64 {
        // All of them, in one pass.
        for (_, thread) in waiters() {
            thread.suspended.set(Suspended::Woken(Ok(())));
            woken += 1;
        }
    } else {
        while woken < count
            && let Some((_, thread)) = waiters().min_by_key(|&(since, _)| since)
        {
            thread.suspended.set(Suspended::Woken(Ok(())));
            woken += 1;
        }
    }
    woken
}

fn user_address(addr: u64) -> bool {
    (RUNNER_MANAGED_MIN..USER_END).contains(&addr)
}

fn pt_regs(regs: &Registers) -> PtRegs {
    PtRegs {
        r15: regs.r15.trunc(),
        r14: regs.r14.trunc(),
        r13: regs.r13.trunc(),
        r12: regs.r12.trunc(),
        rbp: regs.rbp.trunc(),
        rbx: regs.rbx.trunc(),
        r11: regs.r11.trunc(),
        r10: regs.r10.trunc(),
        r9: regs.r9.trunc(),
        r8: regs.r8.trunc(),
        rax: regs.rax.trunc(),
        rcx: regs.rcx.trunc(),
        rdx: regs.rdx.trunc(),
        rsi: regs.rsi.trunc(),
        rdi: regs.rdi.trunc(),
        orig_rax: regs.orig_rax.trunc(),
        rip: regs.rip.trunc(),
        cs: regs.cs.trunc(),
        eflags: regs.rflags.trunc(),
        rsp: regs.rsp.trunc(),
        ss: regs.ss.trunc(),
    }
}

impl Inner {
    /// The threads that have not exited.
    pub(crate) fn live_threads(&self) -> usize {
        self.threads
            .borrow()
            .iter()
            .filter(|thread| !thread.exited.get())
            .count()
    }

    /// Forgets `thread`, which exited.
    pub(crate) fn reap(&self, thread: &Thread) {
        self.keep_usage(thread);
        self.threads
            .borrow_mut()
            .retain(|other| !core::ptr::eq(Arc::as_ptr(other), thread));
    }

    /// [`CallId::Clone`](litebox_common_vm_abi::CallId::Clone) of a
    /// [`CloneKind::Thread`](litebox_common_vm_abi::CloneKind::Thread), in
    /// the calling thread's entry. The new thread starts as if preempted at
    /// `regs`, with `rax` its ID, and the caller's extended state (as Linux's
    /// `clone` copies it).
    pub(crate) fn clone_thread(&self, r: &CloneRequest) -> Result<CloneReply, Status> {
        if !matches!(*self.state.borrow(), State::Serving { .. }) {
            return Err(Status::Denied);
        }
        let fs_base: usize = r.fs_base.trunc();
        if !(user_address(r.regs.rip) && user_address(r.regs.rsp))
            || (fs_base != 0 && !litebox::arch::x86_64::is_valid_user_fs_base(fs_base))
        {
            return Err(Status::InvalidArgument);
        }
        checked_range(
            r.upcall_stack.start,
            r.upcall_stack.len,
            RUNNER_MANAGED_MIN..USER_END,
        )
        .map_err(|_| Status::InvalidArgument)?;
        let user_state =
            UserThreadState::inherit_running(r.gs_base).ok_or(Status::InvalidArgument)?;
        if self.live_threads() >= MAX_THREADS {
            return Err(Status::NoMemory);
        }
        let id = self.next_thread.get();
        self.next_thread.set(id + 1);
        let ctx = PtRegs {
            rax: id.trunc(),
            ..pt_regs(&r.regs)
        };
        let new = NewThread {
            regs: r.regs,
            fs_base: r.fs_base,
            gs_base: r.gs_base,
            upcall_stack: r.upcall_stack,
            pending_interrupt_addr: r.pending_interrupt_addr,
        };
        let thread = Thread::new(id, ctx, user_state, &new);
        thread.suspended.set(Suspended::Preempted);
        self.threads.borrow_mut().push(new_thread(thread));
        self.share_cpu();
        log::debug!("thread {id} created");
        Ok(CloneReply { thread: id })
    }

    /// [`CallId::ExitThread`](litebox_common_vm_abi::CallId::ExitThread)'s
    /// `clear`, once `thread` is gone.
    ///
    /// The thread may have taken an interrupt for notifications in the
    /// runner's own code, which left them to its next guest entry, which
    /// never comes: another thread is interrupted for them, at once if it
    /// runs on another CPU, else as it next resumes (a waiting one sees them
    /// anyway, see `Inner::take_interrupt`).
    pub(crate) fn exit_thread(&self, thread: &Thread, clear: u64) {
        thread.exited.set(true);
        thread.suspended.set(Suspended::No);
        if self.broker.has_notifications() {
            self.notified.set(true);
            self.interrupt_running();
        }
        // Not on the broker's control ring, whose words are its futex's.
        if clear != 0
            && clear.is_multiple_of(4)
            && !layout::BROKER_CONTROL_RING.contains(clear)
            && copy_to_user(clear, &0u32.to_ne_bytes()).is_ok()
        {
            self.futex_wake(clear, u64::MAX);
        }
        // The one left may be in a ring Wait that is now `Stalled`: a CPU polls it
        // again.
        if self.live_threads() == 1
            && self.threads.borrow().iter().any(|other| {
                matches!(other.suspended.get(), Suspended::Waiting(wait) if wait.may_stall())
            })
        {
            self.share();
        }
        log::debug!("thread {} exited", thread.id);
    }

    pub(crate) fn futex(&self, thread: &Thread, r: &FutexRequest, slot: u64) -> Flow {
        let unused = match r.op {
            FutexOp::Wait => r.count,
            FutexOp::Wake => u64::from(r.expected) | r.deadline,
        };
        if !r.addr.is_multiple_of(4) || unused != 0 {
            return Flow::Return(Err(Status::InvalidArgument));
        }
        let ring = layout::BROKER_CONTROL_RING;
        if ring.contains(r.addr) {
            let offset = (r.addr - ring.start).trunc();
            return self
                .ring_futex(thread, offset, r, slot)
                .unwrap_or_else(|error| match error {
                    EnterError::Status(status) => Flow::Return(Err(status)),
                    EnterError::Failed => {
                        self.kill("broker association failed");
                        Flow::Stop
                    }
                });
        }
        match r.op {
            FutexOp::Wait => match self.futex_wait(thread, r) {
                Ok(Some(wait)) => block(thread, slot, Suspended::Futex(wait)),
                result => respond(r, slot, result.map(|_| FutexReply { woken: 0 })),
            },
            FutexOp::Wake => {
                let woken = self.futex_wake(r.addr, r.count);
                respond(r, slot, Ok(FutexReply { woken }))
            }
        }
    }

    fn ring_futex(
        &self,
        thread: &Thread,
        offset: usize,
        r: &FutexRequest,
        slot: u64,
    ) -> Result<Flow, EnterError> {
        if r.op == FutexOp::Wait {
            let deadline = (r.deadline != 0).then(|| Instant::from_nanos(r.deadline));
            let wait = self.broker.wait(offset, r.expected, deadline)?;
            return match self.broker.poll_wait(&wait, self.live_threads() == 1) {
                WaitState::Ended(ended) => {
                    ended.map(|()| respond(r, slot, Ok(FutexReply { woken: 0 })))
                }
                WaitState::Blocked { .. } => Ok(block(thread, slot, Suspended::Waiting(wait))),
            };
        }
        // Replies before it wakes: one whose reply cannot be written wakes nobody.
        let broker = self.broker.wake(offset, r.count)?;
        // There, a Wake only publishes (see `litebox_common_vm_abi`).
        let rest = if offset == CONTROL_RING_LAYOUT.notifications().consumer_wake_offset() {
            0
        } else {
            r.count - u64::from(broker.is_some())
        };
        let waiting = |other: &&Arc<Thread>| waits_on(other, offset);
        let waits = (self.threads.borrow().iter().filter(waiting).count() as u64).min(rest);
        let woken = u64::from(broker.is_some()) + waits;
        copy_to_user(slot, FutexReply { woken }.as_bytes()).map_err(EnterError::Status)?;
        // Not a success for a failed association.
        if self.broker.has_failed() {
            return Err(EnterError::Failed);
        }
        if r.count != 0 && CONTROL_RING_LAYOUT.demand_wake_offset() == Some(offset) {
            self.broker.demand_lanes()?;
        }
        for other in self
            .threads
            .borrow()
            .iter()
            .filter(waiting)
            .take(waits.trunc())
        {
            other.suspended.set(Suspended::Woken(Ok(())));
        }
        if waits != 0 {
            self.share_cpu();
        }
        Ok(match broker {
            Some(ticket) => {
                thread
                    .suspended
                    .set(Suspended::InBroker(BrokerCall::Wake(ticket)));
                Flow::Stop
            }
            None => Flow::Return(Ok(())),
        })
    }

    fn futex_wait(&self, thread: &Thread, r: &FutexRequest) -> Result<Option<FutexWait>, Status> {
        let word = copy_from_user(r.addr, 4)?;
        if *word != r.expected.to_ne_bytes() {
            return Ok(None);
        }
        let wait = FutexWait {
            addr: r.addr,
            deadline: (r.deadline != 0).then(|| Instant::from_nanos(r.deadline)),
            since: self.platform.now(),
        };
        match self.poll_futex(thread, &wait) {
            FutexState::Ended(result) => result.map(|()| None),
            FutexState::Blocked { .. } => Ok(Some(wait)),
        }
    }

    pub(crate) fn poll_futex(&self, thread: &Thread, wait: &FutexWait) -> FutexState {
        self.broker.poll_events();
        if self.take_interrupt(thread) {
            return FutexState::Ended(Err(Status::Interrupted));
        }
        let now = self.platform.now();
        if wait.deadline.is_some_and(|deadline| now >= deadline) {
            return FutexState::Ended(Err(Status::TimedOut));
        }
        let wake = [wait.deadline, self.armed_deadline.get()]
            .into_iter()
            .flatten()
            .min();
        FutexState::Blocked { wake }
    }

    /// Whether `thread` would take an interrupt now: it was kicked, which
    /// the interrupt that it then takes once it resumes consumes (a wait ends
    /// in the runner's own code, which may need it later, e.g., for the
    /// guest's next entry); or the process has notifications to receive or
    /// its deadline passed, which this consumes. Notifications are by the
    /// ring's state, not by their publication, which an earlier interrupt may
    /// have been for: one that came while the runner ran its own code, which
    /// leaves them to the guest's next entry, not to a wait.
    fn take_interrupt(&self, thread: &Thread) -> bool {
        if thread.kicked.get() {
            return true;
        }
        if self.broker.take_published() {
            self.notified.set(true);
        }
        if self.broker.has_notifications() {
            // The runner receives them next.
            self.notified.set(false);
            return true;
        }
        self.expire_deadline()
    }

    /// Whether the process's deadline
    /// ([`CallId::SetTimer`](litebox_common_vm_abi::CallId::SetTimer)) has
    /// passed. Then every thread takes an interrupt as it next runs, as for a
    /// process-directed signal, a thread waiting ending its wait first. One
    /// thread alone may be unable to act on it (e.g., the runner's main
    /// thread, once the guest's has exited).
    pub(crate) fn expire_deadline(&self) -> bool {
        let now = self.platform.now();
        if self
            .armed_deadline
            .get()
            .is_none_or(|deadline| deadline > now)
        {
            return false;
        }
        self.armed_deadline.set(None);
        for thread in self.threads.borrow().iter() {
            if thread.exited.get() {
                continue;
            }
            thread.kicked.set(true);
            if let Suspended::Futex(_) = thread.suspended.get() {
                thread
                    .suspended
                    .set(Suspended::Woken(Err(Status::Interrupted)));
            }
        }
        self.share_cpu();
        true
    }

    /// Wakes up to `count` threads waiting on `addr`; how many.
    pub(crate) fn futex_wake(&self, addr: u64, count: u64) -> u64 {
        let woken = wake_earliest(&self.threads.borrow(), addr, count);
        if woken != 0 {
            self.share_cpu();
        }
        woken
    }

    /// [`CallId::InterruptThread`](litebox_common_vm_abi::CallId::InterruptThread).
    pub(crate) fn interrupt_thread(&self, r: InterruptThreadRequest) -> Result<(), Status> {
        let threads = self.threads.borrow();
        let thread = threads
            .iter()
            .find(|thread| thread.id == r.thread && !thread.exited.get())
            .ok_or(Status::InvalidArgument)?;
        // Delivered as it next runs (see `Inner::rearm_timer`), even if this
        // ends its wait: the runner may be waiting in its own code, which it
        // returns to. At once on another CPU, which it interrupts.
        thread.kicked.set(true);
        if let Suspended::Futex(_) = thread.suspended.get() {
            thread
                .suspended
                .set(Suspended::Woken(Err(Status::Interrupted)));
            self.share_cpu();
        }
        if let Some(cpu) = thread.cpu_to_interrupt()
            && cpu != cpu::current()
        {
            cpu::interrupt([cpu]);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// `thread` begins to wait on `addr` at `since`.
    fn wait(thread: &Thread, addr: u64, since: u64) {
        let wait = FutexWait {
            addr,
            deadline: None,
            since: Instant::from_nanos(since),
        };
        thread.suspended.set(Suspended::Futex(wait));
    }

    /// Which of `threads` a wake ended, which then run on.
    fn take_woken(threads: &[Arc<Thread>]) -> Vec<usize> {
        let mut woken = Vec::new();
        for (i, thread) in threads.iter().enumerate() {
            if thread.suspended.get() == Suspended::Woken(Ok(())) {
                thread.suspended.set(Suspended::No);
                woken.push(i);
            }
        }
        woken
    }

    #[test]
    fn a_futex_wake_ends_the_earliest_waits_on_its_word() {
        const A: u64 = 0x1000;
        const B: u64 = 0x2000;
        let threads: Vec<_> = (0..6)
            .map(|_| new_thread(Thread::main(UserRange::default())))
            .collect();
        // In another order than the threads'; 1 and 4 tie.
        wait(&threads[3], A, 10);
        wait(&threads[5], B, 20);
        wait(&threads[1], A, 30);
        wait(&threads[4], A, 30);
        assert_eq!(wake_earliest(&threads, A, 0), 0);
        assert_eq!(wake_earliest(&threads, A, 1), 1);
        assert_eq!(take_woken(&threads), [3]);
        // Waiting again, it is the latest.
        wait(&threads[3], A, 40);
        assert_eq!(wake_earliest(&threads, A, 2), 2);
        assert_eq!(take_woken(&threads), [1, 4]);
        assert_eq!(wake_earliest(&threads, B, 5), 1);
        assert_eq!(take_woken(&threads), [5]);
        // A tie split by the count: either.
        wait(&threads[0], A, 50);
        wait(&threads[2], A, 50);
        assert_eq!(wake_earliest(&threads, A, 2), 2);
        assert!(matches!(take_woken(&threads)[..], [0 | 2, 3]));
        wait(&threads[1], A, 60);
        assert_eq!(wake_earliest(&threads, A, u64::MAX), 2);
        assert!(matches!(take_woken(&threads)[..], [0, 1] | [1, 2]));
    }
}
