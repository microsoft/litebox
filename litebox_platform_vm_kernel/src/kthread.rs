// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Preemptible kernel threads. A thread runs with interrupts enabled but in
//! [`NoPreempt`] sections, so it is never preempted holding a kernel-grade
//! lock. It may resume on another CPU: it holds nothing tied to a CPU, and
//! reads per-CPU variables only in `with_this_cpu`. It runs on whatever page
//! table is loaded, and reaches user memory only through kernel mappings.
//!
//! No wake is lost: a thread registers ([`WaitQueue::prepare`]), then checks
//! what it waits for, then sleeps unless woken since it registered.

use crate::Instant;
use crate::mm::MemoryProvider as _;
use crate::per_cpu::{self, PerCpuVariables, PerCpuVariablesAsm, with_per_cpu_variables};
use crate::preempt::{KernelMutex, NoPreempt, Sections};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use core::cell::Cell;
use core::marker::PhantomData;
use core::num::NonZeroUsize;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use litebox_common_linux::PAGE_SIZE;
use litebox_platform::sync::{ImmediatelyWokenUp, RawMutex as _};
use litebox_platform::time::{Instant as _, TimeProvider as _};

/// Over three times the deepest broker work measured, interrupts included.
#[cfg(debug_assertions)]
const STACK_SIZE: usize = 63 * PAGE_SIZE;
#[cfg(not(debug_assertions))]
const STACK_SIZE: usize = 15 * PAGE_SIZE;

const STACK_ALLOCATION: usize = PAGE_SIZE + STACK_SIZE;
const _: () = assert!(STACK_ALLOCATION.is_power_of_two());

const STACK_ORDER: u32 = (STACK_ALLOCATION / PAGE_SIZE).ilog2();

const CONTROL_OFFSET: usize = (STACK_ALLOCATION - size_of::<Control>()) & !63;

struct Kthreads {
    live: AtomicUsize,
    stacks: AtomicUsize,
    base_table: spin::Once<&'static crate::mm::PageTable<PAGE_SIZE>>,
    preemption: spin::Once<&'static dyn Preemption>,
}

static KTHREADS: Kthreads = Kthreads {
    live: AtomicUsize::new(0),
    stacks: AtomicUsize::new(0),
    base_table: spin::Once::new(),
    preemption: spin::Once::new(),
};

pub(crate) fn init(base_table: &'static crate::mm::PageTable<PAGE_SIZE>) {
    let mut installed = false;
    KTHREADS.base_table.call_once(|| {
        installed = true;
        base_table
    });
    assert!(installed, "the kernel threads' page table is already set");
}

fn base_table() -> &'static crate::mm::PageTable<PAGE_SIZE> {
    KTHREADS
        .base_table
        .get()
        .expect("kernel threads run once the kernel booted")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    Interrupt,
    SafePoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Preempt(Option<Instant>),
    Continue(Option<Instant>),
}

pub trait Preemption: Sync {
    fn check(&self, point: Point, slice_end: Option<Instant>) -> Check;

    fn end_slice(&self, slice_end: Option<Instant>) -> Instant;

    fn start(&self, slice_end: Instant);
}

/// # Panics
///
/// On a second call.
pub fn set_preemption(preemption: &'static dyn Preemption) {
    let mut installed = false;
    KTHREADS.preemption.call_once(|| {
        installed = true;
        preemption
    });
    assert!(installed, "the kernel threads' preemption is already set");
}

pub fn live() -> usize {
    KTHREADS.live.load(Ordering::SeqCst)
}

pub fn stacks() -> usize {
    KTHREADS.stacks.load(Ordering::SeqCst)
}

fn with_this_cpu<F, R>(f: F) -> R
where
    F: FnOnce(&PerCpuVariables) -> R,
    R: 'static,
{
    let _no_preempt = NoPreempt::new();
    with_per_cpu_variables(f)
}

/// One load, so a preemption cannot split it: a preempted thread resumes on a
/// CPU whose slot holds it.
fn current() -> Option<StackRef> {
    let control: usize;
    // Safety: in kernel mode, GS's base is the CPU's variables
    // (`per_cpu::install`), whose slot is a `usize` at this offset; a load.
    unsafe {
        core::arch::asm!(
            "mov {control}, gs:[{offset}]",
            control = out(reg) control,
            offset = const { PerCpuVariablesAsm::kthread_offset() },
            options(nostack, preserves_flags, readonly),
        );
    }
    NonNull::new(core::ptr::with_exposed_provenance_mut(control)).map(StackRef)
}

pub fn in_kthread() -> bool {
    current().is_some()
}

pub fn local() -> usize {
    current().map_or(0, |running| running.control().local.get())
}

/// # Safety
///
/// The word has one user, the kernel broker's `serving`, which dereferences
/// what it holds: no other code may set it.
///
/// # Panics
///
/// Outside a thread.
pub unsafe fn set_local(word: usize) {
    current()
        .expect("a kernel thread runs")
        .control()
        .local
        .set(word);
}

/// The running thread is neither preempted nor moved to another CPU until
/// this drops, with interrupts enabled (Linux's `preempt_disable`), e.g., to
/// wait for a TLB shootdown on a per-CPU request. A no-op outside a thread.
#[must_use = "the thread is pinned until this drops"]
pub(crate) struct Pinned {
    thread: Option<StackRef>,
    _cpu: PhantomData<*const ()>,
}

pub(crate) fn pin() -> Pinned {
    // Before `init`, the per-CPU variables may not be installed.
    let thread = KTHREADS.base_table.get().and_then(|_| current());
    if let Some(thread) = thread {
        // The interrupt handler reads it (see `decide`): with interrupts off,
        // which also orders it before what the pin covers.
        let pinned = &thread.control().pinned;
        x86_64::instructions::interrupts::without_interrupts(|| pinned.set(pinned.get() + 1));
    }
    Pinned {
        thread,
        _cpu: PhantomData,
    }
}

impl Drop for Pinned {
    fn drop(&mut self) {
        let Some(thread) = self.thread else {
            return;
        };
        let control = thread.control();
        let enabled = x86_64::instructions::interrupts::are_enabled();
        // As in `pin`.
        let deferred = x86_64::instructions::interrupts::without_interrupts(|| {
            control.pinned.set(control.pinned.get() - 1);
            if control.pinned.get() == 0 && enabled {
                control.deferred.take()
            } else {
                None
            }
        });
        if let Some(point) = deferred {
            check(point);
        }
    }
}

pub(crate) fn begin_section(enabled: bool) -> bool {
    // Before `init`, the per-CPU variables may not be installed.
    if KTHREADS.base_table.get().is_none() {
        return false;
    }
    let Some(running) = current() else {
        return false;
    };
    let sections = &running.control().sections;
    let mut counted = sections.get();
    counted.begin(enabled);
    sections.set(counted);
    true
}

pub(crate) fn end_section() -> bool {
    let running = current().expect("a thread's section ends in the thread");
    let sections = &running.control().sections;
    let mut counted = sections.get();
    let enable = counted.end();
    sections.set(counted);
    enable
}

pub struct Stack(StackRef);

// Safety: a stack, and the stopped thread on it, are touched only through
// their owner, which the kernel moves between CPUs; a stopped thread holds
// nothing tied to a CPU.
unsafe impl Send for Stack {}

impl Stack {
    /// # Panics
    ///
    /// In a thread.
    pub fn allocate() -> Option<Self> {
        assert!(!in_kthread(), "a kernel thread allocates a stack");
        let base = crate::VmKernel::mem_allocate_pages(STACK_ORDER)?;
        // Safety: the block's first page, unused, which `drop` maps back
        // before it frees the block.
        unsafe { per_cpu::unmap_guard(base_table(), base as usize) };
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "the block is page-aligned, and `CONTROL_OFFSET` a multiple of 64"
        )]
        let control = NonNull::new(base.wrapping_add(CONTROL_OFFSET).cast::<Control>())
            .expect("an allocated block is not at address zero");
        // Safety: in the block, aligned (see above), and unused.
        unsafe {
            control.write(Control {
                rsp: Cell::new(0),
                state: Cell::new(State::Finished),
                work: Cell::new(None),
                deadline: Cell::new(None),
                local: Cell::new(0),
                sections: Cell::new(Sections::default()),
                pinned: Cell::new(0),
                deferred: Cell::new(None),
                waker: Arc::default(),
                slept_after: Cell::new(0),
                flushed: AtomicU64::new(crate::cpu::current().bit()),
            });
        }
        KTHREADS.stacks.fetch_add(1, Ordering::SeqCst);
        Some(Self(StackRef(control)))
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        let stack = self.0;
        assert_eq!(
            stack.control().state.get(),
            State::Finished,
            "a kernel thread that did not finish was dropped"
        );
        debug_assert!(!in_kthread(), "a kernel thread frees a stack");
        let base = stack.base();
        // Safety: no thread is on it; the control block's last use.
        unsafe { core::ptr::drop_in_place(stack.0.as_ptr()) };
        // Safety: the guard `allocate` unmapped, of this block.
        unsafe { per_cpu::restore_guard(base_table(), base) };
        // Safety: allocated with this order, and no longer used.
        unsafe { crate::VmKernel::mem_free_pages(base as *mut u8, STACK_ORDER) };
        KTHREADS.stacks.fetch_sub(1, Ordering::SeqCst);
    }
}

#[must_use = "a thread must be run until it finishes"]
pub struct Kthread(Stack);

#[must_use = "a thread that did not finish must be run again"]
pub enum Ran {
    Finished(Stack),
    Slept(Kthread),
    Parked(Kthread),
    Preempted(Kthread),
}

impl Kthread {
    pub fn new(stack: Stack, work: Box<dyn FnOnce() + Send>) -> Self {
        let control = stack.0.control();
        debug_assert_eq!(
            Arc::strong_count(&control.waker),
            1,
            "a kernel thread's wait queue registration outlived it"
        );
        control.work.set(Some(work));
        control.deadline.set(None);
        control.local.set(0);
        control.sections.set(Sections::default());
        control.pinned.set(0);
        control.deferred.set(None);
        control.state.set(State::New);
        control.rsp.set(initial_rsp(stack.0.0.as_ptr() as usize));
        KTHREADS.live.fetch_add(1, Ordering::SeqCst);
        Self(stack)
    }

    pub fn is_due(&self, now: Instant) -> bool {
        let control = self.0.0.control();
        match control.state.get() {
            State::Slept(_) => {
                control.waker.wakes() != control.slept_after.get()
                    || control
                        .deadline
                        .get()
                        .is_some_and(|deadline| now >= deadline)
            }
            State::New | State::Parked | State::Preempted => true,
            State::Running | State::Finished => unreachable!("a thread that runs has no handle"),
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        let control = self.0.0.control();
        matches!(control.state.get(), State::Slept(_))
            .then(|| control.deadline.get())
            .flatten()
    }

    /// The queue whose producer may run before this sleep is published.
    pub fn handoff(&self) -> Option<WaitKey<'_>> {
        let control = self.0.0.control();
        let State::Slept(Some(queue)) = control.state.get() else {
            return None;
        };
        Some(WaitKey {
            queue,
            caller: &control.waker,
        })
    }

    /// # Panics
    ///
    /// In a thread or a user thread's run, or with interrupts enabled.
    pub fn run(self, slice_end: Option<Instant>) -> (Ran, Option<Instant>) {
        let stack = self.0;
        assert!(
            !x86_64::instructions::interrupts::are_enabled(),
            "a thread is run with interrupts disabled"
        );
        let control = stack.0.control();
        let runner_rsp = with_per_cpu_variables(|pcv| {
            let (cpu, runner_rsp) =
                pcv.set_kthread(stack.0.0.as_ptr().expose_provenance(), slice_end);
            let cpu = cpu.bit();
            // Unmapping the guard flushed only the allocating CPU's TLB.
            if control.flushed.fetch_or(cpu, Ordering::Relaxed) & cpu == 0 {
                x86_64::instructions::tlb::flush(x86_64::VirtAddr::new(stack.0.base() as u64));
            }
            if let (Some(preemption), Some(slice_end)) = (KTHREADS.preemption.get(), slice_end) {
                preemption.start(slice_end);
            }
            runner_rsp
        });
        control.state.set(State::Running);
        // Safety: the thread's stack pointer, initial or saved by `switch`, on
        // its stack, which `stack` keeps allocated.
        unsafe { switch(runner_rsp, control.rsp.get()) };
        let slice_end = with_per_cpu_variables(PerCpuVariables::clear_kthread);
        let ran = match control.state.get() {
            State::Slept(_) => Ran::Slept(Self(stack)),
            State::Parked => Ran::Parked(Self(stack)),
            State::Preempted => Ran::Preempted(Self(stack)),
            State::Finished => {
                KTHREADS.live.fetch_sub(1, Ordering::SeqCst);
                Ran::Finished(stack)
            }
            State::New | State::Running => unreachable!("a thread stopped running"),
        };
        (ran, slice_end)
    }
}

pub fn safe_point() {
    if !x86_64::instructions::interrupts::are_enabled() {
        return;
    }
    check(Point::SafePoint);
}

fn check(point: Point) {
    with_this_cpu(|pcv| {
        if decide(pcv, point) {
            stop(State::Preempted, None);
        }
    });
}

pub fn yield_due() -> bool {
    if !x86_64::instructions::interrupts::are_enabled() {
        return false;
    }
    with_this_cpu(|pcv| {
        let due = decide(pcv, Point::SafePoint);
        if due {
            end_slice(pcv);
        }
        due
    })
}

/// # Panics
///
/// With interrupts disabled.
pub fn park() {
    assert!(
        x86_64::instructions::interrupts::are_enabled(),
        "a kernel thread parks in a section with interrupts disabled"
    );
    stop(State::Parked, None);
}

pub(crate) fn interrupted() {
    with_per_cpu_variables(|pcv| {
        if current().is_some() && decide(pcv, Point::Interrupt) {
            stop(State::Preempted, None);
        }
    });
}

fn decide(pcv: &PerCpuVariables, point: Point) -> bool {
    let Some(preemption) = KTHREADS.preemption.get() else {
        return false;
    };
    let thread = current().expect("only a thread is checked");
    let control = thread.control();
    if control.pinned.get() > 0 {
        if control.deferred.get() != Some(Point::Interrupt) {
            control.deferred.set(Some(point));
        }
        return false;
    }
    pcv.kthread.checking.set(true);
    let check = preemption.check(point, pcv.kthread.slice_end.get());
    pcv.kthread.checking.set(false);
    let (Check::Preempt(slice_end) | Check::Continue(slice_end)) = check;
    pcv.kthread.slice_end.set(slice_end);
    matches!(check, Check::Preempt(_))
}

fn end_slice(pcv: &PerCpuVariables) {
    let Some(preemption) = KTHREADS.preemption.get() else {
        return;
    };
    if current().is_some() && !pcv.kthread.checking.get() {
        let slice_end = preemption.end_slice(pcv.kthread.slice_end.get());
        pcv.kthread.slice_end.set(Some(slice_end));
    }
}

pub struct WaitQueue(Waiters);

/// A synchronous wait borrowed from a stopped thread. Its registration
/// keeps the queue in place until the thread resumes. The address is only
/// compared, never dereferenced, and the key cannot outlive the stop.
#[derive(Clone, Copy)]
pub struct WaitKey<'a> {
    queue: NonZeroUsize,
    caller: &'a Waker,
}

impl WaitKey<'_> {
    pub fn matches(self, queue: &WaitQueue) -> bool {
        self.queue == NonNull::from(&queue.0).addr()
    }
}

impl Default for WaitQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl WaitQueue {
    pub const fn new() -> Self {
        Self(Waiters::new())
    }

    /// A thread may hold several registrations (e.g., a lock its check takes
    /// sleeps): none erases another's wake.
    ///
    /// # Panics
    ///
    /// Outside a thread.
    pub fn prepare(&self) -> Prepared<'_> {
        let waker = current()
            .expect("only a kernel thread waits on a queue")
            .control()
            .waker
            .clone();
        Prepared {
            registration: self.0.register(waker),
            _thread: PhantomData,
        }
    }

    /// Wake the single caller of a synchronous service. If its scheduler is
    /// about to inspect this very wait, there is no need to interrupt an idle
    /// CPU or cut the caller's own remaining slice short.
    pub fn wake_caller(&self, handoff: Option<WaitKey<'_>>) {
        if let Some(key) = handoff.filter(|key| key.matches(self)) {
            // Signal exactly this sleeper. As after a timeout, dropping its
            // registration on resumption removes its entry from the queue.
            key.caller.wake();
        } else {
            self.wake(1);
        }
    }

    pub fn wake(&self, n: usize) -> usize {
        let woken = self.0.wake(n);
        if woken != 0 {
            with_this_cpu(|pcv| {
                if crate::cpu::wake_idle_or_resched() {
                    end_slice(pcv);
                }
            });
        }
        woken
    }
}

/// Not `Send`: only the thread it registered may sleep with it.
#[must_use = "check the condition, then sleep"]
pub struct Prepared<'q> {
    registration: Registration<'q>,
    _thread: PhantomData<*const ()>,
}

// `Prepared` is not `Send`: if it were, the call below would be ambiguous.
const _: fn() = || {
    trait AmbiguousIfSend<A> {
        fn some_item() {}
    }
    impl<T: ?Sized> AmbiguousIfSend<()> for T {}
    struct IfSend;
    impl<T: ?Sized + Send> AmbiguousIfSend<IfSend> for T {}
    let _ = <Prepared<'static> as AmbiguousIfSend<_>>::some_item;
};

impl Prepared<'_> {
    /// # Panics
    ///
    /// With interrupts disabled.
    pub fn sleep(self, deadline: Option<Instant>) {
        self.sleep_inner(deadline, None);
    }

    /// Sleep as usual, but invite the scheduler to run this queue's producer
    /// in the remaining slice before putting the sleeper on the run queue.
    ///
    /// # Panics
    ///
    /// With interrupts disabled.
    pub fn sleep_with_handoff(self, deadline: Instant) {
        let key = NonNull::from(self.registration.waiters).addr();
        self.sleep_inner(Some(deadline), Some(key));
    }

    fn sleep_inner(self, deadline: Option<Instant>, handoff: Option<NonZeroUsize>) {
        assert!(
            x86_64::instructions::interrupts::are_enabled(),
            "a kernel thread sleeps in a section with interrupts disabled"
        );
        let registration = &self.registration;
        if !registration.is_woken() {
            current()
                .expect("a registered kernel thread sleeps")
                .control()
                .slept_after
                .set(registration.seen);
            stop(State::Slept(handoff), deadline);
        }
    }
}

impl crate::RawMutex {
    pub(crate) fn sleep(
        &self,
        val: u32,
        started: Option<&'static crate::VmKernel>,
    ) -> Result<(), ImmediatelyWokenUp> {
        // The boot self-check's threads run before the clock may be read.
        let mut warn_at = started.map(|platform| {
            let at = platform
                .now()
                .checked_add(crate::LOCK_WARNING)
                .expect("the clock is far from overflowing");
            (platform, at)
        });
        let mut slept = false;
        loop {
            let prepared = self.waiters.prepare();
            if self.underlying_atomic().load(Ordering::SeqCst) != val {
                return if slept {
                    Ok(())
                } else {
                    Err(ImmediatelyWokenUp)
                };
            }
            prepared.sleep(warn_at.map(|(_, at)| at));
            slept = true;
            match warn_at {
                Some((platform, at)) if platform.now() >= at => {
                    litebox_util_log::warn!(
                        lock:? = core::ptr::from_ref(self),
                        waited:? = crate::LOCK_WARNING;
                        "still sleeping for a lock: a deadlock? (see `RawMutex`)"
                    );
                    warn_at = None;
                }
                _ => return Ok(()),
            }
        }
    }
}

pub(crate) struct KthreadCpu {
    pub(crate) runner_rsp: Cell<usize>,
    pub(crate) slice_end: Cell<Option<Instant>>,
    checking: Cell<bool>,
}

impl KthreadCpu {
    pub(crate) const fn new() -> Self {
        Self {
            runner_rsp: Cell::new(0),
            slice_end: Cell::new(None),
            checking: Cell::new(false),
        }
    }
}

struct Control {
    rsp: Cell<usize>,
    state: Cell<State>,
    work: Cell<Option<Box<dyn FnOnce() + Send>>>,
    deadline: Cell<Option<Instant>>,
    local: Cell<usize>,
    sections: Cell<Sections>,
    pinned: Cell<usize>,
    /// The preemption check skipped while pinned, to replay as it ends: an
    /// interrupt's, if any (it also rearms the timer it spent).
    deferred: Cell<Option<Point>>,
    waker: Arc<Waker>,
    slept_after: Cell<u64>,
    flushed: AtomicU64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    New,
    Running,
    Slept(Option<NonZeroUsize>),
    Parked,
    Preempted,
    Finished,
}

#[derive(Clone, Copy)]
struct StackRef(NonNull<Control>);

impl StackRef {
    fn control(&self) -> &Control {
        // Safety: allocated, with its control block, as long as its `Stack`
        // is.
        unsafe { self.0.as_ref() }
    }

    fn base(self) -> usize {
        self.0.as_ptr() as usize - CONTROL_OFFSET
    }
}

#[derive(Default)]
struct Waker {
    wakes: AtomicU64,
}

impl Waker {
    fn wakes(&self) -> u64 {
        self.wakes.load(Ordering::Acquire)
    }

    fn wake(&self) {
        // After what the thread waits for happened, which it then sees.
        self.wakes.fetch_add(1, Ordering::Release);
    }
}

fn stop(state: State, deadline: Option<Instant>) {
    with_this_cpu(|pcv| {
        let stack = current().expect("only a kernel thread stops");
        let control = stack.control();
        control.deadline.set(deadline);
        control.state.set(state);
        // Safety: the runner's stack pointer was saved by `switch` in
        // `Kthread::run`, whose stack waits there; this thread's stack stays
        // allocated until it finishes.
        unsafe { switch(control.rsp.as_ptr(), pcv.kthread.runner_rsp.get()) };
    });
}

struct Waiters {
    queue: KernelMutex<Entries>,
}

struct Entries {
    next: u64,
    waiting: VecDeque<(u64, Arc<Waker>)>,
}

impl Waiters {
    const fn new() -> Self {
        Self {
            queue: KernelMutex::new(Entries {
                next: 0,
                waiting: VecDeque::new(),
            }),
        }
    }

    fn register(&self, waiter: Arc<Waker>) -> Registration<'_> {
        let mut queue = self.queue.lock();
        let id = queue.next;
        queue.next += 1;
        // Under the lock: only wakes before, which the check sees, are not
        // this registration's.
        let seen = waiter.wakes();
        queue.waiting.push_back((id, waiter.clone()));
        Registration {
            waiters: self,
            waiter,
            seen,
            id,
        }
    }

    fn wake(&self, n: usize) -> usize {
        let mut queue = self.queue.lock();
        let woken = n.min(queue.waiting.len());
        for (_, waiter) in queue.waiting.drain(..woken) {
            waiter.wake();
        }
        woken
    }
}

struct Registration<'q> {
    waiters: &'q Waiters,
    waiter: Arc<Waker>,
    seen: u64,
    id: u64,
}

impl Registration<'_> {
    fn is_woken(&self) -> bool {
        self.waiter.wakes() != self.seen
    }
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        let mut queue = self.waiters.queue.lock();
        if let Some(at) = queue.waiting.iter().position(|&(id, _)| id == self.id) {
            queue.waiting.remove(at);
        }
    }
}

fn initial_rsp(stack_top: usize) -> usize {
    const REGISTERS: usize = 6;
    let rsp = stack_top - (REGISTERS + 3) * 8;
    debug_assert_eq!(rsp % 16, 8);
    let frame = rsp as *mut usize;
    // Safety: below the control block, in the new thread's stack, unused.
    unsafe {
        for register in 0..REGISTERS {
            frame.add(register).write(0);
        }
        frame
            .add(REGISTERS)
            .write(kthread_entry as *const () as usize);
    }
    rsp
}

/// # Safety
///
/// `load` must be a stack pointer saved by this function (or `initial_rsp`'s)
/// on a live stack.
#[unsafe(naked)]
unsafe extern "C" fn switch(save: *mut usize, load: usize) {
    core::arch::naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi], rsp",
        "mov rsp, rsi",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
    );
}

#[unsafe(naked)]
unsafe extern "C" fn kthread_entry() -> ! {
    core::arch::naked_asm!("call {main}", "ud2", main = sym kthread_main);
}

extern "C" fn kthread_main() -> ! {
    let stack = current().expect("a kernel thread runs");
    let work = stack.control().work.take().expect("the thread's work");
    x86_64::instructions::interrupts::enable();
    work();
    stop(State::Finished, None);
    unreachable!("a finished kernel thread ran again");
}

#[cfg(debug_assertions)]
pub(crate) fn self_check() {
    use x86_64::structures::paging::Page;
    let guarded = |base: usize| {
        !base_table().is_present(Page::containing_address(x86_64::VirtAddr::new(base as u64)))
    };
    let stack = Stack::allocate().expect("a stack");
    let base = stack.0.base();
    assert!(guarded(base), "a new stack's guard is unmapped");
    assert_eq!(stacks(), 1);
    drop(stack);
    assert!(!guarded(base), "a freed stack's guard is mapped again");
    assert_eq!(stacks(), 0);
}

#[cfg(test)]
mod tests {
    use super::{WaitKey, WaitQueue, Waiters, Waker};
    use alloc::sync::Arc;
    use core::ptr::NonNull;

    #[test]
    fn a_direct_reply_signals_only_the_borrowed_sleeper() {
        let queue = WaitQueue::new();
        let other = queue.0.register(Arc::default());
        let caller = queue.0.register(Arc::default());
        let key = WaitKey {
            queue: NonNull::from(caller.waiters).addr(),
            caller: &caller.waiter,
        };
        assert!(!key.matches(&WaitQueue::new()));
        queue.wake_caller(Some(key));
        assert!(caller.is_woken());
        assert!(!other.is_woken());
        drop(caller);
        assert_eq!(queue.0.wake(2), 1);
        assert!(other.is_woken());
    }

    #[test]
    fn a_nested_registration_erases_no_wake() {
        let (outer, inner) = (Waiters::new(), Waiters::new());
        let waker = Arc::new(Waker::default());
        let registered = outer.register(waker.clone());
        assert_eq!(outer.wake(1), 1);
        drop(inner.register(waker));
        assert!(registered.is_woken(), "the wake before it stays");
    }

    #[test]
    fn cancelling_a_registration_removes_only_its_own_entry() {
        let waiters = Waiters::new();
        let waker = Arc::new(Waker::default());
        let a = waiters.register(waker.clone());
        assert_eq!(waiters.wake(1), 1);
        let b = waiters.register(waker);
        drop(a);
        assert_eq!(waiters.queue.lock().waiting.len(), 1, "b's entry stays");
        assert!(!b.is_woken());
        assert_eq!(waiters.wake(1), 1);
        assert!(b.is_woken());
    }
}
