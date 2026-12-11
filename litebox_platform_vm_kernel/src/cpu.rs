// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The CPUs: the boot CPU, and those [`VmKernel::start_cpus`] starts, or the
//! host launches ([`VmKernel::prepare_launched_cpu`]), each with a dense index
//! ([`CpuId`]; the boot CPU's is 0) and a local APIC ID ([`apic_id`]), for
//! IPIs.
//!
//! An idle CPU halts ([`halt`]), polling briefly first. [`wake`],
//! [`wake_idle`] and [`notify_all`] mark CPUs, and choose one of those idle,
//! whose poll then ends, or whose halt the runner's wake IPI
//! ([`InterruptController`]) ends; [`notify_all`] also tells busy CPUs
//! ([`take_notified`]). No wakeup is lost: a CPU starts polling, then goes on
//! only if it was unmarked, and polls, then halts, until it is chosen or
//! interrupted; a waker marks, then chooses one CPU polling or halted, by
//! moving it from that state to chosen, which only one waker can, and sends
//! the IPI if it halted (all sequentially consistent). So each marked CPU is
//! busy then, and looks again before it halts, or is chosen, or stays idle
//! while a chosen one looks: work a look finds but leaves (e.g., for other
//! work, or held by another CPU) must wake a CPU again. A halted CPU stays so
//! until it resumes, and stays chosen only if its IPI was sent. The boot CPU,
//! which may return to its services without looking, is woken only if no
//! other is idle, so that all the others look. Only the loop a CPU runs
//! (e.g., its scheduler) clears its marks ([`acknowledge`],
//! [`take_notified`], [`take_resched`]), before it looks again at what it was
//! woken for; until then, the halts it begins return at once, taking only the
//! pending interrupts (e.g., a driver's, which then polls).
//! Wakers publish what they wake for first; halts may also end spuriously:
//! check for work before halting, and again after.
//!
//! Takes no locks, and only [`current`] (so [`halt`], [`marked`],
//! [`acknowledge`] and [`take_notified`]) touches per-CPU data: [`wake`],
//! [`wake_idle`] and [`notify_all`] are usable in interrupt handlers.
//!
//! The kernel clock ([`crate::clock`]) is the TSC of whichever CPU reads it:
//! the CPUs' TSCs are assumed synchronized, unchecked (VMMs such as QEMU and
//! KVM normally keep them so, but need not).

use crate::VmKernel;
use crate::per_cpu::with_per_cpu_variables;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};
use x86_64::structures::paging::page::PageRange;
use x86_64::structures::paging::{PhysFrame, Size4KiB};

/// At most this many CPUs run; any others are not started.
pub const MAX_CPUS: usize = 64;
const _: () = assert!(MAX_CPUS <= u64::BITS as usize);

/// So that a stream of notifications does not stop every CPU.
pub const NOTIFIED: core::time::Duration = core::time::Duration::from_millis(1);

/// A CPU's dense index: the boot CPU's is 0; [`VmKernel::start_cpus`]
/// numbers the others in the order it starts them, and
/// [`VmKernel::prepare_launched_cpu`] in the order it prepares them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CpuId(u8);

impl CpuId {
    /// The boot CPU's.
    pub const BOOT: Self = Self(0);

    /// The CPU with index `index`; `None` from [`MAX_CPUS`] up.
    pub fn new(index: usize) -> Option<Self> {
        u8::try_from(index)
            .ok()
            .filter(|_| index < MAX_CPUS)
            .map(Self)
    }

    /// Below [`MAX_CPUS`], e.g., for per-CPU arrays.
    pub const fn index(self) -> usize {
        self.0 as usize
    }

    pub(crate) const fn bit(self) -> u64 {
        1 << self.0
    }
}

impl core::fmt::Display for CpuId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// An IPI to a CPU; see [`InterruptController::send_ipi`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ipi {
    /// Resets the CPU to wait for a startup IPI.
    Init,
    /// Starts a CPU that waits for one, in real mode at physical address
    /// `page << 12`.
    Startup { page: u8 },
    /// The runner's wake vector, whose handler only ends the interrupt.
    Wake,
    /// The runner's TLB-flush vector, whose handler only ends the interrupt,
    /// a doorbell ([`crate::Handled::Doorbell`]): the platform handles the
    /// flushes before calling it.
    FlushTlb,
}

/// The runner's interrupt controller (e.g., the local APICs), for starting
/// and waking CPUs, and flushing their TLBs.
///
/// # Safety
///
/// [`Self::send_ipi`] sends exactly `ipi` to exactly the CPU with local APIC
/// ID `apic_id`, or sends nothing and returns false; [`Self::init_cpu`]
/// touches only the calling CPU's interrupt controller.
/// [`VmKernel::start_cpus`] relies on them to start only the CPUs it means
/// to, only in its trampoline.
pub unsafe trait InterruptController: Sync {
    /// On each CPU [`VmKernel::start_cpus`] starts, before it is online:
    /// enables its interrupt controller as the boot CPU's is (e.g., the local
    /// APIC's mode, spurious vector, and timer).
    fn init_cpu(&self);

    /// Sends `ipi` from the calling CPU to the one with local APIC ID
    /// `apic_id`; false if it cannot address that CPU alone (then sends
    /// nothing). Interrupt handlers send [`Ipi::Wake`] too: no locks, no
    /// per-CPU data, and any waiting bounded.
    ///
    /// # Safety
    ///
    /// For [`Ipi::Init`] and [`Ipi::Startup`], the CPU must be one the caller
    /// starts, running nothing anything still needs, and, for the latter,
    /// the page must hold the code it is to run in real mode, with its data,
    /// from then on (see [`VmKernel::start_cpus`]: for good). [`Ipi::Wake`]
    /// and [`Ipi::FlushTlb`] need nothing.
    unsafe fn send_ipi(&self, apic_id: u32, ipi: Ipi) -> bool;

    /// Flushes the translations of `pages` (of the table whose P4 frame is
    /// `root`) that the CPUs `cpus` (bit `i`: CPU `i`; online, never the
    /// calling one) may cache, and returns once they are flushed: true. False
    /// (the default) has the kernel flush them with [`Ipi::FlushTlb`]s,
    /// waiting for each to answer. A host that flushes other CPUs' TLBs itself
    /// (e.g., with Hyper-V's flush hypercalls) does so even on CPUs that would
    /// not answer an IPI (e.g., ones it lends the kernel only for calls).
    fn flush_tlbs(&self, cpus: u64, root: PhysFrame, pages: PageRange<Size4KiB>) -> bool {
        let _ = (cpus, root, pages);
        false
    }
}

/// Where a CPU that the host launches begins (see
/// [`VmKernel::prepare_launched_cpu`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuLaunch {
    /// The index it gets.
    pub cpu: CpuId,
    /// Its first instruction.
    pub rip: u64,
    /// Its stack pointer there: on its kernel stack, which holds what it
    /// needs.
    pub rsp: u64,
}

/// What a CPU [`VmKernel::start_cpus`] starts, or the host launches, runs
/// once online, with interrupts disabled; it never returns.
pub type CpuEntry = fn(&'static VmKernel, CpuId) -> !;

/// The CPUs' shared state: lock-free, so that interrupt handlers may wake
/// CPUs.
struct Cpus {
    /// Bit `i`: CPU `i` is online. The boot CPU is from the start.
    online: AtomicU64,
    /// Bit `i`: CPU `i` was woken since it last [acknowledged](acknowledge);
    /// until then, its halts return at once. Set busy or not: a CPU about to
    /// halt may not be idle yet.
    woken: AtomicU64,
    /// Bit `i`: CPU `i` was notified since it last
    /// [acknowledged](acknowledge) or [took](take_notified) it; as `woken`
    /// for halts.
    notified: AtomicU64,
    resched: AtomicU64,
    /// Per CPU, where it is in [`halt`]: [`Halt::Running`] outside, then
    /// [`Halt::Polling`], then [`Halt::Halted`], unless [`Halt::Chosen`] (by a
    /// waker, from either, or by an interrupt, from polling) first; a waker
    /// whose IPI was not sent halts it again.
    halt: [HaltState; MAX_CPUS],
    /// Index to local APIC ID, set before the CPU is online.
    apic_ids: [AtomicU32; MAX_CPUS],
    /// Set by [`VmKernel::start_cpus`]; until then, no IPIs are sent.
    controller: spin::Once<&'static dyn InterruptController>,
    /// For [`crate::cpu_time`].
    steal_clock: spin::Once<&'static dyn crate::cpu_time::StealClock>,
    time_clock: spin::Once<&'static dyn crate::clock::ClockSource>,
    clocks: [crate::cpu_time::Clocks; MAX_CPUS],
}

static CPUS: Cpus = Cpus {
    online: AtomicU64::new(CpuId::BOOT.bit()),
    woken: AtomicU64::new(0),
    notified: AtomicU64::new(0),
    resched: AtomicU64::new(0),
    halt: [const { HaltState::new(Halt::Running) }; MAX_CPUS],
    apic_ids: [const { AtomicU32::new(0) }; MAX_CPUS],
    controller: spin::Once::new(),
    steal_clock: spin::Once::new(),
    time_clock: spin::Once::new(),
    clocks: [const { crate::cpu_time::Clocks::new() }; MAX_CPUS],
};

pub(crate) fn steal_clock() -> &'static spin::Once<&'static dyn crate::cpu_time::StealClock> {
    &CPUS.steal_clock
}

pub(crate) fn time_clock() -> &'static spin::Once<&'static dyn crate::clock::ClockSource> {
    &CPUS.time_clock
}

pub(crate) fn clocks(cpu: CpuId) -> &'static crate::cpu_time::Clocks {
    &CPUS.clocks[cpu.index()]
}

/// The calling CPU; interrupts must be disabled.
pub fn current() -> CpuId {
    with_per_cpu_variables(|pcv| pcv.cpu)
}

/// Bit `i` for each online CPU `i`.
pub fn online_mask() -> u64 {
    CPUS.online.load(Ordering::SeqCst)
}

/// How many CPUs are online.
pub fn online_count() -> usize {
    online_mask().count_ones() as usize
}

/// The online CPUs, in order. Once online, a CPU stays online.
pub fn online() -> impl Iterator<Item = CpuId> {
    cpus_in(online_mask())
}

/// The CPUs in `mask` (bit `i`: CPU `i`), in order.
pub(crate) fn cpus_in(mut mask: u64) -> impl Iterator<Item = CpuId> {
    core::iter::from_fn(move || {
        // Once `mask` is empty, 64: no CPU's index, which ends the iteration.
        let index = mask.trailing_zeros() as usize;
        mask &= mask.wrapping_sub(1);
        CpuId::new(index)
    })
}

/// `cpu`'s local APIC ID, once it is online.
pub fn apic_id(cpu: CpuId) -> u32 {
    CPUS.apic_ids[cpu.index()].load(Ordering::Relaxed)
}

pub(crate) fn set_apic_id(cpu: CpuId, apic_id: u32) {
    CPUS.apic_ids[cpu.index()].store(apic_id, Ordering::Relaxed);
}

pub(crate) fn set_online(cpu: CpuId) {
    CPUS.online.fetch_or(cpu.bit(), Ordering::SeqCst);
}

/// # Panics
///
/// On a second call.
pub(crate) fn set_controller(controller: &'static dyn InterruptController) {
    let mut installed = false;
    CPUS.controller.call_once(|| {
        installed = true;
        controller
    });
    assert!(installed, "the interrupt controller is already set");
}

/// The one [`VmKernel::start_cpus`] set, if any.
pub(crate) fn controller() -> Option<&'static dyn InterruptController> {
    CPUS.controller.get().copied()
}

/// Halts the calling CPU until an interrupt, with interrupts enabled only for
/// the halt, or until a waker chooses it ([`wake`], [`wake_idle`],
/// [`notify_all`]): at once if it is marked as it begins (see
/// [`acknowledge`]), taking the pending interrupts ([`relax`]), or if an
/// interrupt became pending while they were disabled. First polls for either,
/// taking the pending interrupts, for at most `POLL_TICKS`. Clears no mark.
/// May return spuriously: check for work first, and again after.
///
/// # Panics
///
/// In a kernel thread.
pub fn halt() {
    assert!(
        !crate::kthread::in_kthread(),
        "a kernel thread halts its CPU"
    );
    let cpu = current();
    let state = &CPUS.halt[cpu.index()];
    state.set(Halt::Polling);
    if marks() & cpu.bit() == 0 && !poll(state) && state.replace(Halt::Polling, Halt::Halted) {
        x86_64::instructions::interrupts::enable_and_hlt();
        x86_64::instructions::interrupts::disable();
    } else {
        relax();
    }
    // A waker that then finds this CPU busy sends no IPI: its mark ends the
    // next halt at once.
    state.set(Halt::Running);
}

/// [`Cpus::halt`]'s states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum Halt {
    Running = 0,
    Polling = 1,
    Halted = 2,
    Chosen = 3,
}

struct HaltState(AtomicU8);

impl HaltState {
    const fn new(state: Halt) -> Self {
        Self(AtomicU8::new(state as u8))
    }

    fn get(&self) -> Halt {
        match self.0.load(Ordering::SeqCst) {
            0 => Halt::Running,
            1 => Halt::Polling,
            2 => Halt::Halted,
            3 => Halt::Chosen,
            _ => unreachable!("only a `Halt` is stored"),
        }
    }

    fn set(&self, state: Halt) {
        self.0.store(state as u8, Ordering::SeqCst);
    }

    /// Moves it from `from` to `to`: whether it was `from`.
    fn replace(&self, from: Halt, to: Halt) -> bool {
        self.0
            .compare_exchange(from as u8, to as u8, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }
}

/// How long [`halt`] first polls, in TSC ticks (about 50 µs at 2.5 GHz): a
/// wakeup meanwhile costs no IPI or halt, two VM exits under KVM.
const POLL_TICKS: u64 = 1 << 17;

/// Whether the calling CPU (its `state`) was chosen as it polled.
fn poll(state: &HaltState) -> bool {
    let end = litebox_hal::clock::now().saturating_add(POLL_TICKS);
    while state.get() == Halt::Polling {
        if litebox_hal::clock::now() >= end {
            return false;
        }
        relax();
    }
    true
}

/// Ends the calling CPU's poll (see [`halt`]), as an interrupt ends a halt.
pub(crate) fn interrupted() {
    let state = &CPUS.halt[current().index()];
    // Not a CAS: meanwhile, only a waker moves it from polling, to chosen too.
    if state.get() == Halt::Polling {
        state.set(Halt::Chosen);
    }
}

/// A step of a spin wait (e.g., for a lock, or for another CPU): takes the
/// pending interrupts if they are disabled (handlers take no locks, see
/// [`crate::set_interrupt_handler`]), so
/// that a CPU spinning with them disabled delays none for long (e.g., a
/// device's, which the boot CPU forwards to the others), then hints the spin.
/// Sound only once the calling CPU's IDT is loaded (so not as it starts,
/// before then).
///
/// # Panics
///
/// In a kernel thread with interrupts disabled.
pub fn relax() {
    if !x86_64::instructions::interrupts::are_enabled() {
        assert!(
            !crate::kthread::in_kthread(),
            "a kernel thread spins with interrupts disabled"
        );
        // Safety: takes the pending interrupts (after the one instruction
        // STI defers them for), through the loaded IDT, whose handlers take
        // no locks, and reach per-CPU data only through cells and atomics;
        // not `nomem`: they may write memory.
        unsafe { core::arch::asm!("sti", "nop", "cli", options(nostack)) };
    }
    core::hint::spin_loop();
}

/// Whether the calling CPU is marked (see [`acknowledge`]), so that its
/// halts return at once, e.g., for a driver to poll without arming a timer.
pub fn marked() -> bool {
    marks() & current().bit() != 0
}

/// Bit `i`: CPU `i` is marked, woken, notified or to reschedule.
fn marks() -> u64 {
    CPUS.woken.load(Ordering::SeqCst)
        | CPUS.notified.load(Ordering::SeqCst)
        | CPUS.resched.load(Ordering::SeqCst)
}

/// Clears the calling CPU's marks, for the scheduler, before it looks for
/// work (e.g., what its services wait for, and the processes): a wakeup
/// after marks it again, and its next halt returns at once.
pub fn acknowledge() {
    let bit = current().bit();
    CPUS.woken.fetch_and(!bit, Ordering::SeqCst);
    CPUS.notified.fetch_and(!bit, Ordering::SeqCst);
    CPUS.resched.fetch_and(!bit, Ordering::SeqCst);
}

/// Whether the calling CPU was notified ([`notify_all`]) since it last
/// acknowledged it, which this does, e.g., for a busy CPU to look again at
/// what it waits for.
pub fn take_notified() -> bool {
    let bit = current().bit();
    CPUS.notified.load(Ordering::Relaxed) & bit != 0
        && CPUS.notified.fetch_and(!bit, Ordering::SeqCst) & bit != 0
}

pub fn take_resched() -> bool {
    let bit = current().bit();
    CPUS.resched.load(Ordering::Relaxed) & bit != 0
        && CPUS.resched.fetch_and(!bit, Ordering::SeqCst) & bit != 0
}

/// Wakes an idle CPU, or, if none is, marks this one to reschedule: whether it
/// did.
pub fn wake_idle_or_resched() -> bool {
    let me = current().bit();
    if signal(&CPUS.woken, !me) {
        return false;
    }
    CPUS.resched.fetch_or(me, Ordering::SeqCst);
    true
}

/// Wakes `cpu` if it is idle (in [`halt`]): whether it did; if not, the
/// halts it begins return at once until it acknowledges it.
pub fn wake(cpu: CpuId) -> bool {
    CPUS.woken.fetch_or(cpu.bit(), Ordering::SeqCst);
    unpreempted(|| CPUS.wake_one(cpu.bit(), kick))
}

/// Wakes an idle CPU (in [`halt`]) but `except`, e.g., for work any CPU
/// could take: `except` looks for work again itself (e.g., the calling CPU,
/// or the one an interrupt handler runs on), and its halts do not return at
/// once for this. Busy CPUs are not interrupted, but marked, as by [`wake`].
pub fn wake_idle(except: CpuId) {
    signal(&CPUS.woken, !except.bit());
}

/// Notifies every CPU ([`take_notified`]), waking an idle one, e.g., for an
/// event that may end what any CPU waits for.
pub fn notify_all() {
    signal(&CPUS.notified, u64::MAX);
}

/// [`Cpus::signal`] with the wake IPI.
fn signal(set: &AtomicU64, cpus: u64) -> bool {
    unpreempted(|| CPUS.signal(set, cpus, kick))
}

/// Not preempted between choosing a halted CPU, which hides it from other
/// wakers, and its IPI.
fn unpreempted(wake: impl FnOnce() -> bool) -> bool {
    x86_64::instructions::interrupts::without_interrupts(wake)
}

/// Sends the wake IPI to the CPU `bit`: whether it did.
fn kick(bit: u64) -> bool {
    send(bit, Ipi::Wake) == 0
}

impl Cpus {
    /// Marks `cpus` in `set`, then wakes one of those online (one abandoned as
    /// it started may still be idle; see the module docs): whether it did.
    fn signal(&self, set: &AtomicU64, cpus: u64, kick: impl Fn(u64) -> bool) -> bool {
        set.fetch_or(cpus, Ordering::SeqCst);
        self.wake_one(cpus & self.online.load(Ordering::SeqCst), kick)
    }

    /// Chooses one of `cpus` polling or halted, moving it from that state to
    /// chosen, which only one waker can, so that concurrent wakers choose
    /// others, and `kick`s it if it halted (false if the IPI was not sent,
    /// which halts it again): whether it did.
    fn wake_one(&self, cpus: u64, kick: impl Fn(u64) -> bool) -> bool {
        let boot = CpuId::BOOT.bit();
        // A polling CPU sees its choice, a halted one needs the IPI; the boot
        // CPU last.
        for (from, among) in [
            (Halt::Polling, !boot),
            (Halt::Halted, !boot),
            (Halt::Polling, boot),
            (Halt::Halted, boot),
        ] {
            for cpu in cpus_in(cpus & among) {
                let state = &self.halt[cpu.index()];
                if state.get() == from && state.replace(from, Halt::Chosen) {
                    if from == Halt::Polling || kick(cpu.bit()) {
                        return true;
                    }
                    state.replace(Halt::Chosen, Halt::Halted);
                }
            }
        }
        false
    }
}

/// Sends the wake IPI to each of `cpus`, busy or idle, marking
/// none: e.g., for those in user mode to enter the kernel. Nothing before
/// [`VmKernel::start_cpus`].
pub fn interrupt(cpus: impl IntoIterator<Item = CpuId>) {
    interrupt_mask(cpus.into_iter().fold(0, |cpus, cpu| cpus | cpu.bit()));
}

/// [`interrupt`], of the CPUs in the mask `cpus` (bit `i`: CPU `i`).
fn interrupt_mask(cpus: u64) {
    // Harmless if unsent: before `start_cpus`, no other CPU runs, and it
    // never starts one the controller cannot address.
    send(cpus, Ipi::Wake);
}

/// Sends [`Ipi::FlushTlb`] to `cpus` (bit `i`: CPU `i`), for
/// [`crate::tlb`], which then waits for each to answer.
///
/// # Panics
///
/// If it cannot send one (e.g., with no controller): that CPU would never
/// answer, and the caller must not go on without it (e.g., to free frames).
pub(crate) fn request_tlb_flush(cpus: u64) {
    let unsent = send(cpus, Ipi::FlushTlb);
    assert!(
        unsent == 0,
        "TLB-flush IPIs not sent to CPUs {unsent:#x} (bit `i`: CPU `i`)"
    );
}

/// Sends `ipi`, one that needs nothing (see
/// [`InterruptController::send_ipi`]), to `cpus`; returns those it could not
/// send it to: all before [`VmKernel::start_cpus`] sets the controller.
fn send(cpus: u64, ipi: Ipi) -> u64 {
    let Some(controller) = controller() else {
        return cpus;
    };
    let mut unsent = 0;
    for cpu in cpus_in(cpus) {
        // Safety: a wake or TLB-flush IPI (see the callers).
        if !unsafe { controller.send_ipi(apic_id(cpu), ipi) } {
            unsent |= cpu.bit();
        }
    }
    unsent
}

/// Whether `cpu` halted in [`halt`].
pub(crate) fn is_idle(cpu: CpuId) -> bool {
    CPUS.halt[cpu.index()].get() == Halt::Halted
}

#[cfg(test)]
mod tests {
    use super::{Cpus, Halt, HaltState, MAX_CPUS};
    use core::cell::Cell;
    use core::sync::atomic::{AtomicU32, AtomicU64};

    /// CPUs 0 to 3 online, in `halt` states `states`; CPU 0 wakes the others.
    fn wake(states: [Halt; 4]) -> ([Halt; 4], u64) {
        let cpus = Cpus {
            online: AtomicU64::new(0b1111),
            woken: AtomicU64::new(0),
            notified: AtomicU64::new(0),
            resched: AtomicU64::new(0),
            halt: core::array::from_fn(|i| {
                HaltState::new(states.get(i).copied().unwrap_or(Halt::Running))
            }),
            apic_ids: [const { AtomicU32::new(0) }; MAX_CPUS],
            controller: spin::Once::new(),
            steal_clock: spin::Once::new(),
            time_clock: spin::Once::new(),
            clocks: [const { crate::cpu_time::Clocks::new() }; MAX_CPUS],
        };
        let kicked = Cell::new(0);
        assert!(cpus.signal(&cpus.woken, !0b0001, |bit| {
            kicked.set(kicked.get() | bit);
            true
        }));
        let states = core::array::from_fn(|i| cpus.halt[i].get());
        (states, kicked.get())
    }

    #[test]
    fn a_wake_ends_one_poll_and_sends_no_ipi() {
        assert_eq!(
            wake([Halt::Running, Halt::Polling, Halt::Polling, Halt::Halted]),
            (
                [Halt::Running, Halt::Chosen, Halt::Polling, Halt::Halted],
                0
            )
        );
    }

    #[test]
    fn a_wake_skips_a_cpu_another_chose_or_that_resumed() {
        for first in [Halt::Chosen, Halt::Running] {
            assert_eq!(
                wake([Halt::Running, first, Halt::Halted, Halt::Running]),
                ([Halt::Running, first, Halt::Chosen, Halt::Running], 0b0100)
            );
        }
    }
}
