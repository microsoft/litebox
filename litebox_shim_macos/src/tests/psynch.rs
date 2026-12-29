// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! psynch calls against libpthread's `kern/kern_synch.c` with the sequence words libpthread
//! passes. Private objects are keyed by address and never read, so tests use bare addresses.

use super::mach::{bsd, new_task};
use super::ulock::{LATE_TIMEOUT, late_to_wait, port_of};
use super::*;
use crate::syscalls::mm::hook;
use crate::syscalls::psynch::{ECVCLEARED, ECVPREPOST, PSYNCH_MAX_FAKES, PSYNCH_MAX_QUEUES};
use core::time::Duration;
use litebox_common_macos::{errno::Errno, syscall::nr};
use std::time::Instant;

/// `high` above `low` in one argument register.
fn pair(high: u32, low: u32) -> usize {
    (high as usize) << 32 | low as usize
}

const BOUND: Duration = Duration::from_secs(10);

pub(super) const INC: u32 = 0x100;
const KBIT: u32 = 0x01;
const EBIT: u32 = 0x02;
const CV_CBIT: u32 = 0x01;
const CV_PBIT: u32 = 0x02;
/// Mutex options: first-fit and fair-share policies.
const FIRSTFIT: u32 = 0x080;
const FAIRSHARE: u32 = 0x040;

fn mutexwait(
    task: &Task<Platform>,
    mutex: usize,
    mgen: u32,
    ugen: u32,
    flags: u32,
) -> Result<usize, usize> {
    bsd(
        task,
        nr::PSYNCH_MUTEXWAIT,
        &[mutex, mgen as usize, ugen as usize, 0, flags as usize],
    )
}

fn mutexdrop(
    task: &Task<Platform>,
    mutex: usize,
    mgen: u32,
    ugen: u32,
    flags: u32,
) -> Result<usize, usize> {
    bsd(
        task,
        nr::PSYNCH_MUTEXDROP,
        &[mutex, mgen as usize, ugen as usize, 0, flags as usize],
    )
}

fn lsgen(l: u32, s: u32) -> usize {
    pair(s, l)
}

/// `psynch_cvwait` without a mutex.
#[expect(clippy::too_many_arguments)]
pub(super) fn cvwait(
    task: &Task<Platform>,
    cv: usize,
    l: u32,
    s: u32,
    u: u32,
    flags: u32,
    seconds: usize,
    nanoseconds: u32,
) -> Result<usize, usize> {
    bsd(
        task,
        nr::PSYNCH_CVWAIT,
        &[
            cv,
            lsgen(l, s),
            u as usize,
            0,
            0,
            flags as usize,
            seconds,
            nanoseconds as usize,
        ],
    )
}

pub(super) fn cvsignal(
    task: &Task<Platform>,
    cv: usize,
    l: u32,
    s: u32,
    u: u32,
    port: usize,
    flags: u32,
) -> Result<usize, usize> {
    bsd(
        task,
        nr::PSYNCH_CVSIGNAL,
        &[cv, lsgen(l, s), u as usize, port, 0, 0, 0, flags as usize],
    )
}

pub(super) fn cvbroad(
    task: &Task<Platform>,
    cv: usize,
    l: u32,
    s: u32,
    old_u: u32,
    waiters: u32,
    flags: u32,
) -> Result<usize, usize> {
    let udgen = pair(old_u, waiters * INC);
    bsd(
        task,
        nr::PSYNCH_CVBROAD,
        &[cv, lsgen(l, s), udgen, flags as usize, 0, 0, 0],
    )
}

/// Bounds a test's psynch waits, most of which have no timeout: after [`BOUND`] it releases
/// every blocked thread with a zero grant, then fails the test.
struct Watchdog {
    done: Arc<core::sync::atomic::AtomicBool>,
    fired: Arc<core::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    fn new(task: &Task<Platform>) -> Self {
        use core::sync::atomic::{AtomicBool, Ordering};
        let done = Arc::new(AtomicBool::new(false));
        let fired = Arc::new(AtomicBool::new(false));
        let global = Arc::clone(&task.global);
        let thread = std::thread::spawn({
            let (done, fired) = (Arc::clone(&done), Arc::clone(&fired));
            move || {
                let start = Instant::now();
                while !done.load(Ordering::Acquire) {
                    if start.elapsed() >= BOUND && global.psynch.lock().release_all_waiters() > 0 {
                        fired.store(true, Ordering::Release);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        });
        Self {
            done,
            fired,
            thread: Some(thread),
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        use core::sync::atomic::Ordering;
        self.done.store(true, Ordering::Release);
        self.thread.take().unwrap().join().unwrap();
        assert!(
            !self.fired.load(Ordering::Acquire) || std::thread::panicking(),
            "a psynch wait was still blocked after {BOUND:?}"
        );
    }
}

pub(super) fn await_waiters(task: &Task<Platform>, address: usize, count: usize) {
    let start = Instant::now();
    while task.global.psynch.lock().waiters(address) != count {
        assert!(start.elapsed() < BOUND, "waiters never blocked");
        std::thread::yield_now();
    }
}

/// First fit grants an unlock that came before its waiter; fair share grants by sequence.
#[test]
fn mutex_unlocks_prepost_or_grant() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let mutex = 0x1000;
    // L=0x203 (owner and one contender), U=0x100 after the unlock.
    assert_eq!(
        mutexdrop(&task, mutex, 0x200 | KBIT | EBIT, 0x100, FIRSTFIT),
        Ok(0)
    );
    assert_eq!(
        mutexwait(&task, mutex, 0x200 | KBIT | EBIT, 0, FIRSTFIT),
        Ok((0x200 | KBIT | EBIT) as usize)
    );
    std::thread::scope(|scope| {
        let waiter = task.new_sibling(0);
        let handle =
            scope.spawn(move || mutexwait(&waiter, mutex, 0x300 | KBIT | EBIT, 0x200, FIRSTFIT));
        await_waiters(&task, mutex, 1);
        assert_eq!(
            mutexdrop(&task, mutex, 0x300 | KBIT | EBIT, 0x300, FIRSTFIT),
            Ok(0)
        );
        // The highest queued sequence with the lock bits.
        assert_eq!(handle.join().unwrap(), Ok((0x300 | KBIT | EBIT) as usize));
    });

    let mutex = 0x2000;
    std::thread::scope(|scope| {
        let later = task.new_sibling(0);
        let earlier = task.new_sibling(0);
        let later =
            scope.spawn(move || mutexwait(&later, mutex, 0x300 | KBIT | EBIT, 0, FAIRSHARE));
        await_waiters(&task, mutex, 1);
        let earlier =
            scope.spawn(move || mutexwait(&earlier, mutex, 0x200 | KBIT | EBIT, 0, FAIRSHARE));
        await_waiters(&task, mutex, 2);
        // U=0x100: the next sequence is 0x200, queued second.
        assert_eq!(
            mutexdrop(&task, mutex, 0x300 | KBIT | EBIT, 0x100, FAIRSHARE),
            Ok(0)
        );
        assert_eq!(earlier.join().unwrap(), Ok((0x300 | KBIT | EBIT) as usize));
        assert!(!later.is_finished());
        assert_eq!(
            mutexdrop(&task, mutex, 0x300 | KBIT | EBIT, 0x200, FAIRSHARE),
            Ok(0)
        );
        assert_eq!(later.join().unwrap(), Ok((0x300 | KBIT | EBIT) as usize));
    });

    // A prepost for sequence 0x200 is not taken by a locker at 0x300.
    assert_eq!(mutexdrop(&task, mutex, 0x300, 0x100, FAIRSHARE), Ok(0));
    std::thread::scope(|scope| {
        let waiter = task.new_sibling(0);
        let handle = scope.spawn(move || mutexwait(&waiter, mutex, 0x300, 0x100, FAIRSHARE));
        await_waiters(&task, mutex, 1);
        assert_eq!(
            mutexwait(&task, mutex, 0x200, 0x100, FAIRSHARE),
            Ok((0x300 | KBIT | EBIT) as usize)
        );
        assert_eq!(mutexdrop(&task, mutex, 0x300, 0x200, FAIRSHARE), Ok(0));
        assert_eq!(handle.join().unwrap(), Ok((0x300 | KBIT | EBIT) as usize));
    });
    assert_eq!(task.global.psynch.lock().queue_count(), 0);
}

/// A signal or broadcast before its waiters leaves an entry each later cvwait takes.
#[test]
fn cv_signals_before_their_waiters_prepost() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let cv = 0x5000;
    // The waiter at the signal's sequence balances the condition variable (C bit).
    assert_eq!(cvsignal(&task, cv, INC, 0, 0, 0, 0), Ok(CV_PBIT as usize));
    assert_eq!(
        cvwait(&task, cv, INC, 0, 0, 0, 0, 0),
        Ok((INC | CV_CBIT) as usize)
    );
    assert_eq!(task.global.psynch.lock().queue_count(), 0);

    // Waiters at L=1 and L=2, signal for the second first: the first takes it as a broadcast
    // that stays for the second.
    assert_eq!(
        cvsignal(&task, cv, 2 * INC, 0, 0, 0, 0),
        Ok(CV_PBIT as usize)
    );
    assert_eq!(
        cvwait(&task, cv, INC, 0, 0, 0, 0, 0),
        Ok((INC | CV_PBIT) as usize)
    );
    assert_eq!(task.global.psynch.lock().waiters(cv), 1);
    assert_eq!(
        cvwait(&task, cv, 2 * INC, INC, 0, 0, 0, 1_000_000),
        Ok((INC | CV_CBIT) as usize)
    );

    // Signals at one sequence merge into one prepost; each cvwait there takes one.
    assert_eq!(
        cvsignal(&task, cv, 2 * INC, 0, 0, 0, 0),
        Ok(CV_PBIT as usize)
    );
    assert_eq!(
        cvsignal(&task, cv, 2 * INC, 0, INC, 0, 0),
        Ok(CV_PBIT as usize)
    );
    assert_eq!(task.global.psynch.lock().waiters(cv), 1);
    assert_eq!(
        cvwait(&task, cv, 2 * INC, 0, 0, 0, 0, 0),
        Ok((INC | CV_PBIT) as usize)
    );
    assert_eq!(
        cvwait(&task, cv, 2 * INC, INC, 0, 0, 0, 1_000_000),
        Ok((INC | CV_CBIT) as usize)
    );

    // A broadcast before both its waiters.
    assert_eq!(
        cvbroad(&task, cv, 2 * INC, 0, 0, 2, 0),
        Ok(CV_PBIT as usize)
    );
    assert_eq!(
        cvwait(&task, cv, INC, 0, 0, 0, 0, 0),
        Ok((INC | CV_PBIT) as usize)
    );
    assert_eq!(
        cvwait(&task, cv, 2 * INC, INC, 0, 0, 0, 1_000_000),
        Ok((INC | CV_CBIT) as usize)
    );

    // A signal past a lower waiter wakes it as a broadcast that stays for its own waiter.
    std::thread::scope(|scope| {
        let waiter = task.new_sibling(0);
        let lower = scope.spawn(move || cvwait(&waiter, cv, INC, 0, 0, 0, 0, 0));
        await_waiters(&task, cv, 1);
        assert_eq!(
            cvsignal(&task, cv, 2 * INC, 0, INC, 0, 0),
            Ok((INC | CV_PBIT) as usize)
        );
        assert_eq!(lower.join().unwrap(), Ok(0));
    });
    assert_eq!(
        cvwait(&task, cv, 2 * INC, INC, 0, 0, 0, 1_000_000),
        Ok((INC | CV_CBIT) as usize)
    );
    assert_eq!(task.global.psynch.lock().queue_count(), 0);
}

/// A signal naming a thread wakes only that waiter; a name for no thread is ESRCH.
#[test]
fn cv_signal_to_a_thread_wakes_only_it() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let cv = 0xc000;
    std::thread::scope(|scope| {
        let first = task.new_sibling(0);
        let second = task.new_sibling(0);
        let (first_port, second_port) = (port_of(&task, &first), port_of(&task, &second));
        let first = scope.spawn(move || cvwait(&first, cv, INC, 0, 0, 0, 0, 0));
        await_waiters(&task, cv, 1);
        let second = scope.spawn(move || cvwait(&second, cv, 2 * INC, 0, 0, 0, 0, 0));
        await_waiters(&task, cv, 2);
        assert_eq!(
            cvsignal(&task, cv, 2 * INC, 0, INC, second_port, 0),
            Ok(INC as usize)
        );
        assert_eq!(second.join().unwrap(), Ok(0));
        assert_eq!(task.global.psynch.lock().waiters(cv), 1);
        assert_eq!(
            cvsignal(&task, cv, 2 * INC, INC, 0, first_port, 0),
            Ok((INC | CV_CBIT) as usize)
        );
        assert_eq!(first.join().unwrap(), Ok(0));
    });
    assert_eq!(task.global.psynch.lock().queue_count(), 0);
    assert_eq!(
        cvsignal(&task, cv, INC, 0, 0, 0x0fff_ff03, 0),
        Err(Errno::ESRCH.raw())
    );
}

/// ECVCLEARED or ECVPREPOST above ETIMEDOUT; the deadline is fixed before the waiter queues.
#[test]
fn cv_timeouts_report_cleared_and_prepost_bits() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let cv = 0x8000;
    let nanoseconds = u32::try_from(LATE_TIMEOUT.as_nanos()).unwrap();
    let wait = late_to_wait(&task, || cvwait(&task, cv, INC, 0, 0, 0, 0, nanoseconds));
    assert_eq!(
        wait.result,
        Err(Errno::ETIMEDOUT.raw() | ECVCLEARED as usize)
    );
    assert!(wait.waited_late_timeout_from_the_call());
    assert_eq!(task.global.psynch.lock().queue_count(), 0);

    // A prepost below the waiter's sequence stays queued.
    assert_eq!(cvsignal(&task, cv, INC, 0, 0, 0, 0), Ok(CV_PBIT as usize));
    assert_eq!(
        cvwait(&task, cv, 2 * INC, 0, 0, 0, 0, 1_000_000),
        Err(Errno::ETIMEDOUT.raw() | ECVPREPOST as usize)
    );
    // The bits do not stick to a later failure.
    assert_eq!(
        cvwait(&task, cv, INC, INC, 0, 0, 0, 0),
        Err(Errno::EINVAL.raw())
    );
    // cvclrprepost drops the prepost.
    assert_eq!(
        bsd(
            &task,
            nr::PSYNCH_CVCLRPREPOST,
            &[
                cv,
                2 * INC as usize,
                0,
                INC as usize,
                0,
                2 * INC as usize,
                0
            ]
        ),
        Ok(0)
    );
    assert_eq!(task.global.psynch.lock().queue_count(), 0);

    // Every thread still queued there returns spuriously.
    std::thread::scope(|scope| {
        let waiter = task.new_sibling(0);
        let queued = scope.spawn(move || cvwait(&waiter, cv, INC, 0, 0, 0, 0, 0));
        await_waiters(&task, cv, 1);
        // Userspace already counts the queued waiter's return (S=1, C bit set).
        assert_eq!(
            cvwait(&task, cv, 2 * INC, INC | CV_CBIT, 0, 0, 0, 1_000_000),
            Err(Errno::ETIMEDOUT.raw() | ECVCLEARED as usize)
        );
        assert_eq!(queued.join().unwrap(), Ok((INC | CV_CBIT) as usize));
    });
    assert_eq!(task.global.psynch.lock().queue_count(), 0);
}

/// As if the signal came first.
#[test]
fn cv_wait_timing_out_as_a_signal_takes_it_succeeds() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let cv = 0x9000;
    std::thread::scope(|scope| {
        let signaler = task.new_sibling(0);
        let (go, start) = std::sync::mpsc::channel::<()>();
        let (report, done) = std::sync::mpsc::channel();
        let handle = scope.spawn(move || {
            <Platform as litebox::platform::ThreadProvider>::run_test_thread(|| {
                start.recv_timeout(BOUND).unwrap();
                report
                    .send(cvsignal(&signaler, cv, INC, 0, 0, 0, 0))
                    .unwrap();
            });
        });
        let mut go = Some(go);
        let signal = std::sync::Arc::new(std::sync::Mutex::new(None));
        let result = std::sync::Arc::clone(&signal);
        task.global.mapping_hook.set(move |point| {
            if point == hook::Point::PsynchWaited {
                go.take().unwrap().send(()).unwrap();
                *result.lock().unwrap() = Some(done.recv_timeout(BOUND).unwrap());
            }
        });
        let waited = cvwait(&task, cv, INC, 0, 0, 0, 0, 1_000_000);
        task.global.mapping_hook.clear();
        handle.join().unwrap();
        assert_eq!(*signal.lock().unwrap(), Some(Ok((INC | CV_CBIT) as usize)));
        assert_eq!(waited, Ok(0));
    });
    assert_eq!(task.global.psynch.lock().queue_count(), 0);
}

/// A targeted signal racing its waiter's timeout wakes only that waiter, where XNU broadcasts.
#[test]
fn cv_signal_to_a_timed_out_waiter_wakes_only_it() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let cv = 0xa000;
    std::thread::scope(|scope| {
        let other = task.new_sibling(0);
        let other = scope.spawn(move || cvwait(&other, cv, 2 * INC, 0, 0, 0, 0, 0));
        await_waiters(&task, cv, 1);
        let signaler = task.new_sibling(0);
        let port = port_of(&task, &task);
        let (go, start) = std::sync::mpsc::channel::<()>();
        let (report, done) = std::sync::mpsc::channel();
        let handle = scope.spawn(move || {
            <Platform as litebox::platform::ThreadProvider>::run_test_thread(|| {
                start.recv_timeout(BOUND).unwrap();
                report
                    .send(cvsignal(&signaler, cv, 2 * INC, 0, 0, port, 0))
                    .unwrap();
            });
        });
        let mut go = Some(go);
        let signal = std::sync::Arc::new(std::sync::Mutex::new(None));
        let result = std::sync::Arc::clone(&signal);
        task.global.mapping_hook.set(move |point| {
            if point == hook::Point::PsynchWaited {
                go.take().unwrap().send(()).unwrap();
                *result.lock().unwrap() = Some(done.recv_timeout(BOUND).unwrap());
            }
        });
        let waited = cvwait(&task, cv, INC, 0, 0, 0, 0, 1_000_000);
        task.global.mapping_hook.clear();
        handle.join().unwrap();
        assert_eq!(*signal.lock().unwrap(), Some(Ok(INC as usize)));
        assert_eq!(waited, Ok(0));
        assert_eq!(task.global.psynch.lock().waiters(cv), 1);
        assert_eq!(
            cvsignal(&task, cv, 2 * INC, INC, INC, 0, 0),
            Ok((INC | CV_CBIT) as usize)
        );
        assert_eq!(other.join().unwrap(), Ok(0));
    });
    assert_eq!(task.global.psynch.lock().queue_count(), 0);
}

/// Past the budget a new queue or prepost is refused before any effect until one drains.
#[test]
fn psynch_budget_refuses_new_state_until_existing_drains() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let cv = |index: usize| 0x1_0000_0000 + index * 0x40;
    // A prepost each fills the queues, and a second each the preposts.
    assert_eq!(PSYNCH_MAX_FAKES, 2 * PSYNCH_MAX_QUEUES);
    for index in 0..PSYNCH_MAX_QUEUES {
        assert_eq!(
            cvsignal(&task, cv(index), INC, 0, 0, 0, 0),
            Ok(CV_PBIT as usize)
        );
    }
    let new_cv = cv(PSYNCH_MAX_QUEUES);
    assert_eq!(
        cvsignal(&task, new_cv, INC, 0, 0, 0, 0),
        Err(Errno::ENOMEM.raw())
    );
    for index in 0..PSYNCH_MAX_QUEUES {
        assert_eq!(
            cvsignal(&task, cv(index), 2 * INC, 0, INC, 0, 0),
            Ok(CV_PBIT as usize)
        );
    }
    assert_eq!(
        cvsignal(&task, cv(0), 3 * INC, 0, 2 * INC, 0, 0),
        Err(Errno::ENOMEM.raw())
    );
    assert_eq!(
        cvwait(&task, cv(0), INC, 0, 0, 0, 0, 0),
        Ok((INC | CV_PBIT) as usize)
    );
    assert_eq!(
        cvsignal(&task, cv(1), 3 * INC, 0, 2 * INC, 0, 0),
        Ok(CV_PBIT as usize)
    );
    // The last prepost taken frees the queue; the refused signal left L at 2, so L == S.
    assert_eq!(
        cvwait(&task, cv(0), 2 * INC, INC, 0, 0, 0, 0),
        Ok((INC | CV_CBIT) as usize)
    );
    assert_eq!(
        cvsignal(&task, new_cv, INC, 0, 0, 0, 0),
        Ok(CV_PBIT as usize)
    );
    // A signal naming a waiter past its range would only add a broadcast entry.
    assert_eq!(
        cvwait(&task, cv(2), INC, 0, 0, 0, 0, 0),
        Ok((INC | CV_PBIT) as usize)
    );
    assert_eq!(
        cvwait(&task, cv(2), 2 * INC, INC, 0, 0, 0, 0),
        Ok((INC | CV_CBIT) as usize)
    );
    let waiter_cv = cv(PSYNCH_MAX_QUEUES + 1);
    std::thread::scope(|scope| {
        let waiter = task.new_sibling(0);
        let port = port_of(&task, &waiter);
        let waiter = scope.spawn(move || cvwait(&waiter, waiter_cv, 2 * INC, 0, 0, 0, 0, 0));
        await_waiters(&task, waiter_cv, 1);
        for index in [3, 4] {
            assert_eq!(
                cvsignal(&task, cv(index), 3 * INC, 0, 2 * INC, 0, 0),
                Ok(CV_PBIT as usize)
            );
        }
        assert_eq!(
            cvsignal(&task, waiter_cv, INC, 0, 0, port, 0),
            Err(Errno::ENOMEM.raw())
        );
        assert_eq!(task.global.psynch.lock().waiters(waiter_cv), 1);
        assert_eq!(
            cvsignal(&task, waiter_cv, 2 * INC, 0, INC, port, 0),
            Ok(INC as usize)
        );
        assert_eq!(waiter.join().unwrap(), Ok(0));
    });
}

/// A cvwait refused a queue still unlocks its mutex, whose prepost may exceed the queue limit.
#[test]
fn cv_wait_refused_a_queue_still_unlocks_its_mutex() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let cv = |index: usize| 0x1_0000_0000 + index * 0x40;
    let (queued, in_transit) = (0x1000, 0x2000);
    // The owner holds each fair-share mutex at 0x100 and a contender took 0x200.
    let held = 0x200 | KBIT | EBIT;
    let cvwait_unlocking = |mutex: usize| {
        bsd(
            &task,
            nr::PSYNCH_CVWAIT,
            &[
                cv(PSYNCH_MAX_QUEUES),
                lsgen(INC, 0),
                0,
                mutex,
                pair(0x100, held),
                FAIRSHARE as usize,
                0,
                0,
            ],
        )
    };
    std::thread::scope(|scope| {
        let waiter = task.new_sibling(0);
        let contender = scope.spawn(move || mutexwait(&waiter, queued, held, 0, FAIRSHARE));
        await_waiters(&task, queued, 1);
        for index in 0..PSYNCH_MAX_QUEUES - 1 {
            assert_eq!(
                cvsignal(&task, cv(index), INC, 0, 0, 0, 0),
                Ok(CV_PBIT as usize)
            );
        }
        assert_eq!(cvwait_unlocking(queued), Err(Errno::ENOMEM.raw()));
        assert_eq!(contender.join().unwrap(), Ok(held as usize));
    });
    assert_eq!(
        cvsignal(&task, cv(PSYNCH_MAX_QUEUES - 1), INC, 0, 0, 0, 0),
        Ok(CV_PBIT as usize)
    );
    assert_eq!(cvwait_unlocking(in_transit), Err(Errno::ENOMEM.raw()));
    assert_eq!(
        mutexwait(&task, in_transit, held, 0, FAIRSHARE),
        Ok(held as usize)
    );
}

/// A full budget drops only the preposts no later call, including a withheld waiter's, can reach.
#[test]
fn cv_signal_drops_preposts_no_call_can_reach() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let filler = |index: usize| 0x1_0000_0000 + index * 0x40;
    let (cv, other) = (0x1_6000, 0x1_7000);
    // Four preposts per filler that its waiters can still take, one more waiter each still due,
    // fill the budget to four short of full.
    for index in 0..PSYNCH_MAX_FAKES / 4 - 1 {
        for n in 1..=4 {
            assert_eq!(
                cvsignal(&task, filler(index), (n + 1) * INC, 0, (n - 1) * INC, 0, 0),
                Ok(CV_PBIT as usize)
            );
        }
    }
    for round in 1..=4 {
        let (l, s) = ((round + 1) * INC, (round - 1) * INC);
        assert_eq!(
            cvwait(&task, cv, l, s, s, 0, 0, 1).map_err(|error| error & 0xff),
            Err(Errno::ETIMEDOUT.raw())
        );
        // libpthread passes U=S once its U fell behind S.
        assert_eq!(
            cvsignal(&task, cv, l, s + INC, s + INC, 0, 0),
            Ok(CV_PBIT as usize)
        );
    }
    assert_eq!(task.global.psynch.lock().fake_count(), PSYNCH_MAX_FAKES);
    assert_eq!(
        cvsignal(&task, filler(0), 5 * INC, 0, 4 * INC, 0, 0),
        Ok(CV_PBIT as usize)
    );
    assert_eq!(task.global.psynch.lock().fake_count(), PSYNCH_MAX_FAKES);
    assert_eq!(
        cvsignal(&task, other, INC, 0, 0, 0, 0),
        Ok(CV_PBIT as usize)
    );
    // Only `cv`'s preposts at 2·INC and 3·INC were unreachable.
    assert_eq!(task.global.psynch.lock().fake_count(), PSYNCH_MAX_FAKES - 1);
    assert_eq!(
        cvwait(&task, other, INC, 0, 0, 0, 0, 0),
        Ok((INC | CV_CBIT) as usize)
    );
    assert_eq!(
        cvwait(&task, cv, INC, 0, 0, 0, 0, 0),
        Ok((INC | CV_CBIT) as usize)
    );
}

/// Draining a condition variable's entries or a broadcast's grants releases spare capacity.
#[test]
fn drained_cv_queue_shrinks() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let cv = 0xc000;
    let filled = 64;
    for n in 1..=filled {
        assert_eq!(
            cvsignal(&task, cv, n * INC, 0, (n - 1) * INC, 0, 0),
            Ok(CV_PBIT as usize)
        );
    }
    let capacity = task.global.psynch.lock().queue_capacity(cv);
    assert!(capacity >= filled as usize);
    for n in 1..filled {
        assert_eq!(
            cvwait(&task, cv, n * INC, (n - 1) * INC, 0, 0, 0, 0),
            Ok((INC | CV_PBIT) as usize)
        );
    }
    assert_eq!(task.global.psynch.lock().waiters(cv), 1);
    assert!(task.global.psynch.lock().queue_capacity(cv) <= 8);

    // Waiters at 1 to 32 and one more on its way keep a broadcast entry, and with it the queue.
    let cv = 0xd000;
    let woken = 32;
    std::thread::scope(|scope| {
        let handles: Vec<_> = (1..=woken)
            .map(|n| {
                let waiter = task.new_sibling(0);
                scope.spawn(move || cvwait(&waiter, cv, n * INC, 0, 0, 0, 0, 0))
            })
            .collect();
        await_waiters(&task, cv, woken as usize);
        assert_eq!(
            cvbroad(&task, cv, (woken + 1) * INC, 0, 0, woken, 0),
            Ok(((woken * INC) | CV_PBIT) as usize)
        );
        for handle in handles {
            assert_eq!(handle.join().unwrap(), Ok(0));
        }
    });
    assert_eq!(task.global.psynch.lock().waiters(cv), 1);
    assert!(task.global.psynch.lock().grant_capacity(cv) <= 8);
}

/// Each ends with EINTR at its next shim entry.
#[test]
fn process_exit_ends_psynch_waits() {
    let task = new_task();
    let _watchdog = Watchdog::new(&task);
    let addresses = [0xf000, 0xf100];
    std::thread::scope(|scope| {
        let handles: Vec<_> = addresses
            .iter()
            .enumerate()
            .map(|(index, &address)| {
                let waiter = task.new_sibling(0);
                scope.spawn(move || {
                    <Platform as litebox::platform::ThreadProvider>::run_test_thread(|| {
                        waiter.start_thread();
                        let result = match index {
                            0 => mutexwait(&waiter, address, 0x200 | KBIT | EBIT, 0, FIRSTFIT),
                            _ => cvwait(&waiter, address, INC, 0, 0, 0, 0, 0),
                        };
                        (result, waiter.continuation(&mut PtRegs::default()))
                    })
                })
            })
            .collect();
        // Each waiter registered its interrupt (`start_thread`) before it blocked.
        for address in addresses {
            await_waiters(&task, address, 1);
        }
        assert_eq!(bsd(&task, nr::EXIT, &[7]), Ok(0));
        for handle in handles {
            let (result, next) = handle.join().unwrap();
            assert_eq!(next, ContinueOperation::Terminate);
            // The condition variable's waiter also reports ECVCLEARED.
            assert_eq!(result.unwrap_err() & 0xff, Errno::EINTR.raw());
        }
    });
    for address in addresses {
        assert_eq!(task.global.psynch.lock().waiters(address), 0);
    }
}
