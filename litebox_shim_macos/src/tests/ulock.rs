// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! XNU `bsd/kern/sys_ulock.c`.

use super::mach::{bsd, guest_page, new_task, trap};
use super::*;
use core::time::Duration;
use litebox::utils::TruncateExt as _;
use litebox_common_macos::{
    MachClock as _,
    errno::Errno,
    syscall::{mach_trap, nr},
    user_pointers::UserPtrMut,
};
use litebox_platform::time::Instant as _;
use std::time::Instant;

pub(super) const UL_COMPARE_AND_WAIT: usize = 1;
pub(super) const UL_UNFAIR_LOCK: usize = 2;
pub(super) const ULF_WAKE_ALL: usize = 0x100;
const ULF_WAKE_THREAD: usize = 0x200;
const ULF_WAKE_ALLOW_NON_OWNER: usize = 0x400;
pub(super) const ULF_NO_ERRNO: usize = 0x100_0000;
const ULF_DEADLINE: usize = 0x200_0000;
pub(super) const BOUND_US: usize = 10_000_000;

pub(super) fn ulock_wait(
    task: &Task<Platform>,
    operation: usize,
    address: usize,
    value: usize,
    timeout_us: usize,
) -> Result<usize, usize> {
    bsd(
        task,
        nr::ULOCK_WAIT,
        &[operation, address, value, timeout_us],
    )
}

fn ulock_wait2(
    task: &Task<Platform>,
    operation: usize,
    address: usize,
    value: usize,
    timeout: usize,
) -> Result<usize, usize> {
    bsd(
        task,
        nr::ULOCK_WAIT2,
        &[operation, address, value, timeout, 0],
    )
}

pub(super) fn ulock_wake(
    task: &Task<Platform>,
    operation: usize,
    address: usize,
    value: usize,
) -> Result<usize, usize> {
    bsd(task, nr::ULOCK_WAKE, &[operation, address, value])
}

/// A name for `thread`'s port in its task's space, like the TSD slot holds.
pub(super) fn port_of(task: &Task<Platform>, thread: &Task<Platform>) -> usize {
    task.global
        .ipc
        .lock()
        .copyout_send(thread.thread.guest.port) as usize
}

pub(super) fn errno(error: Errno) -> Result<usize, usize> {
    Err(error.raw())
}

pub(super) fn negative(error: Errno) -> usize {
    (-(error as isize)).cast_unsigned()
}

pub(super) fn await_waiters(task: &Task<Platform>, address: usize, count: u32) {
    let start = Instant::now();
    while task.global.ulocks.lock().waiters(address) != count {
        assert!(start.elapsed() < BOUND, "waiters never blocked");
        std::thread::yield_now();
    }
}

pub(super) const LATE_TIMEOUT: Duration = Duration::from_millis(20);

type PlatformInstant = <Platform as TimeProvider>::Instant;

pub(super) struct LateWait<T> {
    pub(super) result: T,
    called: PlatformInstant,
    /// Sampled at `GuestWaiting`, before the forced delay.
    held: PlatformInstant,
    pub(super) deadline: Option<PlatformInstant>,
}

impl<T> LateWait<T> {
    /// Whether the timeout started between call entry and the `GuestWaiting` hook.
    pub(super) fn waited_late_timeout_from_the_call(&self) -> bool {
        self.deadline.is_some_and(|deadline| {
            self.called.checked_add(LATE_TIMEOUT).unwrap() <= deadline
                && deadline <= self.held.checked_add(LATE_TIMEOUT).unwrap()
        })
    }
}

/// Delays `GuestWaiting` past `LATE_TIMEOUT` to catch deadlines recomputed at wait entry.
pub(super) fn late_to_wait<T>(task: &Task<Platform>, call: impl FnOnce() -> T) -> LateWait<T> {
    let platform = task.global.platform;
    let held = std::sync::Arc::new(std::sync::Mutex::new(None));
    let hook_held = std::sync::Arc::clone(&held);
    task.global.mapping_hook.set(move |point| {
        if point == crate::syscalls::mm::hook::Point::GuestWaiting {
            let start = platform.now();
            let end = start.checked_add(LATE_TIMEOUT).unwrap();
            while platform.now() <= end {
                std::thread::yield_now();
            }
            *hook_held.lock().unwrap() = Some(start);
        }
    });
    let called = platform.now();
    let result = call();
    task.global.mapping_hook.clear();
    let held = held.lock().unwrap().take().expect("the call waited");
    let [deadline] = core::mem::take(&mut *task.global.waited_deadlines.lock())[..] else {
        panic!("the call waited once");
    };
    LateWait {
        result,
        called,
        held,
        deadline,
    }
}

/// The deadline is fixed as the waiter is queued; a wait starting after it times out.
#[test]
fn ulock_waits_starting_after_their_deadline_time_out() {
    let task = new_task();
    let page = guest_page(&task);
    let timeout_us = usize::try_from(LATE_TIMEOUT.as_micros()).unwrap();
    let wait = late_to_wait(&task, || {
        ulock_wait(&task, UL_COMPARE_AND_WAIT, page, 0, timeout_us)
    });
    assert_eq!(wait.result, errno(Errno::ETIMEDOUT));
    assert!(wait.waited_late_timeout_from_the_call());
    let platform = task.global.platform;
    let timebase = platform.mach_timebase_info();
    let ticks = LATE_TIMEOUT.as_nanos() * u128::from(timebase.denom) / u128::from(timebase.numer);
    let deadline = platform.mach_absolute_time() + u64::try_from(ticks).unwrap();
    let wait = late_to_wait(&task, || {
        ulock_wait2(
            &task,
            UL_COMPARE_AND_WAIT | ULF_DEADLINE,
            page,
            0,
            deadline.trunc(),
        )
    });
    assert_eq!(wait.result, errno(Errno::ETIMEDOUT));
    assert!(wait.deadline == platform.instant_at_mach_time(deadline));
    assert_eq!(task.global.ulocks.lock().waiters(page), 0);
}

/// A wait on a changed value returns at once with the waiters left.
#[test]
fn ulock_wait_on_a_changed_value_returns_the_remaining_waiters() {
    let task = new_task();
    let page = guest_page(&task);
    std::thread::scope(|scope| {
        let blocked = task.new_sibling(0);
        let handle =
            scope.spawn(move || ulock_wait(&blocked, UL_COMPARE_AND_WAIT, page, 0, BOUND_US));
        await_waiters(&task, page, 1);
        assert_eq!(ulock_wait(&task, UL_COMPARE_AND_WAIT, page, 1, 0), Ok(1));
        assert_eq!(ulock_wake(&task, UL_COMPARE_AND_WAIT, page, 0), Ok(0));
        assert_eq!(handle.join().unwrap(), Ok(0));
    });
    assert_eq!(ulock_wait(&task, UL_COMPARE_AND_WAIT, page, 1, 0), Ok(0));
}

/// A wake wakes all waiters or the named one; each returns the waiters left.
#[test]
fn ulock_wakes_all_or_a_named_thread() {
    let task = new_task();
    let page = guest_page(&task);
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..3)
            .map(|_| {
                let waiter = task.new_sibling(0);
                scope.spawn(move || ulock_wait(&waiter, UL_COMPARE_AND_WAIT, page, 0, BOUND_US))
            })
            .collect();
        await_waiters(&task, page, 3);
        assert_eq!(
            ulock_wake(&task, UL_COMPARE_AND_WAIT | ULF_WAKE_ALL, page, 0),
            Ok(0)
        );
        let mut left: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        left.sort_unstable();
        assert_eq!(left, [Ok(0), Ok(1), Ok(2)]);
    });
    std::thread::scope(|scope| {
        let first = task.new_sibling(0);
        let second = task.new_sibling(0);
        let second_port = port_of(&task, &second);
        let first_port = port_of(&task, &first);
        let a = scope.spawn(move || ulock_wait(&first, UL_COMPARE_AND_WAIT, page, 0, BOUND_US));
        await_waiters(&task, page, 1);
        let b = scope.spawn(move || ulock_wait(&second, UL_COMPARE_AND_WAIT, page, 0, BOUND_US));
        await_waiters(&task, page, 2);
        let wake_thread = UL_COMPARE_AND_WAIT | ULF_WAKE_THREAD;
        assert_eq!(ulock_wake(&task, wake_thread, page, second_port), Ok(0));
        assert_eq!(b.join().unwrap(), Ok(1));
        assert_eq!(ulock_wake(&task, wake_thread, page, first_port), Ok(0));
        assert_eq!(a.join().unwrap(), Ok(0));
    });
    assert_eq!(task.global.ulocks.lock().waiters(page), 0);
}

#[test]
fn unfair_lock_waits_follow_the_owner_rules() {
    let task = new_task();
    let page = guest_page(&task);
    let word = UserPtrMut::<u32>::from_usize(page);
    let own = trap(&task, mach_trap::THREAD_SELF, &[]);
    // The lock value names the calling thread itself, or no thread.
    word.write_at_offset::<Platform>(0, own.trunc()).unwrap();
    assert_eq!(
        ulock_wait(&task, UL_UNFAIR_LOCK, page, own, 0),
        errno(Errno::EOWNERDEAD)
    );
    word.write_at_offset::<Platform>(0, 0x7702).unwrap();
    assert_eq!(
        ulock_wait(&task, UL_UNFAIR_LOCK | ULF_NO_ERRNO, page, 0x7702, 0),
        Ok(negative(Errno::EOWNERDEAD))
    );
    // The low bits of the value are the waiters bits.
    let owner_value = own & !0x1;
    word.write_at_offset::<Platform>(0, owner_value.trunc())
        .unwrap();
    std::thread::scope(|scope| {
        let waiter = task.new_sibling(0);
        let not_owner = task.new_sibling(0);
        let handle =
            scope.spawn(move || ulock_wait(&waiter, UL_UNFAIR_LOCK, page, owner_value, BOUND_US));
        await_waiters(&task, page, 1);
        assert_eq!(ulock_wake(&not_owner, UL_UNFAIR_LOCK, page, 0), Ok(0));
        assert_eq!(task.global.ulocks.lock().waiters(page), 1);
        assert_eq!(ulock_wake(&task, UL_UNFAIR_LOCK, page, 0), Ok(0));
        assert_eq!(handle.join().unwrap(), Ok(0));
    });
    // MACH_PORT_DEAD: only a non-owner wake reaches the waiter.
    word.write_at_offset::<Platform>(0, u32::MAX).unwrap();
    std::thread::scope(|scope| {
        let waiter = task.new_sibling(0);
        let handle = scope
            .spawn(move || ulock_wait(&waiter, UL_UNFAIR_LOCK, page, u32::MAX as usize, BOUND_US));
        await_waiters(&task, page, 1);
        assert_eq!(ulock_wake(&task, UL_UNFAIR_LOCK, page, 0), Ok(0));
        assert_eq!(task.global.ulocks.lock().waiters(page), 1);
        assert_eq!(
            ulock_wake(
                &task,
                UL_UNFAIR_LOCK | ULF_WAKE_ALL | ULF_WAKE_ALLOW_NON_OWNER,
                page,
                0
            ),
            Ok(0)
        );
        assert_eq!(handle.join().unwrap(), Ok(0));
    });
}

/// A wake-one hands the lock to the woken thread, so the former owner's wake is late.
#[test]
fn unfair_lock_wake_one_makes_the_woken_thread_the_owner() {
    let task = new_task();
    let page = guest_page(&task);
    let word = UserPtrMut::<u32>::from_usize(page);
    let own = trap(&task, mach_trap::THREAD_SELF, &[]);
    let owner_value = own & !0x1;
    word.write_at_offset::<Platform>(0, owner_value.trunc())
        .unwrap();
    std::thread::scope(|scope| {
        let first = task.new_sibling(0);
        let second = task.new_sibling(0);
        let (go, wake_next) = std::sync::mpsc::channel::<()>();
        let a = scope.spawn(move || {
            let waited = ulock_wait(&first, UL_UNFAIR_LOCK, page, owner_value, BOUND_US);
            wake_next.recv_timeout(BOUND).unwrap();
            (waited, ulock_wake(&first, UL_UNFAIR_LOCK, page, 0))
        });
        await_waiters(&task, page, 1);
        let b =
            scope.spawn(move || ulock_wait(&second, UL_UNFAIR_LOCK, page, owner_value, BOUND_US));
        await_waiters(&task, page, 2);
        assert_eq!(ulock_wake(&task, UL_UNFAIR_LOCK, page, 0), Ok(0));
        await_waiters(&task, page, 1);
        assert_eq!(ulock_wake(&task, UL_UNFAIR_LOCK, page, 0), Ok(0));
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(task.global.ulocks.lock().waiters(page), 1);
        assert!(!b.is_finished());
        go.send(()).unwrap();
        assert_eq!(a.join().unwrap(), (Ok(1), Ok(0)));
        assert_eq!(b.join().unwrap(), Ok(0));
    });
    assert_eq!(task.global.ulocks.lock().waiters(page), 0);
}
