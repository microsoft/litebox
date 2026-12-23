// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! XNU `bsd/kern/sys_ulock.c`.

use super::mach::bsd;
use super::*;
use core::time::Duration;
use litebox_common_macos::syscall::nr;
use litebox_platform::time::Instant as _;
use std::time::Instant;

pub(super) const UL_COMPARE_AND_WAIT: usize = 1;
pub(super) const UL_UNFAIR_LOCK: usize = 2;
pub(super) const ULF_WAKE_ALL: usize = 0x100;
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

/// A name for `thread`'s port in its task's space, like the TSD slot holds.
pub(super) fn port_of(task: &Task<Platform>, thread: &Task<Platform>) -> usize {
    task.global
        .ipc
        .lock()
        .copyout_send(thread.thread.guest.port) as usize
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
    deadline: Option<PlatformInstant>,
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
