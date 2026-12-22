// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! XNU `bsd/kern/sys_ulock.c`.

use super::mach::bsd;
use super::*;
use litebox_common_macos::syscall::nr;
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
