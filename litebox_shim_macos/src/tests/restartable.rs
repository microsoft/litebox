// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::mach::{guest_page, mig_call, ndr, new_task, trap, word};
use super::ulock::{UL_COMPARE_AND_WAIT, ULF_WAKE_ALL, await_waiters, ulock_wait, ulock_wake};
use super::*;
use litebox::utils::TruncateExt as _;
use litebox_common_macos::syscall::mach_trap;
use std::sync::mpsc;

const RANGE: usize = 0x1_0000;
const RECOVERY: usize = RANGE + 0x30;
const INSIDE: usize = RANGE + 0x10;

fn register(task: &Task<Platform>) -> KernReturn {
    let own = trap(task, mach_trap::TASK_SELF, &[]);
    let mut ranges = ndr(&[1]);
    ranges.extend_from_slice(&(RANGE as u64).to_ne_bytes());
    ranges.extend_from_slice(&0x40u16.to_ne_bytes());
    ranges.extend_from_slice(&0x30u16.to_ne_bytes());
    ranges.extend_from_slice(&0u32.to_ne_bytes());
    KernReturn::from_raw(word(&mig_call(task, own.trunc(), 8000, &ranges, false), 32).cast_signed())
}

fn synchronize(task: &Task<Platform>) -> KernReturn {
    let own = trap(task, mach_trap::TASK_SELF, &[]);
    KernReturn::from_raw(word(&mig_call(task, own.trunc(), 8001, &[], false), 32).cast_signed())
}

fn block_on(task: &Task<Platform>, word: usize) -> bool {
    let timeout_us = usize::try_from(BOUND.as_micros()).unwrap();
    ulock_wait(task, UL_COMPARE_AND_WAIT, word, 0, timeout_us).is_ok()
}

fn wake_all(task: &Task<Platform>, word: usize) {
    assert_eq!(
        ulock_wake(task, UL_COMPARE_AND_WAIT | ULF_WAKE_ALL, word, 0),
        Ok(0)
    );
}

fn resume_at(task: &Task<Platform>, pc: usize) -> usize {
    let mut ctx = PtRegs {
        pc,
        ..PtRegs::default()
    };
    assert_eq!(task.continuation(&mut ctx), ContinueOperation::Resume);
    task.leave_guest();
    ctx.pc
}

/// Each sibling, in the guest or in the shim, resumes at the recovery address once.
#[test]
fn synchronize_resets_each_siblings_pc_once() {
    let task = new_task();
    assert_eq!(register(&task), KernReturn::SUCCESS);
    let (entered, in_guest) = mpsc::channel();
    let (waiting, synchronizer_waiting) = mpsc::channel();
    let running = spawn_guest_sibling(&task, entered, |sibling, mut ctx| {
        ctx.pc = INSIDE;
        assert_eq!(sibling.interrupt(&mut ctx), ContinueOperation::Resume);
        sibling.task.leave_guest();
        (ctx.pc, resume_at(&sibling.task, INSIDE))
    });
    let in_shim = on_thread(task.new_sibling(0), move |in_shim| {
        synchronizer_waiting.recv_timeout(BOUND).unwrap();
        resume_at(&in_shim, INSIDE)
    });
    in_guest.recv_timeout(BOUND).unwrap();
    let synchronizer = on_thread(task, move |task| {
        send_when_pause_waits(&task, waiting);
        let synchronized = synchronize(&task);
        task.global.mapping_hook.clear();
        (synchronized, resume_at(&task, INSIDE))
    });
    assert_eq!(
        synchronizer.recv_timeout(BOUND),
        Ok((KernReturn::SUCCESS, INSIDE))
    );
    assert_eq!(running.recv_timeout(BOUND), Ok((RECOVERY, INSIDE)));
    assert_eq!(in_shim.recv_timeout(BOUND), Ok(RECOVERY));
}

/// `task_rr_in_flight`: an overlapping synchronize fails with `KERN_ALREADY_WAITING`.
#[test]
fn overlapping_synchronize_fails_with_already_waiting() {
    let task = new_task();
    assert_eq!(register(&task), KernReturn::SUCCESS);
    let (waiting, first_in_flight) = mpsc::channel();
    let (returned, first_returned) = mpsc::channel();
    let first = on_thread(task.new_sibling(0), move |first| {
        send_when_pause_waits(&first, waiting);
        let result = synchronize(&first);
        returned.send(()).unwrap();
        result
    });
    let overlapping = on_thread(task, move |task| {
        first_in_flight.recv_timeout(BOUND).unwrap();
        let overlapped = synchronize(&task);
        // Paused by the first synchronize.
        resume_at(&task, 0);
        first_returned.recv_timeout(BOUND).unwrap();
        (overlapped, synchronize(&task))
    });
    assert_eq!(first.recv_timeout(BOUND), Ok(KernReturn::SUCCESS));
    assert_eq!(
        overlapping.recv_timeout(BOUND),
        Ok((KernReturn::ALREADY_WAITING, KernReturn::SUCCESS))
    );
}

/// A synchronize marks siblings blocked in a wait without ending the wait.
#[test]
fn synchronize_marks_a_sibling_blocked_in_a_wait_without_ending_it() {
    let task = new_task();
    assert_eq!(register(&task), KernReturn::SUCCESS);
    let lock = guest_page(&task);
    let blocked = |pc| {
        on_thread(task.new_sibling(0), move |sibling| {
            let waited = block_on(&sibling, lock);
            (waited, resume_at(&sibling, pc))
        })
    };
    let inside = blocked(INSIDE);
    let outside = blocked(RANGE + 0x40);
    await_waiters(&task, lock, 2);
    let synchronizer = on_thread(task, move |task| {
        let synchronized = synchronize(&task);
        wake_all(&task, lock);
        synchronized
    });
    assert_eq!(synchronizer.recv_timeout(BOUND), Ok(KernReturn::SUCCESS));
    assert_eq!(inside.recv_timeout(BOUND), Ok((true, RECOVERY)));
    assert_eq!(outside.recv_timeout(BOUND), Ok((true, RANGE + 0x40)));
}

/// A marked sibling's unresolved fault is delivered (`AST_BSD` before `AST_RESET_PCS`).
#[test]
fn unresolved_fault_of_a_marked_sibling_is_delivered() {
    let (program, base) = install_test_cache(0x17e_0000_0000);
    let (entrypoints, process, _) = program.into_parts();
    let task = entrypoints.task;
    assert_eq!(register(&task), KernReturn::SUCCESS);
    let page = base + 4 * PAGE_SIZE;
    // The shim can neither supply the page nor retry an access to it.
    assert_eq!(
        task.sys_mprotect(page, PAGE_SIZE, VmProtection::empty()),
        Ok(())
    );
    let info = litebox::shim::ExceptionInfo {
        exception: litebox::shim::Exception::DATA_ABORT_LOWER_EL,
        fault_address: page,
        // A level 3 translation fault on a read.
        esr: (0x24 << 26) | (1 << 25) | 0x07,
        kernel_mode: false,
        bus_error: false,
    };
    let (entered, in_guest) = mpsc::channel();
    let faulting = spawn_guest_sibling(&task, entered, move |sibling, mut ctx| {
        ctx.pc = INSIDE;
        sibling.exception(&mut ctx, &info)
    });
    in_guest.recv_timeout(BOUND).unwrap();
    // End the synchronizer so the faulting sibling's page-in can continue.
    let synchronizer = on_thread(task, |task| synchronize(&task));
    assert_eq!(synchronizer.recv_timeout(BOUND), Ok(KernReturn::SUCCESS));
    assert_eq!(
        faulting.recv_timeout(BOUND),
        Ok(ContinueOperation::Terminate)
    );
    assert_eq!(
        process.exit_status(),
        Some(128 + litebox_common_macos::SIGSEGV)
    );
}
