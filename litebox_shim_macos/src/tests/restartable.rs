// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::mach::{bsd, guest_page, mig_call, ndr, new_task, trap, word};
use super::ulock::{BOUND_US, UL_COMPARE_AND_WAIT, ULF_WAKE_ALL, await_waiters, ulock_wait};
use super::*;
use litebox::utils::TruncateExt as _;
use litebox_common_macos::syscall::{mach_trap, nr};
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

fn resume_at(task: &Task<Platform>, pc: usize) -> usize {
    let mut ctx = PtRegs {
        pc,
        ..PtRegs::default()
    };
    assert_eq!(task.continuation(&mut ctx), ContinueOperation::Resume);
    task.leave_guest();
    ctx.pc
}

/// Each sibling, in the guest, in the shim or blocked in a wait (which goes on), resumes at the
/// recovery address once; a synchronize overlapping it fails with `KERN_ALREADY_WAITING`
/// (`task_rr_in_flight`).
#[test]
fn synchronize_resets_each_siblings_pc_once() {
    let task = new_task();
    assert_eq!(register(&task), KernReturn::SUCCESS);
    let lock = guest_page(&task);
    let blocked = |pc| {
        on_thread(task.new_sibling(0), move |sibling| {
            let waited = ulock_wait(&sibling, UL_COMPARE_AND_WAIT, lock, 0, BOUND_US).is_ok();
            let resumed = (waited, resume_at(&sibling, pc));
            terminate_thread(sibling);
            resumed
        })
    };
    let (inside, outside) = (blocked(INSIDE), blocked(RANGE + 0x40));
    await_waiters(&task, lock, 2);
    let (entered, in_guest) = mpsc::channel();
    let (waiting, synchronizer_waiting) = mpsc::channel();
    let running = spawn_guest_sibling(
        &task,
        |_| {},
        entered,
        |sibling, mut ctx| {
            ctx.pc = INSIDE;
            assert_eq!(sibling.interrupt(&mut ctx), ContinueOperation::Resume);
            sibling.task.leave_guest();
            (ctx.pc, resume_at(&sibling.task, INSIDE))
        },
    );
    let in_shim = on_thread(task.new_sibling(0), move |in_shim| {
        synchronizer_waiting.recv_timeout(BOUND).unwrap();
        let resumed = (synchronize(&in_shim), resume_at(&in_shim, INSIDE));
        terminate_thread(in_shim);
        resumed
    });
    in_guest.recv_timeout(BOUND).unwrap();
    let synchronizer = on_thread(task, move |task| {
        send_at(&task, Point::PauseWaiting, waiting);
        let synchronized = synchronize(&task);
        task.global.mapping_hook.clear();
        let wake_all = [UL_COMPARE_AND_WAIT | ULF_WAKE_ALL, lock, 0];
        assert_eq!(bsd(&task, nr::ULOCK_WAKE, &wake_all), Ok(0));
        let resumed = (synchronized, resume_at(&task, INSIDE));
        terminate_thread(task);
        resumed
    });
    assert_eq!(
        synchronizer.recv_timeout(BOUND),
        Ok((KernReturn::SUCCESS, INSIDE))
    );
    assert_eq!(running.recv_timeout(BOUND), Ok((RECOVERY, INSIDE)));
    assert_eq!(
        in_shim.recv_timeout(BOUND),
        Ok((KernReturn::ALREADY_WAITING, RECOVERY))
    );
    assert_eq!(inside.recv_timeout(BOUND), Ok((true, RECOVERY)));
    assert_eq!(outside.recv_timeout(BOUND), Ok((true, RANGE + 0x40)));
}
