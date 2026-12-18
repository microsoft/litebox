// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::mach::{bsd, guest_page, kr, new_task};
use super::ulock::{
    BOUND_US, UL_COMPARE_AND_WAIT, UL_UNFAIR_LOCK, await_waiters, errno, port_of, ulock_wait,
};
use super::*;
use crate::syscalls::mm::hook::Point;
use crate::syscalls::thread::PthreadRegistrationData;
use litebox::utils::TruncateExt as _;
use litebox_common_macos::{
    MachClock as _,
    errno::Errno,
    syscall::{mach_trap, nr},
    user_pointers::UserPtrMut,
};
use litebox_platform::sync::RawMutex as _;
use std::time::Instant;

const CUSTOM: usize = 0x0100_0000;

/// A create that fails once the thread and its port exist releases both and the port's name.
#[test]
fn failed_bsdthread_create_releases_the_thread_and_its_port() {
    let task = new_task();
    // The host libpthread's registration (`_pthread_bsdthread_init`).
    let mut registration = PthreadRegistrationData {
        version: 0x38,
        dispatch_queue_offset: 0xa0,
        tsd_offset: 0xe0,
        return_to_kernel_offset: 0x30,
        mach_thread_self_offset: 0x18,
        joinable_offset_bits: 0x18,
        wq_quantum_expiry_offset: 0xd0,
        ..PthreadRegistrationData::default()
    };
    bsd(
        &task,
        nr::BSDTHREAD_REGISTER,
        &[
            0x1c14,
            0x1c08,
            0x4000,
            core::ptr::from_mut(&mut registration) as usize,
            size_of::<PthreadRegistrationData>(),
            0xa0,
        ],
    )
    .unwrap();
    let before = task.global.ipc.lock().live_counts();
    // An unwritable mach-thread-self slot.
    assert_eq!(
        bsd(&task, nr::BSDTHREAD_CREATE, &[0x1000, 0, 8, 8, CUSTOM]),
        errno(Errno::EFAULT)
    );
    assert_eq!(task.global.ipc.lock().live_counts(), before);
    assert_eq!(task.process.0.threads.lock().len(), 1);
    assert_eq!(
        task.process
            .0
            .live_threads
            .underlying_atomic()
            .load(Ordering::Relaxed),
        1
    );
}

/// libpthread's join: once the terminating thread has left the task, the kernel publishes its
/// port name, low bits clear, in the join word, wakes the joiner, then releases the name.
#[test]
fn bsdthread_terminate_wakes_the_join_ulock_then_releases_the_port() {
    let task = new_task();
    let join_page = guest_page(&task);
    let stack = guest_page(&task);
    let worker = task.new_sibling(0);
    let worker_port = port_of(&task, &worker);
    let join_word = UserPtrMut::<u32>::from_usize(join_page);
    join_word
        .write_at_offset::<Platform>(0, worker_port.trunc())
        .unwrap();
    std::thread::scope(|scope| {
        let joiner = task.new_sibling(0);
        let waiter = scope
            .spawn(move || ulock_wait(&joiner, UL_UNFAIR_LOCK, join_page, worker_port, BOUND_US));
        await_waiters(&task, join_page, 1);
        assert_eq!(
            bsd(
                &worker,
                nr::BSDTHREAD_TERMINATE,
                &[stack, PAGE_SIZE, worker_port, join_page]
            ),
            Ok(0)
        );
        assert_eq!(
            worker.continuation(&mut PtRegs::default()),
            ContinueOperation::Terminate
        );
        assert!(
            task.global
                .ipc
                .lock()
                .thread_for_name(worker_port.trunc())
                .is_some()
        );
        let id = worker.thread.guest.id;
        drop(worker);
        assert!(!task.process.0.threads.lock().contains_key(&id));
        assert_eq!(waiter.join().unwrap(), Ok(0));
    });
    let port: u32 = worker_port.trunc();
    assert_eq!(join_word.read_at_offset::<Platform>(0), Some(port & !0x3));
    assert!(!task.global.mm.range_has_permissions(
        stack..stack + PAGE_SIZE,
        litebox::platform::page_mgmt::MemoryRegionPermissions::READ
    ));
    assert_eq!(
        task.global.ipc.lock().deallocate(worker_port.trunc()),
        KernReturn::INVALID_NAME
    );
}

#[test]
fn process_exit_ends_blocked_waits_and_the_last_thread_exits() {
    let task = new_task();
    let page = guest_page(&task);
    let process = task.process.clone();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..3)
            .map(|_| {
                let waiter = task.new_sibling(0);
                scope.spawn(move || {
                    <Platform as litebox::platform::ThreadProvider>::run_test_thread(|| {
                        waiter.start_thread();
                        let result = ulock_wait(&waiter, UL_COMPARE_AND_WAIT, page, 0, BOUND_US);
                        (result, waiter.continuation(&mut PtRegs::default()))
                    })
                })
            })
            .collect();
        await_waiters(&task, page, 3);
        let start = Instant::now();
        while task
            .process
            .0
            .threads
            .lock()
            .values()
            .filter(|thread| thread.interrupt.lock().is_some())
            .count()
            < 3
        {
            assert!(
                start.elapsed() < BOUND,
                "waiters never became interruptible"
            );
            std::thread::yield_now();
        }
        assert_eq!(bsd(&task, nr::EXIT, &[7]), Ok(0));
        for handle in handles {
            assert_eq!(
                handle.join().unwrap(),
                (errno(Errno::EINTR), ContinueOperation::Terminate)
            );
        }
    });
    assert_eq!(bsd(&task, nr::EXIT, &[9]), Ok(0));
    assert_eq!(process.exit_status(), Some(7));

    let task = new_task();
    let process = task.process.clone();
    let worker = task.new_sibling(0);
    drop(task);
    assert_eq!(process.exit_status(), None);
    drop(worker);
    assert_eq!(process.exit_status(), Some(0));
}

/// A sibling's exit ends a `mach_wait_until` long before its deadline.
#[test]
fn process_exit_ends_a_mach_wait_until() {
    let task = new_task();
    let sleeper = task.new_sibling(0);
    let platform = task.global.platform;
    let timebase = platform.mach_timebase_info();
    let ticks = (2 * BOUND).as_nanos() * u128::from(timebase.denom) / u128::from(timebase.numer);
    let deadline = platform.mach_absolute_time() + u64::try_from(ticks).unwrap();
    let (waiting, waited) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let sleeper = scope.spawn(move || {
            <Platform as litebox::platform::ThreadProvider>::run_test_thread(|| {
                sleeper.start_thread();
                sleeper.global.mapping_hook.set(move |point| {
                    if point == Point::GuestWaiting {
                        let _ = waiting.send(());
                    }
                });
                let result = kr(&sleeper, mach_trap::MACH_WAIT_UNTIL, &[deadline.trunc()]);
                sleeper.global.mapping_hook.clear();
                (result, sleeper.continuation(&mut PtRegs::default()))
            })
        });
        waited
            .recv_timeout(BOUND)
            .expect("the sleeper never waited in the guest");
        let start = Instant::now();
        assert_eq!(bsd(&task, nr::EXIT, &[7]), Ok(0));
        assert_eq!(
            sleeper.join().unwrap(),
            (KernReturn::ABORTED, ContinueOperation::Terminate)
        );
        assert!(start.elapsed() < BOUND);
    });
}
