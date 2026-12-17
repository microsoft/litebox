// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::devices::Devices;
use alloc::boxed::Box;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, Ordering};
use litebox_platform::sync::Mutex;
use litebox_platform_vm_kernel::kthread::{self, Kthread, Ran, Stack, WaitQueue};
use litebox_platform_vm_kernel::preempt::NoPreempt;
use litebox_platform_vm_kernel::{Instant, VmKernel, cpu};
use litebox_shim_vm_kernel::ProcessTimer;

pub(crate) fn kthreads(devices: &Devices) {
    assert_eq!(cpu::online_count(), 1, "before the other CPUs start");
    let queue = Arc::new(WaitQueue::new());
    let lock: Arc<Mutex<VmKernel, ()>> = Arc::new(Mutex::new(()));
    let a = start({
        let (queue, lock) = (queue.clone(), lock.clone());
        move || {
            let _guard = lock.lock();
            queue.prepare().sleep(None);
        }
    });
    let b = start({
        let lock = lock.clone();
        move || drop(lock.lock())
    });
    let c = start({
        let queue = queue.clone();
        move || queue.prepare().sleep(None)
    });
    let now = Instant::from_nanos(0);
    assert!(!a.is_due(now) && !b.is_due(now) && !c.is_due(now));
    assert_eq!(queue.wake(usize::MAX), 2);
    assert!(a.is_due(now) && !b.is_due(now) && c.is_due(now));
    finished(step(a));
    assert!(b.is_due(now), "a lock's release wakes its sleeper");
    finished(step(b));
    finished(step(c));
    check_driver_waits();
    devices.arm(None);
    let spin = Arc::new(AtomicBool::new(true));
    let stack = Stack::allocate().expect("a kernel thread stack");
    let thread = Kthread::new(stack, {
        let spin = spin.clone();
        Box::new(move || {
            while spin.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        })
    });
    cpu::acknowledge();
    let fired = devices.timer_fired();
    let Ran::Preempted(thread) = thread.run(Some(now)).0 else {
        panic!("a run past its slice end is preempted");
    };
    assert!(
        devices.timer_fired() > fired,
        "the timer interrupts a run past its slice end"
    );
    spin.store(false, Ordering::Relaxed);
    finished(step(thread));
    let deferred = Arc::new(AtomicBool::new(false));
    let stack = Stack::allocate().expect("a kernel thread stack");
    let thread = Kthread::new(stack, {
        let deferred = deferred.clone();
        Box::new(move || {
            {
                let _no_preempt = NoPreempt::new();
                cpu::wake_idle_or_resched();
                kthread::safe_point();
                deferred.store(true, Ordering::Relaxed);
            }
            kthread::safe_point();
        })
    });
    cpu::acknowledge();
    let (Ran::Preempted(thread), Some(_)) = thread.run(None) else {
        panic!("a run marked to reschedule ends at a safe point, with the end the mark made");
    };
    assert!(
        deferred.load(Ordering::Relaxed),
        "a safe point in a section with interrupts disabled defers"
    );
    finished(step(thread));
    devices.arm(None);
    cpu::acknowledge();
}

/// Model two synchronous shares. Use synthetic times so a slow host can't
/// change whether the wait is due. No driver or real timer is needed.
fn check_driver_waits() {
    let before = Instant::from_nanos(0);
    let deadline = Instant::from_nanos(1);
    let wait = |queue: &Arc<WaitQueue>| {
        let queue = queue.clone();
        start(move || queue.prepare().sleep_with_handoff(deadline))
    };
    let a = Arc::new(WaitQueue::new());
    let b = Arc::new(WaitQueue::new());
    let first = wait(&a);
    let second = wait(&b);
    let key = first.handoff().expect("driver wait offers a handoff");
    assert!(key.matches(&a) && !key.matches(&b));
    // A different queue must take the ordinary wake path, not resume `first`.
    b.wake_caller(Some(key));
    assert!(second.is_due(before) && !first.is_due(before));
    finished(step(second));
    assert!(first.is_due(deadline));
    finished(step(first));
    assert_eq!(a.wake(1), 0, "no registration remains after timeout");
}

fn start(work: impl FnOnce() + Send + 'static) -> Kthread {
    let stack = Stack::allocate().expect("a kernel thread stack");
    match step(Kthread::new(stack, Box::new(work))) {
        Ran::Slept(thread) => thread,
        Ran::Finished(_) | Ran::Parked(_) => panic!("the kernel thread did not sleep"),
        Ran::Preempted(_) => unreachable!("`step` resumes a preempted thread"),
    }
}

fn step(mut thread: Kthread) -> Ran {
    loop {
        cpu::acknowledge();
        match thread.run(None).0 {
            Ran::Preempted(preempted) => thread = preempted,
            ran => return ran,
        }
    }
}

fn finished(ran: Ran) {
    assert!(matches!(ran, Ran::Finished(_)), "the kernel thread stopped");
}
