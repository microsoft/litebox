// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Thread lifecycle, signal state and `bsdthread_ctl`, driven through the
//! syscall dispatcher. Other guest threads are sibling tasks on host test
//! threads.

use super::mach::{bsd, guest_page, kr, mig_call, ndr, new_task, trap, word};
use super::ulock::{
    BOUND_US, UL_COMPARE_AND_WAIT, UL_UNFAIR_LOCK, await_waiters, errno, port_of, ulock_wait,
};
use super::*;
use crate::syscalls::thread::PthreadRegistrationData;
use core::time::Duration;
use litebox::utils::TruncateExt as _;
use litebox_common_macos::{
    errno::Errno,
    syscall::{mach_trap, nr},
    user_pointers::UserPtrMut,
};
use std::time::Instant;

/// The host libpthread's registration (`_pthread_bsdthread_init`).
fn host_registration() -> PthreadRegistrationData {
    PthreadRegistrationData {
        version: 0x38,
        dispatch_queue_offset: 0xa0,
        tsd_offset: 0xe0,
        return_to_kernel_offset: 0x30,
        mach_thread_self_offset: 0x18,
        joinable_offset_bits: 0x18,
        wq_quantum_expiry_offset: 0xd0,
        ..PthreadRegistrationData::default()
    }
}

const PTHREAD_SIZE: usize = 0x4000;
const THREAD_START: usize = 0x1c14;

fn register(task: &Task<Platform>, data: &mut PthreadRegistrationData) -> Result<usize, usize> {
    bsd(
        task,
        nr::BSDTHREAD_REGISTER,
        &[
            THREAD_START,
            0x1c08,
            PTHREAD_SIZE,
            core::ptr::from_mut(data) as usize,
            size_of::<PthreadRegistrationData>(),
            0xa0,
        ],
    )
}

/// `bsdthread_register` returns the supported features and copies out what
/// libpthread reads; a process registers once.
#[test]
fn bsdthread_register_validates_clamps_and_copies_out() {
    let task = new_task();
    let mut data = host_registration();
    assert_eq!(
        register(&task, &mut data),
        Ok(syscalls::thread::PTHREAD_FEATURE_SUPPORTED as usize)
    );
    // No workqueue features: KEVENT, WORKLOOP and COOPERATIVE_WORKQ are clear.
    assert_eq!(syscalls::thread::PTHREAD_FEATURE_SUPPORTED, 0x4000_001f);
    let PthreadRegistrationData {
        main_qos,
        stack_addr_hint,
        mutex_default_policy,
        tsd_offset,
        mach_thread_self_offset,
        ..
    } = data;
    // The unspecified main thread gets QOS_CLASS_DEFAULT (legacy) imposed.
    assert_eq!(main_qos, 0x8ff);
    // 64 default stacks below the shared region, slid down by less than four.
    let hint = usize::try_from(stack_addr_hint).unwrap();
    let highest = 0x1_8000_0000 - 64 * 512 * 1024;
    assert!(
        (highest - 4 * 512 * 1024 < hint) && hint <= highest && hint % PAGE_SIZE == 0,
        "{hint:#x}"
    );
    // First-fit, with ordinary mutexes on ulocks
    // (_PTHREAD_REG_DEFAULT_USE_ULOCK | PTHREAD_MUTEX_POLICY_FIRSTFIT_NP).
    assert_eq!(mutex_default_policy, 0x103);
    assert_eq!((tsd_offset, mach_thread_self_offset), (0xe0, 0x18));
    // One registration per process.
    assert_eq!(
        register(&task, &mut host_registration()),
        errno(Errno::EINVAL)
    );
}

/// libpthread maps each pthread stack ANYWHERE at the registered
/// `stack_addr_hint`, which XNU only searches upward from, so the hint must
/// leave room above it with the main stack reserved at the top of the map.
#[test]
fn pthread_stacks_fit_above_the_registered_stack_hint() {
    use litebox::platform::{PageManagementProvider, page_mgmt::AllocationDirection};
    /// A default pthread stack, its guard page and the pthread_t, rounded.
    const STACK_ALLOCATION: usize = 0x8c000;
    const MAIN_STACK_RESERVATION: usize = 8 * 1024 * 1024 + PAGE_SIZE;
    const VM_FLAGS_ANYWHERE: usize = 1;
    const VM_PROT_DEFAULT: usize = 3;
    let task = new_task();
    // The loader's main stack reservation.
    let main_stack = task
        .reserve_anonymous(
            <Platform as PageManagementProvider<PAGE_SIZE>>::TASK_ADDR_MIN,
            MAIN_STACK_RESERVATION,
            AllocationDirection::TopDown,
        )
        .unwrap();
    let mut data = host_registration();
    assert!(register(&task, &mut data).is_ok());
    let PthreadRegistrationData {
        stack_addr_hint, ..
    } = data;
    let hint = usize::try_from(stack_addr_hint).unwrap();
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    let mut address = hint;
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_VM_MAP,
            &[
                own,
                (&raw mut address) as usize,
                STACK_ALLOCATION,
                PAGE_SIZE - 1,
                VM_FLAGS_ANYWHERE,
                VM_PROT_DEFAULT,
            ]
        ),
        KernReturn::SUCCESS
    );
    assert!(
        hint <= address && address + STACK_ALLOCATION <= main_stack,
        "{address:#x} for hint {hint:#x}"
    );
}

#[test]
fn bsdthread_create_rejects_bad_requests_and_releases_everything() {
    const CUSTOM: usize = 0x0100_0000;
    const QOSCLASS: usize = 0x0800_0000;
    let task = new_task();
    let create = |pthread: usize, flags: usize| {
        bsd(
            &task,
            nr::BSDTHREAD_CREATE,
            &[0x1000, 0, pthread, pthread, flags],
        )
    };
    let pthread = guest_page(&task);
    // Before registration.
    assert_eq!(create(pthread, CUSTOM), errno(Errno::EINVAL));
    register(&task, &mut host_registration()).unwrap();
    let before = task.global.ipc.lock().live_counts();
    // No PTHREAD_START_CUSTOM; an invalid QoS; an unwritable
    // mach-thread-self slot.
    for (pthread, flags, error) in [
        (pthread, 0, Errno::EINVAL),
        (pthread, CUSTOM | QOSCLASS, Errno::EINVAL),
        (8, CUSTOM, Errno::EFAULT),
    ] {
        assert_eq!(create(pthread, flags), errno(error), "{flags:#x}");
    }
    // Each failure released the thread, its port and the port's name.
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

#[test]
fn a_host_signal_pending_at_thread_termination_ends_the_process() {
    use litebox::platform::{TimerHandle as _, TimerProvider as _};
    use litebox_platform::sync::WaitWakerProvider as _;
    struct SendOnWake(std::sync::mpsc::SyncSender<()>);
    impl std::task::Wake for SendOnWake {
        fn wake(self: Arc<Self>) {
            let _ = self.0.try_send(());
        }
    }

    let task = new_task();
    let worker = task.new_sibling(0);
    let process = task.process.clone();
    std::thread::scope(|scope| {
        let process = &process;
        scope
            .spawn(move || {
                <Platform as litebox::platform::ThreadProvider>::run_test_thread(|| {
                    worker.start_thread();
                    // The platform records the timer's SIGINT for this
                    // thread's process before it wakes the thread's waker.
                    let platform = worker.global.platform;
                    let (sender, delivered) = std::sync::mpsc::sync_channel(1);
                    platform.update_waker(Some(Arc::new(SendOnWake(sender)).into()));
                    let timer = platform
                        .create_timer(litebox_common_linux::signal::Signal::SIGINT)
                        .unwrap();
                    timer.set_timer(Duration::from_millis(1));
                    assert_eq!(delivered.recv_timeout(BOUND), Ok(()));
                    drop(timer);
                    platform.update_waker(None);
                    assert_eq!(bsd(&worker, nr::BSDTHREAD_TERMINATE, &[0, 0, 0, 0]), Ok(0));
                    assert_eq!(process.exit_status(), None);
                    assert_eq!(
                        worker.continuation(&mut PtRegs::default()),
                        ContinueOperation::Terminate
                    );
                });
            })
            .join()
            .unwrap();
    });
    assert_eq!(process.exit_status(), Some(128 + SIGINT));
}

#[test]
fn signal_masks_are_per_thread_and_sigprocmask_reaches_every_thread() {
    let task = new_task();
    let sibling = task.new_sibling(0);
    let mask = |task: &Task<Platform>| task.thread.guest.signal_mask.load(Ordering::Relaxed);
    let set = 0b110u32 | (1 << 8);
    // __pthread_sigmask: this thread only; SIGKILL stays unmaskable.
    assert_eq!(
        bsd(
            &task,
            nr::PTHREAD_SIGMASK,
            &[1, (&raw const set) as usize, 0]
        ),
        Ok(0)
    );
    assert_eq!((mask(&task), mask(&sibling)), (0b110, 0));
    // A new thread inherits its creator's mask.
    assert_eq!(mask(&task.new_sibling(0)), 0b110);
    // sigprocmask: every thread.
    let other = 0b1000u32;
    let mut old = 0u32;
    assert_eq!(
        bsd(
            &sibling,
            nr::SIGPROCMASK,
            &[3, (&raw const other) as usize, (&raw mut old) as usize]
        ),
        Ok(0)
    );
    assert_eq!(old, 0);
    assert_eq!((mask(&task), mask(&sibling)), (0b1000, 0b1000));
    assert_eq!(
        bsd(
            &task,
            nr::PTHREAD_SIGMASK,
            &[9, (&raw const set) as usize, 0]
        ),
        errno(Errno::EINVAL)
    );
    assert_eq!(
        bsd(&task, nr::PTHREAD_SIGMASK, &[1, 8, 0]),
        errno(Errno::EFAULT)
    );
}

/// `bsdthread_ctl` as `pthread_set_qos_class_self_np` and
/// `pthread_qos_max_parallelism` issue it on a non-workqueue thread.
#[test]
fn bsdthread_ctl_follows_xnu_for_a_non_workqueue_thread() {
    const SET_SELF: usize = 0x100;
    const QOS_FLAG: usize = 0x1;
    const QOS_MAX_PARALLELISM: usize = 0x800;
    const COUNT_LOGICAL: usize = 0x1;
    const USER_INITIATED: usize = 0x10ff;
    let task = new_task();
    let ctl = |command: usize, args: [usize; 3]| {
        bsd(
            &task,
            nr::BSDTHREAD_CTL,
            &[command, args[0], args[1], args[2]],
        )
    };
    // A thread opted out of QoS can't change it; registration gives the main
    // thread one.
    assert_eq!(
        ctl(SET_SELF, [USER_INITIATED, 0, QOS_FLAG]),
        errno(Errno::EPERM)
    );
    register(&task, &mut host_registration()).unwrap();
    assert_eq!(ctl(SET_SELF, [USER_INITIATED, 0, QOS_FLAG]), Ok(0));
    assert_eq!(*task.thread.guest.qos.lock(), 5);
    // The host's qos_max_parallelism, in logical processors.
    let logical = litebox_common_macos::QosParallelism::qos_max_parallelism(
        task.global.platform,
        Some(4),
        true,
    )
    .expect("host parallelism");
    assert!(logical >= 1);
    assert_eq!(
        ctl(QOS_MAX_PARALLELISM, [4, COUNT_LOGICAL, 0]),
        Ok(usize::try_from(logical).unwrap())
    );
}

/// XNU's user-join order (thread.c thread_deallocate_complete,
/// pthread_shims.c bsdthread_terminate): once the terminated thread has left
/// the task, the join word is published and the joiner woken while the port
/// still names the thread; then the saved name is released and the port dies.
#[test]
fn bsdthread_terminate_wakes_a_user_join_ulock() {
    let task = new_task();
    let page = guest_page(&task);
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    let worker = task.new_sibling(0);
    let id = worker.thread.guest.id;
    let worker_port: u32 = port_of(&task, &worker).trunc();
    let gate = UserPtrMut::<u32>::from_usize(page);
    gate.write_at_offset::<Platform>(0, worker_port).unwrap();
    std::thread::scope(|scope| {
        let joiner = task.new_sibling(0);
        let waiter = scope.spawn(move || {
            let result = ulock_wait(
                &joiner,
                UL_UNFAIR_LOCK,
                page,
                worker_port as usize,
                BOUND_US,
            );
            (result, joiner)
        });
        await_waiters(&task, page, 1);
        // An aligned address, not a port name, is the join word.
        assert_eq!(
            bsd(
                &worker,
                nr::BSDTHREAD_TERMINATE,
                &[0, 0, worker_port as usize, page]
            ),
            Ok(0)
        );
        assert_eq!(task.global.ulocks.lock().waiters(page), 1, "woken at exit");
        // Hold the wake: the worker's teardown stops in it.
        let ulocks = task.global.ulocks.lock();
        let teardown = scope.spawn(move || drop(worker));
        let start = Instant::now();
        while gate.read_at_offset::<Platform>(0) == Some(worker_port) {
            assert!(start.elapsed() < BOUND, "never published");
            std::thread::yield_now();
        }
        assert_eq!(gate.read_at_offset::<Platform>(0), Some(worker_port & !0x3));
        assert_eq!(
            task.global.ipc.lock().thread_for_name(worker_port),
            Some(id),
            "the port still names the thread"
        );
        // The thread is no longer active.
        let reply = mig_call(&task, worker_port, 3612, &ndr(&[4, 6]), false);
        assert_eq!(word(&reply, 32), 37, "KERN_TERMINATED");
        let (ports, names) = task.global.ipc.lock().live_counts();
        drop(ulocks);
        teardown.join().unwrap();
        let (woken, _joiner) = waiter.join().unwrap();
        assert_eq!(woken, Ok(0));
        // The thread's port and its one name are gone.
        assert_eq!(task.global.ipc.lock().live_counts(), (ports - 1, names - 1));
    });
    assert_eq!(
        kr(
            &task,
            mach_trap::MACH_PORT_DEALLOCATE,
            &[own, worker_port as usize]
        ),
        KernReturn::INVALID_NAME,
        "the saved port name was released"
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
        // Wait until every waiter can be interrupted.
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
    // A later exit does not change the status.
    assert_eq!(bsd(&task, nr::EXIT, &[9]), Ok(0));
    drop(task);
    assert_eq!(process.wait_for_exit(), 7);

    // Without an exit, the last thread's end exits the process with 0.
    let task = new_task();
    let process = task.process.clone();
    let worker = task.new_sibling(0);
    drop(task);
    assert_eq!(process.exit_status(), None);
    drop(worker);
    assert_eq!(process.wait_for_exit(), 0);
}
