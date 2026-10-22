// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest waits across threads: queued waits racing their ends. Other guest threads are sibling
//! tasks on host test threads.

use super::mach::{bsd, guest_page, kr, mig_call, ndr, new_task, trap, word};
use super::*;
use core::time::Duration;
use litebox::utils::TruncateExt as _;
use litebox_common_macos::{
    errno::Errno,
    mach::{MachMsgPortDescriptor, msg_type},
    syscall::{mach_trap, nr},
};
use std::time::Instant;

/// A `SYNC_POLICY_FIFO` semaphore.
fn create_semaphore(task: &Task<Platform>, value: u32) -> usize {
    let own = trap(task, mach_trap::TASK_SELF, &[]);
    let reply = mig_call(task, own.trunc(), 3418, &ndr(&[0, value]), false);
    word(&reply, 28) as usize
}

fn destroy_semaphore(task: &Task<Platform>, semaphore: usize) {
    let own = trap(task, mach_trap::TASK_SELF, &[]);
    let mut body = 1u32.to_ne_bytes().to_vec();
    body.extend_from_slice(zerocopy::IntoBytes::as_bytes(&MachMsgPortDescriptor {
        name: semaphore.trunc(),
        disposition: u8::try_from(msg_type::COPY_SEND).unwrap(),
        ..Default::default()
    }));
    assert_eq!(word(&mig_call(task, own.trunc(), 3419, &body, true), 32), 0);
}

/// Waits until `count` guest waits have queued and fixed their deadlines.
pub(super) fn await_waits(task: &Task<Platform>, count: usize) {
    let start = Instant::now();
    while task.global.waited_deadlines.lock().len() != count {
        assert!(start.elapsed() < BOUND, "waiters never blocked");
        std::thread::yield_now();
    }
}

/// Runs `f` on `sibling`, an interruptible thread, on a new host thread, then ends the thread.
pub(super) fn spawn_sibling<'scope, T: Send + 'scope>(
    scope: &'scope std::thread::Scope<'scope, '_>,
    sibling: Task<Platform>,
    f: impl FnOnce(&Task<Platform>) -> T + Send + 'scope,
) -> std::thread::ScopedJoinHandle<'scope, T> {
    scope.spawn(move || {
        <Platform as litebox::platform::ThreadProvider>::run_test_thread(|| {
            sibling.start_thread();
            let result = f(&sibling);
            terminate_thread(sibling);
            result
        })
    })
}

/// Runs `wait` on a sibling of `task` that stops at each of `points`, such as `GuestWaiting`
/// (queued, not waited) and `GuestWaited` (ended, not withdrawn), while `at` runs here.
fn hold_waiter<T: Send>(
    task: &Task<Platform>,
    points: &'static [Point],
    wait: impl FnOnce(&Task<Platform>) -> T + Send,
    mut at: impl FnMut(Point),
) -> T {
    let (report, reports) = mpsc::channel();
    let (resume, resumes) = mpsc::channel::<()>();
    let sibling = task.new_sibling(0);
    std::thread::scope(|scope| {
        let waiter = spawn_sibling(scope, sibling, move |sibling| {
            sibling.global.mapping_hook.set(move |point| {
                if points.contains(&point) {
                    report.send(point).unwrap();
                    resumes.recv_timeout(BOUND).unwrap();
                }
            });
            let result = wait(sibling);
            // Drops `report`, which ends the loop below.
            sibling.global.mapping_hook.clear();
            result
        });
        while let Ok(point) = reports.recv_timeout(BOUND) {
            at(point);
            resume.send(()).unwrap();
        }
        waiter.join().unwrap()
    })
}

/// A wait's deadline when its row lets the deadline pass.
const SHORT: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug)]
enum Queue {
    Semaphore,
    Ulock,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    Granted,
    TimedOut,
    Destroyed,
}

impl Queue {
    fn create(self, task: &Task<Platform>) -> usize {
        match self {
            Self::Semaphore => create_semaphore(task, 0),
            Self::Ulock => guest_page(task),
        }
    }

    fn wait(self, task: &Task<Platform>, object: usize, timeout: Duration) -> Ended {
        use litebox_common_macos::KernReturn as K;
        let milliseconds = u32::try_from(timeout.as_millis()).unwrap();
        let wide = milliseconds as usize;
        // The call's result, 0 on success, and its results for the other ends in order.
        let (result, ends) = match self {
            Self::Semaphore => {
                let timespec = [object, wide / 1000, wide % 1000 * 1_000_000];
                let ends = [K::OPERATION_TIMED_OUT, K::TERMINATED];
                let kern = |result: K| result.raw().cast_unsigned();
                let result = kr(task, mach_trap::SEMAPHORE_TIMEDWAIT, &timespec);
                (kern(result), ends.map(kern))
            }
            Self::Ulock => {
                let result = bsd(task, nr::ULOCK_WAIT, &[1, object, 0, wide * 1000]);
                let ends = [Errno::ETIMEDOUT].map(|error| error.raw().trunc());
                let result = result.err().unwrap_or(0).trunc();
                (result, [ends[0], u32::MAX])
            }
        };
        match ends.iter().position(|&end| end == result) {
            _ if result == 0 => Ended::Granted,
            Some(index) => [Ended::TimedOut, Ended::Destroyed][index],
            None => panic!("{self:?}: {result:#x}"),
        }
    }

    /// Grants the waiter, or with `take` takes a grant left over; whether it succeeded.
    fn grant(self, task: &Task<Platform>, object: usize, take: bool) -> bool {
        match (self, take) {
            (Self::Semaphore, false) => {
                kr(task, mach_trap::SEMAPHORE_SIGNAL, &[object]) == KernReturn::SUCCESS
            }
            (Self::Semaphore, true) => {
                kr(task, mach_trap::SEMAPHORE_TIMEDWAIT, &[object, 0, 0]) == KernReturn::SUCCESS
            }
            (Self::Ulock, _) => bsd(task, nr::ULOCK_WAKE, &[1, object, 0]) == Ok(0),
        }
    }
}

/// A queued wait resolves exactly once: a grant before its deadline or destroy stays
/// committed; one that lost the race goes to the next waiter or stays available.
#[test]
fn queued_waits_resolve_once() {
    use {Ended::*, Queue::*};
    // The queue; the events while the wait is queued and after it ended: a Grant, the deadline
    // passing (X), or a Destroy of the semaphore; how the wait ends; and
    // whether a grant is left (a ulock's wakes do not prepost, so not for a ulock).
    let rows = [
        (Semaphore, "G", "", Granted, false),
        (Semaphore, "X", "G", TimedOut, true),
        (Semaphore, "X", "D", TimedOut, false),
        (Semaphore, "GX", "", Granted, false),
        (Semaphore, "GD", "", Granted, false),
        (Semaphore, "D", "", Destroyed, false),
        (Ulock, "G", "", Granted, false),
        (Ulock, "X", "G", TimedOut, false),
        (Ulock, "GX", "", Granted, false),
    ];
    let task = new_task();
    for row @ (queue, queued, ended, end, left) in rows {
        let object = queue.create(&task);
        let timeout = if queued.contains('X') { SHORT } else { BOUND };
        let mut stops = 0;
        let at = |point| {
            stops += 1;
            let events = if point == Point::GuestWaiting {
                queued
            } else {
                ended
            };
            for event in events.chars() {
                match event {
                    'G' => assert!(queue.grant(&task, object, false), "{row:?}"),
                    'X' => std::thread::sleep(SHORT),
                    _ => {
                        destroy_semaphore(&task, object);
                        // The name still holds the port of the deactivated semaphore.
                        let signal = kr(&task, mach_trap::SEMAPHORE_SIGNAL, &[object]);
                        assert_eq!(signal, KernReturn::TERMINATED, "{row:?}");
                        // A wait that took a prepost keeps its result though its signal fails.
                        let preposted = create_semaphore(&task, 1);
                        let arguments = [preposted, object, 0, 0, 0, 0];
                        let semwait = bsd(&task, nr::SEMWAIT_SIGNAL_NOCANCEL, &arguments);
                        assert_eq!(semwait, Ok(0), "{row:?}");
                    }
                }
            }
        };
        let wait = |waiter: &Task<Platform>| queue.wait(waiter, object, timeout);
        let waited = hold_waiter(&task, &[Point::GuestWaiting, Point::GuestWaited], wait, at);
        assert_eq!((stops, waited), (2, end), "{row:?}");
        if !matches!(queue, Ulock) {
            assert_eq!(queue.grant(&task, object, true), left, "{row:?}");
        }
        // Drained queues release their entries' room.
        let capacity = task.global.semaphores.lock().waiter_capacity();
        assert_eq!(capacity, 0, "{row:?}");
    }
}

/// A semaphore trap keeps the semaphore it found through a reclaim of its port
/// (`convert_port_to_semaphore`'s reference): a signal and a wait hold the semaphore table from
/// their lookup until they operate, so the reclaim waits for them. The reclaim then destroys
/// the semaphore.
#[test]
fn semaphore_traps_keep_their_semaphores_through_a_reclaim() {
    // The trap on the semaphore that loses its name; its result.
    type Trap = fn(&Task<Platform>, usize) -> KernReturn;
    let rows: [(Trap, KernReturn); 2] = [
        (
            |task, released| kr(task, mach_trap::SEMAPHORE_SIGNAL, &[released]),
            KernReturn::SUCCESS,
        ),
        (
            |task, released| {
                let seconds = BOUND.as_secs().trunc();
                kr(
                    task,
                    mach_trap::SEMAPHORE_TIMEDWAIT,
                    &[released, seconds, 0],
                )
            },
            KernReturn::TERMINATED,
        ),
    ];
    let task = new_task();
    let own = trap(&task, mach_trap::TASK_SELF, &[]);
    for (index, (call, ended)) in rows.into_iter().enumerate() {
        let released = create_semaphore(&task, 0);
        let live = task.global.semaphores.lock().live_count();
        std::thread::scope(|scope| {
            let mut reclaimer = None;
            let at = |_| {
                assert!(task.global.semaphores.try_lock().is_none(), "row {index}");
                let deallocated = kr(&task, mach_trap::MACH_PORT_DEALLOCATE, &[own, released]);
                assert_eq!(deallocated, KernReturn::SUCCESS, "row {index}");
                // A semaphore_create reclaims the semaphore once the trap releases the table.
                let create = |sibling: &Task<Platform>| create_semaphore(sibling, 0);
                reclaimer = Some(spawn_sibling(scope, task.new_sibling(0), create));
            };
            let operate = |caller: &Task<Platform>| call(caller, released);
            let result = hold_waiter(&task, &[Point::SemaphoreFound], operate, at);
            assert_eq!(result, ended, "row {index}");
            reclaimer.unwrap().join().unwrap();
        });
        // The reclaim freed the semaphore and created one.
        let semaphores = task.global.semaphores.lock().live_count();
        assert_eq!(semaphores, live, "row {index}");
    }
}
