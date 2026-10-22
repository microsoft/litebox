// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest waits across threads: queued waits racing their ends, cancellation, and psynch beside
//! canceled waiters. Other guest threads are sibling tasks on host test threads.

use super::mach::{bsd, construct, full_port, kr, mig_call, mod_refs, ndr, new_task, trap};
use super::mach::{construct_with, guest_page, send_descriptor, timed_receive, timed_send, word};
use super::*;
use core::time::Duration;
use litebox::utils::TruncateExt as _;
use litebox_common_macos::{
    errno::Errno,
    mach::{
        MachMsgHeader, MachMsgPortDescriptor, MachPortOptions, mpo, msg_return, msg_type,
        port_right,
    },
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
/// (queued, not waited) and `GuestWaited` (ended, not withdrawn), while `at` runs here with the
/// sibling's thread.
fn hold_waiter<T: Send>(
    task: &Task<Platform>,
    points: &'static [Point],
    wait: impl FnOnce(&Task<Platform>) -> T + Send,
    mut at: impl FnMut(Point, &GuestThread<Platform>),
) -> T {
    let (report, reports) = mpsc::channel();
    let (resume, resumes) = mpsc::channel::<()>();
    let sibling = task.new_sibling(0);
    let guest = Arc::clone(&sibling.thread.guest);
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
            at(point, &guest);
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
    /// A ulock woken with `ULF_WAKE_ALL`.
    UlockAll,
    MachReceive,
    /// A send to a full queue.
    MachSend,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ended {
    Granted,
    TimedOut,
    Aborted,
    Destroyed,
}

impl Queue {
    fn create(self, task: &Task<Platform>) -> usize {
        match self {
            Self::Semaphore => create_semaphore(task, 0),
            Self::Ulock | Self::UlockAll => guest_page(task),
            Self::MachReceive => construct(task, mpo::INSERT_SEND_RIGHT) as usize,
            Self::MachSend => full_port(task) as usize,
        }
    }

    fn wait(self, task: &Task<Platform>, object: usize, timeout: Duration) -> Ended {
        use litebox_common_macos::{KernReturn as K, mach::msg_return::*};
        let milliseconds = u32::try_from(timeout.as_millis()).unwrap();
        let wide = milliseconds as usize;
        // The call's result, 0 on success, and its results for the other ends in order.
        let (result, ends) = match self {
            Self::Semaphore => {
                let timespec = [object, wide / 1000, wide % 1000 * 1_000_000];
                let ends = [K::OPERATION_TIMED_OUT, K::ABORTED, K::TERMINATED];
                let kern = |result: K| result.raw().cast_unsigned();
                let result = kr(task, mach_trap::SEMAPHORE_TIMEDWAIT, &timespec);
                (kern(result), ends.map(kern))
            }
            Self::Ulock | Self::UlockAll => {
                let result = bsd(task, nr::ULOCK_WAIT, &[1, object, 0, wide * 1000]);
                let ends = [Errno::ETIMEDOUT, Errno::EINTR].map(|error| error.raw().trunc());
                let result = result.err().unwrap_or(0).trunc();
                (result, [ends[0], ends[1], u32::MAX])
            }
            Self::MachReceive => (
                timed_receive(task, object.trunc(), milliseconds).0,
                [RCV_TIMED_OUT, RCV_INTERRUPTED, RCV_PORT_CHANGED],
            ),
            // A send to a dead port succeeds and destroys its message.
            Self::MachSend => (
                timed_send(task, object.trunc(), milliseconds),
                [SEND_TIMED_OUT, SEND_INTERRUPTED, u32::MAX],
            ),
        };
        match ends.iter().position(|&end| end == result) {
            _ if result == 0 => Ended::Granted,
            Some(index) => [Ended::TimedOut, Ended::Aborted, Ended::Destroyed][index],
            None => panic!("{self:?}: {result:#x}"),
        }
    }

    /// Grants the waiter, or with `take` takes a grant left over; whether it succeeded.
    fn grant(self, task: &Task<Platform>, object: usize, take: bool) -> bool {
        let port = object.trunc();
        match (self, take) {
            (Self::Semaphore, false) => {
                kr(task, mach_trap::SEMAPHORE_SIGNAL, &[object]) == KernReturn::SUCCESS
            }
            (Self::Semaphore, true) => {
                kr(task, mach_trap::SEMAPHORE_TIMEDWAIT, &[object, 0, 0]) == KernReturn::SUCCESS
            }
            (Self::Ulock, _) => bsd(task, nr::ULOCK_WAKE, &[1, object, 0]) == Ok(0),
            // UL_COMPARE_AND_WAIT | ULF_WAKE_ALL
            (Self::UlockAll, _) => bsd(task, nr::ULOCK_WAKE, &[0x101, object, 0]) == Ok(0),
            (Self::MachReceive, false) | (Self::MachSend, true) => timed_send(task, port, 0) == 0,
            (Self::MachReceive, true) | (Self::MachSend, false) => {
                timed_receive(task, port, 0).0 == 0
            }
        }
    }
}

/// A queued wait resolves exactly once: a grant before its deadline, abort or destroy stays
/// committed; one that lost the race goes to the next waiter or stays available.
#[test]
fn queued_waits_resolve_once() {
    use {Ended::*, Queue::*};
    // The queue; the events while the wait is queued and after it ended: a Grant, a Take that
    // finds no grant left, the deadline passing (X), an Abort, or a Destroy of the semaphore or
    // the port; how the wait ends; and whether a grant is left (a ulock's wakes do not prepost,
    // so not for a ulock).
    let rows = [
        (Semaphore, "G", "", Granted, false),
        (Semaphore, "X", "G", TimedOut, true),
        (Semaphore, "X", "D", TimedOut, false),
        (Semaphore, "GX", "", Granted, false),
        (Semaphore, "GD", "", Granted, false),
        (Semaphore, "D", "", Destroyed, false),
        (Semaphore, "A", "G", Aborted, true),
        (Semaphore, "A", "D", Aborted, false),
        (Semaphore, "X", "AD", TimedOut, false),
        (Semaphore, "GA", "", Granted, false),
        // An abort after the deadline passed leaves the timeout.
        (Semaphore, "XGA", "", TimedOut, true),
        (Ulock, "G", "", Granted, false),
        (Ulock, "X", "G", TimedOut, false),
        (Ulock, "GX", "", Granted, false),
        (Ulock, "A", "G", Aborted, false),
        (UlockAll, "A", "G", Aborted, false),
        (Ulock, "GA", "", Granted, false),
        (Ulock, "XGA", "", TimedOut, false),
        (MachReceive, "G", "", Granted, false),
        (MachReceive, "X", "G", TimedOut, true),
        (MachReceive, "X", "D", TimedOut, false),
        (MachReceive, "XD", "", TimedOut, false),
        (MachReceive, "GX", "", Granted, false),
        (MachReceive, "X", "A", TimedOut, false),
        (MachReceive, "A", "G", Aborted, true),
        (MachReceive, "A", "D", Aborted, false),
        // A grant hands the message or slot over, so a later abort does not end the call.
        (MachReceive, "GA", "", Granted, false),
        (MachReceive, "GT", "", Granted, false),
        (MachReceive, "XGA", "", TimedOut, true),
        (MachSend, "G", "", Granted, false),
        (MachSend, "X", "G", TimedOut, true),
        (MachSend, "X", "D", TimedOut, false),
        (MachSend, "XD", "", TimedOut, false),
        (MachSend, "GX", "", Granted, false),
        (MachSend, "X", "A", TimedOut, false),
        (MachSend, "A", "G", Aborted, true),
        (MachSend, "A", "D", Aborted, false),
        (MachSend, "GA", "", Granted, false),
        (MachSend, "GT", "", Granted, false),
        (MachSend, "XGA", "", TimedOut, true),
    ];
    let task = new_task();
    for row @ (queue, queued, ended, end, left) in rows {
        let object = queue.create(&task);
        let timeout = if queued.contains('X') { SHORT } else { BOUND };
        let mut stops = 0;
        let at = |point, guest: &GuestThread<Platform>| {
            stops += 1;
            let events = if point == Point::GuestWaiting {
                // A blocked send keeps its message charged to the queued-bytes budget.
                let unqueued = task.global.ipc.lock().unqueued_charge();
                assert_eq!(unqueued > 0, matches!(queue, MachSend), "{row:?}");
                queued
            } else {
                ended
            };
            for event in events.chars() {
                match event {
                    'G' => assert!(queue.grant(&task, object, false), "{row:?}"),
                    'T' => assert!(!queue.grant(&task, object, true), "{row:?}"),
                    'X' => std::thread::sleep(SHORT),
                    'A' => guest.abort_safely(task.global.platform),
                    _ if matches!(queue, Semaphore) => {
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
                    _ => assert_eq!(
                        mod_refs(&task, object.trunc(), port_right::RECEIVE, -1),
                        KernReturn::SUCCESS
                    ),
                }
            }
        };
        let wait = |waiter: &Task<Platform>| queue.wait(waiter, object, timeout);
        let waited = hold_waiter(&task, &[Point::GuestWaiting, Point::GuestWaited], wait, at);
        assert_eq!((stops, waited), (2, end), "{row:?}");
        if !matches!(queue, Ulock | UlockAll) {
            assert_eq!(queue.grant(&task, object, true), left, "{row:?}");
        }
        assert_eq!(task.global.ipc.lock().unqueued_charge(), 0, "{row:?}");
        // Drained queues release their entries' room.
        let capacity = task.global.ipc.lock().waiter_capacity()
            + task.global.semaphores.lock().waiter_capacity();
        assert_eq!(capacity, 0, "{row:?}");
    }

    // A pause holds the wait in its interrupt check past its deadline, then an abort lands.
    let semaphore = Semaphore.create(&task);
    let sibling = task.new_sibling(0);
    let guest = Arc::clone(&sibling.thread.guest);
    std::thread::scope(|scope| {
        let (queued, waiting) = mpsc::channel();
        let waiter = spawn_sibling(scope, sibling, move |sibling| {
            sibling.global.mapping_hook.set(move |point| {
                if point == Point::GuestWaiting {
                    queued.send(()).unwrap();
                }
            });
            let ended = Semaphore.wait(sibling, semaphore, SHORT);
            sibling.global.mapping_hook.clear();
            ended
        });
        waiting.recv_timeout(BOUND).unwrap();
        let pause = task.pause_other_threads();
        std::thread::sleep(SHORT);
        guest.abort_safely(task.global.platform);
        drop(pause);
        assert_eq!(waiter.join().unwrap(), TimedOut);
    });
}

/// An abort pending when a wait ends decides it by when it was posted, whatever the wait's own
/// result; a wakeup wins.
#[test]
fn resolve_wait_end_orders_an_abort_by_its_instant() {
    use crate::wait::{WaitResult::*, resolve_wait_end};
    // The wait's own result, its registration, deadline and abort instants; how it ends.
    let rows = [
        // Posted before registration, even after an already passed deadline.
        (Interrupted, 10, Some(20), Some(5), Interrupted),
        (TimedOut, 10, Some(20), Some(5), Interrupted),
        (Interrupted, 10, Some(5), Some(7), Interrupted),
        // Posted before, at and after the deadline.
        (TimedOut, 10, Some(20), Some(15), Interrupted),
        (Interrupted, 10, Some(20), Some(15), Interrupted),
        (Interrupted, 10, Some(20), Some(20), TimedOut),
        (Interrupted, 10, Some(20), Some(25), TimedOut),
        (TimedOut, 10, Some(20), Some(25), TimedOut),
        // Registered past its deadline.
        (Interrupted, 10, Some(5), Some(10), TimedOut),
        (Interrupted, 10, None, Some(25), Interrupted),
        (Awakened, 10, Some(20), Some(25), Awakened),
        // No abort.
        (TimedOut, 10, Some(20), None, TimedOut),
        (Interrupted, 10, Some(20), None, Interrupted),
    ];
    for row @ (result, registered, deadline, posted, end) in rows {
        let resolved = resolve_wait_end(result, registered, deadline, posted);
        assert_eq!(resolved, end, "{row:?}");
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
            let at = |_, _: &GuestThread<Platform>| {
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

/// A slot granted to a blocked sender goes on to the next one when the sender's message takes
/// none or cannot be queued (`ipc_mqueue_release_msgcount`); a send failing after its grant
/// returns its rights (`mach_msg_receive_pseudo`) and its charge.
#[test]
fn granted_senders_pass_on_their_slots() {
    let task = new_task();
    let options = MachPortOptions {
        flags: mpo::QLIMIT | mpo::INSERT_SEND_RIGHT,
        qlimit: 1,
        ..Default::default()
    };
    // Whether a receiver blocks while the first sender holds its grant, or the queued-bytes
    // budget is used up; how the two sends end.
    let no_buffer = msg_return::SEND_NO_BUFFER;
    let rows = [(true, [0, 0]), (false, [no_buffer, no_buffer])];
    for (receiver_waits, ended) in rows {
        let port = construct_with(&task, &options);
        assert_eq!(timed_send(&task, port, 0), msg_return::SUCCESS);
        let carried = construct(&task, 0);
        let waits = task.global.waited_deadlines.lock().len();
        let mut taken = 0;
        std::thread::scope(|scope| {
            let (mut second, mut receiver) = (None, None);
            let send = |sender: &Task<Platform>| {
                send_descriptor(sender, port, carried, msg_type::MOVE_RECEIVE, 10_000)
            };
            let at = |point, _: &GuestThread<Platform>| {
                if point == Point::GuestWaiting {
                    let sibling = task.new_sibling(0);
                    let send = move |sender: &Task<Platform>| timed_send(sender, port, 10_000);
                    second = Some(spawn_sibling(scope, sibling, send));
                    await_waits(&task, waits + 1);
                    // The first sender gets the freed slot.
                    assert_eq!(timed_receive(&task, port, 0).0, msg_return::SUCCESS);
                } else if receiver_waits {
                    let sibling = task.new_sibling(0);
                    let receive =
                        move |receiver: &Task<Platform>| timed_receive(receiver, port, 10_000);
                    receiver = Some(spawn_sibling(scope, sibling, receive));
                    await_waits(&task, waits + 3);
                } else {
                    taken = task.global.ipc.lock().exhaust_queued_bytes();
                }
            };
            let points = &[Point::GuestWaiting, Point::GuestWaited];
            let (first, returned) = hold_waiter(&task, points, send, at);
            let second = second.unwrap().join().unwrap();
            assert_eq!([first, second], ended, "{receiver_waits}");
            if let Some(receiver) = receiver {
                assert_eq!(receiver.join().unwrap(), (msg_return::SUCCESS, 9));
                return;
            }
            // The header rights come back.
            let header: MachMsgHeader =
                zerocopy::FromBytes::read_from_bytes(&returned[..24]).unwrap();
            assert_eq!(header.remote_port, port);
        });
        let mut ipc = task.global.ipc.lock();
        ipc.return_queued_bytes(taken);
        assert_eq!(ipc.unqueued_charge(), 0, "{receiver_waits}");
        drop(ipc);
        // No slot stays reserved.
        while timed_receive(&task, port, 0).0 == msg_return::SUCCESS {}
        assert_eq!(timed_send(&task, port, 0), msg_return::SUCCESS);
    }
}

/// Cancellation points abort blocked waits, each with its kind's result; `_nocancel` waits stay.
#[test]
fn cancellation_points_abort_blocked_waits() {
    let task = new_task();
    let seconds: usize = BOUND.as_secs().trunc();
    let (cv, page, port) = (0x5_0000, guest_page(&task), construct(&task, 0));
    let [semaphore, uncanceled] = [0; 2].map(|_| create_semaphore(&task, 0));
    let eintr = Errno::EINTR.raw();
    std::thread::scope(|scope| {
        // A psynch_cvwait at L 1; __semwait_signal with no semaphore to signal and a relative
        // timeout; pthread_join's cancelable ulock_wait, with ULF_NO_ERRNO; and
        // __semwait_signal_nocancel.
        let bsd_waiters = [
            (
                nr::PSYNCH_CVWAIT,
                [cv, super::psynch::INC as usize, 0, 0, 0, 0, seconds, 0],
            ),
            (nr::SEMWAIT_SIGNAL, [semaphore, 0, 1, 1, seconds, 0, 0, 0]),
            (
                nr::ULOCK_WAIT,
                [0x0102_0001, page, 0, seconds * 1_000_000, 0, 0, 0, 0],
            ),
            (
                nr::SEMWAIT_SIGNAL_NOCANCEL,
                [uncanceled, 0, 1, 1, seconds, 0, 0, 0],
            ),
        ]
        .map(|(number, arguments)| {
            spawn_sibling(scope, task.new_sibling(0), move |waiter| {
                bsd(waiter, number, &arguments).map_err(|error| error & 0xff)
            })
        });
        let mach_waiter = spawn_sibling(scope, task.new_sibling(0), move |waiter| {
            let result = kr(
                waiter,
                mach_trap::SEMAPHORE_TIMEDWAIT,
                &[semaphore, seconds, 0],
            );
            result.raw().cast_unsigned()
        });
        let receiver = spawn_sibling(scope, task.new_sibling(0), move |waiter| {
            timed_receive(waiter, port, 10_000).0
        });
        await_waits(&task, 6);
        let threads: Vec<_> = task.process.0.threads.lock().values().cloned().collect();
        for thread in threads
            .iter()
            .filter(|thread| thread.id != task.thread.guest.id)
        {
            let port = task.global.ipc.lock().copyout_send(thread.port) as usize;
            assert_eq!(bsd(&task, nr::PTHREAD_MARKCANCEL, &[port]), Ok(0));
        }
        let mach_ended = [mach_waiter, receiver].map(|waiter| waiter.join().unwrap());
        let aborted = KernReturn::ABORTED.raw().cast_unsigned();
        assert_eq!(mach_ended, [aborted, msg_return::RCV_INTERRUPTED]);
        // Not a cancellation point, it waits on.
        let signal = kr(&task, mach_trap::SEMAPHORE_SIGNAL, &[uncanceled]);
        assert_eq!(signal, KernReturn::SUCCESS);
        let negated = eintr.cast_signed().wrapping_neg().cast_unsigned();
        let ended = bsd_waiters.map(|waiter| waiter.join().unwrap());
        assert_eq!(ended, [Err(eintr), Err(eintr), Ok(negated), Ok(0)]);
    });
}

/// A pending, enabled cancellation fails a cancelable BSD call with `EINTR` before it runs, not
/// its `_nocancel` twin; `__pthread_canceled` and `__disable_threadsignal` change the state.
#[test]
fn cancellation_state_decides_bsd_calls() {
    use crate::syscalls::cancel::ut::{CANCEL, CANCELDISABLE, CANCELED, NO_SIGMASK};
    let task = new_task();
    let [eintr, ebadf, efault, einval] =
        [Errno::EINTR, Errno::EBADF, Errno::EFAULT, Errno::EINVAL].map(|error| Err(error.raw()));
    let bad_fd = usize::MAX;
    // The flags before and after the call (x16, x0, x1), and its result.
    let rows = [
        (CANCEL, nr::WRITE, [bad_fd, 0], eintr, CANCEL),
        (CANCEL, nr::WRITE_NOCANCEL, [bad_fd, 0], ebadf, CANCEL),
        (CANCEL, nr::OPEN, [0, 0], eintr, CANCEL),
        (CANCEL, nr::OPEN_NOCANCEL, [0, 0], efault, CANCEL),
        (CANCEL, nr::CLOSE, [bad_fd, 0], eintr, CANCEL),
        (CANCEL, nr::CLOSE_NOCANCEL, [bad_fd, 0], ebadf, CANCEL),
        (CANCEL, nr::FCNTL, [bad_fd, 1], eintr, CANCEL),
        (CANCEL, nr::FCNTL_NOCANCEL, [bad_fd, 1], ebadf, CANCEL),
        (
            CANCEL | CANCELDISABLE,
            nr::WRITE,
            [bad_fd, 0],
            ebadf,
            CANCEL | CANCELDISABLE,
        ),
        (
            CANCEL | CANCELDISABLE,
            nr::PTHREAD_CANCELED,
            [1, 0],
            Ok(0),
            CANCEL,
        ),
        (
            CANCEL,
            nr::PTHREAD_CANCELED,
            [2, 0],
            Ok(0),
            CANCEL | CANCELDISABLE,
        ),
        (
            CANCEL | CANCELDISABLE,
            nr::PTHREAD_CANCELED,
            [0, 0],
            einval,
            CANCEL | CANCELDISABLE,
        ),
        (
            CANCEL,
            nr::PTHREAD_CANCELED,
            [0, 0],
            Ok(0),
            CANCELED | NO_SIGMASK,
        ),
        (
            CANCEL,
            nr::DISABLE_THREADSIGNAL,
            [0, 0],
            Ok(0),
            CANCEL | CANCELDISABLE | NO_SIGMASK,
        ),
    ];
    let flags = &task.thread.guest.flags;
    for (index, (before, number, arguments, result, after)) in rows.into_iter().enumerate() {
        flags.store(before, Ordering::Relaxed);
        assert_eq!(bsd(&task, number, &arguments), result, "row {index}");
        assert_eq!(flags.load(Ordering::Relaxed), after, "row {index}");
    }
}

/// A pending abort ends the next wait or clears on return to the guest (`thread_apc_ast`).
#[test]
fn a_pending_abort_ends_the_next_wait_or_clears_on_return() {
    let task = new_task();
    let sibling = task.new_sibling(0);
    let wait = |task: &Task<Platform>| {
        use litebox_common_macos::MachClock as _;
        let deadline = Platform::new().mach_absolute_time() + 1_000_000;
        kr(task, mach_trap::MACH_WAIT_UNTIL, &[deadline.trunc()])
    };
    sibling.thread.guest.abort_safely(task.global.platform);
    assert_eq!(wait(&sibling), KernReturn::ABORTED);
    assert_eq!(wait(&sibling), KernReturn::SUCCESS, "consumed");
    sibling.thread.guest.abort_safely(task.global.platform);
    assert_eq!(
        sibling.continuation(&mut PtRegs::default()),
        ContinueOperation::Resume
    );
    sibling.thread.wait_state.finish_running_guest();
    assert_eq!(wait(&sibling), KernReturn::SUCCESS, "cleared");
    // An abort after the deadline passed leaves the sleep's timeout.
    let late_abort = |_, guest: &GuestThread<Platform>| {
        std::thread::sleep(SHORT);
        guest.abort_safely(task.global.platform);
    };
    let slept = hold_waiter(&task, &[Point::GuestWaiting], wait, late_abort);
    assert_eq!(slept, KernReturn::SUCCESS);
}

/// psynch signals, broadcasts and preposts beside a canceled waiter lose no wakeup and keep
/// sequence order.
#[test]
fn psynch_wakeups_beside_canceled_waiters_lose_none() {
    use super::psynch::{INC, await_waiters, cvbroad, cvsignal, cvwait};
    use crate::syscalls::cancel::ut;
    use core::sync::atomic::Ordering;
    let task = new_task();
    let seconds: usize = BOUND.as_secs().trunc();
    let (signaled, broadcast, preposted) = (0x7_0000, 0x8_0000, 0x9_0000);
    std::thread::scope(|scope| {
        let spawn = |cv, l, s| {
            let sibling = task.new_sibling(0);
            let guest = Arc::clone(&sibling.thread.guest);
            let wait = move |waiter: &Task<_>| cvwait(waiter, cv, l, s, 0, 0, seconds, 0);
            (spawn_sibling(scope, sibling, wait), guest)
        };
        // A waiter at `l` on `cv`, marked canceled (`uthread_is_cancelled`) but not aborted.
        let cancel_at = |cv, l| {
            let (waiter, guest) = spawn(cv, l, 0);
            await_waiters(&task, cv, 1);
            guest.flags.fetch_or(ut::CANCEL, Ordering::AcqRel);
            (waiter, guest)
        };

        // A signal passes the canceled waiter by, for the one after it.
        let mut blocked = vec![cancel_at(signaled, INC)];
        let (other, _) = spawn(signaled, 2 * INC, 0);
        await_waiters(&task, signaled, 2);
        assert!(cvsignal(&task, signaled, 2 * INC, 0, 0, 0, 0).is_ok());
        assert_eq!(other.join().unwrap(), Ok(0));
        assert_eq!(task.global.psynch.lock().waiters(signaled), 1);

        // A broadcast's entry beside a canceled waiter queues in sequence order, before a live
        // waiter at a higher sequence, so a late waiter at 1 finds it.
        blocked.push(cancel_at(broadcast, 2 * INC));
        blocked.push(spawn(broadcast, 3 * INC, 0));
        await_waiters(&task, broadcast, 2);
        assert_eq!(cvbroad(&task, broadcast, 2 * INC, 0, 0, 2, 0), Ok(0));
        // A hidden entry leaves the late waiter to time out after a second.
        assert!(cvwait(&task, broadcast, INC, 0, 0, 0, 1, 0).is_ok());
        assert_eq!(task.global.psynch.lock().waiters(broadcast), 3);

        // A prepost at a canceled waiter's sequence queues beside it, not hidden behind it
        // (`ksyn_queue_find_cvpreposeq`).
        blocked.push(cancel_at(preposted, 2 * INC));
        assert_eq!(cvsignal(&task, preposted, 2 * INC, 0, 0, 0, 0), Ok(0));
        assert!(cvwait(&task, preposted, INC, 0, 0, 0, 1, 0).is_ok());

        for (waiter, guest) in blocked {
            guest.abort_safely(task.global.platform);
            let error = waiter.join().unwrap().unwrap_err();
            assert_eq!(error & 0xff, Errno::EINTR.raw());
        }
    });
}
