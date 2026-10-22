// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest waits across threads: queued waits racing their ends. Other guest threads are sibling
//! tasks on host test threads.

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
    MachReceive,
    /// A send to a full queue.
    MachSend,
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
            Self::MachReceive => (
                timed_receive(task, object.trunc(), milliseconds).0,
                [RCV_TIMED_OUT, RCV_PORT_CHANGED],
            ),
            // A send to a dead port succeeds and destroys its message.
            Self::MachSend => (
                timed_send(task, object.trunc(), milliseconds),
                [SEND_TIMED_OUT, u32::MAX],
            ),
        };
        match ends.iter().position(|&end| end == result) {
            _ if result == 0 => Ended::Granted,
            Some(index) => [Ended::TimedOut, Ended::Destroyed][index],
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
            (Self::MachReceive, false) | (Self::MachSend, true) => timed_send(task, port, 0) == 0,
            (Self::MachReceive, true) | (Self::MachSend, false) => {
                timed_receive(task, port, 0).0 == 0
            }
        }
    }
}

/// A queued wait resolves exactly once: a grant before its deadline or destroy stays
/// committed; one that lost the race goes to the next waiter or stays available.
#[test]
fn queued_waits_resolve_once() {
    use {Ended::*, Queue::*};
    // The queue; the events while the wait is queued and after it ended: a Grant, a Take that
    // finds no grant left, the deadline passing (X), or a Destroy of the semaphore or the port;
    // how the wait ends; and whether a grant is left (a ulock's wakes do not prepost, so not for
    // a ulock).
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
        (MachReceive, "G", "", Granted, false),
        (MachReceive, "X", "G", TimedOut, true),
        (MachReceive, "X", "D", TimedOut, false),
        (MachReceive, "XD", "", TimedOut, false),
        (MachReceive, "GX", "", Granted, false),
        // A grant hands the message or slot over.
        (MachReceive, "GT", "", Granted, false),
        (MachSend, "G", "", Granted, false),
        (MachSend, "X", "G", TimedOut, true),
        (MachSend, "X", "D", TimedOut, false),
        (MachSend, "XD", "", TimedOut, false),
        (MachSend, "GX", "", Granted, false),
        (MachSend, "GT", "", Granted, false),
    ];
    let task = new_task();
    for row @ (queue, queued, ended, end, left) in rows {
        let object = queue.create(&task);
        let timeout = if queued.contains('X') { SHORT } else { BOUND };
        let mut stops = 0;
        let at = |point| {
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
        if !matches!(queue, Ulock) {
            assert_eq!(queue.grant(&task, object, true), left, "{row:?}");
        }
        assert_eq!(task.global.ipc.lock().unqueued_charge(), 0, "{row:?}");
        // Drained queues release their entries' room.
        let capacity = task.global.ipc.lock().waiter_capacity()
            + task.global.semaphores.lock().waiter_capacity();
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
            let at = |point| {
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
