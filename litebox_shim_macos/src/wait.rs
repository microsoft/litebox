// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest wait queues: XNU's `waitq` for the shim's blocking calls.
//!
//! A queue lives under its subsystem's lock: a thread enqueues itself under it, then sleeps
//! without it until a waker dequeues it under the same lock.
//!
//! A wait that times out leaves its queue (`clear_wait_internal`): wakers pass by a waiter whose
//! deadline has passed, on the clock its wait checks, and the waiter withdraws itself. A waiter
//! dequeued before its deadline was woken, however its wait ends.
//!
//! A queue whose wakeups carry a result records it in [`WaitEnds`] as it dequeues the waiter
//! (XNU's `thread_go` with a wait result), so a later destroy or timeout cannot change it.
//!
//! Every wait is `THREAD_ABORTSAFE`, as in XNU: a pending safe abort ends it. Wakers pass by
//! a queued waiter whose abort is pending, so the abort and a wakeup end its wait once.
//! An abort posted at or after the wait's deadline leaves it timed out.

use crate::{GuestThread, ShimPlatform, Task, ThreadId};
use alloc::{boxed::Box, collections::VecDeque, sync::Arc, vec::Vec};
use litebox::event::wait::{WaitError, Waker};

/// What a [`WaitQueue`] holds for each queued thread.
pub(crate) trait QueueEntry {
    fn thread(&self) -> ThreadId;
    /// Whether the thread still waits: neither its deadline has passed nor its abort is pending,
    /// so XNU's `clear_wait` has not dequeued it.
    fn is_waiting(&self) -> bool;
    /// Callers hold the queue owner's lock and have dequeued the entry.
    fn wake(&self);
}

/// A queued thread, which is woken once it is no longer queued.
pub(crate) struct Waiter<P: ShimPlatform> {
    guest: Arc<GuestThread<P>>,
    waker: Waker<P>,
    platform: &'static P,
    deadline: Option<P::Instant>,
}

impl<P: ShimPlatform> QueueEntry for Waiter<P> {
    fn thread(&self) -> ThreadId {
        self.guest.id
    }

    fn is_waiting(&self) -> bool {
        !deadline_passed(self.platform, self.deadline) && !self.guest.abort_pending()
    }

    fn wake(&self) {
        self.waker.wake();
    }
}

impl<E: ?Sized + QueueEntry> QueueEntry for Box<E> {
    fn thread(&self) -> ThreadId {
        E::thread(self)
    }

    fn is_waiting(&self) -> bool {
        E::is_waiting(self)
    }

    fn wake(&self) {
        E::wake(self);
    }
}

/// As a wait until `deadline` finds it.
fn deadline_passed<P: ShimPlatform>(platform: &P, deadline: Option<P::Instant>) -> bool {
    use litebox_platform::time::Instant as _;
    deadline.is_some_and(|deadline| deadline.checked_duration_since(&platform.now()).is_none())
}

/// FIFO, or LIFO with `SYNC_POLICY_REVERSED`: XNU orders by priority, and every guest thread
/// shares one priority band. A thread waits on at most one queue at a time, so its ID names
/// its entry.
pub(crate) struct WaitQueue<E> {
    entries: VecDeque<E>,
    /// `waitq_fifo`; otherwise a thread queues at the head.
    fifo: bool,
}

/// A [`Waiter`] with its platform type erased, for Mach port queues.
pub(crate) type PortWaitQueue = WaitQueue<Box<dyn QueueEntry + Send>>;

impl<E> Default for WaitQueue<E> {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
            fifo: true,
        }
    }
}

impl<E> core::fmt::Debug for WaitQueue<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WaitQueue")
            .field("waiters", &self.entries.len())
            .field("fifo", &self.fifo)
            .finish()
    }
}

impl<E: QueueEntry> WaitQueue<E> {
    pub(crate) fn lifo() -> Self {
        Self {
            entries: VecDeque::new(),
            fifo: false,
        }
    }

    /// `waitq_thread_insert`.
    pub(crate) fn push(&mut self, entry: E) {
        if self.fifo {
            self.entries.push_back(entry);
        } else {
            self.entries.push_front(entry);
        }
    }

    pub(crate) fn contains(&self, thread: ThreadId) -> bool {
        self.entries.iter().any(|entry| entry.thread() == thread)
    }

    /// `waitq_wakeup64_identify`: dequeues and wakes the first waiting thread.
    pub(crate) fn wake_one(&mut self) -> Option<E> {
        let index = self.entries.iter().position(QueueEntry::is_waiting)?;
        let entry = self.entries.remove(index).expect("just found");
        self.trim();
        entry.wake();
        Some(entry)
    }

    /// [`WaitQueue::wake_one`] until a thread `takes` the wakeup: dequeues and wakes the first
    /// waiting thread that does and returns it, after the waiting threads before it, which go to
    /// `passed`. Wakes none if no waiting thread takes it.
    pub(crate) fn wake_through(
        &mut self,
        takes: impl Fn(&E) -> bool,
        mut passed: impl FnMut(&E),
    ) -> Option<E> {
        let found = self
            .entries
            .iter()
            .position(|entry| entry.is_waiting() && takes(entry))?;
        let entry = self.entries.remove(found).expect("just found");
        let mut index = 0;
        self.entries.retain(|before| {
            index += 1;
            if index > found || !before.is_waiting() {
                return true;
            }
            before.wake();
            passed(before);
            false
        });
        self.trim();
        entry.wake();
        Some(entry)
    }

    /// `waitq_wakeup64_all`: dequeues and wakes every waiting thread, passing each to `woken`.
    pub(crate) fn wake_all(&mut self, mut woken: impl FnMut(&E)) {
        self.entries.retain(|entry| {
            if !entry.is_waiting() {
                return true;
            }
            entry.wake();
            woken(entry);
            false
        });
        self.trim();
    }

    /// `waitq_wakeup64_thread`.
    pub(crate) fn wake_thread(&mut self, thread: ThreadId) -> bool {
        let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.thread() == thread && entry.is_waiting())
        else {
            return false;
        };
        let entry = self.entries.remove(index).expect("just found");
        self.trim();
        entry.wake();
        true
    }

    /// Returns `false` if a waker took the entry first, so the wait was satisfied after all.
    pub(crate) fn withdraw(&mut self, thread: ThreadId) -> bool {
        self.remove(thread).is_some()
    }

    fn remove(&mut self, thread: ThreadId) -> Option<E> {
        let index = self
            .entries
            .iter()
            .position(|entry| entry.thread() == thread)?;
        let entry = self.entries.remove(index);
        self.trim();
        entry
    }

    /// Releases capacity once at most a quarter is used, keeping twice the remaining entries,
    /// at least four; an emptied queue holds none.
    fn trim(&mut self) {
        let length = self.entries.len();
        if length == 0 {
            self.entries = VecDeque::new();
        } else if length <= self.entries.capacity() / 4 {
            self.entries.shrink_to((2 * length).max(4));
        }
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn capacity(&self) -> usize {
        self.entries.capacity()
    }
}

/// The ends wakers recorded for dequeued waiters that have not returned yet.
pub(crate) struct WaitEnds<T> {
    ends: Vec<(ThreadId, T)>,
}

impl<T> Default for WaitEnds<T> {
    fn default() -> Self {
        Self { ends: Vec::new() }
    }
}

impl<T> WaitEnds<T> {
    /// Under the lock the waiter was dequeued under.
    pub(crate) fn record(&mut self, thread: ThreadId, end: T) {
        debug_assert!(!self.contains(thread), "a wait ends once");
        self.ends.push((thread, end));
    }

    pub(crate) fn contains(&self, thread: ThreadId) -> bool {
        self.ends.iter().any(|&(id, _)| id == thread)
    }

    pub(crate) fn take(&mut self, thread: ThreadId) -> Option<T> {
        let index = self.ends.iter().position(|&(id, _)| id == thread)?;
        Some(self.ends.swap_remove(index).1)
    }
}

/// XNU's `wait_result_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitResult {
    Awakened,
    TimedOut,
    /// The process is exiting or the thread was aborted (`THREAD_INTERRUPTED`).
    Interrupted,
}

/// How a wait registered at `registered` ends, from its own `result` and the instant its
/// thread's pending abort was `posted`, if any. A wakeup wins. An abort posted before
/// registration interrupts the wait (`thread_mark_wait_locked`); a later one leaves a timeout
/// if posted at or after the deadline (`clear_wait` fails), and interrupts it otherwise.
pub(crate) fn resolve_wait_end<I: Ord>(
    result: WaitResult,
    registered: I,
    deadline: Option<I>,
    posted: Option<I>,
) -> WaitResult {
    match (result, posted) {
        (WaitResult::Awakened, _) | (_, None) => result,
        (_, Some(posted)) if registered <= posted && deadline.is_some_and(|d| d <= posted) => {
            WaitResult::TimedOut
        }
        _ => WaitResult::Interrupted,
    }
}

impl<P: ShimPlatform> Task<P> {
    /// Enqueue under the queue owner's lock, with the deadline the wait will have; returns the
    /// waiter and the instant it is registered, for [`Task::wait_for_wakeup`].
    pub(crate) fn new_waiter(&self, deadline: Option<P::Instant>) -> (Waiter<P>, P::Instant) {
        let waiter = Waiter {
            guest: Arc::clone(&self.thread.guest),
            waker: self.wait_cx().waker().clone(),
            platform: self.global.platform,
            deadline,
        };
        (waiter, self.global.platform.now())
    }

    /// Call without the queue owner's lock. `waiting` takes that lock and finds the wait not
    /// ended: no end recorded in the queue's [`WaitEnds`], or without one, the waiter still
    /// queued. The caller then retakes the lock: a recorded end, or a dequeue by a waker, wins
    /// over the result returned here; otherwise the caller [`WaitQueue::withdraw`]s the waiter.
    pub(crate) fn wait_for_wakeup(
        &self,
        registered: P::Instant,
        deadline: Option<P::Instant>,
        mut waiting: impl FnMut() -> bool,
    ) -> WaitResult {
        let mut aborted = false;
        let result = self.guest_wait_cx(deadline).wait_until(|| {
            if !waiting() {
                return true;
            }
            // A wakeup that already happened wins over a racing abort (`clear_wait` fails).
            aborted = self.thread.guest.abort_pending();
            aborted
        });
        #[cfg(all(test, target_os = "macos"))]
        self.global
            .mapping_hook
            .reach(crate::syscalls::mm::hook::Point::GuestWaited);
        let ended = match result {
            Ok(()) if aborted => WaitResult::Interrupted,
            Ok(()) => WaitResult::Awakened,
            Err(WaitError::TimedOut) => WaitResult::TimedOut,
            Err(WaitError::Interrupted) => WaitResult::Interrupted,
        };
        self.wait_end(ended, registered, deadline)
    }

    /// [`resolve_wait_end`] with this thread's abort; process exit and host signals interrupt.
    fn wait_end(
        &self,
        result: WaitResult,
        registered: P::Instant,
        deadline: Option<P::Instant>,
    ) -> WaitResult {
        if result == WaitResult::Interrupted && self.process.exit_status().is_some() {
            return result;
        }
        let posted = self.thread.guest.abort_posted();
        resolve_wait_end(result, registered, deadline, posted)
    }

    /// `deadline` must be fixed before enqueueing any waiter.
    pub(crate) fn guest_wait_cx(
        &self,
        deadline: Option<P::Instant>,
    ) -> litebox::event::wait::WaitContext<'_, P> {
        #[cfg(all(test, target_os = "macos"))]
        {
            self.global
                .mapping_hook
                .reach(crate::syscalls::mm::hook::Point::GuestWaiting);
            self.global.waited_deadlines.lock().push(deadline);
        }
        self.wait_cx().with_deadline(deadline)
    }

    /// `assert_wait_deadline` on a private event, then `thread_block`.
    pub(crate) fn abortable_sleep(&self, deadline: Option<P::Instant>) -> WaitError {
        let registered = self.global.platform.now();
        let result = self
            .guest_wait_cx(deadline)
            .wait_until(|| self.thread.guest.abort_pending());
        let ended = match result {
            Ok(()) | Err(WaitError::Interrupted) => WaitResult::Interrupted,
            Err(WaitError::TimedOut) => WaitResult::TimedOut,
        };
        if self.wait_end(ended, registered, deadline) == WaitResult::TimedOut {
            return WaitError::TimedOut;
        }
        self.thread.guest.take_abort();
        WaitError::Interrupted
    }

    pub(crate) fn msg_deadline(&self, milliseconds: u32) -> P::Instant {
        use litebox_platform::time::Instant as _;
        let now = self.global.platform.now();
        now.checked_add(core::time::Duration::from_millis(u64::from(milliseconds)))
            .unwrap_or(now)
    }

    /// `None`, a wait without a deadline, if `timeout` from now overflows the clock.
    pub(crate) fn deadline_after(&self, timeout: core::time::Duration) -> Option<P::Instant> {
        use litebox_platform::time::Instant as _;
        self.global.platform.now().checked_add(timeout)
    }

    /// The instant of `deadline` (`mach_absolute_time` units), however late this runs.
    pub(crate) fn mach_deadline(&self, deadline: u64) -> Option<P::Instant> {
        self.global.platform.instant_at_mach_time(deadline)
    }
}
