// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest wait queues: XNU's `waitq` for the shim's blocking calls.
//!
//! A queue lives under its subsystem's lock: a thread enqueues itself under it, then sleeps
//! without it until a waker dequeues it under the same lock.

use crate::{ShimPlatform, Task, ThreadId};
use alloc::collections::VecDeque;
use litebox::event::wait::{WaitError, Waker};

/// What a [`WaitQueue`] holds for each queued thread.
pub(crate) trait QueueEntry {
    fn thread(&self) -> ThreadId;
    /// Callers hold the queue owner's lock and have dequeued the entry.
    fn wake(&self);
}

/// A queued thread, which is woken once it is no longer queued.
pub(crate) struct Waiter<P: ShimPlatform> {
    thread: ThreadId,
    waker: Waker<P>,
}

impl<P: ShimPlatform> QueueEntry for Waiter<P> {
    fn thread(&self) -> ThreadId {
        self.thread
    }

    fn wake(&self) {
        self.waker.wake();
    }
}

/// FIFO: XNU orders by priority, and every guest thread shares one priority band. A thread
/// waits on at most one queue at a time, so its ID names its entry.
pub(crate) struct WaitQueue<E> {
    entries: VecDeque<E>,
}

impl<E> Default for WaitQueue<E> {
    fn default() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }
}

impl<E: QueueEntry> WaitQueue<E> {
    pub(crate) fn push(&mut self, entry: E) {
        self.entries.push_back(entry);
    }

    pub(crate) fn contains(&self, thread: ThreadId) -> bool {
        self.entries.iter().any(|entry| entry.thread() == thread)
    }

    /// `waitq_wakeup64_identify`.
    pub(crate) fn wake_one(&mut self) -> Option<ThreadId> {
        let entry = self.entries.pop_front()?;
        entry.wake();
        Some(entry.thread())
    }

    pub(crate) fn wake_all(&mut self) {
        for entry in self.entries.drain(..) {
            entry.wake();
        }
    }

    /// `waitq_wakeup64_thread`.
    pub(crate) fn wake_thread(&mut self, thread: ThreadId) -> bool {
        let Some(entry) = self.remove(thread) else {
            return false;
        };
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
        self.entries.remove(index)
    }
}

/// XNU's `wait_result_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WaitResult {
    Awakened,
    TimedOut,
    /// The process is exiting (`THREAD_INTERRUPTED`).
    Interrupted,
}

impl<P: ShimPlatform> Task<P> {
    /// Enqueue under the queue owner's lock.
    pub(crate) fn new_waiter(&self) -> Waiter<P> {
        Waiter {
            thread: self.thread.guest.id,
            waker: self.wait_cx().waker().clone(),
        }
    }

    /// Call without the queue owner's lock. `queued` takes that lock and finds the waiter still
    /// queued; a queue gone with its last waiter counts as dequeued. Unless
    /// [`WaitResult::Awakened`], the caller retakes the lock and [`WaitQueue::withdraw`]s the
    /// waiter.
    pub(crate) fn wait_for_wakeup(
        &self,
        deadline: Option<P::Instant>,
        mut queued: impl FnMut() -> bool,
    ) -> WaitResult {
        let cx = self.guest_wait_cx(deadline);
        match cx.wait_until(|| !queued()) {
            Ok(()) => WaitResult::Awakened,
            Err(WaitError::TimedOut) => WaitResult::TimedOut,
            Err(WaitError::Interrupted) => WaitResult::Interrupted,
        }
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
