// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest wait queues: XNU's `waitq` for the shim's blocking calls.
//!
//! A queue lives under its subsystem's lock: a thread enqueues a [`Waiter`] under it, then
//! sleeps without it until a waker marks it woken under the same lock.

use crate::{ShimPlatform, Task, ThreadId};
use alloc::{collections::VecDeque, sync::Arc};
use core::sync::atomic::{AtomicBool, Ordering};
use litebox::event::wait::{WaitError, Waker};

pub(crate) struct Waiter<P: ShimPlatform> {
    pub(crate) thread: ThreadId,
    /// Set under the queue owner's lock as a waker dequeues the waiter.
    woken: AtomicBool,
    waker: Waker<P>,
}

impl<P: ShimPlatform> Waiter<P> {
    fn wake(&self) {
        self.woken.store(true, Ordering::Release);
        self.waker.wake();
    }
}

/// FIFO: XNU orders by priority, and every guest thread shares one priority band.
pub(crate) struct WaitQueue<P: ShimPlatform> {
    waiters: VecDeque<Arc<Waiter<P>>>,
}

impl<P: ShimPlatform> Default for WaitQueue<P> {
    fn default() -> Self {
        Self {
            waiters: VecDeque::new(),
        }
    }
}

impl<P: ShimPlatform> WaitQueue<P> {
    pub(crate) fn push(&mut self, waiter: Arc<Waiter<P>>) {
        self.waiters.push_back(waiter);
    }

    /// `waitq_wakeup64_identify`.
    pub(crate) fn wake_one(&mut self) -> Option<ThreadId> {
        let waiter = self.waiters.pop_front()?;
        waiter.wake();
        Some(waiter.thread)
    }

    pub(crate) fn wake_all(&mut self) {
        for waiter in self.waiters.drain(..) {
            waiter.wake();
        }
    }

    /// `waitq_wakeup64_thread`.
    pub(crate) fn wake_thread(&mut self, thread: ThreadId) -> bool {
        let Some(index) = self.waiters.iter().position(|w| w.thread == thread) else {
            return false;
        };
        let waiter = self.waiters.remove(index).expect("index was just found");
        waiter.wake();
        true
    }

    /// Returns `false` if a waker took the waiter first, so the wait was satisfied after all.
    pub(crate) fn withdraw(&mut self, waiter: &Arc<Waiter<P>>) -> bool {
        let Some(index) = self.waiters.iter().position(|w| Arc::ptr_eq(w, waiter)) else {
            return false;
        };
        self.waiters.remove(index);
        true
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
    pub(crate) fn new_waiter(&self) -> Arc<Waiter<P>> {
        Arc::new(Waiter {
            thread: self.thread.guest.id,
            woken: AtomicBool::new(false),
            waker: self.wait_cx().waker().clone(),
        })
    }

    /// Call without the queue owner's lock. Unless [`WaitResult::Awakened`], the caller
    /// retakes it and [`WaitQueue::withdraw`]s the waiter.
    pub(crate) fn wait_for_wakeup(
        &self,
        waiter: &Waiter<P>,
        deadline: Option<P::Instant>,
    ) -> WaitResult {
        let cx = self.guest_wait_cx(deadline);
        match cx.wait_until(|| waiter.woken.load(Ordering::Acquire)) {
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
