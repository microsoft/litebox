// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! pthread cancellation, after XNU's `bsd/kern/kern_sig.c` and `osfmk/kern/thread_act.c`
//! (`thread_abort_safely`).
//!
//! `pthread_cancel` marks the target and, unless it is in a BSD call that is not a
//! cancellation point or has cancellation disabled, aborts its abort-safe wait. A cancellation
//! point fails the call or its wait with `EINTR`, which libpthread acts on.

use crate::{GuestThread, ShimPlatform, Task};
use core::sync::atomic::Ordering;
use litebox_common_macos::{errno::Errno, syscall::MachPortName};

/// `uu_flag` bits (`bsd/sys/user.h`).
pub(crate) mod ut {
    /// The thread is in a BSD call that is not (yet) a cancellation point.
    pub const NOTCANCELPT: u32 = 0x0000_0004;
    /// Marked by `__pthread_markcancel`.
    pub const CANCEL: u32 = 0x0000_0008;
    /// Acted upon (`__pthread_canceled(0)`).
    pub const CANCELED: u32 = 0x0000_0010;
    pub const CANCELDISABLE: u32 = 0x0000_0020;
    pub const NO_SIGMASK: u32 = 0x0000_0002;
}

impl<P: ShimPlatform> GuestThread<P> {
    /// `uthread_is_cancelled`: marked, not yet acted upon, and enabled.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.flags.load(Ordering::Acquire) & (ut::CANCELDISABLE | ut::CANCEL | ut::CANCELED)
            == ut::CANCEL
    }

    pub(crate) fn take_abort(&self) -> bool {
        self.abort.lock().take().is_some()
    }

    pub(crate) fn abort_pending(&self) -> bool {
        self.abort.lock().is_some()
    }

    /// When the pending abort was posted.
    pub(crate) fn abort_posted(&self) -> Option<P::Instant> {
        *self.abort.lock()
    }

    fn post_abort(&self, platform: &P) {
        self.abort.lock().get_or_insert_with(|| platform.now());
    }

    /// `thread_abort_safely`: ends the thread's current or next abort-safe wait unless it
    /// returns to the guest first; a thread in guest code is interrupted into the shim.
    pub(crate) fn abort_safely(&self, platform: &P) {
        self.post_abort(platform);
        if let Some(handle) = &*self.interrupt.lock() {
            handle.interrupt();
        }
    }
}

impl<P: ShimPlatform> Task<P> {
    /// `unix_syscall`: not a cancellation point unless the call tests for cancellation.
    pub(crate) fn enter_bsd_call(&self) {
        self.thread
            .guest
            .flags
            .fetch_or(ut::NOTCANCELPT, Ordering::AcqRel);
    }

    pub(crate) fn leave_bsd_call(&self) {
        self.thread
            .guest
            .flags
            .fetch_and(!ut::NOTCANCELPT, Ordering::AcqRel);
    }

    /// `thread_apc_ast`: a pending safe abort no wait consumed is dropped.
    pub(crate) fn clear_abort(&self) {
        *self.thread.guest.abort.lock() = None;
    }

    /// `__pthread_testcancel` before the call does anything (`presyscall`): a pending
    /// cancellation fails it with `EINTR`.
    pub(crate) fn testcancel(&self) -> Result<(), Errno> {
        if self.cancellation_point() {
            return Err(Errno::EINTR);
        }
        Ok(())
    }

    /// `__pthread_testcancel` in a call that waits next: a pending cancellation aborts the wait.
    pub(crate) fn testcancel_wait(&self) {
        if self.cancellation_point() {
            self.thread.guest.post_abort(self.global.platform);
        }
    }

    /// Makes the call a cancellation point; whether a cancellation is pending.
    fn cancellation_point(&self) -> bool {
        let guest = &self.thread.guest;
        guest.flags.fetch_and(!ut::NOTCANCELPT, Ordering::AcqRel);
        guest.is_cancelled()
    }

    /// `__pthread_markcancel` (BSD 332).
    pub(crate) fn sys_pthread_markcancel(&self, thread: MachPortName) -> Result<(), Errno> {
        let id = self.global.ipc.lock().thread_for_name(thread.0);
        let target = id
            .and_then(|id| self.guest_thread(id))
            .ok_or(Errno::ESRCH)?;
        let marked = target
            .flags
            .try_update(Ordering::AcqRel, Ordering::Acquire, |flags| {
                (flags & (ut::CANCEL | ut::CANCELED) == 0)
                    .then_some(flags | ut::CANCEL | ut::NO_SIGMASK)
            });
        if let Ok(flags) = marked
            && flags & (ut::NOTCANCELPT | ut::CANCELDISABLE) == 0
        {
            target.abort_safely(self.global.platform);
        }
        Ok(())
    }

    /// `__pthread_canceled` (BSD 333): 1 enables and 2 disables cancellation; any other action
    /// acts on a pending, enabled cancellation (EINVAL if there is none).
    pub(crate) fn sys_pthread_canceled(&self, action: i32) -> Result<(), Errno> {
        let flags = &self.thread.guest.flags;
        match action {
            1 => {
                flags.fetch_and(!ut::CANCELDISABLE, Ordering::AcqRel);
                Ok(())
            }
            2 => {
                flags.fetch_or(ut::CANCELDISABLE, Ordering::AcqRel);
                Ok(())
            }
            _ => flags
                .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                    (current & (ut::CANCELDISABLE | ut::CANCEL | ut::CANCELED) == ut::CANCEL)
                        .then_some((current & !ut::CANCEL) | ut::CANCELED | ut::NO_SIGMASK)
                })
                .map(|_| ())
                .map_err(|_| Errno::EINVAL),
        }
    }
}
