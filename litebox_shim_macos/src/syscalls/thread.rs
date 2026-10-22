// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Per-thread signal state, after XNU's `bsd/kern/kern_sig.c`.

use crate::{ShimPlatform, Task};
use core::sync::atomic::Ordering;
use litebox_common_macos::{
    errno::Errno,
    syscall::{SigSet, SigmaskHow},
    user_pointers::{UserPtr, UserPtrMut},
};

/// `sigcantmask`: SIGKILL and SIGSTOP.
const UNMASKABLE_SIGNALS: u32 = (1 << (9 - 1)) | (1 << (17 - 1));

impl<P: ShimPlatform> Task<P> {
    /// `sigprocmask`: the process mask, which XNU applies to every thread.
    pub(crate) fn sys_sigprocmask(
        &self,
        how: SigmaskHow,
        mask: Option<UserPtr<SigSet>>,
        old_mask: Option<UserPtrMut<SigSet>>,
    ) -> Result<(), Errno> {
        self.change_signal_mask(how, mask, old_mask, true)
    }

    /// Masks are recorded per thread; the shim does not deliver signals to
    /// guest handlers, so they have no further effect.
    fn change_signal_mask(
        &self,
        how: SigmaskHow,
        mask: Option<UserPtr<SigSet>>,
        old_mask: Option<UserPtrMut<SigSet>>,
        every_thread: bool,
    ) -> Result<(), Errno> {
        let old = self.thread.guest.signal_mask.load(Ordering::Relaxed);
        if let Some(mask) = mask {
            let SigSet(new) = mask.read_at_offset::<P>(0).ok_or(Errno::EFAULT)?;
            let change = |current: u32| match how {
                SigmaskHow::Block => Some(current | (new & !UNMASKABLE_SIGNALS)),
                SigmaskHow::Unblock if every_thread => Some(current & !(new & !UNMASKABLE_SIGNALS)),
                SigmaskHow::Unblock => Some(current & !new),
                SigmaskHow::SetMask => Some(new & !UNMASKABLE_SIGNALS),
                SigmaskHow::Unknown(_) => None,
            };
            change(old).ok_or(Errno::EINVAL)?;
            // One read-modify-write per thread, so a concurrent change of the
            // same thread's mask is not lost (XNU holds the proc lock).
            let apply = |thread: &crate::GuestThread<P>| {
                let _ = thread
                    .signal_mask
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, change);
            };
            if every_thread {
                self.for_each_thread(apply);
            } else {
                apply(&self.thread.guest);
            }
        }
        if let Some(old_mask) = old_mask {
            // XNU ignores this copyout's failure.
            let _ = old_mask.write_at_offset::<P>(0, SigSet(old));
        }
        Ok(())
    }
}
