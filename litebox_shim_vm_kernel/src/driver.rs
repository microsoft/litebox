// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A ring-3 service whose mailbox is driven by the scheduler, not a client
//! waiting on the boot CPU. Any CPU may offer work to an idle driver. The
//! CPU that finishes a driver run consumes its reply before releasing the
//! process claim, so there is at most one outstanding exchange.

use crate::{Inner, Process, Profile, State};
use alloc::vec::Vec;
use litebox_broker_vm_kernel::BrokerHandle;
use litebox_platform_vm_kernel::kthread::{WaitKey, WaitQueue};

/// The kernel side of a single driver. Producers publish before waking an
/// idle CPU or sleeping with a handoff. They never take the process claim.
/// `exchange` and `stopped`
/// run under that claim: bounded, nonblocking, no broker provider locks or
/// calls back into the scheduler.
pub trait Endpoint: Sync {
    /// Lazy heap budget chosen by the kernel-side endpoint, in MiB.
    fn heap_mib(&self) -> u8 {
        1
    }

    /// Kernel-chosen window in pages. FUSE directory batches and complete
    /// network packets need 64 KiB plus framing; other services use one page.
    fn message_pages(&self) -> u8 {
        1
    }

    /// Lock-free readiness hint, also called under the scheduler queue lock.
    /// Must stay set until `exchange` checks the corresponding work.
    fn pending(&self) -> bool;

    /// For a synchronous endpoint, the only queue on which its caller sleeps.
    /// The scheduler wakes the caller after `exchange` accepts a reply.
    /// Like `pending`, this lookup must not block or acquire provider locks.
    fn reply_queue(&self) -> Option<&WaitQueue> {
        None
    }

    /// Consume a reply if present and offer at most one new request, including
    /// any backlog left by the previous batch. Clear readiness *before* looking
    /// for more work. Wake the broker source if a reply made input available.
    ///
    /// # Errors
    ///
    /// An invalid reply ends the driver, not the other processes.
    fn exchange(
        &self,
        reply: Option<Vec<u8>>,
        broker: &BrokerHandle,
    ) -> Result<Option<Vec<u8>>, &'static str>;

    /// Permanently close this endpoint, including on an unexpected exit.
    fn stopped(&self);
}

/// Keeps a scheduler-driven service alive. Unlike `Process`, this handle
/// cannot independently submit a request or take a reply.
#[must_use = "dropping the handle ends the driver"]
pub struct DriverProcess {
    pub(super) _process: Process,
}

impl Inner {
    /// Called under the claim, either by a step that may have work for a
    /// waiting driver, or directly after `Ready` / `ReplyAndWait` stopped it.
    /// True if the driver has a request to run now.
    pub(super) fn poll_driver(&self, handoff: Option<WaitKey<'_>>) -> bool {
        let Profile::Driver {
            endpoint, broker, ..
        } = &self.profile
        else {
            return false;
        };
        let (waiter, reply) = {
            let mut state = self.state.borrow_mut();
            let State::Waiting { waiter, reply } = &mut *state else {
                return false;
            };
            if reply.is_none() && !endpoint.pending() {
                return false;
            }
            (*waiter, reply.take())
        };
        let received = reply.is_some();
        let result = endpoint.exchange(reply, broker);
        if received
            && result.is_ok()
            && let Some(queue) = endpoint.reply_queue()
        {
            queue.wake_caller(handoff);
        }
        match result {
            Ok(Some(request)) if request.len() as u64 <= self.profile.message_limit() => {
                *self.state.borrow_mut() = State::Delivering { waiter, request };
                true
            }
            Ok(None) => false,
            Ok(Some(_)) => {
                self.kill("oversized driver request");
                false
            }
            Err(reason) => {
                self.kill(reason);
                false
            }
        }
    }
}
