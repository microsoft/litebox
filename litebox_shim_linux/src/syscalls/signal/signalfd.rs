// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Signal files (`signalfd(2)`).
//!
//! The broker owns the descriptor and its signal mask, which duplicates, `fork` children, and
//! `exec`'d programs share, while reads and readiness use the signals pending for the thread
//! that reads or polls, as on Linux.
//!
//! Unlike Linux, a signal file cannot be added to an epoll instance, whose readiness queue the
//! broker keeps.

use litebox::event::Events;
use litebox::event::wait::WaitError;
use litebox_broker_protocol::fd::{FdCreate, FdInfo, FdKind, FdOperation, FdResponse, GuestFd};
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_common_linux::SfdFlags;
use litebox_common_linux::errno::Errno;
use litebox_common_linux::signal::{SigSet, Signal, SignalfdSiginfo};
use litebox_platform::buffer::ReadBuffer;
use zerocopy::IntoBytes as _;

use super::read_user_sigset;
use crate::syscalls::fd_cache::Fd;
use crate::{ShimPlatform, Task, UserPtr};

const RECORD_SIZE: usize = size_of::<SignalfdSiginfo>();

impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscalls `signalfd` and `signalfd4`.
    pub(crate) fn sys_signalfd4(
        &self,
        fd: i32,
        mask: UserPtr<SigSet>,
        sizemask: usize,
        flags: SfdFlags,
    ) -> Result<u32, Errno> {
        if flags.intersects((SfdFlags::CLOEXEC | SfdFlags::NONBLOCK).complement()) {
            return Err(Errno::EINVAL);
        }
        let mut mask = read_user_sigset::<Platform>(mask, sizemask)?;
        // Like Linux, these can be neither blocked nor read.
        mask.remove(Signal::SIGKILL);
        mask.remove(Signal::SIGSTOP);
        if fd != -1 {
            let info = self.signalfd_info(fd)?;
            self.signalfd_mask_update(info.number, Some(mask))?;
            // Like Linux, wake readers and pollers of this process to check the new mask.
            self.interrupt_siblings();
            return Ok(info.number.0);
        }
        let status = if flags.contains(SfdFlags::NONBLOCK) {
            FileOpenFlags::NONBLOCKING
        } else {
            FileOpenFlags::NONE
        };
        Ok(self
            .create_fds(
                FdCreate::SignalMask {
                    mask: mask.as_u64(),
                    flags: status,
                },
                flags.contains(SfdFlags::CLOEXEC),
                Errno::ENOMEM,
            )?
            .0
            .number
            .0)
    }

    /// Returns the signal file at `fd`, failing with `EINVAL` if `fd` is another kind of file.
    fn signalfd_info(&self, fd: i32) -> Result<FdInfo, Errno> {
        match self.fd(fd)? {
            Fd::Broker(info) if info.kind == FdKind::SignalMask => Ok(info),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Returns the mask of the signal file at `fd`, after replacing it with `mask` if given.
    fn signalfd_mask_update(&self, fd: GuestFd, mask: Option<SigSet>) -> Result<SigSet, Errno> {
        let FdResponse::SignalMask(bits) = self.fd_request(FdOperation::SignalMask {
            fd,
            mask: mask.map(|mask| mask.as_u64()),
        })?
        else {
            return Err(Errno::EIO);
        };
        Ok(SigSet::from_u64(bits))
    }

    /// Reads the signals pending for this thread or its process that the signal file `info`
    /// selects, as one `signalfd_siginfo` record each, waiting for one unless it is nonblocking.
    pub(crate) fn read_signalfd(
        &self,
        info: FdInfo,
        mut buf: impl ReadBuffer,
    ) -> Result<usize, Errno> {
        let capacity = buf.len() / RECORD_SIZE;
        if capacity == 0 {
            return Err(Errno::EINVAL);
        }
        let mut count = 0;
        loop {
            // Like Linux, use the mask current at each attempt, which another thread may replace.
            let mask = self.signalfd_mask_update(info.number, None)?;
            // Like `rt_sigtimedwait`, the first take also sees the signals other processes sent
            // before this process was notified of them.
            while count < capacity
                && let Some((_, siginfo)) = self.take_next_pending_signal(!mask, count == 0)
            {
                let record = SignalfdSiginfo::from(&siginfo);
                if buf
                    .copy_from_slice_at(count * RECORD_SIZE, record.as_bytes())
                    .is_err()
                {
                    // Like Linux, report the records already copied rather than the fault.
                    return if count > 0 {
                        Ok(count * RECORD_SIZE)
                    } else {
                        Err(Errno::EFAULT)
                    };
                }
                count += 1;
            }
            if count > 0 {
                return Ok(count * RECORD_SIZE);
            }
            let FdResponse::Status(status) =
                self.fd_request(FdOperation::GetStatus(info.number))?
            else {
                return Err(Errno::EIO);
            };
            if status.flags.contains(FileOpenFlags::NONBLOCKING) {
                return Err(Errno::EAGAIN);
            }
            self.wait_cx()
                .wait_until(|| {
                    // A failure ends the wait, so the next attempt reports it.
                    self.signalfd_mask_update(info.number, None)
                        .map_or(true, |mask| self.signals_pending_in(mask))
                })
                .map_err(|error| match error {
                    WaitError::Interrupted => Errno::ERESTARTSYS,
                    WaitError::TimedOut => Errno::EAGAIN,
                })?;
        }
    }

    /// Returns the poll events of the signal file `info` for this thread: readable while a
    /// signal it selects is pending for this thread or its process.
    pub(crate) fn signalfd_poll(&self, info: FdInfo) -> Events {
        let mask = match self.signalfd_mask_update(info.number, None) {
            Ok(mask) => mask,
            Err(Errno::EBADF) => return Events::NVAL,
            Err(_) => return Events::ERR,
        };
        let ready = self.signals_pending_in(mask) || {
            // Like `rt_sigtimedwait`, also see the signals sent before this process was notified.
            self.take_signals(true);
            self.signals_pending_in(mask)
        };
        if ready { Events::IN } else { Events::empty() }
    }

    /// Returns whether a signal in `set` is pending for this thread or its process, after
    /// queueing the signals this process has been notified of.
    ///
    /// Waits must queue them in their condition: a wait queues them only in its interrupt check,
    /// after the condition, so a blocked signal it queues there would not end the wait.
    fn signals_pending_in(&self, set: SigSet) -> bool {
        self.queue_async_signals();
        let thread = self.signals.pending.borrow().lock().pending;
        let process = match &*self.signals.vfork_child_shared_pending.borrow() {
            Some(child_pending) => child_pending.pending,
            None => self.signals.shared_pending.lock().pending,
        };
        !((thread | process) & set).is_empty()
    }
}
