// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Signal files (`signalfd(2)`).
//!
//! The broker owns the descriptor and its signal mask, which duplicates, `fork` children, and
//! `exec`'d programs share, while reads and readiness use the signals pending for the thread
//! that reads or polls, as on Linux.
//!
//! An epoll instance keeps a signal file's entry in the broker as one whose readiness the guest
//! decides, which `epoll_wait` checks with [`SignalFileReadiness`].

use litebox::event::Events;
use litebox::event::wait::WaitError;
use litebox::guest_fd::GuestReadiness;
use litebox_broker_protocol::fd::{FdCreate, FdInfo, FdIoTarget, FdKind, FdOperation, FdResponse};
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

/// A signal file's mask and status, as the broker reported them.
struct SignalfdState {
    mask: SigSet,
    nonblocking: bool,
    /// The ID under which the broker retains the open file, if asked to.
    retry: Option<u64>,
}

/// Releases a signal file the broker retains for a read, once the read ends.
struct RetainedSignalfd<'a, Platform: ShimPlatform> {
    task: &'a Task<Platform>,
    retry: Option<u64>,
}

impl<Platform: ShimPlatform> Drop for RetainedSignalfd<'_, Platform> {
    fn drop(&mut self) {
        if let Some(retry) = self.retry {
            let _ = self.task.fd_request(FdOperation::CancelIo(retry));
        }
    }
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscalls `signalfd` and `signalfd4`.
    pub(crate) fn sys_signalfd4(
        &self,
        fd: i32,
        mask: UserPtr<SigSet>,
        sizemask: usize,
        flags: SfdFlags,
    ) -> Result<u32, Errno> {
        // Like Linux, check the mask's size and copy it before the flags.
        let mut mask = read_user_sigset::<Platform>(mask, sizemask)?;
        if flags.intersects((SfdFlags::CLOEXEC | SfdFlags::NONBLOCK).complement()) {
            return Err(Errno::EINVAL);
        }
        // Like Linux, these can be neither blocked nor read.
        mask.remove(Signal::SIGKILL);
        mask.remove(Signal::SIGSTOP);
        if fd != -1 {
            let info = self.signalfd_info(fd)?;
            self.set_signalfd_mask(info, mask)?;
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

    /// Returns the signal file at `fd`, failing like Linux with `EBADF` if `fd` is an `O_PATH`
    /// descriptor and `EINVAL` if it is another kind of file.
    fn signalfd_info(&self, fd: i32) -> Result<FdInfo, Errno> {
        match self.fd(fd)? {
            Fd::Broker(info) if info.kind == FdKind::SignalMask => Ok(info),
            Fd::Broker(info) if info.kind == FdKind::File => {
                match self.fd_request(FdOperation::GetStatus(info.number))? {
                    FdResponse::Status(status) if status.flags.contains(FileOpenFlags::PATH) => {
                        Err(Errno::EBADF)
                    }
                    _ => Err(Errno::EINVAL),
                }
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// Returns the mask and status of the signal file `file` refers to, asking the broker to
    /// retain its open file if `retain`.
    fn signalfd_state(&self, file: FdIoTarget, retain: bool) -> Result<SignalfdState, Errno> {
        let FdResponse::SignalMask { mask, flags, retry } =
            self.fd_request(FdOperation::SignalMask {
                file,
                mask: None,
                retain,
            })?
        else {
            return Err(Errno::EIO);
        };
        Ok(SignalfdState {
            mask: SigSet::from_u64(mask),
            nonblocking: flags.contains(FileOpenFlags::NONBLOCKING),
            retry,
        })
    }

    /// Replaces the mask of the signal file `info`, waking this process's readers and pollers to
    /// check it, like Linux.
    fn set_signalfd_mask(&self, info: FdInfo, mask: SigSet) -> Result<(), Errno> {
        self.fd_request(FdOperation::SignalMask {
            file: FdIoTarget::Number {
                fd: info.number,
                handle: info.handle,
            },
            mask: Some(mask.as_u64()),
            retain: false,
        })?;
        // Like Linux, an edge-triggered entry may report the new mask's pending signals.
        self.signals
            .pending
            .borrow()
            .lock()
            .signalfd_edge
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        self.interrupt_siblings();
        Ok(())
    }

    /// Reads the signals pending for this thread or its process that the signal file `info`
    /// selects, as one `signalfd_siginfo` record each, waiting for one unless it is nonblocking.
    ///
    /// Like Linux, a read keeps using the open file it started with even if its descriptor is
    /// closed or reused meanwhile.
    pub(crate) fn read_signalfd(
        &self,
        info: FdInfo,
        mut buf: impl ReadBuffer,
    ) -> Result<usize, Errno> {
        let capacity = buf.len() / RECORD_SIZE;
        if capacity == 0 {
            return Err(Errno::EINVAL);
        }
        let mut file = FdIoTarget::Number {
            fd: info.number,
            handle: info.handle,
        };
        let mut retained = RetainedSignalfd {
            task: self,
            retry: None,
        };
        let mut count = 0;
        loop {
            // Like Linux, use the mask current at each attempt, which another thread may replace.
            // The first attempt retains a blocking file's open file for the later ones.
            let state = self.signalfd_state(file, retained.retry.is_none())?;
            if let Some(retry) = state.retry {
                retained.retry = Some(retry);
                file = FdIoTarget::Retry(retry);
            }
            // Like `rt_sigtimedwait`, the first take also sees the signals other processes sent
            // before this process was notified of them.
            while count < capacity
                && let Some((_, siginfo)) = self.take_next_pending_signal(!state.mask, count == 0)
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
            if state.nonblocking {
                return Err(Errno::EAGAIN);
            }
            if retained.retry.is_none() {
                // The broker retains every blocking file it is asked to.
                return Err(Errno::EIO);
            }
            self.wait_cx()
                .wait_until(|| {
                    // A failure ends the wait, so the next attempt reports it.
                    self.signalfd_state(file, false)
                        .map_or(true, |state| self.signals_pending_in(state.mask))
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
        let file = FdIoTarget::Number {
            fd: info.number,
            handle: info.handle,
        };
        let mask = match self.signalfd_state(file, false) {
            Ok(state) => state.mask,
            Err(Errno::EBADF) => return Events::NVAL,
            Err(_) => return Events::ERR,
        };
        if self.signalfd_ready(mask, true) {
            Events::IN
        } else {
            Events::empty()
        }
    }

    /// Returns whether a signal in `mask` is pending for this thread or its process, also
    /// seeing, if `refresh`, the signals sent before this process was notified of them, like
    /// `rt_sigtimedwait`.
    fn signalfd_ready(&self, mask: SigSet, refresh: bool) -> bool {
        self.signals_pending_in(mask) || {
            refresh && {
                self.take_signals(true);
                self.signals_pending_in(mask)
            }
        }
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

/// Decides the readiness of an epoll instance's signal file entries, whose state is the signal
/// file's mask, for the waiting or polling thread, which the broker asks only about the entries
/// its process added.
///
/// Like Linux, an edge-triggered entry is reported again once another signal is queued for the
/// process or a signal file's mask is replaced in it.
pub(crate) struct SignalFileReadiness<'a, Platform: ShimPlatform> {
    task: &'a Task<Platform>,
    /// Whether this scan already saw the signals sent before this process was notified of them.
    refreshed: bool,
}

impl<'a, Platform: ShimPlatform> SignalFileReadiness<'a, Platform> {
    pub(crate) fn new(task: &'a Task<Platform>) -> Self {
        Self {
            task,
            refreshed: false,
        }
    }
}

impl<Platform: ShimPlatform> GuestReadiness for SignalFileReadiness<'_, Platform> {
    fn begin_scan(&mut self) {
        self.refreshed = false;
    }

    fn check(&mut self, state: u64) -> (Events, u64) {
        let mask = SigSet::from_u64(state);
        let ready = self.task.signalfd_ready(mask, !self.refreshed);
        self.refreshed |= !ready;
        // Every queue of the process, including a vfork child's, shares the edge.
        let edge = self
            .task
            .signals
            .pending
            .borrow()
            .lock()
            .signalfd_edge
            .load(core::sync::atomic::Ordering::Relaxed);
        let events = if ready { Events::IN } else { Events::empty() };
        (events, edge)
    }
}
