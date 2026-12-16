// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Signal files.

use core::sync::atomic::Ordering;
use litebox::event::Events;
use litebox::event::wait::WaitError;
use litebox::guest_fd::{GuestReadiness, SignalMaskReader};
use litebox_broker_protocol::fd::{
    FdCreate, FdInfo, FdKind, FdOperation, FdResponse, SignalMaskOperation,
};
use litebox_broker_protocol::fs::FileOpenFlags;
use litebox_common_linux::SfdFlags;
use litebox_common_linux::errno::Errno;
use litebox_common_linux::signal::{SigSet, Signal, SignalfdSiginfo};
use litebox_platform::buffer::ReadBuffer;
use zerocopy::IntoBytes as _;

use super::read_user_sigset;
use crate::syscalls::fd_cache::fd_errno;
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
                FdCreate::SignalFile {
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
            info if info.kind == FdKind::SignalFile => Ok(info),
            info if info.kind == FdKind::File => {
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

    /// Replaces the mask of the signal file `info`, waking this process's readers and pollers to
    /// check it, like Linux.
    fn set_signalfd_mask(&self, info: FdInfo, mask: SigSet) -> Result<(), Errno> {
        let FdResponse::SignalMask { .. } = self.fd_request(FdOperation::SignalMask {
            file: info.into(),
            operation: SignalMaskOperation::Set(mask.as_u64()),
        })?
        else {
            return Err(Errno::EIO);
        };
        // Like Linux, an edge-triggered entry may report the new mask's pending signals.
        self.signals
            .pending
            .borrow()
            .lock()
            .signalfd_edge
            .fetch_add(1, Ordering::SeqCst);
        self.interrupt_siblings();
        Ok(())
    }

    /// Reads the signals pending for this thread or its process that the signal file
    /// selects, as one `signalfd_siginfo` record each, waiting for one unless it is nonblocking.
    ///
    /// Like Linux, a read keeps using the open file it started with even if its descriptor is
    /// closed or reused meanwhile.
    pub(crate) fn read_signalfd(
        &self,
        mut buf: impl ReadBuffer,
        reader: &SignalMaskReader,
    ) -> Result<usize, Errno> {
        let capacity = buf.len() / RECORD_SIZE;
        if capacity == 0 {
            return Err(Errno::EINVAL);
        }
        let mut mask = Ok(SigSet::from_u64(reader.initial_mask));
        let mut count = 0;
        loop {
            let selected = mask?;
            self.take_signals(true);
            while count < capacity
                && let Some((_, siginfo)) = self.take_next_pending_signal(!selected, false)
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
            if !reader.is_blocking() {
                return Err(Errno::EAGAIN);
            }
            self.wait_cx()
                .wait_until(|| {
                    mask = reader
                        .refresh()
                        .map(SigSet::from_u64)
                        .map_err(|error| fd_errno(error, Errno::ENOMEM));
                    match mask {
                        Ok(selected) => !(self.signalfd_pending_set() & selected).is_empty(),
                        Err(_) => true,
                    }
                })
                .map_err(|error| match error {
                    WaitError::Interrupted => Errno::ERESTARTSYS,
                    WaitError::TimedOut => Errno::EAGAIN,
                })?;
        }
    }

    pub(crate) fn signalfd_pending(&self) -> u64 {
        self.take_signals(true);
        self.signalfd_pending_set().as_u64()
    }

    /// Returns the signals pending for this thread or its process, after
    /// queueing the signals this process has been notified of.
    ///
    /// Waits must queue them in their condition: a wait queues them only in its interrupt check,
    /// after the condition, so a blocked signal it queues there would not end the wait.
    fn signalfd_pending_set(&self) -> SigSet {
        self.queue_async_signals();
        let thread = self.signals.pending.borrow().lock().pending;
        let process = match &*self.signals.vfork_child_shared_pending.borrow() {
            Some(child_pending) => child_pending.pending,
            None => self.signals.shared_pending.lock().pending,
        };
        thread | process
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
    armed: bool,
    /// Whether this scan already saw the signals sent before this process was notified of them.
    refreshed: bool,
}

impl<'a, Platform: ShimPlatform> SignalFileReadiness<'a, Platform> {
    pub(crate) fn new(task: &'a Task<Platform>) -> Self {
        Self {
            task,
            armed: false,
            refreshed: false,
        }
    }
}

impl<Platform: ShimPlatform> Drop for SignalFileReadiness<'_, Platform> {
    fn drop(&mut self) {
        if self.armed {
            self.task
                .process()
                .signalfd_waiters
                .fetch_sub(1, Ordering::SeqCst);
        }
    }
}

impl<Platform: ShimPlatform> GuestReadiness for SignalFileReadiness<'_, Platform> {
    fn begin_scan(&mut self) {
        self.refreshed = false;
    }

    fn check(&mut self, state: u64) -> (Events, u64) {
        // Register before sampling the edge and stay registered across sleep. With
        // SeqCst, either the sender sees a waiter or this scan sees the new edge.
        if !self.armed {
            self.task
                .process()
                .signalfd_waiters
                .fetch_add(1, Ordering::SeqCst);
            self.armed = true;
        }
        let mask = SigSet::from_u64(state);
        if !self.refreshed {
            // Even an already readable mask may have a new, not yet notified edge.
            self.task.take_signals(true);
            self.refreshed = true;
        }
        let ready = !(self.task.signalfd_pending_set() & mask).is_empty();
        // Every queue of the process, including a vfork child's, shares the edge.
        let edge = self
            .task
            .signals
            .pending
            .borrow()
            .lock()
            .signalfd_edge
            .load(Ordering::SeqCst);
        let events = if ready { Events::IN } else { Events::empty() };
        (events, edge)
    }
}
