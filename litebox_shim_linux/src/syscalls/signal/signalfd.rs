// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Signal files.

use litebox::event::wait::WaitError;
use litebox::guest_fd::SignalMaskReader;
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
