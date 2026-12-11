// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Process file descriptors (`pidfd_open(2)`).

use litebox_broker_protocol::fd::{FdCreate, FdOperation, FdResponse, GuestFd};
use litebox_broker_protocol::process::OpenProcessHandleRequest;
use litebox_broker_protocol::{ProcessId, fs::FileOpenFlags};
use litebox_common_linux::{PidfdFlags, errno::Errno};

use litebox::process::PendingChild;

use crate::{ShimPlatform, Task, UserPtrMut};

impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscall `pidfd_open`.
    ///
    /// Like Linux, a zombie process can be opened, but a thread other than a main thread cannot,
    /// for which Linux 6.15+ fails with `ENOENT` rather than `EINVAL`.
    /// Thread pidfds (`PIDFD_THREAD`) are unsupported.
    pub(crate) fn sys_pidfd_open(&self, pid: i32, flags: PidfdFlags) -> Result<u32, Errno> {
        if flags.intersects((PidfdFlags::NONBLOCK | PidfdFlags::THREAD).complement()) || pid <= 0 {
            return Err(Errno::EINVAL);
        }
        if flags.contains(PidfdFlags::THREAD) {
            log_unsupported!("pidfd_open with PIDFD_THREAD");
            return Err(Errno::EINVAL);
        }
        let pid = self.translate_id_for_requests(pid)?;
        if pid != self.pid && self.process().has_thread(pid) {
            return Err(Errno::ENOENT);
        }
        let status = if flags.contains(PidfdFlags::NONBLOCK) {
            FileOpenFlags::NONBLOCKING
        } else {
            FileOpenFlags::NONE
        };
        Ok(self
            .create_fds(
                FdCreate::Pidfd(OpenProcessHandleRequest {
                    process_id: ProcessId(pid.cast_unsigned()),
                    flags: status,
                }),
                true,
                Errno::EAGAIN,
            )?
            .0
            .number
            .0)
    }

    /// Installs CLONE_PIDFD in the parent after the child table is copied.
    pub(crate) fn install_child_pidfd(
        &self,
        child: &PendingChild,
        dest: UserPtrMut<i32>,
    ) -> Result<GuestFd, Errno> {
        let files = self.files.borrow().clone();
        let mutation = files.mutation();
        let response = self.fd_request(FdOperation::Create {
            object: FdCreate::Pidfd(OpenProcessHandleRequest {
                process_id: child.identity().process_id,
                flags: FileOpenFlags::NONE,
            }),
            cloexec: true,
        })?;
        let FdResponse::Installed {
            first, revision, ..
        } = response
        else {
            return Err(self
                .cache_installed(&mutation, response)
                .err()
                .unwrap_or(Errno::EIO));
        };
        if dest
            .write_at_offset::<Platform>(0, first.number.0.cast_signed())
            .is_none()
        {
            self.rollback_fds(&mutation, first.number, None, revision);
            return Err(Errno::EFAULT);
        }
        self.cache_installed(&mutation, response)?;
        Ok(first.number)
    }
}
