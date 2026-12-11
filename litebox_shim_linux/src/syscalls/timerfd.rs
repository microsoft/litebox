// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Timer files (`timerfd_create(2)`) owned by the broker fd table.

use core::time::Duration;

use litebox_broker_protocol::{
    fd::{FdCreate, FdOperation, FdResponse, GuestFd},
    fs::FileOpenFlags,
    timer::{CreateTimerRequest, TimerClock, TimerSetting, TimerSpec},
};
use litebox_common_linux::{
    CLOCK_BOOTTIME, CLOCK_MONOTONIC, CLOCK_REALTIME, Itimerspec, TfdFlags, TfdTimerFlags,
    errno::Errno,
};
use litebox_platform::time::Instant as _;

use crate::{ShimPlatform, Task, UserPtr, UserPtrMut};

impl<Platform: ShimPlatform> Task<Platform> {
    /// Handle syscall `timerfd_create`.
    pub(crate) fn sys_timerfd_create(&self, clockid: i32, flags: TfdFlags) -> Result<u32, Errno> {
        if flags.intersects((TfdFlags::CLOEXEC | TfdFlags::NONBLOCK).complement()) {
            return Err(Errno::EINVAL);
        }
        let clock = match clockid {
            CLOCK_REALTIME => TimerClock::RealTime,
            // The guest never suspends, so its boot time is its monotonic time.
            CLOCK_MONOTONIC | CLOCK_BOOTTIME => TimerClock::Monotonic,
            _ => return Err(Errno::EINVAL),
        };
        let status = if flags.contains(TfdFlags::NONBLOCK) {
            FileOpenFlags::NONBLOCKING
        } else {
            FileOpenFlags::NONE
        };
        Ok(self
            .create_fds(
                FdCreate::Timer(CreateTimerRequest {
                    flags: status,
                    clock,
                }),
                flags.contains(TfdFlags::CLOEXEC),
                Errno::ENOMEM,
            )?
            .0
            .number
            .0)
    }

    /// Handle syscall `timerfd_settime`.
    pub(crate) fn sys_timerfd_settime(
        &self,
        fd: i32,
        flags: TfdTimerFlags,
        new_value: UserPtr<Itimerspec>,
        old_value: Option<UserPtrMut<Itimerspec>>,
    ) -> Result<(), Errno> {
        let new_value = new_value
            .read_at_offset::<Platform>(0)
            .ok_or(Errno::EFAULT)?;
        // XXX: Track wall-clock changes to support `TFD_TIMER_CANCEL_ON_SET`.
        if flags.intersects(TfdTimerFlags::ABSTIME.complement()) {
            return Err(Errno::EINVAL);
        }
        let fd = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        let interval_ns = saturating_nanos(Duration::try_from(new_value.it_interval)?);
        let value = Duration::try_from(new_value.it_value)?;
        let setting = if flags.contains(TfdTimerFlags::ABSTIME) && !value.is_zero() {
            TimerSetting::Absolute {
                deadline: value,
                interval_ns,
                realtime_now: self.real_time_as_duration_since_epoch(),
                monotonic_now: self
                    .global
                    .platform
                    .now()
                    .duration_since(&self.global.boot_time),
            }
        } else {
            TimerSetting::Relative(TimerSpec {
                value_ns: saturating_nanos(value),
                interval_ns,
            })
        };
        let FdResponse::Timer(previous) = self.fd_request(FdOperation::TimerSet { fd, setting })?
        else {
            return Err(Errno::EIO);
        };
        if let Some(old_value) = old_value {
            old_value
                .write_at_offset::<Platform>(0, itimerspec(previous))
                .ok_or(Errno::EFAULT)?;
        }
        Ok(())
    }

    /// Handle syscall `timerfd_gettime`.
    pub(crate) fn sys_timerfd_gettime(
        &self,
        fd: i32,
        curr_value: UserPtrMut<Itimerspec>,
    ) -> Result<(), Errno> {
        let fd = GuestFd::try_from(fd).map_err(|_| Errno::EBADF)?;
        let FdResponse::Timer(current) = self.fd_request(FdOperation::TimerGet(fd))? else {
            return Err(Errno::EIO);
        };
        curr_value
            .write_at_offset::<Platform>(0, itimerspec(current))
            .ok_or(Errno::EFAULT)
    }
}

fn saturating_nanos(duration: Duration) -> u64 {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

fn itimerspec(spec: TimerSpec) -> Itimerspec {
    Itimerspec {
        it_interval: Duration::from_nanos(spec.interval_ns).into(),
        it_value: Duration::from_nanos(spec.value_ns).into(),
    }
}
