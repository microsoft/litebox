// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker timers on the kernel clock. A fired alarm publishes
//! its timer's readiness to its watchers (e.g., processes sharing the timer
//! across fork), through their associations' notification rings.
//!
//! Every armed timer interrupts the running process when due, whether or not
//! anything watches it: a fast periodic timer file interrupts even a busy
//! loop every period.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;
use litebox_broker_core::readiness::SharedReadinessWatchers;
use litebox_broker_core::timer::{Alarm, TimerProvider};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_common_vm_abi::WallClock;
use litebox_platform::time::TimeProvider as _;
use litebox_platform_vm_kernel::kthread::{Prepared, WaitQueue};
use litebox_platform_vm_kernel::{Instant, VmKernel};
use spin::mutex::SpinMutex;

pub(crate) struct KernelTimers {
    platform: &'static VmKernel,
    /// Unix time at a point of the kernel clock, as runners get it.
    wall_clock: WallClock,
    /// Every alarm not yet dropped.
    alarms: SpinMutex<Vec<Weak<KernelAlarm>>>,
    published: Arc<PublishedDeadline>,
}

struct KernelAlarm {
    /// On the [`TimerProvider::now`] clock.
    deadline: SpinMutex<Option<Duration>>,
    watchers: SharedReadinessWatchers,
}

/// Dropping it cancels the alarm.
struct AlarmHandle {
    alarm: Arc<KernelAlarm>,
    published: Arc<PublishedDeadline>,
}

impl Alarm for AlarmHandle {
    fn set(&self, deadline: Option<Duration>) {
        *self.alarm.deadline.lock() = deadline;
        if let Some(deadline) = deadline {
            self.published.lower(instant(deadline));
        }
    }
}

/// When the broker must next run, which the source thread sleeps until. Never
/// late: one lock orders publications and lowerings, so that one computed
/// before an alarm was set never replaces the alarm's lowering.
pub(crate) struct PublishedDeadline {
    nanos: AtomicU64,
    publishing: SpinMutex<()>,
    /// Shared with the reaper of shared memory, which wakes the source thread.
    source: Arc<WaitQueue>,
}

impl PublishedDeadline {
    pub(crate) fn new() -> Self {
        Self {
            nanos: AtomicU64::new(u64::MAX),
            publishing: SpinMutex::new(()),
            source: Arc::new(WaitQueue::new()),
        }
    }

    pub(crate) fn get(&self) -> Option<Instant> {
        let nanos = self.nanos.load(Ordering::SeqCst);
        (nanos != u64::MAX).then(|| Instant::from_nanos(nanos))
    }

    /// Whether the source thread, asleep until the old deadline, must look again.
    pub(crate) fn publish(&self, next: impl FnOnce() -> Option<Instant>) -> bool {
        let _publishing = self.publishing.lock();
        let nanos = next().map_or(u64::MAX, Instant::as_nanos);
        let old = self.nanos.swap(nanos, Ordering::SeqCst);
        nanos < old || (nanos == u64::MAX && old != u64::MAX)
    }

    fn lower(&self, deadline: Instant) {
        let lowered = {
            let _publishing = self.publishing.lock();
            self.nanos.fetch_min(deadline.as_nanos(), Ordering::SeqCst) > deadline.as_nanos()
        };
        if lowered {
            self.wake_source();
        }
    }

    pub(crate) fn prepare_source(&self) -> Prepared<'_> {
        self.source.prepare()
    }

    pub(crate) fn source_queue(&self) -> Arc<WaitQueue> {
        Arc::clone(&self.source)
    }

    pub(crate) fn wake_source(&self) {
        self.source.wake(1);
    }
}

impl KernelTimers {
    pub(crate) fn new(
        platform: &'static VmKernel,
        wall_clock: WallClock,
        published: Arc<PublishedDeadline>,
    ) -> Self {
        Self {
            platform,
            wall_clock,
            alarms: SpinMutex::new(Vec::new()),
            published,
        }
    }

    /// Fires the alarms whose deadlines passed.
    pub(crate) fn fire(&self) {
        let now = self.now();
        let mut due = Vec::new();
        self.alarms.lock().retain(|alarm| {
            let Some(alarm) = alarm.upgrade() else {
                return false;
            };
            let mut deadline = alarm.deadline.lock();
            if deadline.is_some_and(|deadline| deadline <= now) {
                *deadline = None;
                drop(deadline);
                due.push(alarm);
            }
            true
        });
        // Not under the alarms' locks, which setting or dropping one takes.
        for alarm in due {
            alarm.watchers.publish(ReadinessFlags::READ);
        }
    }

    /// The earliest armed deadline.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let mut alarms = self.alarms.lock();
        alarms.retain(|alarm| alarm.strong_count() != 0);
        let earliest = alarms
            .iter()
            .filter_map(|alarm| *alarm.upgrade()?.deadline.lock())
            .min()?;
        Some(instant(earliest))
    }
}

impl TimerProvider for KernelTimers {
    /// [`Self::wall_clock`], advanced by the kernel clock, as runners compute it.
    fn current_time(&self) -> Duration {
        let WallClock { unix_ns, at } = self.wall_clock;
        Duration::from_nanos(
            unix_ns.saturating_add(self.platform.now().as_nanos().saturating_sub(at)),
        )
    }

    /// The kernel clock, since its origin.
    fn now(&self) -> Duration {
        Duration::from_nanos(self.platform.now().as_nanos())
    }

    fn create_alarm(
        &self,
        watchers: SharedReadinessWatchers,
    ) -> litebox_broker_core::Result<Box<dyn Alarm>> {
        let alarm = Arc::new(KernelAlarm {
            deadline: SpinMutex::new(None),
            watchers,
        });
        self.alarms.lock().push(Arc::downgrade(&alarm));
        Ok(Box::new(AlarmHandle {
            alarm,
            published: self.published.clone(),
        }))
    }
}

/// `time`, on [`KernelTimers::now`]'s clock, as an instant.
pub(crate) fn instant(time: Duration) -> Instant {
    Instant::from_nanos(u64::try_from(time.as_nanos()).unwrap_or(u64::MAX))
}

/// `deadline` and `other`'s earlier, either being `None` for none.
pub(crate) fn earliest(deadline: Option<Instant>, other: Option<Instant>) -> Option<Instant> {
    match (deadline, other) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_source_looks_again_at_an_earlier_deadline_or_none() {
        let published = PublishedDeadline::new();
        let at = |nanos| move || Some(Instant::from_nanos(nanos));
        assert!(published.publish(at(20)));
        assert!(published.publish(at(10)));
        assert!(
            !published.publish(at(30)),
            "later: it wakes early, and sleeps again"
        );
        assert!(published.publish(|| None), "the last one cancelled");
        assert!(!published.publish(|| None));
    }
}
