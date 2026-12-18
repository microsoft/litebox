// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Provider-driven broker object readiness.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::readiness::ReadinessFlags;
use spin::Mutex;

use crate::{BrokerError, Result};

/// Per-association destination for asynchronous broker object readiness.
pub trait ReadinessSink: Send + Sync {
    /// Maximum number of simultaneously live object registrations.
    fn max_tracked_objects(&self) -> usize;

    /// Records a new authoritative readiness snapshot.
    fn publish(&self, handle: ObjectHandle, readiness: ReadinessFlags) -> Result<()>;

    /// Re-publishes an unchanged readiness snapshot to wake state-dependent waiters.
    fn republish(&self, handle: ObjectHandle, readiness: ReadinessFlags) -> Result<()>;

    /// Retires all readiness state for an object that can no longer publish.
    fn retire(&self, handle: ObjectHandle);
}

/// A shared descriptor must not keep an association's notification channel alive.
pub(crate) fn weak_sink(sink: &Weak<dyn ReadinessSink>) -> Arc<dyn ReadinessSink> {
    struct WeakSink(Weak<dyn ReadinessSink>);
    impl ReadinessSink for WeakSink {
        fn max_tracked_objects(&self) -> usize {
            self.0
                .upgrade()
                .map_or(0, |sink| sink.max_tracked_objects())
        }
        fn publish(&self, handle: ObjectHandle, flags: ReadinessFlags) -> Result<()> {
            self.0
                .upgrade()
                .map_or(Ok(()), |sink| sink.publish(handle, flags))
        }
        fn republish(&self, handle: ObjectHandle, flags: ReadinessFlags) -> Result<()> {
            self.0
                .upgrade()
                .map_or(Ok(()), |sink| sink.republish(handle, flags))
        }
        fn retire(&self, handle: ObjectHandle) {
            if let Some(sink) = self.0.upgrade() {
                sink.retire(handle);
            }
        }
    }
    Arc::new(WeakSink(sink.clone()))
}

/// Capability for publishing readiness for one broker-assigned object handle.
#[derive(Clone)]
pub struct ReadinessRegistration {
    inner: Arc<ReadinessRegistrationInner>,
}

impl ReadinessRegistration {
    /// Creates a registration that retires `handle` once its last clone drops.
    pub(crate) fn new(handle: ObjectHandle, sink: Arc<dyn ReadinessSink>) -> Self {
        Self::with_retirement_guard(handle, sink, None)
    }

    pub(crate) fn new_with_retirement_guard<Guard>(
        handle: ObjectHandle,
        sink: Arc<dyn ReadinessSink>,
        retirement_guard: Arc<Guard>,
    ) -> Self
    where
        Guard: Send + Sync + 'static,
    {
        // The guard keeps capacity charged until a deferred sink retirement
        // has actually been delivered.
        Self::with_retirement_guard(handle, sink, Some(retirement_guard))
    }

    fn with_retirement_guard(
        handle: ObjectHandle,
        sink: Arc<dyn ReadinessSink>,
        retirement_guard: Option<Arc<dyn Send + Sync>>,
    ) -> Self {
        Self {
            inner: Arc::new(ReadinessRegistrationInner {
                handle,
                sink,
                state: Mutex::new(ReadinessRegistrationState {
                    retired: false,
                    active_publishers: 0,
                    retirement_sent: false,
                    retirement_guard,
                }),
            }),
        }
    }

    /// Publishes the object's current readiness.
    ///
    /// Updates after the broker retires the object are discarded. Sink
    /// failures are ignored because connection setup sizes every sink for all
    /// of its association's registrations.
    pub fn publish(&self, readiness: ReadinessFlags) {
        if let Some(_publishing) = self.begin_publish() {
            let _ = self.inner.sink.publish(self.inner.handle, readiness);
        }
    }

    /// Re-publishes the current readiness to wake waiters whose condition
    /// changed without changing the readiness flags.
    ///
    /// Updates are discarded or ignored as for [`Self::publish`].
    pub fn republish(&self, readiness: ReadinessFlags) {
        if let Some(_publishing) = self.begin_publish() {
            let _ = self.inner.sink.republish(self.inner.handle, readiness);
        }
    }

    /// Defers retirement until the returned publication ends, or returns
    /// `None` if the registration is retired.
    fn begin_publish(&self) -> Option<ReadinessPublishGuard<'_>> {
        let mut state = self.inner.state.lock();
        if state.retired {
            return None;
        }
        // Each active publisher is a live call, so this cannot overflow.
        state.active_publishers += 1;
        Some(ReadinessPublishGuard { inner: &self.inner })
    }

    pub(crate) fn retire(&self) {
        self.inner.retire();
    }

    pub(crate) fn is_for(&self, sink: &Arc<dyn ReadinessSink>) -> bool {
        Arc::ptr_eq(&self.inner.sink, sink)
    }
}

/// Readiness of an object that changes outside broker requests, such as host
/// standard input receiving data.
pub trait ReadinessSource: Send + Sync {
    /// Returns the object's current readiness.
    fn readiness(&self) -> ReadinessFlags;

    /// Publishes the object's later readiness changes through `registration`
    /// until every clone of it drops.
    fn watch(&self, registration: &ReadinessRegistration) -> Result<()>;
}

/// The registrations of every reference to one shared object, so a change
/// made through any reference wakes waiters in every process holding one.
///
/// Each registration belongs to its reference and retires when that reference
/// drops, so watchers hold it weakly.
#[derive(Default)]
pub struct ReadinessWatchers(Vec<Weak<ReadinessRegistrationInner>>);

impl ReadinessWatchers {
    /// Adds `registration`, which receives publications until every clone of
    /// it drops.
    pub fn watch(&mut self, registration: &ReadinessRegistration) -> Result<()> {
        self.0.retain(|watcher| watcher.strong_count() != 0);
        self.0
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
        self.0.push(Arc::downgrade(&registration.inner));
        Ok(())
    }

    /// Wakes every watcher to re-check the object, whose readiness is now
    /// `readiness`.
    ///
    /// This republishes even when the flags match an earlier publication,
    /// since a waiter may need more than the flags report, such as space for
    /// an atomic write.
    pub fn publish(&self, readiness: ReadinessFlags) {
        for watcher in &self.0 {
            if let Some(inner) = watcher.upgrade() {
                ReadinessRegistration { inner }.republish(readiness);
            }
        }
    }

    /// Tells every watcher the object's readiness is now `readiness`, which
    /// a watcher need not wake waiters for if the flags match its last
    /// publication.
    pub fn publish_if_changed(&self, readiness: ReadinessFlags) {
        for watcher in &self.0 {
            if let Some(inner) = watcher.upgrade() {
                ReadinessRegistration { inner }.publish(readiness);
            }
        }
    }
}

/// [`ReadinessWatchers`] that an object shares with a provider that publishes
/// the object's readiness changes outside broker requests, such as a timer
/// alarm.
#[derive(Clone, Default)]
pub struct SharedReadinessWatchers(Arc<Mutex<ReadinessWatchers>>);

impl SharedReadinessWatchers {
    /// Adds `registration`, as [`ReadinessWatchers::watch`] describes.
    pub fn watch(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.0.lock().watch(registration)
    }

    /// Wakes every watcher, as [`ReadinessWatchers::publish`] describes.
    pub fn publish(&self, readiness: ReadinessFlags) {
        self.0.lock().publish(readiness);
    }

    /// Tells every watcher the object's readiness, as
    /// [`ReadinessWatchers::publish_if_changed`] describes.
    pub fn publish_if_changed(&self, readiness: ReadinessFlags) {
        self.0.lock().publish_if_changed(readiness);
    }
}

struct ReadinessRegistrationInner {
    handle: ObjectHandle,
    sink: Arc<dyn ReadinessSink>,
    state: Mutex<ReadinessRegistrationState>,
}

struct ReadinessRegistrationState {
    retired: bool,
    active_publishers: usize,
    retirement_sent: bool,
    retirement_guard: Option<Arc<dyn Send + Sync>>,
}

impl ReadinessRegistrationInner {
    fn retire(&self) {
        let (should_retire, retirement_guard) = {
            let mut state = self.state.lock();
            state.retired = true;
            let should_retire = state.active_publishers == 0 && !state.retirement_sent;
            state.retirement_sent |= should_retire;
            let retirement_guard = should_retire
                .then(|| state.retirement_guard.take())
                .flatten();
            (should_retire, retirement_guard)
        };
        if should_retire {
            self.sink.retire(self.handle);
            drop(retirement_guard);
        }
    }
}

impl Drop for ReadinessRegistrationInner {
    fn drop(&mut self) {
        self.retire();
    }
}

struct ReadinessPublishGuard<'registration> {
    inner: &'registration ReadinessRegistrationInner,
}

impl Drop for ReadinessPublishGuard<'_> {
    fn drop(&mut self) {
        let (should_retire, retirement_guard) = {
            let mut state = self.inner.state.lock();
            state.active_publishers -= 1;
            let should_retire =
                state.retired && state.active_publishers == 0 && !state.retirement_sent;
            state.retirement_sent |= should_retire;
            let retirement_guard = should_retire
                .then(|| state.retirement_guard.take())
                .flatten();
            (should_retire, retirement_guard)
        };
        if should_retire {
            self.inner.sink.retire(self.inner.handle);
            drop(retirement_guard);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;

    #[derive(Default)]
    pub(crate) struct TestReadinessSink {
        pub(crate) published: Mutex<std::vec::Vec<(ObjectHandle, ReadinessFlags)>>,
        pub(crate) republished: Mutex<std::vec::Vec<(ObjectHandle, ReadinessFlags)>>,
        pub(crate) retired: Mutex<std::vec::Vec<ObjectHandle>>,
    }

    impl ReadinessSink for TestReadinessSink {
        fn max_tracked_objects(&self) -> usize {
            usize::MAX
        }

        fn publish(&self, handle: ObjectHandle, readiness: ReadinessFlags) -> Result<()> {
            self.published.lock().unwrap().push((handle, readiness));
            Ok(())
        }

        fn republish(&self, handle: ObjectHandle, readiness: ReadinessFlags) -> Result<()> {
            self.republished.lock().unwrap().push((handle, readiness));
            Ok(())
        }

        fn retire(&self, handle: ObjectHandle) {
            self.retired.lock().unwrap().push(handle);
        }
    }

    #[test]
    fn retired_registration_discards_updates_from_retained_clones() {
        let sink = Arc::new(TestReadinessSink::default());
        let registration = ReadinessRegistration::new_with_retirement_guard(
            ObjectHandle(99),
            sink.clone(),
            Arc::new(()),
        );
        let retained = registration.clone();

        registration.retire();
        retained.publish(ReadinessFlags::READ);

        assert!(sink.published.lock().unwrap().is_empty());
        assert_eq!(sink.retired.lock().unwrap().as_slice(), [ObjectHandle(99)]);
    }
}
