// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Jobs.
//!
//! A job groups processes for accounting and lifecycle. It counts its
//! processes' threads against their task limits, publishes their lifecycle
//! changes, and terminates them all on request.
//!
//! A root process belongs to the job it is created in (see
//! [`BrokerCore::create_process`](crate::BrokerCore::create_process)). A child
//! belongs to its parent's job. A process never moves to another job.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, AtomicUsize};

use hashbrown::HashMap;
use spin::rwlock::RwLock;
use vstd::prelude::*;

use crate::{BrokerError, BrokerProcess, ProcessKey, ProcessLifecycleSink, Result};

#[cfg(verus_only)]
#[path = "specs/external/job_s.rs"]
mod external_specs;

/// A group of processes that share thread accounting and are terminated
/// together.
#[verus_verify]
pub struct Job {
    /// Lock order: a PID namespace's registry, then this lock, then the
    /// namespace's ID allocator.
    state: RwLock<JobState>,
    /// The number of threads in this job. A process can't create a thread
    /// once this count reaches its task limit.
    pub(crate) threads: AtomicUsize,
    /// PID namespaces that this job's processes have created and that still
    /// exist.
    pub(crate) pid_namespaces: Arc<AtomicUsize>,
    /// Keyed shared segments that this job's processes have created and that
    /// still exist.
    pub(crate) segments: Arc<AtomicUsize>,
    /// The page-rounded bytes of those segments.
    pub(crate) segment_bytes: Arc<AtomicU64>,
    pub(crate) key_bytes: Arc<AtomicU64>,
    /// Naming a keyring must not keep it alive after the last member leaves.
    pub(crate) named_session_keyrings: spin::Mutex<Vec<Weak<crate::key::Keyring>>>,
    lifecycle_sink: Option<Arc<dyn ProcessLifecycleSink>>,
}

struct JobState {
    /// The job's processes that remain registered.
    processes: HashMap<ProcessKey, Weak<BrokerProcess>>,
    /// Whether the job is terminating. A terminating job refuses new
    /// processes.
    terminating: bool,
}

impl Job {
    /// Returns this job's thread counter.
    #[verus_spec]
    pub(crate) fn threads(&self) -> &AtomicUsize {
        &self.threads
    }

    /// Creates an empty job. If `lifecycle_sink` is given, the job publishes
    /// its processes' lifecycle changes to it.
    #[must_use]
    pub fn new(lifecycle_sink: Option<Arc<dyn ProcessLifecycleSink>>) -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(JobState {
                processes: HashMap::new(),
                terminating: false,
            }),
            threads: AtomicUsize::new(0),
            pid_namespaces: Arc::new(AtomicUsize::new(0)),
            segments: Arc::new(AtomicUsize::new(0)),
            segment_bytes: Arc::new(AtomicU64::new(0)),
            key_bytes: Arc::default(),
            named_session_keyrings: spin::Mutex::new(Vec::new()),
            lifecycle_sink,
        })
    }

    /// Returns whether this job still has any registered processes.
    #[must_use]
    pub fn has_processes(&self) -> bool {
        !self.state.read().processes.is_empty()
    }

    /// Terminates this job. The job refuses new processes, and it requests an
    /// expected shutdown of each of its processes' runners. A runner whose
    /// termination action isn't installed yet shuts down once it is
    /// installed.
    pub fn terminate(&self) {
        let processes = {
            let mut state = self.state.write();
            state.terminating = true;
            state
                .processes
                .values()
                .filter_map(Weak::upgrade)
                .collect::<Vec<_>>()
        };
        // Release the lock first, because dropping a process's last reference
        // removes it from this job, which takes the lock. Skip released
        // processes.
        for process in processes {
            if !process.is_released() {
                process.request_expected_shutdown();
            }
        }
    }

    /// Runs `create` and adds the process it returns to this job.
    ///
    /// Returns `PeerClosed` without running `create` if this job is
    /// terminating.
    pub(crate) fn add(
        &self,
        create: impl FnOnce() -> Result<Arc<BrokerProcess>>,
    ) -> Result<Arc<BrokerProcess>> {
        let mut state = self.state.write();
        if state.terminating {
            return Err(BrokerError::PeerClosed);
        }
        state
            .processes
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
        let process = create()?;
        state
            .processes
            .insert(process.key(), Arc::downgrade(&process));
        Ok(process)
    }

    /// Removes the process `key` from this job. Called when the process is
    /// cleaned up.
    pub(crate) fn remove(&self, key: ProcessKey) {
        self.state.write().processes.remove(&key);
    }

    /// Publishes a change in the lifecycle of one of this job's processes.
    pub(crate) fn lifecycle_changed(&self) {
        if let Some(sink) = &self.lifecycle_sink {
            sink.changed();
        }
    }
}
