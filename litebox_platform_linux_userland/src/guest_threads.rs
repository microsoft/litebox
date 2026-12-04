// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Host threads that run guest threads, tracked so that a native process clone never copies one
//! partway through exiting.
//!
//! A guest thread stops counting as part of its process when its shim is dropped, yet its host
//! thread goes on to free memory, run thread-local destructors and let glibc release its stack,
//! taking allocator and thread-library locks. A clone copies those locks but not the thread, so one
//! taken at that instant stays held in the child, whose next allocation or thread start then
//! blocks forever. Each guest thread retires before its shim is dropped, and a native fork joins
//! every retired thread before cloning.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{JoinHandle, ThreadId};

pub(crate) struct GuestThreads {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    running: HashMap<ThreadId, Running>,
    /// Threads past their body, which only their joiner knows to have fully exited.
    awaiting_join: Vec<JoinHandle<()>>,
}

struct Running {
    handle: JoinHandle<()>,
    retired: bool,
}

impl GuestThreads {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::default()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update leaves the state consistent, even one a panic interrupted.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Spawns a host thread running `body`, which must call [`Self::retire_current`] before it
    /// stops counting as a guest thread.
    pub(crate) fn spawn(
        self: &Arc<Self>,
        body: impl FnOnce(&Self) + Send + 'static,
    ) -> std::io::Result<()> {
        let threads = Arc::clone(self);
        // Held until the handle is recorded, which the new thread looks up when it retires.
        let mut state = self.lock();
        let handle = std::thread::Builder::new().spawn(move || {
            let _finish = Finish(&threads);
            body(&threads);
        })?;
        state.running.insert(
            handle.thread().id(),
            Running {
                handle,
                retired: false,
            },
        );
        Ok(())
    }

    /// Marks the calling thread, which [`Self::spawn`] started, as exiting, so that
    /// [`Self::join_retired`] waits for it from now on.
    pub(crate) fn retire_current(&self) {
        let id = std::thread::current().id();
        if let Some(running) = self.lock().running.get_mut(&id) {
            running.retired = true;
        }
    }

    /// Joins every thread that retired, including those still running their body, so that none
    /// is still exiting.
    pub(crate) fn join_retired(&self) {
        let mut state = self.lock();
        let retired: Vec<ThreadId> = state
            .running
            .iter()
            .filter_map(|(&id, running)| running.retired.then_some(id))
            .collect();
        let mut exiting = core::mem::take(&mut state.awaiting_join);
        for id in retired {
            // A thread whose handle is taken finds itself gone when it finishes.
            exiting.extend(state.running.remove(&id).map(|running| running.handle));
        }
        drop(state);
        join_all(exiting);
    }

    /// Records that the calling thread finished its body, and joins the threads that finished
    /// before it, so that at most one finished thread at a time awaits joining. Does nothing if
    /// [`Self::join_retired`] took its handle.
    fn finish_current(&self) {
        let id = std::thread::current().id();
        let mut state = self.lock();
        let Some(running) = state.running.remove(&id) else {
            return;
        };
        let earlier = core::mem::replace(&mut state.awaiting_join, vec![running.handle]);
        drop(state);
        join_all(earlier);
    }
}

fn join_all(threads: Vec<JoinHandle<()>>) {
    for thread in threads {
        // A thread that panicked has exited all the same.
        let _ = thread.join();
    }
}

/// Finishes a thread [`GuestThreads::spawn`] started, even if its body unwinds.
struct Finish<'a>(&'a GuestThreads);

impl Drop for Finish<'_> {
    fn drop(&mut self) {
        self.0.finish_current();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::time::Duration;

    /// Yields until `condition` holds of the state.
    fn wait_for(threads: &GuestThreads, condition: impl Fn(&State) -> bool) {
        while !condition(&threads.lock()) {
            std::thread::yield_now();
        }
    }

    #[test]
    fn join_retired_waits_only_for_retired_threads() {
        let threads = GuestThreads::new();
        let (running_tx, running_rx) = mpsc::channel::<()>();
        let (release_running, running_released) = mpsc::channel::<()>();
        threads
            .spawn(move |_| {
                running_tx.send(()).unwrap();
                running_released.recv().unwrap();
            })
            .unwrap();
        running_rx.recv().unwrap();
        // A thread that has not retired, as one paused for the fork, does not hold it up.
        threads.join_retired();

        let (retired_tx, retired_rx) = mpsc::channel::<ThreadId>();
        let (release_retired, retired_released) = mpsc::channel::<()>();
        let captured = Arc::new(());
        threads
            .spawn({
                let captured = Arc::clone(&captured);
                move |threads| {
                    threads.retire_current();
                    retired_tx.send(std::thread::current().id()).unwrap();
                    retired_released.recv().unwrap();
                    drop(captured);
                }
            })
            .unwrap();
        let retired = retired_rx.recv().unwrap();
        let (joined_tx, joined_rx) = mpsc::channel::<()>();
        let joiner = {
            let threads = Arc::clone(&threads);
            std::thread::spawn(move || {
                threads.join_retired();
                joined_tx.send(()).unwrap();
            })
        };
        // Once the joiner has taken the retired thread's handle, it must stay in the join.
        wait_for(&threads, |state| !state.running.contains_key(&retired));
        assert_eq!(
            joined_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );

        release_retired.send(()).unwrap();
        joined_rx.recv().unwrap();
        joiner.join().unwrap();
        assert_eq!(Arc::strong_count(&captured), 1);
        {
            let state = threads.lock();
            assert!(state.awaiting_join.is_empty());
            assert!(state.running.values().all(|running| !running.retired));
        }

        release_running.send(()).unwrap();
    }

    #[test]
    fn join_retired_joins_threads_past_their_body() {
        let threads = GuestThreads::new();
        threads.spawn(GuestThreads::retire_current).unwrap();
        threads
            .spawn(|_| panic!("a guest thread's body unwinds without retiring"))
            .unwrap();
        // Each thread finishes even if its body unwinds, and the second joins the first.
        wait_for(&threads, |state| {
            state.running.is_empty() && state.awaiting_join.len() == 1
        });

        threads.join_retired();
        assert!(threads.lock().awaiting_join.is_empty());
    }
}
