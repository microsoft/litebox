// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Host threads that run guest threads, tracked so that a native process clone never copies one
//! partway through exiting.

use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

pub(crate) struct GuestThreads {
    /// Threads whose guard was dropped, some possibly still running.
    exiting: Mutex<Vec<JoinHandle<()>>>,
}

impl GuestThreads {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            exiting: Mutex::new(Vec::new()),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Vec<JoinHandle<()>>> {
        // Every update leaves the list consistent, even one a panic interrupted.
        self.exiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Spawns a host thread running `body`, which must drop its [`ThreadExitGuard`] before it stops
    /// counting as a guest thread. The guard is dropped anyway if `body` returns or unwinds.
    pub(crate) fn spawn(
        self: &Arc<Self>,
        body: impl FnOnce(ThreadExitGuard) + Send + 'static,
    ) -> std::io::Result<()> {
        self.spawn_with(std::thread::Builder::new(), body)
    }

    fn spawn_with(
        self: &Arc<Self>,
        builder: std::thread::Builder,
        body: impl FnOnce(ThreadExitGuard) + Send + 'static,
    ) -> std::io::Result<()> {
        let (handle_tx, handle_rx) = mpsc::sync_channel(1);
        let threads = Arc::clone(self);
        let handle = builder.spawn(move || {
            // The guard is built on the new thread so that a failed spawn does not leave it waiting for a handle.
            body(ThreadExitGuard {
                threads,
                handle: handle_rx,
            });
        })?;
        handle_tx
            .send(handle)
            .expect("a guest thread drops its guard only once it has its handle");
        Ok(())
    }

    /// Joins every thread whose guard was dropped, including those still running, so that none is
    /// still exiting.
    pub(crate) fn join_exiting(&self) {
        let exiting = core::mem::take(&mut *self.lock());
        join_all(exiting);
    }
}

/// Marks the end of a guest thread on its host thread.
pub(crate) struct ThreadExitGuard {
    threads: Arc<GuestThreads>,
    handle: Receiver<JoinHandle<()>>,
}

impl Drop for ThreadExitGuard {
    fn drop(&mut self) {
        let handle = self
            .handle
            .recv()
            .expect("the spawner sends a guest thread its handle");
        let finished = {
            let mut exiting = self.threads.lock();
            let finished = exiting.extract_if(.., |t| t.is_finished()).collect();
            exiting.push(handle);
            finished
        };
        join_all(finished);
    }
}

fn join_all(threads: Vec<JoinHandle<()>>) {
    for thread in threads {
        // A thread that panicked has exited all the same.
        let _ = thread.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    /// Yields until `condition` holds of the exiting threads.
    fn wait_for(threads: &GuestThreads, condition: impl Fn(&[JoinHandle<()>]) -> bool) {
        while !condition(&threads.lock()) {
            std::thread::yield_now();
        }
    }

    #[test]
    fn join_exiting_waits_only_for_exiting_threads() {
        let threads = GuestThreads::new();
        let (running_tx, running_rx) = mpsc::channel::<()>();
        let (release_running, running_released) = mpsc::channel::<()>();
        threads
            .spawn(move |_exit_guard| {
                running_tx.send(()).unwrap();
                running_released.recv().unwrap();
            })
            .unwrap();
        running_rx.recv().unwrap();
        // A thread that has not dropped its guard, as one paused for the fork, does not hold it up.
        threads.join_exiting();

        let (exiting_tx, exiting_rx) = mpsc::channel::<()>();
        let (release_exiting, exiting_released) = mpsc::channel::<()>();
        let captured = Arc::new(());
        threads
            .spawn({
                let captured = Arc::clone(&captured);
                move |exit_guard| {
                    drop(exit_guard);
                    exiting_tx.send(()).unwrap();
                    exiting_released.recv().unwrap();
                    drop(captured);
                }
            })
            .unwrap();
        exiting_rx.recv().unwrap();
        let (joined_tx, joined_rx) = mpsc::channel::<()>();
        let joiner = {
            let threads = Arc::clone(&threads);
            std::thread::spawn(move || {
                threads.join_exiting();
                joined_tx.send(()).unwrap();
            })
        };
        // Once the joiner has taken the exiting thread's handle, it must stay in the join.
        wait_for(&threads, <[_]>::is_empty);
        assert_eq!(
            joined_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );

        release_exiting.send(()).unwrap();
        joined_rx.recv().unwrap();
        joiner.join().unwrap();
        assert_eq!(Arc::strong_count(&captured), 1);

        release_running.send(()).unwrap();
    }

    #[test]
    fn dropping_guard_joins_finished_threads() {
        let threads = GuestThreads::new();
        threads
            .spawn(|_exit_guard| panic!("a guest thread's body unwinds without dropping its guard"))
            .unwrap();
        // The guard is dropped even though its body unwinds.
        wait_for(&threads, |exiting| {
            exiting.len() == 1 && exiting[0].is_finished()
        });
        let first = threads.lock()[0].thread().id();

        threads.spawn(drop).unwrap();
        // The second thread joins the first as it drops its guard.
        wait_for(&threads, |exiting| {
            exiting.len() == 1 && exiting[0].thread().id() != first
        });

        threads.join_exiting();
        assert!(threads.lock().is_empty());
    }

    #[test]
    fn failed_spawn_returns_error() {
        let threads = GuestThreads::new();
        let unmappable_stack = std::thread::Builder::new().stack_size(1 << 60);
        assert!(threads.spawn_with(unmappable_stack, drop).is_err());
        assert!(threads.lock().is_empty());
    }
}
