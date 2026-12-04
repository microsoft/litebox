// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Spawned guest workers, tracked through host thread exit for native fork.

use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

type ExitingWorkers = Arc<Mutex<Vec<JoinHandle<()>>>>;

#[derive(Default)]
pub(super) struct GuestThreads {
    exiting: ExitingWorkers,
    initial_exit: Mutex<()>,
}

fn join_workers(workers: Vec<JoinHandle<()>>) {
    for worker in workers {
        // A thread that panicked has exited all the same.
        let _ = worker.join();
    }
}

impl GuestThreads {
    pub(super) fn spawn(
        &self,
        body: impl FnOnce(ThreadExitGuard) + Send + 'static,
    ) -> std::io::Result<()> {
        self.spawn_with(std::thread::Builder::new(), body)
    }

    fn spawn_with(
        &self,
        builder: std::thread::Builder,
        body: impl FnOnce(ThreadExitGuard) + Send + 'static,
    ) -> std::io::Result<()> {
        let finished = self
            .exiting
            .lock()
            .unwrap()
            .extract_if(.., |worker| worker.is_finished())
            .collect();
        // The spawning guest cannot pause for a fork until these joins finish.
        join_workers(finished);
        let exiting = Arc::clone(&self.exiting);
        let (sender, handle) = mpsc::sync_channel(1);
        let worker = builder.spawn(move || body(ThreadExitGuard { exiting, handle }))?;
        sender
            .send(worker)
            .expect("the exit guard receives its worker handle before dropping");
        Ok(())
    }

    pub(super) fn with_initial<T, R>(&self, shim: T, run: impl FnOnce(&T) -> R) -> R {
        struct Initial<'a, T>(&'a Mutex<()>, Option<T>);
        impl<T> Drop for Initial<'_, T> {
            fn drop(&mut self) {
                let _exit = self.0.lock().unwrap_or_else(PoisonError::into_inner);
                drop(self.1.take());
            }
        }
        let initial = Initial(&self.initial_exit, Some(shim));
        run(initial.1.as_ref().unwrap())
    }

    pub(super) fn join_exiting(&self) {
        drop(
            self.initial_exit
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let exiting = std::mem::take(&mut *self.exiting.lock().unwrap());
        join_workers(exiting);
    }
}

pub(super) struct ThreadExitGuard {
    exiting: ExitingWorkers,
    handle: Receiver<JoinHandle<()>>,
}

impl ThreadExitGuard {
    pub(super) fn with_shim<T>(self, shim: T, run: impl FnOnce(&T)) {
        // Dropping the shim stops counting this guest thread, which lets a native fork proceed, so
        // the exit guard must be dropped first for that fork to wait for the rest of the thread's exit.
        // Declared after the shim, the guard is also dropped first if the thread unwinds.
        let _exit_guard = self;
        run(&shim);
    }
}

impl Drop for ThreadExitGuard {
    fn drop(&mut self) {
        let worker = self
            .handle
            .recv()
            .expect("the spawner sends the worker handle");
        self.exiting.lock().unwrap().push(worker);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Sender;
    use std::time::Duration;

    const WATCHDOG: Duration = Duration::from_secs(10);

    struct Teardown(Sender<()>, Receiver<()>, Sender<()>);
    impl Drop for Teardown {
        fn drop(&mut self) {
            if self.0.send(()).is_ok() && self.1.recv_timeout(WATCHDOG).is_ok() {
                let _ = self.2.send(());
            }
        }
    }

    #[test]
    fn publishes_before_shim_drop() {
        struct Shim(ExitingWorkers, Sender<bool>);
        impl Drop for Shim {
            fn drop(&mut self) {
                let id = std::thread::current().id();
                self.1
                    .send(
                        self.0
                            .lock()
                            .unwrap()
                            .iter()
                            .any(|worker| worker.thread().id() == id),
                    )
                    .unwrap();
            }
        }

        let threads = GuestThreads::default();
        for unwind in [false, true] {
            let (published, outcome) = mpsc::channel();
            let shim = Shim(Arc::clone(&threads.exiting), published);
            threads
                .spawn(move |guard| guard.with_shim(shim, |_| assert!(!unwind, "unwind guest")))
                .unwrap();
            assert!(outcome.recv_timeout(WATCHDOG).unwrap());
        }
        threads.join_exiting();
    }

    #[test]
    fn joins_through_tls_teardown_before_fork_and_spawn() {
        for before_spawn in [false, true] {
            check_tls_teardown(before_spawn);
        }
    }

    fn check_tls_teardown(before_spawn: bool) {
        unsafe extern "C" fn finish(value: *mut libc::c_void) {
            // SAFETY: Each worker transfers exactly one Box<Teardown> to this key.
            drop(unsafe { Box::from_raw(value.cast::<Teardown>()) });
        }
        let mut key = 0;
        // SAFETY: The output is writable and the destructor accepts this key's values.
        assert_eq!(
            unsafe { libc::pthread_key_create(&raw mut key, Some(finish)) },
            0
        );
        let threads = Arc::new(GuestThreads::default());
        let (entered, entering) = mpsc::channel();
        let (finished, finishing) = mpsc::channel();
        let mut releases = Vec::new();
        let mut starts = Vec::new();
        for _ in 0..3 {
            let (start, go) = mpsc::channel();
            starts.push(start);
            let (release, wait) = mpsc::channel();
            releases.push(release);
            let teardown = Box::new(Teardown(entered.clone(), wait, finished.clone()));
            threads
                .spawn(move |_guard| {
                    go.recv_timeout(WATCHDOG).unwrap();
                    // SAFETY: The key is live until all workers are joined. Its destructor
                    // takes ownership of the box when this worker exits.
                    assert_eq!(
                        unsafe { libc::pthread_setspecific(key, Box::into_raw(teardown).cast()) },
                        0
                    );
                })
                .unwrap();
        }
        for start in starts {
            start.send(()).unwrap();
        }
        for _ in &releases {
            entering.recv_timeout(WATCHDOG).unwrap();
        }
        let (ready, waiting) = mpsc::channel();
        let (done, result) = mpsc::channel();
        let registry = Arc::clone(&threads);
        std::thread::spawn(move || {
            ready.send(()).unwrap();
            if before_spawn {
                registry
                    .spawn(move |_guard| done.send(finishing.try_iter().count()).unwrap())
                    .unwrap();
            } else {
                registry.join_exiting();
                done.send(finishing.try_iter().count()).unwrap();
            }
        });
        waiting.recv_timeout(WATCHDOG).unwrap();
        assert_eq!(
            result.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        for release in releases {
            release.send(()).unwrap();
        }
        assert_eq!(result.recv_timeout(WATCHDOG).unwrap(), 3);
        // SAFETY: All workers have completed their TLS destructors and no longer use the key.
        assert_eq!(unsafe { libc::pthread_key_delete(key) }, 0);
    }

    #[test]
    fn waits_for_initial_teardown_not_running_workers() {
        let threads = Arc::new(GuestThreads::default());
        let (release_worker, worker) = mpsc::channel();
        threads
            .spawn(move |_guard| worker.recv_timeout(WATCHDOG).unwrap())
            .unwrap();
        let (entered, entering) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let (finished, finishing) = mpsc::channel();
        let initial = Arc::clone(&threads);
        std::thread::spawn(move || initial.with_initial(Teardown(entered, wait, finished), |_| {}));
        entering.recv_timeout(WATCHDOG).unwrap();
        assert!(threads.initial_exit.try_lock().is_err());
        let (ready, waiting) = mpsc::channel();
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || {
            ready.send(()).unwrap();
            threads.join_exiting();
            done.send(finishing.try_recv()).unwrap();
        });
        waiting.recv_timeout(WATCHDOG).unwrap();
        assert_eq!(
            result.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        );
        release.send(()).unwrap();
        result.recv_timeout(WATCHDOG).unwrap().unwrap();
        release_worker.send(()).unwrap();
    }

    #[test]
    fn failed_spawn_returns_error() {
        let (sent, result) = mpsc::channel();
        std::thread::spawn(move || {
            let threads = GuestThreads::default();
            let unmappable_stack = std::thread::Builder::new().stack_size(1 << 60);
            sent.send(threads.spawn_with(unmappable_stack, drop))
                .unwrap();
        });
        assert!(result.recv_timeout(WATCHDOG).unwrap().is_err());
    }
}
