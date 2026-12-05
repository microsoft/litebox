// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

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
        let (sender, receiver) = mpsc::sync_channel(1);
        let worker = builder.spawn(move || body(ThreadExitGuard { exiting, receiver }))?;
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
    receiver: Receiver<JoinHandle<()>>,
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
            .receiver
            .recv()
            .expect("the spawner sends the worker handle");
        self.exiting.lock().unwrap().push(worker);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Sender;
    use std::time::{Duration, Instant};

    const WATCHDOG: Duration = Duration::from_secs(10);

    struct Teardown(Sender<()>, Receiver<()>, Sender<()>);
    impl Drop for Teardown {
        fn drop(&mut self) {
            self.0.send(()).unwrap();
            self.1.recv_timeout(WATCHDOG).unwrap();
            self.2.send(()).unwrap();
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
            threads.join_exiting();
        }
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
        let (release, wait) = mpsc::channel();
        let teardown = Box::new(Teardown(entered, wait, finished));
        threads
            .spawn(move |_guard| {
                // SAFETY: The key is live until this worker is joined. Its destructor
                // takes ownership of the box when this worker exits.
                assert_eq!(
                    unsafe { libc::pthread_setspecific(key, Box::into_raw(teardown).cast()) },
                    0
                );
            })
            .unwrap();
        entering.recv_timeout(WATCHDOG).unwrap();
        let (done, result) = mpsc::channel();
        let registry = Arc::clone(&threads);
        let forker = std::thread::spawn(move || {
            if before_spawn {
                registry
                    .spawn(move |guard| {
                        drop(guard);
                        done.send(finishing.try_recv()).unwrap();
                    })
                    .unwrap();
            } else {
                registry.join_exiting();
                done.send(finishing.try_recv()).unwrap();
            }
        });
        let start = Instant::now();
        while !threads.exiting.lock().unwrap().is_empty() {
            assert!(start.elapsed() < WATCHDOG, "join did not take the worker");
            std::thread::yield_now();
        }
        release.send(()).unwrap();
        result.recv_timeout(WATCHDOG).unwrap().unwrap();
        forker.join().unwrap();
        threads.join_exiting();
        // SAFETY: The worker has completed its TLS destructor and no longer uses the key.
        assert_eq!(unsafe { libc::pthread_key_delete(key) }, 0);
    }

    #[test]
    fn initial_teardown_holds_exit_gate() {
        let threads = Arc::new(GuestThreads::default());
        let (release_worker, worker) = mpsc::channel();
        let (worker_done, worker_exited) = mpsc::channel();
        threads
            .spawn(move |guard| {
                worker.recv_timeout(WATCHDOG).unwrap();
                drop(guard);
                worker_done.send(()).unwrap();
            })
            .unwrap();
        let (entered, entering) = mpsc::channel();
        let (release, wait) = mpsc::channel();
        let (finished, finishing) = mpsc::channel();
        let initial = Arc::clone(&threads);
        let leader = std::thread::spawn(move || {
            initial.with_initial(Teardown(entered, wait, finished), |_| {});
        });
        entering.recv_timeout(WATCHDOG).unwrap();
        assert!(threads.initial_exit.try_lock().is_err());
        release.send(()).unwrap();
        threads.join_exiting();
        finishing.try_recv().unwrap();
        leader.join().unwrap();
        release_worker.send(()).unwrap();
        worker_exited.recv_timeout(WATCHDOG).unwrap();
        threads.join_exiting();
    }

    #[test]
    fn failed_spawn_returns_error() {
        let threads = GuestThreads::default();
        let unmappable_stack = std::thread::Builder::new().stack_size(1 << 60);
        assert!(threads.spawn_with(unmappable_stack, drop).is_err());
    }
}
