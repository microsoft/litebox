// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest thread lifecycle (XNU `thread_terminate_self` / `proc_exit`).

use crate::{
    GlobalState, GuestThread, MacosShimEntrypoints, Process, ShimPlatform, Task, ThreadId,
    ThreadState,
};
use alloc::{boxed::Box, sync::Arc};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use litebox::sync::Mutex;
use litebox_common_linux::PtRegs;
use litebox_common_macos::TaskParams;
use litebox_platform::sync::RawMutex as _;

/// `task_threadmax`; XNU sizes `kern.num_taskthreads` at boot.
pub(crate) const TASK_THREADMAX: u32 = 4096;

impl<P: ShimPlatform> Task<P> {
    pub(crate) fn new_main(
        global: Arc<GlobalState<P>>,
        params: TaskParams,
        process: Process<P>,
    ) -> Self {
        Self::new_thread(global, params, process, None)
            .expect("the first thread is below task_threadmax")
    }

    /// A new thread inheriting the creator's signal mask; `None` at `TASK_THREADMAX` threads.
    pub(crate) fn try_new_sibling(&self, tsd_base: usize) -> Option<Self> {
        let task = Self::new_thread(
            Arc::clone(&self.global),
            self.params,
            self.process.clone(),
            Some(&self.thread.guest),
        )?;
        task.thread.start.set(Some(tsd_base));
        task.thread
            .guest
            .tsd_base
            .store(tsd_base, Ordering::Relaxed);
        Some(task)
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn new_sibling(&self, tsd_base: usize) -> Self {
        self.try_new_sibling(tsd_base)
            .expect("below task_threadmax")
    }

    /// `None` creates the process's first thread.
    fn new_thread(
        global: Arc<GlobalState<P>>,
        params: TaskParams,
        process: Process<P>,
        creator: Option<&GuestThread<P>>,
    ) -> Option<Self> {
        // The live count is checked and taken under the registry lock before allocating.
        {
            let _threads = process.0.threads.lock();
            let live = process.0.live_threads.underlying_atomic();
            let count = live.load(Ordering::Relaxed);
            if count >= TASK_THREADMAX {
                return None;
            }
            live.store(count + 1, Ordering::Release);
            let unpaused = process.0.unpaused_threads.underlying_atomic();
            unpaused.fetch_add(1, Ordering::Relaxed);
        }
        let live = LiveThread(process.clone());
        let id = global.next_thread_id.fetch_add(1, Ordering::Relaxed);
        let port = global.ipc.lock().new_thread_port(id);
        let guest = Arc::new(GuestThread {
            id,
            port,
            signal_mask: AtomicU32::new(0),
            flags: AtomicU32::new(0),
            abort: Mutex::new(None),
            tsd_base: AtomicUsize::new(0),
            interrupt: Mutex::new(None),
            reset_pcs: AtomicBool::new(false),
        });
        // uthread_init: copy the mask and link the thread under the lock sigprocmask holds,
        // so a process-wide change reaches both threads or neither.
        {
            let mut threads = process.0.threads.lock();
            if let Some(creator) = creator {
                guest.signal_mask.store(
                    creator.signal_mask.load(Ordering::Relaxed),
                    Ordering::Relaxed,
                );
            }
            threads.insert(id, Arc::clone(&guest));
        }
        let thread = ThreadState {
            guest,
            wait_state: litebox::event::wait::WaitState::new(global.platform),
            start: core::cell::Cell::new(None),
            started: core::cell::Cell::new(false),
            terminated: core::cell::Cell::new(false),
            join_ulock: core::cell::Cell::new(None),
            error_bits: core::cell::Cell::new(0),
        };
        Some(Self {
            global,
            params,
            process,
            thread,
            live: Some(live),
        })
    }

    pub(crate) fn guest_thread(&self, id: ThreadId) -> Option<Arc<GuestThread<P>>> {
        self.process.0.threads.lock().get(&id).cloned()
    }

    pub(crate) fn for_each_thread(&self, mut f: impl FnMut(&GuestThread<P>)) {
        for thread in self.process.0.threads.lock().values() {
            f(thread);
        }
    }

    /// Copied out of the registry so the caller can lock each without holding it.
    pub(crate) fn sibling_threads(&self) -> alloc::vec::Vec<Arc<GuestThread<P>>> {
        self.process
            .0
            .threads
            .lock()
            .values()
            .filter(|thread| thread.id != self.thread.guest.id)
            .cloned()
            .collect()
    }

    /// `exit1`: the first exit wins; every other thread ends at its next shim entry.
    pub(crate) fn exit_process(&self, status: i32) {
        if !self.process.record_exit(status) {
            return;
        }
        for thread in self.sibling_threads() {
            if let Some(handle) = &*thread.interrupt.lock() {
                handle.interrupt();
            }
        }
    }

    pub(crate) fn start_thread(&self) {
        self.thread.started.set(true);
        *self.thread.guest.interrupt.lock() = Some(self.thread.wait_state.thread_handle());
        if let Some(tsd_base) = self.thread.start.take() {
            use litebox::platform::ArchSpecificRegister;
            // TODO: thread_create gives a thread zeroed floating-point state; the platform
            // copies the creator's.
            if self
                .global
                .platform
                .set_arch_specific_register(&ArchSpecificRegister::TpidrroEl0, tsd_base)
                .is_err()
            {
                litebox_util_log::error!("cannot set a new guest thread's TSD base");
                self.exit_process(128 + litebox_common_macos::SIGSEGV);
            }
        }
    }

    /// Pauses every other thread at its next pause point until the result drops; a thread
    /// that is already pausing the others pauses this one first. Take no lock a sibling may
    /// need before this: the sibling may hold it until its pause point. Reach no pause point
    /// while the result lives.
    pub(crate) fn pause_other_threads(&self) -> Pause<'_, P> {
        let process = &self.process.0;
        loop {
            {
                let _threads = process.threads.lock();
                let pausing = process.pausing.underlying_atomic();
                if pausing.load(Ordering::Relaxed) == 0 {
                    pausing.store(1, Ordering::Relaxed);
                    break;
                }
            }
            self.wait_while_paused();
        }
        let pause = Pause(&self.process);
        for thread in self.sibling_threads() {
            if let Some(handle) = &*thread.interrupt.lock() {
                handle.interrupt();
            }
        }
        let unpaused = &process.unpaused_threads;
        loop {
            let count = unpaused.underlying_atomic().load(Ordering::Acquire);
            if count == 1 {
                return pause;
            }
            #[cfg(all(test, target_os = "macos"))]
            self.global
                .mapping_hook
                .reach(crate::syscalls::mm::hook::Point::PauseWaiting);
            let _ = unpaused.block(count);
        }
    }

    /// Blocks while another thread pauses this one. Pause points, where a thread holds no
    /// lock: entering the guest and each interruptible wait's interrupt check.
    pub(crate) fn wait_while_paused(&self) {
        let process = &self.process.0;
        let (pausing, unpaused) = (&process.pausing, &process.unpaused_threads);
        {
            let _threads = process.threads.lock();
            if pausing.underlying_atomic().load(Ordering::Relaxed) == 0 {
                return;
            }
            unpaused.underlying_atomic().fetch_sub(1, Ordering::Release);
        }
        unpaused.wake_all();
        #[cfg(all(test, target_os = "macos"))]
        self.global
            .mapping_hook
            .reach(crate::syscalls::mm::hook::Point::Paused);
        // Stay paused, and counted, until no thread pauses the others, even if another thread
        // starts pausing them as soon as this one stops.
        loop {
            let _ = pausing.block(1);
            let _threads = process.threads.lock();
            if pausing.underlying_atomic().load(Ordering::Relaxed) == 0 {
                unpaused.underlying_atomic().fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
    }
}

#[must_use]
pub(crate) struct Pause<'a, P: ShimPlatform>(&'a Process<P>);

impl<P: ShimPlatform> Drop for Pause<'_, P> {
    fn drop(&mut self) {
        let process = &self.0.0;
        {
            let _threads = process.threads.lock();
            process
                .pausing
                .underlying_atomic()
                .store(0, Ordering::Relaxed);
        }
        process.pausing.wake_all();
    }
}

impl<P: ShimPlatform> Drop for Task<P> {
    fn drop(&mut self) {
        // Only bsdthread_terminate or a process exit ends a started thread.
        if self.thread.started.get() && !self.thread.terminated.get() {
            self.exit_process(128 + litebox_common_macos::SIGABRT);
        }
        let guest = &self.thread.guest;
        // thread_terminate_self: the thread leaves the task. thread_terminate_queue_invoke wakes a
        // joiner while the port still names the thread; thread_deallocate_complete kills the port.
        self.process.0.threads.lock().remove(&guest.id);
        *guest.interrupt.lock() = None;
        drop(self.live.take());
        if let Some((address, port)) = self.thread.join_ulock.take() {
            self.wake_joiner(address, port);
        }
        self.global.ipc.lock().thread_port_died(guest.port);
    }
}

/// Counts a thread among its process's live threads from admission until dropped.
pub(crate) struct LiveThread<P: ShimPlatform>(Process<P>);

impl<P: ShimPlatform> Drop for LiveThread<P> {
    fn drop(&mut self) {
        let process = &self.0;
        let last = {
            let _threads = process.0.threads.lock();
            let live = process.0.live_threads.underlying_atomic();
            let count = live.load(Ordering::Relaxed) - 1;
            if count == 0 {
                // proc_exit with status 0.
                process.record_exit(0);
            }
            live.store(count, Ordering::Release);
            let unpaused = process.0.unpaused_threads.underlying_atomic();
            unpaused.fetch_sub(1, Ordering::Release);
            count == 0
        };
        // A pausing thread waits for this one to pause or end.
        process.0.unpaused_threads.wake_all();
        if last {
            process.0.live_threads.wake_all();
        }
    }
}

pub(crate) struct NewThread<P: ShimPlatform>(pub(crate) Task<P>);

impl<P: ShimPlatform> litebox::shim::InitThread for NewThread<P> {
    type ExecutionContext = PtRegs;

    fn init(self: Box<Self>) -> Box<dyn litebox::shim::EnterShim<ExecutionContext = PtRegs>> {
        Box::new(MacosShimEntrypoints {
            task: self.0,
            _not_send: core::marker::PhantomData,
        })
    }
}
