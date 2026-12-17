// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Asynchronous port-0 console service. Broker calls reserve DMA slots or
//! consume already approved input. They never wait for a driver response.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use litebox_broker_vm_kernel::BrokerHandle;
use litebox_common_vm_abi::virtio_console::{Commands, Grant};
use litebox_hal::virtio::console::mediated::MediatedConsole;
use litebox_platform::time::{Instant as _, TimeProvider as _};
use litebox_platform_vm_kernel::{
    VmKernel, cpu,
    preempt::{KernelMutex, NoPreempt},
};
use litebox_shim_vm_kernel::{driver::Endpoint, sched::Scheduler};

pub const IMAGE: &str = "virtio-console.elf";

pub struct Proxy {
    queues: KernelMutex<MediatedConsole>,
    interrupts: bool,
    pending: AtomicBool,
    stopped: AtomicBool,
    closing: AtomicBool,
    started: spin::Once<()>,
}

impl Proxy {
    pub fn new(mut device: MediatedConsole) -> Self {
        device.arm_input();
        Self {
            interrupts: device.interrupts(),
            queues: KernelMutex::new(device),
            pending: AtomicBool::new(false),
            stopped: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            started: spin::Once::new(),
        }
    }

    /// No more broker I/O. During a normal close the driver can still
    /// submit staged output; a stopped driver cannot.
    pub fn admission_closed(&self) -> bool {
        self.stopped.load(Ordering::Acquire) || self.closing.load(Ordering::Acquire)
    }

    // All devices share an interrupt vector. Before startup the broker's
    // normal source poll checks the actual RX ring; unrelated interrupts
    // must not bring up the console.
    pub fn interrupt(&self) {
        if self.started.is_completed() {
            self.notify();
        }
    }

    fn notify(&self) {
        let _section = NoPreempt::new();
        if !self.admission_closed() && !self.pending.swap(true, Ordering::SeqCst) {
            if self.started.is_completed() {
                cpu::wake_idle(cpu::current());
            } else {
                cpu::wake(cpu::CpuId::BOOT);
            }
        }
    }

    pub fn read(&self, output: &mut [u8]) -> Option<usize> {
        if self.admission_closed() {
            return None;
        }
        let mut port = self.queues.lock();
        let n = port.read(output);
        let notify = n != 0 || (!self.interrupts && port.input_pending());
        drop(port);
        if notify {
            self.notify();
        }
        Some(n)
    }

    pub fn has_input(&self) -> bool {
        if self.admission_closed() {
            return true;
        }
        let port = self.queues.lock();
        let readable = port.has_input();
        let poll = !self.interrupts || !self.started.is_completed();
        let completed = poll && port.input_pending();
        drop(port);
        if completed {
            self.notify();
        }
        readable
    }

    pub fn can_write(&self) -> bool {
        // Wake blocked writers to observe closure instead of waiting forever.
        self.admission_closed() || self.queues.lock().can_write()
    }

    pub fn write(&self, input: &[u8]) -> usize {
        let _section = NoPreempt::new();
        let mut queues = self.queues.lock();
        if self.admission_closed() {
            return 0;
        }
        let Ok(n) = queues.stage(input) else {
            self.stopped();
            return 0;
        };
        // Publish under the admission lock, before close_if_unused can see
        // staged bytes. Never hold the lock across a wake IPI.
        let wake = n != 0 && !self.pending.swap(true, Ordering::SeqCst);
        drop(queues);
        if wake {
            if !self.started.is_completed() {
                cpu::wake(cpu::CpuId::BOOT);
            }
            cpu::wake_idle_or_resched();
        }
        n
    }

    /// At init exit, close admission under the same lock as `write`.
    pub fn close_if_unused(&self) -> bool {
        let queues = self.queues.lock();
        if self.admission_closed() || self.started.is_completed() || !queues.submitted() {
            return false;
        }
        self.stopped.store(true, Ordering::Release);
        true
    }

    /// Keep scheduling the driver until submission finishes or it stops.
    pub fn flushing(&self) -> bool {
        self.closing.load(Ordering::Acquire) && !self.stopped.load(Ordering::Acquire)
    }

    /// Before dropping the driver, run it until all accepted bytes have been
    /// submitted. Waiting for the host to return descriptors is a separate step.
    pub fn flush(&self, scheduler: &Scheduler, platform: &VmKernel) -> bool {
        let deadline = platform.now().saturating_add(Duration::from_secs(1));
        let submitted = || self.started.is_completed() && self.queues.lock().submitted();
        self.closing.store(true, Ordering::Release);
        scheduler.run_until(|| submitted() || !self.flushing() || platform.now() >= deadline);
        submitted() && self.flushing()
    }

    /// Unlike `flush`, also require the host to have returned every TX slot.
    pub fn is_drained(&self) -> bool {
        self.queues.lock().is_drained()
    }
}

impl Endpoint for Proxy {
    fn pending(&self) -> bool {
        self.pending.load(Ordering::SeqCst)
    }

    fn stopped(&self) {
        self.stopped.store(true, Ordering::Release);
    }

    fn exchange(
        &self,
        reply: Option<Vec<u8>>,
        broker: &BrokerHandle,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        if let Some(bytes) = reply.as_deref() {
            let cmd = Commands::decode(bytes).ok_or("invalid virtio-console reply")?;
            if !self
                .queues
                .lock()
                .submit(cmd.deliver, cmd.refill, cmd.transmit)
            {
                return Err("invalid virtio-console commands");
            }
            self.started.call_once(|| {
                litebox_hal::serial_println!("[litebox] ring-3 virtio-console driver started");
            });
            if cmd.deliver != 0 {
                broker.wake_source();
            }
        }
        // Clear before looking: a concurrent writer either enters this grant
        // or leaves work pending. Recheck after every partial submission.
        self.pending.store(false, Ordering::SeqCst);
        let mut grant = Grant::default();
        let Some((completed, free, staged)) = self.queues.lock().grant(&mut grant.rx) else {
            return Ok(None);
        };
        grant.completed = completed;
        grant.free = free;
        grant.staged = staged;
        grant.encode().map(Some).ok_or("console grant too large")
    }
}
