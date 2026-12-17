// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Nonblocking bridge to the isolated network stack. The broker grants RX
//! snapshots together with socket work and posts approved TX proposals.
//! Only the scheduler takes a driver process claim.

use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use litebox_broker_net::channels::{Service, Wake};
use litebox_broker_vm_kernel::BrokerHandle;
use litebox_hal::virtio::net::queues::NetworkDevice;
use litebox_platform_vm_kernel::cpu;
use litebox_platform_vm_kernel::preempt::{KernelMutex, NoPreempt};
use litebox_shim_vm_kernel::driver::Endpoint;

pub const IMAGE: &str = "virtio-net.elf";

enum Turn {
    Idle,
    Queued(Vec<u8>),
    Running,
    Complete(Vec<u8>),
}

pub struct Proxy {
    turn: KernelMutex<Turn>,
    mac: [u8; 6],
    interrupts: bool,
    pending: AtomicBool,
    failed: AtomicBool,
    started: spin::Once<()>,
    queues: KernelMutex<NetworkDevice>,
}

impl Proxy {
    pub fn new(device: NetworkDevice) -> Self {
        Self {
            turn: KernelMutex::new(Turn::Idle),
            mac: device.mac(),
            interrupts: device.interrupts(),
            pending: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            started: spin::Once::new(),
            queues: KernelMutex::new(device),
        }
    }
}

impl Service for Proxy {
    fn mac(&self) -> [u8; 6] {
        self.mac
    }
    fn interrupts(&self) -> bool {
        self.interrupts
    }
    fn input_pending(&self) -> bool {
        self.queues.lock().input_pending()
    }

    fn post_approved(&self, frames: &mut VecDeque<Vec<u8>>) {
        if self.queues.lock().post_approved(frames).is_err() {
            self.stopped();
        }
    }
    fn receive_slot(&self, slot: &mut [u8]) -> Option<usize> {
        self.queues.lock().receive_slot(slot)
    }
    fn refill(&self) {
        self.queues.lock().refill();
    }
    fn submit(&self, request: Vec<u8>, wake: Wake) -> bool {
        let _section = NoPreempt::new();
        let mut turn = self.turn.lock();
        if !matches!(*turn, Turn::Idle) || self.failed() {
            return false;
        }
        *turn = Turn::Queued(request);
        self.pending.store(true, Ordering::SeqCst);
        drop(turn);
        if !self.started.is_completed() {
            cpu::wake(cpu::CpuId::BOOT);
        }
        // On a single CPU a forced reschedule after each 32 KiB read
        // repeatedly cuts short the reader that can free more RX room.
        // Let it run until it blocks or its normal slice ends. The scheduler
        // checks pending before sleeping. Keep SMP wakeups unchanged.
        if wake == Wake::Prompt || cpu::online_count() != 1 {
            cpu::wake_idle_or_resched();
        }
        true
    }
    fn take_reply(&self) -> Option<Vec<u8>> {
        let mut turn = self.turn.lock();
        if let Turn::Complete(bytes) = &mut *turn {
            let reply = core::mem::take(bytes);
            *turn = Turn::Idle;
            Some(reply)
        } else {
            None
        }
    }
    fn failed(&self) -> bool {
        self.failed.load(Ordering::Acquire)
    }
}

impl Endpoint for Proxy {
    fn heap_mib(&self) -> u8 {
        128
    }
    fn message_pages(&self) -> u8 {
        litebox_common_vm_abi::virtio_net::network::PAGES
    }
    fn pending(&self) -> bool {
        self.pending.load(Ordering::SeqCst)
    }
    fn stopped(&self) {
        self.failed.store(true, Ordering::Release);
    }
    fn exchange(
        &self,
        reply: Option<Vec<u8>>,
        broker: &BrokerHandle,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        if let Some(response) = reply {
            let mut turn = self.turn.lock();
            if !matches!(*turn, Turn::Running) {
                return Err("unexpected network reply");
            }
            *turn = Turn::Complete(response);
            drop(turn);
            self.started.call_once(|| {
                litebox_hal::serial_println!("[litebox] ring-3 network stack active");
                litebox_hal::serial_println!("[litebox] ring-3 virtio-net driver started");
            });
            broker.wake_source();
        }
        let mut turn = self.turn.lock();
        if let Turn::Queued(request) = &mut *turn {
            self.pending.store(false, Ordering::SeqCst);
            let bytes = core::mem::take(request);
            *turn = Turn::Running;
            Ok(Some(bytes))
        } else {
            Ok(None)
        }
    }
}
