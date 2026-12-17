// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! One synchronous FUSE connection per device. The broker's client already
//! serializes operations. Wait only in its sleepable kthread; driver callbacks
//! take no broker locks and never touch the device or call the file service.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use core::time::Duration;
use litebox_broker_core::fs::fuse::{codec, transport::TransportError};
use litebox_broker_vm_kernel::BrokerHandle;
use litebox_common_vm_abi::{
    PAGE_SIZE,
    envelope::{Header, Part, Protocol},
};
use litebox_platform::time::{Instant as _, TimeProvider as _};
use litebox_platform_vm_kernel::{
    VmKernel, cpu,
    kthread::{self, WaitQueue},
    preempt::KernelMutex,
};
use litebox_shim_vm_kernel::driver::Endpoint;

pub const IMAGE: &str = "virtio-fs.elf";
const PAGES: u8 = 17;
const _: () = assert!(
    (size_of::<Header>() + size_of::<Part>() + 1 + codec::MAX_METADATA) as u64
        <= PAGES as u64 * PAGE_SIZE
);

enum Slot {
    Idle,
    Request(Vec<u8>),
    InFlight,
    Reply(Vec<u8>),
    Failed,
}

pub struct Proxy {
    platform: &'static VmKernel,
    slot: KernelMutex<Slot>,
    pending: AtomicBool,
    waiters: WaitQueue,
    started: spin::Once<()>,
}

impl Proxy {
    pub fn new(platform: &'static VmKernel) -> &'static Self {
        Box::leak(Box::new(Self {
            platform,
            slot: KernelMutex::new(Slot::Idle),
            pending: AtomicBool::new(false),
            waiters: WaitQueue::new(),
            started: spin::Once::new(),
        }))
    }

    pub fn failed(&self) -> bool {
        matches!(*self.slot.lock(), Slot::Failed)
    }
}

impl codec::Session for Proxy {
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        if !kthread::in_kthread() {
            return Err(TransportError);
        }
        let message = Protocol::VIRTIO_FS.wrap(request).ok_or(TransportError)?;
        let deadline = self
            .platform
            .now()
            .checked_add(Duration::from_secs(30))
            .ok_or(TransportError)?;
        // Register before publishing: a second CPU may answer immediately.
        let mut waiter = self.waiters.prepare();
        {
            let mut slot = self.slot.lock();
            if !matches!(*slot, Slot::Idle) {
                return Err(TransportError);
            }
            *slot = Slot::Request(message);
            self.pending.store(true, Ordering::SeqCst);
            // The first INIT reply needs the boot CPU to load the decoder.
            // Subsequent requests can hand off on the publishing CPU.
            if !self.started.is_completed() {
                cpu::wake(cpu::CpuId::BOOT);
            }
        }
        loop {
            {
                let mut slot = self.slot.lock();
                if let Slot::Reply(bytes) = &mut *slot {
                    let bytes = core::mem::take(bytes);
                    *slot = Slot::Idle;
                    return Ok(bytes);
                }
                if matches!(*slot, Slot::Failed) {
                    return Err(TransportError);
                }
                if self.platform.now() >= deadline {
                    // Never pair a late answer with another operation.
                    *slot = Slot::Failed;
                    self.pending.store(false, Ordering::SeqCst);
                    return Err(TransportError);
                }
            }
            waiter.sleep_with_handoff(deadline);
            waiter = self.waiters.prepare();
        }
    }
}

impl Endpoint for Proxy {
    fn heap_mib(&self) -> u8 {
        // A single 2 MiB slab for the directory index, plus small allocations.
        4
    }

    fn message_pages(&self) -> u8 {
        PAGES
    }

    fn reply_queue(&self) -> Option<&WaitQueue> {
        Some(&self.waiters)
    }

    fn pending(&self) -> bool {
        self.pending.load(Ordering::SeqCst)
    }

    fn stopped(&self) {
        *self.slot.lock() = Slot::Failed;
        self.pending.store(false, Ordering::SeqCst);
        self.waiters.wake(1);
    }

    fn exchange(
        &self,
        reply: Option<Vec<u8>>,
        _: &BrokerHandle,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        if let Some(reply) = reply.as_deref() {
            let bytes = Protocol::VIRTIO_FS
                .single_payload(reply)
                .filter(|bytes| !bytes.is_empty() && bytes.len() <= codec::MAX_METADATA + 1)
                .ok_or("invalid FUSE driver reply")?
                .to_vec();
            {
                let mut slot = self.slot.lock();
                if !matches!(*slot, Slot::InFlight) {
                    return Err("unexpected FUSE driver reply");
                }
                *slot = Slot::Reply(bytes);
            }
            self.started.call_once(|| {
                litebox_hal::serial_println!("[litebox] ring-3 virtio-fs driver started");
            });
        }
        let mut slot = self.slot.lock();
        if let Slot::Request(message) = &mut *slot {
            self.pending.store(false, Ordering::SeqCst);
            let message = core::mem::take(message);
            *slot = Slot::InFlight;
            return Ok(Some(message));
        }
        Ok(None)
    }
}
