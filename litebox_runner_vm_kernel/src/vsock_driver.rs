// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Nonblocking vsock proxy. Broker callbacks only touch kernel-owned queues
//! and cached readiness. The scheduler runs the protocol driver; it never
//! waits on the provider lock, even when publishing a completion.

use crate::devices::{broker_id, device_id};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};
use litebox_broker_core::vsock_socket::transport::{
    ConnectState, ConnectionId, ConnectionStatus, VsockTransport,
};
use litebox_broker_vm_kernel::BrokerHandle;
use litebox_common_vm_abi::envelope::{Header, Part, Protocol};
use litebox_hal::devices as hal;
use litebox_hal::virtio::vsock::mediated::{Batch, queues::MediatedVsock};
use litebox_platform_vm_kernel::cpu;
use litebox_platform_vm_kernel::preempt::{KernelMutex, NoPreempt};
use litebox_shim_vm_kernel::driver::Endpoint;

pub const IMAGE: &str = "virtio-vsock.elf";

// The one-page driver profile, including the envelope's part table.
const _: () = assert!(
    (size_of::<Header>() + size_of::<Part>() + size_of::<Batch>()) as u64
        <= litebox_common_vm_abi::PAGE_SIZE
);

pub struct Proxy {
    interrupts: bool,
    pending: AtomicBool,
    failed: AtomicBool,
    started: spin::Once<()>,
    queues: KernelMutex<MediatedVsock>,
}

impl Proxy {
    pub fn new(device: MediatedVsock) -> Self {
        Self {
            interrupts: device.interrupts(),
            pending: AtomicBool::new(false),
            failed: AtomicBool::new(false),
            started: spin::Once::new(),
            queues: KernelMutex::new(device),
        }
    }

    /// While dormant, only actual work found by `with` warrants startup.
    pub fn interrupt(&self) {
        if self.started.is_completed() {
            self.notify();
        }
    }

    fn notify(&self) {
        let _section = NoPreempt::new();
        if !self.pending.swap(true, Ordering::SeqCst) {
            if self.started.is_completed() {
                cpu::wake_idle(cpu::current());
            } else {
                cpu::wake(cpu::CpuId::BOOT);
            }
        }
    }

    fn with<R>(&self, failed: R, f: impl FnOnce(&mut MediatedVsock) -> R) -> R {
        if self.failed.load(Ordering::Acquire) {
            return failed;
        }
        let mut queues = self.queues.lock();
        let result = f(&mut queues);
        // Also handles devices without interrupts: broker poll deadlines
        // cause take_request to look for new completions.
        let pending = queues.pending();
        drop(queues);
        if pending {
            self.notify();
        }
        result
    }
}

impl Endpoint for Proxy {
    fn heap_mib(&self) -> u8 {
        // SafeZoneAllocator uses a 2 MiB slab per size class above 256
        // bytes, including the stream table's B-tree nodes and reset queue.
        16
    }

    fn pending(&self) -> bool {
        self.pending.load(Ordering::SeqCst)
    }

    fn stopped(&self) {
        // Keep all DMA memory pinned. Existing sockets see a transport loss,
        // pending connects fail and no new connections can be made.
        self.failed.store(true, Ordering::Release);
    }

    fn exchange(
        &self,
        reply: Option<Vec<u8>>,
        broker: &BrokerHandle,
    ) -> Result<Option<Vec<u8>>, &'static str> {
        if let Some(bytes) = reply.as_deref() {
            let batch = Protocol::VIRTIO_VSOCK
                .single_payload(bytes)
                .and_then(Batch::decode)
                .ok_or("invalid virtio-vsock reply")?;
            if !self.queues.lock().submit(&batch) {
                return Err("invalid virtio-vsock commands");
            }
            self.started.call_once(|| {
                litebox_hal::serial_println!("[litebox] ring-3 virtio-vsock driver started");
            });
            broker.wake_source();
        }
        self.pending.store(false, Ordering::SeqCst);
        // Don't allocate the envelope while holding the queue lock.
        let grant = self.queues.lock().grant().cloned();
        grant
            .map(|batch| {
                Protocol::VIRTIO_VSOCK
                    .wrap(batch.bytes())
                    .ok_or("vsock grant too large")
            })
            .transpose()
    }
}

impl VsockTransport for Proxy {
    fn guest_cid(&self) -> u64 {
        self.queues.lock().guest_cid()
    }

    fn take_request(&self) -> Option<ConnectionId> {
        self.with(None, MediatedVsock::take_request).map(broker_id)
    }

    fn accept(&self, id: ConnectionId) -> bool {
        self.with(false, |q| q.accept(device_id(id)))
    }

    fn refuse(&self, id: ConnectionId) {
        self.forget(id);
    }

    fn connect(&self, id: ConnectionId) -> bool {
        self.with(false, |q| q.connect(device_id(id)))
    }

    fn connect_state(&self, id: ConnectionId) -> ConnectState {
        self.with(ConnectState::Failed, |q| {
            match q.connect_state(device_id(id)) {
                hal::ConnectState::Connecting => ConnectState::Connecting,
                hal::ConnectState::Established => ConnectState::Established,
                hal::ConnectState::Failed => ConnectState::Failed,
            }
        })
    }

    fn read(&self, id: ConnectionId, output: &mut [u8]) -> Option<usize> {
        self.with(None, |q| q.read(device_id(id), output))
    }

    fn write(&self, id: ConnectionId, bytes: &[u8]) -> Option<usize> {
        self.with(None, |q| q.write(device_id(id), bytes))
    }

    fn status(&self, id: ConnectionId) -> ConnectionStatus {
        self.with(ConnectionStatus::ENDED, |q| {
            let status = q.status(device_id(id));
            ConnectionStatus {
                readable: status.readable,
                host_sending_ended: status.host_sending_ended,
                writable: status.writable,
            }
        })
    }

    fn shutdown_sending(&self, id: ConnectionId) {
        self.with((), |q| q.shutdown_sending(device_id(id)));
    }

    fn shutdown_receiving(&self, id: ConnectionId) {
        self.with((), |q| q.shutdown_receiving(device_id(id)));
    }

    fn close(&self, id: ConnectionId) {
        self.with((), |q| q.close(device_id(id)));
    }

    fn is_closed(&self, id: ConnectionId) -> bool {
        self.with(true, |q| q.is_closed(device_id(id)))
    }

    fn forget(&self, id: ConnectionId) {
        self.with((), |q| q.forget(device_id(id)));
    }

    fn take_backlog(&self) -> bool {
        self.with(false, |q| q.has_requests())
    }

    fn interrupts(&self) -> bool {
        self.interrupts
    }
}
