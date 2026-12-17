// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Virtio console (device type 3): QEMU's `virtio-serial-pci` with a
//! `virtconsole` on port 0, e.g.:
//!
//! ```text
//! -device virtio-serial-pci,id=vs0,disable-legacy=on
//! -chardev file,id=con0,path=out.txt,input-path=in.txt
//! -device virtconsole,chardev=con0,bus=vs0.0
//! ```
//!
//! or Cloud Hypervisor's `--console file=out.txt`.
//!
//! Without `VIRTIO_CONSOLE_F_MULTIPORT` (not negotiated), the device is a
//! single port (port 0, where a `virtconsole` attaches) on queues 0
//! (receive) and 1 (transmit), open without control-queue traffic.

use super::Error;
use super::buffers::Buffers;
use super::pci::PciTransport;
use super::queue::VirtQueue;
use crate::dma::Hal;
use alloc::collections::VecDeque;

pub mod queues;

const DEVICE_TYPE: u16 = 3;
const RECEIVE_QUEUE: u16 = 0;
const TRANSMIT_QUEUE: u16 = 1;

const RECEIVE_BUFFERS: u16 = 16;
const RECEIVE_BUFFER_SIZE: usize = 256;
/// As many as QEMU's virtio-serial queues hold. `PciTransport::setup_queue`
/// and `Buffers::new` cap them at the device's queue size, so
/// [`TRANSMIT_CAPACITY`] is an upper bound. They set how much output a broker
/// call can hand the device at once.
const TRANSMIT_BUFFERS: u16 = 128;
const TRANSMIT_BUFFER_SIZE: usize = 512;

/// The most output the device holds at once.
pub const TRANSMIT_CAPACITY: usize = TRANSMIT_BUFFERS as usize * TRANSMIT_BUFFER_SIZE;

/// A live console. Not internally synchronized.
struct VirtioConsole {
    transport: PciTransport,
    receive: VirtQueue,
    receive_buffers: Buffers,
    transmit: VirtQueue,
    transmit_buffers: Buffers,
    /// Filled receive buffers not yet read, as (buffer, length), oldest
    /// first; `received_offset` bytes of the first are read.
    received: VecDeque<(u16, usize)>,
    received_offset: usize,
}

impl VirtioConsole {
    fn bring_up(hal: &'static dyn Hal, transport: PciTransport) -> Result<Self, Error> {
        transport.init(0)?;
        let setup = || -> Result<_, Error> {
            let receive = transport.setup_queue(hal, RECEIVE_QUEUE, RECEIVE_BUFFERS)?;
            let transmit = transport.setup_queue(hal, TRANSMIT_QUEUE, TRANSMIT_BUFFERS)?;
            let receive_buffers =
                Buffers::new(hal, &receive, RECEIVE_BUFFERS, RECEIVE_BUFFER_SIZE)?;
            let transmit_buffers =
                Buffers::deferred(hal, &transmit, TRANSMIT_BUFFERS, TRANSMIT_BUFFER_SIZE);
            Ok((receive, receive_buffers, transmit, transmit_buffers))
        };
        let (receive, receive_buffers, transmit, transmit_buffers) =
            setup().inspect_err(|_| transport.fail())?;
        Ok(Self::start(
            transport,
            (receive, receive_buffers),
            (transmit, transmit_buffers),
        ))
    }

    /// Starts with empty queues and transmit interrupts off.
    fn start(
        transport: PciTransport,
        (receive, receive_buffers): (VirtQueue, Buffers),
        (mut transmit, transmit_buffers): (VirtQueue, Buffers),
    ) -> Self {
        transmit.disable_interrupts();
        transport.start();
        Self {
            transport,
            receive,
            receive_buffers,
            transmit,
            transmit_buffers,
            received: VecDeque::with_capacity(usize::from(RECEIVE_BUFFERS)),
            received_offset: 0,
        }
    }

    fn post_receive(&mut self, count: usize) {
        for _ in 0..count {
            let buffer = self.receive_buffers.free.pop().expect("free RX slot");
            self.receive_buffers
                .post(&mut self.receive, buffer, RECEIVE_BUFFER_SIZE, true);
        }
        if count != 0 {
            self.transport.notify(&self.receive);
        }
    }

    /// Takes back the transmit buffers the device returned: whether one is
    /// free, and if so, turns the transmit interrupt off.
    #[inline(never)] // Shared by readiness, staging, and shutdown draining.
    fn reclaim_transmitted(&mut self) -> bool {
        while let Some((buffer, _)) = self.transmit_buffers.take_used(&mut self.transmit) {
            self.transmit_buffers.free.push(buffer);
        }
        let room = !self.transmit_buffers.free.is_empty();
        if room {
            self.transmit.disable_interrupts();
        }
        room
    }

    /// With every transmit buffer with the device: asks it to interrupt as it
    /// returns one, and takes back any it returned meanwhile: whether one is
    /// free, in which case the interrupt is off again (see
    /// [`Self::reclaim_transmitted`]).
    fn arm_room_interrupt(&mut self) -> bool {
        self.transmit.enable_interrupts() && self.reclaim_transmitted()
    }

    /// Whether a transmit buffer is available; if not, the device
    /// interrupts as it returns a buffer, unless a later call finds it first.
    fn can_write(&mut self) -> bool {
        self.reclaim_transmitted() || self.arm_room_interrupt()
    }

    /// Reserve one buffer, arming and rechecking for completions if full.
    fn stage(&mut self, chunk: &[u8]) -> Option<u16> {
        if self.transmit_buffers.free.is_empty() && !self.arm_room_interrupt() {
            return None;
        }
        let buffer = self.transmit_buffers.free.pop()?;
        let destination = self.transmit_buffers.ptr(buffer, 0, chunk.len());
        // Safety: a free buffer, which the device does not access.
        unsafe { core::ptr::copy_nonoverlapping(chunk.as_ptr(), destination, chunk.len()) };
        Some(buffer)
    }

    /// Whether the device took all output queued so far: it returned every transmit buffer.
    fn is_drained(&mut self) -> bool {
        self.reclaim_transmitted();
        !self.transmit_buffers.any_lent()
    }

    fn read_ready(&mut self, output: &mut [u8]) -> usize {
        let mut read = 0;
        while read < output.len() {
            let Some(&(buffer, len)) = self.received.front() else {
                break;
            };
            let n = (len - self.received_offset).min(output.len() - read);
            let source = self.receive_buffers.ptr(buffer, self.received_offset, n);
            // Safety: the device returned the buffer; `n` bytes are in it.
            unsafe { core::ptr::copy_nonoverlapping(source, output[read..].as_mut_ptr(), n) };
            read += n;
            self.received_offset += n;
            if self.received_offset == len {
                self.received.pop_front();
                self.received_offset = 0;
                self.receive_buffers.free.push(buffer);
            }
        }
        read
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::queue::testing::{HeapHal, Registers};
    pub(super) fn console(registers: &Registers) -> VirtioConsole {
        let rx = VirtQueue::new(&HeapHal, RECEIVE_QUEUE, 4, 0).unwrap();
        let tx = VirtQueue::new(&HeapHal, TRANSMIT_QUEUE, 4, 0).unwrap();
        let receive = Buffers::new(&HeapHal, &rx, 4, RECEIVE_BUFFER_SIZE).unwrap();
        let transmit = Buffers::deferred(&HeapHal, &tx, 4, TRANSMIT_BUFFER_SIZE);
        VirtioConsole::start(registers.transport(), (rx, receive), (tx, transmit))
    }
}
