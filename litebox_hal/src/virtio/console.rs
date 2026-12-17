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
//!
//! Neither direction blocks: [`VirtioConsole::write`] takes what free
//! transmit buffers hold, and [`VirtioConsole::read`] what has arrived. The
//! device interrupts as input arrives, and as it returns a transmit buffer
//! while output waits for room: once the driver found every one with the
//! device, until it finds one free.

use super::Error;
use super::buffers::Buffers;
use super::pci::PciTransport;
use super::queue::VirtQueue;
use crate::dma::Hal;
use crate::interrupt::MsiMessage;
use alloc::collections::VecDeque;

pub mod mediated;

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
pub struct VirtioConsole {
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
    /// The first virtio console on bus 0, brought up, interrupting with
    /// `interrupt` (if it can; see [`PciTransport::interrupts`]); `None` if
    /// there is none.
    ///
    /// # Errors
    ///
    /// The device cannot be driven.
    pub fn probe(
        hal: &'static dyn Hal,
        interrupt: Option<MsiMessage>,
    ) -> Option<Result<Self, Error>> {
        Self::probe_empty(
            hal,
            interrupt,
            &mut super::Discovery::default(),
            super::Tx::Eager,
        )
        .map(|result| {
            result.map(|mut device| {
                device.post_receive(device.receive_buffers.free.len());
                device
            })
        })
    }

    pub(crate) fn probe_empty(
        hal: &'static dyn Hal,
        interrupt: Option<MsiMessage>,
        discovery: &mut super::Discovery,
        tx: super::Tx,
    ) -> Option<Result<Self, Error>> {
        let function = discovery.take(DEVICE_TYPE)?;
        Some(
            PciTransport::new(hal, function, interrupt)
                .and_then(|transport| Self::bring_up(hal, transport, tx)),
        )
    }

    fn bring_up(
        hal: &'static dyn Hal,
        transport: PciTransport,
        tx: super::Tx,
    ) -> Result<Self, Error> {
        transport.init(0)?;
        let setup = || -> Result<_, Error> {
            let receive = transport.setup_queue(hal, RECEIVE_QUEUE, RECEIVE_BUFFERS)?;
            let transmit = transport.setup_queue(hal, TRANSMIT_QUEUE, TRANSMIT_BUFFERS)?;
            let receive_buffers =
                Buffers::new(hal, &receive, RECEIVE_BUFFERS, RECEIVE_BUFFER_SIZE)?;
            let transmit_buffers =
                Buffers::allocate(hal, &transmit, TRANSMIT_BUFFERS, TRANSMIT_BUFFER_SIZE, tx)?;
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

    pub fn transport(&self) -> &PciTransport {
        &self.transport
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

    /// Whether [`Self::write`] would take output now; if not, the device
    /// interrupts as it returns a buffer, unless a later call finds it first.
    pub fn can_write(&mut self) -> bool {
        self.reclaim_transmitted() || self.arm_room_interrupt()
    }

    /// Queues as much of `bytes` as free transmit buffers hold; returns how
    /// much. A short count, zero included, means every buffer is with the
    /// device, which then interrupts as it returns one, unless a later call
    /// finds it first.
    pub fn write(&mut self, bytes: &[u8]) -> usize {
        self.reclaim_transmitted();
        let mut written = 0;
        for chunk in bytes.chunks(TRANSMIT_BUFFER_SIZE) {
            let Some(buffer) = self.stage(chunk) else {
                break;
            };
            self.transmit_buffers
                .post(&mut self.transmit, buffer, chunk.len(), false);
            written += chunk.len();
        }
        if written != 0 {
            self.transport.notify(&self.transmit);
        }
        written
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
    pub fn is_drained(&mut self) -> bool {
        self.reclaim_transmitted();
        !self.transmit_buffers.any_lent()
    }

    /// Whether [`Self::read`] would return data.
    pub fn has_input(&mut self) -> bool {
        self.collect_received();
        !self.received.is_empty()
    }

    /// Copies received bytes into `output`; returns how many.
    pub fn read(&mut self, output: &mut [u8]) -> usize {
        self.collect_received();
        let read = self.read_ready(output);
        self.post_receive(self.receive_buffers.free.len());
        read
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

    fn collect_received(&mut self) {
        let mut reposted = false;
        while let Some((buffer, len)) = self.receive_buffers.take_used(&mut self.receive) {
            if len == 0 {
                self.receive_buffers
                    .post(&mut self.receive, buffer, RECEIVE_BUFFER_SIZE, true);
                reposted = true;
            } else {
                self.received.push_back((buffer, len));
            }
        }
        if reposted {
            self.transport.notify(&self.receive);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::queue::testing::{HeapHal, Registers, device_returns};

    /// A console on `registers` with 4 transmit buffers, started.
    pub(super) fn console(registers: &Registers) -> VirtioConsole {
        console_with_tx(registers, crate::virtio::Tx::Eager)
    }

    pub(super) fn console_with_tx(registers: &Registers, mode: crate::virtio::Tx) -> VirtioConsole {
        let queue = |index, size, backing| {
            let queue = VirtQueue::new(&HeapHal, index, 4, 0).unwrap();
            let buffers = Buffers::allocate(&HeapHal, &queue, 4, size, backing).unwrap();
            (queue, buffers)
        };
        VirtioConsole::start(
            registers.transport(),
            queue(RECEIVE_QUEUE, RECEIVE_BUFFER_SIZE, crate::virtio::Tx::Eager),
            queue(TRANSMIT_QUEUE, TRANSMIT_BUFFER_SIZE, mode),
        )
    }

    /// Output interrupts only while it waits for room: the console asks for
    /// the interrupt once it finds every transmit buffer with the device,
    /// looks again after, and stops asking once it finds one free.
    #[test]
    fn output_interrupts_only_while_it_waits_for_room() {
        let registers = Registers::new();
        let mut console = console(&registers);
        let output = [b'x'; 4 * TRANSMIT_BUFFER_SIZE];
        assert!(!console.transmit.asks_to_interrupt(), "as started");
        assert!(console.can_write());
        assert_eq!(console.write(&output), output.len());
        assert!(!console.transmit.asks_to_interrupt(), "output that fits");
        // Heads 0 to 3 have the buffers, in turn; the device returns them in
        // used slots 0 on.
        device_returns(&console.transmit, 0, 0, 0);
        assert!(console.can_write());
        assert_eq!(console.write(&output), TRANSMIT_BUFFER_SIZE);
        assert!(
            console.transmit.asks_to_interrupt(),
            "output waits for room"
        );
        assert!(!console.can_write());
        // Full, then a buffer comes back, then a write, which finds room.
        device_returns(&console.transmit, 1, 1, 0);
        assert_eq!(console.write(&output[..1]), 1);
        assert!(
            !console.transmit.asks_to_interrupt(),
            "output that found room"
        );
        // A buffer that comes back unannounced, before the interrupt is asked
        // for, is found then.
        device_returns(&console.transmit, 2, 2, 0);
        assert!(console.arm_room_interrupt());
        assert!(!console.transmit.asks_to_interrupt());
    }

    /// Drained once the device returned every transmit buffer, not before.
    #[test]
    fn drained_once_the_device_returns_every_transmit_buffer() {
        let registers = Registers::new();
        let mut console = console(&registers);
        assert!(console.is_drained(), "nothing queued");
        let output = [b'x'; 2 * TRANSMIT_BUFFER_SIZE];
        assert_eq!(console.write(&output), output.len());
        assert!(!console.is_drained());
        device_returns(&console.transmit, 0, 0, 0);
        assert!(!console.is_drained(), "one buffer still with the device");
        device_returns(&console.transmit, 1, 1, 0);
        assert!(console.is_drained());
    }

    /// A full queue that `can_write` finds first, before any write fails: it
    /// says no room, and asks the device to interrupt as it returns a buffer,
    /// which the next `can_write` finds.
    #[test]
    fn can_write_without_room_asks_for_the_interrupt() {
        let registers = Registers::new();
        let mut console = console(&registers);
        let output = [b'x'; 4 * TRANSMIT_BUFFER_SIZE];
        assert_eq!(console.write(&output), output.len());
        assert!(!console.transmit.asks_to_interrupt(), "output that fits");
        assert!(!console.can_write());
        assert!(console.transmit.asks_to_interrupt(), "no room");
        device_returns(&console.transmit, 0, 0, 0);
        assert!(console.can_write());
        assert!(!console.transmit.asks_to_interrupt(), "room");
    }
}
