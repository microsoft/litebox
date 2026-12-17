// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A single-port byte stream. DMA slots, lengths and ordering stay here.
//! One outstanding grant covers completed RX slots, free RX credits and a
//! prefix of the staged TX FIFO. Broker calls can run between grant and submit.

use super::{RECEIVE_BUFFERS, TRANSMIT_BUFFER_SIZE, VirtioConsole};
use crate::dma::Hal;
use crate::interrupt::InterruptTarget;
use crate::virtio::{Discovery, Error};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

const _: () = assert!(RECEIVE_BUFFERS == 16);

pub struct ConsoleDevice {
    device: ManuallyDrop<Box<VirtioConsole>>,
    completed: Vec<(u16, usize)>,
    staged: VecDeque<(u16, usize)>,
    /// Snapshot, not the possibly larger counts at reply time.
    granted: Option<(usize, usize)>,
}

impl Drop for ConsoleDevice {
    fn drop(&mut self) {
        if self.device.transport.reset().is_ok() {
            // SAFETY: dropped only here, after the device stopped DMA.
            unsafe { ManuallyDrop::drop(&mut self.device) };
        }
    }
}

impl ConsoleDevice {
    /// Probe a console with both queues left empty for a sandboxed driver.
    ///
    /// # Errors
    ///
    /// The device cannot be driven.
    pub fn probe(
        hal: &'static dyn Hal,
        interrupt: InterruptTarget,
        discovery: &mut Discovery,
    ) -> Result<Option<Self>, Error> {
        let Some(transport) = discovery.transport(super::DEVICE_TYPE, hal, interrupt)? else {
            return Ok(None);
        };
        Ok(Some(Self::new(VirtioConsole::bring_up(hal, transport)?)))
    }

    fn new(device: VirtioConsole) -> Self {
        let staged = VecDeque::with_capacity(usize::from(device.transmit.size()));
        Self {
            device: ManuallyDrop::new(Box::new(device)),
            completed: Vec::with_capacity(usize::from(RECEIVE_BUFFERS)),
            staged,
            granted: None,
        }
    }

    pub fn interrupts(&self) -> bool {
        self.device.transport.interrupts()
    }

    /// Bootstrap input when the driver is launched on demand. Without posted
    /// buffers the first incoming byte could never wake its consumer.
    pub fn arm_input(&mut self) {
        if self.granted.is_none() {
            let count = self.device.receive_buffers.free.len();
            self.device.post_receive(count);
        }
    }

    /// A completion is waiting for the driver, not yet readable by the broker.
    pub fn input_pending(&self) -> bool {
        self.device.receive.has_used()
    }

    pub fn has_input(&self) -> bool {
        !self.device.received.is_empty()
    }

    /// A partial read keeps its slot until the final byte is consumed.
    pub fn read(&mut self, output: &mut [u8]) -> usize {
        self.device.read_ready(output)
    }

    pub fn can_write(&mut self) -> bool {
        self.device.can_write()
    }

    /// Stage a bounded prefix in the device TX pool.
    ///
    /// # Errors
    /// The first output could not allocate its DMA backing.
    pub fn stage(&mut self, input: &[u8]) -> Result<usize, crate::virtio::Error> {
        if input.is_empty() {
            return Ok(0);
        }
        self.device.transmit_buffers.prepare()?;
        self.device.reclaim_transmitted();
        let mut written = 0;
        for chunk in input.chunks(TRANSMIT_BUFFER_SIZE) {
            let Some(slot) = self.device.stage(chunk) else {
                break;
            };
            self.staged.push_back((slot, chunk.len()));
            written += chunk.len();
        }
        Ok(written)
    }

    /// No accepted output still needs the driver at shutdown.
    pub fn submitted(&self) -> bool {
        self.staged.is_empty()
    }

    /// The host has also returned all posted TX buffers.
    pub fn is_drained(&mut self) -> bool {
        self.submitted() && self.device.is_drained()
    }

    /// Fill `rx` in completion order. Return (completed RX, free RX, staged TX)
    /// if the driver has work. No slot can appear in two outstanding grants.
    ///
    /// # Panics
    ///
    /// Only if the queue size or buffer length exceeds the console profile.
    pub fn grant(&mut self, rx: &mut [u16; 16]) -> Option<(u16, u16, u16)> {
        if self.granted.is_some() {
            return None;
        }
        let device = self.device.as_mut();
        for length in rx {
            let Some((slot, len)) = device.receive_buffers.take_used(&mut device.receive) else {
                break;
            };
            *length = u16::try_from(len).expect("console RX slot");
            self.completed.push((slot, len));
        }
        let free = device.receive_buffers.free.len();
        let staged = self.staged.len();
        if self.completed.is_empty() && free == 0 && staged == 0 {
            return None;
        }
        self.granted = Some((free, staged));
        Some((
            u16::try_from(self.completed.len()).expect("console RX queue"),
            u16::try_from(free).expect("console RX queue"),
            u16::try_from(staged).expect("console TX queue"),
        ))
    }

    /// Publish every non-empty completion in order. Empty completions are
    /// recyclable, not EOF. The driver may choose bounded prefixes of both
    /// queues, but cannot stall either direction or discard bytes.
    pub fn submit(&mut self, deliver: u16, refill: u16, transmit: u16) -> bool {
        let Some((free, staged)) = self.granted else {
            return false;
        };
        let mut expected = 0u16;
        let mut available = free;
        for (i, &(_, len)) in self.completed.iter().enumerate() {
            if len == 0 {
                available += 1;
            } else {
                expected |= 1 << i;
            }
        }
        let (refill, transmit) = (usize::from(refill), usize::from(transmit));
        if deliver != expected
            || refill > available
            || (refill == 0 && available != 0)
            || transmit > staged
            || (transmit == 0 && staged != 0)
        {
            return false;
        }
        self.granted = None;
        let device = self.device.as_mut();
        for (i, (slot, len)) in self.completed.drain(..).enumerate() {
            if deliver & (1 << i) != 0 {
                device.received.push_back((slot, len));
            } else {
                device.receive_buffers.free.push(slot);
            }
        }
        device.post_receive(refill);
        for (slot, len) in self.staged.drain(..transmit) {
            device
                .transmit_buffers
                .post(&mut device.transmit, slot, len, false);
        }
        if transmit != 0 {
            device.transport.notify(&device.transmit);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::console::tests::console;
    use crate::virtio::queue::testing::{Registers, device_returns};

    #[test]
    fn full_output_queue_arms_the_interrupt_until_room_returns() {
        let registers = Registers::new();
        let mut port = ConsoleDevice::new(console(&registers));
        let output = [b'x'; 4 * TRANSMIT_BUFFER_SIZE];
        assert_eq!(port.stage(&output).unwrap(), output.len());
        assert_eq!(port.grant(&mut [0; 16]), Some((0, 4, 4)));
        assert!(port.submit(0, 4, 4));
        assert!(!port.device.transmit.asks_to_interrupt());
        assert!(!port.can_write());
        assert!(port.device.transmit.asks_to_interrupt());
        device_returns(&port.device.transmit, 0, 0, 0);
        assert!(port.can_write());
        assert!(!port.device.transmit.asks_to_interrupt());
        assert!(!port.is_drained());
    }

    #[test]
    fn first_input_wakes_a_dormant_driver_but_still_requires_approval() {
        let registers = Registers::new();
        let mut port = ConsoleDevice::new(console(&registers));
        port.arm_input();
        assert!(!port.input_pending());
        let (head, _) = port.device.receive.device_takes(0).unwrap();
        device_returns(&port.device.receive, 0, u32::from(head), 1);
        assert!(port.input_pending());
        assert_ne!(registers.status(), 0);
        assert!(!port.has_input());
        assert_eq!(port.grant(&mut [0; 16]), Some((1, 0, 0)));
        assert!(!port.input_pending());
        assert!(port.submit(1, 0, 0));
        assert!(port.has_input());
        drop(port);
        assert_eq!(registers.status(), 0);
    }

    #[test]
    fn input_never_truncated_or_recycled_while_partially_read() {
        let registers = Registers::new();
        let mut port = ConsoleDevice::new(console(&registers));
        let mut rx = [0; 16];
        assert!(port.device.receive.device_takes(0).is_none());
        assert_eq!(port.grant(&mut rx), Some((0, 4, 0)));
        assert!(!port.submit(0, 0, 0));
        assert!(!port.submit(0, 5, 0));
        assert!(port.submit(0, 4, 0));
        for (i, bytes) in [b"abc".as_slice(), b"", b"de"].into_iter().enumerate() {
            let slot = u16::try_from(i).unwrap();
            let (head, buffer) = port.device.receive.device_takes(slot).unwrap();
            assert!(buffer.device_writes && bytes.len() <= buffer.len as usize);
            // Safety: HeapHal uses virtual addresses as physical addresses.
            // This test is the sole device, writing a posted RX buffer.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer.pa as *mut u8, bytes.len());
            }
            device_returns(
                &port.device.receive,
                slot,
                u32::from(head),
                u32::try_from(bytes.len()).unwrap(),
            );
        }
        assert_eq!(port.grant(&mut rx), Some((3, 0, 0)));
        assert_eq!(&rx[..3], &[3, 0, 2]);
        assert!(!port.submit(0b111, 1, 0)); // empty input is not data
        assert!(!port.submit(0b001, 1, 0)); // no dropping the tail
        assert!(!port.submit(0b101, 2, 0)); // no recycling unread data
        assert!(!port.has_input());
        assert!(port.submit(0b101, 1, 0));
        assert!(port.has_input());
        let mut bytes = [0; 5];
        assert_eq!(port.read(&mut bytes[..2]), 2);
        assert_eq!(port.grant(&mut rx), None);
        assert_eq!(port.read(&mut bytes[2..]), 3);
        assert_eq!(&bytes, b"abcde");
        assert!(!port.has_input());
        assert_eq!(port.grant(&mut rx), Some((0, 2, 0)));
    }

    #[test]
    fn output_is_bounded_ordered_and_scoped_to_one_grant() {
        let registers = Registers::new();
        let mut port = ConsoleDevice::new(console(&registers));
        let mut rx = [0; 16];
        assert_eq!(port.stage(b"x").unwrap(), 1);
        assert_eq!(port.grant(&mut rx), Some((0, 4, 1)));
        assert_eq!(
            port.stage(&[9; 4 * TRANSMIT_BUFFER_SIZE]).unwrap(),
            3 * TRANSMIT_BUFFER_SIZE
        );
        assert_eq!(port.stage(b"y").unwrap(), 0);
        assert!(!port.can_write());
        assert!(!port.is_drained());
        assert_eq!(port.grant(&mut rx), None);
        assert!(!port.submit(0, 4, 0));
        assert!(!port.submit(0, 4, 2)); // another writer arrived after the grant
        assert!(port.device.receive.device_takes(0).is_none());
        assert!(port.device.transmit.device_takes(0).is_none());
        assert!(port.submit(0, 4, 1));
        assert!(!port.submit(0, 4, 1));
        assert_eq!(port.device.transmit.device_takes(0).unwrap().1.len, 1);
        assert_eq!(port.grant(&mut rx), Some((0, 0, 3)));
        assert!(port.submit(0, 0, 2));
        assert_eq!(port.grant(&mut rx), Some((0, 0, 1)));
        assert!(port.submit(0, 0, 1));
        assert!(port.submitted());
        assert!(port.device.transmit.asks_to_interrupt());
        assert!(!port.is_drained());
        for slot in 0..4 {
            let (head, _) = port.device.transmit.device_takes(slot).unwrap();
            device_returns(&port.device.transmit, slot, u32::from(head), 0);
        }
        assert!(port.is_drained());
        assert!(port.can_write());
        assert!(!port.device.transmit.asks_to_interrupt());
    }
}
