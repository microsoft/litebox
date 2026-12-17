// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Kernel-owned DMA for the external network service. One stack turn carries
//! both completed RX slots and TX proposals. Slots never leave the kernel.

use super::{HEADER_SIZE, MAX_FRAME_SIZE, VirtioNet};
use crate::dma::Hal;
use crate::interrupt::InterruptTarget;
use crate::virtio::{Discovery, Error};
use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

pub struct NetworkDevice(ManuallyDrop<Box<VirtioNet>>);

impl Drop for NetworkDevice {
    fn drop(&mut self) {
        if self.0.transport.reset().is_ok() {
            // SAFETY: dropped only here, after the device stopped DMA.
            unsafe { ManuallyDrop::drop(&mut self.0) };
        }
    }
}

impl NetworkDevice {
    /// Arm RX for first input, deferring TX DMA until the first approved output.
    ///
    /// # Errors
    /// The selected network device cannot be driven.
    pub fn probe(
        hal: &'static dyn Hal,
        interrupt: InterruptTarget,
        discovery: &mut Discovery,
    ) -> Result<Option<Self>, Error> {
        let Some(transport) = discovery.transport(super::DEVICE_TYPE, hal, interrupt)? else {
            return Ok(None);
        };
        Ok(Some(Self::new(VirtioNet::bring_up(hal, transport)?)))
    }

    fn new(device: VirtioNet) -> Self {
        Self(ManuallyDrop::new(Box::new(device)))
    }

    pub fn mac(&self) -> [u8; 6] {
        self.0.mac
    }

    pub fn interrupts(&self) -> bool {
        self.0.transport.interrupts()
    }

    pub fn input_pending(&self) -> bool {
        self.0.receive.has_used()
    }

    /// Copy only bytes returned by hardware, including the virtio header.
    /// An invalid completion consumes one unit of the caller's RX budget.
    pub fn receive_slot(&mut self, out: &mut [u8]) -> Option<usize> {
        let device = self.0.as_mut();
        let (slot, written) = device.receive_buffers.take_used(&mut device.receive)?;
        let n = if written <= out.len().min(HEADER_SIZE + MAX_FRAME_SIZE) {
            written
        } else {
            0
        };
        device.deliver(slot, 0, n, out);
        Some(n)
    }

    /// No slot reference survives the copy. Repost them all with one kick.
    pub fn refill(&mut self) {
        let n = self.0.receive_buffers.free.len();
        self.0.post_receive(n);
    }

    /// Post the prefix that fits, with one notification. The network service
    /// already proposed these frames; only the broker's validated snapshots
    /// reach this method. Never take a length or slot ID from the service.
    ///
    /// # Errors
    /// The first output could not allocate its DMA backing. No frame is taken.
    pub fn post_approved(
        &mut self,
        frames: &mut VecDeque<Vec<u8>>,
    ) -> Result<(), crate::virtio::Error> {
        let device = self.0.as_mut();
        if frames
            .front()
            .is_none_or(|frame| frame.len() > MAX_FRAME_SIZE)
        {
            return Ok(());
        }
        device.transmit_buffers.prepare()?;
        let mut posted = false;
        while let Some(frame) = frames.front() {
            if frame.len() > MAX_FRAME_SIZE {
                break;
            }
            let Some(slot) = device.stage(frame) else {
                break;
            };
            device.transmit_buffers.post(
                &mut device.transmit,
                slot,
                HEADER_SIZE + frame.len(),
                false,
            );
            frames.pop_front();
            posted = true;
        }
        if posted {
            device.transport.notify(&device.transmit);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::queue::testing::{HeapHal, Registers, device_returns};
    use alloc::vec;

    fn network(registers: &Registers) -> NetworkDevice {
        NetworkDevice::new(VirtioNet::bring_up(&HeapHal, registers.transport()).unwrap())
    }

    #[test]
    fn post_only_the_prefix_that_fits() {
        let registers = Registers::new();
        let mut net = network(&registers);
        let mut frames = VecDeque::from(vec![vec![1; 60]; 17]);
        net.post_approved(&mut frames).unwrap();
        assert_eq!(frames.len(), 1);
        let tx = &net.0.transmit;
        let (head, desc) = tx.device_takes(0).unwrap();
        assert_eq!(desc.len, 72);
        device_returns(tx, 0, u32::from(head), 0);
        tx.set_used_index(1);
        frames.push_back(vec![0; MAX_FRAME_SIZE + 1]);
        net.post_approved(&mut frames).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(net.0.transmit.device_takes(16).unwrap().1.len, 72);
    }

    #[test]
    fn rx_snapshots_only_complete_slots_and_refills_once() {
        let registers = Registers::new();
        let mut net = network(&registers);
        // The first input must not need a driver turn to post RX slots.
        let rx = &net.0.receive;
        for (i, size) in [(0, 50), (1, 2000)] {
            let (head, _) = rx.device_takes(i).unwrap();
            device_returns(rx, i, u32::from(head), size);
        }
        rx.set_used_index(2);
        let mut snapshot = [0xff; HEADER_SIZE + MAX_FRAME_SIZE];
        assert_eq!(net.receive_slot(&mut snapshot), Some(50));
        assert_eq!(snapshot[50], 0xff);
        assert_eq!(net.receive_slot(&mut snapshot), Some(0));
        assert_eq!(net.receive_slot(&mut snapshot), None);
        assert!(net.0.receive.device_takes(16).is_none());
        net.refill();
        assert!(net.0.receive.device_takes(17).is_some());
        assert!(net.0.receive.device_takes(18).is_none());
        assert_ne!(registers.status(), 0);
        drop(net);
        assert_eq!(registers.status(), 0);
    }
}
