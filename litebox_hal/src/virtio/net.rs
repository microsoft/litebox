// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Virtio network device (device type 1): QEMU's `virtio-net-pci`, e.g.:
//!
//! ```text
//! -netdev user,id=n0 -device virtio-net-pci,netdev=n0,disable-legacy=on
//! ```
//!
//! Only `VIRTIO_NET_F_MAC` is negotiated: without offloads the driver's
//! user computes checksums, and without mergeable receive buffers every
//! frame fits one buffer. Nothing blocks; the device interrupts as it
//! returns buffers in either direction.

pub mod queues;

use super::Error;
use super::buffers::Buffers;
use super::pci::PciTransport;
use super::queue::VirtQueue;
use crate::dma::Hal;

const DEVICE_TYPE: u16 = 1;
const RECEIVE_QUEUE: u16 = 0;
const TRANSMIT_QUEUE: u16 = 1;

/// `VIRTIO_NET_F_MAC`: the device configuration has the MAC address.
const F_MAC: u64 = 1 << 5;

/// `virtio_net_hdr`, which precedes every frame. With `VIRTIO_F_VERSION_1`
/// it includes `num_buffers`; all zero on transmit (no offloads).
const HEADER_SIZE: usize = 12;

/// The longest Ethernet frame (without FCS) the device passes: a 1500-byte
/// payload, its header, and a VLAN tag.
pub const MAX_FRAME_SIZE: usize = 1518;

const BUFFER_SIZE: usize = 2048;
const _: () = assert!(HEADER_SIZE + MAX_FRAME_SIZE <= BUFFER_SIZE);

const RECEIVE_BUFFERS: u16 = 64;
const TRANSMIT_BUFFERS: u16 = 64;

/// For a device without `VIRTIO_NET_F_MAC`: a locally administered address.
const DEFAULT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// A live network device. Not internally synchronized.
struct VirtioNet {
    transport: PciTransport,
    mac: [u8; 6],
    receive: VirtQueue,
    receive_buffers: Buffers,
    transmit: VirtQueue,
    transmit_buffers: Buffers,
}

impl VirtioNet {
    fn bring_up(hal: &'static dyn Hal, transport: PciTransport) -> Result<Self, Error> {
        let features = transport.init(F_MAC)?;
        let mac = match transport.device_config() {
            Some(config) if features & F_MAC != 0 && config.len() >= 6 => {
                core::array::from_fn(|i| config.read_u8(i))
            }
            _ => DEFAULT_MAC,
        };
        let setup = || -> Result<_, Error> {
            let receive = transport.setup_queue(hal, RECEIVE_QUEUE, RECEIVE_BUFFERS)?;
            let transmit = transport.setup_queue(hal, TRANSMIT_QUEUE, TRANSMIT_BUFFERS)?;
            let receive_buffers = Buffers::new(hal, &receive, RECEIVE_BUFFERS, BUFFER_SIZE)?;
            let transmit_buffers = Buffers::deferred(hal, &transmit, TRANSMIT_BUFFERS, BUFFER_SIZE);
            Ok((receive, receive_buffers, transmit, transmit_buffers))
        };
        let (receive, receive_buffers, transmit, transmit_buffers) =
            setup().inspect_err(|_| transport.fail())?;
        // Post only after DRIVER_OK: Cloud Hypervisor starts a vhost-user
        // queue at its available index, past the buffers posted before.
        transport.start();
        let mut device = Self {
            transport,
            mac,
            receive,
            receive_buffers,
            transmit,
            transmit_buffers,
        };
        device.post_receive(device.receive_buffers.free.len());
        Ok(device)
    }

    fn post_receive(&mut self, count: usize) {
        let size = self.receive_buffers.size();
        for _ in 0..count {
            let slot = self.receive_buffers.free.pop().expect("reserved RX slot");
            self.receive_buffers
                .post(&mut self.receive, slot, size, true);
        }
        if count != 0 {
            self.transport.notify(&self.receive);
        }
    }

    fn reclaim_transmitted(&mut self) {
        while let Some((buffer, _)) = self.transmit_buffers.take_used(&mut self.transmit) {
            self.transmit_buffers.free.push(buffer);
        }
    }

    fn stage(&mut self, frame: &[u8]) -> Option<u16> {
        assert!(frame.len() <= MAX_FRAME_SIZE, "oversized frame");
        self.reclaim_transmitted();
        let buffer = self.transmit_buffers.free.pop()?;
        let len = HEADER_SIZE + frame.len();
        let destination = self.transmit_buffers.ptr(buffer, 0, len);
        // Safety: a free buffer, which the device does not access; `len`
        // bytes of it.
        unsafe {
            destination.write_bytes(0, HEADER_SIZE);
            core::ptr::copy_nonoverlapping(
                frame.as_ptr(),
                destination.add(HEADER_SIZE),
                frame.len(),
            );
        }
        Some(buffer)
    }
    fn deliver(&mut self, buffer: u16, offset: usize, len: usize, frame: &mut [u8]) {
        let n = len.min(frame.len());
        let source = self.receive_buffers.ptr(buffer, offset, n);
        // Safety: the device returned the buffer; `len` bytes of frame
        // follow the header in it.
        unsafe { core::ptr::copy_nonoverlapping(source, frame.as_mut_ptr(), n) };
        self.receive_buffers.free.push(buffer);
    }
}
