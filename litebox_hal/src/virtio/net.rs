// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Virtio network device (device type 1): QEMU's `virtio-net-pci`, e.g.:
//!
//! ```text
//! -netdev user,id=n0 -device virtio-net-pci,netdev=n0,disable-legacy=on
//! ```
//!
//! Of the features, the MAC address and the MTU are negotiated. Without
//! offloads, the driver's user computes checksums. Each buffer holds a whole
//! frame of the MTU, so that the device never cuts one short over several
//! (as mergeable receive buffers would let it, when there are too few);
//! for a larger MTU, there are fewer. Nothing blocks; the device interrupts
//! as it returns buffers in either direction.

use super::Error;
use super::buffers::Buffers;
use super::pci::PciTransport;
use super::queue::VirtQueue;
use crate::dma::Hal;
use crate::interrupt::MsiMessage;

const DEVICE_TYPE: u16 = 1;
const RECEIVE_QUEUE: u16 = 0;
const TRANSMIT_QUEUE: u16 = 1;

/// `VIRTIO_NET_F_MTU`: the device configuration has the MTU.
const F_MTU: u64 = 1 << 3;
/// `VIRTIO_NET_F_MAC`: the device configuration has the MAC address.
const F_MAC: u64 = 1 << 5;

/// `virtio_net_hdr`, which precedes every frame. With `VIRTIO_F_VERSION_1`
/// it includes `num_buffers`; all zero on transmit (no offloads).
const HEADER_SIZE: usize = 12;

/// The device configuration's `mtu`.
const MTU_OFFSET: usize = 10;

/// The MTU of a device without `VIRTIO_NET_F_MTU`.
const DEFAULT_MTU: usize = 1500;
/// The smallest MTU the device may give, IPv4's.
const MIN_MTU: usize = 68;

/// A frame's Ethernet header beyond the MTU; a received one may carry a
/// VLAN tag too.
const ETHERNET_HEADER_SIZE: usize = 14;
const VLAN_TAG_SIZE: usize = 4;

const BUFFER_SIZE: usize = 2048;
const _: () =
    assert!(HEADER_SIZE + ETHERNET_HEADER_SIZE + VLAN_TAG_SIZE + DEFAULT_MTU <= BUFFER_SIZE);

/// Buffers a queue has: at most this many, in at most this much memory.
const QUEUE_BUFFERS: u16 = 64;
const QUEUE_MEMORY: usize = 2 << 20;

/// For a device without `VIRTIO_NET_F_MAC`: a locally administered address.
const DEFAULT_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// A live network device. Not internally synchronized.
pub struct VirtioNet {
    transport: PciTransport,
    mac: [u8; 6],
    mtu: usize,
    /// Each buffer's: a header and a frame of the MTU.
    buffer_size: usize,
    receive: VirtQueue,
    receive_buffers: Buffers,
    transmit: VirtQueue,
    transmit_buffers: Buffers,
}

/// The address and MTU of a device that accepted `features`.
fn link(transport: &PciTransport, features: u64) -> ([u8; 6], usize) {
    let config = transport.device_config();
    let mac = match &config {
        Some(config) if features & F_MAC != 0 && config.len() >= 6 => {
            core::array::from_fn(|i| config.read_u8(i))
        }
        _ => DEFAULT_MAC,
    };
    let mtu = match config {
        Some(config) if features & F_MTU != 0 && config.len() >= MTU_OFFSET + 2 => {
            usize::from(config.read_u16(MTU_OFFSET))
        }
        _ => DEFAULT_MTU,
    };
    (mac, mtu.max(MIN_MTU))
}

/// The size of each buffer for `mtu`, and how many a queue has.
fn buffers(mtu: usize) -> (usize, u16) {
    let size =
        (HEADER_SIZE + ETHERNET_HEADER_SIZE + VLAN_TAG_SIZE + mtu).next_multiple_of(BUFFER_SIZE);
    let count = u16::try_from(QUEUE_MEMORY / size)
        .unwrap_or(u16::MAX)
        .clamp(1, QUEUE_BUFFERS);
    (size, count)
}

impl VirtioNet {
    /// The first virtio network device on bus 0, brought up, interrupting
    /// with `interrupt` (if it can; see [`PciTransport::interrupts`]); `None`
    /// if there is none.
    ///
    /// # Errors
    ///
    /// The device cannot be driven.
    pub fn probe(
        hal: &'static dyn Hal,
        interrupt: Option<MsiMessage>,
    ) -> Option<Result<Self, Error>> {
        let function = super::find_pci_devices(DEVICE_TYPE).next()?;
        Some(
            PciTransport::new(hal, function, interrupt)
                .and_then(|transport| Self::bring_up(hal, transport)),
        )
    }

    fn bring_up(hal: &'static dyn Hal, transport: PciTransport) -> Result<Self, Error> {
        let features = transport.init(F_MAC | F_MTU)?;
        let (mac, mtu) = link(&transport, features);
        let (buffer_size, count) = buffers(mtu);
        let setup = || -> Result<_, Error> {
            let receive = transport.setup_queue(hal, RECEIVE_QUEUE, QUEUE_BUFFERS)?;
            let transmit = transport.setup_queue(hal, TRANSMIT_QUEUE, QUEUE_BUFFERS)?;
            let receive_buffers = Buffers::new(hal, &receive, count, buffer_size)?;
            let transmit_buffers = Buffers::new(hal, &transmit, count, buffer_size)?;
            Ok((receive, receive_buffers, transmit, transmit_buffers))
        };
        let (receive, receive_buffers, transmit, transmit_buffers) =
            setup().inspect_err(|_| transport.fail())?;
        let mut device = Self {
            transport,
            mac,
            mtu,
            buffer_size,
            receive,
            receive_buffers,
            transmit,
            transmit_buffers,
        };
        device.start();
        Ok(device)
    }

    /// Starts the device, and lends it every receive buffer: after
    /// `DRIVER_OK`, as Cloud Hypervisor starts a vhost-user queue at its
    /// available index, past the buffers posted before.
    fn start(&mut self) {
        self.transport.start();
        while let Some(buffer) = self.receive_buffers.free.pop() {
            self.receive_buffers
                .post(&mut self.receive, buffer, self.buffer_size, true);
        }
        self.transport.notify(&self.receive);
    }

    pub fn transport(&self) -> &PciTransport {
        &self.transport
    }

    pub fn mac(&self) -> [u8; 6] {
        self.mac
    }

    /// The largest IP packet a frame carries: the device's MTU, or 1,500
    /// bytes.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    fn reclaim_transmitted(&mut self) {
        while let Some((buffer, _)) = self.transmit_buffers.take_used(&mut self.transmit) {
            self.transmit_buffers.free.push(buffer);
        }
    }

    /// Whether [`Self::transmit`] would take a frame now.
    pub fn can_transmit(&mut self) -> bool {
        self.reclaim_transmitted();
        !self.transmit_buffers.free.is_empty()
    }

    /// Queues `frame` (without FCS); false if no transmit buffer is free.
    ///
    /// # Panics
    ///
    /// If `frame` is longer than an Ethernet header and the [`Self::mtu`].
    pub fn transmit(&mut self, frame: &[u8]) -> bool {
        assert!(
            frame.len() <= ETHERNET_HEADER_SIZE + self.mtu,
            "oversized frame"
        );
        self.reclaim_transmitted();
        let Some(buffer) = self.transmit_buffers.free.pop() else {
            return false;
        };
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
        self.transmit_buffers
            .post(&mut self.transmit, buffer, len, false);
        self.transport.notify(&self.transmit);
        true
    }

    /// The next frame's length, its bytes copied into `frame` (truncated);
    /// 0 for a malformed one, dropped as Linux's driver drops it. One per
    /// call, so a caller's budget covers dropped frames too.
    pub fn receive(&mut self, frame: &mut [u8]) -> Option<usize> {
        let (buffer, len) = self.receive_buffers.take_used(&mut self.receive)?;
        let len = len
            .checked_sub(HEADER_SIZE)
            .filter(|len| (1..=ETHERNET_HEADER_SIZE + VLAN_TAG_SIZE + self.mtu).contains(len))
            .unwrap_or(0);
        let n = len.min(frame.len());
        let source = self.receive_buffers.ptr(buffer, HEADER_SIZE, n);
        // Safety: the device returned the buffer; `len` bytes of frame
        // follow the header in it.
        unsafe { core::ptr::copy_nonoverlapping(source, frame.as_mut_ptr(), n) };
        self.receive_buffers
            .post(&mut self.receive, buffer, self.buffer_size, true);
        self.transport.notify(&self.receive);
        Some(len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::queue::testing::Registers;

    /// The MTU is the device's, larger or smaller than the default.
    #[test]
    fn the_mtu_is_the_devices() {
        let registers = Registers::new();
        let transport = registers.transport();
        for (features, configured, mtu) in [
            (F_MTU, 9000, 9000),
            (F_MTU, 1280, 1280),
            (0, 9000, DEFAULT_MTU),
        ] {
            registers.device_config().write_u16(MTU_OFFSET, configured);
            assert_eq!(
                link(&transport, features).1,
                mtu,
                "{features:#x} {configured}"
            );
        }
    }

    /// Each buffer holds a whole frame of the MTU, in a bounded memory.
    #[test]
    fn each_buffer_holds_a_whole_frame() {
        for mtu in [DEFAULT_MTU, 9000, 65520] {
            let (size, count) = buffers(mtu);
            assert!(
                size >= HEADER_SIZE + ETHERNET_HEADER_SIZE + VLAN_TAG_SIZE + mtu,
                "{mtu}"
            );
            assert!(usize::from(count) * size <= QUEUE_MEMORY, "{mtu}");
        }
        assert_eq!(buffers(DEFAULT_MTU), (BUFFER_SIZE, QUEUE_BUFFERS));
    }
}
