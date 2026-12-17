// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Virtio 1.x devices over PCI ([`pci::PciTransport`]): the modern
//! interface, with its structures in memory BARs (mapped through
//! [`crate::dma::Hal`]) and interrupts by MSI-X. Split virtqueues
//! ([`queue`]).
//!
//! Devices: [`console`], [`fs`], [`net`], and [`vsock`]. The
//! transport and queues are device-independent, for further devices.
//!
//! Devices are not trusted: the capability list, BAR ranges, queue sizes and
//! used-ring entries are checked, and lengths the device reports are clamped
//! by the driver before use.

mod buffers;
pub(crate) use buffers::Tx;
pub mod console;
pub mod fs;
pub mod net;
pub mod pci;
pub mod queue;
pub mod vsock;

use crate::pci::{Bus0, Function};

const PCI_VENDOR: u16 = 0x1af4;

fn device_type(id: u32, subsystem: impl FnOnce() -> u16) -> Option<u16> {
    let [a, b, c, d] = id.to_le_bytes();
    if u16::from_le_bytes([a, b]) != PCI_VENDOR {
        return None;
    }
    match u16::from_le_bytes([c, d]) {
        0x1000..=0x103f => Some(subsystem()),
        modern => modern.checked_sub(0x1040),
    }
}

/// A boot-local scan of virtio PCI identities. Only walk as far as the
/// requested function, retaining earlier matches for the other probes.
/// No BARs or capabilities are touched until the caller selects a device.
pub struct Discovery {
    bus: Bus0,
    // One entry per bus-0 device/function. Virtio type zero is reserved.
    pending: [u16; 256],
}

impl Default for Discovery {
    fn default() -> Self {
        Self {
            bus: Bus0::default(),
            pending: [0; 256],
        }
    }
}

impl Discovery {
    pub(crate) fn take(&mut self, wanted: u16) -> Option<Function> {
        let devices = self.bus.by_ref().filter_map(|(function, id)| {
            device_type(id, || function.subsystem_id()).map(|kind| (kind, function))
        });
        Self::take_from(&mut self.pending, devices, wanted)
    }

    fn take_from(
        pending: &mut [u16; 256],
        devices: impl Iterator<Item = (u16, Function)>,
        wanted: u16,
    ) -> Option<Function> {
        assert_ne!(wanted, 0);
        if let Some(i) = pending.iter().position(|&kind| kind == wanted) {
            pending[i] = 0;
            return Some(Function::from_slot(u8::try_from(i).unwrap()));
        }
        for (kind, function) in devices {
            if kind == wanted {
                return Some(function);
            }
            pending[usize::from(function.slot())] = kind;
        }
        None
    }
}

/// The virtio functions of type `device_type` on bus 0. Modern-only device
/// IDs are 0x1040 + type; transitional ones (0x1000..=0x103f) give the type
/// in the subsystem ID.
pub fn find_pci_devices(device_type: u16) -> impl Iterator<Item = crate::pci::Function> {
    Bus0::default().filter_map(move |(function, id)| {
        (self::device_type(id, || function.subsystem_id()) == Some(device_type)).then_some(function)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_transitional_virtio_reads_the_subsystem_id() {
        let unexpected = || panic!("unexpected subsystem read");
        assert_eq!(device_type(0x1041_1af4, unexpected), Some(1));
        assert_eq!(device_type(0x1040_1af4, unexpected), Some(0));
        assert_eq!(device_type(0x1000_1af4, || 19), Some(19));
        assert_eq!(device_type(0x103f_1af4, || 26), Some(26));
        assert_eq!(device_type(0x1000_8086, unexpected), None);
        assert_eq!(device_type(0x0fff_1af4, unexpected), None);
    }

    #[test]
    fn probe_order_does_not_change_bus_order_or_lose_shares() {
        let at = |device| Function {
            device,
            function: 0,
        };
        let mut devices = [
            (26, at(0)),
            (1, at(1)),
            (26, at(2)),
            (3, at(3)),
            (26, at(4)),
        ]
        .into_iter();
        let mut pending = [0; 256];
        assert_eq!(
            Discovery::take_from(&mut pending, &mut devices, 3),
            Some(at(3))
        );
        assert_eq!(devices.len(), 1);
        assert_eq!(
            Discovery::take_from(&mut pending, &mut devices, 1),
            Some(at(1))
        );
        assert_eq!(devices.len(), 1);
        assert_eq!(Discovery::take_from(&mut pending, &mut devices, 19), None);
        for index in [0, 2, 4] {
            assert_eq!(
                Discovery::take_from(&mut pending, &mut devices, 26),
                Some(at(index))
            );
        }
        assert_eq!(Discovery::take_from(&mut pending, &mut devices, 26), None);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The device lacks a required structure (common or notify).
    MissingStructure(&'static str),
    /// A structure is outside its BAR, too short, or not in a memory BAR.
    BadStructure(&'static str),
    /// The platform could not map a structure.
    MapFailed,
    ResetTimedOut,
    /// No `VIRTIO_F_VERSION_1`.
    NotModern,
    /// The device cleared `FEATURES_OK`.
    FeaturesRejected,
    QueueUnavailable(u16),
    /// The queue's notification address is outside the notify structure.
    BadNotifyOffset(u16),
    OutOfMemory,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingStructure(what) => write!(f, "no {what} structure"),
            Self::BadStructure(what) => write!(f, "malformed {what} structure"),
            Self::MapFailed => f.write_str("cannot map device registers"),
            Self::ResetTimedOut => f.write_str("reset timed out"),
            Self::NotModern => f.write_str("VIRTIO_F_VERSION_1 not offered"),
            Self::FeaturesRejected => f.write_str("features rejected"),
            Self::QueueUnavailable(queue) => write!(f, "queue {queue} unavailable"),
            Self::BadNotifyOffset(queue) => write!(f, "queue {queue} notify offset out of range"),
            Self::OutOfMemory => f.write_str("out of DMA memory"),
        }
    }
}
