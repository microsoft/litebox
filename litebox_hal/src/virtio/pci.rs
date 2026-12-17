// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The modern virtio-PCI transport: structures located by vendor-specific
//! capabilities, in memory BARs; interrupts by MSI-X.

use super::Error;
use super::queue::VirtQueue;
use crate::dma::{Hal, Mmio};
use crate::interrupt::MsiMessage;
use crate::pci::{self, Function};

const CAP_VENDOR_SPECIFIC: u8 = 0x09;

/// `VIRTIO_F_VERSION_1`: the modern interface; always negotiated.
const F_VERSION_1: u64 = 1 << 32;

/// `virtio_pci_cap` fields, from the capability's offset.
mod cap {
    pub const BAR: u8 = 4;
    pub const OFFSET: u8 = 8;
    pub const LENGTH: u8 = 12;
    /// `virtio_pci_notify_cap` only.
    pub const NOTIFY_OFF_MULTIPLIER: u8 = 16;
    /// Of a `virtio_pci_notify_cap`, the longest one read.
    pub const LEN: u8 = 20;

    pub const COMMON: u8 = 1;
    pub const NOTIFY: u8 = 2;
    pub const DEVICE: u8 = 4;
}

/// `virtio_pci_common_cfg` fields.
mod common {
    pub const DEVICE_FEATURE_SELECT: usize = 0x00;
    pub const DEVICE_FEATURE: usize = 0x04;
    pub const DRIVER_FEATURE_SELECT: usize = 0x08;
    pub const DRIVER_FEATURE: usize = 0x0c;
    pub const DEVICE_STATUS: usize = 0x14;
    pub const CONFIG_GENERATION: usize = 0x15;
    pub const QUEUE_SELECT: usize = 0x16;
    pub const QUEUE_SIZE: usize = 0x18;
    pub const QUEUE_MSIX_VECTOR: usize = 0x1a;
    pub const QUEUE_ENABLE: usize = 0x1c;
    pub const QUEUE_NOTIFY_OFF: usize = 0x1e;
    pub const QUEUE_DESC: usize = 0x20;
    pub const QUEUE_DRIVER: usize = 0x28;
    pub const QUEUE_DEVICE: usize = 0x30;
    pub const LEN: usize = 0x38;
}

mod status {
    pub const ACKNOWLEDGE: u8 = 1;
    pub const DRIVER: u8 = 2;
    pub const DRIVER_OK: u8 = 4;
    pub const FEATURES_OK: u8 = 8;
    pub const FAILED: u8 = 0x80;
}

const RESET_POLL_LIMIT: u32 = 1_000_000;

/// A structure's location, from its capability.
#[derive(Clone, Copy)]
struct Location {
    bar: u8,
    offset: u32,
    length: u32,
}

/// The device's capabilities: the first of each structure type, as the
/// specification asks drivers to prefer.
#[derive(Default)]
struct Locations {
    common: Option<Location>,
    notify: Option<(Location, u32)>,
    device: Option<Location>,
    msix: Option<pci::Msix>,
}

impl Locations {
    fn read(function: Function) -> Self {
        let mut found = Self::default();
        found.msix = function.capabilities(|offset, id, [_, cfg_type]| {
            if id == CAP_VENDOR_SPECIFIC {
                found.record(offset, cfg_type, |at| function.read_u32(at));
            }
        });
        found
    }

    fn record(&mut self, offset: u8, cfg_type: u8, read: impl Fn(u8) -> u32) {
        // Every field read must be inside configuration space. Only read
        // bodies of structures we use, and only the first of each kind.
        if offset.checked_add(cap::LEN).is_none() {
            return;
        }
        let location = || Location {
            bar: read(offset + cap::BAR).to_le_bytes()[0],
            offset: read(offset + cap::OFFSET),
            length: read(offset + cap::LENGTH),
        };
        match cfg_type {
            cap::COMMON if self.common.is_none() => self.common = Some(location()),
            cap::NOTIFY if self.notify.is_none() => {
                self.notify = Some((location(), read(offset + cap::NOTIFY_OFF_MULTIPLIER)));
            }
            cap::DEVICE if self.device.is_none() => self.device = Some(location()),
            _ => {}
        }
    }
}

/// A virtio PCI function's mapped structures.
pub struct PciTransport {
    function: Function,
    common: Mmio,
    notify: Mmio,
    notify_off_multiplier: u32,
    device: Option<Mmio>,
    /// Whether the device interrupts (by MSI-X); else it is polled.
    interrupts: bool,
}

impl PciTransport {
    /// Maps `function`'s structures, enables its memory decoding and bus
    /// mastering, and sends its interrupts as `interrupt` if it has MSI-X.
    ///
    /// # Errors
    ///
    /// A missing or malformed structure, or one that cannot be mapped.
    pub fn new(
        hal: &dyn Hal,
        function: Function,
        interrupt: Option<MsiMessage>,
    ) -> Result<Self, Error> {
        let locations = Locations::read(function);
        let mut bars = pci::Bars::default();
        let mut map = |location: Location, what, min_len: usize| -> Result<Mmio, Error> {
            let bad = Error::BadStructure(what);
            // Safety: the driver does not access the BARs yet.
            let bar = bars
                .get(location.bar, || unsafe {
                    function.memory_bar(location.bar)
                })
                .ok_or(bad)?;
            let (offset, length) = (u64::from(location.offset), u64::from(location.length));
            // Fields are up to 4 bytes, naturally aligned; BARs are aligned
            // to their size, so this aligns the addresses too.
            if !offset.is_multiple_of(4) || length < min_len as u64 || offset + length > bar.size {
                return Err(bad);
            }
            let length = usize::try_from(length).map_err(|_| bad)?;
            // Safety: within the BAR, so device registers.
            unsafe { hal.map_mmio(bar.address + offset, length) }.ok_or(Error::MapFailed)
        };
        let common = locations.common.ok_or(Error::MissingStructure("common"))?;
        let (notify, notify_off_multiplier) =
            locations.notify.ok_or(Error::MissingStructure("notify"))?;
        let common = map(common, "common", common::LEN)?;
        let notify = map(notify, "notify", 2)?;
        let device = locations
            .device
            .map(|device| map(device, "device", 0))
            .transpose()?;
        // Safety: the driver does not access the BARs yet; the message is the
        // caller's interrupt. Both the capability and BARs are from this function.
        let interrupts = interrupt
            .zip(locations.msix)
            .is_some_and(|(message, msix)| unsafe {
                function.enable_msix_at(hal, message, msix, &mut bars)
            });
        let command = (function.command() | pci::COMMAND_MEMORY_SPACE | pci::COMMAND_BUS_MASTER)
            | pci::COMMAND_INTX_DISABLE;
        // Safety: decodes the BARs firmware assigned; DMA only goes where the
        // driver points the queues.
        unsafe { function.set_command(command) };
        Ok(Self {
            function,
            common,
            notify,
            notify_off_multiplier,
            device,
            interrupts,
        })
    }

    pub fn function(&self) -> Function {
        self.function
    }

    /// Whether the device interrupts (by MSI-X); else it must be polled.
    pub fn interrupts(&self) -> bool {
        self.interrupts
    }

    /// The device-specific configuration, if any.
    pub fn device_config(&self) -> Option<Mmio> {
        self.device
    }

    /// The device configuration's generation: a field read while it changed
    /// may be torn.
    pub fn config_generation(&self) -> u8 {
        self.common.read_u8(common::CONFIG_GENERATION)
    }

    fn status(&self) -> u8 {
        self.common.read_u8(common::DEVICE_STATUS)
    }

    fn set_status(&self, status: u8) {
        self.common.write_u8(common::DEVICE_STATUS, status);
    }

    fn add_status(&self, bits: u8) {
        self.set_status(self.status() | bits);
    }

    /// Marks the device `FAILED`, e.g., after a failed initialization.
    pub fn fail(&self) {
        self.add_status(status::FAILED);
    }

    /// Resets the device: once this succeeds, it no longer accesses its
    /// queues or buffers.
    ///
    /// # Errors
    ///
    /// The device did not reset.
    pub fn reset(&self) -> Result<(), Error> {
        self.set_status(0);
        if (0..RESET_POLL_LIMIT).any(|_| self.status() == 0) {
            Ok(())
        } else {
            Err(Error::ResetTimedOut)
        }
    }

    /// Resets the device and negotiates `wanted` features (plus
    /// `VIRTIO_F_VERSION_1`) as far as it offers them; returns those. Set up
    /// queues next, then [`Self::start`].
    ///
    /// # Errors
    ///
    /// The device did not reset, is not modern, or rejected the features. It
    /// is left `FAILED`, except after a reset timeout.
    pub fn init(&self, wanted: u64) -> Result<u64, Error> {
        self.reset()?;
        self.add_status(status::ACKNOWLEDGE);
        self.add_status(status::DRIVER);
        let offered = (0..2u32).fold(0, |features, word| {
            self.common.write_u32(common::DEVICE_FEATURE_SELECT, word);
            features | u64::from(self.common.read_u32(common::DEVICE_FEATURE)) << (32 * word)
        });
        if offered & F_VERSION_1 == 0 {
            self.fail();
            return Err(Error::NotModern);
        }
        let accepted = offered & (wanted | F_VERSION_1);
        for word in 0..2u32 {
            self.common.write_u32(common::DRIVER_FEATURE_SELECT, word);
            #[expect(clippy::cast_possible_truncation, reason = "one 32-bit word")]
            self.common
                .write_u32(common::DRIVER_FEATURE, (accepted >> (32 * word)) as u32);
        }
        self.add_status(status::FEATURES_OK);
        if self.status() & status::FEATURES_OK == 0 {
            self.fail();
            return Err(Error::FeaturesRejected);
        }
        Ok(accepted)
    }

    /// Sets up and enables queue `index`, with at most `max_size` entries,
    /// interrupting on MSI-X vector 0 if the device interrupts.
    ///
    /// # Errors
    ///
    /// The device lacks the queue, its notification address or vector is
    /// unusable, or memory ran out.
    pub fn setup_queue(
        &self,
        hal: &'static dyn Hal,
        index: u16,
        max_size: u16,
    ) -> Result<VirtQueue, Error> {
        self.common.write_u16(common::QUEUE_SELECT, index);
        let device_max = self.common.read_u16(common::QUEUE_SIZE);
        // Split queues of a power-of-two size work with every device.
        let size = device_max.min(max_size);
        if size == 0 {
            return Err(Error::QueueUnavailable(index));
        }
        let size = 1 << size.ilog2();
        let notify_offset = usize::from(self.common.read_u16(common::QUEUE_NOTIFY_OFF))
            .checked_mul(usize::try_from(self.notify_off_multiplier).unwrap_or(usize::MAX))
            .filter(|&offset| offset.is_multiple_of(2) && offset + 2 <= self.notify.len())
            .ok_or(Error::BadNotifyOffset(index))?;
        if self.interrupts {
            self.common.write_u16(common::QUEUE_MSIX_VECTOR, 0);
            // The device answers `NO_VECTOR` (0xffff) if it cannot.
            if self.common.read_u16(common::QUEUE_MSIX_VECTOR) != 0 {
                return Err(Error::QueueUnavailable(index));
            }
        }
        let queue = VirtQueue::new(hal, index, size, notify_offset)?;
        let [desc, driver, device] = queue.addresses();
        self.common.write_u16(common::QUEUE_SIZE, size);
        for (field, address) in [
            (common::QUEUE_DESC, desc),
            (common::QUEUE_DRIVER, driver),
            (common::QUEUE_DEVICE, device),
        ] {
            #[expect(clippy::cast_possible_truncation, reason = "split into words")]
            {
                self.common.write_u32(field, address as u32);
                self.common.write_u32(field + 4, (address >> 32) as u32);
            }
        }
        self.common.write_u16(common::QUEUE_ENABLE, 1);
        Ok(queue)
    }

    /// Lets the device use its queues.
    pub fn start(&self) {
        self.add_status(status::DRIVER_OK);
    }

    /// Tells the device that `queue` has new available buffers.
    pub fn notify(&self, queue: &VirtQueue) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        self.notify.write_u16(queue.notify_offset(), queue.index());
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    #[test]
    fn only_selected_capability_bodies_are_read() {
        let mut locations = super::Locations::default();
        let skip = |_| panic!("unused capability body");
        locations.record(0x40, 3, skip);
        locations.record(0xfc, super::cap::NOTIFY, skip);
        locations.record(0x60, super::cap::NOTIFY, |at| match at {
            0x64 => 0x1234_0002,
            0x68 => 512,
            0x6c => 128,
            0x70 => 4,
            _ => unreachable!(),
        });
        locations.record(0x80, super::cap::NOTIFY, skip);
        let (notify, multiplier) = locations.notify.unwrap();
        assert_eq!(
            (notify.bar, notify.offset, notify.length, multiplier),
            (2, 512, 128, 4)
        );
    }

    pub(in crate::virtio) use super::common::{DEVICE_STATUS, LEN as COMMON_LEN};
    pub(in crate::virtio) use super::status::{DRIVER_OK, FAILED};

    impl PciTransport {
        /// A transport on registers in plain memory, which the test plays
        /// the device in: `common` ([`COMMON_LEN`] bytes) is set to offer
        /// `VIRTIO_F_VERSION_1` (and bit 0 of each feature word) and queues
        /// of 16 entries, all notified at the start of `notify`; `device` is
        /// the device configuration.
        pub(in crate::virtio) fn fake(common: Mmio, notify: Mmio, device: Mmio) -> Self {
            // Bit 0 of each feature word: of word 1, `VIRTIO_F_VERSION_1`.
            common.write_u32(common::DEVICE_FEATURE, 1);
            common.write_u16(common::QUEUE_SIZE, 16);
            Self {
                function: Function {
                    device: 0,
                    function: 0,
                },
                common,
                notify,
                notify_off_multiplier: 0,
                device: Some(device),
                interrupts: false,
            }
        }
    }
}
