// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The modern virtio-PCI transport: structures located by vendor-specific
//! capabilities, in memory BARs; interrupts by MSI-X.

use super::Error;
use super::queue::VirtQueue;
use crate::dma::{Hal, Mmio};
use crate::interrupt::MsiMessage;
use crate::pci::{self, Function, MemoryBar};

const CAP_VENDOR_SPECIFIC: u8 = 0x09;

/// `VIRTIO_F_VERSION_1`: the modern interface; always negotiated.
const F_VERSION_1: u64 = 1 << 32;

/// `virtio_pci_cap` fields, from the capability's offset.
mod cap {
    pub const CFG_TYPE: u8 = 3;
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Location {
    bar: u8,
    offset: u32,
    length: u32,
}

impl Location {
    /// Its offset and length in a BAR of `bar_size` bytes, if it fits there,
    /// is at least `min_len` bytes long and its offset `align`-aligned.
    fn within(self, bar_size: u64, min_len: usize, align: u64) -> Option<(u64, usize)> {
        let (offset, length) = (u64::from(self.offset), u64::from(self.length));
        if !offset.is_multiple_of(align) || length < min_len as u64 || offset + length > bar_size {
            return None;
        }
        Some((offset, usize::try_from(length).ok()?))
    }
}

/// The device's capabilities: the first of each structure type, as the
/// specification asks drivers to prefer.
#[derive(Default)]
struct Locations {
    common: Option<Location>,
    notify: Option<(Location, u32)>,
    device: Option<Location>,
}

impl Locations {
    fn read(function: Function) -> Self {
        let mut found = Self::default();
        function.for_each_capability(|offset, id| {
            // Every field read must be inside configuration space.
            if id != CAP_VENDOR_SPECIFIC || offset.checked_add(cap::LEN).is_none() {
                return;
            }
            let location = Location {
                bar: function.read_u8(offset + cap::BAR),
                offset: function.read_u32(offset + cap::OFFSET),
                length: function.read_u32(offset + cap::LENGTH),
            };
            match function.read_u8(offset + cap::CFG_TYPE) {
                cap::COMMON => {
                    found.common.get_or_insert(location);
                }
                cap::NOTIFY => {
                    let multiplier = function.read_u32(offset + cap::NOTIFY_OFF_MULTIPLIER);
                    found.notify.get_or_insert((location, multiplier));
                }
                cap::DEVICE => {
                    found.device.get_or_insert(location);
                }
                _ => {}
            }
        });
        found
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
        let mut bars = [None::<MemoryBar>; 6];
        let mut map = |location: Location, what, min_len: usize, align| -> Result<Mmio, Error> {
            let bad = Error::BadStructure(what);
            let slot = bars.get_mut(usize::from(location.bar)).ok_or(bad)?;
            let bar = match *slot {
                Some(bar) => bar,
                // Safety: the driver does not access the BARs yet.
                None => *slot.insert(unsafe { function.memory_bar(location.bar) }.ok_or(bad)?),
            };
            // Fields are naturally aligned to `align` bytes at most; BARs are
            // aligned to their size, so this aligns the addresses too.
            let (offset, length) = location.within(bar.size, min_len, align).ok_or(bad)?;
            // Safety: within the BAR, so device registers.
            unsafe { hal.map_mmio(bar.address + offset, length) }.ok_or(Error::MapFailed)
        };
        let common = locations.common.ok_or(Error::MissingStructure("common"))?;
        let (notify, notify_off_multiplier) =
            locations.notify.ok_or(Error::MissingStructure("notify"))?;
        let common = map(common, "common", common::LEN, 4)?;
        // 2-byte aligned without `VIRTIO_F_NOTIFICATION_DATA` (never
        // negotiated): notifications are 16-bit writes.
        let notify = map(notify, "notify", 2, 2)?;
        let device = locations
            .device
            .map(|device| map(device, "device", 0, 4))
            .transpose()?;
        // Safety: the driver does not access the BARs yet; the message is the
        // caller's interrupt.
        let interrupts =
            interrupt.is_some_and(|message| unsafe { function.enable_msix(hal, message) });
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

    pub(in crate::virtio) use super::common::{DEVICE_STATUS, LEN as COMMON_LEN};
    pub(in crate::virtio) use super::status::{DRIVER_OK, FAILED};

    /// The notify structure need only be 2-byte aligned (§4.1.4.4); the
    /// others 4-byte.
    #[test]
    fn structures_are_checked_for_alignment_length_and_bounds() {
        let at = |offset, length| Location {
            bar: 0,
            offset,
            length,
        };
        assert_eq!(at(2, 2).within(0x1000, 2, 2), Some((2, 2)));
        assert_eq!(at(2, 2).within(0x1000, 2, 4), None);
        assert_eq!(at(1, 2).within(0x1000, 2, 2), None);
        assert_eq!(at(0, 1).within(0x1000, 2, 2), None, "too short");
        assert_eq!(at(0xffc, 4).within(0x1000, 4, 4), Some((0xffc, 4)));
        assert_eq!(at(0xffc, 8).within(0x1000, 4, 4), None, "past the BAR");
        assert_eq!(
            at(u32::MAX - 3, u32::MAX).within(u64::MAX, 4, 4),
            Some((u64::from(u32::MAX - 3), u32::MAX as usize))
        );
    }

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
