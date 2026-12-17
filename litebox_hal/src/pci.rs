// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! PCI: configuration space through the legacy mechanism #1 ports
//! (`0xCF8`/`0xCFC`), on bus 0, and MSI-X. Firmware (SeaBIOS under QEMU) or
//! the VMM (Cloud Hypervisor) has already assigned BARs.

use crate::dma::Hal;
use crate::interrupt::MsiMessage;
use x86_64::instructions::port::Port;

const CONFIG_ADDRESS: u16 = 0xcf8;
const CONFIG_DATA: u16 = 0xcfc;

const VENDOR_ID: u8 = 0x00;
const DEVICE_ID: u8 = 0x02;
const SUBSYSTEM_ID: u8 = 0x2e;
const COMMAND: u8 = 0x04;
const STATUS: u8 = 0x06;
const HEADER_TYPE: u8 = 0x0e;
const CAPABILITIES_POINTER: u8 = 0x34;
const STATUS_CAPABILITIES: u16 = 1 << 4;
/// Capabilities live past the standard header.
const FIRST_CAPABILITY: u8 = 0x40;
const BAR0: u8 = 0x10;

const CAP_MSIX: u8 = 0x11;
const MSIX_CONTROL_ENABLE: u16 = 1 << 15;
const MSIX_CONTROL_FUNCTION_MASK: u16 = 1 << 14;
const MSIX_ENTRY_SIZE: usize = 16;

/// `COMMAND` bits.
pub const COMMAND_IO_SPACE: u16 = 1 << 0;
pub const COMMAND_MEMORY_SPACE: u16 = 1 << 1;
pub const COMMAND_BUS_MASTER: u16 = 1 << 2;
pub const COMMAND_INTX_DISABLE: u16 = 1 << 10;

/// BARs sized during one function's setup. Only cache physical ranges;
/// each user must still validate its own offset and length.
#[derive(Default)]
pub(crate) struct Bars([Option<MemoryBar>; 6]);

impl Bars {
    pub(crate) fn get(
        &mut self,
        index: u8,
        size: impl FnOnce() -> Option<MemoryBar>,
    ) -> Option<MemoryBar> {
        let slot = self.0.get_mut(usize::from(index))?;
        if slot.is_none() {
            *slot = size();
        }
        *slot
    }
}

/// First complete MSI-X capability in a function's configuration space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Msix {
    offset: u8,
    control: u16,
}

/// One aligned read gives the ID, link, and two capability-specific bytes.
fn walk_capabilities(
    first: u8,
    mut read: impl FnMut(u8) -> u32,
    mut visit: impl FnMut(u8, u8, [u8; 2]),
) -> Option<Msix> {
    let mut offset = first & 0xfc;
    let mut seen = 0u64;
    let mut msix = None;
    while offset >= FIRST_CAPABILITY {
        let bit = 1u64 << (offset / 4);
        if seen & bit != 0 {
            break;
        }
        seen |= bit;
        let [id, next, lo, hi] = read(offset).to_le_bytes();
        if id == CAP_MSIX && offset <= 0xf4 {
            msix.get_or_insert(Msix {
                offset,
                control: u16::from_le_bytes([lo, hi]),
            });
        }
        visit(offset, id, [lo, hi]);
        offset = next & 0xfc;
    }
    msix
}

/// A function on bus 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    pub device: u8,
    pub function: u8,
}

impl core::fmt::Display for Function {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "00:{:02x}.{}", self.device, self.function)
    }
}

impl Function {
    fn select(self, offset: u8) {
        let address = 0x8000_0000
            | (u32::from(self.device & 0x1f) << 11)
            | (u32::from(self.function & 0x7) << 8)
            | u32::from(offset & 0xfc);
        // Safety: selects a configuration register; no memory side effects.
        // Nothing else in the kernel accesses PCI configuration space, and
        // callers run with interrupts disabled, so the address/data pair is
        // not interleaved.
        unsafe { Port::<u32>::new(CONFIG_ADDRESS).write(address) };
    }

    pub fn read_u32(self, offset: u8) -> u32 {
        self.select(offset);
        // Safety: see `select`.
        unsafe { Port::<u32>::new(CONFIG_DATA).read() }
    }

    pub fn read_u16(self, offset: u8) -> u16 {
        self.select(offset);
        // Safety: see `select`.
        unsafe { Port::<u16>::new(CONFIG_DATA + u16::from(offset & 2)).read() }
    }

    pub fn read_u8(self, offset: u8) -> u8 {
        self.select(offset);
        // Safety: see `select`.
        unsafe { Port::<u8>::new(CONFIG_DATA + u16::from(offset & 3)).read() }
    }

    /// # Safety
    ///
    /// The write must not move a BAR or enable DMA into memory the caller
    /// does not own.
    pub unsafe fn write_u32(self, offset: u8, value: u32) {
        self.select(offset);
        // Safety: forwarded to the caller.
        unsafe { Port::<u32>::new(CONFIG_DATA).write(value) };
    }

    pub fn vendor_id(self) -> u16 {
        self.read_u16(VENDOR_ID)
    }

    pub fn device_id(self) -> u16 {
        self.read_u16(DEVICE_ID)
    }

    pub fn subsystem_id(self) -> u16 {
        self.read_u16(SUBSYSTEM_ID)
    }

    pub fn command(self) -> u16 {
        self.read_u16(COMMAND)
    }

    /// A 16-bit write, leaving the neighboring register (e.g., `STATUS`,
    /// write-1-to-clear) alone.
    ///
    /// # Safety
    ///
    /// As for [`Self::write_u32`].
    pub unsafe fn write_u16(self, offset: u8, value: u16) {
        self.select(offset);
        // Safety: forwarded to the caller.
        unsafe { Port::<u16>::new(CONFIG_DATA + u16::from(offset & 2)).write(value) };
    }

    /// # Safety
    ///
    /// Enabling bus mastering lets the device DMA wherever the driver points
    /// it.
    pub unsafe fn set_command(self, command: u16) {
        // Safety: forwarded to the caller.
        unsafe { self.write_u16(COMMAND, command) };
    }

    /// Memory BAR `index` (with its upper half, if 64-bit), sized; `None` if
    /// it is not a memory BAR or is unassigned. Sizing briefly disables the
    /// function's decoding.
    ///
    /// # Safety
    ///
    /// Nothing may access the function's BARs meanwhile.
    pub unsafe fn memory_bar(self, index: u8) -> Option<MemoryBar> {
        if index >= 6 {
            return None;
        }
        let offset = BAR0 + 4 * index;
        let low = self.read_u32(offset);
        let wide = (low >> 1) & 3 == 2;
        if low & 1 != 0 || (wide && index == 5) {
            return None;
        }
        let high = if wide { self.read_u32(offset + 4) } else { 0 };
        let command = self.command();
        // Safety: decoding is off while the BAR reads back its size mask, and
        // both halves are restored before it is turned back on.
        let (low_mask, high_mask) = unsafe {
            self.set_command(command & !(COMMAND_IO_SPACE | COMMAND_MEMORY_SPACE));
            self.write_u32(offset, u32::MAX);
            let low_mask = self.read_u32(offset);
            self.write_u32(offset, low);
            let high_mask = if wide {
                self.write_u32(offset + 4, u32::MAX);
                let mask = self.read_u32(offset + 4);
                self.write_u32(offset + 4, high);
                mask
            } else {
                u32::MAX
            };
            self.set_command(command);
            (low_mask, high_mask)
        };
        let mask = (u64::from(high_mask) << 32) | u64::from(low_mask & !0xf);
        let size = (!mask).wrapping_add(1);
        let address = (u64::from(high) << 32) | u64::from(low & !0xf);
        (size != 0 && address != 0 && address.checked_add(size).is_some())
            .then_some(MemoryBar { address, size })
    }

    /// Calls `f` with the offset and ID of each capability. The list comes
    /// from the device: a malformed or cyclic one ends the walk.
    pub fn for_each_capability(self, mut f: impl FnMut(u8, u8)) {
        self.capabilities(|offset, id, _| f(offset, id));
    }

    pub(crate) fn capabilities(self, visit: impl FnMut(u8, u8, [u8; 2])) -> Option<Msix> {
        if self.read_u16(STATUS) & STATUS_CAPABILITIES == 0 {
            return None;
        }
        walk_capabilities(
            self.read_u8(CAPABILITIES_POINTER),
            |offset| self.read_u32(offset),
            visit,
        )
    }

    /// Routes every MSI-X vector of the function to `message` and enables
    /// MSI-X (which disables INTx); `false` if it has no usable MSI-X.
    ///
    /// # Safety
    ///
    /// Nothing may access the function's BARs meanwhile, and `message` must
    /// raise an interrupt the kernel handles.
    pub unsafe fn enable_msix(self, hal: &dyn Hal, message: MsiMessage) -> bool {
        let Some(msix) = self.capabilities(|_, _, _| {}) else {
            return false;
        };
        // Safety: capability of this function, with the caller's guarantees.
        unsafe { self.enable_msix_at(hal, message, msix, &mut Bars::default()) }
    }

    /// # Safety
    /// As for `enable_msix`, using only this function's just-discovered
    /// capability and BARs, indexed by BAR number.
    pub(crate) unsafe fn enable_msix_at(
        self,
        hal: &dyn Hal,
        message: MsiMessage,
        msix: Msix,
        bars: &mut Bars,
    ) -> bool {
        let Msix {
            offset: cap,
            control,
        } = msix;
        let entries = usize::from(control & 0x7ff) + 1;
        let table = self.read_u32(cap + 4);
        let index = table.to_le_bytes()[0] & 7;
        // Safety: the caller does not access the BARs meanwhile.
        let Some(bar) = bars.get(index, || unsafe { self.memory_bar(index) }) else {
            return false;
        };
        let (offset, len) = (u64::from(table & !7), (entries * MSIX_ENTRY_SIZE) as u64);
        if offset + len > bar.size {
            return false;
        }
        // Safety: the table is within the BAR, so device registers.
        let Some(table) =
            (unsafe { hal.map_mmio(bar.address + offset, entries * MSIX_ENTRY_SIZE) })
        else {
            return false;
        };
        // Safety: decodes the BAR firmware assigned, so the table writes
        // below reach the device.
        unsafe { self.set_command(self.command() | COMMAND_MEMORY_SPACE) };
        #[expect(clippy::cast_possible_truncation, reason = "split into words")]
        for entry in (0..entries).map(|entry| entry * MSIX_ENTRY_SIZE) {
            table.write_u32(entry, message.address as u32);
            table.write_u32(entry + 4, (message.address >> 32) as u32);
            table.write_u32(entry + 8, message.data);
            table.write_u32(entry + 12, 0); // unmasked
        }
        // Safety: the vectors raise the caller's interrupt.
        unsafe {
            self.write_u16(
                cap + 2,
                (control | MSIX_CONTROL_ENABLE) & !MSIX_CONTROL_FUNCTION_MASK,
            );
        }
        true
    }
}

/// A memory BAR's physical range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryBar {
    pub address: u64,
    pub size: u64,
}

/// The functions present on bus 0, in order.
pub fn functions() -> impl Iterator<Item = Function> {
    Bus0::default().map(|(function, _)| function)
}

/// Resumable bus walk. Keep the combined vendor/device word so identifying
/// a present function doesn't need another pair of config port accesses.
#[derive(Default)]
pub(crate) struct Bus0 {
    next: u16,
}

impl Function {
    pub(crate) fn slot(self) -> u8 {
        (self.device << 3) | self.function
    }

    pub(crate) fn from_slot(slot: u8) -> Self {
        Self {
            device: slot >> 3,
            function: slot & 7,
        }
    }
}

impl Bus0 {
    fn next_with(&mut self, mut read: impl FnMut(Function, u8) -> u32) -> Option<(Function, u32)> {
        while let Ok(slot) = u8::try_from(self.next) {
            let address = Function::from_slot(slot);
            let id = read(address, VENDOR_ID);
            let present = id & 0xffff != 0xffff;
            // Only function zero determines whether to visit siblings.
            self.next +=
                if address.function == 0 && (!present || read(address, HEADER_TYPE) & 0x80 == 0) {
                    8
                } else {
                    1
                };
            if present {
                return Some((address, id));
            }
        }
        None
    }
}

impl Iterator for Bus0 {
    type Item = (Function, u32);

    fn next(&mut self) -> Option<Self::Item> {
        self.next_with(|address, offset| match offset {
            HEADER_TYPE => u32::from(address.read_u8(offset)),
            _ => address.read_u32(offset),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_bar_is_sized_once_and_other_indices_are_independent() {
        let mut bars = Bars::default();
        let common = MemoryBar {
            address: 0x1000,
            size: 0x1000,
        };
        let separate = MemoryBar {
            address: 0x4000,
            size: 0x2000,
        };
        assert_eq!(bars.get(2, || Some(common)), Some(common));
        assert_eq!(bars.get(2, || unreachable!()), Some(common));
        assert_eq!(bars.get(4, || Some(separate)), Some(separate));
        assert_eq!(bars.get(0, || None), None);
        assert_eq!(bars.get(6, || unreachable!()), None);
        assert_eq!(bars.get(7, || unreachable!()), None);
    }

    #[test]
    fn capability_headers_are_read_once_and_first_complete_msix_wins() {
        let mut visits = 0;
        let msix = walk_capabilities(
            0xff,
            |offset| {
                u32::from_le_bytes(match offset {
                    0xfc => [CAP_MSIX, 0x43, 0, 0], // truncated
                    0x40 => [9, 0xf4, 16, 4],
                    0xf4 => [CAP_MSIX, 0x60, 0x23, 0x81],
                    0x60 => [CAP_MSIX, 0x40, 0, 0], // cycle
                    _ => panic!("unexpected capability"),
                })
            },
            |offset, id, fields| {
                visits += 1;
                if offset == 0x40 {
                    assert_eq!((id, fields), (9, [16, 4]));
                }
            },
        );
        assert_eq!(visits, 4);
        assert_eq!(
            msix,
            Some(Msix {
                offset: 0xf4,
                control: 0x8123
            })
        );
        assert_eq!(
            walk_capabilities(0x3f, |_| unreachable!(), |_, _, _| unreachable!()),
            None
        );
    }

    #[test]
    fn bus_walk_reads_each_id_once_including_sparse_multifunction_slots() {
        let mut bus = Bus0::default();
        let mut ids = [[0u8; 8]; 32];
        let mut headers = 0;
        let mut read = |address: Function, offset| {
            if offset == HEADER_TYPE {
                headers += 1;
                return if address.device == 3 { 0x80 } else { 0 };
            }
            ids[usize::from(address.device)][usize::from(address.function)] += 1;
            match (address.device, address.function) {
                (3 | 31, 0) | (3, 7) => 0x1041_1af4,
                _ => u32::MAX,
            }
        };
        for (device, function) in [(3, 0), (3, 7), (31, 0)] {
            assert_eq!(
                bus.next_with(&mut read),
                Some((Function { device, function }, 0x1041_1af4))
            );
        }
        assert_eq!(bus.next_with(&mut read), None);
        assert_eq!(bus.next_with(&mut read), None);
        assert_eq!(headers, 2);
        for (device, reads) in ids.iter().enumerate() {
            assert_eq!(
                *reads,
                if device == 3 {
                    [1; 8]
                } else {
                    [1, 0, 0, 0, 0, 0, 0, 0]
                }
            );
        }
    }
}
