// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Split virtqueues. A request is a chain of buffers (device-readable, then
//! device-writable), identified by its head descriptor until the device
//! returns it. The driver keeps its own record of chains and the free list,
//! so a device that writes nonsense into the used ring cannot corrupt them.

use super::Error;
use crate::dma::{DmaRegion, Hal};
use alloc::vec;
use alloc::vec::Vec;
use core::sync::atomic::{Ordering, fence};

const DESC_F_NEXT: u16 = 1;
const DESC_F_WRITE: u16 = 2;
const DESC_SIZE: usize = 16;
/// `VIRTQ_AVAIL_F_NO_INTERRUPT`, in the available ring's flags.
const AVAIL_F_NO_INTERRUPT: u16 = 1;
pub(super) const F_RING_EVENT_IDX: u64 = 1 << 29;

/// One buffer of a chain, in DMA memory.
#[derive(Clone, Copy, Debug)]
pub struct Buffer {
    pub pa: u64,
    pub len: u32,
    /// The device writes it (else reads it). Device-writable buffers follow
    /// all device-readable ones in a chain.
    pub device_writes: bool,
}

pub struct VirtQueue {
    index: u16,
    size: u16,
    notify_offset: usize,
    /// Descriptors, then the available ring; the used ring at `used`.
    ring: DmaRegion,
    avail: usize,
    used: usize,
    /// Private copies of each descriptor's `next`, threading the free list
    /// and in-flight chains.
    next: Vec<u16>,
    /// By head: the length of an in-flight chain, else zero.
    in_flight: Vec<u16>,
    free_head: u16,
    num_free: u16,
    next_avail: u16,
    last_used: u16,
    /// Whether the available ring asks the device to interrupt (see
    /// [`Self::set_interrupts`]).
    interrupts: bool,
    event_index: bool,
}

// Safety: the queue exclusively owns its ring.
unsafe impl Send for VirtQueue {}

impl VirtQueue {
    /// `size` must be a power of two; see `PciTransport::setup_queue`.
    pub(super) fn new(
        hal: &'static dyn Hal,
        index: u16,
        size: u16,
        notify_offset: usize,
    ) -> Result<Self, Error> {
        assert!(size.is_power_of_two());
        let n = usize::from(size);
        // Alignments: descriptors 16, available ring 2, used ring 4.
        let avail = DESC_SIZE * n;
        let used = (avail + 6 + 2 * n).next_multiple_of(4);
        let ring = DmaRegion::new(hal, used + 6 + 8 * n).ok_or(Error::OutOfMemory)?;
        Ok(Self {
            index,
            size,
            notify_offset,
            ring,
            avail,
            used,
            next: (1..=size).collect(),
            in_flight: vec![0; n],
            free_head: 0,
            num_free: size,
            next_avail: 0,
            last_used: 0,
            interrupts: true,
            event_index: false,
        })
    }

    pub fn index(&self) -> u16 {
        self.index
    }

    pub fn size(&self) -> u16 {
        self.size
    }

    pub(super) fn notify_offset(&self) -> usize {
        self.notify_offset
    }

    /// The descriptor table's, available ring's, and used ring's addresses.
    pub(super) fn addresses(&self) -> [u64; 3] {
        let pa = self.ring.pa();
        [pa, pa + self.avail as u64, pa + self.used as u64]
    }

    /// Asks the device to interrupt as it returns chains: whether it returned
    /// some meanwhile, which it may not interrupt for.
    #[must_use]
    pub fn enable_interrupts(&mut self) -> bool {
        self.set_interrupts(true);
        // Pairs with the device's barrier before it reads the flags or
        // `used_event`.
        fence(Ordering::SeqCst);
        self.has_used()
    }

    /// Asks the device not to interrupt as it returns chains.
    pub fn disable_interrupts(&mut self) {
        self.set_interrupts(false);
    }

    pub(super) fn use_event_index(&mut self) {
        self.write(self.avail, 0_u16);
        self.event_index = true;
        self.set_interrupts(self.interrupts);
    }

    fn set_interrupts(&mut self, enabled: bool) {
        if self.event_index {
            debug_assert_eq!(
                self.read::<u16>(self.avail),
                0,
                "with an event index, the available ring's flags stay 0"
            );
            self.interrupts = enabled;
            // Off is two behind: the device may still check the chain it last
            // returned against `used_event`.
            let event = if enabled {
                self.last_used
            } else {
                self.last_used.wrapping_sub(2)
            };
            self.write(self.used_event(), event);
            return;
        }
        if self.interrupts != enabled {
            self.interrupts = enabled;
            let flags = if enabled { 0 } else { AVAIL_F_NO_INTERRUPT };
            self.write(self.avail, flags);
        }
    }

    fn used_event(&self) -> usize {
        self.avail + 4 + 2 * usize::from(self.size)
    }

    fn write<T>(&self, offset: usize, value: T) {
        // Safety: in bounds (checked by `ptr`) and naturally aligned (the
        // layout keeps every field so); the driver's part of the ring.
        unsafe {
            self.ring
                .ptr(offset, size_of::<T>())
                .cast::<T>()
                .write_volatile(value);
        }
    }

    fn read<T>(&self, offset: usize) -> T {
        // Safety: as for `write`; the device's part is read volatile.
        unsafe {
            self.ring
                .ptr(offset, size_of::<T>())
                .cast::<T>()
                .read_volatile()
        }
    }

    /// Makes `chain` available to the device; returns its head, or `None` if
    /// it is empty or there are not enough free descriptors. The device
    /// learns of it at the next [`super::pci::PciTransport::notify`].
    ///
    /// Its device-writable buffers must follow all device-readable ones, none
    /// may be empty (whether an empty buffer counts in that order is
    /// ambiguous, so devices differ), and together they must be at most
    /// 4 GiB long (§2.7.4, §2.7.5).
    ///
    /// # Safety
    ///
    /// The buffers must stay valid DMA memory, accessed only as the device
    /// permits, until the device returns the chain ([`Self::pop_used`]).
    pub unsafe fn add(&mut self, chain: &[Buffer]) -> Option<u16> {
        debug_assert!(
            chain.is_sorted_by_key(|buffer| buffer.device_writes),
            "device-readable buffers after device-writable ones"
        );
        debug_assert!(chain.iter().all(|buffer| buffer.len != 0), "empty buffers");
        debug_assert!(
            chain
                .iter()
                .map(|buffer| u64::from(buffer.len))
                .sum::<u64>()
                <= 1 << 32,
            "a chain longer than 4 GiB"
        );
        let len = u16::try_from(chain.len()).ok()?;
        if len == 0 || len > self.num_free {
            return None;
        }
        let head = self.free_head;
        let mut id = head;
        for (i, buffer) in chain.iter().enumerate() {
            let desc = usize::from(id) * DESC_SIZE;
            let next = self.next[usize::from(id)];
            let mut flags = if buffer.device_writes {
                DESC_F_WRITE
            } else {
                0
            };
            if i + 1 < chain.len() {
                flags |= DESC_F_NEXT;
            }
            self.write(desc, buffer.pa);
            self.write(desc + 8, buffer.len);
            self.write(desc + 12, flags);
            self.write(desc + 14, next);
            if i + 1 < chain.len() {
                id = next;
            }
        }
        self.free_head = self.next[usize::from(id)];
        self.num_free -= len;
        self.in_flight[usize::from(head)] = len;
        let slot = self.avail + 4 + 2 * usize::from(self.next_avail % self.size);
        self.write(slot, head);
        // The device must see the descriptors and slot before the index.
        fence(Ordering::SeqCst);
        self.next_avail = self.next_avail.wrapping_add(1);
        self.write(self.avail + 2, self.next_avail);
        Some(head)
    }

    /// The next chain the device returned: its head, and how many bytes the
    /// device says it wrote (untrusted; clamp before use). Entries for
    /// chains that are not in flight are skipped, at most a queue's worth
    /// per call, as a device can write them as fast as they are read: `None`
    /// past that budget does not mean the ring is empty, and the next call
    /// goes on.
    pub fn pop_used(&mut self) -> Option<(u16, u32)> {
        let mut armed = self.last_used;
        for _ in 0..=self.size {
            let used_idx: u16 = self.read(self.used + 2);
            if used_idx == self.last_used {
                // An event index armed at a skipped entry would let the next
                // chain returned pass without an interrupt.
                if self.event_index && self.interrupts && armed != self.last_used {
                    armed = self.last_used;
                    self.set_interrupts(true);
                    fence(Ordering::SeqCst);
                    continue;
                }
                return None;
            }
            fence(Ordering::Acquire);
            let elem = self.used + 4 + 8 * usize::from(self.last_used % self.size);
            let (id, len): (u32, u32) = (self.read(elem), self.read(elem + 4));
            self.last_used = self.last_used.wrapping_add(1);
            let Some(head) = u16::try_from(id).ok().filter(|&id| id < self.size) else {
                continue;
            };
            let chain_len = core::mem::take(&mut self.in_flight[usize::from(head)]);
            if chain_len == 0 {
                continue;
            }
            let mut tail = head;
            for _ in 1..chain_len {
                tail = self.next[usize::from(tail)];
            }
            self.next[usize::from(tail)] = self.free_head;
            self.free_head = head;
            self.num_free += chain_len;
            return Some((head, len));
        }
        None
    }

    /// Whether the device returned entries [`Self::pop_used`] has yet to
    /// take (or skip).
    pub fn has_used(&self) -> bool {
        let used_idx: u16 = self.read(self.used + 2);
        used_idx != self.last_used
    }
}

/// Host tests' stand-ins for the kernel and a device.
#[cfg(test)]
pub(crate) mod testing {
    use super::{AVAIL_F_NO_INTERRUPT, Buffer, DESC_F_NEXT, DESC_F_WRITE, DESC_SIZE, VirtQueue};
    use crate::dma::{Hal, Mmio};
    use crate::virtio::pci::PciTransport;
    use crate::virtio::pci::tests::{COMMON_LEN, DEVICE_STATUS};
    use alloc::boxed::Box;
    use core::ptr::NonNull;

    /// Heap memory, with physical = virtual addresses.
    pub(in crate::virtio) struct HeapHal;

    fn layout(pages: usize) -> core::alloc::Layout {
        core::alloc::Layout::from_size_align(pages * crate::dma::PAGE_SIZE, 4096).unwrap()
    }

    // Safety: heap memory is contiguous and exclusively owned.
    unsafe impl Hal for HeapHal {
        fn dma_alloc(&self, pages: usize) -> Option<(core::ptr::NonNull<u8>, u64)> {
            // Safety: non-zero size.
            let va = core::ptr::NonNull::new(unsafe { alloc::alloc::alloc(layout(pages)) })?;
            Some((va, va.as_ptr() as u64))
        }

        unsafe fn dma_dealloc(&self, va: core::ptr::NonNull<u8>, pages: usize) {
            // Safety: from `dma_alloc` with the same layout.
            unsafe { alloc::alloc::dealloc(va.as_ptr(), layout(pages)) };
        }

        unsafe fn map_mmio(&self, _pa: u64, _len: usize) -> Option<Mmio> {
            None
        }
    }

    /// The common configuration's words, then the notify region's and the
    /// device configuration's ([`DEVICE_CONFIG_LEN`] bytes).
    const COMMON_WORDS: usize = COMMON_LEN.div_ceil(8);
    const DEVICE_CONFIG_LEN: usize = 40;
    const REGISTER_WORDS: usize = COMMON_WORDS + 1 + DEVICE_CONFIG_LEN.div_ceil(8);

    /// A transport's registers, in heap memory, which no device plays. A
    /// driver started on [`Self::transport`] must be dropped first (declared
    /// after them).
    pub(crate) struct Registers(NonNull<[u64; REGISTER_WORDS]>);

    impl Registers {
        pub(crate) fn new() -> Self {
            Self(NonNull::from(Box::leak(Box::new([0; REGISTER_WORDS]))))
        }

        /// A transport on them, whose notifications reach no device.
        pub(in crate::virtio) fn transport(&self) -> PciTransport {
            PciTransport::fake(
                self.mmio(0, COMMON_LEN),
                self.mmio(COMMON_WORDS, 8),
                self.device_config(),
            )
        }

        /// For the test to play the device.
        pub(in crate::virtio) fn device_config(&self) -> Mmio {
            self.mmio(COMMON_WORDS + 1, DEVICE_CONFIG_LEN)
        }

        /// The device status, as the driver last set it.
        pub(in crate::virtio) fn status(&self) -> u8 {
            self.mmio(0, COMMON_LEN).read_u8(DEVICE_STATUS)
        }

        /// `len` bytes of them, from word `word`.
        fn mmio(&self, word: usize, len: usize) -> Mmio {
            assert!(word * 8 + len <= REGISTER_WORDS * 8);
            // Safety: within the registers, which only the transports on them
            // access, as registers, while they live.
            unsafe { Mmio::new(self.0.cast::<u64>().add(word).cast(), len) }
        }
    }

    impl Drop for Registers {
        fn drop(&mut self) {
            // Safety: leaked in `new`; the transports on them are dropped.
            drop(unsafe { Box::from_raw(self.0.as_ptr()) });
        }
    }

    impl VirtQueue {
        /// Plays the device: sets the used ring's index.
        pub(in crate::virtio) fn set_used_index(&self, index: u16) {
            self.write(self.used + 2, index);
        }

        /// Plays the device: the chain the driver made available in `slot`
        /// of the available ring, if it did yet: its head, and its first
        /// buffer.
        pub(in crate::virtio) fn device_takes(&self, slot: u16) -> Option<(u16, Buffer)> {
            let avail_idx: u16 = self.read(self.avail + 2);
            if slot == avail_idx {
                return None;
            }
            let head: u16 = self.read(self.avail + 4 + 2 * usize::from(slot % self.size));
            let desc = usize::from(head) * DESC_SIZE;
            let flags: u16 = self.read(desc + 12);
            let buffer = Buffer {
                pa: self.read(desc),
                len: self.read(desc + 8),
                device_writes: flags & DESC_F_WRITE != 0,
            };
            Some((head, buffer))
        }

        /// Plays the device: the buffers of the chain in `slot` of the
        /// available ring, once the driver made it available.
        pub(in crate::virtio) fn device_chain(&self, slot: u16) -> Option<alloc::vec::Vec<Buffer>> {
            let (mut id, _) = self.device_takes(slot)?;
            let mut chain = alloc::vec::Vec::new();
            loop {
                let desc = usize::from(id) * DESC_SIZE;
                let flags: u16 = self.read(desc + 12);
                chain.push(Buffer {
                    pa: self.read(desc),
                    len: self.read(desc + 8),
                    device_writes: flags & DESC_F_WRITE != 0,
                });
                if flags & DESC_F_NEXT == 0 || chain.len() >= usize::from(self.size) {
                    return Some(chain);
                }
                id = self.read(desc + 14);
            }
        }

        pub(crate) fn asks_to_interrupt(&self) -> bool {
            if !self.event_index {
                return self.read::<u16>(self.avail) & AVAIL_F_NO_INTERRUPT == 0;
            }
            let event: u16 = self.read(self.used_event());
            let old: u16 = self.read(self.used + 2);
            let new = old.wrapping_add(1);
            new.wrapping_sub(event).wrapping_sub(1) < new.wrapping_sub(old)
        }
    }

    /// Plays the device: returns `id` with `len` in the used ring.
    pub(crate) fn device_returns(queue: &VirtQueue, slot: u16, id: u32, len: u32) {
        let elem = queue.used + 4 + 8 * usize::from(slot % queue.size);
        queue.write(elem, id);
        queue.write(elem + 4, len);
        queue.write(queue.used + 2, slot.wrapping_add(1));
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{HeapHal, device_returns};
    use super::*;

    fn queue(size: u16) -> VirtQueue {
        VirtQueue::new(&HeapHal, 0, size, 0).unwrap()
    }

    fn buffer(device_writes: bool) -> Buffer {
        Buffer {
            pa: 0x1000,
            len: 8,
            device_writes,
        }
    }

    #[test]
    fn chains_are_published_and_freed() {
        let mut q = queue(4);
        // Safety: the device never touches the (fake) buffers.
        let head = unsafe { q.add(&[buffer(false), buffer(true)]) }.unwrap();
        assert_eq!(q.num_free, 2);
        let avail_idx: u16 = q.read(q.avail + 2);
        assert_eq!(avail_idx, 1);
        let flags: u16 = q.read(usize::from(head) * DESC_SIZE + 12);
        assert_eq!(flags, DESC_F_NEXT);
        assert_eq!(q.pop_used(), None);
        device_returns(&q, 0, u32::from(head), 5);
        assert_eq!(q.pop_used(), Some((head, 5)));
        assert_eq!(q.num_free, 4);
    }

    #[test]
    fn bogus_and_replayed_used_entries_are_skipped() {
        let mut q = queue(4);
        // Safety: as above.
        let head = unsafe { q.add(&[buffer(true)]) }.unwrap();
        device_returns(&q, 0, 1000, 1); // out of range
        assert_eq!(q.pop_used(), None);
        device_returns(&q, 1, u32::from(head) + 1, 1); // not in flight
        assert_eq!(q.pop_used(), None);
        device_returns(&q, 2, u32::from(head), 1);
        assert_eq!(q.pop_used(), Some((head, 1)));
        device_returns(&q, 3, u32::from(head), 1); // replayed
        assert_eq!(q.pop_used(), None);
        assert_eq!(q.num_free, 4);
        // The free list is intact: the whole queue can be used again.
        // Safety: as above.
        assert!(unsafe { q.add(&[buffer(true); 4]) }.is_some());
    }

    #[test]
    fn bogus_entries_are_skipped_a_queue_at_a_time() {
        let mut q = queue(4);
        // Safety: as above.
        let head = unsafe { q.add(&[buffer(true)]) }.unwrap();
        // Far more bogus entries than the queue holds.
        for slot in 0..4 {
            device_returns(&q, slot, 1000, 1);
        }
        q.set_used_index(1000);
        for call in 1..=200 {
            assert!(q.has_used());
            assert_eq!(q.pop_used(), None);
            assert_eq!(q.last_used, call * 5);
        }
        device_returns(&q, 1000, u32::from(head), 1);
        assert_eq!(q.pop_used(), Some((head, 1)));
    }

    #[test]
    fn an_event_index_keeps_the_flags_zero_and_arms_the_chain_in_flight() {
        let mut q = queue(4);
        q.disable_interrupts();
        assert_ne!(q.read::<u16>(q.avail), 0);
        q.use_event_index();
        assert_eq!(q.read::<u16>(q.avail), 0);
        assert!(!q.asks_to_interrupt(), "still off");
        // Safety: as above.
        let head = unsafe { q.add(&[buffer(true)]) }.unwrap();
        assert!(!q.enable_interrupts());
        assert!(q.asks_to_interrupt());
        q.disable_interrupts();
        assert!(!q.asks_to_interrupt());
        assert_eq!(q.read::<u16>(q.avail), 0);
        device_returns(&q, 0, u32::from(head), 1);
        assert!(q.enable_interrupts(), "returned while they were off");
        assert_eq!(q.pop_used(), Some((head, 1)));
        assert!(!q.asks_to_interrupt(), "armed for that chain, not the next");
    }

    #[test]
    fn an_event_index_off_leaves_the_chain_last_returned_alone() {
        let mut q = queue(4);
        q.use_event_index();
        // Safety: as above.
        let head = unsafe { q.add(&[buffer(true)]) }.unwrap();
        device_returns(&q, 0, u32::from(head), 1);
        assert_eq!(q.pop_used(), Some((head, 1)));
        q.disable_interrupts();
        assert_ne!(q.read::<u16>(q.used_event()), 0);
    }

    #[test]
    fn an_event_index_rearms_past_skipped_entries() {
        let mut q = queue(4);
        q.use_event_index();
        // Safety: as above.
        let head = unsafe { q.add(&[buffer(true)]) }.unwrap();
        assert!(!q.enable_interrupts());
        device_returns(&q, 0, 1000, 1);
        assert_eq!(q.pop_used(), None);
        assert!(q.asks_to_interrupt());
        device_returns(&q, 1, u32::from(head), 1);
        assert_eq!(q.pop_used(), Some((head, 1)));
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "device-readable buffers after device-writable ones")]
    fn readable_after_writable_is_refused() {
        // Safety: as above (it panics before publishing anything).
        let _ = unsafe { queue(4).add(&[buffer(true), buffer(false)]) };
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "empty buffers")]
    fn empty_buffers_are_refused() {
        let empty = Buffer {
            len: 0,
            ..buffer(true)
        };
        // Safety: as above.
        let _ = unsafe { queue(4).add(&[buffer(false), empty]) };
    }

    #[test]
    fn chains_of_4_gib_are_accepted() {
        let half = Buffer {
            len: 1 << 31,
            ..buffer(true)
        };
        // Safety: as above.
        assert!(unsafe { queue(4).add(&[half, half]) }.is_some());
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "a chain longer than 4 GiB")]
    fn chains_longer_than_4_gib_are_refused() {
        let half = Buffer {
            len: 1 << 31,
            ..buffer(true)
        };
        let byte = Buffer {
            len: 1,
            ..buffer(true)
        };
        // Safety: as above.
        let _ = unsafe { queue(4).add(&[half, half, byte]) };
    }

    #[test]
    fn enabling_interrupts_reports_chains_returned_meanwhile() {
        let mut q = queue(4);
        q.disable_interrupts();
        // Safety: as above.
        let head = unsafe { q.add(&[buffer(true)]) }.unwrap();
        assert!(!q.enable_interrupts());
        assert!(q.asks_to_interrupt());
        q.disable_interrupts();
        assert!(!q.asks_to_interrupt());
        device_returns(&q, 0, u32::from(head), 1);
        assert!(q.enable_interrupts(), "returned while they were off");
    }
}
