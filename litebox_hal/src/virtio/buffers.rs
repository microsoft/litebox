// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Fixed-size buffers in one DMA region, each a one-descriptor chain while
//! the device has it: what the console, network and socket (vsock) devices
//! exchange data in.

use super::Error;
use super::queue::{Buffer, VirtQueue};
use crate::dma::{DmaRegion, Hal};
use alloc::vec;
use alloc::vec::Vec;

/// Native callers expect all resources at probe. Mediated devices can
/// fail their endpoint on first use instead of reserving dormant TX DMA.
#[derive(Clone, Copy)]
pub(crate) enum Tx {
    Eager,
    OnDemand,
}

enum Backing {
    Pending(&'static dyn Hal),
    Ready(DmaRegion),
}

pub(super) struct Buffers {
    memory: Backing,
    size: usize,
    count: u16,
    /// By queue head: the buffer the device has.
    by_head: Vec<Option<u16>>,
    /// Buffers the device does not have.
    pub(super) free: Vec<u16>,
}

impl Buffers {
    /// `count` buffers of `size` bytes, or fewer if `queue` has fewer
    /// entries.
    pub(super) fn new(
        hal: &'static dyn Hal,
        queue: &VirtQueue,
        count: u16,
        size: usize,
    ) -> Result<Self, Error> {
        Self::allocate(hal, queue, count, size, Tx::Eager)
    }

    pub(super) fn allocate(
        hal: &'static dyn Hal,
        queue: &VirtQueue,
        count: u16,
        size: usize,
        mode: Tx,
    ) -> Result<Self, Error> {
        let count = count.min(queue.size());
        let mut buffers = Self {
            memory: Backing::Pending(hal),
            size,
            count,
            by_head: vec![None; usize::from(queue.size())],
            free: (0..count).rev().collect(),
        };
        if matches!(mode, Tx::Eager) {
            buffers.prepare()?;
        }
        Ok(buffers)
    }

    /// Before reserving the first TX slot. The backing never moves once
    /// installed, even when the device returns all outstanding descriptors.
    pub(super) fn prepare(&mut self) -> Result<(), Error> {
        if let Backing::Pending(hal) = self.memory {
            let len = usize::from(self.count) * self.size;
            self.memory = Backing::Ready(DmaRegion::new(hal, len).ok_or(Error::OutOfMemory)?);
        }
        Ok(())
    }

    /// CPU accesses and hardware descriptors must resolve the same slot.
    fn slot(&self, buffer: u16) -> (&DmaRegion, usize) {
        assert!(buffer < self.count);
        let Backing::Ready(region) = &self.memory else {
            unreachable!("prepare before reserving any slot");
        };
        (region, usize::from(buffer) * self.size)
    }

    pub(super) fn size(&self) -> usize {
        self.size
    }

    /// Whether the device has any of them.
    pub(super) fn any_lent(&self) -> bool {
        self.by_head.iter().any(Option::is_some)
    }

    pub(super) fn ptr(&self, buffer: u16, offset: usize, len: usize) -> *mut u8 {
        assert!(offset + len <= self.size);
        let (region, base) = self.slot(buffer);
        region.ptr(base + offset, len)
    }

    /// Lends `len` bytes of a free buffer to the device.
    pub(super) fn post(
        &mut self,
        queue: &mut VirtQueue,
        buffer: u16,
        len: usize,
        device_writes: bool,
    ) {
        let (region, base) = self.slot(buffer);
        let chain = [Buffer {
            pa: region.pa() + base as u64,
            len: u32::try_from(len.min(self.size)).expect("buffers are small"),
            device_writes,
        }];
        // Safety: the buffer is ours (free) and DMA memory that lives as
        // long as the device's driver; it is not accessed until the device
        // returns it.
        let head = unsafe { queue.add(&chain) }.expect("a descriptor per buffer");
        self.by_head[usize::from(head)] = Some(buffer);
    }

    /// The next buffer the device returned, and the length it wrote, which
    /// is not trusted beyond the buffer's size.
    pub(super) fn take_used(&mut self, queue: &mut VirtQueue) -> Option<(u16, usize)> {
        let (head, len) = queue.pop_used()?;
        let buffer = self.by_head[usize::from(head)]
            .take()
            .expect("in-flight chains are posted buffers");
        Some((
            buffer,
            usize::try_from(len).map_or(self.size, |len| len.min(self.size)),
        ))
    }

    /// Hands at most `budget` buffers the device returned to `take`, with the
    /// length it wrote, and lends each back for `len` bytes: how many. Only
    /// the budget bounds this, as a device can return buffers as fast as
    /// they are lent back.
    pub(super) fn recycle_used(
        &mut self,
        queue: &mut VirtQueue,
        budget: usize,
        len: usize,
        mut take: impl FnMut(&Self, u16, usize),
    ) -> usize {
        let mut taken = 0;
        while taken < budget
            && let Some((buffer, written)) = self.take_used(queue)
        {
            take(self, buffer, written);
            self.post(queue, buffer, len, true);
            taken += 1;
        }
        taken
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::queue::testing::{HeapHal, device_returns};

    #[test]
    fn full_size_vsock_slots_can_return_in_reverse_order() {
        use crate::dma::PAGE_SIZE;
        const SIZE: usize = PAGE_SIZE + 44;
        for mode in [Tx::Eager, Tx::OnDemand] {
            for depth in [1, 2, 4, 8, 16] {
                let mut queue = VirtQueue::new(&HeapHal, 0, depth, 0).unwrap();
                let mut pool = Buffers::allocate(&HeapHal, &queue, 16, SIZE, mode).unwrap();
                pool.prepare().unwrap();
                let base = pool.ptr(0, 0, SIZE) as u64;
                for i in 0..depth {
                    let slot = pool.free.pop().unwrap();
                    let pa = pool.ptr(slot, 0, SIZE) as u64;
                    assert_eq!(pool.ptr(slot, 44, PAGE_SIZE) as u64, pa + 44);
                    assert_eq!(pa, base + u64::from(slot) * SIZE as u64);
                    pool.post(&mut queue, slot, SIZE, true);
                    let (_, desc) = queue.device_takes(i).unwrap();
                    assert_eq!(desc.pa, pa);
                    assert_eq!(desc.len as usize, SIZE);
                }
                pool.prepare().unwrap();
                for i in 0..depth {
                    let slot = depth - 1 - i;
                    let (head, _) = queue.device_takes(slot).unwrap();
                    device_returns(&queue, i, head.into(), u32::MAX);
                    assert_eq!(pool.take_used(&mut queue), Some((slot, SIZE)));
                    assert_eq!(
                        pool.ptr(slot, 0, SIZE) as u64,
                        base + u64::from(slot) * SIZE as u64
                    );
                }
            }
        }
    }

    #[test]
    fn deferred_dma_failure_does_not_loan_a_slot() {
        use crate::virtio::queue::testing::Exhausted;
        let queue = VirtQueue::new(&HeapHal, 0, 4, 0).unwrap();
        assert!(matches!(
            Buffers::new(&Exhausted, &queue, 8, 512),
            Err(Error::OutOfMemory)
        ));
        let mut tx = Buffers::allocate(&Exhausted, &queue, 8, 512, Tx::OnDemand).unwrap();
        assert_eq!(tx.prepare(), Err(Error::OutOfMemory));
        assert_eq!(tx.free.len(), 4);
        assert!(!tx.any_lent());
        assert!(queue.device_chain(0).is_none());
    }

    #[test]
    fn first_output_allocates_only_negotiated_slots_and_never_replaces_live_dma() {
        let mut queue = VirtQueue::new(&HeapHal, 0, 4, 0).unwrap();
        let mut tx = Buffers::allocate(&HeapHal, &queue, 64, 2048, Tx::OnDemand).unwrap();
        assert!(matches!(tx.memory, Backing::Pending(..)));
        tx.prepare().unwrap();
        assert_eq!(tx.slot(0).0.capacity(), 8192);
        let pa = tx.slot(0).0.pa();
        let slot = tx.free.pop().unwrap();
        tx.post(&mut queue, slot, 8, false);
        tx.prepare().unwrap();
        assert_eq!(tx.slot(0).0.pa(), pa);
        assert_eq!(queue.device_chain(0).unwrap()[0].pa, pa);
    }

    #[test]
    fn recycling_stops_at_the_budget_however_fast_the_device_returns() {
        let mut queue = VirtQueue::new(&HeapHal, 0, 4, 0).unwrap();
        let mut buffers = Buffers::new(&HeapHal, &queue, 1, 8).unwrap();
        let buffer = buffers.free.pop().unwrap();
        buffers.post(&mut queue, buffer, 8, true);
        // The device returns the one buffer again each time it is lent back.
        for slot in 0..4 {
            device_returns(&queue, slot, 0, 3);
        }
        queue.set_used_index(1000);
        let mut seen = 0;
        assert_eq!(
            buffers.recycle_used(&mut queue, 4, 8, |_, taken, len| {
                assert_eq!((taken, len), (buffer, 3));
                seen += 1;
            }),
            4
        );
        assert_eq!(seen, 4);
        // The rest waits for the next call.
        assert_eq!(buffers.recycle_used(&mut queue, 4, 8, |_, _, _| {}), 4);
    }
}
