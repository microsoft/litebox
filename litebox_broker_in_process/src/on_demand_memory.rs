// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Association shared memory allocated one shared-buffer slot at a time.

use alloc::boxed::Box;
use core::ops::Range;

use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_SLOT_COUNT, SHARED_BUFFER_SLOT_SIZE};
use litebox_broker_transport::shared_memory::{HeapSharedMemory, SharedMemory, SharedMemoryError};
use litebox_platform::buffer::RawBytes;
use spin::Once;

const SLOT_SIZE: usize = SHARED_BUFFER_SLOT_SIZE as usize;

/// Shared memory with the protocol's shared-buffer layout, whose slots are
/// allocated when first written or mapped.
///
/// Both endpoints are in one address space and lease the lowest free slots,
/// so this holds only the slots their transfers have used, rather than the
/// whole pool. Unallocated slots read as zeros, as allocated ones start.
pub(crate) struct OnDemandSharedMemory {
    slots: Box<[Once<HeapSharedMemory>]>,
}

impl OnDemandSharedMemory {
    /// Creates the memory with no slots allocated.
    pub(crate) fn new() -> Self {
        Self {
            slots: (0..SHARED_BUFFER_SLOT_COUNT).map(|_| Once::new()).collect(),
        }
    }

    /// Returns slot `index`, allocating it if needed.
    fn slot(&self, index: usize) -> &HeapSharedMemory {
        self.slots[index].call_once(|| HeapSharedMemory::new(SLOT_SIZE))
    }

    /// Splits the `length` bytes at `offset` into the pieces each slot holds,
    /// as the slot's index, the piece's offset in the slot, and its range
    /// within the bytes.
    fn pieces(
        &self,
        offset: usize,
        length: usize,
    ) -> Result<impl Iterator<Item = (usize, usize, Range<usize>)>, SharedMemoryError> {
        let end = offset
            .checked_add(length)
            .filter(|&end| end <= self.len())
            .ok_or(SharedMemoryError::InvalidRange)?;
        let mut at = offset;
        Ok(core::iter::from_fn(move || {
            if at == end {
                return None;
            }
            let (slot, slot_offset) = (at / SLOT_SIZE, at % SLOT_SIZE);
            let piece_end = end.min(at - slot_offset + SLOT_SIZE);
            let piece = (slot, slot_offset, at - offset..piece_end - offset);
            at = piece_end;
            Some(piece)
        }))
    }
}

impl SharedMemory for OnDemandSharedMemory {
    fn len(&self) -> usize {
        self.slots.len() * SLOT_SIZE
    }

    fn read(&self, offset: usize, destination: &mut [u8]) -> Result<(), SharedMemoryError> {
        for (slot, slot_offset, range) in self.pieces(offset, destination.len())? {
            match self.slots[slot].get() {
                Some(memory) => memory.read(slot_offset, &mut destination[range])?,
                None => destination[range].fill(0),
            }
        }
        Ok(())
    }

    fn write(&self, offset: usize, source: &[u8]) -> Result<(), SharedMemoryError> {
        for (slot, slot_offset, range) in self.pieces(offset, source.len())? {
            self.slot(slot).write(slot_offset, &source[range])?;
        }
        Ok(())
    }

    fn raw_bytes_at(&self, range: Range<usize>) -> Option<RawBytes<'_>> {
        let (slot, slot_offset, piece) = self.pieces(range.start, range.len()).ok()?.next()?;
        self.slot(slot)
            .raw_bytes_at(slot_offset..slot_offset + piece.len())
    }
}

#[cfg(test)]
mod tests {
    use litebox_broker_protocol::shared_buffer::SHARED_BUFFER_POOL_SIZE;

    use super::*;

    fn allocated(memory: &OnDemandSharedMemory) -> alloc::vec::Vec<usize> {
        (0..memory.slots.len())
            .filter(|&slot| memory.slots[slot].is_completed())
            .collect()
    }

    #[test]
    fn slots_are_allocated_only_when_written_or_mapped() {
        let memory = OnDemandSharedMemory::new();
        assert_eq!(memory.len(), SHARED_BUFFER_POOL_SIZE);

        let mut bytes = [1; 4];
        memory.read(SLOT_SIZE - 2, &mut bytes).unwrap();
        assert_eq!(bytes, [0; 4]);
        assert_eq!(allocated(&memory), [0; 0]);

        memory.write(SLOT_SIZE - 2, &[1, 2, 3, 4]).unwrap();
        assert_eq!(allocated(&memory), [0, 1]);
        memory.read(SLOT_SIZE - 3, &mut bytes).unwrap();
        assert_eq!(bytes, [0, 1, 2, 3]);

        let mapped = memory.raw_bytes_at(3 * SLOT_SIZE - 1..3 * SLOT_SIZE + 7);
        assert_eq!(mapped.map(|bytes| bytes.len()), Some(1));
        assert_eq!(allocated(&memory), [0, 1, 2]);
        assert!(memory.raw_bytes().is_none());
    }

    #[test]
    fn accesses_past_the_end_fail_before_copying() {
        let memory = OnDemandSharedMemory::new();
        let end = memory.len();
        assert_eq!(
            memory.write(end - 1, &[1, 2]),
            Err(SharedMemoryError::InvalidRange)
        );
        assert_eq!(allocated(&memory), [0; 0]);
        assert!(memory.raw_bytes_at(end - 1..end + 1).is_none());
        assert!(memory.raw_bytes_at(0..0).is_none());
    }
}
