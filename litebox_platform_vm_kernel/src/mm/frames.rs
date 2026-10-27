// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Physical pages shared by the kernel heap, page tables and DMA.

mod arena;
mod bitmap;
#[cfg(test)]
mod tests;

use crate::preempt::NoPreempt;
use arena::Arena;
use core::alloc::{AllocError, Allocator, Layout};
use core::ptr::NonNull;
use litebox_common_linux::PAGE_SIZE as PAGE;
use spin::mutex::SpinMutex;

/// Buddy allocator for direct-mapped RAM. Free pages contain no allocator metadata.
#[derive(Default)]
pub struct Frames {
    // KernelMutex's debug owner check needs per-CPU state unavailable at boot.
    arenas: SpinMutex<Option<&'static mut Arena>>,
}

impl Frames {
    pub const fn new() -> Self {
        Self {
            arenas: SpinMutex::new(None),
        }
    }

    /// Add RAM and return the net gain in usable bytes, deducting metadata
    /// even when stored in another range. Ranges with no net gain are skipped.
    ///
    /// # Panics
    ///
    /// If `start` or `size` is not page-aligned.
    ///
    /// # Safety
    ///
    /// `start..start + size` must be a fresh, exclusively owned range of
    /// [`crate::BootConfig::ram`], permanently mapped read/write at
    /// `VA = PA + KERNEL_OFFSET`.
    pub unsafe fn add_memory(&self, start: usize, size: usize) -> usize {
        // Safety: the caller grants exclusive access to the permanent mapping.
        let Some(seed) = (unsafe { Arena::init(self, start, size) }) else {
            return 0;
        };
        let _no_preempt = NoPreempt::new();
        let mut list = self.arenas.lock();
        let mut tail = &mut *list;
        while let Some(entry) = tail {
            tail = &mut entry.next;
        }
        *tail = Some(seed.arena);
        seed.added_bytes
    }

    // On ties, keep the metadata in the incoming range.
    fn reserve_metadata(&self, pages: usize, below: u32) -> Option<usize> {
        let _no_preempt = NoPreempt::new();
        self.arenas.lock().as_deref_mut()?.reserve(pages, below)
    }

    // Every fitting layout has the original alignment and rounds to the same order.
    fn order(layout: Layout) -> u32 {
        let bytes = layout.size().max(layout.align()).max(PAGE);
        bytes.next_power_of_two().ilog2() - PAGE.ilog2()
    }

    pub(super) fn allocate_pages(&self, order: u32) -> Option<*mut u8> {
        let _no_preempt = NoPreempt::new();
        let page = self.arenas.lock().as_deref_mut()?.allocate(order)?;
        Some((page * PAGE) as *mut u8)
    }

    /// # Safety
    ///
    /// `ptr` must be a live, exclusively owned block from this pool's
    /// [`Self::allocate_pages`] with the same `order`.
    pub(super) unsafe fn free_pages(&self, ptr: *mut u8, order: u32) {
        debug_assert!(ptr.addr().is_multiple_of(PAGE));
        let page = ptr.addr() / PAGE;
        let _no_preempt = NoPreempt::new();
        let mut list = self.arenas.lock();
        let mut current = list.as_deref_mut();
        while let Some(arena) = current {
            if arena.contains(page) {
                arena.free(page, order);
                return;
            }
            current = arena.next.as_deref_mut();
        }
        panic!("page outside frame pool");
    }
}

// Safety: blocks are disjoint, aligned to their full size and independent of
// the pool's address. Empty allocations own no frames.
unsafe impl Allocator for Frames {
    fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
        if layout.size() == 0 {
            return Ok(NonNull::slice_from_raw_parts(layout.dangling_ptr(), 0));
        }
        let order = Self::order(layout);
        let ptr = self
            .allocate_pages(order)
            .and_then(NonNull::new)
            .ok_or(AllocError)?;
        Ok(NonNull::slice_from_raw_parts(ptr, PAGE << order))
    }

    unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
        if layout.size() != 0 {
            // Safety: the caller owns this block and supplies a fitting layout.
            unsafe { self.free_pages(ptr.as_ptr(), Self::order(layout)) };
        }
    }
}
