// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The platform's heap: a bump allocator over zeroed memory, with a free
//! list per power-of-two size class for reuse.
//!
//! Each allocation takes a block of its class, the smallest power of two that
//! is at least its size, its alignment and [`MIN_BLOCK`]. Freed blocks go to
//! the free list of their class, linked through their first word. Blocks are
//! bumped at an alignment of their size (up to a page), so the first free
//! block of a class satisfies the alignment of any allocation of the class
//! but one aligned to more than a page. Such an allocation takes the first
//! free block of its class that is aligned enough, and is bumped only if none
//! is.
//!
//! The memory is never returned, and rounding to powers of two wastes up to
//! half of each block; in exchange every operation takes a few instructions,
//! which matters on a zkVM, where every instruction costs a proof row.

use core::alloc::Layout;
use core::ptr;

/// The smallest block, which holds a free-list link.
pub const MIN_BLOCK: usize = 16;

/// The largest alignment at which blocks are bumped, unless an allocation
/// needs more.
const MAX_BUMP_ALIGN: usize = 4096;

const CLASSES: usize = usize::BITS as usize;

/// A heap over a region of zeroed memory.
pub struct Heap {
    next: usize,
    end: usize,
    free: [usize; CLASSES],
}

impl Heap {
    /// Creates a heap with no memory, from which every allocation fails.
    pub const fn empty() -> Self {
        Self {
            next: 0,
            end: 0,
            free: [0; CLASSES],
        }
    }

    /// Creates a heap over `start..end`.
    ///
    /// # Safety
    ///
    /// `start..end` must be zeroed, writable memory that nothing else uses
    /// while the heap allocates from it.
    pub const unsafe fn new(start: usize, end: usize) -> Self {
        Self {
            next: start,
            end,
            free: [0; CLASSES],
        }
    }

    /// Allocates a block for `layout`, zeroed if `zeroed`; returns null if
    /// the heap is exhausted.
    pub fn alloc(&mut self, layout: Layout, zeroed: bool) -> *mut u8 {
        let Some(class) = class(layout) else {
            return ptr::null_mut();
        };
        if let Some(block) = self.take_free(class, layout.align()) {
            if zeroed {
                // SAFETY: The block holds at least `layout.size()` bytes.
                unsafe { block.write_bytes(0, layout.size()) };
            }
            return block;
        }
        let align = (1 << class).min(MAX_BUMP_ALIGN).max(layout.align());
        let Some(start) = self.next.checked_next_multiple_of(align) else {
            return ptr::null_mut();
        };
        match start.checked_add(1 << class) {
            Some(end) if end <= self.end => {
                self.next = end;
                // Bumped memory has never been allocated, so it is still zero.
                ptr::with_exposed_provenance_mut(start)
            }
            _ => ptr::null_mut(),
        }
    }

    /// Unlinks and returns the first free block of `class` that is aligned to
    /// `align`, if any.
    fn take_free(&mut self, class: usize, align: usize) -> Option<*mut u8> {
        let mut link: *mut usize = &raw mut self.free[class];
        loop {
            // SAFETY: `link` is the head of the list, in `self`, or the first
            // word of a free block, which is at least `MIN_BLOCK` bytes,
            // aligned to `MIN_BLOCK` and owned by the heap.
            let address = unsafe { link.read() };
            if address == 0 {
                return None;
            }
            let block = ptr::with_exposed_provenance_mut::<usize>(address);
            if address.is_multiple_of(align) {
                // SAFETY: As above, for `link` and for `block`, which is free.
                unsafe { link.write(block.read()) };
                return Some(block.cast());
            }
            link = block;
        }
    }

    /// Frees the block at `block`.
    ///
    /// # Safety
    ///
    /// `block` must have been allocated from this heap for `layout` and not
    /// freed since.
    pub unsafe fn dealloc(&mut self, block: *mut u8, layout: Layout) {
        let Some(class) = class(layout) else {
            unreachable!("allocated layouts have a class");
        };
        let address = block.expose_provenance();
        // SAFETY: The caller passes ownership of the block, which is at least
        // `MIN_BLOCK` bytes and aligned to it; its first word becomes the
        // link.
        unsafe { ptr::with_exposed_provenance_mut::<usize>(address).write(self.free[class]) };
        self.free[class] = address;
    }

    /// Resizes the block at `block` to `new_size` bytes, keeping its contents
    /// up to the smaller size; returns null, keeping the block, if the heap
    /// is exhausted.
    ///
    /// # Safety
    ///
    /// As [`Self::dealloc`]; `new_size` rounded up to `layout.align()` must
    /// not exceed `isize::MAX`.
    pub unsafe fn realloc(&mut self, block: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        // SAFETY: The caller's contract.
        let new_layout = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
        if class(new_layout) == class(layout) {
            return block;
        }
        let moved = self.alloc(new_layout, false);
        if !moved.is_null() {
            // SAFETY: Both blocks hold at least the smaller size and are
            // distinct, since the old block is still allocated.
            unsafe {
                ptr::copy_nonoverlapping(block, moved, layout.size().min(new_size));
                self.dealloc(block, layout);
            }
        }
        moved
    }
}

/// The base-2 logarithm of the block size for `layout`.
fn class(layout: Layout) -> Option<usize> {
    let size = layout
        .size()
        .max(layout.align())
        .max(MIN_BLOCK)
        .checked_next_power_of_two()?;
    Some(size.trailing_zeros() as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    struct Arena {
        _memory: Vec<u64>,
        heap: Heap,
    }

    /// An arena of `bytes` bytes that starts `phase` bytes past a multiple
    /// of 8 KiB.
    fn arena_at(bytes: usize, phase: usize) -> Arena {
        let mut memory = vec![0u64; (bytes + phase + 8192) / 8];
        let start = memory
            .as_mut_ptr()
            .expose_provenance()
            .next_multiple_of(8192)
            + phase;
        Arena {
            _memory: memory,
            // SAFETY: The arena owns the zeroed memory for the heap's lifetime.
            heap: unsafe { Heap::new(start, start + bytes) },
        }
    }

    fn arena(bytes: usize) -> Arena {
        arena_at(bytes, 0)
    }

    fn layout(size: usize, align: usize) -> Layout {
        Layout::from_size_align(size, align).unwrap()
    }

    #[test]
    fn blocks_are_aligned_and_disjoint() {
        let mut arena = arena(1 << 16);
        let mut blocks: Vec<(usize, usize)> = Vec::new();
        for (size, align) in [(1, 1), (24, 8), (100, 4), (16, 16), (3000, 64), (8, 256)] {
            let block = arena.heap.alloc(layout(size, align), false).addr();
            assert_ne!(block, 0);
            assert!(block.is_multiple_of(align));
            for &(other, other_size) in &blocks {
                assert!(block + size <= other || other + other_size <= block);
            }
            blocks.push((block, size));
        }
    }

    #[test]
    fn freed_blocks_are_reused_and_zeroed_on_request() {
        let mut arena = arena(1 << 16);
        let first = arena.heap.alloc(layout(40, 8), false);
        // SAFETY: The block holds 40 bytes.
        unsafe { first.write_bytes(0xa5, 40) };
        // SAFETY: Allocated above with this layout.
        unsafe { arena.heap.dealloc(first, layout(40, 8)) };
        let second = arena.heap.alloc(layout(33, 8), true);
        assert_eq!(second, first);
        // SAFETY: The block holds 33 bytes.
        let contents = unsafe { core::slice::from_raw_parts(second, 33) };
        assert!(contents.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn misaligned_free_blocks_are_skipped() {
        // Blocks of 8 KiB are bumped at page alignment, so this one is not
        // aligned to its size.
        let mut arena = arena_at(1 << 16, 4096);
        let page_aligned = arena.heap.alloc(layout(8192, 8), false);
        assert!(!page_aligned.addr().is_multiple_of(8192));
        // SAFETY: Allocated above with this layout.
        unsafe { arena.heap.dealloc(page_aligned, layout(8192, 8)) };
        let aligned = arena.heap.alloc(layout(8192, 8192), false);
        assert!(aligned.addr().is_multiple_of(8192));
        assert_eq!(arena.heap.alloc(layout(8192, 8), false), page_aligned);
    }

    #[test]
    fn aligned_free_blocks_behind_misaligned_ones_are_reused() {
        let mut arena = arena_at(1 << 16, 4096);
        let misaligned = arena.heap.alloc(layout(8192, 8), false);
        assert!(!misaligned.addr().is_multiple_of(8192));
        let aligned = arena.heap.alloc(layout(8192, 8192), false);
        // SAFETY: Allocated above with these layouts; freeing the misaligned
        // block last puts it at the head of the list.
        unsafe {
            arena.heap.dealloc(aligned, layout(8192, 8192));
            arena.heap.dealloc(misaligned, layout(8192, 8));
        }
        assert_eq!(arena.heap.alloc(layout(8192, 8192), false), aligned);
        assert_eq!(arena.heap.alloc(layout(8192, 8), false), misaligned);
        assert!(arena.heap.alloc(layout(8192, 8192), false) > aligned);
    }

    #[test]
    fn realloc_keeps_contents() {
        let mut arena = arena(1 << 16);
        let block = arena.heap.alloc(layout(20, 4), false);
        // SAFETY: The block holds 20 bytes.
        unsafe { block.copy_from_nonoverlapping([7u8; 20].as_ptr(), 20) };
        // SAFETY: Allocated above with this layout.
        let same = unsafe { arena.heap.realloc(block, layout(20, 4), 30) };
        assert_eq!(same, block);
        // SAFETY: Allocated above with a 30-byte layout.
        let moved = unsafe { arena.heap.realloc(same, layout(30, 4), 100) };
        assert_ne!(moved, block);
        // SAFETY: The block holds 100 bytes.
        let contents = unsafe { core::slice::from_raw_parts(moved, 20) };
        assert_eq!(contents, [7; 20]);
    }

    #[test]
    fn exhaustion_returns_null() {
        let mut arena = arena(4096);
        assert!(arena.heap.alloc(layout(8192, 8), false).is_null());
        assert!(Heap::empty().alloc(layout(1, 1), false).is_null());
    }
}
