// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

extern crate std;

use super::bitmap::Bitmap;
use super::{Allocator, Frames, Layout, PAGE};
use std::vec;
use std::vec::Vec;

// Nonzero backing makes uninitialized bitmap words visible.
fn region(size: usize, align: usize) -> usize {
    let bytes = vec![0xa5_u8; size + align].leak();
    (bytes.as_mut_ptr() as usize).next_multiple_of(align)
}

#[test]
fn summaries_track_nonempty_words_across_levels() {
    const LAST: usize = 64 * 64 * 64;
    let bits = [0, 63, 64, 4095, 4096, LAST];
    let mut words = 0;
    let bitmap = Bitmap::new(&mut words, LAST + 1);
    let mut storage = vec![0; words];
    for bit in bits.into_iter().rev() {
        bitmap.insert(&mut storage, bit);
    }
    for bit in bits {
        assert_eq!(bitmap.first(&storage), bit);
        assert_eq!(bitmap.remove(&mut storage, bit), Some(bit == LAST));
    }
    assert!(storage.iter().all(|&word| word == 0));
}

#[test]
fn smaller_fit_in_later_arena_preserves_the_large_block() {
    let slab = 512 * PAGE;
    for spare in [PAGE, 4 * PAGE] {
        let pool = Frames::new();
        let large = region(slab + PAGE, slab);
        let small = region(spare + PAGE, spare);
        // Safety: disjoint, exclusive, permanent ranges.
        unsafe {
            pool.add_memory(large, slab + PAGE);
            pool.add_memory(small, spare + PAGE);
        }
        let page = pool.allocate_pages(0).unwrap();
        assert!((small..small + spare).contains(&page.addr()));
        assert_eq!(pool.allocate_pages(9).unwrap().addr(), large);
    }
}

#[test]
fn fragmented_pages_reassemble_into_an_aligned_slab() {
    let pool = Frames::new();
    let slab = 512 * PAGE;
    let aligned = region(2 * slab, slab) + slab;
    // Only the leading page can hold metadata without breaking the slab.
    // Safety: the entire range lies in the leaked, exclusive buffer.
    unsafe { pool.add_memory(aligned - PAGE, slab + PAGE) };
    let mut pages: Vec<_> = (0..512).map(|_| pool.allocate_pages(0).unwrap()).collect();
    pages.sort_unstable();
    for (i, page) in pages.iter().enumerate() {
        assert_eq!(page.addr(), aligned + i * PAGE);
    }
    for parity in [0, 1] {
        assert!(pool.allocate_pages(9).is_none());
        for &ptr in pages.iter().skip(parity).step_by(2) {
            // Safety: each live page is returned exactly once.
            unsafe { pool.free_pages(ptr, 0) };
        }
    }
    let block = pool
        .allocate(Layout::from_size_align(1, slab).unwrap())
        .unwrap();
    assert_eq!(block.addr().get(), aligned);
    assert_eq!(block.len(), slab);
    assert!(pool.allocate_pages(0).is_none());
    // Safety: the full returned size and original alignment form a fitting layout.
    unsafe { pool.deallocate(block.cast(), Layout::from_size_align(slab, slab).unwrap()) };
    assert_eq!(pool.allocate_pages(9).unwrap().addr(), aligned);
}

#[test]
fn metadata_uses_the_smallest_spare_block_and_counts_it_once() {
    let pool = Frames::new();
    let large = region(9 * PAGE, 8 * PAGE);
    let spare = region(2 * PAGE, PAGE);
    let incoming = region(4 * PAGE, 4 * PAGE);
    // Safety: disjoint, exclusive, permanent ranges.
    unsafe {
        assert_eq!(pool.add_memory(large, 9 * PAGE), 8 * PAGE);
        assert_eq!(pool.add_memory(spare, 2 * PAGE), PAGE);
        assert_eq!(pool.add_memory(incoming, 4 * PAGE), 3 * PAGE);
    }
    assert_eq!(pool.allocate_pages(3).unwrap().addr(), large);
    assert_eq!(pool.allocate_pages(2).unwrap().addr(), incoming);
    assert!(pool.allocate_pages(0).is_none());
}

#[test]
fn metadata_returns_unused_pages_of_the_donor_block() {
    let pool = Frames::new();
    let start = region(9 * PAGE, 8 * PAGE);
    // Safety: permanent, exclusive storage.
    unsafe { pool.add_memory(start, 9 * PAGE) };
    assert_eq!(pool.reserve_metadata(3, 4), Some(start / PAGE));
    assert_eq!(pool.allocate_pages(2).unwrap().addr(), start + 4 * PAGE);
    assert_eq!(pool.allocate_pages(0).unwrap().addr(), start + 3 * PAGE);
    assert!(pool.allocate_pages(0).is_none());
}
