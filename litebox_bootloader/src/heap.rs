// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Heap and page-table allocations share the RAM supplied by `seed_heap`.

use crate::handoff::PAGE_SIZE;
use core::alloc::{Allocator, GlobalAlloc, Layout};
use core::ptr::NonNull;
use litebox::mm::allocator::{MAX_SLAB_ALLOC_SIZE, MemoryProvider, SafeZoneAllocator};
use litebox_platform_vm_kernel::mm::frames::Frames;
use litebox_platform_vm_kernel::preempt::NoPreempt;

#[global_allocator]
static KERNEL_ALLOCATOR: KernelAllocator = KernelAllocator {
    pages: Frames::new(),
    slabs: SafeZoneAllocator::new(),
};

struct KernelAllocator {
    pages: Frames,
    // The largest slab refill is 2 MiB (byte order 21).
    slabs: SafeZoneAllocator<'static, 22, SlabPages>,
}

pub(super) fn pages() -> &'static Frames {
    &KERNEL_ALLOCATOR.pages
}

// Match SafeZoneAllocator's bypass so freed blocks return to the frame
// pool rather than the heap's private buddy or page cache.
fn direct(layout: Layout) -> bool {
    let size = layout.pad_to_align().size();
    size as u64 == PAGE_SIZE || size > MAX_SLAB_ALLOC_SIZE
}

// Safety: `direct` depends only on the layout, so each block goes back to
// the allocator that supplied it.
unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if direct(layout) {
            return self
                .pages
                .allocate(layout)
                .map_or(core::ptr::null_mut(), |block| block.cast::<u8>().as_ptr());
        }
        let _no_preempt = NoPreempt::new();
        // Safety: the caller supplied a nonempty layout.
        unsafe { self.slabs.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        if direct(layout) {
            // Safety: the caller returns the live block with its original layout.
            unsafe { self.pages.deallocate(NonNull::new_unchecked(ptr), layout) };
            return;
        }
        let _no_preempt = NoPreempt::new();
        // Safety: the allocation came from the slab heap with this layout.
        unsafe { self.slabs.dealloc(ptr, layout) };
    }
}

struct SlabPages;

impl MemoryProvider for SlabPages {
    // Called with the heap locked; Frames needs no heap storage.
    fn alloc(layout: &Layout) -> Option<(usize, usize)> {
        let block = pages().allocate(*layout).ok()?;
        Some((block.cast::<u8>().expose_provenance().get(), block.len()))
    }

    unsafe fn free(_addr: usize) {
        unreachable!("the slab heap never releases its backing pages");
    }
}
