// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Memory management

use crate::arch::{PhysAddr, PhysFrame, Size4KiB, VirtAddr};
use core::sync::atomic::AtomicU32;
use x86_64::structures::paging::frame::PhysFrameRange;
use x86_64::structures::paging::page::PageRange;
use x86_64::structures::paging::{Page, PageSize as _};

pub(crate) mod pgtable;

#[cfg(test)]
mod tests;

/// Kernel-supplied page source for [`crate::BootConfig`].
///
/// # Safety
///
/// Successful allocations must provide `1 << order` contiguous, page-aligned,
/// readable/writable pages, exclusively owned until freed. They must lie in
/// `BootConfig::ram` and remain accessible at `VA = PA + KERNEL_OFFSET`.
pub unsafe trait PageAllocator: Sync {
    /// Allocate `1 << order` pages, or `None` when out of memory.
    fn allocate_pages(&self, order: u32) -> Option<*mut u8>;

    /// # Safety
    ///
    /// `ptr` must come from [`Self::allocate_pages`] with the same `order`.
    unsafe fn free_pages(&self, ptr: *mut u8, order: u32);
}

/// Set once, at boot, before the kernel maps anything.
struct Mm {
    page_allocator: &'static dyn PageAllocator,
    /// See `BootConfig::global_pages`.
    global_pages: bool,
}

static MM: spin::Once<Mm> = spin::Once::new();

/// # Panics
///
/// Panics if a page allocator is already set.
pub(crate) fn init(page_allocator: &'static dyn PageAllocator, global_pages: bool) {
    let mut installed = false;
    MM.call_once(|| {
        installed = true;
        Mm {
            page_allocator,
            global_pages,
        }
    });
    assert!(installed, "the page allocator is already set");
}

fn page_allocator() -> &'static dyn PageAllocator {
    MM.get()
        .expect("page allocation before VmKernel::boot")
        .page_allocator
}

/// Whether the kernel's own mappings are global pages (see
/// `BootConfig::global_pages`); they are before boot (in host tests).
pub(crate) fn global_pages() -> bool {
    MM.get().is_none_or(|mm| mm.global_pages)
}

/// Physical memory for page tables, the VA/PA translation of the kernel
/// mapping (`VA = PA + KERNEL_OFFSET`), and TLB flushes.
pub(crate) trait MemoryProvider {
    /// Allocate `1 << order` virtually and physically contiguous pages.
    fn mem_allocate_pages(order: u32) -> Option<*mut u8>;

    /// # Safety
    ///
    /// `ptr` must come from [`Self::mem_allocate_pages`] with the same `order`.
    unsafe fn mem_free_pages(ptr: *mut u8, order: u32);

    /// Only valid for addresses in the kernel mapping.
    fn va_to_pa(va: VirtAddr) -> PhysAddr {
        PhysAddr::new_truncate(va.as_u64() - crate::KERNEL_OFFSET)
    }

    /// Only valid for physical addresses in the kernel mapping.
    fn pa_to_va(pa: PhysAddr) -> VirtAddr {
        VirtAddr::new_truncate(pa.as_u64() + crate::KERNEL_OFFSET)
    }

    /// Flushes `pages` of the table whose P4 frame is `root` on the calling
    /// CPU and on `cpus`, which may cache it; the caller meets
    /// [`crate::tlb::shootdown`]'s requirements.
    fn flush_tlb(cpus: &crate::tlb::Cpus, root: PhysFrame, pages: PageRange<Size4KiB>);

    /// How many user leaves map `frame`, but one: 0 while one or none does
    /// (e.g., as the frame is allocated, and freed).
    ///
    /// # Safety
    ///
    /// `frame` must be RAM's, its count set up (see [`set_up_share_counts`]),
    /// and the caller may change it only as the paging code does (see
    /// `arch::mm::paging`).
    unsafe fn share_count(frame: PhysFrame) -> &'static AtomicU32;
}

/// Where the share count of `frame` is (see [`set_up_share_counts`]).
fn count_address(frame: PhysFrame) -> VirtAddr {
    let number = frame.start_address().as_u64() / Size4KiB::SIZE;
    VirtAddr::new(crate::SHARE_COUNTS + number * size_of::<AtomicU32>() as u64)
}

/// Maps [`MemoryProvider::share_count`]'s counts in `base`, at
/// [`crate::SHARE_COUNTS`] by frame number, only where `ram` (sorted by
/// address) is: a zeroed page of counts per 4 MiB of RAM, as Linux's
/// `vmemmap` maps its page structures. So a count is found by its address.
///
/// # Panics
///
/// If no frame is left for a page of counts, or one is mapped already.
pub(crate) fn set_up_share_counts<const ALIGN: usize>(
    base: &PageTable<ALIGN>,
    ram: &[PhysFrameRange],
) {
    let none = PhysAddr::zero()..PhysAddr::zero();
    let mut next = Page::<Size4KiB>::containing_address(VirtAddr::new(crate::SHARE_COUNTS));
    for range in ram.iter().filter(|range| !range.is_empty()) {
        let first = Page::containing_address(count_address(range.start)).max(next);
        next = next.max(Page::containing_address(count_address(range.end - 1)) + 1);
        for page in Page::range(first, next) {
            let frame = pgtable::PageTableAllocator::<crate::VmKernel>::allocate_frame()
                .expect("a frame for share counts");
            // Safety: the frame is never freed. `allocate_frame` zeroed it
            // through the direct map and keeps no reference to it, and the
            // counts are accessed only through this mapping.
            unsafe {
                base.map_kernel(
                    PhysFrame::range(frame, frame + 1),
                    page.start_address().as_u64() - frame.start_address().as_u64(),
                    &none,
                    &none,
                )
            }
            .expect("an unmapped page of the share counts");
        }
    }
}

impl MemoryProvider for crate::VmKernel {
    fn mem_allocate_pages(order: u32) -> Option<*mut u8> {
        page_allocator().allocate_pages(order)
    }

    unsafe fn mem_free_pages(ptr: *mut u8, order: u32) {
        // Safety: forwarded to the caller.
        unsafe { page_allocator().free_pages(ptr, order) }
    }

    fn flush_tlb(cpus: &crate::tlb::Cpus, root: PhysFrame, pages: PageRange<Size4KiB>) {
        crate::tlb::shootdown(cpus, root, pages);
    }

    unsafe fn share_count(frame: PhysFrame) -> &'static AtomicU32 {
        // Safety: the caller's: the count is mapped there, zeroed, for good.
        unsafe { &*count_address(frame).as_ptr() }
    }
}

pub(crate) type PageTable<const ALIGN: usize> =
    crate::arch::mm::paging::X64PageTable<'static, crate::VmKernel, ALIGN>;
