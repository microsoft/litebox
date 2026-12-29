// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::boxed::Box;
use alloc::vec::Vec;
use arrayvec::ArrayVec;
use core::ops::Range;
use core::sync::atomic::{Ordering, compiler_fence};
use litebox::mm::page::PageRange;
use litebox::platform::page_mgmt;
use litebox::utils::TruncateExt;
use litebox_common_linux::vmem::{PageFaultError, VmFlags, VmemPageFaultHandler};
use x86_64::{
    PhysAddr, VirtAddr,
    structures::{
        idt::PageFaultErrorCode,
        paging::{
            FrameAllocator, FrameDeallocator, MappedPageTable, Mapper, Page, PageSize, PageTable,
            PageTableFlags, PhysFrame, Size4KiB, Translate,
            frame::PhysFrameRange,
            mapper::{CleanUp, MapToError, MappedFrame, PageTableFrameMapping, TranslateResult},
            page_table::{FrameError, PageTableEntry},
        },
    },
};

use crate::UserMutPtr;
use crate::mm::{
    MemoryProvider,
    pgtable::{COW, PROT_NONE, PageTableAllocator, PageTableImpl, SHARED, SHMEM},
};
use crate::preempt::KernelMutex;
use crate::tlb;

const PAGE_SHIFT: usize = Size4KiB::SIZE.trailing_zeros() as usize;
const PAGE_TABLE_LEVEL_BITS: usize = 9;
const P2_SHIFT: usize = PAGE_SHIFT + PAGE_TABLE_LEVEL_BITS;
const P3_SHIFT: usize = P2_SHIFT + PAGE_TABLE_LEVEL_BITS;
const PML4_SHIFT: usize = P3_SHIFT + PAGE_TABLE_LEVEL_BITS;
const PML4_INDEX_MASK: u64 = (1 << PAGE_TABLE_LEVEL_BITS) - 1;

/// Kernel slots share fixed P3/P2/P1 tables; lower slots must be privately owned.
/// Kernel leaves, the same in every table, are global: CR3 loads keep their
/// translations, which only `invlpg` (or a global flush) drops.
pub(crate) const KERNEL_PML4_START: usize =
    ((crate::KERNEL_OFFSET >> PML4_SHIFT) & PML4_INDEX_MASK) as usize;

/// The end of the user PML4 slots: the lower canonical half. The private
/// slots above it, up to [`KERNEL_PML4_START`], hold no user address.
const USER_PML4_END: usize = (1 << PAGE_TABLE_LEVEL_BITS) / 2;

/// The span of the leaves an operation changed whose old translations other
/// CPUs may still use, to flush once (Linux's `mmu_gather` range): present
/// leaves that lost a permission, or were revoked (e.g., to map another frame
/// once flushed).
#[derive(Clone, Copy, Default)]
struct Stale(Option<x86_64::structures::paging::page::PageRange<Size4KiB>>);

impl Stale {
    fn add(&mut self, page: Page<Size4KiB>) {
        self.join(Stale(Some(Page::range(page, page + 1))));
    }

    fn join(&mut self, other: Stale) {
        let Some(added) = other.0 else {
            return;
        };
        self.0 = Some(match self.0 {
            Some(pages) => Page::range(pages.start.min(added.start), pages.end.max(added.end)),
            None => added,
        });
    }
}

/// The leaves shrinks took out whose shootdowns are under way: other changes
/// of the table flush them too, so that none returns while a CPU may still
/// use one (see [`X64PageTable::zap_shmem_leaves`]).
#[derive(Default)]
struct Zapping {
    pages: Stale,
    /// Batches taken out and not yet shot down.
    batches: usize,
}

/// Leaves a shrink took out of a table, at most [`Zapped::CAPACITY`]: their
/// frames are released only once no CPU caches them
/// ([`X64PageTable::release_zapped`]).
#[derive(Default)]
pub(crate) struct Zapped {
    pages: Stale,
    leaves: ArrayVec<PageTableEntry, { Zapped::CAPACITY }>,
}

impl Zapped {
    pub(crate) const CAPACITY: usize = 64;
}

fn page_range(range: &Range<usize>) -> x86_64::structures::paging::page::PageRange<Size4KiB> {
    Page::range(
        Page::containing_address(VirtAddr::new(range.start as u64)),
        Page::containing_address(VirtAddr::new(range.end as u64)),
    )
}

/// The memory's page index at `page`, where its byte 0 maps at `base`.
fn shmem_index(page: Page<Size4KiB>, base: usize) -> u64 {
    let address: usize = page.start_address().as_u64().trunc();
    address.wrapping_sub(base) as u64 / Size4KiB::SIZE
}

/// The part of `range`, where the memory's byte 0 maps at `base`, that maps
/// its pages `indexes`.
fn clip(range: Range<usize>, base: usize, indexes: &Range<u64>) -> Option<Range<usize>> {
    let first = range.start.wrapping_sub(base) as u64 / Size4KiB::SIZE;
    let pages = (range.end - range.start) as u64 / Size4KiB::SIZE;
    let low = first.max(indexes.start);
    let high = first.saturating_add(pages).min(indexes.end);
    let at = |index: u64| {
        let offset: usize = ((index - first) * Size4KiB::SIZE).trunc();
        range.start + offset
    };
    (low < high).then(|| at(low)..at(high))
}

/// Whether a leaf's flags changing from `old` to `new` may leave a stale
/// translation that matters: unless not present (so not cached), anything but
/// gaining `WRITABLE` (a write through a stale read-only translation faults,
/// which drops it, and then finds the leaf writable: see
/// `handle_page_fault`).
fn needs_flush(old: PageTableFlags, new: PageTableFlags) -> bool {
    old.contains(PageTableFlags::PRESENT)
        && !((old - new).is_empty() && (new - old - PageTableFlags::WRITABLE).is_empty())
}

#[inline]
fn frame_to_pointer<M: MemoryProvider>(frame: PhysFrame) -> *mut PageTable {
    let virt = M::pa_to_va(frame.start_address());
    virt.as_mut_ptr()
}

/// Where the walk to a page's leaf entry ends (see [`leaf_entry`]).
enum Walk<'a> {
    /// At the page's leaf entry.
    Leaf(&'a mut PageTableEntry),
    /// At an absent table, whose span ends at this address: no page before
    /// it has a leaf entry.
    Absent(u64),
    /// At an entry that maps a huge page, which none does.
    Huge,
}

/// The walk to the leaf entry of `page`.
fn leaf_entry<M: MemoryProvider>(mut table: &mut PageTable, page: Page<Size4KiB>) -> Walk<'_> {
    for (index, shift) in [
        (page.p4_index(), PML4_SHIFT),
        (page.p3_index(), P3_SHIFT),
        (page.p2_index(), P2_SHIFT),
    ] {
        let frame = match table[index].frame() {
            Ok(frame) => frame,
            Err(FrameError::FrameNotPresent) => {
                let span = (1u64 << shift) - 1;
                return Walk::Absent((page.start_address().as_u64() | span).saturating_add(1));
            }
            Err(FrameError::HugeFrame) => return Walk::Huge,
        };
        // Safety: these are live intermediate tables reached under the owning
        // page table's lock; `frame()` rejects absent and huge-page entries.
        table = unsafe { &mut *frame_to_pointer::<M>(frame) };
    }
    Walk::Leaf(&mut table[page.p1_index()])
}

/// A huge page that [`for_each_leaf`] met, which no user table maps: a bug.
struct HugePage;

/// Calls `f` with each page of `pages` that has a leaf entry, and that entry,
/// for at most `limit` steps (a leaf, or the span of an absent table, skipped
/// whole), leaving the rest in `pages`. Stops at a huge page, which it leaves
/// first in `pages`.
fn for_each_leaf<M: MemoryProvider>(
    p4: &mut PageTable,
    pages: &mut x86_64::structures::paging::page::PageRange<Size4KiB>,
    limit: usize,
    f: impl FnMut(Page<Size4KiB>, &mut PageTableEntry),
) -> Result<(), HugePage> {
    let mut steps = 0;
    for_each_leaf_counted::<M>(p4, pages, limit, &mut steps, f)
}

/// [`for_each_leaf`], adding the steps it took to `steps`.
fn for_each_leaf_counted<M: MemoryProvider>(
    p4: &mut PageTable,
    pages: &mut x86_64::structures::paging::page::PageRange<Size4KiB>,
    limit: usize,
    steps: &mut usize,
    mut f: impl FnMut(Page<Size4KiB>, &mut PageTableEntry),
) -> Result<(), HugePage> {
    let mut leaves = 0;
    while leaves < limit && !pages.is_empty() {
        let page = pages.start;
        match leaf_entry::<M>(p4, page) {
            Walk::Leaf(entry) => {
                pages.start = page + 1;
                leaves += 1;
                f(page, entry);
            }
            Walk::Absent(next) if next < pages.end.start_address().as_u64() => {
                pages.start = Page::containing_address(VirtAddr::new(next));
                leaves += 1;
            }
            Walk::Absent(_) => {
                pages.start = pages.end;
                leaves += 1;
            }
            Walk::Huge => {
                litebox_util_log::error!(addr:? = page.start_address(); "BUG: a huge page in a user range");
                *steps += leaves;
                return Err(HugePage);
            }
        }
    }
    *steps += leaves;
    Ok(())
}

/// The table that `entry`, of a table of the user slots, points to; `None`
/// if absent, or a huge page, which no user table maps.
///
/// # Safety
///
/// `entry` must be of a live table of `M`'s frames whose subtree only the
/// caller reaches (no other table links the table it points to).
unsafe fn next_table<M: MemoryProvider>(entry: &mut PageTableEntry) -> Option<&mut PageTable> {
    if entry.flags().contains(PageTableFlags::HUGE_PAGE) {
        litebox_util_log::error!("BUG: huge pages are not supported");
        debug_assert!(false, "huge pages are not supported");
        return None;
    }
    let frame = entry.frame().ok()?;
    // Safety: the caller's; a present entry of a table points to a table.
    Some(unsafe { &mut *frame_to_pointer::<M>(frame) })
}

/// The P1 table of the user slots of the table at `p4` at `indices` (P4, P3,
/// P2), with fresh tables for those missing on the way.
///
/// # Safety
///
/// `p4` must be a live table of `M`'s frames whose user tables only the
/// caller reaches until it drops the result (no other table links them).
///
/// # Errors
///
/// `OutOfMemory`, for a fresh table.
unsafe fn p1_or_new<M: MemoryProvider>(
    p4: &mut PageTable,
    indices: [usize; 3],
) -> Result<&mut PageTable, page_mgmt::AllocationError> {
    // ACCESSED and DIRTY are preset in parent entries, so the page walker
    // never has to set them; it sets a leaf's (see `vmflags_to_pteflags`).
    let table_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::ACCESSED
        | PageTableFlags::DIRTY;
    let mut table = p4;
    for index in indices {
        let entry = &mut table[index];
        if entry.is_unused() {
            let frame = PageTableAllocator::<M>::allocate_frame()
                .ok_or(page_mgmt::AllocationError::OutOfMemory)?;
            entry.set_frame(frame, table_flags);
        }
        // Safety: the caller's; a fresh frame is an empty table.
        table = unsafe { next_table::<M>(entry) }.expect("a user table maps no huge page");
    }
    Ok(table)
}

/// Calls `f` with each leaf entry of the user PML4 slots (below
/// [`USER_PML4_END`]) and its page.
fn for_each_user_leaf<M: MemoryProvider>(
    p4: &mut PageTable,
    mut f: impl FnMut(Page<Size4KiB>, &mut PageTableEntry),
) {
    for (p4_index, p4_entry) in p4.iter_mut().enumerate().take(USER_PML4_END) {
        // Safety: a live intermediate table of the page table whose P4 the
        // caller holds exclusively.
        let Some(p3) = (unsafe { next_table::<M>(p4_entry) }) else {
            continue;
        };
        for (p3_index, p3_entry) in p3.iter_mut().enumerate() {
            // Safety: as above.
            let Some(p2) = (unsafe { next_table::<M>(p3_entry) }) else {
                continue;
            };
            for (p2_index, p2_entry) in p2.iter_mut().enumerate() {
                // Safety: as above.
                let Some(p1) = (unsafe { next_table::<M>(p2_entry) }) else {
                    continue;
                };
                for (p1_index, p1_entry) in p1.iter_mut().enumerate() {
                    let address = (p4_index << PML4_SHIFT)
                        | (p3_index << P3_SHIFT)
                        | (p2_index << P2_SHIFT)
                        | (p1_index << PAGE_SHIFT);
                    let page = Page::from_start_address(VirtAddr::new(address as u64))
                        .expect("lower-half indices make an aligned canonical address");
                    f(page, p1_entry);
                }
            }
        }
    }
}

/// Drops one owner's hold on `frame` (see [`MemoryProvider::share_count`]),
/// freeing it unless another owner holds it: a user leaf, mapped with
/// `flags`, that no longer maps it, or a shared memory, with [`SHARED`], that
/// no longer has it.
///
/// # Safety
///
/// No access or stale translation through that owner may remain.
pub(crate) unsafe fn release_user_frame<M: MemoryProvider>(
    frame: PhysFrame,
    flags: PageTableFlags,
) {
    // Safety: an owner's frame, so RAM's, counted as this module does.
    let count = || unsafe { M::share_count(frame) };
    // Acquire-release: every owner's accesses come before the free.
    if flags.intersects(COW | SHARED)
        && count()
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                count.checked_sub(1)
            })
            .is_ok()
    {
        return;
    }
    // Safety: the leaf was the frame's only one, and the caller guarantees
    // nothing reaches it through it anymore.
    unsafe { PageTableAllocator::<M>::new().deallocate_frame(frame) };
}

/// Maps `page`, which has no leaf, to a fresh, zeroed frame with `flags`;
/// the frame.
///
/// # Safety
///
/// `page` must be user memory its owner may access as `flags` allow.
unsafe fn map_fresh_frame<M: MemoryProvider>(
    inner: &mut MappedPageTable<'_, FrameMapping<M>>,
    page: Page<Size4KiB>,
    flags: PageTableFlags,
) -> Result<PhysFrame, PageFaultError> {
    let mut allocator = PageTableAllocator::<M>::new();
    let frame =
        PageTableAllocator::<M>::allocate_frame().ok_or(PageFaultError::AllocationFailed)?;
    // ACCESSED and DIRTY are preset in parent entries, so the page walker
    // never has to set them; it sets a leaf's (see `vmflags_to_pteflags`).
    let table_flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::ACCESSED
        | PageTableFlags::DIRTY;
    // Safety: `frame` is fresh and exclusively owned, and the caller may map
    // `page` so.
    match unsafe { inner.map_to_with_table_flags(page, frame, flags, table_flags, &mut allocator) }
    {
        // A newly present entry needs no flush.
        Ok(flush) => {
            flush.ignore();
            Ok(frame)
        }
        Err(e) => {
            // Safety: never mapped.
            unsafe { allocator.deallocate_frame(frame) };
            match e {
                MapToError::PageAlreadyMapped(_) => unreachable!(),
                MapToError::ParentEntryHugePage => Err(PageFaultError::HugePage),
                MapToError::FrameAllocationFailed => Err(PageFaultError::AllocationFailed),
            }
        }
    }
}

pub(crate) struct X64PageTable<'a, M: MemoryProvider, const ALIGN: usize> {
    inner: KernelMutex<MappedPageTable<'a, FrameMapping<M>>>,
    /// For CR3 and shootdowns, without `inner`.
    p4: PhysFrame,
    /// See [`tlb::Cpus`]; never set for the base and trampoline tables.
    cpus: tlb::Cpus,
    /// The ranges of [`Self::pin`] and [`Self::pin_lazily`]: their frames are
    /// never shared.
    pinned: KernelMutex<Vec<Range<usize>>>,
    /// Taken under `inner`.
    zapping: KernelMutex<Zapping>,
}

struct FrameMapping<M: MemoryProvider> {
    _provider: core::marker::PhantomData<M>,
}

// Safety: page-table frames come from `M`, whose memory is in the kernel
// mapping, so `pa_to_va` yields a valid pointer to each table.
unsafe impl<M: MemoryProvider> PageTableFrameMapping for FrameMapping<M> {
    fn frame_to_pointer(&self, frame: PhysFrame) -> *mut PageTable {
        frame_to_pointer::<M>(frame)
    }
}

// Safety: `allocate_frame` returns fresh, exclusively owned frames from `M`.
unsafe impl<M: MemoryProvider> FrameAllocator<Size4KiB> for PageTableAllocator<M> {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        Self::allocate_frame()
    }
}

impl<M: MemoryProvider> FrameDeallocator<Size4KiB> for PageTableAllocator<M> {
    unsafe fn deallocate_frame(&mut self, frame: PhysFrame<Size4KiB>) {
        let vaddr = M::pa_to_va(frame.start_address());
        // Safety: the caller passes a frame from `allocate_frame`, i.e., an
        // order-0 allocation from `M`, that is no longer used.
        unsafe { M::mem_free_pages(vaddr.as_mut_ptr(), 0) };
    }
}

/// A user leaf's flags for `values`. Its ACCESSED and DIRTY are not tracked,
/// so the kernel's changes of the leaf's flags may discard them.
pub(crate) fn vmflags_to_pteflags(values: VmFlags) -> PageTableFlags {
    let mut flags = PageTableFlags::empty();
    if values.intersects(VmFlags::VM_ACCESS_FLAGS) {
        flags |= PageTableFlags::USER_ACCESSIBLE | PageTableFlags::PRESENT;
    } else {
        flags |= PROT_NONE;
    }
    if values.contains(VmFlags::VM_WRITE) {
        flags |= PageTableFlags::WRITABLE;
    }
    if !values.contains(VmFlags::VM_EXEC) {
        flags |= PageTableFlags::NO_EXECUTE;
    }
    if values.contains(VmFlags::VM_SHARED) {
        flags |= SHARED;
    }
    flags
}

#[derive(Clone, Copy)]
pub(crate) struct UnmapOptions {
    /// Must be false for frames owned elsewhere, including stack guards.
    pub(crate) free_frames: bool,
    /// May be false only for a table that no CPU uses, now or ever again.
    pub(crate) flush_tlb: bool,
    /// Must be false for shared intermediate tables, and for a table that a
    /// CPU uses: no shootdown follows, so the CPU may still walk cached
    /// upper-level entries into the freed tables.
    pub(crate) free_empty_tables: bool,
}

impl UnmapOptions {
    pub(crate) const RELEASE: Self = Self {
        free_frames: true,
        flush_tlb: true,
        free_empty_tables: false,
    };
    pub(crate) const KEEP_FRAMES: Self = Self {
        free_frames: false,
        flush_tlb: true,
        free_empty_tables: false,
    };
}

impl<M: MemoryProvider, const ALIGN: usize> X64PageTable<'_, M, ALIGN> {
    /// # Safety
    ///
    /// `range` must be user address space the caller may map with `flags`, and
    /// nothing may be mapped in it yet.
    ///
    /// # Errors
    ///
    /// `OutOfMemory` if populating runs out of frames; the pages populated so
    /// far are unmapped again.
    pub(crate) unsafe fn map_pages(
        &self,
        range: PageRange<ALIGN>,
        flags: VmFlags,
        populate_pages: bool,
    ) -> Result<UserMutPtr<u8>, page_mgmt::AllocationError> {
        self.assert_unpinned(range);
        if populate_pages {
            let flags = vmflags_to_pteflags(flags);
            for addr in range {
                let page =
                    Page::<Size4KiB>::from_start_address(VirtAddr::new(addr as u64)).unwrap();
                // Safety: the caller may map `range` with `flags`.
                match unsafe {
                    PageTableImpl::handle_page_fault(self, page, flags, PageFaultErrorCode::empty())
                } {
                    Ok(()) => {}
                    Err(PageFaultError::AllocationFailed) => {
                        if addr != range.start() {
                            let populated = PageRange::new(range.start(), addr)
                                .expect("a nonempty prefix of an aligned range is aligned");
                            // Safety: mapped above and not yet handed out.
                            unsafe { self.unmap_pages(populated, UnmapOptions::RELEASE) }
                                .expect("unmapping an aligned range cannot fail");
                        }
                        return Err(page_mgmt::AllocationError::OutOfMemory);
                    }
                    // This table has no huge pages, and `range` was unmapped.
                    Err(e) => panic!("BUG: populating {addr:#x}: {e:?}"),
                }
            }
        }
        Ok(UserMutPtr::from_ptr(range.start() as *mut u8))
    }

    /// First revokes the present leaves of `range`, which keep their frames
    /// as `PROT_NONE` ones do, so that one shootdown covers them all, then
    /// removes the leaves, freeing their frames a batch at a time.
    ///
    /// # Errors
    ///
    /// `Unaligned` if `range` is not page-aligned, or if it holds a huge page,
    /// which no user table maps; then the leaves before it may be revoked or
    /// removed.
    ///
    /// # Safety
    ///
    /// Nothing may use the pages it unmaps, and the caller must serialize it
    /// with any other call that changes leaves of `range` (e.g.,
    /// `mprotect_pages`, which could make a revoked leaf present again, or
    /// another unmap, which could free its frame before the shootdown).
    /// Without `flush_tlb`, no CPU may use the table, now or ever again, as
    /// stale TLB entries may still reach the freed frames.
    pub(crate) unsafe fn unmap_pages(
        &self,
        range: PageRange<ALIGN>,
        options: UnmapOptions,
    ) -> Result<(), page_mgmt::DeallocationError> {
        /// Steps (leaf entries, or spans of absent tables skipped whole)
        /// walked per hold of `inner`, so at most the leaves freed per batch.
        const UNMAP_BATCH: usize = 512;
        if range.is_empty() {
            return Ok(());
        }
        self.assert_unpinned(range);
        let start = Page::<Size4KiB>::from_start_address(VirtAddr::new(range.start() as _))
            .or(Err(page_mgmt::DeallocationError::Unaligned))?;
        let end = Page::<Size4KiB>::from_start_address(VirtAddr::new(range.end() as _))
            .or(Err(page_mgmt::DeallocationError::Unaligned))?;
        let mut allocator = PageTableAllocator::<M>::new();

        if options.flush_tlb {
            // A batch at a time under `inner`, a temporary of each walk: not
            // `Self::change_leaves`, which would hold it across the range.
            let mut stale = Stale::default();
            let mut rest = Page::range(start, end);
            let mut revoked = Ok(());
            while revoked.is_ok() && !rest.is_empty() {
                let mut inner = self.inner.lock();
                // A shrink's leaves taken out here may still be cached.
                stale.join(self.zapping.lock().pages);
                revoked = for_each_leaf::<M>(
                    inner.level_4_table_mut(),
                    &mut rest,
                    UNMAP_BATCH,
                    |page, entry| {
                        let flags = entry.flags();
                        if flags.contains(PageTableFlags::PRESENT) {
                            entry.set_flags((flags - PageTableFlags::PRESENT) | PROT_NONE);
                            stale.add(page);
                        }
                    },
                );
            }
            self.flush(stale);
            revoked.map_err(|HugePage| page_mgmt::DeallocationError::Unaligned)?;
        }
        let mut rest = Page::range(start, end);
        while !rest.is_empty() {
            let mut unmapped: ArrayVec<PageTableEntry, UNMAP_BATCH> = ArrayVec::new();
            let mut inner = self.inner.lock();
            let removed = for_each_leaf::<M>(
                inner.level_4_table_mut(),
                &mut rest,
                UNMAP_BATCH,
                |_, entry| {
                    if entry.is_unused() {
                        return;
                    }
                    debug_assert!(
                        !(options.flush_tlb && entry.flags().contains(PageTableFlags::PRESENT)),
                        "a revoked leaf made present again"
                    );
                    unmapped.push(entry.clone());
                    entry.set_unused();
                },
            );
            drop(inner);
            if options.free_frames {
                for entry in unmapped {
                    let frame = PhysFrame::containing_address(entry.addr());
                    // Safety: unmapped, and flushed (or never used again);
                    // the caller guarantees nothing else uses it.
                    unsafe { release_user_frame::<M>(frame, entry.flags()) };
                }
            }
            removed.map_err(|HugePage| page_mgmt::DeallocationError::Unaligned)?;
        }

        if options.free_empty_tables {
            debug_assert!(
                self.cpus.is_empty(),
                "tables freed from a page table in use"
            );
            // Safety: all leaf entries in the range have been unmapped above;
            // the caller guarantees this VA range is no longer in use.
            unsafe {
                self.inner
                    .lock()
                    .clean_up_addr_range(Page::range_inclusive(start, end - 1u64), &mut allocator);
            }
        }

        Ok(())
    }

    /// Flushes the `stale` translations of the leaves the caller changed, on
    /// every CPU that may cache them (see [`tlb`]); the base table's only on
    /// the calling CPU. Not under `inner`, nor any other spin lock; before
    /// freeing the leaves' old frames.
    fn flush(&self, stale: Stale) {
        if let Some(pages) = stale.0 {
            M::flush_tlb(&self.cpus, self.p4, pages);
        }
    }

    /// Has `f` change leaves under `inner`, adding those other CPUs may cache
    /// stale to its `Stale`, then flushes those (see [`Self::flush`]), with
    /// `inner` released, and any lock `f` took.
    fn change_leaves<R>(
        &self,
        f: impl FnOnce(&mut MappedPageTable<'_, FrameMapping<M>>, &mut Stale) -> R,
    ) -> R {
        let mut stale = Stale::default();
        let mut inner = self.inner.lock();
        let result = f(&mut inner, &mut stale);
        // A shrink's leaves taken out here may still be cached.
        stale.join(self.zapping.lock().pages);
        drop(inner);
        self.flush(stale);
        result
    }

    /// # Errors
    ///
    /// `Unaligned` if `range` is not page-aligned, and `PlatformFailure` if
    /// it holds a huge page, which no user table maps; then the leaves before
    /// it may be changed.
    pub(crate) unsafe fn mprotect_pages(
        &self,
        range: PageRange<ALIGN>,
        new_flags: VmFlags,
    ) -> Result<(), page_mgmt::PermissionUpdateError> {
        self.assert_unpinned(range);
        let start = VirtAddr::new(range.start() as _);
        let end = VirtAddr::new(range.end() as _);
        let new_flags = vmflags_to_pteflags(new_flags) & Self::MPROTECT_PTE_MASK;
        let start: Page<Size4KiB> =
            Page::from_start_address(start).or(Err(page_mgmt::PermissionUpdateError::Unaligned))?;
        let end: Page<Size4KiB> = Page::containing_address(end - 1);

        // Stale TLB entries may keep the old permissions (see `needs_flush`).
        self.change_leaves(|inner, stale| {
            for_each_leaf::<M>(
                inner.level_4_table_mut(),
                &mut Page::range(start, end + 1),
                usize::MAX,
                |page, entry| {
                    if entry.is_unused() {
                        return;
                    }
                    let flags = entry.flags();
                    // A shared frame becomes writable only through a write fault.
                    let new_flags = if flags.contains(COW) {
                        new_flags - PageTableFlags::WRITABLE
                    } else {
                        new_flags
                    };
                    let old_flags = flags & Self::MPROTECT_PTE_MASK;
                    if old_flags != new_flags {
                        // Retains the owned frame, including PROT_NONE leaves;
                        // stale translations are flushed once done.
                        entry.set_flags((flags & !Self::MPROTECT_PTE_MASK) | new_flags);
                        if needs_flush(old_flags, new_flags) {
                            stale.add(page);
                        }
                    }
                },
            )
        })
        .map_err(|HugePage| page_mgmt::PermissionUpdateError::PlatformFailure)
    }

    /// Only private frames can be pinned. In particular, shrinking shared
    /// memory can remove writable leaves via [`Self::zap_shmem_leaves`].
    fn pinnable(flags: PageTableFlags) -> bool {
        flags.contains(
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE | PageTableFlags::WRITABLE,
        ) && !flags.intersects(COW | SHARED | SHMEM)
    }

    /// Returns the frames of `range` if all are private, present, user-accessible
    /// and writable. [`Self::clone_user_mappings`] skips them until [`Self::unpin`].
    pub(crate) fn pin(&self, range: PageRange<ALIGN>) -> Option<Box<[PhysFrame]>> {
        let inner = self.inner.lock();
        let frames = range
            .into_iter()
            .map(|addr| match inner.translate(VirtAddr::new(addr as u64)) {
                TranslateResult::Mapped {
                    frame: MappedFrame::Size4KiB(frame),
                    offset: _,
                    flags,
                } if Self::pinnable(flags) => Some(frame),
                _ => None,
            })
            .collect::<Option<Box<_>>>()?;
        self.pinned.lock().push(range.start()..range.end());
        Some(frames)
    }

    /// Ends one [`Self::pin`] of `range`.
    pub(crate) fn unpin(&self, range: PageRange<ALIGN>) {
        let mut pinned = self.pinned.lock();
        let index = pinned
            .iter()
            .position(|pin| *pin == (range.start()..range.end()))
            .expect("unpinning a pinned range");
        pinned.swap_remove(index);
    }

    /// Checks existing pins only. The spin lock cannot span a TLB shootdown.
    #[track_caller]
    fn assert_unpinned(&self, range: PageRange<ALIGN>) {
        let range = range.start()..range.end();
        let overlaps = self
            .pinned
            .lock()
            .iter()
            .any(|pin| pin.start < range.end && range.start < pin.end);
        assert!(!overlaps, "{range:#x?} overlaps pinned pages");
    }

    /// Pins `range` as [`Self::pin`] does, but its pages need not be present:
    /// [`Self::pinned_frame`] finds each, populating it if it has no leaf.
    ///
    /// # Safety
    ///
    /// Serialize pin acquisition with overlapping mapping changes and keep
    /// the mapping stable until [`Self::unpin`]. The owner must be allowed
    /// to populate absent leaves with private read-write pages.
    pub(crate) unsafe fn pin_lazily(&self, range: PageRange<ALIGN>) {
        self.pinned.lock().push(range.start()..range.end());
    }

    /// The frame of `page`, if private and writable, or, if it has no leaf,
    /// populated so. Walks the table through the kernel mapping, so with
    /// whichever table is current.
    ///
    /// # Safety
    ///
    /// `page` must be in a range [pinned lazily](Self::pin_lazily) until this
    /// returns, so that, if it has no leaf, its owner may map it read-write
    /// (asserted to be pinned in debug builds).
    ///
    /// # Errors
    ///
    /// `AllocationFailed` if populating runs out of frames, and `AccessError`
    /// if the existing mapping is not private and writable.
    pub(crate) unsafe fn pinned_frame(
        &self,
        page: Page<Size4KiB>,
    ) -> Result<PhysFrame, PageFaultError> {
        let address: usize = page.start_address().as_u64().trunc();
        debug_assert!(
            self.pinned
                .lock()
                .iter()
                .any(|range| range.contains(&address)),
            "page {address:#x} is not pinned"
        );
        let mut inner = self.inner.lock();
        match inner.translate(page.start_address()) {
            TranslateResult::Mapped {
                frame: MappedFrame::Size4KiB(frame),
                offset: _,
                flags,
            } if Self::pinnable(flags) => Ok(frame),
            TranslateResult::NotMapped => {
                let flags = vmflags_to_pteflags(VmFlags::VM_READ | VmFlags::VM_WRITE);
                // Safety: the caller's page is pinned lazily and has no leaf,
                // so its owner may map it read-write (see `pin_lazily`).
                unsafe { map_fresh_frame(&mut inner, page, flags) }
            }
            _ => Err(PageFaultError::AccessError("page not pinnable")),
        }
    }

    /// Maps every user leaf of `self` but those of pinned ranges (see
    /// [`Self::pin`]) and of shared memory ([`SHMEM`]) in `dst`, which has
    /// none. Shared memory faults back in, as Linux's `vma_needs_copy` skips
    /// shared file mappings, once `dst` is attached to it: a leaf copied
    /// before could escape a shrink. Pinned ranges are the
    /// kernel's (e.g., a broker control ring), and `dst`'s owner maps its own.
    /// Any other frame is shared: both leaves map it, [`SHARED`] ones as they
    /// are, and the rest [`COW`] (and so not writable). A P1 table at a time.
    ///
    /// # Errors
    ///
    /// `OutOfMemory`, for frames of `dst`'s page tables; `dst` then maps only
    /// some of the leaves, which dropping it releases.
    pub(crate) fn clone_user_mappings(&self, dst: &Self) -> Result<(), page_mgmt::AllocationError> {
        let pinned = self.pinned.lock().clone();
        // The leaves made read-only may be cached writable.
        self.change_leaves(|src, stale| {
            let mut dst = dst.inner.lock();
            let dst = dst.level_4_table_mut();
            let p4_entries = src.level_4_table_mut().iter_mut().enumerate();
            for (p4_index, p4_entry) in p4_entries.take(USER_PML4_END) {
                // Safety: `src`'s tables, this call's under its lock.
                let Some(p3) = (unsafe { next_table::<M>(p4_entry) }) else {
                    continue;
                };
                for (p3_index, p3_entry) in p3.iter_mut().enumerate() {
                    // Safety: as above.
                    let Some(p2) = (unsafe { next_table::<M>(p3_entry) }) else {
                        continue;
                    };
                    for (p2_index, p2_entry) in p2.iter_mut().enumerate() {
                        // Safety: as above.
                        let Some(p1) = (unsafe { next_table::<M>(p2_entry) }) else {
                            continue;
                        };
                        let address = |p1_index: usize| {
                            (p4_index << PML4_SHIFT)
                                | (p3_index << P3_SHIFT)
                                | (p2_index << P2_SHIFT)
                                | (p1_index << PAGE_SHIFT)
                        };
                        let cloned = |p1_index, entry: &PageTableEntry| {
                            let addr = address(p1_index);
                            !(entry.is_unused()
                                || entry.flags().contains(SHMEM)
                                || pinned.iter().any(|range| range.contains(&addr)))
                        };
                        let Some(first) = p1.iter().enumerate().position(|(i, e)| cloned(i, e))
                        else {
                            continue;
                        };
                        // Safety: `dst`'s, under its lock: a new table, which
                        // nothing else reaches until registered, and whose
                        // tables come from `M`, fresh.
                        let copy = unsafe { p1_or_new::<M>(dst, [p4_index, p3_index, p2_index]) }?;
                        for (p1_index, entry) in p1.iter_mut().enumerate().skip(first) {
                            if !cloned(p1_index, entry) {
                                continue;
                            }
                            let flags = if entry.flags().contains(SHARED) {
                                entry.flags()
                            } else {
                                (entry.flags() | COW) - PageTableFlags::WRITABLE
                            };
                            let frame = PhysFrame::containing_address(entry.addr());
                            // Safety: a leaf's frame, so RAM's, counted as
                            // this module does.
                            let count = unsafe { M::share_count(frame) };
                            // Relaxed: nothing reaches `dst` before it is
                            // registered. No overflow: shared memory skipped,
                            // a table maps a frame once at most, and owns a
                            // frame of RAM itself.
                            count.fetch_add(1, Ordering::Relaxed);
                            copy[p1_index].set_addr(entry.addr(), flags);
                            // Only those made read-only: shared memory's keep
                            // their flags, and those already read-only only
                            // gain `COW`, which no CPU uses.
                            if entry
                                .flags()
                                .contains(PageTableFlags::PRESENT | PageTableFlags::WRITABLE)
                                && !flags.contains(PageTableFlags::WRITABLE)
                            {
                                let addr = VirtAddr::new(address(p1_index) as u64);
                                stale.add(Page::containing_address(addr));
                            }
                            entry.set_flags(flags);
                        }
                    }
                }
            }
            Ok(())
        })
    }

    /// Whether `page` has a present leaf allowing the access: a fault on it
    /// came through a stale translation (see [`needs_flush`]).
    pub(crate) fn allows(&self, page: Page<Size4KiB>, write: bool) -> bool {
        match self.inner.lock().translate(page.start_address()) {
            TranslateResult::Mapped { flags, .. } => {
                flags.contains(PageTableFlags::PRESENT)
                    && (!write || flags.contains(PageTableFlags::WRITABLE))
            }
            _ => false,
        }
    }

    /// Maps `page`, which has no leaf, to a shared memory's `frame`, as a leaf
    /// counted as one more owner of it; a leaf there denies the access (see
    /// [`Self::allows`]).
    ///
    /// # Safety
    ///
    /// The access must be allowed, serialized as
    /// [`PageTableImpl::handle_page_fault`] requires, and the memory must hold
    /// `frame` meanwhile.
    pub(crate) unsafe fn map_shmem_frame(
        &self,
        page: Page<Size4KiB>,
        frame: PhysFrame,
        flags: PageTableFlags,
    ) -> Result<(), PageFaultError> {
        let mut inner = self.inner.lock();
        if !matches!(
            inner.translate(page.start_address()),
            TranslateResult::NotMapped
        ) {
            return Err(PageFaultError::AccessError("a leaf denies the access"));
        }
        let mut allocator = PageTableAllocator::<M>::new();
        // As in `map_fresh_frame`.
        let table_flags = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::USER_ACCESSIBLE
            | PageTableFlags::ACCESSED
            | PageTableFlags::DIRTY;
        // Safety: RAM's frame, counted as this module does.
        let count = unsafe { M::share_count(frame) };
        // Relaxed: the memory holds the frame meanwhile. A table may map a
        // page of the memory at many addresses, so this may overflow.
        count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| c.checked_add(1))
            .map_err(|_| PageFaultError::AllocationFailed)?;
        // Safety: `page` has no leaf, the caller may map it with `flags`, and
        // the leaf is counted as one more owner of `frame`.
        match unsafe {
            inner.map_to_with_table_flags(
                page,
                frame,
                flags | SHARED | SHMEM,
                table_flags,
                &mut allocator,
            )
        } {
            // A newly present entry needs no flush.
            Ok(flush) => {
                flush.ignore();
                Ok(())
            }
            Err(error) => {
                count.fetch_sub(1, Ordering::Relaxed);
                match error {
                    MapToError::FrameAllocationFailed => Err(PageFaultError::AllocationFailed),
                    MapToError::ParentEntryHugePage => Err(PageFaultError::HugePage),
                    MapToError::PageAlreadyMapped(_) => unreachable!("checked above"),
                }
            }
        }
    }

    /// Takes the [`SHMEM`] leaves of the memory's pages `indexes` in `views`
    /// (ascending ranges, each with where the memory's byte 0 maps) that
    /// `removed` accepts out into `zapped`, as Linux's `unmap_mapping_range`
    /// zaps them, recording them as [`Zapping`] until [`Self::release_zapped`].
    /// Walks from `from`, a step per view and per [`for_each_leaf`] step, until
    /// `zapped` is full or `budget` steps; returns where to resume.
    pub(crate) fn zap_shmem_leaves(
        &self,
        views: impl Iterator<Item = (Range<usize>, usize)>,
        indexes: &Range<u64>,
        removed: impl Fn(u64, PhysFrame) -> bool,
        from: usize,
        mut budget: usize,
        zapped: &mut Zapped,
    ) -> Option<usize> {
        let mut inner = self.inner.lock();
        let mut resume = None;
        for (range, base) in views {
            if range.end <= from {
                continue;
            }
            if budget == 0 || zapped.leaves.is_full() {
                resume = Some(range.start.max(from));
                break;
            }
            budget -= 1;
            let Some(clipped) = clip(range.start.max(from)..range.end, base, indexes) else {
                continue;
            };
            let mut pages = page_range(&clipped);
            // Rounds of at most the slots left, as a step takes at most one.
            let mut walk = Ok(());
            while walk.is_ok() && !pages.is_empty() {
                let limit = budget.min(zapped.leaves.remaining_capacity());
                if limit == 0 {
                    break;
                }
                let mut steps = 0;
                // Huge pages are never in user tables (the walk logs one).
                walk = for_each_leaf_counted::<M>(
                    inner.level_4_table_mut(),
                    &mut pages,
                    limit,
                    &mut steps,
                    |page, entry| {
                        let flags = entry.flags();
                        let frame = PhysFrame::containing_address(entry.addr());
                        if flags.contains(SHMEM) && removed(shmem_index(page, base), frame) {
                            zapped.leaves.push(entry.clone());
                            entry.set_unused();
                            zapped.pages.add(page);
                        }
                    },
                );
                budget = budget.saturating_sub(steps);
            }
            if walk.is_ok() && !pages.is_empty() {
                resume = Some(pages.start.start_address().as_u64().trunc());
                break;
            }
        }
        if zapped.pages.0.is_some() {
            let mut zapping = self.zapping.lock();
            zapping.pages.join(zapped.pages);
            zapping.batches += 1;
        }
        resume
    }

    /// Shoots down the leaves of `zapped`, then releases their frames: holding
    /// no lock.
    pub(crate) fn release_zapped(&self, zapped: Zapped) {
        if zapped.pages.0.is_none() {
            return;
        }
        self.flush(zapped.pages);
        {
            let mut zapping = self.zapping.lock();
            zapping.batches -= 1;
            if zapping.batches == 0 {
                zapping.pages = Stale::default();
            }
        }
        for entry in zapped.leaves {
            let frame = PhysFrame::containing_address(entry.addr());
            // Safety: taken out of the table, and flushed.
            unsafe { release_user_frame::<M>(frame, entry.flags()) };
        }
    }

    /// Maps `frame_range` at `PA + offset`: frames in `text` RX, in
    /// `read_only` R/NX, the rest RW/NX, and global in the kernel slots.
    /// Requires an inactive table (in the kernel slots, one first loaded with
    /// PGE clear), or addresses that nothing mapped before (so no CPU caches
    /// them). Kernel mappings must not demand-fault.
    ///
    /// # Safety
    ///
    /// The frames stay allocated while the mapping lives, and their memory is
    /// not accessed through this mapping while a reference to it obtained
    /// through another mapping (e.g., the direct map) lives, or the reverse.
    pub(crate) unsafe fn map_kernel(
        &self,
        frame_range: PhysFrameRange<Size4KiB>,
        offset: u64,
        text: &Range<PhysAddr>,
        read_only: &Range<PhysAddr>,
    ) -> Result<(), MapToError<Size4KiB>> {
        let mut allocator = PageTableAllocator::<M>::new();
        // Parent entries are permissive; leaves carry the restrictions.
        // ACCESSED and DIRTY are preset in parent entries only: the page
        // walker sets a kernel leaf's itself, once.
        let table_flags = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::ACCESSED
            | PageTableFlags::DIRTY;

        let mut inner = self.inner.lock();
        for frame in frame_range {
            let page =
                Page::from_start_address(VirtAddr::new(frame.start_address().as_u64() + offset))
                    .expect("frames are page-aligned");
            let mut flags = if text.contains(&frame.start_address()) {
                PageTableFlags::PRESENT
            } else if read_only.contains(&frame.start_address()) {
                PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE
            } else {
                PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE
            };
            flags.set(
                PageTableFlags::GLOBAL,
                usize::from(page.p4_index()) >= KERNEL_PML4_START,
            );
            // Safety: the caller's.
            unsafe {
                inner.map_to_with_table_flags(page, frame, flags, table_flags, &mut allocator)
            }?
            .ignore();
        }
        Ok(())
    }

    /// # Safety
    ///
    /// `page` is a page of the direct map (`PA + KERNEL_OFFSET`).
    pub(crate) unsafe fn remap_direct(&self, page: Page<Size4KiB>) {
        let frame = PhysFrame::containing_address(M::va_to_pa(page.start_address()));
        let mut inner = self.inner.lock();
        let Walk::Leaf(entry) = leaf_entry::<M>(inner.level_4_table_mut(), page) else {
            panic!("the tables of {page:?} are gone");
        };
        assert!(entry.is_unused(), "{page:?} is mapped");
        entry.set_frame(
            frame,
            PageTableFlags::PRESENT
                | PageTableFlags::WRITABLE
                | PageTableFlags::NO_EXECUTE
                | PageTableFlags::GLOBAL,
        );
    }

    #[cfg(debug_assertions)]
    pub(crate) fn is_present(&self, page: Page<Size4KiB>) -> bool {
        let mut inner = self.inner.lock();
        matches!(
            leaf_entry::<M>(inner.level_4_table_mut(), page),
            Walk::Leaf(entry) if entry.flags().contains(PageTableFlags::PRESENT)
        )
    }

    /// Gives the kernel PML4 slot holding `va` its P3 table now, as Linux
    /// preallocates its vmalloc area's: task tables share the kernel's slots
    /// as they are at creation, so they see later mappings in it.
    ///
    /// # Panics
    ///
    /// Panics if `va` is below the kernel slots or the frame allocation fails.
    pub(crate) fn preallocate_kernel_slot(&self, va: VirtAddr) {
        assert!(usize::from(va.p4_index()) >= KERNEL_PML4_START);
        let mut inner = self.inner.lock();
        let entry = &mut inner.level_4_table_mut()[va.p4_index()];
        if entry.is_unused() {
            let frame = PageTableAllocator::<M>::allocate_frame()
                .expect("Failed to allocate a kernel P3 table");
            entry.set_frame(
                frame,
                PageTableFlags::PRESENT
                    | PageTableFlags::WRITABLE
                    | PageTableFlags::ACCESSED
                    | PageTableFlags::DIRTY,
            );
        }
    }

    /// Maps device registers `frames` uncacheable at `start`, in the kernel
    /// tables that task tables share.
    ///
    /// # Safety
    ///
    /// The frames must be device registers, not RAM, and `start..` kernel
    /// address space in an existing kernel PML4 slot, used for nothing else.
    pub(crate) unsafe fn map_kernel_mmio(
        &self,
        start: Page<Size4KiB>,
        frames: PhysFrameRange<Size4KiB>,
    ) -> Result<(), MapToError<Size4KiB>> {
        debug_assert!(
            usize::from(start.p4_index()) >= KERNEL_PML4_START,
            "MMIO below the kernel slots, at {start:?}"
        );
        let mut allocator = PageTableAllocator::<M>::new();
        let table_flags = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::ACCESSED
            | PageTableFlags::DIRTY;
        // PCD and PWT select UC with the reset PAT.
        let flags = PageTableFlags::PRESENT
            | PageTableFlags::WRITABLE
            | PageTableFlags::NO_EXECUTE
            | PageTableFlags::NO_CACHE
            | PageTableFlags::WRITE_THROUGH
            | PageTableFlags::GLOBAL;
        let mut inner = self.inner.lock();
        for (page, frame) in Page::range(start, start + frames.count() as u64).zip(frames) {
            // Safety: device registers (the caller's contract), mapped only here.
            unsafe {
                inner.map_to_with_table_flags(page, frame, flags, table_flags, &mut allocator)
            }?
            // A newly present entry needs no flush.
            .ignore();
        }
        Ok(())
    }

    /// `None` if the frame allocation fails.
    pub(crate) fn new_top_level() -> Option<Self> {
        let frame = PageTableAllocator::<M>::allocate_frame()?;
        // Safety: a fresh zeroed frame is a valid, empty top-level table, owned
        // by the returned object.
        Some(unsafe { Self::init(frame.start_address()) })
    }

    /// Share `source`'s kernel P3/P2/P1 tables (see [`KERNEL_PML4_START`]).
    /// Entries already present in `self` are kept.
    pub(crate) fn copy_pml4_entries_from(&self, source: &Self) {
        let mut dst = self.inner.lock();
        let src = source.inner.lock();
        for (dst_entry, src_entry) in dst
            .level_4_table_mut()
            .iter_mut()
            .zip(src.level_4_table().iter())
            .skip(KERNEL_PML4_START)
        {
            if !src_entry.is_unused() && dst_entry.is_unused() {
                dst_entry.set_addr(src_entry.addr(), src_entry.flags());
            }
        }
    }

    /// Load this table into CR3, keeping the CR3 flags, and return the previous
    /// P4 frame. For a task table, see `PageTableManager::load_task`, which
    /// keeps [`Self::cpus`].
    ///
    /// # Safety
    ///
    /// The table must map the whole kernel (code, data, and stacks), with the
    /// base table's kernel-slot leaves, whose global translations outlive the
    /// load, as the base table and the tables sharing its kernel entries do.
    pub(crate) unsafe fn load(&self) -> PhysFrame {
        let (frame, flags) = x86_64::registers::control::Cr3::read();
        // Safety: the caller guarantees the table maps the kernel, so the
        // running code stays mapped.
        unsafe {
            x86_64::registers::control::Cr3::write(self.p4, flags);
        }

        frame
    }

    pub(crate) fn physical_frame(&self) -> PhysFrame {
        self.p4
    }

    /// The CPUs that may cache the table: see [`tlb::Cpus`].
    pub(crate) fn cpus(&self) -> &tlb::Cpus {
        &self.cpus
    }
}

impl<M: MemoryProvider, const ALIGN: usize> Drop for X64PageTable<'_, M, ALIGN> {
    /// Requires a prior non-PCID CR3 reload.
    fn drop(&mut self) {
        debug_assert!(self.cpus.is_empty(), "a page table dropped in use");
        let mut allocator = PageTableAllocator::<M>::new();
        let mut inner = self.inner.lock();
        for_each_user_leaf::<M>(inner.level_4_table_mut(), |page, entry| {
            let flags = entry.flags();
            let addr: usize = page.start_address().as_u64().trunc();
            if (crate::USER_ADDR_MIN..crate::USER_ADDR_MAX).contains(&addr)
                && flags.intersects(PageTableFlags::PRESENT | PROT_NONE)
            {
                let frame = PhysFrame::containing_address(entry.addr());
                // Safety: the table is being dropped, so nothing reaches the
                // frame through this leaf anymore.
                unsafe { release_user_frame::<M>(frame, flags) };
            } else if !entry.is_unused() {
                litebox_util_log::error!("BUG: leaking malformed task leaf during destruction");
                debug_assert!(false, "malformed task leaf during destruction");
            }
            entry.set_unused();
        });
        let start = Page::<Size4KiB>::containing_address(VirtAddr::new(0));
        let end = Page::<Size4KiB>::containing_address(VirtAddr::new(crate::KERNEL_OFFSET - 1));
        debug_assert_eq!(usize::from(end.p4_index()), KERNEL_PML4_START - 1);

        // Safety: the range covers only the private slots, whose tables only
        // this table uses.
        unsafe {
            inner.clean_up_addr_range(Page::range_inclusive(start, end), &mut allocator);
        }
        debug_assert!(
            inner
                .level_4_table()
                .iter()
                .take(KERNEL_PML4_START)
                .all(PageTableEntry::is_unused),
            "task page table dropped with live private mappings"
        );
        drop(inner);

        // Safety: owned P4 frame.
        unsafe { allocator.deallocate_frame(self.p4) };
    }
}

/// A write fault's copy of a frame shared copy-on-write, which the faulting
/// page's leaf, revoked, maps once flushed (see `handle_page_fault`).
struct PendingCopy {
    copy: PhysFrame,
    /// The frame the leaf mapped, to release then.
    shared: PhysFrame,
    /// The leaf's flags, as it mapped `shared`.
    flags: PageTableFlags,
}

impl<M: MemoryProvider, const ALIGN: usize> PageTableImpl<ALIGN> for X64PageTable<'_, M, ALIGN> {
    unsafe fn init(p4: PhysAddr) -> Self {
        assert!(p4.is_aligned(Size4KiB::SIZE));
        let frame = PhysFrame::from_start_address(p4).unwrap();
        let mapping = FrameMapping::<M> {
            _provider: core::marker::PhantomData,
        };
        let p4_va = mapping.frame_to_pointer(frame);
        // Safety: the caller passes a valid top-level table that outlives `Self`,
        // which owns all access to it.
        let p4 = unsafe { &mut *p4_va };
        X64PageTable {
            // Safety: `mapping` translates every frame of this table (see
            // `FrameMapping`).
            inner: KernelMutex::new(unsafe { MappedPageTable::new(p4, mapping) }),
            p4: frame,
            cpus: tlb::Cpus::default(),
            pinned: KernelMutex::new(Vec::new()),
            zapping: KernelMutex::new(Zapping::default()),
        }
    }

    #[cfg(test)]
    fn translate(&self, addr: VirtAddr) -> TranslateResult {
        self.inner.lock().translate(addr)
    }

    unsafe fn handle_page_fault(
        &self,
        page: Page<Size4KiB>,
        flags: PageTableFlags,
        error_code: PageFaultErrorCode,
    ) -> Result<(), PageFaultError> {
        // A write's copy of a shared frame, if it made one.
        let copied = self.change_leaves(|inner, stale| match inner.translate(page.start_address()) {
            TranslateResult::Mapped {
                frame,
                offset: _,
                flags: current,
            } => {
                if current.contains(PROT_NONE) {
                    return Err(PageFaultError::AccessError("PROT_NONE"));
                }
                // A leaf not present but as `PROT_NONE` is one a copy revoked
                // (see below), which the caller serializes this fault with.
                debug_assert!(
                    current.contains(PageTableFlags::PRESENT),
                    "a fault on a leaf revoked for a copy"
                );
                if error_code.contains(PageFaultErrorCode::CAUSED_BY_WRITE) {
                    if current.contains(PageTableFlags::WRITABLE) {
                        return Ok(None);
                    }
                    // The caller checked that `flags` allow the write.
                    if !current.contains(COW) || !flags.contains(PageTableFlags::WRITABLE) {
                        litebox_util_log::error!(addr:? = page.start_address(); "BUG: write fault on a read-only page");
                        return Err(PageFaultError::AccessError("write to a read-only page"));
                    }
                    let MappedFrame::Size4KiB(frame) = frame else {
                        return Err(PageFaultError::HugePage);
                    };
                    let Walk::Leaf(entry) = leaf_entry::<M>(inner.level_4_table_mut(), page) else {
                        unreachable!("a mapped page has a leaf");
                    };
                    // Acquire: the other leaves' accesses come before a
                    // take-over's.
                    // Safety: a leaf's frame, so RAM's; only read.
                    if unsafe { M::share_count(frame) }.load(Ordering::Acquire) != 0 {
                        let copy = PageTableAllocator::<M>::allocate_frame()
                            .ok_or(PageFaultError::AllocationFailed)?;
                        // Safety: both frames are whole pages in the kernel
                        // mapping, and the copy is fresh. No leaf maps the
                        // shared frame writable.
                        unsafe {
                            core::ptr::copy_nonoverlapping(
                                frame_to_pointer::<M>(frame).cast::<u8>(),
                                frame_to_pointer::<M>(copy).cast::<u8>(),
                                Size4KiB::SIZE.trunc(),
                            );
                        }
                        // No two CPUs may translate the page differently at
                        // once (see Linux's `wp_page_copy`): one still reading
                        // the shared frame would miss another's writes to the
                        // copy, yet see its later ones (e.g., a flag). So the
                        // leaf is revoked, keeping its frame (but not as
                        // `PROT_NONE`), until flushed, then maps the copy
                        // (below). Meanwhile, other CPUs' accesses that miss
                        // the TLB, or write, fault, and wait for this one (see
                        // the safety contract); reads through a translation
                        // still cached see the shared frame, the copy's bytes.
                        // A plain store: the hardware may set only ACCESSED in
                        // the read-only leaf, which the kernel does not track
                        // (see `vmflags_to_pteflags`).
                        entry.set_flags(current - PageTableFlags::PRESENT);
                        stale.add(page);
                        return Ok(Some(PendingCopy {
                            copy,
                            shared: frame,
                            flags: current,
                        }));
                    } else {
                        // No other leaf maps the frame anymore. The leaf has
                        // its mapping's permissions, `flags`, but `WRITABLE`
                        // (see `mprotect_pages`), so it only gains that, and
                        // loses `COW`, which the hardware ignores, and the
                        // untracked ACCESSED and DIRTY: no flush (see
                        // `needs_flush`).
                        let untracked = PageTableFlags::ACCESSED | PageTableFlags::DIRTY;
                        debug_assert!(
                            !needs_flush(current - COW - untracked, flags),
                            "a take-over from {current:?} to {flags:?} needs a flush"
                        );
                        entry.set_flags(flags);
                    }
                    return Ok(None);
                }

                if !error_code.contains(PageFaultErrorCode::PROTECTION_VIOLATION) {
                    return Ok(None);
                }

                #[cfg(debug_assertions)]
                todo!("Page fault on present page: {:#x}", page.start_address());
                #[cfg(not(debug_assertions))]
                {
                    litebox_util_log::error!(addr:? = page.start_address(); "page fault on a present page");
                    return Err(PageFaultError::AccessError("Page fault on present page"));
                }
            }
            TranslateResult::NotMapped => {
                // TODO: if it is file-backed, we need to read the page from file
                // Safety: the caller checked that the access is allowed.
                unsafe { map_fresh_frame(inner, page, flags) }?;
                Ok(None)
            }
            TranslateResult::InvalidFrameAddress(pa) => {
                #[cfg(debug_assertions)]
                todo!("Invalid frame address: {:#x}", pa);
                #[cfg(not(debug_assertions))]
                {
                    litebox_util_log::error!(pa:? = pa; "invalid frame address");
                    return Err(PageFaultError::AccessError("Invalid frame address"));
                }
            }
        })?;
        if let Some(PendingCopy {
            copy,
            shared,
            flags: current,
        }) = copied
        {
            let mut inner = self.inner.lock();
            let Walk::Leaf(entry) = leaf_entry::<M>(inner.level_4_table_mut(), page) else {
                unreachable!("a revoked leaf keeps its tables");
            };
            // Nothing else changed it (see the safety contract), but for
            // ACCESSED and DIRTY, which some CPUs may set even in a leaf that
            // is not present (Knights Landing's erratum).
            let untracked = PageTableFlags::ACCESSED | PageTableFlags::DIRTY;
            debug_assert_eq!(
                (entry.addr(), entry.flags() - untracked),
                (
                    shared.start_address(),
                    current - PageTableFlags::PRESENT - untracked
                ),
                "a leaf revoked for a copy changed"
            );
            // The copy before the leaf that publishes it (see
            // `PageTableAllocator::allocate_frame`). Newly present: no flush.
            compiler_fence(Ordering::Release);
            entry.set_frame(copy, flags);
            drop(inner);
            // Safety: the leaf maps the copy now, and no CPU caches the
            // shared frame through it anymore (flushed).
            unsafe { release_user_frame::<M>(shared, current) };
        }
        Ok(())
    }
}

impl<M: MemoryProvider, const ALIGN: usize> VmemPageFaultHandler for X64PageTable<'_, M, ALIGN> {
    unsafe fn handle_page_fault(
        &self,
        fault_addr: usize,
        flags: VmFlags,
        error_code: u64,
    ) -> Result<(), PageFaultError> {
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(fault_addr as u64));
        let error_code = PageFaultErrorCode::from_bits_truncate(error_code);
        let flags = vmflags_to_pteflags(flags);
        // Safety: called from the page fault handler, serialized with the
        // page's other faults, and changes and copies of its mapping (both per
        // the caller), after the VMA check.
        unsafe { PageTableImpl::handle_page_fault(self, page, flags, error_code) }
    }

    fn access_error(error_code: u64, flags: VmFlags) -> bool {
        let error_code = PageFaultErrorCode::from_bits_truncate(error_code);
        if error_code.contains(PageFaultErrorCode::CAUSED_BY_WRITE) {
            return !flags.contains(VmFlags::VM_WRITE);
        }

        if error_code.contains(PageFaultErrorCode::PROTECTION_VIOLATION) {
            return true;
        }

        if (flags & VmFlags::VM_ACCESS_FLAGS).is_empty() {
            return true;
        }

        false
    }
}
