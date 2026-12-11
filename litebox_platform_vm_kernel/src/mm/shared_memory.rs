// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Shared memory, as Linux's shmem backs memfds, tmpfs files, and System V
//! segments: a [`Memfd`] reads, writes, and resizes it; address spaces fault
//! its pages in ([`SharedMemoryAttachment::populate`]). Its frames are owned
//! by the memory and by every leaf that maps them (see
//! `MemoryProvider::share_count`).
//!
//! Address spaces attach to the memory they map and record where (views, as
//! Linux's `i_mmap`), so that a shrink zaps their leaves past the end, as
//! `unmap_mapping_range`: it takes them out, shoots down their translations,
//! and only then releases their frames, before it returns.
//!
//! Locks: the memory's, then a page table's. Copies to
//! and from the memory hold none: only a shrink frees a frame while the memory
//! lives, and the [`Memfd`], which shrinks, is exclusive for writes.

use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use arrayvec::ArrayVec;
use core::ops::Range;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicUsize, Ordering};
use litebox::utils::TruncateExt as _;
use litebox_common_linux::{
    PAGE_SIZE,
    errno::Errno,
    vmem::{PageFaultError, VmFlags},
};
use litebox_platform::buffer::{RawBytes, ReadBuffer, WriteBuffer};
use x86_64::structures::paging::FrameDeallocator as _;

use super::MemoryProvider;
use super::pgtable::{PageTableAllocator, SHARED};
use crate::arch::mm::paging::{X64PageTable, Zapped, release_user_frame, vmflags_to_pteflags};
use crate::arch::{Page, PageFaultErrorCode, PageTableFlags, PhysFrame, Size4KiB, VirtAddr};
use crate::kthread::{self, WaitQueue};
use crate::preempt::{KernelMutex, NoPreempt};
use crate::{AddressSpaceId, VmKernel};

mod pages;

use pages::Pages;

/// Linux's `MAX_LFS_FILESIZE`.
pub const MAX_SIZE: u64 = i64::MAX.cast_unsigned();

const PAGE: u64 = PAGE_SIZE as u64;
const ZEROS: [u8; PAGE_SIZE] = [0; PAGE_SIZE];

/// Bound the work done per lock hold, which disables preemption.
pub(crate) const RELEASE_BATCH: usize = 64;
const VISIT_BATCH: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedMemoryError {
    NoMemory,
    TooLarge,
    /// The buffer faulted.
    Fault,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SharedMemoryFault {
    /// At or past the end: Linux's `SIGBUS`.
    BeyondEnd,
    NoMemory,
    AccessDenied,
}

fn in_kthread() -> bool {
    !cfg!(test) && kthread::in_kthread()
}

/// Whether freeing a large memory here can yield: its safe points do nothing
/// with interrupts disabled (e.g., under a `KernelMutex`).
fn preemptible() -> bool {
    in_kthread() && x86_64::instructions::interrupts::are_enabled()
}

/// # Safety
///
/// The memory must no longer have the frames. Leaves still mapping them keep
/// them alive.
unsafe fn release_frames<M: MemoryProvider>(frames: impl IntoIterator<Item = PhysFrame>) {
    for frame in frames {
        // Safety: see above.
        unsafe { release_user_frame::<M>(frame, SHARED) };
    }
}

/// Releases up to `batches` batches of `pages`' frames, from page `resume`,
/// which it advances: a batch's budget may end on empty slots short of the
/// next frame. Whether none is left.
///
/// # Safety
///
/// As for [`release_frames`].
unsafe fn release_pages<M: MemoryProvider>(
    pages: &mut Pages,
    resume: &mut u64,
    batches: &mut usize,
) -> bool {
    while *batches > 0 {
        *batches -= 1;
        let mut batch = ArrayVec::<PhysFrame, RELEASE_BATCH>::new();
        let next = pages.take_from(*resume, &mut batch, VISIT_BATCH);
        // Safety: forwarded.
        unsafe { release_frames::<M>(batch) };
        if in_kthread() {
            kthread::safe_point();
        }
        match next {
            Some(at) => *resume = at,
            None => return true,
        }
    }
    false
}

/// A dropped memory's frames, released when this drops. Each memory allocates
/// its own, so that queueing it allocates nothing.
struct Detached {
    pages: Pages,
    resume: u64,
    release: unsafe fn(&mut Pages, &mut u64, &mut usize) -> bool,
    next: Option<Box<Detached>>,
}

impl Detached {
    fn new<M: MemoryProvider>() -> Self {
        Self {
            pages: Pages::new(),
            resume: 0,
            release: release_pages::<M>,
            next: None,
        }
    }
}

impl Drop for Detached {
    fn drop(&mut self) {
        let mut all = usize::MAX;
        // Safety: their memory is gone (or never had them).
        unsafe { (self.release)(&mut self.pages, &mut self.resume, &mut all) };
    }
}

/// Frees, on a kernel thread, the frames of memory dropped where interrupts
/// are disabled, which freeing a large memory would keep so. Its owner calls
/// [`Self::reap`] on the thread `wake` wakes, and keeps it until a last reap:
/// a reaper dropped with work left frees it then and there.
pub struct Reaper {
    detached: KernelMutex<Option<Box<Detached>>>,
    /// The memories left to it whose frames are not all freed yet.
    outstanding: AtomicUsize,
    wake: Arc<WaitQueue>,
}

impl Reaper {
    #[must_use]
    pub fn new(wake: Arc<WaitQueue>) -> Self {
        Self {
            detached: KernelMutex::new(None),
            outstanding: AtomicUsize::new(0),
            wake,
        }
    }

    /// Whether every frame left to it is freed.
    pub fn is_idle(&self) -> bool {
        self.outstanding.load(Ordering::Acquire) == 0
    }

    /// Frees up to `batches` batches of frames; whether any is left. On a
    /// kernel thread, holding no lock.
    pub fn reap(&self, mut batches: usize) -> bool {
        while let Some(mut detached) = self.pop() {
            let Detached {
                pages,
                resume,
                release,
                ..
            } = &mut *detached;
            // Safety: their memory is gone.
            if !unsafe { release(pages, resume, &mut batches) } {
                self.push(detached);
                return true;
            }
            drop(detached);
            self.outstanding.fetch_sub(1, Ordering::Release);
        }
        false
    }

    fn pop(&self) -> Option<Box<Detached>> {
        let mut head = self.detached.lock();
        let mut detached = head.take()?;
        *head = detached.next.take();
        Some(detached)
    }

    fn defer(&self, detached: Box<Detached>) {
        self.outstanding.fetch_add(1, Ordering::Relaxed);
        self.push(detached);
        self.wake.wake(1);
    }

    fn push(&self, mut detached: Box<Detached>) {
        let mut head = self.detached.lock();
        detached.next = head.take();
        *head = Some(detached);
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        // One at a time: dropping the list would recurse down it.
        while self.reap(usize::MAX) {}
    }
}

type Table<M> = X64PageTable<'static, M, PAGE_SIZE>;

/// Whether `range` is user pages, and, with `base`, maps the memory's pages
/// in order: from an offset that does not wrap within it.
fn check_view(range: &Range<usize>, base: Option<usize>) -> Result<(), ViewError> {
    let user_pages = range.start < range.end
        && range.start.is_multiple_of(PAGE_SIZE)
        && range.end.is_multiple_of(PAGE_SIZE)
        && range.start >= crate::USER_ADDR_MIN
        && range.end <= crate::USER_ADDR_MAX;
    let in_order = base.is_none_or(|base| {
        range
            .start
            .wrapping_sub(base)
            .checked_add(range.end - range.start)
            .is_some()
    });
    (user_pages && in_order)
        .then_some(())
        .ok_or(ViewError::Invalid)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ViewError {
    /// Not user pages, or not mapping the memory's pages in order.
    Invalid,
    NoMemory,
}

/// Where an address space maps the memory: ascending, disjoint ranges, each
/// with where the memory's byte 0 maps (wrapping). A vector, so that room is
/// reserved fallibly: an insertion adds at most two entries, a removal one.
#[derive(Default)]
struct Views(Vec<(Range<usize>, usize)>);

impl Views {
    fn reserve(&mut self, additional: usize) -> Result<(), ViewError> {
        self.0
            .try_reserve(additional)
            .map_err(|_| ViewError::NoMemory)
    }

    /// The first that ends past `address`.
    fn first_past(&self, address: usize) -> usize {
        self.0.partition_point(|(range, _)| range.end <= address)
    }

    fn get(&self, address: usize) -> Option<usize> {
        let (range, base) = self.0.get(self.first_past(address))?;
        (range.start <= address).then_some(*base)
    }

    fn from(&self, address: usize) -> impl Iterator<Item = (Range<usize>, usize)> + '_ {
        self.0[self.first_past(address)..].iter().cloned()
    }

    /// The views overlapping `range`, and their parts outside it.
    fn overlapping(
        &self,
        range: &Range<usize>,
    ) -> (Range<usize>, ArrayVec<(Range<usize>, usize), 2>) {
        let first = self.first_past(range.start);
        let last = self.0.partition_point(|(r, _)| r.start < range.end);
        let mut kept = ArrayVec::new();
        if first >= last {
            return (first..first, kept);
        }
        let (head, base) = &self.0[first];
        if head.start < range.start {
            kept.push((head.start..range.start, *base));
        }
        let (tail, base) = &self.0[last - 1];
        if tail.end > range.end {
            kept.push((range.end..tail.end, *base));
        }
        (first..last, kept)
    }

    /// Without room, fails changing nothing. Reserves no more than it adds, so
    /// that changes adding as many as reserved succeed.
    fn remove(&mut self, range: &Range<usize>) -> Result<(), ViewError> {
        let (overlapping, kept) = self.overlapping(range);
        self.reserve(kept.len().saturating_sub(overlapping.len()))?;
        let first = overlapping.start;
        self.0.drain(overlapping);
        for (at, view) in (first..).zip(kept) {
            self.0.insert(at, view);
        }
        Ok(())
    }

    /// As [`Self::remove`].
    fn insert(&mut self, range: Range<usize>, base: usize) -> Result<(), ViewError> {
        let (overlapping, kept) = self.overlapping(&range);
        self.reserve((kept.len() + 1).saturating_sub(overlapping.len()))?;
        self.remove(&range)?;
        let at = self.first_past(range.start);
        self.0.insert(at, (range, base));
        Ok(())
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub(crate) struct Shmem<M: MemoryProvider> {
    state: KernelMutex<State<M>>,
    reaper: Option<(Arc<Reaper>, Box<Detached>)>,
    _provider: core::marker::PhantomData<M>,
}

struct State<M: MemoryProvider> {
    size: u64,
    /// Pages without a frame are zeros.
    frames: Pages,
    /// By table (see [`Mapper::key`]), so that a shrink resumes past those
    /// it walked whichever come and go.
    mappers: Vec<Mapper<M>>,
    /// Where attaches look for mappers whose table is gone next.
    pruning: usize,
    shrinks: u64,
}

struct Mapper<M: MemoryProvider> {
    table: Weak<Table<M>>,
    attachments: usize,
    views: Views,
    /// The last shrink done zapping its leaves, and where the next resumes:
    /// a shrink works in batches, between which mappers come and go.
    zapped: u64,
    resume: usize,
}

impl<M: MemoryProvider> State<M> {
    /// Where the mapper of the table at `key` is, or would be.
    fn find(&self, key: usize) -> Result<usize, usize> {
        self.mappers.binary_search_by_key(&key, Mapper::key)
    }

    fn mapper_mut(&mut self, table: &Weak<Table<M>>) -> Option<&mut Mapper<M>> {
        let at = self.find(table.as_ptr().addr()).ok()?;
        Some(&mut self.mappers[at])
    }

    /// Drops up to [`PRUNED`] mappers whose table is gone, from where the last
    /// call stopped.
    fn prune(&mut self) {
        for _ in 0..PRUNED {
            let at = self.mappers.partition_point(|m| m.key() < self.pruning);
            let Some(mapper) = self.mappers.get(at).or(self.mappers.first()) else {
                return;
            };
            self.pruning = mapper.key() + 1;
            if mapper.table.strong_count() == 0 {
                let at = if at < self.mappers.len() { at } else { 0 };
                self.mappers.remove(at);
            }
        }
    }
}

impl<M: MemoryProvider> Mapper<M> {
    /// Its table's address, unique: the weak reference keeps it allocated.
    fn key(&self) -> usize {
        self.table.as_ptr().addr()
    }
}

/// Mappers an attach checks for a gone table: more than it adds, so that those
/// of ended processes do not pile up.
const PRUNED: usize = 2;

impl<M: MemoryProvider> Shmem<M> {
    pub(crate) fn new(reaper: Option<Arc<Reaper>>) -> Self {
        Self {
            state: KernelMutex::new(State {
                size: 0,
                frames: Pages::new(),
                mappers: Vec::new(),
                pruning: 0,
                shrinks: 0,
            }),
            reaper: reaper.map(|reaper| (reaper, Box::new(Detached::new::<M>()))),
            _provider: core::marker::PhantomData,
        }
    }

    pub(crate) fn len(&self) -> u64 {
        self.state.lock().size
    }

    /// The frame at `index`, and whether it is new.
    fn frame(state: &mut State<M>, index: u64) -> Option<(PhysFrame, bool)> {
        if let Some(frame) = state.frames.get(index) {
            return Some((frame, false));
        }
        let frame = PageTableAllocator::<M>::allocate_frame()?;
        if state.frames.insert(index, frame).is_err() {
            // Safety: never mapped.
            unsafe { PageTableAllocator::<M>::new().deallocate_frame(frame) };
            return None;
        }
        Some((frame, true))
    }

    /// Never referenced: leaves mapping the frame may access it at any time.
    ///
    /// # Safety
    ///
    /// The memory must hold `frame` for `'a`.
    unsafe fn bytes<'a>(frame: PhysFrame, within: usize, length: usize) -> RawBytes<'a> {
        let page = M::pa_to_va(frame.start_address()).as_mut_ptr::<u8>();
        // Safety: within the frame's kernel mapping, held by the caller.
        unsafe {
            RawBytes::from_raw_parts(
                NonNull::new(page.add(within)).expect("the kernel mapping excludes null"),
                length,
            )
        }
    }

    /// As `pread`.
    ///
    /// # Safety
    ///
    /// Nothing may shrink the memory meanwhile.
    pub(crate) unsafe fn read_at(
        &self,
        offset: u64,
        buffer: &mut dyn ReadBuffer,
    ) -> Result<usize, SharedMemoryError> {
        let available = self.len().saturating_sub(offset);
        let length = usize::try_from(available).map_or(buffer.len(), |left| left.min(buffer.len()));
        let mut done = 0;
        while done < length {
            let position = offset + done as u64;
            let within: usize = (position % PAGE).trunc();
            let part = (PAGE_SIZE - within).min(length - done);
            let frame = self.state.lock().frames.get(position / PAGE);
            let copied = match frame {
                Some(frame) => {
                    // Safety: the caller excludes shrinks.
                    let bytes = unsafe { Self::bytes(frame, within, part) };
                    buffer.copy_from_raw_at(done, bytes)
                }
                None => buffer.copy_from_slice_at(done, &ZEROS[..part]),
            };
            if copied.is_err() {
                return if done > 0 {
                    Ok(done)
                } else {
                    Err(SharedMemoryError::Fault)
                };
            }
            done += part;
        }
        Ok(done)
    }

    /// As `pwrite`. A short write changes no byte it does not report written:
    /// each chunk is copied from `data` before its page is touched.
    ///
    /// # Safety
    ///
    /// Nothing may shrink the memory meanwhile.
    pub(crate) unsafe fn write_at(
        &self,
        offset: u64,
        data: &dyn WriteBuffer,
    ) -> Result<usize, SharedMemoryError> {
        if data.is_empty() {
            return Ok(0);
        }
        let room = MAX_SIZE
            .checked_sub(offset)
            .filter(|room| *room > 0)
            .ok_or(SharedMemoryError::TooLarge)?;
        let length = usize::try_from(room).map_or(data.len(), |room| room.min(data.len()));
        let mut staging = [0; PAGE_SIZE];
        let mut done = 0;
        let mut failure = SharedMemoryError::NoMemory;
        while done < length {
            let position = offset + done as u64;
            let within: usize = (position % PAGE).trunc();
            let part = (PAGE_SIZE - within).min(length - done);
            if data.copy_to_slice_at(done, &mut staging[..part]).is_err() {
                failure = SharedMemoryError::Fault;
                break;
            }
            let Some((frame, _)) = Self::frame(&mut self.state.lock(), position / PAGE) else {
                break;
            };
            // Safety: the caller excludes shrinks.
            unsafe { Self::bytes(frame, within, part) }.copy_from_slice(&staging[..part]);
            done += part;
        }
        if done == 0 {
            return Err(failure);
        }
        let mut state = self.state.lock();
        state.size = state.size.max(offset + done as u64);
        Ok(done)
    }

    /// As `ftruncate`. Truncating to the same size also zeroes the last page
    /// past the end, which a writable mapping may have dirtied. A shrink takes
    /// the leaves past the end out of every address space, and shoots down
    /// their translations before it returns: so it holds no spin lock, nor
    /// runs in an interrupt handler.
    ///
    /// # Safety
    ///
    /// Nothing may read or write the memory meanwhile.
    pub(crate) unsafe fn set_len(&self, len: u64) -> Result<(), SharedMemoryError> {
        if len > MAX_SIZE {
            return Err(SharedMemoryError::TooLarge);
        }
        let (shrink, old) = {
            let mut state = self.state.lock();
            let old = state.size;
            if len > old {
                state.size = len;
                return Ok(());
            }
            state.size = len;
            let within: usize = (len % PAGE).trunc();
            if within != 0
                && let Some(frame) = state.frames.get(len / PAGE)
            {
                // Safety: the memory holds the frame.
                unsafe { Self::bytes(frame, within, PAGE_SIZE - within) }
                    .copy_from_slice(&ZEROS[within..]);
            }
            state.shrinks += 1;
            (state.shrinks, old)
        };
        let (end, old_end) = (len.div_ceil(PAGE), old.div_ceil(PAGE));
        if end < old_end {
            self.zap(shrink, end, old_end);
        }
        let mut next = Some(end);
        while let Some(start) = next {
            let mut batch = ArrayVec::<PhysFrame, RELEASE_BATCH>::new();
            next = self
                .state
                .lock()
                .frames
                .take_from(start, &mut batch, VISIT_BATCH);
            // Safety: taken from the memory, whose leaves past the end are
            // zapped.
            unsafe { release_frames::<M>(batch) };
        }
        Ok(())
    }

    /// Zaps every mapper's leaves of the memory's pages `end..old_end`, as
    /// shrink `shrink` removes them, before it gives up their frames: the zap
    /// finds leaves by the memory's frames.
    fn zap(&self, shrink: u64, end: u64, old_end: u64) {
        // The mappers' keys from which to go on.
        let mut next = 0;
        loop {
            let mut zapped = Zapped::default();
            let mut state = self.state.lock();
            let State {
                frames, mappers, ..
            } = &mut *state;
            let mut at = mappers.partition_point(|m| m.key() < next);
            let mut budget = VISIT_BATCH;
            // A step for each skipped: attached since it began, or whose table
            // is gone.
            while budget > 0
                && let Some(mapper) = mappers.get(at)
            {
                if mapper.zapped == shrink {
                    at += 1;
                } else if mapper.table.strong_count() == 0 {
                    mappers.remove(at);
                } else {
                    break;
                }
                budget -= 1;
            }
            let Some(mapper) = mappers.get_mut(at) else {
                break;
            };
            next = mapper.key();
            let Some(table) = mapper.table.upgrade().filter(|_| budget > 0) else {
                continue;
            };
            let removed = |index, frame| index >= end && frames.get(index) == Some(frame);
            let from = mapper.resume;
            let resume = table.zap_shmem_leaves(
                mapper.views.from(from),
                &(end..old_end),
                removed,
                from,
                budget,
                &mut zapped,
            );
            mapper.resume = resume.unwrap_or(0);
            if resume.is_none() {
                mapper.zapped = shrink;
                next += 1;
            }
            drop(state);
            // Without the memory's lock: a shootdown holds no spin lock, and
            // this may be the table's last reference.
            table.release_zapped(zapped);
            drop(table);
        }
    }

    pub(crate) fn attach(&self, table: &Arc<Table<M>>) -> Result<(), SharedMemoryError> {
        let mut state = self.state.lock();
        // Those a table left with views as it died.
        state.prune();
        let at = match state.find(Arc::as_ptr(table).addr()) {
            Ok(at) => {
                state.mappers[at].attachments += 1;
                return Ok(());
            }
            Err(at) => at,
        };
        state
            .mappers
            .try_reserve(1)
            .map_err(|_| SharedMemoryError::NoMemory)?;
        // Nothing to zap in a shrink under way: faults past the end fail.
        let zapped = state.shrinks;
        state.mappers.insert(
            at,
            Mapper {
                table: Arc::downgrade(table),
                attachments: 1,
                views: Views::default(),
                zapped,
                resume: 0,
            },
        );
        Ok(())
    }

    pub(crate) fn detach(&self, table: &Weak<Table<M>>) {
        let mut state = self.state.lock();
        if let Ok(at) = state.find(table.as_ptr().addr()) {
            let mapper = &mut state.mappers[at];
            mapper.attachments -= 1;
            // Kept while it has views, so that shrinks still find its leaves.
            if mapper.attachments == 0 && mapper.views.is_empty() {
                state.mappers.remove(at);
            }
        }
    }

    /// Records that `table` maps the memory over `range`, its byte 0 at
    /// `base`. Only user pages: a shrink walks the views under one address
    /// space's lock.
    pub(crate) fn add_view(
        &self,
        table: &Weak<Table<M>>,
        range: Range<usize>,
        base: usize,
    ) -> Result<(), ViewError> {
        check_view(&range, Some(base))?;
        match self.state.lock().mapper_mut(table) {
            Some(mapper) => mapper.views.insert(range, base),
            None => Ok(()),
        }
    }

    pub(crate) fn reserve_views(
        &self,
        table: &Weak<Table<M>>,
        additional: usize,
    ) -> Result<(), ViewError> {
        match self.state.lock().mapper_mut(table) {
            Some(mapper) => mapper.views.reserve(additional),
            None => Ok(()),
        }
    }

    pub(crate) fn remove_view(
        &self,
        table: &Weak<Table<M>>,
        range: Range<usize>,
    ) -> Result<(), ViewError> {
        check_view(&range, None)?;
        match self.state.lock().mapper_mut(table) {
            Some(mapper) => mapper.views.remove(&range),
            None => Ok(()),
        }
    }

    /// # Safety
    ///
    /// As for [`X64PageTable::map_shmem_frame`].
    pub(crate) unsafe fn populate(
        &self,
        table: &Table<M>,
        page: Page<Size4KiB>,
        offset: u64,
        flags: PageTableFlags,
        write: bool,
    ) -> Result<(), SharedMemoryFault> {
        // A fault through a stale translation, whatever the memory says now.
        if table.allows(page, write) {
            return Ok(());
        }
        let index = offset / PAGE;
        let mut state = self.state.lock();
        // Only where a shrink finds it.
        let address: usize = page.start_address().as_u64().trunc();
        let base = address.wrapping_sub(offset.trunc());
        let viewed = state
            .find(core::ptr::from_ref(table).addr())
            .is_ok_and(|at| state.mappers[at].views.get(address) == Some(base));
        if !viewed {
            return Err(SharedMemoryFault::AccessDenied);
        }
        if index >= state.size.div_ceil(PAGE) {
            return Err(SharedMemoryFault::BeyondEnd);
        }
        let (frame, new) = Self::frame(&mut state, index).ok_or(SharedMemoryFault::NoMemory)?;
        // Safety: forwarded; the memory holds `frame` meanwhile.
        let mapped = unsafe { table.map_shmem_frame(page, frame, flags) };
        if mapped.is_err() && new {
            // Nothing saw it, under the lock: a hole again.
            let removed = state.frames.remove(index);
            drop(state);
            // Safety: taken from the memory, never mapped.
            unsafe { release_frames::<M>(removed) };
        }
        mapped.map_err(|error| match error {
            PageFaultError::AllocationFailed => SharedMemoryFault::NoMemory,
            PageFaultError::AccessError(_) | PageFaultError::HugePage => {
                SharedMemoryFault::AccessDenied
            }
        })
    }

    #[cfg(test)]
    pub(crate) fn frame_count(&self) -> usize {
        self.state.lock().frames.len()
    }

    #[cfg(test)]
    pub(crate) fn frame_of(&self, index: u64) -> Option<PhysFrame> {
        self.state.lock().frames.get(index)
    }
}

impl<M: MemoryProvider> Drop for Shmem<M> {
    fn drop(&mut self) {
        let mut frames = core::mem::take(&mut self.state.lock().frames);
        if let Some((reaper, mut detached)) = self.reaper.take() {
            detached.pages = frames;
            if preemptible() {
                drop(detached);
            } else {
                reaper.defer(detached);
            }
        } else {
            let (mut resume, mut all) = (0, usize::MAX);
            // Safety: the memory is gone.
            unsafe { release_pages::<M>(&mut frames, &mut resume, &mut all) };
        }
    }
}

pub struct SharedMemory {
    shmem: Shmem<VmKernel>,
}

impl SharedMemory {
    /// Attaches `address_space`, before it maps the memory, so that shrinks
    /// zap its leaves.
    pub fn attach(
        self: &Arc<Self>,
        platform: &VmKernel,
        address_space: AddressSpaceId,
    ) -> Result<SharedMemoryAttachment, Errno> {
        if address_space == AddressSpaceId::KERNEL {
            return Err(Errno::EINVAL);
        }
        let table = {
            // So that no holder of the registry's lock is preempted.
            let _section = NoPreempt::new();
            Arc::clone(
                platform
                    .page_table_manager
                    .task_page_tables
                    .read()
                    .get(&address_space)
                    .ok_or(Errno::ENOENT)?,
            )
        };
        self.shmem.attach(&table).map_err(|_| Errno::ENOMEM)?;
        Ok(SharedMemoryAttachment {
            memory: Arc::clone(self),
            table: Arc::downgrade(&table),
        })
    }
}

/// Detaches when dropped.
pub struct SharedMemoryAttachment {
    memory: Arc<SharedMemory>,
    table: Weak<Table<VmKernel>>,
}

impl SharedMemoryAttachment {
    /// Records that the address space maps the memory over `range`, its byte 0
    /// at `base`: before any page of it is mapped there.
    pub fn map_view(&self, range: Range<usize>, base: usize) -> Result<(), ViewError> {
        self.memory.shmem.add_view(&self.table, range, base)
    }

    /// Room for `additional` changes of the views, so that those succeed.
    pub fn reserve_views(&self, additional: usize) -> Result<(), ViewError> {
        self.memory.shmem.reserve_views(&self.table, 2 * additional)
    }

    /// Once no leaf of it is left in `range`. Without room, it changes nothing:
    /// a view left over only makes shrinks look there in vain.
    pub fn unmap_view(&self, range: Range<usize>) -> Result<(), ViewError> {
        self.memory.shmem.remove_view(&self.table, range)
    }

    /// Maps the page at `address` of the current address space, which must be
    /// the attachment's, to the memory's page at `offset`, for a fault with
    /// `error_code`: where a view of it maps that page there.
    ///
    /// # Safety
    ///
    /// As for
    /// [`VmemPageFaultHandler::handle_page_fault`](litebox_common_linux::vmem::VmemPageFaultHandler::handle_page_fault),
    /// for a page that the current address space maps with `flags`.
    pub unsafe fn populate(
        &self,
        platform: &VmKernel,
        address: usize,
        offset: u64,
        flags: VmFlags,
        error_code: u64,
    ) -> Result<(), SharedMemoryFault> {
        if !(crate::USER_ADDR_MIN..crate::USER_ADDR_MAX).contains(&address) {
            return Err(SharedMemoryFault::AccessDenied);
        }
        let page = Page::<Size4KiB>::containing_address(VirtAddr::new(address as u64));
        let write = PageFaultErrorCode::from_bits_truncate(error_code)
            .contains(PageFaultErrorCode::CAUSED_BY_WRITE);
        let table = platform.page_table_manager.current_page_table();
        if !core::ptr::eq(&raw const *table, self.table.as_ptr()) {
            return Err(SharedMemoryFault::AccessDenied);
        }
        // Safety: forwarded.
        unsafe {
            self.memory.shmem.populate(
                &table,
                page,
                offset,
                vmflags_to_pteflags(flags | VmFlags::VM_SHARED),
                write,
            )
        }
    }
}

impl Drop for SharedMemoryAttachment {
    fn drop(&mut self) {
        self.memory.shmem.detach(&self.table);
    }
}

/// The memory's handle for `pread`, `pwrite`, and `ftruncate`. Once it drops,
/// the size is fixed.
pub struct Memfd {
    memory: Arc<SharedMemory>,
}

impl Memfd {
    #[must_use]
    pub fn create(reaper: &Arc<Reaper>) -> Self {
        let shmem = Shmem::new(Some(Arc::clone(reaper)));
        Self {
            memory: Arc::new(SharedMemory { shmem }),
        }
    }

    pub fn memory(&self) -> &Arc<SharedMemory> {
        &self.memory
    }

    pub fn len(&self) -> u64 {
        self.memory.shmem.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// As `pread`: zeros where nothing was written; short if the buffer
    /// faults after some bytes.
    pub fn read_at(
        &self,
        offset: u64,
        buffer: &mut dyn ReadBuffer,
    ) -> Result<usize, SharedMemoryError> {
        // Safety: only `set_len`, which takes `&mut self`, shrinks.
        unsafe { self.memory.shmem.read_at(offset, buffer) }
    }

    /// As `pwrite`: a short write changes no byte it does not report written.
    pub fn write_at(
        &mut self,
        offset: u64,
        data: &dyn WriteBuffer,
    ) -> Result<usize, SharedMemoryError> {
        // Safety: as above.
        unsafe { self.memory.shmem.write_at(offset, data) }
    }

    /// As `ftruncate`: a shrink returns once no CPU can reach the pages past
    /// the end. It waits for other CPUs to flush their translations, so the
    /// caller holds no spin lock (e.g., a `KernelMutex`), nor is an interrupt
    /// handler.
    pub fn set_len(&mut self, len: u64) -> Result<(), SharedMemoryError> {
        // Safety: exclusive.
        unsafe { self.memory.shmem.set_len(len) }
    }
}
