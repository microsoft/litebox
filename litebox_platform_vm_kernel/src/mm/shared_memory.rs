// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Shared memory, as Linux's shmem backs memfds, tmpfs files, and System V
//! segments: a [`Memfd`] reads, writes, and resizes it; address spaces fault
//! its pages in ([`SharedMemory::populate`]). Its frames are owned by the
//! memory and by every leaf that maps them (see
//! `MemoryProvider::share_count`).
//!
//! Unlike Linux, a shrink only gives up the memory's pages past the new end:
//! pages already mapped stay mapped, holding their frames, until unmapped.
//!
//! Locks: the memory's, then a page table's. Copies to
//! and from the memory hold none: only a shrink frees a frame while the memory
//! lives, and the [`Memfd`], which shrinks, is exclusive for writes.

use alloc::boxed::Box;
use alloc::sync::Arc;
use arrayvec::ArrayVec;
use core::ptr::NonNull;
use litebox::utils::TruncateExt as _;
use litebox_common_linux::{
    PAGE_SIZE,
    vmem::{PageFaultError, VmFlags},
};
use litebox_platform::buffer::{RawBytes, ReadBuffer, WriteBuffer};
use x86_64::structures::paging::FrameDeallocator as _;

use super::MemoryProvider;
use super::pgtable::{PageTableAllocator, SHARED};
use crate::VmKernel;
use crate::arch::mm::paging::{X64PageTable, release_user_frame, vmflags_to_pteflags};
use crate::arch::{Page, PageFaultErrorCode, PageTableFlags, PhysFrame, Size4KiB, VirtAddr};
use crate::kthread::{self, WaitQueue};
use crate::preempt::KernelMutex;

mod pages;

use pages::Pages;

/// Linux's `MAX_LFS_FILESIZE`.
pub const MAX_SIZE: u64 = i64::MAX.cast_unsigned();

const PAGE: u64 = PAGE_SIZE as u64;
const ZEROS: [u8; PAGE_SIZE] = [0; PAGE_SIZE];

/// Bound the work done per lock hold, which disables preemption.
const RELEASE_BATCH: usize = 64;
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

/// # Safety
///
/// As for [`release_frames`].
unsafe fn release_pages<M: MemoryProvider>(mut pages: Pages) {
    let mut next = Some(0);
    while let Some(start) = next {
        let mut batch = ArrayVec::<PhysFrame, RELEASE_BATCH>::new();
        next = pages.take_from(start, &mut batch, VISIT_BATCH);
        // Safety: forwarded.
        unsafe { release_frames::<M>(batch) };
        if in_kthread() {
            kthread::safe_point();
        }
    }
}

/// A dropped memory's frames, released when this drops. Each memory allocates
/// its own, so that queueing it allocates nothing.
struct Detached {
    pages: Pages,
    release: unsafe fn(Pages),
    next: Option<Box<Detached>>,
}

impl Detached {
    fn new<M: MemoryProvider>() -> Self {
        Self {
            pages: Pages::new(),
            release: release_pages::<M>,
            next: None,
        }
    }
}

impl Drop for Detached {
    fn drop(&mut self) {
        // Safety: their memory is gone (or never had them).
        unsafe { (self.release)(core::mem::take(&mut self.pages)) };
    }
}

/// Frees, on a kernel thread, the frames of memory dropped where interrupts
/// are disabled, which freeing a large memory would keep so. Its owner calls
/// [`Self::reap`] on the thread `wake` wakes, and keeps it until a last reap:
/// a reaper dropped with work left frees it then and there.
pub struct Reaper {
    detached: KernelMutex<Option<Box<Detached>>>,
    wake: Arc<WaitQueue>,
}

impl Reaper {
    #[must_use]
    pub fn new(wake: Arc<WaitQueue>) -> Self {
        Self {
            detached: KernelMutex::new(None),
            wake,
        }
    }

    /// On a kernel thread, holding no lock.
    pub fn reap(&self) {
        while let Some(detached) = self.pop() {
            drop(detached);
        }
    }

    fn pop(&self) -> Option<Box<Detached>> {
        let mut head = self.detached.lock();
        let mut detached = head.take()?;
        *head = detached.next.take();
        Some(detached)
    }

    fn defer(&self, mut detached: Box<Detached>) {
        let mut head = self.detached.lock();
        detached.next = head.take();
        *head = Some(detached);
        drop(head);
        self.wake.wake(1);
    }

    #[cfg(test)]
    pub(crate) fn pending(&self) -> usize {
        let head = self.detached.lock();
        core::iter::successors(head.as_deref(), |d| d.next.as_deref()).count()
    }
}

impl Drop for Reaper {
    fn drop(&mut self) {
        // One at a time: dropping the list would recurse down it.
        self.reap();
    }
}

pub(crate) struct Shmem<M: MemoryProvider> {
    state: KernelMutex<State>,
    reaper: Option<(Arc<Reaper>, Box<Detached>)>,
    _provider: core::marker::PhantomData<M>,
}

struct State {
    size: u64,
    /// Pages without a frame are zeros.
    frames: Pages,
}

impl<M: MemoryProvider> Shmem<M> {
    pub(crate) fn new(reaper: Option<Arc<Reaper>>) -> Self {
        Self {
            state: KernelMutex::new(State {
                size: 0,
                frames: Pages::new(),
            }),
            reaper: reaper.map(|reaper| (reaper, Box::new(Detached::new::<M>()))),
            _provider: core::marker::PhantomData,
        }
    }

    pub(crate) fn len(&self) -> u64 {
        self.state.lock().size
    }

    /// The frame at `index`, and whether it is new.
    fn frame(state: &mut State, index: u64) -> Option<(PhysFrame, bool)> {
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
    /// past the end, which a writable mapping may have dirtied.
    ///
    /// # Safety
    ///
    /// Nothing may read or write the memory meanwhile.
    pub(crate) unsafe fn set_len(&self, len: u64) -> Result<(), SharedMemoryError> {
        if len > MAX_SIZE {
            return Err(SharedMemoryError::TooLarge);
        }
        {
            let mut state = self.state.lock();
            if len > state.size {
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
        }
        let mut next = Some(len.div_ceil(PAGE));
        while let Some(start) = next {
            let mut batch = ArrayVec::<PhysFrame, RELEASE_BATCH>::new();
            next = self
                .state
                .lock()
                .frames
                .take_from(start, &mut batch, VISIT_BATCH);
            // Safety: taken from the memory.
            unsafe { release_frames::<M>(batch) };
        }
        Ok(())
    }

    /// # Safety
    ///
    /// As for [`X64PageTable::map_shmem_frame`].
    pub(crate) unsafe fn populate<const ALIGN: usize>(
        &self,
        table: &X64PageTable<'_, M, ALIGN>,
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
        let frames = core::mem::take(&mut self.state.lock().frames);
        match self.reaper.take() {
            Some((reaper, mut detached)) => {
                detached.pages = frames;
                if preemptible() {
                    drop(detached);
                } else {
                    reaper.defer(detached);
                }
            }
            // Safety: the memory is gone.
            None => unsafe { release_pages::<M>(frames) },
        }
    }
}

pub struct SharedMemory(Shmem<VmKernel>);

impl SharedMemory {
    /// Maps the page at `address` of the current address space to the
    /// memory's page at `offset`, for a fault with `error_code`.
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
        // Safety: forwarded.
        unsafe {
            self.0.populate(
                &table,
                page,
                offset,
                vmflags_to_pteflags(flags | VmFlags::VM_SHARED),
                write,
            )
        }
    }
}

/// The memory's handle for `pread`, `pwrite`, and `ftruncate`. Once it drops,
/// the size is fixed.
pub struct Memfd(Arc<SharedMemory>);

impl Memfd {
    #[must_use]
    pub fn create(reaper: &Arc<Reaper>) -> Self {
        let shmem = Shmem::new(Some(Arc::clone(reaper)));
        Self(Arc::new(SharedMemory(shmem)))
    }

    pub fn memory(&self) -> &Arc<SharedMemory> {
        &self.0
    }

    pub fn len(&self) -> u64 {
        self.0.0.len()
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
        unsafe { self.0.0.read_at(offset, buffer) }
    }

    /// As `pwrite`: a short write changes no byte it does not report written.
    pub fn write_at(
        &mut self,
        offset: u64,
        data: &dyn WriteBuffer,
    ) -> Result<usize, SharedMemoryError> {
        // Safety: as above.
        unsafe { self.0.0.write_at(offset, data) }
    }

    /// As `ftruncate`, but pages already mapped stay mapped (see the
    /// [module](self) docs).
    pub fn set_len(&mut self, len: u64) -> Result<(), SharedMemoryError> {
        // Safety: exclusive.
        unsafe { self.0.0.set_len(len) }
    }
}
