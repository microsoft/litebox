// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Foreign memory: physical memory outside the kernel's RAM that another
//! party owns and may change at any time (e.g., Hyper-V's VTL0, whose memory
//! VTL1 reads its requests from and writes its results to). It is copied in
//! and out ([`VmKernel::read_foreign`], [`VmKernel::write_foreign`]), never
//! referenced, a page at a time through the calling CPU's own window: a
//! kernel page, in its own kernel slot, that only that CPU maps, and only
//! while it copies, as Linux's `kmap_local` does. So unmapping it flushes
//! only that CPU's TLB.
//!
//! A copy may see the memory change as it copies: callers validate what they
//! copied in, not the memory, and copy each value in once.

use crate::arch::mm::paging::UnmapOptions;
use crate::cpu::{self, MAX_CPUS};
use crate::preempt::NoPreempt;
use crate::{FOREIGN_WINDOWS, VmKernel, kthread};
use litebox::mm::exception_table::memcpy_fallible;
use litebox::mm::page::PageRange;
use litebox_common_linux::PAGE_SIZE;
use x86_64::structures::paging::frame::PhysFrameRange;
use x86_64::structures::paging::{PhysFrame, Size4KiB};
use x86_64::{PhysAddr, VirtAddr};

/// Why a copy of foreign memory failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForeignError {
    /// The range wraps, or is not physical memory.
    Address,
    /// The range overlaps the kernel's RAM, which is not foreign.
    KernelRam,
    /// An access faulted; part of the copy may have happened.
    Fault,
}

/// Each CPU's window: a page, then an unmapped guard page.
const WINDOW_STRIDE: u64 = 2 * PAGE_SIZE as u64;
const _: () = assert!(MAX_CPUS as u64 * WINDOW_STRIDE <= crate::DIRECT_MAP_LIMIT);

impl VmKernel {
    /// Copies foreign memory at `pa` (see the module docs) into `buf`.
    ///
    /// # Errors
    ///
    /// See [`ForeignError`].
    ///
    /// # Panics
    ///
    /// In a kernel thread.
    pub fn read_foreign(&self, pa: u64, buf: &mut [u8]) -> Result<(), ForeignError> {
        self.copy_foreign(pa, buf.len(), |window, done, len| {
            // Safety: `window` maps `len` foreign bytes, which nothing in Rust
            // references; `buf[done..][..len]` is ours.
            unsafe { memcpy_fallible(buf[done..].as_mut_ptr(), window, len) }
        })
    }

    /// Copies `data` to foreign memory at `pa` (see the module docs).
    ///
    /// # Errors
    ///
    /// See [`ForeignError`].
    ///
    /// # Panics
    ///
    /// In a kernel thread.
    pub fn write_foreign(&self, pa: u64, data: &[u8]) -> Result<(), ForeignError> {
        self.copy_foreign(pa, data.len(), |window, done, len| {
            // Safety: as in `read_foreign`, the other way.
            unsafe { memcpy_fallible(window.cast_mut(), data[done..].as_ptr(), len) }
        })
    }

    /// Maps each page of the foreign range `pa..pa + len` in turn in the
    /// calling CPU's window, and calls `copy` with the window address of its
    /// part of the range, how much of the range came before, and the part's
    /// length.
    fn copy_foreign(
        &self,
        pa: u64,
        len: usize,
        mut copy: impl FnMut(*const u8, usize, usize) -> Result<(), litebox_platform::buffer::Fault>,
    ) -> Result<(), ForeignError> {
        if len == 0 {
            return Ok(());
        }
        let end = pa
            .checked_add(u64::try_from(len).map_err(|_| ForeignError::Address)?)
            .ok_or(ForeignError::Address)?;
        let start = PhysAddr::try_new(pa).map_err(|_| ForeignError::Address)?;
        let end = PhysAddr::try_new(end).map_err(|_| ForeignError::Address)?;
        let frames = PhysFrame::<Size4KiB>::range(
            PhysFrame::containing_address(start),
            PhysFrame::containing_address(end.align_up(PAGE_SIZE as u64)),
        );
        if self
            .ram_frame_ranges
            .iter()
            .any(|ram| ram.start < frames.end && frames.start < ram.end)
        {
            return Err(ForeignError::KernelRam);
        }
        assert!(
            !kthread::in_kthread(),
            "a kernel thread copies foreign memory"
        );
        let mut done = 0;
        for frame in frames {
            let offset = if done == 0 {
                usize::try_from(start - frame.start_address()).expect("within a page")
            } else {
                0
            };
            let part = (PAGE_SIZE - offset).min(len - done);
            // On this CPU, from mapping to unmapping (see the module docs).
            let _no_preempt = NoPreempt::new();
            let window = self.map_window(frame);
            let copied = copy(window.as_ptr::<u8>().wrapping_add(offset), done, part);
            self.unmap_window(window);
            copied.map_err(|_| ForeignError::Fault)?;
            done += part;
        }
        Ok(())
    }

    /// Maps `frame` in the calling CPU's window: RW/NX, write-back, as RAM.
    fn map_window(&self, frame: PhysFrame) -> VirtAddr {
        let window = FOREIGN_WINDOWS + cpu::current().index() as u64 * WINDOW_STRIDE;
        let offset = window - frame.start_address().as_u64();
        let none = PhysAddr::zero()..PhysAddr::zero();
        // Safety: foreign memory, not the kernel's (checked by the caller),
        // so no Rust reference reaches it, mapped at the calling CPU's
        // window, which it unmapped (and flushed) after its last copy, and
        // which no other CPU uses.
        unsafe {
            self.page_table_manager.base_page_table.map_kernel(
                PhysFrameRange {
                    start: frame,
                    end: frame + 1,
                },
                offset,
                &none,
                &none,
            )
        }
        .expect("failed to map a foreign memory window");
        VirtAddr::new(window)
    }

    /// Unmaps the calling CPU's window, and flushes it there.
    fn unmap_window(&self, window: VirtAddr) {
        let start = usize::try_from(window.as_u64()).expect("a 64-bit address space");
        let page = PageRange::new(start, start + PAGE_SIZE).expect("an aligned page");
        // Safety: the copy through the window is over. The base table's CPUs
        // are none (no CPU enters it as an address space), so only this one
        // flushes, the one CPU that used the window.
        unsafe {
            self.page_table_manager
                .base_page_table
                .unmap_pages(page, UnmapOptions::KEEP_FRAMES)
        }
        .expect("unmapping an aligned page cannot fail");
    }
}
