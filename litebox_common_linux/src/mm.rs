// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Memory management related functionality
//!
//! Common implementation of memory management related syscalls, eg., `mmap`, `munmap`, etc.

use core::num::NonZeroU64;
use core::ops::Range;

use alloc::vec::Vec;
use litebox::mm::page::{NonZeroAddress, NonZeroPageSize, PageRange};
use litebox::{
    platform::{
        PageManagementProvider, RawConstPointer,
        page_mgmt::{
            AllocationDirection, AllocationError, DeallocationError, MemoryRegionPermissions,
            RemapError,
        },
    },
    sync::{RawSyncPrimitivesProvider, RwLock},
};
use litebox_broker_protocol::segment::SegmentId;
use litebox_broker_protocol::shared_futex::{SharedFutexKey, SharedMemoryId};

use crate::PAGE_SIZE;

use crate::{
    MRemapFlags, MapFlags, ProtFlags, UserPtrMut,
    errno::Errno,
    vmem::{
        self, CreatePagesFlags, LinuxReservationStore, MappingError, PageFaultError,
        SharedObjectMapping, VmFlags, Vmem, VmemPageFaultHandler, VmemProtectError, VmemResetError,
        VmemUnmapError,
    },
};

/// Placement options for [`VmemManager::do_mmap`].
#[derive(Clone, Debug)]
pub struct MmapPlacement {
    /// Search direction when choosing an allocation address.
    pub direction: AllocationDirection,
    /// Optional bounds for the entire mapping.
    pub allowed_range: Option<Range<usize>>,
}

impl MmapPlacement {
    /// Places a guest `mmap` as Linux does by default: anywhere, searching down from the top.
    pub const GUEST: Self = Self {
        direction: AllocationDirection::TopDown,
        allowed_range: None,
    };
}

/// Checked `mprotect` arguments, made by [`VmemManager::validate_mprotect`].
#[derive(Clone, Debug)]
pub struct MprotectRequest {
    range: Range<usize>,
    permissions: MemoryRegionPermissions,
}

impl MprotectRequest {
    /// The non-empty, page-aligned range to change.
    pub fn range(&self) -> Range<usize> {
        self.range.clone()
    }

    /// The same change applied only to `range`.
    ///
    /// The caller must pass a non-empty, page-aligned range within this request.
    #[must_use]
    pub fn subrange(&self, range: Range<usize>) -> Self {
        debug_assert!(
            (range.start | range.end) & !PAGE_MASK == 0
                && range.start < range.end
                && self.range.start <= range.start
                && range.end <= self.range.end,
            "{range:x?} is not a page-aligned subrange of {:x?}",
            self.range,
        );
        Self {
            range,
            permissions: self.permissions,
        }
    }
}

/// The outcome of an operation along with the segments of the SysV attachments it ended, one per
/// attachment, which the caller must release.
#[must_use = "the ended SysV attachments must be released"]
pub struct EndedSysv<T> {
    outcome: T,
    ended: Vec<SegmentId>,
}

impl<T> EndedSysv<T> {
    fn new(outcome: T, ended: Vec<SegmentId>) -> Self {
        Self { outcome, ended }
    }

    /// An outcome that ended no attachments.
    pub fn none(outcome: T) -> Self {
        Self::new(outcome, Vec::new())
    }

    /// Maps the outcome, keeping the ended attachments.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> EndedSysv<U> {
        EndedSysv::new(f(self.outcome), self.ended)
    }

    /// Hands the ended attachments' segments to `release` and returns the outcome.
    pub fn release_with(self, release: impl FnOnce(Vec<SegmentId>)) -> T {
        release(self.ended);
        self.outcome
    }

    /// Returns the outcome of an operation in an address space that has no SysV attachments.
    pub fn without_sysv(self) -> T {
        debug_assert!(self.ended.is_empty(), "SysV attachments were ended");
        self.outcome
    }
}

/// A page manager to support `mmap`, `munmap`, and etc.
pub struct VmemManager<Platform, const ALIGN: usize>
where
    Platform: RawSyncPrimitivesProvider + PageManagementProvider<ALIGN>,
{
    vmem: RwLock<Platform, Vmem<Platform, ALIGN>>,
}

impl<Platform, const ALIGN: usize> VmemManager<Platform, ALIGN>
where
    Platform: RawSyncPrimitivesProvider + PageManagementProvider<ALIGN>,
    Platform::Reservations: LinuxReservationStore<Platform, ALIGN>,
{
    /// Create a new `VmemManager` instance.
    pub fn new(platform: &'static Platform) -> Self {
        let vmem = RwLock::new(Vmem::new(platform));
        Self { vmem }
    }

    /// Rebinds an inherited memory manager to the native child's platform.
    ///
    /// # Safety
    ///
    /// The caller must exclusively control the manager after a native clone, with no held locks.
    /// `platform` must be able to manage every inherited mapping and reservation. The copied
    /// parent runtime must never use this manager again.
    pub unsafe fn rebind_platform_after_clone(&self, platform: &'static Platform) {
        self.vmem.write().platform = platform;
    }

    pub fn has_sysv_attachments(&self) -> bool {
        self.vmem.read().has_sysv_attachments()
    }

    /// Ends the SysV attachments overlapping `range` that have no areas left, as Linux does once
    /// their last area is removed.
    pub fn end_vacated_sysv(&self, range: Range<usize>) -> EndedSysv<()> {
        EndedSysv::new((), self.vmem.write().end_vacated_sysv(range))
    }

    /// The range that a mapping of `len` bytes at `suggested_addr` replaces, if `flags` request
    /// replacement.
    fn replaced_range(
        suggested_addr: Option<usize>,
        len: usize,
        flags: MapFlags,
    ) -> Option<Range<usize>> {
        let replaces =
            flags.contains(MapFlags::MAP_FIXED) && !flags.contains(MapFlags::MAP_FIXED_NOREPLACE);
        suggested_addr
            .filter(|_| replaces)
            .map(|addr| addr..addr.saturating_add(len))
    }

    /// Checks, as Linux `shmat` does before it attaches, that a segment of `len` bytes can be
    /// attached at `addr`: fails with `EINVAL` if `require_unmapped` but a mapping overlaps the
    /// range at a nonzero `addr`, with `ENOMEM` if the range ends past the address space, and
    /// with `EPERM` if it starts below it.
    pub fn check_sysv_placement(
        &self,
        addr: usize,
        len: usize,
        require_unmapped: bool,
    ) -> Result<(), Errno> {
        if require_unmapped && addr != 0 && !self.is_unmapped(addr, len) {
            return Err(Errno::EINVAL);
        }
        let end = addr
            .checked_add(len)
            .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE));
        if end.is_none_or(|end| end > Platform::TASK_ADDR_MAX) {
            return Err(Errno::ENOMEM);
        }
        if addr < Platform::TASK_ADDR_MIN {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Whether no mapping overlaps the `len` bytes at `addr`, rounded out to pages.
    pub fn is_unmapped(&self, addr: usize, len: usize) -> bool {
        let start = addr & !(PAGE_SIZE - 1);
        let Some(end) = addr
            .checked_add(len)
            .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
        else {
            return false;
        };
        self.vmem.read().overlapping(start..end).next().is_none()
    }

    /// Create a mapping with the given flags.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `permissions` contains the permissions to set before and after the call to `op`.
    ///
    /// `allowed_range` optionally restricts placement of the entire mapping.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// Note that if the suggested address is given and [`CreatePagesFlags::FIXED_ADDR`] is set,
    /// the kernel uses it directly without checking if it is available, causing overlapping
    /// mappings to be unmapped. Caller must ensure any overlapping mappings are not used by any other.
    ///
    /// Also, caller must ensure flags are set correctly.
    unsafe fn create_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        permissions: (MemoryRegionPermissions, MemoryRegionPermissions),
        allowed_range: Option<Range<usize>>,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        let (before_perms, after_perms) = permissions;
        // SAFETY: The caller authorizes any replacements.
        let addr = unsafe {
            self.vmem.write().create_pages(
                suggested_address,
                length,
                flags,
                before_perms,
                allowed_range,
            )
        }?;
        let range = PageRange::new(addr.as_usize(), addr.as_usize() + length.as_usize())
            .expect("successful mapping must return an aligned, non-empty range");
        // call the user function with the pages
        // Note `op` may trigger page fault handler which requires write lock to `vmem`.
        if let Err(e) = op(addr) {
            // remove the mapping if the user function fails
            let mut vmem = self.vmem.write();
            unsafe { vmem.remove_mapping(range) }.unwrap();
            return Err(e);
        }
        if before_perms != after_perms {
            let mut vmem = self.vmem.write();
            if let Err(error) = unsafe { vmem.protect_mapping(range, after_perms) } {
                unsafe { vmem.remove_mapping(range) }
                    .expect("failed to remove mapping after permission update failure");
                return Err(MappingError::ProtectError(error));
            }
        }
        Ok(addr)
    }

    /// Create pages with the requested final permissions.
    ///
    /// The pages are temporarily readable and writable while `op` initializes
    /// them, then changed to `permissions` before this function returns.
    /// `allowed_range` optionally restricts placement of the entire mapping.
    ///
    /// # Safety
    ///
    /// If the suggested start address is given and [`CreatePagesFlags::FIXED_ADDR`] is set,
    /// the kernel uses it directly without checking if it is available, causing overlapping
    /// mappings to be unmapped. Caller must ensure any overlapping mappings are not used by any other.
    pub unsafe fn create_pages_with_permissions<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        permissions: MemoryRegionPermissions,
        allowed_range: Option<Range<usize>>,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                (
                    MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                    permissions,
                ),
                allowed_range,
                op,
            )
        }
    }

    /// Create readable and executable pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// If a suggested address is given and `flags` contains [`CreatePagesFlags::FIXED_ADDR`],
    /// overlapping mappings may be unmapped. The caller must ensure they are not in use.
    pub unsafe fn create_executable_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                (
                    // create READ | WRITE pages (as `op` may need to write to them, e.g., fill in the code)
                    MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                    // keep READ, turn off WRITE and turn on EXEC
                    MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
                ),
                None,
                op,
            )
        }
    }

    /// Create readable and writable pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// If a suggested address is given and `flags` contains [`CreatePagesFlags::FIXED_ADDR`],
    /// overlapping mappings may be unmapped. The caller must ensure they are not in use.
    pub unsafe fn create_writable_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
        unsafe { self.create_pages(suggested_address, length, flags, (perms, perms), None, op) }
    }

    /// Create read-only pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// If a suggested address is given and `flags` contains [`CreatePagesFlags::FIXED_ADDR`],
    /// overlapping mappings may be unmapped. The caller must ensure they are not in use.
    pub unsafe fn create_readable_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                (
                    // create READ | WRITE pages (as `op` may need to write to them, e.g., fill in the data)
                    MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
                    // keep READ, turn off WRITE
                    MemoryRegionPermissions::READ,
                ),
                None,
                op,
            )
        }
    }

    /// Create inaccessible pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// `op` is a callback for caller to initialize the created pages.
    ///
    /// # Safety
    ///
    /// If a suggested address is given and `flags` contains [`CreatePagesFlags::FIXED_ADDR`],
    /// overlapping mappings may be unmapped. The caller must ensure they are not in use.
    pub unsafe fn create_inaccessible_pages<F>(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
        op: F,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError>
    where
        F: FnOnce(Platform::RawMutPointer<u8>) -> Result<usize, MappingError>,
    {
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                (
                    MemoryRegionPermissions::empty(),
                    MemoryRegionPermissions::empty(),
                ),
                None,
                op,
            )
        }
    }

    /// Create stack pages.
    ///
    /// `suggested_address` is the hint address for where to create the pages if it is not `None`.
    /// Otherwise, let the kernel choose an available memory region.
    ///
    /// `length` is the size of the pages to be created.
    ///
    /// Set `flags` to control options such as fixed address, stack, and populate pages.
    ///
    /// # Safety
    ///
    /// If a suggested address is given and `flags` contains [`CreatePagesFlags::FIXED_ADDR`],
    /// overlapping mappings may be unmapped. The caller must ensure they are not in use.
    pub unsafe fn create_stack_pages(
        &self,
        suggested_address: Option<NonZeroAddress<ALIGN>>,
        length: NonZeroPageSize<ALIGN>,
        flags: CreatePagesFlags,
    ) -> Result<Platform::RawMutPointer<u8>, MappingError> {
        let perms = MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE;
        let flags = CreatePagesFlags::IS_STACK | flags;
        unsafe {
            self.create_pages(
                suggested_address,
                length,
                flags,
                (perms, perms),
                None,
                |_| Ok(0),
            )
        }
    }

    /// Release every memory mapping and reservation.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the released memory regions are no longer used.
    pub unsafe fn release_memory(&self) -> Result<(), VmemUnmapError> {
        // SAFETY: The caller guarantees that no released memory is still in use.
        unsafe { self.vmem.write().release_all() }.map_err(VmemUnmapError::UnmapError)
    }

    /// Ends every SysV attachment, as exec does.
    pub fn take_sysv_attachments(&self) -> EndedSysv<()> {
        EndedSysv::new((), self.vmem.write().take_sysv_attachments())
    }

    /// Expands (or shrinks) an existing memory mapping
    ///
    /// `old_addr` is the old address of the virtual memory block that you want to expand (or shrink).
    ///
    /// `old_size` is the size of the old memory block.
    ///
    /// `new_size` is the new size of the memory block.
    ///
    /// `may_move` indicates whether the memory block can be moved to a new address if there is not sufficient
    /// space to expand the old memory block at its current location.
    ///
    /// Shared areas can only shrink for now.
    ///
    /// ## Returns
    ///
    /// If the operation is successful, it returns the new address of the memory block.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the memory region is no longer used by any other.
    pub unsafe fn remap_pages(
        &self,
        old_addr: Platform::RawMutPointer<u8>,
        old_size: usize,
        new_size: usize,
        may_move: bool,
    ) -> Result<Platform::RawMutPointer<u8>, RemapError> {
        let mut vmem = self.vmem.write();
        let old_end = old_addr
            .as_usize()
            .checked_add(old_size)
            .ok_or(RemapError::InvalidRange)?;
        let old_range =
            PageRange::new(old_addr.as_usize(), old_end).ok_or(RemapError::Unaligned)?;
        match unsafe {
            vmem.resize_mapping(
                old_range,
                NonZeroPageSize::new(new_size).ok_or(RemapError::Unaligned)?,
            )
        } {
            Ok(()) => Ok(old_addr),
            Err(vmem::VmemResizeError::RangeOccupied(_) | vmem::VmemResizeError::OutOfMemory) => {
                // trying to remap a subset of an existing mapping
                if !may_move {
                    return Err(RemapError::OutOfMemory);
                }
                match unsafe {
                    vmem.move_mappings(
                        old_range,
                        None,
                        NonZeroPageSize::new(new_size).ok_or(RemapError::Unaligned)?,
                    )
                } {
                    Ok(new_addr) => Ok(new_addr),
                    Err(vmem::VmemMoveError::OutOfMemory | vmem::VmemMoveError::Unsupported) => {
                        Err(RemapError::OutOfMemory)
                    }
                    Err(vmem::VmemMoveError::UnAligned) => Err(RemapError::Unaligned),
                    Err(vmem::VmemMoveError::RemapError(err)) => Err(err),
                }
            }
            Err(vmem::VmemResizeError::NotExist(_)) => Err(RemapError::AlreadyUnallocated),
            Err(vmem::VmemResizeError::InvalidAddr { .. }) => Err(RemapError::AlreadyAllocated),
            Err(vmem::VmemResizeError::PermissionDenied) => Err(RemapError::PermissionDenied),
            Err(vmem::VmemResizeError::Unsupported) => Err(RemapError::OutOfMemory),
        }
    }

    /// Remove pages from the mapping.
    ///
    /// # Safety
    ///
    /// The caller must ensure that the memory region is no longer used by any other.
    pub unsafe fn remove_pages(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemUnmapError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len).ok_or(VmemUnmapError::UnAligned)?;
        unsafe { vmem.remove_mapping(range) }
    }

    /// Reset pages without removing its mapping.
    ///
    /// If `anonymous_only` is true and any part of the range is non‑anonymous (i.e., file‑backed),
    /// returns `Err(VmemResetError::FileBacked)`.
    ///
    /// After calling this function, the memory region remains mapped, but its contents are invalidated.
    /// Subsequent accesses to the region will result in repopulating the memory contents, either from
    /// the underlying mapped file (for file-backed mappings, which is supported) or as zero-filled pages
    /// (for anonymous mappings).
    ///
    /// # Safety
    ///
    /// The caller must ensure that the memory contents in the affected region are no longer accessed or
    /// relied upon. Any pointers or references to the previous contents become invalid.
    pub unsafe fn reset_pages(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
        anonymous_only: bool,
    ) -> Result<(), VmemResetError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let range = PageRange::new(start, start + len).ok_or(VmemResetError::UnAligned)?;
        unsafe { vmem.reset_pages(range, anonymous_only) }
    }

    /// Change pages to the requested permissions.
    ///
    /// # Safety
    ///
    /// The caller must ensure no accesses conflict with the permission change.
    /// Callers should avoid writable executable mappings unless they are strictly required.
    pub unsafe fn change_page_permissions(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
        new_permissions: MemoryRegionPermissions,
    ) -> Result<(), VmemProtectError> {
        let mut vmem = self.vmem.write();
        let start = ptr.as_usize();
        let end = start.saturating_add(len);
        let range = PageRange::new(start, end).ok_or(VmemProtectError::InvalidRange(start..end))?;
        unsafe { vmem.protect_mapping(range, new_permissions) }
    }

    /// Make pages readable and writable.
    ///
    /// # Safety
    ///
    /// The caller must ensure there is no concurrent `execute` access to the memory region.
    pub unsafe fn make_pages_writable(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
            )
        }
    }

    /// Make pages readable and executable.
    ///
    /// # Safety
    ///
    /// The caller must ensure there is no concurrent `write` access to the memory region.
    pub unsafe fn make_pages_executable(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
            )
        }
    }

    /// Make pages readable only.
    ///
    /// # Safety
    ///
    /// The caller must ensure there is no concurrent `write/execute` access to the memory region.
    pub unsafe fn make_pages_readable(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe { self.change_page_permissions(ptr, len, MemoryRegionPermissions::READ) }
    }

    /// Make pages inaccessible.
    ///
    /// # Safety
    ///
    /// The caller must ensure there is no concurrent access to the memory region.
    pub unsafe fn make_pages_inaccessible(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe { self.change_page_permissions(ptr, len, MemoryRegionPermissions::empty()) }
    }

    /// Make pages readable, writable and executable.
    ///
    /// # Safety
    ///
    /// This operation is inherently dangerous and should be used with extreme caution.
    /// Allowing pages to be both writable and executable can lead to severe security vulnerabilities,
    /// such as code injection attacks or exploitation of memory corruption bugs.
    ///
    /// The caller must ensure the following:
    /// 1. The memory region is only used for legitimate purposes, such as JIT compilation,
    ///    where writable and executable permissions are strictly necessary.
    /// 2. The memory region is properly sanitized and does not contain malicious or unintended code.
    ///
    /// It is highly recommended to minimize the use of this function and to prefer safer alternatives
    /// whenever possible. If this function must be used, ensure that the memory region is locked down
    /// and access is strictly controlled.
    pub unsafe fn make_pages_rwx(
        &self,
        ptr: Platform::RawMutPointer<u8>,
        len: usize,
    ) -> Result<(), VmemProtectError> {
        unsafe {
            self.change_page_permissions(
                ptr,
                len,
                MemoryRegionPermissions::READ
                    | MemoryRegionPermissions::WRITE
                    | MemoryRegionPermissions::EXEC,
            )
        }
    }

    /// Returns whether any mapping has shared-memory semantics.
    pub fn has_shared_mappings(&self) -> bool {
        self.vmem
            .read()
            .iter()
            .any(|(_, vma)| vma.flags().contains(VmFlags::VM_SHARED))
    }

    /// Returns whether any page in `range` maps a file's host shared object, whose pages are the
    /// file's contents in every process that maps it.
    pub fn overlaps_shared_object(&self, range: Range<usize>) -> bool {
        self.vmem
            .read()
            .overlapping(range)
            .any(|(_, vma)| vma.kind() == vmem::AreaKind::SharedObject)
    }

    /// Returns the key of the futex word at `address` if a mapping of shared memory
    /// holds all of it.
    ///
    /// Shared anonymous memory is named the first time a futex in it needs a key.
    pub fn shared_futex_key(
        &self,
        address: usize,
        issue: impl FnOnce() -> Result<Option<SharedMemoryId>, Errno>,
    ) -> Result<Option<SharedFutexKey>, Errno> {
        let Some(end) = address.checked_add(size_of::<u32>()) else {
            return Ok(None);
        };
        // Returns the area holding the whole word, if any.
        let area = |vmem: &Vmem<Platform, ALIGN>| {
            vmem.overlapping(address..end)
                .next()
                .filter(|(range, _)| range.start <= address && end <= range.end)
                .map(|(_, vma)| *vma)
        };
        let Some(vma) = area(&self.vmem.read()) else {
            return Ok(None);
        };
        if !vma.needs_shared_memory_id() {
            let Some(key) = vma.shared_futex_key(address) else {
                return Ok(None);
            };
            if !vma.flags().intersects(VmFlags::VM_ACCESS_FLAGS) {
                return Err(Errno::EFAULT);
            }
            return Ok(Some(key));
        }
        if !vma.flags().intersects(VmFlags::VM_ACCESS_FLAGS) {
            return Err(Errno::EFAULT);
        }
        // The broker is asked without holding the lock, so another thread may name the memory,
        // split it, or unmap it meanwhile. The ID is fresh and known to no one else, so it may
        // name whichever unnamed mapping holds the word by now.
        let Some(memory) = issue()? else {
            return Ok(None);
        };
        let mut vmem = self.vmem.write();
        if let Some(mapping) = area(&vmem).and_then(|vma| vma.unnamed_shared_mapping()) {
            vmem.name_shared_mapping(mapping, memory);
        }
        Ok(area(&vmem).and_then(|vma| vma.shared_futex_key(address)))
    }

    /// Names, with IDs from `issue`, every shared anonymous mapping that has no name yet, so
    /// that a native fork child, which inherits the names, keys futexes in it as this process
    /// does.
    ///
    /// Other threads must not map memory meanwhile.
    pub fn name_shared_memory(
        &self,
        mut issue: impl FnMut() -> Result<Option<SharedMemoryId>, Errno>,
    ) -> Result<(), Errno> {
        let mut unnamed: Vec<NonZeroU64> = self
            .vmem
            .read()
            .iter()
            .filter_map(|(_, vma)| vma.unnamed_shared_mapping())
            .collect();
        unnamed.sort_unstable();
        unnamed.dedup();
        for mapping in unnamed {
            let Some(memory) = issue()? else {
                return Ok(());
            };
            self.vmem.write().name_shared_mapping(mapping, memory);
        }
        Ok(())
    }

    /// Returns all mappings in a vector.
    pub fn mappings(&self) -> Vec<(Range<usize>, VmFlags)> {
        self.vmem
            .read()
            .iter()
            .map(|(r, vma)| (r.start..r.end, vma.flags()))
            .collect()
    }

    /// Returns the mappings that overlap `range`, unclipped and in address order.
    pub fn overlapping(&self, range: Range<usize>) -> Vec<(Range<usize>, VmFlags)> {
        self.vmem
            .read()
            .overlapping(range)
            .map(|(r, vma)| (r.start..r.end, vma.flags()))
            .collect()
    }

    /// Returns whether every byte in `range` is mapped with `required` permissions.
    pub fn range_has_permissions(
        &self,
        range: Range<usize>,
        required: MemoryRegionPermissions,
    ) -> bool {
        if range.start > range.end {
            return false;
        }
        self.range_prefix_with_permissions(range.clone(), required) == range.len()
    }

    /// Returns the length of the contiguous prefix of `range` mapped with `required` permissions.
    pub fn range_prefix_with_permissions(
        &self,
        range: Range<usize>,
        required: MemoryRegionPermissions,
    ) -> usize {
        if range.start >= range.end {
            return 0;
        }
        let vmem = self.vmem.read();
        let mut covered_until = range.start;
        while covered_until < range.end {
            let Some((mapped, area)) = vmem
                .overlapping(covered_until..Platform::TASK_ADDR_MAX)
                .next()
            else {
                break;
            };
            let area_permissions = MemoryRegionPermissions::from(area.flags());
            if mapped.start > covered_until {
                let fault_addr = covered_until & !(ALIGN - 1);
                let stack_can_grow = (Platform::TASK_ADDR_MIN..Platform::TASK_ADDR_MAX)
                    .contains(&fault_addr)
                    && area.flags().contains(VmFlags::VM_GROWSDOWN)
                    && area_permissions.contains(required)
                    && vmem
                        .overlapping(Platform::TASK_ADDR_MIN..fault_addr)
                        .next_back()
                        .is_none_or(|(previous_range, previous_area)| {
                            (previous_area.flags().contains(VmFlags::VM_GROWSDOWN)
                                && !(previous_area.flags() & VmFlags::VM_ACCESS_FLAGS).is_empty())
                                || fault_addr - previous_range.end
                                    >= Vmem::<Platform, ALIGN>::STACK_GUARD_GAP
                        });
                if !stack_can_grow {
                    break;
                }
            } else if !area_permissions.contains(required) {
                break;
            }
            covered_until = covered_until.max(mapped.end);
        }
        covered_until.saturating_sub(range.start).min(range.len())
    }

    /// Get the memory permissions of a given address range.
    ///
    /// `ptr` specifies the start address of the memory range.
    /// `len` specifies the length of the memory range.
    /// This function returns `MemoryRegionPermissions` only if the range is valid.
    /// A memory range is invalid if it contains:
    /// - Unmapped pages
    /// - Memory pages with different permissions
    pub fn get_memory_permissions(
        &self,
        ptr: NonZeroAddress<ALIGN>,
        len: NonZeroPageSize<ALIGN>,
    ) -> Option<MemoryRegionPermissions> {
        self.get_memory_flags(ptr, len).map(Into::into)
    }

    /// Get the flags of a given address range, which is valid under the same conditions as for
    /// [`Self::get_memory_permissions`].
    pub fn get_memory_flags(
        &self,
        ptr: NonZeroAddress<ALIGN>,
        len: NonZeroPageSize<ALIGN>,
    ) -> Option<VmFlags> {
        let vmem = self.vmem.read();
        let start = ptr.as_usize();
        let end = start + len.as_usize();
        let page_range = PageRange::<ALIGN>::new(start, end)?;
        vmem.get_memory_flags(page_range)
    }
}

/// If Backend also implements [`VmemPageFaultHandler`], it can handle page faults.
impl<Platform, const ALIGN: usize> VmemManager<Platform, ALIGN>
where
    Platform: RawSyncPrimitivesProvider + PageManagementProvider<ALIGN>,
    Platform: VmemPageFaultHandler,
    Platform::Reservations: LinuxReservationStore<Platform, ALIGN>,
{
    /// Handle page fault at the given address.
    ///
    /// # Safety
    ///
    /// This should only be called from the kernel page fault handler, serialized with any copy of
    /// the address space (its lock serializes the faults and mapping changes made through it; see
    /// [`VmemPageFaultHandler::handle_page_fault`]).
    pub unsafe fn handle_page_fault(
        &self,
        fault_addr: usize,
        error_code: u64,
    ) -> Result<(), PageFaultError> {
        let fault_addr = fault_addr & !(ALIGN - 1);
        if !(Platform::TASK_ADDR_MIN..Platform::TASK_ADDR_MAX).contains(&fault_addr) {
            return Err(PageFaultError::AccessError("Invalid address"));
        }

        let mut vmem = self.vmem.write();
        // Find the range closest to the fault address
        let (start, vma) = {
            let (r, vma) = vmem
                .overlapping(fault_addr..Platform::TASK_ADDR_MAX)
                .next()
                .ok_or(PageFaultError::AccessError("no mapping"))?;
            (r.start, *vma)
        };
        if fault_addr < start {
            // address is out of range, test if it is next to a stack
            if !vma.flags().contains(VmFlags::VM_GROWSDOWN) {
                return Err(PageFaultError::AccessError("no mapping"));
            }

            if !vmem
                .overlapping(Platform::TASK_ADDR_MIN..fault_addr)
                .next_back()
                .is_none_or(|(prev_range, prev_vma)| {
                    // Enforce gap between stack and other preceding non-stack mappings.
                    // Either the previous mapping is also a stack mapping w/ some access flags
                    // or the previous mapping is far enough from the fault address
                    (prev_vma.flags().contains(VmFlags::VM_GROWSDOWN)
                        && !(prev_vma.flags() & VmFlags::VM_ACCESS_FLAGS).is_empty())
                        || fault_addr - prev_range.end >= Vmem::<Platform, ALIGN>::STACK_GUARD_GAP
                })
            {
                return Err(PageFaultError::AllocationFailed);
            }
            let Some(range) = PageRange::new(fault_addr, start) else {
                unreachable!()
            };
            if let Err(err) = unsafe {
                vmem.insert_mapping(
                    range,
                    vma,
                    false,
                    litebox::platform::page_mgmt::FixedAddressBehavior::NoReplace,
                )
            } {
                litebox_util_log::debug!("failed to grow stack: {err:?}");
                return Err(PageFaultError::AllocationFailed);
            }
        }

        if <Platform as VmemPageFaultHandler>::access_error(error_code, vma.flags()) {
            return Err(PageFaultError::AccessError("access error"));
        }

        unsafe {
            vmem.platform
                .handle_page_fault(fault_addr, vma.flags(), error_code)
        }
    }
}

const PAGE_MASK: usize = !(PAGE_SIZE - 1);

fn memory_region_permissions(prot: ProtFlags) -> Option<MemoryRegionPermissions> {
    if prot.bits() & !ProtFlags::PROT_READ_WRITE_EXEC.bits() != 0 {
        return None;
    }
    let mut permissions = MemoryRegionPermissions::empty();
    permissions.set(
        MemoryRegionPermissions::READ,
        prot.contains(ProtFlags::PROT_READ),
    );
    permissions.set(
        MemoryRegionPermissions::WRITE,
        prot.contains(ProtFlags::PROT_WRITE),
    );
    permissions.set(
        MemoryRegionPermissions::EXEC,
        prot.contains(ProtFlags::PROT_EXEC),
    );
    Some(permissions)
}

impl From<MapFlags> for CreatePagesFlags {
    fn from(flags: MapFlags) -> Self {
        let mut create_flags = Self::empty();
        // MAP_FIXED_NOREPLACE implies MAP_FIXED behavior (exact address, not a hint)
        create_flags.set(
            Self::FIXED_ADDR,
            flags.intersects(MapFlags::MAP_FIXED | MapFlags::MAP_FIXED_NOREPLACE),
        );
        create_flags.set(
            Self::NOREPLACE,
            flags.contains(MapFlags::MAP_FIXED_NOREPLACE),
        );
        create_flags.set(
            Self::POPULATE_PAGES_IMMEDIATELY,
            flags.contains(MapFlags::MAP_POPULATE),
        );
        create_flags.set(Self::MAP_FILE, !flags.contains(MapFlags::MAP_ANONYMOUS));
        create_flags.set(Self::SHARED, flags.contains(MapFlags::MAP_SHARED));
        create_flags
    }
}

impl From<ProtFlags> for MemoryRegionPermissions {
    fn from(prot: ProtFlags) -> Self {
        let mut permissions = Self::empty();
        permissions.set(Self::READ, prot.contains(ProtFlags::PROT_READ));
        permissions.set(Self::WRITE, prot.contains(ProtFlags::PROT_WRITE));
        permissions.set(Self::EXEC, prot.contains(ProtFlags::PROT_EXEC));
        permissions
    }
}

impl<Platform> VmemManager<Platform, PAGE_SIZE>
where
    Platform: litebox::platform::RawPointerProvider
        + litebox::sync::RawSyncPrimitivesProvider
        + litebox::platform::PageManagementProvider<PAGE_SIZE>,
    Platform::Reservations: LinuxReservationStore<Platform, PAGE_SIZE>,
{
    /// Converts `mmap` arguments into the flags, address, length, and permissions to create a
    /// mapping with.
    fn mmap_arguments(
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        placement: &MmapPlacement,
    ) -> Result<
        (
            CreatePagesFlags,
            Option<NonZeroAddress<PAGE_SIZE>>,
            NonZeroPageSize<PAGE_SIZE>,
            MemoryRegionPermissions,
        ),
        MappingError,
    > {
        let mut flags = CreatePagesFlags::from(flags);
        flags.set(
            CreatePagesFlags::TOP_DOWN,
            placement.direction == AllocationDirection::TopDown,
        );
        let suggested_addr = match suggested_addr {
            Some(addr) => Some(NonZeroAddress::new(addr).ok_or(MappingError::UnAligned)?),
            None => None,
        };
        let length = NonZeroPageSize::new(len).ok_or(MappingError::UnAligned)?;
        let permissions =
            memory_region_permissions(prot).ok_or(MappingError::InvalidPermissions)?;
        Ok((flags, suggested_addr, length, permissions))
    }

    /// Creates an anonymous or file-backed mapping with Linux `mmap` semantics.
    ///
    /// `placement` controls the allocation direction and optional address bounds.
    /// `op` initializes the mapping while it is writable;
    /// its error removes the new mapping. A file-backed mapping is expected to be filled with the
    /// file's contents from its start, so the platform is hinted to back it with larger pages.
    ///
    /// Also returns the SysV attachments it ended, even if it failed.
    pub fn do_mmap(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        placement: MmapPlacement,
        op: impl FnOnce(UserPtrMut<u8>) -> Result<usize, MappingError>,
    ) -> EndedSysv<Result<UserPtrMut<u8>, MappingError>> {
        let mapped = self.map_pages(suggested_addr, len, prot, flags, placement, op);
        Self::replaced_range(suggested_addr, len, flags)
            .map_or_else(|| EndedSysv::none(()), |range| self.end_vacated_sysv(range))
            .map(|()| mapped)
    }

    fn map_pages(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        placement: MmapPlacement,
        op: impl FnOnce(UserPtrMut<u8>) -> Result<usize, MappingError>,
    ) -> Result<UserPtrMut<u8>, MappingError> {
        let (flags, suggested_addr, length, permissions) =
            Self::mmap_arguments(suggested_addr, len, prot, flags, &placement)?;
        let file_backed = flags.contains(CreatePagesFlags::MAP_FILE);
        let platform = self.vmem.read().platform;
        let op = |p: Platform::RawMutPointer<u8>| {
            if file_backed {
                // The first write to each fresh page takes a fault, and for programs with large
                // segments these faults dominate startup. Since `op` fills a file mapping from its
                // start up to the end of the file, let the platform back it with larger pages,
                // which take fewer faults and leave at most one larger page past the end of the
                // file.
                platform.advise_fill(p.as_usize()..p.as_usize() + len);
            }
            op(UserPtrMut::from_platform_ptr::<Platform>(p))
        };
        let before = if file_backed || !permissions.is_empty() {
            MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE
        } else {
            // Anonymous PROT_NONE mappings are reservations and need no writable
            // initialization window.
            permissions
        };
        // SAFETY: The caller authorizes replacements through mmap flags; vmem tracks the mapping.
        unsafe {
            self.create_pages(
                suggested_addr,
                length,
                flags,
                (before, permissions),
                placement.allowed_range,
                op,
            )
        }
        .map(UserPtrMut::from_platform_ptr::<Platform>)
    }

    /// Maps a host shared object as a `MAP_SHARED` file mapping with Linux `mmap` semantics.
    ///
    /// Also returns the SysV attachments it ended, even if it failed.
    pub fn do_mmap_shared_object(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        placement: MmapPlacement,
        mapping: SharedObjectMapping<
            litebox::platform::page_mgmt::SharedObjectOf<Platform, PAGE_SIZE>,
        >,
    ) -> EndedSysv<Result<UserPtrMut<u8>, MappingError>>
    where
        Platform: litebox::platform::SharedObjectProvider<PAGE_SIZE>,
    {
        self.map_shared_object(suggested_addr, len, prot, flags, placement, mapping, None)
            .map(|mapped| {
                mapped.map_err(|error| match error {
                    // The reservation store cannot back pages with the object: Linux reports a
                    // file it cannot map as `ENODEV`.
                    MappingError::MapError(AllocationError::UnsupportedByPlatform) => {
                        MappingError::NotAFile
                    }
                    error => error,
                })
            })
    }

    /// Maps `object` as one SysV attachment of segment `id`, which the broker already counts,
    /// as a shared mapping of `len` bytes, a multiple of the page size, placed as
    /// `suggested_addr` and `flags` request with Linux `mmap` semantics, except that a
    /// `MAP_FIXED_NOREPLACE` collision fails with `EINVAL`, as `shmat` does.
    ///
    /// Also returns the SysV attachments it ended, even if it failed.
    pub fn attach_sysv(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        object: litebox::fs::SharedFileObject<
            litebox::platform::page_mgmt::SharedObjectOf<Platform, PAGE_SIZE>,
        >,
        id: SegmentId,
    ) -> EndedSysv<Result<UserPtrMut<u8>, Errno>>
    where
        Platform: litebox::platform::SharedObjectProvider<PAGE_SIZE>,
    {
        let no_replace = flags.contains(MapFlags::MAP_FIXED_NOREPLACE);
        let mapping = SharedObjectMapping {
            file: object,
            offset: 0,
        };
        self.map_shared_object(
            suggested_addr,
            len,
            prot,
            flags | MapFlags::MAP_SHARED,
            MmapPlacement::GUEST,
            mapping,
            Some(id),
        )
        .map(|attached| {
            attached.map_err(|error| match error {
                MappingError::MapError(
                    AllocationError::AddressInUse | AllocationError::AddressInUseByPlatform,
                ) if no_replace => Errno::EINVAL,
                MappingError::MapError(AllocationError::UnsupportedByPlatform) => Errno::ENOSYS,
                error => error.into(),
            })
        })
    }

    /// Maps a host shared object with Linux `mmap` semantics, as one SysV attachment of
    /// `segment` if given.
    #[expect(clippy::too_many_arguments, reason = "the arguments of a shared mmap")]
    fn map_shared_object(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        placement: MmapPlacement,
        mapping: SharedObjectMapping<
            litebox::platform::page_mgmt::SharedObjectOf<Platform, PAGE_SIZE>,
        >,
        segment: Option<SegmentId>,
    ) -> EndedSysv<Result<UserPtrMut<u8>, MappingError>>
    where
        Platform: litebox::platform::SharedObjectProvider<PAGE_SIZE>,
    {
        let replaced = Self::replaced_range(suggested_addr, len, flags);
        let (flags, suggested_addr, length, permissions) =
            match Self::mmap_arguments(suggested_addr, len, prot, flags, &placement) {
                Ok(arguments) => arguments,
                Err(error) => return EndedSysv::none(Err(error)),
            };
        let mut vmem = self.vmem.write();
        // SAFETY: The caller authorizes replacements through mmap flags; vmem tracks the
        // mapping.
        let mapped = unsafe {
            match segment {
                Some(id) => {
                    vmem.attach_sysv(suggested_addr, length, flags, permissions, mapping, id)
                }
                None => vmem.create_shared_object_mapping(
                    suggested_addr,
                    length,
                    flags,
                    permissions,
                    placement.allowed_range,
                    mapping,
                ),
            }
        }
        .map(UserPtrMut::from_platform_ptr::<Platform>)
        .map_err(MappingError::MapError);
        let ended = replaced.map_or_else(Vec::new, |range| vmem.end_vacated_sysv(range));
        EndedSysv::new(mapped, ended)
    }

    /// Detaches the remaining pages of the newest SysV attachment placed at `base` that has any,
    /// as `shmdt` does, and fails with `EINVAL` if none has. Also returns the attachments it
    /// ended, even if it failed.
    pub fn detach_sysv(&self, base: usize) -> EndedSysv<Result<(), Errno>> {
        // SAFETY: As for `munmap`, host code reaches guest pages only through fault-aware copies
        // and holds no borrow of them.
        let (result, ended) = unsafe { self.vmem.write().detach_sysv(base) };
        EndedSysv::new(result, ended)
    }

    /// Handle syscall `msync`.
    ///
    /// Every shared file mapping either maps the host shared object holding the file's contents,
    /// which is the file itself, or is a read-only copy of the file. Neither holds changes to
    /// write back, so this validates its arguments as Linux does, then succeeds.
    pub fn sys_msync(
        &self,
        addr: UserPtrMut<u8>,
        len: usize,
        flags: crate::MsyncFlags,
    ) -> Result<(), Errno> {
        use crate::MsyncFlags;
        let known = MsyncFlags::MS_ASYNC | MsyncFlags::MS_INVALIDATE | MsyncFlags::MS_SYNC;
        if addr.as_usize() & !PAGE_MASK != 0
            || !known.contains(flags)
            || flags.contains(MsyncFlags::MS_ASYNC | MsyncFlags::MS_SYNC)
        {
            return Err(Errno::EINVAL);
        }
        // Like Linux, round the length up modulo the address space, so that one within a page of
        // its end wraps to zero.
        let len = len.wrapping_add(PAGE_SIZE - 1) & PAGE_MASK;
        let end = addr.as_usize().checked_add(len).ok_or(Errno::ENOMEM)?;
        let range = addr.as_usize()..end;
        if range.is_empty() {
            return Ok(());
        }
        if self.vmem.read().has_gaps(&range) {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    /// Handle syscall `munmap`.
    ///
    /// Also returns the SysV attachments it ended.
    pub fn sys_munmap(&self, addr: UserPtrMut<u8>, len: usize) -> EndedSysv<Result<(), Errno>> {
        let start = addr.as_usize();
        let end = (len.checked_next_multiple_of(PAGE_SIZE))
            .and_then(|aligned_len| start.checked_add(aligned_len));
        let Some(end) = end
            .filter(|&end| start & !PAGE_MASK == 0 && len != 0 && end <= Platform::TASK_ADDR_MAX)
        else {
            return EndedSysv::none(Err(Errno::EINVAL));
        };
        let mut vmem = self.vmem.write();
        let removed = match PageRange::new(start, end) {
            // SAFETY: Host code reaches guest pages only through fault-aware copies and holds no
            // borrow of them.
            Some(range) => unsafe { vmem.remove_mapping(range) },
            None => Err(VmemUnmapError::UnAligned),
        };
        let ended = vmem.end_vacated_sysv(start..end);
        drop(vmem);
        let result = match removed {
            Err(VmemUnmapError::UnAligned | VmemUnmapError::InvalidRange(_)) => Err(Errno::EINVAL),
            Err(VmemUnmapError::UnmapError(e)) => match e {
                // It is not an error if the indicated range does not contain any mapped pages.
                DeallocationError::AlreadyUnallocated => Ok(()),
                e => Err(e.into()),
            },
            Ok(()) => Ok(()),
        };
        EndedSysv::new(result, ended)
    }

    /// Handle syscall `mprotect`.
    pub fn sys_mprotect(
        &self,
        addr: UserPtrMut<u8>,
        len: usize,
        prot: ProtFlags,
    ) -> Result<(), Errno> {
        match self.validate_mprotect(addr, len, prot)? {
            Some(request) => self.mprotect(request),
            None => Ok(()),
        }
    }

    /// Validates `mprotect` arguments as Linux does, without changing anything.
    ///
    /// Returns `None` when there is nothing to change; otherwise the request covers whole pages
    /// and can be applied with [`Self::mprotect`].
    pub fn validate_mprotect(
        &self,
        addr: UserPtrMut<u8>,
        len: usize,
        prot: ProtFlags,
    ) -> Result<Option<MprotectRequest>, Errno> {
        let start = addr.as_usize();
        if prot.contains(ProtFlags::PROT_GROWSDOWN | ProtFlags::PROT_GROWSUP) {
            return Err(Errno::EINVAL);
        }
        if start & !PAGE_MASK != 0 {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(None);
        }
        let end = len
            .checked_next_multiple_of(PAGE_SIZE)
            .and_then(|len| start.checked_add(len))
            .ok_or(Errno::ENOMEM)?;
        let permissions = memory_region_permissions(prot).ok_or(Errno::EINVAL)?;
        // Linux reports ranges past the end of user memory as unmapped, after checking `prot`.
        if end > Platform::TASK_ADDR_MAX {
            return Err(Errno::ENOMEM);
        }
        Ok(Some(MprotectRequest {
            range: start..end,
            permissions,
        }))
    }

    /// Applies an `mprotect` request from [`Self::validate_mprotect`].
    pub fn mprotect(&self, request: MprotectRequest) -> Result<(), Errno> {
        let MprotectRequest { range, permissions } = request;
        let addr = UserPtrMut::<u8>::from_usize(range.start).to_platform_ptr::<Platform>();
        // SAFETY: Host code reaches guest pages only through fault-aware copies and holds no
        // borrow of them.
        unsafe { self.change_page_permissions(addr, range.len(), permissions) }.map_err(Errno::from)
    }

    /// Handle syscall `mremap`.
    ///
    /// Also returns the SysV attachments it ended.
    pub fn sys_mremap(
        &self,
        old_addr: UserPtrMut<u8>,
        old_size: usize,
        new_size: usize,
        flags: MRemapFlags,
        new_addr: usize,
    ) -> EndedSysv<Result<UserPtrMut<u8>, Errno>> {
        let remapped = self.mremap(old_addr, old_size, new_size, flags, new_addr);
        // SysV areas never move, so only the old range can lose them.
        let start = old_addr.as_usize();
        (self.end_vacated_sysv(start..start.saturating_add(old_size))).map(|()| remapped)
    }

    fn mremap(
        &self,
        old_addr: UserPtrMut<u8>,
        old_size: usize,
        new_size: usize,
        flags: MRemapFlags,
        _new_addr: usize,
    ) -> Result<UserPtrMut<u8>, Errno> {
        if flags.intersects(
            (MRemapFlags::MREMAP_FIXED
                | MRemapFlags::MREMAP_MAYMOVE
                | MRemapFlags::MREMAP_DONTUNMAP)
                .complement(),
        ) {
            return Err(Errno::EINVAL);
        }
        if flags.contains(MRemapFlags::MREMAP_FIXED) && !flags.contains(MRemapFlags::MREMAP_MAYMOVE)
        {
            return Err(Errno::EINVAL);
        }
        /*
         * MREMAP_DONTUNMAP is always a move and it does not allow resizing
         * in the process.
         */
        if flags.contains(MRemapFlags::MREMAP_DONTUNMAP)
            && (!flags.contains(MRemapFlags::MREMAP_MAYMOVE) || old_size != new_size)
        {
            return Err(Errno::EINVAL);
        }
        if old_addr.as_usize() & !PAGE_MASK != 0 {
            return Err(Errno::EINVAL);
        }

        let old_size = old_size
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Errno::EINVAL)?;
        let new_size = new_size
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Errno::EINVAL)?;
        if new_size == 0 {
            return Err(Errno::EINVAL);
        }

        if flags.intersects(MRemapFlags::MREMAP_FIXED | MRemapFlags::MREMAP_DONTUNMAP) {
            litebox_util_log::warn!(
                flags:? = flags;
                "MREMAP_FIXED and MREMAP_DONTUNMAP are unsupported"
            );
            return Err(Errno::EINVAL);
        }

        unsafe {
            self.remap_pages(
                old_addr.to_platform_ptr::<Platform>(),
                old_size,
                new_size,
                flags.contains(MRemapFlags::MREMAP_MAYMOVE),
            )
        }
        .map(UserPtrMut::from_platform_ptr::<Platform>)
        .map_err(Errno::from)
    }

    /// Applies the supported Linux `madvise` behaviors to a mapped range.
    ///
    /// `Normal`, `DontFork`, and `DoFork` are currently no-ops. `DontNeed` discards any mapping
    /// contents, while `Free` only discards anonymous contents; neither discards the contents of
    /// shared anonymous memory or shared file mappings, which other processes may still see.
    /// Unsupported advice values fail with `EINVAL`.
    pub fn sys_madvise(
        &self,
        addr: UserPtrMut<u8>,
        len: usize,
        advice: crate::MadviseBehavior,
    ) -> Result<(), Errno> {
        if addr.as_usize() & !PAGE_MASK != 0 {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(());
        }
        let aligned_len = len
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Errno::EINVAL)?;
        let end = addr
            .as_usize()
            .checked_add(aligned_len)
            .ok_or(Errno::EINVAL)?;
        if end > Platform::TASK_ADDR_MAX {
            return Err(Errno::ENOMEM);
        }

        let addr = addr.to_platform_ptr::<Platform>();
        match advice {
            crate::MadviseBehavior::Normal
            | crate::MadviseBehavior::DontFork
            | crate::MadviseBehavior::DoFork => {
                // No-op for now, as we don't support fork yet.
                Ok(())
            }
            crate::MadviseBehavior::DontNeed => {
                // After a successful MADV_DONTNEED operation, the semantics of memory access in the specified region are changed:
                // subsequent accesses of pages in the range will succeed, but will result in either repopulating the memory contents
                // from the up-to-date contents of the underlying mapped file (for shared file mappings, shared anonymous mappings,
                // and shmem-based techniques such as System V shared memory segments) or zero-fill-on-demand pages for anonymous private mappings.
                //
                // Shared anonymous and shared file pages keep their contents; others are
                // discarded without removing the mapping.
                unsafe { self.reset_pages(addr, aligned_len, false) }.map_err(Errno::from)
            }
            crate::MadviseBehavior::Free => {
                unsafe { self.reset_pages(addr, aligned_len, true) }.map_err(Errno::from)
            }
            _ => {
                litebox_util_log::debug!("unsupported madvise behavior {advice:?}");
                Err(Errno::EINVAL)
            }
        }
    }
}
