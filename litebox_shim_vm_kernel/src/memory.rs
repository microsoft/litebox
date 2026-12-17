// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The kernel's record of a process's mappings and permissions.
//!
//! Contract (see `litebox_common_vm_abi`, Memory): this record is
//! authoritative for demand paging, call validation, and anything about
//! security or resources. The runner's shim chooses the layout of the
//! runner-managed area, but nothing here relies on its view; if the views
//! disagree, only that process's calls fail or no-op.
//!
//! A region of shared memory holds the memory, as Linux's `vma->vm_file`, and
//! has a ceiling on its access, the broker's grant, as `VM_MAYWRITE` and
//! `VM_MAYEXEC`.
//! The record attaches the address space to each memory it maps, and keeps
//! the memory's views of it current, so that shrinks reach its leaves.

use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::ops::Range;
use litebox::platform::page_mgmt::{
    AllocationOptions, FixedAddressBehavior, MemoryRegionPermissions,
};
use litebox::platform::{PageManagementProvider, RawConstPointer as _, RawMutPointer as _};
use litebox::user_pointers::UserPtr;
use litebox_common_linux::{
    PAGE_SIZE,
    vmem::{VmFlags, VmemPageFaultHandler},
};
use litebox_common_vm_abi::{Placement, Populate, Prot, Sharing, Status};
use litebox_platform_vm_kernel::VmKernel;
use litebox_platform_vm_kernel::mm::shared_memory::{
    SharedMemory, SharedMemoryAttachment, SharedMemoryFault, ViewError,
};
use rangemap::RangeMap;

type UserConstPtr<T> = <VmKernel as litebox::platform::RawPointerProvider>::RawConstPointer<T>;
type UserMutPtr<T> = <VmKernel as litebox::platform::RawPointerProvider>::RawMutPointer<T>;

fn permissions(prot: Prot) -> MemoryRegionPermissions {
    let mut permissions = MemoryRegionPermissions::empty();
    permissions.set(MemoryRegionPermissions::READ, prot.read());
    permissions.set(MemoryRegionPermissions::WRITE, prot.write());
    permissions.set(MemoryRegionPermissions::EXEC, prot.exec());
    permissions
}

fn vm_flags(prot: Prot) -> VmFlags {
    let mut flags = VmFlags::empty();
    flags.set(VmFlags::VM_READ, prot.read());
    flags.set(VmFlags::VM_WRITE, prot.write());
    flags.set(VmFlags::VM_EXEC, prot.exec());
    flags
}

pub(crate) const fn within(prot: Prot, ceiling: Prot) -> bool {
    (!prot.read() || ceiling.read())
        && (!prot.write() || ceiling.write())
        && (!prot.exec() || ceiling.exec())
}

/// # Errors
///
/// [`Status::InvalidArgument`] unless page-aligned and nonempty;
/// [`Status::Denied`] outside `bounds`.
pub(crate) fn checked_range(
    addr: u64,
    len: u64,
    bounds: Range<u64>,
) -> Result<Range<usize>, Status> {
    let end = addr.checked_add(len).ok_or(Status::InvalidArgument)?;
    if len == 0 || !addr.is_multiple_of(PAGE_SIZE as u64) || !len.is_multiple_of(PAGE_SIZE as u64) {
        return Err(Status::InvalidArgument);
    }
    if addr < bounds.start || end > bounds.end {
        return Err(Status::Denied);
    }
    let start = usize::try_from(addr).map_err(|_| Status::InvalidArgument)?;
    let end = usize::try_from(end).map_err(|_| Status::InvalidArgument)?;
    Ok(start..end)
}

/// x86 page-fault error code bit.
const PF_INSTRUCTION_FETCH: u64 = 1 << 4;

/// Equal only to the same memory, so regions of different memory never merge.
#[derive(Clone)]
pub(crate) struct MemoryRef(pub(crate) Arc<SharedMemory>);

impl PartialEq for MemoryRef {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for MemoryRef {}

impl PartialOrd for MemoryRef {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// By identity, to find attachments by memory.
impl Ord for MemoryRef {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        Arc::as_ptr(&self.0).cmp(&Arc::as_ptr(&other.0))
    }
}

/// Where `memory`'s attachment is in `attachments`, sorted by memory, or would
/// be.
fn find<M: Ord, A>(attachments: &[(M, A)], memory: &M) -> Result<usize, usize> {
    attachments.binary_search_by(|(attached, _)| attached.cmp(memory))
}

/// What [`Mappings`] needs of the platform; a seam for tests.
pub(crate) trait Frames {
    type Memory: Clone + Ord;
    /// The current address space's attachment to a shared memory, which ends
    /// when dropped.
    type Attachment;

    /// Anonymous memory ([`Sharing::Private`] or [`Sharing::Shared`]).
    fn allocate(
        &self,
        range: Range<usize>,
        prot: Prot,
        placement: Placement,
        populate: Populate,
        sharing: Sharing,
    ) -> Result<(), Status>;

    /// # Safety
    ///
    /// The kernel must hold no references into the range's user memory.
    unsafe fn release(&self, range: Range<usize>) -> Result<(), Status>;

    /// # Safety
    ///
    /// As for [`Self::release`].
    unsafe fn protect(&self, range: Range<usize>, prot: Prot) -> Result<(), Status>;

    /// Whether the page at `addr` was populated.
    ///
    /// # Safety
    ///
    /// For a page fault on a page mapped with `flags` that they allow,
    /// serialized as [`VmemPageFaultHandler::handle_page_fault`] requires.
    unsafe fn populate(&self, addr: usize, flags: VmFlags, error_code: u64) -> bool;

    fn attach(&self, memory: &Self::Memory) -> Result<Self::Attachment, Status>;

    /// Before any page in `range` can be mapped.
    fn map_view(
        &self,
        attachment: &Self::Attachment,
        range: Range<usize>,
        base: usize,
    ) -> Result<(), Status>;

    /// Room for a change of `attachment`'s views, so that it cannot fail.
    fn reserve_view(&self, attachment: &Self::Attachment) -> Result<(), Status>;

    /// Once no leaf is left in `range`.
    fn unmap_view(&self, attachment: &Self::Attachment, range: Range<usize>);

    /// # Safety
    ///
    /// As for [`Self::populate`], in `attachment`'s address space.
    unsafe fn populate_shared(
        &self,
        addr: usize,
        attachment: &Self::Attachment,
        offset: u64,
        flags: VmFlags,
        error_code: u64,
    ) -> Result<(), SharedMemoryFault>;
}

impl Frames for VmKernel {
    type Memory = MemoryRef;
    type Attachment = SharedMemoryAttachment;

    fn allocate(
        &self,
        range: Range<usize>,
        prot: Prot,
        placement: Placement,
        populate: Populate,
        sharing: Sharing,
    ) -> Result<(), Status> {
        let behavior = match placement {
            Placement::NoReplace => FixedAddressBehavior::NoReplace,
            Placement::Replace => FixedAddressBehavior::Replace,
        };
        // Every page exists before a clone can share it, since a page each process populated
        // later would be its own.
        let options = match sharing {
            Sharing::Private if populate == Populate::Now => AllocationOptions::POPULATE,
            Sharing::Private => AllocationOptions::empty(),
            Sharing::Shared => AllocationOptions::POPULATE | AllocationOptions::SHARED,
            Sharing::Memory => return Err(Status::InvalidArgument),
        };
        // Safety: Mappings supplies an aligned user range, excludes conflicting access during
        // replacement, and retains ownership through its range map.
        unsafe {
            <VmKernel as PageManagementProvider<PAGE_SIZE>>::reserve_and_commit_pages(
                self,
                core::iter::empty,
                range,
                permissions(prot),
                options,
                behavior,
            )
        }
        .map(|_| ())
        .map_err(|e| match e {
            litebox::platform::page_mgmt::AllocationError::OutOfMemory => Status::NoMemory,
            _ => Status::InvalidArgument,
        })
    }

    unsafe fn release(&self, range: Range<usize>) -> Result<(), Status> {
        // Safety: forwarded to the caller.
        unsafe { <VmKernel as PageManagementProvider<PAGE_SIZE>>::release_pages(self, range) }
            .map_err(|_| Status::InvalidArgument)
    }

    unsafe fn protect(&self, range: Range<usize>, prot: Prot) -> Result<(), Status> {
        // Safety: forwarded to the caller.
        unsafe {
            <VmKernel as PageManagementProvider<PAGE_SIZE>>::protect_pages(
                self,
                core::iter::empty,
                range,
                permissions(prot),
            )
        }
        .map_err(|_| Status::InvalidArgument)
    }

    unsafe fn populate(&self, addr: usize, flags: VmFlags, error_code: u64) -> bool {
        // Safety: forwarded to the caller.
        unsafe { self.handle_page_fault(addr, flags, error_code) }.is_ok()
    }

    fn attach(&self, memory: &MemoryRef) -> Result<SharedMemoryAttachment, Status> {
        memory
            .0
            .attach(self, self.current_address_space())
            .map_err(|_| Status::NoMemory)
    }

    fn map_view(
        &self,
        attachment: &SharedMemoryAttachment,
        range: Range<usize>,
        base: usize,
    ) -> Result<(), Status> {
        match attachment.map_view(range.clone(), base) {
            Ok(()) => Ok(()),
            Err(ViewError::NoMemory) => Err(Status::NoMemory),
            // Regions lie in the runner-managed area (see `Inner::managed`),
            // from offsets that do not wrap (see `Inner::map`).
            Err(ViewError::Invalid) => {
                log::error!("BUG: a region's view {range:#x?} at {base:#x} is invalid");
                debug_assert!(false, "a region's view {range:#x?} at {base:#x} is invalid");
                Err(Status::InvalidArgument)
            }
        }
    }

    fn reserve_view(&self, attachment: &SharedMemoryAttachment) -> Result<(), Status> {
        attachment.reserve_views(1).map_err(|_| Status::NoMemory)
    }

    fn unmap_view(&self, attachment: &SharedMemoryAttachment, range: Range<usize>) {
        match attachment.unmap_view(range.clone()) {
            // Without room, the view stays whole, which only makes shrinks
            // look there in vain: unmapping fails for no lack of memory.
            Ok(()) | Err(ViewError::NoMemory) => {}
            Err(ViewError::Invalid) => {
                log::error!("BUG: a region's view {range:#x?} is not user pages");
                debug_assert!(false, "a region's view {range:#x?} is not user pages");
            }
        }
    }

    unsafe fn populate_shared(
        &self,
        addr: usize,
        attachment: &SharedMemoryAttachment,
        offset: u64,
        flags: VmFlags,
        error_code: u64,
    ) -> Result<(), SharedMemoryFault> {
        // Safety: forwarded to the caller.
        unsafe { attachment.populate(self, addr, offset, flags, error_code) }
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Backing<M> {
    Anonymous,
    /// `base` is where the memory's byte 0 would map (wrapping): the same for
    /// every piece of a mapping, however split.
    Shared {
        memory: M,
        base: usize,
    },
}

#[derive(Clone, PartialEq, Eq)]
struct Region<M> {
    prot: Prot,
    ceiling: Prot,
    backing: Backing<M>,
}

impl<M> Region<M> {
    fn memory(&self) -> Option<&M> {
        match &self.backing {
            Backing::Anonymous => None,
            Backing::Shared { memory, .. } => Some(memory),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Paged {
    Resolved,
    Unresolved,
    /// Shared memory at or past its end: `SIGBUS`.
    BusError,
}

type RegionOf<F> = Region<<F as Frames>::Memory>;

pub(crate) struct SharedRegion<F: Frames> {
    pub(crate) memory: F::Memory,
    pub(crate) offset: u64,
    pub(crate) ceiling: Prot,
}

/// Every method requires the owning process's address space to be current.
pub(crate) struct Mappings<F: Frames + 'static = VmKernel> {
    platform: &'static F,
    regions: RefCell<RangeMap<usize, RegionOf<F>>>,
    /// One per shared memory the record maps, until its last region goes;
    /// sorted by memory.
    attachments: RefCell<Vec<(F::Memory, F::Attachment)>>,
}

impl<F: Frames + 'static> Mappings<F> {
    pub(crate) fn new(platform: &'static F) -> Self {
        Self {
            platform,
            regions: RefCell::new(RangeMap::new()),
            attachments: RefCell::new(Vec::new()),
        }
    }

    /// Includes lazy mappings that have not faulted in a single page yet.
    pub(super) fn overlaps(&self, range: &Range<usize>) -> bool {
        self.regions.borrow().overlaps(range)
    }

    /// A copy of the record, for a copy of the address space (see
    /// `VmKernel::clone_address_space`), which must be current, attaching it
    /// to the memory the record maps.
    pub(crate) fn duplicate(&self) -> Result<Self, Status> {
        let attached = self.attachments.borrow();
        let mut attachments = Vec::new();
        attachments
            .try_reserve_exact(attached.len())
            .map_err(|_| Status::NoMemory)?;
        for (memory, _) in attached.iter() {
            attachments.push((memory.clone(), self.platform.attach(memory)?));
        }
        let regions = self.regions.borrow().clone();
        for (range, region) in regions.iter() {
            if let Backing::Shared { memory, base, .. } = &region.backing
                && let Ok(at) = find(&attachments, memory)
            {
                self.platform
                    .map_view(&attachments[at].1, range.clone(), *base)?;
            }
        }
        Ok(Self {
            platform: self.platform,
            regions: RefCell::new(regions),
            attachments: RefCell::new(attachments),
        })
    }

    /// A failed [`Placement::Replace`] leaves the range unmapped.
    pub(crate) fn map(
        &self,
        range: Range<usize>,
        prot: Prot,
        placement: Placement,
        populate: Populate,
        sharing: Sharing,
    ) -> Result<(), Status> {
        if placement == Placement::NoReplace && self.overlaps(&range) {
            return Err(Status::Exists);
        }
        let displaced = self.mapped_in(&range);
        self.platform
            .allocate(range.clone(), prot, placement, populate, sharing)
            .inspect_err(|_| {
                if placement == Placement::Replace {
                    // The old mapping may be partly gone.
                    let _ = self.unmap(range.clone());
                }
            })?;
        self.regions.borrow_mut().insert(
            range.clone(),
            Region {
                prot,
                ceiling: Prot::ReadWriteExec,
                backing: Backing::Anonymous,
            },
        );
        self.update_views(&range, displaced);
        Ok(())
    }

    /// A failed [`Placement::Replace`] leaves the range unmapped.
    pub(crate) fn map_shared(
        &self,
        range: Range<usize>,
        prot: Prot,
        placement: Placement,
        shared: SharedRegion<F>,
    ) -> Result<(), Status> {
        let SharedRegion {
            memory,
            offset,
            ceiling,
        } = shared;
        if !within(prot, ceiling) {
            return Err(Status::Denied);
        }
        if !offset.is_multiple_of(PAGE_SIZE as u64) {
            return Err(Status::InvalidArgument);
        }
        let offset_usize = usize::try_from(offset).map_err(|_| Status::InvalidArgument)?;
        if placement == Placement::NoReplace && self.overlaps(&range) {
            return Err(Status::Exists);
        }
        let displaced = self.mapped_in(&range);
        // Attached, with room for its view, which is recorded before any page
        // of it can be mapped.
        let attached = match self.attach(&memory) {
            Ok(attached) => attached,
            Err(status) => {
                if placement == Placement::Replace {
                    let _ = self.unmap(range);
                }
                return Err(status);
            }
        };
        if let Err(status) = self.reserve_view(&memory) {
            if attached {
                let mut attachments = self.attachments.borrow_mut();
                if let Ok(at) = find(&attachments, &memory) {
                    attachments.remove(at);
                }
            }
            if placement == Placement::Replace {
                let _ = self.unmap(range);
            }
            return Err(status);
        }
        if placement == Placement::Replace {
            // Safety: the process gives up the range; the kernel holds no
            // references into user memory.
            if let Err(status) = unsafe { self.platform.release(range.clone()) } {
                let _ = self.unmap(range);
                return Err(status);
            }
        }
        self.regions.borrow_mut().insert(
            range.clone(),
            Region {
                prot,
                ceiling,
                backing: Backing::Shared {
                    memory,
                    base: range.start.wrapping_sub(offset_usize),
                },
            },
        );
        self.update_views(&range, displaced);
        Ok(())
    }

    /// Whether it attached `memory` (rather than finding it attached).
    fn attach(&self, memory: &F::Memory) -> Result<bool, Status> {
        let Err(at) = find(&self.attachments.borrow(), memory) else {
            return Ok(false);
        };
        let attachment = self.platform.attach(memory)?;
        let mut attachments = self.attachments.borrow_mut();
        attachments.try_reserve(1).map_err(|_| Status::NoMemory)?;
        attachments.insert(at, (memory.clone(), attachment));
        Ok(true)
    }

    fn reserve_view(&self, memory: &F::Memory) -> Result<(), Status> {
        let attachments = self.attachments.borrow();
        match find(&attachments, memory) {
            Ok(at) => self.platform.reserve_view(&attachments[at].1),
            Err(_) => Ok(()),
        }
    }

    /// The memories the regions over `range` map, which a change there may
    /// displace, sorted; `None` if they do not fit, so that every attached
    /// memory is revisited.
    fn mapped_in(&self, range: &Range<usize>) -> Option<Vec<F::Memory>> {
        let mut memories = Vec::new();
        for (_, region) in self.regions.borrow().overlapping(range) {
            if let Some(memory) = region.memory() {
                memories.try_reserve(1).ok()?;
                memories.push(memory.clone());
            }
        }
        memories.sort_unstable();
        memories.dedup();
        Some(memories)
    }

    /// Brings the views over `range`, where the record changed, up to date,
    /// and detaches the memories of `displaced` no region maps any longer.
    fn update_views(&self, range: &Range<usize>, displaced: Option<Vec<F::Memory>>) {
        let regions = self.regions.borrow();
        let mut attachments = self.attachments.borrow_mut();
        let revisited = |memory: &F::Memory| {
            displaced
                .as_ref()
                .is_none_or(|d| d.binary_search(memory).is_ok())
        };
        match &displaced {
            Some(displaced) => {
                for memory in displaced {
                    if let Ok(at) = find(&attachments, memory) {
                        self.platform.unmap_view(&attachments[at].1, range.clone());
                    }
                }
            }
            None => {
                for (_, attachment) in attachments.iter() {
                    self.platform.unmap_view(attachment, range.clone());
                }
            }
        }
        for (r, region) in regions.overlapping(range) {
            if let Backing::Shared { memory, base, .. } = &region.backing
                && let Ok(at) = find(&attachments, memory)
            {
                let part = r.start.max(range.start)..r.end.min(range.end);
                // Only `map_shared` leaves shared memory over `range`, with
                // room for its view.
                let _ = self.platform.map_view(&attachments[at].1, part, *base);
            }
        }
        if displaced.as_ref().is_some_and(Vec::is_empty) {
            return;
        }
        // By the record, not the views: a view without room to shrink stays
        // whole (see `Frames::unmap_view`).
        let mut mapped = Vec::new();
        if mapped.try_reserve_exact(attachments.len()).is_err() {
            return;
        }
        mapped.resize(attachments.len(), false);
        for (_, region) in regions.iter() {
            if let Some(memory) = region.memory()
                && let Ok(at) = find(&attachments, memory)
            {
                mapped[at] = true;
            }
        }
        let mut mapped = mapped.into_iter();
        attachments.retain(|(memory, _)| mapped.next() == Some(true) || !revisited(memory));
    }

    pub(crate) fn unmap(&self, range: Range<usize>) -> Result<(), Status> {
        let displaced = self.mapped_in(&range);
        // Safety: the process gives up the range; the kernel holds no
        // references into user memory.
        unsafe { self.platform.release(range.clone()) }?;
        self.regions.borrow_mut().remove(range.clone());
        self.update_views(&range, displaced);
        Ok(())
    }

    /// Unmapped parts of `range` stay unmapped. Beyond a region's ceiling,
    /// changes nothing.
    pub(crate) fn protect(&self, range: Range<usize>, prot: Prot) -> Result<(), Status> {
        let mapped: Vec<(Range<usize>, RegionOf<F>)> = self
            .regions
            .borrow()
            .overlapping(&range)
            .map(|(r, region)| {
                (
                    r.start.max(range.start)..r.end.min(range.end),
                    region.clone(),
                )
            })
            .collect();
        if mapped
            .iter()
            .any(|(_, region)| !within(prot, region.ceiling))
        {
            return Err(Status::Denied);
        }
        // Safety: the kernel holds no references into user memory.
        unsafe { self.platform.protect(range.clone(), prot) }?;
        let mut regions = self.regions.borrow_mut();
        for (r, region) in mapped {
            regions.insert(r, Region { prot, ..region });
        }
        Ok(())
    }

    /// How the fault at `addr` ended.
    pub(crate) fn demand_page(&self, addr: usize, error_code: u64) -> Paged {
        let Some(region) = self
            .regions
            .try_borrow()
            .ok()
            .and_then(|r| r.get(&addr).cloned())
        else {
            return Paged::Unresolved;
        };
        let flags = vm_flags(region.prot);
        // The platform's check lets a fetch from a not-present page through;
        // NX would refuse it only on the retry, after a frame was spent.
        let fetch = error_code & PF_INSTRUCTION_FETCH != 0;
        if (fetch && !region.prot.exec())
            || <VmKernel as VmemPageFaultHandler>::access_error(error_code, flags)
        {
            return Paged::Unresolved;
        }
        match &region.backing {
            Backing::Anonymous => {
                // Safety: called for a page fault on a page the process mapped
                // with `flags`, and the access is allowed; under the process's
                // claim, as are its other faults, and the changes and copies of
                // its mappings.
                if unsafe { self.platform.populate(addr, flags, error_code) } {
                    Paged::Resolved
                } else {
                    Paged::Unresolved
                }
            }
            Backing::Shared { memory, base, .. } => {
                let page = addr & !(PAGE_SIZE - 1);
                let offset = page.wrapping_sub(*base) as u64;
                // The record keeps the address space attached to `memory`
                // while a region maps it.
                let Some(attachments) = self.attachments.try_borrow().ok() else {
                    return Paged::Unresolved;
                };
                let Ok(at) = find(&attachments, memory) else {
                    return Paged::Unresolved;
                };
                // Safety: as above.
                match unsafe {
                    self.platform.populate_shared(
                        page,
                        &attachments[at].1,
                        offset,
                        flags,
                        error_code,
                    )
                } {
                    Ok(()) => Paged::Resolved,
                    Err(SharedMemoryFault::BeyondEnd) => Paged::BusError,
                    // As when anonymous memory cannot be allocated.
                    Err(SharedMemoryFault::NoMemory | SharedMemoryFault::AccessDenied) => {
                        Paged::Unresolved
                    }
                }
            }
        }
    }
}

/// # Errors
///
/// [`Status::Fault`] if any byte is inaccessible.
pub(crate) fn copy_from_user(addr: u64, len: usize) -> Result<Box<[u8]>, Status> {
    if len == 0 {
        return Ok(Box::default());
    }
    let addr = usize::try_from(addr).map_err(|_| Status::Fault)?;
    UserConstPtr::<u8>::from_usize(addr)
        .to_owned_slice(len)
        .ok_or(Status::Fault)
}

/// Fills `bytes` from user memory at `addr`.
///
/// # Errors
///
/// [`Status::Fault`] if any byte is inaccessible.
pub(crate) fn copy_from_user_into(addr: u64, bytes: &mut [u8]) -> Result<(), Status> {
    let addr = usize::try_from(addr).map_err(|_| Status::Fault)?;
    UserPtr::<u8>::from_usize(addr)
        .copy_to_slice::<VmKernel>(0, bytes)
        .ok_or(Status::Fault)
}

/// # Errors
///
/// [`Status::Fault`] if any byte is inaccessible.
pub(crate) fn copy_to_user(addr: u64, bytes: &[u8]) -> Result<(), Status> {
    if bytes.is_empty() {
        return Ok(());
    }
    let addr = usize::try_from(addr).map_err(|_| Status::Fault)?;
    UserMutPtr::<u8>::from_usize(addr)
        .copy_from_slice(0, bytes)
        .ok_or(Status::Fault)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::{Cell, RefCell};

    #[derive(Debug, PartialEq, Eq)]
    enum Call {
        Allocate(Range<usize>, Prot, Placement, Sharing),
        Release(Range<usize>),
        Protect(Range<usize>, Prot),
        Populate(usize),
        Attach(u32),
        Detach(u32),
        PopulateShared(usize, u32, u64),
    }

    /// An attachment's memory, serial, and views, each with its base.
    type AttachmentViews = (u32, u64, RangeMap<usize, usize>);

    /// A live attachment's serial and views, each with its base.
    type ViewsOf = (u64, Vec<(Range<usize>, usize)>);

    #[derive(Default)]
    struct Mock {
        calls: RefCell<Vec<Call>>,
        allocate_fails: Cell<Option<Status>>,
        shared_fault: Cell<Option<SharedMemoryFault>>,
        next_serial: Cell<u64>,
        /// Each live attachment's memory, serial, and views.
        views: RefCell<Vec<AttachmentViews>>,
    }

    impl Mock {
        /// The views of each live attachment to `memory`, by serial.
        fn views(&self, memory: u32) -> Vec<ViewsOf> {
            self.views
                .borrow()
                .iter()
                .filter(|(m, ..)| *m == memory)
                .map(|(_, serial, views)| {
                    let views = views.iter().map(|(r, base)| (r.clone(), *base)).collect();
                    (*serial, views)
                })
                .collect()
        }
    }

    /// Records its detach, and drops its views.
    struct Attachment(&'static Mock, u32, u64);

    impl Drop for Attachment {
        fn drop(&mut self) {
            self.0.calls.borrow_mut().push(Call::Detach(self.1));
            self.0
                .views
                .borrow_mut()
                .retain(|(_, serial, _)| *serial != self.2);
        }
    }

    impl Frames for &'static Mock {
        type Memory = u32;
        type Attachment = Attachment;

        fn allocate(
            &self,
            range: Range<usize>,
            prot: Prot,
            placement: Placement,
            _: Populate,
            sharing: Sharing,
        ) -> Result<(), Status> {
            self.calls
                .borrow_mut()
                .push(Call::Allocate(range, prot, placement, sharing));
            self.allocate_fails.get().map_or(Ok(()), Err)
        }

        unsafe fn release(&self, range: Range<usize>) -> Result<(), Status> {
            self.calls.borrow_mut().push(Call::Release(range));
            Ok(())
        }

        unsafe fn protect(&self, range: Range<usize>, prot: Prot) -> Result<(), Status> {
            self.calls.borrow_mut().push(Call::Protect(range, prot));
            Ok(())
        }

        unsafe fn populate(&self, addr: usize, _: VmFlags, _: u64) -> bool {
            self.calls.borrow_mut().push(Call::Populate(addr));
            true
        }

        fn attach(&self, memory: &u32) -> Result<Attachment, Status> {
            self.calls.borrow_mut().push(Call::Attach(*memory));
            let serial = self.next_serial.get();
            self.next_serial.set(serial + 1);
            self.views
                .borrow_mut()
                .push((*memory, serial, RangeMap::new()));
            Ok(Attachment(self, *memory, serial))
        }

        fn map_view(
            &self,
            attachment: &Attachment,
            range: Range<usize>,
            base: usize,
        ) -> Result<(), Status> {
            let mut views = self.views.borrow_mut();
            let (.., views) = views
                .iter_mut()
                .find(|(_, serial, _)| *serial == attachment.2)
                .expect("a live attachment");
            views.insert(range, base);
            Ok(())
        }

        fn reserve_view(&self, _: &Attachment) -> Result<(), Status> {
            Ok(())
        }

        fn unmap_view(&self, attachment: &Attachment, range: Range<usize>) {
            let mut views = self.views.borrow_mut();
            let (.., views) = views
                .iter_mut()
                .find(|(_, serial, _)| *serial == attachment.2)
                .expect("a live attachment");
            views.remove(range);
        }

        unsafe fn populate_shared(
            &self,
            addr: usize,
            attachment: &Attachment,
            offset: u64,
            _: VmFlags,
            _: u64,
        ) -> Result<(), SharedMemoryFault> {
            self.calls
                .borrow_mut()
                .push(Call::PopulateShared(addr, attachment.1, offset));
            self.shared_fault.get().map_or(Ok(()), Err)
        }
    }

    const P: usize = PAGE_SIZE;
    /// x86 page-fault error code bits.
    const WRITE: u64 = 1 << 1;
    const FETCH: u64 = 1 << 4;

    fn mappings() -> (Mappings<&'static Mock>, &'static Mock) {
        let mock: &'static Mock = Box::leak(Box::default());
        let platform: &'static &'static Mock = Box::leak(Box::new(mock));
        (Mappings::new(platform), mock)
    }

    fn map(
        m: &Mappings<&'static Mock>,
        range: Range<usize>,
        prot: Prot,
        placement: Placement,
    ) -> Result<(), Status> {
        m.map(range, prot, placement, Populate::Lazy, Sharing::Private)
    }

    fn prot_at(m: &Mappings<&'static Mock>, addr: usize) -> Option<Prot> {
        m.regions.borrow().get(&addr).map(|region| region.prot)
    }

    /// Maps memory `memory` at `range` from `offset`.
    fn map_shared(
        m: &Mappings<&'static Mock>,
        range: Range<usize>,
        prot: Prot,
        placement: Placement,
        memory: u32,
        offset: u64,
        ceiling: Prot,
    ) -> Result<(), Status> {
        m.map_shared(
            range,
            prot,
            placement,
            SharedRegion {
                memory,
                offset,
                ceiling,
            },
        )
    }

    #[test]
    fn no_replace_overlap_never_reaches_the_platform() {
        let (m, mock) = mappings();
        map(&m, P..3 * P, Prot::ReadWrite, Placement::NoReplace).unwrap();
        mock.calls.borrow_mut().clear();
        assert_eq!(
            map(&m, 2 * P..4 * P, Prot::Read, Placement::NoReplace),
            Err(Status::Exists)
        );
        assert!(mock.calls.borrow().is_empty());
        map(&m, 2 * P..4 * P, Prot::Read, Placement::Replace).unwrap();
        assert_eq!(prot_at(&m, 2 * P), Some(Prot::Read));
        assert_eq!(prot_at(&m, P), Some(Prot::ReadWrite));
    }

    #[test]
    fn failed_replace_leaves_the_range_unmapped() {
        let (m, mock) = mappings();
        map(&m, P..3 * P, Prot::ReadWrite, Placement::NoReplace).unwrap();
        mock.allocate_fails.set(Some(Status::NoMemory));
        assert_eq!(
            map(&m, P..2 * P, Prot::Read, Placement::Replace),
            Err(Status::NoMemory)
        );
        assert!(mock.calls.borrow().contains(&Call::Release(P..2 * P)));
        assert_eq!(prot_at(&m, P), None);
        assert_eq!(prot_at(&m, 2 * P), Some(Prot::ReadWrite));
    }

    #[test]
    fn failed_no_replace_records_nothing() {
        let (m, mock) = mappings();
        mock.allocate_fails.set(Some(Status::NoMemory));
        assert_eq!(
            map(&m, P..2 * P, Prot::Read, Placement::NoReplace),
            Err(Status::NoMemory)
        );
        assert_eq!(prot_at(&m, P), None);
    }

    #[test]
    fn protect_and_unmap_keep_holes() {
        let (m, _) = mappings();
        map(&m, P..2 * P, Prot::Read, Placement::NoReplace).unwrap();
        map(&m, 3 * P..4 * P, Prot::Read, Placement::NoReplace).unwrap();
        m.protect(0..5 * P, Prot::ReadWrite).unwrap();
        assert_eq!(prot_at(&m, P), Some(Prot::ReadWrite));
        assert_eq!(prot_at(&m, 2 * P), None, "the hole stays unmapped");
        assert_eq!(prot_at(&m, 0), None);
        m.unmap(0..4 * P).unwrap();
        assert!(m.regions.borrow().is_empty());
    }

    #[test]
    fn demand_paging_follows_the_record() {
        let (m, mock) = mappings();
        map(&m, P..2 * P, Prot::Read, Placement::NoReplace).unwrap();
        map(&m, 2 * P..3 * P, Prot::None, Placement::NoReplace).unwrap();
        mock.calls.borrow_mut().clear();
        assert_eq!(m.demand_page(5 * P, 0), Paged::Unresolved, "not recorded");
        assert_eq!(
            m.demand_page(P, WRITE),
            Paged::Unresolved,
            "write to read-only"
        );
        assert_eq!(
            m.demand_page(P, FETCH),
            Paged::Unresolved,
            "fetch from no-exec"
        );
        assert_eq!(m.demand_page(2 * P, 0), Paged::Unresolved, "no access");
        assert!(mock.calls.borrow().is_empty());
        assert_eq!(m.demand_page(P + 8, 0), Paged::Resolved);
        assert_eq!(*mock.calls.borrow(), [Call::Populate(P + 8)]);
    }

    #[test]
    fn shared_memory_stays_within_its_ceiling() {
        let (m, mock) = mappings();
        assert_eq!(
            map_shared(
                &m,
                P..2 * P,
                Prot::ReadWrite,
                Placement::NoReplace,
                1,
                0,
                Prot::Read
            ),
            Err(Status::Denied)
        );
        assert!(mock.calls.borrow().is_empty(), "nothing attached or mapped");
        assert_eq!(prot_at(&m, P), None);

        map_shared(
            &m,
            P..3 * P,
            Prot::Read,
            Placement::NoReplace,
            1,
            0,
            Prot::ReadExec,
        )
        .unwrap();
        // Up to the ceiling, but not beyond, and a refusal changes nothing.
        m.protect(P..2 * P, Prot::ReadExec).unwrap();
        mock.calls.borrow_mut().clear();
        assert_eq!(m.protect(0..3 * P, Prot::ReadWrite), Err(Status::Denied));
        assert!(mock.calls.borrow().is_empty());
        assert_eq!(prot_at(&m, P), Some(Prot::ReadExec));
        assert_eq!(prot_at(&m, 2 * P), Some(Prot::Read));
    }

    #[test]
    fn shared_memory_faults_in_from_its_offset() {
        let (m, mock) = mappings();
        map_shared(
            &m,
            P..3 * P,
            Prot::ReadWrite,
            Placement::NoReplace,
            1,
            2 * P as u64,
            Prot::ReadWrite,
        )
        .unwrap();
        // Splitting keeps every piece at its own offset.
        m.protect(P..2 * P, Prot::Read).unwrap();
        mock.calls.borrow_mut().clear();
        assert_eq!(m.demand_page(2 * P + 8, WRITE), Paged::Resolved);
        assert_eq!(m.demand_page(P, 0), Paged::Resolved);
        assert_eq!(
            m.demand_page(P, WRITE),
            Paged::Unresolved,
            "write to read-only"
        );
        assert_eq!(
            *mock.calls.borrow(),
            [
                Call::PopulateShared(2 * P, 1, 3 * P as u64),
                Call::PopulateShared(P, 1, 2 * P as u64),
            ]
        );
        // Past the end: Linux's SIGBUS.
        mock.shared_fault.set(Some(SharedMemoryFault::BeyondEnd));
        assert_eq!(m.demand_page(P, 0), Paged::BusError);
    }

    #[test]
    fn the_last_region_of_a_memory_detaches_it() {
        let (m, mock) = mappings();
        map_shared(
            &m,
            P..2 * P,
            Prot::Read,
            Placement::NoReplace,
            1,
            0,
            Prot::Read,
        )
        .unwrap();
        map_shared(
            &m,
            3 * P..4 * P,
            Prot::Read,
            Placement::NoReplace,
            1,
            0,
            Prot::Read,
        )
        .unwrap();
        map_shared(
            &m,
            5 * P..6 * P,
            Prot::Read,
            Placement::NoReplace,
            2,
            0,
            Prot::Read,
        )
        .unwrap();
        assert_eq!(*mock.calls.borrow(), [Call::Attach(1), Call::Attach(2)]);
        mock.calls.borrow_mut().clear();

        // Protection changes keep it attached.
        m.protect(P..4 * P, Prot::None).unwrap();
        m.unmap(P..2 * P).unwrap();
        assert!(!mock.calls.borrow().contains(&Call::Detach(1)));
        // Anonymous memory replacing its last region detaches it.
        map(&m, 3 * P..4 * P, Prot::Read, Placement::Replace).unwrap();
        assert!(mock.calls.borrow().contains(&Call::Detach(1)));
        // As does other shared memory replacing it.
        mock.calls.borrow_mut().clear();
        map_shared(
            &m,
            5 * P..6 * P,
            Prot::Read,
            Placement::Replace,
            3,
            0,
            Prot::Read,
        )
        .unwrap();
        assert_eq!(
            *mock.calls.borrow(),
            [
                Call::Attach(3),
                Call::Release(5 * P..6 * P),
                Call::Detach(2)
            ]
        );
    }

    #[test]
    fn views_follow_the_record() {
        let (m, mock) = mappings();
        // Pages 0 to 2 of memory 1 at P, from offset 0, and page 0 again at 8P.
        map_shared(
            &m,
            P..4 * P,
            Prot::Read,
            Placement::NoReplace,
            1,
            0,
            Prot::Read,
        )
        .unwrap();
        map_shared(
            &m,
            8 * P..9 * P,
            Prot::Read,
            Placement::NoReplace,
            1,
            0,
            Prot::Read,
        )
        .unwrap();
        assert_eq!(
            mock.views(1),
            [(0, alloc::vec![(P..4 * P, P), (8 * P..9 * P, 8 * P)])]
        );
        // Splits keep the views; unmaps and replacements remove them.
        m.protect(2 * P..3 * P, Prot::None).unwrap();
        m.unmap(3 * P..4 * P).unwrap();
        map(&m, 8 * P..9 * P, Prot::Read, Placement::Replace).unwrap();
        assert_eq!(mock.views(1), [(0, alloc::vec![(P..3 * P, P)])]);
        m.unmap(0..4 * P).unwrap();
        assert_eq!(mock.views(1), []);
    }

    #[test]
    fn duplicates_attach_with_the_record_s_views() {
        let (m, mock) = mappings();
        for range in [P..3 * P, 5 * P..6 * P] {
            map_shared(
                &m,
                range,
                Prot::Read,
                Placement::NoReplace,
                1,
                P as u64,
                Prot::Read,
            )
            .unwrap();
        }
        map(&m, 7 * P..8 * P, Prot::Read, Placement::NoReplace).unwrap();
        mock.calls.borrow_mut().clear();
        let copy = m.duplicate().unwrap();
        assert_eq!(*mock.calls.borrow(), [Call::Attach(1)]);
        let views = alloc::vec![(P..3 * P, 0), (5 * P..6 * P, 4 * P)];
        assert_eq!(mock.views(1), [(0, views.clone()), (1, views.clone())]);
        drop(copy);
        assert_eq!(mock.views(1), [(0, views)]);
    }
}
