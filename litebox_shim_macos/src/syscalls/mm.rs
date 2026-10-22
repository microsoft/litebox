// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Darwin virtual-memory syscalls and dynamic Mach-O rewriting.
//!
//! File-backed Mach-O code is rewritten when mapped executable or when a
//! previously mapped range becomes executable through `mprotect`. Mappings
//! retain cached rewrite metadata after their descriptors are closed.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::ops::Range;
use litebox::mm::page::{NonZeroAddress, NonZeroPageSize};
use litebox::{
    guest_fd::{FdIoError, FdMappingInfo, FdReadResult},
    platform::{
        RawConstPointer as _, RawMutPointer as _,
        page_mgmt::{AllocationDirection, MemoryRegionPermissions as Permissions},
    },
    utils::TruncateExt as _,
};
use litebox_broker_protocol::{
    ObjectHandle,
    error::ErrorCode,
    fd::{FdIoMode, GuestFd, IoTarget, MappingTarget},
    fs::FileError,
};
use litebox_common_linux::vmem::{CreatePagesFlags, MappingError, VmFlags, VmemProtectError};
use litebox_common_macos::{
    KernReturn, MmapFlags, PAGE_SIZE, VmProtection, errno::Errno, loader::MAX_IMAGE_SIZE,
};
use litebox_syscall_rewriter::{macho::CodeMetadata, macho::Rewriter};
use litebox_trampoline::trampoline_allocation_range;

use crate::syscalls::file::io_error;
use crate::{ShimPlatform, Task};

/// File provenance and rewrite state retained for a live guest mapping.
pub(crate) struct MachoMapping {
    range: Range<usize>,
    file_offset: usize,
    patch_info: Arc<MachoPatchInfo>,
    patched_ranges: BTreeSet<(usize, usize)>,
    trampoline_invalidated: bool,
}

impl MachoMapping {
    fn slice(&self, range: Range<usize>) -> Self {
        debug_assert!(range.start >= self.range.start && range.end <= self.range.end);
        let intersect = |candidate: &Range<usize>| {
            let start = range.start.max(candidate.start);
            let end = range.end.min(candidate.end);
            (start < end).then_some(start..end)
        };
        Self {
            file_offset: self.file_offset + range.start - self.range.start,
            patched_ranges: self
                .patched_ranges
                .iter()
                .filter_map(|&(start, len)| {
                    intersect(&(start..start.saturating_add(len)))
                        .map(|range| (range.start, range.len()))
                })
                .collect(),
            range,
            patch_info: Arc::clone(&self.patch_info),
            trampoline_invalidated: self.trampoline_invalidated,
        }
    }
}

/// Test-only hook points: a hook set on a host thread runs when it reaches a `Point`.
#[cfg(all(test, target_os = "macos"))]
pub(crate) mod hook {
    extern crate std;

    use alloc::{boxed::Box, vec::Vec};
    use std::sync::Mutex;
    use std::thread::{self, ThreadId};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub(crate) enum Point {
        /// A first parse of a file's Mach-O metadata finished, not cached yet.
        MachoParsed,
        /// A pausing thread interrupted the others and waits for one not paused yet.
        PauseWaiting,
        /// A thread entering the guest passed its pause check, interruptible, not in the
        /// guest yet.
        PauseChecked,
        /// A thread is counted as paused, not blocked yet.
        Paused,
        /// A Mach message receive found a message, not dequeued yet.
        MessageFound,
        /// A guest wait has its deadline and any waiter queued, not waited yet.
        GuestWaiting,
        /// A guest wait queued by its caller ended; the queue owner's lock is not taken again
        /// yet.
        GuestWaited,
        /// A semaphore trap found its semaphores and holds the table, not operated yet.
        SemaphoreFound,
        /// A blocked psynch call's wait ended; the table is not locked again yet.
        PsynchWaited,
    }

    type Hook = Box<dyn FnMut(Point) + Send>;

    #[derive(Default)]
    pub(crate) struct Slot {
        hooks: Mutex<Vec<(ThreadId, Hook)>>,
    }

    impl Slot {
        pub(crate) fn set(&self, hook: impl FnMut(Point) + Send + 'static) {
            let owner = thread::current().id();
            let mut hooks = self.hooks.lock().unwrap();
            hooks.retain(|(thread, _)| *thread != owner);
            hooks.push((owner, Box::new(hook)));
        }

        pub(crate) fn clear(&self) {
            let owner = thread::current().id();
            self.hooks
                .lock()
                .unwrap()
                .retain(|(thread, _)| *thread != owner);
        }

        pub(crate) fn reach(&self, point: Point) {
            let owner = thread::current().id();
            let mut hooks = self.hooks.lock().unwrap();
            let Some(index) = hooks.iter().position(|(thread, _)| *thread == owner) else {
                return;
            };
            let (_, mut hook) = hooks.swap_remove(index);
            drop(hooks);
            hook(point);
            let mut hooks = self.hooks.lock().unwrap();
            if !hooks.iter().any(|(thread, _)| *thread == owner) {
                hooks.push((owner, hook));
            }
        }
    }
}

struct MachoPatchInfo {
    metadata: CodeMetadata,
    slice_range: Range<usize>,
    trampoline_capacity: usize,
    rewrite_id: Arc<()>,
}

impl MachoPatchInfo {
    fn load_span_for_mapping(
        &self,
        file_offset: usize,
        mapping_len: usize,
        mapping_address: usize,
    ) -> Result<Option<Range<usize>>, litebox_syscall_rewriter::Error> {
        let overflow =
            || litebox_syscall_rewriter::Error::AddressOverflow("Mach-O container mapping".into());
        let mapping_end = file_offset.checked_add(mapping_len).ok_or_else(overflow)?;
        let start = file_offset.max(self.slice_range.start);
        let end = mapping_end.min(self.slice_range.end);
        if start >= end {
            return Ok(None);
        }
        self.metadata.load_span_for_mapping(
            (start - self.slice_range.start) as u64,
            end - start,
            mapping_address
                .checked_add(start - file_offset)
                .ok_or_else(overflow)?,
        )
    }

    /// Project container-relative mmap offsets through the selected Mach-O slice.
    fn ranges_for_mapping(
        &self,
        file_offset: usize,
        mapping_len: usize,
    ) -> Result<Vec<Range<usize>>, litebox_syscall_rewriter::Error> {
        let mapping_end = file_offset.checked_add(mapping_len).ok_or_else(|| {
            litebox_syscall_rewriter::Error::AddressOverflow("Mach-O container mapping".into())
        })?;
        let start = file_offset.max(self.slice_range.start);
        let end = mapping_end.min(self.slice_range.end);
        if start >= end {
            return Ok(Vec::new());
        }
        let shift = start - file_offset;
        let slice_offset = u64::try_from(start - self.slice_range.start).map_err(|_| {
            litebox_syscall_rewriter::Error::AddressOverflow("Mach-O slice offset".into())
        })?;
        let mut ranges = self
            .metadata
            .ranges_for_mapping(slice_offset, end - start)?;
        for range in &mut ranges {
            range.start += shift;
            range.end += shift;
        }
        Ok(ranges)
    }
}

/// Shared append-only runtime trampoline for one parsed Mach-O image.
pub(crate) struct MachoRuntimeTrampoline {
    rewrite_id: Arc<()>,
    range: Option<Range<usize>>,
    cursor: usize,
    invalidated: bool,
}

struct MachoTrampolineCheckpoint {
    range: Option<Range<usize>>,
    cursor: usize,
}

/// Shared by aliases of the same broker open description, never by recycled fd numbers.
#[derive(Default)]
pub(crate) struct MachoPatchCache {
    entries: BTreeMap<ObjectHandle, Option<Arc<MachoPatchInfo>>>,
    retired: u64,
}

pub(crate) fn permissions(protection: VmProtection) -> Permissions {
    let mut permissions = Permissions::empty();
    permissions.set(Permissions::READ, protection.contains(VmProtection::READ));
    permissions.set(Permissions::WRITE, protection.contains(VmProtection::WRITE));
    permissions.set(
        Permissions::EXEC,
        protection.contains(VmProtection::EXECUTE),
    );
    permissions
}

fn mapping_flags(
    flags: MmapFlags,
    file_backed: bool,
    direction: AllocationDirection,
) -> CreatePagesFlags {
    let mut result = CreatePagesFlags::POPULATE_PAGES_IMMEDIATELY;
    result.set(
        CreatePagesFlags::FIXED_ADDR,
        flags.contains(MmapFlags::FIXED),
    );
    result.set(CreatePagesFlags::SHARED, flags.contains(MmapFlags::SHARED));
    result.set(CreatePagesFlags::MAP_FILE, file_backed);
    result.set(
        CreatePagesFlags::TOP_DOWN,
        direction == AllocationDirection::TopDown,
    );
    result
}

/// The access a guest data abort from EL0 needs, or `None` if it is not a VM fault (sleh.c
/// `is_vm_fault`).
pub(crate) fn vm_fault_access(esr: u64) -> Option<VmFlags> {
    /// ESR_ELx.EC of a data abort from EL0.
    const EC_DATA_ABORT_LOWER_EL: u64 = 0x24;
    const EC_SHIFT: u32 = 26;
    const EC_MASK: u64 = 0x3f;
    const DFSC_MASK: u64 = 0x3f;
    const ESR_WNR: u64 = 1 << 6;
    const ESR_CM: u64 = 1 << 8;
    let vm_fault = matches!(esr & DFSC_MASK, 0x04..=0x07 | 0x09..=0x0b | 0x0d..=0x0f);
    if (esr >> EC_SHIFT) & EC_MASK != EC_DATA_ABORT_LOWER_EL || !vm_fault {
        return None;
    }
    // sleh.c `inspect_data_abort`: cache maintenance reports WnR, but needs write access
    // only if it took a permission fault.
    let permission_fault = matches!(esr & DFSC_MASK, 0x0d..=0x0f);
    Some(
        if esr & ESR_WNR != 0 && (esr & ESR_CM == 0 || permission_fault) {
            VmFlags::VM_WRITE
        } else {
            VmFlags::VM_READ
        },
    )
}

fn mapping_error(error: MappingError) -> Errno {
    match error {
        MappingError::BadFD(_) => Errno::EBADF,
        MappingError::NotForReading => Errno::EACCES,
        MappingError::MemoryAccess => Errno::EFAULT,
        MappingError::OutOfMemory | MappingError::MapError(_) => Errno::ENOMEM,
        _ => Errno::EINVAL,
    }
}

fn protection_error(error: VmemProtectError) -> Errno {
    use litebox::platform::page_mgmt::PermissionUpdateError;

    match error {
        VmemProtectError::InvalidRange(_) => Errno::ENOMEM,
        VmemProtectError::NoAccess { .. } => Errno::EACCES,
        VmemProtectError::UnAligned(_) | VmemProtectError::UnsupportedProtection => Errno::EINVAL,
        VmemProtectError::ProtectError(error) => match error {
            PermissionUpdateError::Unallocated | PermissionUpdateError::OutOfMemory => {
                Errno::ENOMEM
            }
            PermissionUpdateError::PermissionDenied => Errno::EACCES,
            PermissionUpdateError::Unaligned | PermissionUpdateError::PlatformFailure => {
                Errno::EINVAL
            }
            _ => Errno::EINVAL,
        },
    }
}

struct MmapRequest {
    address: usize,
    length: usize,
    protection: VmProtection,
    flags: MmapFlags,
    fd: i32,
    offset: i64,
    direction: AllocationDirection,
}

/// Where [`Task::map_anonymous`] places pages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AnonymousPlacement {
    /// Prefer the address hint; otherwise any free range.
    Hint,
    /// Exactly at the address, replacing existing mappings or failing.
    Fixed { replace: bool },
}

/// Mapped guest ranges whose maximum protection is below `VM_PROT_ALL`,
/// keyed by start; disjoint. A mapped page without an entry has the maximum
/// `VM_PROT_ALL`, still bounded by its area's `VM_MAY*` flags. Every change
/// that replaces or removes mappings updates the entries of its range.
#[derive(Default)]
pub(crate) struct MaximumProtections(BTreeMap<usize, (usize, VmProtection)>);

impl MaximumProtections {
    /// Record `maximum` for `range`, replacing what overlaps it.
    fn set(&mut self, range: Range<usize>, maximum: VmProtection) {
        let overlapping: Vec<_> = self
            .0
            .range(..range.end)
            .rev()
            .take_while(|&(_, &(end, _))| end > range.start)
            .map(|(&start, &entry)| (start, entry))
            .collect();
        for (start, (end, entry_maximum)) in overlapping {
            self.0.remove(&start);
            if start < range.start {
                self.0.insert(start, (range.start, entry_maximum));
            }
            if end > range.end {
                self.0.insert(range.end, (end, entry_maximum));
            }
        }
        if maximum != VmProtection::all() {
            self.0.insert(range.start, (range.end, maximum));
        }
    }

    /// Whether every maximum in `range` allows `protection`, as
    /// `vm_map_protect_preflight` requires of each entry.
    fn allows(&self, range: &Range<usize>, protection: VmProtection) -> bool {
        self.0
            .range(..range.end)
            .rev()
            .take_while(|&(_, &(end, _))| end > range.start)
            .all(|(_, &(_, maximum))| maximum.contains(protection))
    }
}

fn record_patched_range(patched: &mut BTreeSet<(usize, usize)>, range: Range<usize>) {
    let mut merged = range;
    let mut remove = Vec::new();
    for &(start, len) in patched.iter() {
        let end = start.saturating_add(len);
        if end < merged.start {
            continue;
        }
        if start > merged.end {
            break;
        }
        merged.start = merged.start.min(start);
        merged.end = merged.end.max(end);
        remove.push((start, len));
    }
    for range in remove {
        patched.remove(&range);
    }
    patched.insert((merged.start, merged.len()));
}

fn forget_patched_range(patched: &mut BTreeSet<(usize, usize)>, range: Range<usize>) {
    let overlapping: Vec<_> = patched
        .iter()
        .copied()
        .filter(|&(start, len)| start < range.end && range.start < start.saturating_add(len))
        .collect();
    for (start, len) in overlapping {
        patched.remove(&(start, len));
        let end = start.saturating_add(len);
        if start < range.start {
            patched.insert((start, range.start - start));
        }
        if range.end < end {
            patched.insert((range.end, end - range.end));
        }
    }
}

impl<P: ShimPlatform> Task<P> {
    /// Drop the maximum protections of the unmapped parts of `range`, after
    /// a change that may have removed some of its pages. Pages it left
    /// mapped keep theirs.
    fn forget_unmapped_maximum_protections(
        &self,
        maximums: &mut MaximumProtections,
        range: Range<usize>,
    ) {
        let mut cursor = range.start;
        for (mapping, _) in self.global.mm.overlapping(range.clone()) {
            if mapping.start > cursor {
                maximums.set(cursor..mapping.start, VmProtection::all());
            }
            cursor = cursor.max(mapping.end);
        }
        if cursor < range.end {
            maximums.set(cursor..range.end, VmProtection::all());
        }
    }

    /// Drop the maximum protections of `range` after an mmap or munmap that
    /// replaced or removed all of it (`complete`) or failed part way.
    /// The caller holds `macho_mappings`.
    pub(crate) fn forget_replaced_maximum_protections(&self, range: Range<usize>, complete: bool) {
        let mut maximums = self.global.maximum_protections.lock();
        if complete {
            maximums.set(range, VmProtection::all());
        } else {
            self.forget_unmapped_maximum_protections(&mut maximums, range);
        }
    }

    fn mapping_snapshot(&self, target: Range<usize>) -> Vec<(Range<usize>, VmFlags)> {
        self.global
            .mm
            .mappings()
            .into_iter()
            .filter_map(|(range, flags)| {
                let start = range.start.max(target.start);
                let end = range.end.min(target.end);
                (start < end).then_some((start..end, flags))
            })
            .collect()
    }

    pub(crate) fn sys_mmap(
        &self,
        address: usize,
        length: usize,
        protection: VmProtection,
        flags: MmapFlags,
        fd: i32,
        offset: i64,
    ) -> Result<usize, Errno> {
        self.mmap(MmapRequest {
            address,
            length,
            protection,
            flags,
            fd,
            offset,
            direction: AllocationDirection::BottomUp,
        })
    }

    pub(crate) fn reserve_anonymous(
        &self,
        address: usize,
        length: usize,
        direction: AllocationDirection,
    ) -> Result<usize, Errno> {
        self.mmap(MmapRequest {
            address,
            length,
            protection: VmProtection::empty(),
            flags: MmapFlags::ANONYMOUS | MmapFlags::PRIVATE,
            fd: -1,
            offset: 0,
            direction,
        })
    }

    /// Map zero-filled pages for Mach VM. `Fixed { replace: false }` fails
    /// with `MappingError::MapError(AddressInUse)` (or `...ByPlatform`) if
    /// any page is already mapped. Later protection changes cannot exceed
    /// `maximum`, which must contain `protection`.
    pub(crate) fn map_anonymous(
        &self,
        address: usize,
        length: usize,
        placement: AnonymousPlacement,
        protection: VmProtection,
        maximum: VmProtection,
    ) -> Result<usize, MappingError> {
        let length = NonZeroPageSize::new(length).ok_or(MappingError::UnAligned)?;
        let mut flags = CreatePagesFlags::POPULATE_PAGES_IMMEDIATELY;
        if let AnonymousPlacement::Fixed { replace } = placement {
            flags |= CreatePagesFlags::FIXED_ADDR;
            flags.set(CreatePagesFlags::NOREPLACE, !replace);
        }
        let range = address..address.saturating_add(length.as_usize());
        let replace = placement == (AnonymousPlacement::Fixed { replace: true });
        // Held until the final permissions and maximum are in place, so no mprotect or
        // set_maximum lands between.
        let mut macho_mappings = self.global.macho_mappings.lock();
        let before = replace.then(|| self.mapping_snapshot(range.clone()));
        // SAFETY: a replacing fixed mapping has Mach's VM_FLAGS_OVERWRITE
        // semantics; otherwise nothing existing is replaced.
        let result = unsafe {
            self.global.mm.create_pages_with_permissions(
                NonZeroAddress::new(address),
                length,
                flags,
                permissions(protection),
                None,
                |_| Ok(0),
            )
        };
        {
            let mut maximums = self.global.maximum_protections.lock();
            match &result {
                Ok(pointer) => {
                    let start = pointer.as_usize();
                    maximums.set(start..start + length.as_usize(), maximum);
                }
                Err(_) if replace => {
                    self.forget_unmapped_maximum_protections(&mut maximums, range.clone());
                }
                Err(_) => {}
            }
        }
        if replace
            && (result.is_ok()
                || before.is_some_and(|before| before != self.mapping_snapshot(range.clone())))
        {
            self.replace_macho_mappings(&mut macho_mappings, range, None);
        }
        Ok(result?.as_usize())
    }

    fn mmap(&self, request: MmapRequest) -> Result<usize, Errno> {
        let MmapRequest {
            address,
            length,
            protection,
            flags,
            fd,
            offset,
            direction,
        } = request;
        if length == 0
            || !address.is_multiple_of(PAGE_SIZE)
            || flags.contains(MmapFlags::SHARED) == flags.contains(MmapFlags::PRIVATE)
        {
            return Err(Errno::EINVAL);
        }
        let length = length
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Errno::ENOMEM)?;
        let offset = usize::try_from(offset).map_err(|_| Errno::EINVAL)?;
        if !offset.is_multiple_of(PAGE_SIZE)
            || offset.checked_add(length).is_none()
            || address.checked_add(length).is_none()
        {
            return Err(Errno::EINVAL);
        }
        if flags.contains(MmapFlags::SHARED)
            && protection.contains(VmProtection::WRITE)
            && !flags.contains(MmapFlags::ANONYMOUS)
        {
            return Err(Errno::ENOTSUP);
        }
        let suggested = NonZeroAddress::new(address);
        let length = NonZeroPageSize::new(length).ok_or(Errno::EINVAL)?;
        let fixed_range = address..address + length.as_usize();
        if flags.contains(MmapFlags::FIXED) && self.overlaps_shared_cache(fixed_range.clone()) {
            return Err(Errno::EINVAL);
        }
        let fixed = flags.contains(MmapFlags::FIXED);
        if flags.contains(MmapFlags::ANONYMOUS) {
            let mut macho_mappings = self.global.macho_mappings.lock();
            let before = fixed.then(|| self.mapping_snapshot(fixed_range.clone()));
            // SAFETY: MAP_FIXED has Darwin's replacement semantics; otherwise
            // PageManager treats `suggested` only as an allocation hint.
            let result = unsafe {
                self.global.mm.create_pages_with_permissions(
                    suggested,
                    length,
                    mapping_flags(flags, false, direction),
                    permissions(protection),
                    None,
                    |_| Ok(0),
                )
            };
            if fixed {
                self.forget_replaced_maximum_protections(fixed_range.clone(), result.is_ok());
                if result.is_ok()
                    || before
                        .is_some_and(|before| before != self.mapping_snapshot(fixed_range.clone()))
                {
                    self.replace_macho_mappings(&mut macho_mappings, fixed_range.clone(), None);
                }
            }
            return result
                .map(|pointer| pointer.as_usize())
                .map_err(mapping_error);
        }

        let fd = self.guest_fd(fd)?;
        let executable = protection.contains(VmProtection::EXECUTE);
        let mut buffer = [0; PAGE_SIZE];
        let retired = self.global.macho_patch_cache.lock().retired;
        // Identify the open description and sample its size in the first data read.
        // XXX: A close or dup2 can make later windows fail; retaining the description
        // across the whole mmap would let them finish without reading a replacement.
        let (first, FdMappingInfo { object, size }) = self
            .read_mapping(fd, &mut buffer, offset, MappingTarget::InspectRegular)
            .map_err(|error| {
                if executable && error == Errno::ENODEV {
                    Errno::ENOEXEC
                } else {
                    error
                }
            })?;
        let analysis = self.macho_patch_info(fd, object, size, retired);
        let macho = match analysis {
            Ok(macho) => Some(macho),
            Err(error) if executable || error == Errno::EBADF => return Err(error),
            Err(_) => None,
        };
        let ranges = if let Some(info) = macho.as_ref().filter(|_| executable) {
            info.ranges_for_mapping(offset, length.as_usize())
                .map_err(|_| Errno::ENOEXEC)?
        } else {
            Vec::new()
        };
        let final_permissions = permissions(protection);
        // Stage file data before taking the mapping lock. Sibling threads can change the
        // mappings during IPC, so take the replacement snapshot only at publication.
        let mut contents = Vec::new();
        let mut read = first;
        while read != 0 {
            contents.try_reserve(read).map_err(|_| Errno::ENOMEM)?;
            contents.extend_from_slice(&buffer[..read]);
            let chunk = (length.as_usize() - contents.len()).min(buffer.len());
            if chunk == 0 {
                break;
            }
            let file_offset = offset
                .checked_add(contents.len())
                .expect("validated mapping offset and length");
            (read, _) = self.read_mapping(
                fd,
                &mut buffer[..chunk],
                file_offset,
                MappingTarget::Expected(object),
            )?;
        }
        let rewritten = macho.as_ref().filter(|_| executable);
        // Held through the trampoline's publication or rollback; see `GlobalState`.
        let mut macho_mappings = self.global.macho_mappings.lock();
        let trampoline_checkpoint =
            rewritten.map(|patch_info| self.macho_trampoline_checkpoint(patch_info));
        let before = fixed.then(|| self.mapping_snapshot(fixed_range.clone()));
        let mut initialization_error = None;
        // XXX: initialize a MAP_FIXED replacement before it replaces the old pages; until
        // then a sibling may see zeros or partial file contents.
        // SAFETY: MAP_FIXED has Darwin's replacement semantics; the new pages are RW while
        // they are initialized.
        let result = unsafe {
            self.global.mm.create_pages_with_permissions(
                suggested,
                length,
                mapping_flags(flags, true, direction),
                final_permissions,
                None,
                |pointer| {
                    pointer
                        .copy_from_slice(0, &contents)
                        .ok_or(MappingError::MemoryAccess)?;
                    if let Some(info) = rewritten {
                        self.rewrite_macho_mapping(
                            pointer,
                            length.as_usize(),
                            &ranges,
                            info,
                            offset,
                        )
                        .map_err(|errno| {
                            initialization_error = Some(errno);
                            MappingError::OutOfMemory
                        })?;
                    }
                    Ok(contents.len())
                },
            )
        };
        let replaced = result.is_ok()
            || before.is_some_and(|before| before != self.mapping_snapshot(fixed_range.clone()));
        let pointer = match result {
            Ok(pointer) => pointer,
            Err(error) => {
                if let (Some(patch_info), Some(checkpoint)) = (rewritten, trampoline_checkpoint) {
                    self.rollback_macho_trampoline(patch_info, checkpoint);
                }
                if replaced {
                    self.replace_macho_mappings(&mut macho_mappings, fixed_range.clone(), None);
                }
                if fixed {
                    self.forget_replaced_maximum_protections(fixed_range.clone(), false);
                }
                return Err(initialization_error.unwrap_or_else(|| mapping_error(error)));
            }
        };
        let address = pointer.as_usize();
        let mapping = macho.map(|patch_info| {
            let mut patched_ranges = BTreeSet::new();
            if executable {
                record_patched_range(&mut patched_ranges, address..address + length.as_usize());
            }
            MachoMapping {
                range: address..address + length.as_usize(),
                file_offset: offset,
                patch_info,
                patched_ranges,
                trampoline_invalidated: false,
            }
        });
        if fixed || mapping.is_some() {
            self.replace_macho_mappings(
                &mut macho_mappings,
                address..address + length.as_usize(),
                mapping,
            );
        }
        if fixed {
            self.forget_replaced_maximum_protections(fixed_range, true);
        }
        Ok(address)
    }

    /// Callers hold `macho_mappings` from the checkpoint through rollback or publication.
    fn macho_trampoline_checkpoint(
        &self,
        patch_info: &Arc<MachoPatchInfo>,
    ) -> MachoTrampolineCheckpoint {
        let key = Arc::as_ptr(&patch_info.rewrite_id) as usize;
        let trampolines = self.global.macho_trampolines.lock();
        if let Some(state) = trampolines.get(&key) {
            MachoTrampolineCheckpoint {
                range: state.range.clone(),
                cursor: state.cursor,
            }
        } else {
            MachoTrampolineCheckpoint {
                range: None,
                cursor: 0,
            }
        }
    }

    fn rollback_macho_trampoline(
        &self,
        patch_info: &Arc<MachoPatchInfo>,
        checkpoint: MachoTrampolineCheckpoint,
    ) {
        self.rollback_macho_trampoline_for_id(&patch_info.rewrite_id, checkpoint);
    }

    fn rollback_macho_trampoline_for_id(
        &self,
        rewrite_id: &Arc<()>,
        checkpoint: MachoTrampolineCheckpoint,
    ) {
        let key = Arc::as_ptr(rewrite_id) as usize;
        let mut trampolines = self.global.macho_trampolines.lock();
        let Some(state) = trampolines.get_mut(&key) else {
            return;
        };
        if state.invalidated {
            // Invalidated ownership cannot be restored.
            return;
        }
        let current = state.range.clone();
        let MachoTrampolineCheckpoint { range, cursor } = checkpoint;
        if range.is_some() {
            state.range.clone_from(&range);
            state.cursor = cursor;
        } else {
            trampolines.remove(&key);
        }
        drop(trampolines);

        if range.is_none()
            && let Some(current) = current
        {
            self.remove_trampoline(current);
        }
    }

    /// Hold `macho_mappings` until the code is executable. Unrewritable code must fail:
    /// the exception path cannot emulate trapped sites. Capacity/reach errors are ENOMEM;
    /// rewriter/metadata errors are ENOEXEC.
    // TODO: siblings are not paused (as on Linux), so a sibling's store to the code being
    // rewritten races the rewrite.
    fn rewrite_macho_mapping(
        &self,
        pointer: P::RawMutPointer<u8>,
        length: usize,
        ranges: &[core::ops::Range<usize>],
        patch_info: &MachoPatchInfo,
        file_offset: usize,
    ) -> Result<(), Errno> {
        if ranges.is_empty() {
            return Ok(());
        }
        let rewriter = Rewriter::new(crate::aarch64_rewrite_options().target_host())
            .map_err(|_| Errno::ENOEXEC)?;
        let callback = self.global.platform.get_syscall_entry_point();
        if callback == 0 {
            litebox_util_log::warn!(
                "skipping Mach-O mapping rewrite because the platform supplied no syscall callback"
            );
            return Ok(());
        }
        let original = pointer
            .to_owned_slice(length)
            .ok_or(Errno::ENOMEM)?
            .into_vec();
        let virtual_address = pointer.as_usize();
        let Some(tls_offset) = self
            .global
            .platform
            .guest_thread_pointer_offset()
            .and_then(|offset| u16::try_from(offset).ok())
        else {
            litebox_util_log::warn!("invalid guest thread-pointer offset");
            return Err(Errno::ENOEXEC);
        };
        let patch_at = |trampoline_address: usize| {
            let mut code = original.clone();
            let (gates, trapped) = rewriter
                .patch_code_segment(
                    &mut code,
                    virtual_address as u64,
                    ranges,
                    trampoline_address as u64,
                    callback as u64,
                    tls_offset,
                )
                .map_err(|error| {
                    litebox_util_log::warn!(error:% = error; "cannot rewrite Mach-O code");
                    Errno::ENOEXEC
                })?;
            // A site is trapped when its gate would lie beyond branch reach, as when gates
            // overflow the trampoline's capacity.
            if !trapped.is_empty() {
                litebox_util_log::warn!(addresses:? = trapped; "Mach-O patch sites beyond gate reach");
                return Err(Errno::ENOMEM);
            }
            Ok((code, gates))
        };
        // Code with no sites (e.g., already rewritten) needs no trampoline.
        let publish_without_gates = |trampoline_address: usize| match patch_at(trampoline_address) {
            Ok((code, gates)) if gates.is_empty() => {
                Some(pointer.copy_from_slice(0, &code).ok_or(Errno::ENOMEM))
            }
            Ok(_) | Err(Errno::ENOMEM) => None,
            Err(error) => Some(Err(error)),
        };

        let load_span = patch_info
            .load_span_for_mapping(file_offset, length, virtual_address)
            .map_err(|error| {
                litebox_util_log::warn!(error:% = error; "invalid Mach-O load span");
                Errno::ENOEXEC
            })?;
        let code_end = virtual_address.checked_add(length).ok_or(Errno::ENOMEM)?;
        let code_span = load_span.map_or(virtual_address..code_end, |span| {
            span.start.min(virtual_address)..span.end.max(code_end)
        });
        let Some(allowed_range) = trampoline_allocation_range(code_span) else {
            if let Some(published) = publish_without_gates(virtual_address) {
                return published;
            }
            litebox_util_log::warn!("Mach-O image exceeds trampoline branch reach");
            return Err(Errno::ENOMEM);
        };
        let rewrite_id = &patch_info.rewrite_id;
        let key = Arc::as_ptr(rewrite_id) as usize;
        let mut trampolines = self.global.macho_trampolines.lock();
        let state = trampolines
            .entry(key)
            .or_insert_with(|| MachoRuntimeTrampoline {
                rewrite_id: Arc::clone(rewrite_id),
                range: None,
                cursor: 0,
                invalidated: false,
            });
        debug_assert!(Arc::ptr_eq(&state.rewrite_id, rewrite_id));
        if state.invalidated {
            return Err(Errno::ENOMEM);
        }
        if let Some(range) = &state.range
            && (range.start < allowed_range.start || range.end > allowed_range.end)
        {
            if let Some(published) = publish_without_gates(allowed_range.start) {
                return published;
            }
            litebox_util_log::warn!("Mach-O trampoline is outside branch reach");
            return Err(Errno::ENOMEM);
        }
        let newly_allocated = state.range.is_none();
        let (range, cursor) = if let Some(range) = state.range.clone() {
            let cursor = state
                .cursor
                .checked_next_multiple_of(litebox_trampoline::TRAMPOLINE_CURSOR_ALIGN)
                .ok_or(Errno::ENOMEM)?;
            (range, cursor)
        } else {
            let capacity = patch_info.trampoline_capacity;
            let Some(length) = NonZeroPageSize::new(capacity) else {
                if let Some(published) = publish_without_gates(allowed_range.start) {
                    return published;
                }
                litebox_util_log::warn!("no Mach-O trampoline capacity");
                return Err(Errno::ENOMEM);
            };
            // SAFETY: no fixed address or replacement is requested; the entire
            // allocation is constrained to unused pages within branch reach.
            let allocation = unsafe {
                self.global.mm.create_pages_with_permissions(
                    None,
                    length,
                    CreatePagesFlags::POPULATE_PAGES_IMMEDIATELY | CreatePagesFlags::TOP_DOWN,
                    Permissions::READ | Permissions::WRITE,
                    Some(allowed_range),
                    |_| Ok(0),
                )
            };
            match allocation {
                Ok(pointer) => (pointer.as_usize()..pointer.as_usize() + capacity, 0),
                Err(error) => {
                    if let Some(published) = publish_without_gates(virtual_address) {
                        return published;
                    }
                    litebox_util_log::warn!(error:% = error; "no Mach-O trampoline allocation within branch reach");
                    return Err(Errno::ENOMEM);
                }
            }
        };
        let release = |range: Range<usize>| {
            if newly_allocated {
                self.remove_trampoline(range);
            }
        };
        let (code, gates) = match patch_at(range.start + cursor) {
            Ok(patched) => patched,
            Err(error) => {
                release(range);
                return Err(error);
            }
        };
        if gates.is_empty() {
            release(range);
            return pointer.copy_from_slice(0, &code).ok_or(Errno::ENOMEM);
        }
        let new_cursor = cursor.checked_add(gates.len()).ok_or(Errno::ENOMEM)?;
        if new_cursor > range.len() {
            release(range);
            litebox_util_log::warn!("Mach-O trampoline capacity exhausted");
            return Err(Errno::ENOMEM);
        }
        // TODO: rounding the cursor down to its page makes published gates on that page RW, so a
        // sibling running one faults and ends the process (as on Linux).
        let tail = (range.start + cursor) & !(PAGE_SIZE - 1)..range.end;
        let protect_tail = |permissions| {
            // SAFETY: `tail` is in the live trampoline allocation, and the trampoline lock
            // serializes permission changes and appends.
            unsafe {
                self.global.mm.change_page_permissions(
                    P::RawMutPointer::from_usize(tail.start),
                    tail.len(),
                    permissions,
                )
            }
            .map_err(|error| mapping_error(MappingError::ProtectError(error)))
        };
        // No code branches to the appended gates until the code is written below. The change
        // to RX synchronizes instruction caches.
        let published = if newly_allocated {
            Ok(())
        } else {
            protect_tail(Permissions::READ | Permissions::WRITE)
        }
        .and_then(|()| {
            P::RawMutPointer::from_usize(range.start)
                .copy_from_slice(cursor, &gates)
                .ok_or(Errno::ENOMEM)
        })
        .and_then(|()| protect_tail(Permissions::READ | Permissions::EXEC));
        if let Err(error) = published {
            if newly_allocated {
                self.remove_trampoline(range);
            } else {
                let _ = protect_tail(Permissions::READ | Permissions::EXEC);
            }
            return Err(error);
        }
        if newly_allocated {
            state.range = Some(range);
        }
        state.cursor = new_cursor;
        // The gates are published: like Linux, a failed write here is unrecoverable.
        pointer
            .copy_from_slice(0, &code)
            .expect("rewritten code pages are writable");
        Ok(())
    }

    /// Remove tracking for `replaced`, preserving any mapped prefix and suffix,
    /// and optionally install the mapping that replaced it. Published runtime
    /// trampolines follow the Linux baseline and live until address-space teardown.
    fn replace_macho_mappings(
        &self,
        mappings: &mut BTreeMap<usize, MachoMapping>,
        replaced: Range<usize>,
        replacement: Option<MachoMapping>,
    ) {
        let invalidated: Vec<_> = {
            let mut trampolines = self.global.macho_trampolines.lock();
            trampolines
                .iter_mut()
                .filter_map(|(&key, state)| {
                    let range = state.range.as_ref()?;
                    (range.start < replaced.end && replaced.start < range.end).then(|| {
                        state.invalidated = true;
                        key
                    })
                })
                .collect()
        };
        for mapping in mappings.values_mut() {
            if invalidated.contains(&(Arc::as_ptr(&mapping.patch_info.rewrite_id) as usize)) {
                mapping.trampoline_invalidated = true;
            }
        }
        let overlapping: Vec<_> = mappings
            .iter()
            .filter(|(_, mapping)| {
                mapping.range.start < replaced.end && replaced.start < mapping.range.end
            })
            .map(|(&start, _)| start)
            .collect();
        let mut survivors = Vec::new();
        for start in overlapping {
            let mapping = mappings
                .remove(&start)
                .expect("overlapping Mach-O mapping disappeared while locked");
            if mapping.range.start < replaced.start {
                survivors.push(
                    mapping.slice(mapping.range.start..mapping.range.end.min(replaced.start)),
                );
            }
            if mapping.range.end > replaced.end {
                survivors
                    .push(mapping.slice(mapping.range.start.max(replaced.end)..mapping.range.end));
            }
        }
        for mapping in survivors.into_iter().chain(replacement) {
            mappings.insert(mapping.range.start, mapping);
        }
    }

    fn remove_trampoline(&self, range: Range<usize>) {
        // SAFETY: only unpublished or no-longer-referenced trampoline ranges
        // are passed here.
        if let Err(error) = unsafe {
            self.global
                .mm
                .remove_pages(P::RawMutPointer::from_usize(range.start), range.len())
        } {
            litebox_util_log::warn!(error:? = error; "failed to release Mach-O trampoline");
        }
    }

    pub(crate) fn retire_macho_patch_info(&self, object: Option<ObjectHandle>) {
        if let Some(object) = object {
            let mut cache = self.global.macho_patch_cache.lock();
            cache.retired += 1;
            cache.entries.remove(&object);
        }
    }

    fn read_mapping(
        &self,
        fd: GuestFd,
        bytes: &mut [u8],
        offset: usize,
        target: MappingTarget,
    ) -> Result<(usize, FdMappingInfo), Errno> {
        let mut info = None;
        match self
            .global
            .litebox
            .fd_read(
                IoTarget::Caller,
                fd,
                &self.wait_cx(),
                bytes,
                Some(offset),
                FdIoMode::Map(target),
                Some(&mut info),
            )
            .map_err(|error| match error {
                FdIoError::File(FileError::NotForReading | FileError::AccessNotAllowed)
                | FdIoError::Broker(ErrorCode::InvalidRights) => Errno::EACCES,
                FdIoError::Broker(ErrorCode::WouldBlock | ErrorCode::NonBlockingWouldBlock) => {
                    Errno::EIO
                }
                FdIoError::File(
                    FileError::NotFile | FileError::IsDirectory | FileError::NoSuchDevice,
                ) => Errno::EINVAL,
                FdIoError::File(FileError::NotSupported) => Errno::ENODEV,
                error => io_error(error),
            })? {
            FdReadResult::Bytes(read) => Ok((read, info.ok_or(Errno::EIO)?)),
            FdReadResult::SignalMask(_) => Err(Errno::EINVAL),
        }
    }

    fn macho_patch_info(
        &self,
        fd: GuestFd,
        object: ObjectHandle,
        size: Option<u64>,
        retired: u64,
    ) -> Result<Arc<MachoPatchInfo>, Errno> {
        if let Some(patch_info) = self
            .global
            .macho_patch_cache
            .lock()
            .entries
            .get(&object)
            .cloned()
        {
            return patch_info.ok_or(Errno::ENOEXEC);
        }
        let result = self.analyze_macho(fd, object, size.ok_or(Errno::EIO)?);
        if matches!(result, Ok(_) | Err(Errno::ENOEXEC)) {
            #[cfg(all(test, target_os = "macos"))]
            if result.is_ok() {
                self.global.mapping_hook.reach(hook::Point::MachoParsed);
            }
            let mut cache = self.global.macho_patch_cache.lock();
            // A close/dup2 may have retired this object while analysis was in flight.
            if cache.retired == retired {
                return cache
                    .entries
                    .entry(object)
                    .or_insert_with(|| result.clone().ok())
                    .clone()
                    .ok_or(Errno::ENOEXEC);
            }
        }
        result
    }

    fn analyze_macho(
        &self,
        fd: GuestFd,
        object: ObjectHandle,
        size: u64,
    ) -> Result<Arc<MachoPatchInfo>, Errno> {
        let read_exact = |mut bytes: &mut [u8]| {
            let mut offset = 0;
            while !bytes.is_empty() {
                let (read, _) =
                    self.read_mapping(fd, bytes, offset, MappingTarget::Expected(object))?;
                if read == 0 {
                    return Err(Errno::EIO);
                }
                offset += read;
                bytes = &mut bytes[read..];
            }
            Ok(())
        };
        // Status and oversize failures are deliberately not cached: the backing
        // file may change and become a valid, bounded image before a later mmap.
        if size > u64::try_from(MAX_IMAGE_SIZE).expect("image limit fits in u64") {
            return Err(Errno::EFBIG);
        }
        let size: usize = size.trunc();
        let mut header = [0; litebox_common_macos::loader::MACH_HEADER_SIZE];
        let supported_header = if size < header.len() {
            false
        } else {
            read_exact(&mut header)?;
            litebox_common_macos::loader::may_contain_arm64_macho(&header)
        };
        if !supported_header {
            return Err(Errno::ENOEXEC);
        }
        let mut bytes = vec![0; size];
        read_exact(&mut bytes)?;
        let slice_range =
            litebox_common_macos::loader::arm64_slice_range(&bytes).map_err(|_| Errno::ENOEXEC)?;
        let slice = &bytes[slice_range.clone()];
        let metadata = CodeMetadata::parse(slice).map_err(|error| {
            litebox_util_log::warn!(error:% = error; "refusing executable mmap of invalid Mach-O");
            Errno::ENOEXEC
        })?;
        let trampoline_capacity = metadata
            .trampoline_size_upper_bound(
                slice,
                crate::aarch64_rewrite_options(),
            )
            .and_then(|size| {
                size.max(PAGE_SIZE)
                    .checked_next_multiple_of(PAGE_SIZE)
                    .ok_or_else(|| litebox_syscall_rewriter::Error::AddressOverflow(
                        "Mach-O trampoline size".into(),
                    ))
            })
            .unwrap_or_else(|error| {
                litebox_util_log::warn!(error:% = error; "Mach-O sizing unavailable; using one trampoline page");
                PAGE_SIZE
            });
        Ok(Arc::new(MachoPatchInfo {
            metadata,
            slice_range,
            trampoline_capacity,
            rewrite_id: Arc::new(()),
        }))
    }

    /// Caller holds `macho_mappings` through the permission change and records the returned
    /// rewritten ranges only after that change succeeds.
    fn rewrite_mprotect_range(
        &self,
        mappings: &BTreeMap<usize, MachoMapping>,
        range: Range<usize>,
    ) -> Result<Vec<(usize, Range<usize>)>, Errno> {
        struct RewriteRange {
            mapping_start: usize,
            range: Range<usize>,
            file_offset: usize,
            patch_info: Arc<MachoPatchInfo>,
        }

        let (address, end) = (range.start, range.end);
        let patches = {
            let mut patches = Vec::new();
            for (&mapping_start, mapping) in mappings {
                let start = address.max(mapping.range.start);
                let patch_end = end.min(mapping.range.end);
                if start >= patch_end {
                    continue;
                }
                if mapping.trampoline_invalidated {
                    return Err(Errno::ENOMEM);
                }
                let mut cursor = start;
                for &(patched_start, patched_len) in &mapping.patched_ranges {
                    let patched_end = patched_start.saturating_add(patched_len);
                    if patched_end <= cursor || patched_start >= patch_end {
                        continue;
                    }
                    if cursor < patched_start {
                        patches.push(RewriteRange {
                            mapping_start,
                            range: cursor..patched_start.min(patch_end),
                            file_offset: mapping.file_offset + cursor - mapping.range.start,
                            patch_info: Arc::clone(&mapping.patch_info),
                        });
                    }
                    cursor = cursor.max(patched_end);
                    if cursor >= patch_end {
                        break;
                    }
                }
                if cursor < patch_end {
                    patches.push(RewriteRange {
                        mapping_start,
                        range: cursor..patch_end,
                        file_offset: mapping.file_offset + cursor - mapping.range.start,
                        patch_info: Arc::clone(&mapping.patch_info),
                    });
                }
            }
            patches
        };

        let mut rewritten = Vec::new();
        for patch in patches {
            let ranges = patch
                .patch_info
                .ranges_for_mapping(patch.file_offset, patch.range.len())
                .map_err(|_| Errno::ENOEXEC)?;
            if ranges.is_empty() {
                rewritten.push((patch.mapping_start, patch.range));
                continue;
            }
            let previous: Vec<_> = self
                .global
                .mm
                .mappings()
                .into_iter()
                .filter_map(|(range, flags)| {
                    let start = patch.range.start.max(range.start);
                    let end = patch.range.end.min(range.end);
                    (start < end).then(|| (start..end, Permissions::from(flags)))
                })
                .collect();
            let mut result = previous.iter().try_for_each(|(range, _)| {
                self.change_initialization_permissions(
                    range.clone(),
                    Permissions::READ | Permissions::WRITE,
                )
            });
            if result.is_ok() {
                result = self.rewrite_macho_mapping(
                    P::RawMutPointer::from_usize(patch.range.start),
                    patch.range.len(),
                    &ranges,
                    &patch.patch_info,
                    patch.file_offset,
                );
            }
            // As on Linux, every range is restored and the first error returned.
            for (range, previous_permissions) in previous {
                let restored = self.change_initialization_permissions(range, previous_permissions);
                result = result.and(restored);
            }
            result?;
            rewritten.push((patch.mapping_start, patch.range));
        }
        Ok(rewritten)
    }

    fn change_initialization_permissions(
        &self,
        range: Range<usize>,
        permissions: Permissions,
    ) -> Result<(), Errno> {
        // SAFETY: the Mach-O mapping lock serializes rewriting and mapping
        // lifetime. This platform-only transition intentionally bypasses the
        // guest mapping's VM_MAYWRITE restriction and is restored before the
        // guest-visible mprotect completes.
        unsafe {
            self.global
                .platform
                .protect_pages(core::iter::empty, range, permissions)
        }
        .map_err(|error| protection_error(VmemProtectError::ProtectError(error)))
    }

    fn change_permissions(
        &self,
        range: Range<usize>,
        protection: VmProtection,
    ) -> Result<(), Errno> {
        // SAFETY: PageManager validates the tracked range and maximum allowed
        // permissions. Callers hold `macho_mappings`, so no other address-space change races
        // this one.
        unsafe {
            self.global.mm.change_page_permissions(
                P::RawMutPointer::from_usize(range.start),
                range.len(),
                permissions(protection),
            )
        }
        .map_err(protection_error)
    }

    pub(crate) fn sys_munmap(&self, address: usize, length: usize) -> Result<(), Errno> {
        let length = length
            .checked_next_multiple_of(PAGE_SIZE)
            .filter(|length| *length != 0)
            .ok_or(Errno::EINVAL)?;
        let end = address.checked_add(length).ok_or(Errno::EINVAL)?;
        if self.overlaps_shared_cache(address..end) {
            return Err(Errno::EINVAL);
        }
        let mut macho_mappings = self.global.macho_mappings.lock();
        // SAFETY: Darwin munmap relinquishes the caller-selected guest range.
        let result = unsafe {
            self.global
                .mm
                .remove_pages(P::RawMutPointer::from_usize(address), length)
        };
        self.forget_replaced_maximum_protections(address..end, result.is_ok());
        result.map_err(|_| Errno::EINVAL)?;
        self.replace_macho_mappings(&mut macho_mappings, address..end, None);
        Ok(())
    }

    /// `vm_map_protect` with `set_max`: lower the maximum protection of the
    /// page-aligned `range` to `maximum` and each page's current protection
    /// to what it allows. All or nothing: every page must be mapped
    /// (`KERN_INVALID_ADDRESS`) and its maximum must allow `maximum`
    /// (`KERN_PROTECTION_FAILURE`), checked in address order. A range
    /// overlapping a live runtime trampoline fails closed with
    /// `KERN_NOT_SUPPORTED`: appending gates makes its unpublished pages RW
    /// and then RX without consulting recorded maxima.
    pub(crate) fn set_maximum_protection(
        &self,
        range: Range<usize>,
        maximum: VmProtection,
    ) -> Result<(), KernReturn> {
        let requested = permissions(maximum);
        // vm_map_protect holds the map lock.
        let _mappings = self.global.macho_mappings.lock();
        let trampoline = self
            .global
            .macho_trampolines
            .lock()
            .values()
            .filter(|state| !state.invalidated)
            .filter_map(|state| state.range.as_ref())
            .any(|trampoline| trampoline.start < range.end && range.start < trampoline.end);
        if trampoline {
            self.log_unsupported_once(
                "mach_vm_protect(set_maximum) of a runtime trampoline",
                0,
                format_args!(""),
            );
            return Err(KernReturn::NOT_SUPPORTED);
        }
        let mut maximums = self.global.maximum_protections.lock();
        let mappings = self.global.mm.overlapping(range.clone());
        let mut cursor = range.start;
        for (mapping, flags) in &mappings {
            if mapping.start > cursor {
                return Err(KernReturn::INVALID_ADDRESS);
            }
            // VM_MAY% is VM_% << 4.
            let may = Permissions::from(VmFlags::from_bits_truncate(flags.bits() >> 4));
            let part = mapping.start.max(range.start)..mapping.end.min(range.end);
            if !may.contains(requested) || !maximums.allows(&part, maximum) {
                return Err(KernReturn::PROTECTION_FAILURE);
            }
            cursor = mapping.end;
        }
        if cursor < range.end {
            return Err(KernReturn::INVALID_ADDRESS);
        }
        // Pages are lowered before the new maximum is recorded, so a host
        // failure part way never leaves a page above its recorded maximum.
        for (mapping, flags) in mappings {
            let current = Permissions::from(flags);
            if requested.contains(current) {
                continue;
            }
            let part = mapping.start.max(range.start)..mapping.end.min(range.end);
            // SAFETY: only removes access from guest pages found mapped above.
            unsafe {
                self.global.mm.change_page_permissions(
                    P::RawMutPointer::from_usize(part.start),
                    part.len(),
                    current & requested,
                )
            }
            .map_err(|_| KernReturn::FAILURE)?;
        }
        maximums.set(range, maximum);
        Ok(())
    }

    pub(crate) fn sys_mprotect(
        &self,
        address: usize,
        length: usize,
        protection: VmProtection,
    ) -> Result<(), Errno> {
        if !address.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        if length == 0 {
            return Ok(());
        }
        let length = length
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Errno::EINVAL)?;
        let end = address.checked_add(length).ok_or(Errno::EINVAL)?;
        let range = address..end;
        let mut mappings = self.global.macho_mappings.lock();
        let cache_range = self.global.shared_cache.lock().as_ref().and_then(|cache| {
            let inner = cache.range.start.max(address)..cache.range.end.min(end);
            (inner.start < inner.end).then_some(inner)
        });
        let Some(cache_range) = cache_range else {
            self.check_task_memory_protection(range.clone(), protection)?;
            return self.mprotect_task_memory(&mut mappings, range, protection);
        };
        let below = address..cache_range.start;
        let above = cache_range.end..end;
        // Like XNU's vm_map_protect, the whole range is checked in address
        // order before anything changes: a hole fails with ENOMEM, a request
        // beyond a page's maximum protection with EACCES. Cache maximums live
        // in `SharedCacheState`, not in the task's maximum protections.
        self.check_task_memory_protection(below.clone(), protection)?;
        let allowed = self
            .global
            .shared_cache
            .lock()
            .as_ref()
            .is_some_and(|cache| cache.allows(&cache_range, protection));
        if !allowed {
            return Err(Errno::EACCES);
        }
        self.check_task_memory_protection(above.clone(), protection)?;
        for part in [below, above] {
            if part.start < part.end {
                self.mprotect_task_memory(&mut mappings, part, protection)?;
            }
        }
        let mut cache = self.global.shared_cache.lock();
        let cache = cache.as_mut().ok_or(Errno::EACCES)?;
        // Unsupplied pages get the new protection at page-in.
        for (part, paged) in cache.paged_parts(&cache_range) {
            if !paged {
                self.change_permissions(part, protection)?;
            }
        }
        cache.set_protection(&cache_range, protection);
        Ok(())
    }

    /// `vm_map_protect_preflight` for an mprotect of `range`, before anything
    /// changes and in address order: a hole fails with ENOMEM, a mapping whose
    /// `VM_MAY*` flags or recorded maximum protection do not allow
    /// `protection` with EACCES. The caller holds `macho_mappings` through the change.
    fn check_task_memory_protection(
        &self,
        range: Range<usize>,
        protection: VmProtection,
    ) -> Result<(), Errno> {
        let requested = VmFlags::from_bits_truncate(u32::from(permissions(protection).bits()))
            & VmFlags::VM_ACCESS_FLAGS;
        let maximums = self.global.maximum_protections.lock();
        let mut cursor = range.start;
        for (mapping, flags) in self.global.mm.overlapping(range.clone()) {
            if mapping.start > cursor {
                return Err(Errno::ENOMEM);
            }
            let may = VmFlags::from_bits_truncate(flags.bits() >> 4);
            let part = mapping.start.max(range.start)..mapping.end.min(range.end);
            if (flags & VmFlags::VM_ACCESS_FLAGS != requested && !may.contains(requested))
                || !maximums.allows(&part, protection)
            {
                return Err(Errno::EACCES);
            }
            cursor = mapping.end;
        }
        if cursor < range.end {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    /// `mprotect` of task memory outside the shared-cache instance. The caller holds
    /// `macho_mappings` from the rewrite through the permission change.
    fn mprotect_task_memory(
        &self,
        mappings: &mut BTreeMap<usize, MachoMapping>,
        range: Range<usize>,
        protection: VmProtection,
    ) -> Result<(), Errno> {
        let rewritten = if protection.contains(VmProtection::EXECUTE) {
            self.rewrite_mprotect_range(mappings, range.clone())?
        } else {
            Vec::new()
        };
        self.change_permissions(range.clone(), protection)?;
        for (mapping_start, rewritten) in rewritten {
            let mapping = mappings
                .get_mut(&mapping_start)
                .expect("Mach-O mapping disappeared while its state lock was held");
            record_patched_range(&mut mapping.patched_ranges, rewritten);
        }
        if protection.contains(VmProtection::WRITE) {
            for mapping in mappings.values_mut().filter(|mapping| {
                mapping.range.start < range.end && range.start < mapping.range.end
            }) {
                forget_patched_range(&mut mapping.patched_ranges, range.clone());
            }
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    extern crate std;

    use super::*;
    use alloc::{sync::Arc, vec::Vec};
    use litebox::LiteBox;
    use litebox_broker_core::{
        CallerCredential, ObjectRights, PolicyEngine,
        fs::{
            in_mem::{InMem, InitialNode},
            inode_allocator::InodeAllocators,
            resolver::Resolver,
        },
        test_support::TestBrokerBuilder,
    };
    use litebox_broker_host::in_process::InProcessBrokerSetup;
    use litebox_broker_local::BrokerLocal;
    use litebox_broker_protocol::fs::{FileAccessMode, FileMode, FileOpenFlags, FileUser};
    use litebox_broker_protocol::shared_buffer::SHARED_BUFFER_POOL_SIZE;
    use litebox_broker_transport::shared_memory::HeapSharedMemory;
    use litebox_common_linux::{PtRegs, vmem::VmFlags};
    use litebox_common_macos::{TaskParams, syscall::nr, user_pointers::UserPtr};
    use litebox_platform_macos_userland::MacosUserland as Platform;
    use litebox_trampoline::{aarch64::GateMetadata, aarch64::decode_branch_target};

    use crate::{MacosShimBuilder, Process};

    const TEXT: usize = 0x400;
    const SVC: u32 = 0xd400_1001;

    fn put32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put64(bytes: &mut [u8], offset: usize, value: u64) {
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    fn macho_image() -> Vec<u8> {
        const BASE: u64 = 0x1_0000_0000;
        const SECTION: usize = 32 + 72;
        let mut bytes = vec![0; PAGE_SIZE];
        put32(&mut bytes, 0, 0xfeed_facf); // MH_MAGIC_64
        put32(&mut bytes, 4, 0x0100_000c); // CPU_TYPE_ARM64
        put32(&mut bytes, 12, 6); // MH_DYLIB
        put32(&mut bytes, 16, 1);
        put32(&mut bytes, 20, 72 + 80);
        put32(&mut bytes, 24, 0x20_0000); // MH_PIE
        put32(&mut bytes, 32, 0x19); // LC_SEGMENT_64
        put32(&mut bytes, 36, 72 + 80);
        bytes[40..46].copy_from_slice(b"__TEXT");
        put64(&mut bytes, 56, BASE);
        put64(&mut bytes, 64, PAGE_SIZE as u64);
        put64(&mut bytes, 80, PAGE_SIZE as u64);
        put32(&mut bytes, 88, 5);
        put32(&mut bytes, 92, 5);
        put32(&mut bytes, 96, 1);
        bytes[SECTION..SECTION + 6].copy_from_slice(b"__text");
        bytes[SECTION + 16..SECTION + 22].copy_from_slice(b"__TEXT");
        put64(&mut bytes, SECTION + 32, BASE + TEXT as u64);
        put64(&mut bytes, SECTION + 40, 4);
        put32(&mut bytes, SECTION + 48, u32::try_from(TEXT).unwrap());
        put32(&mut bytes, SECTION + 52, 2);
        put32(&mut bytes, SECTION + 64, 0x8000_0000); // S_ATTR_PURE_INSTRUCTIONS
        put32(&mut bytes, TEXT, SVC);
        bytes
    }

    fn universal_macho_image() -> Vec<u8> {
        let thin = macho_image();
        let offset = PAGE_SIZE;
        let mut fat = vec![0; offset + thin.len()];
        fat[..4].copy_from_slice(&0xcafebabfu32.to_be_bytes()); // FAT_MAGIC_64
        fat[4..8].copy_from_slice(&1u32.to_be_bytes());
        fat[8..12].copy_from_slice(&0x0100_000cu32.to_be_bytes()); // CPU_TYPE_ARM64
        fat[12..16].copy_from_slice(&0u32.to_be_bytes()); // CPU_SUBTYPE_ARM64_ALL
        fat[16..24].copy_from_slice(&u64::try_from(offset).unwrap().to_be_bytes());
        fat[24..32].copy_from_slice(&u64::try_from(thin.len()).unwrap().to_be_bytes());
        fat[32..36].copy_from_slice(&14u32.to_be_bytes()); // 16 KiB alignment
        fat[offset..].copy_from_slice(&thin);
        fat
    }

    fn task_with_file(data: &[u8]) -> Task<Platform> {
        let platform = Platform::new();
        let mode = FileMode::RWXU | FileMode::RWXG | FileMode::RWXO;
        let fs = InMem::<Platform>::new_initialized(
            vec![
                (
                    "/",
                    InitialNode::Directory {
                        mode,
                        owner: FileUser::ROOT,
                    },
                ),
                (
                    "/image",
                    InitialNode::File {
                        mode,
                        owner: FileUser::ROOT,
                        data: data.to_vec().into(),
                    },
                ),
            ],
            InodeAllocators::new().next(),
        );
        let broker = TestBrokerBuilder::new(PolicyEngine::with_unauthenticated_rights(
            ObjectRights::all(),
        ))
        .with_file_service(Arc::new(Resolver::<Platform, _>::new(fs)))
        .build()
        .unwrap();
        let setup = InProcessBrokerSetup::with_shared_memory(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .unwrap(),
            Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE)),
        );
        let readiness = setup.readiness_sink();
        let (local, _startup, ()) = BrokerLocal::negotiate(setup, |setup| {
            let memory = setup.shared_memory();
            Ok((setup.activate()?, memory, ()))
        })
        .unwrap();
        let litebox = LiteBox::new_with_broker_local(platform, local);
        readiness.attach(litebox.broker_notification_dispatcher());
        let builder = MacosShimBuilder::new_with_litebox(platform, litebox);
        assert_eq!(
            builder.inherit_file("/image", FileAccessMode::ReadOnly),
            Ok(0)
        );
        let shim = builder.build();
        Task::new_main(shim.global, TaskParams::default(), Process::new())
    }

    fn mmap_with_protection(
        task: &Task<Platform>,
        protection: VmProtection,
    ) -> Result<usize, Errno> {
        let mut ctx = PtRegs::default();
        ctx.regs[16] = nr::MMAP;
        ctx.regs[1] = PAGE_SIZE;
        ctx.regs[2] = usize::try_from(protection.bits().cast_unsigned()).unwrap();
        ctx.regs[3] = usize::try_from(MmapFlags::PRIVATE.bits().cast_unsigned()).unwrap();
        ctx.regs[4] = 0;
        task.do_syscall(&ctx)
    }

    #[test]
    fn patched_ranges_merge_adjacent_updates() {
        let mut patched = BTreeSet::new();
        for page in 0..128 {
            let start = page * PAGE_SIZE;
            record_patched_range(&mut patched, start..start + PAGE_SIZE);
        }
        assert_eq!(patched, BTreeSet::from([(0, 128 * PAGE_SIZE)]));
    }

    #[test]
    fn forgetting_patched_range_preserves_disjoint_sides() {
        let mut patched = BTreeSet::from([(PAGE_SIZE, 3 * PAGE_SIZE)]);
        forget_patched_range(&mut patched, 2 * PAGE_SIZE..3 * PAGE_SIZE);
        assert_eq!(
            patched,
            BTreeSet::from([(PAGE_SIZE, PAGE_SIZE), (3 * PAGE_SIZE, PAGE_SIZE),])
        );
    }

    #[test]
    fn mprotect_validates_ranges() {
        let platform = Platform::new();
        let shim = MacosShimBuilder::new(platform).build();
        let task = Task::new_main(shim.global, TaskParams::default(), Process::new());

        assert_eq!(
            task.sys_mprotect(PAGE_SIZE, PAGE_SIZE, VmProtection::READ),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            task.sys_mprotect(1, 0, VmProtection::READ),
            Err(Errno::EINVAL)
        );
    }

    #[test]
    fn readonly_mappings_track_the_whole_image_without_allocating_trampoline() {
        let mut image = macho_image();
        put64(&mut image, 64, (4 * PAGE_SIZE) as u64);
        let task = task_with_file(&image);
        let before = task.global.mm.mappings();
        let first = mmap_with_protection(&task, VmProtection::READ).unwrap();
        let after_first = task.global.mm.mappings();
        let second = mmap_with_protection(&task, VmProtection::READ).unwrap();
        assert!(task.global.macho_trampolines.lock().is_empty());
        {
            let mappings = task.global.macho_mappings.lock();
            assert_eq!(
                mappings[&first]
                    .patch_info
                    .load_span_for_mapping(0, PAGE_SIZE, first)
                    .unwrap(),
                Some(first..first + 4 * PAGE_SIZE),
            );
        }
        task.sys_munmap(second, PAGE_SIZE).unwrap();
        assert_eq!(task.global.mm.mappings(), after_first);
        task.sys_close(0).unwrap();
        task.sys_munmap(first, PAGE_SIZE).unwrap();
        assert_eq!(task.global.mm.mappings(), before);
    }

    /// A file mapping that replaces pages with MAP_FIXED drops their
    /// maximum protection, like any other replacement.
    #[test]
    fn file_map_fixed_drops_the_maximum_protection_it_replaced() {
        let task = task_with_file(&macho_image());
        let rw = VmProtection::READ | VmProtection::WRITE;
        let address = task
            .map_anonymous(
                0,
                PAGE_SIZE,
                AnonymousPlacement::Hint,
                VmProtection::empty(),
                VmProtection::empty(),
            )
            .unwrap();
        assert_eq!(
            task.sys_mprotect(address, PAGE_SIZE, rw),
            Err(Errno::EACCES)
        );
        assert_eq!(
            task.sys_mmap(
                address,
                PAGE_SIZE,
                VmProtection::READ,
                MmapFlags::PRIVATE | MmapFlags::FIXED,
                0,
                0,
            ),
            Ok(address)
        );
        assert_eq!(task.sys_mprotect(address, PAGE_SIZE, rw), Ok(()));
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    /// A read-only shared file mapping's maximum (no `VM_MAYWRITE`) bounds a
    /// new maximum too.
    #[test]
    fn set_maximum_protection_stays_within_the_mapping_maximum() {
        let task = task_with_file(&macho_image());
        let address = task
            .sys_mmap(0, PAGE_SIZE, VmProtection::READ, MmapFlags::SHARED, 0, 0)
            .unwrap();
        let range = address..address + PAGE_SIZE;
        assert_eq!(
            task.set_maximum_protection(range.clone(), VmProtection::READ | VmProtection::WRITE),
            Err(KernReturn::PROTECTION_FAILURE)
        );
        assert_eq!(
            task.set_maximum_protection(range, VmProtection::READ),
            Ok(())
        );
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    /// Appending gates makes a runtime trampoline's pages RW and then RX,
    /// so a maximum is never recorded over them: lowering one fails and
    /// changes nothing, and a later append still publishes its gates RX.
    #[test]
    fn set_maximum_protection_refuses_runtime_trampoline_pages() {
        let rx = VmProtection::READ | VmProtection::EXECUTE;
        let task = task_with_file(&macho_image());
        let first = mmap_with_protection(&task, rx).unwrap();
        let trampoline = || {
            let trampolines = task.global.macho_trampolines.lock();
            let state = trampolines.values().next().unwrap();
            (state.range.clone().unwrap(), state.cursor)
        };
        let (range, cursor) = trampoline();
        let last_page = range.end - PAGE_SIZE..range.end;
        assert_eq!(
            task.set_maximum_protection(last_page, VmProtection::empty()),
            Err(KernReturn::NOT_SUPPORTED)
        );
        assert!(
            task.global
                .maximum_protections
                .lock()
                .allows(&range, VmProtection::all())
        );
        let second = mmap_with_protection(&task, rx).unwrap();
        assert_eq!(trampoline().0, range);
        assert!(trampoline().1 > cursor, "no gates were appended");
        assert_eq!(
            task.global.mm.get_memory_permissions(
                NonZeroAddress::new(range.start).unwrap(),
                NonZeroPageSize::new(range.len()).unwrap(),
            ),
            Some(Permissions::READ | Permissions::EXEC),
        );
        task.sys_munmap(second, PAGE_SIZE).unwrap();
        task.sys_munmap(first, PAGE_SIZE).unwrap();
    }

    /// A replacing Mach allocation whose final protection the host refuses
    /// (W+X) fails after it destroyed the old mapping, so the old mapping's
    /// Mach-O tracking goes with it.
    #[test]
    fn failed_overwrite_drops_the_macho_tracking_it_destroyed() {
        let task = task_with_file(&macho_image());
        let address = mmap_with_protection(&task, VmProtection::READ).unwrap();
        assert!(task.global.macho_mappings.lock().contains_key(&address));
        assert!(
            task.map_anonymous(
                address,
                PAGE_SIZE,
                AnonymousPlacement::Fixed { replace: true },
                VmProtection::all(),
                VmProtection::all(),
            )
            .is_err()
        );
        assert!(
            task.global
                .mm
                .overlapping(address..address + PAGE_SIZE)
                .is_empty(),
            "the failed overwrite left the old mapping"
        );
        assert!(task.global.macho_mappings.lock().is_empty());
    }

    /// Code whose image spans beyond trampoline reach fails the mapping.
    #[test]
    fn image_span_beyond_trampoline_reach_fails_the_mapping() {
        let mut image = macho_image();
        put64(
            &mut image,
            64,
            2 * litebox_trampoline::MAX_TRAMPOLINE_DISPLACEMENT as u64,
        );
        let task = task_with_file(&image);
        let before = task.global.mm.mappings();
        assert_eq!(
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE),
            Err(Errno::ENOMEM)
        );
        assert!(task.global.macho_mappings.lock().is_empty());
        assert_eq!(task.global.mm.mappings(), before);
    }

    #[test]
    fn non_macho_classification_is_cached() {
        let task = task_with_file(b"plain data");
        let first = mmap_with_protection(&task, VmProtection::READ).unwrap();
        let second = mmap_with_protection(&task, VmProtection::READ).unwrap();
        let alias = task.sys_dup(0).unwrap().cast_signed();
        task.sys_close(0).unwrap();
        {
            let cache = task.global.macho_patch_cache.lock();
            assert_eq!(cache.entries.len(), 1);
            assert!(cache.entries.values().all(Option::is_none));
        }
        task.sys_close(alias).unwrap();
        assert!(task.global.macho_patch_cache.lock().entries.is_empty());
        task.sys_munmap(first, PAGE_SIZE).unwrap();
        task.sys_munmap(second, PAGE_SIZE).unwrap();
    }

    /// Threads that both miss the metadata cache share the first parse's rewrite identity.
    #[test]
    fn racing_first_parses_share_one_patch_info() {
        let task = task_with_file(&macho_image());
        let fd = GuestFd(0);
        let (_, FdMappingInfo { object, size }) = task
            .read_mapping(fd, &mut [], 0, MappingTarget::InspectRegular)
            .unwrap();
        let retired = task.global.macho_patch_cache.lock().retired;
        let mut sibling = Some(task.new_sibling(0));
        let raced = Arc::new(std::sync::Mutex::new(None));
        let raced_in_hook = Arc::clone(&raced);
        task.global.mapping_hook.set(move |point| {
            if point == hook::Point::MachoParsed
                && let Some(sibling) = sibling.take()
            {
                *raced_in_hook.lock().unwrap() =
                    Some(sibling.macho_patch_info(fd, object, size, retired).unwrap());
            }
        });
        let first = task.macho_patch_info(fd, object, size, retired).unwrap();
        task.global.mapping_hook.clear();
        let raced = raced.lock().unwrap().take().unwrap();
        assert!(Arc::ptr_eq(&first, &raced));
    }

    #[test]
    fn cached_metadata_does_not_cache_mapped_file_contents() {
        let task = task_with_file(&macho_image());
        let original = mmap_with_protection(&task, VmProtection::READ).unwrap();
        let writer = task
            .global
            .litebox
            .open_file(
                &litebox::fs::Context::new(),
                None,
                "/image",
                FileAccessMode::ReadWrite,
                FileOpenFlags::NONE,
                FileMode::empty(),
            )
            .unwrap();
        let nop = 0xd503_201fu32.to_le_bytes();
        assert_eq!(writer.write(nop, Some(TEXT), None).unwrap(), 4);
        let updated =
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE).unwrap();
        assert_eq!(
            &*UserPtr::<u8>::from_usize(updated + TEXT)
                .to_owned_slice::<Platform>(4)
                .unwrap(),
            &nop,
        );
        assert_eq!(
            &*UserPtr::<u8>::from_usize(original + TEXT)
                .to_owned_slice::<Platform>(4)
                .unwrap(),
            &SVC.to_le_bytes(),
        );
        drop(writer);
        task.sys_munmap(original, PAGE_SIZE).unwrap();
        task.sys_munmap(updated, PAGE_SIZE).unwrap();
    }

    #[test]
    fn universal_macho_mapping_translates_container_offset() {
        let task = task_with_file(&universal_macho_image());
        let address = task
            .sys_mmap(
                0,
                PAGE_SIZE,
                VmProtection::READ | VmProtection::EXECUTE,
                MmapFlags::PRIVATE,
                0,
                i64::try_from(PAGE_SIZE).unwrap(),
            )
            .unwrap();
        let site = address + TEXT;
        let instruction = u32::from_le_bytes(
            *UserPtr::<u8>::from_usize(site)
                .to_owned_slice::<Platform>(4)
                .unwrap()
                .first_chunk()
                .unwrap(),
        );
        assert!(decode_branch_target(instruction, site as u64).is_some());
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    #[test]
    fn executable_file_mmap_publishes_rewritten_code_and_rx_gate() {
        let image = macho_image();
        let task = task_with_file(&image);
        let address =
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE).unwrap();
        let code_address = address + TEXT;
        let code = u32::from_le_bytes(
            *UserPtr::<u8>::from_usize(code_address)
                .to_owned_slice::<Platform>(4)
                .unwrap()
                .first_chunk()
                .unwrap(),
        );
        let target =
            usize::try_from(decode_branch_target(code, code_address as u64).unwrap()).unwrap();
        let mappings = task.global.mm.mappings();
        assert!(mappings.iter().any(|(range, flags)| {
            range.contains(&target)
                && flags.contains(VmFlags::VM_EXEC)
                && !flags.contains(VmFlags::VM_WRITE)
        }));
        let gate = UserPtr::<u8>::from_usize(target)
            .to_owned_slice::<Platform>(64)
            .unwrap();
        let classified = Rewriter::new(litebox_trampoline::TargetHost::MacOs)
            .unwrap()
            .classify_gate_slot(&gate, target as u64, target as u64)
            .unwrap();
        assert_eq!(classified.metadata(), GateMetadata::Svc);
        assert_eq!(classified.original_site(), code_address as u64);
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    #[test]
    fn writable_transition_rewrites_modified_code_when_made_executable_again() {
        use litebox_common_macos::user_pointers::UserPtrMut;

        let task = task_with_file(&macho_image());
        let address =
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE).unwrap();
        let site = address + TEXT;

        task.sys_mprotect(address, PAGE_SIZE, VmProtection::READ | VmProtection::WRITE)
            .unwrap();
        UserPtrMut::<u8>::from_usize(site)
            .copy_from_slice::<Platform>(0, &SVC.to_le_bytes())
            .unwrap();
        task.sys_mprotect(
            address,
            PAGE_SIZE,
            VmProtection::READ | VmProtection::EXECUTE,
        )
        .unwrap();

        let instruction = u32::from_le_bytes(
            *UserPtr::<u8>::from_usize(site)
                .to_owned_slice::<Platform>(4)
                .unwrap()
                .first_chunk()
                .unwrap(),
        );
        assert!(decode_branch_target(instruction, site as u64).is_some());
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    /// A failed executable mprotect records nothing as rewritten: its permission change fails.
    #[test]
    fn failed_executable_mprotect_rewrites_code_stored_after_it() {
        use litebox_common_macos::user_pointers::UserPtrMut;

        let task = task_with_file(&macho_image());
        let address =
            mmap_with_protection(&task, VmProtection::READ | VmProtection::WRITE).unwrap();
        // The host refuses W|X after the rewrite.
        assert!(
            task.sys_mprotect(
                address,
                PAGE_SIZE,
                VmProtection::READ | VmProtection::WRITE | VmProtection::EXECUTE,
            )
            .is_err()
        );
        UserPtrMut::<u8>::from_usize(address + TEXT)
            .copy_from_slice::<Platform>(0, &SVC.to_le_bytes())
            .unwrap();
        task.sys_mprotect(
            address,
            PAGE_SIZE,
            VmProtection::READ | VmProtection::EXECUTE,
        )
        .unwrap();
        assert_ne!(instruction_at(address + TEXT), SVC);
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    #[test]
    fn failed_partial_map_fixed_preserves_macho_tracking() {
        let task = task_with_file(&macho_image());
        let address = mmap_with_protection(&task, VmProtection::READ).unwrap();
        assert!(
            task.sys_mmap(
                address,
                2 * PAGE_SIZE,
                VmProtection::READ | VmProtection::WRITE,
                MmapFlags::ANONYMOUS | MmapFlags::PRIVATE | MmapFlags::FIXED,
                -1,
                0,
            )
            .is_err()
        );
        task.sys_mprotect(
            address,
            PAGE_SIZE,
            VmProtection::READ | VmProtection::EXECUTE,
        )
        .unwrap();
        let site = address + TEXT;
        let instruction = u32::from_le_bytes(
            *UserPtr::<u8>::from_usize(site)
                .to_owned_slice::<Platform>(4)
                .unwrap()
                .first_chunk()
                .unwrap(),
        );
        assert!(decode_branch_target(instruction, site as u64).is_some());
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    /// Fails an executable mapping and checks that new gates and pages are rolled back.
    fn assert_failed_executable_mmap_rolls_back_new_gates(existing: bool) {
        let task = task_with_file(&macho_image());
        let address = existing.then(|| {
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE).unwrap()
        });
        let before = task.global.mm.mappings();
        let previous = task
            .global
            .macho_trampolines
            .lock()
            .values()
            .next()
            .map(|state| (state.range.clone(), state.cursor));
        assert!(
            mmap_with_protection(
                &task,
                VmProtection::READ | VmProtection::WRITE | VmProtection::EXECUTE,
            )
            .is_err()
        );
        assert_eq!(task.global.mm.mappings(), before);
        assert_eq!(
            task.global
                .macho_trampolines
                .lock()
                .values()
                .next()
                .map(|state| (state.range.clone(), state.cursor)),
            previous,
        );
        if let Some(address) = address {
            task.sys_munmap(address, PAGE_SIZE).unwrap();
        }
    }

    #[test]
    fn failed_executable_mmap_releases_new_trampoline() {
        assert_failed_executable_mmap_rolls_back_new_gates(false);
    }

    #[test]
    fn failed_executable_mmap_rolls_back_gates_in_existing_trampoline() {
        assert_failed_executable_mmap_rolls_back_new_gates(true);
    }

    #[test]
    fn trampoline_allocation_preserves_writable_neighbor() {
        use litebox_common_macos::user_pointers::UserPtrMut;

        let task = task_with_file(&macho_image());
        let address = task
            .reserve_anonymous(0, 2 * PAGE_SIZE, AllocationDirection::BottomUp)
            .unwrap();
        task.sys_mmap(
            address,
            PAGE_SIZE,
            VmProtection::READ,
            MmapFlags::PRIVATE | MmapFlags::FIXED,
            0,
            0,
        )
        .unwrap();
        let neighbor = address + PAGE_SIZE;
        task.sys_mprotect(
            neighbor,
            PAGE_SIZE,
            VmProtection::READ | VmProtection::WRITE,
        )
        .unwrap();
        UserPtrMut::<u8>::from_usize(neighbor)
            .copy_from_slice::<Platform>(0, b"keep")
            .unwrap();
        task.sys_mprotect(
            address,
            PAGE_SIZE,
            VmProtection::READ | VmProtection::EXECUTE,
        )
        .unwrap();
        assert_eq!(
            UserPtr::<u8>::from_usize(neighbor)
                .to_owned_slice::<Platform>(4)
                .unwrap()
                .as_ref(),
            b"keep",
        );
        task.sys_munmap(address, 2 * PAGE_SIZE).unwrap();
    }

    #[test]
    fn map_fixed_replacement_discards_macho_state() {
        let task = task_with_file(&macho_image());
        let address = mmap_with_protection(&task, VmProtection::READ).unwrap();
        let code_address = address + TEXT;

        task.sys_mmap(
            address,
            PAGE_SIZE,
            VmProtection::READ | VmProtection::WRITE,
            MmapFlags::ANONYMOUS | MmapFlags::PRIVATE | MmapFlags::FIXED,
            -1,
            0,
        )
        .unwrap();

        litebox_common_macos::user_pointers::UserPtrMut::<u8>::from_usize(code_address)
            .copy_from_slice::<Platform>(0, &SVC.to_le_bytes())
            .unwrap();
        task.sys_mprotect(
            address,
            PAGE_SIZE,
            VmProtection::READ | VmProtection::EXECUTE,
        )
        .unwrap();
        assert_eq!(
            &*UserPtr::<u8>::from_usize(code_address)
                .to_owned_slice::<Platform>(4)
                .unwrap(),
            &SVC.to_le_bytes()
        );
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    #[test]
    fn partial_munmap_preserves_surviving_macho_tracking() {
        let task = task_with_file(&macho_image());
        let address = task
            .sys_mmap(
                0,
                2 * PAGE_SIZE,
                VmProtection::READ,
                MmapFlags::PRIVATE,
                0,
                0,
            )
            .unwrap();
        task.sys_munmap(address + PAGE_SIZE, PAGE_SIZE).unwrap();
        task.sys_mprotect(
            address,
            PAGE_SIZE,
            VmProtection::READ | VmProtection::EXECUTE,
        )
        .unwrap();
        let code_address = address + TEXT;
        let rewritten = u32::from_le_bytes(
            *UserPtr::<u8>::from_usize(code_address)
                .to_owned_slice::<Platform>(4)
                .unwrap()
                .first_chunk()
                .unwrap(),
        );
        assert!(decode_branch_target(rewritten, code_address as u64).is_some());
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    #[test]
    fn executable_mappings_share_one_trampoline_per_file() {
        let task = task_with_file(&macho_image());
        let duplicate = i32::try_from(task.sys_dup(0).unwrap()).unwrap();
        let first =
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE).unwrap();
        let (first_range, first_cursor) = {
            let trampolines = task.global.macho_trampolines.lock();
            let trampoline = trampolines.values().next().unwrap();
            (trampoline.range.clone().unwrap(), trampoline.cursor)
        };
        let second = task
            .sys_mmap(
                0,
                PAGE_SIZE,
                VmProtection::READ | VmProtection::EXECUTE,
                MmapFlags::PRIVATE,
                duplicate,
                0,
            )
            .unwrap();
        let targets: Vec<_> = [first, second]
            .map(|address| {
                let site = address + TEXT;
                let instruction = u32::from_le_bytes(
                    *UserPtr::<u8>::from_usize(site)
                        .to_owned_slice::<Platform>(4)
                        .unwrap()
                        .first_chunk()
                        .unwrap(),
                );
                usize::try_from(decode_branch_target(instruction, site as u64).unwrap()).unwrap()
            })
            .into();
        let trampolines = task.global.macho_trampolines.lock();
        assert_eq!(trampolines.len(), 1);
        let trampoline = trampolines.values().next().unwrap();
        let range = trampoline.range.as_ref().unwrap();
        assert_eq!(range, &first_range);
        assert!(trampoline.cursor > first_cursor);
        assert!(targets.into_iter().all(|target| range.contains(&target)));
        for address in [first, second] {
            let allowed = trampoline_allocation_range(address..address + PAGE_SIZE).unwrap();
            assert!(range.start >= allowed.start && range.end <= allowed.end);
        }
        drop(trampolines);
        let patch_info = Arc::clone(&task.global.macho_mappings.lock()[&first].patch_info);
        assert_eq!(first_range.len(), patch_info.trampoline_capacity);
        let key = Arc::as_ptr(&patch_info.rewrite_id) as usize;
        task.global
            .macho_trampolines
            .lock()
            .get_mut(&key)
            .unwrap()
            .cursor = first_range.len();
        assert_eq!(
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE),
            Err(Errno::ENOMEM)
        );
        {
            let trampolines = task.global.macho_trampolines.lock();
            assert_eq!(trampolines.len(), 1);
            assert_eq!(trampolines[&key].range.as_ref(), Some(&first_range));
            assert_eq!(trampolines[&key].cursor, first_range.len());
        }
        task.sys_munmap(first, PAGE_SIZE).unwrap();
        task.sys_munmap(second, PAGE_SIZE).unwrap();
        task.sys_close(0).unwrap();
        task.sys_close(duplicate).unwrap();
        assert_eq!(
            task.global.mm.get_memory_permissions(
                NonZeroAddress::new(first_range.start).unwrap(),
                NonZeroPageSize::new(first_range.len()).unwrap(),
            ),
            Some(Permissions::READ | Permissions::EXEC),
        );
    }

    #[test]
    fn mapping_without_patch_sites_does_not_retain_trampoline() {
        let mut image = macho_image();
        put32(&mut image, TEXT, 0xd503_201f); // NOP
        let task = task_with_file(&image);
        let address =
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE).unwrap();
        let trampolines = task.global.macho_trampolines.lock();
        assert_eq!(trampolines.len(), 1);
        assert!(trampolines.values().next().unwrap().range.is_none());
        drop(trampolines);
        task.sys_munmap(address, PAGE_SIZE).unwrap();

        // Nor does it need trampoline space: every page within branch reach is taken.
        let reach = litebox_trampoline::MAX_TRAMPOLINE_DISPLACEMENT;
        let length = 2 * reach + PAGE_SIZE;
        let reserved = task
            .sys_mmap(
                0,
                length,
                VmProtection::empty(),
                MmapFlags::ANONYMOUS | MmapFlags::PRIVATE,
                -1,
                0,
            )
            .unwrap();
        let address = reserved + reach;
        assert_eq!(
            task.sys_mmap(
                address,
                PAGE_SIZE,
                VmProtection::READ | VmProtection::EXECUTE,
                MmapFlags::PRIVATE | MmapFlags::FIXED,
                0,
                0,
            ),
            Ok(address)
        );
        task.sys_munmap(reserved, length).unwrap();
    }

    /// Unmaps part or all of a trampoline and checks that its surviving code is invalidated.
    fn assert_unmapping_trampoline_invalidates_surviving_code(remove_all: bool) {
        let mut image = macho_image();
        put64(&mut image, 32 + 72 + 40, (PAGE_SIZE - TEXT) as u64);
        for offset in (TEXT..PAGE_SIZE).step_by(4) {
            put32(&mut image, offset, SVC);
        }
        let task = task_with_file(&image);
        let address =
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE).unwrap();
        let trampoline = task
            .global
            .macho_trampolines
            .lock()
            .values()
            .next()
            .unwrap()
            .range
            .clone()
            .unwrap();
        assert!(trampoline.len() > PAGE_SIZE);
        task.sys_munmap(
            trampoline.start,
            if remove_all {
                trampoline.len()
            } else {
                PAGE_SIZE
            },
        )
        .unwrap();
        assert!(
            task.global
                .macho_trampolines
                .lock()
                .values()
                .next()
                .unwrap()
                .invalidated
        );
        assert_eq!(
            task.sys_mprotect(
                address,
                PAGE_SIZE,
                VmProtection::READ | VmProtection::EXECUTE
            ),
            Err(Errno::ENOMEM),
        );
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    #[test]
    fn partially_unmapping_trampoline_invalidates_surviving_code() {
        assert_unmapping_trampoline_invalidates_surviving_code(false);
    }

    #[test]
    fn fully_unmapping_trampoline_invalidates_surviving_code() {
        assert_unmapping_trampoline_invalidates_surviving_code(true);
    }

    #[test]
    fn executable_file_mmap_rejects_non_macho_without_publishing_pages() {
        let task = task_with_file(b"not a Mach-O");
        let before = task.global.mm.mappings();
        assert_eq!(
            mmap_with_protection(&task, VmProtection::READ | VmProtection::EXECUTE),
            Err(Errno::ENOEXEC)
        );
        assert_eq!(task.global.mm.mappings(), before);
    }

    #[test]
    fn mprotect_exec_rewrites_after_the_file_descriptor_is_closed() {
        let task = task_with_file(&macho_image());
        let address = mmap_with_protection(&task, VmProtection::READ).unwrap();
        task.sys_close(0).unwrap();
        let code_address = address + TEXT;
        let original = UserPtr::<u8>::from_usize(code_address)
            .to_owned_slice::<Platform>(4)
            .unwrap();
        assert_eq!(u32::from_le_bytes(*original.first_chunk().unwrap()), SVC);
        task.sys_mprotect(address, 1, VmProtection::READ | VmProtection::EXECUTE)
            .unwrap();
        let rewritten = UserPtr::<u8>::from_usize(code_address)
            .to_owned_slice::<Platform>(4)
            .unwrap();
        assert!(
            decode_branch_target(
                u32::from_le_bytes(*rewritten.first_chunk().unwrap()),
                code_address as u64,
            )
            .is_some()
        );
        assert_eq!(
            task.sys_mprotect(usize::MAX, 0, VmProtection::empty()),
            Err(Errno::EINVAL)
        );
        task.sys_munmap(address, PAGE_SIZE).unwrap();
    }

    fn instruction_at(site: usize) -> u32 {
        u32::from_le_bytes(
            *UserPtr::<u8>::from_usize(site)
                .to_owned_slice::<Platform>(4)
                .unwrap()
                .first_chunk()
                .unwrap(),
        )
    }

    #[test]
    fn executable_mprotect_across_the_shared_cache_rewrites_task_memory() {
        let (program, base) = crate::tests::install_test_cache_for(
            task_with_file(&macho_image()),
            0x174_0000_0000,
            true,
        );
        let task = &program.entrypoints.task;
        // Mach-O code right below the instance's rewritten code page (maximum
        // RX): an executable request over both rewrites the task memory part.
        let below = base - PAGE_SIZE;
        assert_eq!(
            task.sys_mmap(
                below,
                PAGE_SIZE,
                VmProtection::READ,
                MmapFlags::PRIVATE | MmapFlags::FIXED,
                0,
                0,
            ),
            Ok(below)
        );
        assert_eq!(instruction_at(below + TEXT), SVC);
        assert_eq!(
            task.sys_mprotect(
                below,
                2 * PAGE_SIZE,
                VmProtection::READ | VmProtection::EXECUTE
            ),
            Ok(())
        );
        assert!(crate::tests::guest_flags(task, below).contains(VmFlags::VM_EXEC));
        assert!(
            decode_branch_target(instruction_at(below + TEXT), (below + TEXT) as u64).is_some()
        );
        task.sys_munmap(below, PAGE_SIZE).unwrap();
    }

    #[test]
    fn invalid_ranges_and_unsupported_shared_writeback_are_rejected() {
        let task = task_with_file(&macho_image());
        let address = usize::MAX & !(PAGE_SIZE - 1);
        assert_eq!(task.sys_munmap(address, PAGE_SIZE), Err(Errno::EINVAL));
        assert_eq!(
            task.sys_mprotect(address, PAGE_SIZE, VmProtection::READ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            task.sys_mmap(
                0,
                PAGE_SIZE,
                VmProtection::READ | VmProtection::WRITE,
                MmapFlags::SHARED,
                0,
                0,
            ),
            Err(Errno::ENOTSUP)
        );
    }
}
