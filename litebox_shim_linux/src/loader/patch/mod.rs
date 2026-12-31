// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Runtime ELF syscall patching.
//!
//! Executable file mappings are rewritten in place so that syscall
//! instructions jump to a per-file trampoline that enters LiteBox. Pre-patched
//! binaries carry their trampoline in the file; for unpatched binaries the
//! trampoline is generated at runtime, falling back to traps when it cannot
//! be placed within branch reach. RISC-V does not support runtime rewriting
//! yet, so only its pre-patched binaries can run. Architecture specifics live in the `x86_64`,
//! `aarch64`, and `riscv64` submodules.
//!
//! A platform that reflects stray syscalls may decline to patch at load
//! (`SystemInfoProvider::patches_syscalls_at_load`): then a file not rewritten
//! is tracked as one rewritten without syscalls, with nothing to map or patch.
//!
//! Host-shared executable mappings are not rewritten; their code must not issue
//! syscalls directly.

use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::ops::Range;
use litebox_broker_protocol::{
    ObjectHandle,
    fd::{FdIoMode, FileTarget, GuestFd, MappingTarget},
    fs::FileStatus,
    segment::SegmentId,
};
use litebox_common_linux::{
    MapFlags, PAGE_SIZE, ProtFlags,
    errno::Errno,
    loader::{TrampolineLayout, parse_trampoline_header},
    mm::MmapPlacement,
};
use litebox_platform::buffer::ReadBuffer;
use litebox_trampoline::{TRAMPOLINE_HEADER_SIZE, trampoline_allocation_range};

use crate::ShimPlatform;
use crate::Task;
use crate::UserPtrMut;
use crate::syscalls::mm::prot_flags_from_permissions;
use litebox::utils::TruncateExt as _;
use litebox_common_linux::vmem::VmFlags;
use object::elf::{ET_DYN, FileHeader64, PT_LOAD, ProgramHeader64};
use object::endian::LittleEndian;
use rangemap::{RangeMap, RangeSet};

// Architecture-specific parts of runtime ELF patching. Each module provides
// the same interface, consumed below through `arch`.
#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "riscv64")]
mod riscv64;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
use aarch64 as arch;
#[cfg(target_arch = "riscv64")]
use riscv64 as arch;
#[cfg(target_arch = "x86_64")]
use x86_64 as arch;

#[cfg(not(target_pointer_width = "64"))]
compile_error!("ELF patching code assumes 64-bit pointers (u64 <-> usize is lossless)");

const ENDIAN: LittleEndian = LittleEndian;

type ProtectionRange = (usize, usize, ProtFlags);
type PatchRange = (ObjectHandle, usize, usize, alloc::vec::Vec<ProtectionRange>);

/// Outcome of initializing [`ElfPatchState`] for a file mapping.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ElfPatchInit {
    /// Patch state was cached for the file by this mapping.
    Ready,
    /// Patch state was already cached by a concurrent mapping of the same file.
    AlreadyTracked,
    /// The file is not a patchable ELF; nothing is cached.
    Untracked,
    /// The broker rejected a non-file descriptor before the mapping can be placed.
    NotAFile,
    /// Reading the file's metadata failed, so the mapping must fail with this error. `EBADF`
    /// means the broker no longer resolves the mapping's descriptor to this file.
    ReadFailed(Errno),
    /// The file is a pre-patched `ET_DYN`, but this mapping does not reveal its load base.
    MissingLoadBase,
    /// The file carries malformed ELF or LiteBox trampoline metadata.
    Malformed,
}

/// ELF patch metadata that does not depend on the mapping address.
struct ElfPatchMetadata {
    e_type: u16,
    mapping_vaddr: Option<usize>,
    load_span: Range<usize>,
    trampoline_layout: Option<TrampolineLayout>,
    arch: arch::ArchPatchState,
    trampoline_capacity: usize,
}

impl ElfPatchMetadata {
    /// Extra extent relative to the first mapping, only for a pre-patched
    /// `ET_DYN` whose fixed trampoline extends past the requested pages.
    fn pre_patched_trampoline_extent(&self, len: usize) -> Result<Option<Range<usize>>, Errno> {
        if self.e_type != ET_DYN {
            return Ok(None);
        }
        let Some(layout) = self
            .trampoline_layout
            .as_ref()
            .filter(|layout| layout.size > 0)
        else {
            return Ok(None);
        };
        let Some(start) = self
            .mapping_vaddr
            .and_then(|vaddr| layout.vaddr.checked_sub(vaddr))
        else {
            return Ok(None);
        };
        let end = start
            .checked_add(layout.size)
            .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
            .ok_or(Errno::ENOMEM)?;
        Ok((end > len).then_some(start..end))
    }
}

/// Per-file mapping state for the shim's runtime ELF syscall rewriter.
///
/// Tracks base address and trampoline write cursor for each ELF file that
/// has executable segments mapped via `do_mmap_file()`.
pub(crate) struct ElfPatchState {
    /// Whether the file skips runtime rewriting. This includes unpatched files on platforms
    /// that reflect their syscalls; those have a zero-sized trampoline in this state.
    pre_patched: bool,
    /// For pre-patched binaries: file offset and size of the trampoline data.
    trampoline_file_offset: u64,
    trampoline_file_size: usize,
    /// Descriptor number for a deferred trampoline read, checked against the patch key.
    guest_fd: Option<GuestFd>,
    /// Actual trampoline address, or the required address for pre-patched code.
    trampoline_addr: usize,
    /// Page-aligned guest address span enclosing all PT_LOAD segments, including gaps.
    /// `None` means the load base is unknown.
    load_span: Option<Range<usize>>,
    /// Current write position within the trampoline (byte offset from `trampoline_addr`).
    trampoline_cursor: usize,
    /// Whether the trampoline region has been allocated.
    trampoline_mapped: bool,
    /// Total number of trampoline bytes currently mapped.
    trampoline_mapped_len: usize,
    /// Whether any runtime-generated stubs were successfully linked from code
    /// in this fd to the trampoline.
    runtime_patches_committed: bool,
    /// Architecture-specific patch state.
    arch: arch::ArchPatchState,
    /// Pre-scanned, page-aligned trampoline capacity.
    trampoline_capacity: usize,
    /// Live file-backed mappings. Also used to find code when mprotect adds PROT_EXEC.
    /// The value is the mapping's [`file_base`], which converts file offsets to addresses.
    file_mappings: RangeMap<usize, usize>,
    /// Mappings that have been executable, via mmap or mprotect.
    executable_mappings: RangeSet<usize>,
    /// Ranges that have already been patched by the runtime rewriter.
    /// This is a performance guard only — re-running the rewriter on
    /// already-patched code is safe because the second run will not see
    /// syscall instructions. Cleared on munmap alongside file_mappings.
    patched_ranges: BTreeSet<(usize, usize)>,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl ElfPatchState {
    /// Returns the file ranges mapped at `addresses`, each with the position where it starts,
    /// relative to `addresses.start`.
    fn mapped_file_ranges(
        &self,
        addresses: Range<usize>,
    ) -> impl Iterator<Item = (usize, Range<usize>)> {
        self.file_mappings
            .overlapping(addresses.clone())
            .map(move |(mapping, &base)| {
                let start = mapping.start.max(addresses.start);
                let end = mapping.end.min(addresses.end);
                (
                    start - addresses.start,
                    start.wrapping_sub(base)..end.wrapping_sub(base),
                )
            })
    }
}

/// The ELF loader owns private opens; guest mappings address their descriptor table.
pub(crate) enum MappedFile<'a, Platform: ShimPlatform> {
    Private(&'a litebox::fs::File<Platform>),
    Guest(&'a Task<Platform>, GuestFd, ObjectHandle),
}

impl<Platform: ShimPlatform> MappedFile<'_, Platform> {
    pub(crate) fn identity(&self) -> ObjectHandle {
        match self {
            Self::Private(file) => file.handle(),
            Self::Guest(_, _, object) => *object,
        }
    }

    pub(crate) fn read(&self, buf: impl ReadBuffer, offset: usize) -> Result<usize, Errno> {
        match self {
            Self::Private(file) => Ok(file.read(buf, Some(offset), None)?),
            Self::Guest(task, fd, object) => task.read_broker_fd(
                *fd,
                buf,
                Some(offset),
                FdIoMode::Map(MappingTarget::Expected(*object)),
                None,
            ),
        }
    }

    fn status(&self) -> Result<FileStatus, Errno> {
        match self {
            Self::Private(file) => Ok(file.status()?),
            Self::Guest(task, fd, object) => task.broker_stat(FileTarget::Fd(*fd), Some(*object)),
        }
    }
}

/// Per-process ELF patching state, keyed by the original open file's broker identity.
pub(crate) type ElfPatchCache = BTreeMap<ObjectHandle, ElfPatchState>;

/// Fills `data` from `file` at `offset`, failing with `EIO` at end of file.
fn read_file_exact_at<Platform: ShimPlatform>(
    file: &MappedFile<'_, Platform>,
    mut data: &mut [u8],
    mut offset: usize,
) -> Result<(), Errno> {
    while !data.is_empty() {
        let read = file.read(&mut *data, offset)?;
        if read == 0 {
            return Err(Errno::EIO);
        }
        offset = offset.checked_add(read).ok_or(Errno::EOVERFLOW)?;
        data = &mut data[read..];
    }
    Ok(())
}

/// Reads the LiteBox trampoline header at the tail of the `file_size`-byte file.
/// Returns `Ok(None)` if the file is unreadable or carries no LiteBox header.
fn read_trampoline_layout<Platform: ShimPlatform>(
    file: &MappedFile<'_, Platform>,
    file_size: u64,
) -> Result<Option<TrampolineLayout>, ElfPatchInit> {
    let Some(header_offset) = file_size.checked_sub(TRAMPOLINE_HEADER_SIZE as u64) else {
        return Ok(None);
    };
    let Ok(read_offset) = usize::try_from(header_offset) else {
        return Ok(None);
    };

    let mut tail = [0u8; TRAMPOLINE_HEADER_SIZE];
    match file.read(&mut tail, read_offset) {
        Ok(n) if n == TRAMPOLINE_HEADER_SIZE => {}
        Err(error @ Errno::EBADF) => return Err(ElfPatchInit::ReadFailed(error)),
        _ => return Ok(None),
    }
    parse_trampoline_header(&tail, header_offset).map_err(|error| {
        litebox_util_log::debug!(header_offset, error:?; "malformed LiteBox trampoline");
        ElfPatchInit::Malformed
    })
}

/// Patching work for one file mapping, started by
/// [`Task::begin_file_patch`] before the file is mapped and finished by
/// [`Task::complete_file_patch`] (or [`Task::abort_file_patch`]) afterwards.
#[must_use]
pub(crate) struct PendingFilePatch {
    key: ObjectHandle,
    /// Platform syscall entry point; zero disables rewriting.
    syscall_entry: usize,
    len: usize,
    prot: ProtFlags,
    offset: usize,
    /// Metadata read by the first mapping of an untracked file.
    metadata: Option<Result<ElfPatchMetadata, ElfPatchInit>>,
    /// Extent, relative to the mapping start, of a pre-patched trampoline that
    /// extends past the mapping.
    trampoline_extent: Option<Range<usize>>,
    /// Inaccessible pages reserved for the mapping plus `trampoline_extent`.
    reservation: Option<UserPtrMut<u8>>,
    /// Whether completing this mapping cached the patch state, rather than a
    /// concurrent mapping of the same file.
    inserted: bool,
}

impl PendingFilePatch {
    /// Returns where and how to map the file: inside the reservation, if any.
    pub(crate) fn placement(
        &self,
        suggested_addr: Option<usize>,
        flags: MapFlags,
    ) -> (Option<usize>, MapFlags) {
        match self.reservation {
            Some(reservation) => (Some(reservation.as_usize()), flags | MapFlags::MAP_FIXED),
            None => (suggested_addr, flags),
        }
    }

    /// Length of the reservation, or of the mapping alone without one.
    fn allocation_len(&self) -> usize {
        self.trampoline_extent
            .as_ref()
            .map_or(self.len, |extent| extent.end)
    }
}

/// How [`Task::rewrite_into_trampoline`] left a code segment.
enum RewriteOutcome {
    /// The segment was rewritten (or needed no changes).
    Done,
    /// The segment is unchanged; patch sites must be replaced with traps.
    TrapFallback,
}

/// Address that file offset 0 has, or would have, in a mapping of `offset` at `start`.
///
/// Wraps if the mapping lies below its file offset; so must arithmetic on the result.
#[inline]
fn file_base(start: usize, offset: usize) -> usize {
    start.wrapping_sub(offset)
}

#[inline]
fn align_down(addr: usize, align: usize) -> usize {
    debug_assert!(align.is_power_of_two());
    addr & !(align - 1)
}

impl<Platform: ShimPlatform> Task<Platform> {
    #[inline]
    fn do_mmap_trampoline(
        &self,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        allowed_range: Option<Range<usize>>,
        ended: &mut Vec<SegmentId>,
    ) -> Result<UserPtrMut<u8>, Errno> {
        self.global
            .mm
            .do_mmap(
                suggested_addr,
                len,
                prot,
                flags,
                MmapPlacement {
                    direction: litebox::platform::page_mgmt::AllocationDirection::TopDown,
                    allowed_range,
                },
                |_| Ok(0),
            )
            .release_with(|segments| ended.extend(segments))
            .map_err(Errno::from)
    }

    fn unmap_trampoline(&self, addr: UserPtrMut<u8>, len: usize, ended: &mut Vec<SegmentId>) {
        let _ = self
            .global
            .mm
            .sys_munmap(addr, len)
            .release_with(|segments| ended.extend(segments));
    }

    /// Forget unmapped coverage and drop state when the last file mapping or the whole
    /// trampoline is gone. A same-file MAP_FIXED, given as the `replacing` file and its new
    /// offset, keeps the load base for its replacement.
    // XXX: A native fork child's descriptors have new broker handles, so its MAP_FIXED over
    // inherited mappings of the same file counts as a different file and drops their state.
    pub(crate) fn clear_file_mappings_for_range(
        &self,
        unmap_start: usize,
        unmap_len: usize,
        replacing: Option<(ObjectHandle, usize)>,
    ) {
        let unmap_end = unmap_start.saturating_add(unmap_len);
        let unmapped = unmap_start..unmap_end;
        self.global.elf_patch_cache.lock().retain(|&key, state| {
            let replacing_offset =
                replacing.and_then(|(file, offset)| (file == key).then_some(offset));
            let removes_trampoline = state.trampoline_mapped
                && unmap_start <= state.trampoline_addr
                && unmap_end
                    >= state
                        .trampoline_addr
                        .saturating_add(state.trampoline_mapped_len);
            if removes_trampoline {
                // The private x86 ELF loader maps the trampoline over its earlier copy.
                if replacing_offset.is_none() || state.guest_fd.is_some() {
                    return false;
                }
            } else {
                arch::forget_unmapped_trampoline(state, &unmapped);
            }
            let removed_file_pages = state.file_mappings.overlaps(&unmapped);
            state.file_mappings.remove(unmapped.clone());
            state.executable_mappings.remove(unmapped.clone());
            if let Some(offset) = replacing_offset {
                state
                    .file_mappings
                    .insert(unmapped.clone(), file_base(unmap_start, offset));
            }
            state.patched_ranges.retain(|&(vaddr, seg_len)| {
                let seg_end = vaddr.saturating_add(seg_len);
                seg_end <= unmap_start || vaddr >= unmap_end
            });
            // XXX: Reclaim still-owned unused trampoline reservations when the last file
            // mapping disappears. Until ownership can be checked atomically with unmap,
            // these reservations can survive until exec or exit.
            !removed_file_pages || !state.file_mappings.is_empty()
        });
    }

    fn restore_page_permissions(&self, protections: &[ProtectionRange]) -> Result<(), Errno> {
        let mut first_error = None;
        for (start, len, prot) in protections {
            if let Err(error) =
                self.sys_mprotect_raw(UserPtrMut::<u8>::from_usize(*start), *len, *prot)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Prepares to patch a `len`-byte mapping of `file` at `offset`.
    ///
    /// Reads patch metadata on the first mapping of a file. If a pre-patched
    /// trampoline must lie past the mapping, reserves room for both so the
    /// mapping lands where its trampoline can be placed; map the file at
    /// [`PendingFilePatch::placement`].
    pub(crate) fn begin_file_patch(
        &self,
        file: &MappedFile<'_, Platform>,
        suggested_addr: Option<usize>,
        len: usize,
        prot: ProtFlags,
        flags: MapFlags,
        offset: usize,
    ) -> Result<PendingFilePatch, Errno> {
        let key = file.identity();
        let syscall_entry = self.global.platform.get_syscall_entry_point();
        let metadata = if (syscall_entry != 0 || !prot.contains(ProtFlags::PROT_EXEC))
            && !self.global.elf_patch_cache.lock().contains_key(&key)
        {
            let metadata = Self::read_elf_patch_metadata(file, offset);
            match metadata {
                Err(ElfPatchInit::NotAFile) => return Err(Errno::ENODEV),
                Err(ElfPatchInit::ReadFailed(error)) => return Err(error),
                metadata => Some(metadata),
            }
        } else {
            None
        };
        let trampoline_extent = if syscall_entry != 0
            && !flags.intersects(MapFlags::MAP_FIXED | MapFlags::MAP_FIXED_NOREPLACE)
        {
            metadata
                .as_ref()
                .and_then(|metadata| metadata.as_ref().ok())
                .map_or(Ok(None), |metadata| {
                    metadata.pre_patched_trampoline_extent(len)
                })
                .inspect_err(|error| {
                    litebox_util_log::warn!(
                        error:? = error, fd:? = key, offset:? = offset;
                        "failed to determine pre-patched ELF placement"
                    );
                })?
        } else {
            None
        };
        let mut pending = PendingFilePatch {
            key,
            syscall_entry,
            len,
            prot,
            offset,
            metadata,
            trampoline_extent,
            reservation: None,
            inserted: false,
        };
        if pending.trampoline_extent.is_some() {
            pending.reservation = Some(
                self.do_mmap(
                    suggested_addr,
                    pending.allocation_len(),
                    ProtFlags::PROT_NONE,
                    MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS,
                    |_| Ok(0),
                )
                .map_err(Errno::from)?,
            );
        }
        Ok(pending)
    }

    /// Releases the reservation of a patch whose file mapping failed.
    pub(crate) fn abort_file_patch(&self, pending: PendingFilePatch) {
        if let Some(reservation) = pending.reservation
            && let Err(error) = self.sys_munmap_raw(reservation, pending.allocation_len())
        {
            litebox_util_log::warn!(
                error:? = error;
                "failed to release pre-patched ELF reservation"
            );
        }
    }

    /// Patches or tracks the file mapping at `mapped`, then trims any unused
    /// reservation.
    ///
    /// On failure, releases the mapping and its reservation.
    pub(crate) fn complete_file_patch(
        &self,
        mut pending: PendingFilePatch,
        file: &MappedFile<'_, Platform>,
        mapped: UserPtrMut<u8>,
    ) -> Result<(), Errno> {
        let result = self.try_complete_file_patch(&mut pending, file, mapped);
        if result.is_err() {
            // A failed first mapping must not retain its provisional load base.
            if pending.inserted && pending.reservation.is_some() {
                self.global.elf_patch_cache.lock().remove(&pending.key);
            }
            if let Err(error) = self.sys_munmap(mapped, pending.allocation_len()) {
                litebox_util_log::warn!(
                    error:? = error;
                    "failed to release a failed file mapping"
                );
            }
        }
        result
    }

    fn try_complete_file_patch(
        &self,
        pending: &mut PendingFilePatch,
        file: &MappedFile<'_, Platform>,
        mapped: UserPtrMut<u8>,
    ) -> Result<(), Errno> {
        let key = pending.key;
        let len = pending.len;
        let is_exec = pending.prot.contains(ProtFlags::PROT_EXEC);
        let was_tracked = pending.metadata.is_none();
        if let Some(metadata) = pending.metadata.take() {
            let init = match metadata {
                Ok(metadata) => self.init_elf_patch_state(file, mapped.as_usize(), metadata),
                Err(init) => init,
            };
            pending.inserted = init == ElfPatchInit::Ready;
            // A missing load base is not fatal for a non-executable mapping:
            // a later mapping may reveal it.
            if init == ElfPatchInit::Malformed || (is_exec && init == ElfPatchInit::MissingLoadBase)
            {
                return Err(Errno::ENOMEM);
            }
        }
        {
            let mut cache = self.global.elf_patch_cache.lock();
            if let Some(state) = cache.get_mut(&key) {
                let start = mapped.as_usize();
                // TODO: Record a mapping atomically with replacing its pages. If another thread
                // has already replaced this one, this overwrites the newer file base.
                state
                    .file_mappings
                    .insert(start..start + len, file_base(start, pending.offset));
                if is_exec {
                    state.executable_mappings.insert(start..start + len);
                }
            } else if pending.syscall_entry != 0 && was_tracked {
                // The tracked entry disappeared while mapping (e.g. MAP_FIXED replaced its
                // trampoline). Don't publish code that still needs that trampoline.
                return Err(Errno::ENOMEM);
            }
        }
        // Map a pre-patched file's trampoline, or patch the PROT_EXEC
        // segment in place where the platform patches at load.
        if is_exec && pending.syscall_entry != 0 {
            let restore_protections = [(mapped.as_usize(), len, pending.prot)];
            self.maybe_patch_exec_segment(
                mapped,
                len,
                key,
                Some(file),
                pending.syscall_entry,
                &restore_protections,
            )
            .map_err(|_| Errno::ENOMEM)?;
        }
        // | <------------- Reservation -----------------> |
        // | mapped file | unused reservation | trampoline |
        // Clean up any excessive reservation beyond the mapped length.
        if let Some(extent) = &pending.trampoline_extent {
            let tail_start = len.max(extent.start);
            if tail_start > len {
                self.sys_munmap_raw(
                    UserPtrMut::from_usize(mapped.as_usize() + len),
                    tail_start - len,
                )?;
            }
            // If another mapping installed the state, its trampoline is elsewhere.
            if !pending.inserted {
                self.sys_munmap_raw(
                    UserPtrMut::from_usize(mapped.as_usize() + tail_start),
                    extent.end - tail_start,
                )?;
            }
        }
        Ok(())
    }

    /// Check all tracked file mappings for unpatched regions that overlap the
    /// mprotect range. If found, run the runtime rewriter before the region
    /// becomes executable.
    pub(crate) fn maybe_patch_on_mprotect_exec(
        &self,
        addr: UserPtrMut<u8>,
        len: usize,
        syscall_entry: usize,
    ) -> Result<(), Errno> {
        if len == 0 {
            return Ok(());
        }
        let mprotect_start = addr.as_usize();
        let mprotect_end = mprotect_start.saturating_add(len);

        // Find unpatched file mappings that overlap this mprotect range, and
        // record each underlying mapping's protection for restoration. A
        // segment is patched as a whole, so instructions spanning mappings are
        // not split; if part of it is unmapped, making it writable fails and
        // the mprotect is rejected, as it would be anyway.
        let to_patch: alloc::vec::Vec<PatchRange> = {
            let mut cache = self.global.elf_patch_cache.lock();
            let mut result = alloc::vec::Vec::new();
            for (fd, state) in cache.iter_mut() {
                // Merge adjacent mappings of different file offsets, so that branches between
                // them are seen when they are patched.
                let gaining_exec: RangeSet<usize> = state
                    .file_mappings
                    .overlapping(mprotect_start..mprotect_end)
                    .map(|(r, _)| r.start.max(mprotect_start)..r.end.min(mprotect_end))
                    .collect();
                state
                    .executable_mappings
                    .extend(gaining_exec.iter().cloned());
                if state.pre_patched && !arch::PATCH_PRE_PATCHED_ON_MPROTECT_EXEC {
                    continue;
                }
                for segment in gaining_exec {
                    let (patch_start, patch_end) = (segment.start, segment.end);
                    // A shared-object mapping that replaced this segment must not be patched:
                    // that would change the file for every process.
                    // TODO: Patch a private copy of the pages, or trap the code's syscalls,
                    // instead of letting them bypass the shim.
                    if self
                        .global
                        .mm
                        .overlaps_shared_object(patch_start..patch_end)
                    {
                        litebox_util_log::warn!(
                            start:? = patch_start, end:? = patch_end;
                            "not patching syscalls in a host-shared executable mapping"
                        );
                        continue;
                    }
                    let restore_protections: alloc::vec::Vec<ProtectionRange> = self
                        .global
                        .mm
                        .overlapping(patch_start..patch_end)
                        .into_iter()
                        .map(|(mapping, flags)| {
                            let start = patch_start.max(mapping.start);
                            let end = patch_end.min(mapping.end);
                            (
                                start,
                                end - start,
                                prot_flags_from_permissions(flags.into()),
                            )
                        })
                        .collect();
                    // Nothing of a fully unmapped segment is left to patch, and
                    // the mprotect itself will fail.
                    if restore_protections.is_empty() {
                        continue;
                    }
                    result.push((
                        *fd,
                        patch_start,
                        patch_end - patch_start,
                        restore_protections,
                    ));
                }
            }
            result
        };

        // A single mprotect range should only overlap mappings from one fd
        // (a given vaddr range is backed by at most one file at a time).
        if to_patch.len() > 1 {
            let fds: BTreeSet<_> = to_patch.iter().map(|(fd, _, _, _)| *fd).collect();
            if fds.len() > 1 {
                litebox_util_log::warn!(
                    addr:? = mprotect_start, len:? = len, count:? = fds.len();
                    "mprotect +EXEC range overlaps file mappings from multiple fds"
                );
            }
        }

        for (fd, patch_start, patch_len, restore_protections) in to_patch {
            let mapped_addr = UserPtrMut::<u8>::from_usize(patch_start);
            self.maybe_patch_exec_segment(
                mapped_addr,
                patch_len,
                fd,
                None,
                syscall_entry,
                &restore_protections,
            )?;
        }
        Ok(())
    }

    /// Read address-independent ELF patch metadata for a file on its first mmap.
    ///
    /// Derives patch state and the architecture-specific trampoline fallback.
    ///
    /// The `file_offset` parameter identifies the segment being mapped so its
    /// virtual address can later establish the ET_DYN load base.
    ///
    /// Requires the supported architectures' common 64-bit ELF layout.
    fn read_elf_patch_metadata(
        file: &MappedFile<'_, Platform>,
        file_offset: usize,
    ) -> Result<ElfPatchMetadata, ElfPatchInit> {
        // Read the ELF header (64 bytes for Elf64).
        let mut ehdr_buf = [0u8; core::mem::size_of::<FileHeader64<LittleEndian>>()];
        match file.read(&mut ehdr_buf, 0) {
            Ok(n) if n == ehdr_buf.len() => {}
            Err(Errno::ENODEV) => return Err(ElfPatchInit::NotAFile),
            Err(error @ Errno::EBADF) => return Err(ElfPatchInit::ReadFailed(error)),
            _ => return Err(ElfPatchInit::Untracked), // Not readable or short read, skip
        }

        // Parse as typed ELF64 header.
        let Ok((ehdr, _)) = object::from_bytes::<FileHeader64<LittleEndian>>(&ehdr_buf) else {
            return Err(ElfPatchInit::Untracked);
        };

        // Verify ELF magic
        if &ehdr.e_ident.magic != b"\x7fELF" {
            return Err(ElfPatchInit::Untracked);
        }

        let e_type = ehdr.e_type.get(ENDIAN);
        let e_phoff: usize = ehdr.e_phoff.get(ENDIAN).trunc();
        let e_phentsize = ehdr.e_phentsize.get(ENDIAN) as usize;
        let e_phnum = ehdr.e_phnum.get(ENDIAN) as usize;

        // Validate e_phentsize: must be at least sizeof(Elf64_Phdr).
        if e_phentsize < core::mem::size_of::<ProgramHeader64<LittleEndian>>() {
            return Err(ElfPatchInit::Untracked);
        }

        // Read program headers.
        let Some(phdrs_size) = e_phentsize.checked_mul(e_phnum) else {
            return Err(ElfPatchInit::Untracked);
        };
        if phdrs_size == 0 || phdrs_size > 0x10000 {
            return Err(ElfPatchInit::Untracked); // Sanity check
        }
        let mut phdrs_buf = alloc::vec![0u8; phdrs_size];
        match file.read(&mut phdrs_buf, e_phoff) {
            Ok(n) if n == phdrs_buf.len() => {}
            Err(error @ Errno::EBADF) => return Err(ElfPatchInit::ReadFailed(error)),
            _ => return Err(ElfPatchInit::Untracked),
        }

        // Compute the complete load span and identify the mapped segment.
        let mut max_load_end: u64 = 0;
        let mut min_load_start: u64 = u64::MAX;
        let mut mapping_vaddr = None;
        for i in 0..e_phnum {
            let ph_bytes = &phdrs_buf[i * e_phentsize..][..e_phentsize];
            let Ok((ph, _)) = object::from_bytes::<ProgramHeader64<LittleEndian>>(ph_bytes) else {
                continue;
            };
            if ph.p_type.get(ENDIAN) != PT_LOAD {
                continue;
            }
            let p_offset: usize = ph.p_offset.get(ENDIAN).trunc();
            let p_vaddr = ph.p_vaddr.get(ENDIAN);
            let p_memsz = ph.p_memsz.get(ENDIAN);
            let Some(end) = p_vaddr.checked_add(p_memsz) else {
                litebox_util_log::warn!(
                    p_vaddr:? = p_vaddr, p_memsz:? = p_memsz;
                    "PT_LOAD p_vaddr + p_memsz overflow"
                );
                return Err(ElfPatchInit::Malformed);
            };
            if end > max_load_end {
                max_load_end = end;
            }
            min_load_start = min_load_start.min(align_down(p_vaddr.trunc(), PAGE_SIZE) as u64);
            // Match segment by page-aligned file offset to derive the ET_DYN load base.
            if e_type == ET_DYN
                && mapping_vaddr.is_none()
                && align_down(p_offset, PAGE_SIZE) == align_down(file_offset, PAGE_SIZE)
            {
                mapping_vaddr = Some(align_down(p_vaddr.trunc(), PAGE_SIZE));
            }
        }

        if max_load_end == 0 {
            return Err(ElfPatchInit::Untracked); // No PT_LOAD segments
        }

        let file_size = file.status().map_err(ElfPatchInit::ReadFailed)?.size;
        let trampoline_layout = read_trampoline_layout(file, file_size)?;

        let (arch, trampoline_capacity) = if trampoline_layout.is_some() {
            // Pre-patched files carry their own trampoline.
            (arch::ArchPatchState::default(), 0)
        } else if Platform::patches_syscalls_at_load() {
            Self::plan_runtime_trampoline(file, ehdr, file_size)?
        } else {
            (arch::ArchPatchState::default(), 0)
        };
        let min_load_start: usize = min_load_start.trunc();
        let max_load_end: usize = max_load_end.trunc();
        let Some(load_end) = max_load_end.checked_next_multiple_of(PAGE_SIZE) else {
            return Err(ElfPatchInit::Malformed);
        };
        Ok(ElfPatchMetadata {
            e_type,
            mapping_vaddr,
            load_span: min_load_start..load_end,
            trampoline_layout,
            arch,
            trampoline_capacity,
        })
    }

    /// Relocate parsed ELF metadata and cache patch state after mapping succeeds.
    fn init_elf_patch_state(
        &self,
        file: &MappedFile<'_, Platform>,
        mapped_addr: usize,
        metadata: ElfPatchMetadata,
    ) -> ElfPatchInit {
        let fd = file.identity();
        let mut cache = self.global.elf_patch_cache.lock();
        if cache.contains_key(&fd) {
            return ElfPatchInit::AlreadyTracked;
        }
        let ElfPatchMetadata {
            e_type,
            mapping_vaddr,
            load_span,
            trampoline_layout,
            arch,
            trampoline_capacity,
        } = metadata;
        let relocation_offset = mapping_vaddr.map(|vaddr| mapped_addr.wrapping_sub(vaddr));
        // Compute the trampoline virtual address.
        // - Pre-patched: use the exact address from the trampoline header (the
        //   code already contains JMPs there, so we MUST map at this address).
        // - Unpatched: allocate lazily inside the whole image's branch-reach range.
        //   Fallback to traps if the trampoline cannot be allocated.
        // For ET_DYN, virtual addresses are relative to the load base.
        let (pre_patched, trampoline_file_offset, trampoline_file_size, trampoline_addr) =
            match trampoline_layout {
                // Zero-sized trampoline
                Some(layout) if layout.size == 0 => (true, layout.file_offset, 0, 0),
                // The platform reflects unpatched syscalls, so no trampoline is needed.
                None if !Platform::patches_syscalls_at_load() => (true, 0, 0, 0),
                Some(layout) => {
                    let base = if e_type == ET_DYN {
                        let Some(base) = relocation_offset else {
                            litebox_util_log::debug!(
                                mapped_addr:? = mapped_addr;
                                "pre-patched ET_DYN load base is unknown for this mapping"
                            );
                            return ElfPatchInit::MissingLoadBase;
                        };
                        base
                    } else {
                        0
                    };
                    let addr = base.wrapping_add(layout.vaddr);
                    if layout.vaddr >= Platform::TASK_ADDR_MAX
                        || layout
                            .size
                            .checked_next_multiple_of(PAGE_SIZE)
                            .and_then(|len| addr.checked_add(len))
                            .is_none_or(|end| end > Platform::TASK_ADDR_MAX)
                    {
                        litebox_util_log::debug!(
                            base:? = base, layout:? = layout;
                            "pre-patched trampoline range is invalid"
                        );
                        return ElfPatchInit::Malformed;
                    }
                    (true, layout.file_offset, layout.size, addr)
                }
                None => (false, 0, 0, 0),
            };

        // Never synthesize an ET_DYN span from an unknown base: it could cover
        // unrelated mappings.
        let load_span = if e_type == ET_DYN {
            relocation_offset.map(|relocation_offset| {
                let start = relocation_offset.wrapping_add(load_span.start);
                let end = relocation_offset.wrapping_add(load_span.end);
                start..end
            })
        } else {
            Some(load_span)
        };

        cache.insert(
            fd,
            ElfPatchState {
                pre_patched,
                trampoline_file_offset,
                trampoline_file_size,
                guest_fd: match file {
                    MappedFile::Guest(_, number, _) => Some(*number),
                    MappedFile::Private(_) => None,
                },
                trampoline_addr,
                load_span,
                trampoline_cursor: 0,
                trampoline_mapped: false,
                trampoline_mapped_len: 0,
                runtime_patches_committed: false,
                arch,
                trampoline_capacity,
                file_mappings: RangeMap::new(),
                executable_mappings: RangeSet::new(),
                patched_ranges: BTreeSet::new(),
            },
        );
        ElfPatchInit::Ready
    }

    /// Allows `MAP_FIXED` inside the computed load span. Outside it, rejects
    /// overlap with accessible mappings. This does not prove current ownership.
    fn trampoline_range_is_safe_to_map(
        &self,
        state: &ElfPatchState,
        start: usize,
        len: usize,
    ) -> bool {
        let range = start..start.saturating_add(len);
        if state
            .load_span
            .as_ref()
            .is_some_and(|span| range.start >= span.start && range.end <= span.end)
        {
            return true;
        }
        for (victim_range, flags) in self.global.mm.overlapping(range.clone()) {
            if flags.intersects(VmFlags::VM_ACCESS_FLAGS) {
                litebox_util_log::error!(
                    tramp_start:? = range.start, tramp_end:? = range.end,
                    victim_start:? = victim_range.start, victim_end:? = victim_range.end,
                    victim_flags:? = flags;
                    "refusing to map a trampoline over another mapping's live pages"
                );
                return false;
            }
        }
        true
    }

    /// Apply the trap fallback to a mapped code segment: replace every patch
    /// site with the rewriter's trap, then restore the caller-selected permissions.
    ///
    /// If `already_rw` is true, the segment is assumed to already be writable
    /// and the initial mprotect RW is skipped.
    ///
    /// Returns an error, leaving the segment untouched, if it cannot be made
    /// writable (e.g. part of it is unmapped), or if the caller-selected
    /// permissions cannot be restored.
    /// Panics on other infrastructure failures (read/write/disassembly).
    fn apply_trap_fallback(
        &self,
        rewriter: &arch::CodeRewriter,
        mapped_addr: UserPtrMut<u8>,
        len: usize,
        already_rw: bool,
        restore_protections: &[ProtectionRange],
    ) -> Result<(), Errno> {
        if !already_rw {
            self.sys_mprotect_raw(
                mapped_addr,
                len,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
            )?;
        }

        // Read, patch using the rewriter (proper disassembly), write back.
        let Some(code_owned) = mapped_addr.to_owned_slice::<Platform>(len) else {
            panic!("fatal: failed to read code segment for trap fallback");
        };
        let mut code_buf = code_owned.into_vec();
        let code_vaddr = mapped_addr.as_usize() as u64;
        let count = rewriter
            .trap_all(&mut code_buf, code_vaddr)
            .unwrap_or_else(|e| {
                panic!("fatal: failed to disassemble code segment for trap fallback: {e:?}");
            });
        if count > 0 {
            litebox_util_log::warn!(
                count:? = count, addr:? = mapped_addr.as_usize(), len:? = len;
                "applied trap fallback to syscall patch sites"
            );
        }
        assert!(
            mapped_addr
                .copy_from_slice::<Platform>(0, &code_buf)
                .is_some(),
            "fatal: failed to write trap bytes back to code segment"
        );

        // Restore the caller-selected permissions.
        self.restore_page_permissions(restore_protections)
    }

    /// Maps a pre-patched binary's trampoline from the file at its required
    /// address, writes the syscall entry point into its callback slot if it has
    /// one, finalizes it, and protects it RX.
    ///
    /// If the platform pre-placed code at the trampoline's pages, maps those
    /// without writing them instead, provided that they hold the trampoline as
    /// it would be written.
    ///
    /// Does nothing if the trampoline is already mapped or empty. On failure,
    /// the partially set-up trampoline is unmapped and `ENOMEM` is returned.
    fn map_pre_patched_trampoline(
        &self,
        state: &mut ElfPatchState,
        syscall_entry: usize,
        mut tramp_data: Vec<u8>,
        ended: &mut Vec<SegmentId>,
    ) -> Result<(), Errno> {
        if state.trampoline_mapped || state.trampoline_file_size == 0 {
            return Ok(());
        }
        let tramp_addr = state.trampoline_addr;
        let tramp_len = state.trampoline_file_size.next_multiple_of(PAGE_SIZE);

        // MAP_FIXED_NOREPLACE would reject the legitimate PROT_NONE or
        // object-span reservation, so validate ownership before MAP_FIXED.
        if !self.trampoline_range_is_safe_to_map(state, tramp_addr, tramp_len) {
            return Err(Errno::ENOMEM);
        }
        if let Some(mirror) = self
            .global
            .platform
            .preplaced_code(tramp_addr..tramp_addr + tramp_len)
        {
            return self.map_preplaced_trampoline(state, syscall_entry, tramp_data, mirror, ended);
        }
        let alloc_result = self.do_mmap_trampoline(
            Some(tramp_addr),
            tramp_len,
            ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
            MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
            None,
            ended,
        );
        let Ok(alloc_ptr) = alloc_result else {
            return Err(Errno::ENOMEM);
        };
        let actual_addr = alloc_ptr.as_usize();
        if actual_addr != tramp_addr {
            self.unmap_trampoline(UserPtrMut::from_usize(actual_addr), tramp_len, ended);
            return Err(Errno::ENOMEM);
        }
        let tramp_ptr = UserPtrMut::<u8>::from_usize(tramp_addr);

        if self
            .stage_pre_patched_trampoline(syscall_entry, &mut tramp_data)
            .is_err()
        {
            self.unmap_trampoline(tramp_ptr, tramp_len, ended);
            return Err(Errno::ENOMEM);
        }

        // Write to the mapped region.
        if tramp_ptr
            .copy_from_slice::<Platform>(0, &tramp_data)
            .is_none()
        {
            self.unmap_trampoline(tramp_ptr, tramp_len, ended);
            return Err(Errno::ENOMEM);
        }

        // Protect as RX immediately.
        if self
            .sys_mprotect_raw(
                tramp_ptr,
                tramp_len,
                ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
            )
            .is_err()
        {
            self.unmap_trampoline(tramp_ptr, tramp_len, ended);
            return Err(Errno::ENOMEM);
        }

        state.trampoline_mapped = true;
        state.trampoline_mapped_len = tramp_len;
        Ok(())
    }

    /// Writes the syscall entry point into the staged trampoline's callback
    /// slot, if it has one, and finalizes it, so that an unfinalized
    /// trampoline is never published.
    fn stage_pre_patched_trampoline(
        &self,
        syscall_entry: usize,
        tramp_data: &mut [u8],
    ) -> Result<(), Errno> {
        // Write syscall entry point to the callback slot in the first 8 bytes.
        if arch::PRE_PATCHED_CALLBACK_SLOT && tramp_data.len() >= 8 {
            tramp_data[..8].copy_from_slice(&syscall_entry.to_le_bytes());
        }
        arch::finalize_trampoline(self.global.platform, tramp_data).map_err(|e| {
            litebox_util_log::error!(err:% = e; "refusing to map a trampoline that could not be finalized");
            Errno::ENOMEM
        })
    }

    /// Maps a pre-patched binary's trampoline that the platform pre-placed at
    /// its required address, whose readable copy is `mirror`, without writing
    /// it, and protects it RX.
    ///
    /// Fails with `ENOMEM` unless the pre-placed code is the trampoline as
    /// [`Self::map_pre_patched_trampoline`] would write it, or if anything,
    /// such as a reservation, is mapped there, since replacing a mapping zeroes
    /// its pages.
    fn map_preplaced_trampoline(
        &self,
        state: &mut ElfPatchState,
        syscall_entry: usize,
        mut tramp_data: Vec<u8>,
        mirror: &[u8],
        ended: &mut Vec<SegmentId>,
    ) -> Result<(), Errno> {
        let tramp_addr = state.trampoline_addr;
        let tramp_len = state.trampoline_file_size.next_multiple_of(PAGE_SIZE);
        self.stage_pre_patched_trampoline(syscall_entry, &mut tramp_data)?;
        // Bytes past the trampoline are the platform's and are not compared.
        if mirror.get(..tramp_data.len()) != Some(tramp_data.as_slice()) {
            litebox_util_log::error!("pre-placed code differs from the file's trampoline");
            return Err(Errno::ENOMEM);
        }
        let Ok(tramp_ptr) = self.do_mmap_trampoline(
            Some(tramp_addr),
            tramp_len,
            ProtFlags::PROT_NONE,
            MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
            None,
            ended,
        ) else {
            return Err(Errno::ENOMEM);
        };
        if tramp_ptr.as_usize() != tramp_addr {
            self.unmap_trampoline(tramp_ptr, tramp_len, ended);
            return Err(Errno::ENOMEM);
        }
        if self
            .sys_mprotect_raw(
                tramp_ptr,
                tramp_len,
                ProtFlags::PROT_READ | ProtFlags::PROT_EXEC,
            )
            .is_err()
        {
            self.unmap_trampoline(tramp_ptr, tramp_len, ended);
            return Err(Errno::ENOMEM);
        }
        state.trampoline_mapped = true;
        state.trampoline_mapped_len = tramp_len;
        Ok(())
    }

    /// Patch an executable segment in-place after it has been mapped.
    ///
    /// For pre-patched binaries: maps the trampoline from the file and writes
    /// the syscall entry point into its callback slot, if it has one.
    /// For unpatched binaries: rewrites syscall instructions in the selected
    /// code ranges and places the generated stubs in the trampoline region.
    ///
    /// Returns an error when the file's trampoline is unusable (partly unmapped
    /// on AArch64, or absent for an unpatched RISC-V file), a pre-patched
    /// binary's trampoline cannot be set up, the segment or trampoline cannot be
    /// made writable (e.g. part of it is unmapped), or the caller-selected code
    /// permissions cannot be restored.
    fn maybe_patch_exec_segment(
        &self,
        mapped_addr: UserPtrMut<u8>,
        len: usize,
        fd: ObjectHandle,
        file: Option<&MappedFile<'_, Platform>>,
        syscall_entry: usize,
        restore_protections: &[ProtectionRange],
    ) -> Result<(), Errno> {
        let (trampoline, guest_fd) = {
            let cache = self.global.elf_patch_cache.lock();
            let Some(state) = cache.get(&fd) else {
                return Ok(());
            };
            let trampoline =
                (state.pre_patched && !state.trampoline_mapped && state.trampoline_file_size != 0)
                    .then_some((state.trampoline_file_offset, state.trampoline_file_size));
            (trampoline, state.guest_fd)
        };
        let staged = if let Some((offset, size)) = trampoline {
            let guest;
            let file = if let Some(file) = file {
                file
            } else {
                // XXX: This read resolves the descriptor number, so it fails once the fd is
                // closed (or from a fork child's table). Read the trampoline by broker handle
                // so that `mmap -> close -> mprotect(PROT_EXEC)` works for pre-patched files.
                guest = MappedFile::Guest(self, guest_fd.ok_or(Errno::ENOMEM)?, fd);
                &guest
            };
            let mut data = alloc::vec![0; size];
            read_file_exact_at(file, &mut data, offset.trunc()).map_err(|_| Errno::ENOMEM)?;
            Some(data)
        } else {
            None
        };
        let mut cache = self.global.elf_patch_cache.lock();
        let Some(state) = cache.get_mut(&fd) else {
            return Ok(()); // No patch state — not an ELF we're tracking
        };
        if state.arch.trampoline_invalidated() {
            return Err(Errno::ENOMEM);
        }

        // A concurrent MAP_FIXED can replace the reservation. Account for any evicted SysV
        // attachments after releasing the patch lock, not while calling the broker under it.
        let mut ended = Vec::new();
        let result = if state.pre_patched {
            if state.trampoline_mapped || state.trampoline_file_size == 0 {
                return Ok(());
            }
            if trampoline != Some((state.trampoline_file_offset, state.trampoline_file_size)) {
                return Err(Errno::ENOMEM);
            }
            self.map_pre_patched_trampoline(
                state,
                syscall_entry,
                staged.ok_or(Errno::ENOMEM)?,
                &mut ended,
            )
        } else {
            self.patch_with_runtime_trampoline(
                state,
                mapped_addr,
                len,
                syscall_entry,
                restore_protections,
                &mut ended,
            )
        };
        drop(cache);
        self.release_ended_segments(ended);
        result
    }

    /// Rewrites an unpatched executable segment, placing the generated stubs
    /// in the file's runtime trampoline. Falls back to traps if no reachable
    /// trampoline is available or the stubs cannot be installed.
    ///
    /// Returns an error, without rewriting anything, if the segment or the
    /// trampoline cannot be made writable (e.g. part of it is unmapped), or if
    /// the caller-selected code permissions cannot be restored.
    fn patch_with_runtime_trampoline(
        &self,
        state: &mut ElfPatchState,
        mapped_addr: UserPtrMut<u8>,
        len: usize,
        syscall_entry: usize,
        restore_protections: &[ProtectionRange],
        ended: &mut Vec<SegmentId>,
    ) -> Result<(), Errno> {
        let rewriter = Self::code_rewriter(state, mapped_addr, len);
        if rewriter.has_no_code() {
            // An executable load can also contain pages of pure ELF metadata.
            return Ok(());
        }
        let code = mapped_addr.as_usize()..mapped_addr.as_usize().saturating_add(len);
        if !self.ensure_runtime_trampoline(state, code, syscall_entry, ended) {
            return self.apply_trap_fallback(
                &rewriter,
                mapped_addr,
                len,
                false,
                restore_protections,
            );
        }

        // Performance guard: skip if this exact range was already patched.
        let mapping_key = (mapped_addr.as_usize(), len);
        if state.patched_ranges.contains(&mapping_key) {
            return Ok(());
        }

        // Make the trampoline and the code RW for writing. LiteBox applies
        // `mprotect` all-or-nothing, so if the guest unmapped any of their
        // pages this fails without changing them, and the request is rejected.
        self.protect_trampoline(state, ProtFlags::PROT_READ | ProtFlags::PROT_WRITE)?;
        if let Err(error) = self.sys_mprotect_raw(
            mapped_addr,
            len,
            ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
        ) {
            let _ = self.protect_trampoline(state, ProtFlags::PROT_READ | ProtFlags::PROT_EXEC);
            return Err(error);
        }
        state.patched_ranges.insert(mapping_key);

        let restored = match self.rewrite_into_trampoline(
            state,
            &rewriter,
            mapped_addr,
            len,
            syscall_entry,
            restore_protections,
        ) {
            RewriteOutcome::Done => self.restore_page_permissions(restore_protections),
            RewriteOutcome::TrapFallback => {
                self.apply_trap_fallback(&rewriter, mapped_addr, len, true, restore_protections)
            }
        };
        let _ = self.protect_trampoline(state, ProtFlags::PROT_READ | ProtFlags::PROT_EXEC);
        restored
    }

    /// Ensures `state` has a mapped runtime trampoline within branch reach of
    /// `code` and of the whole ELF image, allocating one on first use.
    ///
    /// Returns `false`, after logging why, if the trap fallback must be used.
    fn ensure_runtime_trampoline(
        &self,
        state: &mut ElfPatchState,
        mut code: Range<usize>,
        syscall_entry: usize,
        ended: &mut Vec<SegmentId>,
    ) -> bool {
        if let Some(load_span) = &state.load_span {
            code.start = code.start.min(load_span.start);
            code.end = code.end.max(load_span.end);
        }
        let Some(allowed) = trampoline_allocation_range(code) else {
            litebox_util_log::warn!("ELF and code mapping span exceeds trampoline branch reach");
            return false;
        };
        if state.trampoline_mapped {
            let in_reach = state.trampoline_addr >= allowed.start
                && state
                    .trampoline_addr
                    .saturating_add(state.trampoline_mapped_len)
                    <= allowed.end;
            if !in_reach {
                litebox_util_log::warn!(
                    "ELF trampoline is outside branch reach; using trap fallback"
                );
            }
            return in_reach;
        }
        if state.trampoline_capacity == 0 {
            litebox_util_log::warn!("ELF trampoline capacity unavailable; using trap fallback");
            return false;
        }
        // Prefer the region the loader keeps free past the image, so that the
        // trampoline does not cap brk; otherwise search top-down within reach.
        let hint = state
            .load_span
            .as_ref()
            .and_then(|span| litebox_common_linux::loader::runtime_trampoline_reservation(span.end))
            .filter(|reservation| state.trampoline_capacity <= reservation.len())
            .map(|reservation| reservation.start);
        let trampoline = match self.do_mmap_trampoline(
            hint,
            state.trampoline_capacity,
            ProtFlags::PROT_READ_WRITE,
            MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE,
            Some(allowed),
            ended,
        ) {
            Ok(pointer) => pointer,
            Err(error) => {
                litebox_util_log::warn!(error:? = error; "failed to allocate reachable trampoline");
                return false;
            }
        };
        state.trampoline_addr = trampoline.as_usize();

        if litebox_trampoline::TRAMPOLINE_ENTRY_POINT_BYTES != 0 {
            if trampoline
                .copy_from_slice::<Platform>(0, &syscall_entry.to_le_bytes())
                .is_none()
            {
                litebox_util_log::warn!("failed to write syscall entry point to trampoline");
                self.unmap_trampoline(trampoline, state.trampoline_capacity, ended);
                return false;
            }
            state.trampoline_cursor = litebox_trampoline::TRAMPOLINE_ENTRY_POINT_BYTES;
        } else {
            state.trampoline_cursor = 0;
        }
        state.trampoline_mapped = true;
        state.trampoline_mapped_len = state.trampoline_capacity;
        true
    }

    /// Rewrites the writable code segment at `mapped_addr`, appending the
    /// generated stubs to the writable trampoline.
    ///
    /// Stubs are written before the code, so rewritten jumps never target an
    /// uninitialized trampoline. Leaves protections to the caller.
    fn rewrite_into_trampoline(
        &self,
        state: &mut ElfPatchState,
        rewriter: &arch::CodeRewriter,
        mapped_addr: UserPtrMut<u8>,
        len: usize,
        syscall_entry: usize,
        restore_protections: &[ProtectionRange],
    ) -> RewriteOutcome {
        let Some(code_owned) = mapped_addr.to_owned_slice::<Platform>(len) else {
            self.abort_rewrite(
                state,
                restore_protections,
                "failed to read code segment for patching",
            );
        };
        let mut code_buf = code_owned.into_vec();
        let original_code = code_buf.clone();

        let Some(aligned_cursor) = state
            .trampoline_cursor
            .checked_next_multiple_of(litebox_trampoline::TRAMPOLINE_CURSOR_ALIGN)
        else {
            return RewriteOutcome::TrapFallback;
        };
        state.trampoline_cursor = aligned_cursor;
        let trampoline_write_vaddr = (state.trampoline_addr + state.trampoline_cursor) as u64;
        let syscall_entry_addr = if litebox_trampoline::TRAMPOLINE_ENTRY_POINT_BYTES != 0 {
            state.trampoline_addr as u64
        } else {
            syscall_entry as u64
        };

        let (mut stubs, skipped_addrs) = match rewriter.patch(
            &mut code_buf,
            mapped_addr.as_usize() as u64,
            trampoline_write_vaddr,
            syscall_entry_addr,
        ) {
            Ok(patched) => patched,
            Err(e) => {
                litebox_util_log::warn!(err:? = e; "patch_code_segment failed");
                return RewriteOutcome::TrapFallback;
            }
        };
        if !skipped_addrs.is_empty() {
            litebox_util_log::warn!(
                count:? = skipped_addrs.len(), addrs:? = skipped_addrs;
                "syscall instruction(s) could not be patched"
            );
        }

        if stubs.is_empty() {
            // No trampoline stubs were generated, but the rewriter may have
            // replaced unpatchable syscalls with trap instructions.
            if code_buf != original_code
                && mapped_addr
                    .copy_from_slice::<Platform>(0, &code_buf)
                    .is_none()
            {
                let _ = mapped_addr.copy_from_slice::<Platform>(0, &original_code);
                self.abort_rewrite(
                    state,
                    restore_protections,
                    "failed to write trap bytes back to code segment",
                );
            }
            return RewriteOutcome::Done;
        }

        // Replace recognized sites with traps before discarding stubs that
        // could not be finalized.
        if let Err(e) = arch::finalize_trampoline(self.global.platform, &mut stubs) {
            litebox_util_log::error!(err:% = e; "refusing to install runtime stubs that could not be finalized");
            return RewriteOutcome::TrapFallback;
        }
        let Some(new_cursor) = state.trampoline_cursor.checked_add(stubs.len()) else {
            litebox_util_log::warn!("trampoline cursor overflow");
            return RewriteOutcome::TrapFallback;
        };
        if new_cursor > state.trampoline_mapped_len {
            litebox_util_log::warn!("ELF trampoline capacity exhausted; using trap fallback");
            return RewriteOutcome::TrapFallback;
        }

        let stub_ptr =
            UserPtrMut::<u8>::from_usize(state.trampoline_addr + state.trampoline_cursor);
        if stub_ptr.copy_from_slice::<Platform>(0, &stubs).is_none() {
            self.abort_rewrite(
                state,
                restore_protections,
                "failed to write trampoline stubs",
            );
        }
        if mapped_addr
            .copy_from_slice::<Platform>(0, &code_buf)
            .is_none()
        {
            let _ = mapped_addr.copy_from_slice::<Platform>(0, &original_code);
            self.abort_rewrite(
                state,
                restore_protections,
                "failed to write patched code back to code segment",
            );
        }
        state.trampoline_cursor = new_cursor;
        state.runtime_patches_committed = true;
        RewriteOutcome::Done
    }

    /// Applies `prot` to the mapped trampoline, if any.
    fn protect_trampoline(&self, state: &ElfPatchState, prot: ProtFlags) -> Result<(), Errno> {
        if state.trampoline_mapped_len == 0 {
            return Ok(());
        }
        self.sys_mprotect_raw(
            UserPtrMut::<u8>::from_usize(state.trampoline_addr),
            state.trampoline_mapped_len,
            prot,
        )
    }

    /// Best-effort restores code and trampoline protections, then panics:
    /// a partially written rewrite cannot be recovered.
    fn abort_rewrite(
        &self,
        state: &ElfPatchState,
        restore_protections: &[ProtectionRange],
        reason: &str,
    ) -> ! {
        let _ = self.restore_page_permissions(restore_protections);
        let _ = self.protect_trampoline(state, ProtFlags::PROT_READ | ProtFlags::PROT_EXEC);
        panic!("fatal: {reason}");
    }

    /// Whether the process still needs patch state that a copy-based fork child would not
    /// inherit.
    pub(crate) fn elf_patch_state_holds_off_fork(&self) -> bool {
        let holds = |state: &ElfPatchState| {
            // Only code mappings can need patch state in the child. Code that skips
            // runtime rewriting needs it only if its embedded trampoline is not usable.
            // XXX: Send patch state with a copy-based fork's startup so that runtime code
            // doesn't keep it blocked.
            // XXX: A copy-based child that later makes an inherited non-executable mapping
            // executable runs it unpatched; tracking such mappings here would refuse ordinary
            // forks.
            !state.executable_mappings.is_empty()
                && (!state.pre_patched
                    || (state.trampoline_file_size != 0
                        && (!state.trampoline_mapped || state.arch.trampoline_invalidated())))
        };
        self.global.elf_patch_cache.lock().values().any(holds)
    }

    /// Finishes a private loader open, whose mappings do not need deferred patching.
    pub(crate) fn finish_loader_patch(&self, fd: ObjectHandle) {
        let state = self.global.elf_patch_cache.lock().remove(&fd);
        if let Some(state) = state
            && state.trampoline_mapped
            && !state.pre_patched
            && !state.runtime_patches_committed
        {
            let tramp_len = state.trampoline_mapped_len;
            if tramp_len > 0
                && let Err(error) =
                    self.sys_munmap_raw(UserPtrMut::from_usize(state.trampoline_addr), tramp_len)
            {
                litebox_util_log::warn!(error:? = error, addr:? = state.trampoline_addr, len:? = tramp_len; "failed to unmap ELF trampoline");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ElfPatchState, ObjectHandle, PAGE_SIZE, Task};
    use alloc::collections::BTreeSet;
    use alloc::vec::Vec;
    use litebox::mm::page::{NonZeroAddress, NonZeroPageSize};
    use litebox::platform::page_mgmt::MemoryRegionPermissions;
    use litebox_broker_protocol::fs::FileMode as Mode;
    use litebox_common_linux::{MapFlags, OFlags, ProtFlags, errno::Errno};
    use rangemap::{RangeMap, RangeSet};

    use crate::UserPtrMut;
    use crate::syscalls::tests::{TestPlatform as Platform, create_file, init_platform};

    fn elf_patch_key(task: &Task<Platform>, fd: i32) -> ObjectHandle {
        let mut key = None;
        task.read_broker_fd(
            super::GuestFd::try_from(fd).unwrap(),
            &mut [0u8][..],
            Some(0),
            super::FdIoMode::Map(super::MappingTarget::Current),
            Some(&mut key),
        )
        .unwrap();
        key.expect("the broker should identify the file").object
    }

    fn runtime_patch_state(
        file_mappings: RangeMap<usize, usize>,
        trampoline_addr: usize,
        trampoline_mapped: bool,
    ) -> ElfPatchState {
        ElfPatchState {
            pre_patched: false,
            trampoline_file_offset: 0,
            trampoline_file_size: 0,
            guest_fd: None,
            trampoline_addr,
            load_span: None,
            trampoline_cursor: 0,
            trampoline_mapped,
            trampoline_mapped_len: 0,
            runtime_patches_committed: false,
            arch: super::arch::ArchPatchState::default(),
            trampoline_capacity: 64 * PAGE_SIZE,
            file_mappings,
            executable_mappings: RangeSet::new(),
            patched_ranges: BTreeSet::new(),
        }
    }

    fn mapping_permissions(
        task: &Task<Platform>,
        address: UserPtrMut<u8>,
    ) -> MemoryRegionPermissions {
        task.global
            .mm
            .get_memory_permissions(
                NonZeroAddress::new(address.as_usize()).expect("mapping address is aligned"),
                NonZeroPageSize::new(PAGE_SIZE).expect("page size is valid"),
            )
            .expect("mapping permissions should be tracked")
    }

    fn check_file_mmap_permissions(
        task: &Task<Platform>,
        fd: i32,
        prot: ProtFlags,
        expected: MemoryRegionPermissions,
    ) {
        let address = task
            .do_mmap_file(None, PAGE_SIZE, prot, MapFlags::MAP_PRIVATE, fd, 0)
            .expect("file mapping should succeed");
        assert_eq!(mapping_permissions(task, address), expected);
        task.sys_munmap(address, PAGE_SIZE)
            .expect("test mapping should unmap");
    }

    #[test]
    fn file_mmap_preserves_requested_permissions() {
        let task = init_platform();
        create_file(&task, "/mmap-permissions", &[0]);
        let fd = i32::try_from(
            task.sys_open("/mmap-permissions", OFlags::RDONLY, Mode::empty())
                .expect("test file should open"),
        )
        .expect("file descriptor should fit i32");
        // RISC-V does not support runtime rewriting yet.
        #[cfg(not(target_arch = "riscv64"))]
        {
            let key = elf_patch_key(&task, fd);
            task.global
                .elf_patch_cache
                .lock()
                .insert(key, runtime_patch_state(RangeMap::new(), 0, true));
        }

        for (prot, permissions) in [
            (ProtFlags::PROT_NONE, MemoryRegionPermissions::empty()),
            (ProtFlags::PROT_READ, MemoryRegionPermissions::READ),
            (ProtFlags::PROT_WRITE, MemoryRegionPermissions::WRITE),
            (ProtFlags::PROT_EXEC, MemoryRegionPermissions::EXEC),
            (
                ProtFlags::PROT_READ_WRITE,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE,
            ),
            (
                ProtFlags::PROT_READ_EXEC,
                MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
            ),
        ] {
            check_file_mmap_permissions(&task, fd, prot, permissions);
        }

        #[cfg(target_os = "linux")]
        for (prot, permissions) in [
            (
                ProtFlags::PROT_WRITE | ProtFlags::PROT_EXEC,
                MemoryRegionPermissions::WRITE | MemoryRegionPermissions::EXEC,
            ),
            (
                ProtFlags::PROT_READ_WRITE_EXEC,
                MemoryRegionPermissions::READ
                    | MemoryRegionPermissions::WRITE
                    | MemoryRegionPermissions::EXEC,
            ),
        ] {
            check_file_mmap_permissions(&task, fd, prot, permissions);
        }

        let address = task
            .do_mmap_file(
                None,
                PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE,
                fd,
                0,
            )
            .expect("file mapping should succeed");
        assert_eq!(
            task.sys_mprotect(
                address,
                PAGE_SIZE,
                ProtFlags::PROT_EXEC | ProtFlags::PROT_GROWSDOWN,
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            mapping_permissions(&task, address),
            MemoryRegionPermissions::READ
        );
        task.sys_munmap(address, PAGE_SIZE)
            .expect("test mapping should unmap");

        #[cfg(target_os = "macos")]
        {
            let address = task
                .do_mmap_file(
                    None,
                    PAGE_SIZE,
                    ProtFlags::PROT_READ,
                    MapFlags::MAP_PRIVATE,
                    fd,
                    0,
                )
                .expect("file mapping should succeed");
            assert_eq!(
                task.sys_mprotect(
                    address,
                    PAGE_SIZE,
                    ProtFlags::PROT_WRITE | ProtFlags::PROT_EXEC,
                ),
                Err(Errno::EACCES)
            );
            assert_eq!(
                mapping_permissions(&task, address),
                MemoryRegionPermissions::READ
            );
            task.sys_munmap(address, PAGE_SIZE)
                .expect("test mapping should unmap");
        }

        task.sys_close(fd).expect("test file should close");
    }

    /// Builds a one-page `ET_DYN` image that runtime rewriting tracks.
    fn minimal_dyn_elf() -> alloc::vec::Vec<u8> {
        dyn_elf_with_load_size(PAGE_SIZE)
    }

    fn dyn_elf_with_load_size(load_size: usize) -> alloc::vec::Vec<u8> {
        use object::elf::{ET_DYN, PT_LOAD};
        #[cfg(target_arch = "x86_64")]
        let machine = object::elf::EM_X86_64;
        #[cfg(target_arch = "aarch64")]
        let machine = object::elf::EM_AARCH64;
        #[cfg(target_arch = "riscv64")]
        let machine = object::elf::EM_RISCV;
        let page = u64::try_from(PAGE_SIZE).unwrap();
        let load_size = u64::try_from(load_size).unwrap();
        let mut elf = alloc::vec::Vec::new();
        elf.extend_from_slice(b"\x7fELF");
        elf.extend_from_slice(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        elf.extend_from_slice(&ET_DYN.to_le_bytes());
        elf.extend_from_slice(&machine.to_le_bytes());
        elf.extend_from_slice(&1u32.to_le_bytes()); // e_version
        elf.extend_from_slice(&0u64.to_le_bytes()); // e_entry
        elf.extend_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf.extend_from_slice(&0u64.to_le_bytes()); // e_shoff
        elf.extend_from_slice(&0u32.to_le_bytes()); // e_flags
        elf.extend_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf.extend_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf.extend_from_slice(&1u16.to_le_bytes()); // e_phnum
        elf.extend_from_slice(&[0; 6]); // e_shentsize, e_shnum, e_shstrndx
        elf.extend_from_slice(&PT_LOAD.to_le_bytes());
        elf.extend_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        for value in [0, 0, 0, page, load_size, page] {
            elf.extend_from_slice(&u64::to_le_bytes(value));
        }
        elf.resize(PAGE_SIZE, 0);
        elf
    }

    fn open_test_file(task: &Task<Platform>, path: &str, content: &[u8]) -> i32 {
        create_file(task, path, content);
        i32::try_from(
            task.sys_open(path, OFlags::RDONLY, Mode::empty())
                .expect("test file should open"),
        )
        .expect("file descriptor should fit i32")
    }

    fn map_file_at_offset_zero(task: &Task<Platform>, fd: i32, prot: ProtFlags) -> UserPtrMut<u8> {
        task.do_mmap_file(None, PAGE_SIZE, prot, MapFlags::MAP_PRIVATE, fd, 0)
            .expect("file mapping should succeed")
    }

    fn trampoline_mapping(task: &Task<Platform>, fd: i32) -> Option<core::ops::Range<usize>> {
        let key = elf_patch_key(task, fd);
        task.global
            .elf_patch_cache
            .lock()
            .get(&key)
            .filter(|state| state.trampoline_mapped)
            .map(|state| state.trampoline_addr..state.trampoline_addr + state.trampoline_mapped_len)
    }

    fn pre_patched_dyn_elf(file_offset: usize, gap: usize) -> Vec<u8> {
        let mut elf = minimal_dyn_elf();
        let vaddr = 3 * litebox_common_linux::HOST_PAGE_SIZE;
        elf[72..80].copy_from_slice(&(file_offset as u64).to_le_bytes());
        elf[80..88].copy_from_slice(&(vaddr as u64).to_le_bytes());
        elf[88..96].copy_from_slice(&(vaddr as u64).to_le_bytes());
        elf.resize(file_offset + PAGE_SIZE, 0);
        let trampoline_offset = elf.len();
        let trampoline_size = 2 * PAGE_SIZE;
        elf.resize(trampoline_offset + trampoline_size, 0x90);
        elf.extend_from_slice(b"LITEBOX0");
        for value in [trampoline_offset, vaddr + PAGE_SIZE + gap, trampoline_size] {
            elf.extend_from_slice(&(value as u64).to_le_bytes());
        }
        elf
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn pre_patched_placement_keeps_exact_trampoline_extent_clear_of_neighbors() {
        for (offset, gap, path) in [
            (0, 0, "/pre-patched-zero-offset"),
            (PAGE_SIZE, 2 * PAGE_SIZE, "/pre-patched-nonzero-offset"),
        ] {
            let task = init_platform();
            let before = task.global.mm.mappings();
            let fd = open_test_file(&task, path, &pre_patched_dyn_elf(offset, gap));
            let arena = task
                .do_mmap(
                    None,
                    5 * PAGE_SIZE,
                    ProtFlags::PROT_READ_WRITE,
                    MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS,
                    |_| Ok(0),
                )
                .unwrap();
            let neighbor = UserPtrMut::<u8>::from_usize(arena.as_usize() + PAGE_SIZE);
            let contents = alloc::vec![0xa5; 4 * PAGE_SIZE];
            neighbor.copy_from_slice::<Platform>(0, &contents).unwrap();
            task.sys_munmap(arena, PAGE_SIZE).unwrap();
            let address = task
                .do_mmap_file(
                    Some(arena.as_usize()),
                    PAGE_SIZE,
                    ProtFlags::PROT_READ,
                    MapFlags::MAP_PRIVATE,
                    fd,
                    offset,
                )
                .unwrap();
            assert_ne!(address.as_usize(), arena.as_usize());
            let trampoline =
                address.as_usize() + PAGE_SIZE + gap..address.as_usize() + 3 * PAGE_SIZE + gap;
            {
                let key = elf_patch_key(&task, fd);
                let cache = task.global.elf_patch_cache.lock();
                let state = &cache[&key];
                assert_eq!(state.trampoline_addr, trampoline.start);
                assert!(!state.trampoline_mapped);
            }
            assert!(!task.elf_patch_state_holds_off_fork());
            assert_eq!(
                mapping_permissions(&task, UserPtrMut::from_usize(trampoline.start)),
                MemoryRegionPermissions::empty(),
            );
            if gap > 0 {
                assert!(
                    task.global
                        .mm
                        .get_memory_permissions(
                            NonZeroAddress::new(address.as_usize() + PAGE_SIZE).unwrap(),
                            NonZeroPageSize::new(gap).unwrap(),
                        )
                        .is_none()
                );
            }
            task.do_mmap_file(
                Some(address.as_usize()),
                PAGE_SIZE,
                ProtFlags::PROT_READ_EXEC,
                MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
                fd,
                offset,
            )
            .unwrap();
            assert_eq!(trampoline_mapping(&task, fd), Some(trampoline.clone()));
            assert_eq!(
                neighbor
                    .to_owned_slice::<Platform>(contents.len())
                    .unwrap()
                    .as_ref(),
                contents.as_slice(),
            );
            task.sys_close(fd).unwrap();
            assert!(!task.elf_patch_state_holds_off_fork());
            assert_eq!(
                mapping_permissions(&task, UserPtrMut::from_usize(trampoline.start)),
                MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
            );
            task.sys_munmap(address, PAGE_SIZE).unwrap();
            task.sys_munmap(UserPtrMut::from_usize(trampoline.start), trampoline.len())
                .unwrap();
            task.sys_munmap(neighbor, contents.len()).unwrap();
            assert_eq!(task.global.mm.mappings(), before);
        }
    }

    #[test]
    fn close_keeps_pre_patched_state_but_failed_mapping_releases_its_reservation() {
        for malformed in [false, true] {
            let task = init_platform();
            let before = task.global.mm.mappings();
            let mut elf = pre_patched_dyn_elf(PAGE_SIZE, 2 * PAGE_SIZE);
            if malformed {
                elf[104..112].copy_from_slice(&u64::MAX.to_le_bytes());
            }
            let path = if malformed {
                "/failed-pre-patched"
            } else {
                "/unused-pre-patched"
            };
            let fd = open_test_file(&task, path, &elf);
            let key = elf_patch_key(&task, fd);
            let address = task.do_mmap_file(
                None,
                PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE,
                fd,
                PAGE_SIZE,
            );
            if malformed {
                assert_eq!(address.err(), Some(Errno::ENOMEM));
                assert!(!task.global.elf_patch_cache.lock().contains_key(&key));
            } else {
                let address = address.unwrap();
                task.sys_close(fd).unwrap();
                assert!(task.global.elf_patch_cache.lock().contains_key(&key));
                assert_eq!(
                    mapping_permissions(&task, address),
                    MemoryRegionPermissions::READ
                );
                task.sys_munmap(address, PAGE_SIZE).unwrap();
                assert!(!task.global.elf_patch_cache.lock().contains_key(&key));
                // XXX: The unused trampoline reservation outlives the last mapping
                // (see `clear_file_mappings_for_range`); nothing else may leak.
                let reservation = address.as_usize() + 3 * PAGE_SIZE;
                task.sys_munmap(UserPtrMut::from_usize(reservation), 2 * PAGE_SIZE)
                    .unwrap();
            }
            if malformed {
                task.sys_close(fd).unwrap();
            }
            assert_eq!(task.global.mm.mappings(), before);
        }
    }

    /// RISC-V does not support load-time rewriting yet, so the code of an ELF
    /// that was not rewritten ahead of time cannot become executable.
    #[cfg(target_arch = "riscv64")]
    #[test]
    fn unrewritten_code_cannot_become_executable() {
        let task = init_platform();
        let fd = open_test_file(&task, "/unrewritten-mapping", &minimal_dyn_elf());
        let before = task.global.mm.mappings();
        assert!(matches!(
            task.do_mmap_file(
                None,
                PAGE_SIZE,
                ProtFlags::PROT_READ_EXEC,
                MapFlags::MAP_PRIVATE,
                fd,
                0,
            ),
            Err(Errno::ENOMEM)
        ));
        assert_eq!(task.global.mm.mappings(), before);

        let address = map_file_at_offset_zero(&task, fd, ProtFlags::PROT_READ);
        assert_eq!(
            task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ_EXEC),
            Err(Errno::ENOMEM)
        );
        assert_eq!(
            mapping_permissions(&task, address),
            MemoryRegionPermissions::READ
        );
    }

    #[test]
    fn readonly_mappings_track_complete_load_span_without_allocating_trampoline() {
        let task = init_platform();
        let before = task.global.mm.mappings();
        let load_size = 4 * PAGE_SIZE;
        let fd = open_test_file(
            &task,
            "/partial-initial-mapping",
            &dyn_elf_with_load_size(load_size),
        );
        // Like a loader, reserve the whole image before mapping segments into it,
        // so that the later fixed mapping cannot collide with unrelated memory.
        let image = task
            .do_mmap(
                None,
                load_size,
                ProtFlags::PROT_NONE,
                MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS,
                |_| Ok(0),
            )
            .unwrap();
        let first = task
            .do_mmap_file(
                Some(image.as_usize()),
                PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
                fd,
                0,
            )
            .unwrap();
        assert_eq!(first.as_usize(), image.as_usize());
        {
            let key = elf_patch_key(&task, fd);
            let cache = task.global.elf_patch_cache.lock();
            let state = &cache[&key];
            assert_eq!(
                state.load_span,
                Some(first.as_usize()..first.as_usize() + load_size)
            );
            #[cfg(target_arch = "x86_64")]
            let capacity = super::arch::RUNTIME_TRAMPOLINE_SIZE;
            #[cfg(target_arch = "aarch64")]
            let capacity = PAGE_SIZE;
            // RISC-V code is currently rewritten only ahead of time.
            #[cfg(target_arch = "riscv64")]
            let capacity = 0usize;
            assert_eq!(
                state.trampoline_capacity,
                capacity.next_multiple_of(PAGE_SIZE)
            );
            assert!(!state.trampoline_mapped);
        }

        let before_second = task.global.mm.mappings();
        let second = map_file_at_offset_zero(&task, fd, ProtFlags::PROT_READ);
        assert!(trampoline_mapping(&task, fd).is_none());
        task.sys_munmap(second, PAGE_SIZE).unwrap();
        assert_eq!(task.global.mm.mappings(), before_second);

        let later_segment = task
            .sys_mmap(
                first.as_usize() + PAGE_SIZE,
                PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
                fd,
                PAGE_SIZE,
            )
            .expect("later ELF segment should map");
        assert_eq!(later_segment.as_usize(), first.as_usize() + PAGE_SIZE);
        assert!(trampoline_mapping(&task, fd).is_none());

        task.sys_munmap(image, load_size).unwrap();
        task.sys_close(fd).unwrap();
        assert_eq!(task.global.mm.mappings(), before);
    }

    #[test]
    fn initial_mapping_offset_determines_complete_load_span() {
        let task = init_platform();
        let before = task.global.mm.mappings();
        let segment_start = 3 * litebox_common_linux::HOST_PAGE_SIZE;
        let mut elf = minimal_dyn_elf();
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        let mut segment = Vec::new();
        segment.extend_from_slice(&object::elf::PT_LOAD.to_le_bytes());
        segment.extend_from_slice(&5u32.to_le_bytes());
        for value in [
            PAGE_SIZE,
            segment_start,
            segment_start,
            PAGE_SIZE,
            2 * PAGE_SIZE,
            PAGE_SIZE,
        ] {
            segment.extend_from_slice(&(value as u64).to_le_bytes());
        }
        elf[120..176].copy_from_slice(&segment);
        elf.resize(3 * PAGE_SIZE, 0);
        for (path, offset) in [
            ("/nonzero-initial-offset", PAGE_SIZE),
            ("/unmatched-initial-offset", 2 * PAGE_SIZE),
        ] {
            let fd = open_test_file(&task, path, &elf);
            let address = task
                .do_mmap_file(
                    None,
                    PAGE_SIZE,
                    ProtFlags::PROT_READ,
                    MapFlags::MAP_PRIVATE,
                    fd,
                    offset,
                )
                .unwrap();
            assert!(trampoline_mapping(&task, fd).is_none());
            let expected_span = if offset == PAGE_SIZE {
                Some(address.as_usize() - segment_start..address.as_usize() + 2 * PAGE_SIZE)
            } else {
                None
            };
            let key = elf_patch_key(&task, fd);
            assert_eq!(
                task.global.elf_patch_cache.lock()[&key].load_span,
                expected_span,
            );
            task.sys_munmap(address, PAGE_SIZE).unwrap();
            task.sys_close(fd).unwrap();
            assert_eq!(task.global.mm.mappings(), before);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn single_full_capacity_trampoline_is_reused_and_survives_close() {
        let task = init_platform();
        let mut elf = dyn_elf_with_load_size(2 * PAGE_SIZE);
        elf[96..104].copy_from_slice(&(2 * PAGE_SIZE as u64).to_le_bytes());
        elf.resize(2 * PAGE_SIZE, 0x90);
        elf[128..].fill(0x90);
        for slot in elf[128..].as_chunks_mut::<16>().0 {
            slot[..2].copy_from_slice(&[0x0f, 0x05]);
        }
        let fd = open_test_file(&task, "/growing-reservation", &elf);
        let key = elf_patch_key(&task, fd);
        let address = task
            .do_mmap_file(
                None,
                2 * PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE,
                fd,
                0,
            )
            .unwrap();
        assert!(trampoline_mapping(&task, fd).is_none());
        task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
            .unwrap();
        let trampoline = {
            let cache = task.global.elf_patch_cache.lock();
            let state = &cache[&key];
            assert!(state.runtime_patches_committed);
            assert!(state.trampoline_cursor > PAGE_SIZE);
            assert!(state.trampoline_mapped_len > PAGE_SIZE);
            let range = state.trampoline_addr..state.trampoline_addr + state.trampoline_mapped_len;
            assert_eq!(state.trampoline_mapped_len, state.trampoline_capacity);
            assert_eq!(
                state.trampoline_capacity,
                super::arch::RUNTIME_TRAMPOLINE_SIZE
            );
            let allowed =
                super::trampoline_allocation_range(state.load_span.clone().unwrap()).unwrap();
            assert!(range.start >= allowed.start && range.end <= allowed.end);
            range
        };
        let first_cursor = task.global.elf_patch_cache.lock()[&key].trampoline_cursor;
        task.sys_close(fd).unwrap();
        task.sys_mprotect(
            UserPtrMut::from_usize(address.as_usize() + PAGE_SIZE),
            PAGE_SIZE,
            ProtFlags::PROT_READ_EXEC,
        )
        .unwrap();
        assert!(task.global.elf_patch_cache.lock()[&key].trampoline_cursor > first_cursor);
        let before = task.global.mm.mappings();
        task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ)
            .unwrap();
        task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
            .unwrap();
        assert_eq!(task.global.mm.mappings(), before);
        assert_eq!(
            mapping_permissions(&task, UserPtrMut::from_usize(trampoline.start)),
            MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
        );
        assert!(task.global.elf_patch_cache.lock().contains_key(&key));
        task.sys_munmap(address, 2 * PAGE_SIZE).unwrap();
        assert!(!task.global.elf_patch_cache.lock().contains_key(&key));
        task.sys_munmap(UserPtrMut::from_usize(trampoline.start), trampoline.len())
            .unwrap();
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn runtime_trampoline_fallback_never_grows_or_allocates_outside_reach() {
        let task = init_platform();
        let elf = minimal_dyn_elf();
        let mut code = alloc::vec![0x90; PAGE_SIZE];
        for slot in code[128..].as_chunks_mut::<16>().0 {
            slot[..2].copy_from_slice(&[0x0f, 0x05]);
        }
        let before = task.global.mm.mappings();
        for (case, path) in [
            "/zero-capacity",
            "/exhausted-capacity",
            "/unreachable-span",
            "/no-gap",
        ]
        .into_iter()
        .enumerate()
        {
            let fd = open_test_file(&task, path, &elf);
            let key = elf_patch_key(&task, fd);
            let address = map_file_at_offset_zero(&task, fd, ProtFlags::PROT_READ);
            task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ_WRITE)
                .unwrap();
            assert!(address.copy_from_slice::<Platform>(0, &code).is_some());
            {
                let mut cache = task.global.elf_patch_cache.lock();
                let state = cache.get_mut(&key).unwrap();
                match case {
                    0 => state.trampoline_capacity = 0,
                    1 => state.trampoline_capacity = PAGE_SIZE,
                    2 => {
                        state.load_span =
                            Some(0..2 * litebox_trampoline::MAX_TRAMPOLINE_DISPLACEMENT);
                    }
                    _ => {
                        state.trampoline_capacity =
                            2 * litebox_trampoline::MAX_TRAMPOLINE_DISPLACEMENT;
                    }
                }
            }
            task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
                .unwrap();
            {
                let cache = task.global.elf_patch_cache.lock();
                let state = &cache[&key];
                assert!(!state.runtime_patches_committed);
                assert_eq!(
                    state.trampoline_mapped_len,
                    if case == 1 { PAGE_SIZE } else { 0 }
                );
                if state.trampoline_mapped {
                    let ptr = UserPtrMut::from_usize(state.trampoline_addr);
                    assert_eq!(
                        mapping_permissions(&task, ptr),
                        MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC,
                    );
                    drop(cache);
                    task.sys_munmap(ptr, PAGE_SIZE).unwrap();
                    assert!(!task.global.elf_patch_cache.lock().contains_key(&key));
                }
            }
            let patched = address.to_owned_slice::<Platform>(PAGE_SIZE).unwrap();
            for offset in (128..PAGE_SIZE).step_by(16) {
                assert_eq!(&patched[offset..offset + 2], &[0xf1, 0xf4]);
            }
            assert_eq!(
                mapping_permissions(&task, address),
                MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC
            );
            task.sys_munmap(address, PAGE_SIZE).unwrap();
            task.sys_close(fd).unwrap();
            assert_eq!(task.global.mm.mappings(), before);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn runtime_trampoline_prefers_loader_reservation_and_falls_back_within_reach() {
        let task = init_platform();
        let mut elf = minimal_dyn_elf();
        elf[128..].fill(0x90);
        for slot in elf[128..].as_chunks_mut::<16>().0 {
            slot[..2].copy_from_slice(&[0x0f, 0x05]);
        }
        let arena_len = PAGE_SIZE
            + litebox_common_linux::HOST_PAGE_SIZE
            + litebox_common_linux::loader::RUNTIME_TRAMPOLINE_RESERVATION_SIZE;
        let before = task.global.mm.mappings();
        for (blocked, path) in [(false, "/free-reservation"), (true, "/blocked-reservation")] {
            // Find a free arena so that the area past the image is known to be unmapped.
            let arena = task
                .do_mmap(
                    None,
                    arena_len,
                    ProtFlags::PROT_NONE,
                    MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS,
                    |_| Ok(0),
                )
                .unwrap();
            task.sys_munmap(arena, arena_len).unwrap();
            let fd = open_test_file(&task, path, &elf);
            let address = task
                .do_mmap_file(
                    Some(arena.as_usize()),
                    PAGE_SIZE,
                    ProtFlags::PROT_READ,
                    MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
                    fd,
                    0,
                )
                .unwrap();
            let preferred = litebox_common_linux::loader::runtime_trampoline_reservation(
                address.as_usize() + PAGE_SIZE,
            )
            .unwrap();
            let blocker = blocked.then(|| {
                task.do_mmap(
                    Some(preferred.start),
                    PAGE_SIZE,
                    ProtFlags::PROT_NONE,
                    MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS | MapFlags::MAP_FIXED_NOREPLACE,
                    |_| Ok(0),
                )
                .unwrap()
            });
            task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
                .unwrap();
            let trampoline = trampoline_mapping(&task, fd).unwrap();
            let key = elf_patch_key(&task, fd);
            assert!(task.global.elf_patch_cache.lock()[&key].runtime_patches_committed);
            if blocked {
                assert!(
                    trampoline.end <= preferred.start
                        || trampoline.start >= preferred.start + PAGE_SIZE
                );
            } else {
                assert_eq!(trampoline.start, preferred.start);
                assert!(trampoline.end <= preferred.end);
            }
            let allowed = super::trampoline_allocation_range(
                address.as_usize()..address.as_usize() + PAGE_SIZE,
            )
            .unwrap();
            assert!(trampoline.start >= allowed.start && trampoline.end <= allowed.end);
            task.sys_close(fd).unwrap();
            task.sys_munmap(address, PAGE_SIZE).unwrap();
            task.sys_munmap(UserPtrMut::from_usize(trampoline.start), trampoline.len())
                .unwrap();
            if let Some(blocker) = blocker {
                task.sys_munmap(blocker, PAGE_SIZE).unwrap();
            }
            assert_eq!(task.global.mm.mappings(), before);
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn existing_trampoline_outside_reach_uses_trap_fallback() {
        let task = init_platform();
        let mut elf = dyn_elf_with_load_size(2 * PAGE_SIZE);
        elf[96..104].copy_from_slice(&(2 * PAGE_SIZE as u64).to_le_bytes());
        elf.resize(2 * PAGE_SIZE, 0x90);
        elf[128..].fill(0x90);
        for slot in elf[128..].as_chunks_mut::<16>().0 {
            slot[..2].copy_from_slice(&[0x0f, 0x05]);
        }
        let fd = open_test_file(&task, "/unreachable-existing-trampoline", &elf);
        let key = elf_patch_key(&task, fd);
        let address = task
            .do_mmap_file(
                None,
                2 * PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE,
                fd,
                0,
            )
            .unwrap();
        task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
            .unwrap();
        let (trampoline_addr, cursor) = {
            let mut cache = task.global.elf_patch_cache.lock();
            let state = cache.get_mut(&key).unwrap();
            assert!(state.runtime_patches_committed);
            let allowed =
                super::trampoline_allocation_range(state.load_span.clone().unwrap()).unwrap();
            let original = state.trampoline_addr;
            // Pretend the trampoline lies just beyond reach of the image.
            state.trampoline_addr = allowed.end;
            (original, state.trampoline_cursor)
        };
        let second = UserPtrMut::<u8>::from_usize(address.as_usize() + PAGE_SIZE);
        task.sys_mprotect(second, PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
            .unwrap();
        let patched = second.to_owned_slice::<Platform>(PAGE_SIZE).unwrap();
        for offset in (0..PAGE_SIZE).step_by(16) {
            assert_eq!(&patched[offset..offset + 2], &[0xf1, 0xf4]);
        }
        assert_eq!(
            mapping_permissions(&task, second),
            MemoryRegionPermissions::READ | MemoryRegionPermissions::EXEC
        );
        let tramp_len = {
            let mut cache = task.global.elf_patch_cache.lock();
            let state = cache.get_mut(&key).unwrap();
            assert_eq!(state.trampoline_cursor, cursor);
            state.trampoline_addr = trampoline_addr;
            state.trampoline_mapped_len
        };
        task.sys_close(fd).unwrap();
        task.sys_munmap(address, 2 * PAGE_SIZE).unwrap();
        task.sys_munmap(UserPtrMut::from_usize(trampoline_addr), tramp_len)
            .unwrap();
    }

    #[test]
    fn released_pre_patched_reservation_is_never_unmapped_or_replaced() {
        let task = init_platform();
        let before = task.global.mm.mappings();
        let fd = open_test_file(
            &task,
            "/released-pre-patched",
            &pre_patched_dyn_elf(PAGE_SIZE, 2 * PAGE_SIZE),
        );
        let key = elf_patch_key(&task, fd);
        let address = task
            .do_mmap_file(
                None,
                PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE,
                fd,
                PAGE_SIZE,
            )
            .unwrap();
        let start = task.global.elf_patch_cache.lock()[&key].trampoline_addr;
        let reservation = start..start + 2 * PAGE_SIZE;
        task.sys_munmap(UserPtrMut::from_usize(reservation.start), reservation.len())
            .unwrap();
        let neighbor = task
            .do_mmap(
                Some(reservation.start),
                PAGE_SIZE,
                ProtFlags::PROT_READ_WRITE,
                MapFlags::MAP_PRIVATE | MapFlags::MAP_ANONYMOUS | MapFlags::MAP_FIXED_NOREPLACE,
                |_| Ok(0),
            )
            .unwrap();
        neighbor
            .copy_from_slice::<Platform>(0, b"neighbor")
            .unwrap();
        {
            let cache = task.global.elf_patch_cache.lock();
            let state = &cache[&key];
            assert_eq!(state.trampoline_addr, reservation.start);
            assert!(!task.trampoline_range_is_safe_to_map(
                state,
                reservation.start,
                reservation.len()
            ));
        }
        // The trampoline would overlap live memory outside the load span.
        assert_eq!(
            task.do_mmap_file(
                Some(address.as_usize()),
                PAGE_SIZE,
                ProtFlags::PROT_READ_EXEC,
                MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
                fd,
                PAGE_SIZE,
            )
            .err(),
            Some(Errno::ENOMEM)
        );
        task.sys_close(fd).unwrap();
        assert_eq!(
            &*neighbor.to_owned_slice::<Platform>(8).unwrap(),
            b"neighbor"
        );
        assert_eq!(
            mapping_permissions(&task, neighbor),
            MemoryRegionPermissions::READ | MemoryRegionPermissions::WRITE
        );
        task.sys_munmap(neighbor, PAGE_SIZE).unwrap();
        assert_eq!(task.global.mm.mappings(), before);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn runtime_rewrite_preserves_elf_data_in_executable_mappings() {
        use object::elf::{SHF_ALLOC, SHF_EXECINSTR, SHT_DYNSYM, SHT_PROGBITS};

        let task = init_platform();
        let mut elf = dyn_elf_with_load_size(2 * PAGE_SIZE);
        elf.resize(2 * PAGE_SIZE, 0);
        elf[96..104].copy_from_slice(&(2 * PAGE_SIZE as u64).to_le_bytes()); // p_filesz
        elf[40..48].copy_from_slice(&128u64.to_le_bytes()); // e_shoff
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());
        let data = PAGE_SIZE + 128;
        let text = PAGE_SIZE + 256;
        for (header, kind, flags, start) in [
            (192, SHT_DYNSYM, SHF_ALLOC, data),
            (256, SHT_PROGBITS, SHF_ALLOC | SHF_EXECINSTR, text),
        ] {
            elf[header + 4..header + 8].copy_from_slice(&kind.to_le_bytes());
            elf[header + 8..header + 16].copy_from_slice(&u64::from(flags).to_le_bytes());
            elf[header + 16..header + 24].copy_from_slice(&(start as u64).to_le_bytes());
            elf[header + 24..header + 32].copy_from_slice(&(start as u64).to_le_bytes());
            elf[header + 32..header + 40].copy_from_slice(&48u64.to_le_bytes());
        }
        // As in libjvm.so, a dynamic symbol's st_name looks like a syscall.
        elf[320..PAGE_SIZE].fill(0x90);
        elf[data + 24..data + 28].copy_from_slice(&0x050fu32.to_le_bytes());
        elf[text..text + 48].fill(0x90);
        elf[text + 16..text + 18].copy_from_slice(&[0x0f, 0x05]);

        for (path, direct, trap) in [
            ("/exec", true, false),
            ("/protect", false, false),
            ("/trap", false, true),
        ] {
            let fd = open_test_file(&task, path, &elf);
            let offset = if direct { 0 } else { PAGE_SIZE };
            let len = elf.len() - offset;
            let prot = if direct {
                ProtFlags::PROT_READ_EXEC
            } else {
                ProtFlags::PROT_READ
            };
            let address = task
                .do_mmap_file(None, len, prot, MapFlags::MAP_PRIVATE, fd, offset)
                .unwrap();
            let key = elf_patch_key(&task, fd);
            if trap {
                task.global
                    .elf_patch_cache
                    .lock()
                    .get_mut(&key)
                    .unwrap()
                    .trampoline_capacity = 0;
            }
            task.sys_close(fd).unwrap();
            if !direct {
                task.sys_mprotect(address, len, ProtFlags::PROT_READ_EXEC)
                    .unwrap();
            }
            let mapped = address.to_owned_slice::<Platform>(len).unwrap();
            assert_eq!(
                &mapped[data - offset..data - offset + 48],
                &elf[data..data + 48],
                "{path}"
            );
            let site = text - offset + 16;
            if trap {
                assert_eq!(&mapped[site..site + 2], &[0xf1, 0xf4]);
            } else {
                let cache = task.global.elf_patch_cache.lock();
                let state = &cache[&key];
                let stubs = state.trampoline_addr..state.trampoline_addr + state.trampoline_cursor;
                let section = text - offset..text - offset + 48;
                let redirected =
                    mapped[section.clone()]
                        .windows(5)
                        .zip(section)
                        .any(|(jump, start)| {
                            let displacement = i32::from_le_bytes(jump[1..].try_into().unwrap());
                            let target = (address.as_usize() + start + 5)
                                .wrapping_add_signed(displacement.try_into().unwrap());
                            jump[0] == 0xe9 && stubs.contains(&target)
                        });
                assert!(redirected, "{path}");
                assert_ne!(&mapped[site..site + 2], &[0x0f, 0x05], "{path}");
            }
            task.sys_munmap(address, len).unwrap();
        }

        // As when gold links a library without code, .text is empty but the segment is executable.
        elf[288..296].fill(0);
        let fd = open_test_file(&task, "/data-only", &elf);
        let address = task
            .do_mmap_file(
                None,
                elf.len(),
                ProtFlags::PROT_READ_EXEC,
                MapFlags::MAP_PRIVATE,
                fd,
                0,
            )
            .unwrap();
        let mapped = address.to_owned_slice::<Platform>(elf.len()).unwrap();
        assert!(*mapped == elf[..], "data was patched");
        task.sys_munmap(address, elf.len()).unwrap();
        task.sys_close(fd).unwrap();
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn remapped_code_is_found_at_its_new_file_offset() {
        #[cfg(target_arch = "x86_64")]
        const SYSCALL: [u8; 2] = [0x0f, 0x05];
        #[cfg(target_arch = "aarch64")]
        const SYSCALL: [u8; 4] = 0xd400_0001_u32.to_le_bytes(); // svc #0

        let task = init_platform();
        let mut elf = dyn_elf_with_load_size(3 * PAGE_SIZE);
        elf.resize(3 * PAGE_SIZE, 0);
        elf[96..104].copy_from_slice(&(3 * PAGE_SIZE as u64).to_le_bytes()); // p_filesz
        elf[40..48].copy_from_slice(&128u64.to_le_bytes()); // e_shoff
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&3u16.to_le_bytes());
        elf[62..64].copy_from_slice(&2u16.to_le_bytes()); // e_shstrndx
        elf[196..200].copy_from_slice(&object::elf::SHT_PROGBITS.to_le_bytes());
        let flags = u64::from(object::elf::SHF_ALLOC | object::elf::SHF_EXECINSTR);
        elf[200..208].copy_from_slice(&flags.to_le_bytes());
        elf[216..224].copy_from_slice(&(2 * PAGE_SIZE as u64 + 256).to_le_bytes());
        elf[224..232].copy_from_slice(&48u64.to_le_bytes());
        // The section names are one empty string: a zero byte of e_ident.
        elf[260..264].copy_from_slice(&object::elf::SHT_STRTAB.to_le_bytes());
        elf[280..288].copy_from_slice(&9u64.to_le_bytes());
        elf[288..296].copy_from_slice(&1u64.to_le_bytes());
        elf[320..].fill(0x90);
        for site in [128, 272] {
            elf[2 * PAGE_SIZE + site..][..SYSCALL.len()].copy_from_slice(&SYSCALL);
        }
        let fd = open_test_file(&task, "/remapped-code", &elf);
        let key = elf_patch_key(&task, fd);

        for completed in [true, false] {
            let address = task
                .do_mmap_file(
                    None,
                    2 * PAGE_SIZE,
                    ProtFlags::PROT_READ,
                    MapFlags::MAP_PRIVATE,
                    fd,
                    0,
                )
                .unwrap();
            let code = address.as_usize() + PAGE_SIZE;
            task.sys_mmap(
                code,
                PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
                fd,
                2 * PAGE_SIZE,
            )
            .unwrap();
            if !completed {
                // The state another thread sees before the replacing mmap completes.
                task.clear_file_mappings_for_range(code, PAGE_SIZE, Some((key, 2 * PAGE_SIZE)));
            }
            task.sys_mprotect(address, 2 * PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
                .unwrap();
            let mapped = UserPtrMut::<u8>::from_usize(code)
                .to_owned_slice::<Platform>(PAGE_SIZE)
                .unwrap();
            assert!(mapped[128..].starts_with(&SYSCALL), "data was patched");
            assert!(!mapped[272..].starts_with(&SYSCALL), "code was not patched");
            #[cfg(target_arch = "aarch64")]
            {
                let branch = u32::from_le_bytes(mapped[272..276].try_into().unwrap());
                assert_eq!(branch & 0xfc00_0000, 0x1400_0000, "code was not redirected");
                let displacement = (branch << 6).cast_signed() >> 4;
                let target = (code + 272).wrapping_add_signed(displacement.try_into().unwrap());
                assert!(trampoline_mapping(&task, fd).unwrap().contains(&target));
            }
            task.sys_munmap(address, 2 * PAGE_SIZE).unwrap();
        }
        task.sys_close(fd).unwrap();
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn malformed_text_section_keeps_whole_mapping_fallback() {
        // The section's sh_offset + sh_size overflows.
        #[cfg(target_arch = "x86_64")]
        const MALFORMED: (u64, u64) = (512, u64::MAX);
        #[cfg(target_arch = "x86_64")]
        const SYSCALL: [u8; 2] = [0x0f, 0x05];
        // The section does not start at an instruction boundary.
        #[cfg(target_arch = "aarch64")]
        const MALFORMED: (u64, u64) = (514, 16);
        #[cfg(target_arch = "aarch64")]
        const SYSCALL: [u8; 4] = 0xd400_0001_u32.to_le_bytes(); // svc #0

        let task = init_platform();
        let mut elf = minimal_dyn_elf();
        elf[40..48].copy_from_slice(&128u64.to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes());
        elf[60..62].copy_from_slice(&4u16.to_le_bytes());
        elf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx
        let flags = u64::from(object::elf::SHF_ALLOC | object::elf::SHF_EXECINSTR);
        // A valid section without the syscall, then the malformed one.
        for (header, (offset, size)) in [(192, (512, 16)), (256, MALFORMED)] {
            elf[header + 4..header + 8].copy_from_slice(&object::elf::SHT_PROGBITS.to_le_bytes());
            elf[header + 8..header + 16].copy_from_slice(&flags.to_le_bytes());
            elf[header + 24..header + 32].copy_from_slice(&offset.to_le_bytes());
            elf[header + 32..header + 40].copy_from_slice(&size.to_le_bytes());
        }
        // The section names are one empty string: a zero byte of e_ident.
        elf[324..328].copy_from_slice(&object::elf::SHT_STRTAB.to_le_bytes());
        elf[344..352].copy_from_slice(&9u64.to_le_bytes());
        elf[352..360].copy_from_slice(&1u64.to_le_bytes());
        elf[384..].fill(0x90);
        elf[448..][..SYSCALL.len()].copy_from_slice(&SYSCALL);
        for (path, direct) in [("/malformed-exec", true), ("/malformed-protect", false)] {
            let fd = open_test_file(&task, path, &elf);
            let prot = if direct {
                ProtFlags::PROT_READ_EXEC
            } else {
                ProtFlags::PROT_READ
            };
            let address = map_file_at_offset_zero(&task, fd, prot);
            if !direct {
                task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
                    .unwrap();
            }
            let mapped = address.to_owned_slice::<Platform>(PAGE_SIZE).unwrap();
            assert!(!mapped[448..].starts_with(&SYSCALL), "{path}");
            task.sys_munmap(address, PAGE_SIZE).unwrap();
            task.sys_close(fd).unwrap();
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn removing_file_suffix_keeps_surviving_code_patchable() {
        let task = init_platform();
        let mut elf = minimal_dyn_elf();
        elf[128..].fill(0x90);
        elf[PAGE_SIZE / 2..PAGE_SIZE / 2 + 2].copy_from_slice(&[0x0f, 0x05]);
        let fd = open_test_file(&task, "/file-suffix", &elf);
        for shrink in [false, true] {
            let address = task
                .do_mmap_file(
                    None,
                    2 * PAGE_SIZE,
                    ProtFlags::PROT_READ,
                    MapFlags::MAP_PRIVATE,
                    fd,
                    0,
                )
                .unwrap();
            if shrink {
                task.sys_mremap(
                    address,
                    2 * PAGE_SIZE,
                    PAGE_SIZE,
                    litebox_common_linux::MRemapFlags::empty(),
                    0,
                )
                .unwrap();
            } else {
                task.sys_munmap(
                    UserPtrMut::from_usize(address.as_usize() + PAGE_SIZE),
                    PAGE_SIZE,
                )
                .unwrap();
            }
            task.sys_mprotect(address, PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
                .unwrap();
            let trampoline = {
                let key = elf_patch_key(&task, fd);
                let cache = task.global.elf_patch_cache.lock();
                let state = &cache[&key];
                assert!(state.runtime_patches_committed);
                state.trampoline_addr..state.trampoline_addr + state.trampoline_mapped_len
            };
            task.sys_munmap(address, PAGE_SIZE).unwrap();
            assert!(task.global.elf_patch_cache.lock().is_empty());
            task.sys_munmap(UserPtrMut::from_usize(trampoline.start), trampoline.len())
                .unwrap();
        }
        task.sys_close(fd).unwrap();
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn adjacent_file_mappings_rewrite_across_mapping_and_permission_boundaries() {
        let task = init_platform();
        let mut elf = dyn_elf_with_load_size(2 * PAGE_SIZE);
        elf.resize(2 * PAGE_SIZE, 0x90);
        elf[128..].fill(0x90);
        elf[PAGE_SIZE - 1..=PAGE_SIZE].copy_from_slice(&[0x0f, 0x05]);
        let fd = open_test_file(&task, "/adjacent-file-mappings", &elf);
        let address = task
            .do_mmap_file(
                None,
                2 * PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE,
                fd,
                0,
            )
            .unwrap();
        task.sys_mmap(
            address.as_usize() + PAGE_SIZE,
            PAGE_SIZE,
            ProtFlags::PROT_READ_WRITE,
            MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
            fd,
            PAGE_SIZE,
        )
        .unwrap();
        task.sys_mprotect(address, 2 * PAGE_SIZE, ProtFlags::PROT_READ_EXEC)
            .unwrap();
        let rewritten = UserPtrMut::<u8>::from_usize(address.as_usize() + PAGE_SIZE - 1)
            .to_owned_slice::<Platform>(2)
            .unwrap();
        assert_ne!(rewritten.as_ref(), &[0x0f, 0x05]);
        task.sys_munmap(address, 2 * PAGE_SIZE).unwrap();
        task.sys_close(fd).unwrap();
    }

    #[test]
    fn clearing_file_mapping_coverage_preserves_surviving_ranges() {
        let task = init_platform();
        let fd = open_test_file(&task, "/file-mapping-coverage", &minimal_dyn_elf());
        let key = elf_patch_key(&task, fd);
        let start = 16 * PAGE_SIZE;
        let end = start + 4 * PAGE_SIZE;
        let mut state =
            runtime_patch_state(core::iter::once((start..end, start)).collect(), 0, false);
        state.patched_ranges.insert((start, 4 * PAGE_SIZE));
        task.global.elf_patch_cache.lock().insert(key, state);

        task.clear_file_mappings_for_range(start + PAGE_SIZE, PAGE_SIZE, None);
        {
            let cache = task.global.elf_patch_cache.lock();
            assert_eq!(
                cache[&key].file_mappings.iter().collect::<Vec<_>>(),
                [
                    (&(start..start + PAGE_SIZE), &start),
                    (&(start + 2 * PAGE_SIZE..end), &start),
                ],
            );
            assert!(cache[&key].patched_ranges.is_empty());
        }
        task.clear_file_mappings_for_range(start, PAGE_SIZE, None);
        task.clear_file_mappings_for_range(end - PAGE_SIZE, PAGE_SIZE, None);
        {
            let cache = task.global.elf_patch_cache.lock();
            assert_eq!(
                cache[&key].file_mappings.iter().collect::<Vec<_>>(),
                [(&(start + 2 * PAGE_SIZE..end - PAGE_SIZE), &start)],
            );
        }
        task.sys_close(fd).unwrap();
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn clearing_trampoline_mappings_updates_aarch64_state() {
        let task = init_platform();
        let fd = open_test_file(&task, "/trampoline-invalidation", &minimal_dyn_elf());
        let key = elf_patch_key(&task, fd);
        let start = 16 * PAGE_SIZE;
        for removes_all in [false, true] {
            let mut state = runtime_patch_state(RangeMap::new(), start, true);
            state.trampoline_mapped_len = 2 * PAGE_SIZE;
            task.global.elf_patch_cache.lock().insert(key, state);
            task.clear_file_mappings_for_range(
                start,
                if removes_all {
                    2 * PAGE_SIZE
                } else {
                    PAGE_SIZE
                },
                None,
            );
            let state = task.global.elf_patch_cache.lock().remove(&key);
            if removes_all {
                assert!(state.is_none());
            } else {
                let state = state.unwrap();
                assert!(!state.trampoline_is_populated());
                assert!(state.arch.trampoline_invalidated);
                assert!(state.trampoline_mapped);
                assert_eq!(state.trampoline_mapped_len, 2 * PAGE_SIZE);
            }
        }
        task.sys_close(fd).unwrap();
    }

    #[cfg(all(target_arch = "x86_64", target_os = "linux"))]
    #[test]
    fn mprotect_patches_only_mapped_runs() {
        let task = init_platform();
        let mut content = alloc::vec![0x90; 3 * PAGE_SIZE];
        content[PAGE_SIZE / 2] = 0x0f;
        content[PAGE_SIZE / 2 + 1] = 0x05;
        create_file(&task, "/mprotect-mapped-run", &content);
        let fd = i32::try_from(
            task.sys_open("/mprotect-mapped-run", OFlags::RDONLY, Mode::empty())
                .expect("test file should open"),
        )
        .expect("file descriptor should fit i32");
        let address = task
            .do_mmap_file(
                None,
                3 * PAGE_SIZE,
                ProtFlags::PROT_READ,
                MapFlags::MAP_PRIVATE,
                fd,
                0,
            )
            .expect("file mapping should succeed");
        let key = elf_patch_key(&task, fd);
        task.global.elf_patch_cache.lock().insert(
            key,
            runtime_patch_state(
                core::iter::once((
                    address.as_usize()..address.as_usize() + 3 * PAGE_SIZE,
                    address.as_usize(),
                ))
                .collect(),
                address.as_usize() + 3 * PAGE_SIZE,
                false,
            ),
        );

        assert_eq!(
            task.sys_mremap(
                address,
                3 * PAGE_SIZE,
                PAGE_SIZE,
                litebox_common_linux::MRemapFlags::empty(),
                0,
            )
            .expect("file mapping should shrink")
            .as_usize(),
            address.as_usize()
        );
        assert_eq!(
            task.sys_mprotect(address, 3 * PAGE_SIZE, ProtFlags::PROT_READ_EXEC),
            Err(Errno::ENOMEM),
            "mprotect should report the unmapped tail",
        );

        let rewritten = UserPtrMut::<u8>::from_usize(address.as_usize() + PAGE_SIZE / 2)
            .to_owned_slice::<Platform>(2)
            .expect("rewritten bytes should remain readable");
        assert_ne!(rewritten.as_ref(), &[0x0f, 0x05]);

        task.sys_munmap(address, PAGE_SIZE)
            .expect("test mapping should unmap");
        task.sys_close(fd).expect("test file should close");
    }

    #[test]
    fn permission_restoration_continues_after_error() {
        let task = init_platform();
        let missing = task
            .do_mmap(
                None,
                PAGE_SIZE,
                ProtFlags::PROT_READ_WRITE,
                MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE,
                |_| Ok(0),
            )
            .expect("first test mapping should succeed");
        let surviving = task
            .do_mmap(
                None,
                PAGE_SIZE,
                ProtFlags::PROT_READ_WRITE,
                MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE,
                |_| Ok(0),
            )
            .expect("second test mapping should succeed");
        task.sys_munmap(missing, PAGE_SIZE)
            .expect("first test mapping should unmap");

        assert!(
            task.restore_page_permissions(&[
                (missing.as_usize(), PAGE_SIZE, ProtFlags::PROT_READ),
                (surviving.as_usize(), PAGE_SIZE, ProtFlags::PROT_READ),
            ])
            .is_err()
        );
        assert_eq!(
            mapping_permissions(&task, surviving),
            MemoryRegionPermissions::READ
        );

        task.sys_munmap(surviving, PAGE_SIZE)
            .expect("second test mapping should unmap");
    }

    #[test]
    fn trampoline_range_covers_whole_code_span_and_saturates_at_address_limits() {
        let distance = litebox_trampoline::MAX_TRAMPOLINE_DISPLACEMENT;
        assert_eq!(
            super::trampoline_allocation_range(0..PAGE_SIZE),
            Some(0..distance)
        );
        assert_eq!(
            super::trampoline_allocation_range(usize::MAX - PAGE_SIZE..usize::MAX),
            Some(usize::MAX - distance..usize::MAX),
        );
        assert_eq!(
            super::trampoline_allocation_range(PAGE_SIZE..PAGE_SIZE),
            None
        );
        assert_eq!(super::trampoline_allocation_range(0..2 * distance), None);
        assert_eq!(
            super::trampoline_allocation_range(distance..distance + PAGE_SIZE),
            Some(PAGE_SIZE..2 * distance),
        );
    }
}
