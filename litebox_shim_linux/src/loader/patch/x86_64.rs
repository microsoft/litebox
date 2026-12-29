// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! x86-64 specifics of runtime ELF syscall patching.

use alloc::vec::Vec;
use core::ops::Range;

use litebox::utils::TruncateExt as _;
use litebox_common_linux::{errno::Errno, mm::MprotectRequest};
use object::LittleEndian;
use object::elf::{
    ELFCLASS64, ELFDATA2LSB, EM_X86_64, FileHeader64, SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS,
    SectionHeader64,
};
use zerocopy::{FromZeros as _, IntoBytes as _};

use super::{ENDIAN, ElfPatchState, MappedFile, read_file_exact_at};
use crate::{ShimPlatform, Task, UserPtrMut};

/// Fixed size of every runtime trampoline.
pub(super) const RUNTIME_TRAMPOLINE_SIZE: usize =
    litebox_common_linux::loader::RUNTIME_TRAMPOLINE_RESERVATION_SIZE;

/// Pre-patched x86-64 code is fully rewritten ahead of time, so its trampoline
/// is populated only when mapped executable, never by `mprotect`.
pub(super) const PATCH_PRE_PATCHED_ON_MPROTECT_EXEC: bool = false;

/// Pre-patched x86-64 trampolines start with the syscall entry point's slot.
pub(super) const PRE_PATCHED_CALLBACK_SLOT: bool = true;

#[derive(Default)]
pub(super) struct ArchPatchState {
    /// File offsets of executable sections. Empty means no usable section table.
    text: Vec<Range<usize>>,
}

impl ArchPatchState {
    /// x86-64 trampolines are never invalidated by partial unmaps.
    #[expect(clippy::unused_self, reason = "shared interface with AArch64")]
    pub(super) fn trampoline_invalidated(&self) -> bool {
        false
    }
}

/// Match the offline rewriter's allocated text sections without reading an
/// entire shared library just to discover its code boundaries.
///
/// Fails with `ENOEXEC` if the section table is unusable, or with the error that
/// kept it from being read.
fn read_text_sections<Platform: ShimPlatform>(
    file: &MappedFile<'_, Platform>,
    ehdr: &FileHeader64<LittleEndian>,
    file_size: u64,
) -> Result<Vec<Range<usize>>, Errno> {
    type Header = SectionHeader64<LittleEndian>;
    let offset: usize = ehdr.e_shoff.get(ENDIAN).trunc();
    let count = usize::from(ehdr.e_shnum.get(ENDIAN));
    if offset == 0 && count == 0 {
        return Ok(Vec::new());
    }
    // Extended section counts are not supported. The ordinary u16 count
    // bounds the table allocation to at most 4 MiB.
    if ehdr.e_ident.class != ELFCLASS64
        || ehdr.e_ident.data != ELFDATA2LSB
        || ehdr.e_machine.get(ENDIAN) != EM_X86_64
        || offset < size_of_val(ehdr)
        || count == 0
        || usize::from(ehdr.e_shentsize.get(ENDIAN)) != size_of::<Header>()
    {
        return Err(Errno::ENOEXEC);
    }
    let size: usize = file_size.trunc();
    let bytes = count * size_of::<Header>();
    if bytes > size.saturating_sub(offset) {
        return Err(Errno::ENOEXEC);
    }
    let mut table = u64::new_vec_zeroed(bytes / size_of::<u64>()).map_err(|_| Errno::ENOMEM)?;
    read_file_exact_at(file, table.as_mut_bytes(), offset)?;
    let (headers, _) =
        object::slice_from_bytes::<Header>(table.as_bytes(), count).map_err(|()| Errno::ENOEXEC)?;
    let mut text = Vec::new();
    let required = u64::from(SHF_ALLOC | SHF_EXECINSTR);
    for header in headers {
        if header.sh_type.get(ENDIAN) != SHT_PROGBITS
            || header.sh_flags.get(ENDIAN) & required != required
            || header.sh_size.get(ENDIAN) == 0
        {
            continue;
        }
        let start: usize = header.sh_offset.get(ENDIAN).trunc();
        let end = start
            .checked_add(header.sh_size.get(ENDIAN).trunc())
            .ok_or(Errno::ENOEXEC)?;
        if end > size {
            return Err(Errno::ENOEXEC);
        }
        text.push(start..end);
    }
    text.sort_unstable_by_key(|section| section.start);
    if text.windows(2).any(|pair| pair[0].end > pair[1].start) {
        return Err(Errno::ENOEXEC);
    }
    Ok(text)
}

/// x86-64 does not track trampoline unmaps.
pub(super) fn forget_unmapped_trampoline(_state: &mut ElfPatchState, _unmapped: &Range<usize>) {}

/// x86-64 trampolines need no finalization.
#[expect(
    clippy::unnecessary_wraps,
    reason = "shared interface with AArch64, which can fail"
)]
pub(super) fn finalize_trampoline(
    _platform: &impl litebox::platform::SystemInfoProvider,
    _trampoline: &mut [u8],
) -> Result<(), alloc::string::String> {
    Ok(())
}

/// Rewrites x86-64 `syscall` instructions in a mapped code segment.
pub(super) struct CodeRewriter {
    ranges: Vec<Range<usize>>,
}

impl CodeRewriter {
    /// Whether the segment is known to hold no code, so that it needs no rewriting.
    pub(super) fn has_no_code(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Patches `code` and returns the trampoline stubs plus addresses that
    /// could not be patched.
    pub(super) fn patch(
        &self,
        code: &mut [u8],
        code_vaddr: u64,
        trampoline_vaddr: u64,
        syscall_entry: u64,
    ) -> Result<(Vec<u8>, Vec<u64>), litebox_syscall_rewriter::Error> {
        litebox_syscall_rewriter::patch_x86_64_code_segment_with_ranges(
            code,
            code_vaddr,
            &self.ranges,
            trampoline_vaddr,
            syscall_entry,
        )
    }

    /// Replaces every patch site in `code` with a trap.
    pub(super) fn trap_all(
        &self,
        code: &mut [u8],
        code_vaddr: u64,
    ) -> Result<usize, litebox_syscall_rewriter::Error> {
        let mut count = 0;
        for range in &self.ranges {
            count += litebox_syscall_rewriter::trap_all_syscalls_in_code(
                &mut code[range.clone()],
                code_vaddr + range.start as u64,
            )?;
        }
        Ok(count)
    }
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Returns the arch state and capacity of an unpatched file's runtime trampoline.
    pub(super) fn plan_runtime_trampoline(
        file: &MappedFile<'_, Platform>,
        ehdr: &FileHeader64<LittleEndian>,
        file_size: u64,
    ) -> Result<(ArchPatchState, usize), super::ElfPatchInit> {
        let text = match read_text_sections(file, ehdr, file_size) {
            Ok(text) => text,
            Err(Errno::ENOEXEC) => {
                litebox_util_log::warn!(
                    "unusable ELF section table; scanning entire executable mappings"
                );
                Vec::new()
            }
            // Scanning everything could corrupt data that a readable table would exclude.
            Err(error) => return Err(super::ElfPatchInit::ReadFailed(error)),
        };
        Ok((ArchPatchState { text }, RUNTIME_TRAMPOLINE_SIZE))
    }

    /// Returns the rewriter of the known text sections mapped in `code`, or of all of `code`
    /// if the file has no usable section table.
    ///
    /// Finds the sections through the recorded mappings, since an `mprotect` range has no file
    /// offset and may span several.
    pub(super) fn code_rewriter(
        state: &ElfPatchState,
        code: UserPtrMut<u8>,
        _file_offset: Option<usize>,
        len: usize,
    ) -> CodeRewriter {
        let text = &state.arch.text;
        if text.is_empty() {
            return CodeRewriter {
                ranges: core::iter::once(0..len).collect(),
            };
        }
        let code = code.as_usize()..code.as_usize() + len;
        let mut ranges = Vec::new();
        for (mapping, &base) in state.file_mappings.overlapping(code.clone()) {
            let mapped = mapping.start.max(code.start)..mapping.end.min(code.end);
            let file = mapped.start.wrapping_sub(base)..mapped.end.wrapping_sub(base);
            for section in text {
                let start = section.start.max(file.start);
                let end = section.end.min(file.end);
                if start < end {
                    let shift = mapped.start - code.start;
                    ranges.push(start - file.start + shift..end - file.start + shift);
                }
            }
        }
        CodeRewriter { ranges }
    }

    /// Applies `request` to the whole range; x86-64 never excludes trampolines.
    pub(crate) fn mprotect_around_trampolines(
        &self,
        request: MprotectRequest,
    ) -> Result<(), Errno> {
        self.global.mm.mprotect(request)
    }
}
