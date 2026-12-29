// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! RISC-V 64 specifics of ELF syscall patching.
//!
//! RISC-V does not support load-time rewriting yet: only binaries rewritten
//! ahead of time carry gates, and code of any other ELF file cannot be made
//! executable.
//! Unrewritten code would issue raw `ecall`s and clobber the runner's `gp`.

use alloc::vec::Vec;
use core::ops::Range;

use litebox_common_linux::{errno::Errno, mm::MprotectRequest};
use object::LittleEndian;
use object::elf::FileHeader64;

use super::{ElfPatchState, MappedFile};
use crate::{ShimPlatform, Task, UserPtrMut};

/// The shim populates pre-patched RISC-V trampolines whenever a file mapping
/// becomes executable, including through `mprotect`.
pub(super) const PATCH_PRE_PATCHED_ON_MPROTECT_EXEC: bool = true;

/// RISC-V gates load the syscall entry from the runner's `GateTls`, so their
/// trampolines have no callback slot.
pub(super) const PRE_PATCHED_CALLBACK_SLOT: bool = false;

/// RISC-V-specific per-file patch state.
#[derive(Default)]
pub(super) struct ArchPatchState {
    /// Set for an ELF file that was not rewritten ahead of time.
    unrewritten: bool,
}

impl ArchPatchState {
    /// Unrewritten files have no usable trampoline, so their code is refused.
    pub(super) fn trampoline_invalidated(&self) -> bool {
        self.unrewritten
    }
}

impl ElfPatchState {
    pub(crate) fn trampoline_is_populated(&self) -> bool {
        self.trampoline_mapped && !self.arch.unrewritten
    }
}

/// RISC-V does not track trampoline unmaps.
pub(super) fn forget_unmapped_trampoline(_state: &mut ElfPatchState, _unmapped: &Range<usize>) {}

/// RISC-V gates read the runner's `GateTls` at fixed `gp` offsets and need no
/// finalization.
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

/// Placeholder for the shared runtime-rewriting path, which RISC-V does not
/// support yet. Unrewritten RISC-V files do not reach it.
pub(super) struct CodeRewriter;

impl CodeRewriter {
    /// RISC-V does not skip segments without code.
    #[expect(clippy::unused_self, reason = "shared interface with x86-64")]
    pub(super) fn has_no_code(&self) -> bool {
        false
    }

    /// Always fails: RISC-V does not support runtime rewriting yet.
    #[expect(clippy::unused_self, reason = "shared interface with AArch64")]
    pub(super) fn patch(
        &self,
        _code: &mut [u8],
        _code_vaddr: u64,
        _trampoline_vaddr: u64,
        _syscall_entry: u64,
    ) -> Result<(Vec<u8>, Vec<u64>), litebox_syscall_rewriter::Error> {
        Err(unsupported())
    }

    /// Always fails: RISC-V does not support runtime rewriting yet.
    #[expect(clippy::unused_self, reason = "shared interface with AArch64")]
    pub(super) fn trap_all(
        &self,
        _code: &mut [u8],
        _code_vaddr: u64,
    ) -> Result<usize, litebox_syscall_rewriter::Error> {
        Err(unsupported())
    }
}

fn unsupported() -> litebox_syscall_rewriter::Error {
    litebox_syscall_rewriter::Error::UnsupportedExecutable(alloc::string::String::from(
        "RISC-V does not support runtime rewriting yet",
    ))
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Marks an unrewritten file so that mapping its code fails.
    #[expect(clippy::unnecessary_wraps, reason = "shared interface with AArch64")]
    pub(super) fn plan_runtime_trampoline(
        _file: &MappedFile<'_, Platform>,
        _ehdr: &FileHeader64<LittleEndian>,
        _file_size: u64,
    ) -> Result<(ArchPatchState, usize), super::ElfPatchInit> {
        Ok((ArchPatchState { unrewritten: true }, 0))
    }

    /// Returns the placeholder rewriter; RISC-V keeps no per-mapping state.
    pub(super) fn code_rewriter(
        _state: &ElfPatchState,
        _code: UserPtrMut<u8>,
        _file_offset: Option<usize>,
        _len: usize,
    ) -> CodeRewriter {
        CodeRewriter
    }

    /// Applies `request` to the whole range; RISC-V trampolines lie past the
    /// load span, so none are excluded.
    pub(crate) fn mprotect_around_trampolines(
        &self,
        request: MprotectRequest,
    ) -> Result<(), Errno> {
        self.global.mm.mprotect(request)
    }
}
