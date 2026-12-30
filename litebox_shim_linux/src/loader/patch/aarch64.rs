// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! AArch64 specifics of runtime ELF syscall patching.

use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use litebox_common_linux::{PAGE_SIZE, errno::Errno, mm::MprotectRequest};
use litebox_syscall_rewriter::RewriteOptions;
use litebox_syscall_rewriter::aarch64::{CodeScanRanges, ElfCodeMetadata};
use object::LittleEndian;
use object::elf::FileHeader64;
use zerocopy::FromZeros as _;

use super::{ElfPatchInit, ElfPatchState, MappedFile, read_file_exact_at};
use crate::{ShimPlatform, Task, UserPtr, UserPtrMut};

/// Pre-patched AArch64 trampolines are populated (and their gates finalized)
/// whenever a file mapping becomes executable, including through `mprotect`.
pub(super) const PATCH_PRE_PATCHED_ON_MPROTECT_EXEC: bool = true;

/// Pre-patched AArch64 trampolines start with the syscall entry point's slot.
pub(super) const PRE_PATCHED_CALLBACK_SLOT: bool = true;

/// AArch64-specific per-file patch state.
#[derive(Default)]
pub(super) struct ArchPatchState {
    /// Set when part, but not all, of the trampoline was unmapped. Such a
    /// trampoline can no longer be trusted or excluded from `mprotect`.
    pub(super) trampoline_invalidated: bool,
    /// Pre-scanned code layout used to restrict rewriting to identified code.
    code_metadata: Option<ElfCodeMetadata>,
}

impl ArchPatchState {
    pub(super) fn trampoline_invalidated(&self) -> bool {
        self.trampoline_invalidated
    }
}

impl ElfPatchState {
    pub(crate) fn trampoline_is_populated(&self) -> bool {
        self.trampoline_mapped && !self.arch.trampoline_invalidated
    }
}

/// Stop excluding a partially unmapped trampoline from later `mprotect` requests.
pub(super) fn forget_unmapped_trampoline(state: &mut ElfPatchState, unmapped: &Range<usize>) {
    if state.trampoline_mapped
        && state.trampoline_addr < unmapped.end
        && unmapped.start < state.trampoline_addr + state.trampoline_mapped_len
    {
        state.arch.trampoline_invalidated = true;
    }
}

/// Finalizes virtualized gates, or checks native-TP trampolines without a TLS offset.
///
/// # Errors
///
/// Missing or unencodable offsets return an error for virtualized gates.
/// Native `TPIDR_EL0` mode rejects unfinalized thread-pointer gate offsets.
pub(super) fn finalize_trampoline(
    platform: &impl litebox::platform::SystemInfoProvider,
    trampoline: &mut [u8],
) -> Result<(), String> {
    use alloc::format;

    let options = crate::aarch64_rewrite_options();
    if options.uses_native_tpidr_el0() {
        if litebox_trampoline::aarch64::has_unfinalized_guest_tpidr_offsets(trampoline)
            .map_err(|e| format!("failed to check guest thread-pointer offsets: {e}"))?
        {
            return Err(String::from(
                "native TPIDR_EL0 runtime found virtualized thread-pointer offsets; \
                 rewrite the binary with --native-tpidr-el0",
            ));
        }
        return Ok(());
    }

    let Some(offset) = platform.guest_thread_pointer_offset() else {
        return Err(String::from(
            "platform supplied no guest thread-pointer offset",
        ));
    };
    // Gates encode a scaled `u16`; the platform API remains pointer-width.
    let offset = u16::try_from(offset)
        .map_err(|_| format!("guest thread-pointer offset {offset} is too large for a gate"))?;
    if options.virtualizes_x18() {
        let x18 = offset
            .checked_add(
                u16::try_from(litebox_trampoline::aarch64::GUEST_X18_OFFSET_FROM_GUEST_TP)
                    .expect("guest x18 slot delta fits in a gate offset"),
            )
            .ok_or_else(|| String::from("guest x18 offset overflow"))?;
        litebox_trampoline::aarch64::finalize_trampoline_gates_for_host(
            trampoline,
            offset,
            x18,
            options.target_host(),
        )
        .map_err(|e| format!("failed to patch guest offsets {offset}/{x18}: {e}"))
    } else {
        litebox_trampoline::aarch64::finalize_trampoline_gates(trampoline, offset)
            .map_err(|e| format!("failed to patch guest thread-pointer offset {offset}: {e}"))?;
        Ok(())
    }
}

/// Rewrites AArch64 patch sites in a mapped code segment, restricted to the
/// pre-scanned code ranges when they are known for the mapping.
pub(super) struct CodeRewriter {
    ranges: Option<CodeScanRanges>,
    options: RewriteOptions,
}

impl CodeRewriter {
    /// Whether the segment is known to hold no code, so that it needs no rewriting.
    pub(super) fn has_no_code(&self) -> bool {
        self.ranges
            .as_ref()
            .is_some_and(|ranges| ranges.executable().is_empty())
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
        if let Some(ranges) = &self.ranges {
            litebox_syscall_rewriter::patch_aarch64_code_segment_with_options_and_ranges(
                code,
                code_vaddr,
                ranges,
                trampoline_vaddr,
                syscall_entry,
                self.options,
            )
        } else {
            litebox_syscall_rewriter::patch_code_segment_with_options(
                code,
                code_vaddr,
                trampoline_vaddr,
                syscall_entry,
                self.options,
            )
        }
    }

    /// Replaces every patch site in `code` with a trap.
    pub(super) fn trap_all(
        &self,
        code: &mut [u8],
        code_vaddr: u64,
    ) -> Result<usize, litebox_syscall_rewriter::Error> {
        if let Some(ranges) = &self.ranges {
            litebox_syscall_rewriter::trap_all_aarch64_patch_sites_with_options_and_ranges(
                code,
                code_vaddr,
                ranges,
                self.options,
            )
        } else {
            litebox_syscall_rewriter::trap_all_syscalls_in_code_with_options(
                code,
                code_vaddr,
                self.options,
            )
        }
    }
}

impl<Platform: ShimPlatform> Task<Platform> {
    /// Returns the rewriter of the known code ranges mapped in the `len` bytes at `code`, or of
    /// all of them if the file could not be pre-scanned.
    ///
    /// The word right before `code`, if readable now, is passed to the rewriter, so that an x18
    /// site at the start that a `MOVPRFX` there prefixes is trapped. A `MOVPRFX` mapped there
    /// only after this rewrite is not re-checked.
    pub(super) fn code_rewriter(
        state: &ElfPatchState,
        code: UserPtrMut<u8>,
        len: usize,
    ) -> CodeRewriter {
        let ranges = state.arch.code_metadata.as_ref().and_then(|metadata| {
            let mut ranges = CodeScanRanges::default();
            for (position, file) in state.mapped_file_ranges(code.as_usize()..code.as_usize() + len)
            {
                let mapped = metadata.ranges_for_mapping(file.start as u64, file.len());
                ranges.append_at(position, &mapped.ok()?);
            }
            Some(ranges)
        });
        let preceding_word = code
            .as_usize()
            .checked_sub(size_of::<u32>())
            .and_then(|address| UserPtr::<u32>::from_usize(address).read_at_offset::<Platform>(0));
        CodeRewriter {
            ranges,
            options: crate::aarch64_rewrite_options().with_preceding_word(preceding_word),
        }
    }

    /// Pre-scans an unpatched file to size its runtime trampoline.
    ///
    /// Returns the arch state and the page-aligned trampoline capacity. Falls
    /// back to one page (with trap fallback on exhaustion) if scanning fails.
    pub(super) fn plan_runtime_trampoline(
        file: &MappedFile<'_, Platform>,
        _ehdr: &FileHeader64<LittleEndian>,
        file_size: u64,
    ) -> Result<(ArchPatchState, usize), ElfPatchInit> {
        let scanned = (|| {
            let file_size = usize::try_from(file_size).map_err(|_| Errno::EOVERFLOW)?;
            let word_len = file_size.div_ceil(8);
            let mut words = u64::new_vec_zeroed(word_len).map_err(|_| Errno::ENOMEM)?;
            let bytes = zerocopy::IntoBytes::as_mut_bytes(words.as_mut_slice());
            read_file_exact_at(file, &mut bytes[..file_size], 0)?;
            let metadata = ElfCodeMetadata::parse_aligned_in_place(&mut words, file_size)
                .map_err(|_| Errno::ENOEXEC)?;
            let upper_bound = metadata
                .trampoline_size_upper_bound(
                    &zerocopy::IntoBytes::as_bytes(words.as_slice())[..file_size],
                    crate::aarch64_rewrite_options(),
                )
                .ok();
            Ok((metadata, upper_bound))
        })();
        let (metadata, upper_bound) = match scanned {
            Ok(scanned) => scanned,
            Err(error @ Errno::EBADF) => return Err(ElfPatchInit::ReadFailed(error)),
            Err(_) => {
                litebox_util_log::warn!(
                    "AArch64 ELF pre-scan unavailable; using one-page trampoline with trap fallback"
                );
                return Ok((ArchPatchState::default(), PAGE_SIZE));
            }
        };
        let (executable_bytes, identified_bytes) = metadata.coverage_bytes();
        let initial_cursor = litebox_trampoline::TRAMPOLINE_ENTRY_POINT_BYTES
            .checked_next_multiple_of(litebox_trampoline::TRAMPOLINE_CURSOR_ALIGN);
        // Round up to at least one page; a zero estimate would otherwise
        // read as "no runtime trampoline" and force trap fallback.
        let capacity = upper_bound
            .zip(initial_cursor)
            .and_then(|(bound, cursor)| bound.checked_add(cursor))
            .and_then(|bound| bound.max(PAGE_SIZE).checked_next_multiple_of(PAGE_SIZE))
            .unwrap_or(PAGE_SIZE);
        if upper_bound.is_none() {
            litebox_util_log::warn!(
                "AArch64 trampoline size estimate unavailable; using one-page trampoline with trap fallback"
            );
        }
        litebox_util_log::debug!(
            executable_bytes:? = executable_bytes,
            identified_bytes:? = identified_bytes,
            trampoline_upper_bound:? = upper_bound,
            trampoline_capacity:? = capacity;
            "pre-scanned AArch64 ELF for runtime rewriting"
        );
        let arch = ArchPatchState {
            trampoline_invalidated: false,
            code_metadata: Some(metadata),
        };
        Ok((arch, capacity))
    }

    /// Applies `request`, excluding AOT trampolines placed inside their load spans,
    /// so that loader reprotection of the holes cannot clobber them.
    /// Runtime trampolines are outside the span and are not excluded.
    pub(crate) fn mprotect_around_trampolines(
        &self,
        request: MprotectRequest,
    ) -> Result<(), Errno> {
        let range = request.range();
        let excluded: Vec<Range<usize>> = {
            let cache = self.global.elf_patch_cache.lock();
            cache
                .values()
                .filter(|state| {
                    !state.arch.trampoline_invalidated
                        && state.trampoline_mapped
                        && state.trampoline_mapped_len > 0
                })
                .filter_map(|state| {
                    let addr = state.trampoline_addr;
                    let range = addr..addr.saturating_add(state.trampoline_mapped_len);
                    let span = state.load_span.as_ref()?;
                    (range.start >= span.start && range.end <= span.end).then_some(range)
                })
                .collect()
        };

        // Trampolines occupy whole pages, so every remaining piece is page-aligned.
        // Exclusions may consume the whole request, leaving no protection change.
        for sub in subtract_ranges(range, &excluded) {
            self.global.mm.mprotect(request.subrange(sub))?;
        }
        Ok(())
    }
}

/// Returns `range` minus possibly unsorted, overlapping `excluded` ranges.
fn subtract_ranges(range: Range<usize>, excluded: &[Range<usize>]) -> Vec<Range<usize>> {
    let mut blocks: Vec<Range<usize>> = excluded
        .iter()
        .filter(|block| block.start < range.end && range.start < block.end)
        .cloned()
        .collect();
    blocks.sort_unstable_by_key(|block| (block.start, block.end));

    let mut out = Vec::new();
    let mut cursor = range.start;
    for block in blocks {
        if block.start > cursor {
            out.push(cursor..block.start);
        }
        cursor = cursor.max(block.end);
        if cursor >= range.end {
            return out;
        }
    }
    if cursor < range.end {
        out.push(cursor..range.end);
    }
    out
}

#[cfg(test)]
mod tests {
    /// Fail closed: an unpatched placeholder executes silently.
    mod trampoline_gates {
        use litebox::platform::SystemInfoProvider;
        use litebox_syscall_rewriter::RewriteOptions;
        use litebox_syscall_rewriter::patch_code_segment_with_options;
        use litebox_trampoline::{
            aarch64::GateMetadata, aarch64::classify_copied_gate_slot_for_host,
        };

        struct StubPlatform(Option<usize>);

        impl SystemInfoProvider for StubPlatform {
            fn get_syscall_entry_point(&self) -> usize {
                0
            }
            fn get_vdso_address(&self) -> Option<usize> {
                None
            }
            fn guest_thread_pointer_offset(&self) -> Option<usize> {
                self.0
            }
        }

        #[cfg(not(all(target_os = "linux", feature = "aarch64_pacga")))]
        fn unpatched_trampoline() -> alloc::vec::Vec<u8> {
            let options = crate::aarch64_rewrite_options();
            let mut code = 0xD53B_D049u32.to_le_bytes(); // MRS X9, TPIDR_EL0
            let (tramp, trapped) =
                patch_code_segment_with_options(&mut code, 0x1000, 0x400000, 0, options).unwrap();
            assert_eq!(trapped, []);
            let classified = classify_copied_gate_slot_for_host(
                &tramp[16..],
                0x400010,
                0x400010,
                options.target_host(),
            )
            .expect("emitted MRS slot must validate");
            assert!(matches!(
                classified.metadata(),
                GateMetadata::MrsTpidr { destination: 9 }
            ));
            tramp
        }

        #[test]
        fn x18_gate_matches_configured_policy() {
            // Emit x18 gates explicitly, independently of the runtime's mode.
            let options = crate::aarch64_rewrite_options();
            let mut code = 0xaa00_03f2u32.to_le_bytes(); // mov x18, x0
            let (mut trampoline, trapped) = patch_code_segment_with_options(
                &mut code,
                0x1000,
                0x400000,
                0,
                RewriteOptions::new(options.target_host(), true),
            )
            .unwrap();
            assert_eq!(trapped, []);
            let before = trampoline.clone();
            let result =
                super::super::finalize_trampoline(&StubPlatform(Some(96)), &mut trampoline);
            if options.virtualizes_x18() {
                result.unwrap();
                assert!(matches!(
                    classify_copied_gate_slot_for_host(
                        &trampoline[16..],
                        0x400010,
                        0x400010,
                        options.target_host(),
                    )
                    .unwrap()
                    .metadata(),
                    GateMetadata::X18 { .. }
                ));
            } else {
                assert!(result.is_err());
                assert_eq!(trampoline, before);
            }
        }

        #[test]
        #[cfg(all(target_os = "linux", feature = "aarch64_pacga"))]
        fn native_runtime_checks_thread_pointer_offsets_without_platform_offset() {
            let mut code = 0xD53B_D049u32.to_le_bytes(); // MRS X9, TPIDR_EL0
            let (mut trampoline, trapped) = patch_code_segment_with_options(
                &mut code,
                0x1000,
                0x400000,
                0,
                RewriteOptions::new(litebox_trampoline::TargetHost::Linux, false),
            )
            .unwrap();
            assert_eq!(trapped, []);
            let before = trampoline.clone();
            let error = super::super::finalize_trampoline(&StubPlatform(None), &mut trampoline)
                .unwrap_err();
            assert!(error.contains("--native-tpidr-el0"), "{error}");
            assert_eq!(trampoline, before);

            // Already finalized gates are not evidence of an ordinary AOT mismatch.
            litebox_trampoline::aarch64::finalize_trampoline_gates(&mut trampoline, 96).unwrap();
            let finalized = trampoline.clone();
            super::super::finalize_trampoline(&StubPlatform(None), &mut trampoline).unwrap();
            assert_eq!(trampoline, finalized);

            let mut code = 0xd400_0001u32.to_le_bytes(); // svc #0
            let (mut native_trampoline, trapped) = patch_code_segment_with_options(
                &mut code,
                0x1000,
                0x400000,
                0,
                crate::aarch64_rewrite_options(),
            )
            .unwrap();
            assert_eq!(trapped, []);
            let before = native_trampoline.clone();
            super::super::finalize_trampoline(&StubPlatform(None), &mut native_trampoline).unwrap();
            assert_eq!(native_trampoline, before);
        }

        #[test]
        fn the_runtime_paths_argument_shape_produces_installable_gates() {
            const TRAMPOLINE_BASE: u64 = 0x40_0000;
            const SYSCALL_ENTRY: u64 = 0xDEAD_0000;
            let options = crate::aarch64_rewrite_options();
            let mut code = 0xD400_0001u32.to_le_bytes(); // SVC #0
            let (mut stubs, trapped) = patch_code_segment_with_options(
                &mut code,
                0x1000,
                TRAMPOLINE_BASE,
                SYSCALL_ENTRY,
                options,
            )
            .unwrap();
            assert_eq!(trapped, []);
            assert_eq!(
                u64::from_le_bytes(stubs[..8].try_into().unwrap()),
                SYSCALL_ENTRY
            );
            super::super::finalize_trampoline(&StubPlatform(Some(96)), &mut stubs).unwrap();
            assert!(matches!(
                classify_copied_gate_slot_for_host(
                    &stubs[16..],
                    TRAMPOLINE_BASE + 16,
                    TRAMPOLINE_BASE + 16,
                    options.target_host(),
                )
                .unwrap()
                .metadata(),
                GateMetadata::Svc
            ));
            let mut code = 0xD400_0001u32.to_le_bytes();
            assert!(
                patch_code_segment_with_options(
                    &mut code,
                    0x1000,
                    TRAMPOLINE_BASE + 8,
                    TRAMPOLINE_BASE,
                    options,
                )
                .is_err()
            );
        }

        #[test]
        #[cfg(not(all(target_os = "linux", feature = "aarch64_pacga")))]
        fn a_supplied_offset_is_accepted() {
            let mut tramp = unpatched_trampoline();
            super::super::finalize_trampoline(&StubPlatform(Some(96)), &mut tramp).unwrap();
            if crate::aarch64_rewrite_options().target_host()
                == litebox_trampoline::TargetHost::Linux
            {
                assert_eq!(
                    litebox_trampoline::aarch64::find_guest_tpidr_placeholder(&tramp),
                    None
                );
            }
        }

        #[test]
        #[cfg(not(all(target_os = "linux", feature = "aarch64_pacga")))]
        fn a_platform_with_no_offset_is_refused() {
            let mut tramp = unpatched_trampoline();
            let before = tramp.clone();
            let err =
                super::super::finalize_trampoline(&StubPlatform(None), &mut tramp).unwrap_err();
            assert!(err.contains("no guest thread-pointer offset"), "{err}");
            assert_eq!(tramp, before);
        }

        #[test]
        #[cfg(not(all(target_os = "linux", feature = "aarch64_pacga")))]
        fn an_offset_no_gate_can_encode_is_refused() {
            let mut tramp = unpatched_trampoline();
            let before = tramp.clone();
            let err =
                super::super::finalize_trampoline(&StubPlatform(Some(4)), &mut tramp).unwrap_err();
            assert!(err.contains("failed to patch"), "{err}");
            assert_eq!(tramp, before);
        }
    }

    #[test]
    fn subtract_ranges_yields_every_unowned_subrange() {
        use super::subtract_ranges;
        use core::ops::Range;

        fn r(start: usize, end: usize) -> Range<usize> {
            start..end
        }

        assert_eq!(
            subtract_ranges(r(0x1000, 0x3000), &[]),
            alloc::vec![r(0x1000, 0x3000)]
        );

        assert_eq!(
            subtract_ranges(r(0x1000, 0x3000), &[r(0x1000, 0x2000)]),
            alloc::vec![r(0x2000, 0x3000)]
        );
        assert_eq!(
            subtract_ranges(r(0x1000, 0x3000), &[r(0x2000, 0x3000)]),
            alloc::vec![r(0x1000, 0x2000)]
        );

        assert_eq!(
            subtract_ranges(r(0x1000, 0x4000), &[r(0x2000, 0x3000)]),
            alloc::vec![r(0x1000, 0x2000), r(0x3000, 0x4000)]
        );

        assert_eq!(
            subtract_ranges(r(0x1000, 0x3000), &[r(0x0000, 0x9000)]),
            alloc::vec![]
        );

        assert_eq!(
            subtract_ranges(r(0x1000, 0x5000), &[r(0x3000, 0x4000), r(0x2000, 0x3500)]),
            alloc::vec![r(0x1000, 0x2000), r(0x4000, 0x5000)]
        );

        assert_eq!(
            subtract_ranges(r(0x1000, 0x2000), &[r(0x5000, 0x6000)]),
            alloc::vec![r(0x1000, 0x2000)]
        );
    }
}
