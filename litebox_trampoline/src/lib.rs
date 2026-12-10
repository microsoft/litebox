// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Binary-format-independent trampoline ABI, construction and validation.
#![no_std]
extern crate alloc;

pub mod aarch64;
pub mod riscv64;
use alloc::string::String;
use core::ops::Range;
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout,
    byteorder::{LittleEndian, U64},
};

/// Errors constructing or validating a trampoline.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("address overflow: {0}")]
    AddressOverflow(String),
    #[error("failed to patch trampoline: {0}")]
    TrampolinePatchFailure(String),
    #[error("unsupported executable: {0}")]
    UnsupportedExecutable(String),
}

/// Result of a trampoline operation.
pub type Result<T> = core::result::Result<T, Error>;

// Persisted image ABI.

/// The magic bytes used to identify the trampoline data.
/// This is checked by the loader to verify that the trampoline is valid.
pub const TRAMPOLINE_MAGIC: &[u8; 8] = b"LITEBOX0";

/// Required file alignment of the appended trampoline payload.
pub const TRAMPOLINE_FILE_ALIGNMENT: usize = 0x1000;

/// On-disk 64-bit footer, with explicitly little-endian fields.
/// `vaddr` is a virtual address for ELF/Mach-O and an RVA for PE.
///
/// For an RV64 `ET_DYN` file, `vaddr` is relative to the load bias and taken
/// modulo 2^64. The rewriter places such a trampoline below the image when
/// every site reaches it there, at `page_align_down(lowest PT_LOAD p_vaddr) -
/// page_round_up(trampoline_size)`, so that its pages end where the image's
/// first page starts. That is "negative", with the top bit set, when the
/// lowest `PT_LOAD` starts at 0. Otherwise it goes past the image's end, as
/// for `ET_EXEC`, whose `vaddr` is absolute. If neither placement reaches
/// every site, the file gets both trampolines (see [`TRAMPOLINE_PAIR_MAGIC`]).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable, KnownLayout)]
pub struct TrampolineHeader64 {
    pub magic: [u8; 8],
    pub file_offset: U64<LittleEndian>,
    pub vaddr: U64<LittleEndian>,
    pub trampoline_size: U64<LittleEndian>,
}

/// Size of one footer header; a two-trampoline footer has two.
pub const TRAMPOLINE_HEADER_SIZE: usize = size_of::<TrampolineHeader64>();

/// The magic bytes of both headers of a two-trampoline footer.
///
/// Only RV64 `ET_DYN` files use it, when no single trampoline, below the image
/// or past its end, is in reach of every patch site (`jal` reaches ±1 MiB, and
/// a compressed site that can't be widened only `c.j`'s ±2 KiB): a trampoline
/// below the image serves the sites that reach it and one past its end the
/// others. The file then ends
/// with `[lower code][zero padding][upper code][lower header][upper header]`.
/// Both code blocks start at page-aligned file offsets, the upper one at the
/// first page boundary after the lower one, and it immediately precedes the
/// headers. Both trampolines are nonempty, and the lower one's pages lie below
/// the upper one's.
///
/// [`decode_trampoline_header`] rejects it as an unsupported version, so only
/// loaders using [`decode_trampoline_footer`] accept such files.
pub const TRAMPOLINE_PAIR_MAGIC: &[u8; 8] = b"LITEBOX1";

/// Most bytes a footer can take: how many to read from the end of a file for
/// [`decode_trampoline_footer`].
pub const TRAMPOLINE_FOOTER_MAX_SIZE: usize = 2 * TRAMPOLINE_HEADER_SIZE;

/// A decoded footer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrampolineFooter {
    /// A [`TRAMPOLINE_MAGIC`] header, for one trampoline, possibly empty.
    Single(TrampolineHeader64),
    /// Two [`TRAMPOLINE_PAIR_MAGIC`] headers, the lower trampoline's first.
    Pair([TrampolineHeader64; 2]),
}

impl TrampolineFooter {
    /// The footer's size at the end of the file.
    pub fn size(&self) -> usize {
        self.headers().len() * TRAMPOLINE_HEADER_SIZE
    }

    /// The headers, in file order.
    pub fn headers(&self) -> &[TrampolineHeader64] {
        match self {
            Self::Single(header) => core::slice::from_ref(header),
            Self::Pair(headers) => headers,
        }
    }
}

/// Errors decoding the shared footer, independent of image admission policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrampolineHeaderError {
    /// The footer has the LiteBox prefix but an unsupported version.
    UnsupportedVersion,
    /// The encoding or the loader's interpretation of its fields is invalid.
    Malformed,
}

/// Decode a complete 32-byte footer with little-endian fields.
/// Returns `None` for non-LiteBox data. Alignment, mapping bounds and the
/// interpretation of an empty footer are checked by the image loader.
///
/// # Errors
/// Rejects unsupported LiteBox versions and unsupported footer lengths.
pub fn decode_trampoline_header(
    bytes: &[u8],
) -> core::result::Result<Option<TrampolineHeader64>, TrampolineHeaderError> {
    let header =
        TrampolineHeader64::read_from_bytes(bytes).map_err(|_| TrampolineHeaderError::Malformed)?;
    if header.magic == *TRAMPOLINE_MAGIC {
        Ok(Some(header))
    } else if header.magic.starts_with(b"LITEBOX") {
        Err(TrampolineHeaderError::UnsupportedVersion)
    } else {
        Ok(None)
    }
}

/// Decode the footer that ends `tail`, which holds the last
/// `min(file size, TRAMPOLINE_FOOTER_MAX_SIZE)` bytes of a file.
/// Returns `None` for non-LiteBox data. As for [`decode_trampoline_header`],
/// the layout is checked by the image loader.
///
/// # Errors
/// Rejects unsupported LiteBox versions and a pair header without its partner.
pub fn decode_trampoline_footer(
    tail: &[u8],
) -> core::result::Result<Option<TrampolineFooter>, TrampolineHeaderError> {
    let Some(last_start) = tail.len().checked_sub(TRAMPOLINE_HEADER_SIZE) else {
        return Ok(None);
    };
    let last = &tail[last_start..];
    if !last.starts_with(TRAMPOLINE_PAIR_MAGIC) {
        return Ok(decode_trampoline_header(last)?.map(TrampolineFooter::Single));
    }
    let first = last_start
        .checked_sub(TRAMPOLINE_HEADER_SIZE)
        .and_then(|first_start| {
            TrampolineHeader64::read_from_bytes(&tail[first_start..last_start]).ok()
        })
        .filter(|first| first.magic == *TRAMPOLINE_PAIR_MAGIC)
        .ok_or(TrampolineHeaderError::Malformed)?;
    let last =
        TrampolineHeader64::read_from_bytes(last).map_err(|_| TrampolineHeaderError::Malformed)?;
    Ok(Some(TrampolineFooter::Pair([first, last])))
}

// Host conventions and runtime entry ABI.

/// Host operating system whose TLS and register conventions AArch64 gates use.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TargetHost {
    /// Linux, using `TPIDR_EL0` as the host per-thread anchor.
    #[default]
    Linux,
    /// macOS, using `TPIDRRO_EL0` as the host anchor. Guest x18 is virtualized.
    MacOs,
    /// Experimental Windows emission using physical `x18` as the host anchor.
    /// No in-tree AArch64 Windows runtime consumes these artifacts.
    Windows,
}

/// Callback-slot bytes the caller must populate; zero when emitted inline.
#[cfg(target_arch = "x86_64")]
pub const TRAMPOLINE_ENTRY_POINT_BYTES: usize = size_of::<u64>();
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub const TRAMPOLINE_ENTRY_POINT_BYTES: usize = 0;

/// Alignment every write cursor into a trampoline must satisfy.
#[cfg(target_arch = "x86_64")]
pub const TRAMPOLINE_CURSOR_ALIGN: usize = 1;
#[cfg(target_arch = "aarch64")]
pub const TRAMPOLINE_CURSOR_ALIGN: usize = aarch64::GATE_ALIGNMENT;
#[cfg(target_arch = "riscv64")]
pub const TRAMPOLINE_CURSOR_ALIGN: usize = 4;

/// Furthest preferred trampoline base from the code segment.
///
/// AArch64 runtime reservations may exceed the nominal tail margin; each gate
/// performs its own reach check.
#[cfg(target_arch = "x86_64")]
pub const MAX_TRAMPOLINE_DISPLACEMENT: usize = 0x7FFF_0000;
#[cfg(target_arch = "aarch64")]
pub const MAX_TRAMPOLINE_DISPLACEMENT: usize = 0x07FF_0000;
/// Leave a page of margin within the signed 21-bit range of `jal`.
#[cfg(target_arch = "riscv64")]
pub const MAX_TRAMPOLINE_DISPLACEMENT: usize = 0x000F_F000;

/// Length of the `JMP [RIP + disp32]` through which an x86-64 ELF trampoline enters the syscall
/// callback. The preceding `LEA RCX, [RIP + len]` points RCX, the callback's resume PC, just past it.
pub const X86_64_SYSCALL_ENTRY_JMP_LEN: u8 = 6;

/// Length of the guest instruction through which a rewritten Linux syscall enters the syscall
/// callback.
///
/// On x86-64 and AArch64 the callback's resume PC immediately follows this instruction.
/// Moving it back by this length, with the syscall's registers restored, reissues the syscall.
/// On x86-64 it is the ELF
/// trampoline's `JMP [RIP + disp32]`; on AArch64 it is the `B` that replaces the `SVC` in place.
#[cfg(target_arch = "x86_64")]
pub const SYSCALL_ENTRY_INSTRUCTION_LEN: usize = X86_64_SYSCALL_ENTRY_JMP_LEN as usize;
#[cfg(target_arch = "aarch64")]
pub const SYSCALL_ENTRY_INSTRUCTION_LEN: usize = aarch64::INSN_BYTES;
/// Length of the `jal` replacing `ecall` at the guest syscall site. To restart,
/// subtract this from the guest PC immediately after the original `ecall`.
/// Do not subtract it from the callback's `t0`: that points to the continuation
/// inside the gate, not to the next guest instruction.
#[cfg(target_arch = "riscv64")]
pub const SYSCALL_ENTRY_INSTRUCTION_LEN: usize = 4;

/// Conservative address bounds reachable from the entire nonempty code span.
///
/// A runtime trampoline's complete allocation must fit inside the returned
/// interval. Returns `None` if the span has no common reachable interval.
pub fn trampoline_allocation_range(code: Range<usize>) -> Option<Range<usize>> {
    let start = code.end.saturating_sub(MAX_TRAMPOLINE_DISPLACEMENT);
    let end = code.start.saturating_add(MAX_TRAMPOLINE_DISPLACEMENT);
    (code.start < code.end && start < end).then_some(start..end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn footer64_has_a_stable_little_endian_encoding() {
        assert_eq!(size_of::<TrampolineHeader64>(), 32);
        assert_eq!(align_of::<TrampolineHeader64>(), 1);
        let header = TrampolineHeader64 {
            magic: *TRAMPOLINE_MAGIC,
            file_offset: 0x1122_3344_5566_7788u64.into(),
            vaddr: 0x0123_4567_89ab_cdefu64.into(),
            trampoline_size: 0x0807_0605_0403_0201u64.into(),
        };
        let expected = [
            b'L', b'I', b'T', b'E', b'B', b'O', b'X', b'0', 0x88, 0x77, 0x66, 0x55, 0x44, 0x33,
            0x22, 0x11, 0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06, 0x07, 0x08,
        ];
        assert_eq!(header.as_bytes(), expected);
        assert_eq!(decode_trampoline_header(&expected), Ok(Some(header)));
        // A footer is at EOF, not necessarily at a naturally aligned address.
        let mut unaligned = Vec::from([0xff]);
        unaligned.extend_from_slice(&expected);
        assert_eq!(decode_trampoline_header(&unaligned[1..]), Ok(Some(header)));
    }

    #[test]
    fn footer_magic_version_and_length_are_checked() {
        let mut bytes = [0u8; 32];
        assert_eq!(decode_trampoline_header(&bytes), Ok(None));
        bytes[..8].copy_from_slice(TRAMPOLINE_MAGIC);
        let decoded = decode_trampoline_header(&bytes).unwrap().unwrap();
        assert_eq!(decoded.file_offset.get(), 0);
        assert_eq!(decoded.vaddr.get(), 0);
        assert_eq!(decoded.trampoline_size.get(), 0);
        bytes[7] = b'9';
        assert_eq!(
            decode_trampoline_header(&bytes),
            Err(TrampolineHeaderError::UnsupportedVersion)
        );
        bytes[0] = b'X';
        assert_eq!(decode_trampoline_header(&bytes), Ok(None));

        let mut bytes = [0u8; 40];
        bytes[..8].copy_from_slice(TRAMPOLINE_MAGIC);
        for length in 0..=bytes.len() {
            if length != 32 {
                assert_eq!(
                    decode_trampoline_header(&bytes[..length]),
                    Err(TrampolineHeaderError::Malformed)
                );
            }
        }
    }

    #[test]
    fn footer_pairs_need_both_headers() {
        let header = |magic: &[u8; 8], size: u64| TrampolineHeader64 {
            magic: *magic,
            file_offset: 0x1000u64.into(),
            vaddr: 0x2000u64.into(),
            trampoline_size: size.into(),
        };
        let (lower, upper) = (
            header(TRAMPOLINE_PAIR_MAGIC, 1),
            header(TRAMPOLINE_PAIR_MAGIC, 2),
        );
        let mut tail = Vec::from([0xff]);
        tail.extend_from_slice(lower.as_bytes());
        tail.extend_from_slice(upper.as_bytes());
        let pair = TrampolineFooter::Pair([lower, upper]);
        assert_eq!(decode_trampoline_footer(&tail), Ok(Some(pair)));
        assert_eq!(decode_trampoline_footer(&tail[1..]), Ok(Some(pair)));
        assert_eq!(pair.size(), TRAMPOLINE_FOOTER_MAX_SIZE);
        assert_eq!(
            decode_trampoline_header(upper.as_bytes()),
            Err(TrampolineHeaderError::UnsupportedVersion)
        );
        // An upper header alone, or after a single-trampoline header.
        assert_eq!(
            decode_trampoline_footer(&tail[33..]),
            Err(TrampolineHeaderError::Malformed)
        );
        let single = header(TRAMPOLINE_MAGIC, 1);
        tail[1..33].copy_from_slice(single.as_bytes());
        assert_eq!(
            decode_trampoline_footer(&tail),
            Err(TrampolineHeaderError::Malformed)
        );
        // A single-trampoline footer, after any bytes.
        tail[33..].copy_from_slice(single.as_bytes());
        assert_eq!(
            decode_trampoline_footer(&tail),
            Ok(Some(TrampolineFooter::Single(single)))
        );
        assert_eq!(decode_trampoline_footer(&tail[..31]), Ok(None));
    }
}
