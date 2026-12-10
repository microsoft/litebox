// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! ELF loader and mapper.
//!
//! Supports the following features:
//! * Parsing and mapping ELF binaries as the Linux kernel would when starting a
//!   new process, including both static and dynamic ELF binaries.
//! * Loading LiteBox trampoline code for syscall handling.

use alloc::vec::Vec;
use elf::file::FileHeader;
use litebox::{
    platform::{RawConstPointer as _, RawMutPointer as _, RawPointerProvider},
    utils::{ReinterpretSignedExt as _, TruncateExt as _},
};
use litebox_trampoline::{
    TRAMPOLINE_FOOTER_MAX_SIZE, TRAMPOLINE_HEADER_SIZE, TrampolineFooter, TrampolineHeader64,
    TrampolineHeaderError, decode_trampoline_footer,
};
use thiserror::Error;

use crate::{HOST_PAGE_SIZE, PAGE_SIZE, errno::Errno};

type Endian = elf::endian::LittleEndian;

/// The result of parsing the ELF file headers.
///
/// Can be used to map the ELF into memory.
#[derive(Debug)]
pub struct ElfParsedFile {
    header: FileHeader<Endian>,
    phdrs: Vec<u8>,
    trampoline: Option<TrampolineInfo>,
}

/// Information about the mapped ELF file. This is used to set up the process
/// after loading the executable.
pub struct MappingInfo {
    /// The base address where the ELF file is mapped.
    pub base_addr: usize,
    /// The program break (end of all mapped segments).
    pub brk: usize,
    /// The entry point, where execution begins.
    pub entry_point: usize,
    /// The mapped address of the program headers.
    pub phdrs_addr: usize,
    /// The number of program headers.
    pub num_phdrs: usize,
}

impl MappingInfo {
    /// Returns the size of each program header entry.
    pub fn phent_size(&self) -> usize {
        match CLASS {
            elf::file::Class::ELF32 => size_of::<elf::segment::Elf32_Phdr>(),
            elf::file::Class::ELF64 => size_of::<elf::segment::Elf64_Phdr>(),
        }
    }
}

#[derive(Debug)]
struct TrampolineInfo {
    /// Where the trampolines' code lies in the file and in memory; never empty.
    layouts: TrampolineLayouts,
    /// The entry point to jump to in the trampoline.
    syscall_entry_point: usize,
}

/// Address space left free past an unpatched ELF image for its runtime trampoline.
pub const RUNTIME_TRAMPOLINE_RESERVATION_SIZE: usize = 0x100_0000; // 16 MiB

/// Address range kept free past an unpatched ELF image for its runtime trampoline.
///
/// `load_end` is the relocated end of the image's highest `PT_LOAD`. The loader starts `brk`
/// past this range and the runtime rewriter prefers its start for the trampoline, so the
/// trampoline does not cap upward heap growth. Returns `None` on overflow.
pub fn runtime_trampoline_reservation(load_end: usize) -> Option<core::ops::Range<usize>> {
    let start = load_end.checked_next_multiple_of(HOST_PAGE_SIZE)?;
    Some(start..start.checked_add(RUNTIME_TRAMPOLINE_RESERVATION_SIZE)?)
}

/// Location of one LiteBox trampoline's code, as described by a validated footer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrampolineLayout {
    /// File offset of the trampoline code.
    pub file_offset: u64,
    /// Virtual address of the trampoline code.
    ///
    /// For `ET_DYN`, it is relative to the load bias (where `p_vaddr` 0 is loaded) and is
    /// negative for a trampoline placed below an image whose lowest `PT_LOAD` is at 0. For
    /// `ET_EXEC`, it is absolute, and a valid file never has a nonempty trampoline at a
    /// negative one. The footer stores it as a 64-bit two's-complement value.
    pub vaddr: isize,
    /// Size of the trampoline code; zero if the rewriter found nothing to patch.
    pub size: usize,
}

impl TrampolineLayout {
    fn from_header(header: &TrampolineHeader64) -> Result<Self, TrampolineHeaderError> {
        Ok(Self {
            file_offset: header.file_offset.get(),
            vaddr: isize::try_from(header.vaddr.get().reinterpret_as_signed())
                .map_err(|_| TrampolineHeaderError::Malformed)?,
            size: usize::try_from(header.trampoline_size.get())
                .map_err(|_| TrampolineHeaderError::Malformed)?,
        })
    }

    /// The pages the trampoline occupies, relative like [`Self::vaddr`].
    ///
    /// `None` if the range is not representable, which [`parse_trampoline_footer`] rules out.
    pub fn page_range(&self) -> Option<core::ops::Range<isize>> {
        let len = self.size.checked_next_multiple_of(PAGE_SIZE)?;
        Some(self.vaddr..self.vaddr.checked_add_unsigned(len)?)
    }

    /// Whether a nonempty trampoline starts below `load_start`, the page-aligned `p_vaddr` of
    /// the image's lowest `PT_LOAD`.
    pub fn is_below_image(&self, load_start: usize) -> bool {
        self.size > 0
            && usize::try_from(self.vaddr)
                .ok()
                .is_none_or(|start| start < load_start)
    }

    /// Whether the trampoline's code is nonempty and starts at page-aligned file and virtual
    /// addresses, and its pages are representable, so that later address arithmetic cannot
    /// wrap.
    fn is_well_formed(&self) -> bool {
        self.size > 0
            && self.file_offset.is_multiple_of(PAGE_SIZE as u64)
            && self.vaddr.unsigned_abs().is_multiple_of(PAGE_SIZE)
            && self.page_range().is_some()
    }

    /// The file offset where the trampoline code ends.
    fn code_end(&self) -> Option<u64> {
        self.file_offset.checked_add(self.size as u64)
    }

    /// Checks the placement of a single trampoline against an image of type `e_type` whose
    /// lowest `PT_LOAD` starts at the page-aligned `load_start`.
    ///
    /// An empty trampoline is always valid. A nonempty `ET_EXEC` one must not be negative, and
    /// an `ET_DYN` one below the image must end at or below `load_start`, so that it overlaps
    /// no `PT_LOAD` page.
    fn placement_is_valid(&self, e_type: u16, load_start: usize) -> bool {
        if self.size == 0 {
            return true;
        }
        let Some(pages) = self.page_range() else {
            return false;
        };
        if e_type != elf::abi::ET_DYN {
            return pages.start >= 0;
        }
        !self.is_below_image(load_start)
            || usize::try_from(pages.end)
                .ok()
                .is_none_or(|end| end <= load_start)
    }
}

/// The LiteBox trampolines described by a validated footer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrampolineLayouts {
    /// One trampoline, from a [`litebox_trampoline::TRAMPOLINE_MAGIC`] footer; empty if
    /// the rewriter found nothing to patch.
    Single(TrampolineLayout),
    /// Two nonempty trampolines, from a [`litebox_trampoline::TRAMPOLINE_PAIR_MAGIC`]
    /// footer: one below the image and one past its end, the lower one first.
    ///
    /// Only RISC-V rewriters emit them. On architectures whose trampolines start with a
    /// callback slot for the syscall entry point, each trampoline of a pair has its own.
    Pair([TrampolineLayout; 2]),
}

impl TrampolineLayouts {
    /// The trampolines, the lower one first.
    pub fn as_slice(&self) -> &[TrampolineLayout] {
        match self {
            Self::Single(layout) => core::slice::from_ref(layout),
            Self::Pair(layouts) => layouts,
        }
    }

    /// Whether there is no trampoline code, because the rewriter found nothing to patch.
    pub fn is_empty(&self) -> bool {
        self.as_slice().iter().all(|layout| layout.size == 0)
    }

    /// Checks the trampolines' placement against an image of type `e_type` whose `PT_LOAD`
    /// pages span the page-aligned `image`, from the lowest one's start to the highest one's
    /// end.
    ///
    /// A single trampoline must not be negative if nonempty and `ET_EXEC`, and an `ET_DYN` one
    /// below the image must end at or below `image.start`. A pair's lower trampoline must end at
    /// or below `image.start`, and its upper one start at or past `image.end`, so that neither
    /// overlaps any `PT_LOAD` page. Neither may be negative for `ET_EXEC`.
    pub fn placement_is_valid(&self, e_type: u16, image: &core::ops::Range<usize>) -> bool {
        match self {
            Self::Single(layout) => layout.placement_is_valid(e_type, image.start),
            Self::Pair([lower, upper]) => {
                let (Some(lower), Some(upper)) = (lower.page_range(), upper.page_range()) else {
                    return false;
                };
                (e_type == elf::abi::ET_DYN || lower.start >= 0)
                    && usize::try_from(lower.end)
                        .ok()
                        .is_none_or(|end| end <= image.start)
                    && usize::try_from(upper.start).is_ok_and(|start| start >= image.end)
            }
        }
    }
}

/// Decodes and validates the LiteBox trampoline footer at the end of a `file_size`-byte file.
///
/// `tail` must hold the file's last `min(file_size, TRAMPOLINE_FOOTER_MAX_SIZE)` bytes; see
/// [`decode_trampoline_footer`]. A single trampoline's file ends with
/// `[ELF][padding][trampoline code][header]`. A pair's ends with
/// `[ELF][padding][lower code][padding][upper code][lower header][upper header]`, where both
/// code blocks start at page-aligned file offsets, the upper one at the first page boundary
/// past the lower one.
///
/// Returns `Ok(None)` if the file does not end with a LiteBox footer. The trampolines'
/// placement relative to the image is checked by [`TrampolineLayouts::placement_is_valid`].
pub fn parse_trampoline_footer(
    tail: &[u8],
    file_size: u64,
) -> Result<Option<TrampolineLayouts>, TrampolineHeaderError> {
    let Some(footer) = decode_trampoline_footer(tail)? else {
        return Ok(None);
    };
    let footer_offset = file_size
        .checked_sub(footer.size() as u64)
        .ok_or(TrampolineHeaderError::Malformed)?;
    let (layouts, valid) = match footer {
        TrampolineFooter::Single(header) => {
            let layout = TrampolineLayout::from_header(&header)?;
            // The trampoline code must immediately precede the header.
            let valid = layout.size == 0
                || (layout.is_well_formed() && layout.code_end() == Some(footer_offset));
            (TrampolineLayouts::Single(layout), valid)
        }
        TrampolineFooter::Pair([lower, upper]) => {
            let lower = TrampolineLayout::from_header(&lower)?;
            let upper = TrampolineLayout::from_header(&upper)?;
            let valid = lower.is_well_formed()
                && upper.is_well_formed()
                // The upper code starts at the first page past the lower one and
                // immediately precedes the headers.
                && lower
                    .size
                    .checked_next_multiple_of(PAGE_SIZE)
                    .and_then(|len| lower.file_offset.checked_add(len as u64))
                    == Some(upper.file_offset)
                && upper.code_end() == Some(footer_offset)
                && lower
                    .page_range()
                    .zip(upper.page_range())
                    .is_some_and(|(lower, upper)| lower.end <= upper.start);
            (TrampolineLayouts::Pair([lower, upper]), valid)
        }
    };
    if valid {
        Ok(Some(layouts))
    } else {
        Err(TrampolineHeaderError::Malformed)
    }
}

const CLASS: elf::file::Class = if cfg!(target_pointer_width = "64") {
    elf::file::Class::ELF64
} else {
    elf::file::Class::ELF32
};

const MACHINE: u16 = if cfg!(target_arch = "x86_64") {
    elf::abi::EM_X86_64
} else if cfg!(target_arch = "aarch64") {
    elf::abi::EM_AARCH64
} else if cfg!(target_arch = "riscv64") {
    elf::abi::EM_RISCV
} else {
    panic!("unsupported arch")
};

/// Whether a trampoline's first 8 bytes are a slot for the syscall entry
/// point. RV64 trampolines start with a gate instead: gates read the entry
/// point from the runtime's thread-local block.
const TRAMPOLINE_CALLBACK_SLOT: bool = !cfg!(target_arch = "riscv64");

fn page_align_down(address: usize) -> usize {
    address & !(PAGE_SIZE - 1)
}

fn page_align_up(len: usize) -> Option<usize> {
    len.checked_next_multiple_of(PAGE_SIZE)
}

/// The pages `layout`'s trampoline occupies in an image loaded at `base_addr`, if representable.
fn layout_page_range(
    layout: &TrampolineLayout,
    base_addr: usize,
) -> Option<core::ops::Range<usize>> {
    let pages = layout.page_range()?;
    Some(base_addr.checked_add_signed(pages.start)?..base_addr.checked_add_signed(pages.end)?)
}

/// Errors that can occur when parsing an ELF file.
#[derive(Debug, Error)]
pub enum ElfParseError<E> {
    #[error("ELF parsing error")]
    Elf(#[from] elf::parse::ParseError),
    #[error("Bad ELF format")]
    BadFormat,
    #[error("I/O error")]
    Io(#[source] E),
    #[error("Bad trampoline section")]
    BadTrampoline,
    #[error("Invalid trampoline version")]
    BadTrampolineVersion,
    #[error("Binary not patched for syscall rewriting")]
    UnpatchedBinary,
    #[error("Unsupported ELF type")]
    UnsupportedType,
    #[error("Bad interpreter")]
    BadInterp,
}

impl<E: Into<Errno>> From<ElfParseError<E>> for Errno {
    fn from(value: ElfParseError<E>) -> Self {
        match value {
            ElfParseError::Elf(_)
            | ElfParseError::BadFormat
            | ElfParseError::BadTrampoline
            | ElfParseError::BadTrampolineVersion
            | ElfParseError::UnpatchedBinary
            | ElfParseError::BadInterp
            | ElfParseError::UnsupportedType => Errno::ENOEXEC,
            ElfParseError::Io(err) => err.into(),
        }
    }
}

/// Errors that can occur when mapping an ELF file into memory.
#[derive(Debug, Error)]
pub enum ElfLoadError<E> {
    #[error("Memory mapping error")]
    Map(#[source] E),
    #[error("Invalid program header")]
    InvalidProgramHeader,
    #[error("Invalid trampoline version")]
    InvalidTrampolineVersion,
    #[error(transparent)]
    Fault(#[from] Fault),
}

impl<E: Into<Errno>> From<ElfLoadError<E>> for Errno {
    fn from(value: ElfLoadError<E>) -> Self {
        match value {
            ElfLoadError::InvalidProgramHeader | ElfLoadError::InvalidTrampolineVersion => {
                Errno::ENOEXEC
            }
            ElfLoadError::Fault(Fault) => Errno::EFAULT,
            ElfLoadError::Map(err) => err.into(),
        }
    }
}

impl ElfParsedFile {
    /// Parse an ELF file from the given file.
    pub fn parse<F: ReadAt>(file: &mut F) -> Result<Self, ElfParseError<F::Error>> {
        let mut buf = [0u8; size_of::<elf::file::Elf64_Ehdr>()];
        file.read_at(0, &mut buf).map_err(ElfParseError::Io)?;
        let ident = elf::file::parse_ident::<Endian>(&buf)?;
        if ident.1 != CLASS {
            return Err(ElfParseError::BadFormat);
        }
        let header = elf::file::FileHeader::parse_tail(ident, &buf[elf::abi::EI_NIDENT..])?;

        if header.e_type != elf::abi::ET_EXEC && header.e_type != elf::abi::ET_DYN {
            return Err(ElfParseError::UnsupportedType);
        }

        if header.e_machine != MACHINE {
            return Err(ElfParseError::UnsupportedType);
        }

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        if header.e_type != elf::abi::ET_DYN {
            // Darwin's reserved low address range cannot be replaced, so only relocatable ELFs are supported.
            return Err(ElfParseError::UnsupportedType);
        }

        // Read the program headers.
        let phent_size = if cfg!(target_pointer_width = "64") {
            size_of::<elf::segment::Elf64_Phdr>()
        } else {
            size_of::<elf::segment::Elf32_Phdr>()
        };
        if header.e_phnum == 0 || usize::from(header.e_phentsize) != phent_size {
            return Err(ElfParseError::BadFormat);
        }
        // Limit to 64KB of program headers.
        let phdr_size: u16 = header
            .e_phentsize
            .checked_mul(header.e_phnum)
            .ok_or(ElfParseError::BadFormat)?;

        let mut phdrs = alloc::vec![0u8; usize::from(phdr_size)];
        file.read_at(header.e_phoff, &mut phdrs)
            .map_err(ElfParseError::Io)?;

        // Callers use parsing as the recoverable exec preflight before replacing the old image.
        let table = elf::segment::SegmentTable::new(header.endianness, CLASS, &phdrs);
        for ph in table.iter().filter(|ph| ph.p_type == elf::abi::PT_LOAD) {
            if ph.p_filesz > ph.p_memsz
                || ph.p_vaddr.checked_add(ph.p_memsz).is_none()
                || ph.p_offset.checked_add(ph.p_filesz).is_none()
            {
                return Err(ElfParseError::BadFormat);
            }
        }

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            // Reject LOADs that overlap after guest-page alignment.
            let mut ranges = alloc::vec::Vec::new();
            let table = elf::segment::SegmentTable::new(header.endianness, CLASS, &phdrs);
            for ph in table
                .iter()
                .filter(|ph| ph.p_type == elf::abi::PT_LOAD && ph.p_memsz != 0)
            {
                let page = PAGE_SIZE as u64;
                let end = ph
                    .p_vaddr
                    .checked_add(ph.p_memsz)
                    .and_then(|end| end.checked_next_multiple_of(page))
                    .ok_or(ElfParseError::BadFormat)?;
                let start = ph.p_vaddr & !(page - 1);
                if ph.p_offset % page != ph.p_vaddr % page
                    || ph.p_flags & (elf::abi::PF_W | elf::abi::PF_X)
                        == (elf::abi::PF_W | elf::abi::PF_X)
                    || ranges
                        .iter()
                        .any(|r: &core::ops::Range<u64>| r.start < end && start < r.end)
                {
                    return Err(ElfParseError::BadFormat);
                }
                ranges.push(start..end);
            }
        }

        Ok(ElfParsedFile {
            header,
            phdrs,
            trampoline: None,
        })
    }

    /// Returns `true` if a trampoline was parsed and will be mapped by `load()`.
    pub fn has_trampoline(&self) -> bool {
        self.trampoline.is_some()
    }

    /// The pages the trampoline occupies when this ELF is loaded at `base_addr`;
    /// a zero `base_addr` yields the load-address-relative range.
    ///
    /// `None` if the binary has no trampoline or, like [`Self::has_trampoline`],
    /// if [`Self::parse_trampoline`] has not run yet. Also `None` if the range is
    /// not representable at `base_addr`, such as for a trampoline at a negative
    /// address with a zero `base_addr`, and for a trampoline pair, which spans no single range.
    pub fn trampoline_page_range(&self, base_addr: usize) -> Option<core::ops::Range<usize>> {
        let TrampolineLayouts::Single(layout) = &self.trampoline.as_ref()?.layouts else {
            return None;
        };
        layout_page_range(layout, base_addr)
    }

    /// Parse the LiteBox trampoline data, if any.
    ///
    /// The trampoline footer is located at the end of the file, and describes
    /// either one trampoline or a pair of them; see [`parse_trampoline_footer`].
    /// Each trampoline's code starts at a page-aligned file offset before the footer.
    ///
    /// `syscall_entry_point` is the address of the syscall entry point to write
    /// into each trampoline's callback slot at map time. RV64 trampolines have
    /// no slot (their gates read the entry point from the runtime's thread-local
    /// block), but a nonzero value still enables them.
    pub fn parse_trampoline<F: ReadAt>(
        &mut self,
        file: &mut F,
        syscall_entry_point: usize,
    ) -> Result<(), ElfParseError<F::Error>> {
        if syscall_entry_point == 0 {
            // Platform running in kernel mode does not need trampoline
            // and may give zero as entry point.
            return Ok(());
        }

        let file_size = file.size().map_err(ElfParseError::Io)?;

        // File must be large enough to contain a footer.
        if file_size < TRAMPOLINE_HEADER_SIZE as u64 {
            // Too small for a trampoline footer — binary is unpatched.
            return Err(ElfParseError::UnpatchedBinary);
        }

        // Read the footer from the end of the file.
        let mut tail = [0u8; TRAMPOLINE_FOOTER_MAX_SIZE];
        let tail = &mut tail[..file_size.min(TRAMPOLINE_FOOTER_MAX_SIZE as u64).trunc()];
        file.read_at(file_size - tail.len() as u64, tail)
            .map_err(ElfParseError::Io)?;

        let layouts = match parse_trampoline_footer(tail, file_size) {
            Ok(Some(layouts)) => layouts,
            Ok(None) => return Err(ElfParseError::UnpatchedBinary),
            Err(TrampolineHeaderError::UnsupportedVersion) => {
                return Err(ElfParseError::BadTrampolineVersion);
            }
            Err(TrampolineHeaderError::Malformed) => return Err(ElfParseError::BadTrampoline),
        };

        // A zero size means the rewriter checked this binary and found no
        // syscall instructions.
        if layouts.is_empty() {
            return Ok(());
        }
        if !layouts.placement_is_valid(self.header.e_type, &self.load_page_span()) {
            return Err(ElfParseError::BadTrampoline);
        }

        self.trampoline = Some(TrampolineInfo {
            layouts,
            syscall_entry_point,
        });
        Ok(())
    }

    /// The pages spanned by the `PT_LOAD` segments, from the lowest one's start to the
    /// highest one's end, which saturates on overflow. Empty without any `PT_LOAD`.
    fn load_page_span(&self) -> core::ops::Range<usize> {
        let start = self
            .pt_loads()
            .map(|ph| page_align_down(ph.p_vaddr.trunc()))
            .min()
            .unwrap_or(0);
        let end = self
            .pt_loads()
            .map(|ph| {
                page_align_up(ph.p_vaddr.saturating_add(ph.p_memsz).trunc()).unwrap_or(usize::MAX)
            })
            .max()
            .unwrap_or(0);
        start..end
    }

    fn program_headers(
        &self,
    ) -> elf::parse::ParsingIterator<'_, Endian, elf::segment::ProgramHeader> {
        elf::parse::ParsingIterator::new(self.header.endianness, self.header.class, &self.phdrs)
    }

    /// Read the interpreter path, if any.
    #[expect(clippy::missing_panics_doc, reason = "cannot panic")]
    pub fn interp<F: ReadAt>(
        &self,
        file: &mut F,
    ) -> Result<Option<alloc::ffi::CString>, ElfParseError<F::Error>> {
        let Some(ph) = self
            .program_headers()
            .find(|ph| ph.p_type == elf::abi::PT_INTERP)
        else {
            return Ok(None);
        };
        // Bound the interpreter length like Linux.
        let len: usize = ph.p_filesz.trunc();
        if !(2..4096).contains(&len) {
            return Err(ElfParseError::BadInterp);
        }
        let mut buf = alloc::vec![0u8; len + 1];
        file.read_at(ph.p_offset, &mut buf[..len])
            .map_err(ElfParseError::Io)?;
        buf.truncate(
            buf.iter()
                .position(|&b| b == 0)
                .expect("we null terminated it at allocation time"),
        );
        Ok(Some(
            alloc::ffi::CString::new(buf).expect("truncated away null bytes"),
        ))
    }

    fn pt_loads(&self) -> impl Iterator<Item = elf::segment::ProgramHeader> + '_ {
        self.program_headers()
            .filter(|ph| ph.p_type == elf::abi::PT_LOAD)
    }

    /// Load the ELF file into memory.
    pub fn load<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        reserve_runtime_trampoline: bool,
    ) -> Result<MappingInfo, ElfLoadError<M::Error>> {
        let base_addr = if self.header.e_type == elf::abi::ET_DYN {
            // Find an aligned load address that will fit all PT_LOAD segments.
            let mut min = usize::MAX;
            let mut max = 0usize;
            let mut align = PAGE_SIZE;
            for ph in self.pt_loads() {
                min = min.min(ph.p_vaddr.trunc());
                max = max.max(
                    (ph.p_vaddr
                        .checked_add(ph.p_memsz)
                        .ok_or(ElfLoadError::InvalidProgramHeader)?)
                    .trunc(),
                );
                if ph.p_align.is_power_of_two() {
                    align = align.max(ph.p_align.trunc());
                }
            }
            // A trampoline below the load bias is reserved separately, below the image span.
            let mut below = 0;
            for layout in self
                .trampoline
                .iter()
                .flat_map(|trampoline| trampoline.layouts.as_slice())
            {
                let pages = layout
                    .page_range()
                    .ok_or(ElfLoadError::InvalidProgramHeader)?;
                below = below.max(pages.start.min(0).unsigned_abs());
                if let Ok(end) = usize::try_from(pages.end)
                    && end > 0
                {
                    min = min.min(usize::try_from(pages.start).unwrap_or(0));
                    max = max.max(end);
                }
            }
            let min = page_align_down(min);
            let max = max
                .checked_next_multiple_of(PAGE_SIZE)
                .ok_or(ElfLoadError::InvalidProgramHeader)?;
            let span = max
                .checked_sub(min)
                .ok_or(ElfLoadError::InvalidProgramHeader)?;
            if span == 0 {
                return Err(ElfLoadError::InvalidProgramHeader);
            }
            if below == 0 {
                mapper.reserve(span, align)
            } else {
                // Keep `MapMemory::reserve_with_prefix` from overflowing.
                below
                    .checked_next_multiple_of(align)
                    .and_then(|head| head.checked_add(span))
                    .ok_or(ElfLoadError::InvalidProgramHeader)?;
                mapper.reserve_with_prefix(below, span, align)
            }
            .map_err(ElfLoadError::Map)?
        } else {
            // For ET_EXEC, load at the fixed addresses specified in the ELF.
            0
        };

        let checked_add =
            |a: usize, b: usize| a.checked_add(b).ok_or(ElfLoadError::InvalidProgramHeader);
        let mut brk = 0;
        let mut phdrs_addr = 0;
        for ph in self.pt_loads() {
            let p_vaddr: usize = ph.p_vaddr.trunc();
            let p_memsz: usize = ph.p_memsz.trunc();
            let p_filesz: usize = ph.p_filesz.trunc();
            if p_memsz < p_filesz
                || p_vaddr.checked_add(p_memsz).is_none()
                || ph.p_offset.checked_add(ph.p_filesz).is_none()
            {
                return Err(ElfLoadError::InvalidProgramHeader);
            }
            let prot = Protection {
                read: true,
                write: (ph.p_flags & elf::abi::PF_W) != 0,
                execute: (ph.p_flags & elf::abi::PF_X) != 0,
            };
            let adjusted_vaddr = checked_add(base_addr, p_vaddr)?;
            let load_start = page_align_down(adjusted_vaddr);
            let file_end = page_align_up(checked_add(adjusted_vaddr, p_filesz)?)
                .ok_or(ElfLoadError::InvalidProgramHeader)?;
            let load_end = page_align_up(checked_add(adjusted_vaddr, p_memsz)?)
                .ok_or(ElfLoadError::InvalidProgramHeader)?;
            if file_end > load_start {
                // Map the file-backed portion.
                // `p_offset` should be co-aligned with `p_vaddr`. If it is not,
                // then `map_file` is expected to fail.
                let offset = ph
                    .p_offset
                    .wrapping_sub((adjusted_vaddr - load_start) as u64);
                mapper
                    .map_file(load_start, file_end - load_start, offset, &prot)
                    .map_err(ElfLoadError::Map)?;
                // Zero out the remaining part of the last page.
                //
                // The behavior here is not quite what you might expect. We zero
                // the remainder of the last page, even if that's beyond
                // `p_memsz`--this is necessary because common binaries seem to
                // depend on it. But we only do this if `p_memsz` is beyond
                // `p_filesz` and the segment is writable. This matches other
                // loaders' behavior, so it should be sufficient.
                if p_memsz > p_filesz && ph.p_flags & elf::abi::PF_W != 0 {
                    let unaligned_file_end = adjusted_vaddr + p_filesz;
                    if file_end > unaligned_file_end {
                        mem.zero(unaligned_file_end, file_end - unaligned_file_end)?;
                    }
                }
            }
            if load_end > file_end {
                // Map the zero-filled portion.
                mapper
                    .map_zero(file_end, load_end - file_end, &prot)
                    .map_err(ElfLoadError::Map)?;
            }

            // Update the end address of the last PT_LOAD segment.
            brk = brk.max(load_end);

            // Track the location of the program headers in memory; this is used
            // for `AT_PHDR`.
            if ph.p_offset <= self.header.e_phoff && self.header.e_phoff < ph.p_offset + ph.p_filesz
            {
                let offset_in_segment: usize = (self.header.e_phoff - ph.p_offset).trunc();
                phdrs_addr = adjusted_vaddr + offset_in_segment;
            }
        }

        let mut info = MappingInfo {
            base_addr,
            brk,
            entry_point: base_addr.wrapping_add(self.header.e_entry.trunc()),
            phdrs_addr,
            num_phdrs: self.header.e_phnum.into(),
        };

        if self.trampoline.is_some() {
            self.load_trampoline(mapper, mem, &mut info)?;
        } else if reserve_runtime_trampoline {
            // Reserve space for a runtime trampoline so brk starts past it.
            // The runtime patching path (do_mmap_file → maybe_patch_exec_segment)
            // prefers the start of this region for the trampoline, falling back
            // to a search within branch reach if it is unavailable.
            // Match the runtime rewriter's native-page-aligned placement.
            info.brk = runtime_trampoline_reservation(info.brk)
                .ok_or(ElfLoadError::InvalidProgramHeader)?
                .end;
        }

        // The initial writable brk heap must not share native backing with an
        // executable LOAD or trampoline. Guest mmap/mprotect still use the guest page size.
        info.brk = info.brk.next_multiple_of(HOST_PAGE_SIZE);
        Ok(info)
    }

    /// Load the LiteBox trampolines into memory.
    fn load_trampoline<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        info: &mut MappingInfo,
    ) -> Result<(), ElfLoadError<M::Error>> {
        let trampoline = self.trampoline.as_ref().unwrap();
        for layout in trampoline.layouts.as_slice() {
            let range = layout_page_range(layout, info.base_addr)
                .ok_or(ElfLoadError::InvalidProgramHeader)?;
            let trampoline_start = range.start;
            let trampoline_end = range.end;
            if M::POPULATES_TRAMPOLINE {
                info.brk = info.brk.max(trampoline_end);
                continue;
            }
            debug_assert!(
                layout.file_offset.is_multiple_of(PAGE_SIZE as u64),
                "non-populating loaders map the trampoline directly from its file offset"
            );
            mapper
                .map_file(
                    trampoline_start,
                    trampoline_end - trampoline_start,
                    layout.file_offset,
                    &Protection {
                        read: true,
                        write: true,
                        execute: false,
                    },
                )
                .map_err(ElfLoadError::Map)?;

            if TRAMPOLINE_CALLBACK_SLOT {
                // Write the trampoline entry point at the start of the trampoline code.
                // The first 8 bytes (64-bit) or 4 bytes (32-bit) are reserved for the entry point.
                mem.write(
                    trampoline_start,
                    &trampoline.syscall_entry_point.to_ne_bytes(),
                )?;
            }

            // Now that the write is done, protect the trampoline code as
            // read+execute only.
            mapper
                .protect(
                    trampoline_start,
                    trampoline_end - trampoline_start,
                    &Protection {
                        read: true,
                        write: false,
                        execute: true,
                    },
                )
                .map_err(ElfLoadError::Map)?;

            info.brk = info.brk.max(trampoline_end);
        }
        Ok(())
    }

    /// Load the secondary LiteBox trampoline into memory whose location is relative to
    /// the based address which is the difference of `loaded_entry_point` and `e_entry`
    /// in the ELF header.
    ///
    /// Fails for a trampoline below the image or a trampoline pair: nothing reserved room
    /// for them.
    pub fn load_secondary_trampoline<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        loaded_entry_point: usize,
    ) -> Result<(), ElfLoadError<M::Error>> {
        // If there's no trampoline, nothing to do.
        let Some(trampoline) = &self.trampoline else {
            return Ok(());
        };
        let TrampolineLayouts::Single(layout) = &trampoline.layouts else {
            return Err(ElfLoadError::InvalidProgramHeader);
        };
        if layout.is_below_image(self.load_page_span().start) {
            return Err(ElfLoadError::InvalidProgramHeader);
        }
        let base_addr = loaded_entry_point
            .checked_sub(self.header.e_entry.trunc())
            .ok_or(ElfLoadError::InvalidProgramHeader)?;
        let mut info = MappingInfo {
            base_addr,
            brk: 0,
            entry_point: 0,
            phdrs_addr: 0,
            num_phdrs: 0,
        };
        self.load_trampoline(mapper, mem, &mut info)
    }
}

/// Trait for reading ELF binary data at specific offsets.
pub trait ReadAt {
    /// The error type for read operations.
    type Error;

    /// Read data at the specified offset into the provided buffer.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), Self::Error>;

    /// Get the length of the ELF file.
    fn size(&mut self) -> Result<u64, Self::Error>;
}

pub trait MapMemory {
    type Error;

    /// When true, trampoline setup occurs outside [`ElfParsedFile::load`]; the
    /// loader only advances `brk` past the declared range.
    const POPULATES_TRAMPOLINE: bool = false;

    /// Reserve a region of memory with the given length and alignment,
    /// returning the chosen address.
    ///
    /// `align` must be a power of two. Fails if any of the parameters are not
    /// page-aligned.
    fn reserve(&mut self, len: usize, align: usize) -> Result<usize, Self::Error>;

    /// Like [`Self::reserve`], but also reserves `prefix` bytes below the returned
    /// `align`-aligned address `base`, i.e. `[base - prefix, base + len)`.
    ///
    /// [`ElfParsedFile::load`] uses this for a trampoline below an `ET_DYN` image's load bias,
    /// and ensures that `prefix.next_multiple_of(align) + len` does not overflow.
    ///
    /// The default implementation reserves `prefix` rounded up to `align`, which can leave up
    /// to `align - PAGE_SIZE` extra bytes reserved below `base - prefix`.
    fn reserve_with_prefix(
        &mut self,
        prefix: usize,
        len: usize,
        align: usize,
    ) -> Result<usize, Self::Error> {
        let head = prefix.next_multiple_of(align);
        Ok(self.reserve(head + len, align)? + head)
    }

    /// Map file data, replacing any existing mappings.
    ///
    /// Fails if any of the parameters are not page-aligned.
    fn map_file(
        &mut self,
        address: usize,
        len: usize,
        offset: u64,
        prot: &Protection,
    ) -> Result<(), Self::Error>;

    /// Map zeroed memory, replacing any existing mappings.
    ///
    /// Fails if any of the parameters are not page-aligned.
    fn map_zero(
        &mut self,
        address: usize,
        len: usize,
        prot: &Protection,
    ) -> Result<(), Self::Error>;

    /// Change protections of a memory region.
    ///
    /// Fails if any of the parameters are not page-aligned.
    fn protect(&mut self, address: usize, len: usize, prot: &Protection)
    -> Result<(), Self::Error>;
}

/// The result of computing the head/tail trim regions for an over-sized
/// anonymous reservation made by [`MapMemory::reserve`].
///
/// See [`compute_reserved_regions`] for details.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct ReservedRegions {
    /// Base address of the requested `len` bytes inside the over-sized
    /// reservation, aligned up to the `align` argument passed to
    /// [`compute_reserved_regions`].
    pub aligned_ptr: usize,
    /// `(start, len)` of the page-aligned head slice that should be
    /// released with `munmap`, or `None` if no head trim is needed.
    pub head_unmap: Option<(usize, usize)>,
    /// `(start, len)` of the page-aligned tail slice that should be
    /// released with `munmap`, or `None` if no tail trim is needed.
    pub tail_unmap: Option<(usize, usize)>,
}

/// Given an over-sized anonymous reservation `[mapping_ptr, mapping_ptr +
/// mapping_len)` returned by `mmap`, compute the `align`-aligned sub-range
/// of length `len` to keep, plus the page-aligned head and tail slices to
/// release with `munmap`.
///
/// `mmap`/`munmap` operate at page granularity, so this helper is careful
/// to round both the head slice and the tail slice to whole pages:
///
/// * `mapping_ptr` is assumed to be page-aligned (the kernel guarantees
///   this) and `align` is assumed to be a multiple of `PAGE_SIZE`, so the
///   head slice is naturally page-aligned.
/// * `len` (the caller's requested length — typically an ELF's
///   `max_vaddr - min_vaddr` span) is **not** required to be page-aligned.
///   The kernel rounds the original `mmap` allocation up to a whole number
///   of pages, so the actual mapped region extends to
///   `(mapping_ptr + mapping_len).next_multiple_of(PAGE_SIZE)`. The tail
///   slice is computed in page units: release everything from the first
///   page strictly after `aligned_ptr + len` to that page-aligned end.
///
/// Prior to this helper, callers used `(aligned_ptr + len, mapping_end -
/// (aligned_ptr + len))` directly as the tail `munmap` args. Whenever
/// `len` ended mid-page (e.g. node.js's prebuilt linux-x64 binary has a
/// PT_LOAD span of `0x6403D68`), the kernel rejected the `munmap` with
/// `EINVAL`, surfacing as `execve` → `ENOEXEC` for any guest fork+exec
/// of node.
pub fn compute_reserved_regions(
    mapping_ptr: usize,
    mapping_len: usize,
    len: usize,
    align: usize,
) -> ReservedRegions {
    compute_reserved_regions_with_prefix(mapping_ptr, mapping_len, 0, len, align)
}

/// Like [`compute_reserved_regions`], but also keeps the page-aligned `prefix` bytes below
/// `aligned_ptr`, as [`MapMemory::reserve_with_prefix`] requires.
///
/// `mapping_len` must cover `prefix` plus the alignment slack and `len`.
pub fn compute_reserved_regions_with_prefix(
    mapping_ptr: usize,
    mapping_len: usize,
    prefix: usize,
    len: usize,
    align: usize,
) -> ReservedRegions {
    let aligned_ptr = (mapping_ptr + prefix).next_multiple_of(align);
    let start = aligned_ptr - prefix;
    let end = aligned_ptr + len;
    let mapping_end = mapping_ptr + mapping_len;
    // The kernel rounds the mmap allocation up to a whole number of pages,
    // so the *actual* mapped region is
    // `[mapping_ptr, mapping_end.next_multiple_of(PAGE_SIZE))`.
    let mapping_end_aligned = mapping_end.next_multiple_of(PAGE_SIZE);

    let head_unmap = if start == mapping_ptr {
        None
    } else {
        Some((mapping_ptr, start - mapping_ptr))
    };

    let tail_start = end.next_multiple_of(PAGE_SIZE);
    let tail_unmap = if tail_start < mapping_end_aligned {
        Some((tail_start, mapping_end_aligned - tail_start))
    } else {
        None
    };

    ReservedRegions {
        aligned_ptr,
        head_unmap,
        tail_unmap,
    }
}

/// Trait for reading and writing memory that has been mapped via [`MapMemory`].
pub trait AccessMemory {
    /// Read from memory.
    fn read(&mut self, address: usize, buf: &mut [u8]) -> Result<usize, Fault>;

    /// Write to memory.
    fn write(&mut self, address: usize, data: &[u8]) -> Result<(), Fault>;

    /// Zero out a region of memory.
    fn zero(&mut self, address: usize, len: usize) -> Result<(), Fault>;
}

impl<Platform: RawPointerProvider> AccessMemory for &Platform {
    fn read(&mut self, address: usize, buf: &mut [u8]) -> Result<usize, Fault> {
        let addr = Platform::RawConstPointer::<u8>::from_usize(address);
        buf.copy_from_slice(&addr.to_owned_slice(buf.len()).ok_or(Fault)?);
        Ok(buf.len())
    }

    fn write(&mut self, address: usize, data: &[u8]) -> Result<(), Fault> {
        let addr = Platform::RawMutPointer::<u8>::from_usize(address);
        addr.copy_from_slice(0, data).ok_or(Fault)
    }

    fn zero(&mut self, address: usize, len: usize) -> Result<(), Fault> {
        let addr = Platform::RawMutPointer::<u8>::from_usize(address);
        // TODO: add a fill method to [`RawMutPointer`] and use it.
        for i in 0..len {
            addr.write_at_offset(i.reinterpret_as_signed(), 0)
                .ok_or(Fault)?;
        }
        Ok(())
    }
}

/// An error indicating a memory access fault.
#[derive(Debug, Error)]
#[error("Memory access fault")]
pub struct Fault;

/// Memory protection flags.
#[derive(Debug, Copy, Clone)]
pub struct Protection {
    /// Read permission.
    pub read: bool,
    /// Write permission.
    pub write: bool,
    /// Execute permission.
    pub execute: bool,
}

impl Protection {
    /// Converts the protection flags to Linux `PROT_*` flags.
    pub fn flags(&self) -> crate::ProtFlags {
        let mut flags = crate::ProtFlags::empty();
        if self.read {
            flags |= crate::ProtFlags::PROT_READ;
        }
        if self.write {
            flags |= crate::ProtFlags::PROT_WRITE;
        }
        if self.execute {
            flags |= crate::ProtFlags::PROT_EXEC;
        }
        flags
    }
}

#[cfg(test)]
mod reserve_regions_tests {
    extern crate std;
    use super::{PAGE_SIZE, ReservedRegions, compute_reserved_regions};

    /// The exact non-page-aligned PT_LOAD span observed for the prebuilt
    /// linux-x64 node.js binary in the `litebox-test` Docker image, which
    /// triggered the EINVAL fault on every guest fork+exec of node prior
    /// to commit 05b091ba.
    const NODE_LEN: usize = 0x6403D68;

    /// A non-page-aligned `mapping_len` doesn't really happen in practice
    /// (callers always pass `len + (align.max(PAGE_SIZE) - PAGE_SIZE)`),
    /// but we test the helper's tolerance to it anyway, because the kernel
    /// rounds up to whole pages and so should we.
    fn assert_page_aligned(regions: &ReservedRegions) {
        if let Some((addr, size)) = regions.head_unmap {
            assert_eq!(addr % PAGE_SIZE, 0, "head start not page-aligned");
            assert_eq!(size % PAGE_SIZE, 0, "head size not page-aligned");
        }
        if let Some((addr, size)) = regions.tail_unmap {
            assert_eq!(addr % PAGE_SIZE, 0, "tail start not page-aligned");
            assert_eq!(size % PAGE_SIZE, 0, "tail size not page-aligned");
        }
    }

    /// With `align == PAGE_SIZE` the over-allocation slack is zero so the
    /// old formula's `if end != mapping_end` check happened to skip the
    /// `munmap` entirely — even though `end` was non-page-aligned. The new
    /// helper reaches the same "no tail trim" conclusion the right way:
    /// `tail_start = end.next_multiple_of(PAGE_SIZE)` equals the
    /// page-rounded mapping end.
    #[test]
    fn node_align_page_size_no_tail_trim_needed() {
        let mapping_ptr = 0x4000_0000;
        let align = PAGE_SIZE;
        let len = NODE_LEN;
        let mapping_len = len + (align.max(PAGE_SIZE) - PAGE_SIZE);
        let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align);
        assert_eq!(r.aligned_ptr, mapping_ptr);
        assert_eq!(r.head_unmap, None);
        assert_eq!(r.tail_unmap, None);
        assert_page_aligned(&r);
    }

    /// Stronger version of the node case: non-page-aligned `len` with a
    /// larger `align`, so the trailing slack actually does require a tail
    /// `munmap`. Under the old formula, the tail munmap start was
    /// `aligned_ptr + len` (non-page-aligned) and the kernel rejected it.
    /// Under the helper, the tail start is rounded up to the next page.
    #[test]
    fn non_page_aligned_len_with_large_align_trims_page_aligned_tail() {
        let align = 0x20_0000_usize; // 2 MiB
        let len = NODE_LEN; // ends at 0xD68 within a page
        let mapping_len = len + (align - PAGE_SIZE);
        let mapping_ptr = 0x4000_0000_usize; // page-aligned but not 2 MiB-aligned

        // Old formula tail args.
        let old_aligned_ptr = mapping_ptr.next_multiple_of(align);
        let old_end = old_aligned_ptr + len;
        let old_mapping_end = mapping_ptr + mapping_len;
        let old_tail_size = old_mapping_end - old_end;
        assert_ne!(
            old_end % PAGE_SIZE,
            0,
            "old tail start would be non-page-aligned (the EINVAL trigger)",
        );
        assert_eq!(
            old_tail_size % PAGE_SIZE,
            0,
            "old tail size happened to be page-aligned",
        );

        let r = compute_reserved_regions(mapping_ptr, mapping_len, len, align);
        assert_eq!(r.aligned_ptr, old_aligned_ptr);
        let (tail_start, tail_size) = r.tail_unmap.expect("tail trim expected with large align");
        // Tail covers everything from the page after the requested end to
        // the page-rounded end of the actual reservation.
        let page_end = (r.aligned_ptr + len).next_multiple_of(PAGE_SIZE);
        let mapping_end_aligned = old_mapping_end.next_multiple_of(PAGE_SIZE);
        assert_eq!(tail_start, page_end);
        assert_eq!(tail_size, mapping_end_aligned - tail_start);
        // The page that contains the last byte of the reserved range stays
        // mapped (the caller still owns up to byte `aligned_ptr + len`).
        assert!(tail_start >= r.aligned_ptr + len);
        assert_page_aligned(&r);
    }

    /// Head and tail trim sizes together exhaust the over-allocation slack.
    #[test]
    fn head_plus_tail_equals_slack_when_len_page_aligned() {
        let align = 0x40_0000; // 4 MiB
        let page_aligned_len = 0x80_0000;
        let mapping_len = page_aligned_len + (align - PAGE_SIZE);
        for offset_pages in 0..8 {
            let mapping_ptr = 0x4000_0000 + offset_pages * PAGE_SIZE;
            let r = compute_reserved_regions(mapping_ptr, mapping_len, page_aligned_len, align);
            assert_eq!(r.aligned_ptr % align, 0);
            let head = r.head_unmap.map_or(0, |(_, s)| s);
            let tail = r.tail_unmap.map_or(0, |(_, s)| s);
            assert_eq!(head + tail, align - PAGE_SIZE);
            assert_page_aligned(&r);
        }
    }

    /// A prefix below the aligned base stays reserved; only the slack around it is trimmed.
    #[test]
    fn prefix_stays_reserved_below_aligned_base() {
        let align = 0x1_0000;
        let (prefix, len) = (2 * PAGE_SIZE, 5 * PAGE_SIZE);
        let mapping_ptr = 0x4000_1000;
        let mapping_len = prefix + len + (align - PAGE_SIZE);
        let r = super::compute_reserved_regions_with_prefix(
            mapping_ptr,
            mapping_len,
            prefix,
            len,
            align,
        );
        assert_eq!(r.aligned_ptr, 0x4001_0000);
        let (head_start, head_len) = r.head_unmap.expect("head trim expected");
        assert_eq!(head_start, mapping_ptr);
        assert_eq!(head_start + head_len, r.aligned_ptr - prefix);
        let (tail_start, tail_len) = r.tail_unmap.expect("tail trim expected");
        assert_eq!(tail_start, r.aligned_ptr + len);
        assert_eq!(tail_start + tail_len, mapping_ptr + mapping_len);
        assert_page_aligned(&r);
    }
}

#[cfg(test)]
mod trampoline_placement_tests {
    use super::{
        AccessMemory, ElfLoadError, ElfParseError, ElfParsedFile, Fault, MapMemory, PAGE_SIZE,
        Protection, ReadAt, TrampolineLayout, TrampolineLayouts,
    };
    use alloc::vec::Vec;
    use core::ops::Range;

    /// A `p_align` larger than a page, so that the load bias must be aligned past the
    /// trampoline below it.
    const ALIGN: usize = 0x1_0000;
    const SYSCALL_ENTRY: usize = 0x1234_5000;

    struct File(Vec<u8>);

    impl ReadAt for File {
        type Error = ();

        fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), ()> {
            let start = usize::try_from(offset).map_err(|_| ())?;
            buf.copy_from_slice(self.0.get(start..start + buf.len()).ok_or(())?);
            Ok(())
        }

        fn size(&mut self) -> Result<u64, ()> {
            Ok(self.0.len() as u64)
        }
    }

    #[derive(Default)]
    struct Mapper {
        reserved: Vec<Range<usize>>,
        file_maps: Vec<(Range<usize>, u64)>,
    }

    impl MapMemory for Mapper {
        type Error = ();

        fn reserve(&mut self, len: usize, align: usize) -> Result<usize, ()> {
            let start = 0x7000_0000usize.next_multiple_of(align);
            self.reserved.push(start..start + len);
            Ok(start)
        }

        fn map_file(
            &mut self,
            address: usize,
            len: usize,
            offset: u64,
            _prot: &Protection,
        ) -> Result<(), ()> {
            self.file_maps.push((address..address + len, offset));
            Ok(())
        }

        fn map_zero(&mut self, _address: usize, _len: usize, _prot: &Protection) -> Result<(), ()> {
            Ok(())
        }

        fn protect(&mut self, _address: usize, _len: usize, _prot: &Protection) -> Result<(), ()> {
            Ok(())
        }
    }

    /// Records the addresses written to.
    #[derive(Default)]
    struct Memory(Vec<usize>);

    impl AccessMemory for Memory {
        fn read(&mut self, _address: usize, buf: &mut [u8]) -> Result<usize, Fault> {
            Ok(buf.len())
        }

        fn write(&mut self, address: usize, _data: &[u8]) -> Result<(), Fault> {
            self.0.push(address);
            Ok(())
        }

        fn zero(&mut self, _address: usize, _len: usize) -> Result<(), Fault> {
            Ok(())
        }
    }

    /// An ELF with one page-sized `R E` `PT_LOAD` at `load_vaddr`, followed by a
    /// `trampoline_size`-byte trampoline at file offset `PAGE_SIZE` and its footer.
    fn elf_with_trampoline(
        e_type: u16,
        load_vaddr: u64,
        trampoline_vaddr: i64,
        trampoline_size: usize,
    ) -> File {
        elf_with_trampolines(
            e_type,
            load_vaddr,
            *litebox_trampoline::TRAMPOLINE_MAGIC,
            &[(trampoline_vaddr, trampoline_size)],
        )
    }

    /// An ELF with one page-sized `R E` `PT_LOAD` at `load_vaddr`, aligned to
    /// `ALIGN` if `load_vaddr` is a multiple of it and to a page otherwise,
    /// followed by `(vaddr, size)` trampolines whose code starts at file offset
    /// `PAGE_SIZE`, each at the first page boundary past the previous one, and a
    /// footer with a `magic` header for each.
    fn elf_with_trampolines(
        e_type: u16,
        load_vaddr: u64,
        magic: [u8; 8],
        trampolines: &[(i64, usize)],
    ) -> File {
        let page = PAGE_SIZE as u64;
        // `p_vaddr` must be congruent to `p_offset`, 0, modulo `p_align`.
        let align = if load_vaddr.is_multiple_of(ALIGN as u64) {
            ALIGN as u64
        } else {
            page
        };
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x7fELF");
        buf.extend_from_slice(&[2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        buf.extend_from_slice(&e_type.to_le_bytes());
        buf.extend_from_slice(&super::MACHINE.to_le_bytes());
        buf.extend_from_slice(&1u32.to_le_bytes());
        for field in [load_vaddr, 64, 0] {
            // e_entry, e_phoff, e_shoff
            buf.extend_from_slice(&field.to_le_bytes());
        }
        buf.extend_from_slice(&0u32.to_le_bytes());
        for field in [64u16, 56, 1, 0, 0, 0] {
            // e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
            buf.extend_from_slice(&field.to_le_bytes());
        }
        buf.extend_from_slice(&elf::abi::PT_LOAD.to_le_bytes());
        buf.extend_from_slice(&(elf::abi::PF_R | elf::abi::PF_X).to_le_bytes());
        // p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align
        for field in [0, load_vaddr, load_vaddr, page, page, align] {
            buf.extend_from_slice(&field.to_le_bytes());
        }
        let mut headers = Vec::new();
        for &(vaddr, size) in trampolines {
            let file_offset = buf.len().next_multiple_of(PAGE_SIZE);
            buf.resize(file_offset + size, 0);
            headers.push(litebox_trampoline::TrampolineHeader64 {
                magic,
                file_offset: (file_offset as u64).into(),
                vaddr: vaddr.cast_unsigned().into(),
                trampoline_size: (size as u64).into(),
            });
        }
        for header in &headers {
            buf.extend_from_slice(zerocopy::IntoBytes::as_bytes(header));
        }
        File(buf)
    }

    /// A pair of trampolines around an `ET_DYN` image at 0: a lower one ending one page
    /// below it, and an upper one starting one page past it.
    fn elf_with_trampoline_pair() -> File {
        let page = i64::try_from(PAGE_SIZE).unwrap();
        elf_with_trampolines(
            elf::abi::ET_DYN,
            0,
            *litebox_trampoline::TRAMPOLINE_PAIR_MAGIC,
            &[(-3 * page, 0x1800), (2 * page, 0x800)],
        )
    }

    fn parse(file: &mut File) -> Result<ElfParsedFile, ElfParseError<()>> {
        let mut parsed = ElfParsedFile::parse(file)?;
        parsed.parse_trampoline(file, SYSCALL_ENTRY)?;
        Ok(parsed)
    }

    #[test]
    fn et_dyn_trampoline_below_image_is_loaded_below_aligned_bias() {
        let page = i64::try_from(PAGE_SIZE).unwrap();
        let mut file = elf_with_trampoline(elf::abi::ET_DYN, 0, -2 * page, 0x1800);
        let parsed = parse(&mut file).expect("a below-image trampoline is valid");
        let mut mapper = Mapper::default();
        let info = parsed
            .load(&mut mapper, &mut Memory::default(), false)
            .expect("the image should load");

        let bias = info.base_addr;
        assert!(bias.is_multiple_of(ALIGN));
        let trampoline = bias - 2 * PAGE_SIZE..bias;
        assert_eq!(parsed.trampoline_page_range(bias), Some(trampoline.clone()));
        let [reserved] = mapper.reserved.as_slice() else {
            panic!("expected one reservation, got {:#x?}", mapper.reserved);
        };
        assert!(reserved.start <= trampoline.start && bias + PAGE_SIZE <= reserved.end);
        assert_eq!(
            mapper.file_maps,
            [(bias..bias + PAGE_SIZE, 0), (trampoline, PAGE_SIZE as u64)]
        );
        assert!(info.brk >= bias + PAGE_SIZE);
        // Without a load base, the trampoline's absolute range is unknown.
        assert_eq!(parsed.trampoline_page_range(0), None);
        assert!(matches!(
            parsed.load_secondary_trampoline(&mut Mapper::default(), &mut Memory::default(), bias),
            Err(ElfLoadError::InvalidProgramHeader)
        ));
    }

    #[test]
    fn et_dyn_trampoline_pair_is_loaded_around_aligned_bias() {
        let mut file = elf_with_trampoline_pair();
        let parsed = parse(&mut file).expect("a trampoline pair is valid");
        let mut mapper = Mapper::default();
        let mut memory = Memory::default();
        let info = parsed
            .load(&mut mapper, &mut memory, false)
            .expect("the image should load");

        let bias = info.base_addr;
        assert!(bias.is_multiple_of(ALIGN));
        let lower = bias - 3 * PAGE_SIZE..bias - PAGE_SIZE;
        let upper = bias + 2 * PAGE_SIZE..bias + 3 * PAGE_SIZE;
        let [reserved] = mapper.reserved.as_slice() else {
            panic!("expected one reservation, got {:#x?}", mapper.reserved);
        };
        assert!(reserved.start <= lower.start && upper.end <= reserved.end);
        assert_eq!(
            mapper.file_maps,
            [
                (bias..bias + PAGE_SIZE, 0),
                (lower.clone(), PAGE_SIZE as u64),
                (upper.clone(), 3 * PAGE_SIZE as u64),
            ]
        );
        // Each trampoline has its own callback slot, except on RV64, where
        // trampolines start with a gate.
        if cfg!(target_arch = "riscv64") {
            assert_eq!(memory.0, [] as [usize; 0]);
        } else {
            assert_eq!(memory.0, [lower.start, upper.start]);
        }
        assert!(info.brk >= upper.end);
        // A pair spans no single range, and nothing reserves room for it as a
        // secondary trampoline.
        assert_eq!(parsed.trampoline_page_range(bias), None);
        assert!(matches!(
            parsed.load_secondary_trampoline(&mut Mapper::default(), &mut Memory::default(), bias),
            Err(ElfLoadError::InvalidProgramHeader)
        ));
    }

    #[test]
    fn malformed_trampoline_pairs_are_rejected() {
        let page = i64::try_from(PAGE_SIZE).unwrap();
        let pair = |e_type, load_vaddr, lower, upper| {
            elf_with_trampolines(
                e_type,
                load_vaddr,
                *litebox_trampoline::TRAMPOLINE_PAIR_MAGIC,
                &[(lower, 0x1800), (upper, 0x800)],
            )
        };
        let mut gapped = elf_with_trampoline_pair();
        // The lower header claims one page fewer than precedes the upper code.
        let lower_size = gapped.0.len() - 64 + 24;
        gapped.0[lower_size..lower_size + 8].copy_from_slice(&0x800u64.to_le_bytes());
        let mut lone = elf_with_trampolines(
            elf::abi::ET_DYN,
            0,
            *litebox_trampoline::TRAMPOLINE_PAIR_MAGIC,
            &[(-2 * page, 0x1800)],
        );
        for (case, file) in [
            (
                "lower overlaps",
                &mut pair(elf::abi::ET_DYN, 0, -page, 2 * page),
            ),
            (
                "upper overlaps",
                &mut pair(elf::abi::ET_DYN, 0, -2 * page, 0),
            ),
            (
                "swapped",
                &mut pair(elf::abi::ET_DYN, 0, 2 * page, -2 * page),
            ),
            ("gap between code", &mut gapped),
            ("lone pair header", &mut lone),
        ] {
            assert!(
                matches!(parse(file), Err(ElfParseError::BadTrampoline)),
                "{case}"
            );
        }
    }

    #[test]
    fn trampoline_below_image_must_not_overlap_it() {
        let page = i64::try_from(PAGE_SIZE).unwrap();
        // Starts below the image but ends inside its first page.
        let mut file = elf_with_trampoline(elf::abi::ET_DYN, 0, -page, 2 * PAGE_SIZE);
        assert!(matches!(
            parse(&mut file),
            Err(ElfParseError::BadTrampoline)
        ));
        // Below an image that starts above zero, a non-negative trampoline is checked too.
        let mut file =
            elf_with_trampoline(elf::abi::ET_DYN, 4 * PAGE_SIZE as u64, 3 * page, 0x1800);
        assert!(matches!(
            parse(&mut file),
            Err(ElfParseError::BadTrampoline)
        ));
        let mut file =
            elf_with_trampoline(elf::abi::ET_DYN, 4 * PAGE_SIZE as u64, 2 * page, 0x1800);
        assert!(parse(&mut file).is_ok());
    }

    #[test]
    fn secondary_trampoline_must_not_be_below_the_image() {
        let page = i64::try_from(PAGE_SIZE).unwrap();
        let mut file = elf_with_trampoline(elf::abi::ET_DYN, 4 * PAGE_SIZE as u64, 2 * page, 0x800);
        let parsed = parse(&mut file).expect("a below-image trampoline is valid");
        // The entry point is at the lowest `PT_LOAD`, so the image is loaded at `ALIGN`.
        let entry_point = ALIGN + 4 * PAGE_SIZE;
        assert!(matches!(
            parsed.load_secondary_trampoline(
                &mut Mapper::default(),
                &mut Memory::default(),
                entry_point
            ),
            Err(ElfLoadError::InvalidProgramHeader)
        ));
    }

    #[test]
    fn negative_trampoline_vaddr_is_only_valid_for_et_dyn() {
        let below = TrampolineLayout {
            file_offset: PAGE_SIZE as u64,
            vaddr: -PAGE_SIZE.cast_signed(),
            size: PAGE_SIZE,
        };
        assert!(below.placement_is_valid(elf::abi::ET_DYN, 0));
        assert!(!below.placement_is_valid(elf::abi::ET_EXEC, 0x40_0000));
        let empty = TrampolineLayout { size: 0, ..below };
        assert!(empty.placement_is_valid(elf::abi::ET_EXEC, 0x40_0000));

        // Tested directly rather than through `parse`, which rejects `ET_EXEC` on macOS.
        let image = 4 * PAGE_SIZE..5 * PAGE_SIZE;
        let upper = TrampolineLayout {
            file_offset: 3 * PAGE_SIZE as u64,
            vaddr: 6 * PAGE_SIZE.cast_signed(),
            size: 0x800,
        };
        let pair = |lower_vaddr| {
            TrampolineLayouts::Pair([
                TrampolineLayout {
                    vaddr: lower_vaddr,
                    ..below
                },
                upper,
            ])
        };
        assert!(pair(-2 * PAGE_SIZE.cast_signed()).placement_is_valid(elf::abi::ET_DYN, &image));
        assert!(!pair(-2 * PAGE_SIZE.cast_signed()).placement_is_valid(elf::abi::ET_EXEC, &image));
        assert!(pair(0).placement_is_valid(elf::abi::ET_EXEC, &image));
    }
}
