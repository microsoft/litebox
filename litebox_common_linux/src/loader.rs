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
use litebox_trampoline::{TRAMPOLINE_HEADER_SIZE, TrampolineHeaderError, decode_trampoline_header};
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
    /// The program break: the end of the segments mapped into ordinary memory,
    /// past which the heap grows.
    ///
    /// Code that the platform pre-placed (see [`MapMemory::map_preplaced`])
    /// lives outside ordinary memory, so it does not raise the break, unless
    /// every segment is pre-placed, in which case the break follows the whole
    /// image, the pre-placed trampoline included.
    pub brk: usize,
    /// The entry point, where execution begins.
    pub entry_point: usize,
    /// The mapped address of the program headers, in ordinary memory if a
    /// segment there holds them, and otherwise in pre-placed code.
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
    /// The virtual memory of the trampoline code.
    vaddr: usize,
    /// The file offset of the trampoline code in the ELF file.
    file_offset: u64,
    /// Size of the trampoline code in the ELF file.
    size: usize,
    /// The entry point to jump to in the trampoline.
    syscall_entry_point: usize,
}

/// Address space left free past an unpatched ELF image for its runtime trampoline.
pub const RUNTIME_TRAMPOLINE_RESERVATION_SIZE: usize = 0x100_0000; // 16 MiB

/// Address range kept free past an unpatched ELF image for its runtime trampoline.
///
/// `load_end` is the relocated end of the image's highest `PT_LOAD`. The runtime rewriter prefers
/// the range's start for the trampoline, and the loader starts `brk` past the range if `brk`
/// would otherwise start at the image's end, so the trampoline does not cap upward heap growth.
/// Returns `None` on overflow.
pub fn runtime_trampoline_reservation(load_end: usize) -> Option<core::ops::Range<usize>> {
    let start = load_end.checked_next_multiple_of(HOST_PAGE_SIZE)?;
    Some(start..start.checked_add(RUNTIME_TRAMPOLINE_RESERVATION_SIZE)?)
}

/// Location of the LiteBox trampoline code described by a validated trampoline header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrampolineLayout {
    /// File offset of the trampoline code.
    pub file_offset: u64,
    /// Virtual address of the trampoline code; relative to the load base for `ET_DYN`.
    pub vaddr: usize,
    /// Size of the trampoline code; zero if the rewriter found no syscalls to patch.
    pub size: usize,
}

/// Decodes and validates a LiteBox trampoline header read from `header_offset`,
/// which must be the last [`TRAMPOLINE_HEADER_SIZE`] bytes of the file.
///
/// The expected file layout is `[ELF][padding][trampoline code][header]`.
/// Returns `Ok(None)` if the header does not carry the LiteBox magic.
pub fn parse_trampoline_header(
    header: &[u8; TRAMPOLINE_HEADER_SIZE],
    header_offset: u64,
) -> Result<Option<TrampolineLayout>, TrampolineHeaderError> {
    let Some(header) = decode_trampoline_header(header)? else {
        return Ok(None);
    };
    let layout = TrampolineLayout {
        file_offset: header.file_offset.get(),
        vaddr: usize::try_from(header.vaddr.get()).map_err(|_| TrampolineHeaderError::Malformed)?,
        size: usize::try_from(header.trampoline_size.get())
            .map_err(|_| TrampolineHeaderError::Malformed)?,
    };

    if layout.size == 0 {
        return Ok(Some(layout));
    }
    let valid = layout.file_offset.is_multiple_of(PAGE_SIZE as u64)
        && layout.vaddr.is_multiple_of(PAGE_SIZE)
        // The trampoline code must immediately precede the header.
        && layout.file_offset.checked_add(layout.size as u64) == Some(header_offset)
        // Reject ranges that cannot be represented so later address arithmetic cannot wrap.
        && layout
            .vaddr
            .checked_add(layout.size)
            .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
            .is_some();
    if valid {
        Ok(Some(layout))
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

fn page_align_down(address: usize) -> usize {
    address & !(PAGE_SIZE - 1)
}

fn page_align_up(len: usize) -> Option<usize> {
    len.checked_next_multiple_of(PAGE_SIZE)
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
    /// if [`Self::parse_trampoline`] has not run yet.
    pub fn trampoline_page_range(&self, base_addr: usize) -> Option<core::ops::Range<usize>> {
        let trampoline = self.trampoline.as_ref()?;
        let start = base_addr.checked_add(trampoline.vaddr)?;
        let end = start
            .checked_add(trampoline.size)?
            .checked_next_multiple_of(PAGE_SIZE)?;
        Some(start..end)
    }

    /// Parse the LiteBox trampoline data, if any.
    ///
    /// The trampoline header is located at the end of the file (last 32/20 bytes).
    /// The trampoline code starts at a page-aligned offset before the header.
    /// File layout: `[ELF][padding][trampoline code][header]`
    ///
    /// `syscall_entry_point` is the address of the syscall entry point to write
    /// into the trampoline at map time.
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

        // File must be large enough to contain the header
        let Some(header_offset) = file_size.checked_sub(TRAMPOLINE_HEADER_SIZE as u64) else {
            // Too small for a trampoline header — binary is unpatched.
            return Err(ElfParseError::UnpatchedBinary);
        };

        // Read the header from the end of the file
        let mut header_buf = [0u8; TRAMPOLINE_HEADER_SIZE];
        file.read_at(header_offset, &mut header_buf)
            .map_err(ElfParseError::Io)?;

        let layout = match parse_trampoline_header(&header_buf, header_offset) {
            Ok(Some(layout)) => layout,
            Ok(None) => return Err(ElfParseError::UnpatchedBinary),
            Err(TrampolineHeaderError::UnsupportedVersion) => {
                return Err(ElfParseError::BadTrampolineVersion);
            }
            Err(TrampolineHeaderError::Malformed) => return Err(ElfParseError::BadTrampoline),
        };

        // A zero size means the rewriter checked this binary and found no
        // syscall instructions.
        if layout.size == 0 {
            return Ok(());
        }

        self.trampoline = Some(TrampolineInfo {
            vaddr: layout.vaddr,
            size: layout.size,
            file_offset: layout.file_offset,
            syscall_entry_point,
        });
        Ok(())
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
            if let Some(trampoline) = &self.trampoline {
                min = min.min(trampoline.vaddr);
                max = max.max(
                    trampoline
                        .vaddr
                        .checked_add(trampoline.size)
                        .ok_or(ElfLoadError::InvalidProgramHeader)?,
                );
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
            mapper.reserve(span, align).map_err(ElfLoadError::Map)?
        } else {
            // For ET_EXEC, load at the fixed addresses specified in the ELF.
            0
        };

        let checked_add =
            |a: usize, b: usize| a.checked_add(b).ok_or(ElfLoadError::InvalidProgramHeader);
        // The end of the segments in ordinary memory, if any, and of the whole image.
        let mut ram_end = None;
        let mut image_end = 0;
        // Where the program headers are in ordinary memory, and in pre-placed
        // code, if a segment there holds them.
        let mut ram_phdrs = None;
        let mut preplaced_phdrs = None;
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
            let preplaced = prot.execute
                && load_end > load_start
                && mapper
                    .map_preplaced(
                        load_start..load_end,
                        &PreplacedSegment {
                            address: adjusted_vaddr,
                            written: &[],
                            file_offset: ph.p_offset,
                            file_len: p_filesz,
                            mem_len: p_memsz,
                        },
                        &prot,
                    )
                    .map_err(ElfLoadError::Map)?;
            if !preplaced && file_end > load_start {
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
            if !preplaced && load_end > file_end {
                // Map the zero-filled portion.
                mapper
                    .map_zero(file_end, load_end - file_end, &prot)
                    .map_err(ElfLoadError::Map)?;
            }

            image_end = image_end.max(load_end);
            if !preplaced {
                ram_end = Some(ram_end.map_or(load_end, |end: usize| end.max(load_end)));
            }

            // Track the location of the program headers in memory; this is used
            // for `AT_PHDR`.
            if ph.p_offset <= self.header.e_phoff && self.header.e_phoff < ph.p_offset + ph.p_filesz
            {
                let offset_in_segment: usize = (self.header.e_phoff - ph.p_offset).trunc();
                let address = Some(adjusted_vaddr + offset_in_segment);
                if preplaced {
                    preplaced_phdrs = address;
                } else {
                    ram_phdrs = address;
                }
            }
        }

        // The heap grows from the end of the segments in ordinary memory. Code
        // that the platform pre-placed lives elsewhere, such as in read-only
        // memory, so a break past it could not grow at all. An image that is
        // pre-placed whole has no ordinary memory to follow, so its break
        // follows the whole image.
        //
        // Likewise, `AT_PHDR` names the program headers in ordinary memory if a
        // segment there holds them, as pre-placed code may not be readable as
        // data.
        let mut info = MappingInfo {
            base_addr,
            brk: ram_end.unwrap_or(image_end),
            entry_point: base_addr.wrapping_add(self.header.e_entry.trunc()),
            phdrs_addr: ram_phdrs.or(preplaced_phdrs).unwrap_or(0),
            num_phdrs: self.header.e_phnum.into(),
        };

        if self.trampoline.is_some() {
            let trampoline_end = self
                .trampoline_page_range(base_addr)
                .ok_or(ElfLoadError::InvalidProgramHeader)?
                .end;
            let preplaced = self.load_trampoline(mapper, mem, base_addr)?;
            if !preplaced || ram_end.is_none() {
                info.brk = info.brk.max(trampoline_end);
            }
        } else if reserve_runtime_trampoline {
            // Reserve space for a runtime trampoline so brk starts past it.
            // The runtime patching path (do_mmap_file → maybe_patch_exec_segment)
            // prefers the start of this region for the trampoline, falling back
            // to a search within branch reach if it is unavailable.
            // Match the runtime rewriter's native-page-aligned placement.
            let reservation = runtime_trampoline_reservation(image_end)
                .ok_or(ElfLoadError::InvalidProgramHeader)?;
            // A break that ends below pre-placed code cannot grow into the
            // reservation anyway.
            if info.brk == image_end {
                info.brk = reservation.end;
            }
        }

        // The initial writable brk heap must not share native backing with an
        // executable LOAD or trampoline. Guest mmap/mprotect still use the guest page size.
        info.brk = info.brk.next_multiple_of(HOST_PAGE_SIZE);
        Ok(info)
    }

    /// Load the LiteBox trampoline into memory, for an image loaded at `base_addr`.
    ///
    /// Returns whether the platform pre-placed the trampoline, rather than it
    /// being mapped into ordinary memory.
    fn load_trampoline<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        base_addr: usize,
    ) -> Result<bool, ElfLoadError<M::Error>> {
        let trampoline = self.trampoline.as_ref().unwrap();
        let range = self
            .trampoline_page_range(base_addr)
            .ok_or(ElfLoadError::InvalidProgramHeader)?;
        let trampoline_start = range.start;
        let trampoline_end = range.end;
        if M::POPULATES_TRAMPOLINE {
            return Ok(mapper.is_preplaced(range));
        }
        debug_assert!(
            trampoline.file_offset.is_multiple_of(PAGE_SIZE as u64),
            "non-populating loaders map the trampoline directly from its file offset"
        );
        // The first 8 bytes (64-bit) or 4 bytes (32-bit) are reserved for the entry point.
        let entry_point = trampoline.syscall_entry_point.to_ne_bytes();
        let preplaced = mapper
            .map_preplaced(
                trampoline_start..trampoline_end,
                &PreplacedSegment {
                    address: trampoline_start,
                    written: &entry_point,
                    file_offset: trampoline
                        .file_offset
                        .checked_add(entry_point.len() as u64)
                        .ok_or(ElfLoadError::InvalidProgramHeader)?,
                    file_len: trampoline.size.saturating_sub(entry_point.len()),
                    mem_len: trampoline.size,
                },
                &Protection {
                    read: true,
                    write: false,
                    execute: true,
                },
            )
            .map_err(ElfLoadError::Map)?;
        if preplaced {
            return Ok(true);
        }
        mapper
            .map_file(
                trampoline_start,
                trampoline_end - trampoline_start,
                trampoline.file_offset,
                &Protection {
                    read: true,
                    write: true,
                    execute: false,
                },
            )
            .map_err(ElfLoadError::Map)?;

        // Write the trampoline entry point at the start of the trampoline code.
        mem.write(trampoline_start, &entry_point)?;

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

        Ok(false)
    }

    /// Load the secondary LiteBox trampoline into memory whose location is relative to
    /// the based address which is the difference of `loaded_entry_point` and `e_entry`
    /// in the ELF header.
    pub fn load_secondary_trampoline<M: MapMemory>(
        &self,
        mapper: &mut M,
        mem: &mut impl AccessMemory,
        loaded_entry_point: usize,
    ) -> Result<(), ElfLoadError<M::Error>> {
        // If there's no trampoline, nothing to do.
        if self.trampoline.is_none() {
            return Ok(());
        }
        let base_addr = loaded_entry_point
            .checked_sub(self.header.e_entry.trunc())
            .ok_or(ElfLoadError::InvalidProgramHeader)?;
        self.load_trampoline(mapper, mem, base_addr)?;
        Ok(())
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
    /// loader only asks [`Self::is_preplaced`] whether the platform pre-placed
    /// the trampoline, and if not, advances `brk` past the declared range.
    const POPULATES_TRAMPOLINE: bool = false;

    /// Reserve a region of memory with the given length and alignment,
    /// returning the chosen address.
    ///
    /// `align` must be a power of two. Fails if any of the parameters are not
    /// page-aligned.
    fn reserve(&mut self, len: usize, align: usize) -> Result<usize, Self::Error>;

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

    /// Maps `pages` with `prot`, replacing any existing mappings, to execute the code that the
    /// platform placed there before boot, if it did.
    ///
    /// The loader calls this for each executable segment and for the trampoline, before mapping
    /// them itself. `pages` is page-aligned and covers `segment`, the bytes that the loader would
    /// otherwise place in it.
    ///
    /// If `pages` holds no pre-placed code, does nothing and returns `false`; the loader then maps
    /// and fills the pages itself. Otherwise, fails unless [`PreplacedSegment::verify`] finds
    /// that the pre-placed code holds `segment`, and if it does, maps `pages` without writing them
    /// and returns `true`.
    ///
    /// The default returns `false`.
    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn map_preplaced(
        &mut self,
        pages: core::ops::Range<usize>,
        segment: &PreplacedSegment<'_>,
        prot: &Protection,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    /// Returns whether the platform pre-placed code at `pages`, which is then mapped in place
    /// (see [`Self::map_preplaced`]) rather than into ordinary memory.
    ///
    /// The loader asks this about the trampoline when [`Self::POPULATES_TRAMPOLINE`], since it
    /// does not map the trampoline itself then. `pages` is page-aligned.
    ///
    /// The default returns `false`.
    #[expect(unused_variables, reason = "default body, non-underscored param names")]
    fn is_preplaced(&self, pages: core::ops::Range<usize>) -> bool {
        false
    }
}

/// The bytes that the loader places for an executable segment or the trampoline, which code
/// pre-placed by the platform must hold for the loader to execute it in place instead (see
/// [`MapMemory::map_preplaced`]).
#[derive(Clone, Copy, Debug)]
pub struct PreplacedSegment<'a> {
    /// The address of the segment's first byte.
    pub address: usize,
    /// The bytes that the loader itself writes at `address`, before the bytes from the file.
    pub written: &'a [u8],
    /// The file offset of the bytes from the file.
    pub file_offset: u64,
    /// The number of bytes from the file.
    pub file_len: usize,
    /// The number of bytes the segment occupies in memory; the loader zero-fills those past
    /// `written` and the bytes from the file.
    pub mem_len: usize,
}

/// Why code pre-placed by the platform cannot be executed in place of a segment.
#[derive(Debug, Error)]
pub enum PreplacedCodeError<E> {
    /// The segment needs zero-filled memory, which cannot be made in place.
    #[error("executable segment needs zero-fill")]
    ZeroFill,
    /// The pre-placed code is not the segment's.
    #[error("pre-placed code differs from the executable segment")]
    Mismatch,
    /// Reading the file failed.
    #[error("I/O error")]
    Io(#[source] E),
}

impl PreplacedSegment<'_> {
    /// Checks that `mirror`, a readable copy of the code pre-placed at `mirror_start`, holds the
    /// segment's bytes, reading those from `file`.
    ///
    /// Bytes of `mirror` outside the segment's `written` and file bytes are not checked. The file
    /// is read in bounded chunks, whatever the segment's size.
    ///
    /// Fails with [`PreplacedCodeError::ZeroFill`] if the segment needs bytes past its `written`
    /// and file bytes, and with [`PreplacedCodeError::Mismatch`] if those extend past `mem_len`
    /// or the mirror does not hold them.
    pub fn verify<F: ReadAt>(
        &self,
        file: &mut F,
        mirror_start: usize,
        mirror: &[u8],
    ) -> Result<(), PreplacedCodeError<F::Error>> {
        const CHUNK_SIZE: usize = 256;
        let placed_len = self
            .written
            .len()
            .checked_add(self.file_len)
            .ok_or(PreplacedCodeError::Mismatch)?;
        if self.mem_len > placed_len {
            return Err(PreplacedCodeError::ZeroFill);
        }
        // The placed bytes must lie within the segment.
        if placed_len > self.mem_len {
            return Err(PreplacedCodeError::Mismatch);
        }
        let expected = self
            .address
            .checked_sub(mirror_start)
            .and_then(|start| mirror.get(start..start.checked_add(placed_len)?))
            .ok_or(PreplacedCodeError::Mismatch)?;
        let (expected_written, expected_file) = expected.split_at(self.written.len());
        if expected_written != self.written {
            return Err(PreplacedCodeError::Mismatch);
        }
        let mut buf = [0u8; CHUNK_SIZE];
        let mut offset = self.file_offset;
        for expected in expected_file.chunks(CHUNK_SIZE) {
            let actual = &mut buf[..expected.len()];
            file.read_at(offset, actual)
                .map_err(PreplacedCodeError::Io)?;
            if actual != expected {
                return Err(PreplacedCodeError::Mismatch);
            }
            offset = offset
                .checked_add(expected.len() as u64)
                .ok_or(PreplacedCodeError::Mismatch)?;
        }
        Ok(())
    }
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
    let aligned_ptr = mapping_ptr.next_multiple_of(align);
    let end = aligned_ptr + len;
    let mapping_end = mapping_ptr + mapping_len;
    // The kernel rounds the mmap allocation up to a whole number of pages,
    // so the *actual* mapped region is
    // `[mapping_ptr, mapping_end.next_multiple_of(PAGE_SIZE))`.
    let mapping_end_aligned = mapping_end.next_multiple_of(PAGE_SIZE);

    let head_unmap = if aligned_ptr == mapping_ptr {
        None
    } else {
        Some((mapping_ptr, aligned_ptr - mapping_ptr))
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
}

#[cfg(test)]
mod preplaced_segment_tests {
    use super::{PreplacedCodeError, PreplacedSegment, ReadAt};

    struct Bytes<'a>(&'a [u8]);

    impl ReadAt for Bytes<'_> {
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

    const FILE: &[u8] = b"0123456789abcdef";
    const WRITTEN: &[u8] = b"WXYZ";

    fn segment(mem_len: usize) -> PreplacedSegment<'static> {
        PreplacedSegment {
            address: 0x1000,
            written: WRITTEN,
            file_offset: 0,
            file_len: FILE.len(),
            mem_len,
        }
    }

    fn mirror() -> [u8; 20] {
        let mut mirror = [0; 20];
        mirror[..WRITTEN.len()].copy_from_slice(WRITTEN);
        mirror[WRITTEN.len()..].copy_from_slice(FILE);
        mirror
    }

    #[test]
    fn verify_accepts_placed_bytes_filling_the_segment() {
        assert!(
            segment(WRITTEN.len() + FILE.len())
                .verify(&mut Bytes(FILE), 0x1000, &mirror())
                .is_ok()
        );
    }

    #[test]
    fn verify_rejects_placed_bytes_past_the_segment() {
        // The mirror holds the placed bytes, but the segment ends before them.
        assert!(matches!(
            segment(WRITTEN.len() + FILE.len() - 1).verify(&mut Bytes(FILE), 0x1000, &mirror()),
            Err(PreplacedCodeError::Mismatch)
        ));
    }

    #[test]
    fn verify_rejects_segment_needing_zero_fill() {
        assert!(matches!(
            segment(WRITTEN.len() + FILE.len() + 1).verify(&mut Bytes(FILE), 0x1000, &mirror()),
            Err(PreplacedCodeError::ZeroFill)
        ));
    }
}
