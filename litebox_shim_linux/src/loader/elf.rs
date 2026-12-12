// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! ELF loader for LiteBox

use alloc::{ffi::CString, vec::Vec};
use core::ffi::CStr;
use core::ops::Range;
use litebox::mm::page::{NonZeroAddress, NonZeroPageSize};
use litebox::platform::{ExecuteInPlaceProvider, RawConstPointer};
use litebox_common_linux::{
    MapFlags, PAGE_SIZE,
    errno::Errno,
    loader::{ElfParsedFile, PreplacedCodeError, PreplacedSegment, Protection},
    vmem::{CreatePagesFlags, MappingError},
};
use thiserror::Error;

use crate::{
    UserPtrMut,
    loader::auxv::{AuxKey, AuxVec},
};

use super::stack::UserStack;
use crate::{ShimPlatform, Task};

// An opened elf file
struct ElfFile<'a, Platform: ShimPlatform> {
    task: &'a Task<Platform>,
    file_fd: litebox::fs::File<Platform>,
    load_high: bool,
    reserve_runtime_trampoline: bool,
    /// Whether the file's code is rewritten as it is mapped, since it was not rewritten ahead of
    /// time.
    rewritten_at_runtime: bool,
}

impl<'a, Platform: ShimPlatform> ElfFile<'a, Platform> {
    fn new(task: &'a Task<Platform>, path: &str) -> Result<Self, Errno> {
        Ok(ElfFile {
            task,
            file_fd: task.open_program_file(path)?,
            load_high: false,
            reserve_runtime_trampoline: false,
            rewritten_at_runtime: false,
        })
    }

    /// [`MapMemory::map_preplaced`] for the code that `xip` reports pre-placed.
    ///
    /// [`MapMemory::map_preplaced`]: litebox_common_linux::loader::MapMemory::map_preplaced
    fn map_preplaced_from(
        &self,
        xip: &impl ExecuteInPlaceProvider,
        pages: Range<usize>,
        segment: &PreplacedSegment<'_>,
        prot: Protection,
    ) -> Result<bool, Errno> {
        let Some(mirror) = xip.preplaced_code(pages.clone()) else {
            return Ok(false);
        };
        if self.rewritten_at_runtime {
            litebox_util_log::error!("refusing to rewrite pre-placed code");
            return Err(Errno::ENOEXEC);
        }
        // The file offset of the first page.
        let offset = segment
            .address
            .checked_add(segment.written.len())
            .and_then(|start| start.checked_sub(pages.start))
            .and_then(|skipped| segment.file_offset.checked_sub(skipped as u64))
            .ok_or(Errno::ENOEXEC)?;
        let offset = usize::try_from(offset).map_err(|_| Errno::EOVERFLOW)?;
        if !offset.is_multiple_of(PAGE_SIZE) {
            return Err(Errno::EINVAL);
        }
        segment
            .verify(&mut &*self, pages.start, mirror)
            .map_err(|error| match error {
                PreplacedCodeError::Io(error) => error,
                error => {
                    litebox_util_log::error!(error:% = error; "refusing to execute pre-placed code");
                    Errno::ENOEXEC
                }
            })?;
        self.task.do_mmap_preplaced_file(
            pages.start,
            pages.len(),
            prot.flags(),
            &super::patch::MappedFile::Private(&self.file_fd),
            offset,
        )?;
        Ok(true)
    }
}

impl<Platform: ShimPlatform> Drop for ElfFile<'_, Platform> {
    fn drop(&mut self) {
        self.task.finalize_elf_patch(self.file_fd.handle());
    }
}

impl<Platform: ShimPlatform> litebox_common_linux::loader::ReadAt for &'_ ElfFile<'_, Platform> {
    type Error = Errno;

    fn read_at(&mut self, mut offset: u64, mut buf: &mut [u8]) -> Result<(), Self::Error> {
        loop {
            if buf.is_empty() {
                return Ok(());
            }
            // Try to read the remaining bytes
            let file_offset = usize::try_from(offset).map_err(|_| Errno::EOVERFLOW)?;
            let bytes_read = self.file_fd.read(&mut *buf, Some(file_offset), None)?;
            if bytes_read == 0 {
                // reached the end of the file
                return Err(Errno::ENODATA);
            } else {
                // Successfully read some bytes
                buf = &mut buf[bytes_read..];
                offset = offset
                    .checked_add(bytes_read as u64)
                    .ok_or(Errno::EOVERFLOW)?;
            }
        }
    }

    fn size(&mut self) -> Result<u64, Self::Error> {
        Ok(self.file_fd.status()?.size)
    }
}

impl<Platform: ShimPlatform> litebox_common_linux::loader::MapMemory for ElfFile<'_, Platform> {
    type Error = Errno;

    // TODO: move AArch64 gate finalization into the common loader, then remove
    // this architecture-specific trampoline ownership split. RISC-V trampolines
    // have no callback slot for the common loader to write.
    const POPULATES_TRAMPOLINE: bool = cfg!(any(target_arch = "aarch64", target_arch = "riscv64"));

    fn reserve(&mut self, len: usize, align: usize) -> Result<usize, Self::Error> {
        // Allocate a mapping which should be large enough to fit `len` bytes.
        // For an unpatched ELF, also include the runtime trampoline.
        let mapping_len = len
            .checked_add(align.max(PAGE_SIZE) - PAGE_SIZE)
            .and_then(|len| {
                len.checked_add(if self.reserve_runtime_trampoline {
                    litebox_common_linux::loader::RUNTIME_TRAMPOLINE_RESERVATION_SIZE
                } else {
                    0
                })
            })
            .ok_or(Errno::ENOMEM)?;
        let aligned_len = mapping_len
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Errno::ENOMEM)?;
        let (address, flags) = if self.load_high {
            // Reserve the interpreter top-down so that it does not cap the low main executable's
            // upward-growing brk heap.
            (None, CreatePagesFlags::TOP_DOWN)
        } else {
            // Place the main PIE bottom-up, default to `super::DEFAULT_LOW_ADDR`,
            // preserving the low executable and upward-growing brk layout.
            (
                Some(NonZeroAddress::new(super::DEFAULT_LOW_ADDR).expect("nonzero ELF base")),
                CreatePagesFlags::empty(),
            )
        };
        // SAFETY: The inaccessible mapping is only used as an ELF address-space reservation.
        let mapping_ptr = unsafe {
            self.task.global.mm.create_inaccessible_pages(
                address,
                NonZeroPageSize::new(aligned_len).expect("page-aligned ELF reservation"),
                flags,
                |_| Ok(0),
            )
        };
        let mapping_ptr = mapping_ptr.map_err(Errno::from)?.as_usize();

        // See `compute_reserved_regions` for why the trim regions must be
        // computed in page units: `len` (an ELF's `max_vaddr - min_vaddr`
        // span) is in general not page-aligned, and `munmap` rejects
        // non-page-aligned start addresses with EINVAL.
        let regions = litebox_common_linux::loader::compute_reserved_regions(
            mapping_ptr,
            mapping_len,
            len,
            align,
        );
        if let Some((addr, size)) = regions.head_unmap {
            self.task.sys_munmap(UserPtrMut::from_usize(addr), size)?;
        }
        if let Some((addr, size)) = regions.tail_unmap {
            self.task.sys_munmap(UserPtrMut::from_usize(addr), size)?;
        }
        Ok(regions.aligned_ptr)
    }

    fn map_file(
        &mut self,
        address: usize,
        len: usize,
        offset: u64,
        prot: &litebox_common_linux::loader::Protection,
    ) -> Result<(), Self::Error> {
        let file = super::patch::MappedFile::Private(&self.file_fd);
        let len = len
            .checked_next_multiple_of(PAGE_SIZE)
            .ok_or(Errno::ENOMEM)?;
        let offset = usize::try_from(offset).map_err(|_| Errno::EOVERFLOW)?;
        if !offset.is_multiple_of(PAGE_SIZE) || !address.is_multiple_of(PAGE_SIZE) || len == 0 {
            return Err(Errno::EINVAL);
        }
        offset.checked_add(len).ok_or(Errno::EOVERFLOW)?;
        self.task.do_mmap_resolved_file(
            Some(address),
            len,
            prot.flags(),
            MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
            &file,
            offset,
        )?;
        Ok(())
    }

    fn map_zero(
        &mut self,
        address: usize,
        len: usize,
        prot: &litebox_common_linux::loader::Protection,
    ) -> Result<(), Self::Error> {
        self.task.sys_mmap(
            address,
            len,
            prot.flags(),
            MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED,
            -1,
            0,
        )?;
        Ok(())
    }

    fn protect(
        &mut self,
        address: usize,
        len: usize,
        prot: &litebox_common_linux::loader::Protection,
    ) -> Result<(), Self::Error> {
        let addr = UserPtrMut::<u8>::from_usize(address);
        self.task.sys_mprotect(addr, len, prot.flags())
    }

    fn map_preplaced(
        &mut self,
        pages: Range<usize>,
        segment: &PreplacedSegment<'_>,
        prot: &Protection,
    ) -> Result<bool, Self::Error> {
        self.map_preplaced_from(self.task.global.platform, pages, segment, *prot)
    }

    fn is_preplaced(&self, pages: Range<usize>) -> bool {
        self.task.global.platform.preplaced_code(pages).is_some()
    }
}

/// Struct to hold the information needed to start the program
/// (entry point and user stack top).
pub struct ElfLoadInfo {
    pub entry_point: usize,
    pub user_stack_top: usize,
}

/// Loader for ELF files
pub(crate) struct ElfLoader<'a, Platform: ShimPlatform> {
    path: &'a str,
    /// The filename the program was executed with, exposed as `AT_EXECFN`.
    execfn: &'a CStr,
    main: FileAndParsed<'a, Platform>,
    interp: Option<FileAndParsed<'a, Platform>>,
}

struct FileAndParsed<'a, Platform: ShimPlatform> {
    file: ElfFile<'a, Platform>,
    parsed: ElfParsedFile,
}

impl<'a, Platform: ShimPlatform> FileAndParsed<'a, Platform> {
    fn new(task: &'a Task<Platform>, path: &str) -> Result<Self, ElfLoaderError> {
        let mut file = ElfFile::new(task, path).map_err(ElfLoaderError::OpenError)?;
        let mut parsed = litebox_common_linux::loader::ElfParsedFile::parse(&mut &file)
            .map_err(ElfLoaderError::ParseError)?;

        let syscall_entry_point = task.global.platform.get_syscall_entry_point();
        #[cfg(target_arch = "aarch64")]
        let parse_entry_point = {
            // TODO: split trampoline detection from x86 callback-slot setup in
            // the common parser. AArch64 has no callback slot to initialize.
            const AARCH64_UNUSED_ENTRY_POINT: usize = 1;
            syscall_entry_point.max(AARCH64_UNUSED_ENTRY_POINT)
        };
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        let parse_entry_point = syscall_entry_point;

        // Try to parse an embedded trampoline. For pre-patched binaries this
        // succeeds and the trampoline is mapped while the ELF is loaded. For
        // unpatched binaries (UnpatchedBinary error), the runtime patching
        // during mmap will patch code segments as they are mapped; RISC-V does
        // not support runtime patching yet, so its unpatched binaries are
        // refused.
        file.rewritten_at_runtime = parse_entry_point != 0
            && match parsed.parse_trampoline(&mut &file, parse_entry_point) {
                Ok(()) => false,
                #[cfg(not(target_arch = "riscv64"))]
                Err(litebox_common_linux::loader::ElfParseError::UnpatchedBinary) => {
                    syscall_entry_point != 0
                }
                Err(e) => return Err(ElfLoaderError::ParseError(e)),
            };

        Ok(Self { file, parsed })
    }

    /// Load the ELF into guest memory.
    fn load_mapped(
        &mut self,
        platform: &(impl litebox::platform::RawPointerProvider + litebox::platform::SystemInfoProvider),
    ) -> Result<litebox_common_linux::loader::MappingInfo, ElfLoaderError> {
        let syscall_entry_point = self.file.task.global.platform.get_syscall_entry_point();
        // When the platform requires syscall rewriting but the binary has no
        // embedded trampoline, reserve space so that brk starts past the
        // runtime trampoline region. RISC-V does not support runtime rewriting
        // yet.
        let reserve = cfg!(not(target_arch = "riscv64"))
            && syscall_entry_point != 0
            && !self.parsed.has_trampoline();
        self.file.reserve_runtime_trampoline = reserve;
        let result = self.parsed.load(&mut self.file, &mut &*platform, reserve)?;
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        if self.parsed.has_trampoline() {
            let patch_key = self.file.file_fd.handle();
            if !self
                .file
                .task
                .global
                .elf_patch_cache
                .lock()
                .get(&patch_key)
                .is_some_and(crate::loader::patch::ElfPatchState::trampoline_is_populated)
            {
                litebox_util_log::error!("trampoline was not populated while loading the ELF");
                return Err(ElfLoaderError::LoadError(
                    litebox_common_linux::loader::ElfLoadError::InvalidProgramHeader,
                ));
            }
        }
        Ok(result)
    }
}

impl<'a, Platform: ShimPlatform> ElfLoader<'a, Platform> {
    /// Parses an ELF file from the given path.
    ///
    /// `execfn` is the filename the program was executed with, as `execve` received it. It can
    /// differ from `path`: it may be relative, or name a script that `path`'s interpreter runs.
    pub fn new(
        task: &'a Task<Platform>,
        path: &'a str,
        execfn: &'a CStr,
    ) -> Result<Self, ElfLoaderError> {
        // Parse the main ELF file.
        let main = FileAndParsed::new(task, path)?;

        // Parse the interpreter ELF file, if any.
        let interp = if let Some(interp_name) = main.parsed.interp(&mut &main.file)? {
            // e.g., /lib64/ld-linux-x86-64.so.2
            let mut interp =
                FileAndParsed::new(task, interp_name.to_str().map_err(|_| Errno::EINVAL)?)?;
            // Linux places the ET_EXEC interpreter high so brk can grow above
            // the fixed-address main image without hitting ld.so.
            interp.file.load_high = true;
            Some(interp)
        } else {
            None
        };

        Ok(Self {
            path,
            execfn,
            main,
            interp,
        })
    }

    /// Load an ELF file and prepare the stack for the new process.
    pub fn load(
        &mut self,
        argv: Vec<CString>,
        envp: Vec<CString>,
        mut aux: AuxVec,
    ) -> Result<ElfLoadInfo, ElfLoaderError> {
        let global = &self.main.file.task.global;

        // Load the main ELF file first so that it gets privileged addresses.
        let info = self.main.load_mapped(global.platform)?;

        // Load the interpreter ELF file, if any.
        let interp = if let Some(interp) = &mut self.interp {
            Some(interp.load_mapped(global.platform)?)
        } else {
            None
        };

        global.mm.set_initial_brk(info.brk);
        aux.insert(AuxKey::AT_PAGESZ, PAGE_SIZE);
        aux.insert(AuxKey::AT_PHDR, info.phdrs_addr);
        aux.insert(AuxKey::AT_PHENT, info.phent_size());
        aux.insert(AuxKey::AT_PHNUM, info.num_phdrs);
        aux.insert(AuxKey::AT_ENTRY, info.entry_point);
        let entry = if let Some(interp) = &interp {
            aux.insert(AuxKey::AT_BASE, interp.base_addr);
            interp.entry_point
        } else {
            info.entry_point
        };

        let sp = unsafe {
            let length = litebox::mm::page::NonZeroPageSize::new(super::DEFAULT_STACK_SIZE)
                .expect("DEFAULT_STACK_SIZE is not page-aligned");
            global
                .mm
                .create_stack_pages(None, length, CreatePagesFlags::TOP_DOWN)
                .map_err(ElfLoaderError::MappingError)?
        };
        let mut stack = UserStack::<Platform>::new(
            UserPtrMut::from_platform_ptr::<Platform>(sp),
            super::DEFAULT_STACK_SIZE,
        )
        .ok_or(ElfLoaderError::InvalidStackAddr)?;
        stack
            .init(self.execfn, argv, envp, aux)
            .ok_or(ElfLoaderError::InvalidStackAddr)?;

        Ok(ElfLoadInfo {
            entry_point: entry,
            user_stack_top: stack.get_cur_stack_top(),
        })
    }

    /// Returns the command name from the ELF path.
    pub fn comm(&self) -> &[u8] {
        self.path.rsplit('/').next().unwrap_or("unknown").as_bytes()
    }

    /// The main ELF file, which outlives the loader's descriptor.
    pub(crate) fn executable_file(&self) -> &litebox::fs::File<Platform> {
        &self.main.file.file_fd
    }
}

#[derive(Error, Debug)]
pub enum ElfLoaderError {
    #[error("task process ID does not match the shim")]
    InvalidProcessId,
    #[error("inherited descriptors cannot be installed")]
    InvalidInheritedFds,
    #[error("failed to open the ELF file")]
    OpenError(#[from] Errno),
    #[error("failed to parse the ELF file")]
    ParseError(#[from] litebox_common_linux::loader::ElfParseError<Errno>),
    #[error("failed to load the ELF file")]
    LoadError(#[from] litebox_common_linux::loader::ElfLoadError<Errno>),
    #[error("invalid stack")]
    InvalidStackAddr,
    #[error("failed to mmap")]
    MappingError(#[from] MappingError),
}

impl From<ElfLoaderError> for litebox_common_linux::errno::Errno {
    fn from(value: ElfLoaderError) -> Self {
        match value {
            ElfLoaderError::OpenError(e) => e,
            ElfLoaderError::InvalidProcessId | ElfLoaderError::InvalidInheritedFds => {
                litebox_common_linux::errno::Errno::EINVAL
            }
            ElfLoaderError::ParseError(e) => e.into(),
            ElfLoaderError::InvalidStackAddr | ElfLoaderError::MappingError(_) => {
                litebox_common_linux::errno::Errno::ENOMEM
            }
            ElfLoaderError::LoadError(e) => e.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::{vec, vec::Vec};

    use crate::syscalls::tests::TestPlatform;
    use litebox::platform::PageManagementProvider;

    use super::*;

    const ELF_HEADER_SIZE: usize = 64;
    const ELF_HEADER_SIZE_U16: u16 = 64;
    const PROGRAM_HEADER_SIZE_U16: u16 = 56;
    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    #[cfg(target_arch = "x86_64")]
    const EM_HOST: u16 = 62;
    #[cfg(target_arch = "aarch64")]
    const EM_HOST: u16 = 183;
    #[cfg(target_arch = "riscv64")]
    const EM_HOST: u16 = 243;
    const PT_LOAD: u32 = 1;
    const PT_INTERP: u32 = 3;
    const PF_X: u32 = 1;
    const PF_R: u32 = 4;
    const EXEC_LOAD_ADDR: u64 = 0x400000;
    const INTERP_PATH_OFFSET: usize = 0x200;
    const INTERP_PATH: &[u8] = b"/ld.so\0";

    #[derive(Clone, Copy)]
    struct ProgramHeader {
        typ: u32,
        flags: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
        align: u64,
    }

    fn push_u16(buf: &mut Vec<u8>, value: u16) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u32(buf: &mut Vec<u8>, value: u32) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn push_u64(buf: &mut Vec<u8>, value: u64) {
        buf.extend_from_slice(&value.to_le_bytes());
    }

    fn append_elf_header(buf: &mut Vec<u8>, elf_type: u16, entry: u64, phnum: u16) {
        buf.extend_from_slice(b"\x7fELF");
        buf.extend_from_slice(&[2, 1, 1, 0]);
        buf.extend_from_slice(&[0; 8]);
        push_u16(buf, elf_type);
        push_u16(buf, EM_HOST);
        push_u32(buf, 1);
        push_u64(buf, entry);
        push_u64(buf, u64::from(ELF_HEADER_SIZE_U16));
        push_u64(buf, 0);
        push_u32(buf, 0);
        push_u16(buf, ELF_HEADER_SIZE_U16);
        push_u16(buf, PROGRAM_HEADER_SIZE_U16);
        push_u16(buf, phnum);
        push_u16(buf, 0);
        push_u16(buf, 0);
        push_u16(buf, 0);
        assert_eq!(buf.len(), ELF_HEADER_SIZE);
    }

    fn append_program_header(buf: &mut Vec<u8>, ph: ProgramHeader) {
        push_u32(buf, ph.typ);
        push_u32(buf, ph.flags);
        push_u64(buf, ph.offset);
        push_u64(buf, ph.vaddr);
        push_u64(buf, ph.vaddr);
        push_u64(buf, ph.filesz);
        push_u64(buf, ph.memsz);
        push_u64(buf, ph.align);
    }

    fn elf_with_load_sizes(
        elf_type: u16,
        interp: Option<&[u8]>,
        filesz: u64,
        memsz: u64,
    ) -> Vec<u8> {
        let phnum = if interp.is_some() { 2 } else { 1 };
        let page_size = u64::try_from(PAGE_SIZE).expect("PAGE_SIZE fits u64");
        let entry = if elf_type == ET_EXEC {
            EXEC_LOAD_ADDR
        } else {
            0
        };
        let mut buf = Vec::new();
        append_elf_header(&mut buf, elf_type, entry, phnum);
        append_program_header(
            &mut buf,
            ProgramHeader {
                typ: PT_LOAD,
                flags: PF_R | PF_X,
                offset: 0,
                vaddr: if elf_type == ET_EXEC {
                    EXEC_LOAD_ADDR
                } else {
                    0
                },
                filesz,
                memsz,
                align: page_size,
            },
        );
        if let Some(interp) = interp {
            append_program_header(
                &mut buf,
                ProgramHeader {
                    typ: PT_INTERP,
                    flags: PF_R,
                    offset: u64::try_from(INTERP_PATH_OFFSET).expect("offset fits u64"),
                    vaddr: 0,
                    filesz: u64::try_from(interp.len()).expect("interpreter path length fits u64"),
                    memsz: u64::try_from(interp.len()).expect("interpreter path length fits u64"),
                    align: 1,
                },
            );
        }
        buf.resize(PAGE_SIZE, 0);
        if let Some(interp) = interp {
            buf[INTERP_PATH_OFFSET..INTERP_PATH_OFFSET + interp.len()].copy_from_slice(interp);
        }
        // RISC-V currently loads only ELFs rewritten ahead of time: mark this
        // one as rewritten, with no syscalls.
        #[cfg(target_arch = "riscv64")]
        append_trampoline_header(&mut buf, 0, 0, 0);
        buf
    }

    /// Appends a header marking the file as rewritten ahead of time, with a
    /// trampoline of `size` bytes at `file_offset` loaded at `vaddr`.
    fn append_trampoline_header(buf: &mut Vec<u8>, file_offset: u64, vaddr: u64, size: u64) {
        buf.extend_from_slice(zerocopy::IntoBytes::as_bytes(
            &litebox_trampoline::TrampolineHeader64 {
                magic: *litebox_trampoline::TRAMPOLINE_MAGIC,
                file_offset: file_offset.into(),
                vaddr: vaddr.into(),
                trampoline_size: size.into(),
            },
        ));
    }

    fn minimal_elf(elf_type: u16, interp: Option<&[u8]>) -> Vec<u8> {
        let page_size = u64::try_from(PAGE_SIZE).expect("PAGE_SIZE fits u64");
        elf_with_load_sizes(elf_type, interp, page_size, page_size)
    }

    #[test]
    fn elf_loader_rejects_load_segment_larger_than_memory_during_parse() {
        let task = crate::syscalls::tests::init_platform();
        let page_size = u64::try_from(PAGE_SIZE).expect("PAGE_SIZE fits u64");
        crate::syscalls::tests::create_file(
            &task,
            "/invalid",
            &elf_with_load_sizes(ET_DYN, None, page_size, page_size - 1),
        );

        assert!(matches!(
            ElfLoader::new(&task, "/invalid", c"/invalid"),
            Err(ElfLoaderError::ParseError(
                litebox_common_linux::loader::ElfParseError::BadFormat
            ))
        ));
    }

    #[test]
    fn elf_loader_rejects_empty_program_header_table_during_parse() {
        let task = crate::syscalls::tests::init_platform();
        let mut elf = Vec::new();
        append_elf_header(&mut elf, ET_DYN, 0, 0);
        elf.resize(PAGE_SIZE, 0);
        crate::syscalls::tests::create_file(&task, "/empty", &elf);

        assert!(matches!(
            ElfLoader::new(&task, "/empty", c"/empty"),
            Err(ElfLoaderError::ParseError(
                litebox_common_linux::loader::ElfParseError::BadFormat
            ))
        ));
    }

    #[cfg(target_arch = "riscv64")]
    #[test]
    fn elf_loader_refuses_elf_not_rewritten_ahead_of_time() {
        let task = crate::syscalls::tests::init_platform();
        let mut elf = minimal_elf(ET_DYN, None);
        elf.truncate(PAGE_SIZE);
        crate::syscalls::tests::create_file(&task, "/unrewritten", &elf);

        assert!(matches!(
            ElfLoader::new(&task, "/unrewritten", c"/unrewritten"),
            Err(ElfLoaderError::ParseError(
                litebox_common_linux::loader::ElfParseError::UnpatchedBinary
            ))
        ));
    }

    #[test]
    fn elf_loader_ignores_the_descriptor_limit() {
        let task = crate::syscalls::tests::init_platform();
        crate::syscalls::tests::create_file(&task, "/no-fds", &minimal_elf(ET_DYN, None));
        task.do_prlimit(
            litebox_common_linux::RlimitResource::NOFILE,
            Some(litebox_common_linux::Rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            }),
        )
        .unwrap();

        ElfLoader::new(&task, "/no-fds", c"/no-fds")
            .expect("loading a program needs no free descriptor");
    }

    #[test]
    fn initial_stack_is_placed_top_down() {
        let task = crate::syscalls::tests::init_platform();
        let placement_max =
            <TestPlatform as PageManagementProvider<{ PAGE_SIZE }>>::PLACEMENT_ADDR_MAX;
        // Upper half of the self-placement range.
        let high = placement_max / 2;
        crate::syscalls::tests::create_file(&task, "/stack-pie", &minimal_elf(ET_DYN, None));

        let mut elf_loader = ElfLoader::new(&task, "/stack-pie", c"/stack-pie")
            .expect("loader should parse test ELF");
        let load_info = elf_loader
            .load(
                vec![CString::new("/stack-pie").unwrap()],
                Vec::new(),
                task.init_auxv(),
            )
            .expect("loader should initialize the process stack");

        assert!(
            load_info.user_stack_top >= high,
            "initial stack ended at {:#x}, below the top-down address range (>= {high:#x})",
            load_info.user_stack_top,
        );
        assert!(
            load_info.user_stack_top <= placement_max,
            "initial stack ended at {:#x}, above the placement limit {placement_max:#x}",
            load_info.user_stack_top,
        );
    }

    #[test]
    #[cfg_attr(target_os = "macos", ignore = "macOS runner supports PIE guests only")]
    fn elf_placement_keeps_main_low_and_interpreter_high() {
        let task = crate::syscalls::tests::init_platform();
        // Upper half of the self-placement range.
        let high = <TestPlatform as PageManagementProvider<{ PAGE_SIZE }>>::PLACEMENT_ADDR_MAX / 2;

        // Occupy the preferred address and verify that fallback placement remains low.
        let hint = crate::loader::DEFAULT_LOW_ADDR;
        let occupied = task
            .sys_mmap(
                hint,
                PAGE_SIZE,
                litebox_common_linux::ProtFlags::PROT_NONE,
                MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
            .expect("the low ELF hint must be available for this test");
        crate::syscalls::tests::create_file(&task, "/pie", &minimal_elf(ET_DYN, None));
        let mut pie = ElfFile::new(&task, "/pie").expect("test PIE should open");
        let reserved =
            litebox_common_linux::loader::MapMemory::reserve(&mut pie, PAGE_SIZE, PAGE_SIZE)
                .expect("PIE reservation should retry in the low address space");
        assert!(reserved < high);
        task.sys_munmap(UserPtrMut::from_usize(reserved), PAGE_SIZE)
            .expect("failed to release test PIE reservation");
        task.sys_munmap(occupied, PAGE_SIZE)
            .expect("failed to release occupied hint");

        // Runtime-trampoline space participates in the gap search.
        let trampoline_blocker = task
            .sys_mmap(
                hint + PAGE_SIZE,
                PAGE_SIZE,
                litebox_common_linux::ProtFlags::PROT_NONE,
                MapFlags::MAP_ANONYMOUS | MapFlags::MAP_PRIVATE | MapFlags::MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
            .expect("failed to block the runtime-trampoline region");
        pie.reserve_runtime_trampoline = true;
        let reserved =
            litebox_common_linux::loader::MapMemory::reserve(&mut pie, PAGE_SIZE, PAGE_SIZE)
                .expect("PIE reservation should include runtime-trampoline space");
        assert!(reserved < high);
        assert_ne!(
            reserved, hint,
            "trampoline space must force rejection of the hint"
        );
        task.sys_munmap(UserPtrMut::from_usize(reserved), PAGE_SIZE)
            .expect("failed to release trampoline-aware reservation");
        task.sys_munmap(trampoline_blocker, PAGE_SIZE)
            .expect("failed to release trampoline blocker");

        crate::syscalls::tests::create_file(
            &task,
            "/main",
            &minimal_elf(ET_EXEC, Some(INTERP_PATH)),
        );
        crate::syscalls::tests::create_file(&task, "/ld.so", &minimal_elf(ET_DYN, None));

        let mut loader =
            ElfLoader::new(&task, "/main", c"/main").expect("loader should parse test ELFs");
        let main = loader
            .main
            .load_mapped(task.global.platform)
            .expect("main should load");
        assert_eq!(main.base_addr, 0);

        let interp = loader
            .interp
            .as_mut()
            .expect("test main should have PT_INTERP")
            .load_mapped(task.global.platform)
            .expect("interpreter should load");

        // The interpreter must land high — via the top-down search — so the
        // low ET_EXEC brk heap below it is not capped. The exact address is
        // not asserted: `get_unmmaped_area` returns the highest free gap, and
        // host mappings seeded into the userland VMA tree can sit near the top
        // and push that gap below the very top slot (see `mm/linux.rs`). Assert
        // the invariant that matters — placement in the high half of the
        // self-placement range, far above the low-heap region — not one exact slot.
        assert!(
            interp.base_addr >= high,
            "ET_EXEC interpreter loaded at {:#x}, near the low-heap region {:#x} rather than top-down high (>= {high:#x})",
            interp.base_addr,
            crate::loader::DEFAULT_LOW_ADDR,
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn runtime_trampoline_stays_below_main_brk() {
        let task = crate::syscalls::tests::init_platform();
        assert_ne!(
            litebox::platform::SystemInfoProvider::get_syscall_entry_point(task.global.platform),
            0
        );
        let mut elf = minimal_elf(ET_DYN, None);
        elf[128..].fill(0x90);
        for slot in elf[128..].as_chunks_mut::<16>().0 {
            slot[..2].copy_from_slice(&[0x0f, 0x05]);
        }
        crate::syscalls::tests::create_file(&task, "/brk-main", &elf);

        let mut loader =
            ElfLoader::new(&task, "/brk-main", c"/brk-main").expect("loader should parse test ELF");
        let info = loader
            .main
            .load_mapped(task.global.platform)
            .expect("main should load");
        // The x86-64 runtime trampoline fills the loader's reservation exactly.
        let reservation = litebox_common_linux::loader::runtime_trampoline_reservation(
            info.base_addr + PAGE_SIZE,
        )
        .unwrap();
        assert_eq!(
            task.global.mm.get_memory_permissions(
                NonZeroAddress::new(reservation.start).unwrap(),
                NonZeroPageSize::new(reservation.len()).unwrap(),
            ),
            Some(
                litebox::platform::page_mgmt::MemoryRegionPermissions::READ
                    | litebox::platform::page_mgmt::MemoryRegionPermissions::EXEC
            ),
            "the runtime trampoline should be mapped at {reservation:#x?}",
        );
        assert!(
            reservation.end <= info.brk,
            "trampoline {reservation:#x?} caps the brk heap starting at {:#x}",
            info.brk,
        );
    }

    /// An empty top `PT_LOAD` still ends the image, as on Linux, so the brk heap
    /// starts past the runtime trampoline reserved after it.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn empty_top_segment_keeps_runtime_trampoline_below_brk() {
        let task = crate::syscalls::tests::init_platform();
        assert_ne!(
            litebox::platform::SystemInfoProvider::get_syscall_entry_point(task.global.platform),
            0
        );
        let mut elf = Vec::new();
        append_elf_header(&mut elf, ET_DYN, 0, 2);
        append_program_header(
            &mut elf,
            ProgramHeader {
                typ: PT_LOAD,
                flags: PF_R | PF_X,
                offset: 0,
                vaddr: 0,
                filesz: PAGE_SIZE as u64,
                memsz: PAGE_SIZE as u64,
                align: PAGE_SIZE as u64,
            },
        );
        let empty_start = 3 * PAGE_SIZE;
        append_program_header(
            &mut elf,
            ProgramHeader {
                typ: PT_LOAD,
                flags: PF_R,
                offset: 0,
                vaddr: empty_start as u64,
                filesz: 0,
                memsz: 0,
                align: PAGE_SIZE as u64,
            },
        );
        elf.resize(PAGE_SIZE, 0);
        crate::syscalls::tests::create_file(&task, "/empty-top", &elf);

        let mut loader = ElfLoader::new(&task, "/empty-top", c"/empty-top")
            .expect("loader should parse test ELF");
        let info = loader
            .main
            .load_mapped(task.global.platform)
            .expect("main should load");
        let reservation = litebox_common_linux::loader::runtime_trampoline_reservation(
            info.base_addr + empty_start,
        )
        .unwrap();
        assert!(
            reservation.end <= info.brk,
            "trampoline reservation {reservation:#x?} caps the brk heap starting at {:#x}",
            info.brk,
        );
    }

    /// RISC-V does not support runtime rewriting yet, so an ELF rewritten with
    /// no syscalls gets no runtime trampoline reservation below its brk heap.
    #[cfg(target_arch = "riscv64")]
    #[test]
    fn syscall_free_elf_reserves_no_runtime_trampoline() {
        let task = crate::syscalls::tests::init_platform();
        crate::syscalls::tests::create_file(&task, "/no-syscalls", &minimal_elf(ET_DYN, None));

        let mut loader = ElfLoader::new(&task, "/no-syscalls", c"/no-syscalls")
            .expect("loader should parse test ELF");
        let info = loader
            .main
            .load_mapped(task.global.platform)
            .expect("main should load");
        assert!(
            info.brk - info.base_addr
                < litebox_common_linux::loader::RUNTIME_TRAMPOLINE_RESERVATION_SIZE
        );
    }

    /// Code that the test pre-placed at `start`, whose readable copy is `bytes`.
    struct Preplaced {
        start: usize,
        bytes: Vec<u8>,
    }

    impl ExecuteInPlaceProvider for Preplaced {
        fn preplaced_code(&self, range: Range<usize>) -> Option<&[u8]> {
            let start = range.start.checked_sub(self.start)?;
            self.bytes.get(start..start.checked_add(range.len())?)
        }
    }

    /// Maps like `file`, but executes the code in `preplaced` in place.
    struct PreplacedMapper<'a, 'b> {
        file: &'b mut ElfFile<'a, TestPlatform>,
        preplaced: &'b Preplaced,
    }

    impl litebox_common_linux::loader::MapMemory for PreplacedMapper<'_, '_> {
        type Error = Errno;

        const POPULATES_TRAMPOLINE: bool =
            <ElfFile<'_, TestPlatform> as litebox_common_linux::loader::MapMemory>::POPULATES_TRAMPOLINE;

        fn reserve(&mut self, len: usize, align: usize) -> Result<usize, Errno> {
            self.file.reserve(len, align)
        }

        fn map_file(
            &mut self,
            address: usize,
            len: usize,
            offset: u64,
            prot: &Protection,
        ) -> Result<(), Errno> {
            self.file.map_file(address, len, offset, prot)
        }

        fn map_zero(&mut self, address: usize, len: usize, prot: &Protection) -> Result<(), Errno> {
            self.file.map_zero(address, len, prot)
        }

        fn protect(&mut self, address: usize, len: usize, prot: &Protection) -> Result<(), Errno> {
            self.file.protect(address, len, prot)
        }

        fn map_preplaced(
            &mut self,
            pages: Range<usize>,
            segment: &PreplacedSegment<'_>,
            prot: &Protection,
        ) -> Result<bool, Errno> {
            self.file
                .map_preplaced_from(self.preplaced, pages, segment, *prot)
        }

        fn is_preplaced(&self, pages: Range<usize>) -> bool {
            self.preplaced.preplaced_code(pages).is_some()
        }
    }

    const PREPLACED_FILL: u8 = 0xcc;
    const PREPLACED_CODE_LEN: usize = 0x200;

    /// An ET_EXEC rewritten ahead of time, with no syscalls, whose single
    /// executable segment holds the first `filesz` bytes of the file.
    fn preplaced_elf(filesz: usize, memsz: usize) -> Vec<u8> {
        let mut elf = elf_with_load_sizes(ET_EXEC, None, filesz as u64, memsz as u64);
        elf.truncate(PAGE_SIZE);
        append_trampoline_header(&mut elf, 0, 0, 0);
        elf
    }

    /// Pre-places the first `len` bytes of `code` in its page at `start`,
    /// filling the rest of the page.
    fn preplace(start: usize, code: &[u8], len: usize) -> Preplaced {
        let mut bytes = code[..len].to_vec();
        bytes.resize(PAGE_SIZE, PREPLACED_FILL);
        Preplaced { start, bytes }
    }

    /// Loads `path` like the shim, executing the code in `preplaced` in place.
    fn load_preplaced(
        task: &Task<TestPlatform>,
        path: &str,
        preplaced: &Preplaced,
    ) -> Result<
        litebox_common_linux::loader::MappingInfo,
        litebox_common_linux::loader::ElfLoadError<Errno>,
    > {
        let FileAndParsed { mut file, parsed } =
            FileAndParsed::new(task, path).expect("test ELF should parse");
        parsed.load(
            &mut PreplacedMapper {
                file: &mut file,
                preplaced,
            },
            &mut &*task.global.platform,
            false,
        )
    }

    /// Asserts that `pages` are mapped read-execute and hold nothing the
    /// loader wrote: the test platform's fresh pages are zeroed.
    fn assert_mapped_unwritten(task: &Task<TestPlatform>, pages: Range<usize>) {
        assert_eq!(
            task.global.mm.get_memory_permissions(
                NonZeroAddress::new(pages.start).unwrap(),
                NonZeroPageSize::new(pages.len()).unwrap(),
            ),
            Some(
                litebox::platform::page_mgmt::MemoryRegionPermissions::READ
                    | litebox::platform::page_mgmt::MemoryRegionPermissions::EXEC
            ),
        );
        let contents = crate::UserPtr::<u8>::from_usize(pages.start)
            .to_owned_slice::<TestPlatform>(pages.len())
            .expect("pre-placed pages should be readable");
        assert!(
            contents.iter().all(|&byte| byte == 0),
            "the loader wrote pre-placed pages at {pages:#x?}"
        );
    }

    #[test]
    #[cfg_attr(target_os = "macos", ignore = "macOS runner supports PIE guests only")]
    fn preplaced_code_executes_in_place() {
        let task = crate::syscalls::tests::init_platform();
        let elf = preplaced_elf(PREPLACED_CODE_LEN, PREPLACED_CODE_LEN);
        crate::syscalls::tests::create_file(&task, "/xip", &elf);
        let start = usize::try_from(EXEC_LOAD_ADDR).unwrap();

        let info = load_preplaced(&task, "/xip", &preplace(start, &elf, PREPLACED_CODE_LEN))
            .expect("matching pre-placed code should load");
        assert_mapped_unwritten(&task, start..start + PAGE_SIZE);
        // Only the pre-placed segment holds the program headers.
        assert_eq!(info.phdrs_addr, start + ELF_HEADER_SIZE);
    }

    #[test]
    #[cfg_attr(target_os = "macos", ignore = "macOS runner supports PIE guests only")]
    fn preplaced_code_differing_from_the_file_is_refused() {
        let task = crate::syscalls::tests::init_platform();
        let elf = preplaced_elf(PREPLACED_CODE_LEN, PREPLACED_CODE_LEN);
        crate::syscalls::tests::create_file(&task, "/xip", &elf);
        let mut preplaced = preplace(
            usize::try_from(EXEC_LOAD_ADDR).unwrap(),
            &elf,
            PREPLACED_CODE_LEN,
        );
        preplaced.bytes[PREPLACED_CODE_LEN - 1] ^= 1;

        assert!(matches!(
            load_preplaced(&task, "/xip", &preplaced),
            Err(litebox_common_linux::loader::ElfLoadError::Map(
                Errno::ENOEXEC
            ))
        ));
    }

    #[test]
    #[cfg_attr(target_os = "macos", ignore = "macOS runner supports PIE guests only")]
    fn preplaced_code_needing_zero_fill_is_refused() {
        let task = crate::syscalls::tests::init_platform();
        let elf = preplaced_elf(PREPLACED_CODE_LEN, 2 * PREPLACED_CODE_LEN);
        crate::syscalls::tests::create_file(&task, "/xip", &elf);
        let preplaced = preplace(
            usize::try_from(EXEC_LOAD_ADDR).unwrap(),
            &elf,
            PREPLACED_CODE_LEN,
        );

        assert!(matches!(
            load_preplaced(&task, "/xip", &preplaced),
            Err(litebox_common_linux::loader::ElfLoadError::Map(
                Errno::ENOEXEC
            ))
        ));
    }

    /// The start of the data segment of [`data_and_code_elf`], and the end of
    /// its zero-filled tail, a page past its file bytes.
    const DATA_START: usize = 0x40_0000;
    const DATA_END: usize = DATA_START + 2 * PAGE_SIZE;
    /// The start of the pre-placed code of [`data_and_code_elf`].
    const CODE_START: usize = DATA_START + 0x10_0000;

    /// An ET_EXEC rewritten ahead of time, with no syscalls, with a writable
    /// data segment at [`DATA_START`], then code at [`CODE_START`]. Both
    /// segments hold the first [`PREPLACED_CODE_LEN`] bytes of the file, the
    /// program headers included.
    fn data_and_code_elf() -> Vec<u8> {
        const PF_W: u32 = 2;
        let segment = |flags, vaddr: usize, memsz: usize| ProgramHeader {
            typ: PT_LOAD,
            flags,
            offset: 0,
            vaddr: vaddr as u64,
            filesz: PREPLACED_CODE_LEN as u64,
            memsz: memsz as u64,
            align: PAGE_SIZE as u64,
        };
        let mut elf = Vec::new();
        append_elf_header(&mut elf, ET_EXEC, CODE_START as u64, 2);
        append_program_header(
            &mut elf,
            segment(PF_R | PF_W, DATA_START, PAGE_SIZE + PREPLACED_CODE_LEN),
        );
        append_program_header(
            &mut elf,
            segment(PF_R | PF_X, CODE_START, PREPLACED_CODE_LEN),
        );
        elf.resize(PAGE_SIZE, 0);
        append_trampoline_header(&mut elf, 0, 0, 0);
        elf
    }

    /// Loads `elf`, from [`data_and_code_elf`], with its code pre-placed.
    fn load_data_and_code(elf: &[u8]) -> litebox_common_linux::loader::MappingInfo {
        let task = crate::syscalls::tests::init_platform();
        crate::syscalls::tests::create_file(&task, "/xip", elf);
        let info = load_preplaced(
            &task,
            "/xip",
            &preplace(CODE_START, elf, PREPLACED_CODE_LEN),
        )
        .expect("matching pre-placed code should load");
        assert_mapped_unwritten(&task, CODE_START..CODE_START + PAGE_SIZE);
        info
    }

    /// The heap grows from the end of the segments in ordinary memory, not
    /// from the end of pre-placed code above them.
    #[test]
    #[cfg_attr(target_os = "macos", ignore = "macOS runner supports PIE guests only")]
    fn preplaced_code_does_not_raise_brk() {
        let info = load_data_and_code(&data_and_code_elf());
        assert_eq!(
            info.brk,
            DATA_END.next_multiple_of(litebox_common_linux::HOST_PAGE_SIZE)
        );
    }

    /// `AT_PHDR` names the program headers in ordinary memory, where they are
    /// readable, although the pre-placed code, which comes later, holds them
    /// too.
    #[test]
    #[cfg_attr(target_os = "macos", ignore = "macOS runner supports PIE guests only")]
    fn program_headers_are_found_in_ordinary_memory() {
        let info = load_data_and_code(&data_and_code_elf());
        assert_eq!(info.phdrs_addr, DATA_START + ELF_HEADER_SIZE);
    }

    /// Only the x86-64 loader maps the trampoline itself, rather than leaving
    /// it to the patch module, which consults the platform's pre-placed code.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn preplaced_trampoline_executes_in_place() {
        const TRAMPOLINE_LEN: usize = 0x100;
        let task = crate::syscalls::tests::init_platform();
        let start = usize::try_from(EXEC_LOAD_ADDR).unwrap();
        let trampoline_start = start + PAGE_SIZE;
        let mut elf = preplaced_elf(PREPLACED_CODE_LEN, PREPLACED_CODE_LEN);
        elf.truncate(PAGE_SIZE);
        elf.resize(PAGE_SIZE + TRAMPOLINE_LEN, 0x90);
        append_trampoline_header(
            &mut elf,
            PAGE_SIZE as u64,
            trampoline_start as u64,
            TRAMPOLINE_LEN as u64,
        );
        crate::syscalls::tests::create_file(&task, "/xip", &elf);

        let mut preplaced = preplace(start, &elf, PREPLACED_CODE_LEN);
        let mut trampoline = elf[PAGE_SIZE..PAGE_SIZE + TRAMPOLINE_LEN].to_vec();
        // The loader writes the syscall entry point into the trampoline.
        trampoline[..8].copy_from_slice(
            &litebox::platform::SystemInfoProvider::get_syscall_entry_point(task.global.platform)
                .to_ne_bytes(),
        );
        preplaced
            .bytes
            .extend_from_slice(&preplace(trampoline_start, &trampoline, TRAMPOLINE_LEN).bytes);

        load_preplaced(&task, "/xip", &preplaced)
            .expect("matching pre-placed code and trampoline should load");
        assert_mapped_unwritten(&task, start..trampoline_start + PAGE_SIZE);
    }
}
