// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Hyper-V's hypercall interface and Virtual Secure Mode (VSM), as Hyper-V's
//! TLFS describes them, for a kernel in a partition's VTL1 (e.g., LVBS's):
//! the synthetic MSRs, hypercalls through the hypercall page, VP registers,
//! VTL protections, enabling VTL1 on other VPs, and TLB flushes.
//!
//! Copied from `litebox_platform_lvbs::mshv`. A kernel gives each CPU its
//! [`Hypercalls`]: the hypercall page's address, and the CPU's own input and
//! output pages.

use core::ops::Range;
use x86_64::registers::model_specific::Msr;

const HV_X64_MSR_GUEST_OS_ID: u32 = 0x4000_0000;
const HV_X64_MSR_HYPERCALL: u32 = 0x4000_0001;
const HV_X64_MSR_HYPERCALL_ENABLE: u64 = 1;
const HV_X64_MSR_VP_INDEX: u32 = 0x4000_0002;
const HV_X64_MSR_VP_ASSIST_PAGE: u32 = 0x4000_0073;
const HV_X64_MSR_VP_ASSIST_PAGE_ENABLE: u64 = 1;

const HVCALL_MODIFY_VTL_PROTECTION_MASK: u16 = 0x000c;
const HVCALL_ENABLE_VP_VTL: u16 = 0x000f;
const HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE_EX: u16 = 0x0013;
const HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST_EX: u16 = 0x0014;
const HVCALL_GET_VP_REGISTERS: u16 = 0x0050;
const HVCALL_SET_VP_REGISTERS: u16 = 0x0051;

const HV_HYPERCALL_RESULT_MASK: u64 = 0xffff;
const HV_HYPERCALL_VARHEAD_OFFSET: u32 = 17;
const HV_HYPERCALL_REP_COMP_OFFSET: u32 = 32;
const HV_HYPERCALL_REP_COMP_MASK: u64 = 0xfff << HV_HYPERCALL_REP_COMP_OFFSET;
const HV_HYPERCALL_REP_START_OFFSET: u32 = 48;
const HV_HYPERCALL_REP_START_MASK: u64 = 0xfff << HV_HYPERCALL_REP_START_OFFSET;

const HV_PARTITION_ID_SELF: u64 = u64::MAX;
const HV_VP_INDEX_SELF: u32 = u32::MAX - 1;

const HV_REGISTER_PENDING_EVENT0: u32 = 0x0001_0004;
const HV_REGISTER_VSM_CODEPAGE_OFFSETS: u32 = 0x000d_0002;
const HV_REGISTER_VSM_PARTITION_CONFIG: u32 = 0x000d_0007;
const HV_REGISTER_VSM_VP_SECURE_CONFIG_VTL0: u32 = 0x000d_0010;

const HV_FLUSH_ALL_VIRTUAL_ADDRESS_SPACES: u64 = 1 << 1;
const HV_GENERIC_SET_SPARSE_4K: u64 = 0;

const MSR_IA32_CR_PAT: u32 = 0x277;

const PAGE_SIZE: usize = 4096;

/// The most VPs a [`VpSet`] holds.
pub const MAX_VPS: usize = 128;
const VP_SET_BANKS: usize = MAX_VPS.div_ceil(64);

/// The guest OS ID a kernel reports, as the legacy LVBS runner did: Linux's
/// vendor ID with a canonical vendor, and a kernel version.
pub const GUEST_OS_ID: u64 = (0x8100 << 48) | (0x80 << 48) | (266_002 << 16);

/// A VTL.
pub const VTL0: u8 = 0;
pub const VTL1: u8 = 1;

/// A hypercall's failure: its nonzero `HV_STATUS_*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HvStatus(pub u16);

/// The calling VP's index.
///
/// # Panics
///
/// If Hyper-V's is past 32 bits.
pub fn vp_index() -> u32 {
    // Safety: Hyper-V's VP index MSR; reading has no side effects.
    let index = unsafe { Msr::new(HV_X64_MSR_VP_INDEX).read() };
    u32::try_from(index).expect("a 32-bit VP index")
}

/// Enables the calling VP's hypercalls and VP assist page: its guest OS ID,
/// its VP assist page at guest physical address `assist`, and Hyper-V's
/// hypercall code in the page at `hypercall_page`.
///
/// # Safety
///
/// `assist` must be a page the VP keeps for Hyper-V, and `hypercall_page`
/// an executable page of the kernel's that holds nothing else, for good:
/// Hyper-V writes them.
///
/// # Panics
///
/// If Hyper-V refuses a setting.
pub unsafe fn enable(assist: u64, hypercall_page: u64) {
    let write = |msr: u32, value: u64| {
        // Safety: Hyper-V's synthetic MSRs, set as the TLFS says, for this
        // VP; the pages they name are the caller's to give.
        unsafe { Msr::new(msr).write(value) };
        // Safety: as above; reading has no side effects.
        let read = unsafe { Msr::new(msr).read() };
        assert_eq!(read, value, "Hyper-V refused MSR {msr:#x}");
    };
    write(
        HV_X64_MSR_VP_ASSIST_PAGE,
        assist | HV_X64_MSR_VP_ASSIST_PAGE_ENABLE,
    );
    write(HV_X64_MSR_GUEST_OS_ID, GUEST_OS_ID);
    write(
        HV_X64_MSR_HYPERCALL,
        hypercall_page | HV_X64_MSR_HYPERCALL_ENABLE,
    );
}

/// A page, at its kernel address and its guest physical address.
#[derive(Clone, Copy, Debug)]
pub struct Page {
    pub va: *mut u8,
    pub gpa: u64,
}

/// What a lower VTL may do with a page (`HvCallModifyVtlProtectionMask`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access(u8);

impl Access {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const KERNEL_EXECUTE: Self = Self(4);
    pub const USER_EXECUTE: Self = Self(8);
    pub const FULL: Self = Self(0xf);
}

/// Where Hyper-V's VTL call and VTL return are in the hypercall page.
#[derive(Clone, Copy, Debug)]
pub struct CodePageOffsets {
    pub vtl_call: u16,
    pub vtl_return: u16,
}

/// A set of VPs, by index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VpSet([u64; VP_SET_BANKS]);

impl VpSet {
    /// # Panics
    ///
    /// If `vp` is [`MAX_VPS`] or more.
    pub fn insert(&mut self, vp: u32) {
        let vp = vp as usize;
        assert!(vp < MAX_VPS, "VP {vp} is past the set's {MAX_VPS}");
        self.0[vp / 64] |= 1 << (vp % 64);
    }

    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|&bank| bank == 0)
    }
}

/// A segment register's state, as Hyper-V takes it.
#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct Segment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub attributes: u16,
}

/// A descriptor-table register's state, as Hyper-V takes it.
#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct Table {
    pad: [u16; 3],
    pub limit: u16,
    pub base: u64,
}

/// The state a VP begins VTL1 in (`HV_INITIAL_VP_CONTEXT`).
#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct InitialContext {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub cs: Segment,
    pub ds: Segment,
    pub es: Segment,
    pub fs: Segment,
    pub gs: Segment,
    pub ss: Segment,
    pub tr: Segment,
    pub ldtr: Segment,
    pub idtr: Table,
    pub gdtr: Table,
    pub efer: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub msr_cr_pat: u64,
}

impl InitialContext {
    /// The calling CPU's long-mode state (its page table, control registers,
    /// descriptor tables, EFER, and PAT), to begin at `rip` with `rsp`, with
    /// 64-bit code, data, and busy-TSS segments of these selectors (limits as
    /// the legacy LVBS runner's: 64-bit mode ignores them), the TSS at
    /// `tss_base`.
    pub fn current_long_mode(
        rip: u64,
        rsp: u64,
        code: u16,
        data: u16,
        tss: u16,
        tss_base: u64,
    ) -> Self {
        use x86_64::instructions::tables::{sgdt, sidt};
        use x86_64::registers::control::{Cr0, Cr3, Cr4};
        use x86_64::registers::model_specific::Efer;
        const ACCESSED: u16 = 1 << 0;
        const WRITABLE: u16 = 1 << 1;
        const EXECUTABLE: u16 = 1 << 3;
        const USER_SEGMENT: u16 = 1 << 4;
        const PRESENT: u16 = 1 << 7;
        const AVAILABLE: u16 = 1 << 12;
        const LONG_MODE: u16 = 1 << 13;

        let (gdt, idt) = (sgdt(), sidt());
        let (cr3, cr3_flags) = Cr3::read_raw();
        let data_attributes = ACCESSED | WRITABLE | USER_SEGMENT | PRESENT | AVAILABLE;
        Self {
            rip,
            rsp,
            rflags: x86_64::registers::rflags::read_raw(),
            cs: Segment {
                selector: code,
                attributes: data_attributes | EXECUTABLE | LONG_MODE,
                ..Default::default()
            },
            ss: Segment {
                selector: data,
                attributes: data_attributes,
                ..Default::default()
            },
            tr: Segment {
                base: tss_base,
                limit: 0x67,
                selector: tss,
                // A busy 64-bit TSS.
                attributes: ACCESSED | WRITABLE | EXECUTABLE | PRESENT,
            },
            idtr: Table {
                limit: idt.limit,
                base: idt.base.as_u64(),
                ..Default::default()
            },
            gdtr: Table {
                limit: gdt.limit,
                base: gdt.base.as_u64(),
                ..Default::default()
            },
            efer: Efer::read_raw(),
            cr0: Cr0::read_raw(),
            cr3: cr3.start_address().as_u64() | u64::from(cr3_flags),
            cr4: Cr4::read_raw(),
            // Safety: reading PAT has no side effects.
            msr_cr_pat: unsafe { Msr::new(MSR_IA32_CR_PAT).read() },
            ..Default::default()
        }
    }
}

/// An `HV_INPUT_VTL`: the VTL a hypercall acts in, if not the caller's.
fn input_vtl(vtl: Option<u8>) -> u8 {
    vtl.map_or(0, |vtl| (vtl & 0xf) | 1 << 4)
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct EnableVpVtl {
    partition_id: u64,
    vp_index: u32,
    target_vtl: u8,
    mbz0: u8,
    mbz1: u16,
    vp_context: InitialContext,
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct VpRegistersHeader {
    partition_id: u64,
    vp_index: u32,
    target_vtl: u8,
    padding: [u8; 3],
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct SetVpRegister {
    header: VpRegistersHeader,
    name: u32,
    padding1: u32,
    padding2: u64,
    value_low: u64,
    value_high: u64,
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct GetVpRegister {
    header: VpRegistersHeader,
    name: u32,
    padding: u32,
}

/// The most pages one `HvCallModifyVtlProtectionMask` names, in an input page.
const MODIFY_MAX_PAGES: usize = MODIFY_MAX_COUNT as usize;
/// An input page's 4096 bytes, but the header's 16, in 8-byte entries.
const MODIFY_MAX_COUNT: u16 = (4096 - 16) / 8;

#[derive(Clone, Copy)]
#[repr(C, packed)]
struct ModifyVtlProtectionMask {
    partition_id: u64,
    map_flags: u32,
    target_vtl: u8,
    reserved8: u8,
    reserved16: u16,
    gpa_page_list: [u64; MODIFY_MAX_PAGES],
}

/// A VP set's header and banks (`HV_VP_SET` in sparse 4K format, every bank
/// valid), the variable header of the `_EX` flushes.
#[derive(Clone, Copy)]
#[repr(C, packed)]
struct VpSetHeader {
    format: u64,
    valid_bank_mask: u64,
    banks: [u64; VP_SET_BANKS],
}

impl VpSetHeader {
    fn new(vps: &VpSet) -> Self {
        Self {
            format: HV_GENERIC_SET_SPARSE_4K,
            valid_bank_mask: (1 << VP_SET_BANKS) - 1,
            banks: vps.0,
        }
    }

    /// The hypercall's variable header size, in 8-byte words: the banks, as
    /// Linux and the legacy LVBS runner give it.
    #[expect(clippy::cast_possible_truncation, reason = "a few banks")]
    const WORDS: u16 = VP_SET_BANKS as u16;
}

#[derive(Clone, Copy)]
#[repr(C, packed)]
struct FlushSpaceEx {
    address_space: u64,
    flags: u64,
    vps: VpSetHeader,
}

/// The most GVA ranges one `HvCallFlushVirtualAddressListEx` names, in an
/// input page.
const FLUSH_MAX_RANGES: usize = (PAGE_SIZE - 16 - size_of::<VpSetHeader>()) / 8;
/// The most pages after the first one GVA range names.
const FLUSH_MAX_ADDITIONAL_PAGES: u64 = 0xfff;

#[derive(Clone, Copy)]
#[repr(C, packed)]
struct FlushListEx {
    address_space: u64,
    flags: u64,
    vps: VpSetHeader,
    ranges: [u64; FLUSH_MAX_RANGES],
}

const _: () = assert!(size_of::<EnableVpVtl>() <= PAGE_SIZE);
const _: () = assert!(size_of::<ModifyVtlProtectionMask>() <= PAGE_SIZE);
const _: () = assert!(size_of::<FlushListEx>() <= PAGE_SIZE);

/// A CPU's hypercalls (see the module docs): only its CPU uses them, with
/// interrupts disabled, so that nothing else writes its pages meanwhile.
pub struct Hypercalls {
    code: u64,
    input: Page,
    output: Page,
}

// Safety: `Hypercalls` owns its pages, which only one CPU uses at a time.
unsafe impl Send for Hypercalls {}

impl Hypercalls {
    /// # Safety
    ///
    /// `code` must be the kernel address of the hypercall page, enabled (see
    /// [`enable`]); `input` and `output` pages of the kernel's, writable,
    /// that only these hypercalls use, for good.
    pub unsafe fn new(code: u64, input: Page, output: Page) -> Self {
        Self {
            code,
            input,
            output,
        }
    }

    /// A hypercall: its status (see the TLFS's hypercall interface). Interrupts
    /// stay disabled.
    fn call(&mut self, control: u64, input: u64, output: u64) -> u64 {
        let status: u64;
        // Safety: the hypercall page holds Hyper-V's code (see `new`), which
        // follows the Windows x64 ABI: it clobbers rax, rcx, rdx, r8 to r11,
        // and XMM0 to XMM5, which a soft-float kernel does not use. It reads
        // `input` and writes `output`, this CPU's pages.
        unsafe {
            core::arch::asm!(
                "call rax",
                inout("rax") self.code => status,
                inout("rcx") control => _,
                inout("rdx") input => _,
                inout("r8") output => _,
                out("r9") _,
                out("r10") _,
                out("r11") _,
            );
        }
        status
    }

    /// Writes `input` to the input page.
    fn write_input<T: Copy>(&mut self, input: T) {
        const { assert!(size_of::<T>() <= PAGE_SIZE) };
        // Safety: the input page is this CPU's, `PAGE_SIZE` bytes, writable
        // (see `new`), which `T` fits.
        unsafe { self.input.va.cast::<T>().write_unaligned(input) };
    }

    /// A rep hypercall of `count` elements, with `input` and a variable
    /// header of `varhead` words, restarted until every element is done.
    fn rep<T: Copy>(
        &mut self,
        code: u16,
        count: u16,
        varhead: u16,
        input: T,
    ) -> Result<(), HvStatus> {
        self.write_input(input);
        let mut control = u64::from(code)
            | u64::from(varhead) << HV_HYPERCALL_VARHEAD_OFFSET
            | u64::from(count) << HV_HYPERCALL_REP_COMP_OFFSET;
        loop {
            let status = check(self.call(control, self.input.gpa, self.output.gpa))?;
            let done = (status & HV_HYPERCALL_REP_COMP_MASK) >> HV_HYPERCALL_REP_COMP_OFFSET;
            if done >= u64::from(count) {
                return Ok(());
            }
            control =
                (control & !HV_HYPERCALL_REP_START_MASK) | (done << HV_HYPERCALL_REP_START_OFFSET);
        }
    }

    /// Sets the calling VP's register `name`, in `vtl`'s view (the caller's
    /// without one).
    pub fn set_vp_register(
        &mut self,
        name: u32,
        vtl: Option<u8>,
        value: u64,
    ) -> Result<(), HvStatus> {
        let input = SetVpRegister {
            header: VpRegistersHeader {
                partition_id: HV_PARTITION_ID_SELF,
                vp_index: HV_VP_INDEX_SELF,
                target_vtl: input_vtl(vtl),
                padding: [0; 3],
            },
            name,
            value_low: value,
            ..Default::default()
        };
        self.rep(HVCALL_SET_VP_REGISTERS, 1, 0, input)
    }

    /// The calling VP's register `name`, in the caller's VTL's view.
    pub fn vp_register(&mut self, name: u32) -> Result<u64, HvStatus> {
        self.rep(
            HVCALL_GET_VP_REGISTERS,
            1,
            0,
            GetVpRegister {
                header: VpRegistersHeader {
                    partition_id: HV_PARTITION_ID_SELF,
                    vp_index: HV_VP_INDEX_SELF,
                    target_vtl: input_vtl(None),
                    padding: [0; 3],
                },
                name,
                padding: 0,
            },
        )?;
        // Safety: the output page is this CPU's, which the hypercall wrote the
        // register's 128 bits to.
        Ok(unsafe { self.output.va.cast::<u64>().read_unaligned() })
    }

    /// Where the VTL call and VTL return are in the hypercall page.
    pub fn code_page_offsets(&mut self) -> Result<CodePageOffsets, HvStatus> {
        let offsets = self.vp_register(HV_REGISTER_VSM_CODEPAGE_OFFSETS)?;
        Ok(CodePageOffsets {
            vtl_call: (offsets & 0xfff) as u16,
            vtl_return: ((offsets >> 12) & 0xfff) as u16,
        })
    }

    /// The partition's VSM setup, once: VTL protections on, lower VTLs with
    /// full access by default.
    pub fn configure_partition(&mut self) -> Result<(), HvStatus> {
        let enable_vtl_protection = 1;
        let default_mask = u64::from(Access::FULL.0) << 1;
        self.set_vp_register(
            HV_REGISTER_VSM_PARTITION_CONFIG,
            None,
            enable_vtl_protection | default_mask,
        )
    }

    /// VTL0's secure configuration on the calling VP: MBEC, and a locked TLB.
    pub fn secure_vtl0(&mut self) -> Result<(), HvStatus> {
        let (mbec_enabled, tlb_locked) = (1, 1 << 1);
        self.set_vp_register(
            HV_REGISTER_VSM_VP_SECURE_CONFIG_VTL0,
            None,
            mbec_enabled | tlb_locked,
        )
    }

    /// Sets what lower VTLs may do with the pages of guest physical `range`.
    pub fn protect(&mut self, range: Range<u64>, access: Access) -> Result<(), HvStatus> {
        let page = PAGE_SIZE as u64;
        let (mut next, end) = (range.start / page, range.end.div_ceil(page));
        while next < end {
            let count = u16::try_from(end - next)
                .unwrap_or(u16::MAX)
                .min(MODIFY_MAX_COUNT);
            let mut list = [0; MODIFY_MAX_PAGES];
            for (slot, frame) in list.iter_mut().zip(next..) {
                *slot = frame;
            }
            self.rep(
                HVCALL_MODIFY_VTL_PROTECTION_MASK,
                count,
                0,
                ModifyVtlProtectionMask {
                    partition_id: HV_PARTITION_ID_SELF,
                    map_flags: u32::from(access.0),
                    target_vtl: input_vtl(None),
                    reserved8: 0,
                    reserved16: 0,
                    gpa_page_list: list,
                },
            )?;
            next += u64::from(count);
        }
        Ok(())
    }

    /// Enables VTL1 on VP `vp`, which begins there in `context` once VTL0
    /// enters VTL1 on it.
    pub fn enable_vp_vtl(&mut self, vp: u32, context: InitialContext) -> Result<(), HvStatus> {
        self.write_input(EnableVpVtl {
            partition_id: HV_PARTITION_ID_SELF,
            vp_index: vp,
            // The VTL to enable, not one to act in.
            target_vtl: VTL1,
            mbz0: 0,
            mbz1: 0,
            vp_context: context,
        });
        check(self.call(u64::from(HVCALL_ENABLE_VP_VTL), self.input.gpa, 0)).map(drop)
    }

    /// Makes VTL0 take exception `vector`, with `error_code`, as VTL1 next
    /// returns to it on this VP (e.g., a general protection fault, for it to
    /// crash-dump after VTL1 panics).
    pub fn raise_vtl0_exception(&mut self, vector: u8, error_code: u32) -> Result<(), HvStatus> {
        // `HV_X64_PENDING_EXCEPTION_EVENT`: pending, an exception, with an
        // error code.
        let event_pending = 1;
        let deliver_error_code = 1 << 8;
        let event = event_pending
            | deliver_error_code
            | u64::from(vector) << 16
            | u64::from(error_code) << 32;
        self.set_vp_register(HV_REGISTER_PENDING_EVENT0, Some(VTL0), event)
    }

    /// Flushes every translation of the caller's VTL on the VPs `vps`
    /// (`HvCallFlushVirtualAddressSpaceEx`).
    pub fn flush_all(&mut self, vps: &VpSet) -> Result<(), HvStatus> {
        self.rep(
            HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE_EX,
            0,
            VpSetHeader::WORDS,
            FlushSpaceEx {
                address_space: 0,
                flags: HV_FLUSH_ALL_VIRTUAL_ADDRESS_SPACES,
                vps: VpSetHeader::new(vps),
            },
        )
    }

    /// Flushes the translations of the `count` pages from `start` (in every
    /// address space) of the caller's VTL on the VPs `vps`
    /// (`HvCallFlushVirtualAddressListEx`).
    pub fn flush_pages(&mut self, vps: &VpSet, start: u64, count: u64) -> Result<(), HvStatus> {
        let mut input = FlushListEx {
            address_space: 0,
            flags: HV_FLUSH_ALL_VIRTUAL_ADDRESS_SPACES,
            vps: VpSetHeader::new(vps),
            ranges: [0; FLUSH_MAX_RANGES],
        };
        let (mut page, end) = (start / PAGE_SIZE as u64, start / PAGE_SIZE as u64 + count);
        while page < end {
            let mut list = [0; FLUSH_MAX_RANGES];
            let mut ranges = 0;
            for range in &mut list {
                if page == end {
                    break;
                }
                // Its page number, and how many pages after it.
                let additional = (end - page - 1).min(FLUSH_MAX_ADDITIONAL_PAGES);
                *range = page << 12 | additional;
                page += additional + 1;
                ranges += 1;
            }
            input.ranges = list;
            self.rep(
                HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST_EX,
                ranges,
                VpSetHeader::WORDS,
                input,
            )?;
        }
        Ok(())
    }
}

fn check(status: u64) -> Result<u64, HvStatus> {
    match status & HV_HYPERCALL_RESULT_MASK {
        0 => Ok(status),
        failure => Err(HvStatus(u16::try_from(failure).expect("masked to 16 bits"))),
    }
}
