// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Hyper-V, for VTL1 (as `litebox_platform_lvbs::mshv`, from which this is
//! copied): hypercalls, through the hypercall page, with input and output in
//! the calling CPU's pages (see [`crate::vtl`]); VP registers; and VTL1's
//! setup (see Hyper-V's TLFS, "Virtual Secure Mode").

use crate::layout::{self, PAGE_BYTES, PAGE_SIZE};
use crate::vtl;
use litebox_common_lvbs::HypervCallError;
use litebox_platform_vm_kernel::VmKernel;
use x86_64::VirtAddr;
use x86_64::registers::model_specific::Msr;

const HV_X64_MSR_GUEST_OS_ID: u32 = 0x4000_0000;
const HV_X64_MSR_HYPERCALL: u32 = 0x4000_0001;
const HV_X64_MSR_HYPERCALL_ENABLE: u64 = 1;
const HV_X64_MSR_VP_INDEX: u32 = 0x4000_0002;
const HV_X64_MSR_VP_ASSIST_PAGE: u32 = 0x4000_0073;
const HV_X64_MSR_VP_ASSIST_PAGE_ENABLE: u64 = 1;

const HVCALL_MODIFY_VTL_PROTECTION_MASK: u16 = 0x000c;
const HVCALL_ENABLE_VP_VTL: u16 = 0x000f;
const HVCALL_GET_VP_REGISTERS: u16 = 0x0050;
const HVCALL_SET_VP_REGISTERS: u16 = 0x0051;

const HV_HYPERCALL_RESULT_MASK: u64 = 0xffff;
const HV_HYPERCALL_REP_COMP_OFFSET: u32 = 32;
const HV_HYPERCALL_REP_COMP_MASK: u64 = 0xfff << HV_HYPERCALL_REP_COMP_OFFSET;
const HV_HYPERCALL_REP_START_OFFSET: u32 = 48;
const HV_HYPERCALL_REP_START_MASK: u64 = 0xfff << HV_HYPERCALL_REP_START_OFFSET;
const HV_STATUS_SUCCESS: u64 = 0;

const HV_PARTITION_ID_SELF: u64 = u64::MAX;
const HV_VP_INDEX_SELF: u32 = u32::MAX - 1;
const HV_VTL_NORMAL: u8 = 0;
const HV_VTL_SECURE: u8 = 1;

const HV_REGISTER_PENDING_EVENT0: u32 = 0x0001_0004;
const HV_REGISTER_VSM_CODEPAGE_OFFSETS: u32 = 0x000d_0002;
const HV_REGISTER_VSM_PARTITION_CONFIG: u32 = 0x000d_0007;
const HV_REGISTER_VSM_VP_SECURE_CONFIG_VTL0: u32 = 0x000d_0010;

const MSR_IA32_CR_PAT: u32 = 0x277;

/// The guest OS ID VTL1 reports, as the legacy LVBS runner did: Linux's
/// vendor ID with a canonical vendor and a kernel version.
const GUEST_OS_ID: u64 = (0x8100 << 48) | (0x80 << 48) | (266_002 << 16);

bitflags::bitflags! {
    /// What a lower VTL may do with a page (`HvCallModifyVtlProtectionMask`).
    #[derive(Debug, PartialEq, Clone, Copy)]
    struct HvPageProtFlags: u8 {
        const HV_PAGE_ACCESS_NONE = 0x0;
        const HV_PAGE_READABLE = 0x1;
        const HV_PAGE_WRITABLE = 0x2;
        const HV_PAGE_KERNEL_EXECUTABLE = 0x4;
        const HV_PAGE_USER_EXECUTABLE = 0x8;
        const HV_PAGE_FULL_ACCESS = 0xf;
    }
}

bitflags::bitflags! {
    #[derive(Debug, PartialEq, Clone, Copy, Default)]
    struct SegmentAttributes: u16 {
        const ACCESSED = 1 << 0;
        const WRITABLE = 1 << 1;
        const EXECUTABLE = 1 << 3;
        const USER_SEGMENT = 1 << 4;
        const PRESENT = 1 << 7;
        const AVAILABLE = 1 << 12;
        const LONG_MODE = 1 << 13;
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct HvX64SegmentRegister {
    base: u64,
    limit: u32,
    selector: u16,
    attributes: u16,
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct HvX64TableRegister {
    pad: [u16; 3],
    limit: u16,
    base: u64,
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct HvInitVpContext {
    rip: u64,
    rsp: u64,
    rflags: u64,
    cs: HvX64SegmentRegister,
    ds: HvX64SegmentRegister,
    es: HvX64SegmentRegister,
    fs: HvX64SegmentRegister,
    gs: HvX64SegmentRegister,
    ss: HvX64SegmentRegister,
    tr: HvX64SegmentRegister,
    ldtr: HvX64SegmentRegister,
    idtr: HvX64TableRegister,
    gdtr: HvX64TableRegister,
    efer: u64,
    cr0: u64,
    cr3: u64,
    cr4: u64,
    msr_cr_pat: u64,
}

/// Hyper-V's bitfield registers and inputs.
#[allow(
    dead_code,
    reason = "modular_bitfield generates accessors and conversions for every field"
)]
mod bitfields {
    use modular_bitfield::prelude::*;
    use modular_bitfield::specifiers::{B3, B4, B7, B16, B32, B51, B62};

    #[bitfield]
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    pub(super) struct HvInputVtl {
        pub(super) target_vtl: B4,
        pub(super) use_target_vtl: bool,
        #[skip]
        __: B3,
    }

    #[bitfield]
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    pub(super) struct HvRegisterVsmVpSecureVtlConfig {
        pub(super) mbec_enabled: bool,
        pub(super) tlb_locked: bool,
        #[skip]
        __: B62,
    }

    #[bitfield]
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    pub(super) struct HvRegisterVsmPartitionConfig {
        pub(super) enable_vtl_protection: bool,
        pub(super) default_vtl_protection_mask: B4,
        pub(super) zero_memory_on_reset: bool,
        pub(super) deny_lower_vtl_startup: bool,
        pub(super) intercept_acceptance: bool,
        pub(super) intercept_enable_vtl_protection: bool,
        pub(super) intercept_vp_startup: bool,
        pub(super) intercept_cpuid_unimplemented: bool,
        pub(super) intercept_unrecoverable_exception: bool,
        pub(super) intercept_page: bool,
        #[skip]
        __: B51,
    }

    #[bitfield]
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    pub(super) struct HvRegisterVsmCodePageOffsets {
        pub(super) vtl_call_offset: B12,
        pub(super) vtl_return_offset: B12,
        #[skip]
        __: B40,
    }

    #[bitfield]
    #[derive(Clone, Copy, Default)]
    #[repr(C)]
    pub(super) struct HvPendingExceptionEvent {
        pub(super) event_pending: bool,
        pub(super) event_type: B3,
        #[skip]
        __reserved_0: B4,
        pub(super) deliver_error_code: bool,
        #[skip]
        __reserved_1: B7,
        pub(super) vector: B16,
        pub(super) error_code: B32,
    }
}

use bitfields::{
    HvInputVtl, HvPendingExceptionEvent, HvRegisterVsmCodePageOffsets,
    HvRegisterVsmPartitionConfig, HvRegisterVsmVpSecureVtlConfig,
};

impl HvInputVtl {
    fn for_vtl(vtl: u8) -> Self {
        Self::new().with_target_vtl(vtl).with_use_target_vtl(true)
    }

    fn current() -> Self {
        Self::new()
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct HvEnableVpVtl {
    partition_id: u64,
    vp_index: u32,
    target_vtl: HvInputVtl,
    mbz0: u8,
    mbz1: u16,
    vp_context: HvInitVpContext,
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct HvVpRegistersHeader {
    partition_id: u64,
    vp_index: u32,
    target_vtl: HvInputVtl,
    padding: [u8; 3],
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct HvSetVpRegisterInput {
    header: HvVpRegistersHeader,
    name: u32,
    padding1: u32,
    padding2: u64,
    value_low: u64,
    value_high: u64,
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
struct HvGetVpRegisterInput {
    header: HvVpRegistersHeader,
    name: u32,
    padding: u32,
}

/// The most pages one `HvCallModifyVtlProtectionMask` names, in an input
/// page.
const MODIFY_MAX_PAGES: usize = (PAGE_BYTES - 16) / 8;

#[derive(Clone, Copy)]
#[repr(C, packed)]
struct HvInputModifyVtlProtectionMask {
    partition_id: u64,
    map_flags: u32,
    target_vtl: HvInputVtl,
    reserved8: u8,
    reserved16: u16,
    gpa_page_list: [u64; MODIFY_MAX_PAGES],
}

const _: () = assert!(size_of::<HvInputModifyVtlProtectionMask>() <= PAGE_BYTES);
const _: () = assert!(size_of::<HvEnableVpVtl>() <= PAGE_BYTES);

/// The hypercall page's guest physical address: in the image (see
/// `layout`).
fn hypercall_page_gpa() -> u64 {
    layout::hypercall_page().wrapping_sub(crate::boot::vtl1().image_offset)
}

/// A hypercall: its status (see the TLFS's hypercall interface). Interrupts
/// stay disabled (VTL1 never enables them).
fn hypercall(control: u64, input_gpa: u64, output_gpa: u64) -> u64 {
    let status: u64;
    // Safety: the hypercall page holds Hyper-V's code (see `init_cpu`), which
    // follows the Windows x64 ABI: it clobbers rax, rcx, rdx, r8 to r11, and
    // XMM0 to XMM5, which the soft-float kernel does not use; VTL0's and user
    // extended state is saved apart. It reads `input_gpa` and writes
    // `output_gpa`, the calling CPU's pages.
    unsafe {
        core::arch::asm!(
            "call rax",
            inout("rax") layout::hypercall_page() => status,
            inout("rcx") control => _,
            inout("rdx") input_gpa => _,
            inout("r8") output_gpa => _,
            out("r9") _,
            out("r10") _,
            out("r11") _,
        );
    }
    status
}

fn check(status: u64) -> Result<u64, HypervCallError> {
    if status & HV_HYPERCALL_RESULT_MASK == HV_STATUS_SUCCESS {
        Ok(status)
    } else {
        Err(
            HypervCallError::try_from(u32::try_from(status & HV_HYPERCALL_RESULT_MASK).unwrap())
                .unwrap_or(HypervCallError::Unknown),
        )
    }
}

/// A rep hypercall of `count` elements, with input `input` (in the calling
/// CPU's input page), restarted until every element is done.
fn rep_hypercall<T>(code: u16, count: u16, input: T) -> Result<(), HypervCallError> {
    vtl::with_hypercall_pages(|input_page, output_page| {
        // Safety: the input page is the calling CPU's, `PAGE_SIZE` bytes,
        // page-aligned, which `T` fits (asserted by the callers' types).
        unsafe { input_page.ptr.cast::<T>().write_unaligned(input) };
        let mut control = u64::from(code) | (u64::from(count) << HV_HYPERCALL_REP_COMP_OFFSET);
        loop {
            let status = check(hypercall(control, input_page.gpa, output_page.gpa))?;
            let done = (status & HV_HYPERCALL_REP_COMP_MASK) >> HV_HYPERCALL_REP_COMP_OFFSET;
            if done >= u64::from(count) {
                return Ok(());
            }
            control =
                (control & !HV_HYPERCALL_REP_START_MASK) | (done << HV_HYPERCALL_REP_START_OFFSET);
        }
    })
}

/// Sets the calling VP's register `name` in `vtl`'s view.
fn set_vp_register(name: u32, vtl: HvInputVtl, value: u64) -> Result<(), HypervCallError> {
    rep_hypercall(
        HVCALL_SET_VP_REGISTERS,
        1,
        HvSetVpRegisterInput {
            header: HvVpRegistersHeader {
                partition_id: HV_PARTITION_ID_SELF,
                vp_index: HV_VP_INDEX_SELF,
                target_vtl: vtl,
                padding: [0; 3],
            },
            name,
            value_low: value,
            ..Default::default()
        },
    )
}

/// The calling VP's register `name`, VTL1's view.
fn get_vp_register(name: u32) -> Result<u64, HypervCallError> {
    vtl::with_hypercall_pages(|input_page, output_page| {
        let input = HvGetVpRegisterInput {
            header: HvVpRegistersHeader {
                partition_id: HV_PARTITION_ID_SELF,
                vp_index: HV_VP_INDEX_SELF,
                target_vtl: HvInputVtl::current(),
                padding: [0; 3],
            },
            name,
            padding: 0,
        };
        // Safety: as in `rep_hypercall`.
        unsafe {
            input_page
                .ptr
                .cast::<HvGetVpRegisterInput>()
                .write_unaligned(input);
        };
        let control = u64::from(HVCALL_GET_VP_REGISTERS) | (1 << HV_HYPERCALL_REP_COMP_OFFSET);
        check(hypercall(control, input_page.gpa, output_page.gpa))?;
        // Safety: the output page is the calling CPU's, which the hypercall
        // wrote the register's 128 bits to.
        Ok(unsafe { output_page.ptr.cast::<u64>().read_unaligned() })
    })
}

/// The calling CPU's Hyper-V setup, before its first hypercall: its VP
/// assist page (at guest physical address `assist`), the guest OS ID, and the
/// hypercall page.
///
/// # Panics
///
/// If Hyper-V refuses a setting.
pub(crate) fn init_cpu(assist: u64) {
    let write = |msr: u32, value: u64| {
        // Safety: Hyper-V's synthetic MSRs, set as the TLFS says, for this
        // VP; the pages they name are its, for good.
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
        hypercall_page_gpa() | HV_X64_MSR_HYPERCALL_ENABLE,
    );
}

/// The calling CPU's VSM setup, after its [`init_cpu`], and the boot CPU's
/// [`configure_partition`]: VTL0's secure configuration on it (MBEC, and a
/// locked TLB); returns Hyper-V's VTL return's address.
///
/// # Panics
///
/// If Hyper-V refuses a setting.
pub(crate) fn init_vsm_cpu() -> u64 {
    let offsets = HvRegisterVsmCodePageOffsets::from_bytes(
        get_vp_register(HV_REGISTER_VSM_CODEPAGE_OFFSETS)
            .expect("VSM code page offsets")
            .to_le_bytes(),
    );
    let config = HvRegisterVsmVpSecureVtlConfig::new()
        .with_mbec_enabled(true)
        .with_tlb_locked(true);
    set_vp_register(
        HV_REGISTER_VSM_VP_SECURE_CONFIG_VTL0,
        HvInputVtl::current(),
        u64::from_le_bytes(config.into_bytes()),
    )
    .expect("VTL0's secure configuration");
    layout::hypercall_page() + u64::from(offsets.vtl_return_offset())
}

/// The calling VP's index.
pub(crate) fn vp_index() -> u32 {
    // Safety: Hyper-V's VP index MSR; reading has no side effects.
    let index = unsafe { Msr::new(HV_X64_MSR_VP_INDEX).read() };
    u32::try_from(index).expect("a 32-bit VP index")
}

/// The partition's VSM setup, once, on the boot CPU: VTL protections on,
/// lower VTLs with full access by default.
///
/// # Panics
///
/// If Hyper-V refuses it.
pub(crate) fn configure_partition() {
    let config = HvRegisterVsmPartitionConfig::new()
        .with_enable_vtl_protection(true)
        .with_default_vtl_protection_mask(HvPageProtFlags::HV_PAGE_FULL_ACCESS.bits());
    set_vp_register(
        HV_REGISTER_VSM_PARTITION_CONFIG,
        HvInputVtl::current(),
        u64::from_le_bytes(config.into_bytes()),
    )
    .expect("VSM partition configuration");
}

/// Makes VTL1's memory VTL0's no more, once, on the boot CPU.
///
/// # Panics
///
/// If Hyper-V refuses it.
pub(crate) fn protect_vtl1(memory: &core::ops::Range<u64>) {
    protect(memory, HvPageProtFlags::HV_PAGE_ACCESS_NONE).expect("VTL1's memory protection");
}

/// Sets what lower VTLs may do with the pages of `range`.
fn protect(range: &core::ops::Range<u64>, access: HvPageProtFlags) -> Result<(), HypervCallError> {
    let (first, end) = (range.start / PAGE_SIZE, range.end.div_ceil(PAGE_SIZE));
    let mut page = first;
    while page < end {
        let count = (end - page).min(MODIFY_MAX_PAGES as u64);
        let mut list = [0; MODIFY_MAX_PAGES];
        for (slot, frame) in list.iter_mut().zip(page..page + count) {
            *slot = frame;
        }
        rep_hypercall(
            HVCALL_MODIFY_VTL_PROTECTION_MASK,
            u16::try_from(count).unwrap(),
            HvInputModifyVtlProtectionMask {
                partition_id: HV_PARTITION_ID_SELF,
                map_flags: u32::from(access.bits()),
                target_vtl: HvInputVtl::current(),
                reserved8: 0,
                reserved16: 0,
                gpa_page_list: list,
            },
        )?;
        page += count;
    }
    Ok(())
}

/// Enables VTL1 on VP `vp_index`, which then begins there, once VTL0 enters
/// VTL1 on it, at `rip` with `rsp`, with the calling CPU's page table, control
/// registers, descriptor tables, and EFER and PAT, and with VTL0's boot TSS
/// (which the VM kernel replaces before anything uses it).
pub(crate) fn enable_vp_vtl(vp_index: u32, rip: u64, rsp: u64) -> Result<(), HypervCallError> {
    use x86_64::instructions::tables::{sgdt, sidt};
    use x86_64::registers::control::{Cr0, Cr3, Cr4};
    use x86_64::registers::model_specific::Efer;

    let (gdt, idt) = (sgdt(), sidt());
    let (cr3, cr3_flags) = Cr3::read_raw();
    let tss = crate::boot::vtl1().memory.start + layout::TSS_PAGE * PAGE_SIZE;
    let code = SegmentAttributes::ACCESSED
        | SegmentAttributes::WRITABLE
        | SegmentAttributes::EXECUTABLE
        | SegmentAttributes::USER_SEGMENT
        | SegmentAttributes::PRESENT
        | SegmentAttributes::AVAILABLE
        | SegmentAttributes::LONG_MODE;
    let data = SegmentAttributes::ACCESSED
        | SegmentAttributes::WRITABLE
        | SegmentAttributes::USER_SEGMENT
        | SegmentAttributes::PRESENT
        | SegmentAttributes::AVAILABLE;
    // A busy 64-bit TSS.
    let tss_type = SegmentAttributes::ACCESSED
        | SegmentAttributes::WRITABLE
        | SegmentAttributes::EXECUTABLE
        | SegmentAttributes::PRESENT;
    let context = HvInitVpContext {
        rip,
        rsp,
        rflags: x86_64::registers::rflags::read_raw(),
        // The VM kernel's GDT layout: code 0x08, data 0x10, TSS 0x18.
        // Limits as the legacy LVBS runner's: 64-bit mode ignores them.
        cs: HvX64SegmentRegister {
            selector: 0x08,
            attributes: code.bits(),
            ..Default::default()
        },
        ss: HvX64SegmentRegister {
            selector: 0x10,
            attributes: data.bits(),
            ..Default::default()
        },
        tr: HvX64SegmentRegister {
            base: VmKernel::pa_to_va(x86_64::PhysAddr::new(tss)).as_u64(),
            limit: 0x67,
            selector: 0x18,
            attributes: tss_type.bits(),
        },
        idtr: HvX64TableRegister {
            limit: idt.limit,
            base: idt.base.as_u64(),
            ..Default::default()
        },
        gdtr: HvX64TableRegister {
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
    };
    let input = HvEnableVpVtl {
        partition_id: HV_PARTITION_ID_SELF,
        vp_index,
        // The VTL to enable, not one to act in.
        target_vtl: HvInputVtl::new().with_target_vtl(HV_VTL_SECURE),
        mbz0: 0,
        mbz1: 0,
        vp_context: context,
    };
    vtl::with_hypercall_pages(|input_page, _| {
        // Safety: as in `rep_hypercall`.
        unsafe {
            input_page
                .ptr
                .cast::<HvEnableVpVtl>()
                .write_unaligned(input);
        };
        check(hypercall(
            u64::from(HVCALL_ENABLE_VP_VTL),
            input_page.gpa,
            0,
        ))
        .map(|_| ())
    })
}

/// Makes VTL0 take a general protection fault once VTL1 returns to it on
/// this CPU, e.g., for it to crash-dump after VTL1 panics.
pub(crate) fn raise_vtl0_gp() -> Result<(), HypervCallError> {
    let event = HvPendingExceptionEvent::new()
        .with_event_pending(true)
        .with_deliver_error_code(true)
        .with_vector(13);
    set_vp_register(
        HV_REGISTER_PENDING_EVENT0,
        HvInputVtl::for_vtl(HV_VTL_NORMAL),
        u64::from_le_bytes(event.into_bytes()),
    )
}

/// A page's kernel address, as its guest physical address.
pub(crate) fn gpa(va: VirtAddr) -> u64 {
    VmKernel::va_to_pa(va).as_u64()
}
