// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Hyper-V Hypercall functions

use crate::hyperv::{
    HV_HYPERCALL_REP_COMP_MASK, HV_HYPERCALL_REP_COMP_OFFSET, HV_HYPERCALL_REP_START_MASK,
    HV_HYPERCALL_REP_START_OFFSET, HV_HYPERCALL_RESULT_MASK, HV_HYPERCALL_VARHEAD_OFFSET,
    HV_STATUS_SUCCESS, HV_X64_MSR_GUEST_OS_ID, HV_X64_MSR_HYPERCALL, HV_X64_MSR_HYPERCALL_ENABLE,
    HV_X64_MSR_SCONTROL, HV_X64_MSR_SCONTROL_ENABLE, HV_X64_MSR_SIMP, HV_X64_MSR_SIMP_ENABLE,
    HV_X64_MSR_SINT0, HV_X64_MSR_VP_ASSIST_PAGE, HV_X64_MSR_VP_ASSIST_PAGE_ENABLE,
    HYPERV_CPUID_IMPLEMENT_LIMITS, HYPERV_CPUID_INTERFACE, HYPERV_CPUID_VENDOR_AND_MAX_FUNCTIONS,
    HYPERV_HYPERVISOR_PRESENT_BIT, HYPERVISOR_CALLBACK_VECTOR, HvSynicSint, HypervCallError,
    PAGE_SIZE, hooks, hv_hypercall_page_address, rdmsr, va_to_pa, with_per_cpu_variables, wrmsr,
};
use core::arch::asm;
use thiserror::Error;

const CPU_VERSION_INFO: u32 = 1;
const HV_CPUID_SIGNATURE_EAX: u32 = 0x31237648;

// TODO: use real vendor IDs and version code
const LINUX_VERSION_CODE: u32 = 266002;
const PKG_ABI: u32 = 0;
const HV_CANONICAL_VENDOR_ID: u32 = 0x80;
const HV_LINUX_VENDOR_ID: u32 = 0x8100;

#[inline]
fn generate_guest_id(dinfo1: u64, kernver: u64, dinfo2: u64) -> u64 {
    let mut guest_id = u64::from(HV_LINUX_VENDOR_ID) << 48;
    guest_id |= dinfo1 << 48;
    guest_id |= kernver << 16;
    guest_id |= dinfo2;

    guest_id
}

fn check_hyperv() -> Result<(), HypervError> {
    use core::arch::x86_64::__cpuid_count as cpuid_count;

    let result = cpuid_count(CPU_VERSION_INFO, 0x0);
    if result.ecx & HYPERV_HYPERVISOR_PRESENT_BIT == 0 {
        return Err(HypervError::NonVirtualized);
    }

    let result = cpuid_count(HYPERV_CPUID_INTERFACE, 0x0);
    if result.eax != HV_CPUID_SIGNATURE_EAX {
        return Err(HypervError::NonHyperv);
    }

    let result = cpuid_count(HYPERV_CPUID_VENDOR_AND_MAX_FUNCTIONS, 0x0);
    if result.eax < HYPERV_CPUID_IMPLEMENT_LIMITS {
        return Err(HypervError::NoVTLSupport);
    }

    Ok(())
}

/// Enable Hyper-V Hypercalls by initializing MSR and VP registers (for a core)
pub fn init() -> Result<(), HypervError> {
    check_hyperv()?;

    with_per_cpu_variables(|per_cpu_variables| {
        let vp_assist_gpa = va_to_pa(x86_64::VirtAddr::new(
            per_cpu_variables.hv_vp_assist_page_as_u64(),
        ))
        .as_u64();
        wrmsr(
            HV_X64_MSR_VP_ASSIST_PAGE,
            vp_assist_gpa | HV_X64_MSR_VP_ASSIST_PAGE_ENABLE,
        );
        if rdmsr(HV_X64_MSR_VP_ASSIST_PAGE) == vp_assist_gpa | HV_X64_MSR_VP_ASSIST_PAGE_ENABLE {
            Ok(())
        } else {
            Err(HypervError::InvalidAssistPage)
        }
    })?;

    let guest_id = generate_guest_id(
        HV_CANONICAL_VENDOR_ID.into(),
        LINUX_VERSION_CODE.into(),
        PKG_ABI.into(),
    );
    wrmsr(HV_X64_MSR_GUEST_OS_ID, guest_id);
    if guest_id != rdmsr(HV_X64_MSR_GUEST_OS_ID) {
        return Err(HypervError::InvalidGuestOSID);
    }

    // In the image, which `va_to_pa` does not cover.
    let hvcall_gpa = hooks().hypercall_page.1;
    // Unlike legacy: moving an enabled page would pull it from under the other VPs.
    let hypercall = rdmsr(HV_X64_MSR_HYPERCALL);
    if hypercall & u64::from(HV_X64_MSR_HYPERCALL_ENABLE) != 0
        && hypercall & !(PAGE_SIZE as u64 - 1) != hvcall_gpa
    {
        return Err(HypervError::InvalidHypercallPage);
    }
    wrmsr(
        HV_X64_MSR_HYPERCALL,
        hvcall_gpa | u64::from(HV_X64_MSR_HYPERCALL_ENABLE),
    );
    if rdmsr(HV_X64_MSR_HYPERCALL) != hvcall_gpa | u64::from(HV_X64_MSR_HYPERCALL_ENABLE) {
        return Err(HypervError::InvalidHypercallPage);
    }

    with_per_cpu_variables(|per_cpu_variables| {
        let simp_gpa = va_to_pa(x86_64::VirtAddr::new(
            per_cpu_variables.hv_simp_page_as_u64(),
        ))
        .as_u64();
        wrmsr(
            HV_X64_MSR_SIMP,
            simp_gpa | u64::from(HV_X64_MSR_SIMP_ENABLE),
        );
        if rdmsr(HV_X64_MSR_SIMP) == simp_gpa | u64::from(HV_X64_MSR_SIMP_ENABLE) {
            Ok(())
        } else {
            Err(HypervError::InvalidSimpPage)
        }
    })?;

    let mut sint = HvSynicSint::new();
    sint.set_vector(HYPERVISOR_CALLBACK_VECTOR);
    sint.set_auto_eoi(true);

    wrmsr(HV_X64_MSR_SINT0, sint.as_uint64());
    let scontrol = rdmsr(HV_X64_MSR_SCONTROL);
    if scontrol & u64::from(HV_X64_MSR_SCONTROL_ENABLE) == 0 {
        wrmsr(HV_X64_MSR_SCONTROL, u64::from(HV_X64_MSR_SCONTROL_ENABLE));
    }

    Ok(())
}

#[inline]
fn hv_result(status: u64) -> u32 {
    u32::try_from(status & u64::from(HV_HYPERCALL_RESULT_MASK)).expect("mask error")
}

#[inline]
pub fn hv_result_success(status: u64) -> bool {
    hv_result(status) == HV_STATUS_SUCCESS
}

/// Convert a VTL1 kernel pointer to a Guest Physical Address (GPA)
/// for use in hypercall input/output parameters.
///
/// The pointer must be in the VTL1 kernel VA region (`PA + KERNEL_OFFSET`).
/// Null pointers are preserved as-is (the hypervisor ignores null GPA
/// pointers when there are no input/output parameters).
#[inline]
fn ptr_to_gpa(ptr: *const core::ffi::c_void) -> u64 {
    let va = ptr as u64;
    if va == 0 {
        0
    } else {
        va_to_pa(x86_64::VirtAddr::new(va)).as_u64()
    }
}

/// Hyper-V Hypercall using the hypercall page
pub(crate) fn hv_do_hypercall(
    control: u64,
    input: *const core::ffi::c_void,
    output: *mut core::ffi::c_void,
) -> Result<u64, HypervCallError> {
    let input_gpa = ptr_to_gpa(input);
    let output_gpa = ptr_to_gpa(output.cast_const());
    let mut status: u64;
    // Safety: the hypercall page holds Hyper-V's code (see `set_hooks`); the pages are this CPU's.
    unsafe {
        asm!(
            "call rax",
            // Unlike legacy, `rcx`, `rdx` and `r8` are clobbered too, as the ABI has them.
            in("rax") hv_hypercall_page_address(), inout("rcx") control => _,
            inout("rdx") input_gpa => _, inout("r8") output_gpa => _, lateout("rax") status,
            // call rax uses the stack (pushes return address), so nostack must NOT be used.
            // The hypercall page follows Windows x64 ABI: r9, r10, r11, and xmm0-xmm5
            // are volatile (caller-saved), and flags are clobbered by the call.
            out("r9") _, out("r10") _, out("r11") _,
            out("xmm0") _, out("xmm1") _, out("xmm2") _,
            out("xmm3") _, out("xmm4") _, out("xmm5") _,
        );
    }

    if !hv_result_success(status) {
        let err = HypervCallError::try_from(hv_result(status)).unwrap_or(HypervCallError::Unknown);
        return Err(err);
    }

    Ok(status)
}

#[inline]
fn hv_repcomp(status: u64) -> u16 {
    ((status & HV_HYPERCALL_REP_COMP_MASK) >> HV_HYPERCALL_REP_COMP_OFFSET) as u16
}

/// Hyper-V Hypercall with repeat support
pub(crate) fn hv_do_rep_hypercall(
    code: u16,
    rep_count: u16,
    varhead_size: u16,
    input: *const core::ffi::c_void,
    output: *mut core::ffi::c_void,
) -> Result<u64, HypervCallError> {
    let mut control: u64 = u64::from(code);
    let mut rep_comp: u16;

    control |= u64::from(varhead_size) << HV_HYPERCALL_VARHEAD_OFFSET;
    control |= u64::from(rep_count) << HV_HYPERCALL_REP_COMP_OFFSET;

    loop {
        let status = hv_do_hypercall(control, input, output)?;

        rep_comp = hv_repcomp(status);
        control &= !HV_HYPERCALL_REP_START_MASK;
        control |= u64::from(rep_comp) << HV_HYPERCALL_REP_START_OFFSET;

        if rep_comp >= rep_count {
            break;
        }
    }

    Ok(rep_comp.into())
}

/// Errors for Hyper-V initialization.
#[derive(Debug, Error, PartialEq)]
#[non_exhaustive]
pub enum HypervError {
    #[error("not running in a virtualized environment")]
    NonVirtualized,
    #[error("hypervisor is not Hyper-V")]
    NonHyperv,
    #[error("VTL support not available")]
    NoVTLSupport,
    #[error("invalid VP assist page")]
    InvalidAssistPage,
    #[error("invalid guest OS ID")]
    InvalidGuestOSID,
    #[error("invalid hypercall page")]
    InvalidHypercallPage,
    #[error("invalid SIEFP page")]
    InvalidSiefpPage,
    #[error("invalid SIMP page")]
    InvalidSimpPage,
    #[error("VP setup failed")]
    VPSetupFailed,
    #[error("unknown Hyper-V error")]
    Unknown,
}
