// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Hyper-V-specific code
//!
//! Copied from the legacy LVBS platform (`litebox_platform_lvbs::mshv`), for a kernel in VTL1.

pub mod hvcall;
pub mod hvcall_mm;
pub mod hvcall_vp;

use core::arch::asm;
use core::cell::{Cell, UnsafeCell};
use core::sync::atomic::{Ordering, fence};
use modular_bitfield::prelude::*;
use modular_bitfield::specifiers::{B3, B4, B7, B8, B16, B31, B32, B45, B51, B62};
use num_enum::{IntoPrimitive, TryFromPrimitive};
use thiserror::Error;
use x86_64::{PhysAddr, VirtAddr};

pub const HV_HYPERCALL_REP_COMP_MASK: u64 = 0xfff_0000_0000;
pub const HV_HYPERCALL_REP_COMP_OFFSET: u32 = 32;
pub const HV_HYPERCALL_REP_START_MASK: u64 = 0xfff_0000_0000_0000;
pub const HV_HYPERCALL_REP_START_OFFSET: u32 = 48;
pub const HV_HYPERCALL_RESULT_MASK: u16 = 0x_ffff;
pub const HV_HYPERCALL_VARHEAD_OFFSET: u64 = 17;
pub const HV_REGISTER_VP_INDEX: u32 = 0x_4000_0002;

pub const HV_STATUS_SUCCESS: u32 = 0;

pub const HV_X64_MSR_GUEST_OS_ID: u32 = 0x_4000_0000;
pub const HV_X64_MSR_HYPERCALL: u32 = 0x_4000_0001;
pub const HV_X64_MSR_HYPERCALL_ENABLE: u32 = 0x_0000_0001;
pub const HV_X64_MSR_VP_ASSIST_PAGE: u32 = 0x_4000_0073;
pub const HV_X64_MSR_VP_ASSIST_PAGE_ENABLE: u64 = 0x_0000_0001;
pub const HV_X64_MSR_SCONTROL: u32 = 0x_4000_0080;
pub const HV_X64_MSR_SCONTROL_ENABLE: u32 = 0x_0000_0001;
pub const HV_X64_MSR_SIMP: u32 = 0x_4000_0083;
pub const HV_X64_MSR_SIMP_ENABLE: u32 = 0x_0000_0001;
pub const HV_X64_MSR_EOM: u32 = 0x_4000_0084;
pub const HV_X64_MSR_SINT0: u32 = 0x_4000_0090;

/// `HvMessageHeader::message_flags`: a message is queued; write EOM after freeing.
pub const HV_MESSAGE_FLAG_PENDING: u8 = 1 << 0;

pub const HYPERVISOR_CALLBACK_VECTOR: u8 = 0xf3;

pub const HYPERV_CPUID_VENDOR_AND_MAX_FUNCTIONS: u32 = 0x_4000_0000;
pub const HYPERV_CPUID_INTERFACE: u32 = 0x_4000_0001;
pub const HYPERV_CPUID_FEATURES: u32 = 0x_4000_0003;
pub const HYPERV_CPUID_IMPLEMENT_LIMITS: u32 = 0x_4000_0005;
pub const HYPERV_HYPERVISOR_PRESENT_BIT: u32 = 0x_8000_0000;

pub const HV_PARTITION_ID_SELF: u64 = u64::MAX;
pub const HV_VP_INDEX_SELF: u32 = u32::MAX - 1;

pub const HV_VTL_NORMAL: u8 = 0x0;
pub const HV_VTL_SECURE: u8 = 0x1;

pub const VTL_ENTRY_REASON_RESERVED: u32 = 0x0;
pub const VTL_ENTRY_REASON_LOWER_VTL_CALL: u32 = 0x1;
pub const VTL_ENTRY_REASON_INTERRUPT: u32 = 0x2;

pub const HVCALL_FLUSH_VIRTUAL_ADDRESS_SPACE_EX: u16 = 0x_0013;
pub const HVCALL_FLUSH_VIRTUAL_ADDRESS_LIST_EX: u16 = 0x_0014;
pub const HVCALL_MODIFY_VTL_PROTECTION_MASK: u16 = 0x_000c;
pub const HVCALL_ENABLE_VP_VTL: u16 = 0x_000f;
pub const HVCALL_GET_VP_REGISTERS: u16 = 0x_0050;
pub const HVCALL_SET_VP_REGISTERS: u16 = 0x_0051;

pub const HV_FLUSH_ALL_VIRTUAL_ADDRESS_SPACES: u64 = 1 << 1;

pub const HV_REGISTER_VSM_CODEPAGE_OFFSETS: u32 = 0x000d_0002;
pub const HV_REGISTER_VSM_PARTITION_CONFIG: u32 = 0x000d_0007;
pub const HV_REGISTER_VSM_VP_SECURE_CONFIG_VTL0: u32 = 0x000d_0010;
pub const HV_REGISTER_PENDING_EVENT0: u32 = 0x0001_0004;

pub const MSR_EFER: u32 = 0xc000_0080;

bitflags::bitflags! {
    #[derive(Debug, PartialEq, Clone, Copy)]
    pub struct HvPageProtFlags: u8 {
        const HV_PAGE_ACCESS_NONE = 0x0;
        const HV_PAGE_READABLE = 0x1;
        const HV_PAGE_WRITABLE = 0x2;
        const HV_PAGE_KERNEL_EXECUTABLE = 0x4;
        const HV_PAGE_USER_EXECUTABLE = 0x8;

        const _ = !0;

        const HV_PAGE_EXECUTABLE = Self::HV_PAGE_KERNEL_EXECUTABLE.bits() | Self::HV_PAGE_USER_EXECUTABLE.bits();
        const HV_PAGE_FULL_ACCESS = Self::HV_PAGE_READABLE.bits()
            | Self::HV_PAGE_WRITABLE.bits()
            | Self::HV_PAGE_EXECUTABLE.bits();
    }
}

bitflags::bitflags! {
    #[derive(Debug, PartialEq, Clone, Copy, Default)]
    pub struct SegmentRegisterAttributeFlags: u16 {
        const ACCESSED = 1 << 0;
        const WRITABLE = 1 << 1;
        const CONFORMING = 1 << 2;
        const EXECUTABLE = 1 << 3;
        const USER_SEGMENT = 1 << 4;
        const DPL_RING_3 = 1 << 5;
        const PRESENT = 1 << 7;
        const AVAILABLE = 1 << 12;
        const LONG_MODE = 1 << 13;
        const DEFAULT_SIZE = 1 << 14;
        const GRANULARITY = 1 << 15;

        const _ = !0;
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvX64SegmentRegister {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub attributes: SegmentRegisterAttributeFlags,
}

impl HvX64SegmentRegister {
    pub fn new() -> Self {
        HvX64SegmentRegister {
            limit: u32::MAX,
            ..Default::default()
        }
    }

    pub fn set_attributes(&mut self, attrs: SegmentRegisterAttributeFlags) {
        self.attributes = attrs;
    }

    pub fn get_attributes(&self) -> SegmentRegisterAttributeFlags {
        self.attributes
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvX64TableRegister {
    pub pad: [u16; 3],
    pub limit: u16,
    pub base: u64,
}

impl HvX64TableRegister {
    pub fn new() -> Self {
        HvX64TableRegister {
            ..Default::default()
        }
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvInitVpContext {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,

    pub cs: HvX64SegmentRegister,
    pub ds: HvX64SegmentRegister,
    pub es: HvX64SegmentRegister,
    pub fs: HvX64SegmentRegister,
    pub gs: HvX64SegmentRegister,
    pub ss: HvX64SegmentRegister,
    pub tr: HvX64SegmentRegister,
    pub ldtr: HvX64SegmentRegister,

    pub idtr: HvX64TableRegister,
    pub gdtr: HvX64TableRegister,

    pub efer: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub msr_cr_pat: u64,
}

#[bitfield]
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct HvInputVtl {
    pub target_vtl: B4,
    pub use_target_vtl: bool,
    #[skip]
    __: B3,
}

impl HvInputVtl {
    /// `target_vtl` specifies the VTL (0-15) that a Hyper-V hypercall works at.
    pub fn new_for_vtl(target_vtl: u8) -> Self {
        Self::new()
            .with_target_vtl(target_vtl)
            .with_use_target_vtl(true)
    }

    /// use the current VTL
    pub fn current() -> Self {
        Self::new().with_use_target_vtl(false)
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvEnableVpVtl {
    pub partition_id: u64,
    pub vp_index: u32,
    pub target_vtl: HvInputVtl,
    mbz0: u8,
    mbz1: u16,
    pub vp_context: HvInitVpContext,
}

impl HvEnableVpVtl {
    pub fn new() -> Self {
        HvEnableVpVtl {
            ..Default::default()
        }
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvSetVpRegistersInputHeader {
    pub partitionid: u64,
    pub vpindex: u32,
    pub target_vtl: HvInputVtl,
    padding: [u8; 3],
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvSetVpRegistersInputElement {
    pub name: u32,
    padding1: u32,
    padding2: u64,
    pub valuelow: u64,
    pub valuehigh: u64,
}

pub(crate) const HV_SET_VP_MAX_REGISTERS: usize = 1;

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvSetVpRegistersInput {
    pub header: HvSetVpRegistersInputHeader,
    pub element: [HvSetVpRegistersInputElement; HV_SET_VP_MAX_REGISTERS],
}

impl HvSetVpRegistersInput {
    pub fn new() -> Self {
        HvSetVpRegistersInput {
            ..Default::default()
        }
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvGetVpRegistersInputHeader {
    pub partitionid: u64,
    pub vpindex: u32,
    pub target_vtl: HvInputVtl,
    padding: [u8; 3],
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvGetVpRegistersInputElement {
    pub name0: u32,
    pub name1: u32,
}

pub(crate) const HV_GET_VP_MAX_REGISTERS: usize = 1;

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvGetVpRegistersInput {
    pub header: HvGetVpRegistersInputHeader,
    pub element: [HvGetVpRegistersInputElement; HV_GET_VP_MAX_REGISTERS],
}

impl HvGetVpRegistersInput {
    pub fn new() -> Self {
        HvGetVpRegistersInput {
            ..Default::default()
        }
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvGetVpRegistersOutput {
    value: [u64; 2],
}

impl HvGetVpRegistersOutput {
    pub fn new() -> Self {
        HvGetVpRegistersOutput {
            ..Default::default()
        }
    }

    pub fn as64(&self) -> (u64, u64) {
        (self.value[0], self.value[1])
    }

    pub fn as32(&self) -> (u32, u32, u32, u32) {
        (
            (self.value[0] & 0xffff_ffff) as u32,
            ((self.value[0] >> 32) & 0xffff_ffff) as u32,
            (self.value[1] & 0xffff_ffff) as u32,
            ((self.value[1] >> 32) & 0xffff_ffff) as u32,
        )
    }
}

#[bitfield]
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct HvNestedEnlightenmentsControlFeatures {
    pub direct_hypercall: bool,
    #[skip]
    __: B31,
}

#[bitfield]
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct HvNestedEnlightenmentsControlHypercallControls {
    pub inter_partition_comm: bool,
    #[skip]
    __: B31,
}

#[expect(non_snake_case)]
#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvNestedEnlightenmentsControl {
    pub features: HvNestedEnlightenmentsControlFeatures,
    pub hypercallControls: HvNestedEnlightenmentsControlHypercallControls,
}

#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct HvVpAssistPage {
    pub apic_assist: u32,
    reserved1: u32,
    pub vtl_entry_reason: u32,
    pub vtl_reserved: u32,
    pub vtl_ret_x64rax: u64,
    pub vtl_ret_x64rcx: u64,
    pub nested_control: HvNestedEnlightenmentsControl,
    pub enlighten_vmentry: u8,
    reserved2: [u8; 7],
    pub current_nested_vmcs: u64,
    pub synthetic_time_unhalted_timer_expired: u8,
    reserved3: [u8; 7],
    pub virtualization_fault_information: [u8; 40],
    reserved4: [u8; 8],
    pub intercept_message: [u8; 256],
    pub vtl_ret_actions: [u8; 256],
}

impl HvVpAssistPage {
    pub fn new() -> Self {
        HvVpAssistPage {
            apic_assist: 0,
            reserved1: 0,
            vtl_entry_reason: 0,
            vtl_reserved: 0,
            vtl_ret_x64rax: 0,
            vtl_ret_x64rcx: 0,
            nested_control: HvNestedEnlightenmentsControl::default(),
            enlighten_vmentry: 0,
            reserved2: [0u8; 7],
            current_nested_vmcs: 0,
            synthetic_time_unhalted_timer_expired: 0,
            reserved3: [0u8; 7],
            virtualization_fault_information: [0u8; 40],
            reserved4: [0u8; 8],
            intercept_message: [0u8; 256],
            vtl_ret_actions: [0u8; 256],
        }
    }
}

impl Default for HvVpAssistPage {
    fn default() -> Self {
        Self::new()
    }
}

// We do not support Hyper-V hypercalls with multiple input pages (a large request must be broken down).
// Thus, the number of maximum GPA pages that each hypercall can protect is restricted like below.
#[expect(clippy::cast_possible_truncation)]
const HV_MODIFY_MAX_PAGES: usize =
    ((PAGE_SIZE as u32 - u64::BITS * 2 / 8) / (u64::BITS / 8)) as usize;

#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct HvInputModifyVtlProtectionMask {
    pub partition_id: u64,
    pub map_flags: u32,
    pub target_vtl: HvInputVtl,
    reserved8_z: u8,
    reserved16_z: u16,
    pub gpa_page_list: [u64; HV_MODIFY_MAX_PAGES],
}

impl HvInputModifyVtlProtectionMask {
    pub const MAX_PAGES_PER_REQUEST: usize = HV_MODIFY_MAX_PAGES;

    pub fn new() -> Self {
        HvInputModifyVtlProtectionMask {
            partition_id: 0,
            map_flags: 0,
            target_vtl: HvInputVtl::current(),
            reserved8_z: 0,
            reserved16_z: 0,
            gpa_page_list: [0u64; HV_MODIFY_MAX_PAGES],
        }
    }
}

impl Default for HvInputModifyVtlProtectionMask {
    fn default() -> Self {
        Self::new()
    }
}

/// VP-set format for sparse 4K virtual processor numbering.
pub const HV_GENERIC_SET_SPARSE_4K: u64 = 0;

/// Number of VP banks encoded in EX flush requests.
///
/// Each bank contains 64 VPs.
pub const HV_FLUSH_EX_VP_SET_BANKS: usize = MAX_CORES.div_ceil(64);

/// `valid_bank_mask` value that marks every VP-set bank valid.
///
/// The sparse VP-set format permits a *valid* bank to carry an all-zero
/// contents mask (no VPs). Always declaring all `HV_FLUSH_EX_VP_SET_BANKS`
/// banks valid lets the input keep a fixed-size `vp_set_bank_contents` array
/// while targeting the VPs whose bits are set. Empty banks -> no flush.
pub const HV_FLUSH_EX_ALL_BANKS_VALID: u64 = (1u64 << HV_FLUSH_EX_VP_SET_BANKS) - 1;

/// Number of 64-bit words the VP set contributes to an EX flush hypercall's
/// variable header (`varhead`).
///
/// Only `vp_set_bank_contents` is variable-header; `vp_set_format` and
/// `vp_set_valid_bank_mask` are part of the hypercall's fixed input header.
/// All `HV_FLUSH_EX_VP_SET_BANKS` banks are always sent, so this applies to
/// both `HvInputFlushVirtualAddressSpaceEx` and `HvInputFlushVirtualAddressListEx`.
#[expect(clippy::cast_possible_truncation)]
pub const HV_FLUSH_EX_VP_SET_QWORD_COUNT: u16 = HV_FLUSH_EX_VP_SET_BANKS as u16;

/// Input structure for `HvCallFlushVirtualAddressSpaceEx` (0x0013).
///
/// Layout (<https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercalls/hvcallflushvirtualaddressspaceex>):
/// - `address_space` (u64)
/// - `flags` (u64)
/// - VP set header: `vp_set_format` (u64), `vp_set_valid_bank_mask` (u64)
/// - VP set banks: `vp_set_bank_contents` (u64 per bank)
#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct HvInputFlushVirtualAddressSpaceEx {
    pub address_space: u64,
    pub flags: u64,
    pub vp_set_format: u64,
    pub vp_set_valid_bank_mask: u64,
    pub vp_set_bank_contents: [u64; HV_FLUSH_EX_VP_SET_BANKS],
}

/// Input structure for `HvCallFlushVirtualAddressListEx` (0x0014).
///
/// Layout (<https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercalls/hvcallflushvirtualaddresslistex>):
/// - Fixed header: `address_space` (u64), `flags` (u64)
/// - Variable header: VP set (`vp_set_*` and bank contents)
/// - Rep elements: array of `HV_GVA_RANGE` entries (u64 each)
#[derive(Clone, Copy)]
#[repr(C, packed)]
pub struct HvInputFlushVirtualAddressListEx {
    pub address_space: u64,
    pub flags: u64,
    pub vp_set_format: u64,
    pub vp_set_valid_bank_mask: u64,
    pub vp_set_bank_contents: [u64; HV_FLUSH_EX_VP_SET_BANKS],
    pub gva_range_list: [u64; HV_FLUSH_EX_MAX_GVAS],
}

/// Maximum number of GVA entries that fit in one input page for
/// `HvInputFlushVirtualAddressListEx` with a VP set sized for `MAX_CORES`.
///
/// Input page = 4096 bytes.
/// Header = (4 + `HV_FLUSH_EX_VP_SET_BANKS`) * 8 bytes.
#[expect(clippy::cast_possible_truncation)]
const HV_FLUSH_EX_MAX_GVAS: usize = ((PAGE_SIZE as u32
    - (4 + HV_FLUSH_EX_VP_SET_BANKS as u32) * (u64::BITS / 8))
    / (u64::BITS / 8)) as usize;

impl HvInputFlushVirtualAddressListEx {
    /// Maximum number of GVA range entries per EX hypercall invocation.
    pub const MAX_GVAS_PER_REQUEST: usize = HV_FLUSH_EX_MAX_GVAS;
}

#[bitfield]
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct HvRegisterVsmVpSecureVtlConfig {
    pub mbec_enabled: bool,
    pub tlb_locked: bool,
    #[skip]
    __: B62,
}

impl HvRegisterVsmVpSecureVtlConfig {
    pub fn as_u64(&self) -> u64 {
        u64::from_le_bytes(self.into_bytes())
    }
}

#[bitfield]
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct HvRegisterVsmPartitionConfig {
    pub enable_vtl_protection: bool,
    pub default_vtl_protection_mask: B4,
    pub zero_memory_on_reset: bool,
    pub deny_lower_vtl_startup: bool,
    pub intercept_acceptance: bool,
    pub intercept_enable_vtl_protection: bool,
    pub intercept_vp_startup: bool,
    pub intercept_cpuid_unimplemented: bool,
    pub intercept_unrecoverable_exception: bool,
    pub intercept_page: bool,
    #[skip]
    __: B51,
}

impl HvRegisterVsmPartitionConfig {
    /// Get the raw u64 value for compatibility with existing code
    pub fn as_u64(&self) -> u64 {
        // Convert the 8-byte array to u64
        u64::from_le_bytes(self.into_bytes())
    }

    /// Create from a u64 value for compatibility with existing code
    pub fn from_u64(value: u64) -> Self {
        Self::from_bytes(value.to_le_bytes())
    }
}
#[bitfield]
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct HvRegisterVsmCodePageOffsets {
    pub vtl_call_offset: B12,
    pub vtl_return_offset: B12,
    #[skip]
    __: B40,
}

impl HvRegisterVsmCodePageOffsets {
    pub fn from_u64(value: u64) -> Self {
        Self::from_bytes(value.to_le_bytes())
    }
}

#[derive(Default, Debug, TryFromPrimitive, IntoPrimitive)]
#[repr(u32)]
pub enum HvMessageType {
    #[default]
    None = 0x0,
    UnmappedGpa = 0x8000_0000,
    GpaIntercept = 0x8000_0001,
    TimerExpired = 0x8000_0010,
    InvalidVpRegisterValue = 0x8000_0020,
    UnrecoverableException = 0x8000_0021,
    UnsupportedFeature = 0x8000_0022,
    EventLogBufferComplete = 0x8000_0040,
    IoPortIntercept = 0x8001_0000,
    MsrIntercept = 0x8001_0001,
    CpuidIntercept = 0x8001_0002,
    ExceptionIntercept = 0x8001_0003,
    ApicEoi = 0x8001_0004,
    LegacyFpError = 0x8001_0005,
    RegisterIntercept = 0x8001_0006,
    Unknown = 0xffff_ffff,
}

#[derive(Default, Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct HvMessageHeader {
    pub message_type: u32,
    pub payload_size: u8,
    pub message_flags: u8,
    pub reserved: [u8; 2],
    pub sender: u64,
}

impl HvMessageHeader {
    pub fn new() -> Self {
        HvMessageHeader {
            ..Default::default()
        }
    }
}

const HV_MESSAGE_PAYLOAD_QWORD_COUNT: usize = 30;

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvMessage {
    pub header: HvMessageHeader,
    pub payload: [u64; HV_MESSAGE_PAYLOAD_QWORD_COUNT],
}

impl HvMessage {
    pub fn new() -> Self {
        HvMessage {
            header: HvMessageHeader::new(),
            payload: [0u64; HV_MESSAGE_PAYLOAD_QWORD_COUNT],
        }
    }
}

#[bitfield]
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct HvSynicSint {
    pub vector: B8,
    #[skip]
    __reserved1: B8,
    pub masked: bool,
    pub auto_eoi: bool,
    pub polling: bool,
    #[skip]
    __reserved2: B45,
}

impl HvSynicSint {
    pub fn as_uint64(&self) -> u64 {
        u64::from_le_bytes(self.into_bytes())
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvInterceptMessageHeader {
    pub vp_index: u32,
    pub instruction_length: u8,
    pub intercept_access_type: u8,
    pub execution_state: u16,
    pub cs_segment: HvX64SegmentRegister,
    pub rip: u64,
    pub rflags: u64,
}

bitflags::bitflags! {
    #[derive(Debug, Default, Clone, Copy, PartialEq)]
    pub struct HvMemoryAccessInfo: u8 {
        const GVA_VALID = 1 << 0;
        const GVA_GPA_VALID = 1 << 1;
        const HYPERCALL_OP_PENDING = 1 << 2;
        const TLB_BLOCKED = 1 << 3;
        const SUPERVISOR_SHADOW_STACK = 1 << 4;
        const VERIFY_PAGE_WR = 1 << 5;

        const _ = !0;
    }
}

#[derive(Default, Clone, Copy)]
#[repr(C, packed)]
pub struct HvMemInterceptMessage {
    pub hdr: HvInterceptMessageHeader,
    pub cache_type: u32,
    pub instruction_byte_count: u8,
    pub info: HvMemoryAccessInfo,
    pub tpr_priority: u8,
    reserved: u8,
    pub gva: u64,
    pub gpa: u64,
    pub instr_bytes: [u8; 16],
}

#[bitfield]
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct HvPendingExceptionEvent {
    pub event_pending: bool,
    pub event_type: B3,
    #[skip]
    __reserved_0: B4,
    pub deliver_error_code: bool,
    #[skip]
    __reserved_1: B7,
    pub vector: B16,
    pub error_code: B32,
}

impl HvPendingExceptionEvent {
    pub fn as_u64(&self) -> u64 {
        u64::from_le_bytes(self.into_bytes())
    }
}

// --- Copied from the legacy LVBS platform's other modules -------------------

// `vtl1_mem_layout`'s.
pub const PAGE_SHIFT: usize = 12;
pub const PAGE_SIZE: usize = 1 << PAGE_SHIFT;

// `arch::msr`'s.
pub const MSR_IA32_CR_PAT: u32 = 0x00000277;

// `arch::instrs`'s.
#[expect(clippy::inline_always)]
#[inline(always)]
fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;

    // Safety: only Hyper-V's synthetic MSRs and architectural ones, which reading leaves as is.
    unsafe {
        asm!(
            "rdmsr",
            in("rcx") msr, out("rax") low, out("rdx") high,
            options(nostack)
        );
    }

    (u64::from(high) << 32) | u64::from(low)
}

#[expect(clippy::inline_always)]
#[inline(always)]
fn wrmsr(msr: u32, value: u64) {
    let low = (value & 0xffff_ffff) as u32;
    let high = (value >> 32) as u32;

    // Safety: only Hyper-V's synthetic MSRs, with the pages given in `set_hooks`.
    unsafe {
        asm!(
            "wrmsr",
            in("rcx") msr, in("rax") low, in("rdx") high,
            options(nostack)
        );
    }
}

// --- Copied from `litebox_common_lvbs` -----------------------------------------

/// Maximum number of CPU cores addressable through the VTL0 `cpu_online_mask`
/// ABI. Bounds how many bits of the mask VTL1 will honor when booting APs.
pub const MAX_CORES: usize = 128;

// `HV_STATUS_*` constants used as discriminants for `HypervCallError`.
pub const HV_STATUS_INVALID_HYPERCALL_CODE: u32 = 2;
pub const HV_STATUS_INVALID_HYPERCALL_INPUT: u32 = 3;
pub const HV_STATUS_INVALID_ALIGNMENT: u32 = 4;
pub const HV_STATUS_INVALID_PARAMETER: u32 = 5;
pub const HV_STATUS_ACCESS_DENIED: u32 = 6;
pub const HV_STATUS_OPERATION_DENIED: u32 = 8;
pub const HV_STATUS_INSUFFICIENT_MEMORY: u32 = 11;
pub const HV_STATUS_INVALID_PORT_ID: u32 = 17;
pub const HV_STATUS_INVALID_CONNECTION_ID: u32 = 18;
pub const HV_STATUS_INSUFFICIENT_BUFFERS: u32 = 19;
pub const HV_STATUS_TIME_OUT: u32 = 120;
pub const HV_STATUS_VTL_ALREADY_ENABLED: u32 = 134;

/// Errors for Hyper-V hypercalls.
#[derive(Debug, Error, TryFromPrimitive, IntoPrimitive)]
#[non_exhaustive]
#[repr(u32)]
pub enum HypervCallError {
    #[error("invalid hypercall code")]
    InvalidCode = HV_STATUS_INVALID_HYPERCALL_CODE,
    #[error("invalid hypercall input")]
    InvalidInput = HV_STATUS_INVALID_HYPERCALL_INPUT,
    #[error("invalid alignment")]
    InvalidAlignment = HV_STATUS_INVALID_ALIGNMENT,
    #[error("invalid parameter")]
    InvalidParameter = HV_STATUS_INVALID_PARAMETER,
    #[error("access denied")]
    AccessDenied = HV_STATUS_ACCESS_DENIED,
    #[error("operation denied")]
    OperationDenied = HV_STATUS_OPERATION_DENIED,
    #[error("insufficient memory")]
    InsufficientMemory = HV_STATUS_INSUFFICIENT_MEMORY,
    #[error("invalid port ID")]
    InvalidPortID = HV_STATUS_INVALID_PORT_ID,
    #[error("invalid connection ID")]
    InvalidConnectionID = HV_STATUS_INVALID_CONNECTION_ID,
    #[error("insufficient buffers")]
    InsufficientBuffers = HV_STATUS_INSUFFICIENT_BUFFERS,
    #[error("timeout")]
    TimeOut = HV_STATUS_TIME_OUT,
    #[error("VTL already enabled")]
    AlreadyEnabled = HV_STATUS_VTL_ALREADY_ENABLED,
    #[error("unknown hypercall error")]
    Unknown = 0xffff_ffff,
}

// --- The kernel's hooks, for what the legacy LVBS platform had itself ----------

/// What the kernel gives this module, once: legacy's per-CPU variables, `va_to_pa`, and hypercall
/// page (a linker symbol there).
pub struct Hooks {
    /// The calling CPU's [`PerCpuVariables`].
    pub per_cpu_variables: fn() -> &'static PerCpuVariables,
    /// For the [`PerCpuVariables`]' pages.
    pub va_to_pa: fn(VirtAddr) -> PhysAddr,
    /// The page for Hyper-V's hypercall code: its kernel address, and its guest physical address.
    pub hypercall_page: (u64, u64),
}

static HOOKS: spin::Once<Hooks> = spin::Once::new();

/// # Safety
///
/// `per_cpu_variables` returns the calling CPU's own, kept for good: Hyper-V writes their pages.
/// `va_to_pa` translates their addresses. The hypercall page is executable, holds nothing else,
/// and is the same on every CPU, for good.
///
/// # Panics
///
/// If they are set already.
pub unsafe fn set_hooks(hooks: Hooks) {
    let mut set = false;
    HOOKS.call_once(|| {
        set = true;
        hooks
    });
    assert!(set, "the Hyper-V hooks are set already");
}

fn hooks() -> &'static Hooks {
    HOOKS.get().expect("the Hyper-V hooks are set")
}

pub(crate) fn with_per_cpu_variables<R>(f: impl FnOnce(&PerCpuVariables) -> R) -> R {
    f((hooks().per_cpu_variables)())
}

pub(crate) fn va_to_pa(va: VirtAddr) -> PhysAddr {
    (hooks().va_to_pa)(va)
}

/// The hypercall page's kernel address.
pub(crate) fn hv_hypercall_page_address() -> u64 {
    hooks().hypercall_page.0
}

/// A CPU's pages for Hyper-V, as in the legacy LVBS platform's per-CPU variables, whose methods
/// these are.
#[repr(C, align(4096))]
pub struct PerCpuVariables {
    /// The below four pages are used for communication with the hypervisor and
    /// must be page-aligned. `UnsafeCell` is used for interior mutability since
    /// the hypervisor can write to or read from them with loose Rust guarantees.
    hv_vp_assist_page: UnsafeCell<[u8; PAGE_SIZE]>,
    hv_simp_page: UnsafeCell<[u8; PAGE_SIZE]>,
    hvcall_input: UnsafeCell<[u8; PAGE_SIZE]>,
    hvcall_output: UnsafeCell<[u8; PAGE_SIZE]>,
    /// Cached VP index from the hypervisor. Lazily initialized on first access
    /// via `rdmsr(HV_REGISTER_VP_INDEX)` and immutable thereafter.
    /// Uses `u32::MAX` as the "uninitialized" sentinel.
    vp_index: Cell<u32>,
    /// The hypercall pages are in use: a panic in a hypercall leaves it set.
    in_hvcall: Cell<bool>,
}

impl PerCpuVariables {
    /// Boxed: too big for the stack.
    pub fn new() -> alloc::boxed::Box<Self> {
        // Safety: all zeroes is a valid `Self`.
        let this = unsafe { alloc::boxed::Box::<Self>::new_zeroed().assume_init() };
        this.vp_index.set(u32::MAX);
        this
    }

    pub fn hv_vp_assist_page_as_u64(&self) -> u64 {
        self.hv_vp_assist_page.get() as u64
    }

    pub fn hv_simp_page_as_u64(&self) -> u64 {
        self.hv_simp_page.get() as u64
    }

    /// Take the pending SynIC message from SIMP slot `sint_index`.
    ///
    /// Returns a copy of the message and clears the slot's `message_type`
    /// to `HvMessageTypeNone`, signaling the hypervisor that the slot is
    /// free for reuse.
    ///
    /// The SynIC protocol guarantees the hypervisor will not overwrite a slot
    /// whose `message_type` is non-zero; by reading first and clearing last,
    /// no concurrent write to this slot is possible. Only this slot is
    /// accessed, so other slots (e.g., the preemption timer's) are untouched.
    ///
    /// # Panics
    ///
    /// If `sint_index` is 16 or more.
    pub fn take_sint_message(&self, sint_index: usize) -> HvMessage {
        assert!(sint_index < PAGE_SIZE / size_of::<HvMessage>());
        // SAFETY: the slot is in bounds (asserted) of the page-aligned SIMP
        // page, so `message_type` is 4-byte aligned. Raw volatile accesses via
        // the `UnsafeCell` create no reference to the page, which the
        // hypervisor and the timer (another slot) also write.
        unsafe {
            let slot = self.hv_simp_page.get().cast::<HvMessage>().add(sint_index);
            let msg = slot.read_volatile();
            (&raw mut (*slot).header.message_type).write_volatile(0); // HvMessageTypeNone
            // EOM if another message is pending, as legacy's timer did (its SINT0 did not).
            fence(Ordering::SeqCst);
            if (&raw const (*slot).header.message_flags).read_volatile() & HV_MESSAGE_FLAG_PENDING
                != 0
            {
                wrmsr(HV_X64_MSR_EOM, 0);
            }
            msg
        }
    }

    /// Run a closure with a shared reference to the VP assist page.
    ///
    /// The hypervisor writes to this page *before* entering VTL1 (e.g.,
    /// `vtl_entry_reason`). No concurrent modification.
    pub fn with_vp_assist_page<R>(&self, f: impl FnOnce(&HvVpAssistPage) -> R) -> R {
        // SAFETY: interior mutability via `UnsafeCell`. The hypervisor
        // finishes writing before VTL1 entry, so no concurrent write is
        // possible while this reference exists.
        f(unsafe { &*self.hv_vp_assist_page.get().cast::<HvVpAssistPage>() })
    }

    /// Run a closure with a mutable reference to the hypercall input page,
    /// reinterpreted as `T`.
    ///
    /// **Not re-entrant**: the closure must not call back into this method,
    /// as that would create aliasing mutable references to the same page.
    pub(crate) fn with_hvcall_input<T, R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        const { assert!(core::mem::size_of::<T>() <= PAGE_SIZE) };
        const { assert!(core::mem::align_of::<T>() <= PAGE_SIZE) };
        // Unlike legacy, re-entry panics, before any aliasing.
        self.enter_hvcall();
        // SAFETY: interior mutability via `UnsafeCell`; the `&mut T` is
        // confined to this closure. The page is page-aligned (4096), which
        // satisfies any T with align_of::<T>() <= PAGE_SIZE.
        let result = f(unsafe { &mut *self.hvcall_input.get().cast::<T>() });
        self.in_hvcall.set(false);
        result
    }

    /// Run a closure with a mutable reference to the hypercall output page,
    /// reinterpreted as `T`.
    ///
    /// **Not re-entrant**: the closure must not call back into this method,
    /// as that would create aliasing mutable references to the same page.
    pub(crate) fn with_hvcall_output<T, R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        const { assert!(core::mem::size_of::<T>() <= PAGE_SIZE) };
        const { assert!(core::mem::align_of::<T>() <= PAGE_SIZE) };
        // SAFETY: interior mutability via `UnsafeCell`; the `&mut T` is
        // confined to this closure. The page is page-aligned (4096), which
        // satisfies any T with align_of::<T>() <= PAGE_SIZE.
        // The hypervisor synchronously writes to this page during the hypercall.
        f(unsafe { &mut *self.hvcall_output.get().cast::<T>() })
    }

    /// Marks the hypercall pages in use, until the hypercall that does returns.
    ///
    /// # Panics
    ///
    /// If they are in use already.
    pub fn enter_hvcall(&self) {
        assert!(!self.in_hvcall.replace(true), "nested hypercalls");
    }

    /// Whether the hypercall pages are in use, e.g., by a hypercall that panicked: no hypercall
    /// can be made.
    pub fn in_hvcall(&self) -> bool {
        self.in_hvcall.get()
    }

    /// Return the cached Hyper-V VP index for this core (which never changes during
    /// the lifetime of the core).
    ///
    /// # Panics
    /// Panics if the VP index returned by the hypervisor is ≥ `MAX_CORES`.
    pub fn vp_index(&self) -> u32 {
        let idx = self.vp_index.get();
        if idx == u32::MAX {
            let vp_index = u32::try_from(rdmsr(HV_REGISTER_VP_INDEX)).unwrap_or(u32::MAX);
            assert!(
                vp_index < u32::try_from(MAX_CORES).unwrap(),
                "VP index {vp_index} exceeds the configured processor mask"
            );
            self.vp_index.set(vp_index);
            vp_index
        } else {
            idx
        }
    }
}

const _: () = assert!(core::mem::offset_of!(PerCpuVariables, hv_simp_page) % PAGE_SIZE == 0);
const _: () = assert!(core::mem::offset_of!(PerCpuVariables, hvcall_output) % PAGE_SIZE == 0);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hv_input_vtl_bitfield() {
        // Test the new bitfield-based HvInputVtl implementation

        // Test new_for_vtl constructor
        let vtl = HvInputVtl::new_for_vtl(5);
        assert_eq!(vtl.target_vtl(), 5);
        assert!(vtl.use_target_vtl());

        // Test current constructor
        let current_vtl = HvInputVtl::current();
        assert!(!current_vtl.use_target_vtl());

        // Test individual field manipulation
        let mut vtl = HvInputVtl::new();
        vtl.set_target_vtl(10_u8);
        vtl.set_use_target_vtl(true);
        assert_eq!(vtl.target_vtl(), 10);
        assert!(vtl.use_target_vtl());

        // Test size - should be 1 byte
        assert_eq!(core::mem::size_of::<HvInputVtl>(), 1);

        // Test that VTL values are properly bounded to 4 bits (0-15)
        let vtl = HvInputVtl::new_for_vtl(15);
        assert_eq!(vtl.target_vtl(), 15);

        // Test that Default trait works
        let default_vtl = HvInputVtl::default();
        assert_eq!(default_vtl.target_vtl(), 0);
        assert!(!default_vtl.use_target_vtl());
    }

    #[test]
    fn test_hv_register_vsm_partition_config_bitfield() {
        // Test the new bitfield-based HvRegisterVsmPartitionConfig implementation

        let mut config = HvRegisterVsmPartitionConfig::new();

        // Test individual boolean flags
        config.set_enable_vtl_protection(true);
        assert!(config.enable_vtl_protection());

        config.set_zero_memory_on_reset(true);
        assert!(config.zero_memory_on_reset());

        config.set_intercept_page(true);
        assert!(config.intercept_page());

        // Test the 4-bit protection mask field
        config.set_default_vtl_protection_mask(0b1010_u8);
        assert_eq!(u64::from(config.default_vtl_protection_mask()), 0b1010);

        // Test size - should be 8 bytes (64 bits)
        assert_eq!(core::mem::size_of::<HvRegisterVsmPartitionConfig>(), 8);

        // Test as_u64 and from_u64 round-trip
        let original = config.as_u64();
        let restored = HvRegisterVsmPartitionConfig::from_u64(original);

        assert!(restored.enable_vtl_protection());
        assert!(restored.zero_memory_on_reset());
        assert!(restored.intercept_page());
        assert_eq!(u64::from(restored.default_vtl_protection_mask()), 0b1010);

        // Test that Default trait works
        let default_config = HvRegisterVsmPartitionConfig::default();
        assert!(!default_config.enable_vtl_protection());
        assert_eq!(default_config.as_u64(), 0);

        // Test chaining builder-style methods (generated by bitfield macro)
        let chained_config = HvRegisterVsmPartitionConfig::new()
            .with_enable_vtl_protection(true)
            .with_intercept_acceptance(true)
            .with_intercept_vp_startup(true);

        assert!(chained_config.enable_vtl_protection());
        assert!(chained_config.intercept_acceptance());
        assert!(chained_config.intercept_vp_startup());
        assert!(!chained_config.zero_memory_on_reset());
    }

    #[test]
    fn test_hv_nested_enlightenments_control_features_bitfield() {
        // Test the new bitfield-based HvNestedEnlightenmentsControlFeatures implementation

        let mut features = HvNestedEnlightenmentsControlFeatures::new();

        // Test setting direct hypercall flag
        features.set_direct_hypercall(true);
        assert!(features.direct_hypercall());

        // Test direct method
        let mut features2 = HvNestedEnlightenmentsControlFeatures::new();
        features2.set_direct_hypercall(true);
        assert!(features2.direct_hypercall());

        features2.set_direct_hypercall(false);
        assert!(!features2.direct_hypercall());

        // Test size - should be 4 bytes (32 bits)
        assert_eq!(
            core::mem::size_of::<HvNestedEnlightenmentsControlFeatures>(),
            4
        );

        // Test that Default trait works
        let default_features = HvNestedEnlightenmentsControlFeatures::default();
        assert!(!default_features.direct_hypercall());
    }

    #[test]
    fn test_hv_nested_enlightenments_control_hypercall_controls_bitfield() {
        // Test the new bitfield-based HvNestedEnlightenmentsControlHypercallControls implementation

        let mut controls = HvNestedEnlightenmentsControlHypercallControls::new();

        // Test setting inter partition comm flag
        controls.set_inter_partition_comm(true);
        assert!(controls.inter_partition_comm());

        // Test direct method
        let mut controls2 = HvNestedEnlightenmentsControlHypercallControls::new();
        controls2.set_inter_partition_comm(true);
        assert!(controls2.inter_partition_comm());

        controls2.set_inter_partition_comm(false);
        assert!(!controls2.inter_partition_comm());

        // Test size - should be 4 bytes (32 bits)
        assert_eq!(
            core::mem::size_of::<HvNestedEnlightenmentsControlHypercallControls>(),
            4
        );

        // Test that Default trait works
        let default_controls = HvNestedEnlightenmentsControlHypercallControls::default();
        assert!(!default_controls.inter_partition_comm());
    }

    #[test]
    fn test_hv_register_vsm_vp_secure_vtl_config_bitfield() {
        // Test the new bitfield-based HvRegisterVsmVpSecureVtlConfig implementation

        let mut config = HvRegisterVsmVpSecureVtlConfig::new();

        // Test individual boolean flags
        config.set_mbec_enabled(true);
        assert!(config.mbec_enabled());

        config.set_tlb_locked(true);
        assert!(config.tlb_locked());

        // Test direct methods
        let mut config2 = HvRegisterVsmVpSecureVtlConfig::new();
        config2.set_mbec_enabled(true);
        assert!(config2.mbec_enabled());

        config2.set_tlb_locked(true);
        assert!(config2.tlb_locked());

        // Test size - should be 8 bytes (64 bits)
        assert_eq!(core::mem::size_of::<HvRegisterVsmVpSecureVtlConfig>(), 8);

        // Test as_u64 method
        let config_u64 = config.as_u64();
        assert_ne!(config_u64, 0); // Should have some bits set

        // Test that Default trait works
        let default_config = HvRegisterVsmVpSecureVtlConfig::default();
        assert!(!default_config.mbec_enabled());
        assert!(!default_config.tlb_locked());
        assert_eq!(default_config.as_u64(), 0);
    }

    #[test]
    fn test_hv_synic_sint_bitfield() {
        // Test the new bitfield-based HvSynicSint implementation

        let mut sint = HvSynicSint::new();

        // Test vector field (8 bits)
        sint.set_vector(0xf3_u8);
        assert_eq!(sint.vector(), 0xf3);

        // Test boolean flags
        sint.set_masked(true);
        assert!(sint.masked());

        sint.set_auto_eoi(true);
        assert!(sint.auto_eoi());

        sint.set_polling(true);
        assert!(sint.polling());

        // Test direct methods
        let mut sint2 = HvSynicSint::new();
        sint2.set_vector(0xf3_u8);
        assert_eq!(sint2.vector(), 0xf3);

        sint2.set_masked(true);
        assert!(sint2.masked());

        sint2.set_auto_eoi(true);
        assert!(sint2.auto_eoi());

        sint2.set_polling(true);
        assert!(sint2.polling());

        // Test size - should be 8 bytes (64 bits)
        assert_eq!(core::mem::size_of::<HvSynicSint>(), 8);

        // Test as_uint64 method
        let sint_u64 = sint.as_uint64();
        assert_ne!(sint_u64, 0); // Should have some bits set

        // Test that Default trait works
        let default_sint = HvSynicSint::default();
        assert_eq!(default_sint.vector(), 0);
        assert!(!default_sint.masked());
        assert!(!default_sint.auto_eoi());
        assert!(!default_sint.polling());
    }

    #[test]
    fn test_hv_pending_exception_event_bitfield() {
        // Test the new bitfield-based HvPendingExceptionEvent implementation

        let mut exception = HvPendingExceptionEvent::new();

        // Test boolean flags
        exception.set_event_pending(true);
        assert!(exception.event_pending());

        exception.set_deliver_error_code(true);
        assert!(exception.deliver_error_code());

        // Test multi-bit fields
        exception.set_event_type(0b101_u8); // 3 bits
        assert_eq!(exception.event_type(), 0b101);

        exception.set_vector(0x1234_u16); // 16 bits
        assert_eq!(exception.vector(), 0x1234);

        exception.set_error_code(0x87654321_u32); // 32 bits
        assert_eq!(exception.error_code(), 0x87654321);

        // Test direct methods
        let mut exception2 = HvPendingExceptionEvent::new();
        exception2.set_event_pending(true);
        assert!(exception2.event_pending());

        exception2.set_deliver_error_code(true);
        assert!(exception2.deliver_error_code());

        exception2.set_event_type(7_u8);
        assert_eq!(exception2.event_type(), 7);

        exception2.set_vector(0xabcd_u16);
        assert_eq!(exception2.vector(), 0xabcd);

        exception2.set_error_code(0x12345678_u32);
        assert_eq!(exception2.error_code(), 0x12345678);

        // Test size - should be 8 bytes (64 bits)
        assert_eq!(core::mem::size_of::<HvPendingExceptionEvent>(), 8);

        // Test as_u64 method
        let exception_u64 = exception.as_u64();
        assert_ne!(exception_u64, 0); // Should have some bits set

        // Test that Default trait works
        let default_exception = HvPendingExceptionEvent::default();
        assert!(!default_exception.event_pending());
        assert!(!default_exception.deliver_error_code());
        assert_eq!(default_exception.event_type(), 0);
        assert_eq!(default_exception.vector(), 0);
        assert_eq!(default_exception.error_code(), 0);
        assert_eq!(default_exception.as_u64(), 0);
    }

    #[test]
    fn take_sint_message_reads_the_slot_and_frees_it() {
        let pcv = PerCpuVariables::new();
        let simp = pcv.hv_simp_page_as_u64() as *mut u8;
        // SINT1's slot: a GPA intercept of GPA 0x1234_5000, at the TLFS offset (16-byte header,
        // then the payload's 56).
        let slot = 256;
        // Safety: the page is this test's.
        unsafe {
            let message_type = u32::from(HvMessageType::GpaIntercept).to_le_bytes();
            simp.add(slot).copy_from(message_type.as_ptr(), 4);
            simp.add(slot + 72)
                .copy_from(0x1234_5000u64.to_le_bytes().as_ptr(), 8);
        }
        let msg = pcv.take_sint_message(1);
        assert_eq!(
            { msg.header.message_type },
            HvMessageType::GpaIntercept.into()
        );
        // Safety: as legacy's GPA intercept log reads it.
        let int_msg = unsafe { &*core::ptr::addr_of!(msg.payload).cast::<HvMemInterceptMessage>() };
        assert_eq!({ int_msg.gpa }, 0x1234_5000);
        let mut freed = [0xff; 4];
        // Safety: as above.
        unsafe { simp.add(slot).copy_to(freed.as_mut_ptr(), 4) };
        assert_eq!(freed, [0; 4]);
    }
}
