// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Global Descriptor Table (GDT) and Task State Segment (TSS)

use crate::host::per_cpu_variables::{PerCpuVariables, with_per_cpu_variables};
use alloc::boxed::Box;
use x86_64::{
    PrivilegeLevel, VirtAddr,
    instructions::{
        segmentation::{CS, DS, Segment},
        tables::load_tss,
    },
    structures::{
        gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector},
        tss::TaskStateSegment,
    },
};

/// TSS with 16-byte alignment (HW requirement)
#[repr(align(16))]
#[derive(Clone, Copy)]
pub struct AlignedTss(pub TaskStateSegment);

#[derive(Clone, Copy)]
struct Selectors {
    kernel_code: SegmentSelector,
    kernel_data: SegmentSelector,
    tss: SegmentSelector,
    user_data: SegmentSelector,
    user_code: SegmentSelector,
}

impl Selectors {
    pub fn new() -> Self {
        Selectors {
            kernel_code: SegmentSelector::new(0, PrivilegeLevel::Ring0),
            kernel_data: SegmentSelector::new(0, PrivilegeLevel::Ring0),
            tss: SegmentSelector::new(0, PrivilegeLevel::Ring0),
            user_data: SegmentSelector::new(0, PrivilegeLevel::Ring3),
            user_code: SegmentSelector::new(0, PrivilegeLevel::Ring3),
        }
    }
}

impl Default for Selectors {
    fn default() -> Self {
        Selectors::new()
    }
}

/// Package GDT and selectors
pub struct GdtWrapper {
    gdt: GlobalDescriptorTable,
    selectors: Selectors,
}

impl GdtWrapper {
    pub fn new() -> Self {
        GdtWrapper {
            gdt: GlobalDescriptorTable::new(),
            selectors: Selectors::new(),
        }
    }

    /// Return kernel code, user code, and user data segment selectors
    pub fn get_segment_selectors(&self) -> (u16, u16, u16) {
        (
            self.selectors.kernel_code.0,
            self.selectors.user_code.0,
            self.selectors.user_data.0,
        )
    }

    /// Return the kernel data segment selector
    pub fn get_kernel_data_selector(&self) -> u16 {
        self.selectors.kernel_data.0
    }
}

impl Default for GdtWrapper {
    fn default() -> Self {
        Self::new()
    }
}

fn setup_gdt_tss() {
    let double_fault_stack_top = with_per_cpu_variables(|pcv| pcv.asm.get_double_fault_stack_ptr());
    let exception_stack_top = with_per_cpu_variables(|pcv| pcv.asm.get_exception_stack_ptr());
    let interrupt_stack_top = with_per_cpu_variables(PerCpuVariables::interrupt_stack_top);

    let mut tss = Box::new(AlignedTss(TaskStateSegment::new()));
    // TSS.IST1: dedicated stack for double faults
    tss.0.interrupt_stack_table[0] = VirtAddr::new(double_fault_stack_top as u64);
    // TSS.IST2: interrupts that may arrive in kernel mode and return to it.
    // Running them on the interrupted stack would overwrite the 128-byte red
    // zone that SymCrypt's hand-written assembly uses below RSP.
    tss.0.interrupt_stack_table[1] = VirtAddr::new(interrupt_stack_top);
    // TSS.RSP0: stack loaded by the CPU on Ring 3 -> Ring 0 transition when the IDT
    // entry's IST index is 0. In our setup, all exceptions except for double faults.
    tss.0.privilege_stack_table[0] = VirtAddr::new(exception_stack_top as u64);
    // `tss_segment()` requires `&'static TaskStateSegment`. Leaking `tss` is fine because
    // it will be used until the LVBS kernel resets.
    let tss = Box::leak(tss);

    // Canonical x86_64 GDT layout
    // Index 0 -> NULL
    // Index 1 -> KERNEL_CS (0x08)
    // Index 2 -> KERNEL_DS (0x10)
    // Index 3 -> TSS_LOW   (0x18)
    // Index 4 -> TSS_HIGH  (0x20)
    // Index 5 -> USER_DS   (0x28|3 = 0x2B)
    // Index 6 -> USER_CS   (0x30|3 = 0x33)
    let mut gdt = Box::new(GdtWrapper::new());
    gdt.selectors.kernel_code = gdt.gdt.append(Descriptor::kernel_code_segment());
    gdt.selectors.kernel_data = gdt.gdt.append(Descriptor::kernel_data_segment());
    gdt.selectors.tss = gdt.gdt.append(Descriptor::tss_segment(&tss.0));
    gdt.selectors.user_data = gdt.gdt.append(Descriptor::user_data_segment());
    gdt.selectors.user_code = gdt.gdt.append(Descriptor::user_code_segment());

    // `gdt.load()` requires `&'static self`. Leaking `gdt` is fine because
    // it will be used until the LVBS kernel resets.
    let gdt = Box::leak(gdt);
    gdt.gdt.load();

    unsafe {
        CS::set_reg(gdt.selectors.kernel_code);
        DS::set_reg(gdt.selectors.kernel_data);
        load_tss(gdt.selectors.tss);
    }

    with_per_cpu_variables(|per_cpu_variables| {
        per_cpu_variables.gdt.set(Some(gdt));
    });
}

/// Set up GDT and TSS (for a core)
pub fn init() {
    setup_gdt_tss();
}
