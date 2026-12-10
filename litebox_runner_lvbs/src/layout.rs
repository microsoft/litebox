// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! VTL1's memory, as VTL0 lays it out: a physically contiguous range, whose
//! first pages VTL0 fills for VTL1's boot (its GDT, TSS, page tables, and
//! stack), and which holds this image at [`IMAGE_START`]; VTL0 maps its first
//! [`BOOT_MAPPED`] bytes, identity-mapped, for the boot CPU's entry.
//!
//! Linker symbols (`x86_64_vtl1.ld`) give the image's layout; their addresses
//! are where the image runs, so valid only after relocation.

pub(crate) const PAGE_BYTES: usize = 4096;
pub(crate) const PAGE_SIZE: u64 = PAGE_BYTES as u64;

/// VTL1's physical alignment: its page tables map it in 2 MiB pieces.
pub(crate) const ALIGNMENT: u64 = 2 << 20;

/// What VTL0 maps of VTL1 at boot, identity-mapped.
pub(crate) const BOOT_MAPPED: u64 = 16 << 20;

/// VTL0's boot TSS page: Hyper-V's initial VP context for the other CPUs
/// names it, which they replace before anything uses it.
pub(crate) const TSS_PAGE: u64 = 1;

/// Pages that VTL0 fills (GDT, TSS, PML4, PDPT, PD, eight PTs, and the boot
/// stack), then those the boot code adds to its page table (see `boot`):
/// never the heap's.
pub(crate) const RESERVED_PAGES: u64 = 14 + crate::boot::EARLY_TABLE_PAGES;

/// Where VTL0 loads the image, from VTL1's start: its `CONFIG_PHYSICAL_START`.
pub(crate) const IMAGE_START: u64 = 0x20_0000;

unsafe extern "C" {
    static _memory_base: u8;
    static _text_start: u8;
    static _text_end: u8;
    static _rodata_start: u8;
    static _rodata_end: u8;
    static _image_end: u8;
    static _hvcall_page_start: u8;
}

/// VTL1's start (address 0 of the image's link addresses).
pub(crate) fn memory_base() -> u64 {
    &raw const _memory_base as u64
}

pub(crate) fn text_start() -> u64 {
    &raw const _text_start as u64
}

pub(crate) fn text_end() -> u64 {
    &raw const _text_end as u64
}

pub(crate) fn rodata_start() -> u64 {
    &raw const _rodata_start as u64
}

pub(crate) fn rodata_end() -> u64 {
    &raw const _rodata_end as u64
}

pub(crate) fn image_end() -> u64 {
    &raw const _image_end as u64
}

/// Hyper-V's hypercall code page, in the text (see `hyperv`).
pub(crate) fn hypercall_page() -> u64 {
    &raw const _hvcall_page_start as u64
}

/// Holds the hypercall page's place in the image: the hypervisor overlays the
/// page with its code (see the linker script).
#[used]
#[unsafe(link_section = ".hvcall_page")]
static HYPERCALL_PAGE_ANCHOR: u8 = 0;
