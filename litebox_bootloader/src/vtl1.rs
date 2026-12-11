// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! VTL1 front end (feature `vtl1`): Hyper-V's VTL1 (LVBS), which VTL0 boots
//! with its first VTL call into VTL1, on the boot CPU, at `_start`: `rdi`
//! holds the number of possible CPUs, `rsi` VTL1's physical start, and `rdx`
//! its size. VTL0 loads the image at VTL1's start plus [`IMAGE_START`],
//! identity-maps VTL1's first [`BOOT_MAPPED`] bytes, and enters with
//! interrupts disabled, on its boot stack, VTL1's first [`VTL0_PAGES`] pages
//! its boot structures (its page tables, and the TSS at [`BOOT_TSS_PAGE`]).
//! Then:
//!
//! 1. The image (linked at 0, VTL1's start) relocates itself to where it
//!    runs, identity-mapped (`.Lrelocate`; no Rust runs before).
//! 2. [`early_map`] maps those bytes at the kernel's addresses in VTL0's boot
//!    page table: at `PA + KERNEL_OFFSET` (the direct map), and, for the
//!    image, at `PA - start + KERNEL_IMAGE_OFFSET`.
//! 3. The image jumps to its kernel addresses, relocates itself there, and
//!    switches to [`BOOT_STACK`].
//! 4. [`boot_main`] seeds the heap with the free memory of those bytes, and
//!    boots the VM kernel (with VTL0's XCR0, as the VTLs share it), whose
//!    base page table maps all of VTL1, which [`seed_rest`] then adds the
//!    rest of to the heap, before the runner's `entry!` function runs.
//!
//! The runner then sets VTL1 up with Hyper-V (`litebox_hal::hyperv`), with
//! the hypercall page this front end reserves ([`Vtl1::hypercall_page`]),
//! and returns from VTL0's boot call. VTL0 then brings up the other CPUs:
//! the runner enables VTL1 on each (`VmKernel::prepare_launched_cpu`).
//!
//! The linker script (`x86_64_vtl1.ld`) must define `_memory_base`,
//! `_rela_start`, `_rela_end`, and `_hvcall_page_start`, the page in `.text`
//! for Hyper-V's hypercall code.

use crate::layout::{
    image_end_address, rodata_end_address, rodata_start_address, text_end_address,
    text_start_address,
};
use crate::{Kernel, early_console_init, heap};
use core::arch::global_asm;
use core::ops::Range;
use litebox_hal::clock::Clock;
use litebox_platform_vm_kernel::{
    BootConfig, DIRECT_MAP_LIMIT, KERNEL_IMAGE_OFFSET, KERNEL_OFFSET, VmKernel, Xcr0,
};
use x86_64::PhysAddr;

const PAGE_SIZE: u64 = 4096;

/// VTL1's first bytes that VTL0 identity-maps for the boot code, and that
/// the image must fit in (see `x86_64_vtl1.ld`).
pub const BOOT_MAPPED: u64 = 16 << 20;

/// Where VTL0 loads the image in VTL1's memory (`CONFIG_PHYSICAL_START`).
pub const IMAGE_START: u64 = 0x20_0000;

/// VTL1's first pages, VTL0's boot structures.
pub const VTL0_PAGES: u64 = 14;

/// VTL0's boot TSS, among [`VTL0_PAGES`].
pub const BOOT_TSS_PAGE: u64 = 1;

/// The alignment of VTL1's start: VTL0 maps it with 2 MiB pages.
const ALIGNMENT: u64 = 2 << 20;

/// The pages after VTL0's that [`early_map`] adds tables in: the direct
/// map's PDPT and two PDs (16 MiB may cross a 1 GiB boundary), then the
/// image's PDPT and PD.
const EARLY_TABLE_PAGES: u64 = 5;

/// The first of [`EARLY_TABLE_PAGES`].
const FIRST_EARLY_TABLE_PAGE: u64 = VTL0_PAGES;

const BOOT_STACK_SIZE: usize = 64 << 10;

/// What VTL0 told VTL1 at boot, and where VTL1 runs.
pub struct Vtl1 {
    /// VTL1's physical memory.
    pub memory: Range<u64>,
    /// How many CPUs VTL0 may bring up.
    pub possible_cpus: u64,
    /// The image's `VA - PA`.
    pub image_offset: u64,
    /// The page for Hyper-V's hypercall code (see
    /// `litebox_hal::hyperv::enable`): its kernel address, and its guest
    /// physical address.
    pub hypercall_page: (u64, u64),
    /// VTL0's boot TSS, physical, which a CPU VTL1 is enabled on may begin
    /// with: the kernel loads its own before anything uses it.
    pub boot_tss: u64,
}

static VTL1: spin::Once<(Vtl1, Clock)> = spin::Once::new();

/// The boot CPU's stack from its jump to the image's kernel addresses until
/// the VM kernel moves to its kernel stack.
#[repr(C, align(16))]
struct BootStack([u8; BOOT_STACK_SIZE]);

static mut BOOT_STACK: BootStack = BootStack([0; BOOT_STACK_SIZE]);

/// The hypercall page's section is the linker script's to place: this keeps
/// it in the image.
#[used]
#[unsafe(link_section = ".hvcall_page")]
static HYPERCALL_PAGE_ANCHOR: u8 = 0;

unsafe extern "C" {
    static _memory_base: u8;
    static _hvcall_page_start: u8;
}

fn memory_base() -> u64 {
    &raw const _memory_base as u64
}

fn hypercall_page() -> u64 {
    &raw const _hvcall_page_start as u64
}

global_asm!(
    r#"
    .section .text._start,"ax",@progbits
    .globl _start
_start:
    mov r12, rdi
    mov r13, rsi
    mov r14, rdx
    lea rdx, [rip + _memory_base]
    call .Lrelocate
    lea rdi, [rip + _memory_base]
    mov r15, rdi
    call {early_map}
    test rax, rax
    jnz .Learly_failure

    /* To the image's kernel addresses: PA - start + KERNEL_IMAGE_OFFSET. */
    lea rax, [rip + .Lkernel]
    sub rax, r15
    mov rcx, {image_offset}
    add rax, rcx
    jmp rax
.Lkernel:
    lea rdx, [rip + _memory_base]
    call .Lrelocate
    lea rsp, [rip + {boot_stack} + {boot_stack_size}]
    xor ebp, ebp
    mov rdi, r12
    mov rsi, r13
    mov rdx, r14
    mov rcx, r15
    call {boot_main}
    ud2

    /* Applies the image's relocations for it to run at `rdx`. Clobbers rax,
       rcx, rsi, rdi. */
.Lrelocate:
    lea rsi, [rip + _rela_start]
    lea rdi, [rip + _rela_end]
2:
    cmp rsi, rdi
    jae 3f
    mov eax, [rsi + 8]                  /* ELF64_R_TYPE(r_info) */
    test eax, eax                       /* R_X86_64_NONE */
    jz 4f
    cmp eax, {r_x86_64_relative}
    jne .Lbad_relocation
    mov rax, [rsi + 16]                 /* r_addend */
    add rax, rdx
    mov rcx, [rsi]                      /* r_offset */
    mov [rdx + rcx], rax
4:
    add rsi, 24                         /* sizeof(Elf64_Rela) */
    jmp 2b
3:
    ret

.Lbad_relocation:
    mov eax, {bad_relocation}
.Learly_failure:
    mov rdi, rax
    call {early_failure}
    ud2
"#,
    early_map = sym early_map,
    early_failure = sym early_failure,
    boot_main = sym boot_main,
    boot_stack = sym BOOT_STACK,
    boot_stack_size = const BOOT_STACK_SIZE,
    image_offset = const KERNEL_IMAGE_OFFSET,
    r_x86_64_relative = const 8,
    bad_relocation = const EarlyFailure::Relocation as u64,
);

/// Why the boot failed before the image ran at its kernel addresses.
#[derive(Clone, Copy, Debug)]
#[repr(u64)]
enum EarlyFailure {
    Unaligned = 1,
    SlotInUse = 2,
    Unmapped = 3,
    Relocation = 4,
}

/// Maps VTL1's first [`BOOT_MAPPED`] bytes, at `start`, at the kernel's
/// addresses (see the module docs) in VTL0's boot page table, with VTL0's own
/// 2 MiB entries, and the early tables ([`EARLY_TABLE_PAGES`]) above them:
/// 0, or an [`EarlyFailure`].
///
/// Identity-mapped, relocated there, on VTL0's boot stack: it reads or
/// writes no statics, nor memory but page tables.
extern "C" fn early_map(start: u64) -> u64 {
    const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
    const PRESENT: u64 = 1 << 0;
    const HUGE: u64 = 1 << 7;
    // Present, writable, accessed, and dirty, as Linux's `_KERNPG_TABLE`.
    const TABLE: u64 = 0x63;
    const GIB: u64 = 1 << 30;

    if !start.is_multiple_of(ALIGNMENT) {
        return EarlyFailure::Unaligned as u64;
    }
    let page = |n: u64| (start + n * PAGE_SIZE) as *mut u64;
    let index = |va: u64, level: u32| usize::try_from((va >> (12 + 9 * level)) & 0x1ff).unwrap();
    // Safety: each early table page is VTL1's, identity-mapped, and unused.
    unsafe {
        for n in FIRST_EARLY_TABLE_PAGE..FIRST_EARLY_TABLE_PAGE + EARLY_TABLE_PAGES {
            core::ptr::write_bytes(page(n), 0, 512);
        }
    }
    let pml4 = (x86_64::registers::control::Cr3::read()
        .0
        .start_address()
        .as_u64()) as *mut u64;
    let read = |table: *mut u64, i: usize| {
        // Safety: VTL0's page tables are VTL1's identity-mapped pages, as
        // are the early ones; `i` indexes one of its 512 entries.
        unsafe { table.add(i).read_volatile() }
    };
    let write = |table: *mut u64, i: usize, entry: u64| {
        // Safety: as in `read`.
        unsafe { table.add(i).write_volatile(entry) };
    };
    // VTL0's entry for the 2 MiB at `pa`, as a PD entry.
    let pd_entry = |pa: u64| -> Option<u64> {
        let pml4e = read(pml4, index(pa, 3));
        if pml4e & PRESENT == 0 {
            return None;
        }
        let pdpte = read((pml4e & ADDRESS) as *mut u64, index(pa, 2));
        if pdpte & PRESENT == 0 {
            return None;
        }
        if pdpte & HUGE != 0 {
            // A 1 GiB page's 2 MiB.
            let frame = (pdpte & ADDRESS & !(GIB - 1)) + (pa & (GIB - 1) & !(ALIGNMENT - 1));
            return Some(frame | (pdpte & !ADDRESS));
        }
        let pde = read((pdpte & ADDRESS) as *mut u64, index(pa, 1));
        (pde & PRESENT != 0).then_some(pde)
    };

    let (direct_slot, image_slot) = (index(KERNEL_OFFSET, 3), index(KERNEL_IMAGE_OFFSET, 3));
    if read(pml4, direct_slot) != 0 || read(pml4, image_slot) != 0 {
        return EarlyFailure::SlotInUse as u64;
    }
    let first = FIRST_EARLY_TABLE_PAGE;
    let (direct_pdpt, image_pdpt, image_pd) = (page(first), page(first + 3), page(first + 4));
    // The direct map's PDs, by the PDPT index they serve (none yet).
    let mut direct_pds = [(usize::MAX, page(first + 1)), (usize::MAX, page(first + 2))];
    write(pml4, direct_slot, direct_pdpt as u64 | TABLE);
    write(pml4, image_slot, image_pdpt as u64 | TABLE);
    write(
        image_pdpt,
        index(KERNEL_IMAGE_OFFSET, 2),
        image_pd as u64 | TABLE,
    );
    for offset in (0..BOOT_MAPPED).step_by(usize::try_from(ALIGNMENT).unwrap()) {
        let Some(entry) = pd_entry(start + offset) else {
            return EarlyFailure::Unmapped as u64;
        };
        let direct = start + offset + KERNEL_OFFSET;
        let Some(slot) = direct_pds
            .iter_mut()
            .find(|(i, _)| *i == index(direct, 2) || *i == usize::MAX)
        else {
            return EarlyFailure::Unmapped as u64;
        };
        if slot.0 == usize::MAX {
            *slot = (index(direct, 2), slot.1);
            write(direct_pdpt, slot.0, slot.1 as u64 | TABLE);
        }
        write(slot.1, index(direct, 1), entry);
        write(image_pd, index(KERNEL_IMAGE_OFFSET + offset, 1), entry);
    }
    x86_64::instructions::tlb::flush_all();
    0
}

/// Reports an [`EarlyFailure`] (`code`), and halts: VTL0 never returns from
/// its boot call.
extern "C" fn early_failure(code: u64) -> ! {
    litebox_hal::serial_println!("[litebox] VTL1 boot failed early: code {code}");
    loop {
        x86_64::instructions::hlt();
    }
}

/// VTL1's boot on its kernel addresses, on [`BOOT_STACK`]: `start` is VTL1's
/// physical start as VTL0 gave it, `loaded` where the image is.
extern "C" fn boot_main(possible_cpus: u64, start: u64, size: u64, loaded: u64) -> ! {
    early_console_init();
    log::set_max_level(if cfg!(debug_assertions) {
        log::LevelFilter::Debug
    } else {
        log::LevelFilter::Info
    });
    litebox_util_log::info!(
        start:% = format_args!("{start:#x}"),
        size:% = format_args!("{size:#x}"),
        possible_cpus:% = possible_cpus;
        "VTL1 memory"
    );
    assert_eq!(loaded, start, "the image is not at VTL1's start");
    let end = start
        .checked_add(size)
        .filter(|end| {
            size >= BOOT_MAPPED && size.is_multiple_of(PAGE_SIZE) && *end <= DIRECT_MAP_LIMIT
        })
        .expect("VTL1's memory is too small, unaligned, or too high");
    let image_offset = KERNEL_IMAGE_OFFSET.wrapping_sub(start);
    assert_eq!(
        memory_base(),
        KERNEL_IMAGE_OFFSET,
        "relocated at the kernel's addresses"
    );
    let pa = |va: u64| PhysAddr::new(va.wrapping_sub(image_offset));
    // Safety: VTL1's free boot-mapped memory: neither VTL0's pages nor the
    // early tables, nor the image.
    unsafe {
        seed_heap(
            start + (VTL0_PAGES + EARLY_TABLE_PAGES) * PAGE_SIZE,
            start + IMAGE_START,
        );
        seed_heap(pa(image_end_address()).as_u64(), start + BOOT_MAPPED);
    }
    let clock = Clock::measure();
    VTL1.call_once(|| {
        (
            Vtl1 {
                memory: start..end,
                possible_cpus,
                image_offset,
                hypercall_page: (hypercall_page(), pa(hypercall_page()).as_u64()),
                boot_tss: start + BOOT_TSS_PAGE * PAGE_SIZE,
            },
            clock,
        )
    });
    let clock = alloc::boxed::Box::leak(alloc::boxed::Box::new(clock));
    // Safety: the boot CPU, the only one VTL1 runs on, in long mode with the
    // image at `PA + image_offset`, relocated, and interrupts disabled (VTL0
    // entered with them so, and nothing enabled them). The heap holds VTL1's
    // boot-mapped memory, mapped at `PA + KERNEL_OFFSET`, outside the image,
    // whose ranges come from the linker. The boot stack is the image's, and
    // nothing needs it after the handoff. Nothing interrupts VTL1. `seed_rest`
    // adds only the rest of VTL1's memory.
    unsafe {
        VmKernel::boot(
            BootConfig {
                page_allocator: &heap::KernelPages,
                clock,
                ram: &[PhysAddr::new(start)..PhysAddr::new(end)],
                image: pa(text_start_address())..pa(image_end_address()),
                image_offset,
                text: pa(text_start_address())..pa(text_end_address()),
                read_only: pa(rodata_start_address())..pa(rodata_end_address()),
                ignored_vectors: &[],
                xcr0: Xcr0::Inherited,
                // VTL1 trusts none of VTL0's state: no TLB entry outlives a
                // CR3 load (VTL0 enters with PGE set).
                global_pages: false,
            },
            seed_rest,
            kernel_main,
        )
    }
}

fn vtl1() -> &'static (Vtl1, Clock) {
    VTL1.get().expect("set at boot")
}

/// See [`Vtl1`], which [`Kernel::vtl1`] also gives, e.g., for the other
/// CPUs.
///
/// # Panics
///
/// Before the runner's `entry!` function runs.
pub fn get() -> &'static Vtl1 {
    &vtl1().0
}

/// [`VmKernel::boot`]'s `seed`: the rest of VTL1's memory, which the base page
/// table now maps.
fn seed_rest() {
    let memory = &vtl1().0.memory;
    // Safety: VTL1's memory past the boot-mapped bytes, which nothing uses.
    unsafe { seed_heap(memory.start + BOOT_MAPPED, memory.end) };
}

fn kernel_main(platform: &'static VmKernel) -> ! {
    let (vtl1, clock) = vtl1();
    crate::__litebox_kernel_main(Kernel {
        platform,
        vtl1,
        clock: *clock,
    })
}

/// Adds VTL1's physical `start..end` to the heap.
///
/// # Safety
///
/// It must be mapped at `PA + KERNEL_OFFSET`, free, and not yet in the heap.
unsafe fn seed_heap(start: u64, end: u64) {
    let start = start.next_multiple_of(PAGE_SIZE);
    let end = end - end % PAGE_SIZE;
    if start >= end {
        return;
    }
    litebox_util_log::debug!(
        start:% = format_args!("{start:#x}"),
        end:% = format_args!("{end:#x}");
        "heap"
    );
    // Safety: the caller's.
    unsafe {
        heap::add_memory(
            usize::try_from(start + KERNEL_OFFSET).unwrap(),
            usize::try_from(end - start).unwrap(),
        );
    }
}
