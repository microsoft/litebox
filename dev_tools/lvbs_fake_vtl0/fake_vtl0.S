/* Copyright (c) Microsoft Corporation.
   Licensed under the MIT license. */

/* A stand-in for VTL0's loader, to run litebox_runner_lvbs's QEMU test build
 * (feature `qemu-test`) under QEMU/KVM (multiboot; see run_lvbs_on_qemu.sh):
 * loads the runner (the first multiboot module) where VTL0 would, at
 * VTL1_BASE + 2 MiB, and enters `_start` in the state VTL0's driver
 * (drivers/hv/hv_vsm_boot.c) gives VTL1's initial VP context: its GDT, TSS,
 * page tables (only VTL1's first 16 MiB, identity-mapped, 4 KiB pages),
 * and kernel stack in VTL1's first 14 pages; CR0 = PG|WP|NE|ET|MP|PE, CR4 =
 * PSE|PGE|PAE (no OSFXSR or OSXSAVE), EFER = LMA|LME|NX|SCE, its PAT,
 * RFLAGS = 2, and rsp = the stack page's last byte; with rdi = possible
 * CPUs, rsi = VTL1's start, rdx = its size; and XCR0, which the VTLs share,
 * = x87 | SSE, as VTL0's Linux would have it at least (or, with FULL_XCR0,
 * every component the CPU supports). It leaves the runner's test a handoff at
 * HANDOFF (see the runner's `src/qemu_test.rs`): the second module (the
 * test's payload), and scratch memory of VTL0's, above VTL1. */
    .set VTL1_BASE, 0x10000000
    .set VTL1_SIZE, 0x30000000
    .set SCRATCH, VTL1_BASE + VTL1_SIZE
    .set SCRATCH_SIZE, 0x4000000
    .set HANDOFF, 0x9000


    .section .bss
    .align 4096
pml4: .skip 4096
pdpt: .skip 4096
pds:  .skip 4 * 4096
pts:  .skip 8 * 4096
stack: .skip 16384
stack_top:

    .section .data
    .align 8
gdt:
    .quad 0
    .quad 0x00af9a000000ffff    /* 64-bit code */
    .quad 0x00cf92000000ffff    /* data */
gdtr:
    .word gdtr - gdt - 1
    .long gdt

    .section .text
    .code32
    .align 4
    .long 0x1BADB002
    .long 0x00000003
    .long -(0x1BADB002 + 0x00000003)
    .global _start
_start:
    mov $stack_top, %esp
    /* VTL1 has no 8259 PICs (Hyper-V gives each VTL its own APIC): mask
     * them, or their timer's IRQ 0, at the BIOS's vector 8, would look like
     * a double fault. */
    mov $0xff, %al
    out %al, $0x21
    out %al, $0xa1
    /* The first module: the runner's ELF. Copy its first PT_LOAD segment. */
    mov 24(%ebx), %esi          /* mods_addr */
    mov (%esi), %eax            /* mod_start */
    mov 0x20(%eax), %edx        /* e_phoff (low) */
    add %eax, %edx              /* the first program header */
    mov 8(%edx), %esi           /* p_offset (low) */
    add %eax, %esi
    mov 16(%edx), %edi          /* p_vaddr (low) */
    add $VTL1_BASE, %edi
    mov 32(%edx), %ecx          /* p_filesz (low) */
    cld
    rep movsb

    /* The handoff: magic, the payload (the second module, if any), scratch. */
    movl $0x5658424c, HANDOFF       /* "LBXV" */
    movl $0x54304c54, HANDOFF + 4   /* "TL0T": "LBXVTL0T" little-endian */
    movl $0, HANDOFF + 8
    movl $0, HANDOFF + 12
    movl $0, HANDOFF + 16
    movl $0, HANDOFF + 20
    cmpl $2, 20(%ebx)               /* mods_count */
    jb 5f
    mov 24(%ebx), %esi
    mov 16(%esi), %eax              /* the second module's mod_start */
    mov %eax, HANDOFF + 8
    mov 20(%esi), %ecx              /* mod_end */
    sub %eax, %ecx
    mov %ecx, HANDOFF + 16
5:  movl $SCRATCH, HANDOFF + 24
    movl $0, HANDOFF + 28
    movl $SCRATCH_SIZE, HANDOFF + 32
    movl $0, HANDOFF + 36

    /* The loader's own identity map of the low 4 GiB, 2 MiB pages. */
    mov $pdpt, %eax
    or $3, %eax
    mov %eax, pml4
    xor %ecx, %ecx
1:  mov %ecx, %eax
    shl $12, %eax
    add $pds, %eax
    or $3, %eax
    mov %eax, pdpt(,%ecx,8)
    inc %ecx
    cmp $4, %ecx
    jb 1b
    xor %ecx, %ecx
2:  mov %ecx, %eax
    shl $21, %eax
    or $0x83, %eax
    mov %eax, pds(,%ecx,8)
    inc %ecx
    cmp $2048, %ecx
    jb 2b


    /* PAE, OSFXSR, OSXMMEXCPT, OSXSAVE; paging in long mode. */
    mov %cr4, %eax
    or $((1 << 5) | (1 << 9) | (1 << 10) | (1 << 18)), %eax
    mov %eax, %cr4
    mov $pml4, %eax
    mov %eax, %cr3
    mov $0xC0000080, %ecx
    rdmsr
    or $(1 << 8), %eax
    wrmsr
    mov %cr0, %eax
    and $~(1 << 2), %eax        /* no EM */
    or $((1 << 31) | (1 << 1)), %eax  /* PG, MP */
    mov %eax, %cr0
.ifdef FULL_XCR0
    /* XCR0 = every component the CPU supports. */
    mov $0xd, %eax
    xor %ecx, %ecx
    cpuid
    xor %ecx, %ecx
    xsetbv
.else
    /* XCR0 = x87 | SSE. */
    xor %ecx, %ecx
    xor %edx, %edx
    mov $3, %eax
    xsetbv
.endif
    lgdt gdtr
    ljmp $0x08, $long_mode

    .code64
long_mode:
    mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %ss

    /* VTL0's boot structures in VTL1's first 14 pages, as hv_vsm_boot.c
     * builds them: GDT (page 0), TSS (1), PML4 (2), PDPT (3), PD (4), page
     * tables (5-12), and the kernel stack (13). Zeroed first. */
    mov $VTL1_BASE, %rdi
    mov $(14 * 4096 / 8), %rcx
    xor %eax, %eax
    rep stosq
    mov $VTL1_BASE, %rbx
    /* GDT: VTL0's descriptors, then the TSS's upper half, for `ltr` only:
     * VTL0's GDT limit (4 entries) leaves it out; Hyper-V loads TR. */
    movabs $0x0020180000000000, %rax
    mov %rax, 0(%rbx)
    movabs $0x0020980000000000, %rax
    mov %rax, 8(%rbx)
    movabs $0x0000900000000000, %rax
    mov %rax, 16(%rbx)
    /* TSS descriptor: base VTL1_BASE + 4096, limit 0x67, type 0x89. */
    mov $(VTL1_BASE + 4096), %rax
    mov %rax, %rdx
    and $0xffffff, %rdx
    shl $16, %rdx
    or $0x67, %rdx
    mov %rax, %rcx
    shr $24, %rcx
    and $0xff, %rcx
    shl $56, %rcx
    or %rcx, %rdx
    movabs $0x0000890000000000, %rcx
    or %rcx, %rdx
    mov %rdx, 24(%rbx)
    shr $32, %rax
    mov %rax, 32(%rbx)
    /* TSS: sp0 = the stack page's last byte, as VTL0 sets it (sic). */
    mov $(VTL1_BASE + 14 * 4096 - 1), %rax
    mov %rax, 4096 + 4(%rbx)
    /* Page tables: VTL1's first 16 MiB, identity, 4 KiB pages, present,
     * writable, accessed and dirty (0x63); nothing else. */
    mov $(VTL1_BASE + 3 * 4096 + 0x3), %rax
    mov %rax, 2 * 4096 + ((VTL1_BASE >> 39) & 0x1ff) * 8(%rbx)
    mov $(VTL1_BASE + 4 * 4096 + 0x3), %rax
    mov %rax, 3 * 4096 + ((VTL1_BASE >> 30) & 0x1ff) * 8(%rbx)
    xor %ecx, %ecx
6:  mov %rcx, %rax
    shl $12, %rax
    add $(VTL1_BASE + 5 * 4096 + 0x63), %rax
    mov %rax, 4 * 4096 + ((VTL1_BASE >> 21) & 0x1ff) * 8(%rbx,%rcx,8)
    inc %ecx
    cmp $8, %ecx
    jb 6b
    xor %ecx, %ecx
7:  mov %rcx, %rax
    shl $12, %rax
    add $(VTL1_BASE + 0x63), %rax
    mov %rax, 5 * 4096(%rbx,%rcx,8)
    inc %ecx
    cmp $4096, %ecx
    jb 7b

    /* VTL0's control registers: CR0 = PG|WP|NE|ET|MP|PE, EFER =
     * LMA|LME|NX|SCE, PAT; CR4 = PSE|PGE|PAE, set by the stub below, after
     * the GDT and TR. */
    mov $0x80010033, %eax
    mov %rax, %cr0
    mov $0xC0000080, %ecx
    rdmsr
    or $((1 << 11) | (1 << 0)), %eax
    wrmsr
    mov $0x277, %ecx
    mov $0x00070406, %eax
    mov $0x00070406, %edx
    wrmsr
    /* VTL0's GDT and TR. */
    mov $vtl1_gdtr_ltr, %eax
    lgdt (%rax)
    mov $0x18, %ax
    ltr %ax
    mov $vtl1_gdtr, %eax
    lgdt (%rax)
    mov $8f, %eax
    pushq $0x08
    push %rax
    lretq
8:  mov $0x10, %ax
    mov %ax, %ds
    mov %ax, %es
    mov %ax, %fs
    mov %ax, %gs
    xor %eax, %eax
    mov %ax, %ss

    /* The stub, at the stack page's start (VTL0's stack grows down from its
     * end): switches to VTL1's page tables, which map nothing of this
     * loader's, and enters VTL1 as VTL0 does. */
    mov $stub, %esi
    mov $(VTL1_BASE + 13 * 4096), %rdi
    mov $(stub_end - stub), %ecx
    rep movsb
    mov $(VTL1_BASE + 13 * 4096), %rax
    jmp *%rax

stub:
    mov $(VTL1_BASE + 2 * 4096), %rax
    mov %rax, %cr3
    mov $((1 << 4) | (1 << 7) | (1 << 5)), %eax  /* PSE, PGE, PAE */
    mov %rax, %cr4
    mov $(VTL1_BASE + 14 * 4096 - 1), %rsp
    pushq $2
    popfq
    mov $1, %edi
    mov $VTL1_BASE, %rsi
    mov $VTL1_SIZE, %rdx
    mov $(VTL1_BASE + 0x200000), %rax
    xor %ebx, %ebx
    xor %ecx, %ecx
    xor %ebp, %ebp
    jmp *%rax
stub_end:

    .section .data
    .align 8
vtl1_gdtr:
    .word 4 * 8 - 1
    .quad VTL1_BASE
vtl1_gdtr_ltr:
    .word 5 * 8 - 1
    .quad VTL1_BASE
