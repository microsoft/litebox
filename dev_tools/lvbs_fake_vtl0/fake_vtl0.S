/* Copyright (c) Microsoft Corporation.
   Licensed under the MIT license. */

/* A stand-in for VTL0's loader, to run litebox_runner_lvbs's QEMU test build
 * (feature `qemu-test`) under QEMU/KVM (multiboot; see run_lvbs_on_qemu.sh):
 * loads the runner (the first multiboot module) where VTL0 would, at
 * VTL1_BASE, and enters `_start` as VTL0 does, in long mode, identity-mapped
 * (VTL1's first 16 MiB with 4 KiB pages, unless BIG_PAGES), with rdi =
 * possible CPUs, rsi = VTL1's start, rdx = its size, and XCR0 = x87 | SSE,
 * as VTL0's Linux would have it at least (or, with FULL_XCR0, every
 * component the CPU supports). It leaves the runner's test a handoff at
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

    /* Identity map of the low 4 GiB, 2 MiB pages. */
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

.ifndef BIG_PAGES
    /* VTL1's first 16 MiB with 4 KiB pages, as VTL0 maps them. */
    xor %ecx, %ecx
3:  mov %ecx, %eax
    shl $12, %eax
    add $VTL1_BASE, %eax
    or $3, %eax
    mov %eax, pts(,%ecx,8)
    inc %ecx
    cmp $4096, %ecx
    jb 3b
    xor %ecx, %ecx
4:  mov %ecx, %eax
    shl $12, %eax
    add $pts, %eax
    or $3, %eax
    mov $(VTL1_BASE >> 21), %edx
    add %ecx, %edx
    mov %eax, pds(,%edx,8)
    inc %ecx
    cmp $8, %ecx
    jb 4b
.endif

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
    /* VTL0's boot stack: VTL1's page 13. */
    mov $(VTL1_BASE + 14 * 4096), %rsp
    mov $1, %edi
    mov $VTL1_BASE, %rsi
    mov $VTL1_SIZE, %rdx
    mov $(VTL1_BASE + 0x200000), %rax
    jmp *%rax
