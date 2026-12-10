/* Copyright (c) Microsoft Corporation.
   Licensed under the MIT license. */

/* A shared object, linked and stripped as distro libraries are, so the
   rewriter finds its code from unwind information and control flow. */
.text

/* Described by an FDE. */
.global with_cfi
.type with_cfi, %function
with_cfi:
    .cfi_startproc
    li a7, 172
    ecall
    ret
    .cfi_endproc
.size with_cfi, . - with_cfi

/* Hand-written vector code without unwind information, reached from its
   .dynsym entry. */
.global vectors
.type vectors, %function
vectors:
    vsetvli t0, a0, e8, m1, ta, ma
    vle8.v v1, (a1)
    vadd.vx v1, v1, a2
    vse8.v v1, (a1)
    li a7, 64
    ecall
    ret
.size vectors, . - vectors

/* Constants in .text right after a return, referenced only through the
   GOT, whose words decode as an ecall and gp accesses. */
.balign 4
table:
    .word 0x00000073 /* ecall */
    .word 0x00000197 /* auipc gp, 0 */
    .word 0x00018513 /* addi a0, gp, 0 */
    .half 0x81be     /* c.mv gp, a5 */
    .half 0x0001

/* Without unwind information, reached only through a function pointer: not
   yet supported, so left untouched. */
.type hidden, %function
hidden:
    li a7, 93
    ecall
    ret
.size hidden, . - hidden

.global table_address
.type table_address, %function
table_address:
    .cfi_startproc
    .option push
    .option pic
    la a0, table
    .option pop
    ret
    .cfi_endproc
.size table_address, . - table_address

.data
.global pointer
pointer:
    .dword hidden
