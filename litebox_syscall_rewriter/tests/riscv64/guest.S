/* Copyright (c) Microsoft Corporation.
   Licensed under the MIT license. */

.text
.global _start
_start:
    # These compressed gp sites are out of C.J reach of the gates, so each is
    # widened: the first over the instruction before it, and the second, which
    # follows a gp site, over the instruction after it. The architecture
    # change puts a mapping symbol between the first site and its neighbor.
    c.li a5, 2
    .option arch, +zba
    c.mv gp, a5
    c.mv t2, gp
    c.addi t2, 1
    li t1, 3
    bne t2, t1, failed
    j main
    # Within C.J reach of the gates, which follow this page.
.org 0xe00
main:
    .option push
    .option norelax
    la gp, __global_pointer$
    .option pop
    c.mv a3, gp
    ld t0, -8(gp)
    c.mv gp, a4
    sd t0, 0(gp)
    # Compressed stack accesses through gp.
    addi sp, sp, -16
    c.sdsp gp, 8(sp)
    c.mv gp, a3
    c.ldsp gp, 8(sp)
    addi sp, sp, 16
    c.mv t2, gp
    bne t2, a4, failed
    # Floating-point accesses and moves through gp.
    fld ft0, 0(gp)
    fsd ft0, 8(gp)
    fmv.d.x ft1, gp
    fmv.x.d gp, ft0
    c.mv t2, gp
    bne t2, t0, failed
    fmv.x.d t2, ft1
    bne t2, a4, failed
    # ft1 holds a pointer's bits: a positive subnormal.
    fclass.d gp, ft1
    c.mv t2, gp
    li t1, 1 << 5
    bne t2, t1, failed
    c.mv gp, a3
    # Atomics and CSR accesses run natively.
    addi t1, a4, 8
    amoadd.d zero, t2, (t1)
1:  lr.d t2, (t1)
    addi t2, t2, 1
    sc.d t3, t2, (t1)
    bnez t3, 1b
    frcsr t2
    bnez t2, failed
    li a7, 172      # getpid
    ecall
    li t1, -0x1234  # Neither a PID nor a Linux error.
    bne a0, t1, failed
    ld t1, -8(gp)
    bne t0, t1, failed
    ld a0, 0(tp)
    ret
failed:
    li a0, -1
    ret
.balign 8
    # Data in executable memory is not code, even when it encodes ecall.
    .dword 0x0000007300000073
__global_pointer$:

    # Non-allocated executable sections are not guest instructions.
.section .offline,"x",@progbits
    wfi
