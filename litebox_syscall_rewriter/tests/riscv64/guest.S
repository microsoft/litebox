/* Copyright (c) Microsoft Corporation.
   Licensed under the MIT license. */

.text
.global _start
_start:
    # Like a static executable's start, set gp, which LiteBox reserves: the
    # rewriter replaces these writes with NOPs.
    .option push
    .option norelax
    lla gp, __global_pointer$
    .option pop
    lla t0, data
    ld t1, 0(t0)
    sd t1, 0(a4)
    # Floating-point accesses run natively, and the move into gp becomes a
    # NOP.
    fld ft0, 0(t0)
    fsd ft0, 8(a4)
    fmv.x.d gp, ft0
    # The architecture change adds a mapping symbol.
    .option arch, +zba
    # Atomics and CSR accesses run natively, and a NOP may sit in a
    # constrained LR/SC loop.
    addi t1, a4, 8
    li t2, 0x20
    amoadd.d zero, t2, (t1)
1:  lr.d t2, (t1)
    addi t2, t2, 1
    c.mv gp, a5
    sc.d t3, t2, (t1)
    bnez t3, 1b
    frcsr t2
    bnez t2, failed
    li a7, 172      # getpid
    ecall
    li t1, -0x1234  # Neither a PID nor a Linux error.
    bne a0, t1, failed
    ld a0, 0(tp)
    ret
failed:
    li a0, -1
    ret
.balign 8
    # Data in executable memory is not code, even when it encodes ecall.
data:
    .dword 0x0000007300000073

    # Non-allocated executable sections are not guest instructions.
.section .offline,"x",@progbits
    wfi
