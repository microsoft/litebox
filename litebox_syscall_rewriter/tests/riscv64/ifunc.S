/* Copyright (c) Microsoft Corporation.
   Licensed under the MIT license. */

/* A static link calls an ifunc through a PLT entry that the linker adds
   without a mapping symbol, as static glibc's string functions are. */
.text
.global _start
_start:
    call selected
    li a7, 93
    ecall

.type select, %function
select:
    lla a0, implementation
    ret

implementation:
    ret

.type selected, %gnu_indirect_function
.set selected, select
