// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// A freestanding RV64IM Linux program: it writes a greeting to standard
// output and exits with status 6, computed with the M extension.

static long syscall3(long number, long a, long b, long c) {
    register long a0 asm("a0") = a;
    register long a1 asm("a1") = b;
    register long a2 asm("a2") = c;
    register long a7 asm("a7") = number;
    asm volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
    return a0;
}

#define SYS_WRITE 64
#define SYS_EXIT 93

static const char message[] = "hello from rv64im\n";
long counter = 7;

void _start(void) {
    long status = counter * 6 / 7;
    syscall3(SYS_WRITE, 1, (long)message, sizeof message - 1);
    syscall3(SYS_EXIT, status, 0, 0);
    for (;;) {
    }
}
