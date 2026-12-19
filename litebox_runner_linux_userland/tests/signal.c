// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: standalone

#define _POSIX_C_SOURCE 200809L
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <ucontext.h>
#include <stdint.h>
#include <sys/mman.h>

static void *volatile recover_ip;
static void *volatile expected_address;
static volatile sig_atomic_t fault_code;

#if defined(__x86_64__)
static volatile sig_atomic_t breakpoint_signal;

static void trap_handler(int sig) {
    breakpoint_signal = sig;
}
#endif

static void segv_handler(int sig, siginfo_t *info, void *ucontext) {
    ucontext_t *ctx = (ucontext_t *)ucontext;
    printf("Caught signal %d (%s)\n", sig, strsignal(sig));
    if (info) {
        printf("  Fault address: %p\n", info->si_addr);
        if (info->si_addr == expected_address) {
            fault_code = info->si_code;
#if defined(__x86_64__)
            ctx->uc_mcontext.gregs[REG_RIP] = (greg_t)recover_ip;
#elif defined(__i386__)
            ctx->uc_mcontext.gregs[REG_EIP] = (greg_t)recover_ip;
#elif defined(__aarch64__)
            ctx->uc_mcontext.pc = (uintptr_t)recover_ip;
#elif defined(__riscv)
            ctx->uc_mcontext.__gregs[REG_PC] = (unsigned long)recover_ip;
#else
            /* Unsupported arch: fail fast */
            _exit(3);
#endif
            return; // Resume execution at recover_ip
        }
    }
    // Not our deliberate fault; exit
    _exit(1); // Exit immediately (async-signal-safe)
}

static int check_fault(void *address, int expected_code) {
    expected_address = address;
    fault_code = 0;
    recover_ip = &&after_fault;
    (void)*(volatile char *)expected_address;

after_fault:
    if (fault_code != expected_code) {
        fprintf(stderr, "fault at %p: expected code %d, got %d\n", address, expected_code,
                fault_code);
        return -1;
    }
    return 0;
}

int main(void) {
    struct sigaction sa;

    sigemptyset(&sa.sa_mask);
#if defined(__x86_64__)
    sa.sa_handler = trap_handler;
    sa.sa_flags = 0;
    if (sigaction(SIGTRAP, &sa, NULL) == -1) {
        perror("sigaction SIGTRAP");
        return EXIT_FAILURE;
    }
    __asm__ volatile("int3");
    if (breakpoint_signal != SIGTRAP) {
        fprintf(stderr, "int3 did not deliver SIGTRAP\n");
        return EXIT_FAILURE;
    }
#endif
    sa.sa_sigaction = segv_handler;
    sa.sa_flags = SA_SIGINFO;

    if (sigaction(SIGSEGV, &sa, NULL) == -1) {
        perror("sigaction");
        exit(EXIT_FAILURE);
    }

    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    char *page = mmap(NULL, page_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        perror("mmap");
        return EXIT_FAILURE;
    }
    if (check_fault(page + 8, SEGV_ACCERR) != 0) {
        return EXIT_FAILURE;
    }
    if (munmap(page, page_size) == -1) {
        perror("munmap");
        return EXIT_FAILURE;
    }
    if (check_fault((void *)8, SEGV_MAPERR) != 0) {
        return EXIT_FAILURE;
    }
    printf("Resumed after skipping faulting instruction.\n");
    printf("Test succeeded; continuing normal execution.\n");
    return 0;
}