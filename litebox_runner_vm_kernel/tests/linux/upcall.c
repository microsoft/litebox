// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Signals due while the runner takes a reflected syscall's upcall are not
// lost: the kernel then only sets the thread's pending-interrupt byte (see
// litebox_common_vm_abi, Upcalls). A process signals its child as that makes
// reflected syscalls, over and over, and waits for it to handle each. Unlike a timer's (see alarm.c), the shim does not look for these at
// each guest entry. Needs at least two CPUs, or the signals find the child
// preempted. By the first argument:
// - none: after a run of them, the child spins without syscalls, so that
//   nothing else brings the signal;
// - "thread": as above, in the child's second thread;
// - "suspend": the reflected syscall is a sigsuspend, made at varied points
//   around the signal's arrival: its wait must end, though the kernel already
//   left the interrupt to the runner.

#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include <x86intrin.h>

#define ROUNDS 500
// In TSC ticks: up to some 100 us, and hundreds of milliseconds.
#define DELAY_STEP 3000
#define TIMEOUT (1ULL << 30)

// The child's round, which it starts once it handled the last one's signal;
// the parent signals it once in each.
static atomic_int *round_started;
static volatile sig_atomic_t fired;
static atomic_int done;

static void on_signal(int signal) {
    (void)signal;
    fired++;
}

static void set_mask(int how) {
    sigset_t usr1;
    sigemptyset(&usr1);
    sigaddset(&usr1, SIGUSR1);
    pthread_sigmask(how, &usr1, NULL);
}

// Not libc's, which may be rewritten to call the shim.
static void reflected(long number, const void *a, size_t b) {
    __asm__ volatile("syscall" : "+a"(number) : "D"(a), "S"(b) : "rcx", "r11", "memory");
}

static void spin_rounds(void) {
    set_mask(SIG_UNBLOCK);
    for (int round = 1; round <= ROUNDS; round++) {
        atomic_store(round_started, round);
        for (int i = 0; i < 64; i++) {
            reflected(SYS_getpid, NULL, 0);
        }
        while (fired < round) {
        }
    }
}

static void suspend_rounds(void) {
    const unsigned long no_signals = 0;
    for (int round = 1; round <= ROUNDS; round++) {
        atomic_store(round_started, round);
        unsigned long long end = __rdtsc() + round % 100 * DELAY_STEP;
        while (__rdtsc() < end) {
        }
        while (fired < round) {
            reflected(SYS_rt_sigsuspend, &no_signals, sizeof(no_signals));
        }
    }
}

static void *spin_thread(void *arg) {
    (void)arg;
    spin_rounds();
    atomic_store(&done, 1);
    return NULL;
}

static void child(const char *mode) {
    if (strcmp(mode, "thread") == 0) {
        pthread_t thread;
        if (pthread_create(&thread, NULL, spin_thread, NULL) != 0) {
            _exit(1);
        }
        // Not joined: a waiting thread would take the signals' notifications,
        // and hide that the other lost its interrupts.
        while (!atomic_load(&done)) {
        }
    } else if (strcmp(mode, "suspend") == 0) {
        suspend_rounds();
    } else {
        spin_rounds();
    }
    atomic_store(round_started, ROUNDS + 1);
    _exit(0);
}

// Whether the child started `round` in time.
static int wait_for_round(int round) {
    unsigned long long end = __rdtsc() + TIMEOUT;
    while (atomic_load(round_started) < round) {
        if (__rdtsc() >= end) {
            return 0;
        }
    }
    return 1;
}

int main(int argc, char **argv) {
    round_started = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (round_started == MAP_FAILED || signal(SIGUSR1, on_signal) == SIG_ERR) {
        return 1;
    }
    // For the child, until it takes them.
    set_mask(SIG_BLOCK);
    pid_t pid = fork();
    if (pid == 0) {
        child(argc > 1 ? argv[1] : "");
    }
    if (pid < 0) {
        return 1;
    }
    int failed = !wait_for_round(1);
    for (int round = 1; round <= ROUNDS && !failed; round++) {
        failed = kill(pid, SIGUSR1) != 0 || !wait_for_round(round + 1);
        if (failed) {
            printf("round %d: missed\n", round);
        }
    }
    if (failed) {
        kill(pid, SIGKILL);
    }
    int status;
    if (waitpid(pid, &status, 0) != pid || status != 0) {
        return 1;
    }
    puts("upcall: ok");
    return 0;
}
