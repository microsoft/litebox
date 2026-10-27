// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// For the kernel's scheduler, with several programs at once. The first
// argument picks a mode:
// - "spin MS MIN_GAP_MS MAX_GAP_MS [DELAY_MS]": busy-waits for MS milliseconds, with no
//   syscalls (it reads the TSC, calibrated against the clock first), computing
//   in floating point all along. Fails unless the longest gap between
//   consecutive TSC reads, while other programs ran, is in
//   [MIN_GAP_MS, MAX_GAP_MS], and unless the computation and the rounding
//   mode survived the switches. With DELAY_MS, sleeps that long first.
// - "sleep MS COUNT [MAX_LATE_MS]": sleeps COUNT times for MS milliseconds;
//   fails if one is too short, or, with MAX_LATE_MS, later than that (e.g.,
//   if a program that kept the CPU was not preempted for it).
// - "calls COUNT MAX_MS [SPINNERS]": makes COUNT broker calls (one-byte reads
//   of a file); fails if they took longer than MAX_MS, e.g., if each one gave
//   up the CPU to other programs. With SPINNERS, that many threads of its own
//   busy-wait meanwhile: the calls must still be served, wherever the
//   program runs.
// - "input MAX_MS": prints `ready`, for the host test client to send its
//   standard input (see sched.input.txt), then waits for it with no timeout;
//   fails if it took longer than MAX_MS, e.g., while other programs ran.
// See preempt.json, which asserts preemption (MIN_GAP_MS): it runs 8
// CPU-bound programs, at least twice as many as there are CPUs (at most 4,
// which dev_tools/run_linux_on_vm_userland.sh checks), so that each still
// waits for others; in sched.json, one may have a CPU to itself.

#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <x86intrin.h>
#include <xmmintrin.h>

static long long now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
}

static double ticks_per_us;

// Calibrates `tsc_us` against the monotonic clock.
static void calibrate(void) {
    unsigned long long ticks = __rdtsc();
    long long start = now_us();
    struct timespec five_ms = {0, 5 * 1000 * 1000};
    nanosleep(&five_ms, NULL);
    ticks_per_us = (double)(__rdtsc() - ticks) / (double)(now_us() - start);
}

// Microseconds from the TSC, with no syscall: at one, the kernel could notice
// an expired time slice without preempting the computation.
static long long tsc_us(void) {
    return (long long)(__rdtsc() / ticks_per_us);
}

// One step of a computation that any lost x87/SSE state would change.
static double step(double x) {
    return x * 1.000000119 + 0.5;
}

static int spin_mode(long long ms, long long min_gap_ms, long long max_gap_ms) {
    calibrate();
    // Rounds up: not the default, so a switch that dropped MXCSR would show.
    unsigned int mxcsr = _mm_getcsr();
    _mm_setcsr((mxcsr & ~_MM_ROUND_MASK) | _MM_ROUND_UP);
    long long start = tsc_us();
    long long last = start;
    long long max_gap = 0;
    long long steps = 0;
    double x = 1.0;
    while (last - start < ms * 1000) {
        x = step(x);
        steps++;
        long long now = tsc_us();
        if (now - last > max_gap) {
            max_gap = now - last;
        }
        last = now;
    }
    int rounding = (_mm_getcsr() & _MM_ROUND_MASK) == _MM_ROUND_UP;
    double expected = 1.0;
    for (long long i = 0; i < steps; i++) {
        expected = step(expected);
    }
    _mm_setcsr(mxcsr);
    int gap = max_gap >= min_gap_ms * 1000 && max_gap <= max_gap_ms * 1000;
    if (!gap || !rounding || x != expected) {
        fprintf(stderr, "spin: max gap %lld us, rounding %d, computation %d\n", max_gap,
                rounding, x == expected);
        return 1;
    }
    return 0;
}

// At most this many SPINNERS for "calls".
#define MAX_SPINNERS 8

static atomic_int calls_done;

static void *busy_wait(void *arg) {
    (void)arg;
    while (!atomic_load(&calls_done)) {
    }
    return NULL;
}

static int calls_mode(int count, long long max_ms, int spinners) {
    pthread_t threads[MAX_SPINNERS];
    if (spinners < 0 || spinners > MAX_SPINNERS) {
        return 2;
    }
    int fd = open("/sched", O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "calls: open failed\n");
        return 1;
    }
    for (int i = 0; i < spinners; i++) {
        if (pthread_create(&threads[i], NULL, busy_wait, NULL) != 0) {
            fprintf(stderr, "calls: pthread_create failed\n");
            return 1;
        }
    }
    char byte;
    long long start = now_us();
    for (int i = 0; i < count; i++) {
        if (pread(fd, &byte, 1, i) != 1) {
            fprintf(stderr, "calls: read %d failed\n", i);
            return 1;
        }
    }
    long long took = now_us() - start;
    atomic_store(&calls_done, 1);
    for (int i = 0; i < spinners; i++) {
        pthread_join(threads[i], NULL);
    }
    close(fd);
    if (took > max_ms * 1000) {
        fprintf(stderr, "calls: %d took %lld us\n", count, took);
        return 1;
    }
    return 0;
}

static int input_mode(long long max_ms) {
    if (write(1, "ready\n", 6) != 6) {
        return 1;
    }
    long long start = now_us();
    struct pollfd pfd = {.fd = 0, .events = POLLIN};
    if (poll(&pfd, 1, -1) != 1 || !(pfd.revents & POLLIN)) {
        fprintf(stderr, "input: poll failed\n");
        return 1;
    }
    long long waited = now_us() - start;
    if (waited > max_ms * 1000) {
        fprintf(stderr, "input: waited %lld us\n", waited);
        return 1;
    }
    return 0;
}

static int sleep_ms(long long ms) {
    struct timespec duration = {ms / 1000, (ms % 1000) * 1000000};
    return nanosleep(&duration, NULL);
}

static int sleep_mode(long long ms, int count, long long max_late_ms) {
    for (int i = 0; i < count; i++) {
        long long start = now_us();
        if (sleep_ms(ms) != 0) {
            fprintf(stderr, "sleep: %d failed\n", i);
            return 1;
        }
        long long took = now_us() - start;
        if (took < ms * 1000) {
            fprintf(stderr, "sleep: %d too short\n", i);
            return 1;
        }
        if (max_late_ms >= 0 && took > (ms + max_late_ms) * 1000) {
            fprintf(stderr, "sleep: %d took %lld us\n", i, took);
            return 1;
        }
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if ((argc == 5 || argc == 6) && strcmp(argv[1], "spin") == 0) {
        if (argc == 6) {
            sleep_ms(atoll(argv[5]));
        }
        return spin_mode(atoll(argv[2]), atoll(argv[3]), atoll(argv[4]));
    }
    if ((argc == 4 || argc == 5) && strcmp(argv[1], "sleep") == 0) {
        return sleep_mode(atoll(argv[2]), atoi(argv[3]), argc == 5 ? atoll(argv[4]) : -1);
    }
    if ((argc == 4 || argc == 5) && strcmp(argv[1], "calls") == 0) {
        return calls_mode(atoi(argv[2]), atoll(argv[3]), argc == 5 ? atoi(argv[4]) : 0);
    }
    if (argc == 3 && strcmp(argv[1], "input") == 0) {
        return input_mode(atoll(argv[2]));
    }
    fprintf(stderr, "usage: sched spin MS MIN_GAP_MS MAX_GAP_MS [DELAY_MS] | sleep MS COUNT | calls COUNT MAX_MS [SPINNERS] | input MAX_MS\n");
    return 2;
}
