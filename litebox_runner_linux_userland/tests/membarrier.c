// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

// Checks `membarrier`'s private expedited barrier: its registration, which fork copies and execve
// clears, and that it orders another thread that uses only compiler barriers. Usage:
// membarrier [exec-child]; an exec-child exits 0 if it is not registered.

#define _GNU_SOURCE
#include <errno.h>
#include <linux/membarrier.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            printf("failed line=%d errno=%d\n", __LINE__, errno);                                  \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)
#define CHECK_ERRNO(call, expected) CHECK((errno = 0, (call) == -1 && errno == (expected)))

static long membarrier(int command, unsigned int flags) {
    return syscall(SYS_membarrier, command, flags, 0);
}

static int exited_zero(pid_t pid) {
    int status;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

#define ROUNDS 20000

static atomic_int fast_flag, slow_flag;
static atomic_int fast_saw, slow_saw;
static atomic_int round_started, round_finished;

// Stores its flag and loads the other's without a CPU barrier between them.
static void *run_fast_side(void *arg) {
    (void)arg;
    for (int round = 1; round <= ROUNDS; round++) {
        while (atomic_load(&round_started) != round) {
        }
        atomic_store_explicit(&fast_flag, 1, memory_order_relaxed);
        atomic_signal_fence(memory_order_seq_cst);
        int saw = atomic_load_explicit(&slow_flag, memory_order_relaxed);
        atomic_store_explicit(&fast_saw, saw, memory_order_relaxed);
        atomic_store(&round_finished, round);
    }
    return NULL;
}

// At least one side must see the other's flag, which only the barrier ensures.
static void test_ordering(void) {
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, run_fast_side, NULL) == 0);
    int missed = 0;
    for (int round = 1; round <= ROUNDS; round++) {
        atomic_store(&fast_flag, 0);
        atomic_store(&slow_flag, 0);
        atomic_store(&round_started, round);
        atomic_store_explicit(&slow_flag, 1, memory_order_relaxed);
        if (membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0) != 0) {
            missed++;
        }
        slow_saw = atomic_load_explicit(&fast_flag, memory_order_relaxed);
        while (atomic_load(&round_finished) != round) {
        }
        missed += !atomic_load(&fast_saw) && !slow_saw;
    }
    CHECK(missed == 0);
    CHECK(pthread_join(thread, NULL) == 0);
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "exec-child") == 0) {
        CHECK_ERRNO(membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0), EPERM);
        return failures != 0;
    }

    long commands = membarrier(MEMBARRIER_CMD_QUERY, 0);
    long needed =
        MEMBARRIER_CMD_PRIVATE_EXPEDITED | MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED;
    CHECK(commands >= 0 && (commands & needed) == needed);
    CHECK_ERRNO(membarrier(MEMBARRIER_CMD_QUERY, 1u << 5), EINVAL);
    CHECK_ERRNO(membarrier(1 << 20, 0), EINVAL);
    CHECK_ERRNO(membarrier(needed, 0), EINVAL);

    CHECK_ERRNO(membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0), EPERM);
    CHECK(membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0) == 0);
    CHECK(membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0) == 0);
    CHECK(membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0) == 0);
    CHECK_ERRNO(membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 1u << 5), EINVAL);

    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        _exit(membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0) == 0 ? 0 : 1);
    }
    CHECK(exited_zero(child));

    char *args[] = {argv[0], "exec-child", NULL};
    CHECK(posix_spawn(&child, argv[0], NULL, NULL, args, environ) == 0 && exited_zero(child));
    child = fork();
    if (child == 0) {
        execv(argv[0], args);
        _exit(127);
    }
    CHECK(exited_zero(child));

    test_ordering();
    return failures != 0;
}
