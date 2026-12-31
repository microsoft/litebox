// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

// Checks `membarrier`'s private expedited barrier and its registration, which threads share, fork
// copies and execve clears. Usage: membarrier [exec-child]; an exec-child exits 0 if it is not
// registered.

#define _GNU_SOURCE
#include <errno.h>
#include <linux/membarrier.h>
#include <pthread.h>
#include <spawn.h>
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

static pthread_barrier_t sibling_started, registered;

// Runs from before the main thread registers until after.
static void *run_sibling(void *arg) {
    (void)arg;
    CHECK_ERRNO(membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0), EPERM);
    pthread_barrier_wait(&sibling_started);
    pthread_barrier_wait(&registered);
    CHECK(membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0) == 0);
    return NULL;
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

    pthread_t sibling;
    pthread_barrier_init(&sibling_started, NULL, 2);
    pthread_barrier_init(&registered, NULL, 2);
    int error = pthread_create(&sibling, NULL, run_sibling, NULL);
    if (error != 0) {
        printf("pthread_create failed: %s\n", strerror(error));
        return 1;
    }
    pthread_barrier_wait(&sibling_started);
    CHECK_ERRNO(membarrier(MEMBARRIER_CMD_PRIVATE_EXPEDITED, 0), EPERM);
    CHECK(membarrier(MEMBARRIER_CMD_REGISTER_PRIVATE_EXPEDITED, 0) == 0);
    pthread_barrier_wait(&registered);
    CHECK(pthread_join(sibling, NULL) == 0);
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

    return failures != 0;
}
