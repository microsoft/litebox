// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Booted as litebox.init with short broker slices. In each round, a process
// starts several children at once from its threads, one of them with a CPU
// time limit of zero, so that its start fails while its siblings' starts
// complete. A vfork child whose exec fails to start ends its parent with
// status 127. A debug kernel checks that a failed start is reported only after
// its cleanup.

#include <pthread.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

#define CHILDREN 8
#define ROUNDS 12

static pthread_barrier_t start;

static void *spawn(void *limited) {
    pthread_barrier_wait(&start);
    pid_t pid = vfork();
    if (pid == 0) {
        if (limited && setrlimit(RLIMIT_CPU, &(struct rlimit){0, 0}) != 0) {
            _exit(2);
        }
        execl("/failed_start", "/failed_start", "child", (char *)NULL);
        _exit(1);
    }
    if (pid > 0) {
        waitpid(pid, NULL, 0);
    }
    return NULL;
}

// Ends with 127 once the limited child's start fails.
static void run_round(void) {
    pthread_t threads[CHILDREN];
    if (pthread_barrier_init(&start, NULL, CHILDREN) != 0) {
        _exit(1);
    }
    for (int i = 0; i < CHILDREN; i++) {
        if (pthread_create(&threads[i], NULL, spawn, i == 0 ? &start : NULL) != 0) {
            _exit(1);
        }
    }
    for (int i = 0; i < CHILDREN; i++) {
        pthread_join(threads[i], NULL);
    }
    _exit(0);
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc != 1) {
        return 0;
    }
    for (int round = 0; round < ROUNDS; round++) {
        pid_t pid = fork();
        if (pid == 0) {
            run_round();
        }
        int status = 0;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
            WEXITSTATUS(status) != 127) {
            fprintf(stderr, "round %d: status %#x\n", round, status);
            return 1;
        }
    }
    printf("rounds: %d\n", ROUNDS);
    return 0;
}
