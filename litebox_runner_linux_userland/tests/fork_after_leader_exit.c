// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "helpers.h"

static pthread_t leader;
static int *shared;

static void *fork_after_leader_exit(void *arg) {
    (void)arg;
    if (pthread_join(leader, NULL) != 0) {
        _exit(2);
    }
    pid_t child = raw_fork();
    if (child < 0) {
        _exit(3);
    }
    if (child == 0) {
        *shared = 7;
        _exit(7);
    }
    int code = reap(child, 1);
    _exit(code == 7 && *shared == 7 ? 0 : 4);
}

int main(void) {
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) {
        return 1;
    }
    leader = pthread_self();
    pthread_t worker;
    if (pthread_create(&worker, NULL, fork_after_leader_exit, NULL) != 0) {
        return 1;
    }
    pthread_exit(NULL);
}
