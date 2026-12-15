// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Threads of one process create children at the same time, as Go's `os/exec` does from parallel
// goroutines: each `posix_spawn` runs a vfork child in its thread while the others' are pending,
// and every spawn succeeds rather than failing with `EAGAIN`.

#include <errno.h>
#include <pthread.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define THREADS 8
#define SPAWNS_PER_THREAD 16
#define CHILD_EXIT_CODE 42

static char *self_path;
static pthread_barrier_t start_together;

static void *spawn_children(void *argument) {
    (void)argument;
    pthread_barrier_wait(&start_together);
    for (int i = 0; i < SPAWNS_PER_THREAD; i++) {
        char *argv[] = {self_path, "child", NULL};
        char *envp[] = {NULL};
        pid_t child;
        int error = posix_spawn(&child, self_path, NULL, NULL, argv, envp);
        if (error != 0) {
            fprintf(stderr, "posix_spawn failed: %s\n", strerror(error));
            return (void *)1;
        }
        int status;
        if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
            WEXITSTATUS(status) != CHILD_EXIT_CODE) {
            fprintf(stderr, "child %d ended with status %#x\n", child, status);
            return (void *)1;
        }
    }
    return NULL;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "child") == 0) {
        return CHILD_EXIT_CODE;
    }
    self_path = argv[0];
    pthread_barrier_init(&start_together, NULL, THREADS);
    pthread_t threads[THREADS];
    for (int i = 0; i < THREADS; i++) {
        if (pthread_create(&threads[i], NULL, spawn_children, NULL) != 0) {
            perror("pthread_create");
            return 1;
        }
    }
    int failed = 0;
    for (int i = 0; i < THREADS; i++) {
        void *result;
        pthread_join(threads[i], &result);
        failed |= result != NULL;
    }
    if (failed) {
        return 1;
    }
    printf("%d concurrent spawns ok\n", THREADS * SPAWNS_PER_THREAD);
    return 0;
}
