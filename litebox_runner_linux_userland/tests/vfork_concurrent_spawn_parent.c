// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Threads of one process create children at the same time, as Go's `os/exec` does from parallel
// goroutines. One thread holds a `CLONE_VM | CLONE_VFORK` child before it execs while another
// thread's `posix_spawn` succeeds rather than failing with `EAGAIN`; then several threads spawn
// children concurrently.

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define THREADS 8
#define SPAWNS_PER_THREAD 16
#define CHILD_EXIT_CODE 42
#define HELD_TIMEOUT_SECONDS 10

static char *self_path;
static pthread_barrier_t start_together;
static char held_stack[64 * 1024] __attribute__((aligned(16)));
static atomic_int held_ready;
static atomic_int held_failed;
static atomic_int release_held;

// Reaps `child` and returns whether it exited with `CHILD_EXIT_CODE`.
static int reaped_ok(pid_t child) {
    int status;
    pid_t waited = waitpid(child, &status, 0);
    if (waited != child) {
        fprintf(stderr, "waitpid(%d) returned %d: %s\n", child, waited, strerror(errno));
        return 0;
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != CHILD_EXIT_CODE) {
        fprintf(stderr, "child %d ended with status %#x\n", child, status);
        return 0;
    }
    return 1;
}

static int spawn_and_reap(void) {
    char *argv[] = {self_path, "child", NULL};
    char *envp[] = {NULL};
    pid_t child;
    int error = posix_spawn(&child, self_path, NULL, NULL, argv, envp);
    if (error != 0) {
        fprintf(stderr, "posix_spawn failed: %s\n", strerror(error));
        return 0;
    }
    return reaped_ok(child);
}

// Runs on `held_stack` while its creator is suspended in `clone`, so it only spins on memory until
// released, without syscalls.
static int held_child(void *argument) {
    (void)argument;
    atomic_store(&held_ready, 1);
    while (!atomic_load(&release_held)) {
    }
    char *argv[] = {self_path, "child", NULL};
    char *envp[] = {NULL};
    execve(self_path, argv, envp);
    _exit(111);
}

static void *hold_child(void *argument) {
    (void)argument;
    pid_t child =
        clone(held_child, held_stack + sizeof(held_stack), CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
    if (child < 0) {
        perror("clone");
        atomic_store(&held_failed, 1);
        return (void *)1;
    }
    return reaped_ok(child) ? NULL : (void *)1;
}

// Spawns a child while another thread's vfork child is pending.
static int spawn_while_child_held(void) {
    pthread_t holder;
    int error = pthread_create(&holder, NULL, hold_child, NULL);
    if (error != 0) {
        fprintf(stderr, "pthread_create failed: %s\n", strerror(error));
        return 0;
    }
    struct timespec deadline;
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += HELD_TIMEOUT_SECONDS;
    int ok = 1;
    for (;;) {
        if (atomic_load(&held_ready)) {
            ok = spawn_and_reap();
            break;
        }
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (atomic_load(&held_failed) || now.tv_sec > deadline.tv_sec ||
            (now.tv_sec == deadline.tv_sec && now.tv_nsec >= deadline.tv_nsec)) {
            fprintf(stderr, "held vfork child did not start\n");
            ok = 0;
            break;
        }
        sched_yield();
    }
    atomic_store(&release_held, 1);
    void *result;
    error = pthread_join(holder, &result);
    if (error != 0) {
        fprintf(stderr, "pthread_join failed: %s\n", strerror(error));
        return 0;
    }
    return ok && result == NULL;
}

static void *spawn_children(void *argument) {
    (void)argument;
    pthread_barrier_wait(&start_together);
    for (int i = 0; i < SPAWNS_PER_THREAD; i++) {
        if (!spawn_and_reap()) {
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
    if (!spawn_while_child_held()) {
        return 1;
    }
    printf("spawn while a vfork child is pending ok\n");

    int error = pthread_barrier_init(&start_together, NULL, THREADS);
    if (error != 0) {
        fprintf(stderr, "pthread_barrier_init failed: %s\n", strerror(error));
        return 1;
    }
    pthread_t threads[THREADS];
    for (int i = 0; i < THREADS; i++) {
        error = pthread_create(&threads[i], NULL, spawn_children, NULL);
        if (error != 0) {
            fprintf(stderr, "pthread_create failed: %s\n", strerror(error));
            return 1;
        }
    }
    int failed = 0;
    for (int i = 0; i < THREADS; i++) {
        void *result;
        error = pthread_join(threads[i], &result);
        if (error != 0) {
            fprintf(stderr, "pthread_join failed: %s\n", strerror(error));
            failed = 1;
            continue;
        }
        failed |= result != NULL;
    }
    if (failed) {
        return 1;
    }
    printf("%d concurrent spawns ok\n", THREADS * SPAWNS_PER_THREAD);
    return 0;
}
