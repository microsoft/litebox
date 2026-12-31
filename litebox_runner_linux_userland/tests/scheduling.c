// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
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

// No process or thread has this ID, which is past Linux's largest `pid_max`.
#define NO_SUCH_TID 0x7fffffff

static char vfork_stack[64 * 1024] __attribute__((aligned(16)));

// Sets the mask of `tid` to `cpu` alone.
static int pin(int tid, int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    return sched_setaffinity(tid, sizeof(set), &set);
}

// Returns the only CPU in the mask of `tid`, or -1 if it has several.
static int pinned(int tid) {
    cpu_set_t set;
    if (sched_getaffinity(tid, sizeof(set), &set) != 0 || CPU_COUNT(&set) != 1) {
        return -1;
    }
    for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
        if (CPU_ISSET(cpu, &set)) {
            return cpu;
        }
    }
    return -1;
}

static int exited_zero(pid_t pid) {
    int status;
    return pid > 0 && waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
           WEXITSTATUS(status) == 0;
}

struct thread {
    int first, second;
    int tid;
    pthread_barrier_t barrier;
};

static void *run_thread(void *arg) {
    struct thread *thread = arg;
    thread->tid = gettid();
    CHECK(pinned(0) == thread->first);
    pthread_barrier_wait(&thread->barrier);
    // The main thread changes this thread's mask by its ID.
    pthread_barrier_wait(&thread->barrier);
    CHECK(pinned(0) == thread->second);
    return NULL;
}

static struct {
    pthread_t id;
    int first, second;
} leader;

static void *after_leader_exit(void *arg) {
    char *self_path = arg;
    if (pthread_join(leader.id, NULL) != 0) {
        _exit(1);
    }
    // The leader's ID still names its own mask, not the surviving worker's.
    pid_t pid = getpid();
    if (pinned(pid) != leader.first || pin(pid, leader.second) != 0 ||
        pinned(pid) != leader.second || pinned(0) != leader.first) {
        _exit(2);
    }
    // On exec the worker takes the leader's ID but keeps its own mask.
    char cpu[16];
    snprintf(cpu, sizeof(cpu), "%d", leader.first);
    char *args[] = {self_path, "exec-child", cpu, NULL};
    execv(self_path, args);
    _exit(127);
}

struct vfork_child {
    int first, second;
    char **args;
};

// The new image must inherit the child's changed mask, not the parent's.
static int run_vfork_child(void *arg) {
    struct vfork_child *child = arg;
    if (pinned(0) != child->first || pin(0, child->second) != 0 || pinned(0) != child->second) {
        _exit(1);
    }
    execv(child->args[0], child->args);
    _exit(127);
}

static void test_affinity(char *self_path) {
    cpu_set_t all;
    if (sched_getaffinity(0, sizeof(all), &all) != 0) {
        perror("sched_getaffinity");
        failures++;
        return;
    }
    int cpus[2];
    int found = 0;
    for (int cpu = 0; cpu < CPU_SETSIZE && found < 2; cpu++) {
        if (CPU_ISSET(cpu, &all)) {
            cpus[found++] = cpu;
        }
    }
    CHECK(found > 0);
    if (found == 0) {
        return;
    }
    int first = cpus[0];

    // The raw call returns the mask's size, a whole number of words.
    unsigned long words[CPU_SETSIZE / (8 * sizeof(unsigned long))] = {0};
    long size = syscall(SYS_sched_getaffinity, 0, sizeof(words), words);
    CHECK(size >= (long)sizeof(long) && size % sizeof(long) == 0);
    CHECK_ERRNO(syscall(SYS_sched_getaffinity, 0, 0, words), EINVAL);
    // Linux counts bits in an unsigned int, so this byte length wraps to zero bits.
    CHECK_ERRNO(syscall(SYS_sched_getaffinity, 0, 1UL << 29, words), EINVAL);
    CHECK_ERRNO(syscall(SYS_sched_getaffinity, 0, 1UL << 32, words), EINVAL);
    CHECK_ERRNO(syscall(SYS_sched_getaffinity, 0, size + 1, words), EINVAL);
    CHECK_ERRNO(syscall(SYS_sched_getaffinity, 0, size, NULL), EFAULT);
    CHECK_ERRNO(syscall(SYS_sched_getaffinity, NO_SUCH_TID, size, words), ESRCH);
    CHECK_ERRNO(syscall(SYS_sched_getaffinity, -1, size, words), ESRCH);

    // Setting the mask that was read succeeds, as .NET does for each thread it starts.
    CHECK(sched_setaffinity(0, sizeof(all), &all) == 0);
    unsigned long none = 0;
    CHECK_ERRNO(syscall(SYS_sched_setaffinity, 0, sizeof(none), &none), EINVAL);
    CHECK_ERRNO(syscall(SYS_sched_setaffinity, 0, 0, words), EINVAL);
    CHECK_ERRNO(syscall(SYS_sched_setaffinity, 0, sizeof(none), NULL), EFAULT);
    CHECK_ERRNO(syscall(SYS_sched_setaffinity, NO_SUCH_TID, sizeof(words), words), ESRCH);
    CHECK_ERRNO(syscall(SYS_sched_setaffinity, -1, sizeof(words), words), ESRCH);
    if (first < 8) {
        unsigned char byte = 1 << first;
        CHECK(syscall(SYS_sched_setaffinity, 0, 1, &byte) == 0 && pinned(0) == first);
    }

    CHECK(pin(gettid(), first) == 0 && pinned(0) == first && pinned(getpid()) == first);
    // Linux takes a 32-bit length. The rejected call must not widen the mask.
    CHECK_ERRNO(syscall(SYS_sched_setaffinity, 0, 1UL << 32, &all), EINVAL);
    CHECK(pinned(0) == first);
    if (found < 2) {
        return;
    }
    int second = cpus[1];
    struct thread thread = {.first = first, .second = second};
    pthread_t handle;
    int error = pthread_barrier_init(&thread.barrier, NULL, 2);
    if (error != 0) {
        fprintf(stderr, "pthread_barrier_init: %s\n", strerror(error));
        failures++;
        return;
    }
    error = pthread_create(&handle, NULL, run_thread, &thread);
    if (error != 0) {
        fprintf(stderr, "pthread_create: %s\n", strerror(error));
        failures++;
        CHECK(pthread_barrier_destroy(&thread.barrier) == 0);
        return;
    }
    pthread_barrier_wait(&thread.barrier);
    CHECK(pin(thread.tid, second) == 0 && pinned(thread.tid) == second && pinned(0) == first);
    pthread_barrier_wait(&thread.barrier);
    CHECK(pthread_join(handle, NULL) == 0);
    CHECK(pthread_barrier_destroy(&thread.barrier) == 0);

    fflush(stdout);
    pid_t child = fork();
    if (child == 0) {
        int inherited = pinned(0) == first;
        _exit(inherited && pin(0, second) == 0 && pinned(0) == second ? 0 : 1);
    }
    CHECK(exited_zero(child));
    CHECK(pinned(0) == first);

    child = fork();
    if (child == 0) {
        leader.id = pthread_self();
        leader.first = first;
        leader.second = second;
        if (pthread_create(&handle, NULL, after_leader_exit, self_path) != 0) {
            _exit(3);
        }
        pthread_exit(NULL);
    }
    CHECK(exited_zero(child));

    char cpu[16];
    snprintf(cpu, sizeof(cpu), "%d", second);
    char *args[] = {self_path, "exec-child", cpu, NULL};
    struct vfork_child vfork_child = {.first = first, .second = second, .args = args};
    child = clone(run_vfork_child, vfork_stack + sizeof(vfork_stack),
                  CLONE_VM | CLONE_VFORK | SIGCHLD, &vfork_child);
    CHECK(exited_zero(child));
    CHECK(pinned(0) == first);

    snprintf(cpu, sizeof(cpu), "%d", first);
    CHECK(posix_spawn(&child, self_path, NULL, NULL, args, environ) == 0 && exited_zero(child));
    child = fork();
    if (child == 0) {
        execv(self_path, args);
        _exit(127);
    }
    CHECK(exited_zero(child));

    CHECK(sched_setaffinity(0, sizeof(all), &all) == 0);
}

static void *run_scheduled(void *arg) {
    return arg;
}

static void test_policies(void) {
    CHECK(sched_get_priority_min(SCHED_OTHER) == 0 && sched_get_priority_max(SCHED_OTHER) == 0);
    CHECK(sched_get_priority_min(SCHED_FIFO) == 1 && sched_get_priority_max(SCHED_FIFO) == 99);
    CHECK(sched_get_priority_min(SCHED_RR) == 1 && sched_get_priority_max(SCHED_RR) == 99);
    CHECK_ERRNO(sched_get_priority_min(-1), EINVAL);
    CHECK_ERRNO(sched_get_priority_max(100), EINVAL);

    struct sched_param zero = {0}, one = {1}, large = {100};
    CHECK(sched_setscheduler(0, SCHED_OTHER, &zero) == 0);
    CHECK(sched_setscheduler(gettid(), SCHED_OTHER, &zero) == 0);
    CHECK(sched_getscheduler(0) == SCHED_OTHER);
    CHECK_ERRNO(sched_setscheduler(0, SCHED_OTHER, &one), EINVAL);
    CHECK_ERRNO(sched_setscheduler(0, SCHED_FIFO, &zero), EINVAL);
    CHECK_ERRNO(sched_setscheduler(0, SCHED_RR, &large), EINVAL);
    CHECK_ERRNO(sched_setscheduler(0, 100, &zero), EINVAL);
    CHECK_ERRNO(sched_setscheduler(0, SCHED_OTHER, NULL), EINVAL);
    CHECK_ERRNO(sched_setscheduler(-1, SCHED_OTHER, &zero), EINVAL);
    CHECK_ERRNO(sched_setscheduler(NO_SUCH_TID, 100, &zero), ESRCH);
    const struct sched_param *inaccessible = (const struct sched_param *)1;
    CHECK_ERRNO(sched_setscheduler(NO_SUCH_TID, SCHED_OTHER, inaccessible), EFAULT);
    CHECK_ERRNO(sched_setscheduler(-1, SCHED_OTHER, inaccessible), EINVAL);
    CHECK(sched_setparam(0, &zero) == 0);
    CHECK_ERRNO(sched_setparam(0, &one), EINVAL);
    CHECK_ERRNO(sched_setparam(NO_SUCH_TID, &zero), ESRCH);

    // glibc sets the policy of a thread with explicit scheduling before running it.
    pthread_attr_t attr;
    pthread_t thread;
    CHECK(pthread_attr_init(&attr) == 0);
    CHECK(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED) == 0);
    CHECK(pthread_attr_setschedpolicy(&attr, SCHED_OTHER) == 0);
    int error = pthread_create(&thread, &attr, run_scheduled, NULL);
    if (error == 0) {
        CHECK(pthread_join(thread, NULL) == 0);
    } else {
        fprintf(stderr, "pthread_create: %s\n", strerror(error));
        failures++;
    }
    CHECK(pthread_attr_destroy(&attr) == 0);
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "exec-child") == 0) {
        return pinned(0) == atoi(argv[2]) ? 0 : 1;
    }
    test_policies();
    test_affinity(argv[0]);
    return failures != 0;
}
