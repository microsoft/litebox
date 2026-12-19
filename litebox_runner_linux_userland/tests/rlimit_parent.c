// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

// Checks that every resource limit can be read and set, that fork, vfork, and execve keep the
// limits and descriptors above a lowered NOFILE limit, that a vfork child's limits are its own,
// that real-time signals queue, and that the NPROC and CPU limits are enforced.
// Usage: rlimit_parent [child fd]; in child mode, checks the inherited limits and fd.

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

// Limits set before creating children, which every child must inherit.
#define CORE_MAX 12345
#define NOFILE_CUR 200
// Prefer a sparse descriptor, but the native test runs under the host's NOFILE limit.
#define PREFERRED_FD 60000
#define RT_SIGNALS 3

extern char **environ;

static int failures;

#define CHECK(condition)                                                                    \
    do {                                                                                    \
        if (!(condition)) {                                                                 \
            printf("FAIL line %d: %s\n", __LINE__, #condition);                             \
            failures++;                                                                     \
        }                                                                                   \
    } while (0)

static struct rlimit get(int resource) {
    struct rlimit limit;
    if (getrlimit(resource, &limit) != 0) {
        perror("getrlimit");
        exit(1);
    }
    return limit;
}

static int set(int resource, rlim_t cur, rlim_t max) {
    struct rlimit limit = {cur, max};
    return setrlimit(resource, &limit) == 0 ? 0 : errno;
}

static rlim_t lowered_nofile(int fd) {
    return fd < NOFILE_CUR ? (rlim_t)fd : NOFILE_CUR;
}

static int has_inherited_limits(int fd) {
    struct rlimit core = get(RLIMIT_CORE);
    return core.rlim_cur == 0 && core.rlim_max == CORE_MAX &&
           get(RLIMIT_NOFILE).rlim_cur == lowered_nofile(fd) && fcntl(fd, F_GETFD) != -1;
}

static pid_t fork_flushed(void) {
    fflush(stdout);
    return fork();
}

// Waits for `child`, returning its exit code, or -1 if it did not exit normally.
static int wait_code(pid_t child) {
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

static volatile sig_atomic_t rt_deliveries;

static void on_rt_signal(int signal) {
    (void)signal;
    rt_deliveries++;
}

static int check_get_and_set(void) {
    for (int resource = 0; resource < RLIM_NLIMITS; resource++) {
        struct rlimit limit = get(resource);
        CHECK(limit.rlim_cur <= limit.rlim_max);
        CHECK(set(resource, limit.rlim_cur, limit.rlim_max) == 0);
        struct rlimit old;
        CHECK(prlimit(0, resource, NULL, &old) == 0);
        CHECK(old.rlim_cur == limit.rlim_cur && old.rlim_max == limit.rlim_max);
    }
    CHECK(get(RLIMIT_SIGPENDING).rlim_cur > 0);
    struct rlimit limit;
    CHECK(getrlimit(RLIM_NLIMITS, &limit) == -1 && errno == EINVAL);

    CHECK(set(RLIMIT_CORE, 0, CORE_MAX) == 0);
    CHECK(set(RLIMIT_CORE, 1, 0) == EINVAL);
    CHECK(set(RLIMIT_CORE, 0, CORE_MAX + 1) == EPERM);
    struct rlimit core = get(RLIMIT_CORE);
    CHECK(core.rlim_cur == 0 && core.rlim_max == CORE_MAX);
    struct rlimit nofile = get(RLIMIT_NOFILE);
    int minimum = nofile.rlim_cur > PREFERRED_FD ? PREFERRED_FD : (int)(nofile.rlim_cur / 2);
    if (minimum <= STDERR_FILENO) {
        minimum = STDERR_FILENO + 1;
    }
    int fd = fcntl(STDOUT_FILENO, F_DUPFD, minimum);
    if (fd == -1) {
        perror("duplicate stdout above the new NOFILE limit");
        exit(1);
    }
    CHECK(set(RLIMIT_NOFILE, lowered_nofile(fd), nofile.rlim_max) == 0);
    CHECK(prlimit(0, RLIMIT_CORE, NULL, (struct rlimit *)8) == -1 && errno == EFAULT);
    CHECK(prlimit(0, RLIMIT_CORE, (struct rlimit *)8, NULL) == -1 && errno == EFAULT);
    return fd;
}

static void check_fork(char *self, int fd, char *fd_arg) {
    pid_t child = fork_flushed();
    if (child == 0) {
        _exit(has_inherited_limits(fd) ? 0 : 1);
    }
    CHECK(child > 0 && wait_code(child) == 0);

    child = fork_flushed();
    if (child == 0) {
        char *argv[] = {self, "child", fd_arg, NULL};
        execv(self, argv);
        _exit(2);
    }
    CHECK(child > 0 && wait_code(child) == 0);
}

static void check_vfork(char *self, int fd, char *fd_arg) {
    fflush(stdout);
    pid_t child = vfork();
    if (child == 0) {
        int inherited = has_inherited_limits(fd);
        struct rlimit core = {1, CORE_MAX};
        _exit(inherited && setrlimit(RLIMIT_CORE, &core) == 0 ? 0 : 1);
    }
    CHECK(child > 0 && wait_code(child) == 0);
    // The child's change was its own.
    CHECK(get(RLIMIT_CORE).rlim_cur == 0);

    char *argv[] = {self, "child", fd_arg, NULL};
    fflush(stdout);
    CHECK(posix_spawn(&child, self, NULL, NULL, argv, environ) == 0);
    CHECK(wait_code(child) == 0);
}

static void check_rt_signals(void) {
    int signal = SIGRTMIN;
    struct sigaction action = {.sa_handler = on_rt_signal};
    CHECK(sigaction(signal, &action, NULL) == 0);
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, signal);
    CHECK(sigprocmask(SIG_BLOCK, &set, NULL) == 0);
    for (int i = 0; i < RT_SIGNALS; i++) {
        CHECK(kill(getpid(), signal) == 0);
    }
    CHECK(sigprocmask(SIG_UNBLOCK, &set, NULL) == 0);
    CHECK(rt_deliveries == RT_SIGNALS);
}

static void *idle(void *arg) {
    return arg;
}

static void check_nproc(void) {
    struct rlimit nproc = get(RLIMIT_NPROC);
    CHECK(set(RLIMIT_NPROC, 1, nproc.rlim_max) == 0);
    pid_t child = fork_flushed();
    if (child == 0) {
        _exit(0);
    }
    CHECK(child == -1 && errno == EAGAIN);
    if (child > 0) {
        wait_code(child);
    }
    pthread_t thread;
    CHECK(pthread_create(&thread, NULL, idle, NULL) == EAGAIN);

    CHECK(set(RLIMIT_NPROC, nproc.rlim_cur, nproc.rlim_max) == 0);
    child = fork_flushed();
    if (child == 0) {
        _exit(0);
    }
    CHECK(child > 0 && wait_code(child) == 0);
}

static void check_cpu(void) {
    pid_t child = fork_flushed();
    if (child == 0) {
        if (set(RLIMIT_CPU, 1, 1) != 0) {
            _exit(1);
        }
        for (volatile unsigned long spins = 0;; spins++) {
        }
    }
    int status = 0;
    CHECK(child > 0 && waitpid(child, &status, 0) == child);
    CHECK(WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "child") == 0) {
        return has_inherited_limits(atoi(argv[2])) ? 0 : 1;
    }
    int fd = check_get_and_set();
    char fd_arg[32];
    snprintf(fd_arg, sizeof fd_arg, "%d", fd);
    check_fork(argv[0], fd, fd_arg);
    check_vfork(argv[0], fd, fd_arg);
    check_rt_signals();
    check_nproc();
    check_cpu();
    printf("rlimit failures=%d\n", failures);
    return failures == 0 ? 0 : 1;
}
