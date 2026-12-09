// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Shared helpers for the C tests in this directory. `static inline` so each
// translation unit gets its own copy without a link step; the test runner's
// compile cache tracks sibling `.h` files for invalidation.

#ifndef LITEBOX_TESTS_HELPERS_H
#define LITEBOX_TESTS_HELPERS_H

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#define TEST_ASSERT(cond, msg)                                                \
    do {                                                                      \
        if (!(cond)) {                                                        \
            fprintf(stderr, "FAIL: %s (line %d): %s (errno=%d: %s)\n",        \
                    __func__, __LINE__, msg, errno, strerror(errno));         \
            exit(1);                                                          \
        }                                                                     \
    } while (0)

static inline pid_t raw_fork(void) {
#ifdef SYS_fork
    return (pid_t)syscall(SYS_fork);
#else
    return (pid_t)syscall(SYS_clone, SIGCHLD, 0, NULL, NULL, 0);
#endif
}

static inline long itimer_value_us(const struct itimerval *iv) {
    return (long)iv->it_value.tv_sec * 1000000L + (long)iv->it_value.tv_usec;
}

// The directory for a test's files: `TMPDIR`, which native runs set to a directory of their own so
// as not to share the host's /tmp, or else /tmp, as in LiteBox.
static inline const char *test_dir(void) {
    const char *directory = getenv("TMPDIR");
    return directory != NULL && directory[0] != 0 ? directory : "/tmp";
}

// Returns `name` in `directory`, in a new, writable buffer.
static inline char *join_path(const char *directory, const char *name) {
    char *path = NULL;
    TEST_ASSERT(asprintf(&path, "%s/%s", directory, name) >= 0, "asprintf failed");
    return path;
}

// Returns `name` in `test_dir()`, in a new, writable buffer, which may be a `mkstemp` template.
static inline char *test_path(const char *name) { return join_path(test_dir(), name); }

// For tests taking `[base-directory [no-symlinks]]`: creates a directory named from `prefix` under
// `base-directory` (default `test_dir()`) into `dir`, enters it, and returns whether the test may
// create symlinks, which `no-symlinks` rules out for filesystems that cannot create them.
static inline int enter_test_dir(int argc, char **argv, const char *prefix, char *dir,
                                 size_t size) {
    const char *base = argc > 1 ? argv[1] : test_dir();
    int length = snprintf(dir, size, "%s/%s-XXXXXX", base, prefix);
    TEST_ASSERT(length >= 0 && (size_t)length < size, "base directory name is short");
    TEST_ASSERT(mkdtemp(dir) != NULL && chdir(dir) == 0, "create working directory");
    return !(argc > 2 && strcmp(argv[2], "no-symlinks") == 0);
}

// Sets `address` to the Unix socket path `name` in `test_dir()`, removing any file there, or, if
// `abstract`, to the abstract name made of that path, which is as unique to the run as the
// directory is. Returns the address's length.
static inline socklen_t test_socket_address(struct sockaddr_un *address, const char *name,
                                            int abstract) {
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    size_t offset = abstract ? 1 : 0;
    size_t room = sizeof(address->sun_path) - offset;
    int length = snprintf(address->sun_path + offset, room, "%s/%s", test_dir(), name);
    TEST_ASSERT(length >= 0 && (size_t)length < room, "socket path too long");
    if (!abstract) {
        unlink(address->sun_path);
    }
    // A path includes its terminating NUL; an abstract name doesn't.
    return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + offset + (size_t)length +
                       (abstract ? 0 : 1));
}

// The signal `__builtin_trap` raises (`ud2` on x86-64, `brk` on AArch64, `ebreak` on RISC-V), left
// undefined elsewhere so that only the tests that use it fail to build there.
#if defined(__x86_64__)
#define TRAP_SIGNAL SIGILL
#elif defined(__aarch64__) || defined(__riscv)
#define TRAP_SIGNAL SIGTRAP
#endif

// A pipe through which a child running `vfork_exec_child.c` reports its process ID after `execve`,
// for its parent to check against the ID it got for the child. `variable`, in the child's
// environment, names the write end.
struct pid_report {
    int fds[2];
    char variable[32];
};

static inline void open_pid_report(struct pid_report *report) {
    TEST_ASSERT(pipe(report->fds) == 0 && fcntl(report->fds[0], F_SETFD, FD_CLOEXEC) == 0,
                "pid report pipe");
    snprintf(report->variable, sizeof(report->variable), "VFORK_EXEC_PID_FD=%d", report->fds[1]);
}

// Closes `report`, once `child` has exited, and returns whether `child` reported itself through it.
static inline int pid_reported(struct pid_report *report, pid_t child) {
    close(report->fds[1]);
    pid_t reported = 0;
    ssize_t length = read(report->fds[0], &reported, sizeof(reported));
    close(report->fds[0]);
    return length == (ssize_t)sizeof(reported) && reported == child;
}

static inline void die(const char *msg) {
    perror(msg);
    exit(1);
}

static inline void create_test_file(const char *path, mode_t mode) {
    int fd = open(path, O_RDONLY | O_CREAT, mode);
    TEST_ASSERT(fd >= 0, "create test file failed");
    TEST_ASSERT(close(fd) == 0, "close test file failed");
}

static inline void expect_sys_shutdown(int fd, int how, const char *op) {
    errno = 0;
    if (syscall(SYS_shutdown, fd, how) != 0) {
        die(op);
    }
}

static inline void expect_sys_shutdown_errno(int fd, int how, int expected_errno, const char *op) {
    errno = 0;
    long ret = syscall(SYS_shutdown, fd, how);
    TEST_ASSERT(ret == -1, op);
    TEST_ASSERT(errno == expected_errno, op);
}

static inline void expect_send_errno(int fd, int expected_errno, const char *op) {
    errno = 0;
    ssize_t n = send(fd, "x", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    TEST_ASSERT(n == -1, op);
    TEST_ASSERT(errno == expected_errno, op);
}

// Blocking recv (no MSG_DONTWAIT) that we expect to time out via SO_RCVTIMEO. Distinct from
// expect_recv_errno because we want to observe that the kernel kept blocking until the
// timer expired, not that it gave up immediately with the same errno.
static inline void expect_blocking_recv_eagain(int fd, const char *op) {
    char buf[32];

    errno = 0;
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    TEST_ASSERT(n == -1, op);
    TEST_ASSERT(errno == EAGAIN, op);
}

static inline void expect_recv_errno(int fd, int expected_errno, const char *op) {
    char buf[32];

    errno = 0;
    ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    TEST_ASSERT(n == -1, op);
    TEST_ASSERT(errno == expected_errno, op);
}

static inline void expect_recv_eof(int fd, const char *op) {
    char buf[32];

    errno = 0;
    ssize_t n = recv(fd, buf, sizeof(buf), 0);
    if (n < 0) {
        die(op);
    }
    if (n != 0) {
        fprintf(stderr, "FAIL: %s expected EOF, got %zd\n", op, n);
        exit(1);
    }
}

static inline void expect_recv_string(int fd, const char *expected, const char *op) {
    char buf[64];
    size_t expected_len = strlen(expected);

    memset(buf, 0, sizeof(buf));
    errno = 0;
    ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    if (n < 0) {
        die(op);
    }
    if ((size_t)n != expected_len || memcmp(buf, expected, expected_len) != 0) {
        fprintf(stderr, "FAIL: %s expected '%s' (%zu bytes), got '%.*s' (%zd bytes)\n",
                op, expected, expected_len, (int)n, buf, n);
        exit(1);
    }
}

static inline void make_socket_pair(int type, int sv[2]) {
    if (socketpair(AF_UNIX, type, 0, sv) != 0) {
        die("socketpair(AF_UNIX)");
    }
}

static inline void set_recv_timeout(int fd) {
    struct timeval timeout = { .tv_sec = 0, .tv_usec = 100000 };

    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0) {
        die("setsockopt(SO_RCVTIMEO)");
    }
}

static inline void close_pair(int sv[2]) {
    close(sv[0]);
    close(sv[1]);
}

// Sleeps for `ms` milliseconds, resuming after signal interruptions.
static inline void sleep_ms(long ms) {
    struct timespec duration = {.tv_sec = ms / 1000, .tv_nsec = (ms % 1000) * 1000000};
    while (nanosleep(&duration, &duration) == -1 && errno == EINTR) {
    }
}

// Returns the exit code of `child`, first killing it unless `exiting`, or -1 if it did not exit
// normally.
static inline int reap(pid_t child, int exiting) {
    if (!exiting) {
        kill(child, SIGKILL);
    }
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited == -1 && errno == EINTR);
    return waited == child && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

// Single-shot poll(2) for level-triggered checks. Asserts `r=1` (revents
// present) and that the bits in `expected_set` are all set; ignores any
// additional bits the kernel reports.
static inline void expect_poll_has(int fd, short events_mask, short expected_set, const char *op) {
    struct pollfd pfd = { .fd = fd, .events = events_mask };
    errno = 0;
    int r = poll(&pfd, 1, 0);
    if (r < 0) {
        die(op);
    }
    if (r != 1 || (pfd.revents & expected_set) != expected_set) {
        fprintf(stderr,
                "FAIL: %s expected revents to include 0x%04x, got r=%d revents=0x%04x\n",
                op, (unsigned)expected_set, r, (unsigned)pfd.revents);
        exit(1);
    }
}

// Assert the given bits are NOT set in the poll revents.
static inline void expect_poll_lacks(int fd, short events_mask, short forbidden, const char *op) {
    struct pollfd pfd = { .fd = fd, .events = events_mask };
    errno = 0;
    int r = poll(&pfd, 1, 0);
    if (r < 0) {
        die(op);
    }
    if (pfd.revents & forbidden) {
        fprintf(stderr,
                "FAIL: %s expected revents to exclude 0x%04x, got revents=0x%04x\n",
                op, (unsigned)forbidden, (unsigned)pfd.revents);
        exit(1);
    }
}

// A signal handler that does nothing, so that the signal interrupts what it comes during.
static inline void handle_signal(int signal) { (void)signal; }

// Sets the action of `signal` to run `handler` with `flags`.
static inline void set_handler(int signal, void (*handler)(int), int flags) {
    struct sigaction action;
    memset(&action, 0, sizeof(action));
    action.sa_handler = handler;
    action.sa_flags = flags;
    sigemptyset(&action.sa_mask);
    TEST_ASSERT(sigaction(signal, &action, NULL) == 0, "sigaction");
}

// Sends `signal` to the process every millisecond until `stop(arg)` holds, for at most `max_ms`.
// Returns whether `stop(arg)` held.
static inline int signal_until(int signal, int (*stop)(void *), void *arg, long max_ms) {
    for (long ms = 0; ms < max_ms; ms++) {
        if (stop(arg)) {
            return 1;
        }
        TEST_ASSERT(kill(getpid(), signal) == 0, "kill");
        sleep_ms(1);
    }
    return stop(arg);
}

#if defined(__x86_64__) || defined(__i386__)
#define SPIN_HINT() __asm__ __volatile__("pause")
#elif defined(__aarch64__)
#define SPIN_HINT() __asm__ __volatile__("yield")
#else
#define SPIN_HINT() __asm__ __volatile__("")
#endif

// Checks that a call returned -1 with `expected` in `errno`.
static inline void expect_errno(long result, int expected, const char *msg) {
    TEST_ASSERT(result == -1 && errno == expected, msg);
}

// Returns whether `signal` is pending for this thread or its process.
static inline int is_pending(int signal) {
    sigset_t pending;
    TEST_ASSERT(sigpending(&pending) == 0, "sigpending failed");
    return sigismember(&pending, signal);
}

// Waits for `ready(arg)` to hold, failing with `message` after ten seconds.
static inline void wait_until(int (*ready)(void *), void *arg, const char *message) {
    struct timespec start, now;
    TEST_ASSERT(clock_gettime(CLOCK_MONOTONIC, &start) == 0, "clock_gettime");
    while (!ready(arg)) {
        TEST_ASSERT(clock_gettime(CLOCK_MONOTONIC, &now) == 0, "clock_gettime");
        long long elapsed_ns = (now.tv_sec - start.tv_sec) * 1000000000LL +
                               (now.tv_nsec - start.tv_nsec);
        TEST_ASSERT(elapsed_ns < 10 * 1000000000LL, message);
        sched_yield();
    }
}

struct value_wait {
    const atomic_int *value;
    int expected;
};

static inline int value_reached(void *arg) {
    const struct value_wait *wait = arg;
    return atomic_load(wait->value) == wait->expected;
}

// Waits for `*value` to become `expected`, failing with `message` after ten seconds.
static inline void wait_for_value(const atomic_int *value, int expected, const char *message) {
    struct value_wait wait = {value, expected};
    wait_until(value_reached, &wait, message);
}

static inline void copy_to_new_file(const char *source, const char *destination, mode_t mode) {
    int input = open(source, O_RDONLY);
    TEST_ASSERT(input >= 0, "open copy source failed");
    int output = open(destination, O_WRONLY | O_CREAT | O_EXCL, mode);
    TEST_ASSERT(output >= 0, "create copy destination failed");
    char buffer[8192];
    ssize_t length;
    while ((length = read(input, buffer, sizeof(buffer))) > 0) {
        for (ssize_t written = 0; written < length;) {
            ssize_t count = write(output, buffer + written, length - written);
            TEST_ASSERT(count > 0, "copy write failed");
            written += count;
        }
    }
    TEST_ASSERT(length == 0, "copy read failed");
    TEST_ASSERT(close(input) == 0 && close(output) == 0, "close copy failed");
}

#endif // LITEBOX_TESTS_HELPERS_H
