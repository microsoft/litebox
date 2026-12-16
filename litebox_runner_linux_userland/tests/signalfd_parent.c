// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#include "helpers.h"

#include <pthread.h>
#include <stdatomic.h>
#include <sys/eventfd.h>
#include <sys/select.h>
#include <sys/signalfd.h>
#include <sys/uio.h>

static sigset_t set_of(int first, int second) {
    sigset_t set;
    sigemptyset(&set);
    if (first) {
        sigaddset(&set, first);
    }
    if (second) {
        sigaddset(&set, second);
    }
    return set;
}

// Reads up to `max` records from `fd`, returning how many it read.
static int read_records(int fd, struct signalfd_siginfo *records, int max) {
    ssize_t n = read(fd, records, max * sizeof(*records));
    TEST_ASSERT(n >= 0, "read signalfd");
    TEST_ASSERT(n % sizeof(*records) == 0, "whole records");
    return (int)(n / sizeof(*records));
}

static void expect_one(int fd, int signo, int code, pid_t pid, const char *msg) {
    struct signalfd_siginfo records[4];
    TEST_ASSERT(read_records(fd, records, 4) == 1, msg);
    TEST_ASSERT(records[0].ssi_signo == (uint32_t)signo, msg);
    TEST_ASSERT(records[0].ssi_code == code, msg);
    TEST_ASSERT(records[0].ssi_pid == (uint32_t)pid, msg);
    TEST_ASSERT(records[0].ssi_uid == getuid(), msg);
}

static int readable(int fd, int timeout_ms) {
    struct pollfd pfd = {.fd = fd, .events = POLLIN};
    int ready = poll(&pfd, 1, timeout_ms);
    TEST_ASSERT(ready >= 0, "poll");
    TEST_ASSERT(ready == 0 || pfd.revents == POLLIN, "poll revents");
    return ready;
}

static void test_create_and_validate(void) {
    sigset_t mask = set_of(SIGUSR1, 0);
    int fd = signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC);
    TEST_ASSERT(fd >= 0, "signalfd");
    int status = fcntl(fd, F_GETFL);
    TEST_ASSERT((status & O_ACCMODE) == O_RDWR && (status & O_NONBLOCK), "status flags");
    TEST_ASSERT(fcntl(fd, F_GETFD) == FD_CLOEXEC, "close-on-exec");

    struct signalfd_siginfo record;
    expect_errno(read(fd, &record, sizeof(record) - 1), EINVAL, "short buffer");
    expect_errno(write(fd, &record, sizeof(record)), EINVAL, "write");
    struct iovec empty = {.iov_base = &record, .iov_len = 0};
    expect_errno(writev(fd, &empty, 1), EINVAL, "empty writev");
    expect_errno(writev(fd, NULL, 0), EINVAL, "writev without vectors");
    TEST_ASSERT(readv(fd, &empty, 1) == 0, "empty readv");
    TEST_ASSERT(lseek(fd, 23, SEEK_SET) == 0, "seek");
    TEST_ASSERT(lseek(fd, 7, SEEK_END) == 0, "seek from end");
    expect_errno(pread(fd, &record, sizeof(record), 0), ESPIPE, "pread");
    expect_errno(preadv(fd, &empty, 1, 0), ESPIPE, "empty preadv");
    expect_errno(pwritev(fd, NULL, 0, 0), ESPIPE, "pwritev without vectors");
    expect_errno(syscall(SYS_signalfd4, -1, &mask, 4, 0), EINVAL, "mask size");
    expect_errno(signalfd(-1, &mask, 0x1), EINVAL, "flags");
    // The mask is copied before the flags are checked.
    expect_errno(syscall(SYS_signalfd4, -1, (void *)8, 8, 0x1), EFAULT, "mask before flags");
    int event = eventfd(0, 0);
    TEST_ASSERT(event >= 0, "eventfd");
    expect_errno(signalfd(event, &mask, 0), EINVAL, "not a signalfd");
    TEST_ASSERT(close(event) == 0, "close eventfd");
    int path = open("/", O_PATH);
    TEST_ASSERT(path >= 0, "open O_PATH");
    expect_errno(signalfd(path, &mask, 0), EBADF, "O_PATH descriptor");
    TEST_ASSERT(close(path) == 0, "close O_PATH");
    expect_errno(signalfd(1000, &mask, 0), EBADF, "closed descriptor");
    // Replacing the mask returns the same descriptor.
    sigset_t other = set_of(SIGUSR2, 0);
    TEST_ASSERT(signalfd(fd, &other, 0) == fd, "replace mask");
    TEST_ASSERT(close(fd) == 0, "close");
}

static void test_reads(void) {
    sigset_t mask = set_of(SIGUSR1, SIGRTMIN);
    int fd = signalfd(-1, &mask, SFD_NONBLOCK);
    TEST_ASSERT(fd >= 0, "signalfd");
    struct signalfd_siginfo records[4];
    expect_errno(read(fd, records, sizeof(records)), EAGAIN, "nothing pending");
    TEST_ASSERT(readable(fd, 0) == 0, "not readable");

    // Thread-directed, then process-directed.
    TEST_ASSERT(raise(SIGUSR1) == 0, "raise");
    TEST_ASSERT(readable(fd, 0) == 1, "readable");
    expect_one(fd, SIGUSR1, SI_TKILL, getpid(), "raised");
    TEST_ASSERT(kill(getpid(), SIGUSR1) == 0, "kill");
    expect_one(fd, SIGUSR1, SI_USER, getpid(), "killed");

    TEST_ASSERT(kill(getpid(), SIGUSR1) == 0, "queue process signal");
    TEST_ASSERT(raise(SIGRTMIN) == 0, "queue thread signal");
    TEST_ASSERT(read_records(fd, records, 2) == 2, "mixed signal batch");
    TEST_ASSERT(records[0].ssi_signo == (uint32_t)SIGRTMIN &&
                records[1].ssi_signo == SIGUSR1, "thread signal first");

    struct iovec vec[] = {{&records[0], sizeof(records[0])}, {(void *)8, sizeof(records[1])}};
    TEST_ASSERT(raise(SIGUSR1) == 0, "queue for first fault");
    expect_errno(readv(fd, &vec[1], 1), EFAULT, "first record faults");
    TEST_ASSERT(raise(SIGUSR1) == 0 && raise(SIGRTMIN) == 0, "queue for second fault");
    TEST_ASSERT(readv(fd, vec, 2) == sizeof(records[0]), "second fault returns first record");
    TEST_ASSERT(records[0].ssi_signo == SIGUSR1, "first record copied");

    // Real-time signals queue, and one read returns several records.
    TEST_ASSERT(kill(getpid(), SIGRTMIN) == 0, "kill rt");
    TEST_ASSERT(kill(getpid(), SIGRTMIN) == 0, "kill rt again");
    TEST_ASSERT(read_records(fd, records, 4) == 2, "two rt records");
    TEST_ASSERT(records[0].ssi_signo == (uint32_t)SIGRTMIN, "rt signo");
    TEST_ASSERT(records[1].ssi_signo == (uint32_t)SIGRTMIN, "rt signo again");

    // A signal outside the mask stays pending.
    TEST_ASSERT(raise(SIGUSR2) == 0, "raise outside mask");
    expect_errno(read(fd, records, sizeof(records)), EAGAIN, "outside mask");
    sigset_t pending;
    TEST_ASSERT(sigpending(&pending) == 0 && sigismember(&pending, SIGUSR2), "still pending");
    sigset_t usr2 = set_of(SIGUSR2, 0);
    TEST_ASSERT(signalfd(fd, &usr2, 0) == fd, "replace mask");
    expect_one(fd, SIGUSR2, SI_TKILL, getpid(), "after replacing mask");

    // select reports it readable too.
    TEST_ASSERT(raise(SIGUSR2) == 0, "raise for select");
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(fd, &readfds);
    struct timeval zero = {0, 0};
    TEST_ASSERT(select(fd + 1, &readfds, NULL, NULL, &zero) == 1 && FD_ISSET(fd, &readfds),
                "select");
    expect_one(fd, SIGUSR2, SI_TKILL, getpid(), "after select");
    TEST_ASSERT(close(fd) == 0, "close");
}

// A fork child shares the descriptor's mask, but reads its own signals.
static void test_fork_shares_mask(void) {
    sigset_t mask = set_of(SIGUSR1, 0);
    int fd = signalfd(-1, &mask, SFD_NONBLOCK);
    TEST_ASSERT(fd >= 0, "signalfd");
    TEST_ASSERT(raise(SIGUSR1) == 0, "raise in parent");
    pid_t child = fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        struct signalfd_siginfo record;
        if (read(fd, &record, sizeof(record)) != -1 || errno != EAGAIN) {
            _exit(1);
        }
        sigset_t usr2 = set_of(SIGUSR2, 0);
        _exit(signalfd(fd, &usr2, 0) == fd ? 0 : 2);
    }
    int status;
    TEST_ASSERT(waitpid(child, &status, 0) == child, "waitpid");
    TEST_ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child status");
    // Take the blocked SIGCHLD the child's exit left pending.
    sigset_t chld = set_of(SIGCHLD, 0);
    struct timespec zero = {0, 0};
    TEST_ASSERT(sigtimedwait(&chld, NULL, &zero) == SIGCHLD, "SIGCHLD pending");
    struct signalfd_siginfo record;
    expect_errno(read(fd, &record, sizeof(record)), EAGAIN, "mask the child replaced");
    sigset_t usr1 = set_of(SIGUSR1, 0);
    TEST_ASSERT(signalfd(fd, &usr1, 0) == fd, "restore mask");
    expect_one(fd, SIGUSR1, SI_TKILL, getpid(), "parent's own signal");
    TEST_ASSERT(close(fd) == 0, "close");
}

// A worker thread's descriptor, and whether it is about to block on it.
struct worker {
    int fd;
    atomic_int started;
    int poll_first;
};

static void *read_one(void *arg) {
    struct worker *worker = arg;
    union {
        struct signalfd_siginfo record;
        uint64_t count;
    } value;
    atomic_store(&worker->started, 1);
    if (worker->poll_first) {
        TEST_ASSERT(readable(worker->fd, -1) == 1, "poll after mask replacement");
    }
    ssize_t n = read(worker->fd, &value, sizeof(value));
    if (n == sizeof(value.count) && value.count == 1) {
        return NULL;
    }
    return (void *)(intptr_t)(n == sizeof(value.record) ? (int)value.record.ssi_signo : -1);
}

static void test_mask_replaced_while_waiting(int poll_first) {
    sigset_t mask = set_of(SIGUSR1, 0);
    struct worker worker = {.fd = signalfd(-1, &mask, 0), .poll_first = poll_first};
    int fd = worker.fd;
    TEST_ASSERT(fd >= 0, "signalfd");
    pthread_t reader;
    TEST_ASSERT(pthread_create(&reader, NULL, read_one, &worker) == 0, "pthread_create");
    wait_for_value(&worker.started, 1, "worker started");
    TEST_ASSERT(kill(getpid(), SIGUSR2) == 0, "kill");
    sigset_t usr2 = set_of(SIGUSR2, 0);
    TEST_ASSERT(signalfd(fd, &usr2, 0) == fd, "replace mask");
    void *signo;
    TEST_ASSERT(pthread_join(reader, &signo) == 0, "pthread_join");
    TEST_ASSERT((intptr_t)signo == SIGUSR2, "read the new mask's signal");
    TEST_ASSERT(close(fd) == 0, "close");
}

static void test_dup2_during_read(void) {
    sigset_t mask = set_of(SIGUSR1, 0);
    struct worker worker = {.fd = signalfd(-1, &mask, 0)};
    int event = eventfd(1, EFD_NONBLOCK);
    TEST_ASSERT(worker.fd >= 0 && event >= 0, "create signalfd and eventfd");
    pthread_t reader;
    TEST_ASSERT(pthread_create(&reader, NULL, read_one, &worker) == 0, "pthread_create");
    wait_for_value(&worker.started, 1, "worker started");
    TEST_ASSERT(dup2(event, worker.fd) == worker.fd, "replace signalfd");
    TEST_ASSERT(kill(getpid(), SIGUSR1) == 0, "wake original reader");
    void *result;
    TEST_ASSERT(pthread_join(reader, &result) == 0, "pthread_join");
    uint64_t count;
    if ((intptr_t)result == SIGUSR1) {
        TEST_ASSERT(read(worker.fd, &count, sizeof(count)) == sizeof(count) && count == 1,
                    "retained read left replacement intact");
    } else {
        TEST_ASSERT((intptr_t)result == 0, "late reader must read eventfd");
        expect_errno(read(worker.fd, &count, sizeof(count)), EAGAIN, "eventfd consumed");
        struct timespec zero = {0};
        TEST_ASSERT(sigtimedwait(&mask, NULL, &zero) == SIGUSR1, "signal still pending");
    }
    TEST_ASSERT(close(worker.fd) == 0 && close(event) == 0, "close eventfds");
}

// Blocking polls and reads wake for signals another process sends, and for SIGCHLD. The child
// sends each signal only once the parent asks, so standard signals don't merge.
static void test_wakeups(void) {
    sigset_t mask = set_of(SIGUSR1, SIGCHLD);
    int fd = signalfd(-1, &mask, 0);
    TEST_ASSERT(fd >= 0, "signalfd");
    int go[2];
    TEST_ASSERT(pipe(go) == 0, "pipe");
    pid_t parent = getpid();
    pid_t child = fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        close(go[1]);
        char byte;
        for (int i = 0; i < 2; i++) {
            if (read(go[0], &byte, 1) != 1) {
                _exit(1);
            }
            kill(parent, SIGUSR1);
        }
        if (read(go[0], &byte, 1) != 1) {
            _exit(1);
        }
        _exit(7);
    }
    TEST_ASSERT(close(go[0]) == 0, "close read end");
    TEST_ASSERT(write(go[1], "a", 1) == 1, "ask for first");
    TEST_ASSERT(readable(fd, -1) == 1, "poll woken");
    expect_one(fd, SIGUSR1, SI_USER, child, "first from child");
    TEST_ASSERT(write(go[1], "b", 1) == 1, "ask for second");
    expect_one(fd, SIGUSR1, SI_USER, child, "second from child, blocking read");
    TEST_ASSERT(write(go[1], "c", 1) == 1, "ask for exit");
    struct signalfd_siginfo record;
    TEST_ASSERT(read(fd, &record, sizeof(record)) == sizeof(record), "read SIGCHLD");
    TEST_ASSERT(record.ssi_signo == SIGCHLD, "SIGCHLD signo");
    TEST_ASSERT(record.ssi_code == CLD_EXITED, "SIGCHLD code");
    TEST_ASSERT(record.ssi_pid == (uint32_t)child, "SIGCHLD pid");
    TEST_ASSERT(record.ssi_status == 7, "SIGCHLD status");
    TEST_ASSERT(waitpid(child, NULL, 0) == child, "waitpid");
    TEST_ASSERT(close(go[1]) == 0, "close write end");
    TEST_ASSERT(close(fd) == 0, "close");
}

int main(void) {
    // Fail rather than hang if a wakeup is missed.
    alarm(60);
    sigset_t blocked = set_of(SIGUSR1, SIGUSR2);
    sigaddset(&blocked, SIGRTMIN);
    sigaddset(&blocked, SIGCHLD);
    TEST_ASSERT(sigprocmask(SIG_BLOCK, &blocked, NULL) == 0, "sigprocmask");
    test_create_and_validate();
    test_reads();
    test_fork_shares_mask();
    test_mask_replaced_while_waiting(0);
    test_mask_replaced_while_waiting(1);
    test_dup2_during_read();
    test_wakeups();
    printf("signalfd tests passed\n");
    return 0;
}
