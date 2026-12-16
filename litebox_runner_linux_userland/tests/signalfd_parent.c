// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#include "helpers.h"

#include <pthread.h>
#include <stdatomic.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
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

static void check_cpu_ticks(uint64_t reported, struct timeval usage, const char *msg) {
    long long ticks = (usage.tv_sec * 1000000LL + usage.tv_usec) * sysconf(_SC_CLK_TCK) / 1000000;
    // Allow two ticks for Linux's sampled SIGCHLD accounting, as in cpu_time_parent.c.
    TEST_ASSERT(reported <= (uint64_t)(ticks + 2) && (long long)reported >= ticks - 2, msg);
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
        // Use enough CPU time to distinguish the reported usage from zero.
        clock_t start = clock();
        volatile unsigned long sink = 0;
        while (clock() - start < CLOCKS_PER_SEC * 6 / 100) {
            for (int i = 0; i < 10000; i++) {
                sink += i;
            }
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
    struct rusage usage;
    TEST_ASSERT(wait4(child, NULL, 0, &usage) == child, "wait4");
    check_cpu_ticks(record.ssi_utime, usage.ru_utime, "SIGCHLD user time");
    check_cpu_ticks(record.ssi_stime, usage.ru_stime, "SIGCHLD system time");
    TEST_ASSERT(close(go[1]) == 0, "close write end");
    TEST_ASSERT(close(fd) == 0, "close");
}

// Returns how many events an epoll_wait for up to 4 returns, checking each is `fd`'s EPOLLIN.
static int epoll_events(int epoll, int timeout_ms, int fd) {
    struct epoll_event events[4];
    int n = epoll_wait(epoll, events, 4, timeout_ms);
    TEST_ASSERT(n >= 0, "epoll_wait");
    for (int i = 0; i < n; i++) {
        TEST_ASSERT(events[i].data.fd == fd && events[i].events == EPOLLIN, "epoll event");
    }
    return n;
}

static void take_all(int fd) {
    struct signalfd_siginfo records[4];
    while (read(fd, records, sizeof(records)) > 0) {
    }
    TEST_ASSERT(errno == EAGAIN, "drained");
}

static void test_epoll_modes(void) {
    sigset_t mask = set_of(SIGUSR1, SIGRTMIN);
    int fd = signalfd(-1, &mask, SFD_NONBLOCK);
    TEST_ASSERT(fd >= 0, "signalfd");
    int epoll = epoll_create1(0);
    TEST_ASSERT(epoll >= 0, "epoll_create1");
    struct epoll_event event = {.events = EPOLLIN, .data.fd = fd};
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) == 0, "add");
    expect_errno(epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event), EEXIST, "add again");

    // Level-triggered: reported while a signal is pending, which also makes the epoll instance
    // readable.
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 0, "nothing pending");
    TEST_ASSERT(readable(epoll, 0) == 0, "epoll not readable");
    TEST_ASSERT(raise(SIGUSR1) == 0, "raise");
    TEST_ASSERT(readable(epoll, 0) == 1, "epoll readable");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "level ready");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "still level ready");
    take_all(fd);
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 0, "level not ready after read");

    // Edge-triggered: reported again only once another signal is queued or the entry modified.
    event.events = EPOLLIN | EPOLLET;
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_MOD, fd, &event) == 0, "mod edge");
    TEST_ASSERT(raise(SIGUSR1) == 0, "raise for edge");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "edge");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 0, "no new edge");
    TEST_ASSERT(kill(getpid(), SIGRTMIN) == 0, "another signal");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "edge for another signal");
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_MOD, fd, &event) == 0, "mod edge again");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "edge after mod");
    take_all(fd);

    // Replacing the mask is also a new edge, even if the signals it selects were already pending.
    TEST_ASSERT(raise(SIGUSR1) == 0, "raise before replacing");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "edge before replacing");
    TEST_ASSERT(signalfd(fd, &mask, 0) == fd, "replace with the same mask");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "edge after the same mask");
    TEST_ASSERT(raise(SIGUSR2) == 0, "raise outside the mask");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "unrelated signal re-reports pending edge");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 0, "unrelated signal reports only once");
    take_all(fd);
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 0, "nothing in the mask");
    sigset_t usr2 = set_of(SIGUSR2, 0);
    TEST_ASSERT(signalfd(fd, &usr2, 0) == fd, "replace with a pending signal");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "edge for the new mask");
    expect_one(fd, SIGUSR2, SI_TKILL, getpid(), "the new mask's signal");
    TEST_ASSERT(signalfd(fd, &mask, 0) == fd, "restore mask");

    // One-shot: reported once until modified.
    event.events = EPOLLIN | EPOLLONESHOT;
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_MOD, fd, &event) == 0, "mod one-shot");
    TEST_ASSERT(raise(SIGUSR1) == 0, "raise for one-shot");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "one-shot");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 0, "one-shot disabled");
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_MOD, fd, &event) == 0, "rearm");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "rearmed");
    take_all(fd);

    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_DEL, fd, NULL) == 0, "del");
    expect_errno(epoll_ctl(epoll, EPOLL_CTL_DEL, fd, NULL), ENOENT, "del again");
    TEST_ASSERT(raise(SIGUSR1) == 0, "raise after del");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 0, "deleted");

    // Closing the signalfd removes its entry.
    event.events = EPOLLIN;
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) == 0, "add before close");
    TEST_ASSERT(close(fd) == 0, "close");
    TEST_ASSERT(epoll_events(epoll, 0, -1) == 0, "closed");
    sigset_t usr1 = set_of(SIGUSR1, 0);
    struct timespec zero = {0, 0};
    TEST_ASSERT(sigtimedwait(&usr1, NULL, &zero) == SIGUSR1, "take the pending SIGUSR1");
    TEST_ASSERT(close(epoll) == 0, "close epoll");
}

// A blocking epoll_wait on a signalfd and a pipe wakes for a signal another process sends.
static void test_epoll_wakeup(void) {
    sigset_t mask = set_of(SIGUSR1, 0);
    int fd = signalfd(-1, &mask, SFD_NONBLOCK);
    TEST_ASSERT(fd >= 0, "signalfd");
    int go[2], idle[2];
    TEST_ASSERT(pipe(go) == 0 && pipe(idle) == 0, "pipes");
    int epoll = epoll_create1(0);
    TEST_ASSERT(epoll >= 0, "epoll_create1");
    struct epoll_event event = {.events = EPOLLIN, .data.fd = fd};
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) == 0, "add signalfd");
    event.data.fd = idle[0];
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_ADD, idle[0], &event) == 0, "add pipe");
    pid_t parent = getpid();
    pid_t child = fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        char byte;
        _exit(read(go[0], &byte, 1) == 1 && kill(parent, SIGUSR1) == 0 ? 0 : 1);
    }
    TEST_ASSERT(write(go[1], "a", 1) == 1, "ask for signal");
    TEST_ASSERT(readable(epoll, -1) == 1, "poll on epoll woken by signal");
    TEST_ASSERT(epoll_events(epoll, -1, fd) == 1, "woken by signal");
    expect_one(fd, SIGUSR1, SI_USER, child, "signal from child");
    int status;
    TEST_ASSERT(waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0,
                "child status");
    sigset_t chld = set_of(SIGCHLD, 0);
    struct timespec zero = {0, 0};
    TEST_ASSERT(sigtimedwait(&chld, NULL, &zero) == SIGCHLD, "SIGCHLD pending");
    close(go[0]);
    close(go[1]);
    close(idle[0]);
    close(idle[1]);
    TEST_ASSERT(close(epoll) == 0 && close(fd) == 0, "close");
}

static void *epoll_wait_one(void *arg) {
    struct worker *worker = arg;
    struct epoll_event event;
    atomic_store(&worker->started, 1);
    return (void *)(intptr_t)epoll_wait(worker->fd, &event, 1, -1);
}

// An epoll_wait blocked in one thread uses the mask another thread replaces.
static void test_epoll_mask_replaced(void) {
    sigset_t mask = set_of(SIGUSR1, 0);
    int fd = signalfd(-1, &mask, SFD_NONBLOCK);
    TEST_ASSERT(fd >= 0, "signalfd");
    int epoll = epoll_create1(0);
    TEST_ASSERT(epoll >= 0, "epoll_create1");
    struct epoll_event event = {.events = EPOLLIN, .data.fd = fd};
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) == 0, "add");
    pthread_t waiter;
    struct worker worker = {.fd = epoll};
    TEST_ASSERT(pthread_create(&waiter, NULL, epoll_wait_one, &worker) == 0, "pthread_create");
    wait_for_value(&worker.started, 1, "worker started");
    TEST_ASSERT(kill(getpid(), SIGUSR2) == 0, "kill");
    sigset_t usr2 = set_of(SIGUSR2, 0);
    TEST_ASSERT(signalfd(fd, &usr2, 0) == fd, "replace mask");
    void *count;
    TEST_ASSERT(pthread_join(waiter, &count) == 0, "pthread_join");
    TEST_ASSERT((intptr_t)count == 1, "woken for the new mask");
    expect_one(fd, SIGUSR2, SI_USER, getpid(), "the new mask's signal");
    TEST_ASSERT(close(epoll) == 0 && close(fd) == 0, "close");
}

struct concurrent_waiters {
    int epoll;
    int signal_fd;
    int stop_fd;
    atomic_int started;
    atomic_int finished;
};

// Waits for one event, returning 1 for the signalfd's, 0 for the stop pipe's, and -1 for a
// failure or any other event.
static void *epoll_wait_for_signal(void *arg) {
    struct concurrent_waiters *waiters = arg;
    struct epoll_event event;
    atomic_fetch_add(&waiters->started, 1);
    int n = epoll_wait(waiters->epoll, &event, 1, -1);
    atomic_fetch_add(&waiters->finished, 1);
    if (n != 1 || event.events != EPOLLIN) {
        return (void *)(intptr_t)-1;
    }
    if (event.data.fd == waiters->signal_fd) {
        return (void *)(intptr_t)1;
    }
    return (void *)(intptr_t)(event.data.fd == waiters->stop_fd ? 0 : -1);
}

// Of two threads waiting for a one-shot or edge-triggered entry, one signal wakes exactly one;
// the other ends once a separate pipe becomes readable.
static void test_epoll_reports_once_to_concurrent_waiters(uint32_t mode) {
    sigset_t mask = set_of(SIGUSR1, 0);
    int fd = signalfd(-1, &mask, SFD_NONBLOCK);
    TEST_ASSERT(fd >= 0, "signalfd");
    int stop[2];
    TEST_ASSERT(pipe(stop) == 0, "pipe");
    struct concurrent_waiters waiters = {
        .epoll = epoll_create1(0), .signal_fd = fd, .stop_fd = stop[0]};
    TEST_ASSERT(waiters.epoll >= 0, "epoll_create1");
    struct epoll_event event = {.events = EPOLLIN | mode, .data.fd = fd};
    TEST_ASSERT(epoll_ctl(waiters.epoll, EPOLL_CTL_ADD, fd, &event) == 0, "add");
    event = (struct epoll_event){.events = EPOLLIN, .data.fd = stop[0]};
    TEST_ASSERT(epoll_ctl(waiters.epoll, EPOLL_CTL_ADD, stop[0], &event) == 0, "add pipe");
    pthread_t threads[2];
    for (int i = 0; i < 2; i++) {
        TEST_ASSERT(pthread_create(&threads[i], NULL, epoll_wait_for_signal, &waiters) == 0,
                    "pthread_create");
    }
    wait_for_value(&waiters.started, 2, "waiters started");
    TEST_ASSERT(kill(getpid(), SIGUSR1) == 0, "kill");
    wait_for_value(&waiters.finished, 1, "a waiter reported the signal");
    TEST_ASSERT(write(stop[1], "x", 1) == 1, "stop the other waiter");
    intptr_t total = 0;
    for (int i = 0; i < 2; i++) {
        void *reported;
        TEST_ASSERT(pthread_join(threads[i], &reported) == 0, "pthread_join");
        TEST_ASSERT((intptr_t)reported >= 0, "a waiter woke for the signal or the stop pipe");
        total += (intptr_t)reported;
    }
    TEST_ASSERT(total == 1, "reported once");
    take_all(fd);
    close(stop[0]);
    close(stop[1]);
    TEST_ASSERT(close(waiters.epoll) == 0 && close(fd) == 0, "close");
}

// With room for one event per wait, continuously ready entries take turns, so neither another
// ready entry nor another signalfd hides a ready signalfd.
static void test_epoll_reports_ready_entries_fairly(void) {
    sigset_t usr1 = set_of(SIGUSR1, 0);
    sigset_t usr2 = set_of(SIGUSR2, 0);
    int first = signalfd(-1, &usr1, SFD_NONBLOCK);
    int second = signalfd(-1, &usr2, SFD_NONBLOCK);
    int ready[2];
    TEST_ASSERT(first >= 0 && second >= 0 && pipe(ready) == 0, "descriptors");
    TEST_ASSERT(write(ready[1], "x", 1) == 1, "make the pipe readable");
    int epoll = epoll_create1(0);
    TEST_ASSERT(epoll >= 0, "epoll_create1");
    int fds[] = {ready[0], first, second};
    for (int i = 0; i < 3; i++) {
        struct epoll_event event = {.events = EPOLLIN, .data.fd = fds[i]};
        TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_ADD, fds[i], &event) == 0, "add");
    }
    TEST_ASSERT(raise(SIGUSR1) == 0 && raise(SIGUSR2) == 0, "raise");
    int seen[3] = {0};
    for (int wait = 0; wait < 12; wait++) {
        struct epoll_event event;
        TEST_ASSERT(epoll_wait(epoll, &event, 1, 0) == 1, "one ready entry");
        for (int i = 0; i < 3; i++) {
            seen[i] += event.data.fd == fds[i];
        }
    }
    TEST_ASSERT(seen[0] > 0 && seen[1] > 0 && seen[2] > 0, "every ready entry reported");
    take_all(first);
    take_all(second);
    close(ready[0]);
    close(ready[1]);
    TEST_ASSERT(close(epoll) == 0 && close(first) == 0 && close(second) == 0, "close");
}

// A fork child's own signals don't make a signalfd entry it inherited ready, so they don't use up
// the parent's one-shot entry.
static void test_epoll_inherited_by_child(void) {
    sigset_t mask = set_of(SIGUSR1, 0);
    int fd = signalfd(-1, &mask, SFD_NONBLOCK);
    TEST_ASSERT(fd >= 0, "signalfd");
    int epoll = epoll_create1(0);
    TEST_ASSERT(epoll >= 0, "epoll_create1");
    struct epoll_event event = {.events = EPOLLIN | EPOLLONESHOT, .data.fd = fd};
    TEST_ASSERT(epoll_ctl(epoll, EPOLL_CTL_ADD, fd, &event) == 0, "add");
    pid_t child = fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        struct epoll_event child_event;
        struct signalfd_siginfo record;
        if (raise(SIGUSR1) != 0 || epoll_wait(epoll, &child_event, 1, 0) != 0) {
            _exit(1);
        }
        _exit(read(fd, &record, sizeof(record)) == sizeof(record) ? 0 : 2);
    }
    int status;
    TEST_ASSERT(waitpid(child, &status, 0) == child, "waitpid");
    TEST_ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0, "child status");
    sigset_t chld = set_of(SIGCHLD, 0);
    struct timespec zero = {0, 0};
    TEST_ASSERT(sigtimedwait(&chld, NULL, &zero) == SIGCHLD, "SIGCHLD pending");
    TEST_ASSERT(raise(SIGUSR1) == 0, "raise in parent");
    TEST_ASSERT(epoll_events(epoll, 0, fd) == 1, "parent's one-shot");
    take_all(fd);
    TEST_ASSERT(close(epoll) == 0 && close(fd) == 0, "close");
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
    test_epoll_modes();
    test_epoll_wakeup();
    test_epoll_mask_replaced();
    test_epoll_reports_once_to_concurrent_waiters(EPOLLONESHOT);
    test_epoll_reports_once_to_concurrent_waiters(EPOLLET);
    test_epoll_reports_ready_entries_fairly();
    test_epoll_inherited_by_child();
    printf("signalfd tests passed\n");
    return 0;
}
