// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: requires-broker = "the broker driver verifies that explicit descriptor closes reach the broker"

#include "helpers.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <unistd.h>

static ssize_t sys_sendfile(int out_fd, int in_fd, off_t *offset, size_t count) {
    return (ssize_t)syscall(SYS_sendfile, out_fd, in_fd, offset, count);
}

static int expect_eagain_read(int fd) {
    uint64_t value = 0;
    errno = 0;
    if (read(fd, &value, sizeof(value)) != -1) {
        return 1;
    }
    return errno == EAGAIN ? 0 : 2;
}

static int expect_ebadf_read(int fd) {
    uint64_t value = 0;
    errno = 0;
    if (read(fd, &value, sizeof(value)) != -1) {
        return 1;
    }
    return errno == EBADF ? 0 : 2;
}

static int write_value(int fd, uint64_t value) {
    return write(fd, &value, sizeof(value)) == sizeof(value) ? 0 : 1;
}

static int expect_ebadf_write(int fd, uint64_t value) {
    errno = 0;
    if (write(fd, &value, sizeof(value)) != -1) {
        return 1;
    }
    return errno == EBADF ? 0 : 2;
}

static int read_value(int fd, uint64_t expected) {
    uint64_t value = 0;
    if (read(fd, &value, sizeof(value)) != sizeof(value)) {
        return 1;
    }
    return value == expected ? 0 : 2;
}

static int expect_poll_events(int fd, short expected) {
    struct pollfd poll_fd = {
        .fd = fd,
        .events = POLLIN | POLLOUT,
    };
    errno = 0;
    int ready = poll(&poll_fd, 1, 0);
    if (ready < 0) {
        return 1;
    }
    if ((poll_fd.revents & (POLLIN | POLLOUT)) != expected) {
        return 2;
    }
    return 0;
}

static int expect_eagain_write(int fd, uint64_t value) {
    errno = 0;
    if (write(fd, &value, sizeof(value)) != -1) {
        return 1;
    }
    return errno == EAGAIN ? 0 : 2;
}

static int clear_nonblock_with_ioctl(int fd) {
    int nonblock = 0;
    return ioctl(fd, FIONBIO, &nonblock) == 0 ? 0 : 1;
}

static int expect_nonblock(int fd, int expected) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        return 1;
    }
    return ((flags & O_NONBLOCK) != 0) == expected ? 0 : 2;
}

static int expect_cloexec(int fd, int expected) {
    int flags = fcntl(fd, F_GETFD);
    if (flags < 0) {
        return 1;
    }
    return ((flags & FD_CLOEXEC) != 0) == expected ? 0 : 2;
}

static int expect_ebadf_close(int fd) {
    errno = 0;
    if (close(fd) != -1) {
        return 1;
    }
    return errno == EBADF ? 0 : 2;
}

static int expect_close(int fd) {
    return close(fd) == 0 ? 0 : 1;
}

struct read_thread_args {
    int fd;
    uint64_t expected;
    int result;
};

static void *read_thread(void *arg) {
    struct read_thread_args *args = arg;
    args->result = read_value(args->fd, args->expected);
    return NULL;
}

struct write_thread_args {
    int fd;
    uint64_t value;
    int result;
};

static void *write_thread(void *arg) {
    struct write_thread_args *args = arg;
    args->result = write_value(args->fd, args->value);
    return NULL;
}

static int join_thread(pthread_t thread) {
    return pthread_join(thread, NULL) == 0 ? 0 : 1;
}

static int test_blocking_read_wakeup(void) {
    int fd = eventfd(0, EFD_NONBLOCK);
    if (fd < 0) {
        return 1;
    }
    if (fcntl(fd, F_SETFL, 0) != 0) {
        return 2;
    }

    struct read_thread_args args = {
        .fd = fd,
        .expected = 5,
        .result = -1,
    };
    pthread_t thread;
    if (pthread_create(&thread, NULL, read_thread, &args) != 0) {
        return 3;
    }
    usleep(10000);
    if (write_value(fd, 5) != 0) {
        return 4;
    }
    if (join_thread(thread) != 0 || args.result != 0) {
        return 5;
    }
    return expect_close(fd) == 0 ? 0 : 6;
}

static int test_blocking_write_wakeup(void) {
    int fd = eventfd(0, 0);
    if (fd < 0) {
        return 1;
    }
    if (write_value(fd, UINT64_MAX - 1) != 0) {
        return 2;
    }

    struct write_thread_args args = {
        .fd = fd,
        .value = 1,
        .result = -1,
    };
    pthread_t thread;
    if (pthread_create(&thread, NULL, write_thread, &args) != 0) {
        return 3;
    }
    usleep(10000);
    if (read_value(fd, UINT64_MAX - 1) != 0) {
        return 4;
    }
    if (join_thread(thread) != 0 || args.result != 0) {
        return 5;
    }
    if (read_value(fd, 1) != 0) {
        return 6;
    }
    return expect_close(fd) == 0 ? 0 : 7;
}

static void test_writev(void) {
    int fd = eventfd(0, EFD_NONBLOCK);
    TEST_ASSERT(fd >= 0, "eventfd for writev");
    uint64_t words[] = {2, 3, 5};
    struct iovec iovs[] = {{&words[0], 8}, {&words[1], 8}, {&words[2], 8}};
    TEST_ASSERT(writev(fd, iovs, 3) == 24, "writev must write all three words");
    TEST_ASSERT(read_value(fd, 10) == 0, "writev counter sum");

    words[0] = UINT64_MAX - 2;
    TEST_ASSERT(writev(fd, iovs, 3) == 8, "writev must stop at the first overflowing word");
    TEST_ASSERT(read_value(fd, UINT64_MAX - 2) == 0, "writev must apply words in order");

    words[0] = 2;
    iovs[1].iov_len = 0;
    TEST_ASSERT(writev(fd, iovs, 3) == 16, "writev must skip an empty iovec");
    TEST_ASSERT(read_value(fd, 7) == 0, "writev counter after an empty iovec");
    iovs[1].iov_len = 4;
    TEST_ASSERT(writev(fd, iovs, 3) == 8, "writev must stop at a short iovec");
    TEST_ASSERT(read_value(fd, 2) == 0, "short iovecs must not contribute to the counter");
    iovs[0].iov_len = 4;
    TEST_ASSERT(writev(fd, iovs, 2) == -1 && errno == EINVAL,
                "short iovecs must not be joined into a word");
    TEST_ASSERT(close(fd) == 0, "close writev eventfd");
}

struct writev_thread_args {
    int fd;
    ssize_t written;
};

static void *blocked_writev(void *arg) {
    struct writev_thread_args *args = arg;
    uint64_t words[] = {UINT64_MAX - 1, 1};
    struct iovec iovs[] = {{&words[0], 8}, {&words[1], 8}};
    args->written = writev(args->fd, iovs, 2);
    return NULL;
}

static void noop_signal_handler(int signal) {
    (void)signal;
}

static void test_interrupted_writev(void) {
    struct sigaction action = {.sa_handler = noop_signal_handler};
    sigemptyset(&action.sa_mask);
    TEST_ASSERT(sigaction(SIGUSR1, &action, NULL) == 0, "install writev interrupt handler");

    int fd = eventfd(0, 0);
    TEST_ASSERT(fd >= 0, "eventfd for blocking writev");
    struct writev_thread_args args = {.fd = fd, .written = -1};
    pthread_t thread;
    TEST_ASSERT(pthread_create(&thread, NULL, blocked_writev, &args) == 0, "start writev thread");
    struct pollfd poll_fd = {.fd = fd, .events = POLLIN};
    TEST_ASSERT(poll(&poll_fd, 1, 5000) == 1 && (poll_fd.revents & POLLIN),
                "the first writev word must be applied before the second blocks");
    TEST_ASSERT(pthread_kill(thread, SIGUSR1) == 0, "interrupt blocked writev");
    TEST_ASSERT(pthread_join(thread, NULL) == 0 && args.written == 8,
                "interrupted writev must return the bytes already written");
    TEST_ASSERT(read_value(fd, UINT64_MAX - 1) == 0, "blocked word must not be added");
    TEST_ASSERT(close(fd) == 0, "close blocking writev eventfd");
}

static int test_epoll_wakeup(void) {
    int fd = eventfd(0, 0);
    if (fd < 0) {
        return 1;
    }
    int epoll_fd = epoll_create1(0);
    if (epoll_fd < 0) {
        return 2;
    }
    struct epoll_event event = {
        .events = EPOLLIN,
        .data.fd = fd,
    };
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &event) != 0) {
        return 3;
    }
    if (write_value(fd, 1) != 0) {
        return 4;
    }
    struct epoll_event ready;
    int ready_count = epoll_wait(epoll_fd, &ready, 1, 1000);
    if (ready_count != 1 || ready.data.fd != fd || (ready.events & EPOLLIN) == 0) {
        return 5;
    }
    if (read_value(fd, 1) != 0) {
        return 6;
    }
    if (epoll_wait(epoll_fd, &ready, 1, 0) != 0) {
        return 7;
    }
    if (expect_close(epoll_fd) != 0) {
        return 8;
    }
    return expect_close(fd) == 0 ? 0 : 9;
}

static int test_sendfile_in_fd(void) {
    int fd = eventfd(7, 0);
    if (fd < 0) {
        return 1;
    }
    char *dst_path = test_path("lb_eventfd_sendfile_dst");
    int dst = open(dst_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (dst < 0) {
        return 2;
    }

    errno = 0;
    if (sys_sendfile(dst, fd, NULL, 4) != -1 || errno != EINVAL) {
        return 3;
    }

    off_t off = 0;
    errno = 0;
    if (sys_sendfile(dst, fd, &off, 4) != -1 || errno != ESPIPE) {
        return 4;
    }

    if (expect_close(dst) != 0) {
        return 5;
    }
    unlink(dst_path);
    return expect_close(fd) == 0 ? 0 : 6;
}

static int test_cloexec_flag(void) {
    int fd = eventfd(0, EFD_CLOEXEC);
    if (fd < 0) {
        return 1;
    }
    if (expect_cloexec(fd, 1) != 0) {
        return 2;
    }
    if (fcntl(fd, F_SETFD, 0) != 0) {
        return 3;
    }
    if (expect_cloexec(fd, 0) != 0) {
        return 4;
    }
    return expect_close(fd) == 0 ? 0 : 5;
}

int main(void) {
    alarm(10);

    int fd = eventfd(0, EFD_NONBLOCK);
    if (fd < 0) {
        return 10;
    }
    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0 && status.st_mode == (S_IRUSR | S_IWUSR),
                "eventfd fstat must report an anonymous inode with owner read/write mode");
    uint32_t short_word = 0;
    TEST_ASSERT(write(fd, &short_word, sizeof(short_word)) == -1 && errno == EINVAL,
                "eventfd write shorter than one word must fail");
    if (expect_poll_events(fd, POLLOUT) != 0) {
        return 11;
    }
    if (expect_eagain_read(fd) != 0) {
        return 12;
    }
    if (write_value(fd, 3) != 0) {
        return 13;
    }
    if (expect_poll_events(fd, POLLIN | POLLOUT) != 0) {
        return 14;
    }
    if (read_value(fd, 3) != 0) {
        return 15;
    }
    if (expect_poll_events(fd, POLLOUT) != 0) {
        return 16;
    }
    if (write_value(fd, 2) != 0) {
        return 17;
    }
    if (write_value(fd, 5) != 0) {
        return 18;
    }
    if (read_value(fd, 7) != 0) {
        return 19;
    }
    if (write_value(fd, 9) != 0) {
        return 20;
    }
    if (read_value(fd, 9) != 0) {
        return 21;
    }
    if (write_value(fd, 11) != 0) {
        return 22;
    }
    if (read_value(fd, 11) != 0) {
        return 23;
    }
    if (expect_eagain_read(fd) != 0) {
        return 24;
    }
    uint64_t invalid = UINT64_MAX;
    errno = 0;
    if (write(fd, &invalid, sizeof(invalid)) != -1 || errno != EINVAL) {
        return 25;
    }
    if (write_value(fd, UINT64_MAX - 1) != 0) {
        return 26;
    }
    if (expect_poll_events(fd, POLLIN) != 0) {
        return 27;
    }
    if (expect_eagain_write(fd, 1) != 0) {
        return 28;
    }
    if (read_value(fd, UINT64_MAX - 1) != 0) {
        return 29;
    }
    if (expect_poll_events(fd, POLLOUT) != 0) {
        return 30;
    }
    if (expect_close(fd) != 0) {
        return 120;
    }

    int ioctl_toggle_fd = eventfd(1, EFD_NONBLOCK);
    if (ioctl_toggle_fd < 0) {
        return 31;
    }
    if (clear_nonblock_with_ioctl(ioctl_toggle_fd) != 0) {
        return 32;
    }
    if (read_value(ioctl_toggle_fd, 1) != 0) {
        return 33;
    }
    if (expect_close(ioctl_toggle_fd) != 0) {
        return 121;
    }

    int semaphore_fd = eventfd(0, EFD_NONBLOCK | EFD_SEMAPHORE);
    if (semaphore_fd < 0) {
        return 40;
    }
    if (expect_poll_events(semaphore_fd, POLLOUT) != 0) {
        return 41;
    }
    if (write_value(semaphore_fd, 3) != 0) {
        return 42;
    }
    if (expect_poll_events(semaphore_fd, POLLIN | POLLOUT) != 0) {
        return 43;
    }
    if (read_value(semaphore_fd, 1) != 0) {
        return 44;
    }
    if (expect_poll_events(semaphore_fd, POLLIN | POLLOUT) != 0) {
        return 45;
    }
    if (read_value(semaphore_fd, 1) != 0) {
        return 46;
    }
    if (read_value(semaphore_fd, 1) != 0) {
        return 47;
    }
    if (expect_poll_events(semaphore_fd, POLLOUT) != 0) {
        return 48;
    }
    if (expect_eagain_read(semaphore_fd) != 0) {
        return 49;
    }
    if (expect_close(semaphore_fd) != 0) {
        return 122;
    }

    int dup_source_fd = eventfd(0, EFD_NONBLOCK);
    if (dup_source_fd < 0) {
        return 60;
    }
    int dup_fd = dup(dup_source_fd);
    if (dup_fd < 0) {
        return 61;
    }
    if (write_value(dup_source_fd, 7) != 0) {
        return 62;
    }
    if (read_value(dup_fd, 7) != 0) {
        return 63;
    }
    if (expect_close(dup_source_fd) != 0) {
        return 123;
    }
    if (expect_ebadf_write(dup_source_fd, 1) != 0) {
        return 64;
    }
    if (write_value(dup_fd, 3) != 0) {
        return 65;
    }
    if (read_value(dup_fd, 3) != 0) {
        return 66;
    }
    if (expect_close(dup_fd) != 0) {
        return 124;
    }
    if (expect_ebadf_close(dup_fd) != 0) {
        return 67;
    }
    if (expect_ebadf_read(dup_fd) != 0) {
        return 68;
    }

    int close_original_fd = eventfd(0, EFD_NONBLOCK);
    if (close_original_fd < 0) {
        return 70;
    }
    int close_dup_fd = dup(close_original_fd);
    if (close_dup_fd < 0) {
        return 71;
    }
    if (expect_close(close_dup_fd) != 0) {
        return 125;
    }
    if (write_value(close_original_fd, 5) != 0) {
        return 72;
    }
    if (read_value(close_original_fd, 5) != 0) {
        return 73;
    }
    if (expect_close(close_original_fd) != 0) {
        return 126;
    }

    int dup2_source_fd = eventfd(0, EFD_NONBLOCK);
    int dup2_replaced_fd = eventfd(0, EFD_NONBLOCK);
    if (dup2_source_fd < 0 || dup2_replaced_fd < 0) {
        return 80;
    }
    if (dup2(dup2_source_fd, dup2_replaced_fd) != dup2_replaced_fd) {
        return 81;
    }
    if (expect_close(dup2_source_fd) != 0) {
        return 127;
    }
    if (write_value(dup2_replaced_fd, 11) != 0) {
        return 82;
    }
    if (read_value(dup2_replaced_fd, 11) != 0) {
        return 83;
    }
    if (expect_close(dup2_replaced_fd) != 0) {
        return 128;
    }

    int status_fd = eventfd(0, EFD_NONBLOCK);
    if (status_fd < 0) {
        return 100;
    }
    int status_dup_fd = dup(status_fd);
    if (status_dup_fd < 0) {
        return 101;
    }
    if (expect_nonblock(status_fd, 1) != 0 || expect_nonblock(status_dup_fd, 1) != 0) {
        return 102;
    }
    if (fcntl(status_dup_fd, F_SETFL, 0) != 0) {
        return 103;
    }
    if (expect_nonblock(status_fd, 0) != 0 || expect_nonblock(status_dup_fd, 0) != 0) {
        return 104;
    }
    if (fcntl(status_fd, F_SETFL, O_NONBLOCK) != 0) {
        return 105;
    }
    if (expect_nonblock(status_fd, 1) != 0 || expect_nonblock(status_dup_fd, 1) != 0) {
        return 106;
    }
    if (expect_eagain_read(status_fd) != 0) {
        return 107;
    }
    if (expect_close(status_fd) != 0) {
        return 129;
    }
    if (expect_close(status_dup_fd) != 0) {
        return 130;
    }

    if (test_blocking_read_wakeup() != 0) {
        return 140;
    }
    if (test_blocking_write_wakeup() != 0) {
        return 141;
    }
    test_writev();
    test_interrupted_writev();
    if (test_epoll_wakeup() != 0) {
        return 142;
    }
    if (test_sendfile_in_fd() != 0) {
        return 143;
    }
    if (test_cloexec_flag() != 0) {
        return 144;
    }

    alarm(0);
    return 0;
}
