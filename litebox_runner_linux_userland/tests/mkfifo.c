// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

#include "helpers.h"
#include <sys/epoll.h>

static void expect_byte(int fd, char expected) {
    char byte;
    TEST_ASSERT(read(fd, &byte, 1) == 1 && byte == expected, "read expected byte");
}

static void test_creation(const char *path) {
    char *slash = join_path(path, "");
    expect_errno(mkfifo(slash, 0600), ENOENT, "missing FIFO with trailing slash");
    expect_errno(mknod(slash, S_IFREG | 0400, 0), ENOENT, "missing file with trailing slash");
    TEST_ASSERT(mknod(path, S_IFREG | 0400, 0) == 0, "create read-only regular file");
    struct stat node;
    TEST_ASSERT(stat(path, &node) == 0 && S_ISREG(node.st_mode) &&
                    (node.st_mode & 0777) == 0400 && node.st_uid == geteuid() &&
                    node.st_gid == getegid() && node.st_size == 0,
                "regular file type, mode, owner and size");
    expect_errno(mknod(path, S_IFREG | 0600, 0), EEXIST, "existing regular file");
    expect_errno(mknod(slash, S_IFREG | 0600, 0), EEXIST, "existing file with trailing slash");
    TEST_ASSERT(unlink(path) == 0, "remove regular file");

    if (geteuid() != 0) {
        TEST_ASSERT(mkdir(slash, 0500) == 0, "create nonwritable directory with trailing slash");
        char *child = join_path(path, "child");
        expect_errno(mkfifo(child, 0600), EACCES, "FIFO creation needs parent write access");
        expect_errno(mknod(child, S_IFREG | 0600, 0), EACCES,
                     "file creation needs parent write access");
        free(child);
        TEST_ASSERT(rmdir(path) == 0, "remove directory");
        TEST_ASSERT(mkfifo(path, 0400) == 0, "create read-only FIFO");
        expect_errno(open(path, O_WRONLY | O_NONBLOCK), EACCES, "FIFO denies writer");
        expect_errno(open(path, O_RDONLY | O_TRUNC | O_NONBLOCK), EACCES,
                     "O_TRUNC requires write permission even on a FIFO");
        int held = open(path, O_PATH);
        TEST_ASSERT(held >= 0, "hold read-only FIFO by path");
        char link[64];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", held);
        expect_errno(open(link, O_RDONLY | O_TRUNC | O_NONBLOCK), EACCES,
                     "reopening a FIFO with O_TRUNC requires write permission");
        close(held);
        TEST_ASSERT(unlink(path) == 0, "remove read-only FIFO");
    }
    free(slash);
}

static void test_endpoints(const char *path) {
    struct stat node, endpoint;
    TEST_ASSERT(stat(path, &node) == 0 && S_ISFIFO(node.st_mode) &&
                    (node.st_mode & 0777) == 0640 && node.st_uid == geteuid() &&
                    node.st_gid == getegid(),
                "FIFO type, masked permissions and owner");
    TEST_ASSERT(open(path, O_WRONLY | O_NONBLOCK) == -1 && errno == ENXIO,
                "writer needs a reader");
    int reader = open(path, O_RDONLY | O_NONBLOCK);
    TEST_ASSERT(reader >= 0, "nonblocking reader without writer");
    TEST_ASSERT(fstat(reader, &endpoint) == 0 && S_ISFIFO(endpoint.st_mode) &&
                    endpoint.st_ino == node.st_ino && endpoint.st_dev == node.st_dev,
                "reader refers to FIFO node");
    char byte;
    TEST_ASSERT(read(reader, &byte, 1) == 0, "EOF without writers");
    struct pollfd initial = {reader, POLLIN, 0};
    TEST_ASSERT(poll(&initial, 1, 0) == 0, "no hangup before first writer");
    TEST_ASSERT(lseek(reader, 0, SEEK_SET) == -1 && errno == ESPIPE, "not seekable");

    int writer = open(path, O_WRONLY | O_NONBLOCK);
    int second = open(path, O_RDONLY | O_NONBLOCK);
    int other = open(path, O_WRONLY | O_NONBLOCK);
    TEST_ASSERT(writer >= 0 && second >= 0 && other >= 0, "open multiple endpoints");
    expect_errno(ftruncate(writer, 0), EINVAL, "cannot truncate a FIFO");
    int queue = epoll_create1(0);
    struct epoll_event event = {.events = EPOLLIN};
    TEST_ASSERT(queue >= 0 && epoll_ctl(queue, EPOLL_CTL_ADD, reader, &event) == 0,
                "watch a FIFO with epoll");
    TEST_ASSERT(read(reader, &byte, 1) == -1 && errno == EAGAIN, "empty with writers");
    struct pollfd events[] = {{reader, POLLIN, 0}, {writer, POLLOUT, 0}};
    TEST_ASSERT(poll(events, 2, 0) == 1 && events[1].revents == POLLOUT,
                "only writer ready");
    TEST_ASSERT(write(writer, "a", 1) == 1 && write(other, "b", 1) == 1, "shared stream");
    TEST_ASSERT(epoll_wait(queue, &event, 1, 0) == 1 && event.events == EPOLLIN, "epoll readable");
    close(queue);
    TEST_ASSERT(poll(events, 1, 0) == 1 && events[0].revents == POLLIN, "data ready");
    expect_byte(second, 'a');
    expect_byte(reader, 'b');

    int copy = dup(writer);
    TEST_ASSERT(copy >= 0, "duplicate writer");
    close(writer);
    close(other);
    close(second);
    TEST_ASSERT(read(reader, &byte, 1) == -1 && errno == EAGAIN, "dup keeps writer alive");
    TEST_ASSERT(write(copy, "c", 1) == 1, "write via dup");
    close(copy);
    expect_byte(reader, 'c');
    TEST_ASSERT(poll(events, 1, 0) == 1 && events[0].revents == POLLHUP, "last writer gone");
    TEST_ASSERT(read(reader, &byte, 1) == 0, "EOF after draining");
    int late = open(path, O_RDONLY | O_NONBLOCK);
    events[1] = (struct pollfd){late, POLLIN, 0};
    TEST_ASSERT(late >= 0 && poll(events, 2, 0) == 1 && !events[1].revents,
                "hangup is per open description");
    close(late);
    writer = open(path, O_WRONLY | O_NONBLOCK);
    TEST_ASSERT(writer >= 0 && write(writer, "d", 1) == 1, "writer reconnects");
    close(reader);
    set_handler(SIGPIPE, SIG_IGN, 0);
    TEST_ASSERT(write(writer, "e", 1) == -1 && errno == EPIPE, "last reader gone");
    close(writer);
    reader = open(path, O_RDONLY | O_NONBLOCK);
    TEST_ASSERT(reader >= 0 && read(reader, &byte, 1) == 0, "last close discards unread data");
    close(reader);
}

static void test_interrupt(const char *path) {
    int metadata = open(path, O_PATH);
    TEST_ASSERT(metadata >= 0, "path-only open does not block");
    int next = dup(metadata);
    TEST_ASSERT(next >= 0, "find next available descriptor");
    close(next);
    int ready[2];
    TEST_ASSERT(pipe(ready) == 0, "create interrupt handshake");
    pid_t child = raw_fork();
    TEST_ASSERT(child >= 0, "fork interrupt worker");
    if (child == 0) {
        alarm(10);
        close(ready[0]);
        set_handler(SIGUSR1, handle_signal, 0);
        TEST_ASSERT(write(ready[1], "s", 1) == 1, "ready for interruption");
        for (int i = 0; i < 2; ++i) {
            expect_errno(open(path, O_RDONLY), EINTR, "interrupt blocking open");
            int reused = dup(metadata);
            TEST_ASSERT(reused == next, "cancelled open releases its reserved descriptor");
            close(reused);
        }
        expect_errno(open(path, O_WRONLY | O_NONBLOCK), ENXIO, "cancelled open left no reader");
        _exit(0);
    }
    close(ready[1]);
    struct pollfd progress = {ready[0], POLLIN, 0};
    char start;
    int started = poll(&progress, 1, 5000) == 1 &&
                  read(ready[0], &start, 1) == 1 && start == 's';
    int finished = 0;
    for (int i = 0; started && i < 500; ++i) {
        if (poll(&progress, 1, 10) != 0) {
            finished = (progress.revents & POLLHUP) != 0;
            break;
        }
        if (kill(child, SIGUSR1) != 0 && errno != ESRCH) {
            break;
        }
    }
    close(ready[0]);
    int status = reap(child, finished);
    TEST_ASSERT(started && finished && status == 0, "interrupt worker failed or timed out");
    TEST_ASSERT(open(path, O_WRONLY | O_NONBLOCK) == -1 && errno == ENXIO,
                "neither path-only nor cancelled open counts as a reader");
    close(metadata);
}

static void test_recreate(const char *path) {
    int old = open(path, O_RDWR);
    TEST_ASSERT(old >= 0, "read-write open without peer");
    TEST_ASSERT(write(old, "m", 1) == 1, "queue data before rename");
    char *moved = test_path("lb_mkfifo_moved");
    TEST_ASSERT(rename(path, moved) == 0, "rename open FIFO");
    int reader = open(moved, O_RDONLY | O_NONBLOCK | O_TRUNC);
    TEST_ASSERT(reader >= 0, "open renamed FIFO");
    expect_byte(reader, 'm');
    close(reader);
    char link[64];
    snprintf(link, sizeof(link), "/proc/self/fd/%d", old);
    int reopened = open(link, O_RDONLY | O_NONBLOCK);
    TEST_ASSERT(reopened >= 0, "reopen FIFO through proc");
    int flags = fcntl(reopened, F_GETFL);
    TEST_ASSERT(flags >= 0 && (flags & (O_ACCMODE | O_NONBLOCK)) == (O_RDONLY | O_NONBLOCK),
                "reopened FIFO has independent access and status flags");
    TEST_ASSERT(write(old, "r", 1) == 1, "write to original endpoint");
    expect_byte(reopened, 'r');
    close(reopened);
    TEST_ASSERT(unlink(moved) == 0, "unlink open FIFO");
    TEST_ASSERT(open(moved, O_RDONLY | O_NONBLOCK) == -1 && errno == ENOENT, "name removed");
    free(moved);
    TEST_ASSERT(mkfifo(path, 0600) == 0, "recreate FIFO");
    int fresh = open(path, O_RDWR | O_NONBLOCK);
    TEST_ASSERT(fresh >= 0, "open replacement");
    TEST_ASSERT(write(old, "x", 1) == 1 && write(fresh, "y", 1) == 1, "write both FIFOs");
    expect_byte(fresh, 'y');
    expect_byte(old, 'x');
    close(fresh);
    close(old);
}

static void test_rendezvous(const char *path, int child_mode) {
    pid_t child = raw_fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        alarm(10);
        int fd = open(path, child_mode);
        TEST_ASSERT(fd >= 0, "blocking child open");
        if (child_mode == O_RDONLY) {
            expect_byte(fd, 'p');
        } else {
            TEST_ASSERT(write(fd, "c", 1) == 1, "child write");
        }
        _exit(0);
    }
    int peer = open(path, child_mode == O_RDONLY ? O_WRONLY : O_RDONLY);
    TEST_ASSERT(peer >= 0, "parent open");
    if (child_mode == O_RDONLY) {
        TEST_ASSERT(write(peer, "p", 1) == 1, "parent write");
    } else {
        expect_byte(peer, 'c');
    }
    close(peer);
    TEST_ASSERT(reap(child, 1) == 0, "child succeeded");
}

int main(void) {
    alarm(15);
    const char *name = "lb_mkfifo";
    char *path = test_path(name);
    umask(0027);
    test_creation(path);
    int dir = open(test_dir(), O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(dir >= 0, "open FIFO parent directory");
    TEST_ASSERT(mkfifoat(dir, name, 0666) == 0, "create FIFO relative to directory");
    expect_errno(mkfifoat(dir, name, 0666), EEXIST, "duplicate FIFO name");
    close(dir);
    test_endpoints(path);
    test_interrupt(path);
    test_recreate(path);
    test_rendezvous(path, O_RDONLY);
    test_rendezvous(path, O_WRONLY);
    TEST_ASSERT(unlink(path) == 0, "remove FIFO");
    free(path);
    alarm(0);
    return 0;
}
