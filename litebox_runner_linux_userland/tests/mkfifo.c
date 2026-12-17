// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#include "helpers.h"
#include <sys/epoll.h>

static void expect_byte(int fd, char expected) {
    char byte;
    TEST_ASSERT(read(fd, &byte, 1) == 1 && byte == expected, "read expected byte");
}

static void test_endpoints(const char *path) {
    struct stat node, endpoint;
    TEST_ASSERT(stat(path, &node) == 0 && S_ISFIFO(node.st_mode) &&
                    (node.st_mode & 0777) == 0640,
                "FIFO type and masked permissions");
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
    set_handler(SIGALRM, handle_signal, 0);
    // One-shot, as LiteBox does not support periodic interval timers. Disarm the watchdog so
    // that only this timer can interrupt the open.
    alarm(0);
    for (int i = 0; i < 2; ++i) {
        TEST_ASSERT(ualarm(100000, 0) != (useconds_t)-1, "arm interrupt timer");
        int fd = open(path, O_RDONLY);
        int error = errno;
        ualarm(0, 0);
        TEST_ASSERT(fd == -1 && error == EINTR, "interrupt blocking open");
        int reused = dup(metadata);
        TEST_ASSERT(reused == next, "cancelled open releases its reserved descriptor");
        close(reused);
    }
    set_handler(SIGALRM, SIG_DFL, 0);
    alarm(15);
    TEST_ASSERT(open(path, O_WRONLY | O_NONBLOCK) == -1 && errno == ENXIO,
                "neither path-only nor cancelled open counts as a reader");
    close(metadata);
}

static void test_recreate(const char *path, const char *name) {
    int old = open(path, O_RDWR);
    TEST_ASSERT(old >= 0, "read-write open without peer");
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
    TEST_ASSERT(unlink(path) == 0, "unlink open FIFO");
    TEST_ASSERT(open(path, O_RDONLY | O_NONBLOCK) == -1 && errno == ENOENT, "name removed");
    int dir = open(test_dir(), O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(dir >= 0 && mkfifoat(dir, name, 0600) == 0, "recreate relative to directory");
    close(dir);
    int fresh = open(path, O_RDWR | O_NONBLOCK);
    TEST_ASSERT(fresh >= 0, "open replacement");
    TEST_ASSERT(write(old, "x", 1) == 1 && write(fresh, "y", 1) == 1, "write both FIFOs");
    expect_byte(fresh, 'y');
    expect_byte(old, 'x');
    close(fresh);
    close(old);
}

static void test_rendezvous(const char *path, int child_mode) {
    int report[2];
    TEST_ASSERT(pipe(report) == 0, "create progress pipe");
    pid_t child = raw_fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        alarm(10);
        close(report[0]);
        TEST_ASSERT(write(report[1], "s", 1) == 1, "report start");
        int fd = open(path, child_mode);
        TEST_ASSERT(fd >= 0, "blocking child open");
        TEST_ASSERT(write(report[1], "o", 1) == 1, "report open");
        if (child_mode == O_RDONLY) {
            expect_byte(fd, 'p');
        } else {
            TEST_ASSERT(write(fd, "c", 1) == 1, "child write");
        }
        _exit(0);
    }
    close(report[1]);
    expect_byte(report[0], 's');
    struct pollfd progress = {report[0], POLLIN, 0};
    TEST_ASSERT(poll(&progress, 1, 50) == 0, "open waits for opposite endpoint");
    int peer = open(path, child_mode == O_RDONLY ? O_WRONLY : O_RDONLY);
    TEST_ASSERT(peer >= 0, "parent open");
    expect_byte(report[0], 'o');
    if (child_mode == O_RDONLY) {
        TEST_ASSERT(write(peer, "p", 1) == 1, "parent write");
    } else {
        expect_byte(peer, 'c');
    }
    close(peer);
    close(report[0]);
    TEST_ASSERT(reap(child, 1) == 0, "child succeeded");
}

int main(void) {
    alarm(15);
    const char *name = "lb_mkfifo";
    char *path = test_path(name);
    umask(0027);
    TEST_ASSERT(mkfifo(path, 0666) == 0, "create FIFO");
    TEST_ASSERT(mkfifo(path, 0600) == -1 && errno == EEXIST, "duplicate name");
    test_endpoints(path);
    test_interrupt(path);
    test_recreate(path, name);
    test_rendezvous(path, O_RDONLY);
    test_rendezvous(path, O_WRONLY);
    TEST_ASSERT(unlink(path) == 0, "remove FIFO");
    free(path);
    alarm(0);
    return 0;
}
