// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// fsync and fdatasync succeed on regular files and directories, including device directories, fail
// with EINVAL on objects without storage, and fail with EBADF on bad and O_PATH descriptors. An
// optional argument names the directory to test in, instead of `test_dir()`.

#include "helpers.h"

#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/timerfd.h>

static void expect_sync(int fd, const char *what) {
    errno = 0;
    TEST_ASSERT(fsync(fd) == 0, what);
    TEST_ASSERT(fdatasync(fd) == 0, what);
}

static void expect_sync_error(int fd, int error, const char *what) {
    errno = 0;
    expect_errno(fsync(fd), error, what);
    errno = 0;
    expect_errno(fdatasync(fd), error, what);
}

static void check_regular_file(const char *directory) {
    char *path = join_path(directory, "fsync-XXXXXX");
    int fd = mkstemp(path);
    TEST_ASSERT(fd >= 0, "mkstemp");
    TEST_ASSERT(write(fd, "durable", 7) == 7, "write");
    expect_sync(fd, "sync a written file");

    int reader = open(path, O_RDONLY);
    TEST_ASSERT(reader >= 0, "reopen read-only");
    expect_sync(reader, "sync a read-only file");
    char contents[8] = {0};
    TEST_ASSERT(read(reader, contents, sizeof(contents)) == 7, "read back");
    TEST_ASSERT(memcmp(contents, "durable", 7) == 0, "contents");

    int path_only = open(path, O_PATH);
    TEST_ASSERT(path_only >= 0, "open O_PATH file");
    expect_sync_error(path_only, EBADF, "sync an O_PATH file");

    TEST_ASSERT(unlink(path) == 0, "unlink");
    // An unlinked file stays open and syncable.
    expect_sync(fd, "sync an unlinked file");
    TEST_ASSERT(close(fd) == 0 && close(reader) == 0 && close(path_only) == 0, "close");
    free(path);
}

static void check_directory(const char *directory) {
    int fd = open(directory, O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(fd >= 0, "open directory");
    expect_sync(fd, "sync a directory");
    TEST_ASSERT(close(fd) == 0, "close directory");

    fd = open(directory, O_PATH | O_DIRECTORY);
    TEST_ASSERT(fd >= 0, "open O_PATH directory");
    expect_sync_error(fd, EBADF, "sync an O_PATH directory");
    TEST_ASSERT(close(fd) == 0, "close O_PATH directory");

    char *path = join_path(directory, "fsync-dir-XXXXXX");
    TEST_ASSERT(mkdtemp(path) != NULL, "mkdtemp");
    fd = open(path, O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(fd >= 0, "open retained directory");
    TEST_ASSERT(chmod(path, 0) == 0, "remove directory permissions");
    expect_sync(fd, "sync a directory after chmod");
    TEST_ASSERT(chmod(path, 0700) == 0, "restore directory permissions");
    TEST_ASSERT(rmdir(path) == 0, "remove retained directory");
    TEST_ASSERT(mkdir(path, 0700) == 0, "replace retained directory");
    expect_sync(fd, "sync an unlinked directory");
    TEST_ASSERT(close(fd) == 0, "close retained directory");
    TEST_ASSERT(rmdir(path) == 0, "remove replacement directory");
    free(path);
}

static void check_storageless(void) {
    int pipe_fds[2];
    TEST_ASSERT(pipe(pipe_fds) == 0, "pipe");
    expect_sync_error(pipe_fds[0], EINVAL, "sync a pipe read end");
    expect_sync_error(pipe_fds[1], EINVAL, "sync a pipe write end");
    TEST_ASSERT(close(pipe_fds[0]) == 0 && close(pipe_fds[1]) == 0, "close pipe");

    int sockets[2];
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair");
    expect_sync_error(sockets[0], EINVAL, "sync a socket");
    TEST_ASSERT(close(sockets[0]) == 0 && close(sockets[1]) == 0, "close sockets");

    int event = eventfd(0, 0);
    TEST_ASSERT(event >= 0, "eventfd");
    expect_sync_error(event, EINVAL, "sync an eventfd");
    TEST_ASSERT(close(event) == 0, "close eventfd");

    int timer = timerfd_create(CLOCK_MONOTONIC, 0);
    TEST_ASSERT(timer >= 0, "timerfd_create");
    expect_sync_error(timer, EINVAL, "sync a timerfd");
    TEST_ASSERT(close(timer) == 0, "close timerfd");

    int epoll = epoll_create1(0);
    TEST_ASSERT(epoll >= 0, "epoll_create1");
    expect_sync_error(epoll, EINVAL, "sync an epoll instance");
    TEST_ASSERT(close(epoll) == 0, "close epoll");

    int null = open("/dev/null", O_RDWR);
    TEST_ASSERT(null >= 0, "open /dev/null");
    expect_sync_error(null, EINVAL, "sync /dev/null");
    TEST_ASSERT(close(null) == 0, "close /dev/null");

    int proc = open("/proc", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(proc >= 0, "open /proc");
    expect_sync_error(proc, EINVAL, "sync /proc");
    TEST_ASSERT(close(proc) == 0, "close /proc");

    int self = open("/proc/self", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(self >= 0, "open /proc/self");
    expect_sync_error(self, EINVAL, "sync /proc/self");
    TEST_ASSERT(close(self) == 0, "close /proc/self");
}

static void check_device_directories(void) {
    static const char *const directories[] = {"/dev", "/dev/pts"};
    for (size_t i = 0; i < sizeof(directories) / sizeof(directories[0]); i++) {
        int fd = open(directories[i], O_RDONLY | O_DIRECTORY);
        TEST_ASSERT(fd >= 0, directories[i]);
        expect_sync(fd, directories[i]);
        TEST_ASSERT(close(fd) == 0, directories[i]);
    }
}

static void check_bad_descriptors(void) {
    expect_sync_error(-1, EBADF, "sync fd -1");
    int fd = open("/dev/null", O_RDONLY);
    TEST_ASSERT(fd >= 0, "open /dev/null");
    TEST_ASSERT(close(fd) == 0, "close /dev/null");
    expect_sync_error(fd, EBADF, "sync a closed fd");
}

int main(int argc, char **argv) {
    const char *directory = argc > 1 ? argv[1] : test_dir();
    check_regular_file(directory);
    check_directory(directory);
    check_storageless();
    check_device_directories();
    check_bad_descriptors();
    printf("fsync: OK\n");
    return 0;
}
