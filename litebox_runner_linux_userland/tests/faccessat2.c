// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#include "helpers.h"

#include <sys/epoll.h>

#ifndef SYS_faccessat2
#error SYS_faccessat2 is not defined on this build host
#endif

static long raw_faccessat2(int dirfd, const char *pathname, int mode, int flags) {
    return syscall(SYS_faccessat2, dirfd, pathname, mode, flags);
}

static void expect_faccessat2_ok(int dirfd, const char *pathname, int mode, int flags,
                                 const char *op) {
    errno = 0;
    TEST_ASSERT(raw_faccessat2(dirfd, pathname, mode, flags) == 0, op);
}

static void expect_faccessat2_errno(int dirfd, const char *pathname, int mode, int flags,
                                    int expected_errno, const char *op) {
    errno = 0;
    long ret = raw_faccessat2(dirfd, pathname, mode, flags);
    TEST_ASSERT(ret == -1 && errno == expected_errno, op);
}

static void test_at_fdcwd_success(void) {
    const char *path = test_path("lb_faccessat2_success");
    unlink(path);
    create_test_file(path, 0600);

    expect_faccessat2_ok(AT_FDCWD, path, F_OK, 0,
                         "faccessat2 AT_FDCWD F_OK should succeed");
    expect_faccessat2_ok(AT_FDCWD, path, R_OK | W_OK, 0,
                         "faccessat2 AT_FDCWD R_OK|W_OK should succeed");

    struct stat st;
    TEST_ASSERT(stat(path, &st) == 0, "stat should observe file after faccessat2");

    unlink(path);
}

static void test_accepted_flags_regular_file(void) {
    const char *path = test_path("lb_faccessat2_flags");
    unlink(path);
    create_test_file(path, 0600);

    expect_faccessat2_ok(AT_FDCWD, path, F_OK, AT_EACCESS,
                         "faccessat2 AT_EACCESS should succeed for accessible file");

    // TODO: Add symlink follow/no-follow coverage once LiteBox file systems can
    // distinguish stat and lstat semantics for symlink targets.
    expect_faccessat2_ok(AT_FDCWD, path, F_OK, AT_SYMLINK_NOFOLLOW,
                         "faccessat2 AT_SYMLINK_NOFOLLOW should succeed for regular file");

    unlink(path);
}

static void test_owner_bits_take_precedence(void) {
    const char *other_read_path = test_path("lb_faccessat2_other_read");
    const char *owner_read_path = test_path("lb_faccessat2_owner_read");
    unlink(other_read_path);
    unlink(owner_read_path);
    create_test_file(other_read_path, 0004);
    create_test_file(owner_read_path, 0400);

    expect_faccessat2_errno(AT_FDCWD, other_read_path, R_OK, 0, EACCES,
                            "owner read should not fall through to other read bit");
    expect_faccessat2_errno(AT_FDCWD, other_read_path, R_OK, AT_EACCESS, EACCES,
                            "AT_EACCESS owner read should not fall through to other read bit");
    expect_faccessat2_ok(AT_FDCWD, owner_read_path, R_OK, AT_EACCESS,
                         "AT_EACCESS owner read bit should allow R_OK");

    unlink(other_read_path);
    unlink(owner_read_path);
}

static void test_empty_path_success(void) {
    const char *path = test_path("lb_faccessat2_empty_path");
    unlink(path);
    create_test_file(path, 0400);

    int fd = open(path, O_RDONLY);
    TEST_ASSERT(fd >= 0, "open test file failed");

    expect_faccessat2_ok(fd, "", R_OK, AT_EMPTY_PATH,
                         "faccessat2 AT_EMPTY_PATH R_OK should succeed on fd");
    expect_faccessat2_errno(fd, "", W_OK, AT_EMPTY_PATH, EACCES,
                            "faccessat2 AT_EMPTY_PATH W_OK should fail with EACCES");

    struct stat st;
    TEST_ASSERT(fstat(fd, &st) == 0, "fstat should observe fd after faccessat2");

    close(fd);

    // The file's mode decides, not the handle's open mode.
    fd = open(path, O_PATH);
    TEST_ASSERT(fd >= 0, "open O_PATH test file failed");
    expect_faccessat2_ok(fd, "", R_OK, AT_EMPTY_PATH,
                         "faccessat2 AT_EMPTY_PATH R_OK should succeed on an O_PATH fd");
    close(fd);
    unlink(path);

    fd = open(path, O_CREAT | O_WRONLY, 000);
    TEST_ASSERT(fd >= 0, "create mode 000 test file failed");
    expect_faccessat2_errno(fd, "", W_OK, AT_EMPTY_PATH, EACCES,
                            "faccessat2 AT_EMPTY_PATH W_OK should fail on a writable fd to a "
                            "mode 000 file");
    close(fd);
    unlink(path);
}

// Objects without a file status of their own keep their modes: a root-owned 0600 anonymous inode
// for epoll and 0777 for a Unix socket. As in the other cases, the test runs as a non-root user.
static void test_empty_path_on_objects_without_files(void) {
    int epoll_fd = epoll_create1(0);
    TEST_ASSERT(epoll_fd >= 0, "epoll_create1 failed");
    expect_faccessat2_ok(epoll_fd, "", F_OK, AT_EMPTY_PATH,
                         "faccessat2 AT_EMPTY_PATH F_OK should succeed on an epoll fd");
    expect_faccessat2_errno(epoll_fd, "", R_OK, AT_EMPTY_PATH, EACCES,
                            "faccessat2 AT_EMPTY_PATH R_OK should fail on an epoll fd");
    close(epoll_fd);

    int socket_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    TEST_ASSERT(socket_fd >= 0, "socket(AF_UNIX) failed");
    expect_faccessat2_ok(socket_fd, "", R_OK | W_OK, AT_EMPTY_PATH,
                         "faccessat2 AT_EMPTY_PATH R_OK|W_OK should succeed on a Unix socket");
    close(socket_fd);
}

static void test_missing_path_enoent(void) {
    const char *path = test_path("lb_faccessat2_missing");
    unlink(path);

    expect_faccessat2_errno(AT_FDCWD, path, F_OK, 0, ENOENT,
                            "faccessat2 on a missing path should fail with ENOENT");
}

static void test_mode_permission_denied(void) {
    const char *path = test_path("lb_faccessat2_readonly");
    unlink(path);
    create_test_file(path, 0400);

    expect_faccessat2_errno(AT_FDCWD, path, W_OK, 0, EACCES,
                            "faccessat2 W_OK on read-only file should fail with EACCES");

    errno = 0;
    int fd = open(path, O_RDONLY);
    TEST_ASSERT(fd >= 0, "open should observe that the file still exists");
    close(fd);

    unlink(path);
}

static void test_invalid_mode_einval(void) {
    const char *path = test_path("lb_faccessat2_invalid_mode");
    unlink(path);
    create_test_file(path, 0600);

    expect_faccessat2_errno(AT_FDCWD, path, R_OK | 8, 0, EINVAL,
                            "faccessat2 with invalid mode bits should fail with EINVAL");

    unlink(path);
}

static void test_invalid_flags_einval(void) {
    const char *path = test_path("lb_faccessat2_invalid_flags");
    unlink(path);
    create_test_file(path, 0600);

    expect_faccessat2_errno(AT_FDCWD, path, F_OK, 0x40000000, EINVAL,
                            "faccessat2 with invalid flags should fail with EINVAL");

    unlink(path);
}

int main(void) {
    printf("===== faccessat2 tests =====\n");
    test_at_fdcwd_success();
    test_accepted_flags_regular_file();
    test_owner_bits_take_precedence();
    test_empty_path_success();
    test_empty_path_on_objects_without_files();
    test_missing_path_enoent();
    test_mode_permission_denied();
    test_invalid_mode_einval();
    test_invalid_flags_einval();
    printf("All faccessat2 tests passed.\n");
    return 0;
}
