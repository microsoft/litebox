// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: standalone

#include "helpers.h"

static void check_mode(int fd, mode_t mode) {
    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0, "fstat");
    TEST_ASSERT((status.st_mode & 07777) == mode, "mode");
}

static void check_files(void) {
    int fd = open("original", O_CREAT | O_EXCL | O_RDWR, 0600);
    TEST_ASSERT(fd >= 0, "create file");
    TEST_ASSERT(write(fd, "data", 4) == 4, "write file");
    int read_only = open("original", O_RDONLY);
    TEST_ASSERT(read_only >= 0, "open read-only");
    int path_only = open("original", O_PATH);
    TEST_ASSERT(path_only >= 0, "open path-only");
    errno = 0;
    TEST_ASSERT(fchmod(path_only, 0400) == -1 && errno == EBADF, "path-only descriptor");
    TEST_ASSERT(close(path_only) == 0, "close path-only");
    TEST_ASSERT(rename("original", "renamed") == 0, "rename file");
    int replacement = open("original", O_CREAT | O_EXCL | O_RDWR, 0600);
    TEST_ASSERT(replacement >= 0, "create replacement");
    TEST_ASSERT(fchmod(read_only, S_IFREG | 0500) == 0, "chmod renamed file read-only");
    check_mode(fd, 0500);
    check_mode(replacement, 0600);
    TEST_ASSERT(unlink("renamed") == 0, "unlink renamed file");
    int duplicate = dup(read_only);
    TEST_ASSERT(duplicate >= 0, "dup");
    TEST_ASSERT(close(read_only) == 0, "close read-only");
    TEST_ASSERT(fchmod(duplicate, 0200) == 0, "chmod unlinked file");
    check_mode(fd, 0200);
    check_mode(replacement, 0600);
    TEST_ASSERT(fchmod(fd, 0) == 0, "chmod to no permissions");
    check_mode(duplicate, 0);
    TEST_ASSERT(close(duplicate) == 0 && close(replacement) == 0 && close(fd) == 0, "close");
    errno = 0;
    TEST_ASSERT(fchmod(fd, 0600) == -1 && errno == EBADF, "closed descriptor");
    errno = 0;
    TEST_ASSERT(fchmod(-1, 0600) == -1 && errno == EBADF, "invalid descriptor");
    TEST_ASSERT(unlink("original") == 0, "unlink replacement");
}

// Root may change any object's mode; anyone else only their own.
static void check_not_owner(void) {
    int fd = open("/tmp", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(fd >= 0, "open /tmp");
    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0, "fstat /tmp");
    if (geteuid() != 0 && status.st_uid != geteuid()) {
        errno = 0;
        TEST_ASSERT(fchmod(fd, 0777) == -1 && errno == EPERM, "chmod another user's directory");
    }
    TEST_ASSERT(close(fd) == 0, "close /tmp");
}

static void check_read_only(const char *path) {
    int fd = open(path, O_RDONLY);
    TEST_ASSERT(fd >= 0, "open file on read-only mount");
    errno = 0;
    TEST_ASSERT(fchmod(fd, 0777) == -1 && errno == EROFS, "chmod on read-only mount");
    TEST_ASSERT(close(fd) == 0, "close file on read-only mount");
}

static void check_directories(void) {
    TEST_ASSERT(mkdir("directory", 0700) == 0, "create directory");
    int fd = open("directory", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(fd >= 0, "open directory");
    TEST_ASSERT(rename("directory", "renamed-directory") == 0, "rename directory");
    TEST_ASSERT(mkdir("directory", 0700) == 0, "create replacement directory");
    int replacement = open("directory", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(replacement >= 0, "open replacement directory");
    TEST_ASSERT(fchmod(fd, 0500) == 0, "chmod renamed directory");
    check_mode(fd, 0500);
    check_mode(replacement, 0700);
    TEST_ASSERT(rmdir("renamed-directory") == 0, "remove renamed directory");
    TEST_ASSERT(fchmod(fd, 0700) == 0, "chmod removed directory");
    check_mode(fd, 0700);
    check_mode(replacement, 0700);
    TEST_ASSERT(close(fd) == 0 && close(replacement) == 0, "close directories");
    TEST_ASSERT(rmdir("directory") == 0, "remove replacement directory");
}

// Usage: fchmod [base-directory [file-on-read-only-mount]]
int main(int argc, char **argv) {
    char dir[4096];
    enter_test_dir(argc, argv, "lb-fchmod", dir, sizeof(dir));
    check_not_owner();
    check_files();
    check_directories();
    if (argc > 2) {
        check_read_only(argv[2]);
    }
    TEST_ASSERT(chdir("/") == 0 && rmdir(dir) == 0, "remove working directory");
    puts("fchmod: OK");
    return 0;
}
