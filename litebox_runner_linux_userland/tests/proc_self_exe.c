// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "helpers.h"

static char original[PATH_MAX];

static void check_executable(const char *expected) {
    char path[PATH_MAX];
    ssize_t length = readlink("/proc/self/exe", path, sizeof path);
    TEST_ASSERT(length == (ssize_t)strlen(expected) && memcmp(path, expected, length) == 0,
                "readlink /proc/self/exe");
    int proc = open("/proc/self", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(proc >= 0, "open /proc/self");
    length = readlinkat(proc, "exe", path, sizeof path);
    TEST_ASSERT(length == (ssize_t)strlen(expected) && memcmp(path, expected, length) == 0,
                "readlinkat exe");
    TEST_ASSERT(close(proc) == 0, "close /proc/self");
    char short_path[4];
    TEST_ASSERT(readlink("/proc/self/exe", short_path, sizeof short_path) == sizeof short_path &&
                    memcmp(short_path, expected, sizeof short_path) == 0,
                "truncated readlink");
    // Like Linux, the size is checked before the path is looked up.
    errno = 0;
    TEST_ASSERT(readlink("/proc/self/exe", path, 0) == -1 && errno == EINVAL, "empty readlink");
    errno = 0;
    TEST_ASSERT(readlink("/missing-link", path, 0) == -1 && errno == EINVAL,
                "empty readlink of a missing path");
    // The size is an `int`, so negative sizes and those whose low 32 bits are zero are invalid.
    // The raw syscall bypasses glibc's checks of the size.
    const unsigned long invalid_sizes[] = {(unsigned long)-1, (unsigned long)INT_MIN, 1UL << 32};
    for (size_t i = 0; i < sizeof invalid_sizes / sizeof invalid_sizes[0]; i++) {
        errno = 0;
        TEST_ASSERT(syscall(SYS_readlinkat, AT_FDCWD, "/proc/self/exe", path, invalid_sizes[i]) ==
                            -1 &&
                        errno == EINVAL,
                    "readlinkat with an invalid size");
    }
}

static void *check_thread(void *unused) {
    (void)unused;
    check_executable(original);
    return NULL;
}

// Forks a child that checks the executable, enters `directory`, and runs `path`.
static void fork_exec(const char *directory, const char *path, const char *mode,
                      const char *first, const char *second) {
    pid_t child = fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        check_executable(original);
        TEST_ASSERT(chdir(directory) == 0, "chdir");
        execl(path, "not-the-executable-path", mode, first, second, NULL);
        TEST_ASSERT(0, "execl");
    }
    TEST_ASSERT(reap(child, 1) == 0, "child failed");
    check_executable(original);
}

int main(int argc, char **argv) {
    // Bounds a hung fork, exec or wait; a pending alarm survives exec.
    alarm(30);
    if (argc == 3 && strcmp(argv[1], "after-exec") == 0) {
        check_executable(argv[2]);
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "rename-directory") == 0) {
        TEST_ASSERT(rename(argv[2], argv[3]) == 0, "rename");
        char *renamed = join_path(argv[3], "program");
        check_executable(renamed);
        pid_t child = fork();
        TEST_ASSERT(child >= 0, "fork");
        if (child == 0) {
            check_executable(renamed);
            _exit(0);
        }
        TEST_ASSERT(reap(child, 1) == 0, "child failed");
        TEST_ASSERT(unlink(renamed) == 0, "unlink running executable");
        struct stat st;
        TEST_ASSERT(stat("/proc/self/exe", &st) == 0 && st.st_nlink == 0,
                    "unlinked executable has no links");
        int fd = open("/proc/self/exe", O_RDONLY);
        TEST_ASSERT(fd >= 0, "reopen unlinked executable");
        TEST_ASSERT(fstat(fd, &st) == 0 && st.st_nlink == 0, "reopened executable has no links");
        TEST_ASSERT(close(fd) == 0, "close reopened executable");
        return 0;
    }
    ssize_t length = readlink("/proc/self/exe", original, sizeof original - 1);
    TEST_ASSERT(length > 0, "readlink /proc/self/exe");
    original[length] = '\0';
    TEST_ASSERT(original[0] == '/' && strstr(original, "proc_self_exe") != NULL,
                "executable path");
    // The executable's name has no symbolic links, so expect the directory's resolved name.
    char *directory = realpath(test_dir(), NULL);
    TEST_ASSERT(directory != NULL, "realpath");

    pthread_t thread;
    TEST_ASSERT(pthread_create(&thread, NULL, check_thread, NULL) == 0, "pthread_create");
    TEST_ASSERT(pthread_join(thread, NULL) == 0, "pthread_join");
    errno = 0;
    TEST_ASSERT(execl("/missing-executable", "missing", NULL) == -1 && errno == ENOENT,
                "exec of a missing file");
    check_executable(original);

    char *link = join_path(directory, "exe-link");
    TEST_ASSERT(symlink(original, link) == 0, "symlink");
    fork_exec(directory, link, "after-exec", original, NULL);

    char *copy = join_path(directory, "exe-copy");
    copy_to_new_file(original, copy, 0755);
    fork_exec(directory, "./exe-copy", "after-exec", copy, NULL);

    char *from = join_path(directory, "exe-dir");
    char *to = join_path(directory, "exe-renamed");
    TEST_ASSERT(mkdir(from, 0755) == 0, "mkdir");
    char *program = join_path(from, "program");
    copy_to_new_file(original, program, 0755);
    fork_exec(from, "./program", "rename-directory", from, to);
    puts("proc-self-exe: OK");
    return 0;
}
