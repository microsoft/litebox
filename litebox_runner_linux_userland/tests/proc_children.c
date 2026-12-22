// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

// Checks the cursor of /proc/<pid>/task/<pid>/children as the child list changes.

#include "helpers.h"
#include <stdint.h>

// The native sweep creates a PID namespace without remounting /proc, so getpid() and
// fork() need not return the IDs that appear in the file.
static int proc_pid(void) {
    char name[32] = {0};
    TEST_ASSERT(readlink("/proc/self", name, sizeof name - 1) > 0, "read /proc/self");
    return atoi(name);
}

static int fork_child(pid_t *pid) {
    int fds[2];
    TEST_ASSERT(pipe(fds) == 0, "pipe");
    *pid = fork();
    if (*pid == 0) {
        int id = proc_pid();
        _exit(write(fds[1], &id, sizeof id) != sizeof id);
    }
    TEST_ASSERT(*pid > 0, "fork");
    close(fds[1]);
    int id;
    TEST_ASSERT(read(fds[0], &id, sizeof id) == sizeof id && id > 0, "child's procfs PID");
    close(fds[0]);
    return id;
}

int main(void) {
    char path[64], buf[64], expected[64];
    snprintf(path, sizeof path, "/proc/self/task/%d/children", proc_pid());
    int fd = open(path, O_RDONLY);
    int other = open(path, O_RDONLY);
    TEST_ASSERT(fd >= 0 && other >= 0, "open children");
    TEST_ASSERT(pread(fd, buf, sizeof buf, 64) == 0, "read past EOF");
    TEST_ASSERT(lseek(other, INT64_MAX, SEEK_SET) == INT64_MAX, "seek to maximum offset");

    pid_t pid[2];
    int id[2];
    for (int i = 0; i < 2; i++) {
        id[i] = fork_child(&pid[i]);
        int len = snprintf(expected, sizeof expected, "%d ", id[i]);
        if (i == 0) {
            TEST_ASSERT(pread(fd, buf, sizeof buf, 64) == len && !memcmp(buf, expected, len),
                        "resume a pread past EOF");
        }
        TEST_ASSERT(read(fd, buf, sizeof buf) == len && !memcmp(buf, expected, len),
                    "read only the newly added child");
        TEST_ASSERT(read(fd, buf, sizeof buf) == 0, "EOF after the new child");
    }
    TEST_ASSERT(read(other, buf, 1) == -1 && errno == EINVAL &&
                    lseek(other, 0, SEEK_CUR) == INT64_MAX,
                "reject overflow without advancing");
    int len = snprintf(expected, sizeof expected, "%d %d ", id[0], id[1]);
    TEST_ASSERT(pread(fd, buf, sizeof buf, 0) == len && !memcmp(buf, expected, len),
                "read both children");
    TEST_ASSERT(lseek(fd, 1, SEEK_SET) == 1 && read(fd, buf, sizeof buf) == len - 1 &&
                    !memcmp(buf, expected + 1, len - 1),
                "seek into the first PID");

    // Leave both descriptions one byte into the first PID, then reap both children.
    TEST_ASSERT(lseek(fd, 0, SEEK_SET) == 0 && read(fd, buf, 1) == 1, "short read");
    TEST_ASSERT(lseek(other, 0, SEEK_SET) == 0 && read(other, buf, 1) == 1, "second short read");
    for (int i = 0; i < 2; i++) {
        TEST_ASSERT(waitpid(pid[i], NULL, 0) == pid[i], "reap child");
    }
    snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
    int reopened = open(path, O_RDONLY);
    TEST_ASSERT(reopened >= 0 && read(reopened, buf, 1) == 0, "reopen sees no children");
    close(reopened);
    TEST_ASSERT(pread(fd, buf, 0, 0) == 0, "zero-length pread");
    TEST_ASSERT(lseek(fd, 0, SEEK_END) == -1 && errno == EINVAL, "reject SEEK_END");
    len = snprintf(expected, sizeof expected, "%d ", id[0]);
    TEST_ASSERT(read(fd, buf + 1, sizeof buf - 1) == len - 1 && !memcmp(buf, expected, len),
                "finish the partially read PID");
    TEST_ASSERT(pread(fd, buf, sizeof buf, 1) == 0, "pread cannot recover a reaped PID");
    TEST_ASSERT(pread(fd, buf, sizeof buf, 0) == 0, "fresh read sees no children");
    TEST_ASSERT(lseek(other, 0, SEEK_SET) == 0 && lseek(other, 1, SEEK_SET) == 1 &&
                    read(other, buf, sizeof buf) == 0,
                "seeking away and back discards the partially read PID");
    close(other);
    close(fd);
    return 0;
}
