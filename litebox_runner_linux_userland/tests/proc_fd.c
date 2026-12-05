// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#include "helpers.h"

#include <dirent.h>
#include <stdint.h>

#define FD_DIR "/proc/self/fd"
enum { DUP_FD = 200, OTHER_DUP_FD = 201, FD_LIMIT = 256 };

struct linux_dirent64 {
    uint64_t ino;
    int64_t off;
    unsigned short reclen;
    unsigned char type;
    char name[];
} __attribute__((packed));

static void snapshot(int dir, uint64_t inodes[FD_LIMIT], int close_dups) {
    TEST_ASSERT(lseek(dir, 0, SEEK_SET) == 0, "rewind fd directory");
    memset(inodes, 0, FD_LIMIT * sizeof(*inodes));
    for (;;) {
        char buffer[32]; // Room for exactly one entry.
        long n = syscall(SYS_getdents64, dir, buffer, sizeof(buffer));
        if (n == 0)
            break;
        struct linux_dirent64 *entry = (struct linux_dirent64 *)buffer;
        TEST_ASSERT(n > (long)sizeof(*entry) && n <= (long)sizeof(buffer) &&
                        entry->reclen == n && memchr(entry->name, '\0', n - sizeof(*entry)),
                    "get one complete directory entry");
        if (strcmp(entry->name, ".") == 0 || strcmp(entry->name, "..") == 0)
            continue;
        TEST_ASSERT(entry->type == DT_LNK && entry->ino != 0, "get fd symlink with an inode");
        char *end;
        long fd = strtol(entry->name, &end, 10);
        TEST_ASSERT(end != entry->name && *end == '\0' && fd >= 0 && fd < FD_LIMIT &&
                        inodes[fd] == 0,
                    "each fd is listed once by number");
        inodes[fd] = entry->ino;
        if (close_dups && (fd == DUP_FD || fd == OTHER_DUP_FD))
            TEST_ASSERT(close(fd) == 0, "close the fd just enumerated");
    }
}

static void check_link(int dir, const char *path, const char *target, uint64_t ino) {
    char buffer[128];
    ssize_t n = readlinkat(dir, path, buffer, sizeof(buffer));
    TEST_ASSERT(n == (ssize_t)strlen(target) && memcmp(buffer, target, n) == 0, "read fd link");
    struct stat status;
    TEST_ASSERT(fstatat(dir, path, &status, AT_SYMLINK_NOFOLLOW) == 0 &&
                    status.st_mode == (S_IFLNK | 0700) && status.st_ino == ino,
                "lstat agrees with listing");
}

int main(void) {
    int dir = open(FD_DIR, O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(dir >= 0 && dir < FD_LIMIT, "open own fd directory");
    uint64_t before[FD_LIMIT], after[FD_LIMIT], during[FD_LIMIT];
    snapshot(dir, before, 0);
    TEST_ASSERT(before[dir] && !before[DUP_FD] && !before[OTHER_DUP_FD], "initial fd listing");

    const char *file_path = "/tmp/proc-fd-file";
    int fd = open(file_path, O_CREAT | O_EXCL | O_RDWR, 0600);
    TEST_ASSERT(fd >= 0 && fd < FD_LIMIT && !before[fd], "open file");
    snapshot(dir, after, 0);
    TEST_ASSERT(after[fd], "opened fd appears in listing");
    before[fd] = after[fd];
    TEST_ASSERT(memcmp(before, after, sizeof(before)) == 0, "only the new fd was added");
    TEST_ASSERT(dup2(fd, DUP_FD) == DUP_FD && dup2(fd, OTHER_DUP_FD) == OTHER_DUP_FD,
                "duplicate to sparse numbers");
    int pipefd[2];
    TEST_ASSERT(pipe(pipefd) == 0 && pipefd[0] < FD_LIMIT && pipefd[1] < FD_LIMIT, "create pipe");
    snapshot(dir, after, 0);
    TEST_ASSERT(after[DUP_FD] && after[OTHER_DUP_FD] && after[fd] == before[fd] &&
                    after[DUP_FD] != after[fd] && after[DUP_FD] != after[OTHER_DUP_FD],
                "dup2 adds distinct entries without changing the existing inode");

    char path[64];
    pid_t parent = getpid();
    snprintf(path, sizeof(path), "/proc/%d/fd/%d", parent, fd);
    check_link(AT_FDCWD, path, file_path, after[fd]);
    struct stat status;
    expect_errno(stat(path, &status), ENOENT, "broker cannot follow fd link");
    expect_errno(open(path, O_RDONLY), ENOENT, "cannot open through fd link");
    expect_errno(open(path, O_NOFOLLOW), ENOENT, "cannot open fd link without following");
    expect_errno(open(path, O_PATH | O_NOFOLLOW), ENOENT, "cannot open fd link as O_PATH");
    snprintf(path, sizeof(path), "%d", pipefd[0]);
    check_link(dir, path, "pipe:[0]", after[pipefd[0]]);

    pid_t child = fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        char buffer[32];
        snprintf(path, sizeof(path), "/proc/%d/fd/%d", parent, fd);
        expect_errno(readlink(path, buffer, sizeof(buffer)), EACCES, "another process's fd link");
        expect_errno(lstat(path, &status), EACCES, "stat another process's fd link");
        snprintf(path, sizeof(path), "/proc/%d/fd", parent);
        expect_errno(open(path, O_RDONLY | O_DIRECTORY), EACCES, "another process's fd directory");
        TEST_ASSERT(lseek(dir, 0, SEEK_SET) == 0 &&
                        syscall(SYS_getdents64, dir, buffer, sizeof(buffer)) > 0,
                    "enumerate a parent's inherited fd directory");
        _exit(0);
    }
    int child_status;
    TEST_ASSERT(waitpid(child, &child_status, 0) == child && child_status == 0, "child checks");

    child = vfork();
    if (child == 0)
        _exit(open("//proc/./self/fd/", O_RDONLY | O_DIRECTORY) == -1 && errno == ENOENT ? 0 : 1);
    TEST_ASSERT(child > 0 && waitpid(child, &child_status, 0) == child && child_status == 0,
                "vfork child cannot open the parent's fd directory via self");

    snapshot(dir, during, 1);
    TEST_ASSERT(memcmp(during, after, sizeof(during)) == 0, "closing entries did not skip any");
    TEST_ASSERT(close(fd) == 0, "close file");
    snapshot(dir, during, 0);
    after[DUP_FD] = after[OTHER_DUP_FD] = after[fd] = 0;
    TEST_ASSERT(memcmp(during, after, sizeof(during)) == 0, "only closed fds disappeared");
    TEST_ASSERT(close(dir) == 0 && close(pipefd[0]) == 0 && close(pipefd[1]) == 0 &&
                    unlink(file_path) == 0,
                "cleanup");
    puts("proc fd ok");
    return 0;
}
