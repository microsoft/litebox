// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the dedicated driver checks the procfs descriptor listing"

#include "helpers.h"

#include <dirent.h>
#include <stdint.h>
#include <sys/eventfd.h>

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

static int open_path_only(int dir, int fd) {
    char path[32], original[64], reopened[64], byte;
    snprintf(path, sizeof(path), "%d", fd);
    ssize_t n = readlinkat(dir, path, original, sizeof(original));
    int held = openat(dir, path, O_PATH | O_NONBLOCK);
    struct stat before, after;
    TEST_ASSERT(held >= 0 && fcntl(held, F_GETFL) == O_PATH && fstat(fd, &before) == 0 &&
                    fstat(held, &after) == 0 && before.st_dev == after.st_dev &&
                    before.st_ino == after.st_ino && before.st_mode == after.st_mode,
                "path-only reopen preserves status without taking I/O flags");
    expect_errno(read(held, &byte, 1), EBADF, "path-only reopen cannot read");
    expect_errno(openat(held, "child", O_PATH), ENOTDIR, "path-only non-file is not a directory");
    snprintf(path, sizeof(path), "%d", held);
    TEST_ASSERT(n > 0 && readlinkat(dir, path, reopened, sizeof(reopened)) == n &&
                    memcmp(original, reopened, (size_t)n) == 0,
                "the path-only descriptor has the same procfs label");
    return held;
}

static void check_dev_fd(void) {
    char path[64];
    struct stat st;
    TEST_ASSERT(lstat("/dev/fd", &st) == 0 && S_ISLNK(st.st_mode) &&
                    readlink("/dev/fd", path, sizeof(path)) == sizeof(FD_DIR) - 1 &&
                    memcmp(path, FD_DIR, sizeof(FD_DIR) - 1) == 0 &&
                    stat("/dev/fd", &st) == 0 && S_ISDIR(st.st_mode),
                "/dev/fd links to the caller's descriptor directory");

    int ends[2];
    TEST_ASSERT(pipe(ends) == 0, "create pipe to reopen");
    snprintf(path, sizeof(path), "/dev/fd/%d", ends[0]);
    int reader = open(path, O_RDONLY | O_NONBLOCK);
    int flags = fcntl(reader, F_GETFL);
    TEST_ASSERT(reader >= 0 && flags >= 0 && (flags & O_NONBLOCK) &&
                    !(fcntl(ends[0], F_GETFL) & O_NONBLOCK),
                "reopened reader has independent flags");
    char byte;
    expect_errno(read(reader, &byte, 1), EAGAIN, "reopened reader is nonblocking");
    snprintf(path, sizeof(path), "/dev/fd/%d", ends[1]);
    int writer = open(path, O_WRONLY | O_APPEND);
    flags = fcntl(writer, F_GETFL);
    TEST_ASSERT(flags >= 0 && (flags & O_APPEND) && !(fcntl(ends[1], F_GETFL) & O_APPEND),
                "reopened writer has independent append status");
    TEST_ASSERT(writer >= 0 && close(ends[0]) == 0 && close(ends[1]) == 0,
                "close the original descriptions");
    expect_errno(read(reader, &byte, 1), EAGAIN, "reopened writer prevents EOF");
    TEST_ASSERT(write(writer, "x", 1) == 1 && read(reader, &byte, 1) == 1 && byte == 'x' &&
                    close(writer) == 0 && read(reader, &byte, 1) == 0,
                "reopened ends transfer data until the last writer closes");
    snprintf(path, sizeof(path), "/dev/fd/%d", reader);
    int drained = open(path, O_RDONLY | O_NONBLOCK);
    TEST_ASSERT(drained >= 0 && close(reader) == 0, "reopen after the last writer closes");
    expect_poll_has(drained, POLLIN, POLLHUP, "drained pipe reports hangup");
    TEST_ASSERT(read(drained, &byte, 1) == 0, "drained pipe returns EOF");
    expect_poll_has(drained, POLLIN, POLLHUP, "hangup persists after EOF");
    TEST_ASSERT(close(drained) == 0, "close drained pipe");
}

int main(void) {
    check_dev_fd();
    int dir = open(FD_DIR, O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(dir >= 0 && dir < FD_LIMIT, "open own fd directory");
    uint64_t before[FD_LIMIT], after[FD_LIMIT], during[FD_LIMIT];
    snapshot(dir, before, 0);
    TEST_ASSERT(before[dir] && !before[DUP_FD] && !before[OTHER_DUP_FD], "initial fd listing");

    const char *file_path = "/tmp/proc-fd-file";
    const char *renamed = "/tmp/proc-fd-renamed";
    int fd = open(file_path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    TEST_ASSERT(fd >= 0 && fd < FD_LIMIT && !before[fd], "open file");
    TEST_ASSERT(write(fd, "held", 4) == 4, "write the original file");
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
    struct stat status, held;
    expect_errno(open(path, O_NOFOLLOW), ELOOP, "O_NOFOLLOW rejects the link itself");
    int nofollow = open(path, O_PATH | O_NOFOLLOW);
    TEST_ASSERT(nofollow >= 0 && fstat(nofollow, &status) == 0 && S_ISLNK(status.st_mode) &&
                    status.st_ino == after[fd], "O_PATH | O_NOFOLLOW opens the link itself");
    char held_link[64];
    snprintf(held_link, sizeof(held_link), FD_DIR "/%d", nofollow);
    TEST_ASSERT(stat(held_link, &status) == 0 && S_ISLNK(status.st_mode),
                "a held symlink is not followed again");
    expect_errno(open(held_link, O_RDONLY), ELOOP, "cannot reopen a held symlink for I/O");
    TEST_ASSERT(close(nofollow) == 0, "close the held symlink");
    TEST_ASSERT(rename(file_path, renamed) == 0, "rename the open file");
    int replacement = open(file_path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    TEST_ASSERT(replacement >= 0 && close(replacement) == 0, "replace the old pathname");
    TEST_ASSERT(fstat(fd, &held) == 0 && stat(path, &status) == 0 &&
                    status.st_dev == held.st_dev && status.st_ino == held.st_ino &&
                    status.st_size == 4 && access(path, R_OK) == 0,
                "stat and access reach the renamed object, not the replacement");
    int reopened = open(path, O_RDONLY | O_NONBLOCK);
    char content[4];
    int reopen_flags = fcntl(reopened, F_GETFL);
    TEST_ASSERT(reopened >= 0 && reopen_flags >= 0 && (reopen_flags & O_ACCMODE) == O_RDONLY &&
                    (reopen_flags & O_NONBLOCK) && read(reopened, content, sizeof(content)) == 4 &&
                    memcmp(content, "held", 4) == 0 && close(reopened) == 0,
                "reopen the write-only object for reading from offset zero");
    TEST_ASSERT(lseek(fd, 0, SEEK_CUR) == 4 && !(fcntl(fd, F_GETFL) & O_NONBLOCK),
                "the reopen does not change the original description");
    if (geteuid() != 0) {
        TEST_ASSERT(chmod(renamed, 0200) == 0, "remove read permission");
        expect_errno(access(path, R_OK), EACCES, "access checks the held object's current mode");
        expect_errno(open(path, O_RDONLY), EACCES, "reopen checks current mode");
        TEST_ASSERT(chmod(renamed, 0600) == 0, "restore read permission");
    }
    snprintf(path, sizeof(path), "%d/child", fd);
    expect_errno(fstatat(dir, path, &status, 0), ENOTDIR, "cannot walk through a file fd");
    snprintf(path, sizeof(path), "%d", pipefd[0]);
    check_link(dir, path, "pipe:[0]", after[pipefd[0]]);
    TEST_ASSERT(fstatat(dir, path, &status, 0) == 0 && S_ISFIFO(status.st_mode),
                "stat follows the pipe link to the object");
    int sock = socket(AF_UNIX, SOCK_STREAM, 0);
    snprintf(path, sizeof(path), "%d", sock);
    TEST_ASSERT(sock >= 0 && fstatat(dir, path, &status, 0) == 0 && S_ISSOCK(status.st_mode),
                "stat follows the socket link to the object");
    expect_errno(openat(dir, path, O_RDONLY), ENXIO, "cannot reopen a socket for I/O");
    TEST_ASSERT(close(open_path_only(dir, sock)) == 0 && close(sock) == 0, "close socket");
    int event = eventfd(0, 0);
    TEST_ASSERT(event >= 0 && close(open_path_only(dir, event)) == 0 && close(event) == 0,
                "close eventfd and its path-only reopen");
    int ephemeral[2];
    TEST_ASSERT(pipe2(ephemeral, O_NONBLOCK) == 0, "create a temporary pipe");
    int held_pipe = open_path_only(dir, ephemeral[1]);
    TEST_ASSERT(close(ephemeral[1]) == 0 && read(ephemeral[0], content, 1) == 0,
                "a path-only descriptor must not keep the pipe writer open");
    int reopened_pipe = open_path_only(dir, held_pipe);
    TEST_ASSERT(close(reopened_pipe) == 0 && close(held_pipe) == 0 && close(ephemeral[0]) == 0,
                "close the temporary pipe and its path-only descriptions");

    const char *parent_dir = "/tmp/proc-fd-parent";
    const char *old_dir = "/tmp/proc-fd-parent/old";
    const char *new_dir = "/tmp/proc-fd-parent/new";
    TEST_ASSERT(mkdir(parent_dir, 0700) == 0 && mkdir(old_dir, 0700) == 0, "make directories");
    int held_dir = open(old_dir, O_PATH | O_DIRECTORY);
    TEST_ASSERT(held_dir >= 0 && fchdir(held_dir) == 0, "enter the held directory");
    if (geteuid() != 0) {
        snprintf(path, sizeof(path), "%d", held_dir);
        TEST_ASSERT(chmod(old_dir, 0100) == 0, "remove read permission from the held directory");
        expect_errno(openat(dir, path, O_RDONLY | O_DIRECTORY), EACCES,
                     "directory reopen checks current read permission");
        int path_dir = openat(dir, path, O_PATH | O_DIRECTORY);
        TEST_ASSERT(path_dir >= 0 && close(path_dir) == 0 && chmod(old_dir, 0700) == 0,
                    "path-only directory reopen does not require read permission");
    }
    int leaf = open("leaf", O_CREAT | O_RDWR, 0600);
    TEST_ASSERT(leaf >= 0 && write(leaf, "held", 4) == 4 && close(leaf) == 0, "create a child");
    TEST_ASSERT(rename(old_dir, new_dir) == 0 && chmod(parent_dir, 0600) == 0,
                "rename the directory and deny search on its parent");
    snprintf(path, sizeof(path), "/proc/self/fd/%d/leaf", held_dir);
    const char *links[] = {path, "/proc/self/cwd/leaf"};
    for (size_t i = 0; i < sizeof(links) / sizeof(*links); ++i) {
        leaf = open(links[i], O_RDONLY);
        TEST_ASSERT(leaf >= 0 && read(leaf, content, sizeof(content)) == 4 &&
                        memcmp(content, "held", 4) == 0 && close(leaf) == 0,
                    "walk from the held directory without searching its old path");
    }
    TEST_ASSERT(chmod(parent_dir, 0700) == 0 && unlink("leaf") == 0 && rmdir(new_dir) == 0 &&
                    stat("/proc/self/cwd", &status) == 0 && fstat(held_dir, &held) == 0 &&
                    status.st_ino == held.st_ino,
                "stat the removed cwd by identity");
    TEST_ASSERT(chdir("/") == 0 && close(held_dir) == 0 && rmdir(parent_dir) == 0,
                "leave and close the held directory");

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

    char parent_cwd[64], cwd[64];
    TEST_ASSERT(chdir(FD_DIR) == 0 && getcwd(parent_cwd, sizeof(parent_cwd)),
                "enter the parent's fd directory");
    child = vfork();
    if (child == 0) {
        if (!getcwd(cwd, sizeof(cwd)) || strcmp(cwd, parent_cwd))
            _exit(1);
        if (chdir("/dev/fd") || !getcwd(cwd, sizeof(cwd)))
            _exit(2);
        snprintf(path, sizeof(path), "/proc/%d/fd", getpid());
        _exit(strcmp(cwd, path) ? 3 : 0);
    }
    TEST_ASSERT(child > 0 && waitpid(child, &child_status, 0) == child && child_status == 0,
                "vfork child can name both inherited and own fd directories");
    TEST_ASSERT(getcwd(cwd, sizeof(cwd)) && !strcmp(cwd, parent_cwd),
                "child did not change the parent's cwd");
    TEST_ASSERT(chdir("/") == 0, "leave the fd directory");

    snprintf(path, sizeof(path), "/dev/fd/%d", DUP_FD);
    snprintf(held_link, sizeof(held_link), "/dev/fd/0%d", DUP_FD);
    child = vfork();
    if (child == 0) {
        if (open("/dev/fd", O_PATH | O_NOFOLLOW) < 0)
            _exit(1);
        if (readlink(held_link, content, sizeof(content)) != -1 || errno != ENOENT)
            _exit(2);
        if (close(DUP_FD) || open(path, O_WRONLY) != -1 || errno != ENOENT)
            _exit(3);
        if (dup2(pipefd[1], DUP_FD) != DUP_FD)
            _exit(4);
        int out = open(path, O_WRONLY);
        _exit(out >= 0 && write(out, "v", 1) == 1 ? 0 : 5);
    }
    TEST_ASSERT(child > 0 && waitpid(child, &child_status, 0) == child && child_status == 0,
                "vfork child reopens its own replacement through /dev/fd");
    expect_poll_has(pipefd[0], POLLIN, POLLIN, "child wrote to the replacement pipe");
    TEST_ASSERT(read(pipefd[0], content, 1) == 1 && content[0] == 'v',
                "read child output from the pipe");

    snapshot(dir, during, 1);
    TEST_ASSERT(memcmp(during, after, sizeof(during)) == 0, "closing entries did not skip any");
    TEST_ASSERT(close(fd) == 0, "close file");
    snapshot(dir, during, 0);
    after[DUP_FD] = after[OTHER_DUP_FD] = after[fd] = 0;
    TEST_ASSERT(memcmp(during, after, sizeof(during)) == 0, "only closed fds disappeared");
    TEST_ASSERT(close(dir) == 0 && close(pipefd[0]) == 0 && close(pipefd[1]) == 0 &&
                    unlink(file_path) == 0 && unlink(renamed) == 0,
                "cleanup");
    puts("proc fd ok");
    return 0;
}
