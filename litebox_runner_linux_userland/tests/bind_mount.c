// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the driver supplies writable and read-only host directories to bind mount"

// Checks bind mounts of host directories' subdirectories, which the broker serves only from host
// directories mounted at /rw (writable) and /ro, each with `sub/file`, and with another at
// /rw/locked. /rw/sub/inside and /rw/sub/outside link to /rw/sub/file and /rw/locked by their
// absolute host paths.

#include "helpers.h"
#include <limits.h>
#include <sys/file.h>
#include <sys/mount.h>

static int same_file(const char *a, const char *b) {
    struct stat sa, sb;
    TEST_ASSERT(stat(a, &sa) == 0 && stat(b, &sb) == 0, "stat");
    return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

static void expect_file(const char *path) {
    char buffer[16] = {0};
    int fd = open(path, O_RDONLY);
    TEST_ASSERT(fd >= 0 && read(fd, buffer, sizeof buffer - 1) > 0 && close(fd) == 0, path);
    TEST_ASSERT(strcmp(buffer, "host\n") == 0, "the host's contents");
}

int main(int argc, char **argv) {
    TEST_ASSERT(argc == 2 && (geteuid() == 0) == (strcmp(argv[1], "bind_mount") == 0),
                "expected guest identity");
    if (geteuid() != 0) {
        expect_errno(mount("/ro/sub", "/ro", NULL, MS_BIND, NULL), EPERM,
                     "binding requires guest root");
        puts("bind mount ok");
        return 0;
    }

    char *tmp = mkdtemp(test_path("bind-mount-XXXXXX"));
    TEST_ASSERT(tmp != NULL && chdir(tmp) == 0, "enter test directory");
    TEST_ASSERT(mkdir("rw", 0700) == 0 && mkdir("ro", 0700) == 0, "make targets");
    char *rw = join_path(tmp, "rw");
    char *ro = join_path(tmp, "ro");

    TEST_ASSERT(mount("/rw/sub", rw, NULL, MS_BIND, NULL) == 0, "bind a writable directory");
    expect_file("rw/file");
    create_test_file("rw/created", 0600);
    TEST_ASSERT(access("/rw/sub/created", F_OK) == 0, "writes reach the source");
    TEST_ASSERT(same_file("rw/..", "."), ".. leaves the bind at its mount point");
    // Absolute host links resolve within the backend they are read through, as LocalFs's do.
    char target[PATH_MAX] = {0};
    TEST_ASSERT(readlink("rw/inside", target, sizeof target - 1) > 0 && strcmp(target, "file") == 0,
                "a link into the bind stays in it");
    expect_file("rw/inside");
    expect_file("/rw/sub/inside");
    // A link out of the bind names a guest path, which the guest lacks, not the host's /rw/locked.
    ssize_t length = readlink("rw/outside", target, sizeof target - 1);
    TEST_ASSERT(length > 0 && target[0] == '/', "a link out of the bind keeps its absolute target");
    target[length] = '\0';
    TEST_ASSERT(length >= 10 && strcmp(target + length - 10, "/rw/locked") == 0,
                "the link's literal target");
    expect_errno(access("rw/outside", F_OK), ENOENT, "a link out of the bind stays in the guest");
    TEST_ASSERT(chdir("rw") == 0 && chdir("..") == 0 && same_file(".", tmp),
                "so does a walk up from inside");
    expect_errno(mount("/ro/sub", rw, NULL, MS_BIND, NULL), EBUSY, "the target is a mount");
    expect_errno(mount("/ro/sub", tmp, NULL, MS_BIND, NULL), EBUSY, "mounts are below the target");

    // Through either path, the same file, also to `flock`.
    TEST_ASSERT(same_file("rw/file", "/rw/sub/file"), "the bind keeps device and inode numbers");
    int source_lock = open("/rw/sub/file", O_RDONLY), bind_lock = open("rw/file", O_RDONLY);
    TEST_ASSERT(source_lock >= 0 && bind_lock >= 0 && flock(source_lock, LOCK_EX | LOCK_NB) == 0,
                "lock through the source");
    expect_errno(flock(bind_lock, LOCK_EX | LOCK_NB), EWOULDBLOCK, "locks contend through the bind");
    TEST_ASSERT(close(source_lock) == 0 && close(bind_lock) == 0, "unlock");

    expect_errno(mount("/rw", join_path(tmp, "rw"), NULL, MS_BIND, NULL), EINVAL,
                 "a bind may not uncover the host's mounts");

    // The directory a held descriptor names, not what took its name.
    TEST_ASSERT(mkdir("/rw/moving", 0700) == 0, "make a directory to move");
    create_test_file("/rw/moving/old", 0600);
    int held = open("/rw/moving", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(held >= 0 && rename("/rw/moving", "/rw/moved") == 0 && mkdir("/rw/moving", 0700) == 0,
                "move it and reuse its name");
    char source[64];
    snprintf(source, sizeof source, "/proc/self/fd/%d", held);
    TEST_ASSERT(mkdir("held", 0700) == 0, "make a target");
    TEST_ASSERT(mount(source, join_path(tmp, "held"), NULL, MS_BIND, NULL) == 0,
                "bind a held directory");
    TEST_ASSERT(access("held/old", F_OK) == 0, "the held directory is bound");

    TEST_ASSERT(mount("/ro/sub", ro, NULL, MS_BIND | MS_RDONLY | MS_NOSUID, NULL) == 0,
                "bind a read-only directory, ignoring other flags");
    expect_file("ro/file");
    expect_errno(open("ro/created", O_CREAT | O_WRONLY, 0600), EROFS, "the bind is read-only");

    TEST_ASSERT(mkdir("other", 0700) == 0 && mkdir("other/dir", 0700) == 0, "make a target");
    expect_errno(mount(join_path(tmp, "other/dir"), join_path(tmp, "other"), NULL, MS_BIND, NULL),
                 EINVAL, "only host directories can be bound");
    expect_errno(mount("/ro/sub/file", join_path(tmp, "other"), NULL, MS_BIND, NULL), ENOTDIR,
                 "only directories can be bound");
    int held_file = open("/ro/sub/file", O_RDONLY);
    snprintf(source, sizeof source, "/proc/self/fd/%d", held_file);
    expect_errno(mount(source, join_path(tmp, "other"), NULL, MS_BIND, NULL), ENOTDIR,
                 "nor directories' held files");
    TEST_ASSERT(close(held_file) == 0, "close the held file");
    expect_errno(mount("/ro/sub", "other", NULL, MS_BIND, NULL), EINVAL,
                 "binds take absolute paths");
    expect_errno(mount("/ro/sub", join_path(tmp, "other"), NULL, MS_BIND | MS_REC, NULL), EINVAL,
                 "binds are not recursive");

    // As the guest service sets up a container: binds in its root move with it.
    TEST_ASSERT(mkdir("rootfs", 0700) == 0, "make the new root");
    TEST_ASSERT(mount(NULL, "rootfs", "tmpfs", 0, NULL) == 0 && mkdir("rootfs/volume", 0700) == 0,
                "mount the new root");
    char *rootfs = join_path(tmp, "rootfs");
    pid_t child = fork();
    if (child == 0) {
        TEST_ASSERT(unshare(CLONE_NEWNS) == 0, "unshare the mount namespace");
        TEST_ASSERT(mount("/ro/sub", join_path(rootfs, "volume"), NULL, MS_BIND, NULL) == 0,
                    "bind into the new root");
        TEST_ASSERT(mount(rootfs, "/", NULL, MS_MOVE, NULL) == 0, "move the new root onto /");
        expect_file("/volume/file");
        TEST_ASSERT(same_file("/volume/..", "/"), ".. leaves the bind in the new root");
        _exit(0);
    }
    int status;
    TEST_ASSERT(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0, "child completed");
    TEST_ASSERT(access("rootfs/volume/file", F_OK) == -1 && errno == ENOENT,
                "other mount namespaces lack the child's bind");
    puts("bind mount ok");
    return 0;
}
