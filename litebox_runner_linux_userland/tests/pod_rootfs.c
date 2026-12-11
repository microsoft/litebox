// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Checks a pod's archive (the userland broker's `--pod-archive`): a container's root file system
// is a mount of its own, with `/proc` and `/dev`, which a container's init can move onto `/`.

#include "helpers.h"
#include <sys/mount.h>

#define ROOTFS "/run/containers/a/rootfs"

static mode_t mode(const char *path) {
    struct stat status;
    TEST_ASSERT(stat(path, &status) == 0, "stat");
    return status.st_mode & 07777;
}

static dev_t device(const char *path) {
    struct stat status;
    TEST_ASSERT(stat(path, &status) == 0, "stat");
    return status.st_dev;
}

int main(void) {
    TEST_ASSERT(device(ROOTFS) != device("/"), "the root file system is a mount of its own");
    TEST_ASSERT(device(ROOTFS "/proc") != device(ROOTFS), "/proc is a mount below it");
    TEST_ASSERT(device(ROOTFS "/dev") != device(ROOTFS), "/dev is a mount below it");
    TEST_ASSERT(mode(ROOTFS) == 0751, "its root has the archive's mode");
    create_test_file(ROOTFS "/data/written", 0600);

    pid_t child = fork();
    if (child == 0) {
        TEST_ASSERT(unshare(CLONE_NEWNS) == 0, "unshare the mount namespace");
        TEST_ASSERT(mount(ROOTFS, "/", NULL, MS_MOVE, NULL) == 0, "move it onto /");
        TEST_ASSERT(access("/etc/marker", R_OK) == 0 && access("/data/written", F_OK) == 0,
                    "its files are at /");
        TEST_ASSERT(access("/run", F_OK) == -1 && errno == ENOENT, "the guest's are not");
        TEST_ASSERT(access("/tmp", F_OK) == -1 && errno == ENOENT,
                    "nor anything the archive lacks");
        TEST_ASSERT(mode("/") == 0751, "the root has the archive's mode");
        char link[64];
        TEST_ASSERT(readlink("/proc/self", link, sizeof link) > 0, "/proc works");
        int null = open("/dev/null", O_WRONLY);
        TEST_ASSERT(null >= 0 && write(null, "x", 1) == 1, "/dev works");
        _exit(0);
    }
    int status;
    TEST_ASSERT(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0, "child completed");
    puts("pod root file system ok");
    return 0;
}
