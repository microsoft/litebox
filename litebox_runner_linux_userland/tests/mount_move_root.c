// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the driver runs mount moves as both root and an unprivileged guest"

// Checks entering a new root by moving its mount onto `/`, which in LiteBox, unlike Linux, also
// changes the process's root, leaving nothing outside it reachable.

#include "helpers.h"
#include <pthread.h>
#include <sys/mount.h>

static void *idle(void *argument) {
    (void)argument;
    pause();
    return NULL;
}

static int same_file(const char *a, const char *b) {
    struct stat sa, sb;
    TEST_ASSERT(stat(a, &sa) == 0 && stat(b, &sb) == 0, "stat");
    return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

int main(int argc, char **argv) {
    TEST_ASSERT(argc == 2 && (geteuid() == 0) == (strcmp(argv[1], "mount_move_root") == 0),
                "expected guest identity");
    if (geteuid() != 0) {
        TEST_ASSERT(mount("/", "/", NULL, MS_MOVE, NULL) == -1 && errno == EPERM,
                    "moving a mount requires guest root");
        puts("mount move root ok");
        return 0;
    }

    char *tmp = mkdtemp(test_path("mount-move-root-XXXXXX"));
    TEST_ASSERT(tmp != NULL && chdir(tmp) == 0, "enter test directory");
    create_test_file("outside", 0600);
    TEST_ASSERT(mkdir("rootfs", 0700) == 0, "make the new root");
    TEST_ASSERT(mount(NULL, "rootfs", "tmpfs", 0, NULL) == 0, "mount the new root");
    TEST_ASSERT(mkdir("rootfs/inner", 0700) == 0, "fill the new root");
    char *rootfs = join_path(tmp, "rootfs");
    char *inner = join_path(rootfs, "inner");

    pid_t threaded = fork();
    if (threaded == 0) {
        pthread_t thread;
        TEST_ASSERT(pthread_create(&thread, NULL, idle, NULL) == 0, "start a thread");
        TEST_ASSERT(mount(rootfs, "/", NULL, MS_MOVE, NULL) == -1 && errno == EINVAL,
                    "only a single-threaded process may move a mount onto /");
        _exit(0);
    }
    int status;
    TEST_ASSERT(threaded > 0 && waitpid(threaded, &status, 0) == threaded && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0, "threaded child completed");

    pid_t child = fork();
    if (child == 0) {
        TEST_ASSERT(mount(rootfs, "/", NULL, MS_MOVE, NULL) == -1 && errno == EBUSY,
                    "the parent shares the mount namespace");
        int old_root = open("/", O_PATH | O_DIRECTORY);
        TEST_ASSERT(old_root >= 0, "open the old root");
        TEST_ASSERT(unshare(CLONE_NEWNS) == 0, "unshare the mount namespace");
        TEST_ASSERT(mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) == 0, "make mounts private");
        TEST_ASSERT(mount(inner, "/", NULL, MS_MOVE, NULL) == -1 && errno == EINVAL,
                    "only a mount can be moved");
        TEST_ASSERT(mount(rootfs, inner, NULL, MS_MOVE, NULL) == -1 && errno == EINVAL,
                    "a mount can only be moved onto /");
        TEST_ASSERT(mount("rootfs", "/", NULL, MS_MOVE, NULL) == -1 && errno == EINVAL,
                    "a mount can only be moved by an absolute path");
        TEST_ASSERT(mount(rootfs, "/", NULL, MS_MOVE, NULL) == 0, "move the new root onto /");
        TEST_ASSERT(same_file(".", "/"), "the working directory is the new root");

        TEST_ASSERT(access("/inner", F_OK) == 0, "the new root's files are at /");
        TEST_ASSERT(access("rootfs", F_OK) == -1 && errno == ENOENT, "the old root is gone");
        TEST_ASSERT(chdir("..") == 0 && same_file(".", "/") && same_file("/..", "/"),
                    ".. stays at the root");
        TEST_ASSERT(openat(old_root, ".", O_PATH) == -1 && errno == EBADF,
                    "a directory of the old root names nothing");
        TEST_ASSERT(fchdir(old_root) == -1, "nor can it be entered");
        _exit(0);
    }
    TEST_ASSERT(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0, "child completed");
    TEST_ASSERT(access("outside", F_OK) == 0 && access("rootfs/inner", F_OK) == 0,
                "other mount namespaces keep their root");
    puts("mount move root ok");
    return 0;
}
