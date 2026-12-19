// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the driver tests namespace joins with both root and unprivileged guest identities"

// Checks joining a process's mount namespace with `setns(pidfd, CLONE_NEWNS)`, as a container's
// exec processes join its init's.

#include "helpers.h"
#include <pthread.h>
#include <sys/mount.h>
#include <sys/syscall.h>

static int sys_pidfd_open(pid_t pid) { return (int)syscall(SYS_pidfd_open, pid, 0); }

static int sys_setns(int fd, int nstype) { return (int)syscall(SYS_setns, fd, nstype); }

// Like `fork`, but the child is the first process of a new PID namespace.
static pid_t fork_into_new_pid_namespace(void) {
    return (pid_t)syscall(SYS_clone, CLONE_NEWPID | SIGCHLD, 0, 0, 0, 0);
}

static int same_file(const char *a, const char *b) {
    struct stat sa, sb;
    TEST_ASSERT(stat(a, &sa) == 0 && stat(b, &sb) == 0, "stat");
    return sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

static void *idle(void *argument) {
    (void)argument;
    pause();
    return NULL;
}

static void in_child(void (*check)(int), int pidfd) {
    pid_t child = fork();
    if (child == 0) {
        check(pidfd);
        _exit(0);
    }
    int status;
    TEST_ASSERT(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0, "child completed");
}

static void joins_the_new_root(int pidfd) {
    TEST_ASSERT(sys_setns(pidfd, CLONE_NEWNS) == 0, "join the mount namespace");
    TEST_ASSERT(same_file(".", "/"), "the working directory is the namespace's root");
    TEST_ASSERT(access("/inner", F_OK) == 0, "the namespace's root is the root");
    TEST_ASSERT(access("rootfs", F_OK) == -1 && errno == ENOENT, "the old root is gone");
}

static void joins_with_the_pid_namespace(int pidfd) {
    TEST_ASSERT(sys_setns(pidfd, CLONE_NEWNS | CLONE_NEWPID) == 0, "join both namespaces");
    pid_t child = fork();
    if (child == 0) {
        // Its parent is outside the joined PID namespace.
        _exit(access("/inner", F_OK) == 0 && getpid() > 1 && getppid() == 0 ? 0 : 1);
    }
    int status;
    TEST_ASSERT(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0, "a child is in both namespaces");
}

static void fails_with_other_threads(int pidfd) {
    pthread_t thread;
    TEST_ASSERT(pthread_create(&thread, NULL, idle, NULL) == 0, "start a thread");
    TEST_ASSERT(sys_setns(pidfd, CLONE_NEWNS) == -1 && errno == EINVAL,
                "only a single-threaded process may join a mount namespace");
}

int main(int argc, char **argv) {
    TEST_ASSERT(argc == 2 && (geteuid() == 0) == (strcmp(argv[1], "mount_setns") == 0),
                "expected guest identity");
    int own = sys_pidfd_open(getpid());
    TEST_ASSERT(own >= 0, "open a pidfd");
    if (geteuid() != 0) {
        TEST_ASSERT(sys_setns(own, CLONE_NEWNS) == -1 && errno == EPERM,
                    "joining a mount namespace requires guest root");
        puts("mount namespace setns ok");
        return 0;
    }
    TEST_ASSERT(sys_setns(own, CLONE_NEWNS | CLONE_NEWUTS) == -1 && errno == EINVAL,
                "only the PID and mount namespaces can be joined");

    char *tmp = mkdtemp(test_path("mount-setns-XXXXXX"));
    TEST_ASSERT(tmp != NULL && chdir(tmp) == 0, "enter test directory");
    TEST_ASSERT(mkdir("rootfs", 0700) == 0, "make the new root");
    TEST_ASSERT(mount(NULL, "rootfs", "tmpfs", 0, NULL) == 0, "mount the new root");
    TEST_ASSERT(mkdir("rootfs/inner", 0700) == 0, "fill the new root");
    char *rootfs = join_path(tmp, "rootfs");

    int ready[2], done[2];
    TEST_ASSERT(pipe(ready) == 0 && pipe(done) == 0, "pipes");
    pid_t init = fork_into_new_pid_namespace();
    if (init == 0) {
        // So that a failing parent can't leave it waiting.
        TEST_ASSERT(close(ready[0]) == 0 && close(done[1]) == 0, "close the parent's ends");
        TEST_ASSERT(unshare(CLONE_NEWNS) == 0, "unshare the mount namespace");
        TEST_ASSERT(mount(rootfs, "/", NULL, MS_MOVE, NULL) == 0, "move the new root onto /");
        char byte = 0;
        TEST_ASSERT(write(ready[1], &byte, 1) == 1, "report readiness");
        TEST_ASSERT(read(done[0], &byte, 1) == 1, "wait for the joiners");
        _exit(0);
    }
    TEST_ASSERT(init > 0 && close(ready[1]) == 0 && close(done[0]) == 0, "close the init's ends");
    char byte = 0;
    TEST_ASSERT(read(ready[0], &byte, 1) == 1, "wait for the new root");
    int pidfd = sys_pidfd_open(init);
    TEST_ASSERT(pidfd >= 0, "open the init's pidfd");
    in_child(joins_the_new_root, pidfd);
    in_child(joins_with_the_pid_namespace, pidfd);
    in_child(fails_with_other_threads, pidfd);
    TEST_ASSERT(write(done[1], &byte, 1) == 1, "release the init");
    int status;
    TEST_ASSERT(waitpid(init, &status, 0) == init && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 0, "init completed");
    TEST_ASSERT(access("rootfs/inner", F_OK) == 0, "other mount namespaces keep their root");
    puts("mount namespace setns ok");
    return 0;
}
