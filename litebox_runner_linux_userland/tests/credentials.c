// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Credential changes decide what file requests may do. Run as root, it checks that:
// - `seteuid` and `setfsuid` away from root lose root's access, and back to root regain it;
// - supplementary groups from `setgroups` grant group access;
// - `access` checks the real IDs, and `AT_EACCESS` the effective ones;
// - a `fork` child keeps the forking thread's credentials;
// - leaving root in every ID with `setuid` is for good;
// - a thread's raw `setuid` changes only that thread.

#include "helpers.h"

#include <grp.h>
#include <pthread.h>
#include <sys/fsuid.h>

#define USER 1000
#define GROUP 4242

static void expect_error(int result, int error, const char *what) {
    TEST_ASSERT(result == -1 && errno == error, what);
}

// Whether `path` opens for reading, failing on errors other than `EACCES`.
static int readable(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        TEST_ASSERT(errno == EACCES, path);
        return 0;
    }
    TEST_ASSERT(close(fd) == 0, path);
    return 1;
}

static void create_file(const char *path, mode_t mode, gid_t group) {
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, mode);
    TEST_ASSERT(fd >= 0 && close(fd) == 0, path);
    TEST_ASSERT(chown(path, 0, group) == 0 && chmod(path, mode) == 0, path);
}

static void check_effective_ids(void) {
    TEST_ASSERT(seteuid(USER) == 0 && !readable("secret"), "seteuid(USER) loses access");
    TEST_ASSERT(seteuid(0) == 0 && readable("secret"), "seteuid(0) regains access");
    TEST_ASSERT(setfsuid(USER) == 0 && !readable("secret"), "setfsuid(USER) loses access");
    TEST_ASSERT(geteuid() == 0, "setfsuid leaves the effective ID");
    TEST_ASSERT(setfsuid(0) == USER && readable("secret"), "setfsuid(0) regains access");
}

static void check_groups(void) {
    gid_t group = GROUP, listed = 0;
    TEST_ASSERT(setgroups(1, &group) == 0, "setgroups");
    TEST_ASSERT(getgroups(1, &listed) == 1 && listed == GROUP, "getgroups");
    TEST_ASSERT(seteuid(USER) == 0 && readable("group"), "a supplementary group grants access");
    expect_error(setgroups(0, NULL), EPERM, "setgroups without root");
    TEST_ASSERT(seteuid(0) == 0 && setgroups(0, NULL) == 0, "clear groups");
    TEST_ASSERT(seteuid(USER) == 0 && !readable("group"), "no group, no access");
    TEST_ASSERT(seteuid(0) == 0, "restore root");
}

// Raw, as older glibc emulates `AT_EACCESS` with `fstatat`.
static int effective_access(const char *path, int mode) {
    return (int)syscall(SYS_faccessat2, AT_FDCWD, path, mode, AT_EACCESS);
}

static void check_access(void) {
    TEST_ASSERT(setresuid(USER, 0, -1) == 0, "real user");
    expect_error(access("secret", R_OK), EACCES, "access checks the real user");
    TEST_ASSERT(effective_access("secret", R_OK) == 0, "AT_EACCESS checks the effective root");
    TEST_ASSERT(setresuid(0, USER, -1) == 0, "effective user");
    TEST_ASSERT(access("secret", R_OK) == 0, "access checks the real root");
    expect_error(effective_access("secret", R_OK), EACCES, "AT_EACCESS checks the effective user");
    TEST_ASSERT(setresuid(0, 0, -1) == 0, "restore root");
}

static int wait_child(pid_t pid) {
    int status;
    TEST_ASSERT(pid > 0 && waitpid(pid, &status, 0) == pid, "wait for child");
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static void check_fork(void) {
    TEST_ASSERT(seteuid(USER) == 0, "seteuid(USER)");
    pid_t pid = fork();
    if (pid == 0) {
        TEST_ASSERT(getuid() == 0 && geteuid() == USER && !readable("secret"),
                    "the child keeps the effective user");
        TEST_ASSERT(seteuid(0) == 0 && readable("secret"), "the child regains root");
        exit(0);
    }
    TEST_ASSERT(seteuid(0) == 0, "restore root");
    TEST_ASSERT(wait_child(pid), "fork child");

    pid = fork();
    if (pid == 0) {
        TEST_ASSERT(setuid(USER) == 0, "setuid(USER)");
        expect_error(setuid(0), EPERM, "setuid(0) after leaving root");
        expect_error(seteuid(0), EPERM, "seteuid(0) after leaving root");
        TEST_ASSERT(setfsuid(0) == USER && !readable("secret"), "root access is gone");
        exit(0);
    }
    TEST_ASSERT(wait_child(pid), "setuid child");
}

static atomic_int stage;

static void *drop_root(void *unused) {
    (void)unused;
    TEST_ASSERT(syscall(SYS_setuid, USER) == 0, "thread setuid");
    TEST_ASSERT(syscall(SYS_getuid) == USER && !readable("secret"), "the thread leaves root");
    pid_t pid = fork();
    if (pid == 0) {
        TEST_ASSERT(getuid() == USER && !readable("secret"), "the child keeps the thread's user");
        expect_error(setuid(0), EPERM, "the thread's child cannot regain root");
        exit(0);
    }
    TEST_ASSERT(wait_child(pid), "the thread's fork child");
    atomic_store(&stage, 1);
    while (atomic_load(&stage) != 2) {
        sched_yield();
    }
    return NULL;
}

static void check_thread(void) {
    pthread_t thread;
    TEST_ASSERT(pthread_create(&thread, NULL, drop_root, NULL) == 0, "pthread_create");
    while (atomic_load(&stage) != 1) {
        sched_yield();
    }
    TEST_ASSERT(getuid() == 0 && readable("secret"), "another thread stays root");
    atomic_store(&stage, 2);
    TEST_ASSERT(pthread_join(thread, NULL) == 0, "pthread_join");
    TEST_ASSERT(readable("secret"), "root after the thread exits");
}

int main(int argc, char **argv) {
    TEST_ASSERT(getuid() == 0 && geteuid() == 0, "run as root");
    char dir[256];
    enter_test_dir(argc, argv, "credentials", dir, sizeof dir);
    TEST_ASSERT(chmod(".", 0755) == 0, "open the directory to others");
    create_file("secret", 0600, 0);
    create_file("group", 0040, GROUP);

    check_effective_ids();
    check_groups();
    check_access();
    check_fork();
    check_thread();

    TEST_ASSERT(unlink("secret") == 0 && unlink("group") == 0 && chdir("/") == 0 &&
                    rmdir(dir) == 0,
                "clean up");
    puts("credentials ok");
    return 0;
}
