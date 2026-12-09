// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Ownership changes through descriptors and of symbolic links themselves, as `cp -a` makes them:
// `fchown` on file and directory descriptors (also after rename and unlink), `fchownat` with
// `AT_EMPTY_PATH` (accepting `O_PATH` descriptors) and `AT_SYMLINK_NOFOLLOW`, and `lchown`. By
// default the caller chowns to its own uid, or to -1 for unchanged, as an unprivileged user may.
//
// Usage: fchown [base-directory [no-symlinks]], like `enter_test_dir`.
// LITEBOX_FCHOWN_SKIP_EXPLICIT_GID marks an unrepresentable actual host fixture GID.

#include "helpers.h"

#include <limits.h>

static uid_t uid;

static int check_explicit_group(void) {
    if (getenv("LITEBOX_FCHOWN_SKIP_EXPLICIT_GID") != NULL) {
        static int reported;
        if (!reported) {
            fprintf(stderr, "skipping explicit host gid checks: actual fixture gid does not "
                            "fit a guest gid\n");
            reported = 1;
        }
        return 0;
    }
    return 1;
}

static struct stat lstat_of(const char *path) {
    struct stat status;
    TEST_ASSERT(lstat(path, &status) == 0, "lstat");
    return status;
}

static void check_owned(int fd, gid_t group) {
    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0, "fstat");
    TEST_ASSERT(status.st_uid == uid, "owner unchanged");
    TEST_ASSERT(status.st_gid == group, "group unchanged");
}

static void check_fd(int fd) {
    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0, "fstat");
    TEST_ASSERT(fchown(fd, uid, -1) == 0, "fchown to own uid");
    TEST_ASSERT(fchown(fd, -1, -1) == 0, "fchown leaving ids unchanged");
    gid_t group = check_explicit_group() ? status.st_gid : (gid_t)-1;
    if (group != (gid_t)-1) {
        TEST_ASSERT(fchown(fd, -1, group) == 0, "fchown to the current group");
    }
    TEST_ASSERT(fchownat(fd, "", uid, group, AT_EMPTY_PATH) == 0,
                "fchownat AT_EMPTY_PATH");
    check_owned(fd, status.st_gid);
}

static void check_files(void) {
    int fd = open("file", O_CREAT | O_EXCL | O_RDWR, 0600);
    TEST_ASSERT(fd >= 0, "create file");
    check_fd(fd);
    int read_only = open("file", O_RDONLY);
    TEST_ASSERT(read_only >= 0, "open read-only");
    check_fd(read_only);

    // Like Linux, fchown refuses O_PATH descriptors, which fchownat(AT_EMPTY_PATH) accepts.
    int path_only = open("file", O_PATH);
    TEST_ASSERT(path_only >= 0, "open O_PATH");
    errno = 0;
    TEST_ASSERT(fchown(path_only, uid, -1) == -1 && errno == EBADF, "fchown O_PATH is EBADF");
    TEST_ASSERT(fchownat(path_only, "", uid, -1, AT_EMPTY_PATH) == 0,
                "fchownat AT_EMPTY_PATH on O_PATH");
    TEST_ASSERT(fchownat(path_only, "", uid, -1, AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) == 0,
                "fchownat AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW on O_PATH");
    TEST_ASSERT(close(path_only) == 0, "close O_PATH");

    // The descriptor keeps naming its object across rename and unlink.
    TEST_ASSERT(rename("file", "renamed") == 0, "rename");
    check_fd(fd);
    TEST_ASSERT(unlink("renamed") == 0, "unlink");
    check_fd(read_only);
    TEST_ASSERT(close(read_only) == 0 && close(fd) == 0, "close files");

    errno = 0;
    TEST_ASSERT(fchown(fd, uid, -1) == -1 && errno == EBADF, "fchown closed fd is EBADF");
    errno = 0;
    TEST_ASSERT(fchown(-1, uid, -1) == -1 && errno == EBADF, "fchown -1 is EBADF");
    errno = 0;
    TEST_ASSERT(fchownat(-1, "", uid, -1, AT_EMPTY_PATH) == -1 && errno == EBADF,
                "fchownat AT_EMPTY_PATH on -1 is EBADF");
    errno = 0;
    TEST_ASSERT(syscall(SYS_fchownat, -1, "", uid, (gid_t)-1, AT_SYMLINK_NOFOLLOW) == -1 &&
                errno == ENOENT, "empty path without AT_EMPTY_PATH ignores an invalid dirfd");
}

static void check_directories(void) {
    TEST_ASSERT(mkdir("dir", 0700) == 0, "mkdir");
    int dir = open("dir", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(dir >= 0, "open directory");
    check_fd(dir);
    int path_only = open("dir", O_PATH | O_DIRECTORY);
    TEST_ASSERT(path_only >= 0, "open O_PATH directory");
    TEST_ASSERT(fchownat(path_only, "", uid, -1, AT_EMPTY_PATH) == 0,
                "fchownat AT_EMPTY_PATH on O_PATH directory");
    TEST_ASSERT(close(path_only) == 0, "close O_PATH directory");

    // Relative to a directory descriptor, and the working directory itself.
    TEST_ASSERT(close(open("dir/inner", O_CREAT | O_EXCL | O_WRONLY, 0600)) == 0, "create inner");
    TEST_ASSERT(fchownat(dir, "inner", uid, -1, 0) == 0, "fchownat relative");
    TEST_ASSERT(fchownat(dir, "inner", uid, -1, AT_SYMLINK_NOFOLLOW) == 0,
                "fchownat relative AT_SYMLINK_NOFOLLOW");
    TEST_ASSERT(fchownat(AT_FDCWD, "", uid, -1, AT_EMPTY_PATH) == 0,
                "fchownat AT_EMPTY_PATH on the working directory");
    TEST_ASSERT(lstat_of("dir/inner").st_uid == uid, "inner owner");
    TEST_ASSERT(unlink("dir/inner") == 0, "unlink inner");

    int cwd = open(".", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(cwd >= 0 && fchdir(dir) == 0, "enter directory");
    TEST_ASSERT(fchmod(dir, 0600) == 0, "remove cwd search permission");
    TEST_ASSERT(syscall(SYS_fchownat, AT_FDCWD, "", uid, (gid_t)-1, AT_EMPTY_PATH) == 0,
                "AT_FDCWD AT_EMPTY_PATH needs no cwd search permission");
    TEST_ASSERT(syscall(SYS_fchownat, AT_FDCWD, "", uid, (gid_t)-1,
                        AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) == 0,
                "AT_FDCWD AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW needs no cwd search");
    TEST_ASSERT(fchmod(dir, 0700) == 0, "restore cwd search permission");
    TEST_ASSERT(fchdir(cwd) == 0 && close(cwd) == 0, "restore working directory");

    errno = 0;
    TEST_ASSERT(fchownat(AT_FDCWD, "", uid, -1, 0) == -1 && errno == ENOENT,
                "empty path without AT_EMPTY_PATH is ENOENT");
    errno = 0;
    TEST_ASSERT(fchownat(dir, "", uid, -1, 0) == -1 && errno == ENOENT,
                "empty path at a descriptor without AT_EMPTY_PATH is ENOENT");
    errno = 0;
    TEST_ASSERT(syscall(SYS_fchownat, -1, "", uid, (gid_t)-1, 0x10000) == -1 && errno == EINVAL,
                "unknown flag is EINVAL before the dirfd is checked");

    TEST_ASSERT(rmdir("dir") == 0, "rmdir");
    TEST_ASSERT(fchown(dir, uid, -1) == 0, "fchown removed directory");
    TEST_ASSERT(close(dir) == 0, "close directory");
}

// Changes `link` itself, which need not resolve.
static void check_link_itself(const char *link) {
    TEST_ASSERT(lchown(link, uid, -1) == 0, "lchown");
    gid_t group = lstat_of(link).st_gid;
    if (check_explicit_group()) {
        TEST_ASSERT(lchown(link, -1, group) == 0, "lchown to the current group");
    }
    TEST_ASSERT(fchownat(AT_FDCWD, link, uid, -1, AT_SYMLINK_NOFOLLOW) == 0,
                "fchownat AT_SYMLINK_NOFOLLOW");
    TEST_ASSERT(S_ISLNK(lstat_of(link).st_mode) && lstat_of(link).st_uid == uid, "link owner");
    int path_only = open(link, O_PATH | O_NOFOLLOW);
    TEST_ASSERT(path_only >= 0, "open link O_PATH | O_NOFOLLOW");
    TEST_ASSERT(fchownat(path_only, "", uid, -1, AT_EMPTY_PATH) == 0,
                "fchownat AT_EMPTY_PATH on a link");
    TEST_ASSERT(close(path_only) == 0, "close link");
}

static void check_symlinks(void) {
    TEST_ASSERT(symlink("missing", "dangling") == 0, "symlink dangling");
    check_link_itself("dangling");
    errno = 0;
    TEST_ASSERT(chown("dangling", uid, -1) == -1 && errno == ENOENT,
                "chown follows a dangling link");

    TEST_ASSERT(close(open("target", O_CREAT | O_EXCL | O_WRONLY, 0600)) == 0, "create target");
    TEST_ASSERT(symlink("target", "link") == 0, "symlink");
    check_link_itself("link");
    TEST_ASSERT(chown("link", uid, -1) == 0, "chown through a link");
    TEST_ASSERT(lstat_of("target").st_uid == uid, "target owner");
    TEST_ASSERT(unlink("link") == 0 && unlink("target") == 0 && unlink("dangling") == 0,
                "remove links");
}

static void check_not_owner(void) {
    int fd = open("/tmp", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(fd >= 0, "open nonowner directory");
    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0, "stat nonowner directory");
    if (uid != 0 && status.st_uid != uid) {
        errno = 0;
        TEST_ASSERT(fchown(fd, uid, -1) == -1 && errno == EPERM,
                    "nonowner fchown is EPERM");
        errno = 0;
        TEST_ASSERT(fchownat(fd, "", uid, -1, AT_EMPTY_PATH) == -1 && errno == EPERM,
                    "nonowner fchownat AT_EMPTY_PATH is EPERM");
    } else {
        fprintf(stderr, "skipping nonowner checks: /tmp is not a nonowner fixture\n");
    }
    TEST_ASSERT(close(fd) == 0, "close nonowner directory");
}

// Linux changes pipes like files; LiteBox accepts the change without recording it.
static void check_pipe(void) {
    int fds[2];
    TEST_ASSERT(pipe(fds) == 0, "create pipe");
    TEST_ASSERT(fchown(fds[0], uid, -1) == 0, "fchown pipe to own uid");
    TEST_ASSERT(fchown(fds[1], -1, -1) == 0, "fchown pipe unchanged");
    TEST_ASSERT(close(fds[0]) == 0 && close(fds[1]) == 0, "close pipe");
}

int main(int argc, char **argv) {
    char dir[PATH_MAX];
    int symlinks = enter_test_dir(argc, argv, "lb-fchown", dir, sizeof(dir));
    uid = geteuid();
    check_not_owner();
    check_files();
    check_directories();
    check_pipe();
    if (symlinks) {
        check_symlinks();
    }
    TEST_ASSERT(chdir("/") == 0 && rmdir(dir) == 0, "remove working directory");
    puts("fchown: OK");
    return 0;
}
