// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#include "helpers.h"

#include <limits.h>

static uid_t uid;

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
    TEST_ASSERT(fchown(fd, -1, status.st_gid) == 0, "fchown to the current group");
    TEST_ASSERT(fchownat(fd, "", uid, status.st_gid, AT_EMPTY_PATH) == 0,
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

    errno = 0;
    TEST_ASSERT(fchownat(AT_FDCWD, "", uid, -1, 0) == -1 && errno == ENOENT,
                "empty path without AT_EMPTY_PATH is ENOENT");
    errno = 0;
    TEST_ASSERT(fchownat(dir, "", uid, -1, 0) == -1 && errno == ENOENT,
                "empty path at a descriptor without AT_EMPTY_PATH is ENOENT");
    errno = 0;
    TEST_ASSERT(syscall(SYS_fchownat, -1, "", uid, (gid_t)-1, 0x10000) == -1 && errno == EINVAL,
                "unknown flag is EINVAL before the dirfd is checked");

    // A removed working directory is still changed, without search permission.
    int parent = open(".", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(parent >= 0 && fchdir(dir) == 0, "enter directory");
    TEST_ASSERT(fchmod(dir, 0600) == 0, "remove cwd search permission");
    TEST_ASSERT(unlinkat(parent, "dir", AT_REMOVEDIR) == 0, "remove working directory");
    TEST_ASSERT(syscall(SYS_fchownat, AT_FDCWD, "", uid, (gid_t)-1, AT_EMPTY_PATH) == 0,
                "AT_FDCWD AT_EMPTY_PATH needs no cwd search permission");
    TEST_ASSERT(syscall(SYS_fchownat, AT_FDCWD, "", uid, (gid_t)-1,
                        AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) == 0,
                "AT_FDCWD AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW needs no cwd search");
    TEST_ASSERT(fchdir(parent) == 0 && close(parent) == 0, "restore working directory");
    TEST_ASSERT(fchown(dir, uid, -1) == 0, "fchown removed directory");
    TEST_ASSERT(close(dir) == 0, "close directory");
}

static mode_t mode_of(int fd) {
    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0, "fstat");
    return status.st_mode & 07777;
}

// Sets `fd`'s mode to `mode`, returning whether its set-ID bits were kept.
static int set_mode(int fd, mode_t mode) {
    TEST_ASSERT(fchmod(fd, mode) == 0, "fchmod");
    if (mode_of(fd) != mode) {
        fprintf(stderr, "skipping a set-ID check: fchmod did not keep mode %o\n", mode);
        return 0;
    }
    return 1;
}

// Changes `link` itself, which need not resolve.
static void check_link_itself(const char *link) {
    TEST_ASSERT(lchown(link, uid, -1) == 0, "lchown");
    TEST_ASSERT(lchown(link, -1, lstat_of(link).st_gid) == 0, "lchown to the current group");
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

    int target = open("target", O_CREAT | O_EXCL | O_WRONLY, 0600);
    TEST_ASSERT(target >= 0, "create target");
    TEST_ASSERT(symlink("target", "link") == 0, "symlink");
    // Changing the target clears its set-uid bit, which shows which object was changed.
    int set_uid = set_mode(target, 04700);
    check_link_itself("link");
    TEST_ASSERT(!set_uid || mode_of(target) == 04700, "lchown leaves the target");
    TEST_ASSERT(chown("link", uid, -1) == 0, "chown through a link");
    TEST_ASSERT(!set_uid || mode_of(target) == 0700, "chown changes the target");
    TEST_ASSERT(lstat_of("target").st_uid == uid && close(target) == 0, "target owner");
    TEST_ASSERT(unlink("link") == 0 && unlink("target") == 0 && unlink("dangling") == 0,
                "remove links");
}

// Needs `test_dir()` to be owned by another user, as LiteBox's /tmp is but a native run's own
// `TMPDIR` is not, so the host's directories are never changed.
static void check_not_owner(void) {
    const char *directory = test_dir();
    int fd = open(directory, O_RDONLY | O_DIRECTORY);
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
        // A directory has no set-ID bits to clear, so a nonowner may change neither ID.
        TEST_ASSERT(fchown(fd, -1, -1) == 0, "nonowner fchown leaving ids unchanged");
        TEST_ASSERT(chown(directory, -1, -1) == 0, "nonowner chown leaving ids unchanged");
    } else {
        fprintf(stderr, "skipping nonowner checks: %s is not a nonowner fixture\n", directory);
    }
    TEST_ASSERT(close(fd) == 0, "close nonowner directory");
}

// A pipe has no set-ID bits, so changing neither ID succeeds. Linux also changes a pipe's IDs,
// whose ownership LiteBox does not track, so that is not checked.
static void check_pipe(void) {
    int fds[2];
    TEST_ASSERT(pipe(fds) == 0, "create pipe");
    TEST_ASSERT(fchown(fds[0], -1, -1) == 0, "fchown pipe read end unchanged");
    TEST_ASSERT(fchown(fds[1], -1, -1) == 0, "fchown pipe write end unchanged");
    TEST_ASSERT(close(fds[0]) == 0 && close(fds[1]) == 0, "close pipe");
}

static int in_groups(gid_t group) {
    int count = getgroups(0, NULL);
    TEST_ASSERT(count >= 0, "count groups");
    gid_t *groups = calloc((size_t)count + 1, sizeof(*groups));
    TEST_ASSERT(groups != NULL, "allocate groups");
    count = getgroups(count, groups);
    TEST_ASSERT(count >= 0, "getgroups");
    int found = group == getegid();
    for (int i = 0; i < count; i++) {
        found |= groups[i] == group;
    }
    free(groups);
    return found;
}

// Returns whether `group` is mapped into this user namespace, as it is when there is no map.
static int gid_mapped(gid_t group) {
    FILE *map = fopen("/proc/self/gid_map", "r");
    if (map == NULL) {
        return 1;
    }
    unsigned long inside, outside, count;
    int mapped = 0;
    while (fscanf(map, "%lu %lu %lu", &inside, &outside, &count) == 3) {
        mapped |= group >= inside && group - inside < count;
    }
    fclose(map);
    return mapped;
}

// Even a change of neither ID clears a file's set-user-ID bit, and its set-group-ID bit when it
// is group-executable, but keeps the set-group-ID bit of a file in the caller's group that is not.
static void check_set_id_bits(void) {
    int fd = open("set-id", O_CREAT | O_EXCL | O_RDWR, 0600);
    TEST_ASSERT(fd >= 0, "create set-id file");
    if (set_mode(fd, 04755)) {
        TEST_ASSERT(fchown(fd, -1, -1) == 0, "fchown set-uid file");
        TEST_ASSERT(mode_of(fd) == 0755, "fchown clears the set-uid bit");
    }
    if (set_mode(fd, 04755)) {
        TEST_ASSERT(chown("set-id", -1, -1) == 0, "chown set-uid file");
        TEST_ASSERT(mode_of(fd) == 0755, "chown clears the set-uid bit");
    }
    if (set_mode(fd, 02755)) {
        TEST_ASSERT(fchown(fd, -1, -1) == 0, "fchown group-executable set-gid file");
        TEST_ASSERT(mode_of(fd) == 0755, "fchown clears a group-executable set-gid bit");
    }
    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0, "fstat set-id file");
    if (!in_groups(status.st_gid)) {
        fprintf(stderr, "skipping set-gid preservation: not in the file's group\n");
    } else if (set_mode(fd, 02745)) {
        TEST_ASSERT(fchown(fd, -1, -1) == 0, "fchown set-gid file");
        TEST_ASSERT(mode_of(fd) == 02745, "fchown keeps a non-group-executable set-gid bit");
    }
    TEST_ASSERT(close(fd) == 0 && unlink("set-id") == 0, "remove set-id file");
}

// An unprivileged owner may only give its file to a group it is in.
static void check_foreign_group(void) {
    if (uid == 0) {
        fprintf(stderr, "skipping foreign group check: running as root\n");
        return;
    }
    int fd = open("group", O_CREAT | O_EXCL | O_RDWR, 0600);
    TEST_ASSERT(fd >= 0, "create group file");
    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0, "fstat group file");
    gid_t foreign = 54321;
    while (foreign == status.st_gid || in_groups(foreign)) {
        foreign++;
    }
    if (!gid_mapped(foreign)) {
        // Linux refuses an unmapped group with EINVAL before checking permission.
        fprintf(stderr, "skipping foreign group check: no foreign group is mapped\n");
        TEST_ASSERT(close(fd) == 0 && unlink("group") == 0, "remove group file");
        return;
    }
    errno = 0;
    TEST_ASSERT(fchown(fd, -1, foreign) == -1 && errno == EPERM, "fchown foreign group is EPERM");
    errno = 0;
    TEST_ASSERT(chown("group", -1, foreign) == -1 && errno == EPERM,
                "chown foreign group is EPERM");
    check_owned(fd, status.st_gid);
    TEST_ASSERT(close(fd) == 0 && unlink("group") == 0, "remove group file");
}

int main(int argc, char **argv) {
    char dir[PATH_MAX];
    int symlinks = enter_test_dir(argc, argv, "lb-fchown", dir, sizeof(dir));
    uid = geteuid();
    check_not_owner();
    check_files();
    check_directories();
    check_pipe();
    check_set_id_bits();
    check_foreign_group();
    if (symlinks) {
        check_symlinks();
    }
    TEST_ASSERT(chdir("/") == 0 && rmdir(dir) == 0, "remove working directory");
    puts("fchown: OK");
    return 0;
}
