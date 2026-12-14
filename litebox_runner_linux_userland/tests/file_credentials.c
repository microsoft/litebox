// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// File permission rules that depend on who asks, given one directory. Run as root, with a
// directory on a read-only mount holding `file` and a symbolic link `link`, it checks that the
// mount refuses write access and permission changes, and that root overrides permission bits,
// except a regular file's missing execute bits. Run as anyone else, with a fixture directory of
// another user, it checks that:
// - the owner of a mode-000 file or directory gets no access from its ownership;
// - owners change their files' owner and group only to their own;
// - in the fixture's sticky `sticky`, only the owners of an entry or of the directory remove or
//   rename it, while write permission suffices in `open`;
// - the fixture's set-group-ID `shared` gives new entries its group, and new directories its flag
//   too, while `plain` gives the creator's group.

#include "helpers.h"

#define OTHER 54321
#define GROUP 4242

static void expect_error(int result, int error, const char *what) {
    TEST_ASSERT(result == -1 && errno == error, what);
}

static void create_file(const char *path, mode_t mode) {
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, mode);
    TEST_ASSERT(fd >= 0 && close(fd) == 0, path);
}

static void check_root_override(void) {
    TEST_ASSERT(mkdir("locked", 0) == 0, "create mode-000 directory");
    create_file("locked/file", 0);
    int fd = open("locked/file", O_RDWR);
    TEST_ASSERT(fd >= 0 && close(fd) == 0, "root opens a mode-000 file");
    TEST_ASSERT(access("locked", X_OK) == 0, "root searches a mode-000 directory");
    expect_error(access("locked/file", X_OK), EACCES, "root executes a file without x bits");
}

static void check_owner(void) {
    TEST_ASSERT(mkdir("locked", 0) == 0, "create mode-000 directory");
    expect_error(access("locked", X_OK), EACCES, "owner searches a mode-000 directory");
    create_file("file", 0);
    expect_error(open("file", O_RDONLY), EACCES, "owner opens a mode-000 file");

    expect_error(chown("file", OTHER, (gid_t)-1), EPERM, "give a file away");
    expect_error(chown("file", (uid_t)-1, GROUP), EPERM, "change to a group not held");
    TEST_ASSERT(chown("file", getuid(), getgid()) == 0, "keep the owner and group");
}

static void check_sticky(const char *fixture) {
    TEST_ASSERT(chdir(fixture) == 0 && chdir("sticky") == 0, "enter sticky directory");
    expect_error(rmdir("subdir"), EPERM, "remove another user's directory");
    expect_error(unlink("file"), EPERM, "unlink another user's file");
    expect_error(rename("moved", "renamed"), EPERM, "rename another user's file");
    TEST_ASSERT(chdir("../open") == 0, "enter open directory");
    TEST_ASSERT(rmdir("subdir") == 0, "remove another user's directory");
    TEST_ASSERT(unlink("file") == 0, "unlink another user's file");
    TEST_ASSERT(rename("moved", "renamed") == 0, "rename another user's file");
}

static void check_group(const char *path, gid_t group, int setgid) {
    struct stat status;
    TEST_ASSERT(stat(path, &status) == 0, path);
    TEST_ASSERT(status.st_gid == group && !!(status.st_mode & S_ISGID) == setgid, path);
}

static void check_setgid(const char *fixture) {
    TEST_ASSERT(chdir(fixture) == 0, "enter fixture");
    struct stat shared;
    TEST_ASSERT(stat("shared", &shared) == 0 && (shared.st_mode & S_ISGID), "stat shared");
    TEST_ASSERT(shared.st_gid != getegid(), "the fixture's group is another");
    for (int i = 0; i < 2; i++) {
        const char *dir = i == 0 ? "shared" : "plain";
        TEST_ASSERT(chdir(dir) == 0, dir);
        TEST_ASSERT(mkdir("child", 0700) == 0, "create child");
        TEST_ASSERT(mkdir("child/grandchild", 0700) == 0, "create grandchild");
        create_file("child/file", 0600);
        gid_t group = i == 0 ? shared.st_gid : getegid();
        check_group("child", group, i == 0);
        check_group("child/grandchild", group, i == 0);
        check_group("child/file", group, 0);
        TEST_ASSERT(chdir("..") == 0, "leave directory");
    }
}

static void check_read_only(const char *read_only) {
    char *file = join_path(read_only, "file");
    char *link = join_path(read_only, "link");
    expect_error(access(read_only, W_OK), EROFS, "write access to a read-only directory");
    expect_error(access(file, W_OK), EROFS, "write access to a read-only file");
    // The link dangles, so only the link itself is read-only.
    expect_error(access(link, W_OK), ENOENT, "write access through a dangling symbolic link");
    // Older glibc emulates `faccessat` flags with `fstatat`, so ask the kernel directly.
    expect_error((int)syscall(SYS_faccessat2, AT_FDCWD, link, W_OK, AT_SYMLINK_NOFOLLOW), EROFS,
                 "write access to a read-only symbolic link");
    expect_error(chmod(file, 0600), EROFS, "chmod on a read-only mount");
    expect_error(chown(file, (uid_t)-1, (gid_t)-1), EROFS, "chown on a read-only mount");
    free(link);
    free(file);
}

int main(int argc, char **argv) {
    TEST_ASSERT(argc == 2, "usage: file_credentials READ-ONLY-DIR|FIXTURE-DIR");
    int root = geteuid() == 0;
    if (root) {
        check_read_only(argv[1]);
    }
    char dir[256];
    enter_test_dir(1, argv, "file_credentials", dir, sizeof dir);
    if (root) {
        check_root_override();
    } else {
        check_owner();
        check_sticky(argv[1]);
        check_setgid(argv[1]);
    }
    puts("file credentials ok");
    return 0;
}
