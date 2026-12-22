// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the driver stages another user's entries in a sticky directory"

#include "helpers.h"
#include <sys/mount.h>

int main(int argc, char **argv) {
    TEST_ASSERT(argc == 2, "usage: sticky_directory directory");
    TEST_ASSERT(chdir(argv[1]) == 0, "enter test directory");
    expect_errno(unlink("foreign-link"), EPERM, "unlink another user's dangling symlink");
    char link[8];
    TEST_ASSERT(readlink("foreign-link", link, sizeof(link)) == 7 && memcmp(link, "missing", 7) == 0,
                "dangling symlink survives unchanged");
    expect_errno(unlink("foreign-file"), EPERM, "unlink another user's file");
    expect_errno(rmdir("foreign-dir"), EPERM, "remove another user's directory");
    expect_errno(unlink("foreign-dir"), EPERM, "ownership precedes unlink type check");
    expect_errno(rmdir("foreign-file"), EPERM, "ownership precedes rmdir type check");
    expect_errno(rename("foreign-dir", "foreign-dir/x"), EINVAL, "move directory into itself");
    expect_errno(rename("foreign-dir/child", "foreign-dir"), ENOTEMPTY, "replace ancestor with child");

    struct stat before, st;
    TEST_ASSERT(mkdir("foreign-dir/mine", 0700) == 0 && stat("foreign-dir/mine", &before) == 0,
                "create owned mount target beneath another user's directory");
    expect_errno(mount(NULL, "foreign-dir/mine", "tmpfs", 0, NULL), EPERM,
                 "mount beneath a protected sticky entry");
    TEST_ASSERT(stat("foreign-dir/mine", &st) == 0 && st.st_dev == before.st_dev &&
                st.st_ino == before.st_ino, "denied mount leaves target visible");

    TEST_ASSERT(close(open("mine", O_CREAT | O_EXCL | O_WRONLY, 0600)) == 0, "create own file");
    expect_errno(rename("mine", "foreign-file"), EPERM, "replace untouched foreign file");
    TEST_ASSERT(stat("mine", &st) == 0 && st.st_uid == geteuid() &&
                stat("foreign-file", &st) == 0 && st.st_uid != geteuid(), "both files survive");
    TEST_ASSERT(close(open("foreign-file", O_WRONLY)) == 0, "open shared file for writing");
    expect_errno(rename("foreign-file", "moved"), EPERM, "rename another user's file");
    expect_errno(rename("mine", "foreign-file"), EPERM, "replace another user's file");

    TEST_ASSERT(stat("foreign-dir", &st) == 0 && S_ISDIR(st.st_mode), "directory survives");
    TEST_ASSERT(stat("foreign-dir/child", &st) == 0 && S_ISDIR(st.st_mode), "child survives");
    expect_errno(stat("moved", &st), ENOENT, "failed rename created no destination");
    char data[8];
    int fd = open("foreign-file", O_RDONLY);
    TEST_ASSERT(fd >= 0 && read(fd, data, sizeof(data)) == sizeof(data) &&
                memcmp(data, "original", sizeof(data)) == 0 && close(fd) == 0,
                "foreign file survives unchanged");
    TEST_ASSERT(rename("mine", "moved") == 0 && unlink("moved") == 0, "rename and unlink own file");
    TEST_ASSERT(mkdir("mine", 0700) == 0 && rmdir("mine") == 0, "remove own directory");
    puts("sticky directory ok");
    return 0;
}
