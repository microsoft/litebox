// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the driver stages another user's entries in a sticky directory"

#include "helpers.h"

static void test_ownership(const char *operation) {
    if (strcmp(operation, "root") == 0) {
        TEST_ASSERT(mkdir("shared", 0700) == 0 && chdir("shared") == 0, "create shared directory");
        TEST_ASSERT(chmod(".", 01777) == 0, "make shared directory sticky");
        TEST_ASSERT(chown(".", 1000, -1) == 0, "set sticky parent owner");
        TEST_ASSERT(mkdir("foreign", 0700) == 0 && chown("foreign", 1001, -1) == 0,
                    "set foreign child owner");
        TEST_ASSERT(rmdir("foreign") == 0, "root removes another user's directory");
        TEST_ASSERT(mkdir("first", 0700) == 0 && mkdir("second", 0700) == 0, "create root's entries");
        return;
    }
    TEST_ASSERT(chdir("shared") == 0, "enter shared directory");
    if (strcmp(operation, "denied") == 0) {
        expect_errno(rmdir("second"), EPERM, "sticky bit protects root's entry");
        struct stat st;
        TEST_ASSERT(stat("second", &st) == 0 && S_ISDIR(st.st_mode), "denied entry survives");
    } else if (strcmp(operation, "owner") == 0) {
        TEST_ASSERT(rmdir("first") == 0, "directory owner removes root's entry");
        TEST_ASSERT(chmod(".", 0777) == 0, "directory owner clears sticky bit");
    } else {
        TEST_ASSERT(strcmp(operation, "cleared") == 0, "known ownership operation");
        TEST_ASSERT(rmdir("second") == 0, "non-owner removes entry after sticky bit is cleared");
    }
}

int main(int argc, char **argv) {
    TEST_ASSERT((argc == 2 || argc == 3) && chdir(argv[1]) == 0, "enter test directory");
    if (argc == 3) {
        test_ownership(argv[2]);
        return 0;
    }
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

    TEST_ASSERT(close(open("foreign-file", O_WRONLY)) == 0, "open shared file for writing");
    expect_errno(rename("foreign-file", "moved"), EPERM, "rename another user's file");
    TEST_ASSERT(close(open("mine", O_CREAT | O_EXCL | O_WRONLY, 0600)) == 0, "create own file");
    expect_errno(rename("mine", "foreign-file"), EPERM, "replace another user's file");

    struct stat st;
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
