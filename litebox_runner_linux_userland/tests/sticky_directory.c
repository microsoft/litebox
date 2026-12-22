// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the driver stages another user's entries in a sticky directory"

#include "helpers.h"

int main(int argc, char **argv) {
    TEST_ASSERT(argc == 2 && chdir(argv[1]) == 0, "enter sticky directory");
    expect_errno(unlink("foreign-file"), EPERM, "unlink another user's file");
    expect_errno(rmdir("foreign-dir"), EPERM, "remove another user's directory");
    expect_errno(unlink("foreign-dir"), EPERM, "ownership precedes unlink type check");
    expect_errno(rmdir("foreign-file"), EPERM, "ownership precedes rmdir type check");
    expect_errno(rename("foreign-dir", "foreign-dir/x"), EINVAL, "move directory into itself");

    TEST_ASSERT(close(open("foreign-file", O_WRONLY)) == 0, "open shared file for writing");
    expect_errno(rename("foreign-file", "moved"), EPERM, "rename another user's file");
    TEST_ASSERT(close(open("mine", O_CREAT | O_EXCL | O_WRONLY, 0600)) == 0, "create own file");
    expect_errno(rename("mine", "foreign-file"), EPERM, "replace another user's file");

    struct stat st;
    TEST_ASSERT(stat("foreign-dir", &st) == 0 && S_ISDIR(st.st_mode), "directory survives");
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
