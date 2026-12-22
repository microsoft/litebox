// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the driver runs multiple users on a shared broker"

#include "helpers.h"
#include <sys/mount.h>

int main(int argc, char **argv) {
    TEST_ASSERT(argc == 3, "usage: sticky_directory_ownership directory operation");
    TEST_ASSERT(chdir(argv[1]) == 0, "enter test directory");
    const char *operation = argv[2];
    if (strcmp(operation, "root") == 0) {
        TEST_ASSERT(mkdir("shared", 0700) == 0 && chdir("shared") == 0, "create shared directory");
        TEST_ASSERT(chmod(".", 01777) == 0, "make shared directory sticky");
        TEST_ASSERT(chown(".", 1000, -1) == 0, "set sticky parent owner");
        TEST_ASSERT(mkdir("foreign", 0700) == 0 && chown("foreign", 1001, -1) == 0,
                    "set foreign child owner");
        TEST_ASSERT(rmdir("foreign") == 0, "root removes another user's directory");
        TEST_ASSERT(mkdir("first", 0700) == 0 && mkdir("second", 0700) == 0, "create root's entries");
        TEST_ASSERT(mkdir("covered", 0700) == 0 && mount(NULL, "covered", "tmpfs", 0, NULL) == 0,
                    "mount over root's directory");
        TEST_ASSERT(chown("covered", 1002, -1) == 0, "give mounted root to non-owner");
        return 0;
    }
    TEST_ASSERT(chdir("shared") == 0, "enter shared directory");
    if (strcmp(operation, "denied") == 0) {
        expect_errno(rmdir("second"), EPERM, "sticky bit protects root's entry");
        struct stat st;
        TEST_ASSERT(stat("second", &st) == 0 && S_ISDIR(st.st_mode), "denied entry survives");
        TEST_ASSERT(rmdir("covered") == -1, "cannot remove mountpoint");
        TEST_ASSERT(unlink("covered") == -1, "cannot unlink mountpoint");
        TEST_ASSERT(rename("covered", "moved") == -1, "cannot rename mountpoint");
        TEST_ASSERT(mkdir("mine", 0700) == 0, "create replacement source");
        TEST_ASSERT(rename("mine", "covered") == -1, "cannot replace mountpoint");
        TEST_ASSERT(stat("covered", &st) == 0 && st.st_uid == geteuid() && rmdir("mine") == 0,
                    "mount and replacement source survive");
    } else if (strcmp(operation, "owner") == 0) {
        TEST_ASSERT(rmdir("first") == 0, "directory owner removes root's entry");
        TEST_ASSERT(chmod(".", 0777) == 0, "directory owner clears sticky bit");
    } else {
        TEST_ASSERT(strcmp(operation, "cleared") == 0, "known ownership operation");
        TEST_ASSERT(rmdir("second") == 0, "non-owner removes entry after sticky bit is cleared");
    }
    return 0;
}
