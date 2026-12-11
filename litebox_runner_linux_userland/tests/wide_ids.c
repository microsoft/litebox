// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#include "helpers.h"

int main(int argc, char **argv) {
    TEST_ASSERT(argc == 3, "usage: wide_ids UID GID");
    uid_t uid = (uid_t)strtoul(argv[1], NULL, 10);
    gid_t gid = (gid_t)strtoul(argv[2], NULL, 10);
    TEST_ASSERT(getuid() == uid && geteuid() == uid, "uid should be the requested one");
    TEST_ASSERT(getgid() == gid && getegid() == gid, "gid should be the requested one");

    char *path = test_path("lb_wide_ids_XXXXXX");
    struct stat st;
    TEST_ASSERT(mkdtemp(path) != NULL, "mkdtemp failed");
    TEST_ASSERT(stat(path, &st) == 0, "stat failed");
    TEST_ASSERT(st.st_uid == uid && st.st_gid == gid, "a new directory should be owned by the caller");
    TEST_ASSERT(access(path, W_OK) == 0, "the owner should be able to write");
    TEST_ASSERT(chown(path, uid, gid) == 0, "chown to the caller's own ids should succeed");
    TEST_ASSERT(rmdir(path) == 0, "rmdir failed");
    puts("wide ids ok");
    return 0;
}
