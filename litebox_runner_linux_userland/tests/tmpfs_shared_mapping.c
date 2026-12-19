// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the dedicated broker driver checks shared mappings on a guest-mounted tmpfs"

// Checks that a file of a tmpfs that the guest mounts maps shared, as the root's files do.

#include "helpers.h"
#include <sys/mman.h>
#include <sys/mount.h>

int main(void) {
    char *directory = mkdtemp(test_path("lb_tmpfs_shared_XXXXXX"));
    TEST_ASSERT(directory != NULL && chdir(directory) == 0, "enter test directory");
    TEST_ASSERT(mkdir("tmpfs", 0700) == 0, "create mountpoint");
    TEST_ASSERT(mount(NULL, "tmpfs", "tmpfs", 0, NULL) == 0, "mount tmpfs");
    int fd = open("tmpfs/file", O_CREAT | O_RDWR, 0600);
    TEST_ASSERT(fd >= 0 && ftruncate(fd, 4096) == 0, "create file");
    char *mapped = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    TEST_ASSERT(mapped != MAP_FAILED, "map shared");
    memcpy(mapped, "shared", 6);
    char data[6];
    TEST_ASSERT(pread(fd, data, sizeof(data), 0) == 6 && memcmp(data, "shared", 6) == 0,
                "read the mapping's write");
    printf("tmpfs shared mapping ok\n");
    return 0;
}
