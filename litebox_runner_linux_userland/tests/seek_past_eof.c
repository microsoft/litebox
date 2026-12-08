// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// A regular file may be positioned past its end, where reads find nothing and a write leaves a
// hole of zeros, as the GNU assembler relies on when it lays out object files.

#define _GNU_SOURCE
#include "helpers.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int main(void) {
    char *path = test_path("seek_past_eof");
    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    TEST_ASSERT(fd >= 0, "open");
    TEST_ASSERT(write(fd, "ab", 2) == 2, "write");

    TEST_ASSERT(lseek(fd, 100, SEEK_SET) == 100, "SEEK_SET past the end");
    char buf[128];
    TEST_ASSERT(read(fd, buf, sizeof buf) == 0, "read past the end");
    TEST_ASSERT(lseek(fd, 3, SEEK_END) == 5, "SEEK_END past the end");
    TEST_ASSERT(lseek(fd, 2, SEEK_CUR) == 7, "SEEK_CUR past the end");
    TEST_ASSERT(write(fd, "z", 1) == 1, "write past the end");
    struct stat st;
    TEST_ASSERT(fstat(fd, &st) == 0 && st.st_size == 8, "size after the write");
    TEST_ASSERT(pread(fd, buf, sizeof buf, 0) == 8 && memcmp(buf, "ab\0\0\0\0\0z", 8) == 0,
                "contents with a hole");

    errno = 0;
    TEST_ASSERT(lseek(fd, -1, SEEK_SET) == -1 && errno == EINVAL, "negative position");
    TEST_ASSERT(lseek(fd, 0, SEEK_CUR) == 8, "position after a failed seek");
    errno = 0;
    TEST_ASSERT(lseek(fd, LLONG_MAX, SEEK_CUR) == -1 && errno == EINVAL, "position overflow");
    TEST_ASSERT(lseek(fd, 0, SEEK_CUR) == 8, "position after an overflowing seek");
    errno = 0;
    TEST_ASSERT(pread(fd, buf, sizeof buf, LLONG_MAX - 8) == -1 && errno == EINVAL,
                "read past the largest offset");
    errno = 0;
    TEST_ASSERT(pwrite(fd, "z", 2, LLONG_MAX - 1) == -1 && errno == EINVAL,
                "write past the largest offset");

    // The whole access is checked, not just a prefix that fits.
    size_t big = (1 << 20) + 1;
    char *data = calloc(big, 1);
    TEST_ASSERT(data != NULL, "calloc");
    errno = 0;
    TEST_ASSERT(pread(fd, data, big, LLONG_MAX - (1 << 20)) == -1 && errno == EINVAL,
                "large read past the largest offset");
    errno = 0;
    TEST_ASSERT(pwrite(fd, data, big, LLONG_MAX - (1 << 20)) == -1 && errno == EINVAL,
                "large write past the largest offset");
    TEST_ASSERT(fstat(fd, &st) == 0 && st.st_size == 8, "size after the rejected writes");
    free(data);

    close(fd);
    unlink(path);
    printf("seek_past_eof: OK\n");
    return 0;
}
