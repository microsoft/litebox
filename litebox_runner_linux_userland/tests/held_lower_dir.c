// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the driver stages a lower-layer directory and runs as its owner"

#include "helpers.h"

static void expect_sync(int fd, const char *what) {
    TEST_ASSERT(fsync(fd) == 0 && fdatasync(fd) == 0, what);
}

// Once removed, a held directory must not bring back its removed entries, even where (as for
// LiteBox's read-only lower layer) they still exist beneath the removal.
// Usage: held_lower_dir directory, which holds the regular files `entry` and `target`.
int main(int argc, char **argv) {
    TEST_ASSERT(argc == 2, "usage: held_lower_dir directory");
    int fd = open(argv[1], O_PATH | O_DIRECTORY);
    TEST_ASSERT(fd >= 0, "open directory");
    int dir = open(argv[1], O_RDONLY | O_DIRECTORY);
    int unsynced = open(argv[1], O_RDONLY | O_DIRECTORY);
    int file = openat(fd, "entry", O_RDONLY);
    TEST_ASSERT(dir >= 0 && unsynced >= 0 && file >= 0, "open held objects");
    expect_sync(dir, "sync held directory");
    expect_sync(file, "sync held file");
    struct stat st;
    TEST_ASSERT(fstatat(fd, "..", &st, 0) == 0 && st.st_nlink == 3, "parent has one subdirectory");
    TEST_ASSERT(fstat(fd, &st) == 0 && st.st_nlink == 2, "no child directories");
    TEST_ASSERT(fstatat(fd, "entry", &st, 0) == 0 && S_ISREG(st.st_mode), "entry exists");
    TEST_ASSERT(unlinkat(fd, "entry", 0) == 0, "unlink entry through the fd");
    expect_errno(fstatat(fd, "entry", &st, 0), ENOENT, "unlinked entry is gone");
    expect_sync(dir, "sync held directory after unlink");
    expect_sync(file, "sync unlinked file");
    struct stat held;
    TEST_ASSERT(fstat(fd, &held) == 0 && stat(argv[1], &st) == 0 &&
                    held.st_nlink > 0 && held.st_nlink == st.st_nlink,
                "held and named directory agree after unlink");

    int replacement = openat(fd, "entry", O_CREAT | O_EXCL | O_RDWR, 0600);
    TEST_ASSERT(replacement >= 0, "recreate entry");
    TEST_ASSERT(fstat(file, &st) == 0 && st.st_nlink == 0,
                "reusing the name leaves the original file unlinked");
    TEST_ASSERT(fstat(replacement, &st) == 0 && st.st_nlink == 1,
                "replacement has one link");
    int target = openat(fd, "target", O_RDONLY);
    TEST_ASSERT(target >= 0, "open lower rename target");
    TEST_ASSERT(renameat(fd, "entry", fd, "target") == 0, "replace lower target");
    TEST_ASSERT(fstat(target, &st) == 0 && st.st_nlink == 0, "replaced lower target is unlinked");
    TEST_ASSERT(fstatat(fd, "target", &st, 0) == 0 && st.st_nlink == 1,
                "renamed replacement has one link");
    TEST_ASSERT(close(target) == 0 && close(replacement) == 0, "close rename handles");
    TEST_ASSERT(unlinkat(fd, "target", 0) == 0, "remove replacement");

    TEST_ASSERT(rmdir(argv[1]) == 0, "remove directory");
    expect_sync(unsynced, "sync removed directory");
    expect_errno(fstatat(fd, "entry", &st, 0), ENOENT, "removed directory stays empty");
    TEST_ASSERT(fstatat(fd, ".", &st, 0) == 0 && S_ISDIR(st.st_mode), "held directory is live");
    TEST_ASSERT(fstat(fd, &st) == 0 && st.st_nlink == 0, "removed directory has no links");
    expect_errno(openat(fd, "new", O_CREAT | O_WRONLY, 0600), ENOENT, "no creation in it");
    TEST_ASSERT(close(fd) == 0, "close directory");
    TEST_ASSERT(close(dir) == 0 && close(unsynced) == 0 && close(file) == 0, "close held objects");
    puts("held lower directory ok");
    return 0;
}
