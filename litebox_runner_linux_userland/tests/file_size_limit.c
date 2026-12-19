// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

// Checks RLIMIT_FSIZE: writes stop at the limit, then fail with EFBIG and SIGXFSZ, as do extending
// truncations, while shrinking and non-regular files are unaffected.

#include "helpers.h"
#include <sys/resource.h>

static volatile sig_atomic_t xfsz_count;

static void on_xfsz(int signal) {
    (void)signal;
    xfsz_count++;
}

static void set_file_size_limit(rlim_t limit) {
    struct rlimit current;
    TEST_ASSERT(getrlimit(RLIMIT_FSIZE, &current) == 0, "getrlimit");
    struct rlimit lowered = {.rlim_cur = limit, .rlim_max = current.rlim_max};
    TEST_ASSERT(setrlimit(RLIMIT_FSIZE, &lowered) == 0, "setrlimit");
}

static void expect_size(int fd, off_t size) {
    struct stat st;
    TEST_ASSERT(fstat(fd, &st) == 0 && st.st_size == size, "file size");
}

static void expect_efbig(ssize_t result, int expected_signals, const char *what) {
    TEST_ASSERT(result == -1 && errno == EFBIG, what);
    TEST_ASSERT(xfsz_count == expected_signals, "SIGXFSZ delivered once per failure");
}

int main(void) {
    char *path = test_path("lb_file_size_limit_XXXXXX");
    int fd = mkstemp(path);
    TEST_ASSERT(fd >= 0, "create file");
    int append = open(path, O_WRONLY | O_APPEND);
    TEST_ASSERT(append >= 0, "open for append");
    TEST_ASSERT(signal(SIGXFSZ, on_xfsz) != SIG_ERR, "catch SIGXFSZ");
    set_file_size_limit(4);

    TEST_ASSERT(ftruncate(fd, -1) == -1 && errno == EINVAL, "negative length");
    int null = open("/dev/null", O_WRONLY);
    TEST_ASSERT(null >= 0, "open /dev/null");
    TEST_ASSERT(ftruncate(null, 5) == -1 && errno == EINVAL, "truncate /dev/null");
    TEST_ASSERT(close(null) == 0, "close /dev/null");
    TEST_ASSERT(xfsz_count == 0, "invalid truncations raise no signal");

    // A write crossing the limit stops there, without a signal.
    TEST_ASSERT(write(fd, "abcdefgh", 8) == 4, "short write at the limit");
    TEST_ASSERT(xfsz_count == 0, "short write raises no signal");
    expect_size(fd, 4);
    expect_efbig(write(fd, "e", 1), 1, "write at the limit");
    expect_efbig(write(append, "z", 1), 2, "append at the limit");
    expect_efbig(pwrite(fd, "z", 1, 9), 3, "pwrite past the limit");

    // Bytes below the limit stay writable, and empty writes succeed.
    TEST_ASSERT(pwrite(fd, "B", 1, 1) == 1, "overwrite below the limit");
    TEST_ASSERT(write(fd, "", 0) == 0, "empty write at the limit");
    TEST_ASSERT(xfsz_count == 3, "no signal without a failure");

    // Truncation fails only when it would extend the file past the limit.
    expect_efbig(ftruncate(fd, 5), 4, "extending truncation");
    TEST_ASSERT(ftruncate(fd, 4) == 0, "truncation to the limit");
    set_file_size_limit(1);
    TEST_ASSERT(ftruncate(fd, 3) == 0, "shrinking past the limit");
    expect_size(fd, 3);
    char contents[3];
    TEST_ASSERT(pread(fd, contents, sizeof(contents), 0) == 3 &&
                memcmp(contents, "aBc", 3) == 0, "contents kept");
    TEST_ASSERT(ftruncate(append, 2) == 0, "shrink through another open");
    expect_efbig(ftruncate(fd, 3), 5, "regrow past the limit after shrink");
    expect_size(fd, 2);

    // Pipes are not regular files.
    int pipe_fds[2];
    TEST_ASSERT(pipe(pipe_fds) == 0, "pipe");
    TEST_ASSERT(write(pipe_fds[1], "pipe", 4) == 4, "pipe ignores the limit");

    // An ignored signal still fails the write.
    TEST_ASSERT(signal(SIGXFSZ, SIG_IGN) != SIG_ERR, "ignore SIGXFSZ");
    expect_efbig(write(append, "z", 1), 5, "write with SIGXFSZ ignored");

    // A child inherits the limit, and the default action ends it.
    TEST_ASSERT(signal(SIGXFSZ, SIG_DFL) != SIG_ERR, "restore SIGXFSZ");
    pid_t child = raw_fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        (void)!write(append, "z", 1);
        _exit(0);
    }
    int status;
    TEST_ASSERT(waitpid(child, &status, 0) == child, "wait for child");
    TEST_ASSERT(WIFSIGNALED(status) && WTERMSIG(status) == SIGXFSZ, "child killed by SIGXFSZ");

    TEST_ASSERT(unlink(path) == 0, "remove file");
    puts("file_size_limit: ok");
    return 0;
}
