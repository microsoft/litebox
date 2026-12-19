// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess-exec-child = "spawns vfork_exec_child to check file actions and descriptor isolation"

// `posix_spawn` file actions change only the child's descriptor table, which then transfers through
// `execve`. A vfork child that exits without `execve` changes only its own descriptors and working
// directory, and its descriptors close when the parent resumes.

#define _GNU_SOURCE
#include "helpers.h"
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#define CWD_FILE "vfork_fd_ops_cwd"
#define OPENED_FD 10

extern char **environ;

static int is_open(int fd) { return fcntl(fd, F_GETFD) != -1; }

static int is_cloexec(int fd) { return fcntl(fd, F_GETFD) == FD_CLOEXEC; }

int main(int argc, char **argv) {
    if (argc != 2 || argv[1][0] != '/') {
        fprintf(stderr, "usage: %s /absolute/child/path\n", argv[0]);
        return 2;
    }

    char *log_path = test_path("vfork_fd_ops_log");
    int log = open(log_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    // A close-on-exec descriptor far above the others, which the children also get.
    int high[300];
    for (int i = 0; i < 300; i++) {
        high[i] = fcntl(log, F_DUPFD_CLOEXEC, 0);
    }
    for (int i = 0; i < 299; i++) {
        close(high[i]);
    }
    // The spawned child closes the pipe in its own table, so its fresh runner does not inherit it.
    int p[2];
    if (log < 0 || high[299] < 0 || pipe2(p, O_NONBLOCK) != 0) {
        perror("setup");
        return 3;
    }

    // The child reports its descriptors through its stdout, which is `log`.
    posix_spawn_file_actions_t actions;
    posix_spawn_file_actions_init(&actions);
    posix_spawn_file_actions_addclose(&actions, p[0]);
    posix_spawn_file_actions_addclose(&actions, p[1]);
    posix_spawn_file_actions_adddup2(&actions, log, 1);
    posix_spawn_file_actions_adddup2(&actions, log, log);
    posix_spawn_file_actions_addopen(&actions, OPENED_FD, log_path, O_RDONLY, 0);
    char *child_argv[] = {argv[1], "open-fds", NULL};
    fflush(stdout);
    pid_t child;
    int ret = posix_spawn(&child, argv[1], &actions, NULL, child_argv, environ);
    int status = 0;
    pid_t waited = ret == 0 ? waitpid(child, &status, 0) : -1;
    int opened_closed = !is_open(OPENED_FD) && errno == EBADF;
    off_t offset = lseek(log, 0, SEEK_CUR);
    char contents[512];
    ssize_t length = pread(log, contents, sizeof contents, 0);
    int exited = waited == child && WIFEXITED(status);
    int pipe_open = is_open(p[0]) && is_open(p[1]);
    printf("spawn ret=%d exited=%d code=%d log_cloexec=%d pipe_open=%d opened_closed=%d "
           "offset=%lld length=%zd\n",
           ret, exited, WEXITSTATUS(status), is_cloexec(log), pipe_open, opened_closed,
           (long long)offset, length);
    if (length > 0) {
        fwrite(contents, 1, length, stdout);
    }
    // The child had only the standard streams, `log`, and the descriptor its file action opened,
    // and wrote through its stdout at the offset the parent's `log` shares.
    char expected[64];
    int expected_length =
        snprintf(expected, sizeof expected, "child-open-fds 0 1 2 %d %d\n", log, OPENED_FD);
    int failures = ret != 0 || !exited || WEXITSTATUS(status) != 42 || !is_cloexec(log) ||
                   !pipe_open || !opened_closed;
    failures += length != expected_length || memcmp(contents, expected, expected_length) != 0 ||
                offset != length;

    // The child changes its own descriptors and working directory, and exits without `execve`.
    char parent_cwd[256];
    char *cwd_path = test_path(CWD_FILE);
    unlink(cwd_path);
    int dir = open(test_dir(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0 || chdir("/") != 0 || getcwd(parent_cwd, sizeof parent_cwd) == NULL) {
        perror("cwd setup");
        return 4;
    }
    fflush(stdout);
    child = vfork();
    if (child == 0) {
        if (!is_cloexec(log) || fcntl(log, F_SETFD, 0) != 0 || dup2(p[1], 1) != 1 ||
            close(p[1]) != 0 || write(1, "x", 1) != 1) {
            _exit(1);
        }
        // A relative path then resolves against the directory `fchdir` changed to.
        if (fchdir(dir) != 0 || close(open(CWD_FILE, O_WRONLY | O_CREAT, 0600)) != 0) {
            _exit(2);
        }
        _exit(0);
    }
    waited = child < 0 ? -1 : waitpid(child, &status, 0);
    pipe_open = is_open(p[0]) && is_open(p[1]);
    char cwd[256];
    int cwd_kept = getcwd(cwd, sizeof cwd) != NULL && strcmp(cwd, parent_cwd) == 0;
    int child_cwd = access(cwd_path, F_OK) == 0;
    close(p[1]);
    // The pipe reaches end-of-file only once the child's copies of its write end are closed too.
    char byte = 0;
    ssize_t first = read(p[0], &byte, 1);
    ssize_t second = read(p[0], &byte, 1);
    exited = waited == child && WIFEXITED(status);
    printf("vfork exited=%d code=%d log_cloexec=%d pipe_open=%d first=%zd byte=%c second=%zd "
           "child_cwd=%d cwd_kept=%d\n",
           exited, WEXITSTATUS(status), is_cloexec(log), pipe_open, first, byte, second, child_cwd,
           cwd_kept);
    failures += !exited || WEXITSTATUS(status) != 0 || !is_cloexec(log) || !pipe_open ||
                first != 1 || byte != 'x' || second != 0 || !child_cwd || !cwd_kept;
    return failures != 0;
}
