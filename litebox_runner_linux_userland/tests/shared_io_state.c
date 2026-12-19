// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

#include "helpers.h"
#include <linux/close_range.h>
#include <sys/eventfd.h>

static char stack[64 * 1024] __attribute__((aligned(16)));
static atomic_int thread_done;
static int shared_fd, dir_fd;
static char *executable;

static int in_dir(const char *last) {
    char cwd[4096];
    const char *name = getcwd(cwd, sizeof cwd) ? strrchr(cwd, '/') : NULL;
    return name && strcmp(name + 1, last) == 0;
}

static int share_with_process(void *unused) {
    (void)unused;
    TEST_ASSERT(fchdir(dir_fd) == 0, "change shared cwd by fd");
    TEST_ASSERT(fcntl(shared_fd, F_SETFD, FD_CLOEXEC) == 0, "change shared descriptor flags");
    TEST_ASSERT(dup2(dir_fd, 100) == 100, "install a new fd in the shared table");
    return 0;
}

static int detach_process(void *unused) {
    (void)unused;
    TEST_ASSERT(unshare(CLONE_FILES | CLONE_FS) == 0, "detach fd table and cwd together");
    TEST_ASSERT(in_dir("sub") && fcntl(shared_fd, F_GETFD) == FD_CLOEXEC, "retain copied state");
    TEST_ASSERT(chdir("..") == 0 && close(shared_fd) == 0, "modify the private state");
    return 0;
}

static int copy_or_detach_thread(void *arg) {
    int initially_shared = arg != NULL;
    if (initially_shared) {
        TEST_ASSERT(syscall(SYS_close_range, shared_fd, shared_fd,
                            CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) == 0,
                    "mark close-on-exec only in the detached table");
        TEST_ASSERT(fcntl(shared_fd, F_GETFD) == FD_CLOEXEC, "detached descriptor was marked");
        TEST_ASSERT(unshare(CLONE_FS) == 0, "detach thread cwd");
    }
    TEST_ASSERT(in_dir("sub"), "thread inherits the creator's cwd");
    TEST_ASSERT(openat(dir_fd, "marker", O_RDONLY) >= 0, "thread inherits dirfd for path lookup");
    TEST_ASSERT(close(shared_fd) == 0, "close only in the calling thread");
    TEST_ASSERT(chdir("..") == 0 && !in_dir("sub"), "change only the calling thread's cwd");
    atomic_store_explicit(&thread_done, 1, memory_order_release);
    return 0;
}

static int exec_shared(void *unused) {
    (void)unused;
    char number[24];
    snprintf(number, sizeof number, "%d", shared_fd);
    char *args[] = {executable, "check-exec", number, NULL};
    execv(executable, args);
    TEST_ASSERT(0, "exec with a shared fd table");
    return 1;
}

static void run_process(int (*fn)(void *), int flags) {
    int status;
    pid_t pid = clone(fn, stack + sizeof stack, SIGCHLD | flags, NULL);
    TEST_ASSERT(pid > 0 && waitpid(pid, &status, 0) == pid && status == 0, "shared-I/O child");
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "check-exec") == 0) {
        TEST_ASSERT(fcntl(atoi(argv[2]), F_GETFD) == -1 && errno == EBADF, "exec closes CLOEXEC");
        TEST_ASSERT(in_dir("sub"), "exec preserves cwd");
        return 0;
    }
    executable = argv[0];
    char *dir = mkdtemp(test_path("shared-io-XXXXXX"));
    TEST_ASSERT(dir && chdir(dir) == 0 && mkdir("sub", 0700) == 0, "prepare cwd fixture");
    int marker = open("sub/marker", O_CREAT | O_WRONLY, 0600);
    TEST_ASSERT(marker >= 0 && close(marker) == 0, "create marker");
    shared_fd = eventfd(0, 0);
    dir_fd = open("sub", O_RDONLY | O_DIRECTORY);
    TEST_ASSERT(shared_fd >= 0 && dir_fd >= 0, "open inherited descriptors");

    run_process(share_with_process, CLONE_FS);
    TEST_ASSERT(in_dir("sub") && fcntl(shared_fd, F_GETFD) == 0, "share cwd but not descriptor flags");
    TEST_ASSERT(fcntl(100, F_GETFD) == -1 && errno == EBADF, "child's private fd is not visible");
    TEST_ASSERT(chdir("..") == 0, "reset cwd");

    run_process(share_with_process, CLONE_FILES);
    TEST_ASSERT(!in_dir("sub") && fcntl(shared_fd, F_GETFD) == FD_CLOEXEC, "share only the fd table");
    TEST_ASSERT(openat(100, "marker", O_RDONLY) >= 0 && close(100) == 0, "child's fd survives exit");

    run_process(share_with_process, CLONE_FILES | CLONE_FS);
    TEST_ASSERT(in_dir("sub") && fcntl(100, F_GETFD) == 0, "share both states at once");
    run_process(detach_process, CLONE_FILES | CLONE_FS);
    TEST_ASSERT(in_dir("sub") && fcntl(shared_fd, F_GETFD) == FD_CLOEXEC, "child detached both states");
    run_process(exec_shared, CLONE_FILES | CLONE_FS);
    TEST_ASSERT(fcntl(shared_fd, F_GETFD) == FD_CLOEXEC, "exec left the sharer's table intact");
    TEST_ASSERT(fcntl(shared_fd, F_SETFD, 0) == 0, "clear CLOEXEC for thread tests");

    // Separate stacks: published completion can precede the clone trampoline's exit.
    static char shared_stack[64 * 1024] __attribute__((aligned(16)));
    for (int shared = 0; shared <= 1; ++shared) {
        atomic_store(&thread_done, 0);
        int flags = CLONE_VM | CLONE_SIGHAND | CLONE_THREAD | CLONE_SETTLS;
        if (shared) {
            flags |= CLONE_FILES | CLONE_FS;
        }
        TEST_ASSERT(clone(copy_or_detach_thread,
                          shared ? shared_stack + sizeof shared_stack : stack + sizeof stack,
                          flags, shared ? &thread_done : NULL, NULL, __builtin_thread_pointer()) > 0,
                    "create thread with requested state");
        while (!atomic_load_explicit(&thread_done, memory_order_acquire)) {
            sched_yield();
        }
        TEST_ASSERT(in_dir("sub") && fcntl(shared_fd, F_GETFD) == 0, "other thread retained its state");
    }
    puts("shared I/O state ok");
    return 0;
}
