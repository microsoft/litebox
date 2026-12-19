// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: multiprocess

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>
#include "helpers.h"

#define BUFFER_SIZE (4 * 1024 * 1024)
#define ALARM_SECONDS 3600

static int global_value = 1;
static volatile sig_atomic_t usr1_count;
static volatile sig_atomic_t sigchld_count;
// The children reaped, and whether each one's `SIGCHLD` was handled when `waitpid` reaped it.
static int reaped_count;
static int sigchld_before_reap = 1;
// A page written and then made inaccessible, and an inaccessible reservation never written.
static unsigned char *hidden;
static unsigned char *reserved;

// The stack that `clone` and `clone3` children without `CLONE_VM` start on.
static char clone_stack[64 * 1024] __attribute__((aligned(16)));
static int clone_form_failures;

// Exits 11 if running on `clone_stack`, or 12 otherwise.
static void __attribute__((noreturn, used)) exit_with_stack_status(void) {
    // On RISC-V, the frame address is the caller's stack pointer, which may be the stack's top.
    uintptr_t frame = (uintptr_t)__builtin_frame_address(0);
    int on_stack =
        frame > (uintptr_t)clone_stack && frame <= (uintptr_t)clone_stack + sizeof(clone_stack);
    _exit(on_stack ? 11 : 12);
}

static int clone_child_entry(void *arg) {
    (void)arg;
    exit_with_stack_status();
}

// Calls `clone3`, returning its raw result, which is negative errno on failure. A child returns
// onto `clone_stack`, where it calls `exit_with_stack_status`, as `syscall` cannot return there.
static long clone3_onto_clone_stack(void *args, size_t size) {
    long ret;
#if defined(__x86_64__)
    __asm__ volatile("syscall\n\t"
                     "test %%rax, %%rax\n\t"
                     "jnz 1f\n\t"
                     "call exit_with_stack_status\n\t"
                     "1:"
                     : "=a"(ret)
                     : "a"((long)SYS_clone3), "D"(args), "S"(size)
                     : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long x0 __asm__("x0") = (long)args;
    register long x1 __asm__("x1") = (long)size;
    register long x8 __asm__("x8") = SYS_clone3;
    __asm__ volatile("svc #0\n\t"
                     "cbnz x0, 1f\n\t"
                     "bl exit_with_stack_status\n\t"
                     "1:"
                     : "+r"(x0)
                     : "r"(x1), "r"(x8)
                     : "x30", "memory");
    ret = x0;
#elif defined(__riscv)
    register long a0 __asm__("a0") = (long)args;
    register long a1 __asm__("a1") = (long)size;
    register long a7 __asm__("a7") = SYS_clone3;
    __asm__ volatile("ecall\n\t"
                     "bnez a0, 1f\n\t"
                     "call exit_with_stack_status\n\t"
                     "1:"
                     : "+r"(a0)
                     : "r"(a1), "r"(a7)
                     : "ra", "memory");
    ret = a0;
#else
#error "unsupported architecture"
#endif
    return ret;
}

static void report_clone_form(const char *name, int ok) {
    printf("clone-form %s ok=%d\n", name, ok);
    clone_form_failures += !ok;
}

// Returns whether `child` was created, stored at `parent_tid`, and exited from `clone_stack`.
static int ran_on_clone_stack(long child, pid_t parent_tid) {
    int status = 0;
    return child > 0 && waitpid((pid_t)child, &status, 0) == child && parent_tid == child &&
           WIFEXITED(status) && WEXITSTATUS(status) == 11;
}

// Returns whether `clone3` with the `size` bytes at `args` fails with `error`, reaping any child.
static int clone3_fails_with(void *args, size_t size, int error) {
    long ret = clone3_onto_clone_stack(args, size);
    if (ret > 0) {
        waitpid((pid_t)ret, NULL, 0);
    }
    return ret == -error;
}

// Checks the `clone` and `clone3` paths of `fork`, returning the number of failures.
static int check_clone_forms(void) {
    pid_t parent_tid = 0;
    pid_t child = clone(clone_child_entry, clone_stack + sizeof(clone_stack),
                        CLONE_PARENT_SETTID | SIGCHLD, NULL, &parent_tid);
    report_clone_form("clone", ran_on_clone_stack(child, parent_tid));

    // Like Linux, `clone3` takes from 64 bytes, its first version, up to the page size, as long as
    // the bytes past the fields it knows are zero. The last page is inaccessible.
    long page = sysconf(_SC_PAGESIZE);
    unsigned char *region =
        mmap(NULL, 3 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (region == MAP_FAILED || mprotect(region + 2 * page, page, PROT_NONE) != 0) {
        report_clone_form("mmap", 0);
        return clone_form_failures;
    }
    struct clone_args *args = (struct clone_args *)region;
    args->flags = CLONE_PARENT_SETTID;
    args->parent_tid = (uintptr_t)&parent_tid;
    args->exit_signal = SIGCHLD;
    args->stack = (uintptr_t)clone_stack;
    args->stack_size = sizeof(clone_stack);
    // Past the first version, so a 64-byte call ignores what would otherwise fail it.
    args->set_tid_size = 1;
    parent_tid = 0;
    long clone3_child = clone3_onto_clone_stack(args, 64);
    report_clone_form("clone3-v0", ran_on_clone_stack(clone3_child, parent_tid));
    args->set_tid_size = 0;
    parent_tid = 0;
    clone3_child = clone3_onto_clone_stack(args, 256);
    report_clone_form("clone3-zero-tail", ran_on_clone_stack(clone3_child, parent_tid));

    report_clone_form("clone3-too-small", clone3_fails_with(args, 63, EINVAL));
    report_clone_form("clone3-too-big", clone3_fails_with(args, page + 1, E2BIG));
    region[200] = 1;
    report_clone_form("clone3-nonzero-tail", clone3_fails_with(args, 256, E2BIG));
    report_clone_form("clone3-fault", clone3_fails_with(region + 2 * page - 32, 64, EFAULT));
    munmap(region, 3 * page);
    printf("clone-forms failures=%d\n", clone_form_failures);
    return clone_form_failures;
}

static void on_usr1(int signal) {
    (void)signal;
    usr1_count++;
}

static void on_sigchld(int signal) {
    (void)signal;
    sigchld_count++;
}

// Returns whether the inaccessible page still holds what was written before it became so.
static int hidden_is_intact(void) {
    if (mprotect(hidden, 4096, PROT_READ) != 0) {
        return 0;
    }
    int intact = memcmp(hidden, "hidden", sizeof "hidden") == 0;
    return mprotect(hidden, 4096, PROT_NONE) == 0 && intact;
}

static unsigned long checksum(const unsigned char *buffer, size_t size) {
    unsigned long sum = 0;
    for (size_t i = 0; i < size; i++) {
        sum = sum * 31 + buffer[i];
    }
    return sum;
}

// Reaps `child`, polling if `options` has `WNOHANG`, which reaps it as soon as it exits, and
// returns whether it failed to exit with `code`.
static int wait_for(pid_t child, const char *name, int options, int code) {
    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(child, &status, options);
    } while (waited == 0 || (waited == -1 && errno == EINTR));
    // Like Linux, a child's `SIGCHLD` is handled by the time `waitpid` reaps it.
    sigchld_before_reap &= sigchld_count >= ++reaped_count;
    printf("%s child=%d waited=%d exited=%d code=%d\n", name, child, waited, WIFEXITED(status),
           WEXITSTATUS(status));
    return waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != code;
}

// Runs in the child returned by glibc's `fork`.
static int run_child(pid_t parent, unsigned char *buffer, unsigned long expected_sum, int pipe_fd,
                     int (*exec_only)(void), long expected_break) {
    int failures = 0;
    // The child sees the parent's memory as of the fork.
    failures += global_value != 2;
    failures += checksum(buffer, BUFFER_SIZE) != expected_sum;
    failures += syscall(SYS_brk, 0) != expected_break;
    // Execute-only memory keeps its code.
    failures += exec_only() != 42;
    // An inaccessible reservation stays reserved and zero-filled.
    failures += mprotect(reserved, 4096, PROT_READ) != 0 || reserved[0] != 0;
    // Writes stay in the child.
    global_value = 3;
    memset(buffer, 0x5a, BUFFER_SIZE);
    // `raise` signals the thread ID glibc stored through `CLONE_CHILD_SETTID`.
    failures += raise(SIGUSR1) != 0;
    failures += usr1_count != 1;
    // The close-on-exec descriptor is inherited with its flag.
    failures += fcntl(pipe_fd, F_GETFD) != FD_CLOEXEC;
    pid_t pid = getpid();
    failures += pid == parent || getppid() != parent || gettid() != pid;
    // Like Linux, the child does not inherit its parent's alarm. Its own use of the alarm does
    // not keep it from forking below.
    failures += alarm(0) != 0;

    pid_t grandchild = fork();
    if (grandchild == 0) {
        // The inaccessible page's contents survive a second fork before the child touches it.
        _exit(global_value == 3 && hidden_is_intact() ? 5 : 6);
    }
    int status = 0;
    failures += grandchild < 0 || waitpid(grandchild, &status, 0) != grandchild ||
                !WIFEXITED(status) || WEXITSTATUS(status) != 5;
    failures += !hidden_is_intact();

    char message[64];
    int length = snprintf(message, sizeof message, "child pid=%d failures=%d\n", pid, failures);
    failures += write(pipe_fd, message, length) != length;
    printf("child-stdout pid=%d\n", pid);
    fflush(stdout);
    return failures == 0 ? 7 : 8;
}

int main(void) {
    pid_t parent = getpid();
    signal(SIGUSR1, on_usr1);
    signal(SIGCHLD, on_sigchld);
    unsigned char *buffer = malloc(BUFFER_SIZE);
    if (buffer == NULL) {
        return 2;
    }
    for (size_t i = 0; i < BUFFER_SIZE; i++) {
        buffer[i] = (unsigned char)(i * 7 + i / 4096);
    }
    unsigned long expected_sum = checksum(buffer, BUFFER_SIZE);
    int pipe_fds[2];
    if (pipe2(pipe_fds, O_CLOEXEC) != 0) {
        return 3;
    }
#if defined(__x86_64__)
    // `mov eax, 42; ret`
    static const unsigned char return_42[] = {0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3};
#elif defined(__aarch64__)
    // `mov w0, #42; ret`
    static const unsigned char return_42[] = {0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6};
#elif defined(__riscv)
    // `li a0, 42; ret`
    static const unsigned char return_42[] = {0x13, 0x05, 0xa0, 0x02, 0x67, 0x80, 0x00, 0x00};
#else
#error "unsupported architecture"
#endif
    unsigned char *code = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS,
                               -1, 0);
    if (code == MAP_FAILED) {
        return 3;
    }
    memcpy(code, return_42, sizeof return_42);
    __builtin___clear_cache((char *)code, (char *)code + sizeof return_42);
    if (mprotect(code, 4096, PROT_EXEC) != 0) {
        return 3;
    }
    int (*exec_only)(void) = (int (*)(void))(void *)code;
    hidden = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    reserved = mmap(NULL, 1024 * 1024, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (hidden == MAP_FAILED || reserved == MAP_FAILED) {
        return 3;
    }
    memcpy(hidden, "hidden", sizeof "hidden");
    if (mprotect(hidden, 4096, PROT_NONE) != 0) {
        return 3;
    }
    global_value = 2;
    // An alarm armed across the forks, too long to fire during the test.
    alarm(ALARM_SECONDS);
    fflush(stdout);

    long program_break = syscall(SYS_brk, 0);
    pid_t child = fork();
    if (child == 0) {
        close(pipe_fds[0]);
        exit(run_child(parent, buffer, expected_sum, pipe_fds[1], exec_only, program_break));
    }
    if (child < 0) {
        printf("fork-failed errno=%d\n", errno);
        return 4;
    }
    close(pipe_fds[1]);
    char message[128] = {0};
    ssize_t received = 0;
    for (;;) {
        ssize_t n = read(pipe_fds[0], message + received, sizeof message - 1 - received);
        if (n > 0) {
            received += n;
        } else if (n == 0 || errno != EINTR) {
            break;
        }
    }
    printf("pipe %s", message);
    // The child reports its ID, which is the one `fork` returned here, and no failures.
    int reported_pid = 0;
    int child_failures = -1;
    int failures = sscanf(message, "child pid=%d failures=%d", &reported_pid, &child_failures) != 2 ||
                   reported_pid != child || child == parent || child_failures != 0;
    failures += wait_for(child, "fork", 0, 7);

    pid_t raw_child = raw_fork();
    if (raw_child == 0) {
        syscall(SYS_exit_group, global_value == 2 ? 9 : 10);
    }
    if (raw_child < 0) {
        perror("raw fork");
        return 5;
    }
    failures += raw_child == parent || raw_child == child;
    failures += wait_for(raw_child, "raw-fork", WNOHANG, 9);
    failures += check_clone_forms();

    pid_t again = waitpid(-1, NULL, WNOHANG);
    int again_errno = errno;
    // The parent keeps its alarm.
    unsigned int alarm_left = alarm(0);
    int intact =
        checksum(buffer, BUFFER_SIZE) == expected_sum && exec_only() == 42 && hidden_is_intact();
    int echild = again == -1 && again_errno == ECHILD;
    int alarm_kept = alarm_left > 0 && alarm_left <= ALARM_SECONDS;
    printf("parent pid=%d global=%d intact=%d usr1=%d sigchld=%d echild=%d alarm=%d\n", getpid(),
           global_value, intact, usr1_count, sigchld_before_reap, echild, alarm_kept);
    // The child's writes and signal stay in the child.
    failures += global_value != 2 || !intact || usr1_count != 0;
    failures += !sigchld_before_reap || !echild || !alarm_kept;
    return failures;
}
