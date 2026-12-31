// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: explicitly-driven-sweep-excluded = "the driver tests PID namespaces with root and unprivileged guest identities"

// Checks PID namespaces: creating them with `clone` and `unshare`, joining them with `setns`, the
// IDs processes see in them, orphans, the first process's signal rules and exit, `CLONE_PARENT`,
// and the segment creator IDs processes see. Runs as guest root, or, with the argument
// `unprivileged`, as another user, who can't create or join namespaces.
//
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/sched.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int failures;

#define CHECK(condition)                                                                           \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            printf("failed line=%d errno=%d\n", __LINE__, errno);                                  \
            failures++;                                                                            \
        }                                                                                          \
    } while (0)

// Like `CHECK`, but ends the test case, such as when a child it would wait for or signal wasn't
// created: waiting for -1 waits for any child, and signaling -1 signals every process.
#define REQUIRE(condition)                                                                         \
    do {                                                                                           \
        if (!(condition)) {                                                                        \
            printf("failed line=%d errno=%d\n", __LINE__, errno);                                  \
            failures++;                                                                            \
            return;                                                                                \
        }                                                                                          \
    } while (0)

// Creates a child like `fork`, with clone `flags` and `SIGCHLD` as its exit signal.
static pid_t clone_child(unsigned long flags) {
    return (pid_t)syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0);
}

// Creates a child like `fork` with `clone3`, with clone `flags` and `exit_signal`.
static pid_t clone3_child(uint64_t flags, uint64_t exit_signal) {
    struct clone_args args = {.flags = flags, .exit_signal = exit_signal};
    return (pid_t)syscall(SYS_clone3, &args, sizeof args);
}

// Waits for the child selected by `pid`, returning its process ID and storing its wait status.
static pid_t reap(pid_t pid, int *status) {
    pid_t waited;
    do {
        waited = waitpid(pid, status, 0);
    } while (waited == -1 && errno == EINTR);
    return waited;
}

// Returns whether `pid` exited with `code`.
static int exited_with(pid_t pid, int code) {
    int status = 0;
    return reap(pid, &status) == pid && WIFEXITED(status) && WEXITSTATUS(status) == code;
}

// Waits up to five seconds for this process's parent to stop being `parent`, returning the new
// parent.
static pid_t wait_for_new_parent(pid_t parent) {
    const struct timespec delay = {.tv_nsec = 1000000};
    for (int i = 0; i < 5000 && getppid() == parent; i++) {
        nanosleep(&delay, NULL);
    }
    return getppid();
}

// Reads one byte from `fd`, waiting up to five seconds, and returns whether one arrived.
static int read_byte(int fd) {
    struct pollfd readable = {.fd = fd, .events = POLLIN};
    char byte;
    int ready;
    do {
        ready = poll(&readable, 1, 5000);
    } while (ready == -1 && errno == EINTR);
    return ready == 1 && read(fd, &byte, 1) == 1;
}

static void sleep_ms(long milliseconds) {
    const struct timespec delay = {.tv_nsec = milliseconds * 1000000};
    nanosleep(&delay, NULL);
}

static void *no_op(void *argument) { return argument; }

static char vfork_stack[64 * 1024] __attribute__((aligned(16)));

// The process ID a vfork-style child saw before `execve`, which it reports through the memory it
// shares with its parent.
static volatile pid_t vfork_child_pid;

// This program's path, which children exec.
static char *self_path;

// Runs in a vfork-style child on its own stack, as `posix_spawn`'s child does. Records the child's
// own process ID, checks that its parent is outside its namespace, so it sees none, then execs this
// program to check that it keeps the ID after `execve`.
static int exec_identity_check(void *unused) {
    (void)unused;
    char pid[16];
    vfork_child_pid = getpid();
    if (getppid() != 0 || syscall(SYS_gettid) != vfork_child_pid) {
        _exit(3);
    }
    // Its parent's group and session are outside its namespace too, so it sees them as 0, while a
    // group it leads has its own ID.
    if (getpgid(0) != 0 || getsid(0) != 0 || setpgid(0, 0) != 0 || getpgrp() != vfork_child_pid) {
        _exit(4);
    }
    // Alone in a new namespace, it sees no other process.
    if (vfork_child_pid == 1 && (getpgid(2) != -1 || errno != ESRCH)) {
        _exit(5);
    }
    struct sched_param param = {.sched_priority = -1};
    if (sched_getscheduler(vfork_child_pid) != SCHED_OTHER ||
        sched_getparam(vfork_child_pid, &param) != 0 ||
        sched_setscheduler(vfork_child_pid, SCHED_OTHER, &param) != 0 ||
        sched_setparam(vfork_child_pid, &param) != 0) {
        _exit(6);
    }
    snprintf(pid, sizeof pid, "%d", (int)vfork_child_pid);
    char *const argv[] = {self_path, "identity", pid, NULL};
    execve(self_path, argv, NULL);
    _exit(2);
}

// Creates a vfork-style child, with clone `flags`, that runs `exec_identity_check`.
static pid_t vfork_identity_check(unsigned long flags) {
    vfork_child_pid = 0;
    return clone(exec_identity_check, vfork_stack + sizeof vfork_stack,
                 CLONE_VM | CLONE_VFORK | flags | SIGCHLD, NULL);
}

// Run in the worker so both threads stay alive throughout the listing.
static void *check_tasks(void *arg) {
    int proc = *(int *)arg;
    pid_t tid = syscall(SYS_gettid);
    DIR *tasks = fdopendir(openat(proc, "self/task", O_RDONLY | O_DIRECTORY));
    CHECK(tasks != NULL);
    if (!tasks) {
        return NULL;
    }
    int leaders = 0, workers = 0;
    struct dirent *entry;
    while ((entry = readdir(tasks))) {
        if (entry->d_name[0] == '.') {
            continue;
        }
        int id = atoi(entry->d_name);
        CHECK(id == getpid() || id == tid);
        leaders += id == getpid();
        workers += id == tid;
        struct stat status;
        CHECK(fstatat(dirfd(tasks), entry->d_name, &status, 0) == 0 &&
              S_ISDIR(status.st_mode) && status.st_ino == entry->d_ino);
    }
    CHECK(leaders == 1 && workers == 1);
    struct stat listed;
    CHECK(fstat(dirfd(tasks), &listed) == 0 && listed.st_nlink == 4);
    // The leader, not this worker, forked the child.
    char path[32], byte;
    snprintf(path, sizeof path, "%d/children", tid);
    int children = openat(dirfd(tasks), path, O_RDONLY);
    CHECK(children >= 0 && read(children, &byte, 1) == 0);
    close(children);
    closedir(tasks);
    return NULL;
}

// The inherited root dirfd must use the caller's view, not the opener's view.
static void check_procfs_in_child(int proc) {
    char path[64] = {0};
    CHECK(readlinkat(proc, "self", path, sizeof path) == 1 && strcmp(path, "1") == 0);
    struct stat status;
    CHECK(fstatat(proc, "self", &status, AT_SYMLINK_NOFOLLOW) == 0 && S_ISLNK(status.st_mode));
    CHECK(fstatat(proc, "self", &status, 0) == 0 && S_ISDIR(status.st_mode));
    CHECK(mkdirat(proc, "new", 0755) == -1 && errno == EROFS);

    int own = openat(proc, "self", O_RDONLY | O_DIRECTORY);
    CHECK(own >= 0);
    if (own < 0) {
        return;
    }
    CHECK(fchdir(own) == 0);
    CHECK(getcwd(path, sizeof path) && strcmp(path, "/proc/1") == 0);
    CHECK(readlinkat(own, "../self", path, sizeof path) == 1 && path[0] == '1');
    CHECK(fstatat(own, "fd", &status, 0) == 0 && S_ISDIR(status.st_mode));
    close(own);
    CHECK(chdir("..") == 0);
    CHECK(getcwd(path, sizeof path) && strcmp(path, "/proc") == 0);

    DIR *listing = opendir(".");
    CHECK(listing != NULL);
    if (listing != NULL) {
        unsigned seen = 0;
        struct dirent *entry;
        while ((entry = readdir(listing)) != NULL) {
            if (strcmp(entry->d_name, "self") == 0) {
                CHECK(entry->d_type == DT_LNK);
                seen |= 1;
            } else if (strcmp(entry->d_name, "1") == 0) {
                CHECK(entry->d_type == DT_DIR);
                seen |= 2;
            } else if (strcmp(entry->d_name, "meminfo") == 0) {
                CHECK(entry->d_type == DT_REG);
                seen |= 4;
            } else {
                // Other procfs entries are fine, but no other PID should be visible yet.
                CHECK(strspn(entry->d_name, "0123456789") != strlen(entry->d_name));
            }
        }
        CHECK(seen == 7);
        closedir(listing);
    }

    pid_t peer = fork();
    if (peer == 0) {
        memset(path, 0, sizeof path);
        int ok = readlinkat(proc, "self", path, sizeof path - 1) > 0 && atoi(path) == getpid();
        _exit(ok ? 0 : 1);
    }
    REQUIRE(peer > 1);
    CHECK(fstatat(proc, "self/task", &status, 0) == 0 && status.st_nlink == 3);
    pthread_t worker;
    REQUIRE(pthread_create(&worker, NULL, check_tasks, &proc) == 0);
    REQUIRE(pthread_join(worker, NULL) == 0);
    CHECK(exited_with(peer, 0));
}

// A child created in a new namespace is its first process, 1, and sees no parent; its parent sees
// it under another ID and collects it.
static void clone_makes_a_first_process(void) {
    int proc = open("/proc", O_RDONLY | O_DIRECTORY);
    CHECK(proc >= 0);
    pid_t child = clone_child(CLONE_NEWPID);
    if (child == 0) {
        CHECK(getpid() == 1 && getppid() == 0);
        check_procfs_in_child(proc);
        _exit(failures != 0);
    }
    CHECK(child > 1);
    char name[16];
    snprintf(name, sizeof name, "%d", (int)child);
    int child_dir = openat(proc, name, O_RDONLY | O_DIRECTORY);
    CHECK(child_dir >= 0);
    int tasks = openat(child_dir, "task", O_RDONLY | O_DIRECTORY);
    struct stat listed;
    CHECK(tasks >= 0 && fstat(tasks, &listed) == 0);
    char path[48];
    snprintf(path, sizeof path, "task/%d/children", child);
    int children = openat(child_dir, path, O_RDONLY);
    struct stat before = {0}, status;
    CHECK(children >= 0 && fstat(children, &before) == 0);
    CHECK(exited_with(child, 0));
    CHECK(fstat(tasks, &status) == 0 && status.st_ino == listed.st_ino && status.st_nlink == 2);
    close(tasks);
    CHECK(fstat(children, &status) == 0 && status.st_ino == before.st_ino);
    char link[32], target[64] = {0};
    snprintf(link, sizeof link, "self/fd/%d", children);
    snprintf(path, sizeof path, "/proc/%d/task/%d/children", child, child);
    CHECK(readlinkat(proc, link, target, sizeof target - 1) > 0 && strcmp(target, path) == 0);
    CHECK(read(children, path, sizeof path) == 0);
    close(children);
    CHECK(fstatat(proc, name, &status, 0) == -1 && errno == ENOENT);
    CHECK(fstatat(child_dir, ".", &status, 0) == -1 && errno == ENOENT);
    close(child_dir);
    close(proc);
}

// A process in a namespace that doesn't number a segment's creator sees its ID as 0, and each
// process sees the last to attach or detach by its ID in the observer's namespace.
static void a_segment_creator_outside_the_namespace_is_0(void) {
    int id = shmget(IPC_PRIVATE, 1, 0600);
    CHECK(id >= 0);
    if (id < 0) {
        return;
    }
    pid_t child = clone_child(CLONE_NEWPID);
    if (child == 0) {
        struct shmid_ds ds;
        if (shmctl(id, IPC_STAT, &ds) != 0 || ds.shm_cpid != 0 || shmat(id, NULL, 0) == (void *)-1 ||
            shmctl(id, IPC_STAT, &ds) != 0 || ds.shm_lpid != getpid()) {
            _exit(1);
        }
        _exit(0); // exit detaches
    }
    CHECK(child > 1 && exited_with(child, 0));
    struct shmid_ds ds;
    CHECK(shmctl(id, IPC_STAT, &ds) == 0 && ds.shm_cpid == getpid() && ds.shm_lpid == child);
    CHECK(shmctl(id, IPC_RMID, NULL) == 0);
}

// After `unshare`, the caller keeps its ID, its next child is the new namespace's first process,
// and the children after it join that namespace. Orphans there go to the first process, and once
// it is gone, no process can join the namespace.
static int unshare_sends_children_to_a_new_namespace(void) {
    pid_t self = getpid();
    if (unshare(CLONE_NEWPID) != 0 || getpid() != self) {
        return 10;
    }
    // Another namespace can't nest in the new one, through `unshare` or `clone`, and a new thread
    // can't be created, since it would be in the new namespace rather than its process's.
    if (unshare(CLONE_NEWPID) == 0 || errno != EINVAL) {
        return 11;
    }
    pid_t nested = clone_child(CLONE_NEWPID);
    if (nested == 0) {
        _exit(0);
    }
    if (nested != -1 || errno != EINVAL) {
        return 18;
    }
    pthread_t thread;
    if (pthread_create(&thread, NULL, no_op, NULL) != EINVAL) {
        return 12;
    }
    int go[2];
    if (pipe(go) != 0) {
        return 13;
    }
    pid_t first = fork();
    if (first == 0) {
        if (getpid() != 1 || getppid() != 0 || !read_byte(go[0])) {
            _exit(1);
        }
        // The second child's orphan is this process's now, numbered in this namespace.
        int fd = open("/proc/self/task/1/children", O_RDONLY);
        siginfo_t info;
        if (fd < 0 || waitid(P_ALL, 0, &info, WEXITED | WNOWAIT) || info.si_pid <= 1) {
            _exit(5);
        }
        // The adopted child's PID must agree with waitid in this namespace.
        char buf[32], expected[32];
        int len = snprintf(expected, sizeof expected, "%d ", info.si_pid);
        int status = 0;
        if (read(fd, buf, sizeof buf) != len || memcmp(buf, expected, len) != 0 ||
            reap(-1, &status) != info.si_pid || !WIFEXITED(status)) {
            _exit(2);
        }
        _exit(WEXITSTATUS(status));
    }
    pid_t second = fork();
    if (second == 0) {
        pid_t second_self = getpid();
        pid_t orphan = fork();
        if (orphan == 0) {
            _exit(wait_for_new_parent(second_self) == 1 ? 0 : 3);
        }
        // Its parent is outside the namespace.
        _exit(second_self > 1 && getppid() == 0 ? 0 : 1);
    }
    if (first <= 0 || second <= 0 || !exited_with(second, 0)) {
        return 14;
    }
    // A vfork-style child joins the namespace too, and sees its ID there before `execve`.
    pid_t spawned = vfork_identity_check(0);
    if (spawned <= 0 || vfork_child_pid <= 1 || !exited_with(spawned, 0)) {
        return 17;
    }
    if (write(go[1], "x", 1) != 1 || !exited_with(first, 0)) {
        return 15;
    }
    // The namespace ended with its first process.
    pid_t too_late = fork();
    if (too_late == 0) {
        _exit(0);
    }
    return too_late == -1 && errno == ENOMEM ? 0 : 16;
}

// Runs `unshare_sends_children_to_a_new_namespace` in a child, which the unshare leaves changed.
static void unshare_makes_a_namespace_for_children(void) {
    pid_t helper = fork();
    if (helper == 0) {
        _exit(unshare_sends_children_to_a_new_namespace());
    }
    int status = 0;
    CHECK(reap(helper, &status) == helper && WIFEXITED(status));
    if (WEXITSTATUS(status) != 0) {
        printf("unshare case failed code=%d\n", WEXITSTATUS(status));
        failures++;
    }
}

static volatile sig_atomic_t usr2_handled;

static void on_usr2(int signal) {
    (void)signal;
    usr2_handled = 1;
}

// Runs in a vfork-style child, and faults without a handler.
static int fault_now(void *unused) {
    (void)unused;
    *(volatile int *)0 = 0;
    _exit(0);
}

// Returns whether `signal` is pending for this process.
static int is_pending(int signal) {
    sigset_t pending;
    return sigpending(&pending) == 0 && sigismember(&pending, signal) == 1;
}

// The first process of a namespace takes no signal it has no handler for, except `SIGKILL` from
// an ancestor namespace; `kill(-1)` from inside spares it. A signal it handles still arrives, and
// one it blocks stays pending until unblocked, when it is dropped instead of taking its default
// action. A vfork-style child that faults dies of it without ending its parent's exemption.
static void the_first_process_ignores_unhandled_signals(void) {
    int ready[2];
    CHECK(pipe(ready) == 0);
    pid_t first = clone_child(CLONE_NEWPID);
    if (first == 0) {
        close(ready[0]);
        signal(SIGUSR2, on_usr2);
        sigset_t usr1;
        sigemptyset(&usr1);
        sigaddset(&usr1, SIGUSR1);
        sigprocmask(SIG_BLOCK, &usr1, NULL);
        // The signals below check that the parent keeps its exemption.
        pid_t faulty = clone(fault_now, vfork_stack + sizeof vfork_stack,
                             CLONE_VM | CLONE_VFORK | SIGCHLD, NULL);
        int status = 0;
        int faulty_died = faulty > 0 && reap(faulty, &status) == faulty && WIFSIGNALED(status) &&
                          WTERMSIG(status) == SIGSEGV;
        pid_t victim = fork();
        if (victim == 0) {
            pause();
            _exit(0);
        }
        pid_t sender = fork();
        if (sender == 0) {
            kill(1, SIGTERM);
            kill(1, SIGKILL);
            kill(1, SIGUSR1);
            kill(1, SIGUSR2);
            _exit(kill(-1, SIGKILL) == 0 ? 0 : 1);
        }
        raise(SIGTERM);
        int code = exited_with(sender, 0) ? 0 : 1;
        if (reap(victim, &status) != victim || !WIFSIGNALED(status) ||
            WTERMSIG(status) != SIGKILL) {
            code = 2;
        }
        if (!faulty_died) {
            code = 7;
        } else if (!usr2_handled) {
            code = 4;
        } else if (!is_pending(SIGUSR1)) {
            code = 5;
        } else if (sigprocmask(SIG_UNBLOCK, &usr1, NULL) != 0 || is_pending(SIGUSR1)) {
            code = 6;
        }
        // Still here: report it, then wait for the parent's `SIGKILL`.
        char byte = (char)code;
        if (write(ready[1], &byte, 1) != 1) {
            _exit(3);
        }
        for (;;) {
            pause();
        }
    }
    close(ready[1]);
    char code = -1;
    CHECK(first > 0 && read(ready[0], &code, 1) == 1 && code == 0);
    close(ready[0]);
    // A signal it has no handler for is ignored even from the parent namespace.
    CHECK(kill(first, SIGTERM) == 0);
    sleep_ms(100);
    int status = 0;
    CHECK(waitpid(first, &status, WNOHANG) == 0);
    CHECK(kill(first, SIGKILL) == 0);
    CHECK(reap(first, &status) == first && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
}

// A fault the first process doesn't handle ends its exemption from default actions, so it dies
// of it.
static void the_first_process_dies_of_an_unhandled_fault(void) {
    pid_t first = clone_child(CLONE_NEWPID);
    if (first == 0) {
        *(volatile int *)0 = 0;
        _exit(0);
    }
    int status = 0;
    CHECK(reap(first, &status) == first && WIFSIGNALED(status) && WTERMSIG(status) == SIGSEGV);
}

// `SIGKILL` from the parent namespace gets past the first process's exemption through `tgkill`
// too. Otherwise, it exits on its own.
static void tgkill_from_outside_kills_the_first_process(void) {
    pid_t first = clone_child(CLONE_NEWPID);
    if (first == 0) {
        sleep(5);
        _exit(0);
    }
    CHECK(syscall(SYS_tgkill, first, first, SIGKILL) == 0);
    int status = 0;
    CHECK(reap(first, &status) == first && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
}

// When the first process exits, the rest of its namespace is killed, and its parent collects it
// only once they are gone.
static void the_namespace_ends_with_its_first_process(void) {
    int alive[2];
    CHECK(pipe(alive) == 0);
    pid_t first = clone_child(CLONE_NEWPID);
    if (first == 0) {
        close(alive[0]);
        pid_t other = fork();
        if (other == 0) {
            // Holds the pipe's write end until it is killed.
            pause();
            _exit(0);
        }
        close(alive[1]);
        _exit(other > 0 ? 7 : 8);
    }
    close(alive[1]);
    CHECK(exited_with(first, 7));
    // The other process is gone, so the pipe has no writer left.
    struct pollfd readable = {.fd = alive[0], .events = POLLIN};
    char byte;
    CHECK(poll(&readable, 1, 0) == 1 && read(alive[0], &byte, 1) == 0);
    close(alive[0]);
}

// `CLONE_PARENT` makes the child the caller's sibling, which the caller's parent collects, even
// from a process whose parent is outside its namespace; no namespace's first process may use it.
static void clone_parent_makes_a_sibling(void) {
    // This process is its namespace's first process.
    CHECK(clone_child(CLONE_PARENT) == -1 && errno == EINVAL);
    int report[2];
    CHECK(pipe(report) == 0);
    pid_t helper = fork();
    if (helper == 0) {
        // Like runc: `unshare` a new namespace for children, then create a sibling as its first
        // process.
        if (unshare(CLONE_NEWPID) != 0) {
            _exit(1);
        }
        pid_t sibling = clone_child(CLONE_PARENT);
        if (sibling == 0) {
            _exit(getpid() == 1 && getppid() == 0 ? 0 : 1);
        }
        // `clone3` takes no exit signal for a sibling.
        if (clone3_child(CLONE_PARENT, SIGCHLD) != -1 || errno != EINVAL) {
            _exit(2);
        }
        _exit(write(report[1], &sibling, sizeof sibling) == sizeof sibling ? 0 : 3);
    }
    pid_t sibling = 0;
    CHECK(exited_with(helper, 0));
    CHECK(read(report[0], &sibling, sizeof sibling) == sizeof sibling && sibling > 0);
    CHECK(sibling > 0 && exited_with(sibling, 0));
    close(report[0]);
    close(report[1]);
    // From a namespace's first process, it fails.
    pid_t first = clone_child(CLONE_NEWPID);
    if (first == 0) {
        _exit(clone3_child(CLONE_PARENT, 0) == -1 && errno == EINVAL ? 0 : 1);
    }
    CHECK(exited_with(first, 0));
}

// A vfork-style child with a new namespace is its first process, before and after `execve`.
static void vfork_makes_a_first_process(void) {
    pid_t child = vfork_identity_check(CLONE_NEWPID);
    CHECK(child > 1);
    CHECK(vfork_child_pid == 1);
    CHECK(exited_with(child, 0));
}

static int check_vfork_scheduling(void *arg) {
    pid_t parent = *(pid_t *)arg;
    pid_t self = gettid();
    cpu_set_t mask;
    if (sched_getaffinity(self, sizeof(mask), &mask) != 0) {
        _exit(1);
    }
    if (CPU_COUNT(&mask) > 1) {
        for (int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
            if (CPU_ISSET(cpu, &mask)) {
                CPU_CLR(cpu, &mask);
                break;
            }
        }
    }
    if (sched_setaffinity(self, sizeof(mask), &mask) != 0) {
        _exit(2);
    }
    cpu_set_t other;
    int hidden = sched_getaffinity(parent, sizeof(other), &other) == -1 && errno == ESRCH;
    int denied = sched_setaffinity(parent, sizeof(mask), &mask) == -1 && errno == ESRCH;
    struct sched_param param = {0};
    int policy_hidden = sched_getscheduler(parent) == -1 && errno == ESRCH &&
                        sched_getparam(parent, &param) == -1 && errno == ESRCH &&
                        sched_setscheduler(parent, SCHED_OTHER, &param) == -1 && errno == ESRCH &&
                        sched_setparam(parent, &param) == -1 && errno == ESRCH;
    _exit(!hidden || !denied ? 3 : policy_hidden ? 0 : 4);
}

static void vfork_scheduling_respects_the_child_namespace(void) {
    // The test root and the new child both have ID 1. Use a parent with a distinct, live TID.
    pid_t helper = fork();
    REQUIRE(helper >= 0);
    if (helper == 0) {
        pid_t parent = gettid();
        cpu_set_t before, after;
        if (parent <= 1 || sched_getaffinity(0, sizeof(before), &before) != 0) {
            _exit(1);
        }
        pid_t child = clone(check_vfork_scheduling, vfork_stack + sizeof vfork_stack,
                            CLONE_VM | CLONE_VFORK | CLONE_NEWPID | SIGCHLD, &parent);
        if (child <= 0 || !exited_with(child, 0)) {
            _exit(2);
        }
        _exit(sched_getaffinity(0, sizeof(after), &after) == 0 && CPU_EQUAL(&before, &after) ? 0 : 3);
    }
    CHECK(exited_with(helper, 0));
}

// Runs in a vfork-style child with a new namespace, and exits with whether it could signal itself.
static int kill_own_id(void *unused) {
    (void)unused;
    _exit(kill(1, SIGKILL) == 0 ? 0 : 1);
}

// A vfork-style child with a new namespace may signal itself by its own ID, 1, which is also this
// process's, and, as its namespace's first process, ignores its own `SIGKILL`. Run from the test's
// root, which is the first process of its own namespace.
static void a_vfork_first_process_ignores_its_own_sigkill(void) {
    CHECK(getpid() == 1);
    pid_t child = clone(kill_own_id, vfork_stack + sizeof vfork_stack,
                        CLONE_VM | CLONE_VFORK | CLONE_NEWPID | SIGCHLD, NULL);
    CHECK(child > 1);
    CHECK(exited_with(child, 0));
}

static int sys_pidfd_open(pid_t pid) { return (int)syscall(SYS_pidfd_open, pid, 0); }

static int sys_setns(int fd, int nstype) { return (int)syscall(SYS_setns, fd, nstype); }

// Returns the errno of `setns(fd, CLONE_NEWPID)` in a child, or 0 if it succeeded.
static int setns_errno_in_child(int fd) {
    pid_t child = fork();
    if (child == 0) {
        _exit(sys_setns(fd, CLONE_NEWPID) == 0 ? 0 : errno);
    }
    int status = 0;
    return child > 0 && reap(child, &status) == child && WIFEXITED(status) ? WEXITSTATUS(status)
                                                                            : -1;
}

// A container's entrypoint: the first process of a new namespace, started as the guest service
// does, which exits with 0 once a byte is written to `stop`. Its `pid` is -1 if it wasn't created.
struct container {
    pid_t pid;
    int pidfd;
    int stop;
};

static struct container start_container(void) {
    int control[2];
    CHECK(pipe(control) == 0);
    int pidfd = -1;
    struct clone_args args = {
        .flags = CLONE_NEWPID | CLONE_PIDFD,
        .pidfd = (uint64_t)(uintptr_t)&pidfd,
        .exit_signal = SIGCHLD,
    };
    pid_t first = (pid_t)syscall(SYS_clone3, &args, sizeof args);
    if (first == 0) {
        close(control[1]);
        char byte;
        _exit(read(control[0], &byte, 1) == 1 ? 0 : 1);
    }
    close(control[0]);
    CHECK(first > 0);
    return (struct container){.pid = first, .pidfd = pidfd, .stop = control[1]};
}

static int stop_container(struct container *container) {
    int stopped = write(container->stop, "x", 1) == 1 && exited_with(container->pid, 0);
    close(container->pidfd);
    close(container->stop);
    return stopped;
}

// After `setns`, the caller keeps its ID and its children join the namespace, where their parent
// is outside it, and no thread can be created. Joining its own namespace undoes it.
static int setns_sends_children_to_a_process_s_namespace(struct container container) {
    pid_t self = getpid();
    int own = sys_pidfd_open(self);
    if (own < 0 || sys_setns(container.pidfd, CLONE_NEWPID) != 0 || getpid() != self) {
        return 10;
    }
    char path[64];
    snprintf(path, sizeof path, "/proc/%d", container.pid);
    int dir = open(path, O_RDONLY | O_DIRECTORY);
    snprintf(path, sizeof path, "task/%d/children", container.pid);
    int relative = openat(dir, path, O_RDONLY);
    close(dir);
    snprintf(path, sizeof path, "/proc/%d/task/%d/children", container.pid, container.pid);
    int absolute = open(path, O_RDONLY);
    pid_t joined = fork();
    if (joined == 0) {
        // Both inherited descriptions must name the same file with the leader now numbered 1.
        for (int i = 0; i < 2; i++) {
            int fd = i ? absolute : relative;
            char target[64] = {0};
            struct stat held, named;
            snprintf(path, sizeof path, "/proc/self/fd/%d", fd);
            if (readlink(path, target, sizeof target - 1) < 0 || fstat(fd, &held) ||
                stat(target, &named) || held.st_dev != named.st_dev || held.st_ino != named.st_ino) {
                _exit(2);
            }
        }
        _exit(getpid() > 1 && getppid() == 0 ? 0 : 1);
    }
    pthread_t thread;
    if (!exited_with(joined, 0) || pthread_create(&thread, NULL, no_op, NULL) != EINVAL) {
        return 11;
    }
    if (sys_setns(own, CLONE_NEWPID) != 0) {
        return 12;
    }
    pid_t sibling = fork();
    if (sibling == 0) {
        _exit(getppid() == self ? 0 : 1);
    }
    return exited_with(sibling, 0) ? 0 : 13;
}

static void setns_joins_a_process_s_namespace(void) {
    struct container container = start_container();
    REQUIRE(container.pid > 0);
    pid_t helper = fork();
    if (helper == 0) {
        _exit(setns_sends_children_to_a_process_s_namespace(container));
    }
    REQUIRE(helper > 0);
    int status = 0;
    CHECK(reap(helper, &status) == helper && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(stop_container(&container));
}

static void setns_checks_its_arguments(void) {
    int pipe_ends[2];
    CHECK(pipe(pipe_ends) == 0);
    int own = sys_pidfd_open(getpid());
    int path_only = open("/", O_PATH | O_DIRECTORY);
    CHECK(own >= 0 && path_only >= 0);
    close(pipe_ends[1]);
    CHECK(sys_setns(pipe_ends[1], CLONE_NEWPID) == -1 && errno == EBADF);
    CHECK(sys_setns(path_only, CLONE_NEWPID) == -1 && errno == EBADF);
    CHECK(sys_setns(pipe_ends[0], CLONE_NEWPID) == -1 && errno == EINVAL);
    CHECK(sys_setns(own, 0) == -1 && errno == EINVAL);
    // A namespace above the caller's can't be joined, even through an inherited pidfd.
    pid_t first = clone_child(CLONE_NEWPID);
    if (first == 0) {
        _exit(sys_setns(own, CLONE_NEWPID) == -1 && errno == EINVAL ? 0 : 1);
    }
    REQUIRE(first > 0);
    CHECK(exited_with(first, 0));
    close(pipe_ends[0]);
    close(path_only);
    close(own);
}

static void setns_to_an_exited_process_fails(void) {
    struct container container = start_container();
    REQUIRE(container.pid > 0);
    int pidfd = dup(container.pidfd);
    CHECK(write(container.stop, "x", 1) == 1);
    struct pollfd exited = {.fd = pidfd, .events = POLLIN};
    CHECK(poll(&exited, 1, 5000) == 1);
    CHECK(setns_errno_in_child(pidfd) == ESRCH);
    CHECK(exited_with(container.pid, 0));
    close(pidfd);
    close(container.pidfd);
    close(container.stop);
}

// Starts an exec process as the guest service does: a helper joins the entrypoint's namespace and
// creates the exec process as its sibling, so that this process is its parent. Returns -1 on
// failure.
static pid_t start_exec_process(int pidfd, int (*body)(void)) {
    int report[2];
    CHECK(pipe(report) == 0);
    pid_t helper = fork();
    if (helper == 0) {
        if (sys_setns(pidfd, CLONE_NEWPID) != 0) {
            _exit(1);
        }
        pid_t exec_process = clone_child(CLONE_PARENT);
        if (exec_process == 0) {
            _exit(body());
        }
        _exit(write(report[1], &exec_process, sizeof exec_process) == sizeof exec_process ? 0 : 2);
    }
    pid_t exec_process = -1;
    if (helper <= 0 || !exited_with(helper, 0) ||
        read(report[0], &exec_process, sizeof exec_process) != sizeof exec_process) {
        exec_process = -1;
    }
    close(report[0]);
    close(report[1]);
    return exec_process;
}

static int exec_process_sees_the_container(void) {
    return getpid() > 1 && getppid() == 0 && kill(1, 0) == 0 ? 0 : 1;
}

static int wait_forever(void) {
    for (;;) {
        pause();
    }
    return 0;
}

// Exec processes run in the entrypoint's namespace, and are killed when it exits. As in Linux,
// its exit is reported only once they are collected.
static void exec_into_a_namespace_as_the_guest_service_does(void) {
    struct container container = start_container();
    REQUIRE(container.pid > 0);
    pid_t exec_process = start_exec_process(container.pidfd, exec_process_sees_the_container);
    REQUIRE(exec_process > 0);
    CHECK(exited_with(exec_process, 0));
    pid_t waiting = start_exec_process(container.pidfd, wait_forever);
    REQUIRE(waiting > 0);
    CHECK(write(container.stop, "x", 1) == 1);
    int status = 0;
    CHECK(reap(waiting, &status) == waiting && WIFSIGNALED(status) &&
          WTERMSIG(status) == SIGKILL);
    CHECK(exited_with(container.pid, 0));
    close(container.pidfd);
    close(container.stop);
}

// Without root, neither `unshare` nor `clone` creates a namespace, and `setns` joins none.
static int unprivileged_creates_no_namespace(void) {
    int code = unshare(CLONE_NEWPID) == -1 && errno == EPERM ? 0 : 1;
    pid_t child = clone_child(CLONE_NEWPID);
    if (child == 0) {
        _exit(0);
    }
    if (child != -1 || errno != EPERM) {
        code = 2;
    }
    int own = sys_pidfd_open(getpid());
    if (own < 0 || sys_setns(own, CLONE_NEWPID) != -1 || errno != EPERM) {
        code = 3;
    }
    // As in Linux, a process that exited fails before the permission check.
    pid_t exited = fork();
    if (exited == 0) {
        _exit(0);
    }
    int exited_fd = exited > 0 ? sys_pidfd_open(exited) : -1;
    struct pollfd readable = {.fd = exited_fd, .events = POLLIN};
    if (exited_fd < 0 || poll(&readable, 1, 5000) != 1 ||
        sys_setns(exited_fd, CLONE_NEWPID) != -1 || errno != ESRCH) {
        code = 4;
    }
    if (exited > 0) {
        exited_with(exited, 0);
    }
    printf("pid-namespace unprivileged code=%d\n", code);
    return code;
}

int main(int argc, char **argv) {
    // A child checks that it has the ID it saw before `execve`, and no parent.
    if (argc > 2 && strcmp(argv[1], "identity") == 0) {
        return getpid() == atoi(argv[2]) && getppid() == 0 ? 0 : 1;
    }
    if (argc > 1 && strcmp(argv[1], "unprivileged") == 0) {
        return unprivileged_creates_no_namespace();
    }
    self_path = argv[0];
    setvbuf(stdout, NULL, _IONBF, 0);
    clone_makes_a_first_process();
    a_segment_creator_outside_the_namespace_is_0();
    unshare_makes_a_namespace_for_children();
    the_first_process_ignores_unhandled_signals();
    the_first_process_dies_of_an_unhandled_fault();
    tgkill_from_outside_kills_the_first_process();
    the_namespace_ends_with_its_first_process();
    clone_parent_makes_a_sibling();
    vfork_makes_a_first_process();
    vfork_scheduling_respects_the_child_namespace();
    a_vfork_first_process_ignores_its_own_sigkill();
    setns_joins_a_process_s_namespace();
    setns_checks_its_arguments();
    setns_to_an_exited_process_fails();
    exec_into_a_namespace_as_the_guest_service_does();
    printf("pid-namespace failures=%d\n", failures);
    return failures != 0;
}
