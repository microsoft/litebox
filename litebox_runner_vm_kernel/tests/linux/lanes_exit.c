// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Booted as litebox.init, so the debug kernel checks for leaks. Init exits
// once its child's readers, more than the broker call lanes, have each made
// some calls, so the child usually ends while calls are outstanding and its
// main thread is starting children.

#include <fcntl.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define READERS 16
#define ROUNDS 1000
static atomic_int warm;
static atomic_int stop;
static int ready_fd;

static void *reader(void *arg) {
    (void)arg;
    int fd = open("/lanes_exit", O_RDONLY);
    char data[64];
    for (unsigned i = 1; !atomic_load(&stop); i++) {
        if (pread(fd, data, sizeof(data), 0) != sizeof(data)) {
            _exit(1);
        }
        if (i == 100 && atomic_fetch_add(&warm, 1) == READERS - 1) {
            (void)!write(ready_fd, "", 1);
        }
    }
    return NULL;
}

static int run_child(void) {
    pthread_t threads[READERS];
    for (int i = 0; i < READERS; i++) {
        if (pthread_create(&threads[i], NULL, reader, NULL) != 0) {
            return 1;
        }
    }
    int failed = 0;
    for (int i = 0; i < ROUNDS && !failed; i++) {
        char *args[] = {"/lanes_exit", "child", NULL};
        pid_t pid;
        int status;
        failed = posix_spawn(&pid, args[0], NULL, NULL, args, environ) != 0 ||
                 waitpid(pid, &status, 0) != pid || !WIFEXITED(status) ||
                 WEXITSTATUS(status) != 0;
    }
    atomic_store(&stop, 1);
    for (int i = 0; i < READERS; i++) {
        pthread_join(threads[i], NULL);
    }
    return failed;
}

int main(int argc, char **argv) {
    (void)argv;
    if (argc == 2) {
        return 0;
    }
    int ready[2];
    char byte;
    if (pipe(ready) != 0) {
        return 1;
    }
    pid_t child = fork();
    if (child == 0) {
        close(ready[0]);
        ready_fd = ready[1];
        _exit(run_child());
    }
    close(ready[1]);
    return child > 0 && read(ready[0], &byte, 1) == 1 ? 0 : 1;
}
