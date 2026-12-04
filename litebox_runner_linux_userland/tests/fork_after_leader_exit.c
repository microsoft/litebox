// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

static void *fork_after_leader_exit(void *arg) {
    if (pthread_join(*(pthread_t *)arg, NULL) != 0) {
        _exit(2);
    }
#ifdef SYS_fork
    pid_t child = (pid_t)syscall(SYS_fork);
#else
    pid_t child = (pid_t)syscall(SYS_clone, SIGCHLD, 0, NULL, NULL, 0);
#endif
    if (child < 0) {
        _exit(3);
    }
    if (child == 0) {
        _exit(7);
    }
    int status;
    pid_t waited;
    do {
        waited = waitpid(child, &status, 0);
    } while (waited < 0 && errno == EINTR);
    _exit(waited == child && WIFEXITED(status) && WEXITSTATUS(status) == 7 ? 0 : 4);
}

int main(void) {
    static pthread_t leader;
    leader = pthread_self();
    pthread_t worker;
    if (pthread_create(&worker, NULL, fork_after_leader_exit, &leader) != 0) {
        return 1;
    }
    alarm(30);
    pthread_exit(NULL);
}
