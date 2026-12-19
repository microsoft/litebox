// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: requires-broker = "the broker driver checks pipe behavior and counts forwarded closes"
// litebox-test: skip-native = "Linux keeps a writer to a full pipe blocked until a reader frees a whole page; LiteBox wakes it after a 1-byte read"

#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define BLOCKING_TEST_DELAY_US 50000
#define OPERATION_TIMEOUT_SECONDS 2
#define THREAD_JOIN_TIMEOUT_SECONDS 2
#define PIPE_CAPACITY (64 * 1024)

struct io_thread_args {
    int fd;
    unsigned char value;
    int write;
    int result;
    atomic_int started;
    atomic_int completed;
};

static void *io_thread(void *arg) {
    struct io_thread_args *args = arg;
    unsigned char value = args->value;
    atomic_store_explicit(&args->started, 1, memory_order_release);
    ssize_t result = args->write ? write(args->fd, &value, 1)
                                 : read(args->fd, &value, 1);
    args->result = result == 1 && (args->write || value == args->value) ? 0 : 1;
    atomic_store_explicit(&args->completed, 1, memory_order_release);
    return NULL;
}

struct write_args {
    int fd;
    const unsigned char *data;
    size_t length;
    ssize_t result;
};

static void *write_buffer_thread(void *arg) {
    struct write_args *args = arg;
    args->result = write(args->fd, args->data, args->length);
    return NULL;
}

static int read_exact(int fd, unsigned char *data, size_t length) {
    while (length != 0) {
        ssize_t size = read(fd, data, length);
        if (size <= 0) {
            return 1;
        }
        data += size;
        length -= (size_t)size;
    }
    return 0;
}

static int poll_events(int fd, short events, short expected) {
    struct pollfd poll_fd = {
        .fd = fd,
        .events = events,
    };
    int ready = poll(&poll_fd, 1, 0);
    return ready >= 0 && poll_fd.revents == expected ? 0 : 1;
}

static int join_thread(pthread_t thread, int wake_fd) {
    struct timespec deadline;
    if (clock_gettime(CLOCK_REALTIME, &deadline) == 0) {
        deadline.tv_sec += THREAD_JOIN_TIMEOUT_SECONDS;
        if (pthread_timedjoin_np(thread, NULL, &deadline) == 0) {
            return 0;
        }
    }
    close(wake_fd);
    _exit(1);
}

static int test_nonblocking_and_lifecycle(void) {
    int fds[2];
    if (pipe2(fds, O_NONBLOCK | O_CLOEXEC) != 0) {
        return 1;
    }
    struct stat read_stat, write_stat;
    if (fstat(fds[0], &read_stat) != 0 || fstat(fds[1], &write_stat) != 0 ||
        read_stat.st_mode != (S_IFIFO | S_IRUSR) ||
        write_stat.st_mode != (S_IFIFO | S_IWUSR)) {
        return 2;
    }
    int read_status = fcntl(fds[0], F_GETFL);
    int write_status = fcntl(fds[1], F_GETFL);
    int read_descriptor_flags = fcntl(fds[0], F_GETFD);
    int write_descriptor_flags = fcntl(fds[1], F_GETFD);
    if (read_status < 0 || write_status < 0 || read_descriptor_flags < 0 ||
        write_descriptor_flags < 0 || (read_status & O_NONBLOCK) == 0 ||
        (write_status & O_NONBLOCK) == 0 ||
        (read_descriptor_flags & FD_CLOEXEC) == 0 ||
        (write_descriptor_flags & FD_CLOEXEC) == 0) {
        return 2;
    }
    if (poll_events(fds[0], POLLIN, 0) != 0 ||
        poll_events(fds[1], POLLOUT, POLLOUT) != 0) {
        return 3;
    }

    unsigned char data[3] = {1, 2, 3};
    unsigned char output[3] = {0};
    errno = 0;
    if (read(fds[1], output, 0) != -1 || errno != EBADF) {
        return 4;
    }
    errno = 0;
    if (write(fds[0], data, 0) != -1 || errno != EBADF) {
        return 4;
    }
    errno = 0;
    if (read(fds[0], output, sizeof(output)) != -1 || errno != EAGAIN) {
        return 5;
    }
    if (write(fds[1], data, sizeof(data)) != sizeof(data) ||
        poll_events(fds[0], POLLIN, POLLIN) != 0 ||
        read(fds[0], output, sizeof(output)) != sizeof(output) ||
        memcmp(data, output, sizeof(data)) != 0) {
        return 6;
    }

    int duplicate = dup(fds[1]);
    if (duplicate < 0 || close(fds[1]) != 0 ||
        write(duplicate, data, sizeof(data)) != sizeof(data) ||
        read(fds[0], output, sizeof(output)) != sizeof(output)) {
        return 7;
    }
    return close(duplicate) == 0 && close(fds[0]) == 0 ? 0 : 8;
}

static int test_blocking_read_wakeup(void) {
    int fds[2];
    if (pipe(fds) != 0) {
        return 1;
    }
    struct io_thread_args args = {
        .fd = fds[0],
        .value = 42,
        .write = 0,
        .result = -1,
    };
    atomic_init(&args.started, 0);
    atomic_init(&args.completed, 0);
    pthread_t thread;
    if (pthread_create(&thread, NULL, io_thread, &args) != 0) {
        return 2;
    }
    alarm(OPERATION_TIMEOUT_SECONDS);
    while (!atomic_load_explicit(&args.started, memory_order_acquire)) {
        sched_yield();
    }
    alarm(0);
    usleep(BLOCKING_TEST_DELAY_US);
    if (atomic_load_explicit(&args.completed, memory_order_acquire)) {
        pthread_join(thread, NULL);
        return 3;
    }
    if (close(fds[0]) != 0) {
        return 4;
    }
    unsigned char value = 42;
    alarm(OPERATION_TIMEOUT_SECONDS);
    ssize_t wake_result = write(fds[1], &value, 1);
    alarm(0);
    if (join_thread(thread, fds[1]) != 0 || wake_result != 1 || args.result != 0) {
        return 5;
    }
    return close(fds[1]) == 0 ? 0 : 6;
}

static int test_blocking_write_wakeup(void) {
    int fds[2];
    if (pipe2(fds, O_NONBLOCK) != 0) {
        return 1;
    }
    unsigned char data[PIPE_CAPACITY + 1] = {0};
    alarm(OPERATION_TIMEOUT_SECONDS);
    if (write(fds[1], data, sizeof(data)) != PIPE_CAPACITY ||
        write(fds[1], data, 1) != -1 || errno != EAGAIN ||
        fcntl(fds[1], F_SETFL, 0) != 0) {
        return 2;
    }
    alarm(0);

    struct io_thread_args args = {
        .fd = fds[1],
        .value = 7,
        .write = 1,
        .result = -1,
    };
    atomic_init(&args.started, 0);
    atomic_init(&args.completed, 0);
    pthread_t thread;
    if (pthread_create(&thread, NULL, io_thread, &args) != 0) {
        return 3;
    }
    alarm(OPERATION_TIMEOUT_SECONDS);
    while (!atomic_load_explicit(&args.started, memory_order_acquire)) {
        sched_yield();
    }
    alarm(0);
    usleep(BLOCKING_TEST_DELAY_US);
    if (atomic_load_explicit(&args.completed, memory_order_acquire)) {
        pthread_join(thread, NULL);
        return 4;
    }
    unsigned char value;
    alarm(OPERATION_TIMEOUT_SECONDS);
    ssize_t wake_result = read(fds[0], &value, 1);
    alarm(0);
    int join_result = join_thread(thread, fds[0]);
    if (wake_result != 1 || join_result != 0 || args.result != 0) {
        return 4;
    }
    return close(fds[0]) == 0 && close(fds[1]) == 0 ? 0 : 5;
}

static int test_closed_peers(void) {
    int fds[2];
    unsigned char value = 1;
    if (pipe(fds) != 0 || close(fds[1]) != 0 ||
        poll_events(fds[0], POLLIN, POLLHUP) != 0 ||
        read(fds[0], &value, 1) != 0 || close(fds[0]) != 0) {
        return 1;
    }

    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR || pipe(fds) != 0 ||
        close(fds[0]) != 0 ||
        poll_events(fds[1], POLLOUT, POLLOUT | POLLERR) != 0) {
        return 2;
    }
    if (write(fds[1], &value, 0) != 0) {
        return 3;
    }
    errno = 0;
    if (write(fds[1], &value, 1) != -1 || errno != EPIPE) {
        return 4;
    }
    return close(fds[1]) == 0 ? 0 : 5;
}

static int test_large_write(void) {
    int fds[2];
    if (pipe(fds) != 0) {
        return 1;
    }
    unsigned char input[2 * PIPE_CAPACITY + 17], output[sizeof(input)];
    for (size_t i = 0; i < sizeof(input); ++i) {
        input[i] = (unsigned char)(i % 251);
    }
    struct write_args args = {fds[1], input, sizeof(input), -1};
    pthread_t writer;
    if (pthread_create(&writer, NULL, write_buffer_thread, &args) != 0) {
        return 2;
    }
    alarm(OPERATION_TIMEOUT_SECONDS);
    int read_result = read_exact(fds[0], output, sizeof(output));
    alarm(0);
    if (join_thread(writer, fds[0]) != 0 || read_result != 0 ||
        args.result != sizeof(input) || memcmp(input, output, sizeof(input)) != 0) {
        return 3;
    }
    return close(fds[0]) == 0 && close(fds[1]) == 0 ? 0 : 4;
}

static int test_atomic_writes(void) {
    int fds[2];
    if (pipe(fds) != 0) {
        return 1;
    }
    unsigned char queued[PIPE_CAPACITY - PIPE_BUF / 2] = {0};
    unsigned char a[PIPE_BUF], b[PIPE_BUF], output[PIPE_CAPACITY];
    memset(a, 'A', sizeof(a));
    memset(b, 'B', sizeof(b));
    struct write_args args[] = {
        {fds[1], a, sizeof(a), -1},
        {fds[1], b, sizeof(b), -1},
    };
    pthread_t writers[2];
    alarm(OPERATION_TIMEOUT_SECONDS);
    if (write(fds[1], queued, sizeof(queued)) != sizeof(queued) ||
        pthread_create(&writers[0], NULL, write_buffer_thread, &args[0]) != 0 ||
        pthread_create(&writers[1], NULL, write_buffer_thread, &args[1]) != 0) {
        return 2;
    }
    usleep(BLOCKING_TEST_DELAY_US);
    // Neither writer fits until the reader makes room for a complete write.
    if (read(fds[0], output, sizeof(output)) != sizeof(queued) ||
        memcmp(output, queued, sizeof(queued)) != 0 ||
        read_exact(fds[0], output, 2 * PIPE_BUF) != 0) {
        return 3;
    }
    alarm(0);
    for (int i = 0; i < 2; ++i) {
        if (join_thread(writers[i], fds[0]) != 0 || args[i].result != PIPE_BUF) {
            return 4;
        }
    }
    int b_first = output[0] == 'B';
    if (memcmp(output, b_first ? b : a, PIPE_BUF) != 0 ||
        memcmp(output + PIPE_BUF, b_first ? a : b, PIPE_BUF) != 0) {
        return 5;
    }
    return close(fds[0]) == 0 && close(fds[1]) == 0 ? 0 : 6;
}

static void handle_interrupt(int signal_number) {
    (void)signal_number;
}

static int test_interrupted_large_write(void) {
    int fds[2];
    struct sigaction action = {.sa_handler = handle_interrupt};
    sigemptyset(&action.sa_mask);
    if (pipe(fds) != 0 || sigaction(SIGUSR1, &action, NULL) != 0) {
        return 1;
    }
    unsigned char input[2 * PIPE_CAPACITY] = {0};
    struct write_args args = {fds[1], input, sizeof(input), -1};
    pthread_t writer;
    if (pthread_create(&writer, NULL, write_buffer_thread, &args) != 0) {
        return 2;
    }
    struct pollfd read_end = {.fd = fds[0], .events = POLLIN};
    if (poll(&read_end, 1, OPERATION_TIMEOUT_SECONDS * 1000) != 1 ||
        pthread_kill(writer, SIGUSR1) != 0 || join_thread(writer, fds[0]) != 0 ||
        args.result != PIPE_CAPACITY) {
        return 3;
    }
    unsigned char output[PIPE_CAPACITY];
    alarm(OPERATION_TIMEOUT_SECONDS);
    if (close(fds[1]) != 0 || read_exact(fds[0], output, sizeof(output)) != 0 ||
        read(fds[0], output, sizeof(output)) != 0) {
        return 4;
    }
    alarm(0);
    return close(fds[0]) == 0 ? 0 : 5;
}

static int test_fault_staging_next_window(void) {
    int fds[2];
    if (pipe(fds) != 0) {
        return 1;
    }
    unsigned char input[PIPE_CAPACITY], output[PIPE_CAPACITY];
    memset(input, 0x5a, sizeof(input));
    struct iovec iov[] = {{input, sizeof(input)}, {NULL, 1}};
    alarm(OPERATION_TIMEOUT_SECONDS);
    if (writev(fds[1], iov, 2) != sizeof(input) || close(fds[1]) != 0 ||
        read_exact(fds[0], output, sizeof(output)) != 0 ||
        memcmp(input, output, sizeof(output)) != 0 ||
        read(fds[0], output, sizeof(output)) != 0) {
        return 2;
    }
    alarm(0);
    return close(fds[0]) == 0 ? 0 : 3;
}

int main(void) {
    int result = test_nonblocking_and_lifecycle();
    if (result != 0) {
        return 10 + result;
    }
    result = test_blocking_read_wakeup();
    if (result != 0) {
        return 20 + result;
    }
    result = test_blocking_write_wakeup();
    if (result != 0) {
        return 30 + result;
    }
    result = test_closed_peers();
    if (result != 0) {
        return 40 + result;
    }
    result = test_large_write();
    if (result != 0) {
        return 50 + result;
    }
    result = test_atomic_writes();
    if (result != 0) {
        return 60 + result;
    }
    result = test_interrupted_large_write();
    if (result != 0) {
        return 70 + result;
    }
    result = test_fault_staging_next_window();
    return result == 0 ? 0 : 80 + result;
}
