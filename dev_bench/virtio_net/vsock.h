// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// AF_VSOCK-specific phases of bench.c. The host inherits a listening Unix
// socket on stdin. Sequential handshakes establish the same stream indices
// at both ends, outside the timed sections.
#include <errno.h>
#include <linux/vm_sockets.h>
#include <poll.h>

enum { STREAMS = 4, DUPLEX_BYTES = STRESS_ROUNDS ? STREAMS * MIB : 32 * MIB };

static int vsock_stream(int host) {
    if (host) {
        int fd = accept(STDIN_FILENO, NULL, NULL);
        CHECK(fd >= 0);
        send_bytes(fd, data, 1);
        return fd;
    }
    int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    struct sockaddr_vm addr = {
        .svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST, .svm_port = 3100};
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    receive_bytes(fd, 1);
    return fd;
}

// Different data per direction and stream. Track partial operations even
// across poll cycles so neither endpoint waits for a full send before reading.
static unsigned char pattern[2][STREAMS][CHUNK];

static void transfer(int *fds, int host, int count, int total) {
    int sent[STREAMS] = {0}, got[STREAMS] = {0};
    int bytes = total / count;
    struct pollfd pollfds[STREAMS];
    for (;;) {
        int active = 0;
        for (int i = 0; i < count; ++i) {
            short events = (sent[i] < bytes ? POLLOUT : 0) | (got[i] < bytes ? POLLIN : 0);
            pollfds[i] = (struct pollfd){.fd = events ? fds[i] : -1, .events = events};
            active += events != 0;
        }
        if (!active) {
            return;
        }
        int ready = poll(pollfds, count, STRESS_ROUNDS ? 1500 : 10000);
        CHECK(ready >= 0);
        if (ready == 0) {
            for (int i = 0; i < count; ++i) {
                fprintf(stderr, "%s duplex timeout: stream %d sent %d received %d of %d each\n",
                        host ? "host" : "guest", i, sent[i], got[i], bytes);
            }
            exit(1);
        }
        for (int i = 0; i < count; ++i) {
            short events = pollfds[i].revents;
            CHECK(!(events & (POLLERR | POLLHUP | POLLNVAL)));
            if (events & POLLIN) {
                int offset = got[i] % CHUNK;
                ssize_t n = recv(fds[i], received, CHUNK - offset, MSG_DONTWAIT);
                CHECK(n > 0 || (n < 0 && errno == EAGAIN));
                if (n > 0) {
                    CHECK(memcmp(received, pattern[!host][i] + offset, n) == 0);
                    got[i] += n;
                }
            }
            if (events & POLLOUT) {
                int offset = sent[i] % CHUNK;
                ssize_t n = send(fds[i], pattern[host][i] + offset, CHUNK - offset, MSG_DONTWAIT);
                CHECK(n > 0 || (n < 0 && errno == EAGAIN));
                if (n > 0) {
                    sent[i] += n;
                }
            }
        }
    }
}

static void duplex(int fd, int host) {
    int fds[STREAMS] = {fd};
    for (int dir = 0; dir < 2; ++dir) {
        for (int i = 0; i < STREAMS; ++i) {
            for (int j = 0; j < CHUNK; ++j) {
                pattern[dir][i][j] = data[j] ^ (i + dir * STREAMS);
            }
        }
    }
    // Short repeated bursts leave the backend idle between rounds. If it
    // strands a read behind a stale key, no unrelated traffic wakes it up.
    int opened = 1;
    int phases = STRESS_ROUNDS ? STRESS_ROUNDS : 2;
    for (int phase = 0; phase < phases; ++phase) {
        int count = !STRESS_ROUNDS && phase == 0 ? 1 : STREAMS;
        while (opened < count) {
            fds[opened++] = vsock_stream(host);
        }
        for (int warmup = 1; warmup >= 0; --warmup) {
            // Start signal prevents prefill. ACK only after every stream's
            // data has reached the host, not just the guest send queues.
            uint64_t start = now();
            if (host) {
                receive_bytes(fd, 1);
            } else {
                send_bytes(fd, data, 1);
            }
            transfer(fds, host, count, warmup ? count * MIB : DUPLEX_BYTES);
            if (host) {
                send_bytes(fd, data, 1);
            } else {
                receive_bytes(fd, 1);
                if (!warmup) {
                    printf("RESULT duplex%d %.3f\n", count,
                           2. * DUPLEX_BYTES * 8000. / (now() - start));
                }
            }
        }
    }
    // Keep the peer alive until the guest has drained all four streams.
    if (host) {
        receive_bytes(fd, 1);
        send_bytes(fd, data, 1);
    } else {
        send_bytes(fd, data, 1);
        receive_bytes(fd, 1);
    }
    for (int i = 1; i < STREAMS; ++i) {
        close(fds[i]);
    }
}
