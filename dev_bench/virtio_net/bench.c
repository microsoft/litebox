// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// One binary: Linux init in the guest and the peer on the host. TCP uses
// passt's host loopback mapping or QEMU guestfwd.
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef STRESS_ROUNDS
#define STRESS_ROUNDS 0
#endif

#define CHECK(expr)                                                            \
    do {                                                                       \
        if (!(expr)) {                                                         \
            perror(#expr);                                                     \
            exit(1);                                                           \
        }                                                                      \
    } while (0)

enum {
    WARMUP = 256,
    ROUNDS = 4096,
    CHUNK = 65536,
    MIB = 1024 * 1024,
    BULK = 64 * MIB,
};
static unsigned char data[CHUNK], received[CHUNK];

static uint64_t now(void) {
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void send_bytes(int fd, const unsigned char *p, size_t len) {
    while (len) {
        ssize_t n = write(fd, p, len);
        CHECK(n > 0);
        p += n;
        len -= n;
    }
}

static void receive_bytes(int fd, size_t len) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, received + done, len - done);
        CHECK(n > 0);
        done += n;
    }
    CHECK(memcmp(received, data, len) == 0);
}

static int compare(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void latency(int fd, int size) {
    static uint64_t samples[ROUNDS];
    for (int i = -WARMUP; i < ROUNDS; ++i) {
        if (i == 0) {
            printf("BEGIN echo%d\n", size);
        }
        uint64_t start = now();
        send_bytes(fd, data, size);
        receive_bytes(fd, size);
        if (i >= 0) {
            samples[i] = now() - start;
        }
    }
    qsort(samples, ROUNDS, sizeof(*samples), compare);
    printf("RESULT echo%d %.3f %.3f %.3f\n", size, samples[ROUNDS / 2] / 1000.,
           samples[ROUNDS * 95 / 100] / 1000., samples[ROUNDS * 99 / 100] / 1000.);
}

static void upload(int fd, int bytes) {
    for (int i = 0; i < bytes; i += CHUNK) {
        send_bytes(fd, data, CHUNK);
    }
    receive_bytes(fd, 1); // Peer confirms receipt, not just local buffering.
}

static void download(int fd, int bytes) {
    send_bytes(fd, data, 1); // The peer cannot prefill the guest's socket.
    for (int i = 0; i < bytes; i += CHUNK) {
        receive_bytes(fd, CHUNK);
    }
}

#ifdef VSOCK
#include "vsock.h"
#endif

static void peer(int input, int output) {
    for (int size = 64; size <= 1024; size *= 16) {
        for (int i = 0; i < WARMUP + ROUNDS; ++i) {
            receive_bytes(input, size);
            send_bytes(output, received, size);
        }
    }
    for (int i = 0; i < 2; ++i) {
        int bytes = i ? BULK : MIB;
        for (int j = 0; j < bytes; j += CHUNK) {
            receive_bytes(input, CHUNK);
        }
        send_bytes(output, data, 1);
    }
    for (int i = 0; i < 2; ++i) {
        int bytes = i ? BULK : MIB;
        receive_bytes(input, 1);
        for (int j = 0; j < bytes; j += CHUNK) {
            send_bytes(output, data, CHUNK);
        }
    }
    receive_bytes(input, 1);
    send_bytes(output, data, 1);
}

int main(int argc, char **argv) {
    for (int i = 0; i < CHUNK; ++i) {
        data[i] = (unsigned char)(i * 13 + i / 251);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    int host = argc == 2 && strcmp(argv[1], "peer") == 0;
#ifdef VSOCK
    int fd = vsock_stream(host);
    if (STRESS_ROUNDS) {
        duplex(fd, host);
        close(fd);
        return 0;
    }
    if (host) {
        peer(fd, fd);
        duplex(fd, host);
        return 0;
    }
#else
    if (host) {
#ifdef PASST_PORT
        int conn = accept(STDIN_FILENO, NULL, NULL);
        CHECK(conn >= 0);
        int yes = 1;
        CHECK(setsockopt(conn, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes)) == 0);
        peer(conn, conn);
        close(conn);
#else
        peer(STDIN_FILENO, STDOUT_FILENO);
#endif
        return 0;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
#ifdef PASST_PORT
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(PASST_PORT)};
    CHECK(inet_pton(AF_INET, "10.0.2.1", &addr.sin_addr) == 1);
#else
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(7)};
    CHECK(inet_pton(AF_INET, "10.0.2.100", &addr.sin_addr) == 1);
#endif
    CHECK(connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    int yes = 1;
    CHECK(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes)) == 0);
#endif
    latency(fd, 64);
    latency(fd, 1024);
    upload(fd, MIB);
    puts("BEGIN upload");
    uint64_t start = now();
    upload(fd, BULK);
    printf("RESULT upload %.3f\n", BULK * 8000. / (now() - start));
    download(fd, MIB);
    puts("BEGIN download");
    start = now();
    download(fd, BULK);
    printf("RESULT download %.3f\n", BULK * 8000. / (now() - start));
    send_bytes(fd, data, 1);
    receive_bytes(fd, 1);
#ifdef VSOCK
    duplex(fd, host);
#endif
    close(fd);
    return 0;
}
