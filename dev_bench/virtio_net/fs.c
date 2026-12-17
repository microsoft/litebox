// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Single-client, warm-cache virtio-fs benchmark. Run as guest init, without
// the guest service or any network devices. See virtiofs.py for the fixture.
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SHARE "/mnt/bench"
#define CHECK(expr)                                                        \
    do {                                                                   \
        if (!(expr)) {                                                     \
            fprintf(stderr, "failed: %s at line %d (errno %d)\n",          \
                    #expr, __LINE__, errno);                               \
            exit(1);                                                       \
        }                                                                  \
    } while (0)

enum { MIB = 1024 * 1024, BLOCK = 4096, LARGE = 64 * MIB, FILES = 3000, SAMPLES = 1024 };
static unsigned char small[BLOCK];
static int held;

static uint64_t now(void) {
    struct timespec ts;
    CHECK(clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    return (uint64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static void by_handle(const char *path) {
    (void)path;
    struct stat st;
    CHECK(fstat(held, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0);
}

static void by_path(const char *path) {
    struct stat st;
    CHECK(stat(path, &st) == 0 && S_ISREG(st.st_mode) && st.st_size == 0);
}

static void open_close(const char *path) {
    int fd = open(path, O_RDONLY);
    CHECK(fd >= 0 && close(fd) == 0);
}

static void create_remove(const char *path) {
    int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    CHECK(fd >= 0);
    CHECK(write(fd, small, sizeof(small)) == sizeof(small));
    CHECK(close(fd) == 0 && unlink(path) == 0);
}

static void list(const char *path) {
    DIR *dir = opendir(path);
    CHECK(dir != NULL);
    unsigned char seen[FILES] = {0};
    int count = 0;
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        const char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        CHECK(name[0] == 'f' && strlen(name) == 5);
        int index = 0;
        for (int i = 1; i <= 4; ++i) {
            CHECK(name[i] >= '0' && name[i] <= '9');
            index = index * 10 + name[i] - '0';
        }
        CHECK(index < FILES && !seen[index]);
        seen[index] = 1;
        count++;
    }
    CHECK(errno == 0 && count == FILES && closedir(dir) == 0);
}

static int compare(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void latency(const char *name, void (*op)(const char *), int warm, int rounds) {
    uint64_t samples[SAMPLES];
    CHECK(rounds <= SAMPLES);
    for (int i = -warm; i < rounds; i++) {
        char path[80];
        if (op == list) {
            strcpy(path, SHARE "/listing");
        } else if (op == create_remove) {
            snprintf(path, sizeof(path), SHARE "/tmp%d", i + warm);
        } else {
            snprintf(path, sizeof(path), SHARE "/listing/f%04d", (i + warm) % 128);
        }
        uint64_t start = now();
        op(path);
        uint64_t elapsed = now() - start;
        if (i >= 0) samples[i] = elapsed;
    }
    qsort(samples, rounds, sizeof(*samples), compare);
    printf("RESULT %s %.3f %.3f %.3f\n", name, samples[(rounds - 1) / 2] / 1000.,
           samples[(rounds * 95 - 1) / 100] / 1000., samples[(rounds * 99 - 1) / 100] / 1000.);
}

static void transfer(int fd, unsigned char *buf, int bytes, int chunk, int writing) {
    CHECK(lseek(fd, 0, SEEK_SET) == 0);
    for (int pos = 0; pos < bytes; pos += chunk) {
        ssize_t n = writing ? write(fd, buf + pos, chunk) : read(fd, buf + pos, chunk);
        CHECK(n == chunk);
    }
}

// Time overwrites, not allocation or durable storage. Every 4 KiB block has
// a position tag and the pattern changes between phases. Verify after timing.
static void sequential(void) {
    int fd = open(SHARE "/bulk", O_CREAT | O_EXCL | O_RDWR, 0600);
    CHECK(fd >= 0);
    unsigned char *data = malloc(LARGE), *copy = malloc(LARGE);
    CHECK(data && copy);
    memset(data, 0x55, LARGE);
    transfer(fd, data, LARGE, MIB, 1);
    transfer(fd, copy, LARGE, MIB, 0);
    CHECK(!memcmp(data, copy, LARGE));
    for (int chunk = BLOCK; chunk <= MIB; chunk *= 16) {
        int bytes = chunk == BLOCK ? 8 * MIB : LARGE;
        memset(data, chunk == BLOCK ? 0x5a : chunk == MIB ? 0xa5 : 0xaa, bytes);
        for (int offset = 0; offset < bytes; offset += BLOCK) {
            memcpy(data + offset, &offset, sizeof(offset));
        }
        uint64_t start = now();
        transfer(fd, data, bytes, chunk, 1);
        uint64_t written = now() - start;
        start = now();
        transfer(fd, copy, bytes, chunk, 0);
        uint64_t read_time = now() - start;
        CHECK(!memcmp(data, copy, bytes));
        printf("RESULT write%dk %.3f\n", chunk / 1024, bytes * 1e9 / MIB / written);
        printf("RESULT read%dk %.3f\n", chunk / 1024, bytes * 1e9 / MIB / read_time);
    }
    CHECK(close(fd) == 0);
    free(copy);
    free(data);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    held = open(SHARE "/listing/f0000", O_RDONLY);
    CHECK(held >= 0);
    latency("fstat", by_handle, 128, SAMPLES);
    latency("stat", by_path, 128, SAMPLES);
    latency("open_close", open_close, 128, SAMPLES);
    CHECK(close(held) == 0);
    latency("list3000", list, 4, 100);
    latency("create4k_remove", create_remove, 32, 512);
    sequential();
    return 0;
}
