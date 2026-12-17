// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// One static PID 1, selected by its link name. Timed waits give the host
// observation points without issuing any console I/O on silent workloads.
#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define CHECK(expr) do { if (!(expr)) _exit(__LINE__); } while (0)

static void echo(int fd) {
    char c;
    CHECK(write(fd, "x", 1) == 1);
    CHECK(read(fd, &c, 1) == 1 && c == 'x');
}

static void loopback(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(7777),
                               .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(fd, (void *)&addr, sizeof(addr)) == 0);
    CHECK(connect(fd, (void *)&addr, sizeof(addr)) == 0);
    echo(fd);
}

int main(int argc, char **argv) {
    CHECK(argc == 1);
    const char *name = strrchr(argv[0], '/');
    name = name ? name + 1 : argv[0];
    int all = !strcmp(name, "all");
    CHECK(usleep(20000) == 0);
    if (!strcmp(name, "loopback")) loopback();
    if (all || !strcmp(name, "console")) CHECK(write(1, "x", 1) == 1);
    int workspace = !strcmp(name, "workspace");
    if (all || workspace || !strcmp(name, "vsock") || !strcmp(name, "service")) {
        int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        struct sockaddr_vm addr = {.svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST,
                                   .svm_port = 3100};
        CHECK(connect(fd, (void *)&addr, sizeof(addr)) == 0);
        echo(fd);
    }
    if (all || workspace || !strcmp(name, "fs")) {
        char c;
        int fd = open("/mnt/host/sample", O_RDONLY);
        CHECK(read(fd, &c, 1) == 1 && c == 'x');
    }
    if (all || !strcmp(name, "net")) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(PORT)};
        CHECK(inet_pton(AF_INET, "10.0.2.1", &addr.sin_addr) == 1);
        CHECK(connect(fd, (void *)&addr, sizeof(addr)) == 0);
        echo(fd);
    }
#ifdef CHECK_DRIVERS
    // Same paths, different bind tables. Repeated reads alternate between
    // two directories on one connection or two independent connections.
    int separate = !strcmp(name, "separate");
    if (separate || !strcmp(name, "shared")) {
        for (int i = 0; i < 12; ++i) {
            char c;
            int fd = open("/first/sample", O_RDONLY);
            CHECK(fd >= 0 && read(fd, &c, 1) == 1 && c == 'a');
            CHECK(close(fd) == 0);
            fd = open("/second/sample", O_RDONLY);
            CHECK(fd >= 0 && read(fd, &c, 1) == 1 && c == (separate ? 'c' : 'b'));
            CHECK(close(fd) == 0);
        }
    }
#else
    // Allow asynchronous console output to finish before sampling memory.
    CHECK(usleep(30000) == 0);
    CHECK(usleep(800000) == 0);
#endif
    return 0;
}
