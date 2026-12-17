// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// The first authorized TCP connect waits for the driver. Its exit must
// wake the caller with a connection failure, without stopping the console.
#include <arpa/inet.h>
#include <errno.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(7)};
    if (fd < 0 || inet_pton(AF_INET, "10.0.2.100", &addr.sin_addr) != 1) return 1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != -1 ||
        errno != ECONNREFUSED || close(fd) != 0) return 1;
    return write(1, "alive\n", 6) == 6 ? 0 : 1;
}
