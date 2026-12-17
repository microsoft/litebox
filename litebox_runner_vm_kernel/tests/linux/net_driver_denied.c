// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// With a broken network driver, an outbound datagram should be lost without
// stopping init. It also supplies the first TX work that loads the driver.
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in dst = {.sin_family = AF_INET, .sin_port = htons(7)};
    if (fd < 0 || inet_pton(AF_INET, "10.0.2.100", &dst.sin_addr) != 1) return 1;
    if (sendto(fd, "x", 1, 0, (struct sockaddr *)&dst, sizeof dst) != 1) return 1;
    close(fd);
    // Give the substituted runner a turn before init tears down the VM.
    usleep(100000);
    return write(1, "alive\n", 6) == 6 ? 0 : 1;
}
