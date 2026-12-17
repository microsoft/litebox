// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Direct init, not the guest service (which needs a working vsock). The
// driver stops before replying, so both the pending connect and a subsequent
// connect must see transport loss. The independent console must still work.
#include <errno.h>
#include <sys/socket.h>
#include <linux/vm_sockets.h>
#include <unistd.h>

int main(void) {
    struct sockaddr_vm addr = {.svm_family = AF_VSOCK, .svm_cid = VMADDR_CID_HOST,
                               .svm_port = 3100};
    for (int i = 0; i < 2; ++i) {
        int fd = socket(AF_VSOCK, SOCK_STREAM, 0);
        if (fd < 0 || connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != -1 ||
            errno != ECONNRESET || close(fd) != 0) return 1;
    }
    return write(1, "alive\n", 6) == 6 ? 0 : 1;
}
