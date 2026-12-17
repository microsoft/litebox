// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Guest init on real virtio-console stdin/stdout, not a vsock-backed client.
#include <assert.h>
#include <stdint.h>
#include <unistd.h>

static uint8_t block[65536];

static uint8_t receive(void) {
    uint8_t byte;
    assert(read(0, &byte, 1) == 1);
    return byte;
}

int main(void) {
    assert(write(1, "ready\n", 6) == 6);
    for (int i = 0; i < 256 + 2048; i++) {
        uint8_t byte = receive();
        assert(write(1, &byte, 1) == 1);
    }
    // Check binary input across RX slot boundaries and short reads.
    for (unsigned i = 0; i < 4096; i++) assert(receive() == (uint8_t)i);
    assert(write(1, "ok\n", 3) == 3);
    for (size_t i = 0; i < sizeof block; i++) block[i] = (uint8_t)i;
    for (unsigned i = 0; i < 128; i++) {
        assert(receive() == (uint8_t)i);
        block[0] = (uint8_t)i;
        size_t sent = 0;
        while (sent < sizeof block) {
            ssize_t n = write(1, block + sent, sizeof block - sent);
            assert(n > 0);
            sent += n;
        }
    }
    // No acknowledgement for this final write: exercise the shutdown drain.
    assert(write(1, "done\n", 5) == 5);
    return 0;
}
