// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: standalone

#define _GNU_SOURCE
#include "helpers.h"
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#define BUFFER_SIZE 1024

// Shared data between threads
struct test_context {
    struct sockaddr_un addr;
    int ready;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
};

// Test socketpair functionality
int test_socketpair() {
    printf("\n===== Socketpair Test =====\n");
    int sv[2];
    char send_buf[BUFFER_SIZE];
    char recv_buf[BUFFER_SIZE];
    int result = 0;

    // Test 1: Create socketpair
    printf("\nTest 1: Creating socketpair...\n");
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == -1) {
        perror("socketpair failed");
        return 1;
    }
    printf("Created socketpair: fd[0]=%d, fd[1]=%d\n", sv[0], sv[1]);

    // Test 2: Bidirectional communication
    printf("\nTest 2: Bidirectional communication...\n");
    const char *msg1 = "Message from socket 0";
    if (send(sv[0], msg1, strlen(msg1), 0) == -1) {
        perror("send on sv[0] failed");
        result = 1;
        goto cleanup;
    }
    printf("Sent from sv[0]: '%s'\n", msg1);

    memset(recv_buf, 0, sizeof(recv_buf));
    ssize_t n = recv(sv[1], recv_buf, sizeof(recv_buf), 0);
    if (n == -1) {
        perror("recv on sv[1] failed");
        result = 1;
        goto cleanup;
    }
    printf("Received on sv[1]: '%s'\n", recv_buf);

    if (strcmp(recv_buf, msg1) != 0) {
        fprintf(stderr, "ERROR: Message mismatch!\n");
        result = 1;
        goto cleanup;
    }

    // Reverse direction
    const char *msg2 = "Reply from socket 1";
    if (send(sv[1], msg2, strlen(msg2), 0) == -1) {
        perror("send on sv[1] failed");
        result = 1;
        goto cleanup;
    }
    printf("Sent from sv[1]: '%s'\n", msg2);

    memset(recv_buf, 0, sizeof(recv_buf));
    n = recv(sv[0], recv_buf, sizeof(recv_buf), 0);
    if (n == -1) {
        perror("recv on sv[0] failed");
        result = 1;
        goto cleanup;
    }
    printf("Received on sv[0]: '%s'\n", recv_buf);

    if (strcmp(recv_buf, msg2) != 0) {
        fprintf(stderr, "ERROR: Message mismatch!\n");
        result = 1;
        goto cleanup;
    }

    // Test 3: Multiple messages
    printf("\nTest 3: Multiple messages...\n");
    for (int i = 0; i < 5; i++) {
        snprintf(send_buf, sizeof(send_buf), "Message %d", i);

        if (send(sv[0], send_buf, strlen(send_buf), 0) == -1) {
            perror("send failed");
            result = 1;
            goto cleanup;
        }

        memset(recv_buf, 0, sizeof(recv_buf));
        n = recv(sv[1], recv_buf, sizeof(recv_buf), 0);
        if (n == -1) {
            perror("recv failed");
            result = 1;
            goto cleanup;
        }

        if (strcmp(send_buf, recv_buf) != 0) {
            fprintf(stderr, "ERROR: Message %d mismatch\n", i);
            result = 1;
            goto cleanup;
        }
    }
    printf("Successfully sent and received 5 messages\n");

    // Test 4: Close one end
    printf("\nTest 4: Testing close behavior...\n");
    close(sv[0]);
    printf("Closed sv[0]\n");

    n = recv(sv[1], recv_buf, sizeof(recv_buf), 0);
    if (n == 0) {
        printf("recv on sv[1] correctly returned 0 (EOF)\n");
    } else if (n == -1) {
        perror("recv on sv[1] after close");
        result = 1;
    } else {
        fprintf(stderr, "ERROR: Expected EOF, got %zd bytes\n", n);
        result = 1;
    }

    close(sv[1]);

    if (result == 0) {
        printf("\n===== Socketpair Test PASSED =====\n");
    } else {
        printf("\n===== Socketpair Test FAILED =====\n");
    }

    return result;

cleanup:
    close(sv[0]);
    close(sv[1]);
    printf("\n===== Socketpair Test FAILED =====\n");
    return result;
}

void *server_thread(void *arg) {
    struct test_context *ctx = (struct test_context *)arg;
    int server_fd, conn_fd;
    char recv_buf[BUFFER_SIZE];

    server_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("server socket failed");
        return NULL;
    }

    if (bind(server_fd, (struct sockaddr *)&ctx->addr, sizeof(ctx->addr)) < 0) {
        perror("bind failed");
        close(server_fd);
        return NULL;
    }

    if (listen(server_fd, 5) < 0) {
        perror("listen failed");
        close(server_fd);
        return NULL;
    }

    // Signal that server is ready
    pthread_mutex_lock(&ctx->mutex);
    ctx->ready = 1;
    pthread_cond_signal(&ctx->cond);
    pthread_mutex_unlock(&ctx->mutex);

    printf("Server: Waiting for connection...\n");
    conn_fd = accept(server_fd, NULL, NULL);
    if (conn_fd < 0) {
        perror("accept failed");
        close(server_fd);
        return NULL;
    }

    printf("Server: Client connected\n");

    memset(recv_buf, 0, sizeof(recv_buf));
    ssize_t n = recv(conn_fd, recv_buf, sizeof(recv_buf), 0);
    if (n < 0) {
        perror("recv failed");
    } else {
        printf("Server: Received '%s'\n", recv_buf);
    }

    // Send response back
    const char *response = "Hello from server!";
    if (send(conn_fd, response, strlen(response), 0) < 0) {
        perror("send failed");
    } else {
        printf("Server: Sent response\n");
    }

    close(conn_fd);
    close(server_fd);

    return NULL;
}

void *client_thread(void *arg) {
    struct test_context *ctx = (struct test_context *)arg;
    int client_fd;
    char recv_buf[BUFFER_SIZE];

    // Wait for server to be ready
    pthread_mutex_lock(&ctx->mutex);
    while (!ctx->ready) {
        pthread_cond_wait(&ctx->cond, &ctx->mutex);
    }
    pthread_mutex_unlock(&ctx->mutex);

    // Give server a moment to call accept()
    usleep(100000);

    client_fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (client_fd < 0) {
        perror("client socket failed");
        return NULL;
    }

    printf("Client: Connecting to server...\n");
    if (connect(client_fd, (struct sockaddr *)&ctx->addr, sizeof(ctx->addr)) <
        0) {
        perror("connect failed");
        close(client_fd);
        return NULL;
    }

    printf("Client: Connected\n");

    const char *message = "Hello from client!";
    if (send(client_fd, message, strlen(message), 0) < 0) {
        perror("send failed");
    } else {
        printf("Client: Sent '%s'\n", message);
    }

    usleep(500000); // Wait for server to process and stop

    // Receive response
    memset(recv_buf, 0, sizeof(recv_buf));
    ssize_t n = recv(client_fd, recv_buf, sizeof(recv_buf), 0);
    if (n < 0) {
        perror("recv failed");
    } else {
        printf("Client: Received '%s'\n", recv_buf);
    }

    close(client_fd);

    return NULL;
}

static void test_relative_addresses(void) {
    int saved = open(".", O_RDONLY | O_DIRECTORY);
    char *dir = test_path("unix-relative-XXXXXX");
    TEST_ASSERT(saved >= 0 && mkdtemp(dir) != NULL && chdir(dir) == 0, "enter test cwd");
    TEST_ASSERT(mkdir("original", 0700) == 0 && chdir("original") == 0, "enter child cwd");
    struct sockaddr_un addr = {.sun_family = AF_UNIX, .sun_path = "socket"};
    socklen_t len = offsetof(struct sockaddr_un, sun_path) + sizeof("socket");
    int server = socket(AF_UNIX, SOCK_DGRAM, 0);
    int client = socket(AF_UNIX, SOCK_DGRAM, 0);
    TEST_ASSERT(server >= 0 && client >= 0, "create datagram sockets");
    TEST_ASSERT(bind(server, (struct sockaddr *)&addr, len) == 0, "bind relative to cwd");
    TEST_ASSERT(rename("../original", "../renamed") == 0, "rename cwd");
    TEST_ASSERT(sendto(client, "a", 1, 0, (struct sockaddr *)&addr, len) == 1,
                "sendto relative to renamed cwd");
    TEST_ASSERT(connect(client, (struct sockaddr *)&addr, len) == 0,
                "connect relative to renamed cwd");
    TEST_ASSERT(send(client, "b", 1, 0) == 1, "send to connected peer");
    char byte;
    TEST_ASSERT(recv(server, &byte, 1, MSG_DONTWAIT) == 1 && byte == 'a' &&
                    recv(server, &byte, 1, MSG_DONTWAIT) == 1 && byte == 'b',
                "receive both messages");
    struct sockaddr_un name;
    socklen_t name_len = sizeof(name);
    TEST_ASSERT(getsockname(server, (struct sockaddr *)&name, &name_len) == 0 &&
                    name_len == len && strcmp(name.sun_path, "socket") == 0,
                "preserve relative name");
    TEST_ASSERT(close(client) == 0 && close(server) == 0 && unlink("socket") == 0 &&
                    chdir("..") == 0 && rmdir("renamed") == 0 && fchdir(saved) == 0 &&
                    close(saved) == 0 && rmdir(dir) == 0, "clean up");
    free(dir);
}

int main() {
    test_relative_addresses();
    pthread_t server_tid, client_tid;
    struct test_context ctx;
    int test_failed = 0;

    printf("===== Unix Domain Socket Test Suite =====\n\n");

    // Run socketpair test first
    if (test_socketpair() != 0) {
        test_failed = 1;
    }

    // Initialize context
    memset(&ctx, 0, sizeof(ctx));
    test_socket_address(&ctx.addr, "test_unix_socket.sock", 0);
    const char *socket_path = ctx.addr.sun_path;
    ctx.ready = 0;
    pthread_mutex_init(&ctx.mutex, NULL);
    pthread_cond_init(&ctx.cond, NULL);

    printf("\n===== Unix Domain Socket Connection Test =====\n");

    // Create server thread
    if (pthread_create(&server_tid, NULL, server_thread, &ctx) != 0) {
        perror("Failed to create server thread");
        return 1;
    }

    // Create client thread
    if (pthread_create(&client_tid, NULL, client_thread, &ctx) != 0) {
        perror("Failed to create client thread");
        pthread_join(server_tid, NULL);
        return 1;
    }

    // Wait for both threads to complete
    pthread_join(server_tid, NULL);
    pthread_join(client_tid, NULL);

    // Cleanup
    pthread_mutex_destroy(&ctx.mutex);
    pthread_cond_destroy(&ctx.cond);
    unlink(socket_path);

    printf("\n===== All Tests Complete =====\n");

    return test_failed;
}