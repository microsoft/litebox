// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Anonymous memory files (`memfd_create`): file I/O, shared mappings across processes and
// descriptor passing, and seals.

#define _GNU_SOURCE
#include "helpers.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif
#ifndef F_SEAL_EXEC
#define F_SEAL_EXEC 0x0020
#endif

#define PAGE 4096

static int create(const char *name, unsigned int flags) {
    return (int)syscall(SYS_memfd_create, name, flags);
}

static void test_file_operations(void) {
    int fd = create("litebox-test", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    TEST_ASSERT(fd >= 0, "memfd_create");
    TEST_ASSERT(fcntl(fd, F_GETFD) == FD_CLOEXEC, "close-on-exec");
    TEST_ASSERT((fcntl(fd, F_GETFL) & O_ACCMODE) == O_RDWR, "opened for reading and writing");
    TEST_ASSERT(fcntl(fd, F_GET_SEALS) == 0, "no seals");

    struct stat status;
    TEST_ASSERT(fstat(fd, &status) == 0, "fstat");
    TEST_ASSERT(S_ISREG(status.st_mode) && status.st_size == 0, "an empty regular file");

    char link[256] = {0};
    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);
    TEST_ASSERT(readlink(path, link, sizeof(link) - 1) > 0, "readlink");
    TEST_ASSERT(strcmp(link, "/memfd:litebox-test (deleted)") == 0, "link names the memfd");

    TEST_ASSERT(write(fd, "hello", 5) == 5, "write");
    TEST_ASSERT(lseek(fd, 0, SEEK_CUR) == 5, "write advances the offset");
    TEST_ASSERT(pwrite(fd, "world", 5, 2 * PAGE) == 5, "pwrite past the end");
    TEST_ASSERT(lseek(fd, 0, SEEK_END) == 2 * PAGE + 5, "the file grew");
    char buffer[8] = {0};
    TEST_ASSERT(pread(fd, buffer, 5, 0) == 5 && memcmp(buffer, "hello", 5) == 0, "pread");
    TEST_ASSERT(pread(fd, buffer, 5, PAGE) == 5 && memcmp(buffer, "\0\0\0\0\0", 5) == 0,
                "the gap reads as zeros");
    TEST_ASSERT(lseek(fd, 0, SEEK_SET) == 0 && read(fd, buffer, 5) == 5 &&
                    memcmp(buffer, "hello", 5) == 0,
                "read at the offset");
    TEST_ASSERT(ftruncate(fd, PAGE) == 0 && fstat(fd, &status) == 0 && status.st_size == PAGE,
                "ftruncate");
    TEST_ASSERT(pread(fd, buffer, 5, 2 * PAGE) == 0, "truncation dropped the tail");

    // A shared mapping and file I/O see the same bytes.
    char *mapping = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    TEST_ASSERT(mapping != MAP_FAILED, "mmap shared");
    TEST_ASSERT(memcmp(mapping, "hello", 5) == 0, "the mapping shows written bytes");
    memcpy(mapping + 100, "mapped", 6);
    TEST_ASSERT(pread(fd, buffer, 6, 100) == 6 && memcmp(buffer, "mapped", 6) == 0,
                "reads show mapped writes");
    TEST_ASSERT(pwrite(fd, "again", 5, 200) == 5 && memcmp(mapping + 200, "again", 5) == 0,
                "the mapping shows later writes");
    TEST_ASSERT(munmap(mapping, PAGE) == 0, "munmap");
    TEST_ASSERT(close(fd) == 0, "close");
}

// The broker-to-runner pattern: a child creates a memfd, maps it, and passes it over a Unix
// socket; the parent maps it, and the two synchronize with a futex in the shared page.
static void test_sharing_between_processes(void) {
    int sockets[2];
    TEST_ASSERT(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) == 0, "socketpair");
    pid_t child = raw_fork();
    TEST_ASSERT(child >= 0, "fork");
    if (child == 0) {
        close(sockets[0]);
        int fd = create("passed", MFD_CLOEXEC | MFD_ALLOW_SEALING);
        if (fd < 0 || ftruncate(fd, PAGE) != 0) {
            _exit(10);
        }
        uint32_t *words = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (words == MAP_FAILED ||
            fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL) != 0) {
            _exit(11);
        }
        char byte = 'm';
        struct iovec io = {.iov_base = &byte, .iov_len = 1};
        union {
            struct cmsghdr header;
            char space[CMSG_SPACE(sizeof(int))];
        } control;
        struct msghdr message = {
            .msg_iov = &io,
            .msg_iovlen = 1,
            .msg_control = control.space,
            .msg_controllen = sizeof(control.space),
        };
        struct cmsghdr *header = CMSG_FIRSTHDR(&message);
        header->cmsg_level = SOL_SOCKET;
        header->cmsg_type = SCM_RIGHTS;
        header->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(header), &fd, sizeof(int));
        if (sendmsg(sockets[1], &message, 0) != 1) {
            _exit(12);
        }
        // Wait for the parent to write the answer and wake this process.
        while (__atomic_load_n(&words[0], __ATOMIC_SEQ_CST) == 0) {
            syscall(SYS_futex, &words[0], FUTEX_WAIT, 0, NULL, NULL, 0);
        }
        _exit(words[1] == 42 ? 0 : 13);
    }
    close(sockets[1]);
    char byte = 0;
    struct iovec io = {.iov_base = &byte, .iov_len = 1};
    union {
        struct cmsghdr header;
        char space[CMSG_SPACE(sizeof(int))];
    } control;
    struct msghdr message = {
        .msg_iov = &io,
        .msg_iovlen = 1,
        .msg_control = control.space,
        .msg_controllen = sizeof(control.space),
    };
    TEST_ASSERT(recvmsg(sockets[0], &message, 0) == 1 && byte == 'm', "recvmsg");
    struct cmsghdr *header = CMSG_FIRSTHDR(&message);
    TEST_ASSERT(header != NULL && header->cmsg_type == SCM_RIGHTS, "received a descriptor");
    int fd;
    memcpy(&fd, CMSG_DATA(header), sizeof(int));
    TEST_ASSERT(fcntl(fd, F_GET_SEALS) == (F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL),
                "the received memfd has the sender's seals");
    uint32_t *words = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    TEST_ASSERT(words != MAP_FAILED, "mmap the received memfd");
    words[1] = 42;
    __atomic_store_n(&words[0], 1, __ATOMIC_SEQ_CST);
    syscall(SYS_futex, &words[0], FUTEX_WAKE, 1, NULL, NULL, 0);
    int status = 0;
    TEST_ASSERT(waitpid(child, &status, 0) == child, "waitpid");
    TEST_ASSERT(WIFEXITED(status) && WEXITSTATUS(status) == 0, "the child saw the parent's write");
    munmap(words, PAGE);
    close(fd);
    close(sockets[0]);
}

static void test_size_seals(void) {
    int fd = create("size", MFD_ALLOW_SEALING);
    TEST_ASSERT(fd >= 0 && ftruncate(fd, PAGE) == 0, "create");
    TEST_ASSERT(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW | F_SEAL_SHRINK) == 0, "add size seals");
    expect_errno(ftruncate(fd, 2 * PAGE), EPERM, "grow a sealed file");
    expect_errno(ftruncate(fd, PAGE / 2), EPERM, "shrink a sealed file");
    TEST_ASSERT(ftruncate(fd, PAGE) == 0, "keep the same size");
    expect_errno(pwrite(fd, "x", 1, PAGE), EPERM, "write past the end of a sealed file");
    TEST_ASSERT(pwrite(fd, "x", 1, PAGE - 1) == 1, "write within a sealed file");
    TEST_ASSERT(fcntl(fd, F_ADD_SEALS, F_SEAL_SEAL) == 0, "seal the seals");
    expect_errno(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EPERM, "add a seal after F_SEAL_SEAL");
    TEST_ASSERT(fcntl(fd, F_GET_SEALS) == (F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL), "seals");
    close(fd);
}

// The process-image pattern: fill the file, then seal it against all changes.
static void test_write_seal(void) {
    int fd = create("image", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    TEST_ASSERT(fd >= 0 && pwrite(fd, "image", 5, 0) == 5, "fill");
    TEST_ASSERT(fcntl(fd, F_ADD_SEALS,
                      F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL | F_SEAL_WRITE) == 0,
                "seal against all changes");
    expect_errno(pwrite(fd, "x", 1, 0), EPERM, "write a write-sealed file");
    expect_errno((long)mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0), EPERM,
                 "map a write-sealed file shared and writable");
    char *shared = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, 0);
    TEST_ASSERT(shared != MAP_FAILED && memcmp(shared, "image", 5) == 0, "map it readable");
    char *private = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
    TEST_ASSERT(private != MAP_FAILED, "map it private and writable");
    private[0] = 'I';
    TEST_ASSERT(shared[0] == 'i', "private writes stay private");
    munmap(shared, PAGE);
    munmap(private, PAGE);
    close(fd);

    // Linux refuses the write seal while a writable shared mapping exists.
    fd = create("mapped", MFD_ALLOW_SEALING);
    TEST_ASSERT(fd >= 0 && ftruncate(fd, PAGE) == 0, "create");
    char *mapping = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    TEST_ASSERT(mapping != MAP_FAILED, "map writable");
    expect_errno(fcntl(fd, F_ADD_SEALS, F_SEAL_WRITE), EBUSY, "write-seal a mapped file");
    munmap(mapping, PAGE);
    close(fd);
}

static void test_flags(void) {
    int fd = create("unsealable", 0);
    TEST_ASSERT(fd >= 0, "create without sealing");
    TEST_ASSERT(fcntl(fd, F_GETFD) == 0, "not close-on-exec");
    TEST_ASSERT(fcntl(fd, F_GET_SEALS) == F_SEAL_SEAL, "sealed against seals");
    expect_errno(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW), EPERM, "seal a file that forbids it");
    close(fd);

    fd = create("noexec", MFD_NOEXEC_SEAL);
    if (fd >= 0) {
        // Linux before 6.3 rejects the flag.
        struct stat status;
        TEST_ASSERT(fstat(fd, &status) == 0 && (status.st_mode & 0111) == 0, "not executable");
        TEST_ASSERT(fcntl(fd, F_GET_SEALS) == F_SEAL_EXEC, "sealed against execution");
        TEST_ASSERT(fcntl(fd, F_ADD_SEALS, F_SEAL_GROW) == 0, "sealing is allowed");
        close(fd);
    }

    expect_errno(create("bad", 0x8000), EINVAL, "unknown flag");
    expect_errno(create("bad", MFD_EXEC | MFD_NOEXEC_SEAL), EINVAL, "conflicting flags");
    char long_name[251];
    memset(long_name, 'n', 250);
    long_name[250] = 0;
    expect_errno(create(long_name, 0), EINVAL, "a name that is too long");

    // Only memfds have seals.
    int pipes[2];
    TEST_ASSERT(pipe(pipes) == 0, "pipe");
    expect_errno(fcntl(pipes[0], F_GET_SEALS), EINVAL, "seals of a pipe");
    close(pipes[0]);
    close(pipes[1]);
}

int main(void) {
    test_file_operations();
    test_sharing_between_processes();
    test_size_seals();
    test_write_seal();
    test_flags();
    printf("memfd: ok\n");
    return 0;
}
