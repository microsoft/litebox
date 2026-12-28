// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: standalone

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <unistd.h>

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "line %d: %s (errno %d)\n", __LINE__, #cond,     \
                    errno);                                                  \
            return 1;                                                        \
        }                                                                    \
    } while (0)
#define CHECK_ENOSPC(call) CHECK((errno = 0, (call) == -1 && errno == ENOSPC))

int main(void) {
    DIR *dev = opendir("/dev");
    CHECK(dev != NULL);
    struct dirent *entry;
    do {
        entry = readdir(dev);
        CHECK(entry != NULL);
    } while (strcmp(entry->d_name, "full") != 0);
    CHECK(closedir(dev) == 0);

    // Shell redirections open it this way.
    int fd = open("/dev/full", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    CHECK(fd >= 0);
    CHECK(close(fd) == 0);

    fd = open("/dev/full", O_RDWR);
    CHECK(fd >= 0);
    struct stat st;
    CHECK(fstat(fd, &st) == 0);
    CHECK(S_ISCHR(st.st_mode));
    CHECK(st.st_rdev == makedev(1, 7));

    CHECK_ENOSPC(write(fd, "data", 4));
    CHECK_ENOSPC(write(fd, "", 0));
    CHECK_ENOSPC(pwrite(fd, "data", 4, 8));
    struct iovec iov[] = {{"da", 2}, {"ta", 2}};
    CHECK_ENOSPC(writev(fd, iov, 2));
    // Unlike write, a vectored write of nothing never reaches the device.
    struct iovec empty = {"", 0};
    CHECK(writev(fd, &empty, 1) == 0);

    CHECK(lseek(fd, 42, SEEK_SET) == 0);
    char buffer[5000];
    memset(buffer, 0xff, sizeof(buffer));
    CHECK(read(fd, buffer, sizeof(buffer)) == sizeof(buffer));
    for (size_t i = 0; i < sizeof(buffer); ++i) {
        CHECK(buffer[i] == 0);
    }
    CHECK(close(fd) == 0);

    // Buffered data fails only once flushed.
    FILE *file = fopen("/dev/full", "w");
    CHECK(file != NULL);
    CHECK(fputs("data", file) >= 0);
    CHECK((errno = 0, fclose(file) == EOF && errno == ENOSPC));
    return 0;
}
