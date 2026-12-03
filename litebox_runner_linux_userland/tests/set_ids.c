// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// `set*uid` and `set*gid` requests that keep every ID succeed, and an unprivileged process cannot
// take an ID it does not hold.

#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <unistd.h>

static int failures;

// Checks for `expected_errno`, where `EPERM` also accepts `EINVAL`: in a user namespace, as native
// runs may be, Linux rejects an ID without a mapping with `EINVAL` before checking permissions.
static void check(const char *what, int rc, int expected_errno) {
    int ok = expected_errno == 0 ? rc == 0
                                 : rc == -1 && (errno == expected_errno ||
                                                (expected_errno == EPERM && errno == EINVAL));
    if (!ok) {
        printf("%s: rc=%d errno=%d, expected errno %d\n", what, rc, errno, expected_errno);
        failures++;
    }
}

int main(void) {
    uid_t ruid, euid, suid;
    gid_t rgid, egid, sgid;
    if (getresuid(&ruid, &euid, &suid) != 0 || getresgid(&rgid, &egid, &sgid) != 0) {
        perror("getres*id");
        return 2;
    }
    if (ruid != getuid() || euid != geteuid() || rgid != getgid() || egid != getegid()) {
        printf("getres*id disagrees with get*id\n");
        return 3;
    }

    check("setuid(euid)", setuid(euid), 0);
    check("setreuid(-1, -1)", setreuid(-1, -1), 0);
    check("setreuid(ruid, euid)", setreuid(ruid, euid), 0);
    check("setresuid(-1, -1, -1)", setresuid(-1, -1, -1), 0);
    check("setresuid(ruid, euid, suid)", setresuid(ruid, euid, suid), 0);
    check("setgid(egid)", setgid(egid), 0);
    check("setregid(rgid, egid)", setregid(rgid, egid), 0);
    check("setresgid(-1, egid, -1)", setresgid(-1, egid, -1), 0);
    check("setuid(-1)", setuid(-1), EINVAL);

    if (euid != 0) {
        uid_t other = 54321;
        check("setuid(other)", setuid(other), EPERM);
        check("setreuid(other, -1)", setreuid(other, -1), EPERM);
        check("setresuid(-1, other, -1)", setresuid(-1, other, -1), EPERM);
        check("setgid(other)", setgid(other), EPERM);
        check("setresgid(other, -1, -1)", setresgid(other, -1, -1), EPERM);
    }

    if (getuid() != ruid || geteuid() != euid || getgid() != rgid || getegid() != egid) {
        printf("IDs changed\n");
        failures++;
    }
    printf("set_ids: %s\n", failures ? "FAILED" : "OK");
    return failures != 0;
}
