// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: standalone

#include "helpers.h"
#include <linux/keyctl.h>
#include <pthread.h>

static void *join_in_worker(void *arg) {
    long original = *(long *)arg;
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0) == original,
                "worker inherits the session keyring");
    // Linux changes just this thread's keyring. LiteBox rejects the join for now.
    long joined = syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, NULL);
    TEST_ASSERT((joined > 0 && joined != original) || (joined == -1 && errno == EINVAL),
                "worker joins a new keyring or gets EINVAL");
    return NULL;
}

int main(void) {
    // Never change the inherited keyring when running natively.
    long ring = syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, NULL);
    TEST_ASSERT(ring > 0, "join anonymous session keyring");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_SEARCH, ring, "keyring", "_ses", 0) == ring,
                "search includes the starting keyring");
    TEST_ASSERT(syscall(SYS_request_key, "keyring", "_ses", NULL, 0) == ring,
                "request the anonymous session keyring");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_SEARCH, ring, "keyring", "_ses", ring) == -1 &&
                    errno == EDEADLK, "search cannot link the keyring to itself");
    long key = syscall(SYS_add_key, "user", "disk", "abc", 3, ring);
    TEST_ASSERT(key > 0, "add by explicit keyring ID");
    TEST_ASSERT(syscall(SYS_add_key, ".test", "disk", "x", 1, ring) == -1 && errno == EPERM,
                "reserved add type");
    TEST_ASSERT(syscall(SYS_request_key, ".test", "disk", NULL, 0) == -1 && errno == EPERM,
                "reserved request type");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_SEARCH, ring, ".test", "disk", 0) == -1 && errno == EPERM,
                "reserved search type");
    TEST_ASSERT(syscall(SYS_add_key, "keyring", ".test", NULL, 0, ring) == -1 && errno == EPERM,
                "reserved keyring name");
    TEST_ASSERT(syscall(SYS_add_key, "user", NULL, "x", 1, ring) == -1 && errno == EINVAL,
                "user keys require a description");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_SEARCH, ring, "keyring", "", 0) == -1 && errno == ENOKEY,
                "empty description does not match the anonymous keyring");

    char callout[getpagesize() + 1];
    memset(callout, 'x', sizeof(callout) - 1);
    callout[sizeof(callout) - 1] = 0;
    TEST_ASSERT(syscall(SYS_request_key, "user", "disk", callout + 1, 0) == key,
                "page-sized callout including NUL");
    TEST_ASSERT(syscall(SYS_request_key, "user", "disk", "", 0) == key, "empty callout");
    TEST_ASSERT(syscall(SYS_request_key, "user", "disk", callout, 0) == -1 && errno == EINVAL,
                "oversized callout even on a hit");
    TEST_ASSERT(syscall(SYS_request_key, "user", "disk", (void *)1, 0) == -1 && errno == EFAULT,
                "unreadable callout even on a hit");

    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_SEARCH, ring, "user", "disk", 0) == key,
                "search by explicit keyring ID");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_SEARCH, ring, "user", "missing", key) == -1 &&
                    errno == ENOKEY, "a search miss takes precedence over the destination type");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_SEARCH, ring, "user", "disk", key) == -1 && errno == ENOTDIR,
                "search with a data key as destination");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_SEARCH, key, "user", "disk", ring) == -1 && errno == ENOTDIR,
                "search with a data key as source");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, key, 0) == key,
                "get ID of a data key");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_CLEAR, key) == -1 && errno == ENOTDIR,
                "clear a data key");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_LINK, KEY_SPEC_SESSION_KEYRING,
                        KEY_SPEC_SESSION_KEYRING) == -1 && errno == EDEADLK,
                "link a keyring to itself");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_UNLINK, KEY_SPEC_SESSION_KEYRING,
                        KEY_SPEC_SESSION_KEYRING) == -1 && errno == ENOENT,
                "the session keyring exists but has no link to itself");
    TEST_ASSERT(syscall(SYS_add_key, "user", "disk", NULL, 0, ring) == -1 && errno == EINVAL,
                "reject empty update");
    char buf[] = "---";
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_READ, key, buf, 2) == 3 && !memcmp(buf, "---", 3),
                "short read leaves buffer untouched");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_READ, key, buf, 3) == 3 && !memcmp(buf, "abc", 3),
                "failed update preserved data");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_READ, ring, buf, 3) == -1 && errno == EINVAL,
                "keyring reads require whole serial numbers");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_READ, ring, NULL, 3) == 4,
                "null buffer queries keyring size");
    TEST_ASSERT(syscall(SYS_add_key, "user", "swap", "x", 1, ring) > 0, "add second key");
    int id = -1;
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_READ, ring, &id, sizeof(id)) == 8 && id == -1,
                "short keyring read leaves buffer untouched");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_CLEAR, ring) == 0, "clear by explicit keyring ID");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_JOIN_SESSION_KEYRING, ".test") == -1 && errno == EPERM,
                "reserved keyring name");

    pthread_t worker;
    TEST_ASSERT(pthread_create(&worker, NULL, join_in_worker, &ring) == 0, "create worker");
    TEST_ASSERT(pthread_join(worker, NULL) == 0, "join worker");
    TEST_ASSERT(syscall(SYS_keyctl, KEYCTL_GET_KEYRING_ID, KEY_SPEC_SESSION_KEYRING, 0) == ring,
                "worker must not replace the main thread's session keyring");
    return 0;
}
