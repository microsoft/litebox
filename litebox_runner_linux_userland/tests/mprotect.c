// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// litebox-test: standalone

#include "helpers.h"
#include <stdint.h>
#include <sys/mman.h>

static long raw_mprotect(uintptr_t address, size_t length, int prot) {
    return syscall(SYS_mprotect, address, length, prot);
}

static void expect_mprotect_error(uintptr_t address, size_t length, int prot, int expected,
                                  const char *msg) {
    errno = 0;
    TEST_ASSERT(raw_mprotect(address, length, prot) == -1 && errno == expected, msg);
}

static void test_length_rounds_up_to_cover_the_last_page(void) {
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    unsigned char *mapping = mmap(NULL, 2 * page_size, PROT_READ,
                                  MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    TEST_ASSERT(mapping != MAP_FAILED, "map two read-only pages");

    TEST_ASSERT(raw_mprotect((uintptr_t)mapping, page_size - 16, PROT_READ | PROT_EXEC) == 0,
                "protect a partial first page");
    TEST_ASSERT(raw_mprotect((uintptr_t)mapping, page_size + 1, PROT_READ | PROT_WRITE) == 0,
                "protect one page and one byte");
    // Faults unless the length was rounded up to include the second page.
    mapping[2 * page_size - 1] = 0xab;
    TEST_ASSERT(mapping[2 * page_size - 1] == 0xab, "write the last byte of the second page");

    TEST_ASSERT(munmap(mapping, 2 * page_size) == 0, "unmap the pages");
}

static void test_alignment_is_checked_before_zero_length_and_range_overflow(void) {
    uintptr_t page_size = (uintptr_t)sysconf(_SC_PAGESIZE);

    TEST_ASSERT(raw_mprotect(page_size, 0, PROT_READ) == 0,
                "accept a zero length at an aligned address");
    expect_mprotect_error(1, 0, PROT_READ, EINVAL,
                          "reject a zero length at an unaligned address");
    expect_mprotect_error(1, page_size, PROT_READ, EINVAL, "reject an unaligned address");
    expect_mprotect_error(0, SIZE_MAX, PROT_READ, ENOMEM,
                          "reject a length that overflows when rounded");
    expect_mprotect_error(UINTPTR_MAX - page_size + 1, 1, PROT_READ, ENOMEM,
                          "reject a range that wraps past the end of memory");
}

static void test_protection_is_checked_in_linux_order(void) {
    uintptr_t page_size = (uintptr_t)sysconf(_SC_PAGESIZE);
    size_t beyond_user_memory = (size_t)1 << (sizeof(size_t) * 8 - 1);

    expect_mprotect_error(page_size, 0, PROT_READ | PROT_GROWSDOWN | PROT_GROWSUP, EINVAL,
                          "reject conflicting growth flags before a zero length");
    expect_mprotect_error(0, beyond_user_memory, 1 << 30, EINVAL,
                          "reject unknown protection bits before the end of user memory");
    expect_mprotect_error(0, beyond_user_memory, PROT_READ, ENOMEM,
                          "reject a range past the end of user memory");
}

int main(void) {
    printf("mprotect tests starting...\n");
    test_length_rounds_up_to_cover_the_last_page();
    test_alignment_is_checked_before_zero_length_and_range_overflow();
    test_protection_is_checked_in_linux_order();
    printf("All mprotect tests passed.\n");
    return 0;
}
