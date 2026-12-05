/* Copyright (c) Microsoft Corporation.
   Licensed under the MIT license. */

/* Declarations only: the subset of <string.h> that SymCrypt's OP-TEE flavor
   includes. Provided by `compiler_builtins` (kernel) or the host libc. */
#pragma once
#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);
size_t strlen(const char *s);
