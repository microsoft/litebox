/* Copyright (c) Microsoft Corporation.
   Licensed under the MIT license. */

/* Declarations only: the subset of <stdlib.h> that SymCrypt's OP-TEE flavor
   includes. LiteBox never links `aligned_alloc`/`free` (the callbacks object
   that uses them is removed during packaging); `qsort` is provided by the
   LiteBox glue or the host libc. */
#pragma once
#include <stddef.h>
void *aligned_alloc(size_t alignment, size_t size);
void free(void *ptr);
void qsort(void *base, size_t nmemb, size_t size, int (*compar)(const void *, const void *));
