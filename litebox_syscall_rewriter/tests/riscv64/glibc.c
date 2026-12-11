// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Links static glibc's threads, atomics, floating point and stdio.
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>

static atomic_int counter;

static void *worker(void *arg)
{
    atomic_fetch_add(&counter, 1);
    return arg;
}

int main(int argc, char **argv)
{
    (void)argv;
    pthread_t thread;
    if (pthread_create(&thread, NULL, worker, NULL) != 0 || pthread_join(thread, NULL) != 0)
        return 1;
    volatile double x = argc * 1.5;
    printf("%d %f\n", atomic_load(&counter), sqrt(x));
    return 0;
}
