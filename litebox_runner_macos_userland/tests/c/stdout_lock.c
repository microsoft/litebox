// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Threads printing while main holds stdout's recursive FILE lock wait for it in psynch.

#include <assert.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>

#define THREADS 4

static atomic_int about_to_print;

static void *hello(void *argument) {
  atomic_fetch_add(&about_to_print, 1);
  printf("hello from thread %ld\n", (long)argument);
  return (void *)((long)argument * 10);
}

int main(void) {
  pthread_t threads[THREADS];
  flockfile(stdout);
  for (long i = 0; i < THREADS; i++) assert(pthread_create(&threads[i], NULL, hello, (void *)i) == 0);
  while (atomic_load(&about_to_print) < THREADS) {
  }
  // Nothing observes the threads block on stdout's lock: give them the time to.
  mach_timebase_info_data_t timebase;
  assert(mach_timebase_info(&timebase) == KERN_SUCCESS);
  mach_wait_until(mach_absolute_time() + 20000000ull * timebase.denom / timebase.numer);
  funlockfile(stdout);
  for (long i = 0; i < THREADS; i++) {
    void *result;
    assert(pthread_join(threads[i], &result) == 0 && (long)result == i * 10);
  }
  printf("stdout_lock: OK\n");
  return 0;
}
