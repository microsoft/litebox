// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#include <errno.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <string.h>

#define THREADS 4

static pthread_key_t key;
// FILE locks are recursive mutexes, which contend through psynch; this
// default mutex keeps one thread at a time in stdio.
static pthread_mutex_t stdio_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int state_set, main_exiting;

static void sleep_ms(uint64_t ms) {
  mach_timebase_info_data_t timebase;
  mach_timebase_info(&timebase);
  mach_wait_until(mach_absolute_time() + ms * 1000000 * timebase.denom / timebase.numer);
}

static void *hello(void *argument) {
  long index = (long)argument;
  pthread_setspecific(key, argument);
  errno = (int)index;
  // Every thread sets its state before any checks it.
  atomic_fetch_add(&state_set, 1);
  while (atomic_load(&state_set) < THREADS) {
  }
  pthread_mutex_lock(&stdio_lock);
  int kept = errno == (int)index && pthread_getspecific(key) == argument;
  printf("hello from thread %ld\n", index);
  pthread_mutex_unlock(&stdio_lock);
  return kept ? (void *)(index * 10) : NULL;
}

static void *hello_after_main_exits(void *argument) {
  while (!atomic_load(&main_exiting)) {
  }
  // Long enough for main's thread to end first.
  sleep_ms(20);
  return hello(argument);
}

int main(int argc, char **argv) {
  int main_exits = argc > 1 && strcmp(argv[1], "exit") == 0;
  if (pthread_key_create(&key, NULL) != 0) return 1;
  pthread_t threads[THREADS];
  for (long i = 1; i <= THREADS; i++) {
    void *(*body)(void *) = main_exits ? hello_after_main_exits : hello;
    if (pthread_create(&threads[i - 1], NULL, body, (void *)i) != 0) return 2;
  }
  if (main_exits) {
    atomic_store(&main_exiting, 1);
    pthread_exit(NULL);
  }
  for (long i = 1; i <= THREADS; i++) {
    void *result;
    if (pthread_join(threads[i - 1], &result) != 0 || (long)result != i * 10) return 3;
  }
  printf("joined %d threads\n", THREADS);
  return 0;
}
