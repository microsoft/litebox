// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// main's pthread_exit ends only its own thread: the others run on, and the last
// of them to end exits the process with 0.

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>

#define THREADS 4

static pthread_t main_thread;
static atomic_int main_ended, running = THREADS;

static void *after_main(void *argument) {
  if (argument == NULL) {
    assert(pthread_join(main_thread, NULL) == 0);
    atomic_store(&main_ended, 1);
  }
  while (!atomic_load(&main_ended)) {
  }
  if (atomic_fetch_sub(&running, 1) == 1) printf("main_thread_exit: OK\n");
  return NULL;
}

int main(void) {
  main_thread = pthread_self();
  for (long i = 0; i < THREADS; i++) {
    pthread_t thread;
    assert(pthread_create(&thread, NULL, after_main, (void *)i) == 0);
  }
  pthread_exit(NULL);
}
