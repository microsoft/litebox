// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// First-fit, fair-share and recursive pthread mutexes contend in psynch and keep every increment.

#include <assert.h>
#include <pthread.h>
#include <stdio.h>

#define THREADS 8
#define ITERATIONS 20000

static pthread_mutex_t mutex;
static int recursive;
static long counter;

static void *increment(void *unused) {
  for (int i = 0; i < ITERATIONS; i++) {
    assert(pthread_mutex_lock(&mutex) == 0);
    if (recursive) assert(pthread_mutex_lock(&mutex) == 0);
    counter++;
    if (recursive) assert(pthread_mutex_unlock(&mutex) == 0);
    assert(pthread_mutex_unlock(&mutex) == 0);
  }
  return NULL;
}

static void contend(pthread_mutexattr_t *attributes) {
  assert(pthread_mutex_init(&mutex, attributes) == 0);
  counter = 0;
  pthread_t threads[THREADS];
  for (int i = 0; i < THREADS; i++) assert(pthread_create(&threads[i], NULL, increment, NULL) == 0);
  for (int i = 0; i < THREADS; i++) assert(pthread_join(threads[i], NULL) == 0);
  assert(counter == THREADS * ITERATIONS);
  assert(pthread_mutex_destroy(&mutex) == 0);
}

int main(void) {
  pthread_mutexattr_t attributes;
  // libpthread never puts an error-checking mutex on ulock (pthread_mutex.c).
  assert(pthread_mutexattr_init(&attributes) == 0);
  assert(pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_ERRORCHECK) == 0);
  contend(&attributes);
  assert(pthread_mutexattr_init(&attributes) == 0);
  assert(pthread_mutexattr_setpolicy_np(&attributes, PTHREAD_MUTEX_POLICY_FAIRSHARE_NP) == 0);
  contend(&attributes);
  assert(pthread_mutexattr_init(&attributes) == 0);
  assert(pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_RECURSIVE) == 0);
  recursive = 1;
  contend(&attributes);
  printf("pthread_mutex: OK\n");
  return 0;
}
