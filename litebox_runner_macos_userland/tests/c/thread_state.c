// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Threads keep their own TSD value and errno, print under a mutex and are
// joined. A bsdthread_create that cannot write the new thread's pthread fails.

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/mman.h>

#define THREADS 4
// A caller-allocated stack and pthread.
#define PTHREAD_START_CUSTOM 0x01000000
extern void *__bsdthread_create(void *(*function)(void *), void *argument, void *stack,
                                void *pthread, unsigned int flags);

static pthread_key_t key;
static pthread_mutex_t stdio_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int state_set;

static void *hello(void *argument) {
  long index = (long)argument;
  pthread_setspecific(key, argument);
  errno = (int)index;
  // Every thread sets its state before any checks it.
  atomic_fetch_add(&state_set, 1);
  while (atomic_load(&state_set) < THREADS) {
  }
  assert(errno == (int)index && pthread_getspecific(key) == argument);
  pthread_mutex_lock(&stdio_lock);
  printf("hello from thread %ld\n", index);
  pthread_mutex_unlock(&stdio_lock);
  return (void *)(index * 10);
}

int main(void) {
  assert(pthread_key_create(&key, NULL) == 0);
  pthread_t threads[THREADS];
  for (long i = 0; i < THREADS; i++) assert(pthread_create(&threads[i], NULL, hello, (void *)i) == 0);
  for (long i = 0; i < THREADS; i++) {
    void *result;
    assert(pthread_join(threads[i], &result) == 0 && (long)result == i * 10);
  }
  void *read_only = mmap(NULL, 16384, PROT_READ, MAP_ANON | MAP_PRIVATE, -1, 0);
  void *created = __bsdthread_create(hello, NULL, read_only, read_only, PTHREAD_START_CUSTOM);
  assert(created == (void *)-1 && errno == EFAULT);
  printf("thread_state: OK\n");
  return 0;
}
