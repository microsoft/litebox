// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// pthread_cancel in a cond wait, sleep, join and stdin read, and with cancellation disabled.

#include <assert.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <unistd.h>

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
static pthread_t joined;
static atomic_int started, canceled, cleanups;

static void unlock(void *unused) {
  atomic_fetch_add(&cleanups, 1);
  pthread_mutex_unlock(&mutex);
}

static void *cond_waiter(void *unused) {
  pthread_mutex_lock(&mutex);
  pthread_cleanup_push(unlock, NULL);
  atomic_store(&started, 1);
  for (;;) pthread_cond_wait(&cond, &mutex);
  pthread_cleanup_pop(0);
  return NULL;
}

static void *sleeper(void *unused) {
  atomic_store(&started, 1);
  for (;;) sleep(1000);
}

static void *joiner(void *unused) {
  atomic_store(&started, 1);
  pthread_join(joined, NULL);
  return NULL;
}

static void *reader(void *unused) {
  char byte;
  atomic_store(&started, 1);
  // stdin stays open and empty: the read returns only if the cancel does not end it.
  (void)read(STDIN_FILENO, &byte, 1);
  return NULL;
}

static void *disabled(void *unused) {
  int state;
  assert(pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &state) == 0);
  atomic_store(&started, 1);
  while (!atomic_load(&canceled)) {
  }
  assert(write(STDOUT_FILENO, "", 0) == 0);
  assert(pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, &state) == 0);
  pthread_testcancel();
  return NULL;
}

static int cancel(pthread_t *thread, void *(*body)(void *)) {
  atomic_store(&started, 0);
  atomic_store(&canceled, 0);
  assert(pthread_create(thread, NULL, body, NULL) == 0);
  while (!atomic_load(&started)) {
  }
  // Lets the thread block first; the result is the same if it has not.
  usleep(20000);
  assert(pthread_cancel(*thread) == 0);
  atomic_store(&canceled, 1);
  void *result;
  assert(pthread_join(*thread, &result) == 0);
  return result == PTHREAD_CANCELED;
}

int main(void) {
  pthread_t thread;
  assert(cancel(&thread, cond_waiter) && atomic_load(&cleanups) == 1);
  assert(pthread_mutex_trylock(&mutex) == 0 && pthread_mutex_unlock(&mutex) == 0);
  assert(cancel(&thread, sleeper));
  atomic_store(&started, 0);
  assert(pthread_create(&joined, NULL, sleeper, NULL) == 0);
  while (!atomic_load(&started)) {
  }
  assert(cancel(&thread, joiner));
  void *result;
  assert(pthread_cancel(joined) == 0 && pthread_join(joined, &result) == 0);
  assert(result == PTHREAD_CANCELED);
  assert(cancel(&thread, reader));
  assert(cancel(&thread, disabled));
  printf("pthread_cancel: OK\n");
  return 0;
}
