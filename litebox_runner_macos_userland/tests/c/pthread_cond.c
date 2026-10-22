// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// pthread condition variables: a 4-slot producer-consumer buffer, timed waits, a targeted signal.

#include <assert.h>
#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <sys/time.h>

#define SLOTS 4
#define ITEMS 5000
#define PRODUCERS 4

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t not_empty = PTHREAD_COND_INITIALIZER;
static pthread_cond_t not_full = PTHREAD_COND_INITIALIZER;
static int buffer[SLOTS];
static int head, count, consumed;
static long consumed_sum;

static void *produce(void *argument) {
  long index = (long)argument;
  for (int i = 0; i < ITEMS; i++) {
    pthread_mutex_lock(&mutex);
    while (count == SLOTS) pthread_cond_wait(&not_full, &mutex);
    buffer[(head + count) % SLOTS] = (int)index * ITEMS + i;
    count++;
    pthread_cond_signal(&not_empty);
    pthread_mutex_unlock(&mutex);
  }
  return NULL;
}

static void *consume(void *unused) {
  pthread_mutex_lock(&mutex);
  for (;;) {
    while (count == 0 && consumed < PRODUCERS * ITEMS) pthread_cond_wait(&not_empty, &mutex);
    if (consumed == PRODUCERS * ITEMS) break;
    consumed_sum += buffer[head];
    head = (head + 1) % SLOTS;
    count--;
    if (++consumed == PRODUCERS * ITEMS) pthread_cond_broadcast(&not_empty);
    pthread_cond_signal(&not_full);
  }
  pthread_mutex_unlock(&mutex);
  return NULL;
}

static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;
static int flag;
static atomic_int waiting;

static void *set_flag(void *unused) {
  pthread_mutex_lock(&mutex);
  flag = 1;
  pthread_cond_signal(&changed);
  pthread_mutex_unlock(&mutex);
  return NULL;
}

static void *wait_for_flag(void *unused) {
  pthread_mutex_lock(&mutex);
  atomic_store(&waiting, 1);
  while (!flag) pthread_cond_wait(&changed, &mutex);
  pthread_mutex_unlock(&mutex);
  return NULL;
}

static long milliseconds_since(struct timeval start) {
  struct timeval now;
  gettimeofday(&now, NULL);
  return (now.tv_sec - start.tv_sec) * 1000 + (now.tv_usec - start.tv_usec) / 1000;
}

int main(void) {
  pthread_t threads[2 * PRODUCERS];
  for (long i = 0; i < 2 * PRODUCERS; i++)
    assert(pthread_create(&threads[i], NULL, i < PRODUCERS ? produce : consume, (void *)i) == 0);
  for (int i = 0; i < 2 * PRODUCERS; i++) assert(pthread_join(threads[i], NULL) == 0);
  long expected = (long)PRODUCERS * ITEMS * (PRODUCERS * ITEMS - 1) / 2;
  assert(consumed == PRODUCERS * ITEMS && consumed_sum == expected);

  struct timeval start;
  gettimeofday(&start, NULL);
  struct timespec deadline = {start.tv_sec, start.tv_usec * 1000 + 50000000};
  if (deadline.tv_nsec >= 1000000000) {
    deadline.tv_sec++;
    deadline.tv_nsec -= 1000000000;
  }
  pthread_mutex_lock(&mutex);
  assert(pthread_cond_timedwait(&changed, &mutex, &deadline) == ETIMEDOUT);
  assert(milliseconds_since(start) >= 50);
  struct timespec timeout = {0, 20000000};
  assert(pthread_cond_timedwait_relative_np(&changed, &mutex, &timeout) == ETIMEDOUT);
  pthread_t signaler;
  assert(pthread_create(&signaler, NULL, set_flag, NULL) == 0);
  struct timespec long_timeout = {10, 0};
  while (!flag) assert(pthread_cond_timedwait_relative_np(&changed, &mutex, &long_timeout) == 0);
  pthread_mutex_unlock(&mutex);
  assert(pthread_join(signaler, NULL) == 0);

  flag = 0;
  pthread_t target;
  assert(pthread_create(&target, NULL, wait_for_flag, NULL) == 0);
  while (!atomic_load(&waiting)) {
  }
  // The target sets `waiting` under the mutex, so taking the mutex finds it in its cond wait.
  pthread_mutex_lock(&mutex);
  flag = 1;
  assert(pthread_cond_signal_thread_np(&changed, target) == 0);
  pthread_mutex_unlock(&mutex);
  assert(pthread_join(target, NULL) == 0);
  printf("pthread_cond: OK\n");
  return 0;
}
