// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Compare-and-wait ulocks: timeouts and deadlines, waits on a changed value,
// and wakes of all waiters or a named thread. Unfair-lock ulocks: the lock
// value names the owner, whose wake alone counts, and a wake-one makes the
// woken thread the owner.

#include <assert.h>
#include <errno.h>
#include <mach/mach_time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>

#define UL_COMPARE_AND_WAIT 1
#define UL_UNFAIR_LOCK 2
#define ULF_WAKE_ALL 0x100
#define ULF_WAKE_THREAD 0x200
#define ULF_WAKE_ALLOW_NON_OWNER 0x400
#define ULF_NO_ERRNO 0x1000000
#define ULF_DEADLINE 0x2000000
extern int __ulock_wait(uint32_t operation, void *address, uint64_t value, uint32_t timeout_us);
extern int __ulock_wait2(uint32_t operation, void *address, uint64_t value, uint64_t timeout,
                         uint64_t value2);
extern int __ulock_wake(uint32_t operation, void *address, uint64_t wake_value);

static uint32_t word, lock;
static atomic_int relay, woken, go;

// A wait on a changed value returns at once with the number of waiters left.
static int waiters(uint32_t operation, uint32_t *address) {
  return __ulock_wait(operation, address, *address + 4, 0);
}

static void await_waiters(uint32_t operation, uint32_t *address, int count) {
  while (waiters(operation, address) != count) {
  }
}

static intptr_t join(pthread_t thread) {
  void *result;
  assert(pthread_join(thread, &result) == 0);
  return (intptr_t)result;
}

static void *wait_on_word(void *unused) {
  return (void *)(intptr_t)__ulock_wait(UL_COMPARE_AND_WAIT, &word, 0, 0);
}

static void wake_thread(pthread_t thread) {
  uint32_t port = pthread_mach_thread_np(thread);
  assert(__ulock_wake(UL_COMPARE_AND_WAIT | ULF_WAKE_THREAD, &word, port) == 0);
}

static void compare_and_wait(void) {
  assert(__ulock_wait(UL_COMPARE_AND_WAIT, &word, 0, 1000) == -1 && errno == ETIMEDOUT);
  uint64_t deadline = mach_absolute_time();
  assert(__ulock_wait2(UL_COMPARE_AND_WAIT | ULF_DEADLINE, &word, 0, deadline, 0) == -1);
  assert(errno == ETIMEDOUT);
  deadline = mach_absolute_time() + 100000;
  assert(__ulock_wait2(UL_COMPARE_AND_WAIT | ULF_DEADLINE, &word, 0, deadline, 0) == -1);
  assert(errno == ETIMEDOUT && mach_absolute_time() >= deadline);
  assert(__ulock_wake(UL_COMPARE_AND_WAIT, &word, 0) == -1 && errno == ENOENT);

  pthread_t threads[3];
  for (int i = 0; i < 3; i++) pthread_create(&threads[i], NULL, wait_on_word, NULL);
  await_waiters(UL_COMPARE_AND_WAIT, &word, 3);
  assert(__ulock_wake(UL_COMPARE_AND_WAIT | ULF_WAKE_ALL, &word, 0) == 0);
  int left = 0;
  for (int i = 0; i < 3; i++) left |= 1 << join(threads[i]);
  assert(left == 0x7);

  pthread_create(&threads[0], NULL, wait_on_word, NULL);
  await_waiters(UL_COMPARE_AND_WAIT, &word, 1);
  pthread_create(&threads[1], NULL, wait_on_word, NULL);
  await_waiters(UL_COMPARE_AND_WAIT, &word, 2);
  wake_thread(threads[1]);
  assert(join(threads[1]) == 1 && waiters(UL_COMPARE_AND_WAIT, &word) == 1);
  wake_thread(threads[0]);
  assert(join(threads[0]) == 0 && waiters(UL_COMPARE_AND_WAIT, &word) == 0);
}

// With `relay` set, the first thread woken, now the owner, wakes the next on `go`.
static void *wait_on_lock(void *unused) {
  int waited = __ulock_wait(UL_UNFAIR_LOCK, &lock, lock, 0);
  if (atomic_load(&relay) && atomic_fetch_add(&woken, 1) == 0) {
    while (!atomic_load(&go)) {
    }
    assert(__ulock_wake(UL_UNFAIR_LOCK, &lock, 0) == 0);
  }
  return (void *)(intptr_t)waited;
}

static void *wake_lock(void *unused) {
  return (void *)(intptr_t)__ulock_wake(UL_UNFAIR_LOCK, &lock, 0);
}

static void unfair_lock(void) {
  uint32_t self = pthread_mach_thread_np(pthread_self());
  lock = self;
  assert(__ulock_wait(UL_UNFAIR_LOCK, &lock, self, 0) == -1 && errno == EOWNERDEAD);
  // No thread's name.
  lock = 0x7702;
  assert(__ulock_wait(UL_UNFAIR_LOCK | ULF_NO_ERRNO, &lock, lock, 0) == -EOWNERDEAD);

  // The low bits are the waiters bits.
  lock = self & ~1u;
  pthread_t first, second;
  pthread_create(&first, NULL, wait_on_lock, NULL);
  await_waiters(UL_UNFAIR_LOCK, &lock, 1);
  pthread_create(&second, NULL, wake_lock, NULL);
  assert(join(second) == 0 && waiters(UL_UNFAIR_LOCK, &lock) == 1);
  assert(__ulock_wake(UL_UNFAIR_LOCK, &lock, 0) == 0);
  assert(join(first) == 0);

  atomic_store(&relay, 1);
  pthread_create(&first, NULL, wait_on_lock, NULL);
  await_waiters(UL_UNFAIR_LOCK, &lock, 1);
  pthread_create(&second, NULL, wait_on_lock, NULL);
  await_waiters(UL_UNFAIR_LOCK, &lock, 2);
  assert(__ulock_wake(UL_UNFAIR_LOCK, &lock, 0) == 0);
  await_waiters(UL_UNFAIR_LOCK, &lock, 1);
  assert(__ulock_wake(UL_UNFAIR_LOCK, &lock, 0) == 0 && waiters(UL_UNFAIR_LOCK, &lock) == 1);
  atomic_store(&go, 1);
  assert(join(first) + join(second) == 1);
  atomic_store(&relay, 0);

  // MACH_PORT_DEAD: only a wake allowing a non-owner reaches the waiter.
  lock = UINT32_MAX;
  pthread_create(&first, NULL, wait_on_lock, NULL);
  await_waiters(UL_UNFAIR_LOCK, &lock, 1);
  assert(__ulock_wake(UL_UNFAIR_LOCK, &lock, 0) == 0 && waiters(UL_UNFAIR_LOCK, &lock) == 1);
  assert(__ulock_wake(UL_UNFAIR_LOCK | ULF_WAKE_ALL | ULF_WAKE_ALLOW_NON_OWNER, &lock, 0) == 0);
  assert(join(first) == 0);
}

int main(void) {
  // Faulted in: a ulock wait fails on a page not in yet.
  *(volatile uint32_t *)&word = 0;
  compare_and_wait();
  unfair_lock();
  printf("ulock: OK\n");
  return 0;
}
