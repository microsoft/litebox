// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Mach and dispatch semaphores across threads; custom-stack threads joined by their exit signal.

#include <assert.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

#define ROUNDS 2000

static semaphore_t ping, pong;
static dispatch_semaphore_t dispatch_ping, dispatch_pong;

static void *ponger(void *unused) {
  for (int i = 0; i < ROUNDS; i++) {
    assert(semaphore_wait(ping) == KERN_SUCCESS);
    assert(semaphore_signal(pong) == KERN_SUCCESS);
    assert(dispatch_semaphore_wait(dispatch_ping, DISPATCH_TIME_FOREVER) == 0);
    dispatch_semaphore_signal(dispatch_pong);
  }
  return NULL;
}

static void *triple(void *argument) {
  // Lets some joiners block before the thread exits.
  if ((uintptr_t)argument % 2) usleep(2000);
  return (void *)((uintptr_t)argument * 3);
}

int main(void) {
  assert(semaphore_create(mach_task_self(), &ping, SYNC_POLICY_FIFO, 0) == KERN_SUCCESS);
  assert(semaphore_create(mach_task_self(), &pong, SYNC_POLICY_FIFO, 0) == KERN_SUCCESS);
  dispatch_ping = dispatch_semaphore_create(0);
  dispatch_pong = dispatch_semaphore_create(0);
  pthread_t thread;
  assert(pthread_create(&thread, NULL, ponger, NULL) == 0);
  for (int i = 0; i < ROUNDS; i++) {
    assert(semaphore_signal(ping) == KERN_SUCCESS);
    assert(semaphore_wait(pong) == KERN_SUCCESS);
    dispatch_semaphore_signal(dispatch_ping);
    assert(dispatch_semaphore_wait(dispatch_pong, DISPATCH_TIME_FOREVER) == 0);
  }
  assert(pthread_join(thread, NULL) == 0);

  for (uintptr_t round = 0; round < 8; round++) {
    size_t size = 256 * 1024;
    void *stack = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    assert(stack != MAP_FAILED);
    pthread_attr_t attributes;
    assert(pthread_attr_init(&attributes) == 0);
    assert(pthread_attr_setstack(&attributes, stack, size) == 0);
    void *result;
    assert(pthread_create(&thread, &attributes, triple, (void *)round) == 0);
    assert(pthread_join(thread, &result) == 0 && (uintptr_t)result == round * 3);
    assert(munmap(stack, size) == 0);
  }
  printf("semaphore: OK\n");
  return 0;
}
