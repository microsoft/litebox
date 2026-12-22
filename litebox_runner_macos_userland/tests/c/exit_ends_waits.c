// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// exit ends threads blocked in __ulock_wait and one in mach_wait_until.

#include <mach/mach_time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define UL_COMPARE_AND_WAIT 1
extern int __ulock_wait(uint32_t operation, void *address, uint64_t value, uint32_t timeout_us);

static uint32_t word;
static atomic_int sleeping;

static void *wait_on_word(void *unused) {
  __ulock_wait(UL_COMPARE_AND_WAIT, &word, 0, 0);
  abort();
}

static void *sleep_forever(void *unused) {
  atomic_store(&sleeping, 1);
  mach_wait_until(UINT64_MAX);
  abort();
}

int main(void) {
  // Faulted in: a ulock wait fails on a page not in yet.
  *(volatile uint32_t *)&word = 0;
  pthread_t thread;
  for (int i = 0; i < 3; i++) pthread_create(&thread, NULL, wait_on_word, NULL);
  pthread_create(&thread, NULL, sleep_forever, NULL);
  // A wait on a changed value returns how many threads wait.
  while (__ulock_wait(UL_COMPARE_AND_WAIT, &word, 1, 0) != 3) {
  }
  while (!atomic_load(&sleeping)) {
  }
  // Nothing observes the sleeper block: give it the time to.
  usleep(20000);
  printf("exit_ends_waits: OK\n");
  exit(0);
}
