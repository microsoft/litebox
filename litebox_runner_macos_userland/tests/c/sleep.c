// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// sleep and nanosleep; __semwait_signal's timeouts and results; clock_get_time's clocks.

#include <assert.h>
#include <errno.h>
#include <mach/clock.h>
#include <mach/mach.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

#define MS 1000000

extern int __semwait_signal(int cond_sem, int mutex_sem, int timeout, int relative,
                            int64_t tv_sec, int32_t tv_nsec);

static uint64_t uptime(void) { return clock_gettime_nsec_np(CLOCK_UPTIME_RAW); }

static int fails_with(int result, int error) { return result == -1 && errno == error; }

static void check_clock(clock_id_t id, clockid_t host_clock) {
  clock_serv_t clock;
  mach_timespec_t read;
  assert(host_get_clock_service(mach_host_self(), id, &clock) == KERN_SUCCESS);
  uint64_t before = clock_gettime_nsec_np(host_clock);
  assert(clock_get_time(clock, &read) == KERN_SUCCESS);
  uint64_t after = clock_gettime_nsec_np(host_clock);
  uint64_t value = read.tv_sec * 1000000000ull + read.tv_nsec;
  assert(before <= value + 1000 && value <= after + 1000);
}

int main(void) {
  struct timespec request = {0, 20 * MS}, remaining = {7, 7};
  uint64_t start = uptime();
  assert(nanosleep(&request, &remaining) == 0);
  assert(uptime() - start >= 20 * MS && remaining.tv_sec == 7 && remaining.tv_nsec == 7);
  start = uptime();
  assert(sleep(1) == 0);
  assert(uptime() - start >= 1000 * MS);

  semaphore_t cond, mutex;
  assert(semaphore_create(mach_task_self(), &cond, SYNC_POLICY_FIFO, 0) == KERN_SUCCESS);
  assert(semaphore_create(mach_task_self(), &mutex, SYNC_POLICY_FIFO, 0) == KERN_SUCCESS);
  start = uptime();
  assert(fails_with(__semwait_signal(cond, mutex, 1, 1, 0, 20 * MS), ETIMEDOUT));
  assert(uptime() - start >= 20 * MS);
  mach_timespec_t poll = {0, 0};
  assert(semaphore_timedwait(mutex, poll) == KERN_SUCCESS);
  // Absolute timeouts are CLOCK_REALTIME.
  assert(fails_with(__semwait_signal(cond, 0, 1, 0, 1, 0), ETIMEDOUT));
  start = uptime();
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  int64_t nanoseconds = now.tv_nsec + 30 * MS;
  assert(fails_with(__semwait_signal(cond, 0, 1, 0, now.tv_sec + nanoseconds / 1000000000,
                                     nanoseconds % 1000000000),
                    ETIMEDOUT));
  assert(uptime() - start >= 25 * MS);
  assert(semaphore_signal(cond) == KERN_SUCCESS);
  assert(__semwait_signal(cond, 0, 0, 0, 0, 0) == 0);

  check_clock(SYSTEM_CLOCK, CLOCK_UPTIME_RAW);
  check_clock(CALENDAR_CLOCK, CLOCK_REALTIME);
  printf("sleep: OK\n");
  return 0;
}
