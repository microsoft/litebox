// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// gettimeofday(tp, tzp, mach_absolute_time) reads both times at once; copyouts stop at a fault.

#include <assert.h>
#include <errno.h>
#include <mach/mach_time.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/time.h>

// libSystem has no wrapper that passes the third pointer. Returns 0 or the errno.
static long raw_gettimeofday(void *time, void *zone, void *ticks) {
  register long x0 __asm__("x0") = (long)time;
  register long x1 __asm__("x1") = (long)zone;
  register long x2 __asm__("x2") = (long)ticks;
  register long x16 __asm__("x16") = SYS_gettimeofday;
  long failed;
  __asm__ volatile("svc #0x80\n\tcset %1, cs"
                   : "+r"(x0), "=r"(failed), "+r"(x1)
                   : "r"(x2), "r"(x16)
                   : "memory", "cc");
  return failed ? x0 : 0;
}

int main(void) {
  struct timeval time, before, after;
  struct timezone zone = {-1, -1};
  uint64_t ticks = 0;
  memset(&time, 0xff, sizeof(time));
  gettimeofday(&before, NULL);
  uint64_t first = mach_absolute_time();
  assert(raw_gettimeofday(&time, &zone, &ticks) == 0);
  uint64_t last = mach_absolute_time();
  gettimeofday(&after, NULL);
  assert(timercmp(&before, &time, <=) && timercmp(&time, &after, <=));
  assert(time.tv_usec >= 0 && time.tv_usec < 1000000);
  // A zero-initialized user64_timeval, padding included.
  uint32_t pad;
  memcpy(&pad, (char *)&time + 12, sizeof(pad));
  assert(pad == 0);
  assert(zone.tz_minuteswest == 0 && zone.tz_dsttime == 0);
  assert(first <= ticks && ticks <= last);

  assert(raw_gettimeofday(NULL, NULL, NULL) == 0);
  ticks = 0;
  assert(raw_gettimeofday((void *)0x10, NULL, &ticks) == EFAULT && ticks == 0);
  assert(raw_gettimeofday(&time, (void *)0x10, &ticks) == EFAULT && ticks == 0);
  assert(raw_gettimeofday(&time, NULL, (void *)0x10) == EFAULT);
  printf("gettimeofday: OK\n");
  return 0;
}
