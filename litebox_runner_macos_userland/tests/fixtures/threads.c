// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Guest thread scenarios for the runner's end-to-end tests, selected by argv[1].
// Only one thread at a time uses stdio: FILE locks are recursive pthread
// mutexes, which contend through psynch. Delays use mach_wait_until.

#include <errno.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <os/lock.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// libsystem_kernel's raw calls, as libpthread and libplatform make them.
extern int __ulock_wait(uint32_t operation, void *address, uint64_t value, uint32_t timeout);
extern int __ulock_wake(uint32_t operation, void *address, uint64_t wake_value);
#define UL_COMPARE_AND_WAIT 1
#define UL_UNFAIR_LOCK 2
#define ULF_WAKE_ALL 0x100
#define ULF_NO_ERRNO 0x1000000

static void sleep_ms(uint64_t milliseconds) {
  mach_timebase_info_data_t timebase;
  mach_timebase_info(&timebase);
  mach_wait_until(mach_absolute_time() + milliseconds * 1000000 * timebase.denom / timebase.numer);
}

#define WORKERS 16
#define DETACHED 4

static _Thread_local int tls_value;
static pthread_key_t key;
static atomic_int destructors;
static atomic_int detached_done;

struct report {
  uint64_t id;
  mach_port_t self_port;
  mach_port_t pthread_port;
  int errno_kept;
  int tls_kept;
};
static struct report reports[WORKERS];
static atomic_int started;
static _Atomic uint32_t release;

static void destructor(void *value) {
  atomic_fetch_add(&destructors, 1);
  free(value);
}

static void *worker(void *argument) {
  long index = (long)argument;
  tls_value = (int)index * 3;
  pthread_setspecific(key, malloc(16));
  errno = (int)index + 100;
  atomic_fetch_add(&started, 1);
  while (!atomic_load(&release)) {
    __ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &release, 0, 0);
  }
  struct report *report = &reports[index];
  pthread_threadid_np(NULL, &report->id);
  report->self_port = mach_thread_self();
  report->pthread_port = pthread_mach_thread_np(pthread_self());
  mach_port_deallocate(mach_task_self(), report->self_port);
  report->errno_kept = errno == (int)index + 100;
  report->tls_kept = tls_value == (int)index * 3;
  return (void *)(index * 7);
}

static void *detached(void *argument) {
  (void)argument;
  pthread_setspecific(key, malloc(16));
  atomic_fetch_add(&detached_done, 1);
  return NULL;
}

// Create and join threads: return values, TSD destructors, _Thread_local,
// errno, thread IDs and ports, detached threads, a ulock gate and
// sched_yield.
static int join(void) {
  pthread_key_create(&key, destructor);
  tls_value = -1;
  pthread_t threads[WORKERS];
  for (long i = 0; i < WORKERS; i++) {
    if (pthread_create(&threads[i], NULL, worker, (void *)i) != 0) return 10;
  }
  pthread_attr_t attributes;
  pthread_attr_init(&attributes);
  pthread_attr_setdetachstate(&attributes, PTHREAD_CREATE_DETACHED);
  for (int i = 0; i < DETACHED; i++) {
    pthread_t thread;
    if (pthread_create(&thread, &attributes, detached, NULL) != 0) return 11;
  }
  while (atomic_load(&started) < WORKERS) sched_yield();
  // Other threads' IDs, read while they run.
  uint64_t peer_ids[WORKERS];
  for (int i = 0; i < WORKERS; i++) {
    if (pthread_threadid_np(threads[i], &peer_ids[i]) != 0) return 12;
  }
  atomic_store(&release, 1);
  __ulock_wake(UL_COMPARE_AND_WAIT | ULF_WAKE_ALL | ULF_NO_ERRNO, &release, 0);
  int bad_results = 0;
  for (long i = 0; i < WORKERS; i++) {
    void *result;
    if (pthread_join(threads[i], &result) != 0 || (long)result != i * 7) bad_results++;
  }
  while (atomic_load(&detached_done) < DETACHED) sched_yield();
  uint64_t main_id;
  pthread_threadid_np(NULL, &main_id);
  mach_port_t main_port = mach_thread_self();
  int distinct = 1, consistent = 0;
  for (int i = 0; i < WORKERS; i++) {
    struct report *report = &reports[i];
    consistent += report->self_port == report->pthread_port && report->errno_kept &&
                  report->tls_kept && peer_ids[i] == report->id;
    if (report->id == main_id || report->self_port == main_port) distinct = 0;
    for (int j = 0; j < i; j++) {
      if (report->id == reports[j].id || report->self_port == reports[j].self_port) distinct = 0;
    }
  }
  // Detached threads may still run their destructors after their count.
  for (int tries = 0; atomic_load(&destructors) < WORKERS + DETACHED && tries < 5000; tries++) {
    sleep_ms(1);
  }
  printf("results %d distinct %d consistent %d destructors %d tls %d main %d\n", bad_results,
         distinct, consistent, atomic_load(&destructors), tls_value,
         main_port == pthread_mach_thread_np(pthread_self()));
  return 0;
}

static os_unfair_lock lock = OS_UNFAIR_LOCK_INIT;
static long counter;

static void *increment(void *argument) {
  (void)argument;
  for (int i = 0; i < 20000; i++) {
    os_unfair_lock_lock(&lock);
    counter++;
    os_unfair_lock_unlock(&lock);
  }
  return NULL;
}

// os_unfair_lock contention: 8 threads x 20k increments.
static int unfair(void) {
  pthread_t threads[8];
  for (int i = 0; i < 8; i++) pthread_create(&threads[i], NULL, increment, NULL);
  for (int i = 0; i < 8; i++) pthread_join(threads[i], NULL);
  printf("counter %ld\n", counter);
  return 0;
}

static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
static atomic_int contenders;
static long mutex_counter;
static atomic_int lock_failures;

static void *increment_under_mutex(void *argument) {
  (void)argument;
  atomic_fetch_add(&contenders, 1);
  for (int i = 0; i < 20000; i++) {
    if (pthread_mutex_lock(&mutex) != 0) atomic_fetch_add(&lock_failures, 1);
    mutex_counter++;
    if (pthread_mutex_unlock(&mutex) != 0) atomic_fetch_add(&lock_failures, 1);
  }
  return NULL;
}

// Default pthread_mutex_t contention: 8 threads x 20k increments, which start
// while main holds the mutex.
static int mutex_contention(void) {
  pthread_t threads[8];
  pthread_mutex_lock(&mutex);
  for (int i = 0; i < 8; i++) pthread_create(&threads[i], NULL, increment_under_mutex, NULL);
  while (atomic_load(&contenders) < 8) sched_yield();
  pthread_mutex_unlock(&mutex);
  for (int i = 0; i < 8; i++) pthread_join(threads[i], NULL);
  printf("counter %ld failures %d\n", mutex_counter, atomic_load(&lock_failures));
  return 0;
}

static atomic_int finished;

static void *late(void *argument) {
  sleep_ms(50 * (uint64_t)(long)argument);
  if (atomic_fetch_add(&finished, 1) + 1 == 4) {
    // The last thread: no other thread uses stdio any more.
    printf("finished %d\n", atomic_load(&finished));
    fflush(stdout);
  }
  return NULL;
}

// pthread_exit from main while workers run: the process ends with status 0
// once the last thread exits.
static int main_exit(void) {
  for (long i = 1; i <= 4; i++) {
    pthread_t thread;
    pthread_create(&thread, NULL, late, (void *)i);
  }
  pthread_exit(NULL);
}

static pthread_t chain[4];
static atomic_int blocking;
static os_unfair_lock held[3] = {OS_UNFAIR_LOCK_INIT, OS_UNFAIR_LOCK_INIT, OS_UNFAIR_LOCK_INIT};

static void *lock_forever(void *argument) {
  atomic_fetch_add(&blocking, 1);
  os_unfair_lock_lock(&held[(long)argument]);
  return NULL;
}

static void *join_previous(void *argument) {
  atomic_fetch_add(&blocking, 1);
  pthread_join(*(pthread_t *)argument, NULL);
  return NULL;
}

static void *spin(void *argument) {
  (void)argument;
  atomic_fetch_add(&blocking, 1);
  for (volatile unsigned long i = 0;; i++) {
  }
  return NULL;
}

static void *sleep_forever(void *argument) {
  (void)argument;
  atomic_fetch_add(&blocking, 1);
  mach_wait_until(UINT64_MAX);
  return NULL;
}

// Whether a thread is blocked in __ulock_wait(UL_UNFAIR_LOCK) on `address`:
// the kernel keeps a wait record only while a thread is in that call, and a
// wake by a thread that is not the lock's owner is then a no-op returning 0
// instead of ENOENT (sys_ulock.c ulock_wake).
static int blocked_on(void *address) {
  for (int tries = 0; tries < 5000; tries++) {
    if (__ulock_wake(UL_UNFAIR_LOCK | ULF_NO_ERRNO, address, 0) == 0) return 1;
    sleep_ms(1);
  }
  return 0;
}

// The word pthread_join waits on with __ulock_wait(UL_UNFAIR_LOCK):
// libpthread's pthread_t::tl_exit_gate (types_internal.h). libpthread writes
// it under a private lock, so only its address is used here.
static void *exit_gate(pthread_t thread) { return (char *)thread + 0x34; }

static void *exit_soon(void *argument) {
  (void)argument;
  // Eight workers and main have started; chain[] is complete.
  while (atomic_load(&blocking) < 9) sched_yield();
  // Every joiner (the chain's next thread, and main for its last) and every
  // unfair-lock waiter is blocked in the kernel when exit runs.
  int blocked = 0;
  for (int i = 0; i < 4; i++) blocked += blocked_on(exit_gate(chain[i]));
  for (int i = 0; i < 3; i++) blocked += blocked_on(&held[i]);
  exit(blocked == 7 ? 42 : 43);
}

// exit from a worker while the other threads run, sleep, block in joins, and
// block on unfair locks.
static int exit_blocked(void) {
  for (int i = 0; i < 3; i++) os_unfair_lock_lock(&held[i]);
  pthread_t thread;
  pthread_create(&chain[0], NULL, spin, NULL);
  pthread_create(&thread, NULL, sleep_forever, NULL);
  for (long i = 0; i < 3; i++) pthread_create(&thread, NULL, lock_forever, (void *)i);
  for (int i = 1; i < 4; i++) pthread_create(&chain[i], NULL, join_previous, &chain[i - 1]);
  pthread_create(&thread, NULL, exit_soon, NULL);
  atomic_fetch_add(&blocking, 1);
  pthread_join(chain[3], NULL);
  return 1;
}

static pthread_t main_thread;

// Reports the main thread's exit with a third thread, which the runner test
// observes as the host's thread count (guest output reaches the host only at
// exit).
static void *report_main_exit(void *argument) {
  (void)argument;
  if (pthread_join(main_thread, NULL) == 0) {
    write(1, "main exited\n", 12);
    pthread_t thread;
    pthread_create(&thread, NULL, sleep_forever, NULL);
  }
  mach_wait_until(UINT64_MAX);
  return NULL;
}

// pthread_exit from main while workers sleep; one reports when its join of
// main returns, and then the runner gets Ctrl-C.
static int interrupt_after_main_exit(void) {
  main_thread = pthread_self();
  pthread_t thread;
  pthread_create(&thread, NULL, sleep_forever, NULL);
  pthread_create(&thread, NULL, report_main_exit, NULL);
  pthread_exit(NULL);
}

// Restartable ranges: libobjc registers its ranges and synchronizes once
// before main, and release XNU permits one registration per task
// (restartable.c), so the program's own fails with KERN_NOT_SUPPORTED (46).
// A synchronize interrupts a sibling running guest code and waits for it to
// leave the guest, and does not wait for one blocked in a syscall; both
// carry on afterwards.
extern kern_return_t task_restartable_ranges_register(task_t, void *, mach_msg_type_number_t);
extern kern_return_t task_restartable_ranges_synchronize(task_t);

static atomic_int spinning, stop_spinning;
static _Atomic uint32_t blocker_gate;

static void *spinner(void *argument) {
  (void)argument;
  atomic_store(&spinning, 1);
  while (!atomic_load(&stop_spinning)) {
  }
  return NULL;
}

static void *blocker(void *argument) {
  (void)argument;
  int result = 0;
  while (!atomic_load(&blocker_gate)) {
    result = __ulock_wait(UL_COMPARE_AND_WAIT | ULF_NO_ERRNO, &blocker_gate, 0, 0);
  }
  return (void *)(intptr_t)(result < 0 ? result : 0);
}

// Ends the process if a synchronize never returns, so a broken
// implementation fails within seconds instead of at the runner's bound.
static void *give_up(void *argument) {
  (void)argument;
  sleep_ms(10000);
  _exit(4);
}

static int restartable(void) {
  struct {
    uint64_t location;
    uint16_t length, recovery_offs;
    uint32_t flags;
  } range = {(uintptr_t)restartable, 4, 0, 0};
  kern_return_t registered = task_restartable_ranges_register(mach_task_self(), &range, 1);
  pthread_t thread;
  pthread_create(&thread, NULL, give_up, NULL);
  pthread_detach(thread);
  pthread_t spinning_thread, blocked;
  pthread_create(&blocked, NULL, blocker, NULL);
  pthread_create(&spinning_thread, NULL, spinner, NULL);
  while (!atomic_load(&spinning)) sched_yield();
  // Long enough for the blocker to block.
  sleep_ms(20);
  int synchronized = 0;
  for (int i = 0; i < 100; i++) {
    synchronized += task_restartable_ranges_synchronize(mach_task_self()) == KERN_SUCCESS;
  }
  atomic_store(&stop_spinning, 1);
  pthread_join(spinning_thread, NULL);
  atomic_store(&blocker_gate, 1);
  __ulock_wake(UL_COMPARE_AND_WAIT | ULF_WAKE_ALL | ULF_NO_ERRNO, &blocker_gate, 0);
  void *waited;
  pthread_join(blocked, &waited);
  printf("register %d synchronized %d blocked %d\n", registered, synchronized,
         (int)(intptr_t)waited);
  return 0;
}

int main(int argc, char **argv) {
  if (argc != 2) return 2;
  if (strcmp(argv[1], "join") == 0) return join();
  if (strcmp(argv[1], "unfair") == 0) return unfair();
  if (strcmp(argv[1], "mutex") == 0) return mutex_contention();
  if (strcmp(argv[1], "main_exit") == 0) return main_exit();
  if (strcmp(argv[1], "exit_blocked") == 0) return exit_blocked();
  if (strcmp(argv[1], "interrupt_after_main_exit") == 0) return interrupt_after_main_exit();
  if (strcmp(argv[1], "restartable") == 0) return restartable();
  return 3;
}
