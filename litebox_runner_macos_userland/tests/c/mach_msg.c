// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// Mach messages across threads, each receive blocking until the other thread sends.

#include <assert.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ROUNDS 2000

typedef struct {
  mach_msg_header_t header;
  uint32_t value;
  mach_msg_max_trailer_t trailer;
} message_t;

static mach_port_t ports[2];

static mach_msg_return_t send_value(mach_port_t port, uint32_t value) {
  message_t message;
  memset(&message, 0, sizeof(message));
  message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
  message.header.msgh_size = sizeof(mach_msg_header_t) + sizeof(uint32_t);
  message.header.msgh_remote_port = port;
  message.value = value;
  return mach_msg(&message.header, MACH_SEND_MSG, message.header.msgh_size, 0, MACH_PORT_NULL,
                  MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
}

static uint32_t receive_value(mach_port_t port) {
  message_t message;
  assert(mach_msg(&message.header, MACH_RCV_MSG, 0, sizeof(message), port, MACH_MSG_TIMEOUT_NONE,
                  MACH_PORT_NULL) == MACH_MSG_SUCCESS);
  return message.value;
}

// Answers each value plus one.
static void *bouncer(void *unused) {
  for (int i = 0; i < ROUNDS; i++) {
    assert(send_value(ports[0], receive_value(ports[1]) + 1) == MACH_MSG_SUCCESS);
  }
  return NULL;
}

int main(void) {
  for (int i = 0; i < 2; i++) {
    assert(mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &ports[i]) == KERN_SUCCESS);
    assert(mach_port_insert_right(mach_task_self(), ports[i], ports[i], MACH_MSG_TYPE_MAKE_SEND) ==
           KERN_SUCCESS);
  }
  pthread_t thread;
  assert(pthread_create(&thread, NULL, bouncer, NULL) == 0);
  uint32_t value = 0;
  for (int i = 0; i < ROUNDS; i++) {
    assert(send_value(ports[1], value + 1) == MACH_MSG_SUCCESS);
    value = receive_value(ports[0]);
  }
  assert(value == 2 * ROUNDS);
  assert(pthread_join(thread, NULL) == 0);
  printf("mach_msg: OK\n");
  return 0;
}
