#!/bin/bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

set -euo pipefail

out=$1
mkdir -p "$out"
tests=litebox_runner_linux_on_windows_userland/tests

build() {
    bash "$tests/build_windows_linux_guest.sh" "$1" "$out/$2" "$3"
}

# loader.rs reads the PIE guests and their matching glibc libraries side by side.
build "$tests/hello_world.c" hello_world_static static
build "$tests/hello_world.c" hello_world_dyn pie
build "$tests/hello_thread.c" hello_thread pie
for name in pipe_broker fork_parent fork_threads_parent fork_shared_futex_parent \
    shared_memory_segment vfork_exec_parent vfork_exec_child tcp_broker udp_broker \
    tcp_broker_states shared_file_mapping; do
    build "litebox_runner_linux_userland/tests/$name.c" "$name" static
done

build litebox_containerd_shim/tests/guest.c guest static
