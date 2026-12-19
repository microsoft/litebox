#! /bin/bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

set -euo pipefail

# Requires glibc >= 2.34, where libpthread is integrated into libc.
# Run from the repository root on AArch64 Linux, or cross-compile with
# CC=aarch64-linux-gnu-gcc. Keep the dynamic loader and libc from the same toolchain.
cc=${CC:-gcc}
if [[ $("$cc" -dumpmachine) != aarch64*-linux-gnu ]]; then
    echo 'Set CC to an AArch64 Linux glibc compiler.' >&2
    exit 1
fi

src=litebox_runner_linux_userland/tests
out=${1:-target/tmp/macos-guests}
mkdir -p "$out"
"$cc" -fPIE -pie "$src/hello.c" -o "$out/hello_world_dyn"
"$cc" -fPIE -pie -pthread "$src/thread.c" -o "$out/hello_thread"
for lib in ld-linux-aarch64.so.1 libc.so.6; do
    cp -L -- "$("$cc" -print-file-name="$lib")" "$out/$lib"
done
