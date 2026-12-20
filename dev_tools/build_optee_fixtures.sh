#! /bin/bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

# Build the x86-64 Linux, QEMU and stacked runner tests' public OP-TEE fixtures.
# Run on x86-64 Linux with git, GCC, binutils, make and Python 3.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
out="$repo/target/optee-fixtures"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

checkout() {
    git init -q "$work/$1"
    git -C "$work/$1" fetch -q --depth=1 "https://github.com/$2.git" "$3"
    git -C "$work/$1" checkout -q --detach "$3"
}

# The x86_64_ldelf branch provides both ldelf and the x86-64 TA dev kit.
checkout os femiatl/optee_os b390967cf607da0a710749f9928cf90fa753feea
checkout examples linaro-swg/optee_examples 71e8f3f320eef46a9369700bf30b91d67427d535

make -C "$work/os" -j"$(nproc)" ARCH=x86_64 PLATFORM=kbl CROSS_COMPILE= \
    CFG_BUILD_IN_TREE_TA=n ta_dev_kit ldelf
build="$work/os/out/x86_64-plat-kbl"
kit="$build/export-ta_x86_64"

# Build only the unsigned ELF, not a signed .ta container.
build_ta() {
    local example=$1 name=$2 uuid
    shift 2
    uuid=$(awk -F= '/^BINARY=/{print $2}' "$work/examples/$example/ta/Makefile")
    make -C "$work/examples/$example/ta" CROSS_COMPILE= TA_DEV_KIT_DIR="$kit" \
        O="$work/$name" "$@" "$work/$name/$uuid.elf"
    cp "$work/$name/$uuid.elf" "$work/$name.elf"
}

build_ta aes aes-ta
build_ta random random-ta
build_ta hello_world hello-ta
# Keep the three-segment layout seen in older hello TA builds, independent of
# code size. This exercises bottom-up placement and ldelf's fixed mapping of
# the middle read-only segment with nonzero end padding.
awk '/^[[:space:]]*\.rodata :/ { print ". = ALIGN(4096);" } { print }' \
    "$kit/src/ta.ld.S" > "$work/three.ld.S"
build_ta hello_world hello3seg-ta link-scriptta_x86_64="$work/three.ld.S"
for name in hello-ta hello3seg-ta; do
    count=$(readelf -lW "$work/$name.elf" | awk '$1 == "LOAD" {n++} END {print n+0}')
    expected=2
    if [[ $name == hello3seg-ta ]]; then expected=3; fi
    if [[ $count != "$expected" ]]; then
        echo "$name: expected $expected PT_LOAD segments, got $count" >&2
        exit 1
    fi
done

mkdir -p "$out"
cp "$build/ldelf/ldelf.elf" "$work"/*-ta.elf "$out/"
cp "$work/os/LICENSE" "$out/LICENSE-optee_os"
cp "$work/examples/LICENSE" "$out/LICENSE-optee_examples"
