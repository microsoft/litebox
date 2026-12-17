#! /bin/bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

# Instrument a private copy, never the production kernel or shared broker.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for path in "$root"/*; do
    case ${path##*/} in
        litebox_bootloader|litebox_shim_vm_kernel|litebox_runner_vm_kernel|litebox_platform_vm_kernel|Cargo.*)
            cp -a "$path" "$work/" ;;
        target) ;;
        *) ln -s "$path" "$work/" ;;
    esac
done
(
    cd "$work"
    git apply "$root/dev_bench/vm_footprint/measure.patch"
    git apply "$root/dev_bench/vm_footprint/timeline.patch"
    cd litebox_runner_vm_kernel
    cargo build --locked --release --target-dir "$work/target"
)
mkdir -p "$root/target/vm-footprint"
cp "$work/target/x86_64-unknown-none/release/litebox_runner_vm_kernel" "$root/target/vm-footprint/probe"
