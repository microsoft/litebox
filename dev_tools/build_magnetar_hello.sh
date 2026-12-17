#! /bin/bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

# Builds a Magnetar guest image that runs the sample program. It builds the
# runner, litebox_runner_magnetar, as a library; builds
# dev_tools/magnetar_pack/tests/hello.c as a freestanding RV64IM Linux program,
# linked by tests/hello.ld with its code at the start of the guest code window
# and its data in task RAM; rewrites its system calls ahead of time with
# litebox_syscall_rewriter; packs the result as /bin/hello in a root file
# system tar; and links the runner with the tar into the image with
# dev_tools/magnetar_pack, which lays the program's code and trampoline out for
# execution in place.
#
# Usage: build_magnetar_hello.sh [--run [MAGNETAR_RUN_ARGS...]]
#
# The root file system goes to $CARGO_TARGET_DIR/magnetar/rootfs.tar and the
# image to $CARGO_TARGET_DIR/magnetar/image ($CARGO_TARGET_DIR is by default
# target in the repository, and if relative, relative to the current
# directory).
#
# With --run, it then runs the image on Magnetar's executor with
# dev_tools/magnetar_run, printing the console, and passes any further
# arguments to it. The tool runs in the current directory, so relative paths
# in them, such as --proof's, are relative to that directory. It needs access
# to the private microsoft/magnetar repository (see
# dev_tools/magnetar_run/README.md).
#
# Needs clang with the RISC-V target, GNU tar, mv and realpath, and rustup,
# which installs the runner's pinned nightly toolchain; the links use the host
# toolchain's rust-lld.

set -euo pipefail

run=false
if [[ ${1:-} == --run ]]; then
    run=true
    shift
elif [[ $# -gt 0 ]]; then
    echo "usage: $0 [--run [MAGNETAR_RUN_ARGS...]]" >&2
    exit 2
fi

# The checkout is two directories above the script's resolved path (symbolic
# links followed). Strip them by parameter expansion rather than `dirname`,
# whose command substitution would drop trailing newlines of the checkout's
# name.
script=$(realpath -- "${BASH_SOURCE[0]}")
repo=${script%/*/*}
[[ -n $repo ]] || repo=/
runner=$repo/litebox_runner_magnetar
target_dir=${CARGO_TARGET_DIR:-$repo/target}
# The script changes directories, so resolve a relative target directory
# against the one it was run from, where it runs magnetar_run.
caller=$PWD
[[ $target_dir == /* ]] || target_dir=$caller/$target_dir
export CARGO_TARGET_DIR=$target_dir
# The script picks each build's target: the host for its tools and the
# runner's configured Magnetar target, which CARGO_BUILD_TARGET would override.
unset CARGO_BUILD_TARGET
out=$CARGO_TARGET_DIR/magnetar
mkdir -p "$out"
# Each run stages its files in its own directory, so that its archive holds
# only the files of this run, not those of earlier or concurrent runs.
stage=$(mktemp -d "$out/stage.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
mkdir -p "$stage/rootfs/bin"

# The runner's own rust-toolchain.toml and .cargo/config.toml select the
# nightly toolchain and the Magnetar target.
cd "$runner"
cargo build --release
library=$CARGO_TARGET_DIR/riscv64im-magnetar/release/liblitebox_runner_magnetar.a

cd "$repo"
host=$(rustc -vV | sed -n 's/^host: //p')
lld=$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld
sample=$repo/dev_tools/magnetar_pack/tests

"${CC:-clang}" --target=riscv64-unknown-elf -march=rv64im -mabi=lp64 -O2 \
    -ffreestanding -fno-pic -mno-relax -c "$sample/hello.c" \
    -o "$stage/hello.o"
"$lld" -flavor gnu -static -nostdlib -T "$sample/hello.ld" \
    "$stage/hello.o" -o "$stage/hello"
cargo run --quiet --release -p litebox_syscall_rewriter -- "$stage/hello" \
    -o "$stage/rootfs/bin/hello"
# Fix the archive's metadata so that the image depends only on the sources,
# not on the umask, inherited set-group-ID bits, the user or the build time.
tar --format=ustar --owner=1000 --group=1000 --numeric-owner --mtime=@0 \
    --mode=u=rwX,go=rX,ug-s --sort=name -C "$stage/rootfs" -cf "$stage/rootfs.tar" bin

image=$out/image
cargo run --quiet --release -p magnetar_pack -- --runner "$library" \
    --rootfs "$stage/rootfs.tar" --program /bin/hello --lld "$lld" -o "$image"
# Replace the archive in one step, so that readers never see part of it, and
# replace whatever is at its path, even a symbolic link to a directory.
mv -fT -- "$stage/rootfs.tar" "$out/rootfs.tar"
echo "image: $image"

if $run; then
    # Cargo takes its configuration and toolchain from the directory it runs
    # in, so the tool is built in the repository and run from the caller's
    # directory. The explicit target fixes where the binary goes, whatever
    # target the configuration sets.
    cd "$repo"
    cargo build --quiet --release --target "$host" \
        --manifest-path dev_tools/magnetar_run/Cargo.toml
    cd "$caller"
    # The arguments name the symbols of the console buffer and its length.
    "$CARGO_TARGET_DIR/$host/release/magnetar_run" \
        "$image" --console LITEBOX_CONSOLE_BYTES LITEBOX_CONSOLE_LEN "$@"
fi
