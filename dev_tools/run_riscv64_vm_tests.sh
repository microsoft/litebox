#! /bin/bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

# Runs Rust tests on RISC-V in a QEMU full-system VM, for tests that QEMU user
# mode can't run, such as those installing seccomp filters. The host (x86-64)
# cross-builds the tests, and the runner, broker, egress proxy and syscall
# rewriter that the runner's tests run; nextest then runs the build in the VM
# (dev_tools/build_riscv64_vm_image.sh), which shares the workspace and the
# target directory at their host paths, as the host user. The runner's tests
# build their guests with the VM's C toolchain, and rewrite them with the
# cross-built rewriter (LITEBOX_SYSCALL_REWRITER), as the VM has no Rust
# toolchain.
#
# Usage: run_riscv64_vm_tests.sh CARGO_ARGS... [-- NEXTEST_RUN_ARGS...]
#   CARGO_ARGS select what to build (e.g. `-p CRATE`), and NEXTEST_RUN_ARGS
#   which tests run and how (e.g. `-E 'test(statx)'`).
#
# Needs the riscv64gc-unknown-linux-gnu Rust target with a C cross toolchain
# (see the build_and_test_riscv64 CI job), qemu-system-riscv64 with its
# default OpenSBI firmware, and what build_riscv64_vm_image.sh needs.
#
# Environment:
#   RISCV64_VM_IMAGE  the image directory, built if it has no root.ext4
#                     (default: TARGET_DIR/riscv64-vm)
#   VM_CPUS, VM_MEM   the VM's CPUs (default: the host's, up to 8) and memory
#                     (default: 4G)
#   TIMEOUT           seconds the VM may run (default: 5400)
#   CARGO_PROFILE     the cargo profile to build (default: dev)

set -euo pipefail

TARGET=riscv64gc-unknown-linux-gnu
# What the runner's tests run.
TOOLS=(-p litebox_broker_userland -p litebox_egress_proxy -p litebox_syscall_rewriter)
# nextest for the host and the VM: the same version, as the VM runs what the
# host lists, and 0.9.131 or later, as earlier versions have no RISC-V build.
# Also pinned in setup-rust's nextest-version input (.github/actions/setup-rust/action.yml).
NEXTEST_VERSION=0.9.152
NEXTEST_X86_64_SHA256=d039b43c3e0958441b6ad0a39c8884d018b3d2e8fb9928f209074b1100b5e17a
NEXTEST_RISCV64_SHA256=285cc9c3887370f6bd32fdff6a5af89eb8f64ca1fa5bf98c25164aa52032fad4

cargo_args=()
while [[ $# -gt 0 && $1 != -- ]]; do
    cargo_args+=("$1")
    shift
done
[[ $# -gt 0 ]] && shift
if [[ ${#cargo_args[@]} -eq 0 ]]; then
    echo "usage: $0 CARGO_ARGS... [-- NEXTEST_RUN_ARGS...]" >&2
    exit 2
fi

workspace=$(cd "$(dirname "$0")/.." && pwd)
cd "$workspace"
target_dir=$(cargo metadata --format-version 1 --no-deps |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')
image=${RISCV64_VM_IMAGE:-$target_dir/riscv64-vm}
profile=${CARGO_PROFILE:-dev}
[[ $profile == dev ]] && profile_dir=debug || profile_dir=$profile
VM_CPUS=${VM_CPUS:-$(( $(nproc) < 8 ? $(nproc) : 8 ))}
VM_MEM=${VM_MEM:-4G}
TIMEOUT=${TIMEOUT:-5400}

[[ -f $image/root.ext4 ]] || "$workspace/dev_tools/build_riscv64_vm_image.sh" "$image"

# Prints the path of nextest for TRIPLE, first downloading it, checked against
# SHA256, if the image directory doesn't have it.
nextest_for() {
    local triple=$1 sha256=$2
    local dir=$image/nextest-$NEXTEST_VERSION-$triple
    if [[ ! -x $dir/cargo-nextest ]]; then
        rm -rf "$dir.tmp"
        mkdir -p "$dir.tmp"
        curl -fsSL --retry 3 -o "$dir.tmp/nextest.tar.gz" \
            "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-$NEXTEST_VERSION/cargo-nextest-$NEXTEST_VERSION-$triple.tar.gz"
        echo "$sha256  $dir.tmp/nextest.tar.gz" | sha256sum --check --quiet >&2
        tar -xzf "$dir.tmp/nextest.tar.gz" -C "$dir.tmp"
        rm "$dir.tmp/nextest.tar.gz"
        mv "$dir.tmp" "$dir"
    fi
    echo "$dir/cargo-nextest"
}
host_nextest=$(nextest_for x86_64-unknown-linux-gnu "$NEXTEST_X86_64_SHA256")
vm_nextest=$(nextest_for "$TARGET" "$NEXTEST_RISCV64_SHA256")

job=$(mktemp -d)
trap 'rm -rf "$job"' EXIT
cp "$vm_nextest" "$job/cargo-nextest"
cargo build --target "$TARGET" --profile "$profile" "${TOOLS[@]}"
"$host_nextest" nextest list --target "$TARGET" --cargo-profile "$profile" "${cargo_args[@]}" \
    --list-type binaries-only --message-format json > "$job/binaries.json"
cargo metadata --format-version 1 --all-features > "$job/cargo-metadata.json"
mkdir -p "$target_dir/$TARGET/tmp"

# The script the VM runs (see build_riscv64_vm_image.sh).
shares=(-virtfs "local,path=$workspace,mount_tag=workspace,security_model=none")
mount_share() {
    printf 'mkdir -p %q\n' "$2"
    printf 'mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576 %s %q\n' "$1" "$2"
}
{
    echo '#! /bin/bash'
    echo 'set -euo pipefail'
    mount_share workspace "$workspace"
    if [[ $target_dir != "$workspace"/* ]]; then
        shares+=(-virtfs "local,path=$target_dir,mount_tag=target,security_model=none")
        mount_share target "$target_dir"
    fi
    # The tests' scratch space (CARGO_TARGET_TMPDIR), where the runner's tests
    # keep the host directories they mount into guests, on a local file system:
    # QEMU's 9p server fails operations through descriptors of removed files,
    # and applies the host file system's access time updates.
    printf 'mount -t tmpfs -o uid=%d,gid=%d,mode=755 tmpfs %q\n' \
        "$(id -u)" "$(id -g)" "$target_dir/$TARGET/tmp"
    echo "install -d -o $(id -u) -g $(id -g) /tmp/home"
    printf 'cd %q\n' "$workspace"
    vm_env=(PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp/home
        "LITEBOX_SYSCALL_REWRITER=$target_dir/$TARGET/$profile_dir/litebox_syscall_rewriter")
    [[ -v CI ]] && vm_env+=("CI=$CI")
    printf 'setpriv --reuid=%d --regid=%d --clear-groups env -i' "$(id -u)" "$(id -g)"
    printf ' %q' "${vm_env[@]}" /run/job/cargo-nextest nextest run \
        --binaries-metadata /run/job/binaries.json --cargo-metadata /run/job/cargo-metadata.json "$@"
    # On the console, a terminal without TERM, nextest would show nothing but
    # its progress.
    echo ' 2>&1 | cat'
} > "$job/run"
chmod +x "$job/run"

timeout --foreground "$TIMEOUT" qemu-system-riscv64 -machine virt -smp "$VM_CPUS" -m "$VM_MEM" \
    -bios default -kernel "$image/vmlinux" -initrd "$image/initrd.img" \
    -append 'root=LABEL=root rw console=ttyS0 quiet init=/usr/local/sbin/litebox-vm-init' \
    -drive "file=$image/root.ext4,if=virtio,format=raw,snapshot=on" \
    -virtfs "local,path=$job,mount_tag=job,security_model=none" "${shares[@]}" \
    -nographic -monitor none -nic none -no-reboot
status=$(cat "$job/status" 2>/dev/null || echo none)
echo "the tests in the VM exited with status $status"
[[ $status == 0 ]]
