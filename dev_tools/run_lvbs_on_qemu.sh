#! /bin/bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

# Run litebox_runner_lvbs's QEMU test build (feature `qemu-test`) under
# QEMU/KVM, with KVM's Hyper-V enlightenments (hypercalls, VP index, VP assist
# page, TSC frequency, TLB flushes) but no VSM. A stand-in for VTL0's loader
# (lvbs_fake_vtl0/fake_vtl0.S) boots it as VTL0 does; then, in VTL1, a
# stand-in for VTL0 makes VTL calls (the platform root key, the identity
# signing key, the log's ring buffer, text patches, the end of VTL0's boot,
# and OP-TEE), and checks their results (see the runner's src/qemu_test.rs).
#
# OP-TEE runs a test: a scenario litebox_runner_vm_kernel/tests/<test>-cmds.json,
# whose open_session commands name the TAs it needs, or a TA with a
# *-cmds.json of its own, as for run_optee_on_vm_userland.sh. TAs are
# unmodified (the kernel reflects their syscalls), loaded from VTL0 as dynamic
# TAs, unsigned.
#
# Usage: dev_tools/run_lvbs_on_qemu.sh [-t <test>]... [-r] [-v]
#   -t   test to run, e.g. ta-death or hello-ta; append @default to a TA to
#        omit its cmds.json (repeatable; default: every scenario, plus
#        hello-ta@default for the default-commands path)
#   -r   build and run the release runner
#   -v   print the full log for passing runs too
#
# Environment:
#   QEMU          QEMU binary/command (default: qemu-system-x86_64)
#   TIMEOUT       per-run timeout in seconds (default: 120)
#   FULL_XCR0     1: VTL0's XCR0 has every component the CPU supports
#   QEMU_FLAGS    extra QEMU arguments, e.g. "-d cpu_reset -D /tmp/qemu.log"
#   LOG_LINES     log lines to print for a failing run (default: 40)

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(dirname "$SCRIPT_DIR")
RUNNER_DIR="$REPO_DIR/litebox_runner_lvbs"
TESTS_DIR="$REPO_DIR/litebox_runner_optee_on_linux_userland/tests"
VM_TESTS_DIR="$REPO_DIR/litebox_runner_vm_kernel/tests"
# shellcheck source=dev_tools/vm_test_lib.sh
source "$SCRIPT_DIR/vm_test_lib.sh"
QEMU=${QEMU:-qemu-system-x86_64}
TIMEOUT=${TIMEOUT:-120}

tas=()
profile=debug
cargo_flags=()
verbose=0
while getopts "t:rvh" opt; do
    case $opt in
        t) tas+=("$OPTARG") ;;
        r) profile=release; cargo_flags+=(--release) ;;
        v) verbose=1 ;;
        *) awk 'NR >= 6 { if (!/^#/) exit; print }' "$0"; exit 2 ;;
    esac
done
[[ ${#tas[@]} -gt 0 ]] || mapfile -t tas < <(default_tas "$VM_TESTS_DIR")

RUNNER="$(target_dir "$RUNNER_DIR")/x86_64_vtl1/$profile/litebox_runner_lvbs"
echo "[*] building litebox_runner_lvbs ($profile, qemu-test)"
# Its own toolchain and flags (its rust-toolchain.toml and .cargo/config.toml).
(cd "$RUNNER_DIR" && env -u RUSTFLAGS LITEBOX_LDELF="$TESTS_DIR/ldelf.elf" \
    cargo build "${cargo_flags[@]}" --features qemu-test)
[[ -x $RUNNER ]] || { echo "error: the build did not produce $RUNNER" >&2; exit 2; }

defsyms=()
[[ ${FULL_XCR0:-0} != 1 ]] || defsyms+=(--defsym FULL_XCR0=1)
as --32 "${defsyms[@]}" "$SCRIPT_DIR/lvbs_fake_vtl0/fake_vtl0.S" -o "$WORK/fake_vtl0.o"
ld -m elf_i386 -Ttext 0x100000 -o "$WORK/fake_vtl0.elf" "$WORK/fake_vtl0.o"
echo "[*] runner: $RUNNER"

npassed=0
nfailed=0
for ta in "${tas[@]}"; do
    name=${ta%@default}
    if [[ -f "$VM_TESTS_DIR/$name-cmds.json" ]]; then
        [[ $ta != *@default ]] || { echo "error: $name needs its cmds.json" >&2; exit 2; }
        cmds="$VM_TESTS_DIR/$name-cmds.json"
        mapfile -t test_tas < <(grep -o '"ta": *"[^"]*"' "$cmds" | sed 's/.*"\([^"]*\)"$/\1/' | sort -u)
    else
        test_tas=("$name")
        cmds="$TESTS_DIR/$name-cmds.json"
    fi
    mkdir -p "$WORK/$ta/tas"
    files=()
    for t in "${test_tas[@]}"; do
        cp "$TESTS_DIR/$t.elf" "$WORK/$ta/tas/$t.elf"
        files+=("tas/$t.elf")
    done
    if [[ $ta != *@default && -f "$cmds" ]]; then
        cp "$cmds" "$WORK/$ta/cmds.json"
        files+=(cmds.json)
    fi
    tar --format=ustar -cf "$WORK/$ta.tar" -C "$WORK/$ta" "${files[@]}"
    log="$WORK/$ta.log"
    # shellcheck disable=SC2086 # QEMU_FLAGS: words, as arguments.
    timeout "$TIMEOUT" "$QEMU" -machine q35 -accel kvm \
        -cpu host,+invtsc,hv-relaxed,hv-vpindex,hv-time,hv-frequencies,hv-vapic,hv-tlbflush,hv-tlbflush-ext \
        -m 2G -smp 1 -kernel "$WORK/fake_vtl0.elf" -initrd "$RUNNER,$WORK/$ta.tar" \
        -serial "file:$log" -display none -no-reboot \
        -device isa-debug-exit,iobase=0xf4,iosize=0x04 ${QEMU_FLAGS:-} >"$WORK/$ta.qemu" 2>&1 || true
    if grep -qF '[litebox] ALL TESTS PASSED' "$log" && grep -qF "$EXIT_SUCCESS" "$log"; then
        echo "PASS  $ta"
        npassed=$((npassed + 1))
        [[ $verbose -eq 0 ]] || sed 's/^/      | /' "$log"
    else
        echo "FAIL  $ta"
        nfailed=$((nfailed + 1))
        tail -n "${LOG_LINES:-40}" "$log" "$WORK/$ta.qemu" | sed 's/^/      | /'
    fi
done
echo "[*] $npassed passed, $nfailed failed"
[[ $nfailed -eq 0 ]]
