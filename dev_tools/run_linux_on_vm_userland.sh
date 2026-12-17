#! /bin/bash

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

# Run Linux programs under QEMU or Cloud Hypervisor (VMM) with stacked
# runners: litebox_runner_vm_kernel as the guest kernel and
# litebox_runner_linux_on_vm_userland as a ring-3 process per guest process.
# Every litebox_runner_vm_kernel/tests/linux/<name>.c is compiled three
# times, as /<name> (static), /<name>-pie (static PIE), and /<name>-dyn
# (dynamically linked), or, if in DYNAMIC_ONLY, only as /<name>-dyn, and
# every <name>.rs there, a no_std program, once, as /<name> (static), into
# rootfs.tar, the read-only lower layer of the broker's root. As in
# litebox_runner_linux_userland's tests, the root also has the dynamic
# programs' shared libraries and interpreter, as ldd lists them, and
# libgcc_s.so.1, at their host paths; as the root has no symbolic links, they
# are copies of what the links name. libc, the interpreter, the guest service
# and /container_init are syscall-rewritten ahead of time (unless -u), so that
# their syscalls call into the shim; the kernel reflects every other syscall to
# it. Strictly, as the image test runs the root on the host runner too, where
# nothing reflects: a file that cannot be is an error. The root, or for the
# tests through the guest service a pod archive of it (the static guest service
# at /.litebox/guest-service, and the root as the container's, at
# /run/containers/test/rootfs), is packed with the userland runner
# (linux-runner.elf) into a tar passed as the initrd.
#
# A test is litebox_runner_vm_kernel/tests/linux/<test>.json, a programs.json
# of the host test client (dev_tools/guest_service_test_client), which runs
# its programs through the guest service, booted as litebox.init and guest
# root, over hybrid vsock ($VHOST_DEVICE_VSOCK), in a container whose init is
# /container_init. Programs that must run unprivileged are hosted_init's,
# whose boots run as uid 1000.
# <test>.policy.txt, if any, is the payload's `policy`, an init test's too.
# The image test's container is instead from an image of the root, beside a
# sibling, after 8 more in turn (--siblings), each from the same image, at
# /run/images/<ID>.tar on a share: by virtio-fs, as the virtiofs test's (see
# start_share), then, without a VM, by LocalFs, through the userland broker
# and runner over the same pod archive, as the containerd shim's userland
# sandbox runs them (image.local_fs).
# <test>.input.txt, if any, is the input of its `console_stdin` runs, sent
# once a run prints a line `ready`. An entry with `min_reflected_syscalls` or
# `replay` runs in a boot of its own, checked from the kernel's log. The
# programs themselves are not rewritten: the kernel reflects their syscalls,
# except those through libc (reflect.c), and nothing else in the boot reflects
# any.
#
# <test>.host.py, if any, runs alongside as `python3 <test>.host.py PATH
# OUTPUT` (the vsock device's Unix socket, and the runs' output), and must
# exit 0. Guest programs must not listen on vsock port 1024, the guest
# service's.
#
# An init test (INIT_TESTS) boots its program as litebox.init instead, and
# passes if it exits 0. Only init tests get debug kernels' leak check, as the
# guest service never exits.
#   pid1: process 1 adopts and reaps orphans.
#   init_exit: init's exit kills the other processes.
#   lifecycle: processes end in each way the other tests end theirs.
#   writable_root: the root is writable.
#   egress: sockets reach only the policy's destinations.
#   *_driver_denied, denied.virtiofs: a substituted Linux runner must be
#     stopped at its forbidden broker handshake.
#   *_driver_exit, exit.virtiofs: the test driver exits after receiving its
#     first request, before replying. For both failures, a required mount or
#     console flush must fail, but network/vsock loss must not kill init.
#   console_flood: the console keeps 4 writers' records (check_records).
#   reflected: the kernel reflects at least 5 of a static program's syscalls,
#     /hello's, counted from the kernel's log, as no other process runs.
# Hooked init tests, named GROUP.CASE, also give a debug kernel the keys of
# INIT_KARGS (see litebox_runner_vm_kernel/src/test_hooks.rs).
#   bthread_stress: broker threads' slices of 50 us, with no grace.
#     bthread_stress.net_driver also forces kernel
#     entry replay while the ring-3 driver handles an external TCP echo.
#
# The hosted tests, only with -t, run litebox_runner_linux_userland/tests/*.c,
# built static as /hosted/<name> (in litebox_runner_vm_kernel/tests below):
#   hosted: each program of hosted_gating.txt must exit 0.
#   hosted_dedicated: the runs in hosted_dedicated.json, with the socket policy
#     hosted_dedicated.policy.txt. Runs with `"host_servers": true` (their
#     consecutive ports as arguments) get servers at the gateway from
#     broker_test_servers, which must pass too: under Cloud Hypervisor only.
#   hosted_init: a boot each of hosted_init.json's programs, as litebox.init:
#     an ordinary process 1 (debug kernels only) unless `as_init`, with
#     `kernel_args`, if any; its console must contain
#     `expect_console_contains`, or be `expect_console`.
#   hosted_unlisted: a boot each, with a timeout of UNLISTED_TIMEOUT, of the
#     programs in none of these files or hosted_skipped.json (known bad), but
#     build.rs's dedicated and helpers: new ones, for CI not to gate on.
# Names of programs that no longer exist are warned of, and skipped.
# Their root adds dash as /bin/sh, /tmp, and /held/lower (uid 1000).
#
# Runner processes' standard output and error go to a virtio console, backed
# by a file.
#
# Their sockets reach a virtio network device on QEMU's user network,
# isolated from the host (restrict=on) but for an echo server (cat) at
# 10.0.2.100:7. The guest is 10.0.2.15, and its gateway (the host) 10.0.2.1.
#
# The boots of the virtiofs test and of the init tests named GROUP.virtiofs
# each mount a fresh host directory (see start_share) read-only, as their
# payload's binds say (see pack_payload), over virtio-fs, served by an
# unprivileged virtiofsd ($VIRTIOFSD) of the boot's own, which shares the
# guest's RAM.
#
# Under Cloud Hypervisor, the VMs run in a network namespace of the run's own,
# made with (passwordless) sudo, where a TAP device has the guest's gateway
# (10.0.2.1) and the echo server (10.0.2.100:7), and ICMP errors are not
# rate-limited, as on loopback. Runs limited to the cases listed in
# needs_network omit the NIC and don't need TAP or sudo.
#
# With VM_CPUS above 4, the preempt test is skipped: it checks preemption
# with 8 CPU-bound programs. With fewer than 2, the smp test is skipped: it
# checks threads of a program running at once. With VM_MEM below 4G, the
# highmem test is skipped: it needs RAM above 4 GiB. A test given with -t that
# would be skipped is an error instead. Release builds skip the hooked init
# tests.
#
# Usage: dev_tools/run_linux_on_vm_userland.sh [-t <test>]... [-r] [-u] [-v]
#   -t   test to run, e.g. hello (repeatable; default: every test but the
#        hosted ones)
#   -r   build and run the release kernel, runner and guest service
#   -u   copy libc, the interpreter, the guest service and /container_init
#        unmodified
#   -v   print the full guest log and console output for passing runs too
#
# Environment:
#   CC            C compiler with a static and a shared glibc (default: cc)
#   RUSTC         Rust compiler with the x86_64-unknown-none target (default:
#                 rustc)
#   VMM           qemu or cloud-hypervisor (default: qemu)
#   VM_CPUS       guest CPUs (default: 1)
#   VM_MEM        guest RAM, in MiB or suffixed M or G (default: 2G)
#   QEMU          QEMU binary/command (default: qemu-system-x86_64)
#   QEMU_ACCEL    kvm or tcg (default: kvm if /dev/kvm is usable, else tcg)
#   QEMU_CPU      QEMU CPU model (default: host,+invtsc for kvm, max for tcg)
#   CLOUD_HYPERVISOR  Cloud Hypervisor binary/command (default:
#                 cloud-hypervisor)
#   TIMEOUT       per-run timeout in seconds (default: 120, or 600 with tcg)
#   UNLISTED_TIMEOUT  hosted_unlisted's per-boot timeout (default: 30)
#   LITEBOX_LOG   guest log level, e.g. debug (default: info)
#   VHOST_DEVICE_VSOCK  the vhost-user vsock daemon (default:
#                 vhost-device-vsock)
#   VIRTIOFSD     the vhost-user virtio-fs daemon, for the virtiofs and image
#                 tests
#                 (default: virtiofsd on the PATH, else
#                 /usr/libexec/virtiofsd)
#   CARGO_BUILD   command that builds the runners, the guest service and the
#                 test client, run in their directories
#                 (default: "cargo build"; CI uses
#                 ".github/tools/github_actions_run_cargo build")

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_DIR=$(dirname "$SCRIPT_DIR")
KERNEL_DIR="$REPO_DIR/litebox_runner_vm_kernel"
USERLAND_DIR="$REPO_DIR/litebox_runner_linux_on_vm_userland"
TESTS_DIR="$KERNEL_DIR/tests/linux"
HOSTED_TESTS_DIR="$REPO_DIR/litebox_runner_linux_userland/tests"
HOSTED_DEDICATED="$KERNEL_DIR/tests/hosted_dedicated.json"
HOSTED_DEDICATED_POLICY="$KERNEL_DIR/tests/hosted_dedicated.policy.txt"
HOSTED_INIT="$KERNEL_DIR/tests/hosted_init.json"
HOSTED_SKIPPED="$KERNEL_DIR/tests/hosted_skipped.json"
HOSTED_GATING="$KERNEL_DIR/tests/hosted_gating.txt"
# shellcheck source=dev_tools/vm_test_lib.sh
source "$SCRIPT_DIR/vm_test_lib.sh"

tests=()
profile=debug
cargo_flags=()
rewrite=1
verbose=0
while getopts "t:ruvh" opt; do
    case $opt in
        t)
            # Plain names only, or a hooked init test's GROUP.CASE: boots' files
            # are named after their tests.
            [[ $OPTARG =~ ^[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)?$ ]] || {
                echo "error: test name $OPTARG is not a plain name ([A-Za-z0-9_]+, or GROUP.CASE)" >&2
                exit 2
            }
            tests+=("$OPTARG")
            ;;
        r) profile=release; cargo_flags+=(--release) ;;
        u) rewrite=0 ;;
        v) verbose=1 ;;
        *) awk 'NR >= 6 { if (!/^#/) exit; print }' "$0"; exit 2 ;;
    esac
done

# The log level of the boots that check the processes' counts (see the header).
counted_log=debug
[[ ${LITEBOX_LOG:-} != trace ]] || counted_log=trace

# $VIRTIOFSD as a path, or nothing if there is none.
virtiofsd_wanted=${VIRTIOFSD:-virtiofsd or /usr/libexec/virtiofsd}
if [[ -n ${VIRTIOFSD:-} ]]; then
    VIRTIOFSD=$(command -v "$VIRTIOFSD" || true)
else
    VIRTIOFSD=$(command -v virtiofsd || command -v /usr/libexec/virtiofsd || true)
fi
# PID of the virtiofsd `start_share` started, if any.
virtiofsd=

# Init tests (see the header): their init's path in the root.
declare -A INIT_TESTS=([pid1]=/pid1 [init_exit]=/init_exit [writable_root]=/writable_root [egress]=/egress
    [console_flood]=/console_flood [lifecycle]=/lifecycle [reflected]=/hello
    [bthread_stress.fork_chain]=/fork [bthread_stress.fork_many]=/fork
    [bthread_stress.net_loopback]=/net [bthread_stress.virtiofs]=/share)

INIT_TESTS[bthread_stress.net_driver]=/net

# Only these boots override a single driver ELF in the outer archive.
declare -A denied_driver=([console_driver_denied]=console [net_driver_denied]=net
    [vsock_driver_denied]=vsock [denied.virtiofs]=fs)
declare -A exiting_driver=([console_driver_exit]=console [net_driver_exit]=net
    [vsock_driver_exit]=vsock [exit.virtiofs]=fs)
INIT_TESTS[console_driver_denied]=/hello
INIT_TESTS[console_driver_exit]=/hello
INIT_TESTS[net_driver_denied]=/net_driver_denied
INIT_TESTS[net_driver_exit]=/net_driver_exit
INIT_TESTS[vsock_driver_denied]=/vsock_driver_denied
INIT_TESTS[vsock_driver_exit]=/vsock_driver_denied
INIT_TESTS[denied.virtiofs]=/hello
INIT_TESTS[exit.virtiofs]=/hello

# Only with -t (see the header).
HOSTED=(hosted hosted_dedicated hosted_init hosted_unlisted)

# Whether test $1 is a hosted test.
is_hosted() {
    [[ " ${HOSTED[*]} " == *" $1 "* ]]
}

# Whether test $1 is among those to run.
is_selected() {
    [[ " ${tests[*]} " == *" $1 "* ]]
}

# Test $1's programs.json.
test_json() {
    case $1 in
        hosted) echo "$WORK/hosted.json" ;;
        hosted_dedicated) echo "$WORK/hosted_dedicated.json" ;;
        hosted_init) echo "$HOSTED_INIT" ;;
        hosted_unlisted) echo "$WORK/hosted_unlisted" ;;
        *) echo "$TESTS_DIR/$1.json" ;;
    esac
}

# Hooked init tests' kernel keys (see the header).
stress="litebox.hooks=broker_slice_us:50"
declare -A INIT_KARGS=(
    [bthread_stress.fork_chain]="litebox.init.args=chain,48 $stress"
    [bthread_stress.fork_many]="litebox.init.args=many,100 $stress"
    [bthread_stress.net_loopback]="litebox.init.args=loopback $stress"
    [bthread_stress.net_driver]="litebox.init.args=external,10.0.2.100,7 litebox.replay=1 $stress"
    [bthread_stress.virtiofs]="$stress"
)

# Why test $1 is skipped with these CPUs, this RAM or this build profile (see
# the header), if it is.
skip_reason() {
    if [[ -n ${INIT_KARGS[$1]:-} && $profile != debug ]]; then
        echo "its kernel keys are debug builds' only"
        return
    fi
    case $1 in
        preempt) [[ $VM_CPUS -le 4 ]] || echo "more CPUs than its preemption checks allow" ;;
        smp) [[ $VM_CPUS -ge 2 ]] || echo "needs threads running at once" ;;
        highmem) [[ $VM_MIB -ge 4096 ]] || echo "needs VM_MEM of at least 4G" ;;
        virtiofs | *.virtiofs | image) [[ -n $VIRTIOFSD ]] || echo "needs virtiofsd, not found ($virtiofsd_wanted)" ;;
    esac
}

if [[ ${#tests[@]} -eq 0 ]]; then
    for f in "$TESTS_DIR"/*.json; do
        tests+=("$(basename "$f" .json)")
    done
    mapfile -t -O "${#tests[@]}" tests < <(printf '%s\n' "${!INIT_TESTS[@]}" | sort)
    mapfile -t tests < <(for t in "${tests[@]}"; do is_hosted "$t" || echo "$t"; done)
else
    for t in "${tests[@]}"; do
        why=$(skip_reason "$t")
        [[ -z $why ]] || {
            echo "error: test $t is skipped: $why (see the header)" >&2
            exit 2
        }
    done
fi
hosted=0
for t in "${tests[@]}"; do
    ! is_hosted "$t" || hosted=1
done
if [[ $hosted -ne 0 ]]; then
    # Writes the hosted tests' programs.json files and hosted_init's boots (`NAME AS_INIT INIT
    # STATUS|...`), and prints the programs to build.
    mkdir -p "$WORK/rootfs/hosted/init" "$WORK/hosted_init"
    hosted_programs=$(python3 - "$HOSTED_TESTS_DIR" "$HOSTED_GATING" "$HOSTED_SKIPPED" \
        "$HOSTED_DEDICATED" "$HOSTED_INIT" "$WORK" "$VMM" <<'EOF'
import json, pathlib, re, sys

tests, gating_path, skipped_path, dedicated_path, init_path, work = map(pathlib.Path, sys.argv[1:7])
vmm = sys.argv[7]


def warn(message):
    print(f"warning: {message}", file=sys.stderr)


# Program kinds, from build.rs's lists.
build_rs = tests.parent / "build.rs"
lists = {
    name: re.findall(r'"([^"]+\.c)"', body)
    for name, body in re.findall(
        r"const (\w+): &\[&str\] = &\[(.*?)\];", build_rs.read_text(), re.S
    )
}
for name in ("DEDICATED_C_TESTS", "HELPER_C_PROGRAMS", "WITH_EXEC_CHILD_C_TESTS"):
    if not lists.get(name):
        sys.exit(f"error: no list {name} of C programs in {build_rs}")
exists = {source.name for source in tests.glob("*.c")}


def runnable(text, where):
    """Whether every hosted program that `text` runs exists; warns of those that don't."""
    missing = sorted({f"{name}.c" for name in re.findall(r"/hosted/(\w+)", text)} - exists)
    for name in missing:
        warn(f"{where} runs {name}, which no longer exists: skipped")
    return not missing


# hosted_dedicated and hosted_init, without the entries whose programs are gone.
dedicated = [run for run in json.loads(dedicated_path.read_text())
             if runnable(json.dumps(run), dedicated_path.name)]
init = [entry for entry in json.loads(init_path.read_text())
        if runnable(json.dumps(entry), init_path.name)]
elsewhere = set(re.findall(r"/hosted/(\w+)", json.dumps(dedicated) + json.dumps(init)))
# broker_test_servers' arguments: each kept `host_servers` run's program and first port.
served = [run for run in dedicated if run.get("host_servers")]
for run in served:
    if run.get("min_reflected_syscalls") or run.get("replay"):
        sys.exit(f"error: {dedicated_path}: a run with host servers cannot be counted (it would "
                 f"boot apart from them): {run['argv']}")
if served and vmm != "cloud-hypervisor":
    warn(f"{dedicated_path.name}: {len(served)} runs need host servers, which only Cloud "
         "Hypervisor's network has: skipped")
    dedicated = [run for run in dedicated if not run.get("host_servers")]
    served = []
servers = []
for run in served:
    program, *ports = run["argv"]
    if not (ports and all(port.isdigit() for port in ports)
            and [int(port) for port in ports] == list(range(int(ports[0]), int(ports[0]) + len(ports)))):
        sys.exit(f"error: {dedicated_path}: host servers' ports must be consecutive: {run['argv']}")
    servers += [pathlib.PurePosixPath(program).name, ports[0]]
(work / "hosted_dedicated.servers").write_text("".join(f"{arg}\n" for arg in servers))
for run in dedicated:
    run.pop("host_servers", None)
(work / "hosted_dedicated.json").write_text(json.dumps(dedicated, indent=1))
built = set(re.findall(r"/hosted/(\w+)", json.dumps(dedicated) + json.dumps(init)))

# The sweep's programs: gating, unlisted, or skipped as known bad.
sweep = exists - set(lists["DEDICATED_C_TESTS"] + lists["HELPER_C_PROGRAMS"])
sweep -= {f"{name}.c" for name in elsewhere}
gating = {line.strip() for line in gating_path.read_text().splitlines()
          if line.strip() and not line.startswith("#")}
skipped = set(json.loads(skipped_path.read_text()))
if gating & skipped:
    sys.exit(f"error: both gating and skipped: {', '.join(sorted(gating & skipped))}")
for path, names in ((gating_path, gating), (skipped_path, skipped)):
    for name in sorted(names - sweep):
        warn(f"{path.name} names {name}, which the sweep does not run (renamed or removed?)")


def run(name):
    argv = [f"/hosted/{name[:-2]}"]
    if name in lists["WITH_EXEC_CHILD_C_TESTS"]:
        argv.append("/hosted/vfork_exec_child")
    return {"argv": argv, "envp": ["HOME=/", "LITEBOX_PIPE_BROKER=1"]}


(work / "hosted.json").write_text(json.dumps([run(name) for name in sorted(sweep & gating)]))
unlisted = sorted(sweep - gating - skipped)
(work / "hosted_unlisted").mkdir()
for name in unlisted:
    (work / "hosted_unlisted" / f"{name[:-2]}.json").write_text(json.dumps([run(name)]))

boots = []
for entry in init:
    name, argv, statuses = entry["name"], entry["argv"], entry["expect_status"]
    statuses = [statuses] if isinstance(statuses, str) else statuses
    good = all(re.fullmatch(r"(exited|signaled) \d+", status) for status in statuses)
    good &= all("\0" not in arg for arg in argv)
    good &= re.fullmatch(r"[\w.=, ]*", entry.get("kernel_args", "")) is not None
    if not (re.fullmatch(r"\w+", name) and argv and statuses and good):
        sys.exit(f"error: {init_path}: a bad entry {entry}")
    path = argv[0]
    if len(argv) > 1:
        path = f"/hosted/init/{name}"
        args = "".join(f"{arg}\0" for arg in argv)
        (work / "rootfs" / path[1:]).with_suffix(".args").write_text(args)
    boots.append(f"{name} {int(entry.get('as_init', False))} {path} {'|'.join(statuses)}\n")
    (work / "hosted_init" / f"{name}.kernel_args").write_text(entry.get("kernel_args", ""))
    contains = "".join(f"{text}\n" for text in entry.get("expect_console_contains", []))
    (work / "hosted_init" / f"{name}.contains").write_text(contains)
    if "expect_console" in entry:
        (work / "hosted_init" / f"{name}.console").write_text(entry["expect_console"])
(work / "hosted_init.boots").write_text("".join(boots))

print("\n".join(sorted({"vfork_exec_child"} | built | {name[:-2] for name in sweep & gating})))
EOF
    )
    if is_selected hosted_unlisted && ! compgen -G "$WORK/hosted_unlisted/*.json" >/dev/null
    then
        echo "SKIP  hosted_unlisted  (no unlisted hosted programs)"
        mapfile -t tests < <(for t in "${tests[@]}"; do
            [[ $t == hosted_unlisted ]] || echo "$t"
        done)
        [[ ${#tests[@]} -ne 0 ]] || exit 0
    fi
fi
needs_vsock=0
driver_targets=(--bins)
for t in "${tests[@]}"; do
    if [[ (-z ${INIT_TESTS[$t]:-} && $t != hosted_init) || $t == vsock_driver_* ]]; then
        needs_vsock=1
    fi
    [[ -z ${exiting_driver[$t]:-} ]] || driver_targets=(--bins --example exit_on_request)
done
if [[ $VMM == qemu && $needs_vsock -ne 0 ]] && ! command -v "$VHOST_DEVICE_VSOCK" >/dev/null; then
    echo "error: no $VHOST_DEVICE_VSOCK for the selected vsock tests" >&2
    exit 2
fi
# Whether the hybrid vsock may pass the guest's half-close on (Cloud
# Hypervisor's does from v53), for the host clients.
half_close=0
if [[ $VMM == cloud-hypervisor ]]; then
    half_close=1
fi
# Console and filesystem tests do not need Ethernet.
needs_network() {
    local name
    for name in "${tests[@]}"; do
        case $name in
            init_exit | hello | net | vsock | vsock_listen | vsock_hybrid | vsock_driver_* | virtiofs | *.virtiofs | image | console | console_busy | console_flood | console_driver_*) ;;
            *) return 0 ;;
        esac
    done
    return 1
}
if [[ $VMM == cloud-hypervisor ]] && needs_network; then
    ns=litebox$$
    sudo -n ip netns add "$ns" ||
        { echo "error: Cloud Hypervisor's network needs passwordless sudo (see the header)" >&2; exit 2; }
    trap 'cleanup; sudo -n ip netns delete "$ns"' EXIT
    sudo -n ip -n "$ns" link set lo up
    sudo -n ip -n "$ns" tuntap add dev tap0 mode tap user "$(id -u)"
    sudo -n ip -n "$ns" addr add 10.0.2.1/24 dev tap0
    sudo -n ip -n "$ns" addr add 10.0.2.100/32 dev tap0
    sudo -n ip -n "$ns" link set tap0 up
    sudo -n ip netns exec "$ns" sysctl -qw net.ipv4.ip_unprivileged_port_start=0
    sudo -n ip netns exec "$ns" sysctl -qw net.ipv4.icmp_ratelimit=0
    # shellcheck disable=SC2034 # run_vm runs Cloud Hypervisor through it
    netns=(sudo -n ip netns exec "$ns" setpriv --reuid="$(id -u)" --regid="$(id -g)" --init-groups --
        env "PATH=$PATH")
    "${netns[@]}" python3 -c '
import socket, threading
server = socket.create_server(("10.0.2.100", 7))
def echo(connection):
    with connection:
        while data := connection.recv(65536):
            connection.sendall(data)
while True:
    threading.Thread(target=echo, args=(server.accept()[0],), daemon=True).start()
' </dev/null &
    daemons+=("$!")
fi

# The VM's userland runner has its own target directory.
KERNEL="$(target_dir "$KERNEL_DIR")/x86_64-unknown-none/$profile/litebox_runner_vm_kernel"
USERLAND="$(target_dir "$USERLAND_DIR")/x86_64-unknown-none/$profile/litebox_runner_linux_on_vm_userland"

echo "[*] building VM kernel, Linux runner and virtio drivers ($profile)"
# shellcheck disable=SC2086 # CARGO_BUILD is a command line
(cd "$KERNEL_DIR" && $CARGO_BUILD "${cargo_flags[@]}")
# RUSTFLAGS would replace the codegen flags in its .cargo/config.toml.
# shellcheck disable=SC2086
(cd "$USERLAND_DIR" && env -u RUSTFLAGS $CARGO_BUILD "${cargo_flags[@]}")
driver_dir="$REPO_DIR/litebox_runner_virtio_on_vm_userland"
# shellcheck disable=SC2086 # CARGO_BUILD is a command line
(cd "$driver_dir" && env -u RUSTFLAGS $CARGO_BUILD "${cargo_flags[@]}" "${driver_targets[@]}")
driver_out="$(target_dir "$driver_dir")/x86_64-unknown-none/$profile"
build_guest_service_and_client "$profile" "${cargo_flags[@]}"
# The image test's LocalFs run's (see the header).
BROKER="$(target_dir "$REPO_DIR")/$profile/litebox-broker-userland"
HOST_RUNNER="$(target_dir "$REPO_DIR")/$profile/litebox_runner_linux_userland"
REWRITER="$(target_dir "$REPO_DIR")/$profile/litebox_syscall_rewriter"
HOST_SERVERS="$(target_dir "$REPO_DIR")/$profile/broker_test_servers"
# shellcheck disable=SC2086 # CARGO_BUILD is a command line
(cd "$REPO_DIR" && $CARGO_BUILD "${cargo_flags[@]}" -p litebox_broker_userland \
    -p litebox_runner_linux_userland -p litebox_syscall_rewriter -p dev_test_support)
for f in "$KERNEL" "$USERLAND" "$GUEST_SERVICE" "$CLIENT" "$BROKER" "$HOST_RUNNER" "$REWRITER" \
    "$HOST_SERVERS"; do
    [[ -x $f ]] || { echo "error: the build did not produce $f" >&2; exit 2; }
done
echo "[*] kernel: $KERNEL"
echo "[*] userland runner: $USERLAND"
describe_vm

# The client tests' container's root in their pod archive, for the client's
# container ID.
CONTAINER_ROOT=run/containers/test/rootfs
# Their boots' kernel keys: the guest service, as guest root, gives the
# container its root.
CLIENT_KERNEL_ARGS="litebox.pod_archive=1 litebox.guest_uid=0 litebox.guest_gid=0"

# Tests that need a dynamic linker (e.g., dlopen), not built static.
DYNAMIC_ONLY=(dynamic)

mkdir -p "$WORK/rootfs"
# Builds $1 static, as a static PIE, and dynamic (see the header).
build_program() {
    local src=$1 name
    name=$(basename "$src" .c)
    if [[ ! " ${DYNAMIC_ONLY[*]} " =~ " $name " ]]; then
        ${CC:-cc} -static -O2 -o "$WORK/rootfs/$name" "$src"
        ${CC:-cc} -static-pie -fPIE -O2 -o "$WORK/rootfs/$name-pie" "$src"
    fi
    ${CC:-cc} -O2 -o "$WORK/rootfs/$name-dyn" "$src"
}
# In parallel.
builds=()
for src in "$TESTS_DIR"/*.c; do
    build_program "$src" &
    builds+=("$!")
done
for build in "${builds[@]}"; do
    wait "$build" || { echo "error: a program of $TESTS_DIR did not build" >&2; exit 2; }
done
for src in "$TESTS_DIR"/*.rs; do
    [[ -f $src ]] || continue
    # Static, as nothing applies a static PIE's relocations without libc.
    ${RUSTC:-rustc} --edition=2024 --target x86_64-unknown-none -C opt-level=2 \
        -C relocation-model=static -o "$WORK/rootfs/$(basename "$src" .rs)" "$src"
done
extra_programs=()
if [[ $hosted -ne 0 ]]; then
    mkdir -p "$WORK/rootfs/hosted"
    # As the hosted tests build them. Only those that gate must build: hosted_unlisted reports each
    # of its programs that does not.
    # shellcheck disable=SC2016 # expanded by the inner shell
    xargs -P "$(nproc)" -I{} sh -c '${CC:-cc} -static -w -o "$1/{}" "$2/{}.c"' _ \
        "$WORK/rootfs/hosted" "$HOSTED_TESTS_DIR" <<<"$hosted_programs"
    unbuilt=()
    if is_selected hosted_unlisted; then
        for json in "$WORK/hosted_unlisted"/*.json; do
            name=$(basename "$json" .json)
            ${CC:-cc} -static -w -o "$WORK/rootfs/hosted/$name" "$HOSTED_TESTS_DIR/$name.c" ||
                { unbuilt+=("$name"); rm "$json"; }
        done
    fi
    # hosted_init's launcher, a copy per command line.
    ${CC:-cc} -static -O2 -o "$WORK/hosted_init/launcher" "$KERNEL_DIR/tests/hosted_init.c"
    for args in "$WORK/rootfs/hosted/init"/*.args; do
        [[ ! -f $args ]] || cp "$WORK/hosted_init/launcher" "${args%.args}"
    done
    # For programs that start shells.
    mkdir -p "$WORK/rootfs/bin" "$WORK/rootfs/tmp"
    cp /usr/bin/dash "$WORK/rootfs/bin/sh"
    : >"$WORK/rootfs/tmp/.keep"
    extra_programs+=(/usr/bin/dash)
fi
# ldd's lines are `soname => /path (address)` or `/path (address)`, after a
# `program:` line per program; the vDSO has no path.
libs=$(ldd "$WORK"/rootfs/*-dyn "${extra_programs[@]}" |
    awk '$2 == "=>" && $3 ~ /^\// { print $3 } $1 ~ /^\// && $2 ~ /^\(/ { print $1 }' | sort -u)
# Not a link-time dependency, but glibc loads it (dlopen) to unwind threads
# for pthread_exit and pthread_cancel; without it, they abort.
libs+=$'\n'$(realpath "$(${CC:-cc} -print-file-name=libgcc_s.so.1)")
# Copies $1 to $2, syscall-rewritten unless -u (see the header).
copy_rewritten() {
    if [[ $rewrite -eq 0 ]]; then
        cp -L "$1" "$2"
    elif ! "$REWRITER" "$1" -o "$2"; then
        echo "error: $1 cannot be rewritten strictly (see the header)" >&2
        exit 2
    fi
}
while read -r lib; do
    [[ -f $lib ]] || { echo "error: no shared library $lib" >&2; exit 2; }
    mkdir -p "$WORK/rootfs$(dirname "$lib")"
    if [[ $(basename "$lib") =~ ^(libc|ld-linux-x86-64)\.so ]]; then
        copy_rewritten "$lib" "$WORK/rootfs$lib"
    else
        cp -L "$lib" "$WORK/rootfs$lib"
    fi
done <<<"$libs"
# Every VM gets the same drivers, outside application container roots.
mkdir -p "$WORK/rootfs/.litebox/drivers"
for driver in virtio-console virtio-net virtio-vsock virtio-fs; do
    cp "$driver_out/$driver" "$WORK/rootfs/.litebox/drivers/$driver.elf"
done
copy_rewritten "$GUEST_SERVICE" "$WORK/rootfs/.litebox/guest-service"
mv "$WORK/rootfs/container_init" "$WORK/container_init"
copy_rewritten "$WORK/container_init" "$WORK/rootfs/container_init"
# Files only: the broker's root infers directories from paths.
(cd "$WORK/rootfs" && find . -type f -printf '%P\n' |
    tar --format=ustar --owner=0 --group=0 -cf "$WORK/rootfs.tar" -T -)
if [[ $hosted -ne 0 ]]; then
    # For held_lower_dir.c.
    mkdir -p "$WORK/held/held/lower"
    : >"$WORK/held/held/lower/entry"
    tar --format=ustar --owner=1000 --group=1000 --no-recursion -rf "$WORK/rootfs.tar" \
        -C "$WORK/held" held held/lower held/lower/entry
    # For pod_rootfs.c: a container's root file system, on its own with litebox.pod_archive=1.
    pod=run/containers/a/rootfs
    mkdir -p "$WORK/pod/$pod/etc" "$WORK/pod/$pod/data"
    : >"$WORK/pod/$pod/etc/marker"
    chmod 0751 "$WORK/pod/$pod"
    chmod 0777 "$WORK/pod/$pod/data"
    tar --format=ustar --owner=0 --group=0 --no-recursion -rf "$WORK/rootfs.tar" \
        -C "$WORK/pod" "$pod" "$pod/etc" "$pod/etc/marker" "$pod/data"
fi

# The client tests' pod archive: the guest service, and the root, but
# hosted_init's pod, as the container's.
python3 - "$WORK/rootfs.tar" "$WORK/container.tar" "$CONTAINER_ROOT" <<'EOF'
import sys, tarfile

source, target, root = sys.argv[1:]
with tarfile.open(source) as flat, tarfile.open(target, "w", format=tarfile.GNU_FORMAT) as pod:
    parts = root.split("/")
    for depth in range(1, len(parts) + 1):
        directory = tarfile.TarInfo("/".join(parts[:depth]))
        directory.type, directory.mode = tarfile.DIRTYPE, 0o755
        pod.addfile(directory)
    for member in flat:
        if member.name.startswith("run/containers/"):
            continue
        if not member.name.startswith(".litebox/"):
            member.name = f"{root}/{member.name}"
        pod.addfile(member, flat.extractfile(member) if member.isfile() else None)
EOF

# The image test's image: the root, but the guest service and hosted_init's
# pod.
python3 - "$WORK/rootfs.tar" "$WORK/container_image.tar" <<'EOF'
import sys, tarfile

source, target = sys.argv[1:]
with tarfile.open(source) as flat, tarfile.open(target, "w", format=tarfile.GNU_FORMAT) as image:
    for member in flat:
        if not member.name.startswith((".litebox/", "run/containers/")):
            image.addfile(member, flat.extractfile(member) if member.isfile() else None)
EOF

# Packs test $1's payload, with the root $2, as $WORK/$1.tar: the userland
# runner, the root, the test's policy, if any, and, with a share, its binds.
pack_payload() {
    mkdir -p "$WORK/$1"
    cp "$USERLAND" "$WORK/$1/linux-runner.elf"
    [[ $2 == "$WORK/$1/rootfs.tar" ]] || cp "$2" "$WORK/$1/rootfs.tar"
    local payload=(linux-runner.elf rootfs.tar)
    local driver=${denied_driver[$1]:-${exiting_driver[$1]:-}}
    if [[ -n $driver ]]; then
        local substitute=$USERLAND
        [[ -z ${exiting_driver[$1]:-} ]] || substitute=$driver_out/examples/exit_on_request
        cp "$substitute" "$WORK/$1/virtio-$driver.elf"
        payload+=("virtio-$driver.elf")
    fi
    local policy="$TESTS_DIR/$1.policy.txt"
    [[ $1 != bthread_stress.net_driver ]] || policy="$TESTS_DIR/net_external.policy.txt"
    [[ $1 != hosted_dedicated ]] || policy=$HOSTED_DEDICATED_POLICY
    if [[ -f $policy ]]; then
        cp "$policy" "$WORK/$1/policy"
        payload+=(policy)
    fi
    if [[ $1 == virtiofs || $1 == *.virtiofs ]]; then
        # All of the share at /mnt/host, read-only, but its rw, writable, in the
        # container's root if any: a tag, a directory, a path and ro or rw
        # each, each ended by a NUL.
        local at=
        [[ $2 != "$WORK/container.tar" ]] || at=/$CONTAINER_ROOT
        printf 'share\0/\0%s/mnt/host\0ro\0share\0/rw\0%s/mnt/host/rw\0rw\0' "$at" "$at" \
            >"$WORK/$1/binds"
        payload+=(binds)
    elif [[ $1 == image ]]; then
        # The guest service's, not the container's.
        printf 'share\0/\0/run/images\0ro\0' >"$WORK/$1/binds"
        payload+=(binds)
    fi
    tar --format=ustar -cf "$WORK/$1.tar" -C "$WORK/$1" "${payload[@]}"
}

# The virtio console for boot $1, backed by a file.
console_args() {
    case $VMM in
        qemu)
            echo -device virtio-serial-pci,id=vs0,disable-legacy=on \
                -chardev "file,id=con0,path=$WORK/$1.console" \
                -device virtconsole,chardev=con0,bus=vs0.0
            ;;
        cloud-hypervisor) echo --console "file=$WORK/$1.console" ;;
    esac
}

# The network device: see the header.
network_args() {
    case $VMM in
        qemu)
            echo -netdev user,id=n0,net=10.0.2.0/24,host=10.0.2.1,restrict=on,guestfwd=tcp:10.0.2.100:7-cmd:cat \
                -device virtio-net-pci,netdev=n0,disable-legacy=on
            ;;
        cloud-hypervisor) if [[ ${#netns[@]} -ne 0 ]]; then echo --net tap=tap0; fi ;;
    esac
}

# Fills the image test's share, $1: the image, as each of the client's image
# containers' (see its container.rs).
fill_images() {
    local id
    for id in image sibling turn; do
        ln "$WORK/container_image.tar" "$1/$id.tar"
    done
}

# Fills the virtiofs tests' share, $1.
fill_share() {
    local dir=$1
    echo "hello from the host" >"$dir/greeting.txt"
    touch -d @1700000000 "$dir/greeting.txt"
    ln -s greeting.txt "$dir/link.txt"
    ln -s . "$dir/self"
    ln -s /mnt/host/greeting.txt "$dir/abs.txt"
    mkdir -p "$dir/dir/sub" "$dir/many" "$dir/rw"
    echo rw >"$dir/rw/marker"
    ln "$dir/rw/marker" "$dir/locked"
    echo deep >"$dir/dir/sub/deep.txt"
    echo parent >"$dir/dir/marker"
    echo child >"$dir/dir/sub/marker"
    # Made once.
    [[ -f "$WORK/big.bin" ]] ||
        python3 -c 'import sys; sys.stdout.buffer.write((bytes(range(251)) * 12583)[:3158073])' \
            >"$WORK/big.bin"
    ln "$WORK/big.bin" "$dir/big.bin"
    touch "$dir"/many/f{0000..2999}
    ln "$WORK/rootfs/hello" "$dir/hello"
    mkfifo "$dir/fifo"
}

# Starts boot $1's share, if it has one (see the header), and sets $share to
# virtiofs, or nothing. A virtiofsd serves one connection: one per boot.
start_share() {
    share=
    [[ $test == virtiofs || $test == *.virtiofs || $test == image ]] || return 0
    share=virtiofs
    local dir="$WORK/$1.share"
    # Fresh, even if a boot of the same name ran before.
    rm -rf "$dir"
    mkdir -p "$dir"
    if [[ $test == image ]]; then
        fill_images "$dir"
    else
        fill_share "$dir"
    fi
    # Emptied first: the readiness check must not see an earlier boot's line
    # before the background redirection truncates the file.
    : >"$WORK/$1.virtiofsd"
    # Unprivileged: no sandbox, and the files are accessed as this user. Readiness needs an
    # info-level log, which a caller's `RUST_LOG` would override `--log-level` on.
    RUST_LOG=info "$VIRTIOFSD" --socket-path="$WORK/$1.virtiofs" --shared-dir="$dir" --sandbox=none \
        >"$WORK/$1.virtiofsd" 2>&1 &
    virtiofsd=$!
    daemons+=("$virtiofsd")
    # Ready once it listens, which it logs (its socket exists a little before).
    local i
    for ((i = 0; i < 100; i++)); do
        ! grep -qF "Waiting for vhost-user socket connection" "$WORK/$1.virtiofsd" || return 0
        kill -0 "$virtiofsd" 2>/dev/null || break
        sleep 0.1
    done
    echo "error: virtiofsd did not start:" >&2
    cat "$WORK/$1.virtiofsd" >&2
    exit 2
}

# Stops the virtiofsd `start_share` started, if any.
stop_share() {
    [[ -n $virtiofsd ]] || return 0
    stop_daemon "$virtiofsd"
    virtiofsd=
}

# The devices of boot $1's share (see `start_share`).
share_args() {
    [[ -n $share ]] || return 0
    case $VMM in
        qemu)
            # The vsock arguments share the guest's RAM, as vhost-user needs;
            # an init test has none.
            [[ ${#vsock[@]} -ne 0 ]] ||
                echo -object "memory-backend-memfd,id=mem,size=${VM_MIB}M,share=on" \
                    -machine memory-backend=mem
            echo -chardev "socket,id=vfs0,path=$WORK/$1.virtiofs" \
                -device vhost-user-fs-pci,chardev=vfs0,tag=share
            ;;
        cloud-hypervisor) echo --fs "tag=share,socket=$WORK/$1.virtiofs" ;;
    esac
}

# Starts boot $1's host servers (see the header) as $servers, their standard
# input on descriptor $servers_in, and waits until they are ready.
start_host_servers() {
    local programs
    mapfile -t programs <"$WORK/hosted_dedicated.servers"
    mkfifo "$WORK/$1.servers.in"
    "${netns[@]}" "$HOST_SERVERS" 10.0.2.1 "${programs[@]}" \
        <"$WORK/$1.servers.in" >"$WORK/$1.servers.out" 2>&1 &
    servers=$!
    exec {servers_in}>"$WORK/$1.servers.in"
    local i status=0
    # Not `kill -0`, which sudo may refuse as it starts.
    for ((i = 0; i < 300; i++)); do
        ! grep -qx ready "$WORK/$1.servers.out" || return 0
        jobs -rp | grep -qx "$servers" || break
        sleep 0.1
    done
    if jobs -rp | grep -qx "$servers"; then
        echo "host servers did not start in 30s:"
    else
        wait "$servers" || status=$?
        echo "host servers exited with status $status:"
    fi
    cat "$WORK/$1.servers.out"
    return 1
}

# Boot $1's clients (see the header): the test client, with $client_args,
# and the test's host client, if any, which the test client's failure stops;
# and hosted_dedicated's host servers, if any.
run_clients() {
    local host='' servers='' servers_in
    wait_vsock_started "$1" || return 1
    # Connecting can itself be what starts the driver; check it after the run.
    if [[ $1 == hosted_dedicated && -s "$WORK/hosted_dedicated.servers" ]]; then
        start_host_servers "$1" || return 1
    fi
    if [[ -f "$TESTS_DIR/$test.host.py" ]]; then
        TIMEOUT=$TIMEOUT VSOCK_HALF_CLOSE=$half_close \
            python3 "$TESTS_DIR/$test.host.py" "$WORK/$1.vsock" "$WORK/$1.stdout" \
            >"$WORK/$1.host" 2>&1 &
        host=$!
    fi
    local status=0
    "$CLIENT" --bridge "$WORK/$1.vsock" --output "$WORK/$1.stdout" \
        --connect-timeout "$TIMEOUT" "${client_args[@]}" || status=$?
    if [[ -n $host ]]; then
        [[ $status -eq 0 ]] || kill "$host" 2>/dev/null || true
        wait "$host" || {
            [[ $status -ne 0 ]] || status=1
            echo "host client $test.host.py:"
            cat "$WORK/$1.host"
        }
    fi
    if [[ -n $servers ]]; then
        exec {servers_in}>&-
        wait "$servers" || {
            [[ $status -ne 0 ]] || status=1
            echo "host servers:"
            cat "$WORK/$1.servers.out"
        }
    fi
    return "$status"
}

# The test client checks the output; this only shows it.
show_output() {
    if [[ ${verbose:-0} -ne 0 ]]; then
        if [[ -f "$WORK/$1.console" ]]; then
            echo "--- console ($1) ---" >&2
            cat "$WORK/$1.console" >&2
        fi
        if [[ -f "$WORK/$1.stdout" ]]; then
            echo "--- runs' output ($1) ---" >&2
            cat "$WORK/$1.stdout" >&2
        fi
        echo "---" >&2
    fi
}

# Checks boot $1's counts (see the header): at least $min_reflected reflected
# syscalls in a process, and, with $replay, the replay counts.
check_counts() {
    local ended max=0 count
    ended=$(sed -n 's/.*process ended: .*reflected syscalls \([0-9]*\).*/\1/p' "$WORK/$1.log")
    [[ -n $ended ]] || { echo "no process ended in the log"; return 1; }
    for count in $ended; do
        ((count <= max)) || max=$count
    done
    ((max >= min_reflected)) || {
        echo "at most $max reflected syscalls in a process, expected at least $min_reflected"
        return 1
    }
    [[ -n $replay && $profile == debug ]] || return 0
    local replays
    replays=$(sed -n 's/.*process ended: .*replays \[\([0-9, ]*\)\].*/\1/p' "$WORK/$1.log")
    if grep -q '[2-9]\|[0-9][0-9]' <<<"$replays"; then
        echo "a process handled an entry that gave up more than once: $replays"
        return 1
    fi
    grep -qx '1, 1, 1, 1, 1' <<<"$replays" || {
        echo "no process handled each kind of entry once: $replays"
        return 1
    }
}

# Checks that file $1 is $2 writers' $3 records each, in order, as
# console_flood.c writes them.
check_records() {
    local size expected=$(($2 * $3 * 256))
    size=$(stat -c %s "$1")
    [[ $size -eq $expected ]] || { echo "$size bytes of records, expected $expected"; return 1; }
    awk -v writers="$2" -v records="$3" '
        bad { next }
        {
            writer = substr($1, 2) + 0
            expected = sprintf("%-255s", "w" writer " " next_seq[writer] + 0)
            if (writer >= writers || $0 != expected) {
                print "record " NR " is \"" $1 " " $2 "\", not a writer'"'"'s next"
                bad = 1
                next
            }
            next_seq[writer]++
        }
        END {
            if (bad) exit 1
            for (writer = 0; writer < writers; writer++) {
                if (next_seq[writer] != records) {
                    print "writer " writer " wrote " next_seq[writer] + 0 " records, expected " records
                    exit 1
                }
            }
        }' "$1"
}

# Checks hosted_init's boot $1: init's exit status and console.
check_hosted_init() {
    show_output "$1"
    local name=${1#hosted_init.} expected text
    expected=$(awk -v name="$name" '$1 == name { $1 = $2 = $3 = ""; sub(/^ +/, ""); print }' \
        "$WORK/hosted_init.boots")
    grep -qE "^\[litebox\] init exit status: ($expected)"$'\r?$' "$WORK/$1.log" ||
        { echo "no init exit status \`$expected\` in the log"; return 1; }
    while IFS= read -r text; do
        grep -qF -- "$text" "$WORK/$1.console" ||
            { echo "no \`$text\` on the console"; return 1; }
    done <"$WORK/hosted_init/$name.contains"
    [[ ! -f $WORK/hosted_init/$name.console ]] || cmp -s "$WORK/hosted_init/$name.console" \
        "$WORK/$1.console" || { echo "the console is not the expected one"; return 1; }
}

# The output of /share that the virtiofs test expects: a /share init test's
# console.
share_output() {
    python3 -c 'import json, sys
print(next(r["expect_stdout"] for r in json.load(open(sys.argv[1])) if r["argv"][0] == "/share"), end="")' \
        "$TESTS_DIR/virtiofs.json"
}

# Check both the reason the driver stopped and the result at its caller.
check_driver_failure() {
    local log="$WORK/$1.log" console="$WORK/$1.console" driver=$2
    local reason='call not allowed by the lockdown: BrokerHandshake'
    [[ -z ${exiting_driver[$1]:-} ]] || reason='process ended: Exited(73),'
    if [[ $(grep -cF "[litebox] loaded virtio-$driver.elf" "$log") != 1 ]] ||
        ! grep -qF "$reason" "$log" || grep -qF "ring-3 virtio-$driver driver started" "$log"; then
        echo "expected one $driver load, $reason and no driver reply"
        return 1
    fi
    case $driver in
        console) grep -qF '[litebox] init exit status: console driver failed' "$log" &&
            grep -qF "$EXIT_FAILURE" "$log" && [[ ! -s $console ]] ;;
        fs) grep -qF 'connecting to the share share: FUSE:' "$log" &&
            grep -qF "$EXIT_FAILURE" "$log" && ! grep -qF 'loaded virtio-console.elf' "$log" &&
            [[ ! -s $console ]] ;;
        net | vsock) grep -qF '[litebox] init exit status: exited 0' "$log" &&
            grep -qF '[litebox] ring-3 virtio-console driver started' "$log" &&
            grep -qF "$EXIT_SUCCESS" "$log" && printf 'alive\n' | cmp -s - "$console" ;;
        *) return 1 ;;
    esac || { echo "unexpected outcome after $driver failure"; return 1; }
}

# Shows boot $1's output, and checks what only its kernel can (see the
# header); for an init test, that init exited 0.
check_boot() {
    show_output "$1"
    local driver=${denied_driver[$1]:-${exiting_driver[$1]:-}}
    if [[ -n $driver ]]; then
        check_driver_failure "$1" "$driver"
        return
    fi
    # QEMU always attaches a quiet NIC. Vsock and console interrupts share
    # its vector but must not start it. A live TAP can receive real traffic.
    if [[ $VMM == qemu || ${#netns[@]} -eq 0 ]]; then
        local expected=''
        case $1 in
            hello | net) expected=virtio-vsock.elf ;;
            console_flood) expected=virtio-console.elf ;;
        esac
        if [[ $1 == init_exit || -n $expected ]] &&
            [[ $(awk '/^\[litebox\] loaded virtio-/ { sub(/\r$/, ""); print $3 }' "$WORK/$1.log") != "$expected" ]]; then
            echo "unexpected driver activation for $1"
            return 1
        fi
    fi
    if [[ $1 == console_flood || -s "$WORK/$1.console" ]]; then
        grep -qF '[litebox] ring-3 virtio-console driver started' "$WORK/$1.log" ||
            { echo "no successful ring-3 console submission"; return 1; }
    fi
    if [[ -z ${INIT_TESTS[$1]:-} ]]; then
        grep -qF '[litebox] ring-3 virtio-vsock driver started' "$WORK/$1.log" ||
            { echo "no successful ring-3 virtio-vsock submission"; return 1; }
    fi
    if [[ -n $share ]]; then
        grep -qF '[litebox] ring-3 virtio-fs driver started' "$WORK/$1.log" ||
            { echo "no successful ring-3 FUSE exchange"; return 1; }
    fi
    if [[ $1 == net_external || $1 == egress || $1 == bthread_stress.net_driver ]]; then
        grep -qF '[litebox] ring-3 network stack active' "$WORK/$1.log" ||
            { echo "no network stack reply"; return 1; }
        grep -qF '[litebox] ring-3 virtio-net driver started' "$WORK/$1.log" ||
            { echo "no successful ring-3 virtio-net submission"; return 1; }
    fi
    if [[ -n ${INIT_TESTS[$1]:-} ]]; then
        grep -qF '[litebox] init exit status: exited 0' "$WORK/$1.log" ||
            { echo "no exit status 0 of init in the log"; return 1; }
        if [[ ${INIT_TESTS[$1]} == /console_flood ]]; then
            check_records "$WORK/$1.console" 4 512
        elif [[ ${INIT_TESTS[$1]} == /share ]]; then
            share_output | cmp -s - "$WORK/$1.console" ||
                { echo "the console is not virtiofs.json's output of /share"; return 1; }
        elif [[ -n $counted ]]; then
            check_counts "$1"
        fi
        return
    fi
    [[ -z $counted ]] || check_counts "$1"
}
check=check_boot

# Shows boot $1's console, runs' output and vsock and virtio-fs daemons'
# output, those it has, if the boot failed since $failed_before failures.
show_failure() {
    [[ $fail -ne $failed_before ]] || return 0
    if [[ -s "$WORK/$1.daemon" ]]; then
        echo "      vsock daemon:"
        sed 's/^/      > /' "$WORK/$1.daemon" | tail -20
    fi
    if [[ -s "$WORK/$1.virtiofsd" ]]; then
        echo "      virtiofsd:"
        sed 's/^/      > /' "$WORK/$1.virtiofsd" | tail -20
    fi
    if [[ -f "$WORK/$1.console" ]]; then
        echo "      console:"
        sed 's/^/      > /' "$WORK/$1.console" | tail -20
    fi
    if [[ -f "$WORK/$1.stdout" ]]; then
        echo "      runs' output:"
        sed 's/^/      > /' "$WORK/$1.stdout" | tail -20
    fi
}

# Boots the VM as boot $1 with payload $2, and shows its output if it failed.
boot() {
    local failed_before=$fail
    start_share "$1"
    # virtiofsd accesses the guest's RAM.
    [[ -z $share ]] || vm_shared_memory=1
    # shellcheck disable=SC2046 # these print separate arguments
    run_vm "$1" "$KERNEL" "$2" $(console_args "$1") $(network_args) $(share_args "$1") \
        "${vsock[@]}"
    vm_shared_memory=
    stop_share
    show_failure "$1"
}

# Runs test $test's programs, those of client_args (with boot_client's
# --input), as run $1, through the userland broker and runner instead of a
# VM, with the images' share by LocalFs (see the header).
run_local_fs() {
    local name=$1 dir="$WORK/$1.share" status=0 broker
    rm -rf "$dir"
    mkdir -p "$dir"
    fill_images "$dir"
    : >"$WORK/$name.stdout"
    # As the containerd shim's userland sandbox (see its `broker_arguments`).
    "$BROKER" --unstable --allow-process-duplication --root-process-as-init \
        --vsock-uds "$WORK/$name.vsock" --fs-initial-files "$WORK/container.tar" --pod-archive \
        --guest-uid 0 --guest-gid 0 --mount-ro "$dir::/run/images" \
        --runner "$HOST_RUNNER" -- /.litebox/guest-service >"$WORK/$name.log" 2>&1 &
    broker=$!
    background=("$broker")
    timeout "$TIMEOUT" "$CLIENT" --bridge "$WORK/$name.vsock" --output "$WORK/$name.stdout" \
        --connect-timeout "$TIMEOUT" "${client_args[@]}" >"$WORK/$name.client" 2>&1 || status=$?
    kill "$broker" 2>/dev/null || true
    wait "$broker" 2>/dev/null || true
    background=()
    if [[ $status -eq 0 ]]; then
        echo "PASS  $name"
        pass=$((pass + 1))
        return
    fi
    echo "FAIL  $name  (host client exit status $status)"
    sed 's/^/      | /' "$WORK/$name.log" | tail -40
    echo "      host client:"
    sed 's/^/      > /' "$WORK/$name.client" | tail -20
    fail=$((fail + 1))
    failed+=("$name")
}

# Boots test $test's programs, those of client_args, as boot $1.
boot_client() {
    local kernel_args="$CLIENT_KERNEL_ARGS${kernel_args:+ $kernel_args}"
    : >"$WORK/$1.stdout"
    start_vsock "$1"
    [[ ! -f "$TESTS_DIR/$test.input.txt" ]] || client_args+=(--input "$TESTS_DIR/$test.input.txt")
    client=run_clients
    boot "$1" "$WORK/$test.tar"
    client=
    stop_vsock
}

for test in "${tests[@]}"; do
    json=$(test_json "$test")
    [[ -e $json || -n ${INIT_TESTS[$test]:-} ]] || { echo "error: no test $json" >&2; exit 2; }
    why=$(skip_reason "$test")
    if [[ -n $why ]]; then
        echo "SKIP  $test  ($why: see the header)"
        skipped=$((skipped + 1))
        continue
    fi
    vsock=()
    kernel_args=
    counted=
    if [[ $test == hosted_unlisted ]]; then
        pack_payload "$test" "$WORK/container.tar"
        passing=()
        for name in "${unbuilt[@]}"; do
            echo "FAIL  hosted_unlisted.$name  (does not build)"
            fail=$((fail + 1))
            failed+=("hosted_unlisted.$name")
        done
        for json in "$json"/*.json; do
            [[ -f $json ]] || break
            name=$(basename "$json" .json)
            fails_before=$fail
            client_args=("$json")
            TIMEOUT=${UNLISTED_TIMEOUT:-30} boot_client "hosted_unlisted.$name"
            [[ $fail -ne $fails_before ]] || passing+=("$name.c")
        done
        [[ ${#passing[@]} -eq 0 ]] ||
            echo "[*] unlisted, passing (add to hosted_gating.txt): ${passing[*]}"
        continue
    fi
    if [[ $test == hosted_init ]]; then
        while read -r name as_init path expected_status; do
            if [[ $as_init -eq 0 && $profile != debug ]]; then
                echo "FAIL  hosted_init.$name  (an ordinary process 1 needs a debug kernel)"
                fail=$((fail + 1))
                failed+=("hosted_init.$name")
                continue
            fi
            pack_payload "hosted_init.$name" "$WORK/rootfs.tar"
            kernel_args="litebox.init=$path"
            [[ $as_init -ne 0 ]] || kernel_args+=" litebox.root_process_as_init=0"
            extra=$(<"$WORK/hosted_init/$name.kernel_args")
            [[ -z $extra ]] || kernel_args+=" $extra"
            check=check_hosted_init
            # The kernel reports any other status as a failure.
            [[ $expected_status == "exited 0" ]] || guest_failure_expected=1
            boot "hosted_init.$name" "$WORK/hosted_init.$name.tar"
            check=check_boot
            guest_failure_expected=
        done <"$WORK/hosted_init.boots"
        continue
    fi
    if [[ -n ${INIT_TESTS[$test]:-} ]]; then
        mkdir -p "$WORK/$test"
        cp "$WORK/rootfs.tar" "$WORK/$test/rootfs.tar"
        if [[ $test == writable_root ]]; then
            mkdir -p "$WORK/$test/root"
            echo "from rootfs.tar" >"$WORK/$test/root/guest.txt"
            tar --format=ustar --owner=1000 --group=1000 --mode=0644 -rf "$WORK/$test/rootfs.tar" \
                -C "$WORK/$test/root" guest.txt
        fi
        pack_payload "$test" "$WORK/$test/rootfs.tar"
        kernel_args="litebox.init=${INIT_TESTS[$test]}${INIT_KARGS[$test]:+ ${INIT_KARGS[$test]}}"
        driver=${denied_driver[$test]:-${exiting_driver[$test]:-}}
        if [[ -n $driver ]]; then
            expected_failure=
            [[ $driver != console && $driver != fs ]] || expected_failure=1
            [[ $driver != vsock ]] || start_vsock "$test"
            guest_failure_expected=$expected_failure LITEBOX_LOG=debug boot "$test" "$WORK/$test.tar"
            [[ $driver != vsock ]] || stop_vsock
            continue
        fi
        if [[ $test == reflected ]]; then
            counted=1 min_reflected=5 replay=
            LITEBOX_LOG=$counted_log boot "$test" "$WORK/$test.tar"
            continue
        fi
        boot "$test" "$WORK/$test.tar"
        continue
    fi
    pack_payload "$test" "$WORK/container.tar"
    counts=$("$CLIENT" --counted "$json") || {
        echo "FAIL  $test  (guest_service_test_client --counted failed: $counts)"
        fail=$((fail + 1))
        failed+=("$test")
        continue
    }
    client_args=(--skip-counted "$json")
    [[ $test != image ]] || client_args+=(--siblings 8)
    # Report every failed program.
    ! is_hosted "$test" || client_args+=(--keep-going)
    fails_before=$fail
    boot_client "$test"
    [[ $test != image ]] || run_local_fs "$test.local_fs"
    if is_hosted "$test" && [[ $fail -ne $fails_before ]]; then
        echo "      If this change makes a gated program fail on purpose, remove it from"
        echo "      litebox_runner_vm_kernel/tests/hosted_gating.txt (or hosted_dedicated.json)."
    fi
    while read -r index min_reflected replay; do
        [[ -n $index ]] || continue
        counted=1
        [[ $replay -eq 1 ]] || replay=
        kernel_args=
        [[ -z $replay || $profile != debug ]] || kernel_args=litebox.replay=1
        client_args=(--only "$index" "$json")
        LITEBOX_LOG=$counted_log boot_client "$test.$index"
    done <<<"$counts"
done
summary
