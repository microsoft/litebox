#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Benchmark on-demand virtio drivers on KVM, optionally against a saved kernel."""

import argparse
from contextlib import nullcontext
import json
import os
from pathlib import Path
import re
import resource
import shutil
import socket
from statistics import median
import subprocess
import tarfile
import time
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
KERNEL = "litebox_runner_vm_kernel"
LINUX = "litebox_runner_linux_on_vm_userland"
DRIVERS = "litebox_runner_virtio_on_vm_userland"


def build(crate, binary=None):
    # Pick up each runner's .cargo/config.toml (target directory and PIE flags).
    env = os.environ.copy()
    if crate != KERNEL:
        env.pop("RUSTFLAGS", None)
    binary = binary or crate
    output = subprocess.check_output(
        ["cargo", "build", "--locked", "--release", "--bin", binary, "--message-format=json-render-diagnostics"],
        cwd=ROOT / crate, env=env, text=True,
    )
    for line in output.splitlines():
        item = json.loads(line)
        if item.get("executable") and item["target"]["name"] == binary:
            return item["executable"]
    raise RuntimeError(f"missing {binary} executable")


def package(work, name, linux, device, driver=None, console_driver=None):
    with tarfile.open(work / f"{name}.tar", "w", format=tarfile.USTAR_FORMAT) as tar:
        tar.add(linux, "linux-runner.elf")
        tar.add(work / "rootfs.tar", "rootfs.tar")
        if device == "net":
            tar.add(work / "policy", "policy")
        elif device == "fs":
            tar.add(work / "binds", "binds")
        if driver:
            tar.add(driver, f"virtio-{device}.elf")
        if console_driver:
            tar.add(console_driver, "virtio-console.elf")


def prepare(work, device="net", stress_rounds=0, candidate_driver=None, listener=None):
    kernel = build(KERNEL)
    linux = build(LINUX)
    driver = build(DRIVERS, f"virtio-{device}")
    bench = work / "bench"
    flags = ["-DVSOCK", f"-DSTRESS_ROUNDS={stress_rounds}"] if device == "vsock" else []
    if listener is not None:
        port = listener.getsockname()[1]
        flags.append(f"-DPASST_PORT={port}")
        (work / "policy").write_text(f"egress tcp 10.0.2.1/32:{port}\n")
    elif device == "net":
        shutil.copyfile(ROOT / KERNEL / "tests/linux/egress.policy.txt", work / "policy")
    source = f"{device}.c" if device in ("fs", "console") else "bench.c"
    subprocess.run([os.getenv("CC", "cc"), "-O2", "-static", "-Wall", "-Wextra", *flags,
                    HERE / source, "-o", bench], check=True)
    if device == "fs":
        (work / "binds").write_bytes(b"bench\0/\0/mnt/bench\0rw\0")
    with tarfile.open(work / "rootfs.tar", "w", format=tarfile.USTAR_FORMAT) as tar:
        tar.add(bench, "bench")
    # Non-console workloads report their results over guest stdout. Serial
    # is for kernel diagnostics, so give them the same isolated console.
    console_driver = None if device == "console" else build(DRIVERS, "virtio-console")
    package(work, "native", linux, device)
    package(work, "ring3", linux, device, driver, console_driver)
    if candidate_driver:
        package(work, "candidate", linux, device, candidate_driver, console_driver)
    return kernel


def vm_command(vmm, kernel, cpus, payload, device="net"):
    cmdline = "litebox.log=info litebox.init=/bench"
    if vmm == "cloud-hypervisor":
        return [
            os.getenv("CLOUD_HYPERVISOR", os.getenv("LITEBOX_CLOUD_HYPERVISOR", "cloud-hypervisor")),
            "--cpus", f"boot={cpus}",
            "--memory", "size=2048M,shared=on" if device in ("net", "fs") else "size=2048M",
            "--kernel", kernel, "--initramfs", payload, "--cmdline", cmdline,
            "--serial", "tty",
        ]
    return [
        "qemu-system-x86_64", "-machine", "q35", "-accel", "kvm", "-cpu", "host,+invtsc",
        "-m", "2048", "-smp", str(cpus), "-nic", "none", "-kernel", kernel,
        "-initrd", payload, "-append", cmdline,
        "-serial", "stdio", "-display", "none", "-no-reboot",
        "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
    ]


def boot(work, kernel, cpus, mode, device="net", stress_rounds=0, vmm="qemu", *, console_pins=None, listener=None):
    backend_cpu = {}
    cmd = vm_command(vmm, kernel, cpus, work / f"{mode}.tar", device)
    latencies = ["echo64", "echo1024"]
    rates = ["upload", "download"]
    rate_unit = "Mbps"
    if device == "console":
        import console
        backend = nullcontext(([], ()))
    elif device == "fs":
        import virtiofs
        backend = virtiofs.backend(work, vmm)
        latencies = ["fstat", "stat", "open_close", "list3000", "create4k_remove"]
        rates = [f"{op}{size}k" for size in (4, 64, 1024) for op in ("read", "write")]
        rate_unit = "MiB_s"
    elif device == "vsock":
        import vsock
        backend = vsock.backend(work, vmm)
        rates.extend(["duplex1", "duplex4"])
    elif vmm == "cloud-hypervisor":
        import passt
        backend = passt.backend(work, listener, backend_cpu)
    else:
        # Same restricted user-mode network as the stacked runner's egress test.
        backend = nullcontext(([
            "-netdev", "user,id=n0,net=10.0.2.0/24,host=10.0.2.1,restrict=on,"
            f"guestfwd=tcp:10.0.2.100:7-cmd:{work}/bench peer",
            "-device", "virtio-net-pci,netdev=n0,disable-legacy=on",
        ], ()))
    output = work / "stdout"
    if device != "console":
        output.unlink(missing_ok=True)
        if vmm == "cloud-hypervisor":
            cmd += ["--console", f"file={output}"]
        else:
            cmd += ["-device", "virtio-serial-pci,id=vs0,disable-legacy=on",
                    "-chardev", f"file,id=con,path={output}",
                    "-device", "virtconsole,chardev=con,bus=vs0.0"]
    with backend as (extra, fds):
        if device == "console":
            result, metrics = console.run(work, cmd, vmm, console_pins)
        else:
            before = resource.getrusage(resource.RUSAGE_CHILDREN)
            start = time.monotonic()
            result = subprocess.run(cmd + extra, pass_fds=fds, stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, timeout=90)
            wall = time.monotonic() - start
            after = resource.getrusage(resource.RUSAGE_CHILDREN)
        log = result.stdout
        slices = re.search(r"\[litebox\] slices run per CPU: (\[[0-9, ]*\])", log)
        if not slices or len(json.loads(slices[1])) != cpus:
            raise RuntimeError(f"expected {cpus} online CPUs:\n{log}")
        started = f"[litebox] ring-3 virtio-{device} driver started" in log
        missing_vsock = device == "vsock" and "[litebox] vsock device started" not in log
        # QEMU encodes the guest's status in isa-debug-exit. Cloud Hypervisor
        # reports a clean VM shutdown even when init failed; require both.
        if vmm == "cloud-hypervisor":
            success = result.returncode == 0 and "[litebox] exit: success" in log
        else:
            success = result.returncode == 33
        if not success or missing_vsock or started != (mode != "native"):
            raise RuntimeError(f"unexpected {vmm} {mode} boot (status {result.returncode}):\n{log}")
    if device == "console":
        return metrics
    log = output.read_text()
    if stress_rounds:
        rates = re.findall(r"^RESULT duplex4 ([\d.]+)$", log, re.M)
        if len(rates) != stress_rounds:
            raise RuntimeError(f"incomplete duplex stress run:\n{log}")
        return {"stress_duplex4_Mbps": median(map(float, rates))}
    metrics = {}
    for operation in latencies:
        match = re.search(rf"^RESULT {operation} ([\d.]+) ([\d.]+) ([\d.]+)$", log, re.M)
        if not match:
            raise RuntimeError(log)
        for percentile, value in zip((50, 95, 99), match.groups()):
            metrics[f"{operation}_p{percentile}_us"] = float(value)
    for operation in rates:
        match = re.search(rf"^RESULT {operation} ([\d.]+)$", log, re.M)
        if not match:
            raise RuntimeError(log)
        metrics[f"{operation}_{rate_unit}"] = float(match[1])
    if device == "net":
        vmm_cpu = (after.ru_utime - before.ru_utime) + (after.ru_stime - before.ru_stime)
        if backend_cpu:
            metrics["vmm_cpu_s"] = vmm_cpu
            metrics.update(backend_cpu)
        metrics["cpu_s"] = vmm_cpu + sum(backend_cpu.values())
        metrics["wall_s"] = wall
    return metrics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--vmm", choices=("qemu", "cloud-hypervisor"),
                        default=os.getenv("VMM"), help="default: VMM, otherwise cloud-hypervisor except qemu for --vsock")
    devices = parser.add_mutually_exclusive_group()
    devices.add_argument("--vsock", action="store_true", help="use AF_VSOCK instead of TCP")
    devices.add_argument("--fs", action="store_true", help="benchmark virtio-fs instead of TCP")
    devices.add_argument("--console", action="store_true", help="benchmark the virtio console instead of TCP")
    parser.add_argument("--stress-rounds", type=int, default=0,
                        help="vsock only: repeat four-stream duplex bursts instead of the full suite")
    parser.add_argument("--cpus", nargs="+", type=int, default=[1, 4])
    parser.add_argument("--pairs", type=int, default=6, help="boots per configuration per CPU count")
    parser.add_argument("--output", type=Path, help="per-boot JSON results")
    comparison = parser.add_mutually_exclusive_group()
    comparison.add_argument("--native-kernel", type=Path,
                            help="compare with a saved legacy kernel that has native drivers")
    comparison.add_argument("--baseline-kernel", type=Path,
                            help="compare a saved kernel to this one, both with the ring-3 payload")
    comparison.add_argument("--candidate", nargs=2, type=Path, metavar=("KERNEL", "DRIVER"),
                            help="compare the current ring-3 pair to a matching candidate pair")
    args = parser.parse_args()
    if args.vmm is None:
        args.vmm = "qemu" if args.vsock else "cloud-hypervisor"
    if args.vmm not in ("qemu", "cloud-hypervisor"):
        parser.error("VMM must be qemu or cloud-hypervisor")
    if args.candidate and not all(path.is_file() for path in args.candidate):
        parser.error("--candidate requires a saved kernel and matching driver binary")
    if args.pairs < 1 or min(args.cpus) < 1:
        parser.error("pairs and vCPU counts must be positive")
    if args.stress_rounds < 0 or (args.stress_rounds and not args.vsock):
        parser.error("--stress-rounds requires --vsock and a nonnegative count")
    if args.baseline_kernel and not args.baseline_kernel.is_file():
        parser.error("baseline kernel must be a saved VM kernel binary")
    rows = []
    device = next((name for name in ("fs", "vsock", "console") if getattr(args, name)), "net")
    use_passt = device == "net" and args.vmm == "cloud-hypervisor"
    # Reserve the port throughout the run so both variants use identical payloads.
    server = socket.create_server(("127.0.0.1", 0)) if use_passt else nullcontext()
    with server as listener, TemporaryDirectory(prefix=f"virtio-{device}-", dir="/tmp") as directory:
        work = Path(directory)
        # Snapshot both images before Cargo can replace either one in target/.
        if args.native_kernel:
            if not args.native_kernel.is_file():
                parser.error("native kernel must be a saved VM kernel binary")
            shutil.copyfile(args.native_kernel, work / "native-kernel")
        candidate_driver = None
        if args.candidate:
            shutil.copyfile(args.candidate[0], work / "candidate-kernel")
            candidate_driver = work / "candidate-driver"
            shutil.copyfile(args.candidate[1], candidate_driver)
        kernel = prepare(work, device, args.stress_rounds, candidate_driver, listener)
        if args.candidate:
            variants = {
                "ring3": (kernel, "ring3"),
                "candidate": (work / "candidate-kernel", "candidate"),
            }
        elif args.baseline_kernel:
            if args.baseline_kernel.samefile(kernel):
                parser.error("save the baseline outside Cargo's build directory first")
            variants = {"baseline": (args.baseline_kernel, "ring3"), "ring3": (kernel, "ring3")}
        elif args.native_kernel:
            variants = {"native": (work / "native-kernel", "native"), "ring3": (kernel, "ring3")}
        else:
            variants = {"ring3": (kernel, "ring3")}
        modes = list(variants)
        label = f"    change ({modes[1]}/{modes[0]} - 1)" if len(modes) == 2 else ""
        for cpus in args.cpus:
            results = {mode: [] for mode in variants}
            for pair in range(args.pairs):
                for mode in (variants if pair % 2 == 0 else reversed(variants)):
                    image, payload = variants[mode]
                    row = dict(vmm=args.vmm, device=device, cpus=cpus, pair=pair + 1, mode=mode)
                    if device == "net":
                        row["backend"] = "passt" if use_passt else "guestfwd"
                    if args.stress_rounds:
                        row["stress_rounds"] = args.stress_rounds
                    try:
                        metrics = boot(work, image, cpus, payload, device, args.stress_rounds, args.vmm,
                                       listener=listener)
                        row.update(metrics)
                    except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                        row["failure"] = str(error)
                        if device == "net" and (work / "stdout").is_file():
                            row["guest_progress"] = (work / "stdout").read_text(errors="replace")[-2048:]
                        raise
                    finally:
                        # A stalled trial is a result too. Keep it and the
                        # completed boots without retrying or averaging it in.
                        rows.append(row)
                        if args.output:
                            args.output.write_text(json.dumps(rows, indent=2) + "\n")
                    results[mode].append(metrics)
                    print(f"{cpus} vCPU pair {pair + 1} {mode}: {metrics}", flush=True)
            print(f"\n{cpus} vCPU medians         ", *(f"{mode:>10}" for mode in modes), label)
            for metric in results[modes[0]][0]:
                values = [median(r[metric] for r in results[mode]) for mode in modes]
                change = f"{values[1]/values[0]-1:+10.1%}" if len(values) == 2 and values[0] else ""
                print(f"{metric:24}", *(f"{v:10.2f}" for v in values), change)
            print(flush=True)


if __name__ == "__main__":
    main()
