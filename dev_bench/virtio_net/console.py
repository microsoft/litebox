#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Time interactive echo and verify sustained output over a real console socket."""

import os
import socket
import subprocess
import time
from pathlib import Path
from tempfile import TemporaryDirectory


def pin_vcpus(pid, pins):
    """Linux/Cloud Hypervisor diagnostic only. Leave the peer and backend in place."""
    tasks = {}
    for task in Path(f"/proc/{pid}/task").iterdir():
        try:
            name = (task / "comm").read_text().strip()
        except FileNotFoundError:  # A transient boot thread exited.
            continue
        tasks[name] = task
    names = [f"vcpu{i}" for i in range(len(pins))]
    if not all(name in tasks for name in [*names, "__console"]):
        raise RuntimeError("cannot identify Cloud Hypervisor vCPU and console threads")
    for name, cpu in zip(names, pins):
        os.sched_setaffinity(int(tasks[name].name), {cpu})
    return {"vcpu": [tasks[name] for name in names], "backend": [tasks["__console"]],
            "peer": [Path("/proc/thread-self")]}


def wait_ns(tasks):
    # schedstat's second field is runnable time waiting for a host CPU.
    return {group: sum(int((task / "schedstat").read_text().split()[1]) for task in paths)
            for group, paths in tasks.items()}


def measure(port, pid=None, pins=None):
    def expect(data):
        received = port.recv(len(data))
        while len(received) < len(data):
            chunk = port.recv(len(data) - len(received))
            if not chunk:
                break
            received += chunk
        if received != data:
            raise RuntimeError(f"bad console data: got {len(received)} of {len(data)} bytes")

    expect(b"ready\n")
    tasks = pin_vcpus(pid, pins) if pins else None
    for i in range(256):
        byte = bytes([i])
        port.sendall(byte)
        expect(byte)
    # Keep /proc reads outside the individual RTTs and exclude bulk output.
    before = wait_ns(tasks) if tasks else None
    samples = []
    for i in range(2048):
        byte = bytes([i % 256])
        start = time.monotonic_ns()
        port.sendall(byte)
        expect(byte)
        samples.append((time.monotonic_ns() - start) / 1000)
    after = wait_ns(tasks) if tasks else None
    samples.sort()
    metrics = {f"echo1_p{p}_us": samples[len(samples) * p // 100] for p in (50, 95, 99)}
    if before is not None and after is not None:
        metrics.update({f"{k}_wait_ms": (v - before[k]) / 1e6 for k, v in after.items()})
        metrics["echo1_ge_1ms_pct"] = 100 * sum(t >= 1000 for t in samples) / len(samples)
        metrics["echo1_total_ms"] = sum(samples) / 1000
    port.sendall(bytes(range(256)) * 16)
    expect(b"ok\n")
    block = bytearray(bytes(range(256)) * 256)
    start = time.monotonic_ns()
    for i in range(128):
        block[0] = i
        port.sendall(bytes([i]))
        expect(block)
    metrics["output_MiB_s"] = 8e9 / (time.monotonic_ns() - start)
    expect(b"done\n")
    return metrics


def run(work, cmd, vmm, pins=None):
    with TemporaryDirectory(dir=work) as directory, socket.socket(socket.AF_UNIX) as port:
        path = str(Path(directory) / "console.sock")
        if vmm == "cloud-hypervisor":
            cmd += ["--console", f"socket={path}"]
        else:
            cmd += ["-device", "virtio-serial-pci,id=vs0,disable-legacy=on",
                    "-chardev", f"socket,id=con,path={path},server=on,wait=on",
                    "-device", "virtconsole,chardev=con,bus=vs0.0"]
        log = work / "console.log"
        with log.open("w") as output, subprocess.Popen(
            cmd, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT
        ) as vm:
            try:
                deadline = time.monotonic() + 10
                while True:
                    try:
                        port.connect(path)
                        break
                    except (FileNotFoundError, ConnectionRefusedError):
                        if vm.poll() is not None or time.monotonic() >= deadline:
                            raise
                        time.sleep(0.005)
                port.settimeout(10)
                metrics = measure(port, vm.pid, pins)
                status = vm.wait(timeout=10)
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                raise RuntimeError(f"{error}\n{log.read_text()}") from error
            finally:
                if vm.poll() is None:
                    vm.kill()
        return subprocess.CompletedProcess(cmd, status, log.read_text()), metrics
