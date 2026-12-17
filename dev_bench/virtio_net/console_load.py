#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Compare shared vs reserved vCPU cores under fixed SMT load (Linux/Cloud Hypervisor)."""

import argparse
from contextlib import contextmanager, ExitStack
import json
import os
import shutil
from pathlib import Path
from statistics import median
import subprocess
import sys
from tempfile import TemporaryDirectory

import run


def sibling(cpu):
    path = Path(f"/sys/devices/system/cpu/cpu{cpu}/topology/thread_siblings")
    mask = int(path.read_text().replace(",", ""), 16) & ~(1 << cpu)
    if mask.bit_count() != 1:
        raise ValueError(f"CPU {cpu} needs exactly one SMT sibling")
    return mask.bit_length() - 1


@contextmanager
def load(cpus):
    # One worker per sibling for a single block. Bound its lifetime
    # even if the parent is killed, and reject blocks where a worker died.
    worker = """
import os, signal, sys
signal.alarm(60)
os.sched_setaffinity(0, {int(sys.argv[1])})
print('ready', flush=True)
while True: pass
"""
    with ExitStack() as stack:
        children = []
        for cpu in cpus:
            child = stack.enter_context(subprocess.Popen(
                [sys.executable, "-c", worker, str(cpu)], stdout=subprocess.PIPE, text=True))
            stack.callback(child.kill)
            if child.stdout.readline() != "ready\n":
                raise RuntimeError(f"failed to start load on CPU {cpu}")
            children.append(child)
        yield
        if any(child.poll() is not None for child in children):
            raise RuntimeError("a load worker exited early; discard the last block")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for bank in ("a", "b"):
        parser.add_argument(f"--bank-{bank}", type=int, nargs="+", required=True,
                            help="one host CPU per guest vCPU; siblings used for load")
    parser.add_argument("--blocks", type=int, default=8, help="one VM per placement and kernel per block")
    parser.add_argument("--native-kernel", type=Path, help="also test a saved native kernel")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.blocks < 1 or len(args.bank_a) != len(args.bank_b):
        parser.error("use positive blocks and equal-sized CPU banks")
    peers = sorted(os.sched_getaffinity(0))
    cpus = args.bank_a + args.bank_b
    try:
        whole = cpus + [sibling(cpu) for cpu in cpus]
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if len(set(whole)) != len(whole) or set(whole).intersection(peers):
        parser.error("use distinct physical cores and taskset the harness outside both banks")

    rows = []
    with TemporaryDirectory(prefix="console-load-", dir="/tmp") as temp:
        work = Path(temp)
        kernels = {}
        if args.native_kernel:
            shutil.copyfile(args.native_kernel, work / "native-kernel")
            kernels["native"] = work / "native-kernel"
        kernels["ring3"] = run.prepare(work, "console")
        for i in range(args.blocks):
            # Switch the loaded bank each block. Counterbalance placement and
            # driver order independently of which cores have the workers.
            shared, reserved = args.bank_a, args.bank_b
            if i % 2:
                shared, reserved = reserved, shared
            workers = [sibling(cpu) for cpu in shared]
            places = [("shared", shared), ("reserved", reserved)]
            if i % 4 in (1, 2):
                places.reverse()
            with load(workers):
                for place, pins in places:
                    modes = kernels if i % 4 < 2 else reversed(kernels)
                    for mode in modes:
                        row = dict(vmm="cloud-hypervisor", device="console", cpus=len(pins),
                                   block=i + 1, place=place, mode=mode, pins=pins,
                                   workers=workers, peers=peers)
                        try:
                            row.update(run.boot(work, kernels[mode], len(pins), mode, "console",
                                                vmm="cloud-hypervisor", console_pins=pins))
                        except (OSError, RuntimeError, subprocess.TimeoutExpired) as error:
                            row["failure"] = str(error)
                            raise
                        finally:
                            rows.append(row)
                            args.output.write_text(json.dumps(rows, indent=2) + "\n")
                        print(f"block {i + 1} {place} {mode}: p99 {row['echo1_p99_us']:.1f} us", flush=True)

    keys = ("echo1_p50_us", "echo1_p95_us", "echo1_p99_us", "echo1_ge_1ms_pct", "vcpu_wait_ms",
            "backend_wait_ms", "peer_wait_ms")
    print("\nMedians by boot    ", *(f"{k:>16}" for k in keys))
    for place in ("shared", "reserved"):
        for mode in kernels:
            group = [r for r in rows if r["place"] == place and r["mode"] == mode]
            print(f"{place:9} {mode:9}", *(f"{median(r[k] for r in group):16.2f}" for k in keys))


if __name__ == "__main__":
    main()
