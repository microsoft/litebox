#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Median boot intervals in ms, grouped by guest and launch configuration."""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
from statistics import median

# In timeline.patch Step order. Each name denotes the END of an interval,
# except entry, the first observed timestamp (not time since VMM launch).
STEPS = '''entry banner boot_info seed seed_log acpi clock platform_start
root_tables direct_map kernel_map platform seed_high platform_finish platform_key
payload apic console network vsock scheduler smp config fs broker broker_start
address_space elf_plan elf_map elf_copy elf_relocate runner_elf runner_setup handshake_start
handshake_end runner_ready app'''.split()


def parse(text):
    match = re.search(r'^\[timeline\] (\[.*\])', text, re.M)
    if not match:
        raise RuntimeError('missing timeline: rebuild with build_probe.sh')
    values = json.loads(match[1])
    if len(values) != len(STEPS) or not values[0] or values != sorted(values):
        raise RuntimeError(f'incomplete or unordered boot timestamps: {values}')
    return dict(zip(STEPS, values))


def report(rows):
    groups = defaultdict(list)
    for r in rows:
        groups[r['cpus'], r['mib'], r['case'], r['log_level'], r['bundle']].append(r)
    for (cpus, mib, case, level, bundle), group in sorted(groups.items()):
        print(f'{cpus} CPU, {mib} MiB, {case}, log={level}, bundle={bundle}, n={len(group)}')
        stamps = [r['timeline_ns'] for r in group]
        guest = [(t['app'] - t['entry']) / 1e6 for t in stamps]
        residual = [r['launch_ms'] - duration for r, duration in zip(group, guest)]
        print(f'  launch to marker {median(r["launch_ms"] for r in group):8.3f} ms')
        print(f'  outside markers  {median(residual):8.3f} ms')
        print(f'  guest interval   {median(guest):8.3f} ms')
        for start, end in zip(STEPS, STEPS[1:]):
            elapsed = median(t[end] - t[start] for t in stamps) / 1e6
            print(f'    {end:20} {elapsed:8.3f} ms')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files', type=Path, nargs='+')
    args = parser.parse_args()
    report([row for path in args.files for row in json.loads(path.read_text())])
