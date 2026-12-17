#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Report successful boots only when the entire series passed validation."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
from statistics import median


def report(path):
    rows = json.loads(path.read_text())
    if not rows or any(not row['valid'] or row.get('expected_rows') != len(rows) for row in rows):
        raise SystemExit(f'{path}: missing or failed boots; inspect raw results')
    first = rows[0]
    print(f"{path}: {first['revision'][:10]}, {first['sources']} sources, "
          f"{first['matches']} matches, bytecode={first['bytecode']}, "
          f"root={first['root_bytes'] / 2**20:.2f} MiB")
    groups = defaultdict(list)
    for row in rows:
        groups[row['cpus'], row['mode']].append(row)
    for (cpus, mode), group in sorted(groups.items()):
        print(f'{cpus} vCPU {mode} (n={len(group)}), median ms')
        for key in ('wall_ms', 'vmm_cpu_ms', 'total_cpu_ms'):
            print(f'  {key:14} {median(r[key] for r in group):8.2f}')
        print('  command           first   repeat')
        tasks = first['tasks']
        half = len(tasks) // 2
        for i, task in enumerate(tasks[:half]):
            values = [median(r['tasks'][idx]['ms'] for r in group) for idx in (i, i + half)]
            print(f"  {task['name']:14} {values[0]:8.2f} {values[1]:8.2f}")


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files', nargs='+', type=Path)
    for file in parser.parse_args().files:
        report(file)
