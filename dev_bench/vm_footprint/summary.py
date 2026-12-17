#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Report per-case medians; unavailable fields are never counted as zero."""

import argparse
import json
from pathlib import Path
from statistics import median


def report(rows):
    print('cpu case        n  launch   setup   action    wall   pages heapKiB    VMM     PSS   passt     fs  idle%')
    for key in dict.fromkeys((r['cpus'], r['case']) for r in rows):
        group = [r for r in rows if (r['cpus'], r['case']) == key]

        def field(fn, precision=0):
            data = [fn(r) for r in group]
            return '-' if None in data else f'{median(data):.{precision}f}'

        def memory(name, kind='rss_kib'):
            return field(lambda r: r['memory'].get(name, {}).get(kind))

        print(f'{key[0]:3} {key[1]:10} {len(group):2}',
              *[field(lambda r: r.get(k), 2).rjust(7) for k in ('launch_ms', 'setup_ms', 'action_us', 'wall_ms')],
              field(lambda r: r.get('pages')).rjust(6),
              field(lambda r: r['heap']/1024 if 'heap' in r else None, 1).rjust(7),
              memory('vmm').rjust(6), memory('vmm', 'pss_kib').rjust(7),
              memory('passt').rjust(7), memory('fs').rjust(6),
              field(lambda r: sum(r['idle_cpu_pct'].values()), 3).rjust(6))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('input', type=Path)
    args = parser.parse_args()
    rows = json.loads(args.input.read_text())
    if len({(r['mib'], r['probe'], r.get('log_level', 'info'), r.get('bundle', True)) for r in rows}) != 1:
        parser.error('expected one memory size, log level, bundle and kernel type')
    report(rows)
