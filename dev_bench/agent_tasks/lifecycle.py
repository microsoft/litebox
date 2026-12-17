#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Measure full tasks including workspace ingress, VMM/backend lifetimes and verified output."""
import argparse
from contextlib import nullcontext
import json
from pathlib import Path
import shutil
from statistics import median
import tarfile
from tempfile import TemporaryDirectory
from time import monotonic, process_time

import run


def output(i, state):
    return f'{i:02d}:{state}'.ljust(4095, 'x') + '\n'


def evaluate(work, source, mode, cpus, case, expected):
    mounted = mode == 'mounted'
    edit = case == 'edit'
    # Each task starts with an existing private workspace. Never export a real checkout.
    with TemporaryDirectory(dir=work) as tmp:
        workspace = source
        if edit:
            workspace = shutil.copytree(source, Path(tmp) / 'input')
            for i in range(32):
                path = workspace / f'output{i:02d}'
                path.write_text(output(i, 'before'))
                path.chmod(0o666)
            expected = {'edit': ['edit-ok']}
            if not mounted:
                expected['edit'] += [output(i, 'after!').rstrip() for i in range(32)]
                expected['edit'].sort()

        cpu = process_time() + run.child_cpu()
        start = monotonic()
        # Reuse the immutable runtime. A snapshot is made once per task, even
        # if five independent VMs subsequently consume it.
        root = work / 'rootfs.tar'
        if not mounted:
            root = Path(tmp) / 'snapshot.tar'
            shutil.copyfile(work / 'rootfs.tar', root)
            with tarfile.open(root, 'a', format=tarfile.USTAR_FORMAT) as tar:
                tar.add(workspace, 'source')
        run.payload(work, mode, root, writable=edit)
        packaged = monotonic()
        boots = []
        selections = list(expected) if case == 'fresh' else [case]
        for selection in selections:
            check = {selection: expected[selection]} if case == 'fresh' else expected
            with run.share(work, workspace) if mounted else nullcontext():
                row = run.boot(work, mode, cpus, check, selection)
            boots.append(row)
            if not row['valid']:
                break
        valid = all(b['valid'] for b in boots)
        if valid and edit and mounted:
            for i in range(32):
                path = workspace / f'output{i:02d}'
                if path.is_symlink() or not path.is_file() or path.read_bytes() != output(i, 'after!').encode():
                    valid = False
                    break
        end = monotonic()
        cpu_ms = (process_time() + run.child_cpu() - cpu) * 1000
        return dict(case=case, mode=mode, cpus=cpus, valid=valid, boots=boots,
                    total_ms=(end - start) * 1000, cpu_ms=cpu_ms, pack_ms=(packaged - start) * 1000,
                    payload_bytes=(work / f'{mode}.tar').stat().st_size,
                    command_ms=sum(t['ms'] for b in boots for t in b['tasks']))


def report(rows):
    if not rows or any(not r['valid'] or r.get('expected_rows') != len(rows) for r in rows):
        raise SystemExit('missing or failed runs; inspect JSON')
    for key in sorted({(r['cpus'], r['case'], r['mode']) for r in rows}):
        group = [r for r in rows if (r['cpus'], r['case'], r['mode']) == key]
        print(*key, f'n={len(group)}', *(f'{field}={median(r[field] for r in group):.2f}'
              for field in ('total_ms', 'pack_ms', 'command_ms', 'cpu_ms', 'payload_bytes')))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', nargs='+', type=int, default=[1, 4])
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--summary', action='store_true', help='only report the existing output file')
    args = parser.parse_args()
    if args.summary:
        return report(json.loads(args.output.read_text()))
    if min(args.rounds, *args.cpus) < 1:
        parser.error('rounds and CPU counts must be positive')
    rows = []
    with TemporaryDirectory(dir='/tmp') as tmp:
        work = Path(tmp)
        source = work / 'source'
        revision, count, matches = run.fixture(source)
        expected = run.commands(matches)
        run.rootfs(work, None, True, ['suite', 'repeat', 'edit', *expected])
        for cpus in args.cpus:
            for i in range(args.rounds):
                cases = ['suite', 'fresh', 'repeat', 'edit']
                offset = i % len(cases)
                for case in cases[offset:] + cases[:offset]:
                    for mode in (('embedded', 'mounted') if i % 2 == 0 else ('mounted', 'embedded')):
                        row = evaluate(work, source, mode, cpus, case, expected)
                        row.update(round=i+1, revision=revision, sources=count,
                                   expected_rows=len(args.cpus) * args.rounds * len(cases) * 2)
                        rows.append(row)
                        args.output.write_text(json.dumps(rows, indent=2))
                        print(cpus, i+1, case, mode, row['valid'], round(row['total_ms']), flush=True)
    report(rows)


if __name__ == '__main__':
    main()
