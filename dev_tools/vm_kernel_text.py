#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Inventory linked VM kernel text by first named crate, not security reachability."""

import argparse
from collections import Counter
from pathlib import Path
import re
import subprocess


def owner(name):
    # Skip generic container wrappers. Attribute to the first LiteBox path,
    # not every crate appearing in a type parameter or trait implementation.
    match = re.search(r'\b(litebox(?:_\w+)?|tar_core|smoltcp)::', name)
    if not match:
        return 'other'
    crate = match[1]
    if crate in ('litebox_broker_core', 'litebox_hal', 'litebox_shim_vm_kernel', 'litebox_broker_net'):
        sub = re.match(r'(fs::\w+|\w+)::', name[match.end():])
        if sub:
            return f'{crate}::{sub[1]}'
    return crate


def dependencies(directory, *packages):
    command = ['cargo', 'tree', '--locked', '--prefix', 'none', '-e', 'normal']
    for package in packages:
        command.extend(['-p', package])
    lines = subprocess.check_output(command, cwd=directory, text=True).splitlines()
    return {line.split()[0].replace('-', '_') for line in lines if line.strip()}


def scope_classifier():
    root = Path(__file__).resolve().parents[1]
    vm = dependencies(root / 'litebox_runner_vm_kernel')
    hosted = dependencies(root, 'litebox_runner_linux_userland', 'litebox_broker_userland')

    def classify(name):
        crate = owner(name).split('::')[0]
        if crate not in vm:
            return 'other / unidentified'
        if crate in hosted:
            return 'shared with hosted Linux'
        return f'VM: {crate}'

    return classify


def driver_owner(name):
    # Classify by the first named owner, not by mere mention of a device
    # somewhere in a generic signature. Keep common glue separate.
    path = owner(name)
    crate = path.split('::')[0]
    if crate == 'litebox_broker_net':
        return path
    if crate == 'litebox_hal':
        if path == 'litebox_hal::devices':
            # ConnectionId is the vsock port pair used as a map key.
            match = re.search(r'litebox_hal::devices::(\w+)', name)
            return path + '::' + match[1] if match else path
        if path == 'litebox_hal::virtio':
            match = re.search(r'litebox_hal::virtio::(\w+)::', name)
            return path + '::' + match[1] if match else path
    if crate in ('litebox_runner_vm_kernel', 'litebox_broker_vm_kernel', 'litebox_common_vm_abi'):
        match = re.search(rf'{crate}::(\w+_driver|devices|stdio|share|virtio_\w+)::', name)
        if match:
            return f'{crate}::{match[1]}'
    if path == 'litebox_shim_vm_kernel::driver':
        return path
    return 'outside selected modules'


def codegen_owner(name):
    # A different cut through the same text, not extra bytes to add to
    # the module totals. Separate container specializations from protocol code.
    path = driver_owner(name)
    if path.startswith('litebox_broker_net'):
        if 'collections::btree' in name:
            return 'litebox_broker_net: B-tree specializations'
        if 'Shared>::run::<' in name:
            return 'litebox_broker_net: Shared::run specializations'
        return 'litebox_broker_net: remaining'
    if path == 'litebox_hal::devices::ConnectionId' and 'collections::btree' in name:
        return 'litebox_hal: vsock ConnectionId B-tree specializations'
    return 'outside selected modules'


def inventory(kernel, classify=owner):
    sections = subprocess.check_output(['size', '-A', '-d', kernel], text=True)
    size, start = map(int, re.search(r'^\.text\s+(\d+)\s+(\d+)', sections, re.M).groups())
    output = subprocess.check_output(['nm', '-S', '-C', '--defined-only', kernel], text=True)
    symbols = {}
    for line in output.splitlines():
        fields = line.split(maxsplit=3)
        if len(fields) != 4 or fields[2] not in ('t', 'T'):
            continue
        addr, length = (int(x, 16) for x in fields[:2])
        if start <= addr < start + size and length:
            # Count aliases once. Do not arbitrarily pick between owners.
            end, owners = symbols.setdefault(addr, (addr, set()))
            owners.add(classify(fields[3]))
            symbols[addr] = max(end, addr + length), owners
    totals = Counter()
    cursor = start
    for addr, (end, owners) in sorted(symbols.items()):
        end = min(end, start + size)
        count = max(0, end - max(addr, cursor))
        totals[next(iter(owners)) if len(owners) == 1 else 'mixed aliases'] += count
        cursor = max(end, cursor)
    totals['unattributed / alignment'] = size - sum(totals.values())
    return totals


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kernel', help='unstripped release ELF')
    parser.add_argument('--view', choices=('modules', 'scope', 'drivers', 'codegen'),
                        default='modules', help='scope uses the current VM and hosted Linux Cargo trees')
    args = parser.parse_args()
    classify = owner
    if args.view == 'scope':
        classify = scope_classifier()
    elif args.view == 'drivers':
        classify = driver_owner
    elif args.view == 'codegen':
        classify = codegen_owner
    counts = inventory(args.kernel, classify)
    for key, n in counts.most_common():
        print(f'{n:9d} {n / 1024:8.1f} KiB  {key}')
    if args.view != 'modules':
        prefix = 'VM: ' if args.view == 'scope' else 'litebox_'
        subtotal = sum(n for key, n in counts.items() if key.startswith(prefix))
        print(f'{subtotal:9d} {subtotal / 1024:8.1f} KiB  selected subtotal')
    print(f'{sum(counts.values()):9d} {sum(counts.values()) / 1024:8.1f} KiB  total .text')
