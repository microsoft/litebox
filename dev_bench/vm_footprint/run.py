#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Cloud Hypervisor stacked-VM driver checks and footprint matrix (Linux)."""

import argparse
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'virtio_net'))
import passt

DRIVERS = ('console', 'vsock', 'fs', 'net')
CASES = ('bare', 'offline', 'service', 'workspace', 'idle', 'loopback', 'console', 'vsock', 'fs', 'net', 'all')
CHECK_CASES = ('idle', 'loopback', *DRIVERS, 'all', 'shared', 'separate')
SAMPLE = re.compile(r'\[sample\] (\d+) (\d+) (\d+) (\d+)')


def package(work, images, port, bundle, *, check_drivers=False):
    flags = ['-DCHECK_DRIVERS'] if check_drivers else []
    subprocess.run([os.getenv('CC', 'cc'), '-static', '-O2', '-Wall', '-Wextra',
                    *flags, f'-DPORT={port}', HERE / 'guest.c', '-o', work / 'guest'], check=True)
    cases = CHECK_CASES if check_drivers else CASES
    with tarfile.open(work / 'rootfs.tar', 'w', format=tarfile.USTAR_FORMAT) as root:
        root.add(work / 'guest', 'guest')
        for case in cases:
            entry = tarfile.TarInfo(case)
            entry.type = tarfile.SYMTYPE
            entry.linkname = 'guest'
            root.addfile(entry)
        if bundle:
            for dev in DRIVERS:
                root.add(images / f'virtio-{dev}', f'.litebox/drivers/virtio-{dev}.elf')
    (work / 'policy').write_text(f'egress tcp 10.0.2.1/32:{port}\n')
    mounts = {'none': b'', 'one': b'bench\0/\0/mnt/host\0ro\0'}
    if check_drivers:
        for case, tag in [('shared', b'bench'), ('separate', b'other')]:
            mounts[case] = b'bench\0/a\0/first\0ro\0' + tag + b'\0/b\0/second\0ro\0'
    for mount, binds in mounts.items():
        with tarfile.open(work / f'payload-{mount}.tar', 'w', format=tarfile.USTAR_FORMAT) as tar:
            tar.add(images / 'litebox_runner_linux_on_vm_userland', 'linux-runner.elf')
            tar.add(work / 'rootfs.tar', 'rootfs.tar')
            tar.add(work / 'policy', 'policy')
            if binds:
                (work / 'binds').write_bytes(binds)
                tar.add(work / 'binds', 'binds')


def memory(pid):
    proc = Path('/proc') / str(pid)
    try:
        fields = (proc / 'smaps_rollup').read_text()
        return {key.lower() + '_kib': int(value) for key, value in
                re.findall(r'^(Rss|Pss):\s+(\d+)', fields, re.M)}
    except PermissionError:
        # Sandboxed daemons can make detailed accounting inaccessible.
        status = dict(re.findall(r'^(VmRSS|RssAnon|RssFile|RssShmem):\s+(\d+)',
                                 (proc / 'status').read_text(), re.M))
        return {'rss_kib': int(status['VmRSS']), 'pss_kib': None,
                **{key.lower() + '_kib': int(value) for key, value in status.items() if key != 'VmRSS'}}


def cpu(pid):
    # Per-thread CPU runtime in ns, avoiding the 10 ms granularity of stat.
    samples = [int(p.read_text().split()[0]) for p in Path(f'/proc/{pid}/task').glob('*/schedstat')]
    if not samples:
        raise RuntimeError(f'no schedstat for {pid}')
    return sum(samples)


def export(stack, folder, tag, files):
    sock = folder / f'{tag}.sock'
    share = folder / tag
    for name, data in files.items():
        path = share / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    fsd = os.getenv('VIRTIOFSD') or shutil.which('virtiofsd') or '/usr/libexec/virtiofsd'
    log = folder / f'{tag}.log'
    output = stack.enter_context(log.open('w'))
    daemon = stack.enter_context(passt.running(
        [fsd, '--sandbox=none', f'--shared-dir={share}', f'--socket-path={sock}'],
        stdout=output, stderr=subprocess.STDOUT, env=dict(os.environ, RUST_LOG='info')))
    deadline = time.monotonic() + 10
    while 'Waiting for vhost-user socket connection' not in log.read_text():
        if time.monotonic() > deadline or daemon.poll() is not None:
            raise RuntimeError(f'virtiofsd failed to start for {tag}: {log.read_text()}')
        time.sleep(0.001)
    return daemon, f'tag={tag},socket={sock}'


def boot(work, listener, kernel, case, cpus, mib, probe, log_level, *, check_drivers=False):
    attached = case != 'bare'
    ethernet = case not in ('bare', 'offline', 'service', 'workspace')
    profiles = {'service': ('vsock',), 'workspace': ('vsock', 'fs'), 'all': DRIVERS,
                'shared': ('fs',), 'separate': ('fs', 'fs')}
    expected = profiles.get(case, (case,) if case in DRIVERS else ())
    mount = 'one' if 'fs' in expected else 'none'
    if case in ('shared', 'separate'):
        mount = case
    result = dict(case=case, cpus=cpus, mib=mib, probe=probe, log_level=log_level)
    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory(dir=work)))
        serial = folder / 'serial'
        console = folder / 'console'
        processes = {}
        peers = []
        args = [os.getenv('CLOUD_HYPERVISOR', 'cloud-hypervisor'), '--kernel', kernel,
                '--initramfs', work / f'payload-{mount}.tar', '--cmdline',
                f'litebox.log={log_level} litebox.init=/{case}', '--cpus', f'boot={cpus}',
                '--memory', f'size={mib}M,shared=on', '--serial', f'file={serial}',
                '--console', f'file={console}' if attached else 'off']
        start = time.monotonic()
        if attached:
            uds = folder / 'vsock'
            vsock = stack.enter_context(socket.socket(socket.AF_UNIX))
            vsock.bind(f'{uds}_3100')
            vsock.listen(1)
            args += ['--vsock', f'cid=3,socket={uds}']
            if ethernet:
                processes['passt'], net = stack.enter_context(passt.device(folder))
                args += net
            if 'vsock' in expected:
                peers.append(vsock)
            if 'net' in expected:
                peers.append(listener)
        if check_drivers:
            # Identical hardware even for idle boots. An unbound tag must stay dormant.
            _, first = export(stack, folder, 'bench', {'sample': b'x', 'a/sample': b'a', 'b/sample': b'b'})
            _, second = export(stack, folder, 'other', {'b/sample': b'c'})
            args += ['--fs', first, second]
        elif mount == 'one':
            processes['fs'], device = export(stack, folder, 'bench', {'sample': b'x'})
            args += ['--fs', device]
        launch = time.monotonic()
        vm = processes['vmm'] = stack.enter_context(passt.running(args, stdin=subprocess.DEVNULL))
        if probe:
            while True:
                text = serial.read_text() if serial.exists() else ''
                samples = SAMPLE.findall(text)
                if samples:
                    ready = time.monotonic()
                    break
                if vm.poll() is not None or time.monotonic() - launch > 5:
                    raise RuntimeError('no guest marker: ' + text)
                time.sleep(0.0005)
            result.update(launch_ms=(ready-launch)*1000, setup_ms=(launch-start)*1000)
        timeout = 30 if check_drivers else 5
        for server in peers:
            server.settimeout(timeout)
            conn, _ = server.accept()
            stack.enter_context(conn)
            conn.settimeout(timeout)
            if conn.recv(1) != b'x':
                raise RuntimeError('missing guest byte')
            conn.sendall(b'x')
        if probe:
            # Do not accidentally measure startup on a slow or loaded host.
            while len(SAMPLE.findall(serial.read_text())) < 3:
                if vm.poll() is not None or time.monotonic() - launch > 10:
                    raise RuntimeError('missing steady-state marker: ' + serial.read_text())
                time.sleep(0.005)
        if not check_drivers:
            # Include neither marker processing nor the final wakeup in the sample.
            time.sleep(0.15 if probe else 0.30)
            sample_start = time.monotonic()
            if vm.poll() is not None:
                raise RuntimeError('early VM exit: ' + serial.read_text())
            result['memory'] = {name: memory(proc.pid) for name, proc in processes.items()}
            before = {name: cpu(proc.pid) for name, proc in processes.items()}
            idle = time.monotonic_ns()
            time.sleep(0.4)
            elapsed = time.monotonic_ns() - idle
            result['idle_cpu_pct'] = {name: 100*(cpu(proc.pid)-before[name])/elapsed
                                      for name, proc in processes.items()}
            if any(value < 0 for value in result['idle_cpu_pct'].values()):
                raise RuntimeError('a measured thread exited during the idle interval')
        # Popen.wait(timeout=...) can sleep 50 ms past the measured exit.
        deadline = time.monotonic() + timeout
        while (status := vm.poll()) is None:
            if time.monotonic() >= deadline:
                raise subprocess.TimeoutExpired(vm.args, timeout)
            time.sleep(0.001)
        exited = time.monotonic()
        # Stock kernels have no marker. If less than guest.c's final 800 ms
        # sleep remained at sampling, that sleep had necessarily started.
        if not check_drivers and not probe and exited - sample_start >= 0.8:
            raise RuntimeError('cannot confirm steady state at sampling; rerun with --probe')
        result['wall_ms'] = (exited-launch)*1000
        text = serial.read_text()
        loaded = re.findall(r'\[litebox\] loaded virtio-(\w+)\.elf', text)
        if (status or '[litebox] exit: success' not in text or '[litebox] init exit status: exited 0' not in text
                or '[litebox] PANIC' in text or text.count('Hello from LiteBox!') > 1
                or sorted(loaded) != sorted(expected)):
            raise RuntimeError(f'{case}: expected {expected}, loaded {loaded}\n{text}')
        slices = re.search(r'\[litebox\] slices run per CPU: (\[[0-9, ]*\])', text)
        if not slices or len(json.loads(slices[1])) != cpus:
            raise RuntimeError(f'{case}: expected {cpus} online CPUs\n{text}')
        if check_drivers:
            started = re.findall(r'\[litebox\] ring-3 virtio-(\w+) driver started', text)
            if sorted(started) != sorted(expected):
                raise RuntimeError(f'{case}: expected {expected}, started {started}\n{text}')
            result['started'] = started
        if attached and console.read_bytes() != (b'x' if 'console' in expected else b''):
            raise RuntimeError(f'{case}: console output mismatch')
        result['loaded'] = loaded
        if probe:
            samples = [tuple(map(int, fields)) for fields in SAMPLE.findall(text)]
            if len(samples) != 3 or any(abs(end-now-length*1000000) > 5000000
                                        for (now, end, _, _), length in zip(samples, (20, 30, 800))):
                raise RuntimeError(text)
            from timeline import parse
            result['timeline_ns'] = parse(text)
            first, action, last = samples
            result.update(guest_ready_ns=first[0], action_us=(action[0]-first[1])/1000,
                          ready_heap=first[2], ready_pages=first[3], heap=last[2], pages=last[3])
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel', type=Path, required=True)
    parser.add_argument('--images', type=Path, default=HERE.parents[1] / 'target/vm_userland/x86_64-unknown-none/release')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--probe', action='store_true', help='kernel has the measurement patch')
    mode.add_argument('--check-drivers', action='store_true', help='check activation, not resource usage')
    parser.add_argument('--cpus', nargs='+', type=int, default=[1, 4])
    parser.add_argument('--mib', type=int, default=512)
    parser.add_argument('--log-level', choices=('info', 'warn', 'off'), default='info')
    parser.add_argument('--rounds', type=int)
    parser.add_argument('--cases', nargs='+', choices=CASES)
    parser.add_argument('--without-drivers', action='store_true', help='bare control boot only')
    parser.add_argument('--output', type=Path, required=True)
    opts = parser.parse_args()
    if opts.check_drivers and opts.cases:
        parser.error('--check-drivers runs the complete activation matrix, not --cases')
    opts.cases = CHECK_CASES if opts.check_drivers else opts.cases or CASES
    if opts.rounds is None:
        opts.rounds = 1 if opts.check_drivers else 3
    if opts.without_drivers and opts.cases != ['bare']:
        parser.error('--without-drivers requires --cases bare')
    if min(opts.rounds, opts.mib, *opts.cpus) < 1:
        parser.error('rounds, memory and vCPU counts must be positive')
    rows = []
    with tempfile.TemporaryDirectory(dir='/tmp') as folder, socket.create_server(('127.0.0.1', 0)) as listener:
        work = Path(folder)
        package(work, opts.images, listener.getsockname()[1], not opts.without_drivers,
                check_drivers=opts.check_drivers)
        for i in range(opts.rounds):
            for cpus in opts.cpus:
                for case in opts.cases[::1 if i % 2 == 0 else -1]:
                    row = boot(work, listener, opts.kernel, case, cpus, opts.mib, opts.probe, opts.log_level,
                               check_drivers=opts.check_drivers)
                    rows.append(dict(row, round=i+1, bundle=not opts.without_drivers,
                                     rootfs_bytes=(work / 'rootfs.tar').stat().st_size))
                    opts.output.write_text(json.dumps(rows, indent=2) + '\n')
                    print(row, flush=True)


if __name__ == '__main__':
    main()
