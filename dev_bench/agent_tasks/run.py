#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Compare the same checked-out sources on the stacked rootfs and a read-only share."""
import argparse
from contextlib import contextmanager, nullcontext
import importlib.util
import json
import os
from pathlib import Path
import py_compile
import re
import resource
import shutil
import subprocess as sp
import sys
import tarfile
from tempfile import TemporaryDirectory
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent / 'virtio_net'))
from passt import running

RELEASE = ROOT / 'target/x86_64-unknown-none/release'
IMAGES = ROOT / 'target/vm_userland/x86_64-unknown-none/release'


def fixture(path):
    # Never export the developer's working tree or its .git metadata.
    rev = sp.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
    names = sp.check_output(['git', 'ls-tree', '-r', '--name-only', rev, '--',
                             'litebox/src', 'litebox_shim_linux/src', 'litebox_broker_core/src'],
                            cwd=ROOT, text=True).splitlines()
    sources = [name for name in names if name.endswith('.rs')]
    for name in sources:
        dest = path / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(sp.check_output(['git', 'show', f'{rev}:{name}'], cwd=ROOT))
    env = dict(PATH=os.environ['PATH'], HOME=str(path.parent), GIT_CONFIG_NOSYSTEM='1')

    def git(*args):
        sp.run(['git', *args], cwd=path, env=env, check=True)

    git('init', '-q', '--template=')
    (path / 'README').write_text('original\n')
    git('add', '.')
    git('-c', 'user.name=Benchmark', '-c', 'user.email=bench@example.invalid', 'commit', '-qm', 'fixture')
    (path / 'README').write_text('edited\n')
    matches = sorted(name for name in sources if name.startswith('litebox/') and b'pub fn ' in (path / name).read_bytes())
    return rev, len(sources), matches


def commands(matches):
    return {'shell': ['shell-ok'], 'python': ['["edited"]'], 'startup': ['python-ok'],
            'git': [' M README'], 'search': matches}


def rootfs(work, source, bytecode, selections=()):
    if bytecode and not Path(sys.executable).samefile('/usr/bin/python3'):
        raise SystemExit('use /usr/bin/python3 to match the guest interpreter')
    sp.run(['cc', '-static', '-O2', '-Wall', '-Wextra', HERE / 'tasks.c', '-o', work / 'tasks'], check=True)
    bins = ['/usr/bin/git', '/usr/bin/python3', '/usr/bin/rg', '/bin/sh']
    libs = sp.check_output(['ldd', *bins], text=True)
    files = set(re.findall(r'(/[^\s]+) \(0x', libs)) | set(bins)
    version = Path('/usr/bin/python3').resolve().name
    stdlib = Path('/usr/lib') / version
    with tarfile.open(work / 'rootfs.tar', 'w', format=tarfile.USTAR_FORMAT, dereference=True) as tar:
        for file in sorted(files):
            src = Path(file)
            if src.name in ('libc.so.6', 'ld-linux-x86-64.so.2'):
                rewritten = work / src.name
                sp.run([ROOT / 'target/release/litebox_syscall_rewriter', src, '-o', rewritten], check=True)
                src = rewritten
            tar.add(src, file.lstrip('/'))
        tar.add(stdlib / 'lib-dynload', str(stdlib / 'lib-dynload').lstrip('/'), recursive=False)
        for module in ('*.py', 'encodings/*.py', 're/*.py', 'json/*.py', 'collections/*.py', 'urllib/*.py'):
            for p in sorted(stdlib.glob(module)):
                tar.add(p, str(p).lstrip('/'))
                if bytecode:
                    # Build from the exact packaged source, not the host's cache.
                    target = importlib.util.cache_from_source(str(p)).lstrip('/')
                    py_compile.compile(str(p), cfile=str(work / target), doraise=True,
                                       invalidation_mode=py_compile.PycInvalidationMode.CHECKED_HASH)
                    tar.add(work / target, target)
        for device in ('console', 'vsock', 'net', 'fs'):
            tar.add(IMAGES / f'virtio-{device}', f'.litebox/drivers/virtio-{device}.elf')
        if source is not None:
            tar.add(source, 'source')
        tar.add(work / 'tasks', 'tasks')
        for mode in ('mounted', 'embedded'):
            for name in selections or (None,):
                entry = tarfile.TarInfo(f'{mode}-{name}' if name else mode)
                entry.type = tarfile.SYMTYPE
                entry.linkname = 'tasks'
                tar.addfile(entry)


def payload(work, mode, root, writable=False):
    with tarfile.open(work / f'{mode}.tar', 'w', format=tarfile.USTAR_FORMAT) as tar:
        tar.add(IMAGES / 'litebox_runner_linux_on_vm_userland', 'linux-runner.elf')
        tar.add(root, 'rootfs.tar')
        if mode == 'mounted':
            access = b'rw' if writable else b'ro'
            (work / 'binds').write_bytes(b'bench\0/\0/workspace\0' + access + b'\0')
            tar.add(work / 'binds', 'binds')


@contextmanager
def share(work, source):
    sock = work / 'fs.sock'
    sock.unlink(missing_ok=True)
    cmd = [shutil.which('virtiofsd') or '/usr/libexec/virtiofsd', '--sandbox=none',
           f'--shared-dir={source}', f'--socket-path={sock}']
    with running(cmd, stderr=sp.DEVNULL) as daemon:
        deadline = time.monotonic() + 10
        while not sock.is_socket():
            if daemon.poll() is not None or time.monotonic() > deadline:
                raise RuntimeError('virtiofsd failed')
            time.sleep(.001)
        yield


def child_cpu():
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


def boot(work, mode, cpus, expected, selection=None):
    init = f'{mode}-{selection}' if selection else mode
    serial, output = work / 'serial', work / 'output'
    for file in (serial, output):
        file.unlink(missing_ok=True)
    args = ['cloud-hypervisor', '--kernel', RELEASE / 'litebox_runner_vm_kernel',
            '--initramfs', work / f'{mode}.tar', '--cmdline', f'litebox.log=info litebox.init=/{init}',
            '--cpus', f'boot={cpus}', '--memory', 'size=512M,shared=on', '--serial', f'file={serial}',
            '--console', f'file={output}']
    if mode == 'mounted':
        args += ['--fs', f'tag=bench,socket={work}/fs.sock']
    before = child_cpu()
    start = time.monotonic()
    try:
        result = sp.run(args, stdin=sp.DEVNULL, capture_output=True, timeout=60)
    except sp.TimeoutExpired:
        result = sp.CompletedProcess(args, -1, stderr=b'VM timed out')
    elapsed = time.monotonic() - start
    cpu = child_cpu() - before
    log = serial.read_text(errors='replace') if serial.exists() else ''
    text = output.read_text(errors='replace') if output.exists() else ''
    drivers = sorted(re.findall(r'loaded virtio-(\w+)\.elf', log))
    tasks = []
    for name, body, ns, status in re.findall(r'^BEGIN (\w+)\n(.*?)^END \1 (\d+) (\d+)$', text, re.M | re.S):
        tasks.append(dict(name=name, ms=int(ns) / 1e6, status=int(status),
                          correct=sorted(body.splitlines()) == expected.get(name)))
    passes = {None: 2, 'repeat': 3}.get(selection, 1)
    slices = re.search(r'\[litebox\] slices run per CPU: (\[[0-9, ]*\])', log)
    valid = (slices is not None and len(json.loads(slices[1])) == cpus and
             not result.returncode and '[litebox] exit: success' in log and
             '[litebox] init exit status: exited 0' in log and
             drivers == (['console', 'fs'] if mode == 'mounted' else ['console']) and
             [t['name'] for t in tasks] == list(expected) * passes and
             all(t['correct'] and not t['status'] for t in tasks))
    row = dict(mode=mode, cpus=cpus, wall_ms=elapsed * 1000, vmm_cpu_ms=cpu * 1000,
               drivers=drivers, tasks=tasks, valid=valid)
    if not valid:
        row.update(console=text, serial=log, stderr=result.stderr.decode(errors='replace'))
    return row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cpus', nargs='+', type=int, default=[1, 4])
    parser.add_argument('--rounds', type=int, default=3)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--bytecode', action='store_true', help='include checked-hash Python bytecode')
    opts = parser.parse_args()
    if min(opts.rounds, *opts.cpus) < 1:
        parser.error('rounds and CPU counts must be positive')
    rows = []
    with TemporaryDirectory(dir='/tmp') as tmp:
        work = Path(tmp)
        source = work / 'source'
        rev, count, matches = fixture(source)
        expected = commands(matches)
        rootfs(work, source, opts.bytecode)
        for mode in ('mounted', 'embedded'):
            payload(work, mode, work / 'rootfs.tar')
        root_bytes = (work / 'rootfs.tar').stat().st_size
        for cpus in opts.cpus:
            for i in range(opts.rounds):
                for mode in (('embedded', 'mounted') if i % 2 == 0 else ('mounted', 'embedded')):
                    start = child_cpu()
                    with share(work, source) if mode == 'mounted' else nullcontext():
                        row = boot(work, mode, cpus, expected)
                    row.update(revision=rev, sources=count, matches=len(matches), round=i + 1,
                               expected_rows=len(opts.cpus) * opts.rounds * 2,
                               bytecode=opts.bytecode, root_bytes=root_bytes,
                               total_cpu_ms=(child_cpu() - start) * 1000)
                    rows.append(row)
                    opts.output.write_text(json.dumps(rows, indent=2))
                    print(cpus, i + 1, mode, row['valid'], round(row['wall_ms']),
                          [round(t['ms'], 2) for t in row['tasks']], flush=True)
    return int(any(not r['valid'] for r in rows))


if __name__ == '__main__':
    sys.exit(main())
