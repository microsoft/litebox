#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""Cloud Hypervisor vhost-user network, matching the containerd shim."""

from contextlib import contextmanager
import os
from pathlib import Path
import resource
import signal
import subprocess
from tempfile import TemporaryDirectory
import time


def child_cpu():
    # Only reaped children contribute. Wait for the VMM, peer and daemon in
    # sequence so that even a daemon exiting at disconnect is counted once.
    usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    return usage.ru_utime + usage.ru_stime


@contextmanager
def running(command, **kwargs):
    with subprocess.Popen(command, **kwargs) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()


@contextmanager
def device(work):
    with TemporaryDirectory(dir=work) as directory:
        path = Path(directory) / 'net'
        cmd = [os.getenv('PASST', os.getenv('LITEBOX_PASST', 'passt')),
               '--vhost-user', '--foreground', '--quiet', '--socket', path,
               '--ipv4-only', '--address', '10.0.2.15', '--netmask', '24',
               '--gateway', '10.0.2.1', '--map-host-loopback', '10.0.2.1',
               '--no-dhcp', '--no-ndp', '--no-ra', '--dns', 'none']
        with running(cmd, stdin=subprocess.DEVNULL) as daemon:
            deadline = time.monotonic() + 5
            while not path.is_socket():
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError(f'passt socket unavailable (status {daemon.returncode})')
                time.sleep(0.01)
            yield daemon, ['--net', f'vhost_user=true,mac=52:54:00:12:34:56,socket={path}']
            daemon.terminate()
            status = daemon.wait(timeout=5)
            if status not in (0, -signal.SIGTERM):
                raise RuntimeError(f'passt failed: {status}')


@contextmanager
def backend(work, listener, metrics):
    with device(work) as (_, args):
        with running([work / 'bench', 'peer'], stdin=listener) as peer:
            yield args, ()
            before = child_cpu()
            if peer.wait(timeout=5) != 0:
                raise RuntimeError(f'TCP peer failed: {peer.returncode}')
            metrics['peer_cpu_s'] = child_cpu() - before
        before = child_cpu()
    metrics['passt_cpu_s'] = child_cpu() - before
