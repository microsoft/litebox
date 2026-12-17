#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""One private vsock transport and host peer per benchmark boot."""

from contextlib import contextmanager, nullcontext
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory
import time


@contextmanager
def running(cmd, **kwargs):
    with subprocess.Popen(cmd, **kwargs) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                child.kill()


@contextmanager
def qemu_backend(folder, uds):
    vhost = str(folder / "vhost")
    cmd = [os.getenv("VHOST_DEVICE_VSOCK", "vhost-device-vsock"),
           "--guest-cid", "3", "--socket", vhost, "--uds-path", uds]
    with running(cmd) as daemon, socket.socket(socket.AF_UNIX) as sock:
        # Pass the first successful connection to QEMU: a readiness
        # probe would use up the backend's only vhost-user session.
        deadline = time.monotonic() + 10
        while True:
            try:
                sock.connect(vhost)
                break
            except (FileNotFoundError, ConnectionRefusedError):
                if daemon.poll() is not None or time.monotonic() > deadline:
                    raise
                time.sleep(0.02)
        fd = sock.fileno()
        yield [
            "-object", "memory-backend-memfd,id=mem,size=2048M,share=on",
            "-machine", "memory-backend=mem",
            "-chardev", f"socket,id=vhost-vsock,fd={fd}",
            "-device", "vhost-user-vsock-pci,chardev=vhost-vsock,disable-legacy=on",
        ], (fd,)


@contextmanager
def backend(work, vmm):
    with TemporaryDirectory(dir=work) as folder, socket.socket(socket.AF_UNIX) as listener:
        uds = str(Path(folder) / "vsock")
        listener.bind(f"{uds}_3100")
        listener.listen(8)
        if vmm == "cloud-hypervisor":
            # The VMM serves the hybrid Unix socket directly, with no daemon.
            transport = nullcontext((["--vsock", f"cid=3,socket={uds}"], ()))
        else:
            transport = qemu_backend(Path(folder), uds)
        with transport as args, running([work / "bench", "peer"], stdin=listener) as peer:
            yield args
            if peer.wait(timeout=5) != 0:
                raise RuntimeError("vsock peer failed")
