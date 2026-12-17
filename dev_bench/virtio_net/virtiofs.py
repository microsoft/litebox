#!/usr/bin/env python3

# Copyright (c) Microsoft Corporation.
# Licensed under the MIT license.

"""A private, pre-populated virtio-fs export and virtiofsd per boot."""

from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import time


@contextmanager
def backend(work, vmm):
    daemon = os.getenv("VIRTIOFSD") or shutil.which("virtiofsd") or "/usr/libexec/virtiofsd"
    with TemporaryDirectory(dir=os.getenv("VIRTIOFS_BENCH_DIR", "/dev/shm")) as folder:
        export = Path(folder)
        listing = export / "listing"
        listing.mkdir()
        for index in range(3000):
            (listing / f"f{index:04d}").touch()
        sock = work / "fs.sock"
        sock.unlink(missing_ok=True)
        log = work / "virtiofsd.log"
        cmd = [daemon, f"--socket-path={sock}", f"--shared-dir={export}", "--sandbox=none"]
        with log.open("w") as output, subprocess.Popen(
            cmd, stdout=output, stderr=subprocess.STDOUT, env=dict(os.environ, RUST_LOG="info")
        ) as child:
            try:
                # Don't probe by connecting: the daemon serves a single session.
                deadline = time.monotonic() + 10
                while "Waiting for vhost-user socket connection" not in log.read_text():
                    if child.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError(f"virtiofsd did not start:\n{log.read_text()}")
                    time.sleep(0.02)
                if vmm == "cloud-hypervisor":
                    yield ["--fs", f"tag=bench,socket={sock}"], ()
                else:
                    yield [
                        "-object", "memory-backend-memfd,id=mem,size=2048M,share=on",
                        "-machine", "memory-backend=mem",
                        "-chardev", f"socket,id=vfs,path={sock}",
                        "-device", "vhost-user-fs-pci,chardev=vfs,tag=bench",
                    ], ()
            finally:
                if child.poll() is None:
                    child.kill()
        # Confirm the benchmark used the host export, not an in-guest path.
        with (export / "bulk").open("rb") as bulk:
            block = bytearray(b"\xa5" * 4096)
            for offset in range(0, 64 * 1024 * 1024, len(block)):
                block[:4] = offset.to_bytes(4, "little")
                if bulk.read(len(block)) != block:
                    raise RuntimeError(f"wrong virtio-fs contents at offset {offset}")
            if bulk.read(1) or any(export.glob("tmp*")):
                raise RuntimeError("unexpected files after virtio-fs benchmark")
