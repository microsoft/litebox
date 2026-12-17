# LiteBox runner for the Magnetar zkVM

The library of a [Magnetar] guest image that runs one Linux program under
LiteBox, so that Magnetar can prove the run. The image holds LiteBox with the
Linux shim, an in-image broker that serves a read-only root file system from an
embedded tar archive, and the program to run, which must be a file in that
archive. The platform is `litebox_platform_magnetar`.

Magnetar fixes all code when it generates the proving key, and code cannot be
read as data, so LiteBox cannot load code at run time. The program is
therefore rewritten ahead of time by `litebox_syscall_rewriter`, and
`dev_tools/magnetar_pack`, which links the image, places its code, with the
rewriter's trampoline, at the start of the image's text, where it executes in
place. The image keeps a readable copy of that
code, from which the platform serves it to the shim's loader as pre-placed
code.

[Magnetar]: https://github.com/microsoft/magnetar

## Building

`dev_tools/build_magnetar_hello.sh` builds an image of the sample program,
`dev_tools/magnetar_pack/tests/hello.c`, packed as `/bin/hello`, and writes it
to `magnetar/image` in the Cargo target directory (`target` unless
`CARGO_TARGET_DIR` is set). It needs `clang` with the RISC-V target, GNU
`tar`, `mv` and `realpath`, and `rustup`. With `--run`, it also runs the image
on Magnetar's executor with `dev_tools/magnetar_run`, printing the console,
and passes any further arguments to that tool, such as `--prove` to prove
the run and verify the proof; that tool needs access to the private Magnetar
repository.

The crate is a member of the workspace but not a default member, as it only
builds for Magnetar; elsewhere it is empty.

To pack your own program: this crate is a static library that holds no program,
which `dev_tools/magnetar_pack` links with one into an image. Build the library
for the Magnetar target from this directory, which selects the pinned nightly
toolchain (`rust-toolchain.toml`) and `build-std` (`.cargo/config.toml`).
`.cargo/config.toml` also sets the target, but `CARGO_BUILD_TARGET` would
override it, so the example names the target explicitly. Then build the program
as described below, rewrite it, pack it into a tar archive, and link the image:

```sh
cd litebox_runner_magnetar
cargo build --release --target riscv64im-magnetar.json
cd ..
mkdir -p ROOT/bin
cargo run --release -p litebox_syscall_rewriter -- PROGRAM -o ROOT/bin/program
tar --format=ustar --owner=1000 --group=1000 --numeric-owner -C ROOT -cf rootfs.tar .
cargo run --release -p magnetar_pack -- \
    --runner target/riscv64im-magnetar/release/liblitebox_runner_magnetar.a \
    --rootfs rootfs.tar --program /bin/program -o image
```

`magnetar_pack` checks that the broker can mount the archive (`TarRo`) and
that the program's code fits the image's layout for executing in place, but
not that Magnetar accepts its instructions, which `magnetar_run` checks. It
links with the host Rust toolchain's `rust-lld` unless given `--lld`. With
`--program`, the program runs with its path and any arguments after `--` as
its arguments, `PATH=/bin` as its environment, and `/` as its working
directory. `magnetar_pack` finds the program's file as the image will at
run time: with the broker's resolver, as the program's user (see Running),
and with the image's devices mounted at `/dev` over the archive's files. The
program's path must:

- be absolute UTF-8 and at most 4096 bytes long;
- name a regular file, or a hard link to one, that the program's user can
  read, following at most 40 symbolic links, through directories that it can
  search, and not in `/dev`.

### From an OCI image

`litebox_packager` makes such an archive from an OCI image for
`linux/riscv64`, from a registry (`--oci-image`) or an OCI image layout
archive (`--oci-archive`), such as `docker buildx build --platform
linux/riscv64 --output type=oci,dest=image.oci.tar .` writes with a builder
that exports OCI images, or `buildah push IMAGE oci-archive:image.oci.tar`.
It merges the image's layers, rewrites its executable ELF files for the
target architecture (warning about, and keeping as they are, any that it
cannot rewrite; other files, such as scripts or ELF files for other
architectures, are kept as they are without a warning), and stores the
image's configuration as `litebox/config.json`:

```sh
cargo run --release -p litebox_packager -- \
    --oci-archive image.oci.tar --target-arch riscv64 -o rootfs.tar
cargo run --release -p magnetar_pack -- \
    --runner target/riscv64im-magnetar/release/liblitebox_runner_magnetar.a \
    --rootfs rootfs.tar -o image
```

Without `--program`, the image runs the program as Docker would run the OCI
image, by that configuration. Its user must be unset or root (`0` or `root`,
and its group, if given, also `0` or `root`); user 1000, which owns every file
of the archive, stands in for root (see Running):

- the arguments are the entrypoint, unless it is one empty string, which
  Docker reads as none, then the command, or instead of the command any
  arguments after `--`;
- the environment is the image's as Docker gives it: the last variable of
  each name, then Docker's
  `PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin` if the
  image sets no `PATH`, and no entry without `=` (one that names `PATH` or
  `HOSTNAME` unsets it). Docker's `HOSTNAME` and runc's `HOME` are not
  added, but the image's own `HOSTNAME` or `HOME` is kept;
- the working directory is the image's, or `/`, and must be an absolute path
  to a directory;
- the program is the first argument, found as `execvp` finds it: if it holds
  a `/`, that path, from the working directory if relative; otherwise the
  first regular file of that name in the directories of `PATH` that the
  program's user may execute, by the execute permission of the file's owner,
  group or others, whichever the user is. As for `execvp`, but unlike runc,
  an empty directory in `PATH`, or an empty `PATH`, means the working
  directory; as for runc, but unlike `execvp`, with `PATH` unset only a name
  holding a `/` is found. Its path must then be as above.

The program that the image runs must already be built as Programs describes,
which the stripped RV64GC programs of stock `linux/riscv64` images are not:
`litebox_packager` rewrites programs but does not convert them.

The image runs that program only: a shell, for example, can run only the
commands that it runs within its own process, such as its builtins and, in
BusyBox's ash built with `FEATURE_SH_STANDALONE`, some applets; any other
command needs `fork` or `execve` (see Limitations).

## Programs

A program must be a static, non-PIE RV64IM Linux executable (`ET_EXEC`,
without `PT_INTERP` or `PT_DYNAMIC`) without compressed instructions,
rewritten by `litebox_syscall_rewriter`. The rewriter finds the code by the
program's RISC-V ELF mapping symbols (`$x` and `$d`), so the program must
not be stripped before it is rewritten. `gp` belongs to LiteBox:
the rewriter turns a computation into `gp`, such as the startup code's
`lla gp`, into a NOP and refuses any other use of `gp`, so the program must be
linked without gp relaxation (GNU ld relaxes gp unless given `--no-relax-gp`
or `--no-relax`, and LLD only with `--relax-gp`). The program must have:

- one executable `PT_LOAD` segment, not writable, whose file and memory
  sizes are equal and a whole number of pages, which holds the entry point,
  and which starts on a page boundary at or after `0x42000000`, since the
  loader compares whole pages of the code with the file. The segment and
  the trampoline that the rewriter appends after the program's end must end
  by `0x42200000`, 2 MiB past `0x42000000` (`XIP_WINDOW_BYTES`), and both
  the jump from each syscall site to its gate in the trampoline and the
  gate's jump back must be within reach of a `jal` (±1 MiB), as the rewriter
  requires;
- all other `PT_LOAD` segments, with their zero-filled parts, in task RAM,
  `0x02000000` to `0x03fff000`;
- in every word of the executable segment, including padding and
  unreachable code, an instruction that Magnetar's key generation accepts:
  an uncompressed RV64IM instruction or `unimp`, but not `ebreak`, another
  CSR instruction, `fence.i` or one of another extension, nor a load, jump,
  multiplication, division or remainder that writes `sp`, such as
  `ld sp, 0(a0)` in a `longjmp`, which must instead load into another
  register and move it, as `ld t0, 0(a0); mv sp, t0` does.

Magnetar also stops a run at what key generation cannot detect: a load or store
whose address is not a multiple of its size (one not naturally aligned), and a
write to `sp` of a value below 64 or at or above 64 MiB (`0x4000000`),
the end of the image's memory, even by `mv sp, zero`. Compilers keep accesses
aligned for RV64IM unless told that misaligned ones are supported, but not
those through misaligned pointers.

Task RAM also holds the program's 8 MiB stack, its heap and its other
mappings, so its segments must leave room for them.

`dev_tools/magnetar_pack/tests/hello.ld` links such a program: its headers
and read-only data come first in task RAM, then its writable data, and its
code last, at `0x42000000`, padded to a page boundary with `jal x0, 0`, so
that the rewriter places the trampoline right after it.

Everything from `0x42000000` to the end of the last page of the program's
code and trampoline, including the `jal x0, 0` fill before the program's
segment, counts toward Magnetar's limit of 2^19 instructions in an image,
which it shares with LiteBox's own code, so the segment is best placed at
`0x42000000`, as `hello.ld` does.

## Running

The program runs as the only process, with one thread, as user and group
1000, which own every file of an archive that `litebox_packager` makes or
that is archived as above, so the owner's permissions apply: the program must
be readable, and each directory on its path searchable, by its owner. Its
arguments, environment and working directory are those that `magnetar_pack`
packed (see Building), its standard input is empty, and its clock is virtual:
it starts at the Unix epoch, each reading advances it by 1 µs, and blocking
advances it to when the program wakes.

Standard output and standard error go to an in-image console, which the host
can read from the run's final memory: `LITEBOX_CONSOLE_LEN` is a
little-endian `u64` holding its length, and `LITEBOX_CONSOLE_BYTES` its
bytes. The console holds the first 64 KiB written to either stream,
including the runner's own messages, and drops the rest, while the output
frame attests all of standard output.

When the program exits, the image halts with an output frame, which the proof
attests: a little-endian `u32` payload length, 44, then the payload, then
zeros to the end of the 112-byte frame. The payload's fields, at offsets from
its start, are:

| Offset | Bytes | Field                                       |
| -----: | ----: | ------------------------------------------- |
|      0 |     4 | exit status, little-endian `u32`            |
|      4 |     8 | standard output length, little-endian `u64` |
|     12 |    32 | SHA-256 of standard output                  |

The exit status is as a shell reports it: the exit code, or 128 plus the
number of the signal that killed the program. If the program cannot be
started, the status is 127 and the reason is on the console.

If LiteBox panics, for example at a deadlock (see below), the image instead
halts without an output frame and with its panic word set, so the run cannot
be proven. The console holds the panic message, or as much of it as fits.

## Limitations

- The program is not isolated from LiteBox: it shares the address space and
  could corrupt it, so it must be trusted not to.
- One thread: `clone` of threads fails, and a wait with neither a timeout nor
  an armed timer (such as `alarm`'s) that has yet to wake it panics, as a
  deadlock, since only another thread could end it. Other waits advance the
  virtual clock to their timeout or the next timer deadline, whichever is
  earlier; the timer's signal may end the wait, and otherwise it continues.
- Signal handlers cannot run: the shim maps code for their return at run
  time, which Magnetar cannot execute.
- Resuming the program anywhere but at the return site of its last syscall,
  or at that syscall to restart it, clobbers its `t0` with the pc, since
  Magnetar code can only jump to an arbitrary address through a register,
  and the program owns every other.
  That happens, for example, when a direct `rt_sigreturn` restores a context,
  or when the shim resumes at the return site of an earlier syscall.
- Time and randomness are deterministic; the randomness is not secret.
- `brk` cannot grow the heap, which starts at the end of the program's
  image, after its trampoline, where the code window has nothing to
  allocate. Allocators fall back to `mmap`, as musl's does.
- Freed task RAM stays readable, as Magnetar has no MMU.
- Page protections are not enforced, for the same reason: the program, and
  syscalls on its behalf, can read and write any mapped page of task RAM
  whatever its protection. For example, `clock_gettime` into a `PROT_READ`
  page writes it rather than failing with `EFAULT`.
- The image runs one program, fixed when the image is linked, and cannot
  create processes: `fork` fails, as the in-image broker cannot start a child,
  and `execve` of another program panics, as LiteBox finds that it cannot
  load the program's code only after releasing the calling program's memory.
- No network: creating a network socket fails, as the in-image broker has no
  host network. Unix sockets work.
