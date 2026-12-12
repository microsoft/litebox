# LiteBox runner for the Magnetar zkVM

A [Magnetar] guest image that runs one Linux program under LiteBox, so that
Magnetar can prove the run. The image holds LiteBox with the Linux shim, an
in-image broker that serves a read-only root file system from an embedded tar
archive, and the program to run, which must be a file in that archive. The
platform is `litebox_platform_magnetar`.

Magnetar fixes all code when it generates the proving key, and code cannot be
read as data, so LiteBox cannot load code at run time. The program is
therefore rewritten ahead of time by `litebox_syscall_rewriter`, and the build
places its code, with the rewriter's trampoline, at the start of the image's
text, where it executes in place. The image keeps a readable copy of that
code, from which the platform serves it to the shim's loader as pre-placed
code.

[Magnetar]: https://github.com/microsoft/magnetar

## Building

`dev_tools/build_magnetar_hello.sh` builds the sample program, `app/hello.c`,
packs it as `/bin/hello` into a root file system, and builds the image around
it. It needs `clang` with the RISC-V target, GNU `tar`, `mv` and `realpath`,
and `rustup`. With `--run`, it also runs the image on Magnetar's executor with
`dev_tools/magnetar_run`, printing the console; that tool needs access to the
private Magnetar repository.

To build an image for another program, build the program as described below,
rewrite it, pack it into a tar archive, and build this crate for the Magnetar
target from its directory, which selects the pinned nightly toolchain
(`rust-toolchain.toml`) and `build-std` (`.cargo/config.toml`). That file also
configures the target, but `CARGO_BUILD_TARGET` would override it, so the
example names the target explicitly:

```sh
litebox_syscall_rewriter PROGRAM -o ROOT/bin/program
tar --format=ustar --owner=0 --group=0 --numeric-owner -C ROOT -cf rootfs.tar .
cd litebox_runner_magnetar
LITEBOX_MAGNETAR_ROOTFS=$PWD/../rootfs.tar LITEBOX_MAGNETAR_PROGRAM=/bin/program \
    cargo build --release --target riscv64im-magnetar.json
```

- `LITEBOX_MAGNETAR_ROOTFS` is the path of the root file system tar archive,
  in UTF-8 and without newlines or trailing whitespace, which Cargo cannot
  track. The image embeds a copy of it, which the broker must be able to mount
  (`TarRo`), as the build checks.
- `LITEBOX_MAGNETAR_PROGRAM` is the absolute UTF-8 path of the program in it,
  at most 4096 bytes long and without `..` components: a regular file or a
  hard link to one, reached without symbolic links, outside `/dev`, where the
  image's devices hide the archive's files, and not ending in `/` or `/.`.

The image is `target/riscv64im-magnetar/release/litebox_runner_magnetar`.
The crate is a member of the workspace but not a default member, as it only
builds for Magnetar. The build scripts pass paths in the target directory to
Cargo in lines of UTF-8, so its path must be UTF-8 without newlines.

## Programs

A program must be a static RV64IM Linux ELF executable without compressed
instructions, rewritten by `litebox_syscall_rewriter`. The rewriter finds the
code by the program's RISC-V ELF mapping symbols (`$x` and `$d`), so the
program must not be stripped before it is rewritten. The program must have:

- one executable `PT_LOAD` segment, not writable, whose file and memory
  sizes are equal, which holds the entry point, and which starts at or
  after `0x42000000`. The segment and
  the trampoline that the rewriter appends after the program's end must lie
  within the first 2 MiB from there (`XIP_WINDOW_BYTES`);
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

`app/hello.ld` links such a program: its headers and read-only data come
first in task RAM, then its writable data, and its code last, at
`0x42000000`, so that the rewriter places the trampoline right after it.

The program's code counts toward Magnetar's limit of 2^19 instructions in an
image.

## Running

The program runs as the only process, with one thread, as user and group 0,
which have no override of the archive's permissions: the program must be
readable, and each directory on its path searchable, with the permissions that
apply to them, which archiving as above makes the owner's. Its only argument
is its path, its environment is `PATH=/bin`, its standard input is empty, and
its clock starts at the Unix epoch and advances only with the program's
progress.

Standard output and standard error go to an in-image console, which the host
can read from the run's final memory: `LITEBOX_CONSOLE_LEN` is a
little-endian `u64` holding its length, and `LITEBOX_CONSOLE_BYTES` its
bytes. The console holds the first 64 KiB written to either stream,
including the runner's own messages, and drops the rest, while the output
frame attests all of standard output.

When the program exits, the image halts with an output frame, which the proof
attests: a little-endian `u32` payload length, 44, and the payload:

| Offset | Bytes | Field                                    |
| -----: | ----: | ---------------------------------------- |
|      0 |     4 | exit status, little-endian `u32`         |
|      4 |     8 | standard output length, little-endian    |
|     12 |    32 | SHA-256 of standard output               |

The exit status is as a shell reports it: the exit code, or 128 plus the
number of the signal that killed the program. If the program cannot be
started, the status is 127 and the reason is on the console.

## Limitations

- The program is not isolated from LiteBox: it shares the address space and
  could corrupt it, so it must be trusted not to.
- One thread: `clone` of threads fails, and a wait with neither a timeout nor
  an armed timer (such as `alarm`'s) that has yet to wake it panics, as a
  deadlock, since only another thread could end it. Other waits end at their
  timeout or the next timer deadline on the virtual clock, whichever is
  earlier.
- Signal handlers cannot run: the shim maps code for their return at run
  time, which Magnetar cannot execute.
- Resuming the program anywhere but at the return site of its last syscall
  clobbers its `t0` with the pc, since Magnetar code can only jump to an
  arbitrary address through a register, and the program owns every other.
  That happens, for example, when a direct `rt_sigreturn` restores a context,
  or when the shim resumes at the return site of an earlier syscall.
- Time and randomness are deterministic; the randomness is not secret.
- Freed task RAM stays readable, as Magnetar has no MMU.
- Page protections are not enforced, for the same reason: the program, and
  syscalls on its behalf, can read and write any mapped page of task RAM
  whatever its protection. For example, `clock_gettime` into a `PROT_READ`
  page writes it rather than failing with `EFAULT`.
- The image runs one program, fixed at build time.
