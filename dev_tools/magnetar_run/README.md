# magnetar_run

Runs a [Magnetar] zkVM guest image on Magnetar's executor, for developing
`litebox_runner_magnetar`. It checks the image as Magnetar's executor and key
generation do and runs it until it halts. It then reports:

- the rows that the proofs of its chunks cover, which proving cost scales
  with. Each chunk's proof covers its whole trace, including the rows after
  its cut, the point from which the next chunk continues;
- the active rows, which ran the program until it halted, each counted once;
- how the image halted and, on a normal halt, the payload of its output
  frame, or why the frame is malformed;
- optionally, bytes or words from the final memory (such as the runner's
  console), and a profile of the rows by function.

It can also prove the run and verify the proof.

[Magnetar]: https://github.com/microsoft/magnetar

## Building

The tool depends on Magnetar `v0.1.0-alpha`, pinned to a commit of the
private `microsoft/magnetar` repository, so building it needs read access to
that repository. As this access is not available to CI, CI does not build the
tool. Fetching the repository with your git credentials (for example, those
that `gh auth setup-git` configures) needs:

```sh
export CARGO_NET_GIT_FETCH_WITH_CLI=true
```

The crate is its own workspace, with its own `Cargo.lock`, so that Magnetar's
dependencies stay out of LiteBox's workspace. Build it from the repository
root with:

```sh
cargo build --release --manifest-path dev_tools/magnetar_run/Cargo.toml
```

## Usage

`dev_tools/build_magnetar_hello.sh --run` builds the sample image and runs it
with this tool, printing the console. For another runner image:

```sh
cargo run --release --manifest-path dev_tools/magnetar_run/Cargo.toml -- \
    IMAGE --console LITEBOX_CONSOLE_BYTES LITEBOX_CONSOLE_LEN
```

The main options, each given at most once except `--callers`:

- `--console BUFFER LENGTH` prints the bytes at symbol `BUFFER`, as many as
  the `u64` at symbol `LENGTH` holds (at most 1 MiB), from the final memory,
  exactly as they are, after a header line that gives how many it prints and,
  if fewer, the length.
- `--words SYMBOL COUNT` prints `COUNT` `u64` words at symbol `SYMBOL`, at
  most 2^17 (1 MiB).

  Each symbol must have one address in the guest's memory, after its null
  block, by one definition or several at that address, and the bytes must
  lie there too. Definitions of the name without an address there do not
  count, such as a C `static` function in the code, which the final memory
  does not hold, a thread-local variable, or a label in a section that is
  not loaded.
- `--input HEX` sets the payload of Magnetar's public input frame, of at most
  108 bytes, the most that the frame holds. It is not the program's standard
  input: the LiteBox runner does not read it.
- `--rows-log2 N` sets the rows per chunk to 2^N (default 20), which must be
  at least Magnetar's minimum trace length.
- `--sha-blocks N` and `--keccak-blocks N` set the SHA-256 and Keccak blocks
  that a chunk's hash tables hold (default 64 each). Each is at most the
  rows per chunk, as Magnetar's statements of hash calls hold at most a
  block per row, and at most `u32::MAX`, as Magnetar's chunk key requires.
  Magnetar has no default for these: they are limits of the chunk key that
  the prover is set up with (`ChunkLimits`), so set them, with the rows, to
  that key's. A hash call runs in its chunk only if its table has room for its
  blocks and the chunk has a row for each after the call's; otherwise it runs
  in a later chunk, so smaller tables can cut chunks earlier and take more
  rows. A chunk is cut only at the end of a 16-row instance with no hash call
  pending, so the executor fails if a chunk starting at such an end cannot run
  the calls before the next.
- `--max-chunks N` stops after `N` chunks, at least one.
- `--profile N` prints the `N` functions with the most rows, both their own
  rows and those including callees. A function whose name another function
  shares, such as a C `static` function, is shown with its address. Code
  without a function symbol, such as the program that a runner image
  embeds, whose symbols the image does not carry, is shown by pc, or as
  `<unknown>` including callees, and `--callers` cannot name it.
- `--callers F` also attributes the rows of function `F` to its callers,
  with the number of calls from each, and implies `--profile 20` unless
  `--profile` is given; `--callers F --callers G` attributes
  those of `F` and `G` together. A name matches the functions
  with that name or with it as the last components of their path, as
  `memcpy` and `mem::memcpy` match `compiler_builtins::mem::memcpy`, and any
  other function symbol at the same address, such as an alias of it. A
  zero-sized function symbol, such as an assembly label without a size,
  names the function that starts at its address, if any. The caller is
  the function that entered the target functions from other code, by a call
  or a jump; returning into a target from a function it called does not
  enter it again. Calls are jumps that link through `ra` or `t0`, and
  returns are jumps through them to the instruction after a call that has
  not returned yet; other jumps through them, such as the runtime's entry
  into the program, are only jumps.
- `--prove` proves the run, if the image halts normally with a well-formed
  output frame and a zero panic word, and verifies the proof against the
  output payload of the run, with a verifier key built from the image. It
  reports the proof's size, its rows and how long proving and verifying
  took, not counting building the image's prover and verifier keys.
- `--proof FILE` (with `--prove`) writes the proof, once it verifies, to
  `FILE` in Magnetar's canonical encoding.

`--prove` proves the whole run as one proof, whose trace is the fewest rows
that hold the active rows, a power of two and at least Magnetar's minimum
trace length, regardless of the chunk options above, which only set how the
executor runs the image. The prover's memory and time grow with those rows, so
a run too long for one proof needs chunked proving, which Magnetar's driver
provides; this tool makes one proof. Proofs are not zero-knowledge: they do
not hide the run.

The exit status is 0 if the image halted normally with a well-formed output
frame and a zero panic word, as proofs require, and, with `--prove`, Magnetar
proved the run and accepted the proof; 1 if the image panicked, did not halt,
halted elsewhere than at its normal or panic halt, halted normally with a
malformed output frame or a nonzero panic word, or the tool failed, such as at
writing its report to standard output; 2 if the arguments are invalid; 3 if
Magnetar's executor or key generation rejected the image before the run; 4 if
the executor failed; and 5 if, for `--prove`, Magnetar failed to build a key
or prove the run, or rejected the proof. Messages on standard error are best
effort and do not change the status. The status is the tool's, not the
program's: the runner's output frame carries the program's exit status.
