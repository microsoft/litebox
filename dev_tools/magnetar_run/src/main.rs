// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Runs a Magnetar zkVM guest image on Magnetar's executor, as a development
//! aid for LiteBox's Magnetar runner (see `README.md`).
//!
//! It checks the image as Magnetar's key generation would, runs it in chunks
//! until it halts, and reports the rows that the chunks' proofs cover (the
//! unit that proving cost scales with) and the rows that ran the guest, how it
//! halted and, on a normal halt, the payload of its public output frame, or
//! why the frame is malformed. It can also dump memory from the final state,
//! such as the runner's console buffer, profile the rows by function, and
//! prove the run as one proof and verify it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::io::Write;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use anyhow::{Context, Result, anyhow, bail};
use clap::error::ErrorKind;
use clap::{ArgAction, CommandFactory, Parser};
use magnetar_prover::program::chunk::{ChunkLimits, VmState, run_chunk};
use magnetar_prover::statement::cpu::{CPU_CYCLES_PER_INSTANCE, CpuState};
use magnetar_prover::statement::cpu_proof::MIN_CPU_TRACE_LENGTH;
use magnetar_prover::statement::elf::guest::{Advice, GuestExecutable, GuestInputs};
use magnetar_prover::statement::memory::MEMORY_NULL_WORDS;
use magnetar_prover::{Prove, ProverKey};
use magnetar_verifier::keygen::memory::MEMORY_WORD_BYTES;
use magnetar_verifier::{MagnetarProof, VerifierKey};
use object::{
    Object, ObjectSection, ObjectSegment, ObjectSymbol, SectionFlags, SegmentFlags, SymbolKind,
    SymbolSection,
};

/// Runs a Magnetar guest image on Magnetar's executor.
#[derive(Parser)]
struct Args {
    /// The guest ELF image.
    image: PathBuf,
    /// The public input frame's payload, in hex, of at most 108 bytes.
    #[arg(long, default_value = "", value_parser = parse_hex)]
    input: Hex,
    /// Log2 of the rows per chunk, at least that of Magnetar's minimum trace
    /// length.
    #[arg(
        long,
        default_value_t = 20,
        value_parser = clap::value_parser!(u32)
            .range(i64::from(MIN_ROWS_LOG2)..i64::from(usize::BITS)),
    )]
    rows_log2: u32,
    /// SHA-256 blocks that a chunk's hash table holds, at most the chunk's
    /// rows (and a u32, as Magnetar's chunk key limits it).
    #[arg(long, default_value_t = 64)]
    sha_blocks: u32,
    /// Keccak blocks that a chunk's hash table holds, at most the chunk's
    /// rows (and a u32, as Magnetar's chunk key limits it).
    #[arg(long, default_value_t = 64)]
    keccak_blocks: u32,
    /// Stops after this many chunks, at least one, even if the guest has not
    /// halted.
    #[arg(long)]
    max_chunks: Option<NonZeroUsize>,
    /// Prints the bytes at symbol BUFFER, as many as the u64 at symbol LENGTH
    /// holds (at most 1 MiB), from the final memory.
    #[arg(long, num_args = 2, value_names = ["BUFFER", "LENGTH"], action = ArgAction::Set)]
    console: Option<Vec<String>>,
    /// Prints COUNT u64 words (at most 2^17, 1 MiB) at symbol SYMBOL from the
    /// final memory.
    #[arg(long, num_args = 2, value_names = ["SYMBOL", "COUNT"], action = ArgAction::Set)]
    words: Option<Vec<String>>,
    /// Profiles the rows by function, printing the top N functions.
    #[arg(long, value_name = "N")]
    profile: Option<usize>,
    /// Also attributes the rows of this function to its callers, and with the
    /// option repeated, those of each function given (implies --profile 20
    /// unless given).
    #[arg(long, value_name = "FUNCTION", action = ArgAction::Append)]
    callers: Vec<String>,
    /// If the image halts normally with a well-formed output frame and a zero
    /// panic word, proves the run as one proof and verifies the proof with a
    /// verifier key built from the image.
    #[arg(long)]
    prove: bool,
    /// Writes the proof, once it verifies, to FILE in Magnetar's canonical
    /// encoding. Requires --prove.
    #[arg(long, value_name = "FILE", requires = "prove")]
    proof: Option<PathBuf>,
}

impl Args {
    /// Checks what the options' parsers cannot check alone, and returns the
    /// `--words` request.
    fn validate(&self) -> Result<Option<(&str, u64)>, clap::Error> {
        let invalid = |message: String| Self::command().error(ErrorKind::ValueValidation, message);
        // Magnetar's direct-call statements hold at most a block per row of
        // the chunk (`DirectCallStatement::new`).
        let rows = 1_u64 << self.rows_log2;
        for (option, blocks) in [
            ("--sha-blocks <SHA_BLOCKS>", self.sha_blocks),
            ("--keccak-blocks <KECCAK_BLOCKS>", self.keccak_blocks),
        ] {
            if u64::from(blocks) > rows {
                return Err(invalid(format!(
                    "invalid value '{blocks}' for '{option}': a chunk holds at most a block per \
                     row, {rows} blocks"
                )));
            }
        }
        match self.words.as_deref() {
            Some([symbol, count]) => match parse_word_count(count) {
                Ok(count) => Ok(Some((symbol.as_str(), count))),
                Err(error) => Err(invalid(format!(
                    "invalid value '{count}' for '--words <SYMBOL> <COUNT>': {error}"
                ))),
            },
            _ => Ok(None),
        }
    }
}

/// Log2 of the fewest rows that a chunk can have.
const MIN_ROWS_LOG2: u32 = MIN_CPU_TRACE_LENGTH.next_power_of_two().ilog2();

/// The most words that `--words` prints, 1 MiB.
const MAX_WORDS: u64 = 1 << 17;

fn parse_word_count(count: &str) -> Result<u64> {
    let count: u64 = count.parse()?;
    if count > MAX_WORDS {
        bail!("at most {MAX_WORDS} words can be printed");
    }
    Ok(count)
}

/// The longest payload of the public input frame: Magnetar's
/// `magnetar_verifier::chunk::frame_region` rejects longer ones, and
/// `GuestInputs::new` with them, as the frame's 112-byte region holds a
/// 4-byte length before the payload.
const MAX_INPUT_BYTES: usize = 108;

/// Bytes given in hex on the command line, for the input frame's payload.
#[derive(Clone)]
struct Hex(Vec<u8>);

fn parse_hex(hex: &str) -> Result<Hex> {
    let digit = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .with_context(|| format!("invalid hex digit in {hex:?}"))
    };
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        bail!("odd number of hex digits");
    }
    if bytes.len() / 2 > MAX_INPUT_BYTES {
        bail!("the payload has at most {MAX_INPUT_BYTES} bytes");
    }
    let (pairs, _) = bytes.as_chunks::<2>();
    pairs
        .iter()
        .map(|&[high, low]| Ok((digit(high)? << 4 | digit(low)?) as u8))
        .collect::<Result<_>>()
        .map(Hex)
}

/// A function symbol of the image.
struct Function {
    start: u64,
    size: u64,
    name: String,
}

impl Function {
    fn end(&self) -> u64 {
        self.start.saturating_add(self.size)
    }
}

/// The image's symbols and code, for profiling and dumping memory.
struct Image<'a> {
    file: object::File<'a>,
    code: Code<'a>,
}

impl<'a> Image<'a> {
    fn parse(elf: &'a [u8]) -> Result<Self> {
        fn demangled<'data>(symbol: &impl ObjectSymbol<'data>) -> String {
            symbol.name().map_or_else(
                |_| "?".to_owned(),
                |name| format!("{:#}", rustc_demangle::demangle(name)),
            )
        }
        let file = object::File::parse(elf).context("parsing the image")?;
        let (sized, zero_sized): (Vec<_>, Vec<_>) = file
            .symbols()
            .filter(|symbol| symbol.kind() == SymbolKind::Text)
            .partition(|symbol| symbol.size() > 0);
        let mut functions: Vec<_> = sized
            .iter()
            .map(|symbol| Function {
                start: symbol.address(),
                size: symbol.size(),
                name: demangled(symbol),
            })
            .collect();
        functions.sort_by_key(|function| (function.start, function.size));
        let aliases = zero_sized
            .iter()
            .filter_map(|symbol| {
                let index = functions.partition_point(|f| f.start < symbol.address());
                (functions.get(index)?.start == symbol.address())
                    .then(|| (demangled(symbol), index))
            })
            .collect();
        // Magnetar executes the image's one executable segment, whatever its
        // sections. Without one, it rejects the image, so leave that to it.
        let executable = file.segments().find(|segment| {
            matches!(segment.flags(), SegmentFlags::Elf { p_flags } if p_flags & object::elf::PF_X != 0)
        });
        let segment = match executable {
            Some(segment) => (segment.address(), segment.data()?),
            None => (0, &[][..]),
        };
        Ok(Self {
            file,
            code: Code::new(functions, aliases, segment),
        })
    }

    /// The address in `memory` of the symbol `name`.
    fn symbol(&self, name: &str, memory: &Range<u64>) -> Result<u64> {
        // The value of a thread-local symbol is an offset into a thread's
        // block, and that of a symbol in a section that is not loaded an
        // offset into that section, rather than addresses.
        let loaded = |section| {
            match section {
            SymbolSection::Absolute => true,
            SymbolSection::Section(index) => self.file.section_by_index(index).is_ok_and(|section| {
                matches!(section.flags(), SectionFlags::Elf { sh_flags } if sh_flags & u64::from(object::elf::SHF_ALLOC) != 0)
            }),
            _ => false,
        }
        };
        symbol_in_memory(
            name,
            self.file
                .symbols()
                .filter(|symbol| !symbol.is_undefined() && symbol.name() == Ok(name))
                .map(|symbol| {
                    (symbol.kind() != SymbolKind::Tls && loaded(symbol.section()))
                        .then(|| symbol.address())
                }),
            memory,
        )
    }
}

/// The address in `memory` of the symbol `name`, given the addresses of the
/// definitions of that name, if any, which names data there only if one of
/// them, or several at that one address, lie there. Others of that name, such
/// as a C `static` function, are not what a dump means.
fn symbol_in_memory(
    name: &str,
    definitions: impl IntoIterator<Item = Option<u64>>,
    memory: &Range<u64>,
) -> Result<u64> {
    let mut defined = false;
    let mut addresses = Vec::new();
    for address in definitions {
        defined = true;
        if let Some(address) = address.filter(|address| memory.contains(address)) {
            addresses.push(address);
        }
    }
    addresses.sort_unstable();
    addresses.dedup();
    match addresses[..] {
        [address] => Ok(address),
        [] if defined => bail!("symbol {name} is not in the guest's memory"),
        [] => bail!("symbol {name} not found"),
        _ => bail!("symbol {name} is at several addresses in the guest's memory: {addresses:#x?}"),
    }
}

/// The image's functions and the code that Magnetar executes.
struct Code<'a> {
    /// Function symbols, sorted by address and then size.
    functions: Vec<Function>,
    /// For each function, the furthest end of it and the functions before it,
    /// which bounds the search for the functions containing an address.
    reach: Vec<u64>,
    /// The names of zero-sized function symbols at the start of a function,
    /// with its index, which name that function for `--callers` only.
    aliases: Vec<(String, usize)>,
    /// The address and bytes of the executable segment.
    segment: (u64, &'a [u8]),
}

impl<'a> Code<'a> {
    /// Takes `functions` sorted by address and then size, and the aliases of
    /// their indices.
    fn new(
        functions: Vec<Function>,
        aliases: Vec<(String, usize)>,
        segment: (u64, &'a [u8]),
    ) -> Self {
        let reach = functions
            .iter()
            .scan(0, |reach, function| {
                *reach = function.end().max(*reach);
                Some(*reach)
            })
            .collect();
        Self {
            functions,
            reach,
            aliases,
            segment,
        }
    }
}

impl Code<'_> {
    /// The index of the function containing `pc`. Of several, it is the one
    /// that starts last, so that a function nested in another names its own
    /// addresses, and of those that start there, the longest.
    fn function_at(&self, pc: u64) -> Option<usize> {
        let index = self.functions.partition_point(|f| f.start <= pc);
        (0..index)
            .rev()
            .take_while(|&i| pc < self.reach[i])
            .find(|&i| pc < self.functions[i].end())
    }

    /// The indices of the functions named `name`, by their symbols or aliases,
    /// either exactly or as the last components of a path, so that `memcpy`
    /// and `mem::memcpy` name `compiler_builtins::mem::memcpy`, and `memcpy`
    /// also the exported symbol.
    fn functions_named(&self, name: &str) -> Result<Vec<usize>> {
        let suffix = format!("::{name}");
        let matches = |function: &str| function == name || function.ends_with(&suffix);
        let indices: Vec<_> = (0..self.functions.len())
            .filter(|&i| matches(&self.functions[i].name))
            .chain(
                self.aliases
                    .iter()
                    .filter(|(alias, _)| matches(alias))
                    .map(|&(_, i)| i),
            )
            .collect();
        if indices.is_empty() {
            bail!("no function {name}");
        }
        Ok(indices)
    }

    /// The name of the function at `index`, with its address when another
    /// function of that name starts elsewhere, as C `static` functions of
    /// different files may.
    fn function_name(&self, index: Option<usize>) -> Cow<'_, str> {
        let Some(function) = index.map(|i| &self.functions[i]) else {
            return Cow::Borrowed("<unknown>");
        };
        if self
            .functions
            .iter()
            .any(|other| other.name == function.name && other.start != function.start)
        {
            Cow::Owned(format!("{} <{:#x}>", function.name, function.start))
        } else {
            Cow::Borrowed(&function.name)
        }
    }

    /// The instruction at `pc`, or zero outside the executable segment.
    fn instruction(&self, pc: u64) -> u32 {
        usize::try_from(pc.wrapping_sub(self.segment.0))
            .ok()
            .and_then(|offset| self.segment.1.get(offset..offset.checked_add(4)?))
            .map_or(0, |bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    /// Whether `function` starts at one of `targets`, so that every alias of
    /// a target function, with the same address, is a target.
    fn is_target_function(&self, targets: &[u64], function: usize) -> bool {
        targets.contains(&self.functions[function].start)
    }

    fn is_target(&self, targets: &[u64], pc: u64) -> bool {
        self.function_at(pc)
            .is_some_and(|f| self.is_target_function(targets, f))
    }
}

/// How the instruction at the previous pc transferred control.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Transfer {
    /// A call, which links through `ra` or `t0`.
    Call,
    /// A return, which jumps through `ra` or `t0` to the return address of a
    /// call on the shadow stack.
    Return,
    /// A step to the next instruction other than by a jump, which, unlike a
    /// jump or a branch elsewhere, does not enter a function, as when falling
    /// out of a function nested in another.
    Next,
    /// A jump, or a branch elsewhere.
    Other,
}

/// A call on the shadow call stack.
struct Frame {
    /// The function that made the call.
    caller: Option<usize>,
    /// Where the call returns to: the instruction after it.
    return_address: u64,
}

/// Rows attributed to functions, from the pcs the guest executed.
struct Profiler {
    /// Rows by pc.
    rows_at: HashMap<u64, u64>,
    /// Rows by function, including callees, indexed like `Code::functions`,
    /// plus one entry for code outside them.
    inclusive: Vec<u64>,
    /// The last row counted in `inclusive`, per function, so that recursion
    /// counts each row once.
    counted_at: Vec<u64>,
    /// The calls that have not returned yet, innermost last.
    stack: Vec<Frame>,
    max_depth: usize,
    /// The start addresses of the functions whose rows are attributed to
    /// their callers. [`Code::function_at`] finds only one of several aliased
    /// symbols, so targets are matched by address rather than by index.
    targets: Vec<u64>,
    /// The entries into target functions from other code that have not
    /// returned yet, innermost last: the depth of the shadow stack inside the
    /// target, which its return goes below, and the function entered from.
    /// The depths increase, so this is no longer than the stack.
    entries: Vec<(usize, Option<usize>)>,
    /// Rows and calls by caller of the target functions.
    callers: HashMap<Option<usize>, (u64, u64)>,
    previous_pc: u64,
    row: u64,
}

impl Profiler {
    fn new(code: &Code<'_>, targets: Vec<usize>) -> Self {
        Self {
            rows_at: HashMap::new(),
            inclusive: vec![0; code.functions.len() + 1],
            counted_at: vec![0; code.functions.len() + 1],
            stack: Vec::new(),
            max_depth: 0,
            targets: targets.iter().map(|&f| code.functions[f].start).collect(),
            entries: Vec::new(),
            callers: HashMap::new(),
            previous_pc: 0,
            row: 0,
        }
    }

    fn record(&mut self, code: &Code<'_>, pc: u64) {
        *self.rows_at.entry(pc).or_default() += 1;
        // A row at another pc starts an instruction, since one can take several
        // rows, so the call tracking sees consecutive rows at one pc, such as
        // those of a jump to itself, as one instruction; each row still counts.
        let transfer = (pc != self.previous_pc && self.previous_pc != 0)
            .then(|| self.track_call_or_return(code, pc));
        self.row += 1;
        let outside = code.functions.len();
        let current = code.function_at(pc).unwrap_or(outside);
        for function in self
            .stack
            .iter()
            .map(|frame| frame.caller.unwrap_or(outside))
            .chain([current])
        {
            if self.counted_at[function] != self.row {
                self.counted_at[function] = self.row;
                self.inclusive[function] += 1;
            }
        }
        if !self.targets.is_empty() {
            self.attribute_to_caller(code, pc, transfer);
        }
        self.previous_pc = pc;
    }

    /// Attributes the row at `pc`, if it is in a target function, to the
    /// function that entered the target from other code, by a call or a jump.
    /// A return into a target from a function it called continues the target's
    /// entry, rather than entering it from that function.
    fn attribute_to_caller(&mut self, code: &Code<'_>, pc: u64, transfer: Option<Transfer>) {
        while self
            .entries
            .last()
            .is_some_and(|&(depth, _)| self.stack.len() < depth)
        {
            self.entries.pop();
        }
        if !code.is_target(&self.targets, pc) {
            return;
        }
        if transfer.is_some_and(|transfer| matches!(transfer, Transfer::Call | Transfer::Other))
            && !code.is_target(&self.targets, self.previous_pc)
        {
            let caller = code.function_at(self.previous_pc);
            let entry = (self.stack.len(), caller);
            // An entry at the depth of the innermost one, as by a jump back
            // into a target from a function it jumped to, supersedes it.
            match self.entries.last_mut() {
                Some(last) if last.0 == entry.0 => *last = entry,
                _ => self.entries.push(entry),
            }
            self.callers.entry(caller).or_default().1 += 1;
        }
        // Without an entry, as when the shadow stack lost track of one, the
        // innermost caller on the stack that is not a target stands in.
        let caller = self.entries.last().map_or_else(
            || {
                self.stack
                    .iter()
                    .rev()
                    .map(|frame| frame.caller)
                    .find(|&f| f.is_none_or(|f| !code.is_target_function(&self.targets, f)))
                    .flatten()
            },
            |&(_, caller)| caller,
        );
        self.callers.entry(caller).or_default().0 += 1;
    }

    /// Updates the shadow call stack after the instruction at the previous pc
    /// transferred control to `pc`: calls link through `ra` or `t0`, and
    /// returns jump through them, linking neither, to the return address of a
    /// call on the stack, which they unwind through. Other jumps through them,
    /// such as the platform's `jr t0` into guest code, are only jumps.
    fn track_call_or_return(&mut self, code: &Code<'_>, pc: u64) -> Transfer {
        let instruction = code.instruction(self.previous_pc);
        let opcode = instruction & 0x7f;
        let rd = (instruction >> 7) & 31;
        let rs1 = (instruction >> 15) & 31;
        let is_jal = opcode == 0x6f;
        let is_jalr = opcode == 0x67 && (instruction >> 12) & 7 == 0;
        if (is_jal || is_jalr) && (rd == 1 || rd == 5) {
            self.stack.push(Frame {
                caller: code.function_at(self.previous_pc),
                return_address: self.previous_pc.wrapping_add(4),
            });
            self.max_depth = self.max_depth.max(self.stack.len());
            Transfer::Call
        } else if is_jalr
            && (rs1 == 1 || rs1 == 5)
            && let Some(frame) = self
                .stack
                .iter()
                .rposition(|frame| frame.return_address == pc)
        {
            self.stack.truncate(frame);
            Transfer::Return
        } else if !is_jal && !is_jalr && pc == self.previous_pc.wrapping_add(4) {
            Transfer::Next
        } else {
            Transfer::Other
        }
    }

    /// The rows of each function, by its index, or of each pc outside any,
    /// so that functions of the same name, such as C `static` functions of
    /// different files, stay apart.
    fn rows_by_function(&self, code: &Code<'_>) -> HashMap<Result<usize, u64>, u64> {
        let mut by_function = HashMap::new();
        for (&pc, &rows) in &self.rows_at {
            *by_function
                .entry(code.function_at(pc).ok_or(pc))
                .or_default() += rows;
        }
        by_function
    }

    fn report(
        &self,
        out: &mut impl Write,
        code: &Code<'_>,
        top: usize,
        active_rows: u64,
        callers: &[String],
    ) -> std::io::Result<()> {
        let percent = |rows: u64| 100.0 * rows as f64 / active_rows.max(1) as f64;
        let mut by_function: Vec<_> = self.rows_by_function(code).into_iter().collect();
        by_function.sort_by_key(|&(_, rows)| std::cmp::Reverse(rows));
        writeln!(out, "profile (rows by function, top {top}):")?;
        for (function, rows) in by_function.into_iter().take(top) {
            let name = function.map_or_else(
                |pc| Cow::Owned(format!("<{pc:#x}>")),
                |f| code.function_name(Some(f)),
            );
            writeln!(out, "  {rows:>12} {:5.1}%  {name}", percent(rows))?;
        }
        let mut inclusive: Vec<_> = self
            .inclusive
            .iter()
            .enumerate()
            .filter(|&(_, &rows)| rows > 0)
            .collect();
        inclusive.sort_by(|a, b| b.1.cmp(a.1));
        writeln!(
            out,
            "inclusive profile (rows including callees, top {top}; max depth {}):",
            self.max_depth
        )?;
        for (function, &rows) in inclusive.into_iter().take(top) {
            let name = code.function_name((function < code.functions.len()).then_some(function));
            writeln!(out, "  {rows:>12} {:5.1}%  {name}", percent(rows))?;
        }
        if !callers.is_empty() {
            let mut by_caller: Vec<_> = self.callers.iter().collect();
            by_caller.sort_by_key(|&(_, &(rows, _))| std::cmp::Reverse(rows));
            writeln!(out, "callers of {} (rows, calls):", callers.join(" and "))?;
            for (&caller, &(rows, calls)) in by_caller.into_iter().take(top) {
                writeln!(
                    out,
                    "  {rows:>12} {calls:>8}  {}",
                    code.function_name(caller)
                )?;
            }
        }
        Ok(())
    }
}

/// Checks that the `len` bytes at `address`, at symbol `symbol`, are in the
/// guest's memory, `memory`, rather than in its null block, code or past its
/// end, which the final memory does not hold.
fn check_in_memory(symbol: &str, address: u64, len: u64, memory: &Range<u64>) -> Result<()> {
    if address < memory.start || address.checked_add(len).is_none_or(|end| end > memory.end) {
        bail!("{len} bytes at {symbol} ({address:#x}) are not in the guest's memory");
    }
    Ok(())
}

/// Like `eprintln!`, but drops a diagnostic that cannot be written, so that
/// the exit status still reports the run.
macro_rules! note {
    ($($arg:tt)*) => {
        let _ = writeln!(std::io::stderr(), $($arg)*);
    };
}

fn main() -> Result<ExitCode> {
    let args = Args::parse();
    let words = args.validate().unwrap_or_else(|error| error.exit());
    let elf =
        std::fs::read(&args.image).with_context(|| format!("reading {}", args.image.display()))?;

    // Magnetar checks the image before the tool parses it, so that whatever
    // Magnetar rejects exits as such.
    let started = Instant::now();
    let guest = match GuestExecutable::new(&elf) {
        Ok(guest) => guest,
        Err(error) => {
            note!("guest rejected: {error:?}");
            return Ok(ExitCode::from(3));
        }
    };
    // Key generation checks more than the executor needs, such as that the
    // text does not overlap the CLINT window, and its rejection carries no
    // reason.
    if magnetar_verifier::keygen::key_metadata(&elf).is_err() {
        note!("guest rejected by key generation");
        return Ok(ExitCode::from(3));
    }
    note!("guest accepted ({:.2?})", started.elapsed());
    let image = Image::parse(&elf)?;
    // Symbols are found, and the fixed-size memory at them checked, before
    // the run, so that a missing one fails fast; the console's bytes are
    // checked once the run has set their length. The guest's memory starts
    // after the null block, which Magnetar does not let the guest access.
    let memory =
        (MEMORY_NULL_WORDS * MEMORY_WORD_BYTES) as u64..guest.executable().byte_address_limit();
    let words = match words {
        Some((symbol, count)) => {
            let base = image.symbol(symbol, &memory)?;
            check_in_memory(symbol, base, count.saturating_mul(8), &memory)?;
            Some((symbol, base, count))
        }
        None => None,
    };
    let console = match args.console.as_deref() {
        Some([buffer, length]) => {
            let length_address = image.symbol(length, &memory)?;
            check_in_memory(length, length_address, 8, &memory)?;
            Some((buffer, image.symbol(buffer, &memory)?, length_address))
        }
        _ => None,
    };

    let profile = args.profile.or((!args.callers.is_empty()).then_some(20));
    let mut profiler = match profile {
        Some(_) => {
            let targets = args
                .callers
                .iter()
                .map(|name| image.code.functions_named(name))
                .collect::<Result<Vec<_>>>()?
                .concat();
            Some(Profiler::new(&image.code, targets))
        }
        None => None,
    };

    let inputs = GuestInputs::new(&guest, &args.input.0, Advice::default())
        .map_err(|error| anyhow!("building the input frame: {error:?}"))?;
    let mut state = VmState::entry(&guest, &inputs)
        .map_err(|error| anyhow!("building the entry state: {error:?}"))?;
    let limits = ChunkLimits {
        rows: 1 << args.rows_log2,
        sha_blocks: args.sha_blocks as usize,
        keccak_blocks: args.keccak_blocks as usize,
        // The tool streams no advice pages, and a page request past the end
        // of the stream needs no room in the load table.
        loads: 0,
    };

    let started = Instant::now();
    let mut rows = 0u64;
    let mut active_rows = 0u64;
    let mut chunks = 0usize;
    let mut halted = false;
    loop {
        let chunk = match run_chunk(&guest, &inputs, &state, limits) {
            Ok(chunk) => chunk,
            Err(error) => {
                note!("chunk {chunks} failed after {rows} rows: {error:?}");
                return Ok(ExitCode::from(4));
            }
        };
        let trace = chunk.trace();
        // A chunk's proof covers its whole trace, including the rows past its
        // cut, the point from which the next chunk continues.
        rows += trace.len() as u64;
        // The last chunk is padded after the halt with inactive rows, which
        // follow every active one, since a state precedes an active row only
        // until the halt.
        let active = if chunk.is_last() {
            let (mut low, mut high) = (0, trace.len());
            while low < high {
                let middle = low.midpoint(high);
                if trace.state(middle).is_some_and(|row| row.active()) {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            low
        } else {
            (chunk.cut() + 1) * CPU_CYCLES_PER_INSTANCE
        };
        active_rows += active as u64;
        if let Some(profiler) = &mut profiler {
            for row in 0..active {
                if let Some(row) = trace.state(row) {
                    profiler.record(&image.code, row.pc());
                }
            }
        }
        chunks += 1;
        state = chunk.end().clone();
        if chunk.is_last() {
            halted = true;
            break;
        }
        if args.max_chunks.is_some_and(|max| chunks >= max.get()) {
            note!("stopped after {chunks} chunks, {rows} rows, before the guest halted");
            break;
        }
        if chunks.is_multiple_of(16) {
            note!(
                "... {chunks} chunks, {rows} rows, {:.1?}",
                started.elapsed()
            );
        }
    }
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "rows: {rows}  active rows: {active_rows}  chunks: {chunks}  wall: {:.2?}",
        started.elapsed()
    )?;
    if let (Some(profiler), Some(top)) = (&profiler, profile) {
        profiler.report(&mut out, &image.code, top, active_rows, &args.callers)?;
    }

    let byte = |address| state.machine().memory_byte(address);
    // The output payload of a run that proofs accept.
    let mut accepted = None;
    // Only a guest that halted halts at its pc: a run that --max-chunks cuts
    // short can stop anywhere, even at the panic halt's instruction.
    if halted && let Some(word) = guest.panic_word(state.cpu(), byte) {
        writeln!(out, "halt: panic, word {word:#x}")?;
    } else if halted && guest.is_normal_halt(state.cpu()) {
        // The proof claims the final memory's output frame and a zero panic
        // word. Magnetar reads that word only at the panic halt's pc, so ask
        // for it there.
        let panic_halt = CpuState::new(guest.panic_halt_pc(), 0, 0, false, false);
        let panic_word = guest.panic_word(panic_halt, byte).unwrap_or_default();
        let (output, payload) = match guest.decode_output(byte) {
            Ok(payload) => {
                let hex: String = payload.iter().map(|b| format!("{b:02x}")).collect();
                (format!("output {hex}"), Some(payload))
            }
            Err(error) => (format!("malformed output frame: {error:?}"), None),
        };
        if panic_word == 0 {
            writeln!(out, "halt: normal, {output}")?;
            accepted = payload;
        } else {
            writeln!(
                out,
                "halt: normal, {output}, but panic word {panic_word:#x}, which proofs reject"
            )?;
        }
    } else if halted {
        // Any halt request stops the guest, though proofs cover only the
        // normal halt, and the runtime halts only there or at its panic halt.
        let pc = state.cpu().pc();
        let function = image.code.function_name(image.code.function_at(pc));
        writeln!(out, "halt: elsewhere, at {pc:#x} in {function}")?;
    } else {
        writeln!(out, "halt: none")?;
    }
    if let Some((symbol, base, count)) = words {
        let words: Vec<String> = (0..count)
            .map(|k| u64::from_le_bytes(core::array::from_fn(|b| byte(base + 8 * k + b as u64))))
            .map(|word| format!("{word:#x}"))
            .collect();
        writeln!(out, "{symbol}: {}", words.join(" "))?;
    }
    // Whether the report's last line has no newline yet: the console's bytes
    // need not end with one.
    let mut line_open = false;
    if let Some((symbol, buffer, length)) = console {
        let length = u64::from_le_bytes(core::array::from_fn(|k| byte(length + k as u64)));
        let shown = length.min(1 << 20);
        check_in_memory(symbol, buffer, shown, &memory)?;
        let bytes: Vec<u8> = (0..shown).map(|k| byte(buffer + k)).collect();
        if shown < length {
            writeln!(out, "console (first {shown} of {length} bytes):")?;
        } else {
            writeln!(out, "console ({length} bytes):")?;
        }
        // The bytes as the guest wrote them, whether or not they are UTF-8.
        out.write_all(&bytes)?;
        line_open = bytes.last().is_some_and(|&last| last != b'\n');
    }
    out.flush()?;
    let Some(output) = accepted else {
        return Ok(ExitCode::FAILURE);
    };
    if !args.prove {
        return Ok(ExitCode::SUCCESS);
    }
    if line_open {
        writeln!(out)?;
    }
    // Free what the run and its report used before proving.
    drop((state, inputs, guest, profiler, image));
    let path = args.proof.as_deref();
    Ok(
        if prove(&elf, &args.input.0, &output, active_rows, path, &mut out)? {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(5)
        },
    )
}

/// Proves the run of the image `elf` on the public input `input` as one
/// proof, at the fewest rows that hold its `active_rows`, a power of two, as
/// a proof's trace length must be, and at least Magnetar's minimum. Verifies
/// the proof with a verifier key built from `elf`, for the output that the
/// executor's run produced, and writes it to `path`, if given, once it
/// verifies. Returns whether Magnetar proved the run and accepted the proof,
/// noting why if building a key or proving failed; failing to write the
/// proof or the report is an error.
fn prove(
    elf: &[u8],
    input: &[u8],
    output: &[u8],
    active_rows: u64,
    path: Option<&Path>,
    out: &mut impl Write,
) -> Result<bool> {
    let rows = usize::try_from(active_rows)?
        .next_power_of_two()
        .max(MIN_CPU_TRACE_LENGTH);
    let trace_len = NonZeroUsize::new(rows).context("a trace has rows")?;
    // The prover key, much larger than the proof, is dropped before the
    // verifier key is built. The times leave out building the keys, which
    // depend only on the image and can be reused across runs.
    let proved = ProverKey::new(elf)
        .map_err(|error| format!("building the prover key failed: {error:?}"))
        .and_then(|key| {
            let started = Instant::now();
            MagnetarProof::prove(&key, input, Advice::default(), trace_len)
                .map(|(proof, _)| (proof, started.elapsed()))
                .map_err(|error| format!("proving {rows} rows failed: {error:?}"))
        });
    let (proof, proving) = match proved {
        Ok(proved) => proved,
        Err(message) => {
            note!("{message}");
            return Ok(false);
        }
    };
    let key = match VerifierKey::new(elf) {
        Ok(key) => key,
        Err(error) => {
            note!("building the verifier key failed: {error:?}");
            return Ok(false);
        }
    };
    let started = Instant::now();
    let verified = proof
        .verify(
            &mut spartan_verifier::hash::Sha256::default(),
            &key,
            input,
            output,
        )
        .is_ok();
    let verifying = started.elapsed();
    let bytes = spartan_verifier::encoding::encode(&proof);
    writeln!(
        out,
        "proof: {} bytes, {rows} rows, proved in {proving:.2?}; {} in {verifying:.2?}",
        bytes.len(),
        if verified { "verified" } else { "rejected" },
    )?;
    out.flush()?;
    if verified && let Some(path) = path {
        std::fs::write(path, &bytes).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;

    const X: u64 = 0x1000;
    const TARGET: u64 = 0x2000;
    const HELPER: u64 = 0x3000;
    /// `jalr ra, 0(t1)`.
    const CALL: u32 = 6 << 15 | 1 << 7 | 0x67;
    /// `jalr x0, 0(t1)`.
    const JUMP: u32 = 6 << 15 | 0x67;
    /// `jalr x0, 0(ra)`.
    const RETURN: u32 = 1 << 15 | 0x67;
    /// `jalr x0, 0(t0)`, a return or, as here, a jump.
    const JUMP_T0: u32 = 5 << 15 | 0x67;

    /// Functions X, TARGET and HELPER of 0x100 bytes each, with the given
    /// instructions and `nop`s elsewhere.
    fn code<'a>(bytes: &'a mut [u8], instructions: &[(u64, u32)]) -> Code<'a> {
        for word in bytes.as_chunks_mut::<4>().0 {
            *word = 0x13u32.to_le_bytes();
        }
        for &(pc, instruction) in instructions {
            let offset = (pc - X) as usize;
            bytes[offset..offset + 4].copy_from_slice(&instruction.to_le_bytes());
        }
        let function = |start, name: &str| Function {
            start,
            size: 0x100,
            name: name.to_owned(),
        };
        Code::new(
            vec![
                function(X, "x"),
                function(TARGET, "target"),
                function(HELPER, "helper"),
            ],
            Vec::new(),
            (X, bytes),
        )
    }

    fn profile(code: &Code<'_>, pcs: &[u64]) -> Profiler {
        let mut profiler = Profiler::new(code, code.functions_named("target").unwrap());
        for &pc in pcs {
            profiler.record(code, pc);
        }
        profiler
    }

    fn callers(code: &Code<'_>, pcs: &[u64]) -> HashMap<Option<usize>, (u64, u64)> {
        profile(code, pcs).callers
    }

    #[test]
    fn dumps_name_the_one_definition_in_memory() {
        let memory = 0x40..0x1000;
        let symbol = |definitions: &[Option<u64>]| {
            symbol_in_memory("count", definitions.iter().copied(), &memory)
        };
        // A C `static` function of the same name, before the object.
        assert_eq!(symbol(&[Some(0x4200_0000), Some(0x100)]).unwrap(), 0x100);
        // Aliases of the object.
        assert_eq!(symbol(&[Some(0x100), Some(0x100)]).unwrap(), 0x100);
        // A definition without an address, such as a thread-local variable.
        assert_eq!(symbol(&[None, Some(0x100)]).unwrap(), 0x100);
        for definitions in [&[][..], &[None], &[Some(0x6)], &[Some(0x100), Some(0x200)]] {
            assert!(symbol(definitions).is_err(), "{definitions:?}");
        }
    }

    #[test]
    fn every_alias_of_a_target_names_it() {
        let mut bytes = vec![0; 0x2100];
        let Code {
            mut functions,
            segment,
            ..
        } = code(&mut bytes, &[(X, CALL), (TARGET, RETURN)]);
        // A second symbol for the target, which `function_at` finds instead.
        functions.insert(
            2,
            Function {
                start: TARGET,
                size: 0x100,
                name: "alias".to_owned(),
            },
        );
        // A zero-sized symbol at the target's start.
        let code = Code::new(functions, vec![("label".to_owned(), 1)], segment);
        for name in ["target", "alias", "label"] {
            let mut profiler = Profiler::new(&code, code.functions_named(name).unwrap());
            for pc in [X, TARGET, X + 4] {
                profiler.record(&code, pc);
            }
            assert_eq!(
                profiler.callers,
                HashMap::from([(Some(0), (1, 1))]),
                "{name}"
            );
        }
    }

    /// `code` with function 2, `inner`, of 8 bytes at TARGET + 0x10.
    fn nested<'a>(bytes: &'a mut [u8], instructions: &[(u64, u32)]) -> Code<'a> {
        let Code {
            mut functions,
            segment,
            ..
        } = code(bytes, instructions);
        functions.insert(
            2,
            Function {
                start: TARGET + 0x10,
                size: 8,
                name: "inner".to_owned(),
            },
        );
        Code::new(functions, Vec::new(), segment)
    }

    #[test]
    fn functions_nested_in_others_name_only_their_own_addresses() {
        let mut bytes = vec![0; 0x2100];
        let code = nested(&mut bytes, &[]);
        for (pc, function) in [
            (TARGET, Some(1)),
            (TARGET + 0x10, Some(2)),
            (TARGET + 0x14, Some(2)),
            (TARGET + 0x18, Some(1)),
            (TARGET + 0xfc, Some(1)),
            (TARGET + 0x100, None),
            (HELPER, Some(3)),
        ] {
            assert_eq!(code.function_at(pc), function, "{pc:#x}");
        }
    }

    #[test]
    fn falling_out_of_a_nested_function_does_not_enter_a_target() {
        let mut bytes = vec![0; 0x2100];
        let code = nested(&mut bytes, &[(X, CALL), (TARGET + 0x18, RETURN)]);
        let pcs: Vec<_> = [X]
            .into_iter()
            .chain((TARGET..=TARGET + 0x18).step_by(4))
            .chain([X + 4])
            .collect();
        // The rows of `inner` are its own, not the target's.
        assert_eq!(callers(&code, &pcs), HashMap::from([(Some(0), (5, 1))]));
    }

    #[test]
    fn tail_jumps_to_the_next_instruction_enter_a_target() {
        /// `jal x0, 4`.
        const JUMP_NEXT: u32 = 2 << 21 | 0x6f;
        let mut bytes = vec![0; 0x2100];
        let Code {
            mut functions,
            segment,
            ..
        } = code(
            &mut bytes,
            &[(X, CALL), (TARGET - 4, JUMP_NEXT), (TARGET, RETURN)],
        );
        functions.insert(
            1,
            Function {
                start: TARGET - 0x100,
                size: 0x100,
                name: "wrapper".to_owned(),
            },
        );
        let code = Code::new(functions, Vec::new(), segment);
        let callers = callers(&code, &[X, TARGET - 4, TARGET, X + 4]);
        assert_eq!(callers, HashMap::from([(Some(1), (1, 1))]));
    }

    #[test]
    fn nested_entries_are_attributed_to_their_own_callers() {
        // The helper's return into the target does not enter it again.
        // `jalr t1, 0(ra)` returns too, as it links neither `ra` nor `t0`.
        for helper_return in [RETURN, 6 << 7 | RETURN] {
            let mut bytes = vec![0; 0x2100];
            let code = code(
                &mut bytes,
                &[
                    (X, CALL),
                    (TARGET, CALL),
                    (HELPER, CALL),
                    (TARGET + 8, RETURN),
                    (HELPER + 4, helper_return),
                    (TARGET + 4, RETURN),
                ],
            );
            let callers = callers(
                &code,
                &[X, TARGET, HELPER, TARGET + 8, HELPER + 4, TARGET + 4, X + 4],
            );
            assert_eq!(
                callers,
                HashMap::from([(Some(0), (2, 1)), (Some(2), (1, 1))]),
                "{helper_return:#x}"
            );
        }
    }

    #[test]
    fn returns_unwind_to_their_call() {
        // The helper enters the target by a call, a jump, or a jump through
        // `t0` that is not a return. The target's return to X unwinds the
        // helper's call too, as a long jump does.
        for enter in [CALL, JUMP, JUMP_T0] {
            let mut bytes = vec![0; 0x2100];
            let code = code(&mut bytes, &[(X, CALL), (HELPER, enter), (TARGET, RETURN)]);
            let profiler = profile(&code, &[X, HELPER, TARGET, X + 4]);
            assert_eq!(
                profiler.callers,
                HashMap::from([(Some(2), (1, 1))]),
                "{enter:#x}"
            );
            assert!(profiler.stack.is_empty(), "{enter:#x}");
            assert!(profiler.entries.is_empty(), "{enter:#x}");
        }
    }

    #[test]
    fn tail_jumps_between_a_target_and_another_function_keep_one_entry() {
        let mut bytes = vec![0; 0x2100];
        let code = code(&mut bytes, &[(X, CALL), (TARGET, JUMP), (HELPER, JUMP)]);
        let mut pcs = vec![X];
        for _ in 0..100 {
            pcs.extend([TARGET, HELPER]);
        }
        pcs.push(TARGET);
        let profiler = profile(&code, &pcs);
        assert_eq!(
            profiler.callers,
            HashMap::from([(Some(0), (1, 1)), (Some(2), (100, 100))])
        );
        assert_eq!(profiler.stack.len(), 1);
        assert_eq!(profiler.entries.len(), 1);
    }
}
