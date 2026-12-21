// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Conservatively flags an implicit drop of an `ExplicitDrop` value in a verified function
//! unless: 1. it is created by spin's `Mutex::lock`/`RwLock::write` in that function, not passed
//! in as an argument; 2. that function never takes `&mut` or `&raw` of it.
//! Run from the workspace root, it checks every package with `[package.metadata.verus] verify = true`.
//! `--vir FILE --mir FILE` instead checks an existing VIR log (`--log vir`) and MIR
//! (`--emit=mir -Zmir-include-spans=yes`) without building.

use clap::Parser;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const EXPLICIT_DROP_TRAIT: &str = "::t%ExplicitDrop";
const ACQUIRE_FNS: [(&str, &str); 2] = [
    ("spin::mutex::Mutex::<", ">::lock"),
    ("spin::rwlock::RwLock::<", ">::write"),
];
const RELEASE_FN: &str = "::explicit_drop(";

/// Checks the Verus-verified packages of the workspace in the current directory.
#[derive(Parser)]
struct Cli {
    /// An existing VIR log (`--log vir`) to check instead of building.
    #[arg(long, requires = "mir")]
    vir: Option<PathBuf>,
    /// The MIR (`--emit=mir -Zmir-include-spans=yes`) matching `--vir`.
    #[arg(long, requires = "vir")]
    mir: Option<PathBuf>,
}

struct Args {
    workspace: PathBuf,
    packages: Vec<String>,
    vir: Option<PathBuf>,
    mir: Option<PathBuf>,
}

struct ImplicitDrop {
    function: String,
    place: String,
    ty: String,
}

fn parse_args() -> Result<Args, String> {
    let Cli { vir, mir } = Cli::parse();
    let workspace = std::env::current_dir().map_err(|e| e.to_string())?;
    let packages = match vir {
        Some(_) => Vec::new(),
        None => verified_packages(&workspace)?,
    };
    Ok(Args {
        workspace,
        packages,
        vir,
        mir,
    })
}

/// Names of the workspace packages whose manifests set `package.metadata.verus.verify = true`.
fn verified_packages(workspace: &Path) -> Result<Vec<String>, String> {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut cargo = cargo.split_whitespace();
    let output = Command::new(cargo.next().ok_or("empty CARGO")?)
        .args(cargo)
        .args([
            "metadata",
            "--no-deps",
            "--format-version",
            "1",
            "--manifest-path",
        ])
        .arg(workspace.join("Cargo.toml"))
        .output()
        .map_err(|e| format!("failed to run cargo metadata: {e}"))?;
    if !output.status.success() {
        return Err("cargo metadata failed".into());
    }

    let metadata = String::from_utf8_lossy(&output.stdout);
    let mut packages = Vec::new();
    for field in metadata.split("\"manifest_path\":\"").skip(1) {
        let path = field.split_once('"').map_or("", |(path, _)| path);
        let manifest = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        if let Some(name) = verus_package_name(&manifest) {
            packages.push(name.to_owned());
        }
    }
    if packages.is_empty() {
        return Err("no package sets `[package.metadata.verus] verify = true`".into());
    }
    Ok(packages)
}

/// Returns the package name if `manifest` has `[package.metadata.verus]` with `verify = true`.
fn verus_package_name(manifest: &str) -> Option<&str> {
    let mut section = "";
    let (mut name, mut verify) = (None, false);
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            section = line;
        } else if let Some((key, value)) = line.split_once('=') {
            match (section, key.trim(), value.trim()) {
                ("[package]", "name", value) => name = Some(value.trim_matches('"')),
                ("[package.metadata.verus]", "verify", "true") => verify = true,
                _ => {}
            }
        }
    }
    name.filter(|_| verify)
}

/// MIR and VIR emitted for one package.
struct Dump {
    package: String,
    mir: String,
    vir: String,
}

/// Runs `cargo verus focus` per package, emitting MIR and the VIR log; one at
/// a time, since every VIR log is named `crate.vir`.
fn dump(args: &Args) -> Result<Vec<Dump>, String> {
    let read =
        |path: &Path| std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()));
    if let (Some(vir), Some(mir)) = (&args.vir, &args.mir) {
        return Ok(vec![Dump {
            package: args
                .packages
                .first()
                .cloned()
                .unwrap_or_else(|| vir.display().to_string()),
            mir: read(mir)?,
            vir: read(vir)?,
        }]);
    }

    let target = std::env::var_os("CARGO_TARGET_DIR").map_or_else(
        || args.workspace.join("target/explicit_drop_checker"),
        PathBuf::from,
    );
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".into());
    let mut rustflags = std::env::var("RUSTFLAGS").unwrap_or_default();
    rustflags.push_str(" --emit=mir,metadata,link -Zmir-include-spans=yes");

    let mut dumps = Vec::new();
    for package in &args.packages {
        let log_dir = target.join("vir").join(package);
        let mut cargo = cargo.split_whitespace();
        let status = Command::new(cargo.next().ok_or("empty CARGO")?)
            .args(cargo)
            .args(["verus", "focus", "--manifest-path"])
            .arg(args.workspace.join("Cargo.toml"))
            .args([
                "-p",
                package,
                "--",
                "--no-verify",
                "--log",
                "vir",
                "--log-dir",
            ])
            .arg(&log_dir)
            .env("CARGO_TARGET_DIR", &target)
            .env("RUSTC_BOOTSTRAP", "1")
            .env("RUSTFLAGS", &rustflags)
            .status()
            .map_err(|e| format!("failed to run cargo verus: {e}"))?;
        if !status.success() {
            return Err(format!("cargo verus failed for {package}"));
        }

        let mut files = Vec::new();
        collect_mir_files(&target, &mut files)?;
        let prefix = format!("{}-", package.replace('-', "_"));
        let newest = files
            .iter()
            .filter(|(path, _)| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(&prefix))
            })
            .max_by_key(|(_, modified)| *modified)
            .ok_or(format!("no MIR emitted for {package}"))?;
        dumps.push(Dump {
            package: package.clone(),
            mir: read(&newest.0)?,
            vir: read(&log_dir.join("crate.vir"))?,
        });
    }
    Ok(dumps)
}

fn collect_mir_files(
    dir: &Path,
    files: &mut Vec<(PathBuf, std::time::SystemTime)>,
) -> Result<(), String> {
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        let metadata = entry.metadata().map_err(|e| e.to_string())?;
        if metadata.is_dir() {
            collect_mir_files(&path, files)?;
        } else if path.extension().is_some_and(|ext| ext == "mir") {
            files.push((path, metadata.modified().map_err(|e| e.to_string())?));
        }
    }
    Ok(())
}

/// Returns the types of `ExplicitDrop` impls that need no `ExplicitDrop` bound
/// on their type parameters; generic impls are covered by their arguments.
fn explicit_drop_types(vir: &str) -> HashSet<String> {
    let mut types = HashSet::new();
    for entry in vir.split("\n(@ \"").skip(1) {
        let item = entry.split_whitespace().collect::<Vec<_>>().join(" ");
        let trait_path =
            format!(":trait_path vlitebox_externals::t%spin_s{EXPLICIT_DROP_TRAIT} ");
        let Some((_, rest)) = item.split_once(&trait_path) else {
            continue;
        };
        if !item.contains("TraitMethodImpl") {
            continue;
        }
        let bounds = item.split_once(":typ_bounds ").map_or("", |(_, b)| b);
        let bounds = bounds.split_once(":params ").map_or(bounds, |(b, _)| b);
        if bounds.contains(EXPLICIT_DROP_TRAIT) {
            continue;
        }
        let Some(path) = rest
            .strip_prefix(":trait_typ_args ((Typ Datatype (Dt Path ")
            .and_then(|path| path.split([')', ' ']).next())
        else {
            continue;
        };
        if let Some((_, name)) = path.rsplit_once("t%") {
            types.insert(name.to_string());
        }
    }
    types
}

/// Whether `ty` holds a value of one of `types` rather than a reference.
fn holds_explicit_drop(ty: &str, types: &HashSet<String>) -> bool {
    let is_ident = |c: char| c.is_alphanumeric() || c == '_';
    !ty.trim_start_matches('(').starts_with('&')
        && types.iter().any(|name| {
            ty.match_indices(name.as_str()).any(|(at, _)| {
                !ty[..at].ends_with(is_ident) && !ty[at + name.len()..].starts_with(is_ident)
            })
        })
}

/// Signature span of a function Verus verifies: `(path, first line, last line)`.
type VerifiedSpan = (String, usize, usize);

/// Parses `PATH:LINE:COL: LINE:COL (#N)`.
fn parse_span(span: &str) -> Option<VerifiedSpan> {
    let (start, end) = span.split_once(": ")?;
    let mut start = start.split(':');
    let path = start.next()?.to_string();
    let first = start.next()?.parse().ok()?;
    let last = end.split(':').next()?.parse().ok()?;
    Some((path, first, last))
}

/// Returns the signature spans of exec functions whose bodies Verus verifies:
/// those with `:proxy None` and a body.
fn verified_spans(vir: &str) -> Vec<VerifiedSpan> {
    let mut spans = Vec::new();
    for entry in vir.split("\n(@ \"").skip(1) {
        let Some((span, item)) = entry.split_once("\" (") else {
            continue;
        };
        let item = item.split_whitespace().collect::<Vec<_>>().join(" ");
        let field = |name: &str| {
            item.split_once(name)
                .and_then(|(_, rest)| rest.split(' ').next())
                .unwrap_or_default()
                .to_string()
        };
        if item.starts_with("Function ")
            && field(" :proxy ") == "None"
            && field(" :mode ") == "Exec"
            && !item.contains(":body None :return_opaque_type_eqs")
        {
            spans.extend(parse_span(span));
        }
    }
    spans
}

/// A MIR local: its name, type, and optional source `(path, line)`.
type Local<'a> = (&'a str, &'a str, Option<(&'a str, usize)>);

/// Parses `let [mut] _N: TYPE; // ... at PATH:LINE:COL: ...`.
fn parse_local(line: &str) -> Option<Local<'_>> {
    let rest = line.trim_start().strip_prefix("let ")?;
    let rest = rest.strip_prefix("mut ").unwrap_or(rest);
    let (code, comment) = rest.split_once(" // ").unwrap_or((rest, ""));
    let (local, ty) = code.trim_end().strip_suffix(';')?.split_once(": ")?;
    let span = comment.rsplit_once(" at ").and_then(|(_, span)| {
        let mut parts = span.split(':');
        Some((parts.next()?, parts.next()?.parse().ok()?))
    });
    Some((local, ty, span))
}

fn first_local(place: &str) -> Option<&str> {
    let start = place.find('_')?;
    let len = place[start + 1..]
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(place.len() - start - 1);
    Some(&place[start..=start + len])
}

/// Yields `(local, type)` for each parameter of a header `fn NAME(_1: T, ...) -> RET {`.
fn fn_params(header: &str) -> impl Iterator<Item = (&str, &str)> {
    let mut params = Vec::new();
    if let Some(open) = header.find("(_1: ") {
        let (mut depth, mut start, mut prev) = (0usize, open + 1, ' ');
        for (at, c) in header.char_indices().skip_while(|&(at, _)| at <= open) {
            match c {
                '(' | '<' | '[' => depth += 1,
                '>' if prev == '-' => {}
                ')' | '>' | ']' if depth > 0 => depth -= 1,
                ',' | ')' if depth == 0 => {
                    params.extend(header[start..at].trim().split_once(": "));
                    start = at + 1;
                    if c == ')' {
                        break;
                    }
                }
                _ => {}
            }
            prev = c;
        }
    }
    params.into_iter()
}

/// Returns the MIR name of a function header `fn NAME(ARGS) -> RET {`.
fn fn_name(header: &str) -> &str {
    let name = header.strip_prefix("fn ").unwrap_or(header);
    name.split_once('(').map_or(name, |(name, _)| name)
}

/// Returns the MIR functions Verus verifies, matched by their `_0` span;
/// closures inherit their parent's status.
fn verified_functions<'a>(mir: &'a str, spans: &[VerifiedSpan]) -> HashSet<&'a str> {
    let mut verified = HashSet::new();
    let mut function = "";
    for line in mir.lines() {
        if line.starts_with("fn ") {
            function = fn_name(line);
        } else if let Some(("_0", _, Some((path, line_no)))) = parse_local(line)
            && spans
                .iter()
                .any(|(p, first, last)| p == path && (*first..=*last).contains(&line_no))
        {
            verified.insert(function);
        }
    }
    verified
}

fn is_verified(function: &str, verified: &HashSet<&str>) -> bool {
    let mut name = function;
    loop {
        if verified.contains(name) {
            return true;
        }
        match name.rsplit_once("::{") {
            Some((parent, _)) => name = parent,
            None => return false,
        }
    }
}

/// Whether `line` takes a mutable or raw borrow mentioning `local` anywhere.
fn borrows_mut(line: &str, local: &str) -> bool {
    (line.contains("&mut ") || line.contains("&raw "))
        && line.match_indices(local).any(|(at, _)| {
            let before = line[..at].chars().next_back();
            let after = line[at + local.len()..].chars().next();
            !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
                && !after.is_some_and(|c| c.is_ascii_digit())
        })
}

/// Whether guard `local` keeps its invariant: it is only assigned by spin's
/// `lock`/`write` and never mutably borrowed, so it never reaches `deref_mut`.
fn is_unmodified_guard(body: &[&str], local: &str) -> bool {
    let assignment = format!("{local} = ");
    let mut acquired = false;
    for line in body {
        let line = line.trim_start();
        if let Some(rhs) = line.strip_prefix(&assignment) {
            let callee = rhs.split_once('(').map_or("", |(callee, _)| callee);
            if !ACQUIRE_FNS
                .iter()
                .any(|(path, name)| callee.starts_with(path) && callee.ends_with(name))
            {
                return false;
            }
            acquired = true;
        }
        if borrows_mut(line, local) {
            return false;
        }
    }
    acquired
}

/// The place a `drop(PLACE)` terminator or a `core::mem::drop` call releases.
fn dropped_place(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("drop(").or_else(|| {
        let (_, call) = line.split_once(" = core::mem::drop::<")?;
        Some(call.split_once(">(move ")?.1)
    })?;
    Some(rest.split_once(") ->").map_or(rest, |(place, _)| place))
}

fn implicit_drops(mir: &str, spans: &[VerifiedSpan], types: &HashSet<String>) -> Vec<ImplicitDrop> {
    let verified_fns = verified_functions(mir, spans);
    let mut drops = Vec::new();
    let mut bodies: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in mir.lines() {
        if line.starts_with("fn ") {
            bodies.push((line, Vec::new()));
        } else if let Some((_, body)) = bodies.last_mut() {
            body.push(line);
        }
    }

    for (header, body) in bodies {
        let function = header.split_once(" {").map_or(header, |(f, _)| f);
        if !is_verified(fn_name(header), &verified_fns) || function.contains(RELEASE_FN) {
            continue;
        }
        let mut locals: HashMap<&str, &str> = fn_params(header).collect();
        let mut cleanup = false;
        for line in &body {
            let trimmed = line.trim_start();
            if let Some((local, ty, _)) = parse_local(line) {
                locals.insert(local, ty);
            } else if trimmed.starts_with("bb") && trimmed.ends_with(": {") {
                cleanup = trimmed.contains("(cleanup)");
            } else if let Some(place) = dropped_place(trimmed) {
                if cleanup {
                    continue;
                }
                let ty = first_local(place)
                    .and_then(|local| locals.get(local))
                    .copied()
                    .unwrap_or_default();
                let projected = place.rsplit_once(": ").map_or("", |(_, t)| t);
                if !holds_explicit_drop(ty, types) && !holds_explicit_drop(projected, types) {
                    continue;
                }
                if locals.contains_key(place) && is_unmodified_guard(&body, place) {
                    continue;
                }
                drops.push(ImplicitDrop {
                    function: function.into(),
                    place: place.into(),
                    ty: ty.into(),
                });
            }
        }
    }
    drops
}

fn run() -> Result<usize, String> {
    let args = parse_args()?;
    let mut failures = 0;
    for dump in dump(&args)? {
        let spans = verified_spans(&dump.vir);
        let types = explicit_drop_types(&dump.vir);
        for drop in implicit_drops(&dump.mir, &spans, &types) {
            failures += 1;
            println!(
                "{}: {}: implicit drop of {}: {}",
                dump.package, drop.function, drop.place, drop.ty
            );
        }
    }
    Ok(failures)
}

fn main() -> ExitCode {
    match run() {
        Ok(0) => {
            println!("no implicit drops of ExplicitDrop types");
            ExitCode::SUCCESS
        }
        Ok(failures) => {
            eprintln!(
                "{failures} implicit drop(s) of ExplicitDrop types; call explicit_drop instead"
            );
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
