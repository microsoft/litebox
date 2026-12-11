// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Checks that verified code never drops a `MutexGuard` implicitly.
//!
//! Verus cannot attach a precondition to `Drop`, so verified code must release
//! each guard via `explicit_drop`, which requires the mutex invariant. This tool
//! runs `cargo verus focus` on each given package, dumps its MIR and Verus's VIR
//! log, and reports every non-cleanup `drop` of a place holding a `MutexGuard` by
//! value in a verified function other than `explicit_drop` itself.
//!
//! The verified functions are taken from Verus itself: the VIR exec functions
//! with a body that are not assumed specifications. External and
//! `external_body` functions are skipped. Closures inherit their parent's status.
//!
//! Usage: `explicit_drop_checker [--workspace DIR] -p PACKAGE...`.
//! Set `CARGO` to override the cargo command and `CARGO_TARGET_DIR` to override
//! the default `target/explicit_drop_checker` directory.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const GUARD_TYPE: &str = "MutexGuard<";
const RELEASE_FN: &str = "::explicit_drop(";

struct Args {
    workspace: PathBuf,
    packages: Vec<String>,
}

struct ImplicitDrop {
    function: String,
    place: String,
    ty: String,
}

fn parse_args() -> Result<Args, String> {
    let mut workspace = std::env::current_dir().map_err(|e| e.to_string())?;
    let mut packages = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-p" | "--package" => packages.push(args.next().ok_or("missing package")?),
            "--workspace" => workspace = args.next().ok_or("missing workspace")?.into(),
            _ => return Err(format!("unknown argument `{arg}`")),
        }
    }
    if packages.is_empty() {
        return Err("usage: explicit_drop_checker [--workspace DIR] -p PACKAGE...".into());
    }
    Ok(Args {
        workspace,
        packages,
    })
}

/// MIR and VIR emitted for one package.
struct Dump {
    package: String,
    mir: String,
    vir: String,
}

/// Runs `cargo verus focus` for each package, emitting MIR and the VIR log.
///
/// Packages run one at a time because Verus names every VIR log `crate.vir`.
fn dump(args: &Args) -> Result<Vec<Dump>, String> {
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
        let read = |path: &Path| {
            std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
        };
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

fn holds_guard(ty: &str) -> bool {
    ty.contains(GUARD_TYPE) && !ty.trim_start_matches('(').starts_with('&')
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

/// Returns the signature spans of exec functions whose bodies Verus verifies.
///
/// Each top-level VIR entry is `(@ "SPAN" (Function :name ... :proxy P ...
/// :mode M ... :body B :return_opaque_type_eqs ...))`. Functions that are
/// external, `external_body`, or assumed specifications (`:proxy (@ ...)`)
/// either do not appear or have `:body None`.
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

/// Returns the MIR name of a function header `fn NAME(ARGS) -> RET {`.
fn fn_name(header: &str) -> &str {
    let name = header.strip_prefix("fn ").unwrap_or(header);
    name.split_once('(').map_or(name, |(name, _)| name)
}

/// Returns the names of MIR functions whose bodies Verus verifies.
///
/// A function is matched through its return place `_0`, whose span lies in the
/// signature. Closures and other nested bodies inherit their parent's status.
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

fn implicit_drops(mir: &str, spans: &[VerifiedSpan]) -> Vec<ImplicitDrop> {
    let verified_fns = verified_functions(mir, spans);
    let mut drops = Vec::new();
    let mut function = String::new();
    let mut verified = false;
    let mut locals: HashMap<String, String> = HashMap::new();
    let mut cleanup = false;

    for line in mir.lines() {
        let trimmed = line.trim_start();
        if line.starts_with("fn ") {
            function = line.split_once(" {").map_or(line, |(f, _)| f).into();
            verified = is_verified(fn_name(line), &verified_fns);
            locals.clear();
            cleanup = false;
        } else if let Some((local, ty, _)) = parse_local(line) {
            locals.insert(local.into(), ty.into());
        } else if trimmed.starts_with("bb") && trimmed.ends_with(": {") {
            cleanup = trimmed.contains("(cleanup)");
        } else if let Some(rest) = trimmed.strip_prefix("drop(") {
            if cleanup || !verified || function.contains(RELEASE_FN) {
                continue;
            }
            let place = rest.split_once(") ->").map_or(rest, |(p, _)| p);
            let ty = first_local(place)
                .and_then(|local| locals.get(local))
                .cloned()
                .unwrap_or_default();
            let projected = place.rsplit_once(": ").map_or("", |(_, t)| t);
            if holds_guard(&ty) || holds_guard(projected) {
                drops.push(ImplicitDrop {
                    function: function.clone(),
                    place: place.into(),
                    ty,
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
        for drop in implicit_drops(&dump.mir, &spans) {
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
            println!("no implicit MutexGuard drops");
            ExitCode::SUCCESS
        }
        Ok(failures) => {
            eprintln!("{failures} implicit MutexGuard drop(s); call explicit_drop instead");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
