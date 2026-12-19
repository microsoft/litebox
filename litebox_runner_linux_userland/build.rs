// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! In each `tests/*.c`, put `// litebox-test: <directive>` lines after the license header.
//!
//! Declare exactly one kind: bare `standalone` or `multiprocess`, or `multiprocess-exec-child`,
//! `requires-broker`, `explicitly-driven-sweep-excluded`, or `helper-program` followed by
//! ` = "reason"` with a nonempty reason.
//!
//! Optional directives:
//! - `skip-native = "reason"` skips the native sweep. `skip-riscv64 = "reason"` skips the
//!   LiteBox sweeps on RISC-V but leaves the native sweep unchanged.
//!   Excluded tests and helpers allow neither; `requires-broker` allows only `skip-native`.
//! - `env = "KEY=VALUE"` (all sweeps) and `env-litebox = "KEY=VALUE"` (LiteBox only) are
//!   repeatable, but keys must be unique. `HOME`, `LD_LIBRARY_PATH`, and `TMPDIR` are reserved.
//! - `userland-broker` requires at least one `env` and enables the broker for Linux LiteBox
//!   sweeps. The flag does not skip the test. Non-Linux LiteBox runs omit both kinds of env
//!   directives; native Linux runs apply `env` without starting a broker.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::{env, fs};

struct TestSettings<'a> {
    kind: &'a str,
    skip_native: Option<&'a str>,
    skip_riscv64: Option<&'a str>,
    env: Vec<&'a str>,
    env_litebox: Vec<&'a str>,
    userland_broker: bool,
}

fn parse_header<'a>(name: &str, source: &'a str) -> TestSettings<'a> {
    let mut kind = None;
    let mut skip_native = None;
    let mut skip_riscv64 = None;
    let mut env: Vec<&str> = Vec::new();
    let mut env_litebox = Vec::new();
    let mut userland_broker = false;

    for line in source
        .lines()
        .map(str::trim)
        .take_while(|line| line.is_empty() || line.starts_with("//"))
    {
        let Some(directive) = line.strip_prefix("// litebox-test:").map(str::trim) else {
            continue;
        };
        let (key, value) = directive
            .split_once('=')
            .map_or((directive, None), |(key, value)| {
                (key.trim(), Some(value.trim()))
            });
        let quoted_value = || {
            value
                .and_then(|value| value.strip_prefix('"')?.strip_suffix('"'))
                .filter(|value| !value.contains(['"', '\0']))
                .unwrap_or_else(|| panic!("{name}: expected a quoted value for {key}"))
        };
        match key {
            "standalone"
            | "multiprocess"
            | "multiprocess-exec-child"
            | "requires-broker"
            | "explicitly-driven-sweep-excluded"
            | "helper-program" => {
                if matches!(key, "standalone" | "multiprocess") {
                    assert!(value.is_none(), "{name}: {key} does not take a reason");
                } else {
                    assert!(
                        value.is_some() && !quoted_value().trim().is_empty(),
                        "{name}: {key} requires a nonempty quoted reason"
                    );
                }
                assert!(kind.replace(key).is_none(), "{name}: duplicate test kind");
            }
            "skip-native" => {
                assert!(
                    skip_native.replace(quoted_value()).is_none(),
                    "{name}: duplicate skip-native"
                );
            }
            "skip-riscv64" => {
                assert!(
                    skip_riscv64.replace(quoted_value()).is_none(),
                    "{name}: duplicate skip-riscv64"
                );
            }
            "env" | "env-litebox" => {
                let value = quoted_value();
                let Some((variable, _)) = value.split_once('=').filter(|(key, _)| !key.is_empty())
                else {
                    panic!("{name}: expected KEY=VALUE for {key}");
                };
                assert!(
                    !matches!(variable, "HOME" | "LD_LIBRARY_PATH" | "TMPDIR"),
                    "{name}: {variable} is reserved by the sweep harness"
                );
                assert!(
                    !env.iter()
                        .chain(&env_litebox)
                        .any(|assignment| assignment.split('=').next() == Some(variable)),
                    "{name}: duplicate environment key {variable}"
                );
                if key == "env" {
                    env.push(value);
                } else {
                    env_litebox.push(value);
                }
            }
            "userland-broker" if value.is_none() => {
                assert!(!userland_broker, "{name}: duplicate userland-broker");
                userland_broker = true;
            }
            _ => panic!("{name}: unknown litebox-test directive {directive:?}"),
        }
    }

    let kind = kind.unwrap_or_else(|| panic!("{name}: missing test kind"));
    let excluded = matches!(kind, "explicitly-driven-sweep-excluded" | "helper-program");
    assert!(
        !userland_broker || !env.is_empty(),
        "{name}: userland-broker requires an env directive"
    );
    assert!(
        skip_native.is_none() || !excluded,
        "{name}: skip-native is not allowed for {kind}"
    );
    assert!(
        skip_riscv64.is_none() || !(excluded || kind == "requires-broker"),
        "{name}: skip-riscv64 is not allowed for {kind}"
    );
    TestSettings {
        kind,
        skip_native,
        skip_riscv64,
        env,
        env_litebox,
        userland_broker,
    }
}

fn main() -> std::io::Result<()> {
    println!("cargo:rerun-if-changed=tests");
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let mut files = Vec::new();
    for entry in fs::read_dir(manifest_dir.join("tests"))? {
        let path = entry?.path();
        if path.is_file() && path.extension().and_then(|ext| ext.to_str()) == Some("c") {
            files.push(path);
        }
    }
    files.sort();

    let mut generated =
        String::from("macro_rules! for_each_c_test {\n    ($callback:ident) => {\n");
    for path in files {
        let name = path.file_name().unwrap().to_str().unwrap();
        let contents = fs::read_to_string(&path)?;
        let TestSettings {
            kind,
            skip_native,
            skip_riscv64,
            env,
            env_litebox,
            userland_broker,
        } = parse_header(name, &contents);
        if kind == "helper-program" {
            continue;
        }
        let stem = path.file_stem().unwrap().to_str().unwrap();
        assert!(
            !matches!(stem, "_" | "self" | "Self" | "super" | "crate")
                && stem.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && stem.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "cannot use C test file {name:?} as a Rust test identifier"
        );
        let kind = kind.replace('-', "_");
        let source = format!("./tests/{name}");
        write!(
            generated,
            "        $callback!({kind} r#{stem}, {source:?}, &{env:?}, &{env_litebox:?}, {userland_broker}"
        )
        .unwrap();
        if let Some(reason) = skip_native {
            write!(generated, ", ignore_natively = {reason:?}").unwrap();
        }
        if let Some(reason) = skip_riscv64 {
            write!(generated, ", ignore_on_riscv64 = {reason:?}").unwrap();
        }
        generated.push_str(");\n");
    }
    generated.push_str("    };\n}\n");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    fs::write(out_dir.join("c_tests.rs"), generated)
}
