// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Links with the bootloader's VTL1 linker script, and embeds OP-TEE's images
//! (see `src/optee.rs`):
//!
//! - The ring-3 OP-TEE runner, `litebox_runner_optee_on_vm_userland`, built
//!   here for this profile with its `dynamic-tas` feature, and this crate's
//!   `allow-unsigned-dynamic-ta` and `idks-production`; it verifies TAs against
//!   the certificate `LITEBOX_TA_VERIFY_CERT` names, if set. Or a prebuilt one
//!   that `LITEBOX_OPTEE_RUNNER` names.
//! - ldelf, which `LITEBOX_LDELF` names, as for the legacy LVBS runner; empty
//!   without it.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    let dir = env::var("CARGO_MANIFEST_DIR").expect("set by Cargo");
    let script = env::var("DEP_LITEBOX_BOOTLOADER_LINKER_SCRIPT")
        .expect("litebox_bootloader provides its linker script");
    println!("cargo::rustc-link-arg-bins=--script={script}");
    // Cargo does not track the linker script, as it is not a Rust source.
    println!("cargo::rerun-if-changed={script}");
    println!("cargo::rerun-if-changed=build.rs");
    let out = PathBuf::from(env::var_os("OUT_DIR").expect("set by Cargo"));
    ldelf(&out);
    optee_runner(Path::new(&dir), &out);
}

fn ldelf(out: &Path) {
    println!("cargo::rerun-if-env-changed=LITEBOX_LDELF");
    let output = out.join("ldelf.elf");
    match env::var_os("LITEBOX_LDELF") {
        Some(ldelf) => {
            let ldelf = PathBuf::from(ldelf);
            println!("cargo::rerun-if-changed={}", ldelf.display());
            fs::copy(&ldelf, &output)
                .unwrap_or_else(|error| panic!("LITEBOX_LDELF: {}: {error}", ldelf.display()));
        }
        None => write_if_changed(&output, &[]),
    }
}

/// See the module docs.
fn optee_runner(dir: &Path, out: &Path) {
    println!("cargo::rerun-if-env-changed=LITEBOX_OPTEE_RUNNER");
    println!("cargo::rerun-if-env-changed=LITEBOX_TA_VERIFY_CERT");
    let output = out.join("optee-runner.elf");
    if let Some(runner) = env::var_os("LITEBOX_OPTEE_RUNNER") {
        let runner = PathBuf::from(runner);
        println!("cargo::rerun-if-changed={}", runner.display());
        let image = fs::read(&runner)
            .unwrap_or_else(|error| panic!("LITEBOX_OPTEE_RUNNER: {}: {error}", runner.display()));
        write_if_changed(&output, &image);
        return;
    }
    let crate_dir = dir.join("../litebox_runner_optee_on_vm_userland");
    let target_dir = out.join("optee-runner");
    let release = env::var("PROFILE").as_deref() == Ok("release");
    let mut features = vec!["dynamic-tas"];
    for (feature, set) in [
        (
            "allow-unsigned-dynamic-ta",
            "CARGO_FEATURE_ALLOW_UNSIGNED_DYNAMIC_TA",
        ),
        ("idks-production", "CARGO_FEATURE_IDKS_PRODUCTION"),
    ] {
        if env::var_os(set).is_some() {
            features.push(feature);
        }
    }
    // This build's toolchain (the one rustup picked, which Cargo names in
    // `CARGO`, `RUSTC` and `RUSTUP_TOOLCHAIN`), not the runner's own: it
    // need not be installed, nor its `x86_64-unknown-none` target, which
    // `-Z build-std` replaces, from `rust-src`, as for this build.
    let mut cargo = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    cargo
        .current_dir(&crate_dir)
        .args(["build", "--locked", "--features", &features.join(",")])
        .args([
            "-Z",
            "build-std=core,alloc",
            "-Z",
            "build-std-features=compiler-builtins-mem",
        ])
        .arg("--target-dir")
        .arg(&target_dir);
    if release {
        cargo.arg("--release");
    }
    // The image's room is VTL1's first 16 MiB (see the bootloader's VTL1 front
    // end), part of which the boot heap needs: no debug info, which the
    // kernel does not load, and, in debug builds, optimized code (with debug
    // assertions).
    if release {
        cargo.env("CARGO_PROFILE_RELEASE_STRIP", "debuginfo");
    } else {
        cargo
            .env("CARGO_PROFILE_DEV_STRIP", "debuginfo")
            .env("CARGO_PROFILE_DEV_OPT_LEVEL", "1");
    }
    // Its own flags (its `.cargo/config.toml`), not this build's, whose flags
    // and wrappers (e.g., clippy's) Cargo passes on to build scripts.
    for var in [
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "CARGO_TARGET_DIR",
        "CARGO_BUILD_TARGET",
    ] {
        cargo.env_remove(var);
    }
    let status = cargo
        .status()
        .unwrap_or_else(|error| panic!("cargo build of the OP-TEE runner: {error}"));
    assert!(status.success(), "cargo build of the OP-TEE runner failed");
    let built =
        target_dir
            .join("x86_64-unknown-none")
            .join(if release { "release" } else { "debug" });
    let image = fs::read(built.join("litebox_runner_optee_on_vm_userland"))
        .expect("the OP-TEE runner was built");
    write_if_changed(&output, &image);
    // Rebuilt as its sources change: those its build read.
    let dep_info = fs::read_to_string(built.join("litebox_runner_optee_on_vm_userland.d"))
        .expect("Cargo writes the OP-TEE runner's dep-info");
    for source in dependencies(&dep_info) {
        println!("cargo::rerun-if-changed={source}");
    }
}

/// The prerequisites in Makefile-style `dep_info` (`target: dep dep ...`,
/// spaces in paths escaped).
fn dependencies(dep_info: &str) -> Vec<String> {
    let mut deps = Vec::new();
    for line in dep_info.lines() {
        let Some((_, prerequisites)) = line.split_once(": ") else {
            continue;
        };
        let mut current = String::new();
        let mut chars = prerequisites.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => current.extend(chars.next()),
                ' ' => deps.extend((!current.is_empty()).then(|| std::mem::take(&mut current))),
                c => current.push(c),
            }
        }
        deps.extend((!current.is_empty()).then_some(current));
    }
    deps
}

/// So that an unchanged image does not rebuild the crate.
fn write_if_changed(path: &Path, contents: &[u8]) {
    if fs::read(path).ok().as_deref() != Some(contents) {
        fs::write(path, contents).expect("OUT_DIR is writable");
    }
}
