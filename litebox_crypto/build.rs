// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Builds an unmodified upstream SymCrypt release into a single relocatable
//! object (`symcrypt.o`) and links it as a static library.
//!
//! Inputs (environment):
//! - `LITEBOX_SYMCRYPT_OBJ`: prebuilt, already checked `symcrypt.o`; skips everything else.
//! - `LITEBOX_SYMCRYPT_SRC`: path to the release tarball (verified against the pin).
//!   Without it, the pinned tarball is downloaded with `curl`.
//! - `LITEBOX_SYMCRYPT_CC` / `LITEBOX_SYMCRYPT_CXX`: C/C++ compilers (default
//!   `cc`/`c++`). GCC and Clang are supported. With Clang, SymCrypt's Release
//!   build adds speculative load hardening (switched to a kernel-safe mode).
//! - `LITEBOX_SYMCRYPT_KEEP_DEBUG`: keep SymCrypt debug info in the object.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Pinned upstream release. Update all four together.
const SYMCRYPT_TAG: &str = "v103.13.0";
const SYMCRYPT_COMMIT: &str = "286762b7730e2b780678f5ab11fef2b1bad639e0";
const SYMCRYPT_COMMIT_TIMESTAMP: &str = "2026-08-05T21:48:57Z";
const SYMCRYPT_TARBALL_SHA256: &str =
    "cbbe6f67b8a4ddb228be79b442daba8d298d743582c32d8233d190fdf7545473";

/// Compiler flags added to SymCrypt's own, for both GCC and Clang.
const SYMCRYPT_C_FLAGS: &[&str] = &[
    "-ffreestanding",
    "-mno-red-zone",
    "-ffunction-sections",
    "-fdata-sections",
    // Mirrors the workspace's `-Cjump-tables=no` (Spectre v1).
    "-fno-jump-tables",
    // The default canary lives at `%fs:0x28`, which is user-controlled in the
    // VTL1 kernel; use the global `__stack_chk_guard` instead.
    "-mstack-protector-guard=global",
    // SymCrypt's CMake adds this only for GCC.
    "-fstack-clash-protection",
    "-fno-asynchronous-unwind-tables",
    "-fno-unwind-tables",
    // SymCrypt forces `-Werror`; do not let compiler upgrades break the build.
    "-Wno-error",
];

/// Retpolines: hardware indirect-branch mitigations are not assumed (Spectre v2).
const GCC_C_FLAGS: &[&str] = &[
    "-mindirect-branch=thunk-inline",
    "-mindirect-branch-register",
    // Distribution GCCs enable CET by default, which conflicts with
    // `-mindirect-branch`; VTL1 does not use CET.
    "-fcf-protection=none",
];

const CLANG_C_FLAGS: &[&str] = &[
    "-mretpoline",
    // SymCrypt's Clang Release build enables speculative load hardening
    // (`-x86-speculative-load-hardening`). Its default mode carries the
    // misspeculation predicate in RSP's high bits, which assumes a low-half
    // stack: on the VTL1 kernel's high-half stack every hardened load would
    // be poisoned to 0xffff_ffff_ffff_ffff. LFENCE mode fences conditional
    // edges instead and never touches RSP.
    "-mllvm",
    "-x86-slh-lfence",
];

/// Compiler-specific flags, chosen by the compiler's predefined macros.
fn compiler_flags(cc: &str) -> &'static [&'static str] {
    let macros = run(Command::new(cc).args(["-dM", "-E", "-x", "c", "/dev/null"]));
    if macros.contains("#define __clang__ ") {
        CLANG_C_FLAGS
    } else if macros.contains("#define __GNUC__ ") {
        GCC_C_FLAGS
    } else {
        panic!("unsupported SymCrypt compiler {cc}: neither GCC nor Clang");
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let symcrypt_dir = manifest_dir.join("symcrypt");

    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=symcrypt");
    for var in [
        "LITEBOX_SYMCRYPT_OBJ",
        "LITEBOX_SYMCRYPT_SRC",
        "LITEBOX_SYMCRYPT_CC",
        "LITEBOX_SYMCRYPT_CXX",
        "LITEBOX_SYMCRYPT_KEEP_DEBUG",
    ] {
        println!("cargo::rerun-if-env-changed={var}");
    }

    let exports = read_list(&symcrypt_dir.join("exports.txt"));
    let imports = read_list(&symcrypt_dir.join("imports.txt"));

    let object = if let Some(prebuilt) = env::var_os("LITEBOX_SYMCRYPT_OBJ") {
        let prebuilt = PathBuf::from(prebuilt);
        println!("cargo::rerun-if-changed={}", prebuilt.display());
        prebuilt
    } else {
        build_object(&symcrypt_dir, &out_dir, &exports)
    };

    check_object(&object, &exports, &imports);

    let lib_dir = out_dir.join("lib");
    fs::create_dir_all(&lib_dir).unwrap();
    let archive = lib_dir.join("libsymcrypt_litebox.a");
    let _ = fs::remove_file(&archive);
    run(Command::new("ar").arg("crs").arg(&archive).arg(&object));
    println!("cargo::rustc-link-search=native={}", lib_dir.display());
    println!("cargo::rustc-link-lib=static=symcrypt_litebox");
}

fn build_object(symcrypt_dir: &Path, out_dir: &Path, exports: &[String]) -> PathBuf {
    let tarball = fetch_tarball(out_dir);
    verify_sha256(&tarball);

    // `scripts/version.py` writes generated headers into the source tree, so
    // always build from a private copy.
    let src = out_dir.join("symcrypt-src");
    let _ = fs::remove_dir_all(&src);
    fs::create_dir_all(&src).unwrap();
    run(Command::new("tar")
        .arg("xzf")
        .arg(&tarball)
        .arg("-C")
        .arg(&src)
        .arg("--strip-components=1"));

    let cc = env::var("LITEBOX_SYMCRYPT_CC").unwrap_or_else(|_| "cc".into());
    let cxx = env::var("LITEBOX_SYMCRYPT_CXX").unwrap_or_else(|_| "c++".into());
    let build = out_dir.join("symcrypt-build");
    let _ = fs::remove_dir_all(&build);
    let c_flags = [SYMCRYPT_C_FLAGS, compiler_flags(&cc)].concat().join(" ");
    run(Command::new("cmake")
        .arg("-S")
        .arg(&src)
        .arg("-B")
        .arg(&build)
        // The release tarball is not a git checkout.
        .env("SYMCRYPT_BRANCH", SYMCRYPT_TAG)
        .env("SYMCRYPT_COMMIT_HASH", &SYMCRYPT_COMMIT[..7])
        .env("SYMCRYPT_COMMIT_TIMESTAMP", SYMCRYPT_COMMIT_TIMESTAMP)
        .arg(format!("-DCMAKE_C_COMPILER={cc}"))
        .arg(format!("-DCMAKE_ASM_COMPILER={cc}"))
        .arg(format!("-DCMAKE_CXX_COMPILER={cxx}"))
        // Freestanding: the compiler cannot link executables.
        .arg("-DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY")
        .arg("-DCMAKE_BUILD_TYPE=Release")
        .arg(format!("-DCMAKE_C_FLAGS={c_flags}"))
        // SymCrypt overwrites `CMAKE_ASM_FLAGS`; the per-config flags are
        // appended. Without this, Clang leaves the hand-written assembly
        // without a `.note.GNU-stack`, i.e., requiring an executable stack.
        .arg("-DCMAKE_ASM_FLAGS_RELEASE=-Wa,--noexecstack")
        .arg("-DSYMCRYPT_OPTEE=ON")
        .arg("-DSYMCRYPT_TARGET_ARCH=AMD64")
        .arg(format!(
            "-DTA_DEV_KIT_INC={}",
            symcrypt_dir.join("libc_stub").display()
        ))
        .arg("-DSYMCRYPT_FIPS_BUILD=ON")
        .arg("-DSYMCRYPT_UNIT_TESTS=OFF")
        .arg("-DSYMCRYPT_STACK_PROTECTION=ON")
        .arg("-DSYMCRYPT_STRIP_BINARY=OFF")
        .arg("-DSYMCRYPT_FIPS_POSTPROCESS=OFF"));
    let jobs = env::var("NUM_JOBS").unwrap_or_else(|_| "1".into());
    run(Command::new("cmake")
        .arg("--build")
        .arg(&build)
        .arg("--target")
        .arg("symcrypt_optee")
        .arg("symcrypt_mlkem")
        .arg("-j")
        .arg(jobs));

    // Package: one relocatable object exposing only the reviewed API.
    let lib = build.join("lib");
    let archive = out_dir.join("symcrypt_optee.a");
    fs::copy(lib.join("libsymcrypt_optee.a"), &archive).unwrap();
    // LiteBox provides the callbacks (allocation, real mutexes, randomness).
    run(Command::new("ar")
        .arg("d")
        .arg(&archive)
        .arg("callbacks_singlethreaded.c.o"));
    let object = out_dir.join("symcrypt.o");
    let mut ld = Command::new("ld");
    ld.arg("-r").arg("-o").arg(&object);
    for symbol in exports {
        ld.arg("-u").arg(symbol);
    }
    // ML-KEM is referenced by the FIPS startup self-tests.
    ld.arg(&archive).arg(lib.join("libsymcrypt_mlkem.a"));
    run(&mut ld);

    let mut objcopy = Command::new("objcopy");
    objcopy
        .arg("--remove-section=.init_array")
        .arg("--remove-section=.fini_array")
        .arg("--redefine-sym")
        .arg("TEE_GenerateRandom=litebox_symcrypt_entropy")
        .arg("--redefine-sym")
        .arg("TEE_Panic=litebox_symcrypt_fatal");
    if env::var_os("LITEBOX_SYMCRYPT_KEEP_DEBUG").is_none() {
        objcopy.arg("--strip-debug");
    }
    for symbol in exports {
        objcopy.arg(format!("--keep-global-symbol={symbol}"));
    }
    objcopy.arg(&object);
    run(&mut objcopy);
    object
}

fn fetch_tarball(out_dir: &Path) -> PathBuf {
    if let Some(src) = env::var_os("LITEBOX_SYMCRYPT_SRC") {
        let src = PathBuf::from(src);
        println!("cargo::rerun-if-changed={}", src.display());
        return src;
    }
    let tarball = out_dir.join(format!("symcrypt-{SYMCRYPT_TAG}.tar.gz"));
    if !tarball.exists() {
        let url = format!(
            "https://github.com/microsoft/SymCrypt/archive/refs/tags/{SYMCRYPT_TAG}.tar.gz"
        );
        let partial = tarball.with_extension("partial");
        run(Command::new("curl")
            .args([
                "--fail",
                "--location",
                "--silent",
                "--show-error",
                "--output",
            ])
            .arg(&partial)
            .arg(&url));
        fs::rename(&partial, &tarball).unwrap();
    }
    tarball
}

fn verify_sha256(tarball: &Path) {
    let output = run(Command::new("sha256sum").arg(tarball));
    let digest = output.split_whitespace().next().unwrap_or_default();
    assert_eq!(
        digest,
        SYMCRYPT_TARBALL_SHA256,
        "{} does not match the pinned SymCrypt {SYMCRYPT_TAG} release",
        tarball.display()
    );
}

/// Enforce the reviewed boundary: exact exports and imports, no
/// indirect branches outside retpoline thunks, no `%fs`-based canary reads,
/// and no speculation state encoded in RSP (unusable on a high-half stack).
fn check_object(object: &Path, exports: &[String], imports: &[String]) {
    let defined = symbols(object, &["-g", "--defined-only"]);
    assert_eq!(
        defined,
        sorted(exports),
        "symcrypt.o exports differ from symcrypt/exports.txt"
    );
    let mut undefined = symbols(object, &["-u"]);
    // Only gcc-built objects reference the GOT base symbol.
    undefined.retain(|s| s != "_GLOBAL_OFFSET_TABLE_");
    assert_eq!(
        undefined,
        sorted(imports),
        "symcrypt.o imports differ from symcrypt/imports.txt"
    );

    check_noexec_stack(object);

    let disassembly = run(Command::new("objdump")
        .arg("-d")
        .arg("--no-show-raw-insn")
        .arg(object));
    for line in disassembly.lines() {
        let line = line.trim();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        // Any prefix (`notrack`, `rex64`, ...) may precede the mnemonic.
        if tokens.windows(2).any(|pair| {
            (pair[0].starts_with("call") || pair[0].starts_with("jmp")) && pair[1].starts_with('*')
        }) {
            panic!("symcrypt.o contains an indirect branch (retpolines missing): {line}");
        }
        assert!(
            !line.contains("%fs:"),
            "symcrypt.o reads %fs (stack protector guard not global): {line}"
        );
    }
    check_no_rsp_predicate_state(&disassembly);
}

/// Linkers refuse (or warn about) objects without a non-executable
/// `.note.GNU-stack`; `ld -r` only emits one if every input had it.
fn check_noexec_stack(object: &Path) {
    let sections = run(Command::new("readelf").args(["-S", "-W"]).arg(object));
    let note = sections
        .lines()
        .find(|line| line.contains(".note.GNU-stack"))
        .unwrap_or_else(|| panic!("symcrypt.o has no .note.GNU-stack (executable stack)"));
    let flags = note.split_whitespace().rev().nth(3).unwrap_or_default();
    assert!(
        !flags.contains('X'),
        "symcrypt.o requests an executable stack: {note}"
    );
}

/// Speculative load hardening's default mode merges its predicate into RSP
/// (`or %reg,%rsp`) and reads it back as `mov %rsp,%reg` followed shortly by
/// `sar $0x3f,%reg`. Reject both idioms; neither occurs in ordinary code.
fn check_no_rsp_predicate_state(disassembly: &str) {
    /// How many instructions after `mov %rsp,%reg` the extraction may follow.
    const WINDOW: usize = 4;
    let mut rsp_copy: Option<(String, usize)> = None;
    for line in disassembly.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(index) = tokens.iter().position(|t| {
            t.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
                && !t.is_empty()
        }) else {
            continue;
        };
        let mnemonic = tokens[index];
        let operands = tokens.get(index + 1).copied().unwrap_or("");
        let mut parts = operands.split(',');
        let (source, destination) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        assert!(
            !(mnemonic.starts_with("or") && destination == "%rsp"),
            "symcrypt.o merges state into RSP (speculative load hardening): {line}"
        );
        if let Some((register, age)) = &mut rsp_copy {
            assert!(
                !(mnemonic.starts_with("sar") && source == "$0x3f" && destination == register),
                "symcrypt.o extracts state from RSP (speculative load hardening): {line}"
            );
            *age += 1;
            if *age > WINDOW {
                rsp_copy = None;
            }
        }
        if mnemonic.starts_with("mov") && source == "%rsp" {
            rsp_copy = Some((destination.to_owned(), 0));
        }
    }
}

fn symbols(object: &Path, args: &[&str]) -> Vec<String> {
    let output = run(Command::new("nm").args(args).arg(object));
    sorted(
        &output
            .lines()
            .filter_map(|line| line.split_whitespace().last())
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    )
}

fn sorted(list: &[String]) -> Vec<String> {
    let mut list = list.to_vec();
    list.sort();
    list.dedup();
    list
}

fn read_list(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

fn run(command: &mut Command) -> String {
    let output = command
        .output()
        .unwrap_or_else(|e| panic!("failed to run {command:?}: {e}"));
    assert!(
        output.status.success(),
        "{command:?} failed with {}\nstdout:\n{}\nstderr:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}
