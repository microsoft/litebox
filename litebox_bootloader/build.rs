// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

fn main() {
    let dir = std::env::var("CARGO_MANIFEST_DIR").expect("set by Cargo");
    // The front end's (see the crate's docs).
    let script = if std::env::var_os("CARGO_FEATURE_VTL1").is_some() {
        "x86_64_vtl1.ld"
    } else {
        "x86_64_kernel.ld"
    };
    println!("cargo::metadata=linker_script={dir}/{script}");
    println!("cargo::rerun-if-changed=build.rs");
}
