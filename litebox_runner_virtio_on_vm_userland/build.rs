// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

#![forbid(unsafe_code)]

fn main() {
    let script = std::env::var("DEP_LITEBOX_PLATFORM_VM_USERLAND_LINKER_SCRIPT")
        .expect("litebox_platform_vm_userland provides its linker script");
    println!("cargo::rustc-link-arg-bins=--script={script}");
    println!("cargo::rustc-link-arg-examples=--script={script}");
    println!("cargo::rerun-if-changed={script}");
}
