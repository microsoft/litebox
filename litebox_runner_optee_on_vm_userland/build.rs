// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

fn main() {
    let script = std::env::var("DEP_LITEBOX_PLATFORM_VM_USERLAND_LINKER_SCRIPT")
        .expect("litebox_platform_vm_userland provides its linker script");
    println!("cargo::rustc-link-arg-bins=--script={script}");
    // Cargo does not track the linker script, as it is not a Rust source.
    println!("cargo::rerun-if-changed={script}");
    ta_signing_cert();
}

/// The TA signing certificate for `dynamic-tas`, from `LITEBOX_TA_VERIFY_CERT`,
/// if set; otherwise empty, which verifies no signed TA.
fn ta_signing_cert() {
    const CERT_ENV: &str = "LITEBOX_TA_VERIFY_CERT";
    println!("cargo::rerun-if-env-changed={CERT_ENV}");
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR"));
    let cert = match std::env::var_os(CERT_ENV) {
        Some(path) => {
            let path = std::path::PathBuf::from(path);
            println!("cargo::rerun-if-changed={}", path.display());
            let cert = std::fs::read(&path)
                .unwrap_or_else(|error| panic!("{CERT_ENV}: {}: {error}", path.display()));
            assert!(!cert.is_empty(), "{CERT_ENV}: {} is empty", path.display());
            cert
        }
        None => Vec::new(),
    };
    std::fs::write(out.join("ta-signing-cert.der"), cert).expect("OUT_DIR is writable");
}
