// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! LiteBox cryptography, backed by an unmodified upstream SymCrypt release.
//!
//! Every cryptographic algorithm runs in SymCrypt; this crate only holds state,
//! formats inputs, and enforces policy. SymCrypt is consumed as a single
//! relocatable object built from the pinned upstream release (see `build.rs`).
//!
//! [`init`] must run before the first use from a restricted context (e.g., the
//! LVBS vault); elsewhere, every entry point initializes lazily.

#![cfg(target_arch = "x86_64")]
#![no_std]

extern crate alloc;

mod aes;
mod drbg;
mod ecc;
mod ffi;
mod glue;
mod hash;
mod rsa;

pub use aes::AesCtr;
pub use drbg::CtrDrbgState;
pub use ecc::p384;
pub use glue::{PlatformHooks, SCRATCH_ALIGN, entropy, set_platform_hooks};
pub use hash::{HkdfHash, Sha256, Sha384, Sha512, hkdf, hmac_sha256, sha256, sha384, sha512};
pub use rsa::{MAX_MODULUS_BITS, MIN_MODULUS_BITS, RsaHash, RsaPublicKey};

/// A SymCrypt error code (`SYMCRYPT_ERROR`) or a LiteBox policy rejection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(u32);

impl Error {
    /// Rejected by LiteBox before reaching SymCrypt (e.g., invalid lengths).
    pub const INVALID_ARGUMENT: Self = Self(0x800e);

    fn check(code: ffi::SymCryptError) -> Result<(), Self> {
        if code == ffi::SYMCRYPT_NO_ERROR {
            Ok(())
        } else {
            Err(Self(code))
        }
    }

    /// The raw `SYMCRYPT_ERROR` value.
    pub fn code(self) -> u32 {
        self.0
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SymCrypt error {:#x}", self.0)
    }
}

static INIT: spin::Once<()> = spin::Once::new();

/// Initialize SymCrypt (idempotent):
///
/// 1. Randomize the stack-protector canary before any SymCrypt frame exists.
/// 2. `SymCryptModuleMain`: CPU detection, FIPS startup self-tests, RNG lock.
/// 3. Mask AVX/AVX-512/VAES: VTL1 saves only x87/SSE state.
/// 4. Instantiate the global DRBG (seeded from the entropy hook). Callers
///    that bind it to a platform secret with [`provide_entropy`] do so
///    before using its output; nothing is cached across that point.
/// 5. Allocate the shared P-384 curve and run the one-time ECDSA self-test,
///    so neither happens later inside a restricted context.
pub fn init() {
    INIT.call_once(|| {
        glue::randomize_stack_guard();
        // Safety: first SymCrypt call; `SymCryptModuleMain` is the module
        // constructor that SymCrypt normally runs from `.init_array`.
        unsafe { ffi::SymCryptModuleMain() };
        // Safety: written once here, before any other SymCrypt use (`INIT`
        // serializes all callers).
        unsafe {
            *core::ptr::addr_of_mut!(ffi::g_SymCryptCpuFeaturesNotPresent) |=
                ffi::SYMCRYPT_CPU_FEATURE_AVX2
                    | ffi::SYMCRYPT_CPU_FEATURE_AVX512
                    | ffi::SYMCRYPT_CPU_FEATURE_VAES
                    | ffi::SYMCRYPT_CPU_FEATURE_SAVEYMM_NOFAIL
                    | ffi::SYMCRYPT_CPU_FEATURE_SAVEZMM_NOFAIL;
        }
        glue::note_pid();
        let mut discard = [0u8; 128];
        glue::global_random(&mut discard);
        ecc::init();
    });
}

/// Fill `buf` from SymCrypt's global DRBG (AES-256 CTR_DRBG).
pub fn random(buf: &mut [u8]) {
    init();
    if !buf.is_empty() {
        glue::global_random(buf);
    }
}

/// Mix `data` into SymCrypt's DRBG state (`SymCryptProvideEntropy`). Used to
/// bind the DRBG to a platform secret.
pub fn provide_entropy(data: &[u8]) {
    init();
    // Safety: valid readable buffer.
    unsafe { ffi::SymCryptProvideEntropy(data.as_ptr(), data.len()) };
}

#[cfg(test)]
mod tests;
