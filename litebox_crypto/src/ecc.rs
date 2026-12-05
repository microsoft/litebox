// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Elliptic-curve operations. Only NIST P-384 is used by LiteBox.

use crate::{Error, ffi};
use core::ffi::c_void;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicPtr, Ordering};

/// Shared, read-only curve object, allocated by [`crate::init`] outside any
/// restricted context.
static CURVE_P384: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

pub(crate) fn init() {
    // Safety: valid curve parameters exported by SymCrypt.
    let curve = unsafe { ffi::SymCryptEcurveAllocate(ffi::SymCryptEcurveParamsNistP384, 0) };
    assert!(!curve.is_null(), "failed to allocate the P-384 curve");
    CURVE_P384.store(curve, Ordering::Release);
    // Run the one-time ECDSA self-test (and the key-generation PCT) now:
    // deriving and exporting a throwaway key triggers both.
    let mut private = [0u8; p384::SCALAR_LEN];
    p384::derive_private_key_inner(&[0x5a; 64], &mut private).expect("ECDSA self-test failed");
}

/// An `SYMCRYPT_ECKEY`, wiped and freed on drop. Its memory comes from
/// `SymCryptCallbackAlloc`, i.e., the platform scratch allocator if one is active.
struct EcKey(NonNull<c_void>);

impl EcKey {
    fn new(curve: *mut c_void) -> Result<Self, Error> {
        // Safety: valid curve object.
        NonNull::new(unsafe { ffi::SymCryptEckeyAllocate(curve) })
            .map(Self)
            .ok_or(Error::INVALID_ARGUMENT)
    }
}

impl Drop for EcKey {
    fn drop(&mut self) {
        // Safety: allocated by `SymCryptEckeyAllocate`, freed once (wipes it).
        unsafe { ffi::SymCryptEckeyFree(self.0.as_ptr()) };
    }
}

/// ECDSA on NIST P-384. Private keys are 48-byte big-endian scalars, public
/// keys are 96-byte `X || Y`, signatures are 96-byte `r || s`.
///
/// These functions are safe to call inside the LVBS vault once [`crate::init`]
/// has run (then their `init` calls are a no-op): all memory comes from the
/// platform scratch allocator.
pub mod p384 {
    use super::{CURVE_P384, EcKey, Error, Ordering, ffi};

    pub const SCALAR_LEN: usize = 48;
    pub const PUBLIC_KEY_LEN: usize = 96;
    pub const SIGNATURE_LEN: usize = 96;
    pub const DIGEST_LEN: usize = 48;

    fn curve() -> *mut core::ffi::c_void {
        let curve = CURVE_P384.load(Ordering::Acquire);
        assert!(!curve.is_null(), "litebox_crypto::init has not run");
        curve
    }

    fn import_private(private: &[u8]) -> Result<EcKey, Error> {
        if private.len() != SCALAR_LEN {
            return Err(Error::INVALID_ARGUMENT);
        }
        let key = EcKey::new(curve())?;
        // Safety: valid key object and buffer. SymCrypt validates the scalar
        // and computes the public key.
        Error::check(unsafe {
            ffi::SymCryptEckeySetValue(
                private.as_ptr(),
                private.len(),
                core::ptr::null(),
                0,
                ffi::SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                ffi::SYMCRYPT_ECPOINT_FORMAT_XY,
                ffi::SYMCRYPT_FLAG_ECKEY_ECDSA,
                key.0.as_ptr(),
            )
        })?;
        Ok(key)
    }

    /// Deterministically derive a private key from `seed` (48..=256 bytes)
    /// with `SymCryptEckeyDerive` (CTR_DRBG + rejection sampling).
    pub fn derive_private_key(seed: &[u8], private: &mut [u8; SCALAR_LEN]) -> Result<(), Error> {
        crate::init();
        derive_private_key_inner(seed, private)
    }

    pub(super) fn derive_private_key_inner(
        seed: &[u8],
        private: &mut [u8; SCALAR_LEN],
    ) -> Result<(), Error> {
        let key = EcKey::new(curve())?;
        // Safety: valid key object and buffers.
        unsafe {
            Error::check(ffi::SymCryptEckeyDerive(
                key.0.as_ptr(),
                seed.as_ptr(),
                seed.len(),
                ffi::SYMCRYPT_FLAG_ECKEY_ECDSA,
            ))?;
            Error::check(ffi::SymCryptEckeyGetValue(
                key.0.as_ptr(),
                private.as_mut_ptr(),
                private.len(),
                core::ptr::null_mut(),
                0,
                ffi::SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                ffi::SYMCRYPT_ECPOINT_FORMAT_XY,
                0,
            ))
        }
    }

    /// The public key (`X || Y`) of `private`.
    pub fn public_key(private: &[u8], public: &mut [u8; PUBLIC_KEY_LEN]) -> Result<(), Error> {
        crate::init();
        let key = import_private(private)?;
        // Safety: valid key object and buffer.
        Error::check(unsafe {
            ffi::SymCryptEckeyGetValue(
                key.0.as_ptr(),
                core::ptr::null_mut(),
                0,
                public.as_mut_ptr(),
                public.len(),
                ffi::SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                ffi::SYMCRYPT_ECPOINT_FORMAT_XY,
                0,
            )
        })
    }

    /// Randomized ECDSA signature over a SHA-384 `digest`; `k` comes from
    /// SymCrypt's DRBG.
    pub fn sign(
        private: &[u8],
        digest: &[u8; DIGEST_LEN],
        signature: &mut [u8; SIGNATURE_LEN],
    ) -> Result<(), Error> {
        crate::init();
        let key = import_private(private)?;
        // Safety: valid key object and buffers.
        Error::check(unsafe {
            ffi::SymCryptEcDsaSign(
                key.0.as_ptr(),
                digest.as_ptr(),
                digest.len(),
                ffi::SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                0,
                signature.as_mut_ptr(),
                signature.len(),
            )
        })
    }

    /// Verify an ECDSA signature over a SHA-384 `digest`.
    pub fn verify(
        public: &[u8; PUBLIC_KEY_LEN],
        digest: &[u8; DIGEST_LEN],
        signature: &[u8; SIGNATURE_LEN],
    ) -> Result<(), Error> {
        crate::init();
        let key = EcKey::new(curve())?;
        // Safety: valid key object and buffers.
        unsafe {
            Error::check(ffi::SymCryptEckeySetValue(
                core::ptr::null(),
                0,
                public.as_ptr(),
                public.len(),
                ffi::SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                ffi::SYMCRYPT_ECPOINT_FORMAT_XY,
                ffi::SYMCRYPT_FLAG_ECKEY_ECDSA,
                key.0.as_ptr(),
            ))?;
            Error::check(ffi::SymCryptEcDsaVerify(
                key.0.as_ptr(),
                digest.as_ptr(),
                digest.len(),
                signature.as_ptr(),
                signature.len(),
                ffi::SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                0,
            ))
        }
    }
}
