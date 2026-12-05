// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! RSA signature verification. Callers parse DER themselves and pass the raw
//! big-endian modulus and public exponent.

use crate::{Error, ffi, init};
use core::ffi::c_void;
use core::ptr::NonNull;

/// The smallest accepted modulus. 1024-bit RSA is too weak; SymCrypt itself
/// accepts moduli down to 256 bits, so LiteBox enforces this.
pub const MIN_MODULUS_BITS: u32 = 2048;
/// The largest accepted modulus. Checked before allocation: SymCrypt allocates
/// a key object for the requested size before rejecting oversized moduli.
pub const MAX_MODULUS_BITS: u32 = 16384;

/// An RSA public key (`SYMCRYPT_RSAKEY`), owned by SymCrypt.
pub struct RsaPublicKey {
    key: NonNull<c_void>,
    modulus_bits: u32,
}

// Safety: SymCrypt key objects are immutable after `SetValue`, and verification
// only reads them.
unsafe impl Send for RsaPublicKey {}
// Safety: see above.
unsafe impl Sync for RsaPublicKey {}

/// The digest algorithm of a PKCS#1 v1.5 signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RsaHash {
    Sha256,
    Sha512,
}

impl RsaPublicKey {
    /// Import a public key from its big-endian modulus and public exponent.
    ///
    /// Enforces the RFC 8017 (section 3.1) public-key constraints that SymCrypt
    /// does not check on import: the modulus is odd, and the exponent is odd
    /// with `3 <= e < n` (`e` fits in 64 bits and `n` has at least 2048). The
    /// modulus must have [`MIN_MODULUS_BITS`]..=[`MAX_MODULUS_BITS`] bits.
    pub fn from_components(modulus: &[u8], public_exponent: &[u8]) -> Result<Self, Error> {
        init();
        let modulus = strip_leading_zeros(modulus);
        let exponent = strip_leading_zeros(public_exponent);
        let (Some(&first), Some(&last)) = (modulus.first(), modulus.last()) else {
            return Err(Error::INVALID_ARGUMENT);
        };
        let modulus_bits = u32::try_from(modulus.len())
            .ok()
            .and_then(|len| len.checked_mul(8))
            .ok_or(Error::INVALID_ARGUMENT)?
            - first.leading_zeros();
        if !(MIN_MODULUS_BITS..=MAX_MODULUS_BITS).contains(&modulus_bits)
            || last & 1 == 0
            || exponent.is_empty()
            || exponent.len() > 8
        {
            return Err(Error::INVALID_ARGUMENT);
        }
        let mut exponent_bytes = [0u8; 8];
        exponent_bytes[8 - exponent.len()..].copy_from_slice(exponent);
        let exponent = u64::from_be_bytes(exponent_bytes);
        if exponent < 3 || exponent & 1 == 0 {
            return Err(Error::INVALID_ARGUMENT);
        }

        let params = ffi::RsaParams {
            version: 1,
            n_bits_of_modulus: modulus_bits,
            n_primes: 0,
            n_pub_exp: 1,
        };
        // Safety: valid parameters.
        let key = NonNull::new(unsafe { ffi::SymCryptRsakeyAllocate(&raw const params, 0) })
            .ok_or(Error::INVALID_ARGUMENT)?;
        let key = Self { key, modulus_bits };
        // Safety: valid buffers; `key` was allocated for this modulus size.
        Error::check(unsafe {
            ffi::SymCryptRsakeySetValue(
                modulus.as_ptr(),
                modulus.len(),
                &raw const exponent,
                1,
                core::ptr::null(),
                core::ptr::null(),
                0,
                ffi::SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                ffi::SYMCRYPT_FLAG_RSAKEY_SIGN,
                key.key.as_ptr(),
            )
        })?;
        Ok(key)
    }

    /// Modulus size in bits.
    pub fn modulus_bits(&self) -> u32 {
        self.modulus_bits
    }

    /// Verify an RSASSA-PSS (MGF1-SHA256) signature over a SHA-256 digest,
    /// accepting any salt length (like OP-TEE's verifier).
    pub fn verify_pss_sha256(&self, digest: &[u8; 32], signature: &[u8]) -> Result<(), Error> {
        // Safety: valid key and buffers; the algorithm descriptor is exported by SymCrypt.
        Error::check(unsafe {
            ffi::SymCryptRsaPssVerify(
                self.key.as_ptr(),
                digest.as_ptr(),
                digest.len(),
                signature.as_ptr(),
                signature.len(),
                ffi::SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                ffi::SymCryptSha256Algorithm,
                0,
                ffi::SYMCRYPT_FLAG_RSA_PSS_VERIFY_WITH_MINIMUM_SALT,
            )
        })
    }

    /// Verify an RSASSA-PKCS1-v1_5 signature over `digest`.
    pub fn verify_pkcs1(
        &self,
        hash: RsaHash,
        digest: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let expected_len = match hash {
            RsaHash::Sha256 => 32,
            RsaHash::Sha512 => 64,
        };
        if digest.len() != expected_len {
            return Err(Error::INVALID_ARGUMENT);
        }
        // Safety: reads OID tables exported by SymCrypt.
        let oids = unsafe {
            match hash {
                RsaHash::Sha256 => &ffi::SymCryptSha256OidList[..],
                RsaHash::Sha512 => &ffi::SymCryptSha512OidList[..],
            }
        };
        // Safety: valid key and buffers.
        Error::check(unsafe {
            ffi::SymCryptRsaPkcs1Verify(
                self.key.as_ptr(),
                digest.as_ptr(),
                digest.len(),
                signature.as_ptr(),
                signature.len(),
                ffi::SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                oids.as_ptr(),
                oids.len(),
                0,
            )
        })
    }
}

impl Drop for RsaPublicKey {
    fn drop(&mut self) {
        // Safety: allocated by `SymCryptRsakeyAllocate`, freed once.
        unsafe { ffi::SymCryptRsakeyFree(self.key.as_ptr()) };
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[start..]
}
