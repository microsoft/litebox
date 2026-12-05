// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A caller-placed AES-256 CTR_DRBG (SP 800-90A, `SymCryptRngAes*`) for
//! platforms that need randomness confined to private memory (e.g., the LVBS
//! vault).

use crate::{Error, ffi};

/// `SYMCRYPT_RNG_AES_STATE`. SymCrypt objects must not be moved or copied
/// while in use, so this type is only handled through raw pointers.
#[repr(transparent)]
pub struct CtrDrbgState(ffi::RngAesState);

impl CtrDrbgState {
    /// Storage for a DRBG that has not been instantiated yet.
    pub const fn zeroed() -> Self {
        Self(ffi::RngAesState([0; 96]))
    }

    /// Seed material bounds (`entropy || nonce || personalization`).
    pub const MIN_SEED_LEN: usize = 48;
    pub const MAX_SEED_LEN: usize = 256;

    /// Instantiate a DRBG at `state` from `seed` (at least 256 bits of
    /// entropy plus a 128-bit nonce, then an optional personalization string).
    ///
    /// # Safety
    ///
    /// `state` must be valid for writes of `size_of::<CtrDrbgState>()` bytes,
    /// aligned to `align_of::<CtrDrbgState>()`, and stay at this address until
    /// [`Self::uninstantiate`]. [`crate::init`] must have run.
    pub unsafe fn instantiate(state: *mut Self, seed: &[u8]) -> Result<(), Error> {
        if !(Self::MIN_SEED_LEN..=Self::MAX_SEED_LEN).contains(&seed.len()) {
            return Err(Error::INVALID_ARGUMENT);
        }
        // Safety: the caller guarantees `state`; `seed` is in range.
        Error::check(unsafe {
            ffi::SymCryptRngAesInstantiate(state.cast(), seed.as_ptr(), seed.len())
        })
    }

    /// Generate `output` from the DRBG at `state`.
    ///
    /// # Safety
    ///
    /// `state` must have been instantiated by [`Self::instantiate`] and not
    /// moved since; no other CPU may use it concurrently.
    pub unsafe fn generate(state: *mut Self, output: &mut [u8]) {
        // Safety: the caller guarantees `state`.
        unsafe { ffi::SymCryptRngAesGenerate(state.cast(), output.as_mut_ptr(), output.len()) };
    }

    /// Wipe the DRBG at `state`.
    ///
    /// # Safety
    ///
    /// As for [`Self::generate`].
    pub unsafe fn uninstantiate(state: *mut Self) {
        // Safety: the caller guarantees `state`.
        unsafe { ffi::SymCryptRngAesUninstantiate(state.cast()) };
    }
}
