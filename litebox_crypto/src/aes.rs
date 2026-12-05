// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! AES-CTR with a big-endian counter in the full 16-byte block (as OP-TEE/
//! GlobalPlatform define it), restricted to what `SymCryptAesCtrMsb64` computes
//! exactly: whole blocks, and no carry out of the low 64 counter bits.

use crate::{Error, ffi, init};
use alloc::boxed::Box;
use zeroize::Zeroize;

const BLOCK_LEN: usize = 16;

/// AES-CTR state. The expanded key is boxed: it holds pointers into itself,
/// so SymCrypt forbids copying it. The raw key is kept to support [`Clone`].
pub struct AesCtr {
    key: Box<ffi::AesExpandedKey>,
    raw_key: [u8; 32],
    raw_key_len: usize,
    counter: [u8; BLOCK_LEN],
}

impl AesCtr {
    /// `key` must be 16, 24, or 32 bytes; `iv` is the initial counter block.
    pub fn new(key: &[u8], iv: &[u8; BLOCK_LEN]) -> Result<Self, Error> {
        init();
        if !matches!(key.len(), 16 | 24 | 32) {
            return Err(Error::INVALID_ARGUMENT);
        }
        let mut expanded = Box::new(ffi::AesExpandedKey([0; size_of::<ffi::AesExpandedKey>()]));
        // Safety: boxed key object stays in place; valid key buffer.
        Error::check(unsafe {
            ffi::SymCryptAesExpandKey(&raw mut *expanded, key.as_ptr(), key.len())
        })?;
        let mut raw_key = [0u8; 32];
        raw_key[..key.len()].copy_from_slice(key);
        Ok(Self {
            key: expanded,
            raw_key,
            raw_key_len: key.len(),
            counter: *iv,
        })
    }

    /// Encrypt or decrypt `data` in place. Rejects lengths that are not a
    /// multiple of 16 and requests that would carry out of the low 64 counter
    /// bits (where the 128-bit counter would diverge from SymCrypt's).
    ///
    /// # Panics
    ///
    /// Never: the counter slice is always 8 bytes.
    pub fn apply(&mut self, data: &mut [u8]) -> Result<(), Error> {
        if !data.len().is_multiple_of(BLOCK_LEN) {
            return Err(Error::INVALID_ARGUMENT);
        }
        let blocks = u64::try_from(data.len() / BLOCK_LEN).map_err(|_| Error::INVALID_ARGUMENT)?;
        let low = u64::from_be_bytes(self.counter[8..].try_into().unwrap());
        if low.checked_add(blocks).is_none() {
            return Err(Error::INVALID_ARGUMENT);
        }
        // Safety: expanded key in place; in-place operation is allowed.
        unsafe {
            ffi::SymCryptAesCtrMsb64(
                &raw const *self.key,
                self.counter.as_mut_ptr(),
                data.as_ptr(),
                data.as_mut_ptr(),
                data.len(),
            );
        }
        Ok(())
    }
}

impl Clone for AesCtr {
    fn clone(&self) -> Self {
        // Re-expand rather than copy the self-referential SymCrypt object.
        Self::new(&self.raw_key[..self.raw_key_len], &self.counter)
            .expect("re-expanding a valid AES key cannot fail")
    }
}

impl Drop for AesCtr {
    fn drop(&mut self) {
        self.key.0.zeroize();
        self.raw_key.zeroize();
        self.counter.zeroize();
    }
}
