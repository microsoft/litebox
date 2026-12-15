// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Platform root keys. Only the broker calls the provider; shims use key IDs.

#[cfg(feature = "software-keys")]
pub mod software;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootKey {
    Persistent,
    PerBoot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DerivedKeyError {
    #[error("key unavailable")]
    Unavailable,
    #[error("invalid output length")]
    InvalidLength,
}

/// Operations on a non-exportable P-384 key derived from the per-boot root.
#[derive(Clone, Copy)]
pub enum P384Operation {
    /// DER SubjectPublicKeyInfo.
    PublicKey,
    /// Sign a SHA-384 digest, returning big-endian `r || s`.
    Sign([u8; 48]),
}

pub trait DerivedKeyProvider: Send + Sync {
    /// Whether the platform can export HMAC-SHA-256 subkeys of `root`.
    fn can_derive(&self, root: RootKey) -> bool;

    /// Write the requested prefix of HMAC-SHA-256(`root`, `context`).
    fn derive_hmac_sha256(
        &self,
        root: RootKey,
        context: &[u8],
        output: &mut [u8],
    ) -> Result<(), DerivedKeyError>;

    /// Use the first valid scalar of HMAC-SHA-384(per-boot root, `label` || counter_le32).
    /// Only the public key or signature may leave the provider.
    fn compute_p384(
        &self,
        _label: &[u8],
        _operation: P384Operation,
        _output: &mut [u8],
    ) -> Result<(), DerivedKeyError> {
        Err(DerivedKeyError::Unavailable)
    }
}
