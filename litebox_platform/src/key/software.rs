// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Software key operations, also used inside the LVBS vault. No allocation, locks or panics.

use super::{DerivedKeyError, DerivedKeyProvider, P384Operation, RootKey};
use ecdsa::hazmat::{SignPrimitive as _, bits2field};
use hmac::{Hmac, Mac as _};
use p384::{
    NistP384, NonZeroScalar, PublicKey,
    ecdsa::Signature,
    elliptic_curve::sec1::ToEncodedPoint,
    pkcs8::{
        der::{Encode, asn1::BitStringRef},
        spki::{AssociatedAlgorithmIdentifier, SubjectPublicKeyInfo},
    },
};
use sha2::{Sha256, Sha384};
use zeroize::{Zeroize as _, Zeroizing};

/// Roots held in ordinary memory. The caller supplies a fresh per-boot root.
pub struct SoftwareRoots {
    persistent: Option<Zeroizing<[u8; 32]>>,
    per_boot: Option<Zeroizing<[u8; 32]>>,
}

impl SoftwareRoots {
    #[must_use]
    pub fn new(persistent: Option<[u8; 32]>, per_boot: Option<[u8; 32]>) -> Self {
        Self {
            persistent: persistent.map(Zeroizing::new),
            per_boot: per_boot.map(Zeroizing::new),
        }
    }

    fn root(&self, root: RootKey) -> Option<&[u8; 32]> {
        match root {
            RootKey::Persistent => self.persistent.as_deref(),
            RootKey::PerBoot => self.per_boot.as_deref(),
        }
    }
}

impl DerivedKeyProvider for SoftwareRoots {
    fn can_derive(&self, root: RootKey) -> bool {
        self.root(root).is_some()
    }

    fn derive_hmac_sha256(
        &self,
        root: RootKey,
        context: &[u8],
        output: &mut [u8],
    ) -> Result<(), DerivedKeyError> {
        let secret = self.root(root).ok_or(DerivedKeyError::Unavailable)?;
        derive_hmac_sha256(secret, context, output)
    }

    fn compute_p384(
        &self,
        label: &[u8],
        operation: P384Operation,
        output: &mut [u8],
    ) -> Result<(), DerivedKeyError> {
        let secret = self
            .root(RootKey::PerBoot)
            .ok_or(DerivedKeyError::Unavailable)?;
        compute_p384(secret, label, operation, output)
    }
}

pub fn derive_hmac_sha256(
    root: &[u8],
    context: &[u8],
    output: &mut [u8],
) -> Result<(), DerivedKeyError> {
    let tag = Zeroizing::new(
        Hmac::<Sha256>::new_from_slice(root)
            .map_err(|_| DerivedKeyError::Unavailable)?
            .chain_update(context)
            .finalize()
            .into_bytes(),
    );
    output.copy_from_slice(
        tag.get(..output.len())
            .ok_or(DerivedKeyError::InvalidLength)?,
    );
    Ok(())
}

fn scalar(root: &[u8], label: &[u8]) -> Result<Zeroizing<NonZeroScalar>, DerivedKeyError> {
    for counter in 0..256u32 {
        let mut bytes = Hmac::<Sha384>::new_from_slice(root)
            .map_err(|_| DerivedKeyError::Unavailable)?
            .chain_update(label)
            .chain_update(counter.to_le_bytes())
            .finalize()
            .into_bytes();
        let candidate = NonZeroScalar::try_from(&bytes[..]).map(Zeroizing::new);
        bytes.zeroize();
        if let Ok(key) = candidate {
            return Ok(key);
        }
    }
    Err(DerivedKeyError::Unavailable)
}

pub fn compute_p384(
    root: &[u8],
    label: &[u8],
    operation: P384Operation,
    output: &mut [u8],
) -> Result<(), DerivedKeyError> {
    let secret = scalar(root, label)?;
    match operation {
        P384Operation::PublicKey => {
            let point = PublicKey::from_secret_scalar(&secret).to_encoded_point(false);
            let spki = SubjectPublicKeyInfo {
                algorithm: PublicKey::ALGORITHM_IDENTIFIER,
                subject_public_key: BitStringRef::from_bytes(point.as_bytes())
                    .map_err(|_| DerivedKeyError::Unavailable)?,
            };
            if spki
                .encode_to_slice(output)
                .map_err(|_| DerivedKeyError::InvalidLength)?
                .len()
                != output.len()
            {
                return Err(DerivedKeyError::InvalidLength);
            }
        }
        P384Operation::Sign(digest) => {
            // As `SigningKey::sign_prehash`, without its public-key computation.
            let z = bits2field::<NistP384>(&digest).map_err(|_| DerivedKeyError::Unavailable)?;
            let (signature, _): (Signature, _) = secret
                .try_sign_prehashed_rfc6979::<Sha384>(&z, &[])
                .map_err(|_| DerivedKeyError::Unavailable)?;
            let bytes = signature.to_bytes();
            if output.len() != bytes.len() {
                return Err(DerivedKeyError::InvalidLength);
            }
            output.copy_from_slice(&bytes);
        }
    }
    Ok(())
}
