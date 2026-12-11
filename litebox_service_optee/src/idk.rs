// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! OP-TEE's identity signing key (IDK_S; feature `idk`): a P-384 key that
//! exists only while the platform's per-boot root key derives it
//! ([`RootKey::PerBoot`]), new every boot, and never leaves the platform's
//! derivation: only its public key does, e.g., for LVBS's VTL0
//! (`GenerateIdentitySigningKey`). Kernel-side, never in a TA's process.
//!
//! Copied from `litebox_shim_optee::idk`, whose OP-TEE endorsements it signs:
//! the label, KDF, and encoding must stay the same.

use hmac::{Hmac, Mac as _};
use litebox::platform::{ComputeParams, DerivedKeyError, DerivedKeyProvider, KDFParams, RootKey};
use litebox_common_linux::errno::Errno;
use p384::pkcs8::der::{Encode as _, asn1::BitStringRef};
use p384::pkcs8::spki::{AssociatedAlgorithmIdentifier as _, SubjectPublicKeyInfo};
use p384::{NonZeroScalar, PublicKey, elliptic_curve::sec1::ToEncodedPoint as _};
use sha2::Sha384;
use zeroize::{Zeroize as _, Zeroizing};

const IDENTITY_SIGNING_KEY_LABEL: &[u8] = b"litebox-optee-idks-v1";
const IDENTITY_SIGNING_PRIVATE_KEY_LEN: usize = 48;
/// A DER SubjectPublicKeyInfo: a 23-byte prefix, then the 97-byte public key.
pub const IDENTITY_SIGNING_PUBLIC_KEY_LEN: usize = 120;
const MAX_KEYGEN_ATTEMPT: u32 = 256;

const KEY_ALGORITHM_MASK: u64 = 0xff00;
const KEY_VARIANT_MASK: u64 = 0xff;
const KEY_ALGORITHM_RSA: u64 = 0x01;
const KEY_ALGORITHM_ECDSA: u64 = 0x02;
const KEY_ALGORITHM_PQC: u64 = 0x04;
const ECDSA_P256: u64 = 0x01;
const ECDSA_P384: u64 = 0x02;
const ECDSA_P521: u64 = 0x03;

/// Checks a requested key algorithm (namespace and variant, as VTL0 encodes
/// it): only ECDSA P-384.
///
/// # Errors
///
/// `EINVAL` for an invalid one, `EOPNOTSUPP` for another algorithm.
pub fn validate_key_algorithm(key_alg: u64) -> Result<(), Errno> {
    if key_alg & !(KEY_ALGORITHM_MASK | KEY_VARIANT_MASK) != 0 {
        return Err(Errno::EINVAL);
    }
    let algorithm = (key_alg & KEY_ALGORITHM_MASK) >> 8;
    let variant = key_alg & KEY_VARIANT_MASK;
    match (algorithm, variant) {
        (_, 0) => Err(Errno::EINVAL),
        (KEY_ALGORITHM_ECDSA, ECDSA_P384) => Ok(()),
        (KEY_ALGORITHM_ECDSA, ECDSA_P256 | ECDSA_P521)
        | (KEY_ALGORITHM_RSA | KEY_ALGORITHM_PQC, _) => Err(Errno::EOPNOTSUPP),
        _ => Err(Errno::EINVAL),
    }
}

/// IDK_S's public key, as a DER SubjectPublicKeyInfo, from `platform`'s
/// per-boot root key.
///
/// # Errors
///
/// `ENOKEY` without a platform root key; `EOPNOTSUPP` without per-boot keys.
pub fn public_key<P: DerivedKeyProvider + ?Sized>(
    platform: &P,
) -> Result<[u8; IDENTITY_SIGNING_PUBLIC_KEY_LEN], Errno> {
    let mut public_key = [0u8; IDENTITY_SIGNING_PUBLIC_KEY_LEN];
    platform
        .compute_with_derived_key::<_, IDENTITY_SIGNING_PRIVATE_KEY_LEN>(
            RootKey::PerBoot,
            identity_signing_key_kdf,
            IDENTITY_SIGNING_KEY_LABEL,
            identity_signing_public_key_op,
            ComputeParams {
                input: &[],
                output: &mut public_key,
            },
        )
        .map_err(|error| match error {
            DerivedKeyError::ShimKDFError(errno) => errno,
            DerivedKeyError::KeyUnavailable => Errno::ENOKEY,
            DerivedKeyError::ShimKDFRequired
            | DerivedKeyError::UnsupportedRebootPersistentKey
            | DerivedKeyError::UnsupportedPerBootKey => Errno::EOPNOTSUPP,
        })?;
    Ok(public_key)
}

/// KDF for IDK_S. `context`: label. `output`: the first valid P-384 scalar of
/// HMAC-SHA384(root_key, label || ctr).
fn identity_signing_key_kdf(root_key: &[u8], params: KDFParams<'_>) -> Result<(), Errno> {
    if params.output.len() != IDENTITY_SIGNING_PRIVATE_KEY_LEN {
        return Err(Errno::EINVAL);
    }
    for ctr in 0..MAX_KEYGEN_ATTEMPT {
        let mut bytes = Hmac::<Sha384>::new_from_slice(root_key)
            .map_err(|_| Errno::EINVAL)?
            .chain_update(params.context)
            .chain_update(ctr.to_le_bytes())
            .finalize()
            .into_bytes();
        // Rejects zero and scalars not below the curve order.
        let valid = NonZeroScalar::try_from(&bytes[..]).is_ok();
        if valid {
            params.output.copy_from_slice(&bytes);
        }
        bytes.zeroize();
        if valid {
            return Ok(());
        }
    }
    Err(Errno::EIO)
}

/// `key`: IDK_S. `output`: DER SubjectPublicKeyInfo containing the P-384
/// public key.
fn identity_signing_public_key_op(key: &[u8], params: ComputeParams<'_>) -> Result<(), Errno> {
    if params.output.len() != IDENTITY_SIGNING_PUBLIC_KEY_LEN {
        return Err(Errno::EINVAL);
    }
    let secret = NonZeroScalar::try_from(key)
        .map(Zeroizing::new)
        .map_err(|_| Errno::EINVAL)?;
    let point = PublicKey::from_secret_scalar(&secret).to_encoded_point(false);
    let spki = SubjectPublicKeyInfo {
        algorithm: PublicKey::ALGORITHM_IDENTIFIER,
        subject_public_key: BitStringRef::from_bytes(point.as_bytes()).map_err(|_| Errno::EIO)?,
    };
    let written = spki
        .encode_to_slice(params.output)
        .map_err(|_| Errno::EIO)?;
    if written.len() != IDENTITY_SIGNING_PUBLIC_KEY_LEN {
        return Err(Errno::EIO);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::pkcs8::DecodePublicKey as _;

    /// A platform whose per-boot root key is `.0`, if any.
    struct Platform(Option<[u8; 32]>);

    impl DerivedKeyProvider for Platform {
        fn derive_key<E>(
            &self,
            _shim_kdf: Option<fn(&[u8], KDFParams) -> Result<(), E>>,
            _params: KDFParams,
        ) -> Result<(), DerivedKeyError<E>> {
            Err(DerivedKeyError::ShimKDFRequired)
        }

        fn compute_with_derived_key<E, const KEY_LEN: usize>(
            &self,
            root: RootKey,
            shim_kdf: fn(&[u8], KDFParams) -> Result<(), E>,
            key_context: &[u8],
            op: fn(&[u8], ComputeParams) -> Result<(), E>,
            params: ComputeParams,
        ) -> Result<(), DerivedKeyError<E>> {
            assert_eq!(root, RootKey::PerBoot);
            let root_key = self.0.ok_or(DerivedKeyError::KeyUnavailable)?;
            let mut key = [0u8; KEY_LEN];
            shim_kdf(
                &root_key,
                KDFParams {
                    context: key_context,
                    output: &mut key,
                },
            )?;
            op(&key, params)?;
            Ok(())
        }
    }

    #[test]
    fn the_public_key_is_a_p384_spki_per_root_key() {
        let first = public_key(&Platform(Some([0x5a; 32]))).unwrap();
        p384::PublicKey::from_public_key_der(&first).expect("a P-384 DER public key");
        assert_eq!(public_key(&Platform(Some([0x5a; 32]))).unwrap(), first);
        assert_ne!(public_key(&Platform(Some([0xa5; 32]))).unwrap(), first);
    }

    #[test]
    fn no_root_key_is_enokey() {
        assert_eq!(public_key(&Platform(None)), Err(Errno::ENOKEY));
    }

    #[test]
    fn only_ecdsa_p384_is_supported() {
        assert_eq!(validate_key_algorithm(0x0202), Ok(()));
        for supported_elsewhere in [0x0201, 0x0203, 0x0101, 0x0401] {
            assert_eq!(
                validate_key_algorithm(supported_elsewhere),
                Err(Errno::EOPNOTSUPP)
            );
        }
        for invalid in [0x0200, 0x0000, 0x0802, 0x1_0202] {
            assert_eq!(validate_key_algorithm(invalid), Err(Errno::EINVAL));
        }
    }
}
