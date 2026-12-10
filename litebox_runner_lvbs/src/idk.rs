// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The identity signing key (IDK_S): a P-384 key that exists only while the
//! platform's per-boot root key derives it (`RootKey::PerBoot`), new every
//! boot, whose public key VTL0 gets (`GenerateIdentitySigningKey`).
//!
//! Copied from `litebox_shim_optee::idk`, whose OP-TEE endorsements it signs:
//! the label, KDF, and encoding must stay the same.

use hmac::{Hmac, Mac as _};
use litebox::platform::{
    ComputeParams, DerivedKeyError, DerivedKeyProvider as _, KDFParams, RootKey,
};
use litebox_common_linux::errno::Errno;
use litebox_platform_vm_kernel::VmKernel;
use p384::pkcs8::der::{Encode as _, asn1::BitStringRef};
use p384::pkcs8::spki::{AssociatedAlgorithmIdentifier as _, SubjectPublicKeyInfo};
use p384::{NonZeroScalar, PublicKey, elliptic_curve::sec1::ToEncodedPoint as _};
use sha2::Sha384;
use zeroize::{Zeroize as _, Zeroizing};

const IDENTITY_SIGNING_KEY_LABEL: &[u8] = b"litebox-optee-idks-v1";
const IDENTITY_SIGNING_PRIVATE_KEY_LEN: usize = 48;
/// A DER SubjectPublicKeyInfo: a 23-byte prefix, then the 97-byte public key.
pub(crate) const IDENTITY_SIGNING_PUBLIC_KEY_LEN: usize = 120;
const MAX_KEYGEN_ATTEMPT: u32 = 256;

const KEY_ALGORITHM_MASK: u64 = 0xff00;
const KEY_VARIANT_MASK: u64 = 0xff;
const KEY_ALGORITHM_RSA: u64 = 0x01;
const KEY_ALGORITHM_ECDSA: u64 = 0x02;
const KEY_ALGORITHM_PQC: u64 = 0x04;
const ECDSA_P256: u64 = 0x01;
const ECDSA_P384: u64 = 0x02;
const ECDSA_P521: u64 = 0x03;

/// Checks VTL0's key algorithm (namespace and variant): only ECDSA P-384.
pub(crate) fn validate_key_algorithm(key_alg: u64) -> Result<(), Errno> {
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

/// IDK_S's public key, as a DER SubjectPublicKeyInfo.
///
/// # Errors
///
/// `ENOKEY` without a platform root key.
pub(crate) fn public_key(
    platform: &VmKernel,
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
