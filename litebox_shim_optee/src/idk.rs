// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::syscalls::pta::PTA_DEFAULT_FLAGS;
use crate::{
    NormalWorldMutPtr, TA_DIGEST_ALGORITHM, TA_DIGEST_LEN, TaDigest, Task, UserConstPtr,
    UserMutPtr, syscalls::Cleanup,
};
use alloc::vec::Vec;
use ecdsa::hazmat::sign_prehashed_rfc6979;
use hmac::{Hmac, KeyInit, Mac};
use litebox::{
    platform::{
        ComputeParams, DerivedKeyError, KDFParams, RawConstPointer as _, RawMutPointer as _,
        RootKey,
    },
    utils::TruncateExt,
};
use litebox_common_linux::errno::Errno;
use litebox_common_optee::PAGE_SIZE;
use litebox_common_optee::{TaFlags, TeeParamType, TeeResult, TeeUuid, UteeParams};
use num_enum::TryFromPrimitive;
use p384::{
    NistP384, NonZeroScalar, PublicKey,
    ecdsa::Signature,
    elliptic_curve::sec1::ToSec1Point,
    pkcs8::{
        der::{Encode, asn1::BitStringRef},
        spki::{AssociatedAlgorithmIdentifier, SubjectPublicKeyInfo},
    },
};
use sha2::{Digest, Sha384};
use spin::Once;
use zeroize::{Zeroize, Zeroizing};

const IDENTITY_SIGNING_KEY_LABEL: &[u8] = b"litebox-optee-idks-v1";
const IDENTITY_SIGNING_PRIVATE_KEY_LEN: usize = 48;
const IDENTITY_SIGNING_PUBLIC_KEY_LEN: usize = 120; // 23-byte SPKI prefix + 97-byte public key
const SHA384_DIGEST_LEN: usize = 48;
const KEY_ALGORITHM_MASK: u64 = 0xff00;
const KEY_VARIANT_MASK: u64 = 0xff;
const KEY_ALGORITHM_VALUE_MASK: u64 = KEY_ALGORITHM_MASK | KEY_VARIANT_MASK;
const MAX_KEYGEN_ATTEMPT: u32 = 256;
const IDKS_ENDORSEMENT_DATA_MAX_SIZE: usize = 1024 * 1024;
const IDKS_ENDORSEMENT_MAGIC: &[u8; 4] = b"IDKS";
const IDKS_ENDORSEMENT_VERSION: u32 = 2;
#[cfg(any(
    not(feature = "idks-production"),
    feature = "allow-unsigned-dynamic-ta"
))]
const IDKS_DEBUG_FLAG: u8 = 1;
#[cfg(all(
    feature = "idks-production",
    not(feature = "allow-unsigned-dynamic-ta")
))]
const IDKS_DEBUG_FLAG: u8 = 0;
const ISOLATION_SOLUTION: &[u8] = b"LVBS";
/// DER AlgorithmIdentifier for p384::ecdsa::Signature::ALGORITHM_IDENTIFIER (ecdsa-with-SHA384)
const IDKS_SIGNATURE_ALGORITHM: &[u8; 12] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03,
];
/// DER AlgorithmIdentifier for SHA-384
const IDKS_SIGNATURE_HASH_ALGORITHM: &[u8; 13] = &[
    0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
];
const IDKS_SIGNATURE_PARAMS_LEN: usize =
    3 * size_of::<u32>() + IDKS_SIGNATURE_ALGORITHM.len() + IDKS_SIGNATURE_HASH_ALGORITHM.len();
pub(crate) const IDKS_ENDORSEMENT_SIGNATURE_LEN: usize = 96;
const IDKS_ENDORSEMENT_METADATA_LEN: usize = IDKS_ENDORSEMENT_MAGIC.len()
    + size_of::<u32>() // version
    + size_of::<u32>() // TA data length
    + size_of::<TeeUuid>()
    + size_of::<u32>()
    + size_of::<u32>() // TA digest algorithm length
    + TA_DIGEST_ALGORITHM.len()
    + size_of::<u32>() // TA digest length
    + TA_DIGEST_LEN
    + size_of::<u8>() // TA dynamic flag
    + size_of::<u8>()
    + ISOLATION_SOLUTION.len()
    + size_of::<u32>(); // certificate length
pub(crate) struct IdksPta;

#[derive(Clone, Copy, TryFromPrimitive)]
#[repr(u32)]
pub(crate) enum IdksCommandId {
    EndorseData = 0,
    EndorsePreframedData = 1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TaDataPlacement {
    BeforeMagic,
    AfterLength,
}

impl IdksPta {
    pub(crate) const FLAGS: TaFlags = PTA_DEFAULT_FLAGS.union(TaFlags::CONCURRENT);
    pub(crate) const UUID: TeeUuid = TeeUuid {
        time_low: 0xfd79_8211,
        time_mid: 0x38a3,
        time_hi_and_version: 0x474a,
        clock_seq_and_node: [0xab, 0x6c, 0x75, 0x61, 0x0d, 0x45, 0x35, 0x93],
    };

    pub(crate) fn open_session(params: &UteeParams) -> Result<u32, TeeResult> {
        crate::syscalls::pta::open_default_pta_session(params)
    }

    pub(crate) fn close_session<Platform: crate::OpteeShimPlatform>(
        _task: &Task<Platform>,
        _session_id: u32,
    ) {
    }

    pub(crate) fn invoke_command<Platform: crate::OpteeShimPlatform>(
        task: &Task<Platform>,
        cmd_id: u32,
        params: &mut UteeParams,
    ) -> Result<Cleanup, TeeResult> {
        let placement =
            match IdksCommandId::try_from(cmd_id).map_err(|_| TeeResult::BadParameters)? {
                IdksCommandId::EndorsePreframedData => TaDataPlacement::BeforeMagic,
                IdksCommandId::EndorseData => TaDataPlacement::AfterLength,
            };
        Self::endorse_data_with_placement(task, params, placement).map(|()| Cleanup::None)
    }

    fn endorse_data_with_placement<Platform: crate::OpteeShimPlatform>(
        task: &Task<Platform>,
        params: &mut UteeParams,
        placement: TaDataPlacement,
    ) -> Result<(), TeeResult> {
        use TeeParamType::{MemrefInput, MemrefOutput, None};
        // [in]  params[0].memref.buffer   Opaque TA data
        // [in]  params[0].memref.size     TA data size
        // [out] params[1].memref.buffer   Output buffer for signed endorsement
        // [out] params[1].memref.size     Buffer size
        if !params.has_types([MemrefInput, MemrefOutput, None, None]) {
            return Err(TeeResult::BadParameters);
        }

        let (ta_data_addr, ta_data_size) = params
            .get_values(0)
            .map_err(|_| TeeResult::BadParameters)?
            .ok_or(TeeResult::BadParameters)?;
        let ta_data_size = usize::try_from(ta_data_size).map_err(|_| TeeResult::BadParameters)?;
        if ta_data_size > IDKS_ENDORSEMENT_DATA_MAX_SIZE {
            return Err(TeeResult::BadParameters);
        }
        if ta_data_size > 0 && ta_data_addr == 0 {
            return Err(TeeResult::BadParameters);
        }

        let (endorsement_addr, endorsement_size) = params
            .get_values(1)
            .map_err(|_| TeeResult::BadParameters)?
            .ok_or(TeeResult::BadParameters)?;
        let ta_signing_cert = task.global.ta_signing_cert;
        let required_endorsement_size = endorsement_data_len(ta_data_size, ta_signing_cert.len())
            .and_then(|size| size.checked_add(IDKS_ENDORSEMENT_SIGNATURE_LEN))
            .ok_or(TeeResult::BadParameters)?;
        let required_endorsement_size_u64 =
            u64::try_from(required_endorsement_size).map_err(|_| TeeResult::BadParameters)?;
        if endorsement_size < required_endorsement_size_u64 {
            params
                .set_values(1, endorsement_addr, required_endorsement_size_u64)
                .map_err(|_| TeeResult::BadParameters)?;
            return Err(TeeResult::ShortBuffer);
        }
        if endorsement_addr == 0 {
            return Err(TeeResult::BadParameters);
        }

        let ta_data = if ta_data_size == 0 {
            Vec::new().into_boxed_slice()
        } else {
            UserConstPtr::<Platform, u8>::from_usize(
                usize::try_from(ta_data_addr).map_err(|_| TeeResult::BadParameters)?,
            )
            .to_owned_slice(ta_data_size)
            .ok_or(TeeResult::BadParameters)?
        };
        let mut endorsement = build_endorsement_data(
            &ta_data,
            &task.ta_app_id,
            task.ta_svn,
            &task.ta_digest,
            task.ta_dynamic,
            ta_signing_cert,
            placement,
        )
        .ok_or(TeeResult::BadParameters)?;
        let signature = endorse_data_with(task.global.platform, &endorsement)
            .map_err(|_| TeeResult::GenericError)?;
        endorsement.extend_from_slice(&signature);
        UserMutPtr::<Platform, u8>::from_usize(
            usize::try_from(endorsement_addr).map_err(|_| TeeResult::BadParameters)?,
        )
        .copy_from_slice(0, &endorsement)
        .ok_or(TeeResult::AccessDenied)?;
        params
            .set_values(1, endorsement_addr, required_endorsement_size_u64)
            .map_err(|_| TeeResult::BadParameters)
    }

    #[cfg(test)]
    fn endorse_data<Platform: crate::OpteeShimPlatform>(
        task: &Task<Platform>,
        params: &mut UteeParams,
    ) -> Result<(), TeeResult> {
        Self::invoke_command(task, IdksCommandId::EndorsePreframedData as u32, params).map(|_| ())
    }
}

fn endorsement_data_len(ta_data_len: usize, ta_signing_cert_len: usize) -> Option<usize> {
    u32::try_from(ta_data_len).ok()?;
    u32::try_from(ta_signing_cert_len).ok()?;
    IDKS_ENDORSEMENT_METADATA_LEN
        .checked_add(ta_data_len)?
        .checked_add(ta_signing_cert_len)?
        .checked_add(IDKS_SIGNATURE_PARAMS_LEN)
}

/// IDK_S-signed claim wire format:
/// \[TA_DATA\] || MAGIC || VERSION || TA_DATA_LEN || \[TA_DATA\] || TA_UUID || TA_SVN ||
/// TA_DIGEST_ALG_LEN || TA_DIGEST_ALG || TA_DIGEST_LEN || TA_DIGEST || TA_DYNAMIC ||
/// DEBUG || ISOLATION_SOLUTION || TA_SIGNING_CERT_LEN || TA_SIGNING_CERT_DER ||
/// ALG_ID_LEN || ALG_ID || HASH_ALG_LEN || HASH_ALG || SIGNATURE_LEN || SIGNATURE.
///
/// Returns the signed prefix, excluding SIGNATURE. The preframed-data command places
/// opaque TA_DATA before MAGIC; the self-framing command places it immediately after
/// TA_DATA_LEN. In both layouts, every byte from the beginning of the output through
/// SIGNATURE_LEN is signed; only SIGNATURE itself is excluded. Integers and UUID are
/// little endian; lengths are u32 byte counts. Zero certificate length means absent.
/// TA_DIGEST_ALG, ALG_ID, and HASH_ALG are DER AlgorithmIdentifiers.
/// SIGNATURE is in raw big-endian.
fn build_endorsement_data(
    ta_data: &[u8],
    ta_uuid: &TeeUuid,
    ta_svn: u32,
    ta_digest: &TaDigest,
    ta_dynamic: bool,
    ta_signing_cert: &[u8],
    placement: TaDataPlacement,
) -> Option<Vec<u8>> {
    let capacity = endorsement_data_len(ta_data.len(), ta_signing_cert.len())?;
    let ta_data_len = u32::try_from(ta_data.len()).ok()?;
    let cert_len = u32::try_from(ta_signing_cert.len()).ok()?;
    let mut endorsement = Vec::with_capacity(capacity);
    if placement == TaDataPlacement::BeforeMagic {
        endorsement.extend_from_slice(ta_data);
    }
    endorsement.extend_from_slice(IDKS_ENDORSEMENT_MAGIC);
    endorsement.extend_from_slice(&IDKS_ENDORSEMENT_VERSION.to_le_bytes());
    endorsement.extend_from_slice(&ta_data_len.to_le_bytes());
    if placement == TaDataPlacement::AfterLength {
        endorsement.extend_from_slice(ta_data);
    }
    endorsement.extend_from_slice(&ta_uuid.to_le_bytes());
    endorsement.extend_from_slice(&ta_svn.to_le_bytes());
    endorsement.extend_from_slice(&u32::try_from(TA_DIGEST_ALGORITHM.len()).ok()?.to_le_bytes());
    endorsement.extend_from_slice(TA_DIGEST_ALGORITHM);
    endorsement.extend_from_slice(&u32::try_from(ta_digest.len()).ok()?.to_le_bytes());
    endorsement.extend_from_slice(ta_digest);
    endorsement.push(u8::from(ta_dynamic));
    endorsement.push(IDKS_DEBUG_FLAG);
    endorsement.extend_from_slice(ISOLATION_SOLUTION);
    endorsement.extend_from_slice(&cert_len.to_le_bytes());
    endorsement.extend_from_slice(ta_signing_cert);
    endorsement.extend_from_slice(
        &u32::try_from(IDKS_SIGNATURE_ALGORITHM.len())
            .ok()?
            .to_le_bytes(),
    );
    endorsement.extend_from_slice(IDKS_SIGNATURE_ALGORITHM);
    endorsement.extend_from_slice(
        &u32::try_from(IDKS_SIGNATURE_HASH_ALGORITHM.len())
            .ok()?
            .to_le_bytes(),
    );
    endorsement.extend_from_slice(IDKS_SIGNATURE_HASH_ALGORITHM);
    endorsement.extend_from_slice(
        &u32::try_from(IDKS_ENDORSEMENT_SIGNATURE_LEN)
            .ok()?
            .to_le_bytes(),
    );
    Some(endorsement)
}

fn endorse_data_with<Platform: crate::OpteeShimPlatform>(
    platform: &Platform,
    endorsement_data: &[u8],
) -> Result<[u8; IDKS_ENDORSEMENT_SIGNATURE_LEN], Errno> {
    // Hash here to keep the platform callback short.
    let digest: [u8; SHA384_DIGEST_LEN] = Sha384::digest(endorsement_data).into();
    let mut signature = [0u8; IDKS_ENDORSEMENT_SIGNATURE_LEN];
    compute_with_identity_signing_key(platform, identity_signing_op, &digest, &mut signature)?;
    Ok(signature)
}

// IDK_S exists only inside `compute_with_derived_key`: each use derives it from
// the platform's per-boot root key (`RootKey::PerBoot`) with
// `identity_signing_key_kdf` and runs `op` there. The per-boot root key makes
// IDK_S new on every boot.
fn compute_with_identity_signing_key<Platform: crate::OpteeShimPlatform>(
    platform: &Platform,
    op: fn(&[u8], ComputeParams) -> Result<(), Errno>,
    input: &[u8],
    output: &mut [u8],
) -> Result<(), Errno> {
    platform
        .compute_with_derived_key::<_, IDENTITY_SIGNING_PRIVATE_KEY_LEN>(
            RootKey::PerBoot,
            identity_signing_key_kdf,
            IDENTITY_SIGNING_KEY_LABEL,
            op,
            ComputeParams { input, output },
        )
        .map_err(derived_key_errno)
}

fn derived_key_errno(err: DerivedKeyError<Errno>) -> Errno {
    match err {
        DerivedKeyError::ShimKDFError(err) => err,
        DerivedKeyError::ShimKDFRequired
        | DerivedKeyError::UnsupportedRebootPersistentKey
        | DerivedKeyError::UnsupportedPerBootKey => Errno::EOPNOTSUPP,
        DerivedKeyError::KeyUnavailable => Errno::ENOKEY,
    }
}

/// Cached IDK_S public key; IDK_S itself is re-derived on every use.
static IDENTITY_SIGNING_PUBLIC_KEY: Once<[u8; IDENTITY_SIGNING_PUBLIC_KEY_LEN]> = Once::new();

#[derive(TryFromPrimitive)]
#[repr(u8)]
enum KeyAlgorithm {
    Rsa = 0x01,
    Ecdsa = 0x02,
    Pqc = 0x04,
}

#[derive(TryFromPrimitive)]
#[repr(u8)]
enum EcdsaCurve {
    P256 = 0x01,
    P384 = 0x02,
    P521 = 0x03,
}

pub fn generate_identity_signing_key<Platform: crate::OpteeShimPlatform>(
    platform: &Platform,
    public_key_pa: u64,
    key_alg: u64,
) -> i64 {
    match generate_identity_signing_key_inner(platform, public_key_pa, key_alg) {
        Ok(res) => res,
        Err(e) => e.as_neg().into(),
    }
}

/// This function returns the public portion of the identity signing key (IDK_S),
/// deriving it on first use.
///
/// - `public_key_pa`: VTL0/Normal-world physical address where a DER-encoded
///   SubjectPublicKeyInfo containing the P-384 public key will be written.
///   The private key is derived from the platform's per-boot root
///   key inside `compute_with_derived_key` and never leaves the platform.
/// - `key_alg`: Key algorithm namespace and variant. Only ECDSA P-384 is supported.
///
/// This function assumes that the caller prepares a buffer at the given physical
/// address (in a single or contiguous physical memory page(s)) whose length is equal to
/// or greater than `IDENTITY_SIGNING_PUBLIC_KEY_LEN`.
fn generate_identity_signing_key_inner<Platform: crate::OpteeShimPlatform>(
    platform: &Platform,
    public_key_pa: u64,
    key_alg: u64,
) -> Result<i64, Errno> {
    validate_key_algorithm(key_alg)?;

    let pubkey_ptr =
        NormalWorldMutPtr::<Platform, [u8; IDENTITY_SIGNING_PUBLIC_KEY_LEN], PAGE_SIZE>::with_usize(
            platform,
            public_key_pa.trunc(),
        )
        .map_err(|_| Errno::EINVAL)?;

    let public_key = get_identity_signing_public_key(platform)?;
    pubkey_ptr
        .write_at_offset(0, *public_key)
        .map_err(|_| Errno::EFAULT)?;
    Ok(0)
}

fn validate_key_algorithm(key_alg: u64) -> Result<(), Errno> {
    if key_alg & !KEY_ALGORITHM_VALUE_MASK != 0 {
        return Err(Errno::EINVAL);
    }

    let algorithm = u8::try_from((key_alg & KEY_ALGORITHM_MASK) >> 8)
        .ok()
        .and_then(|value| KeyAlgorithm::try_from(value).ok())
        .ok_or(Errno::EINVAL)?;
    let variant = u8::try_from(key_alg & KEY_VARIANT_MASK).map_err(|_| Errno::EINVAL)?;
    if variant == 0 {
        return Err(Errno::EINVAL);
    }

    match algorithm {
        KeyAlgorithm::Ecdsa => match EcdsaCurve::try_from(variant).map_err(|_| Errno::EINVAL)? {
            EcdsaCurve::P384 => Ok(()),
            EcdsaCurve::P256 | EcdsaCurve::P521 => Err(Errno::EOPNOTSUPP),
        },
        KeyAlgorithm::Rsa | KeyAlgorithm::Pqc => Err(Errno::EOPNOTSUPP),
    }
}

fn get_identity_signing_public_key<Platform: crate::OpteeShimPlatform>(
    platform: &Platform,
) -> Result<&'static [u8; IDENTITY_SIGNING_PUBLIC_KEY_LEN], Errno> {
    IDENTITY_SIGNING_PUBLIC_KEY.try_call_once(|| {
        let mut public_key = [0u8; IDENTITY_SIGNING_PUBLIC_KEY_LEN];
        compute_with_identity_signing_key(
            platform,
            identity_signing_public_key_op,
            &[],
            &mut public_key,
        )?;
        Ok(public_key)
    })
}

// The callbacks below follow the `DerivedKeyProvider::derive_key` callback rules.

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

/// `key`: IDK_S. `output`: DER SubjectPublicKeyInfo containing the P-384 public key.
fn identity_signing_public_key_op(key: &[u8], params: ComputeParams<'_>) -> Result<(), Errno> {
    if params.output.len() != IDENTITY_SIGNING_PUBLIC_KEY_LEN {
        return Err(Errno::EINVAL);
    }
    let secret = identity_signing_key(key)?;
    let point = PublicKey::from_secret_scalar(&secret).to_sec1_point(false);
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

/// `key`: IDK_S. `input`: SHA-384 digest. `output`: raw big-endian `r || s`.
fn identity_signing_op(key: &[u8], params: ComputeParams<'_>) -> Result<(), Errno> {
    if params.output.len() != IDKS_ENDORSEMENT_SIGNATURE_LEN
        || params.input.len() != <Sha384 as Digest>::output_size()
    {
        return Err(Errno::EINVAL);
    }
    // Same signature as `SigningKey::sign_prehash`, but signing with the scalar directly
    // skips the public-key computation that constructing a `SigningKey` performs.
    let (signature, _): (Signature, _) =
        sign_prehashed_rfc6979::<NistP384, Sha384>(&*identity_signing_key(key)?, params.input, &[]);
    params.output.copy_from_slice(&signature.to_bytes());
    Ok(())
}

fn identity_signing_key(key: &[u8]) -> Result<Zeroizing<NonZeroScalar>, Errno> {
    NonZeroScalar::try_from(key)
        .map(Zeroizing::new)
        .map_err(|_| Errno::EINVAL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p384::pkcs8::{
        DecodePublicKey,
        der::{Encode, asn1::ObjectIdentifier},
        spki::AlgorithmIdentifierRef,
    };

    // Opaque fixture; certificate validation is the verifier's responsibility.
    const TEST_CERT: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];
    const TEST_SIGNATURE_ALGORITHM: AlgorithmIdentifierRef<'static> = AlgorithmIdentifierRef {
        oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
        parameters: None,
    };

    #[test]
    fn endorsement_has_expected_flat_layouts() {
        let mut expected_signature_algorithm = [0; IDKS_SIGNATURE_ALGORITHM.len()];
        let written = TEST_SIGNATURE_ALGORITHM
            .encode_to_slice(&mut expected_signature_algorithm)
            .unwrap();
        assert_eq!(written.len(), expected_signature_algorithm.len());
        let uuid = TeeUuid {
            time_low: 0x1122_3344,
            time_mid: 0x5566,
            time_hi_and_version: 0x7788,
            clock_seq_and_node: [0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00],
        };
        let digest = [0xa5; TA_DIGEST_LEN];
        let long_data = [0x5a; 256];
        for (cert, ta_dynamic) in [
            (TEST_CERT, false),
            (TEST_CERT, true),
            (&[][..], false),
            (&[][..], true),
        ] {
            for data in [b"TA data".as_slice(), &[], &long_data] {
                for placement in [TaDataPlacement::BeforeMagic, TaDataPlacement::AfterLength] {
                    let endorsement = build_endorsement_data(
                        data, &uuid, 7, &digest, ta_dynamic, cert, placement,
                    )
                    .unwrap();
                    let mut expected = Vec::new();
                    if placement == TaDataPlacement::BeforeMagic {
                        expected.extend_from_slice(data);
                    }
                    expected.extend_from_slice(b"IDKS");
                    expected.extend_from_slice(&IDKS_ENDORSEMENT_VERSION.to_le_bytes());
                    expected.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
                    if placement == TaDataPlacement::AfterLength {
                        expected.extend_from_slice(data);
                    }
                    expected.extend_from_slice(&uuid.to_le_bytes());
                    expected.extend_from_slice(&7u32.to_le_bytes());
                    expected.extend_from_slice(&13u32.to_le_bytes());
                    expected.extend_from_slice(TA_DIGEST_ALGORITHM);
                    expected.extend_from_slice(&32u32.to_le_bytes());
                    expected.extend_from_slice(&digest);
                    expected.push(u8::from(ta_dynamic));
                    expected.push(IDKS_DEBUG_FLAG);
                    expected.extend_from_slice(b"LVBS");
                    expected.extend_from_slice(&u32::try_from(cert.len()).unwrap().to_le_bytes());
                    expected.extend_from_slice(cert);
                    expected.extend_from_slice(
                        &u32::try_from(expected_signature_algorithm.len())
                            .unwrap()
                            .to_le_bytes(),
                    );
                    expected.extend_from_slice(&expected_signature_algorithm);
                    expected.extend_from_slice(&13u32.to_le_bytes());
                    expected.extend_from_slice(IDKS_SIGNATURE_HASH_ALGORITHM);
                    expected.extend_from_slice(&96u32.to_le_bytes());
                    assert_eq!(endorsement, expected);
                    assert_eq!(
                        endorsement.len(),
                        endorsement_data_len(data.len(), cert.len()).unwrap()
                    );
                }
            }
        }
    }

    #[test]
    fn pta_endorsement_uses_global_certificate_and_reports_output_size() {
        use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier};

        for (cert, ta_dynamic) in [
            (TEST_CERT, false),
            (TEST_CERT, true),
            (&[][..], false),
            (&[][..], true),
        ] {
            let shim = crate::syscalls::tests::shim_builder()
                .with_ta_signing_cert(cert)
                .build();
            let mut task = shim.0.new_test_task();
            task.ta_dynamic = ta_dynamic;
            assert!(core::ptr::eq(task.global.ta_signing_cert, cert));

            for data in [b"TA data".as_slice(), &[], b"TA data\x00nonceIDKS"] {
                for (command, placement) in [
                    (IdksCommandId::EndorseData, TaDataPlacement::AfterLength),
                    (
                        IdksCommandId::EndorsePreframedData,
                        TaDataPlacement::BeforeMagic,
                    ),
                ] {
                    let mut params = UteeParams::new();
                    params.set_type(0, TeeParamType::MemrefInput).unwrap();
                    params.set_type(1, TeeParamType::MemrefOutput).unwrap();
                    let data_addr = if data.is_empty() {
                        0
                    } else {
                        data.as_ptr() as u64
                    };
                    params.set_values(0, data_addr, data.len() as u64).unwrap();
                    let expected = build_endorsement_data(
                        data,
                        &task.ta_app_id,
                        task.ta_svn,
                        &task.ta_digest,
                        task.ta_dynamic,
                        cert,
                        placement,
                    )
                    .unwrap();
                    let required_size = expected.len() + IDKS_ENDORSEMENT_SIGNATURE_LEN;
                    assert_eq!(
                        required_size,
                        data.len()
                            + IDKS_ENDORSEMENT_METADATA_LEN
                            + cert.len()
                            + IDKS_SIGNATURE_PARAMS_LEN
                            + IDKS_ENDORSEMENT_SIGNATURE_LEN
                    );

                    assert_eq!(
                        IdksPta::invoke_command(&task, command as u32, &mut params).map(|_| ()),
                        Err(TeeResult::ShortBuffer)
                    );
                    assert_eq!(
                        params.get_values(1).unwrap(),
                        Some((0, required_size as u64))
                    );
                    assert_eq!(params.get_values(2).unwrap(), None);

                    let mut output = alloc::vec![0xcc; required_size + 1];
                    let output_addr = output.as_mut_ptr() as u64;
                    params
                        .set_values(1, output_addr, (required_size - 1) as u64)
                        .unwrap();
                    assert_eq!(
                        IdksPta::invoke_command(&task, command as u32, &mut params).map(|_| ()),
                        Err(TeeResult::ShortBuffer)
                    );
                    assert!(output.iter().all(|byte| *byte == 0xcc));
                    assert_eq!(params.get_values(2).unwrap(), None);
                    assert_eq!(
                        params.get_values(1).unwrap(),
                        Some((output_addr, required_size as u64))
                    );

                    // Success must return actual size even for an oversized buffer.
                    params
                        .set_values(1, output_addr, output.len() as u64)
                        .unwrap();
                    IdksPta::invoke_command(&task, command as u32, &mut params)
                        .map(|_| ())
                        .unwrap();
                    assert_eq!(
                        params.get_values(1).unwrap(),
                        Some((output_addr, required_size as u64))
                    );
                    assert_eq!(params.get_values(2).unwrap(), None);
                    assert_eq!(&output[..expected.len()], expected);
                    assert_eq!(output[required_size], 0xcc);
                    let public_key = get_identity_signing_public_key(task.global.platform).unwrap();
                    let verifying_key = VerifyingKey::from_public_key_der(public_key).unwrap();
                    let signature =
                        Signature::from_slice(&output[expected.len()..required_size]).unwrap();
                    verifying_key.verify(&expected, &signature).unwrap();
                }
            }
        }
    }

    #[test]
    fn pta_rejects_invalid_parameter_types_and_buffers() {
        let task = crate::syscalls::tests::init_platform();
        let mut params = UteeParams::new();
        params.set_type(0, TeeParamType::MemrefInput).unwrap();
        params.set_type(1, TeeParamType::MemrefInput).unwrap();
        params.set_type(2, TeeParamType::MemrefOutput).unwrap();
        assert_eq!(
            IdksPta::endorse_data(&task, &mut params),
            Err(TeeResult::BadParameters)
        );

        params.set_type(1, TeeParamType::MemrefOutput).unwrap();
        params.set_type(2, TeeParamType::None).unwrap();
        params.set_values(0, 0, 1).unwrap();
        assert_eq!(
            IdksPta::endorse_data(&task, &mut params),
            Err(TeeResult::BadParameters)
        );
        params
            .set_values(0, 1, (IDKS_ENDORSEMENT_DATA_MAX_SIZE + 1) as u64)
            .unwrap();
        assert_eq!(
            IdksPta::endorse_data(&task, &mut params),
            Err(TeeResult::BadParameters)
        );
        params.set_values(0, 0, 0).unwrap();
        params.set_values(1, 0, u64::MAX).unwrap();
        assert_eq!(
            IdksPta::endorse_data(&task, &mut params),
            Err(TeeResult::BadParameters)
        );
    }

    #[test]
    fn endorsement_length_rejects_unrepresentable_lengths() {
        assert!(endorsement_data_len(usize::MAX, 0).is_none());
        assert!(endorsement_data_len(0, usize::MAX).is_none());
        assert!(endorsement_data_len(0, u32::MAX as usize + 1).is_none());
        assert!(endorsement_data_len(u32::MAX as usize + 1, 0).is_none());
        assert!(endorsement_data_len(0, u32::MAX as usize).is_some());
    }

    #[cfg(feature = "allow-unsigned-dynamic-ta")]
    const _: () = assert!(
        IDKS_DEBUG_FLAG == 1,
        "unsigned dynamic TAs require a debug build",
    );

    #[test]
    fn identity_signing_key_depends_on_root_and_context() {
        let derive = |root: &[u8], context: &[u8]| {
            let mut key = [0u8; IDENTITY_SIGNING_PRIVATE_KEY_LEN];
            identity_signing_key_kdf(
                root,
                KDFParams {
                    context,
                    output: &mut key,
                },
            )
            .unwrap();
            key
        };
        let key = derive(&[0x42; 32], IDENTITY_SIGNING_KEY_LABEL);
        assert_ne!(key, derive(&[0x43; 32], IDENTITY_SIGNING_KEY_LABEL));
        assert_ne!(key, derive(&[0x42; 32], b"other-label"));
    }

    #[test]
    fn endorsement_signature_covers_input_report_and_signature_params() {
        use p384::ecdsa::{
            Signature, SigningKey, VerifyingKey,
            signature::{Verifier, hazmat::PrehashSigner},
        };

        let mut key = [0u8; IDENTITY_SIGNING_PRIVATE_KEY_LEN];
        identity_signing_key_kdf(
            &[0x42u8; 32],
            KDFParams {
                context: IDENTITY_SIGNING_KEY_LABEL,
                output: &mut key,
            },
        )
        .unwrap();
        let mut endorsement = build_endorsement_data(
            b"TA data",
            &TeeUuid::NIL,
            7,
            &[0xa5; TA_DIGEST_LEN],
            false,
            TEST_CERT,
            TaDataPlacement::BeforeMagic,
        )
        .unwrap();
        let mut public_key = [0u8; IDENTITY_SIGNING_PUBLIC_KEY_LEN];
        identity_signing_public_key_op(
            &key,
            ComputeParams {
                input: &[],
                output: &mut public_key,
            },
        )
        .unwrap();
        let digest = Sha384::digest(&endorsement);
        let mut signature = [0u8; IDKS_ENDORSEMENT_SIGNATURE_LEN];
        identity_signing_op(
            &key,
            ComputeParams {
                input: &digest,
                output: &mut signature,
            },
        )
        .unwrap();
        // Matches `SigningKey::sign_prehash` with the same scalar.
        let signing_key = SigningKey::from(*identity_signing_key(&key).unwrap());
        let expected: Signature = signing_key.sign_prehash(&digest).unwrap();
        assert_eq!(signature[..], expected.to_bytes()[..]);
        let verifying_key = VerifyingKey::from_public_key_der(&public_key).unwrap();
        assert_eq!(&verifying_key, signing_key.verifying_key());
        let signature = Signature::from_slice(&signature).unwrap();
        verifying_key.verify(&endorsement, &signature).unwrap();

        let metadata_start = b"TA data".len();
        let params_start = endorsement.len() - IDKS_SIGNATURE_PARAMS_LEN;
        let cert_start = params_start - TEST_CERT.len();
        for offset in [
            0,                                                                            // TA data
            metadata_start,                                                               // magic
            metadata_start + 8,               // observed TA data length
            metadata_start + 12 + 16 + 4,     // TA digest algorithm length
            metadata_start + 12 + 16 + 4 + 4, // TA digest algorithm
            metadata_start + 12 + 16 + 4 + 4 + TA_DIGEST_ALGORITHM.len(), // TA digest length
            metadata_start + 12 + 16 + 4 + 8 + TA_DIGEST_ALGORITHM.len(), // TA digest
            metadata_start + 12 + 16 + 4 + 8 + TA_DIGEST_ALGORITHM.len() + TA_DIGEST_LEN, // TA dynamic
            cert_start - 4, // certificate length
            cert_start,
            params_start,                                      // algorithm ID length
            params_start + 4,                                  // algorithm ID
            params_start + 4 + IDKS_SIGNATURE_ALGORITHM.len(), // hash algorithm length
            params_start + 8 + IDKS_SIGNATURE_ALGORITHM.len(), // hash algorithm
            params_start + 8 + IDKS_SIGNATURE_ALGORITHM.len() + IDKS_SIGNATURE_HASH_ALGORITHM.len(), // signature length
        ] {
            endorsement[offset] ^= 1;
            assert!(verifying_key.verify(&endorsement, &signature).is_err());
            endorsement[offset] ^= 1;
        }
    }
}
