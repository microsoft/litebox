// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::Platform;
use litebox::utils::TruncateExt as _;
use litebox_broker_core::key::EndorsementConfig;
use litebox_common_linux::errno::Errno;
use litebox_common_lvbs::PAGE_SIZE;
use litebox_shim_optee::NormalWorldMutPtr;

pub(crate) const ENDORSEMENT: EndorsementConfig = EndorsementConfig {
    isolation_solution: *b"LVBS",
    signing_cert: crate::TA_SIGNING_CERT_DER,
    debug: !cfg!(feature = "idks-production") || litebox_shim_optee::ACCEPTS_UNSIGNED_DYNAMIC_TAS,
};

const _: () = assert!(
    ENDORSEMENT.debug || !litebox_shim_optee::ACCEPTS_UNSIGNED_DYNAMIC_TAS,
    "unsigned dynamic TAs require a debug build"
);

/// VTL0 supplies a physical buffer for the 120-byte DER SubjectPublicKeyInfo.
/// The private key never leaves the vault.
pub(crate) fn generate_identity_signing_key(
    platform: &'static Platform,
    public_key_pa: u64,
    key_alg: u64,
) -> Result<(), Errno> {
    const RSA: u64 = 1;
    const ECDSA: u64 = 2;
    const PQC: u64 = 4;
    const P256: u64 = 1;
    const P384: u64 = 2;
    const P521: u64 = 3;

    // The low byte selects a variant. Reserved bits above the algorithm must be zero.
    match (key_alg >> 8, key_alg & 0xff) {
        (ECDSA, P384) => {}
        (ECDSA, P256 | P521) | (RSA | PQC, 1..=0xff) => return Err(Errno::EOPNOTSUPP),
        _ => return Err(Errno::EINVAL),
    }
    let output =
        NormalWorldMutPtr::<Platform, _, PAGE_SIZE>::with_usize(platform, public_key_pa.trunc())
            .map_err(|_| Errno::EINVAL)?;
    let public_key = crate::broker::broker(platform)
        .core
        .attestation_public_key()
        .map_err(|_| Errno::ENOKEY)?;
    output
        .write_at_offset(0, *public_key)
        .map_err(|_| Errno::EFAULT)
}
