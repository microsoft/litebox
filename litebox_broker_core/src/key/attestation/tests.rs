// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::{EndorsementConfig, SystemKeys};
use crate::key::SystemKey;
use alloc::{sync::Arc, vec};
use hmac::{Hmac, Mac as _};
use litebox_broker_protocol::key::{EndorsementFraming, TaAttributes};
use litebox_platform::key::software::SoftwareRoots;
use p384::ecdsa::{Signature, SigningKey, VerifyingKey, signature::Signer as _};
use p384::pkcs8::DecodePublicKey as _;
use sha2::Sha384;

#[test]
fn idks_v1_signs_the_complete_statement_in_both_framings() {
    const CERT: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];
    let per_boot = [0x22; 32];

    // For this test root, counter zero gives a valid P-384 scalar.
    let scalar = Hmac::<Sha384>::new_from_slice(&per_boot)
        .unwrap()
        .chain_update(b"litebox-optee-idks-v1")
        .chain_update(0u32.to_le_bytes())
        .finalize()
        .into_bytes();
    let signer = SigningKey::from_slice(&scalar).unwrap();

    let uuid = *b"0123456789abcdef";
    let data = b"data";
    for (framing, header, loaded_at_runtime, debug, cert) in [
        (
            EndorsementFraming::Embedded,
            b"IDKS\x01\0\0\0\x04\0\0\0data",
            true,
            false,
            CERT,
        ),
        (
            EndorsementFraming::Prefix,
            b"dataIDKS\x01\0\0\0\x04\0\0\0",
            false,
            true,
            &[],
        ),
    ] {
        let keys = SystemKeys {
            provider: Arc::new(SoftwareRoots::new(None, Some(per_boot))),
            keyring: Arc::default(),
            public_key: spin::Once::new(),
            endorsement: Some(EndorsementConfig {
                isolation_solution: *b"TEST",
                signing_cert: cert,
                debug,
            }),
        };
        let public = VerifyingKey::from_public_key_der(keys.public_key().unwrap()).unwrap();
        assert_eq!(&public, signer.verifying_key());
        let attributes = TaAttributes {
            version: 7,
            digest: [0xa5; 32],
            loaded_at_runtime,
        };
        let statement = [
            header.as_slice(),
            &uuid,
            &7u32.to_le_bytes(),
            &6u32.to_le_bytes(),
            b"SHA256",
            &32u32.to_le_bytes(),
            &attributes.digest,
            &[u8::from(loaded_at_runtime), u8::from(debug)],
            b"TEST",
            &u32::try_from(cert.len()).unwrap().to_le_bytes(),
            cert,
            &10u32.to_le_bytes(),
            b"ECDSA_P384",
            &6u32.to_le_bytes(),
            b"SHA384",
            &96u32.to_le_bytes(),
        ]
        .concat();
        let signature: Signature = signer.sign(&statement);
        let info = keys.info(SystemKey::Attestation).unwrap();
        assert_eq!(info.size, 0);
        let mut output = vec![0; info.endorsement_overhead as usize + data.len()];
        let length = keys
            .endorse(framing, &uuid, &attributes, data, &mut output)
            .unwrap();
        assert_eq!(length, output.len());
        let (actual_statement, actual_signature) = output.split_at(statement.len());
        assert_eq!(actual_statement, statement);
        assert_eq!(actual_signature, &signature.to_bytes()[..]);
    }
}
