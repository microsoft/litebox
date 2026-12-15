// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! IDKS v1 signs everything through the signature length, including any prefixed data.
//! Lengths are little-endian byte counts. Strings have no NUL; the signature is big-endian `r || s`.

use super::{BrokerCore, EndorsementConfig, KeyResult, SystemKeys};
use litebox_broker_protocol::key::{EndorsementFraming, KeyError, TaAttributes};
use litebox_platform::key::P384Operation;
use sha2::{Digest as _, Sha384};

const KEY_LABEL: &[u8] = b"litebox-optee-idks-v1";
/// A 23-byte SubjectPublicKeyInfo prefix and a 97-byte uncompressed point.
pub(super) const PUBLIC_KEY_LEN: usize = 120;
const SIGNATURE_LEN: usize = 96;
const MAGIC: &[u8; 4] = b"IDKS";
const FORMAT_VERSION: u32 = 1;
const DIGEST_ALGORITHM: &[u8] = b"SHA256";
const SIGNATURE_ALGORITHM: &[u8] = b"ECDSA_P384";
const SIGNATURE_HASH_ALGORITHM: &[u8] = b"SHA384";

impl BrokerCore {
    /// DER SubjectPublicKeyInfo for the broker's attestation key.
    pub fn attestation_public_key(&self) -> KeyResult<&[u8; PUBLIC_KEY_LEN]> {
        self.system_keys()?.public_key()
    }
}

impl EndorsementConfig {
    pub(super) fn overhead(&self) -> usize {
        // MAGIC, VERSION and DATA_LEN, then ID and VERSION.
        let identity = MAGIC.len() + 4 + 4 + 16 + 4;
        let digest = 4 + DIGEST_ALGORITHM.len() + 4 + 32;
        // LOADED_AT_RUNTIME, DEBUG, ISOLATION_SOLUTION and SIGNING_CERT.
        let deployment = 1 + 1 + self.isolation_solution.len() + 4 + self.signing_cert.len();
        let signature_params =
            4 + SIGNATURE_ALGORITHM.len() + 4 + SIGNATURE_HASH_ALGORITHM.len() + 4;
        identity + digest + deployment + signature_params + SIGNATURE_LEN
    }
}

impl SystemKeys {
    pub(super) fn public_key(&self) -> KeyResult<&[u8; PUBLIC_KEY_LEN]> {
        self.endorsement()?;
        self.public_key.try_call_once(|| {
            let mut output = [0; PUBLIC_KEY_LEN];
            self.provider
                .compute_p384(KEY_LABEL, P384Operation::PublicKey, &mut output)
                .map_err(|_| KeyError::Unavailable)?;
            Ok(output)
        })
    }

    pub(super) fn endorse(
        &self,
        framing: EndorsementFraming,
        uuid: &[u8; 16],
        attributes: &TaAttributes,
        data: &[u8],
        output: &mut [u8],
    ) -> KeyResult<usize> {
        let config = self.endorsement()?;
        let length = |length: usize| u32::try_from(length).map_err(|_| KeyError::InvalidArgument);
        let data_len = length(data.len())?;
        let cert_len = length(config.signing_cert.len())?;
        let required = config
            .overhead()
            .checked_add(data.len())
            .ok_or(KeyError::InvalidArgument)?;
        let output = super::output_prefix(output, required)?;
        let (statement, signature) = output.split_at_mut(required - SIGNATURE_LEN);
        let mut writer = Writer {
            output: statement,
            written: 0,
        };
        if framing == EndorsementFraming::Prefix {
            writer.bytes(data);
        }
        writer.bytes(MAGIC);
        writer.u32(FORMAT_VERSION);
        writer.u32(data_len);
        if framing == EndorsementFraming::Embedded {
            writer.bytes(data);
        }
        writer.bytes(uuid);
        writer.u32(attributes.version);
        writer.string(DIGEST_ALGORITHM);
        writer.string(&attributes.digest);
        writer.bytes(&[
            u8::from(attributes.loaded_at_runtime),
            u8::from(config.debug),
        ]);
        writer.bytes(&config.isolation_solution);
        writer.u32(cert_len);
        writer.bytes(config.signing_cert);
        writer.string(SIGNATURE_ALGORITHM);
        writer.string(SIGNATURE_HASH_ALGORITHM);
        writer.u32(length(SIGNATURE_LEN)?);
        debug_assert_eq!(writer.written, required - SIGNATURE_LEN);
        let digest = Sha384::digest(statement).into();
        self.provider
            .compute_p384(KEY_LABEL, P384Operation::Sign(digest), signature)
            .map_err(|_| KeyError::Unavailable)?;
        Ok(required)
    }
}

struct Writer<'a> {
    output: &'a mut [u8],
    written: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, bytes: &[u8]) {
        self.output[self.written..][..bytes.len()].copy_from_slice(bytes);
        self.written += bytes.len();
    }

    fn u32(&mut self, value: u32) {
        self.bytes(&value.to_le_bytes());
    }

    fn string(&mut self, bytes: &[u8]) {
        self.u32(u32::try_from(bytes.len()).expect("constant lengths fit"));
        self.bytes(bytes);
    }
}

#[cfg(test)]
mod tests;
