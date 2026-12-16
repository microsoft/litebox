// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Wire forms of the security model.
//!
//! Fixed-size values use [`Wire`]. Principal sets, patterns, subjects and terms can hold tens of
//! thousands of principals, so they use a byte codec for shared-buffer payloads instead, grouping
//! principals by domain: a domain, a count, then that many `u32` ids.
//!
//! - set: `u32` domain count, then per domain `u32` domain, `u32` count (at least 1), ids;
//! - pattern: `u32` domain count, then per domain `u32` domain, `u8` kind (0 listed, 1 all but),
//!   `u32` count (at least 1 if listed), ids;
//! - subject: owner, group, identities, deny-only memberships, `u32` privileges;
//! - term: owners, groups, grantable, binding, `u32` privileges, `u8` no-elevation flag.
//!
//! Domains and ids strictly ascend. Decoding refuses any other encoding, bounds every count by
//! the bytes that remain before allocating, and refuses a subject or term the model refuses.

use alloc::vec::Vec;

use crate::security::{
    DomainId, DomainPattern, FileRights, Pattern, Principal, PrincipalSet, Privileges,
    SecurityCodecError, Subject, Term,
};

use super::{Decoder, Encoder, Wire, WireError};

wire_newtype!(DomainId: u32);
wire_flags!(Privileges: u32);
wire_flags!(FileRights: u32);

const LISTED: u8 = 0;
const ALL_BUT: u8 = 1;

const ID_SIZE: usize = <u32 as Wire>::MAX_SIZE;
const SET_DOMAIN_MIN_SIZE: usize = <DomainId as Wire>::MAX_SIZE + ID_SIZE;
const PATTERN_DOMAIN_MIN_SIZE: usize = SET_DOMAIN_MIN_SIZE + <u8 as Wire>::MAX_SIZE;

impl From<WireError> for SecurityCodecError {
    fn from(error: WireError) -> Self {
        match error {
            WireError::TruncatedFrame | WireError::OffsetOverflow => Self::Truncated,
            WireError::TrailingBytes => Self::TrailingBytes,
            WireError::InvalidTag | WireError::WrongMessagePhase => Self::InvalidValue,
        }
    }
}

trait Payload: Sized {
    fn payload_len(&self) -> usize;
    fn encode_payload(&self, encoder: &mut Encoder);
    fn decode_payload(decoder: &mut Decoder<'_>) -> Result<Self, SecurityCodecError>;
}

/// Reads a count of items at least `item_size` bytes long each, refusing one the remaining bytes
/// cannot hold.
fn decode_count(decoder: &mut Decoder<'_>, item_size: usize) -> Result<usize, SecurityCodecError> {
    let count =
        usize::try_from(u32::decode(decoder)?).map_err(|_| SecurityCodecError::Truncated)?;
    if count > decoder.remaining().len() / item_size {
        return Err(SecurityCodecError::Truncated);
    }
    Ok(count)
}

fn vec_with_capacity<T>(count: usize) -> Result<Vec<T>, SecurityCodecError> {
    let mut items = Vec::new();
    items
        .try_reserve_exact(count)
        .map_err(|_| SecurityCodecError::OutOfMemory)?;
    Ok(items)
}

fn encode_count(count: usize, encoder: &mut Encoder) {
    // Counts are bounded by the principals a value holds, which is far below 2^32.
    u32::try_from(count).unwrap_or(u32::MAX).encode(encoder);
}

fn encode_ids(ids: &[u32], encoder: &mut Encoder) {
    encode_count(ids.len(), encoder);
    for id in ids {
        id.encode(encoder);
    }
}

fn decode_ids(decoder: &mut Decoder<'_>, count: usize) -> Result<Vec<u32>, SecurityCodecError> {
    let mut ids = vec_with_capacity(count)?;
    for _ in 0..count {
        ids.push(u32::decode(decoder)?);
    }
    Ok(ids)
}

impl Payload for PrincipalSet {
    fn payload_len(&self) -> usize {
        ID_SIZE
            + self
                .domains()
                .map(|(_, ids)| SET_DOMAIN_MIN_SIZE + ids.len() * ID_SIZE)
                .sum::<usize>()
    }

    fn encode_payload(&self, encoder: &mut Encoder) {
        encode_count(self.domains().count(), encoder);
        for (domain, ids) in self.domains() {
            domain.encode(encoder);
            encode_ids(ids, encoder);
        }
    }

    fn decode_payload(decoder: &mut Decoder<'_>) -> Result<Self, SecurityCodecError> {
        let domain_count = decode_count(decoder, SET_DOMAIN_MIN_SIZE)?;
        let mut domains = vec_with_capacity(domain_count)?;
        for _ in 0..domain_count {
            let domain = DomainId::decode(decoder)?;
            let count = decode_count(decoder, ID_SIZE)?;
            domains.push((domain, decode_ids(decoder, count)?));
        }
        Self::from_canonical(domains).ok_or(SecurityCodecError::NonCanonical)
    }
}

impl Payload for Pattern {
    fn payload_len(&self) -> usize {
        ID_SIZE
            + self
                .domains()
                .map(|(_, part)| {
                    let (DomainPattern::Listed(ids) | DomainPattern::AllBut(ids)) = part;
                    PATTERN_DOMAIN_MIN_SIZE + ids.len() * ID_SIZE
                })
                .sum::<usize>()
    }

    fn encode_payload(&self, encoder: &mut Encoder) {
        encode_count(self.domains().count(), encoder);
        for (domain, part) in self.domains() {
            domain.encode(encoder);
            let (kind, ids) = match part {
                DomainPattern::Listed(ids) => (LISTED, ids),
                DomainPattern::AllBut(ids) => (ALL_BUT, ids),
            };
            kind.encode(encoder);
            encode_ids(ids, encoder);
        }
    }

    fn decode_payload(decoder: &mut Decoder<'_>) -> Result<Self, SecurityCodecError> {
        let domain_count = decode_count(decoder, PATTERN_DOMAIN_MIN_SIZE)?;
        let mut domains = vec_with_capacity(domain_count)?;
        for _ in 0..domain_count {
            let domain = DomainId::decode(decoder)?;
            let kind = u8::decode(decoder)?;
            let count = decode_count(decoder, ID_SIZE)?;
            let ids = decode_ids(decoder, count)?;
            let part = match kind {
                LISTED => DomainPattern::Listed(ids),
                ALL_BUT => DomainPattern::AllBut(ids),
                _ => return Err(SecurityCodecError::InvalidValue),
            };
            domains.push((domain, part));
        }
        Self::from_canonical(domains).ok_or(SecurityCodecError::NonCanonical)
    }
}

impl Payload for Subject {
    fn payload_len(&self) -> usize {
        2 * Principal::MAX_SIZE
            + self.identities.payload_len()
            + self.deny_only.payload_len()
            + Privileges::MAX_SIZE
    }

    fn encode_payload(&self, encoder: &mut Encoder) {
        self.owner.encode(encoder);
        self.group.encode(encoder);
        self.identities.encode_payload(encoder);
        self.deny_only.encode_payload(encoder);
        self.privileges.encode(encoder);
    }

    fn decode_payload(decoder: &mut Decoder<'_>) -> Result<Self, SecurityCodecError> {
        let subject = Self {
            owner: Principal::decode(decoder)?,
            group: Principal::decode(decoder)?,
            identities: PrincipalSet::decode_payload(decoder)?,
            deny_only: PrincipalSet::decode_payload(decoder)?,
            privileges: Privileges::decode(decoder)?,
        };
        subject.validate()?;
        Ok(subject)
    }
}

impl Payload for Term {
    fn payload_len(&self) -> usize {
        self.owners.payload_len()
            + self.groups.payload_len()
            + self.grantable.payload_len()
            + self.binding.payload_len()
            + Privileges::MAX_SIZE
            + bool::MAX_SIZE
    }

    fn encode_payload(&self, encoder: &mut Encoder) {
        self.owners.encode_payload(encoder);
        self.groups.encode_payload(encoder);
        self.grantable.encode_payload(encoder);
        self.binding.encode_payload(encoder);
        self.privileges.encode(encoder);
        self.no_elevation.encode(encoder);
    }

    fn decode_payload(decoder: &mut Decoder<'_>) -> Result<Self, SecurityCodecError> {
        let term = Self {
            owners: Pattern::decode_payload(decoder)?,
            groups: Pattern::decode_payload(decoder)?,
            grantable: Pattern::decode_payload(decoder)?,
            binding: PrincipalSet::decode_payload(decoder)?,
            privileges: Privileges::decode(decoder)?,
            no_elevation: bool::decode(decoder)?,
        };
        term.validate()?;
        Ok(term)
    }
}

fn to_bytes<T: Payload>(value: &T) -> Result<Vec<u8>, SecurityCodecError> {
    let mut encoder = Encoder {
        bytes: vec_with_capacity(value.payload_len())?,
    };
    value.encode_payload(&mut encoder);
    Ok(encoder.finish())
}

fn from_bytes<T: Payload>(bytes: &[u8], max_len: usize) -> Result<T, SecurityCodecError> {
    if bytes.len() > max_len {
        return Err(SecurityCodecError::TooLarge);
    }
    let mut decoder = Decoder::new(bytes);
    let value = T::decode_payload(&mut decoder)?;
    decoder.finish()?;
    Ok(value)
}

macro_rules! payload_codec {
    ($($ty:ident),* $(,)?) => {$(
        impl $ty {
            /// The byte length of the value's payload encoding.
            pub fn encoded_len(&self) -> usize {
                self.payload_len()
            }

            /// Encodes the value as a payload, failing only if allocating the buffer fails.
            pub fn to_bytes(&self) -> Result<Vec<u8>, SecurityCodecError> {
                to_bytes(self)
            }

            /// Decodes a payload of at most `max_len` bytes holding exactly one value.
            ///
            /// Refuses non-canonical encodings and values the model refuses.
            pub fn from_bytes(bytes: &[u8], max_len: usize) -> Result<Self, SecurityCodecError> {
                from_bytes(bytes, max_len)
            }
        }
    )*};
}

payload_codec!(PrincipalSet, Pattern, Subject, Term);

#[cfg(test)]
mod tests;
