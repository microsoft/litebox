// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Credential values list each field in declaration order. A list is a `u16`
//! count followed by its elements, in their given order and with any repeats,
//! and a pattern is its exact principals followed by its domains.

use alloc::vec::Vec;

use crate::authority::{
    AuthorityTerm, DomainId, MAX_SET_DOMAINS, MAX_SET_PRINCIPALS, Principal, PrincipalId,
    PrincipalPattern, Privileges, Subject,
};

use super::primitive::{Decoder, Encoder};
use super::{Wire, WireError};

wire_newtype!(DomainId: u32);
wire_newtype!(PrincipalId: u32);

impl Wire for Privileges {
    const MAX_SIZE: usize = u32::MAX_SIZE;

    fn encode(&self, encoder: &mut Encoder) {
        self.bits().encode(encoder);
    }

    /// Keeps unknown bits, for the broker to reject them as invalid
    /// privileges.
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self::from_bits_retain(u32::decode(decoder)?))
    }
}

const COUNT_SIZE: usize = u16::MAX_SIZE;

pub(super) const fn list_size(len: usize, element_size: usize) -> usize {
    COUNT_SIZE + len * element_size
}

const fn principals_size(len: usize) -> usize {
    list_size(len, Principal::MAX_SIZE)
}

/// Encodes `list`, which its caller has checked is within its size limit.
pub(super) fn encode_list<T: Wire>(list: &[T], encoder: &mut Encoder) {
    u16::try_from(list.len())
        .expect("lists are within their size limits")
        .encode(encoder);
    for element in list {
        element.encode(encoder);
    }
}

/// Decodes a list of at most `max` elements.
pub(super) fn decode_list<T: Wire>(
    decoder: &mut Decoder<'_>,
    max: usize,
) -> Result<Vec<T>, WireError> {
    let count = usize::from(u16::decode(decoder)?);
    if count > max {
        return Err(WireError::TooLarge);
    }
    let mut list = Vec::new();
    list.try_reserve_exact(count)
        .map_err(|_| WireError::OutOfMemory)?;
    for _ in 0..count {
        list.push(T::decode(decoder)?);
    }
    Ok(list)
}

fn pattern_size(pattern: &PrincipalPattern) -> usize {
    principals_size(pattern.exact.len()) + list_size(pattern.domains.len(), DomainId::MAX_SIZE)
}

impl Wire for PrincipalPattern {
    const MAX_SIZE: usize =
        principals_size(MAX_SET_PRINCIPALS) + list_size(MAX_SET_DOMAINS, DomainId::MAX_SIZE);

    fn encode(&self, encoder: &mut Encoder) {
        encode_list(&self.exact, encoder);
        encode_list(&self.domains, encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            exact: decode_list(decoder, MAX_SET_PRINCIPALS)?,
            domains: decode_list(decoder, MAX_SET_DOMAINS)?,
        })
    }
}

/// The encoded length of `terms` as a list.
pub(super) fn terms_size(terms: &[AuthorityTerm]) -> usize {
    COUNT_SIZE + terms.iter().map(term_size).sum::<usize>()
}

fn term_size(term: &AuthorityTerm) -> usize {
    pattern_size(&term.owners)
        + pattern_size(&term.groups)
        + principals_size(term.required.len())
        + pattern_size(&term.optional)
        + Privileges::MAX_SIZE
}

impl Wire for AuthorityTerm {
    const MAX_SIZE: usize =
        3 * PrincipalPattern::MAX_SIZE + principals_size(MAX_SET_PRINCIPALS) + Privileges::MAX_SIZE;

    fn encode(&self, encoder: &mut Encoder) {
        self.owners.encode(encoder);
        self.groups.encode(encoder);
        encode_list(&self.required, encoder);
        self.optional.encode(encoder);
        self.privileges.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            owners: PrincipalPattern::decode(decoder)?,
            groups: PrincipalPattern::decode(decoder)?,
            required: decode_list(decoder, MAX_SET_PRINCIPALS)?,
            optional: PrincipalPattern::decode(decoder)?,
            privileges: Privileges::decode(decoder)?,
        })
    }
}

/// The encoded length of `subject`.
pub(super) fn subject_size(subject: &Subject) -> usize {
    2 * Principal::MAX_SIZE + principals_size(subject.identities.len()) + Privileges::MAX_SIZE
}

impl Wire for Subject {
    const MAX_SIZE: usize =
        2 * Principal::MAX_SIZE + principals_size(MAX_SET_PRINCIPALS) + Privileges::MAX_SIZE;

    fn encode(&self, encoder: &mut Encoder) {
        self.owner.encode(encoder);
        self.group.encode(encoder);
        encode_list(&self.identities, encoder);
        self.privileges.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, WireError> {
        Ok(Self {
            owner: Principal::decode(decoder)?,
            group: Principal::decode(decoder)?,
            identities: decode_list(decoder, MAX_SET_PRINCIPALS)?,
            privileges: Privileges::decode(decoder)?,
        })
    }
}
