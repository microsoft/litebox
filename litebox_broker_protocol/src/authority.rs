// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest-neutral credential values shared by LiteBox and the broker.
//! A term describes proposed authority; possession of these values grants nothing.
//!
//! Every principal or domain list has a protocol ceiling ([`MAX_SET_PRINCIPALS`],
//! [`MAX_SET_DOMAINS`]) and an authority has at most [`MAX_AUTHORITY_TERMS`]
//! terms, so credential values exchanged with the broker are bounded. Lists are
//! plain vectors used as sets, in any order and possibly with repeats; the
//! broker validates them and brings them into canonical form, ascending and
//! distinct.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use bitflags::bitflags;
use thiserror::Error;

use crate::ProcessId;
use crate::shared_buffer::{
    MAX_SHARED_BUFFER_SEQUENCE_SLOTS, SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence,
};
use crate::wire::{Decoder, Encoder, Wire, WireError};

/// Maximum number of distinct canonical terms in an authority, including
/// subsumed but nonidentical terms, and of terms a proposed restriction carries
/// on the wire, even repeated ones. Old and new terms may coexist during a
/// multithreaded change.
pub const MAX_AUTHORITY_TERMS: usize = 16;

/// Maximum number of exact principals in one list: [`PrincipalPattern::exact`],
/// [`AuthorityTerm::required`] or [`Subject::identities`].
pub const MAX_SET_PRINCIPALS: usize = 1024;

/// Maximum number of domain wildcards in one [`PrincipalPattern::domains`].
pub const MAX_SET_DOMAINS: usize = 16;

/// A principal namespace. Only [`Self::UNMAPPED`] is reserved. All other values
/// are opaque, broker-local identifiers, not stable keys for persistent storage.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainId(pub u32);

impl DomainId {
    /// Reserved for unmapped object identities; never a source of authority.
    pub const UNMAPPED: Self = Self(0);
}

/// Identifies a principal within its domain; meaningless without the domain.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalId(pub u32);

wire_struct! {
    /// An opaque identity; equality includes the domain.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct Principal {
        /// Namespace that gives `id` its meaning.
        pub domain: DomainId,
        /// Identifier within that namespace.
        pub id: PrincipalId,
    }
}

impl Principal {
    /// Placeholder used on an object when its owner or group cannot be mapped.
    pub const UNMAPPED: Self = Self {
        domain: DomainId::UNMAPPED,
        id: PrincipalId(0),
    };
}

/// Which principals a term permits a subject to select: exact principals plus
/// wildcards for entire domains. This describes eligibility, not memberships
/// held. There is no wildcard across domains, so a newly registered domain
/// cannot match an existing pattern.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrincipalPattern {
    /// Individually named principals.
    pub exact: Vec<Principal>,
    /// Domains whose every principal matches.
    pub domains: Vec<DomainId>,
}

impl PrincipalPattern {
    fn within_size_limits(&self) -> bool {
        self.exact.len() <= MAX_SET_PRINCIPALS && self.domains.len() <= MAX_SET_DOMAINS
    }
}

bitflags! {
    /// Operation-specific privileges, each overriding particular broker checks.
    /// No bit implies general administrative access.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Privileges: u32 {
        /// Read files or list directories.
        const READ_ANY         = 1 << 0;
        /// Search a directory except as part of a change to its entries.
        const LOOKUP_ANY       = 1 << 1;
        /// Search a directory, including for an entry change. Implies LOOKUP_ANY.
        const TRAVERSE_ANY     = 1 << 2;
        /// Override file or directory write permissions, not ownership checks.
        const WRITE_ANY        = 1 << 3;
        /// Execute when the descriptor grants execute to someone. Requires READ_ANY in a term.
        const EXECUTE_ANY      = 1 << 4;
        /// Override owner checks on security, attributes, restricted deletion and mounts, not
        /// group changes.
        const ACT_AS_OWNER     = 1 << 5;
        /// Set an object's owner to the subject's owner.
        const TAKE_OWNERSHIP   = 1 << 6;
        /// Assign an arbitrary owner or group. Implies TAKE_OWNERSHIP.
        const SET_ANY_OWNER    = 1 << 7;
        /// Set a directory's group inheritance under a group the subject does not hold.
        const MANAGE_ELEVATION = 1 << 8;
        /// Replace the root directory of a mount view; owning the directories involved does not suffice.
        const CHANGE_ROOT      = 1 << 9;
    }
}

/// The subject a process proposes to use for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    /// Selected owner, always held.
    pub owner: Principal,
    /// Selected primary group, always held.
    pub group: Principal,
    /// Enabled memberships, which may include the selected owner or group.
    pub identities: Vec<Principal>,
    /// Privileges used for this request.
    pub privileges: Privileges,
}

impl Subject {
    /// Whether [`Self::identities`] is within [`MAX_SET_PRINCIPALS`]. Only
    /// such subjects can be exchanged with the broker.
    #[must_use]
    pub fn within_size_limits(&self) -> bool {
        self.identities.len() <= MAX_SET_PRINCIPALS
    }
}

/// One set of jointly reachable subject choices. Different terms are
/// alternatives; taking a privilege from one and an identity from another is
/// invalid.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthorityTerm {
    /// Choices for the subject's owner. Selecting one does not make it a
    /// membership.
    pub owners: PrincipalPattern,
    /// Choices for the subject's primary group. Selecting one does not make it
    /// a membership.
    pub groups: PrincipalPattern,
    /// Memberships that must be enabled.
    pub required: Vec<Principal>,
    /// Memberships that may be enabled in addition to the required ones.
    pub optional: PrincipalPattern,
    /// Privileges reachable together with this term's identity choices.
    pub privileges: Privileges,
}

impl AuthorityTerm {
    /// Whether every list in this term is within [`MAX_SET_PRINCIPALS`] and
    /// [`MAX_SET_DOMAINS`]. Only such terms can be exchanged with the broker.
    #[must_use]
    pub fn within_size_limits(&self) -> bool {
        self.owners.within_size_limits()
            && self.groups.within_size_limits()
            && self.optional.within_size_limits()
            && self.required.len() <= MAX_SET_PRINCIPALS
    }
}

wire_struct! {
    /// Restricts the authority of the caller or of its pending child.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RestrictAuthorityRequest {
        /// The caller or its pending child.
        pub process_id: ProcessId,
        /// Operation-scoped shared-buffer sequence holding the proposed terms
        /// as [`encode_terms`] encodes them.
        pub terms: SharedBufferSequence,
    }
}

// Encoded credentials list each field in declaration order. A list is a `u16`
// count followed by its elements, in their given order and with any repeats,
// and a pattern is its exact principals followed by its domains.

const COUNT_SIZE: usize = u16::MAX_SIZE;

const fn list_size(len: usize, element_size: usize) -> usize {
    COUNT_SIZE + len * element_size
}

const MAX_PATTERN_SIZE: usize = list_size(MAX_SET_PRINCIPALS, Principal::MAX_SIZE)
    + list_size(MAX_SET_DOMAINS, DomainId::MAX_SIZE);
const PATTERNS_PER_TERM: usize = 3;
const MIN_TERM_SIZE: usize = PATTERNS_PER_TERM * 2 * COUNT_SIZE + COUNT_SIZE + Privileges::MAX_SIZE;

/// Maximum byte length of authority terms as [`encode_terms`] encodes them,
/// which fits one shared-buffer sequence.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion below bounds the size"
)]
pub const MAX_ENCODED_TERMS_SIZE: u32 = (COUNT_SIZE
    + MAX_AUTHORITY_TERMS
        * (PATTERNS_PER_TERM * MAX_PATTERN_SIZE
            + list_size(MAX_SET_PRINCIPALS, Principal::MAX_SIZE)
            + Privileges::MAX_SIZE)) as u32;
const _: () = assert!(
    MAX_ENCODED_TERMS_SIZE as usize
        <= MAX_SHARED_BUFFER_SEQUENCE_SLOTS * SHARED_BUFFER_SLOT_SIZE as usize
);

/// Maximum byte length of a subject as [`encode_subject`] encodes it, which
/// fits one shared-buffer slot.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion below bounds the size"
)]
pub const MAX_ENCODED_SUBJECT_SIZE: u32 = (2 * Principal::MAX_SIZE
    + list_size(MAX_SET_PRINCIPALS, Principal::MAX_SIZE)
    + Privileges::MAX_SIZE) as u32;
const _: () = assert!(MAX_ENCODED_SUBJECT_SIZE <= SHARED_BUFFER_SLOT_SIZE);

/// Reason credential values could not be encoded or decoded.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum CredentialCodecError {
    /// The values exceed [`MAX_AUTHORITY_TERMS`], [`MAX_SET_PRINCIPALS`] or
    /// [`MAX_SET_DOMAINS`].
    #[error("credential values exceed the protocol size limits")]
    TooLarge,
    /// The bytes do not encode credential values within the protocol limits.
    #[error("malformed credential encoding")]
    Malformed,
    /// The encoding or the decoded values could not be allocated.
    #[error("credential codec allocation failed")]
    OutOfMemory,
}

impl From<WireError> for CredentialCodecError {
    fn from(_: WireError) -> Self {
        Self::Malformed
    }
}

impl From<TryReserveError> for CredentialCodecError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

/// Encodes `terms` for a shared buffer, as given: the broker validates and
/// canonicalizes the terms it decodes.
///
/// Fails with [`CredentialCodecError::TooLarge`] if there are more than
/// [`MAX_AUTHORITY_TERMS`] terms, even repeated ones, or one is not
/// [`AuthorityTerm::within_size_limits`].
pub fn encode_terms(terms: &[AuthorityTerm]) -> Result<Vec<u8>, CredentialCodecError> {
    if terms.len() > MAX_AUTHORITY_TERMS || !terms.iter().all(AuthorityTerm::within_size_limits) {
        return Err(CredentialCodecError::TooLarge);
    }
    let mut encoder = encoder(COUNT_SIZE + terms.iter().map(term_size).sum::<usize>())?;
    encode_count(terms.len(), &mut encoder);
    for term in terms {
        encode_term(term, &mut encoder);
    }
    Ok(encoder.bytes)
}

/// Decodes terms that [`encode_terms`] encoded, in their encoded order.
pub fn decode_terms(bytes: &[u8]) -> Result<Vec<AuthorityTerm>, CredentialCodecError> {
    let mut decoder = Decoder::new(bytes);
    let count = decode_count(&mut decoder, MAX_AUTHORITY_TERMS, MIN_TERM_SIZE)?;
    let mut terms = Vec::new();
    terms.try_reserve_exact(count)?;
    for _ in 0..count {
        terms.push(decode_term(&mut decoder)?);
    }
    finish(&decoder)?;
    Ok(terms)
}

/// Encodes `subject` for a shared buffer, as given: the broker canonicalizes
/// the subject it decodes.
///
/// Fails with [`CredentialCodecError::TooLarge`] if the subject is not
/// [`Subject::within_size_limits`].
pub fn encode_subject(subject: &Subject) -> Result<Vec<u8>, CredentialCodecError> {
    if !subject.within_size_limits() {
        return Err(CredentialCodecError::TooLarge);
    }
    let mut encoder = encoder(
        2 * Principal::MAX_SIZE + principals_size(&subject.identities) + Privileges::MAX_SIZE,
    )?;
    subject.owner.encode(&mut encoder);
    subject.group.encode(&mut encoder);
    encode_list(&subject.identities, &mut encoder);
    subject.privileges.encode(&mut encoder);
    Ok(encoder.bytes)
}

/// Decodes a subject that [`encode_subject`] encoded.
pub fn decode_subject(bytes: &[u8]) -> Result<Subject, CredentialCodecError> {
    let mut decoder = Decoder::new(bytes);
    let subject = Subject {
        owner: Principal::decode(&mut decoder)?,
        group: Principal::decode(&mut decoder)?,
        identities: decode_list(&mut decoder, MAX_SET_PRINCIPALS)?,
        privileges: Privileges::decode(&mut decoder)?,
    };
    finish(&decoder)?;
    Ok(subject)
}

fn encoder(size: usize) -> Result<Encoder, CredentialCodecError> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size)?;
    Ok(Encoder { bytes })
}

fn finish(decoder: &Decoder<'_>) -> Result<(), CredentialCodecError> {
    if decoder.remaining().is_empty() {
        Ok(())
    } else {
        Err(CredentialCodecError::Malformed)
    }
}

fn principals_size(principals: &[Principal]) -> usize {
    list_size(principals.len(), Principal::MAX_SIZE)
}

fn pattern_size(pattern: &PrincipalPattern) -> usize {
    principals_size(&pattern.exact) + list_size(pattern.domains.len(), DomainId::MAX_SIZE)
}

fn term_size(term: &AuthorityTerm) -> usize {
    pattern_size(&term.owners)
        + pattern_size(&term.groups)
        + principals_size(&term.required)
        + pattern_size(&term.optional)
        + Privileges::MAX_SIZE
}

fn encode_count(count: usize, encoder: &mut Encoder) {
    u16::try_from(count)
        .expect("lists are within their size limits")
        .encode(encoder);
}

fn encode_list<T: Wire>(list: &[T], encoder: &mut Encoder) {
    encode_count(list.len(), encoder);
    for element in list {
        element.encode(encoder);
    }
}

fn encode_pattern(pattern: &PrincipalPattern, encoder: &mut Encoder) {
    encode_list(&pattern.exact, encoder);
    encode_list(&pattern.domains, encoder);
}

fn encode_term(term: &AuthorityTerm, encoder: &mut Encoder) {
    encode_pattern(&term.owners, encoder);
    encode_pattern(&term.groups, encoder);
    encode_list(&term.required, encoder);
    encode_pattern(&term.optional, encoder);
    term.privileges.encode(encoder);
}

/// Decodes a count of at most `max` elements of at least `element_size` bytes
/// each, all of which the remaining bytes must be able to hold.
fn decode_count(
    decoder: &mut Decoder<'_>,
    max: usize,
    element_size: usize,
) -> Result<usize, CredentialCodecError> {
    let count = usize::from(u16::decode(decoder)?);
    if count > max || count * element_size > decoder.remaining().len() {
        return Err(CredentialCodecError::Malformed);
    }
    Ok(count)
}

fn decode_list<T: Wire>(
    decoder: &mut Decoder<'_>,
    max: usize,
) -> Result<Vec<T>, CredentialCodecError> {
    let count = decode_count(decoder, max, T::MAX_SIZE)?;
    let mut list = Vec::new();
    list.try_reserve_exact(count)?;
    for _ in 0..count {
        list.push(T::decode(decoder)?);
    }
    Ok(list)
}

fn decode_pattern(decoder: &mut Decoder<'_>) -> Result<PrincipalPattern, CredentialCodecError> {
    Ok(PrincipalPattern {
        exact: decode_list(decoder, MAX_SET_PRINCIPALS)?,
        domains: decode_list(decoder, MAX_SET_DOMAINS)?,
    })
}

fn decode_term(decoder: &mut Decoder<'_>) -> Result<AuthorityTerm, CredentialCodecError> {
    Ok(AuthorityTerm {
        owners: decode_pattern(decoder)?,
        groups: decode_pattern(decoder)?,
        required: decode_list(decoder, MAX_SET_PRINCIPALS)?,
        optional: decode_pattern(decoder)?,
        privileges: Privileges::decode(decoder)?,
    })
}
