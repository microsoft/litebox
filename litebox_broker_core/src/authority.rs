// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The credential boundary is a union of terms, not a bag of principals.
//! Dropping a membership can gain access (e.g. by selecting a different mode
//! class), so a restriction must preserve identities the caller cannot drop.
//! Each new term must fit in one old term. This also makes restriction
//! transitive without depending on any particular object descriptor.
//!
//! The broker trusts no caller's terms or subjects. It validates terms and
//! brings each list into canonical form, ascending and distinct, so membership
//! is a binary search.

use alloc::collections::TryReserveError;
use alloc::vec;
use alloc::vec::Vec;
use litebox_broker_protocol::authority::{
    AuthorityTerm, DomainId, MAX_AUTHORITY_TERMS, Principal, PrincipalPattern, Privileges, Subject,
};
use thiserror::Error;

mod process;
pub(crate) use process::SubjectObject;

/// Reason a proposed authority was rejected.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum AuthorityError {
    /// A term names [`DomainId::UNMAPPED`] or one of its principals.
    #[error("unmapped principals cannot appear in authority")]
    UnmappedPrincipal,
    /// A term has unknown privileges, or [`Privileges::EXECUTE_ANY`] without
    /// [`Privileges::READ_ANY`].
    #[error("invalid privilege set")]
    InvalidPrivileges,
    /// There are more than [`MAX_AUTHORITY_TERMS`] distinct canonical terms.
    #[error("too many distinct authority terms")]
    TooManyTerms,
    /// A term is not [`AuthorityTerm::within_size_limits`].
    #[error("an authority list exceeds its protocol ceiling")]
    SetTooLarge,
    /// The canonical terms could not be allocated.
    #[error("authority allocation failed")]
    OutOfMemory,
}

impl From<TryReserveError> for AuthorityError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

/// Validated credential authority. Only the broker decides which authority
/// to assign initially; a process can replace it only with a restriction of
/// it (see [`Authority::is_restriction_of`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authority {
    /// Distinct canonical terms in ascending order.
    terms: Vec<AuthorityTerm>,
}

impl Authority {
    /// Validates `terms`, which may repeat and come in any order, and keeps
    /// their distinct canonical forms in ascending order. An empty authority
    /// admits no subjects.
    ///
    /// Each term's lists are checked against their ceilings as given, repeats
    /// included, then sorted and deduplicated in place. The term is validated
    /// before anything else is dropped, so an invalid term is rejected even if
    /// its canonical form would be valid or equal to another term's. A
    /// canonical term admits the same subjects: every list is ascending and
    /// distinct, privileges include every privilege they imply (see
    /// [`Privileges`]), no exact principal repeats its pattern's
    /// domain wildcard and no optional exact principal is also required. At
    /// most [`MAX_AUTHORITY_TERMS`] distinct canonical terms are accepted.
    pub fn new(terms: impl IntoIterator<Item = AuthorityTerm>) -> Result<Self, AuthorityError> {
        let mut distinct: Vec<AuthorityTerm> = Vec::new();
        for mut term in terms {
            if !term.within_size_limits() {
                return Err(AuthorityError::SetTooLarge);
            }
            sort_lists(&mut term);
            validate(&term)?;
            normalize(&mut term);
            if let Err(index) = distinct.binary_search(&term) {
                if distinct.len() == MAX_AUTHORITY_TERMS {
                    return Err(AuthorityError::TooManyTerms);
                }
                distinct.try_reserve(1)?;
                distinct.insert(index, term);
            }
        }
        Ok(Self { terms: distinct })
    }

    /// An authority that admits no subjects.
    pub(crate) const fn empty() -> Self {
        Self { terms: Vec::new() }
    }

    /// One term in which each owner may be any principal of `owner_domain`,
    /// and the group and each membership any principal of `group_domain`,
    /// with `privileges`.
    pub fn over_domains(
        owner_domain: DomainId,
        group_domain: DomainId,
        privileges: Privileges,
    ) -> Result<Self, AuthorityError> {
        let pattern = |domain| PrincipalPattern {
            exact: Vec::new(),
            domains: vec![domain],
        };
        Self::new([AuthorityTerm {
            owners: pattern(owner_domain),
            groups: pattern(group_domain),
            required: Vec::new(),
            optional: pattern(group_domain),
            privileges,
        }])
    }

    /// The validated terms; no cross-term subsumption or merging is performed.
    pub fn terms(&self) -> &[AuthorityTerm] {
        &self.terms
    }

    /// Whether one term admits this whole subject, which must be canonical
    /// (see [`canonicalize_subject`]). Callers must also check the operation
    /// against its object.
    pub fn admits(&self, subject: &Subject) -> bool {
        self.terms.iter().any(|term| admits(term, subject))
    }

    /// Whether every term fits in one term of `other`. This compares
    /// credentials, not confinement contexts or file services.
    pub fn is_restriction_of(&self, other: &Self) -> bool {
        self.terms
            .iter()
            .all(|new| other.terms.iter().any(|old| restricts(new, old)))
    }
}

/// Sorts and dedups the subject's identities and adds every privilege its
/// privileges imply (see [`Privileges`]), in place and without allocating.
/// [`Authority::admits`] requires a canonical subject, and a check that
/// either of two such privileges overrides need consult only the implied one.
pub fn canonicalize_subject(subject: &mut Subject) {
    subject.identities.sort_unstable();
    subject.identities.dedup();
    add_implied(&mut subject.privileges);
}

/// The patterns whose principals a subject may select or enable.
fn patterns(term: &AuthorityTerm) -> [&PrincipalPattern; 3] {
    [&term.owners, &term.groups, &term.optional]
}

fn patterns_mut(term: &mut AuthorityTerm) -> [&mut PrincipalPattern; 3] {
    [&mut term.owners, &mut term.groups, &mut term.optional]
}

/// Sorts and dedups every list in place, without allocating. This changes
/// the representation only, never the meaning.
fn sort_lists(term: &mut AuthorityTerm) {
    for pattern in patterns_mut(term) {
        pattern.exact.sort_unstable();
        pattern.exact.dedup();
        pattern.domains.sort_unstable();
        pattern.domains.dedup();
    }
    term.required.sort_unstable();
    term.required.dedup();
}

/// Checks a sorted term before anything is normalized away.
fn validate(term: &AuthorityTerm) -> Result<(), AuthorityError> {
    if !Privileges::all().contains(term.privileges)
        || (term.privileges.contains(Privileges::EXECUTE_ANY)
            && !term.privileges.contains(Privileges::READ_ANY))
    {
        return Err(AuthorityError::InvalidPrivileges);
    }
    if term.required.iter().any(|p| p.domain == DomainId::UNMAPPED) {
        return Err(AuthorityError::UnmappedPrincipal);
    }
    for pattern in patterns(term) {
        if pattern.domains.binary_search(&DomainId::UNMAPPED).is_ok()
            || pattern.exact.iter().any(|p| p.domain == DomainId::UNMAPPED)
        {
            return Err(AuthorityError::UnmappedPrincipal);
        }
    }
    Ok(())
}

/// Pairs `(stronger, weaker)` where every check that `weaker` overrides also
/// accepts `stronger`. Canonical terms hold `weaker` whenever they hold
/// `stronger`, so giving up only `stronger` passes the restriction test.
const IMPLIED_PRIVILEGES: [(Privileges, Privileges); 2] = [
    (Privileges::TRAVERSE_ANY, Privileges::LOOKUP_ANY),
    (Privileges::SET_ANY_OWNER, Privileges::TAKE_OWNERSHIP),
];

fn add_implied(privileges: &mut Privileges) {
    for (stronger, weaker) in IMPLIED_PRIVILEGES {
        if privileges.contains(stronger) {
            privileges.insert(weaker);
        }
    }
}

/// Drops or adds what the rest of a valid term already implies. This neither
/// allocates nor changes which subjects the term admits.
fn normalize(term: &mut AuthorityTerm) {
    add_implied(&mut term.privileges);
    for pattern in patterns_mut(term) {
        pattern
            .exact
            .retain(|p| pattern.domains.binary_search(&p.domain).is_err());
    }
    term.optional
        .exact
        .retain(|p| term.required.binary_search(p).is_err());
}

/// Whether the canonical `pattern` names `p` exactly or via its domain.
fn matches(pattern: &PrincipalPattern, p: Principal) -> bool {
    pattern.domains.binary_search(&p.domain).is_ok() || pattern.exact.binary_search(&p).is_ok()
}

/// Whether every element of `small` is in `large`, which must be ascending.
fn subset<T: Ord>(small: &[T], large: &[T]) -> bool {
    small.iter().all(|item| large.binary_search(item).is_ok())
}

fn may_enable(term: &AuthorityTerm, p: Principal) -> bool {
    term.required.binary_search(&p).is_ok() || matches(&term.optional, p)
}

fn admits(term: &AuthorityTerm, subject: &Subject) -> bool {
    matches(&term.owners, subject.owner)
        && matches(&term.groups, subject.group)
        && subject.identities.iter().all(|&p| may_enable(term, p))
        && subset(&term.required, &subject.identities)
        && term.privileges.contains(subject.privileges)
}

fn pattern_within(new: &PrincipalPattern, old: &PrincipalPattern) -> bool {
    subset(&new.domains, &old.domains) && new.exact.iter().all(|&p| matches(old, p))
}

fn restricts(new: &AuthorityTerm, old: &AuthorityTerm) -> bool {
    pattern_within(&new.owners, &old.owners)
        && pattern_within(&new.groups, &old.groups)
        && subset(&new.optional.domains, &old.optional.domains)
        && new
            .required
            .iter()
            .chain(&new.optional.exact)
            .all(|&p| may_enable(old, p))
        && subset(&old.required, &new.required)
        && old.privileges.contains(new.privileges)
}

#[cfg(test)]
mod tests;
