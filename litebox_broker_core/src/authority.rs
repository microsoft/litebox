// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The credential boundary is a union of terms, not a bag of principals.
//! Dropping a membership can gain access (e.g. by selecting a different mode
//! class), so a restriction must preserve identities the caller cannot drop.
//! Each new term must fit in one old term, for both credential uses. This also makes
//! restriction transitive without depending on any particular object descriptor.
//!
//! The broker trusts no caller's terms or subjects. It validates terms and
//! brings each list into canonical form, ascending and distinct, so membership
//! is a binary search.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use litebox_broker_protocol::authority::{
    AuthorityTerm, CredentialUse, DomainId, MAX_AUTHORITY_TERMS, OwnerGroupChoices, Principal,
    PrincipalPattern, Privileges, Subject,
};
use thiserror::Error;

/// Reason a proposed authority was rejected.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum AuthorityError {
    /// A term names [`DomainId::UNMAPPED`] or one of its principals.
    #[error("unmapped principals cannot appear in authority")]
    UnmappedPrincipal,
    /// A deny-only principal of a term can also be enabled or selected.
    #[error("a mandatory deny-only principal can also be enabled")]
    DenyOnlyOverlap,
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
    /// A proposed authority does not fit within the current one.
    #[error("proposed authority is not a restriction")]
    NotRestriction,
}

impl From<TryReserveError> for AuthorityError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

/// Validated credential authority. Only the broker decides which authority
/// to assign initially; changing it in place can only narrow it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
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

    /// The validated terms; no cross-term subsumption or merging is performed.
    pub fn terms(&self) -> impl ExactSizeIterator<Item = &AuthorityTerm> {
        self.terms.iter()
    }

    /// Whether one term admits this whole subject, which must be canonical
    /// (see [`canonicalize_subject`]). Callers must also require the
    /// appropriate credential use and check the operation against its object.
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

    /// Replace this authority only if the entire proposal is a valid restriction.
    pub fn restrict(
        &mut self,
        terms: impl IntoIterator<Item = AuthorityTerm>,
    ) -> Result<(), AuthorityError> {
        let proposed = Self::new(terms)?;
        if !proposed.is_restriction_of(self) {
            return Err(AuthorityError::NotRestriction);
        }
        *self = proposed;
        Ok(())
    }
}

/// Sorts and dedups the subject's identity and deny-only lists and adds
/// every privilege its privileges imply (see [`Privileges`]), in place and
/// without allocating. [`Authority::admits`] requires a canonical subject,
/// and a check that either of two such privileges overrides need consult
/// only the implied one.
pub fn canonicalize_subject(subject: &mut Subject) {
    for list in [&mut subject.identities, &mut subject.deny_only] {
        list.sort_unstable();
        list.dedup();
    }
    add_implied(&mut subject.privileges);
}

/// The patterns whose principals a subject may select or enable.
fn patterns(term: &AuthorityTerm) -> [&PrincipalPattern; 5] {
    [
        &term.object_access.owners,
        &term.object_access.groups,
        &term.process_interaction.owners,
        &term.process_interaction.groups,
        &term.optional,
    ]
}

fn patterns_mut(term: &mut AuthorityTerm) -> [&mut PrincipalPattern; 5] {
    [
        &mut term.object_access.owners,
        &mut term.object_access.groups,
        &mut term.process_interaction.owners,
        &mut term.process_interaction.groups,
        &mut term.optional,
    ]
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
    for list in [&mut term.required, &mut term.deny_only] {
        list.sort_unstable();
        list.dedup();
    }
}

/// Checks a sorted term before anything is normalized away.
fn validate(term: &AuthorityTerm) -> Result<(), AuthorityError> {
    if !Privileges::all().contains(term.privileges)
        || (term.privileges.contains(Privileges::EXECUTE_ANY)
            && !term.privileges.contains(Privileges::READ_ANY))
    {
        return Err(AuthorityError::InvalidPrivileges);
    }
    if term
        .required
        .iter()
        .chain(&term.deny_only)
        .any(|p| p.domain == DomainId::UNMAPPED)
    {
        return Err(AuthorityError::UnmappedPrincipal);
    }
    if term
        .required
        .iter()
        .any(|p| term.deny_only.binary_search(p).is_ok())
    {
        return Err(AuthorityError::DenyOnlyOverlap);
    }
    for pattern in patterns(term) {
        if pattern.domains.binary_search(&DomainId::UNMAPPED).is_ok()
            || pattern.exact.iter().any(|p| p.domain == DomainId::UNMAPPED)
        {
            return Err(AuthorityError::UnmappedPrincipal);
        }
        if term.deny_only.iter().any(|&p| matches(pattern, p)) {
            return Err(AuthorityError::DenyOnlyOverlap);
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
    let choices = match subject.used_for {
        CredentialUse::ObjectAccess => &term.object_access,
        CredentialUse::ProcessInteraction => &term.process_interaction,
    };
    matches(&choices.owners, subject.owner)
        && matches(&choices.groups, subject.group)
        && subject.identities.iter().all(|&p| may_enable(term, p))
        && term.required.iter().all(|p| {
            subject.identities.binary_search(p).is_ok()
                || subject.deny_only.binary_search(p).is_ok()
        })
        && subset(&term.deny_only, &subject.deny_only)
        && term.privileges.contains(subject.privileges)
}

fn pattern_within(new: &PrincipalPattern, old: &PrincipalPattern) -> bool {
    subset(&new.domains, &old.domains) && new.exact.iter().all(|&p| matches(old, p))
}

fn choices_within(new: &OwnerGroupChoices, old: &OwnerGroupChoices) -> bool {
    pattern_within(&new.owners, &old.owners) && pattern_within(&new.groups, &old.groups)
}

fn restricts(new: &AuthorityTerm, old: &AuthorityTerm) -> bool {
    choices_within(&new.object_access, &old.object_access)
        && choices_within(&new.process_interaction, &old.process_interaction)
        && subset(&new.optional.domains, &old.optional.domains)
        && new
            .required
            .iter()
            .chain(&new.optional.exact)
            .all(|&p| may_enable(old, p))
        && old.required.iter().all(|p| {
            new.required.binary_search(p).is_ok() || new.deny_only.binary_search(p).is_ok()
        })
        && subset(&old.deny_only, &new.deny_only)
        && old.privileges.contains(new.privileges)
}

#[cfg(test)]
mod tests;
