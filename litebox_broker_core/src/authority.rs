// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The credential boundary is a union of terms, not a bag of principals.
//! Dropping a membership can gain access (e.g. by selecting a different mode
//! class), so a restriction must preserve identities the caller cannot drop.
//! Each new term must fit in one old term, in both scopes. This also makes
//! restriction transitive without depending on any particular object descriptor.

use alloc::vec::Vec;
use litebox_broker_protocol::authority::{
    Principal, PrincipalSelector, Scope, Slots, Subject, Term, TermsError, canonical_terms,
};
use thiserror::Error;

/// Reason a proposed authority was rejected.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum AuthorityError {
    /// The terms cannot form an authority.
    #[error(transparent)]
    InvalidTerms(#[from] TermsError),
    /// A proposed authority does not fit within the current one.
    #[error("proposed authority is not a restriction")]
    NotRestriction,
}

/// Validated credential authority. Only the broker decides which authority
/// to assign initially; changing it in place can only narrow it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Authority {
    /// Distinct canonical terms in ascending order.
    terms: Vec<Term>,
}

impl Authority {
    /// Validate terms and keep their distinct [`canonical_terms`]. An empty
    /// authority admits no subjects.
    pub fn new(terms: impl IntoIterator<Item = Term>) -> Result<Self, AuthorityError> {
        Ok(Self {
            terms: canonical_terms(terms)?,
        })
    }

    /// The validated terms; no cross-term subsumption or merging is performed.
    pub fn terms(&self) -> impl ExactSizeIterator<Item = &Term> {
        self.terms.iter()
    }

    /// Whether one term admits this whole subject. Callers must also require
    /// the appropriate scope and check the operation against its object.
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
        terms: impl IntoIterator<Item = Term>,
    ) -> Result<(), AuthorityError> {
        let proposed = Self::new(terms)?;
        if !proposed.is_restriction_of(self) {
            return Err(AuthorityError::NotRestriction);
        }
        *self = proposed;
        Ok(())
    }
}

fn may_enable(term: &Term, p: Principal) -> bool {
    term.required.contains(&p) || term.optional.matches(&p)
}

fn admits(term: &Term, subject: &Subject) -> bool {
    let slots = match subject.scope {
        Scope::Access => &term.access,
        Scope::Identity => &term.identity,
    };
    slots.owners.matches(&subject.owner)
        && slots.groups.matches(&subject.group)
        && subject.identities.iter().all(|&p| may_enable(term, p))
        && term
            .required
            .iter()
            .all(|p| subject.identities.contains(p) || subject.deny_only.contains(p))
        && term.deny_only.is_subset(&subject.deny_only)
        && term.privileges.contains(subject.privileges)
}

fn selector_within(new: &PrincipalSelector, old: &PrincipalSelector) -> bool {
    new.domains.is_subset(&old.domains) && new.exact.iter().all(|p| old.matches(p))
}

fn slots_within(new: &Slots, old: &Slots) -> bool {
    selector_within(&new.owners, &old.owners) && selector_within(&new.groups, &old.groups)
}

fn restricts(new: &Term, old: &Term) -> bool {
    slots_within(&new.access, &old.access)
        && slots_within(&new.identity, &old.identity)
        && new.optional.domains.is_subset(&old.optional.domains)
        && new
            .required
            .iter()
            .chain(&new.optional.exact)
            .all(|&p| may_enable(old, p))
        && old
            .required
            .iter()
            .all(|p| new.required.contains(p) || new.deny_only.contains(p))
        && old.deny_only.is_subset(&new.deny_only)
        && old.privileges.contains(new.privileges)
}

#[cfg(test)]
mod tests;
