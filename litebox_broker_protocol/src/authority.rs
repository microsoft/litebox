// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest-neutral credential values shared by LiteBox and the broker.
//! A term describes proposed authority; possession of these values grants nothing.
//!
//! Every set has a protocol ceiling ([`MAX_SET_PRINCIPALS`], [`MAX_SET_DOMAINS`])
//! and an authority has at most [`MAX_AUTHORITY_TERMS`] terms, so credential
//! values exchanged with the broker are bounded. Sets are [`SortedSet`]s, so a
//! peer-sized set never allocates infallibly.

use alloc::collections::TryReserveError;
use alloc::vec::Vec;
use bitflags::bitflags;
use thiserror::Error;

pub mod sorted_set;
use sorted_set::SortedSet;

/// Maximum number of distinct canonical terms in an authority or a proposed
/// restriction, including subsumed but nonidentical terms. Old and new terms
/// may coexist during a multithreaded change. See [`canonical_terms`].
pub const MAX_AUTHORITY_TERMS: usize = 16;

/// Maximum number of exact principals in one set: [`PrincipalSelector::exact`],
/// [`Term::required`], [`Term::deny_only`], [`Subject::identities`] or
/// [`Subject::deny_only`].
pub const MAX_SET_PRINCIPALS: usize = 1024;

/// Maximum number of domain wildcards in one [`PrincipalSelector::domains`].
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

/// An opaque identity; equality includes the domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Principal {
    /// Namespace that gives `id` its meaning.
    pub domain: DomainId,
    /// Identifier within that namespace.
    pub id: PrincipalId,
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
/// cannot match an existing selector.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrincipalSelector {
    /// Individually named principals.
    pub exact: SortedSet<Principal>,
    /// Domains whose every principal matches.
    pub domains: SortedSet<DomainId>,
}

impl PrincipalSelector {
    /// Whether this selector names `principal` exactly or via its domain.
    pub fn matches(&self, principal: &Principal) -> bool {
        self.domains.contains(&principal.domain) || self.exact.contains(principal)
    }

    fn within_size_limits(&self) -> bool {
        self.exact.len() <= MAX_SET_PRINCIPALS && self.domains.len() <= MAX_SET_DOMAINS
    }
}

bitflags! {
    /// Operation-specific privileges. No bit implies general administrative access.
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
        /// Override owner checks on security, attributes and restricted deletion, not group changes.
        const ACT_AS_OWNER     = 1 << 5;
        /// Set an object's owner to the subject's owner.
        const TAKE_OWNERSHIP   = 1 << 6;
        /// Assign an arbitrary owner or group.
        const SET_ANY_OWNER    = 1 << 7;
        /// Manage group inheritance and elevation grants; not permission to exercise a grant.
        const MANAGE_ELEVATION = 1 << 8;
        /// Replace the root directory of a mount view; owning the directories involved does not suffice.
        const CHANGE_ROOT      = 1 << 9;
        /// Override the signal descriptor check, not target visibility or confinement.
        const SIGNAL_ANY       = 1 << 10;
        /// Override private-process descriptor checks, not confinement or credential dominance.
        const TRACE_ANY        = 1 << 11;
        /// Create a namespace.
        const CREATE_NAMESPACE = 1 << 12;
        /// Change the host name.
        const SET_HOST_NAME    = 1 << 13;
        /// Raise hard resource limits within the sandbox ceiling.
        const RAISE_LIMITS     = 1 << 14;
        /// Bind a reserved port, subject to sandbox policy.
        const BIND_RESERVED_PORT = 1 << 15;
    }
}

/// Which owner and group choices apply. The operation, not just the caller,
/// determines which scopes it accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Accessing a file-system object.
    Access,
    /// Acting as an identity toward another process.
    Identity,
}

/// The subject a process proposes to use for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    /// Selects one pair of slots in each candidate term.
    pub scope: Scope,
    /// Selected owner, always held.
    pub owner: Principal,
    /// Selected primary group, always held.
    pub group: Principal,
    /// Enabled memberships, distinct from the owner and group slots.
    pub identities: SortedSet<Principal>,
    /// Additional principals to match for deny entries, never a membership claim.
    pub deny_only: SortedSet<Principal>,
    /// Privileges used for this request.
    pub privileges: Privileges,
}

impl Subject {
    /// Whether [`Self::identities`] and [`Self::deny_only`] are within
    /// [`MAX_SET_PRINCIPALS`]. Only such subjects can be exchanged with the broker.
    #[must_use]
    pub fn within_size_limits(&self) -> bool {
        self.identities.len() <= MAX_SET_PRINCIPALS && self.deny_only.len() <= MAX_SET_PRINCIPALS
    }
}

/// Principals selectable for each slot, not interchangeable with memberships.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Slots {
    /// Choices for the subject's owner.
    pub owners: PrincipalSelector,
    /// Choices for the subject's primary group.
    pub groups: PrincipalSelector,
}

/// One set of jointly reachable subject choices. Different terms are
/// alternatives; taking a privilege from one and an identity from another is invalid.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Term {
    /// Slots available to access-scoped requests.
    pub access: Slots,
    /// Slots available to identity-scoped requests.
    pub identity: Slots,
    /// Memberships that must be present, either enabled or deny-only.
    pub required: SortedSet<Principal>,
    /// Memberships that may be enabled in addition to the required ones.
    pub optional: PrincipalSelector,
    /// Principals that must always be deny-only.
    pub deny_only: SortedSet<Principal>,
    /// Privileges reachable together with this term's identity choices.
    pub privileges: Privileges,
}

impl Term {
    /// Whether every set in this term is within [`MAX_SET_PRINCIPALS`] and
    /// [`MAX_SET_DOMAINS`]. Only such terms can be exchanged with the broker.
    #[must_use]
    pub fn within_size_limits(&self) -> bool {
        self.selectors()
            .into_iter()
            .all(PrincipalSelector::within_size_limits)
            && self.required.len() <= MAX_SET_PRINCIPALS
            && self.deny_only.len() <= MAX_SET_PRINCIPALS
    }

    /// The selectors whose principals a subject may select or enable.
    fn selectors(&self) -> [&PrincipalSelector; 5] {
        [
            &self.access.owners,
            &self.access.groups,
            &self.identity.owners,
            &self.identity.groups,
            &self.optional,
        ]
    }

    /// Checks the term as given, before anything is normalized away.
    fn validate(&self) -> Result<(), TermsError> {
        if !self.within_size_limits() {
            return Err(TermsError::SetTooLarge);
        }
        if !Privileges::all().contains(self.privileges)
            || (self.privileges.contains(Privileges::EXECUTE_ANY)
                && !self.privileges.contains(Privileges::READ_ANY))
        {
            return Err(TermsError::InvalidPrivileges);
        }
        if !self
            .required
            .iter()
            .chain(&self.deny_only)
            .copied()
            .all(mapped)
        {
            return Err(TermsError::UnmappedPrincipal);
        }
        if !self.required.is_disjoint(&self.deny_only) {
            return Err(TermsError::DenyOnlyOverlap);
        }
        for selector in self.selectors() {
            if selector.domains.contains(&DomainId::UNMAPPED)
                || !selector.exact.iter().copied().all(mapped)
            {
                return Err(TermsError::UnmappedPrincipal);
            }
            if self.deny_only.iter().any(|p| selector.matches(p)) {
                return Err(TermsError::DenyOnlyOverlap);
            }
        }
        Ok(())
    }

    /// Drops what the rest of a valid term already implies. This neither
    /// allocates nor changes which subjects the term admits.
    fn normalize(&mut self) {
        if self.privileges.contains(Privileges::TRAVERSE_ANY) {
            self.privileges.insert(Privileges::LOOKUP_ANY);
        }
        for selector in [
            &mut self.access.owners,
            &mut self.access.groups,
            &mut self.identity.owners,
            &mut self.identity.groups,
            &mut self.optional,
        ] {
            selector
                .exact
                .retain(|p| !selector.domains.contains(&p.domain));
        }
        self.optional.exact.retain(|p| !self.required.contains(p));
    }
}

fn mapped(p: Principal) -> bool {
    p.domain != DomainId::UNMAPPED
}

/// Reason terms cannot form an authority.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum TermsError {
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
    /// A set exceeds [`MAX_SET_PRINCIPALS`] or [`MAX_SET_DOMAINS`].
    #[error("an authority set exceeds its protocol ceiling")]
    SetTooLarge,
    /// The canonical terms could not be allocated.
    #[error("authority allocation failed")]
    OutOfMemory,
}

impl From<TryReserveError> for TermsError {
    fn from(_: TryReserveError) -> Self {
        Self::OutOfMemory
    }
}

/// Validates `terms`, which may repeat and come in any order, and returns
/// their distinct canonical forms in ascending order.
///
/// Each term is validated as given, so an invalid term is rejected even if
/// its canonical form would be valid or equal to another term's. A canonical
/// term admits the same subjects: [`Privileges::TRAVERSE_ANY`] includes
/// [`Privileges::LOOKUP_ANY`], no exact principal repeats its selector's
/// domain wildcard and no optional exact principal is also required. At most
/// [`MAX_AUTHORITY_TERMS`] distinct canonical terms are accepted.
///
/// Both LiteBox and the broker can apply this; the broker's result is authoritative.
pub fn canonical_terms(terms: impl IntoIterator<Item = Term>) -> Result<Vec<Term>, TermsError> {
    let mut distinct: Vec<Term> = Vec::new();
    for mut term in terms {
        term.validate()?;
        term.normalize();
        if let Err(index) = distinct.binary_search(&term) {
            if distinct.len() == MAX_AUTHORITY_TERMS {
                return Err(TermsError::TooManyTerms);
            }
            distinct.try_reserve(1)?;
            distinct.insert(index, term);
        }
    }
    Ok(distinct)
}

#[cfg(test)]
mod tests;
