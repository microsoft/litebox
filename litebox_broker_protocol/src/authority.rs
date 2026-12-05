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

use alloc::vec::Vec;
use bitflags::bitflags;

/// Maximum number of distinct canonical terms in an authority or a proposed
/// restriction, including subsumed but nonidentical terms. Old and new terms
/// may coexist during a multithreaded change.
pub const MAX_AUTHORITY_TERMS: usize = 16;

/// Maximum number of exact principals in one list: [`PrincipalPattern::exact`],
/// [`AuthorityTerm::required`], [`AuthorityTerm::deny_only`], [`Subject::identities`] or
/// [`Subject::deny_only`].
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
        /// Override owner checks on security, attributes and restricted deletion, not group changes.
        const ACT_AS_OWNER     = 1 << 5;
        /// Set an object's owner to the subject's owner.
        const TAKE_OWNERSHIP   = 1 << 6;
        /// Assign an arbitrary owner or group. Implies TAKE_OWNERSHIP.
        const SET_ANY_OWNER    = 1 << 7;
        /// Manage group inheritance and elevation grants; not permission to exercise a grant.
        const MANAGE_ELEVATION = 1 << 8;
        /// Replace the root directory of a mount view; owning the directories involved does not suffice.
        const CHANGE_ROOT      = 1 << 9;
    }
}

/// What a subject's credentials are used for, which selects the owner and
/// group choices that apply. The operation, not just the caller, determines
/// which uses it accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialUse {
    /// Accessing an object, such as a file.
    ObjectAccess,
    /// Acting toward another process, such as signaling it.
    ProcessInteraction,
}

/// The subject a process proposes to use for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject {
    /// Selects which owner and group choices of each candidate term apply.
    pub used_for: CredentialUse,
    /// Selected owner, always held.
    pub owner: Principal,
    /// Selected primary group, always held.
    pub group: Principal,
    /// Enabled memberships, distinct from the selected owner and group.
    pub identities: Vec<Principal>,
    /// Additional principals to match for deny entries, never a membership
    /// claim.
    pub deny_only: Vec<Principal>,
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

/// Principals a subject may select as its owner and primary group. Selecting
/// one does not make it a membership.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct OwnerGroupChoices {
    /// Choices for the subject's owner.
    pub owners: PrincipalPattern,
    /// Choices for the subject's primary group.
    pub groups: PrincipalPattern,
}

impl OwnerGroupChoices {
    fn within_size_limits(&self) -> bool {
        self.owners.within_size_limits() && self.groups.within_size_limits()
    }
}

/// One set of jointly reachable subject choices. Different terms are
/// alternatives; taking a privilege from one and an identity from another is
/// invalid.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthorityTerm {
    /// Owner and group choices for [`CredentialUse::ObjectAccess`].
    pub object_access: OwnerGroupChoices,
    /// Owner and group choices for [`CredentialUse::ProcessInteraction`].
    pub process_interaction: OwnerGroupChoices,
    /// Memberships that must be present, either enabled or deny-only.
    pub required: Vec<Principal>,
    /// Memberships that may be enabled in addition to the required ones.
    pub optional: PrincipalPattern,
    /// Principals that must always be deny-only.
    pub deny_only: Vec<Principal>,
    /// Privileges reachable together with this term's identity choices.
    pub privileges: Privileges,
}

impl AuthorityTerm {
    /// Whether every list in this term is within [`MAX_SET_PRINCIPALS`] and
    /// [`MAX_SET_DOMAINS`]. Only such terms can be exchanged with the broker.
    #[must_use]
    pub fn within_size_limits(&self) -> bool {
        self.object_access.within_size_limits()
            && self.process_interaction.within_size_limits()
            && self.optional.within_size_limits()
            && self.required.len() <= MAX_SET_PRINCIPALS
            && self.deny_only.len() <= MAX_SET_PRINCIPALS
    }
}
