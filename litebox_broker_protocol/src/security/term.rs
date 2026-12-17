// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Subjects and terms: what a slot holds, what a term admits, and how terms restrict, meet,
//! release and delegate.

use super::ids;
use super::{
    DomainId, MAX_BINDING, Principal, PrincipalList, PrincipalSet, Privileges, SecurityError,
    Subject, Term,
};

impl Subject {
    /// The subject acting as `owner` and `group`, with no other memberships and no privileges.
    pub fn new(owner: Principal, group: Principal) -> Self {
        Self {
            owner,
            group,
            identities: PrincipalList::new(),
            deny_only: PrincipalList::new(),
            privileges: Privileges::empty(),
        }
    }

    /// Whether the subject holds `principal`, so allow and deny entries naming it match.
    ///
    /// The subject holds its owner, its group and its identities, and never an `UNMAPPED`
    /// principal.
    pub fn holds(&self, principal: Principal) -> bool {
        !principal.is_unmapped()
            && (principal == self.owner
                || principal == self.group
                || self.identities.contains(principal))
    }

    /// Whether a deny entry naming `principal` matches the subject: it holds `principal` or has
    /// it as a deny-only membership.
    pub fn holds_for_deny(&self, principal: Principal) -> bool {
        self.holds(principal) || (!principal.is_unmapped() && self.deny_only.contains(principal))
    }

    /// Checks that the subject names no `UNMAPPED` principal.
    pub fn validate(&self) -> Result<(), SecurityError> {
        if self.owner.is_unmapped()
            || self.group.is_unmapped()
            || self.identities.names_domain(DomainId::UNMAPPED)
            || self.deny_only.names_domain(DomainId::UNMAPPED)
        {
            return Err(SecurityError::NamesUnmapped);
        }
        Ok(())
    }
}

impl Term {
    /// The principal-only term of a run-as-owner grant: `owner` as its only owner choice, and
    /// nothing else.
    pub fn run_as_owner(owner: Principal) -> Self {
        Self {
            owners: PrincipalSet::principal(owner),
            ..Self::default()
        }
    }

    /// The principal-only term of a run-as-group grant: `group` as its only group choice, and
    /// nothing else.
    pub fn run_as_group(group: Principal) -> Self {
        Self {
            groups: PrincipalSet::principal(group),
            ..Self::default()
        }
    }

    /// Checks that `binding` holds at most [`MAX_BINDING`] principals, that no part names the
    /// `UNMAPPED` domain, and that `privileges` holds only known privileges.
    pub fn validate(&self) -> Result<(), SecurityError> {
        if self.binding.len() > MAX_BINDING {
            return Err(SecurityError::BindingTooLarge);
        }
        if self.owners.names_domain(DomainId::UNMAPPED)
            || self.groups.names_domain(DomainId::UNMAPPED)
            || self.grantable.names_domain(DomainId::UNMAPPED)
            || self.binding.names_domain(DomainId::UNMAPPED)
        {
            return Err(SecurityError::NamesUnmapped);
        }
        if !Privileges::all().contains(self.privileges) {
            return Err(SecurityError::UnknownPrivileges);
        }
        Ok(())
    }

    /// Whether the term admits `subject` as a slot.
    pub fn admits(&self, subject: &Subject) -> bool {
        let defaults = [subject.owner, subject.group];
        self.owners.contains(subject.owner)
            && self.groups.contains(subject.group)
            && self.grantable.contains_list(&subject.identities)
            && defaults
                .iter()
                .all(|&default| !self.binding.contains(default) || self.grantable.contains(default))
            && self.binding.domains().all(|(domain, binding)| {
                let default_id =
                    |principal: Principal| (principal.domain == domain).then_some(principal.id);
                ids::is_covered(
                    binding,
                    subject.identities.ids(domain),
                    subject.deny_only.ids(domain),
                    [default_id(subject.owner), default_id(subject.group)],
                )
            })
            && self.privileges.contains(subject.privileges)
    }

    /// The term's deny-only memberships: those it binds but cannot grant.
    pub fn deny_only_memberships(&self) -> PrincipalList {
        self.binding.difference_set(&self.grantable)
    }

    /// The owner choices the term offers: `owners` without its deny-only memberships.
    pub fn offered_owners(&self) -> PrincipalSet {
        self.owners.difference_list(&self.deny_only_memberships())
    }

    /// The group choices the term offers: `groups` without its deny-only memberships.
    pub fn offered_groups(&self) -> PrincipalSet {
        self.groups.difference_list(&self.deny_only_memberships())
    }

    /// Whether `self ⊑ old`: `owners`, `groups`, `grantable` and `privileges` are within `old`'s,
    /// `binding` contains `old`'s, and `no_elevation` stays set if `old` sets it. An equal term
    /// is a restriction.
    pub fn is_restriction_of(&self, old: &Self) -> bool {
        self.owners.is_subset(&old.owners)
            && self.groups.is_subset(&old.groups)
            && self.grantable.is_subset(&old.grantable)
            && old.privileges.contains(self.privileges)
            && old.binding.is_subset(&self.binding)
            && (self.no_elevation || !old.no_elevation)
    }

    /// The meet `self ∧ other`, the greatest restriction of both.
    ///
    /// Fails with [`SecurityError::BindingTooLarge`] if the united `binding` would hold more than
    /// [`MAX_BINDING`] principals, since then no term restricts both.
    pub fn meet(&self, other: &Self) -> Result<Self, SecurityError> {
        let binding = self.binding.union(&other.binding);
        if binding.len() > MAX_BINDING {
            return Err(SecurityError::BindingTooLarge);
        }
        Ok(Self {
            owners: self.owners.intersection(&other.owners),
            groups: self.groups.intersection(&other.groups),
            grantable: self.grantable.intersection(&other.grantable),
            binding,
            privileges: self.privileges & other.privileges,
            no_elevation: self.no_elevation || other.no_elevation,
        })
    }

    /// The term's release: the memberships one of its slots can lack together, any
    /// [`MAX_BINDING`] at once.
    ///
    /// That is `grantable \ binding`, without the credential's `user`, and without the offered
    /// owner (or group) choices if the term offers at most [`MAX_BINDING`] of them, since every
    /// slot holds `user`, one owner choice and one group choice.
    pub fn release(&self, user: Option<Principal>) -> PrincipalSet {
        let mut release = self.grantable.difference_list(&self.binding);
        if let Some(user) = user {
            release = release.difference(&PrincipalSet::principal(user));
        }
        for offered in [self.offered_owners(), self.offered_groups()] {
            if offered.finite_len().is_some_and(|len| len <= MAX_BINDING) {
                release = release.difference(&offered);
            }
        }
        release
    }

    /// The term's delegable part: the owner and group choices it offers, its `privileges`,
    /// `grantable` = its release, no `binding`, and no `no_elevation`.
    #[must_use]
    pub fn delegable_part(&self, user: Option<Principal>) -> Self {
        Self {
            owners: self.offered_owners(),
            groups: self.offered_groups(),
            grantable: self.release(user),
            binding: PrincipalList::new(),
            privileges: self.privileges,
            no_elevation: false,
        }
    }

    /// Whether a placer acting as `placer` under this term, in a credential whose user is `user`,
    /// may delegate (place) `grant`. `placer` must be a slot the term admits; this is not checked.
    ///
    /// It does iff `grant` is valid and binds nothing, its `owners` are owner choices the term
    /// offers, its `privileges` lie in the term's, its `groups` are group choices the term offers
    /// or the placer's group or identities, and its `grantable` lies in the term's release.
    /// `no_elevation` is not compared.
    pub fn delegates(&self, placer: &Subject, grant: &Self, user: Option<Principal>) -> bool {
        grant.validate().is_ok()
            && grant.binding.is_empty()
            && grant.owners.is_subset(&self.offered_owners())
            && self.privileges.contains(grant.privileges)
            && grant
                .groups
                .difference(&self.offered_groups())
                .to_list()
                .is_some_and(|extra| {
                    extra.iter().all(|group| {
                        !group.is_unmapped()
                            && (group == placer.group || placer.identities.contains(group))
                    })
                })
            && grant.grantable.is_subset(&self.release(user))
    }
}
