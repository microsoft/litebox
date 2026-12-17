// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Credential and launch checks: what the broker accepts as a credential, as a change to one,
//! and as a launch.

use alloc::vec::Vec;

use super::{
    Credential, DomainPattern, Launch, MAX_CREDENTIAL_IDS, MAX_CREDENTIAL_SIZE, MAX_NATIVE_SIZE,
    MAX_PRESENTATION_SIZE, MAX_SLOTS, Pattern, Principal, PrincipalSet, SecurityError, Subject,
    Term,
};

/// The parts of a credential, borrowed from a credential or a launch.
#[derive(Clone, Copy)]
pub(crate) struct CredentialParts<'a> {
    pub(crate) user: Option<Principal>,
    pub(crate) term: &'a Term,
    pub(crate) slots: &'a [Subject],
    pub(crate) native: &'a [u8],
}

/// Counts the ids one pattern lists, an `AllBut` part's excluded ids included.
fn pattern_ids(pattern: &Pattern) -> usize {
    pattern
        .domains()
        .map(|(_, part)| {
            let (DomainPattern::Listed(ids) | DomainPattern::AllBut(ids)) = part;
            ids.len()
        })
        .sum()
}

impl<'a> CredentialParts<'a> {
    /// The sets, other than patterns, that the credential holds: its term's binding, then each
    /// slot's identities and deny-only memberships.
    pub(crate) fn sets(self) -> impl Iterator<Item = &'a PrincipalSet> {
        core::iter::once(&self.term.binding).chain(
            self.slots
                .iter()
                .flat_map(|slot| [&slot.identities, &slot.deny_only]),
        )
    }

    /// The ids the credential's patterns and sets list in total (see [`MAX_CREDENTIAL_IDS`]).
    /// Slot owners and groups are not counted.
    pub(crate) fn id_count(self) -> usize {
        [&self.term.owners, &self.term.groups, &self.term.grantable]
            .into_iter()
            .map(pattern_ids)
            .chain(self.sets().map(PrincipalSet::len))
            .sum()
    }

    pub(crate) fn validate(self) -> Result<(), SecurityError> {
        if self.slots.is_empty() || self.slots.len() > MAX_SLOTS {
            return Err(SecurityError::SlotCount);
        }
        if self.native.len() > MAX_NATIVE_SIZE {
            return Err(SecurityError::NativeTooLarge);
        }
        self.term.validate()?;
        for slot in self.slots {
            slot.validate()?;
        }
        if self.id_count() > MAX_CREDENTIAL_IDS || self.encoded_len() > MAX_CREDENTIAL_SIZE as usize
        {
            return Err(SecurityError::CredentialTooLarge);
        }
        if !self.slots.iter().all(|slot| self.term.admits(slot)) {
            return Err(SecurityError::NotAdmitted);
        }
        if let Some(user) = self.user {
            if user.is_unmapped() {
                return Err(SecurityError::NamesUnmapped);
            }
            if !self.slots.iter().all(|slot| slot.holds(user)) {
                return Err(SecurityError::UserNotHeld);
            }
            if !self.term.offered_owners().contains(user) || !self.term.grantable.contains(user) {
                return Err(SecurityError::UserNotOffered);
            }
        }
        Ok(())
    }
}

impl Credential {
    pub(crate) fn parts(&self) -> CredentialParts<'_> {
        CredentialParts {
            user: self.user,
            term: &self.term,
            slots: &self.slots,
            native: &self.native,
        }
    }

    /// Checks that the broker may hold the credential.
    ///
    /// The credential holds between one and [`MAX_SLOTS`] slots and at most [`MAX_NATIVE_SIZE`]
    /// bytes of native data; its term is valid (see [`Term::validate`]), names no `UNMAPPED`
    /// principal and admits every slot, and no slot names an `UNMAPPED` principal; its patterns
    /// and sets list at most [`MAX_CREDENTIAL_IDS`] ids, and it encodes in at most
    /// [`MAX_CREDENTIAL_SIZE`] bytes; and if it has a user, every slot holds the user, which the
    /// term offers as an owner choice and holds in `grantable`.
    pub fn validate(&self) -> Result<(), SecurityError> {
        self.parts().validate()
    }

    /// Checks that the broker accepts `self` as a commit replacing `old`: `self` is valid (see
    /// [`Self::validate`]), keeps `old`'s user, and its term is a restriction of `old`'s (see
    /// [`Term::is_restriction_of`]).
    pub fn validate_change(&self, old: &Self) -> Result<(), SecurityError> {
        self.validate()?;
        if self.user != old.user {
            return Err(SecurityError::UserChanged);
        }
        if !self.term.is_restriction_of(&old.term) {
            return Err(SecurityError::NotRestriction);
        }
        Ok(())
    }
}

impl Launch {
    /// Checks the launch: its presentation map holds at most [`MAX_PRESENTATION_SIZE`] bytes,
    /// and the credential it starts with is valid (see [`Credential::validate`]).
    pub fn validate(&self) -> Result<(), SecurityError> {
        if self.presentation.len() > MAX_PRESENTATION_SIZE {
            return Err(SecurityError::PresentationTooLarge);
        }
        CredentialParts {
            user: self.user,
            term: &self.term,
            slots: core::slice::from_ref(&self.subject),
            native: &self.native,
        }
        .validate()
    }

    /// Splits the launch into the credential it starts with and its presentation map.
    #[must_use]
    pub fn into_parts(self) -> (Credential, Vec<u8>) {
        let Self {
            term,
            subject,
            user,
            native,
            presentation,
        } = self;
        (
            Credential {
                user,
                term,
                slots: alloc::vec![subject],
                native,
            },
            presentation,
        )
    }
}
