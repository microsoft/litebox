// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Credential checks: what the broker accepts as a credential, as a change to one, and as a
//! root process's initial security.

use super::{
    Credential, IdSet, MAX_CREDENTIAL_IDS, MAX_CREDENTIAL_SIZE, MAX_NATIVE_SIZE,
    MAX_PRESENTATION_SIZE, MAX_SUBJECTS, PrincipalList, PrincipalSet, RootSecurity, SecurityError,
};

/// Counts the ids one set names, an `AllBut` part's excluded ids included.
fn set_ids(set: &PrincipalSet) -> usize {
    set.domains()
        .map(|(_, part)| {
            let (IdSet::Listed(ids) | IdSet::AllBut(ids)) = part;
            ids.len()
        })
        .sum()
}

impl Credential {
    /// The principal lists the credential holds: its term's binding, then each subject's
    /// identities and deny-only memberships.
    pub(crate) fn principal_lists(&self) -> impl Iterator<Item = &PrincipalList> {
        core::iter::once(&self.term.binding).chain(
            self.subjects
                .iter()
                .flat_map(|subject| [&subject.identities, &subject.deny_only]),
        )
    }

    /// The ids the credential's sets and lists hold in total (see [`MAX_CREDENTIAL_IDS`]).
    /// Subject owners and groups are not counted.
    pub(crate) fn id_count(&self) -> usize {
        [&self.term.owners, &self.term.groups, &self.term.grantable]
            .into_iter()
            .map(set_ids)
            .chain(self.principal_lists().map(PrincipalList::len))
            .sum()
    }

    /// Checks that the broker may hold the credential.
    ///
    /// The credential holds between one and [`MAX_SUBJECTS`] subjects and at most
    /// [`MAX_NATIVE_SIZE`] bytes of native data; its term is valid (see
    /// [`Term::validate`](super::Term::validate)), names no `UNMAPPED` principal and admits every
    /// subject, and no subject names an `UNMAPPED` principal; its sets and lists hold at most
    /// [`MAX_CREDENTIAL_IDS`] ids, and it encodes in at most [`MAX_CREDENTIAL_SIZE`] bytes; and if
    /// it has a user, every subject holds the user, which the term offers as an owner choice and
    /// holds in `grantable`.
    pub fn validate(&self) -> Result<(), SecurityError> {
        if self.subjects.is_empty() || self.subjects.len() > MAX_SUBJECTS {
            return Err(SecurityError::SubjectCount);
        }
        if self.native.len() > MAX_NATIVE_SIZE {
            return Err(SecurityError::NativeTooLarge);
        }
        self.term.validate()?;
        for subject in &self.subjects {
            subject.validate()?;
        }
        if self.id_count() > MAX_CREDENTIAL_IDS || self.encoded_len() > MAX_CREDENTIAL_SIZE as usize
        {
            return Err(SecurityError::CredentialTooLarge);
        }
        if !self
            .subjects
            .iter()
            .all(|subject| self.term.admits(subject))
        {
            return Err(SecurityError::NotAdmitted);
        }
        if let Some(user) = self.user {
            if user.is_unmapped() {
                return Err(SecurityError::NamesUnmapped);
            }
            if !self.subjects.iter().all(|subject| subject.holds(user)) {
                return Err(SecurityError::UserNotHeld);
            }
            if !self.term.offered_owners().contains(user) || !self.term.grantable.contains(user) {
                return Err(SecurityError::UserNotOffered);
            }
        }
        Ok(())
    }

    /// Checks that the broker accepts `self` as a commit replacing `old`: `self` is valid (see
    /// [`Self::validate`]), keeps `old`'s user, and its term is a restriction of `old`'s (see
    /// [`Term::is_restriction_of`](super::Term::is_restriction_of)).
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

impl RootSecurity {
    /// Checks the root security: its presentation map holds at most [`MAX_PRESENTATION_SIZE`]
    /// bytes, and its credential is valid (see [`Credential::validate`]) and holds exactly one
    /// subject.
    pub fn validate(&self) -> Result<(), SecurityError> {
        if self.presentation.len() > MAX_PRESENTATION_SIZE {
            return Err(SecurityError::PresentationTooLarge);
        }
        if self.credential.subjects.len() != 1 {
            return Err(SecurityError::SubjectCount);
        }
        self.credential.validate()
    }
}
