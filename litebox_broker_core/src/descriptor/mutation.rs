// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Rules for changing directory entries and descriptors, built on the evaluator.

use litebox_broker_protocol::authority::{Privileges, Subject};
use litebox_broker_protocol::fs::FileMode;

use super::{
    Access, AccessError, CheckedOwnership, FileKind, Rights, SecurityChange, SecurityDescriptor,
    holds,
};

impl SecurityDescriptor {
    /// Checks that `subject` may remove `entry` from this directory.
    ///
    /// Needs TRAVERSE and DELETE_CHILD here. On a [restricted-deletion](Self::restricted_deletion)
    /// directory, ADD_ENTRY replaces DELETE_CHILD when `subject` owns this directory or `entry`;
    /// otherwise that case fails with [`AccessError::NotOwner`].
    pub fn check_remove(
        &self,
        subject: &Subject,
        entry: &Self,
        read_only: bool,
    ) -> Result<(), AccessError> {
        let requested = Rights::TRAVERSE | Rights::ADD_ENTRY | Rights::DELETE_CHILD;
        let granted = self.granted(subject, requested, read_only)?;
        if !granted.contains(Rights::TRAVERSE) {
            Err(AccessError::Denied)
        } else if granted.contains(Rights::DELETE_CHILD) {
            Ok(())
        } else if self.restricted_deletion() && granted.contains(Rights::ADD_ENTRY) {
            if self.is_owned_by(subject) || entry.is_owned_by(subject) {
                Ok(())
            } else {
                Err(AccessError::NotOwner)
            }
        } else {
            Err(AccessError::Denied)
        }
    }

    /// Checks that `subject` may move `source` from this directory to `new_parent`, replacing
    /// `replaced` there if given. `moves_away` says whether `new_parent` is another directory than
    /// this one; it is called only when that decides the result, and its error is the outer one.
    /// `read_only` is the flag of the mount holding them all.
    ///
    /// Needs removal of `source` here, TRAVERSE and ADD_ENTRY on `new_parent`, removal of
    /// `replaced` from it, and REPARENT on a directory that moves away, unless, as on Linux,
    /// where the kinds are checked first, it replaces a non-directory (the backend's
    /// `NotADirectory`).
    pub fn check_rename<E>(
        &self,
        subject: &Subject,
        source: &Self,
        new_parent: &Self,
        moves_away: impl FnOnce() -> Result<bool, E>,
        replaced: Option<&Self>,
        read_only: bool,
    ) -> Result<Result<(), AccessError>, E> {
        let checked = self
            .check_remove(subject, source, read_only)
            .and_then(|()| {
                new_parent.check(subject, Rights::TRAVERSE | Rights::ADD_ENTRY, read_only)
            })
            .and_then(|()| {
                replaced.map_or(Ok(()), |replaced| {
                    new_parent.check_remove(subject, replaced, read_only)
                })
            });
        if checked.is_ok()
            && source.kind == FileKind::Directory
            && replaced.is_none_or(|replaced| replaced.kind == FileKind::Directory)
            && let Err(error) = source.check(subject, Rights::REPARENT, read_only)
            && moves_away()?
        {
            return Ok(Err(error));
        }
        Ok(checked)
    }

    /// Checks that `subject` may create a `kind` object with `access` in this directory, and
    /// returns the new object's descriptor.
    ///
    /// Needs TRAVERSE and ADD_ENTRY here. The new object is owned by the subject's owner. Its
    /// group is the subject's group, or this directory's group if new entries inherit it, in
    /// which case a new directory inherits that too. `access` is otherwise stored as requested.
    pub fn create_child(
        &self,
        subject: &Subject,
        kind: FileKind,
        access: Access,
        read_only: bool,
    ) -> Result<Self, AccessError> {
        self.check(subject, Rights::TRAVERSE | Rights::ADD_ENTRY, read_only)?;
        let inherit = self.inherit_group();
        let Access::Mode(mut mode) = access;
        if inherit && kind == FileKind::Directory {
            mode |= FileMode::SGID;
        }
        Ok(Self {
            kind,
            owner: subject.owner,
            group: if inherit { self.group } else { subject.group },
            access: Access::Mode(mode),
        })
    }

    /// Checks that `subject` may apply `change`, and returns the changed descriptor with the
    /// ownership the decision relied on.
    ///
    /// On a `read_only` node every request fails with [`AccessError::ReadOnly`]. Otherwise each
    /// supplied part is checked, even if unchanged; failures are [`AccessError::NotOwner`]. A
    /// request with no parts changes nothing and needs nothing more.
    /// - Owner: [`Privileges::SET_ANY_OWNER`]; or the subject's own owner with
    ///   [`Privileges::TAKE_OWNERSHIP`]; or, unchanged, ownership ([`Self::is_owned_by`]).
    /// - Group: [`Privileges::SET_ANY_OWNER`]; or a held group when the subject holds the current
    ///   owner; or, unchanged, ownership. [`Privileges::ACT_AS_OWNER`] alone changes no group.
    /// - Access: WRITE_SECURITY, even if unchanged. A directory's new set-group-ID bit is
    ///   silently dropped unless the subject holds the resulting group or has
    ///   [`Privileges::MANAGE_ELEVATION`].
    ///
    /// Parts not supplied are kept, including elevation bits across an owner or group change.
    pub fn set_security(
        &self,
        subject: &Subject,
        change: SecurityChange,
        read_only: bool,
    ) -> Result<(Self, CheckedOwnership), AccessError> {
        if read_only {
            return Err(AccessError::ReadOnly);
        }
        let privileges = subject.privileges;
        let any_owner = privileges.contains(Privileges::SET_ANY_OWNER);
        let standing = self.is_owned_by(subject);
        // Standing relies on the current owner unless a privilege supplies it.
        let standing_owner = (!privileges.contains(Privileges::ACT_AS_OWNER)).then_some(self.owner);
        let mut relied_on = CheckedOwnership::default();
        let owner_allowed = match change.owner {
            None => true,
            Some(_) if any_owner => true,
            Some(owner)
                if owner == subject.owner && privileges.contains(Privileges::TAKE_OWNERSHIP) =>
            {
                true
            }
            Some(owner) => {
                relied_on.owner = Some(self.owner);
                owner == self.owner && standing
            }
        };
        let group_allowed = match change.group {
            None => true,
            Some(_) if any_owner => true,
            Some(group) if holds(subject, self.owner) && holds(subject, group) => {
                relied_on.owner = Some(self.owner);
                true
            }
            Some(group) => {
                relied_on.owner = relied_on.owner.or(standing_owner);
                relied_on.group = Some(self.group);
                group == self.group && standing
            }
        };
        let access_allowed = change.access.is_none() || {
            relied_on.owner = relied_on.owner.or(standing_owner);
            self.check(subject, Rights::WRITE_SECURITY, false).is_ok()
        };
        if !(owner_allowed && group_allowed && access_allowed) {
            return Err(AccessError::NotOwner);
        }
        let group = change.group.unwrap_or(self.group);
        let may_inherit_group =
            holds(subject, group) || privileges.contains(Privileges::MANAGE_ELEVATION);
        let access = match change.access {
            Some(Access::Mode(mode)) if self.kind == FileKind::Directory => {
                if change.group.is_none() && !privileges.contains(Privileges::MANAGE_ELEVATION) {
                    relied_on.group = Some(self.group);
                }
                if may_inherit_group {
                    Access::Mode(mode)
                } else {
                    Access::Mode(mode - FileMode::SGID)
                }
            }
            Some(access) => access,
            None => self.access.clone(),
        };
        let descriptor = Self {
            kind: self.kind,
            owner: change.owner.unwrap_or(self.owner),
            group,
            access,
        };
        Ok((descriptor, relied_on))
    }

    /// Checks that `subject` may set this object's times: both to now if `to_now`, otherwise to
    /// any value.
    ///
    /// Fails with [`AccessError::ReadOnly`] on a read-only node. Otherwise, setting both to now
    /// needs TOUCH and fails with [`AccessError::Denied`]; any other change needs
    /// WRITE_ATTRIBUTES and fails with [`AccessError::NotOwner`].
    pub fn set_times(
        &self,
        subject: &Subject,
        to_now: bool,
        read_only: bool,
    ) -> Result<(), AccessError> {
        let (requested, refusal) = if to_now {
            (Rights::TOUCH, AccessError::Denied)
        } else {
            (Rights::WRITE_ATTRIBUTES, AccessError::NotOwner)
        };
        if self.granted(subject, requested, read_only)? == requested {
            Ok(())
        } else {
            Err(refusal)
        }
    }
}
