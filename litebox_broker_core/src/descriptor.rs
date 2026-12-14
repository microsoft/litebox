// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Security descriptors of file-system objects and the single evaluator that judges them.
//!
//! A [`SecurityDescriptor`] names an object's owner and group and how it states access. For a
//! Mode, the subject gets the rights of one class: the owner's if it holds the owner, else the
//! group's if it holds the group, else everyone else's. A subject holds its owner, its group and
//! its identities, never an [`UNMAPPED`](DomainId::UNMAPPED) principal. Privileges then add
//! operation-specific rights.
//!
//! Callers pass a canonical subject (see [`canonicalize_subject`](crate::authority::canonicalize_subject))
//! that the requesting process's current authority admits, and the node's read-only flag.
//! Elevation bits (set-user-ID, and set-group-ID on non-directories) are stored and kept but never
//! honored.

use litebox_broker_protocol::authority::{DomainId, Principal, Privileges, Subject};
use litebox_broker_protocol::fs::{FileMode, FileStatus, FileType};
use thiserror::Error;

mod mutation;
#[cfg(test)]
mod tests;

use litebox_broker_protocol::fs::Rights;

/// Directory rights that make a [`Rights::TRAVERSE`] in the same request a modifying search,
/// which [`Privileges::LOOKUP_ANY`] never supplies.
const ENTRY_CHANGES: Rights = Rights::ADD_ENTRY
    .union(Rights::DELETE_CHILD)
    .union(Rights::REPARENT);
/// Rights that leave the object unchanged: the only ones a read-only node grants.
const OBSERVE: Rights = Rights::READ
    .union(Rights::EXECUTE)
    .union(Rights::LIST)
    .union(Rights::TRAVERSE);
const COMMON: Rights = Rights::TOUCH
    .union(Rights::WRITE_ATTRIBUTES)
    .union(Rights::WRITE_SECURITY);

/// Kind of file-system object, which decides the rights that apply to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileKind {
    /// Any object that is not a directory, such as a regular file, a symbolic link, a device, a
    /// FIFO or a socket.
    File,
    /// A directory.
    Directory,
}

impl From<FileType> for FileKind {
    fn from(file_type: FileType) -> Self {
        if file_type == FileType::Directory {
            Self::Directory
        } else {
            Self::File
        }
    }
}

impl From<&FileStatus> for SecurityDescriptor {
    /// The descriptor a status reports.
    fn from(status: &FileStatus) -> Self {
        Self {
            kind: status.file_type.into(),
            owner: status.owner,
            group: status.group,
            access: Access::Mode(status.mode),
        }
    }
}

impl FileKind {
    const fn rights(self) -> Rights {
        match self {
            Self::File => Rights::READ
                .union(Rights::WRITE)
                .union(Rights::EXECUTE)
                .union(COMMON),
            Self::Directory => Rights::LIST
                .union(Rights::TRAVERSE)
                .union(ENTRY_CHANGES)
                .union(COMMON),
        }
    }
}

/// How a [`SecurityDescriptor`] states who may access the object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Access {
    /// POSIX permission bits. Classes: r grants READ (files) or LIST (directories); w grants
    /// TOUCH plus WRITE (files) or every entry change (directories), where on a sticky
    /// (restricted-deletion) directory only the owner class gets DELETE_CHILD; x grants EXECUTE
    /// or TRAVERSE. The owner also gets WRITE_SECURITY and WRITE_ATTRIBUTES. A directory's
    /// set-group-ID bit makes new entries take its group (see
    /// [`SecurityDescriptor::create_child`]).
    Mode(FileMode),
}

/// Security descriptor of a file-system object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityDescriptor {
    /// The kind of object.
    pub kind: FileKind,
    /// The object's owner.
    pub owner: Principal,
    /// The object's group.
    pub group: Principal,
    /// Who may access the object.
    pub access: Access,
}

/// Why a request on a [`SecurityDescriptor`] was refused.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum AccessError {
    /// The request would modify a read-only node (Linux: `EROFS`).
    #[error("read-only object")]
    ReadOnly,
    /// The subject lacks a requested right (Linux: `EACCES`).
    #[error("access denied")]
    Denied,
    /// The request needs ownership or an ownership privilege the subject lacks (Linux: `EPERM`).
    #[error("not the owner")]
    NotOwner,
}

/// The parts a [`SecurityDescriptor::set_security`] request replaces; `None` keeps a part.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SecurityChange {
    /// The new owner.
    pub owner: Option<Principal>,
    /// The new group.
    pub group: Option<Principal>,
    /// The new access.
    pub access: Option<Access>,
}

/// The ownership an allowed [`SecurityDescriptor::set_security`] decision relied on.
///
/// The decision, and the descriptor it produced, hold only while the object keeps this owner
/// and group, so whoever applies the change must first confirm that, atomically with the change.
/// `None` means the decision held whatever that part is.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CheckedOwnership {
    /// The owner the decision relied on.
    pub owner: Option<Principal>,
    /// The group the decision relied on.
    pub group: Option<Principal>,
}

impl CheckedOwnership {
    /// Whether an object owned by `owner` and `group` still has the ownership relied on.
    pub fn matches(&self, owner: Principal, group: Principal) -> bool {
        self.owner.is_none_or(|checked| checked == owner)
            && self.group.is_none_or(|checked| checked == group)
    }
}

impl SecurityDescriptor {
    /// Checks that `subject` holds every `requested` right.
    ///
    /// On a `read_only` node, any right that would modify the object fails with
    /// [`AccessError::ReadOnly`] before access or privileges are considered. A TRAVERSE requested
    /// with ADD_ENTRY, DELETE_CHILD or REPARENT is a modifying search, which
    /// [`Privileges::LOOKUP_ANY`] does not supply. A request naming a right of another kind fails
    /// with [`AccessError::Denied`]; an empty request succeeds.
    pub fn check(
        &self,
        subject: &Subject,
        requested: Rights,
        read_only: bool,
    ) -> Result<(), AccessError> {
        if self.granted(subject, requested, read_only)? == requested {
            Ok(())
        } else {
            Err(AccessError::Denied)
        }
    }

    /// Whether `subject` owns the object: it holds the owner, or [`Privileges::ACT_AS_OWNER`].
    pub fn is_owned_by(&self, subject: &Subject) -> bool {
        subject.privileges.contains(Privileges::ACT_AS_OWNER) || holds(subject, self.owner)
    }

    /// Whether this directory restricts deletion (Mode: the sticky bit): a subject that may add
    /// entries but lacks DELETE_CHILD may remove an entry only if it owns the entry or the
    /// directory.
    pub fn restricted_deletion(&self) -> bool {
        self.kind == FileKind::Directory && self.mode().contains(FileMode::SVTX)
    }

    /// Whether new entries take this directory's group (Mode: set-group-ID on a directory).
    fn inherit_group(&self) -> bool {
        self.kind == FileKind::Directory && self.mode().contains(FileMode::SGID)
    }

    /// The permission bits this descriptor reports in a file status.
    pub(crate) fn mode(&self) -> FileMode {
        let Access::Mode(mode) = self.access;
        mode
    }

    /// The subset of `requested` that `subject` is granted.
    fn granted(
        &self,
        subject: &Subject,
        requested: Rights,
        read_only: bool,
    ) -> Result<Rights, AccessError> {
        if !self.kind.rights().contains(requested) {
            return Err(AccessError::Denied);
        }
        if read_only && !OBSERVE.contains(requested) {
            return Err(AccessError::ReadOnly);
        }
        let mut granted =
            self.class_grant(subject) | self.privileged(subject.privileges, requested);
        if granted.contains(Rights::WRITE_ATTRIBUTES) {
            granted |= Rights::TOUCH;
        }
        Ok(granted & requested)
    }

    /// The rights the subject's mode class grants: the owner's if it holds the owner, else the
    /// group's if it holds the group, else everyone else's.
    fn class_grant(&self, subject: &Subject) -> Rights {
        let bits = self.mode().bits();
        if holds(subject, self.owner) {
            self.class_rights((bits >> 6) & 0o7, true)
                | Rights::WRITE_SECURITY
                | Rights::WRITE_ATTRIBUTES
        } else if holds(subject, self.group) {
            self.class_rights((bits >> 3) & 0o7, false)
        } else {
            self.class_rights(bits & 0o7, false)
        }
    }

    /// The rights a mode class with permission bits `rwx` grants.
    fn class_rights(&self, rwx: u16, owner_class: bool) -> Rights {
        let (read, execute) = match self.kind {
            FileKind::File => (Rights::READ, Rights::EXECUTE),
            FileKind::Directory => (Rights::LIST, Rights::TRAVERSE),
        };
        let mut rights = Rights::empty();
        rights.set(read, rwx & 0o4 != 0);
        rights.set(self.write_rights(owner_class), rwx & 0o2 != 0);
        rights.set(execute, rwx & 0o1 != 0);
        rights
    }

    /// The rights a w bit grants, which [`Privileges::WRITE_ANY`] grants as a non-owner class.
    fn write_rights(&self, owner_class: bool) -> Rights {
        match self.kind {
            FileKind::File => Rights::WRITE | Rights::TOUCH,
            FileKind::Directory if owner_class || !self.restricted_deletion() => {
                ENTRY_CHANGES | Rights::TOUCH
            }
            FileKind::Directory => Rights::ADD_ENTRY | Rights::REPARENT | Rights::TOUCH,
        }
    }

    /// The rights `privileges` add to the class grant.
    fn privileged(&self, privileges: Privileges, requested: Rights) -> Rights {
        let executable = self
            .mode()
            .intersects(FileMode::XUSR | FileMode::XGRP | FileMode::XOTH);
        let modifying_search = requested.intersects(ENTRY_CHANGES);
        [
            (Privileges::READ_ANY, Rights::READ | Rights::LIST, true),
            (Privileges::LOOKUP_ANY, Rights::TRAVERSE, !modifying_search),
            (Privileges::TRAVERSE_ANY, Rights::TRAVERSE, true),
            (Privileges::WRITE_ANY, self.write_rights(false), true),
            (Privileges::EXECUTE_ANY, Rights::EXECUTE, executable),
            (
                Privileges::ACT_AS_OWNER,
                Rights::WRITE_SECURITY | Rights::WRITE_ATTRIBUTES,
                true,
            ),
        ]
        .into_iter()
        .filter(|&(privilege, _, applies)| applies && privileges.contains(privilege))
        .fold(Rights::empty(), |all, (_, rights, _)| all | rights)
    }
}

/// Whether `subject` holds `principal`: as its owner, its group or an identity.
fn holds(subject: &Subject, principal: Principal) -> bool {
    principal.domain != DomainId::UNMAPPED
        && (subject.owner == principal
            || subject.group == principal
            || subject.identities.binary_search(&principal).is_ok())
}
