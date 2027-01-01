// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! File-system descriptor semantics and the one access check.
//!
//! A [`SecurityDescriptor`] here is a POSIX mode descriptor: an owner, a group and mode bits,
//! which evaluate through a fixed array of at most six entries without allocating. [`decide`] and
//! [`check`] are the one access check over descriptors: the node's read-only state first, then
//! the subject's privileges, then the first matching entry. [`removal`] is the deletion rule built
//! on it.

use core::ops::Deref;

use litebox_broker_protocol::fs::{FileMode, FileType};
use litebox_broker_protocol::security::{
    FileRights, ModeDescriptor, Principal, Privileges, Subject, SubjectSet, Term,
};

/// The owner's standing rights, which a mode grants the owner unless a host macOS or NFSv4 ACL
/// governs the object.
pub const OWNER_STANDING_RIGHTS: FileRights = FileRights::WRITE_SECURITY
    .union(FileRights::WRITE_ATTRIBUTES)
    .union(FileRights::WRITE_OWNER)
    .union(FileRights::TOUCH)
    .union(FileRights::LINK);

/// The rights whose use changes stored state, which a read-only node refuses, except as
/// [`read_only_refused`] allows.
pub const READ_ONLY_REFUSED_RIGHTS: FileRights = FileRights::WRITE
    .union(FileRights::APPEND)
    .union(FileRights::DELETE)
    .union(FileRights::DELETE_CHILD)
    .union(FileRights::REMOVE)
    .union(FileRights::REPARENT)
    .union(FileRights::TOUCH)
    .union(FileRights::LINK)
    .union(FileRights::WRITE_ATTRIBUTES)
    .union(FileRights::WRITE_XATTR)
    .union(FileRights::WRITE_SECURITY)
    .union(FileRights::WRITE_OWNER);

/// Kinds of file-system node; rights and read-only state depend on the kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NodeKind {
    /// Regular file.
    RegularFile,
    /// Directory.
    Directory,
    /// Symbolic link.
    SymbolicLink,
    /// Device.
    Device,
    /// FIFO.
    Fifo,
    /// Socket.
    Socket,
    /// Anonymous object with no name (eventfd, timerfd and the like).
    AnonymousInode,
}

impl NodeKind {
    /// The kind of a node with `file_type`, or `None` for a type this model does not know.
    pub fn from_file_type(file_type: FileType) -> Option<Self> {
        match file_type {
            FileType::RegularFile => Some(Self::RegularFile),
            FileType::Directory => Some(Self::Directory),
            FileType::SymbolicLink => Some(Self::SymbolicLink),
            FileType::CharacterDevice => Some(Self::Device),
            FileType::Fifo => Some(Self::Fifo),
            FileType::Socket => Some(Self::Socket),
            FileType::AnonymousInode => Some(Self::AnonymousInode),
            _ => None,
        }
    }

    /// The rights that apply to a node of this kind: only directories have `DELETE_CHILD`,
    /// `REMOVE` and `REPARENT`, and directories cannot be linked.
    pub fn rights(self) -> FileRights {
        const DIRECTORY_ONLY: FileRights = FileRights::DELETE_CHILD
            .union(FileRights::REMOVE)
            .union(FileRights::REPARENT);
        if self == Self::Directory {
            FileRights::all() - FileRights::LINK
        } else {
            FileRights::all() - DIRECTORY_ONLY
        }
    }

    fn has_xattrs(self) -> bool {
        matches!(self, Self::RegularFile | Self::Directory | Self::Socket)
    }

    fn moves_data_not_storage(self) -> bool {
        matches!(
            self,
            Self::Device | Self::Fifo | Self::Socket | Self::AnonymousInode
        )
    }
}

/// How a node is read-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReadOnly {
    /// The node is writable.
    No,
    /// The node is read-only only through its mount.
    Mount,
    /// The node is read-only through its object (an access-restricting flag its storage does not
    /// encode in the mode), whatever its mount.
    Object,
}

impl ReadOnly {
    /// The state of a node read-only through its mount, its object, both or neither; the object
    /// dominates.
    pub fn new(mount: bool, object: bool) -> Self {
        if object {
            Self::Object
        } else if mount {
            Self::Mount
        } else {
            Self::No
        }
    }

    /// Whether the node is read-only at all.
    pub fn is_read_only(self) -> bool {
        self != Self::No
    }
}

/// The node a check is made on: its kind and read-only state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Node {
    /// Kind of the node.
    pub kind: NodeKind,
    /// Read-only state of the node.
    pub read_only: ReadOnly,
}

impl Node {
    /// A writable node of `kind`.
    pub fn writable(kind: NodeKind) -> Self {
        Self {
            kind,
            read_only: ReadOnly::No,
        }
    }
}

/// The use a check guards, since read-only state and some privileges depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operation {
    /// Any use the variants below do not name.
    Use,
    /// Stopping access-time updates through a handle (Linux `O_NOATIME`), which needs
    /// `WRITE_ATTRIBUTES` but changes nothing stored, so a read-only node does not refuse that
    /// right for it. Every other right is refused as for [`Self::Use`].
    StopAccessTime,
    /// A check on a directory whose entries the request changes (create, remove, rename, link),
    /// where `LOOKUP_ANY` grants no traverse.
    ChangeEntries,
}

/// An access control list storage reported on an object, which the mode codec cannot yet read
/// and so fails closed on.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum HostAcl {
    /// No ACL: the mode decides.
    #[default]
    None,
    /// A POSIX access ACL: the owner keeps its owner bits and standing rights, everyone keeps
    /// `READ_ATTRIBUTES` and `READ_SECURITY`, and non-owners get nothing else through entries.
    Posix,
    /// A macOS ACL: the owner keeps owner standing and, through an entry, only `WRITE_SECURITY`,
    /// and an `Everyone` entry denies `DELETE`.
    MacOs,
    /// An NFSv4 ACL: the owner keeps only owner standing, and an `Everyone` entry denies `DELETE`
    /// and, on a directory, `DELETE_CHILD`.
    Nfs4 {
        /// The storage's trusted configuration says the server always lets the owner write the
        /// ACL and mode, so the owner also keeps `WRITE_SECURITY`.
        owner_writes_security: bool,
    },
}

/// Whether a new entry of a directory may take the directory's group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChildGroup {
    /// Only the creator's own group choices apply, whatever the directory's group.
    Creator,
    /// The creator may also give a new entry the directory's group.
    Parent,
}

/// A file-system object's security descriptor in its mode form.
///
/// It stores every mode bit, whether or not it has an effect, so the mode round-trips.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SecurityDescriptor {
    /// Owner of the object; `UNMAPPED` if storage cannot map it.
    pub owner: Principal,
    /// Group of the object; `UNMAPPED` if storage cannot map it.
    pub group: Principal,
    /// Permission and special mode bits.
    pub mode: FileMode,
    /// The ACL storage reported on the object, if any.
    pub host_acl: HostAcl,
}

impl From<ModeDescriptor> for SecurityDescriptor {
    fn from(descriptor: ModeDescriptor) -> Self {
        Self {
            owner: descriptor.owner,
            group: descriptor.group,
            mode: descriptor.mode,
            host_acl: HostAcl::None,
        }
    }
}

/// Whom an entry names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Who {
    /// Whoever holds the descriptor's owner (for a deny entry, deny-only memberships too).
    Owner,
    /// Whoever holds the descriptor's group (for a deny entry, deny-only memberships too).
    Group,
    /// Every subject.
    Everyone,
}

/// Whether an entry allows or denies its rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Effect {
    /// The entry allows its rights.
    Allow,
    /// The entry denies its rights.
    Deny,
}

/// One access control entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Entry {
    /// Whom the entry names.
    pub who: Who,
    /// Whether it allows or denies.
    pub effect: Effect,
    /// The rights it names.
    pub rights: FileRights,
}

impl Entry {
    const EMPTY: Self = Self {
        who: Who::Everyone,
        effect: Effect::Allow,
        rights: FileRights::empty(),
    };

    fn matches(self, subject: &Subject, descriptor: &SecurityDescriptor) -> bool {
        let holds = |principal| match self.effect {
            Effect::Allow => subject.holds(principal),
            Effect::Deny => subject.holds_for_deny(principal),
        };
        match self.who {
            Who::Owner => holds(descriptor.owner),
            Who::Group => holds(descriptor.group),
            Who::Everyone => true,
        }
    }
}

/// Most entries a mode descriptor evaluates through.
pub const MAX_MODE_ENTRIES: usize = 6;

/// The effective entries of a mode descriptor, in evaluation order, without allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entries {
    entries: [Entry; MAX_MODE_ENTRIES],
    len: usize,
}

impl Entries {
    fn new() -> Self {
        Self {
            entries: [Entry::EMPTY; MAX_MODE_ENTRIES],
            len: 0,
        }
    }

    // Entries naming no rights never decide anything, so they are left out.
    fn push(&mut self, who: Who, effect: Effect, rights: FileRights) {
        if !rights.is_empty() {
            self.entries[self.len] = Entry {
                who,
                effect,
                rights,
            };
            self.len += 1;
        }
    }
}

impl Deref for Entries {
    type Target = [Entry];

    fn deref(&self) -> &[Entry] {
        &self.entries[..self.len]
    }
}

impl SecurityDescriptor {
    /// Whether removal through `REMOVE` also needs the subject to hold the directory's owner or
    /// have owner standing on the entry (a sticky directory).
    pub fn restricted_deletion(&self, kind: NodeKind) -> bool {
        kind == NodeKind::Directory && self.mode.contains(FileMode::SVTX)
    }

    /// Whether a new entry of the directory may take its group (`Parent` on a set-group-ID
    /// directory).
    pub fn child_group(&self, kind: NodeKind) -> ChildGroup {
        if kind == NodeKind::Directory && self.mode.contains(FileMode::SGID) {
            ChildGroup::Parent
        } else {
            ChildGroup::Creator
        }
    }

    /// The principal-only run-as-owner grant of a set-user-ID non-directory.
    pub fn run_as_owner_grant(&self, kind: NodeKind) -> Option<Term> {
        (kind != NodeKind::Directory && self.mode.contains(FileMode::SUID))
            .then(|| Term::run_as_owner(self.owner))
    }

    /// The principal-only run-as-group grant of a set-group-ID non-directory with group
    /// execute; set-group-ID without group execute grants nothing.
    pub fn run_as_group_grant(&self, kind: NodeKind) -> Option<Term> {
        (kind != NodeKind::Directory
            && self.mode.contains(FileMode::SGID)
            && self.mode.contains(FileMode::XGRP))
        .then(|| Term::run_as_group(self.group))
    }

    /// Whether the object carries an elevation grant.
    pub fn has_elevation_grants(&self, kind: NodeKind) -> bool {
        kind != NodeKind::Directory
            && (self.mode.contains(FileMode::SUID)
                || self.mode.contains(FileMode::SGID | FileMode::XGRP))
    }

    /// The rights one class's `r`, `w` and `x` bits grant on a node of `kind`.
    fn class_rights(
        &self,
        kind: NodeKind,
        read: FileMode,
        write: FileMode,
        execute: FileMode,
    ) -> FileRights {
        let (read, write) = (self.mode.contains(read), self.mode.contains(write));
        let mut rights = FileRights::empty();
        if read {
            rights |= FileRights::READ;
            if kind.has_xattrs() {
                rights |= FileRights::READ_XATTR;
            }
        }
        if write {
            rights |= FileRights::WRITE | FileRights::APPEND | FileRights::TOUCH;
            if kind.has_xattrs() {
                rights |= FileRights::WRITE_XATTR;
            }
            if kind == NodeKind::Directory {
                rights |= FileRights::REMOVE | FileRights::REPARENT;
            }
        }
        if self.mode.contains(execute) {
            rights |= FileRights::EXECUTE;
        }
        if read && write && kind == NodeKind::RegularFile && !self.has_elevation_grants(kind) {
            rights |= FileRights::LINK;
        }
        rights
    }

    /// The effective entries the descriptor evaluates through on a node of `kind`.
    pub fn entries(&self, kind: NodeKind) -> Entries {
        const STAT: FileRights = FileRights::READ_ATTRIBUTES.union(FileRights::READ_SECURITY);
        let mut entries = Entries::new();
        let owner = self.class_rights(kind, FileMode::RUSR, FileMode::WUSR, FileMode::XUSR);
        match self.host_acl {
            HostAcl::None => {
                let group = self.class_rights(kind, FileMode::RGRP, FileMode::WGRP, FileMode::XGRP);
                let other = self.class_rights(kind, FileMode::ROTH, FileMode::WOTH, FileMode::XOTH);
                entries.push(Who::Everyone, Effect::Allow, STAT);
                entries.push(Who::Owner, Effect::Allow, owner | OWNER_STANDING_RIGHTS);
                entries.push(Who::Owner, Effect::Deny, (group | other) - owner);
                entries.push(Who::Group, Effect::Allow, group);
                entries.push(Who::Group, Effect::Deny, other - group);
                entries.push(Who::Everyone, Effect::Allow, other);
            }
            // A POSIX ACL governs only the permission bits, never `stat` or reading the mode and
            // ACL, nor what ownership alone allows, so those stay.
            HostAcl::Posix => {
                entries.push(Who::Everyone, Effect::Allow, STAT);
                entries.push(Who::Owner, Effect::Allow, owner | OWNER_STANDING_RIGHTS);
            }
            // macOS and NFSv4 ACLs can deny reading attributes and security too.
            HostAcl::MacOs => {
                entries.push(Who::Everyone, Effect::Deny, FileRights::DELETE);
                entries.push(Who::Owner, Effect::Allow, FileRights::WRITE_SECURITY);
            }
            // An NFSv4 directory's ACL can also deny `DELETE_CHILD`, which outweighs `REMOVE` in
            // the deletion rule. A macOS `delete_child` is `REMOVE`, which privileges outweigh.
            HostAcl::Nfs4 {
                owner_writes_security,
            } => {
                let mut denied = FileRights::DELETE;
                if kind == NodeKind::Directory {
                    denied |= FileRights::DELETE_CHILD;
                }
                entries.push(Who::Everyone, Effect::Deny, denied);
                if owner_writes_security {
                    entries.push(Who::Owner, Effect::Allow, FileRights::WRITE_SECURITY);
                }
            }
        }
        entries
    }
}

/// The outcome of [`decide`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Decision {
    /// The right is allowed.
    Allow,
    /// The right is denied: it is not a single right of the node's kind, the node's read-only
    /// state refuses it, or an entry denies it.
    Deny,
    /// No privilege or entry decides the right; an ordinary check treats it as denied.
    Undecided,
}

/// The outcome of [`check`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Access {
    /// The requested rights that are allowed.
    pub allowed: FileRights,
    /// The requested rights the node's read-only state refused, so an operation lacking any of
    /// them fails with EROFS rather than its guest's access error.
    pub read_only: FileRights,
}

/// The rights the node's read-only state refuses for `op`, before privileges and entries.
pub fn read_only_refused(node: Node, op: Operation) -> FileRights {
    let mut refused = match node.read_only {
        ReadOnly::No => return FileRights::empty(),
        ReadOnly::Mount | ReadOnly::Object => READ_ONLY_REFUSED_RIGHTS,
    };
    // On devices, FIFOs, sockets and anonymous inodes, writes move data, not storage, so a
    // read-only mount does not refuse them.
    if node.read_only == ReadOnly::Mount && node.kind.moves_data_not_storage() {
        refused -= FileRights::WRITE | FileRights::APPEND;
    }
    if op == Operation::StopAccessTime {
        refused -= FileRights::WRITE_ATTRIBUTES;
    }
    refused
}

/// Whether `subject` has owner standing on the object: it holds the owner, or holds
/// `ACT_AS_OWNER` and the object's owner and group are mapped.
pub fn has_owner_standing(subject: &Subject, descriptor: &SecurityDescriptor) -> bool {
    subject.holds(descriptor.owner)
        || (subject.privileges.contains(Privileges::ACT_AS_OWNER) && is_mapped(descriptor))
}

fn is_mapped(descriptor: &SecurityDescriptor) -> bool {
    !descriptor.owner.is_unmapped() && !descriptor.group.is_unmapped()
}

/// The rights the subject's privileges grant on the object for `op`.
///
/// No file-system override applies to an object whose owner or group is `UNMAPPED`.
/// `SET_ANY_OWNER` and `MANAGE_VIEWS` grant no right; they allow operations.
pub fn privilege_rights(
    subject: &Subject,
    descriptor: &SecurityDescriptor,
    node: Node,
    op: Operation,
) -> FileRights {
    let held = subject.privileges;
    if held.is_empty() || !is_mapped(descriptor) {
        return FileRights::empty();
    }
    let directory = node.kind == NodeKind::Directory;
    let mut rights = FileRights::empty();
    if held.contains(Privileges::READ_ANY) {
        rights |= FileRights::READ
            | FileRights::READ_XATTR
            | FileRights::READ_ATTRIBUTES
            | FileRights::READ_SECURITY;
    }
    if directory
        && (held.contains(Privileges::TRAVERSE_ANY)
            || (held.contains(Privileges::LOOKUP_ANY) && op != Operation::ChangeEntries))
    {
        rights |= FileRights::EXECUTE;
    }
    if held.contains(Privileges::WRITE_ANY) {
        rights |= FileRights::WRITE
            | FileRights::APPEND
            | FileRights::REMOVE
            | FileRights::TOUCH
            | FileRights::REPARENT
            | FileRights::WRITE_XATTR;
        if held.contains(Privileges::READ_ANY)
            && node.kind == NodeKind::RegularFile
            && !descriptor.has_elevation_grants(node.kind)
        {
            rights |= FileRights::LINK;
        }
    }
    if held.contains(Privileges::EXECUTE_ANY)
        && descriptor.entries(node.kind).iter().any(|entry| {
            entry.effect == Effect::Allow && entry.rights.contains(FileRights::EXECUTE)
        })
    {
        rights |= FileRights::EXECUTE;
    }
    if held.contains(Privileges::DELETE_ANY) {
        rights |= FileRights::DELETE;
    }
    if held.contains(Privileges::ACT_AS_OWNER) {
        rights |= OWNER_STANDING_RIGHTS - FileRights::WRITE_OWNER;
    }
    rights & node.kind.rights()
}

/// One check's inputs, shared by every right it decides.
struct Evaluation<'a> {
    subject: &'a Subject,
    descriptor: &'a SecurityDescriptor,
    applicable: FileRights,
    refused: FileRights,
    privileged: FileRights,
    entries: Entries,
}

impl<'a> Evaluation<'a> {
    fn new(
        subject: &'a Subject,
        descriptor: &'a SecurityDescriptor,
        node: Node,
        op: Operation,
    ) -> Self {
        let applicable = node.kind.rights();
        Self {
            subject,
            descriptor,
            applicable,
            refused: read_only_refused(node, op),
            privileged: privilege_rights(subject, descriptor, node, op),
            entries: descriptor.entries(node.kind),
        }
    }

    fn decide(&self, right: FileRights) -> Decision {
        if right.bits().count_ones() != 1
            || self.refused.contains(right)
            || !self.applicable.contains(right)
        {
            return Decision::Deny;
        }
        if self.privileged.contains(right) {
            return Decision::Allow;
        }
        self.entries
            .iter()
            .find(|entry| {
                entry.rights.contains(right) && entry.matches(self.subject, self.descriptor)
            })
            .map_or(Decision::Undecided, |entry| match entry.effect {
                Effect::Allow => Decision::Allow,
                Effect::Deny => Decision::Deny,
            })
    }
}

/// Decides one right for `subject` on an object with `descriptor` at `node`, for `op`.
///
/// The node's read-only state refuses first, then a privilege allows, then the first effective
/// entry naming the right that matches decides it. `right` must be a single right that applies to
/// the node's kind; anything else is denied.
pub fn decide(
    subject: &Subject,
    descriptor: &SecurityDescriptor,
    right: FileRights,
    node: Node,
    op: Operation,
) -> Decision {
    Evaluation::new(subject, descriptor, node, op).decide(right)
}

/// Checks the `requested` rights, reporting those allowed and those the read-only state refused.
pub fn check(
    subject: &Subject,
    descriptor: &SecurityDescriptor,
    requested: FileRights,
    node: Node,
    op: Operation,
) -> Access {
    let evaluation = Evaluation::new(subject, descriptor, node, op);
    let allowed = requested
        .iter()
        .filter(|&right| evaluation.decide(right) == Decision::Allow)
        .fold(FileRights::empty(), |allowed, right| allowed | right);
    Access {
        allowed,
        read_only: requested & evaluation.refused,
    }
}

/// The outcome of [`removal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Removal {
    /// The entry may be removed.
    Allowed,
    /// The directory or the entry is read-only, so the removal fails with EROFS.
    ReadOnly,
    /// The deletion rule refuses the removal, so it fails with its guest's access error.
    Denied,
}

/// The deletion rule: whether `subject` may remove an entry with `entry` as its descriptor at
/// `entry_node` from a directory with `parent` at `parent_node`.
///
/// Unless the directory or the entry is read-only, `DELETE` on the entry or `DELETE_CHILD` on the
/// directory allows it even where the other is denied. When neither is decided, `REMOVE` on the
/// directory decides, and a sticky directory also needs the subject to hold its owner or to have
/// owner standing on the entry.
pub fn removal(
    subject: &Subject,
    parent: &SecurityDescriptor,
    parent_node: Node,
    entry: &SecurityDescriptor,
    entry_node: Node,
) -> Removal {
    if parent_node.read_only.is_read_only() || entry_node.read_only.is_read_only() {
        return Removal::ReadOnly;
    }
    let parent_check = Evaluation::new(subject, parent, parent_node, Operation::ChangeEntries);
    let delete = decide(
        subject,
        entry,
        FileRights::DELETE,
        entry_node,
        Operation::Use,
    );
    let delete_child = parent_check.decide(FileRights::DELETE_CHILD);
    let allowed = delete == Decision::Allow
        || delete_child == Decision::Allow
        || (delete == Decision::Undecided
            && delete_child == Decision::Undecided
            && parent_check.decide(FileRights::REMOVE) == Decision::Allow
            && (!parent.restricted_deletion(parent_node.kind)
                || subject.holds(parent.owner)
                || has_owner_standing(subject, entry)));
    if allowed {
        Removal::Allowed
    } else {
        Removal::Denied
    }
}

/// The subjects of `named` that pass `passes`, or `None` if none does.
///
/// An operation naming several subjects evaluates each check for the subjects that still pass and
/// keeps only those, so it succeeds iff one subject alone passes every check. An index past the
/// end of `subjects` fails.
pub fn retain_passing_subjects(
    named: SubjectSet,
    subjects: &[Subject],
    mut passes: impl FnMut(&Subject) -> bool,
) -> Option<SubjectSet> {
    let kept = named
        .iter()
        .filter(|&index| subjects.get(index).is_some_and(&mut passes))
        .fold(0, |bits, index| bits | (1 << index));
    SubjectSet::from_bits(kept)
}

#[cfg(test)]
mod tests;
