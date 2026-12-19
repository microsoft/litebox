// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_protocol::security::{DomainId, PrincipalList};

use super::*;

const USERS: DomainId = DomainId(0);
const GROUPS: DomainId = DomainId(1);

const STAT: FileRights = FileRights::READ_ATTRIBUTES.union(FileRights::READ_SECURITY);
/// The owner's standing rights, spelled out apart from the evaluator's constant.
const STANDING: FileRights = FileRights::WRITE_SECURITY
    .union(FileRights::WRITE_ATTRIBUTES)
    .union(FileRights::WRITE_OWNER)
    .union(FileRights::TOUCH)
    .union(FileRights::LINK);
/// The rights a read-only node refuses, spelled out apart from the evaluator's constant.
const REFUSED: FileRights = FileRights::WRITE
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
const KINDS: [NodeKind; 7] = [
    NodeKind::RegularFile,
    NodeKind::Directory,
    NodeKind::SymbolicLink,
    NodeKind::Device,
    NodeKind::Fifo,
    NodeKind::Socket,
    NodeKind::AnonymousInode,
];

/// The rights `kind` has: directories have every right but `LINK`, other kinds every right but
/// the directory-only ones.
fn kind_rights(kind: NodeKind) -> FileRights {
    let directory_only = FileRights::DELETE_CHILD | FileRights::REMOVE | FileRights::REPARENT;
    if kind == NodeKind::Directory {
        FileRights::all() - FileRights::LINK
    } else {
        FileRights::all() - directory_only
    }
}

fn user(id: u32) -> Principal {
    Principal::new(USERS, id)
}

fn group(id: u32) -> Principal {
    Principal::new(GROUPS, id)
}

fn principals(principals: impl IntoIterator<Item = Principal>) -> PrincipalList {
    principals.into_iter().collect()
}

fn subject(owner: Principal, group: Principal) -> Subject {
    Subject::new(owner, group)
}

fn privileged(privileges: Privileges) -> Subject {
    Subject {
        privileges,
        ..subject(user(2), group(2))
    }
}

/// A descriptor owned by user 1 and group 1.
fn descriptor(mode: u16) -> SecurityDescriptor {
    owned(user(1), group(1), mode)
}

fn owned(owner: Principal, group: Principal, mode: u16) -> SecurityDescriptor {
    SecurityDescriptor::from(ModeDescriptor {
        owner,
        group,
        mode: FileMode::from_bits(mode).unwrap(),
    })
}

fn with_acl(mode: u16, host_acl: HostAcl) -> SecurityDescriptor {
    SecurityDescriptor {
        host_acl,
        ..descriptor(mode)
    }
}

fn allowed(subject: &Subject, descriptor: &SecurityDescriptor, kind: NodeKind) -> FileRights {
    check(
        subject,
        descriptor,
        FileRights::all(),
        Node::writable(kind),
        Operation::Use,
    )
    .allowed
}

/// The rights POSIX gives one class with permission bits `bits` (`rwx` as 4, 2, 1) on an object
/// without elevation grants, apart from the owner's standing rights and those everyone has.
fn class_rights(bits: u16, kind: NodeKind) -> FileRights {
    let (read, write, execute) = (bits & 4 != 0, bits & 2 != 0, bits & 1 != 0);
    let xattrs = matches!(
        kind,
        NodeKind::RegularFile | NodeKind::Directory | NodeKind::Socket
    );
    let mut rights = FileRights::empty();
    rights.set(FileRights::READ, read);
    rights.set(FileRights::READ_XATTR, read && xattrs);
    rights.set(
        FileRights::WRITE | FileRights::APPEND | FileRights::TOUCH,
        write,
    );
    rights.set(FileRights::WRITE_XATTR, write && xattrs);
    rights.set(
        FileRights::REMOVE | FileRights::REPARENT,
        write && kind == NodeKind::Directory,
    );
    rights.set(FileRights::EXECUTE, execute);
    rights.set(
        FileRights::LINK,
        read && write && kind == NodeKind::RegularFile,
    );
    rights
}

#[derive(Clone, Copy, Debug)]
enum Class {
    Owner,
    Group,
    Other,
    /// Holds the group as a deny-only membership only.
    DenyOnlyGroup,
    /// Holds the owner as a deny-only membership only.
    DenyOnlyOwner,
}

#[test]
fn mode_encoding_is_posix_class_selection() {
    let subjects = [
        (Class::Owner, subject(user(1), group(9))),
        (Class::Owner, subject(user(1), group(1))),
        (
            Class::Owner,
            Subject {
                identities: principals([group(1)]),
                ..subject(user(1), group(9))
            },
        ),
        (Class::Group, subject(user(2), group(1))),
        (
            Class::Group,
            Subject {
                identities: principals([group(1), group(5)]),
                ..subject(user(2), group(9))
            },
        ),
        (Class::Other, subject(user(2), group(9))),
        (
            Class::Other,
            Subject {
                identities: principals([group(5), Principal::new(DomainId(7), 1)]),
                deny_only: principals([group(6)]),
                ..subject(user(2), group(9))
            },
        ),
        (
            Class::DenyOnlyGroup,
            Subject {
                deny_only: principals([group(1)]),
                ..subject(user(2), group(9))
            },
        ),
        (
            Class::DenyOnlyOwner,
            Subject {
                deny_only: principals([user(1)]),
                ..subject(user(2), group(9))
            },
        ),
    ];
    for mode in 0..0o1000_u16 {
        let sd = descriptor(mode);
        let (owner, group, other) = (mode >> 6, (mode >> 3) & 7, mode & 7);
        for kind in KINDS {
            for (class, subject) in &subjects {
                let expected = (STAT
                    | match class {
                        Class::Owner => class_rights(owner, kind) | STANDING,
                        Class::Group => class_rights(group, kind),
                        Class::Other => class_rights(other, kind),
                        // Group deny entries match, group allow entries do not.
                        Class::DenyOnlyGroup => class_rights(other & group, kind),
                        // Likewise for owner entries.
                        Class::DenyOnlyOwner => class_rights(other & owner, kind),
                    })
                    & kind_rights(kind);
                assert_eq!(
                    allowed(subject, &sd, kind),
                    expected,
                    "mode {mode:o} {kind:?} {class:?}"
                );
                for right in [FileRights::DELETE, FileRights::DELETE_CHILD] {
                    let node = Node::writable(kind);
                    let expected = if kind_rights(kind).contains(right) {
                        Decision::Undecided
                    } else {
                        Decision::Deny
                    };
                    assert_eq!(decide(subject, &sd, right, node, Operation::Use), expected);
                }
            }
        }
    }
}

#[test]
fn special_bits_are_flags_and_grants() {
    use NodeKind::{Directory, RegularFile};
    assert!(descriptor(0o1777).restricted_deletion(Directory));
    assert!(!descriptor(0o1777).restricted_deletion(RegularFile));
    assert!(!descriptor(0o0777).restricted_deletion(Directory));
    assert_eq!(
        descriptor(0o2775).child_group(Directory),
        ChildGroup::Parent
    );
    assert_eq!(
        descriptor(0o2775).child_group(RegularFile),
        ChildGroup::Creator
    );
    assert_eq!(
        descriptor(0o0775).child_group(Directory),
        ChildGroup::Creator
    );

    let setuid = descriptor(0o4755);
    assert_eq!(
        setuid.run_as_owner_grant(RegularFile),
        Some(Term::run_as_owner(user(1)))
    );
    assert_eq!(setuid.run_as_owner_grant(Directory), None);
    assert_eq!(setuid.run_as_group_grant(RegularFile), None);
    assert_eq!(
        descriptor(0o2715).run_as_group_grant(RegularFile),
        Some(Term::run_as_group(group(1)))
    );
    assert_eq!(descriptor(0o2715).run_as_owner_grant(RegularFile), None);
    assert_eq!(descriptor(0o2775).run_as_group_grant(Directory), None);
    // Set-group-ID without group execute grants nothing, but is still stored.
    let locking = descriptor(0o2745);
    assert_eq!(locking.run_as_group_grant(RegularFile), None);
    assert!(!locking.has_elevation_grants(RegularFile));
    assert!(locking.mode.contains(FileMode::SGID));
    assert!(!descriptor(0o6777).has_elevation_grants(Directory));

    // Elevation grants withhold LINK from rw classes, but not from the owner's standing.
    let member = subject(user(2), group(1));
    let other = subject(user(2), group(2));
    for mode in [0o4666, 0o2676] {
        let sd = descriptor(mode);
        assert!(!allowed(&member, &sd, RegularFile).contains(FileRights::LINK));
        assert!(!allowed(&other, &sd, RegularFile).contains(FileRights::LINK));
        assert!(allowed(&subject(user(1), group(1)), &sd, RegularFile).contains(FileRights::LINK));
    }
    assert!(allowed(&other, &descriptor(0o2666), RegularFile).contains(FileRights::LINK));
}

#[test]
fn fail_closed_forms_grant_non_owners_nothing() {
    let owner = subject(user(1), group(1));
    let member = subject(user(2), group(1));
    let other = subject(user(2), group(2));
    for kind in [NodeKind::RegularFile, NodeKind::Directory] {
        let posix = with_acl(0o457, HostAcl::Posix);
        assert_eq!(
            allowed(&owner, &posix, kind),
            (STAT | class_rights(0o4, kind) | STANDING) & kind_rights(kind)
        );
        assert_eq!(allowed(&member, &posix, kind), STAT);
        assert_eq!(allowed(&other, &posix, kind), STAT);

        for (acl, owner_rights) in [
            (HostAcl::MacOs, FileRights::WRITE_SECURITY),
            (
                HostAcl::Nfs4 {
                    owner_writes_security: true,
                },
                FileRights::WRITE_SECURITY,
            ),
            (
                HostAcl::Nfs4 {
                    owner_writes_security: false,
                },
                FileRights::empty(),
            ),
        ] {
            let sd = with_acl(0o777, acl);
            assert_eq!(allowed(&owner, &sd, kind), owner_rights, "{acl:?}");
            assert_eq!(allowed(&member, &sd, kind), FileRights::empty());
            for subject in [&owner, &other] {
                let node = Node::writable(kind);
                let delete = decide(subject, &sd, FileRights::DELETE, node, Operation::Use);
                assert_eq!(delete, Decision::Deny);
            }
            let delete_any = privileged(Privileges::DELETE_ANY | Privileges::EXECUTE_ANY);
            assert_eq!(allowed(&delete_any, &sd, kind), FileRights::DELETE);
        }
    }
    // Owner standing does not depend on the entries.
    assert!(has_owner_standing(&owner, &with_acl(0o777, HostAcl::MacOs)));
}

#[test]
fn read_only_nodes_refuse_storage_changes_before_privileges() {
    assert_eq!(ReadOnly::new(true, true), ReadOnly::Object);
    assert_eq!(ReadOnly::new(false, true), ReadOnly::Object);
    assert_eq!(ReadOnly::new(true, false), ReadOnly::Mount);
    assert_eq!(ReadOnly::new(false, false), ReadOnly::No);

    let owner = subject(user(1), group(1));
    let root = Subject {
        privileges: Privileges::all(),
        ..owner.clone()
    };
    let sd = descriptor(0o777);
    let data = FileRights::WRITE | FileRights::APPEND;
    for kind in KINDS {
        for read_only in [ReadOnly::Mount, ReadOnly::Object] {
            let node = Node { kind, read_only };
            let exempt = if read_only == ReadOnly::Mount
                && matches!(
                    kind,
                    NodeKind::Device | NodeKind::Fifo | NodeKind::Socket | NodeKind::AnonymousInode
                ) {
                data
            } else {
                FileRights::empty()
            };
            let refused = REFUSED - exempt;
            for subject in [&owner, &root] {
                let access = check(subject, &sd, FileRights::all(), node, Operation::Use);
                assert_eq!(access.read_only, refused, "{kind:?} {read_only:?}");
                assert!(access.allowed.contains(FileRights::READ));
                assert!(access.allowed.contains(exempt));
                assert!(!access.allowed.intersects(refused));
            }
            let write = decide(&root, &sd, FileRights::WRITE, node, Operation::Use);
            assert_eq!(write == Decision::Deny, !exempt.contains(FileRights::WRITE));

            // Stopping access-time updates changes nothing stored.
            let access = check(
                &owner,
                &sd,
                FileRights::all(),
                node,
                Operation::StopAccessTime,
            );
            assert_eq!(access.read_only, refused - FileRights::WRITE_ATTRIBUTES);
            assert!(access.allowed.contains(FileRights::WRITE_ATTRIBUTES));
            assert!(!access.allowed.contains(FileRights::TOUCH));
        }
    }
    let access = check(
        &owner,
        &sd,
        FileRights::READ | FileRights::WRITE,
        Node {
            kind: NodeKind::RegularFile,
            read_only: ReadOnly::Object,
        },
        Operation::Use,
    );
    assert_eq!(access.read_only, FileRights::WRITE);
    assert_eq!(access.allowed, FileRights::READ);
}

#[test]
fn decide_takes_a_single_right() {
    let owner = subject(user(1), group(1));
    let sd = descriptor(0o777);
    let node = Node::writable(NodeKind::RegularFile);
    assert_eq!(
        decide(&owner, &sd, FileRights::READ, node, Operation::Use),
        Decision::Allow
    );
    for rights in [FileRights::empty(), FileRights::READ | FileRights::WRITE] {
        assert_eq!(
            decide(&owner, &sd, rights, node, Operation::Use),
            Decision::Deny
        );
    }
}

#[test]
fn privileges_grant_their_rights_under_their_conditions() {
    use NodeKind::{Directory, RegularFile};
    let empty = descriptor(0o000);
    let read = FileRights::READ | FileRights::READ_XATTR | STAT;
    // A mode grants everyone `STAT`, so check what the privileges alone grant.
    let granted = |privileges| {
        let node = Node::writable(RegularFile);
        privilege_rights(&privileged(privileges), &empty, node, Operation::Use)
    };
    assert_eq!(granted(Privileges::READ_ANY), read);

    // `decide` passes its operation on to the privileges.
    let lookup_any = privileged(Privileges::LOOKUP_ANY);
    let search = |op| {
        decide(
            &lookup_any,
            &empty,
            FileRights::EXECUTE,
            Node::writable(Directory),
            op,
        )
    };
    assert_eq!(search(Operation::Use), Decision::Allow);
    assert_eq!(search(Operation::ChangeEntries), Decision::Undecided);
    let traverse = |privileges, kind, op| {
        privilege_rights(&privileged(privileges), &empty, Node::writable(kind), op)
    };
    // Holding `LOOKUP_ANY` too, as POSIX root does, withdraws nothing `TRAVERSE_ANY` grants.
    for privileges in [
        Privileges::TRAVERSE_ANY,
        Privileges::TRAVERSE_ANY | Privileges::LOOKUP_ANY,
    ] {
        assert_eq!(
            traverse(privileges, Directory, Operation::ChangeEntries),
            FileRights::EXECUTE
        );
    }
    for privilege in [Privileges::LOOKUP_ANY, Privileges::TRAVERSE_ANY] {
        assert_eq!(
            traverse(privilege, Directory, Operation::Use),
            FileRights::EXECUTE
        );
        assert_eq!(
            traverse(privilege, RegularFile, Operation::Use),
            FileRights::empty()
        );
    }

    let file_write =
        FileRights::WRITE | FileRights::APPEND | FileRights::TOUCH | FileRights::WRITE_XATTR;
    let write = file_write | FileRights::REMOVE | FileRights::REPARENT;
    let write_any = privileged(Privileges::WRITE_ANY);
    assert_eq!(granted(Privileges::WRITE_ANY), file_write);
    assert_eq!(allowed(&write_any, &empty, Directory), STAT | write);
    let read_write = privileged(Privileges::WRITE_ANY | Privileges::READ_ANY);
    assert_eq!(
        allowed(&read_write, &empty, RegularFile),
        read | file_write | FileRights::LINK
    );
    assert_eq!(
        allowed(&read_write, &descriptor(0o4000), RegularFile),
        read | file_write
    );
    assert_eq!(allowed(&read_write, &empty, Directory), read | write);
    // Like a class's `r` and `w` bits, the privileges link only regular files.
    assert!(!allowed(&read_write, &empty, NodeKind::Fifo).contains(FileRights::LINK));

    let execute_any = privileged(Privileges::EXECUTE_ANY);
    let rights = |mode, kind| {
        let node = Node::writable(kind);
        privilege_rights(&execute_any, &descriptor(mode), node, Operation::Use)
    };
    assert_eq!(rights(0o666, RegularFile), FileRights::empty());
    for mode in [0o100, 0o010, 0o001] {
        assert_eq!(rights(mode, RegularFile), FileRights::EXECUTE);
    }
    assert_eq!(rights(0o100, Directory), FileRights::EXECUTE);

    assert_eq!(
        allowed(&privileged(Privileges::DELETE_ANY), &empty, Directory),
        STAT | FileRights::DELETE
    );
    let act_as_owner = privileged(Privileges::ACT_AS_OWNER);
    assert_eq!(
        granted(Privileges::ACT_AS_OWNER),
        STANDING - FileRights::WRITE_OWNER
    );
    assert!(has_owner_standing(&act_as_owner, &empty));
    assert!(granted(Privileges::SET_ANY_OWNER | Privileges::MANAGE_VIEWS).is_empty());
}

#[test]
fn privileges_never_apply_to_unmapped_objects() {
    let root = privileged(Privileges::all());
    for sd in [
        owned(Principal::UNMAPPED, group(1), 0o000),
        owned(user(1), Principal::new(DomainId::UNMAPPED, 7), 0o000),
    ] {
        for kind in KINDS {
            assert_eq!(allowed(&root, &sd, kind), STAT);
        }
        assert!(!has_owner_standing(&root, &sd));
    }
    // Holding the owner is owner standing even with an unmapped group.
    let owner = subject(user(1), group(1));
    assert!(has_owner_standing(
        &owner,
        &owned(user(1), Principal::UNMAPPED, 0)
    ));

    // An unmapped owner is held by no one, not even a subject that names it.
    let unmapped = subject(Principal::UNMAPPED, Principal::UNMAPPED);
    let sd = owned(Principal::UNMAPPED, Principal::UNMAPPED, 0o705);
    assert!(!has_owner_standing(&unmapped, &sd));
    assert_eq!(
        allowed(&unmapped, &sd, NodeKind::RegularFile),
        STAT | class_rights(0o5, NodeKind::RegularFile)
    );
}

#[test]
fn no_entry_denies_a_privilege() {
    let deny_only_member = |privileges| Subject {
        deny_only: principals([group(1)]),
        privileges,
        ..subject(user(2), group(2))
    };
    let sd = descriptor(0o004);
    let node = Node::writable(NodeKind::RegularFile);
    let read = |privileges| {
        decide(
            &deny_only_member(privileges),
            &sd,
            FileRights::READ,
            node,
            Operation::Use,
        )
    };
    assert_eq!(read(Privileges::empty()), Decision::Deny);
    assert_eq!(read(Privileges::READ_ANY), Decision::Allow);
}

struct Removing {
    subject: Subject,
    parent: SecurityDescriptor,
    parent_node: Node,
    entry: SecurityDescriptor,
    entry_node: Node,
}

impl Removing {
    fn new(subject: Subject, parent_mode: u16) -> Self {
        Self {
            subject,
            parent: descriptor(parent_mode),
            parent_node: Node::writable(NodeKind::Directory),
            entry: owned(user(3), group(3), 0o644),
            entry_node: Node::writable(NodeKind::RegularFile),
        }
    }

    fn removal(&self) -> Removal {
        removal(
            &self.subject,
            &self.parent,
            self.parent_node,
            &self.entry,
            self.entry_node,
        )
    }
}

#[test]
fn deletion_rule_follows_parent_write_and_sticky_ownership() {
    let other = || subject(user(2), group(2));
    assert_eq!(Removing::new(other(), 0o777).removal(), Removal::Allowed);
    assert_eq!(Removing::new(other(), 0o755).removal(), Removal::Denied);
    assert_eq!(
        Removing::new(subject(user(1), group(9)), 0o755).removal(),
        Removal::Allowed
    );

    // A sticky directory also needs its owner, or owner standing on the entry.
    assert_eq!(Removing::new(other(), 0o1777).removal(), Removal::Denied);
    assert_eq!(
        Removing::new(subject(user(1), group(9)), 0o1777).removal(),
        Removal::Allowed
    );
    let mut own_entry = Removing::new(other(), 0o1777);
    own_entry.entry = owned(user(2), group(3), 0o000);
    assert_eq!(own_entry.removal(), Removal::Allowed);
    // Ownership adds to the directory's write permission; it never replaces it.
    own_entry.parent = descriptor(0o1555);
    assert_eq!(own_entry.removal(), Removal::Denied);
    assert_eq!(
        Removing::new(subject(user(1), group(9)), 0o1555).removal(),
        Removal::Denied
    );
    // Holding the directory's owner (user 1) or the entry's (user 3) as an identity suffices; as
    // a deny-only membership it does not.
    let holding = |identities, deny_only| {
        let subject = Subject {
            identities,
            deny_only,
            ..other()
        };
        Removing::new(subject, 0o1777).removal()
    };
    for owner in [user(1), user(3)] {
        let (named, none) = (principals([owner]), PrincipalList::new());
        assert_eq!(holding(named.clone(), none.clone()), Removal::Allowed);
        assert_eq!(holding(none, named), Removal::Denied);
    }
    let act_as_owner = privileged(Privileges::ACT_AS_OWNER);
    assert_eq!(
        Removing::new(act_as_owner.clone(), 0o1777).removal(),
        Removal::Allowed
    );
    for entry in [
        owned(Principal::UNMAPPED, group(3), 0o644),
        owned(user(3), Principal::UNMAPPED, 0o644),
    ] {
        let mut unmapped = Removing::new(act_as_owner.clone(), 0o1777);
        unmapped.entry = entry;
        assert_eq!(unmapped.removal(), Removal::Denied);
    }
    // Holding the directory's owner suffices even when the entry is unmapped.
    let mut unmapped_entry = Removing::new(act_as_owner, 0o1777);
    unmapped_entry.entry = owned(Principal::UNMAPPED, group(3), 0o644);
    unmapped_entry.parent = owned(user(2), group(1), 0o1777);
    assert_eq!(unmapped_entry.removal(), Removal::Allowed);

    // WRITE_ANY grants REMOVE, which a sticky directory still restricts.
    let write_any = privileged(Privileges::WRITE_ANY);
    assert_eq!(
        Removing::new(write_any.clone(), 0o755).removal(),
        Removal::Allowed
    );
    assert_eq!(
        Removing::new(write_any.clone(), 0o1755).removal(),
        Removal::Denied
    );
    let mut unmapped_parent = Removing::new(write_any, 0o755);
    unmapped_parent.parent = owned(Principal::UNMAPPED, group(1), 0o755);
    assert_eq!(unmapped_parent.removal(), Removal::Denied);
    let fowner = privileged(Privileges::WRITE_ANY | Privileges::ACT_AS_OWNER);
    assert_eq!(Removing::new(fowner, 0o1755).removal(), Removal::Allowed);

    // DELETE on the entry allows the removal whatever the parent's entries say.
    let delete_any = privileged(Privileges::DELETE_ANY);
    assert_eq!(
        Removing::new(delete_any, 0o1555).removal(),
        Removal::Allowed
    );
}

#[test]
fn deletion_rule_honours_fail_closed_delete_denials() {
    for acl in [
        HostAcl::MacOs,
        HostAcl::Nfs4 {
            owner_writes_security: true,
        },
    ] {
        for remover in [subject(user(2), group(2)), subject(user(3), group(3))] {
            let mut removing = Removing::new(remover, 0o777);
            removing.entry.host_acl = acl;
            assert_eq!(removing.removal(), Removal::Denied, "{acl:?}");
        }
        let mut removing = Removing::new(privileged(Privileges::DELETE_ANY), 0o555);
        removing.entry.host_acl = acl;
        assert_eq!(removing.removal(), Removal::Allowed);
    }
    let mut posix = Removing::new(subject(user(2), group(2)), 0o777);
    posix.entry.host_acl = HostAcl::Posix;
    assert_eq!(posix.removal(), Removal::Allowed);

    // An NFSv4 directory denies `DELETE_CHILD`, which outweighs `REMOVE` even from a privilege; a
    // macOS directory's `delete_child` is `REMOVE`, which `WRITE_ANY` grants.
    let write_any = privileged(Privileges::WRITE_ANY);
    let mut nfs4 = Removing::new(write_any.clone(), 0o777);
    nfs4.parent.host_acl = HostAcl::Nfs4 {
        owner_writes_security: true,
    };
    assert_eq!(nfs4.removal(), Removal::Denied);
    nfs4.subject = privileged(Privileges::DELETE_ANY);
    assert_eq!(nfs4.removal(), Removal::Allowed);
    let mut macos = Removing::new(write_any, 0o777);
    macos.parent.host_acl = HostAcl::MacOs;
    assert_eq!(macos.removal(), Removal::Allowed);
}

#[test]
fn rights_apply_only_to_their_kinds() {
    use NodeKind::{Directory, RegularFile};
    let node = Node::writable(RegularFile);
    let write_any = privileged(Privileges::WRITE_ANY);
    for right in [
        FileRights::REMOVE,
        FileRights::REPARENT,
        FileRights::DELETE_CHILD,
    ] {
        let decision = decide(&write_any, &descriptor(0o777), right, node, Operation::Use);
        assert_eq!(decision, Decision::Deny, "{right:?}");
    }
    let owner = subject(user(1), group(1));
    for subject in [&owner, &privileged(Privileges::ACT_AS_OWNER)] {
        let directory = Node::writable(Directory);
        let link = decide(
            subject,
            &descriptor(0o777),
            FileRights::LINK,
            directory,
            Operation::Use,
        );
        assert_eq!(link, Decision::Deny);
    }
}

#[test]
fn deletion_fails_with_erofs_on_read_only_nodes() {
    let delete_any = privileged(Privileges::all());
    for (parent, entry) in [
        (ReadOnly::Mount, ReadOnly::Mount),
        (ReadOnly::No, ReadOnly::Object),
        (ReadOnly::Object, ReadOnly::No),
    ] {
        let mut removing = Removing::new(delete_any.clone(), 0o777);
        removing.parent_node.read_only = parent;
        removing.entry_node = Node {
            kind: NodeKind::Fifo,
            read_only: entry,
        };
        assert_eq!(removing.removal(), Removal::ReadOnly);
        removing.subject = subject(user(2), group(2));
        removing.parent = descriptor(0o000);
        assert_eq!(removing.removal(), Removal::ReadOnly);
    }
}

#[test]
fn subjects_are_kept_while_their_checks_pass() {
    let subjects = [
        subject(user(2), group(2)),
        subject(user(1), group(2)),
        subject(user(2), group(1)),
    ];
    let sd = descriptor(0o640);
    let node = Node::writable(NodeKind::RegularFile);
    let can = |right| {
        move |subject: &Subject| check(subject, &sd, right, node, Operation::Use).allowed == right
    };
    let all = SubjectSet::from_bits(0b111).unwrap();
    let readers = retain_passing_subjects(all, &subjects, can(FileRights::READ)).unwrap();
    assert_eq!(readers.bits(), 0b110);
    let writers = retain_passing_subjects(readers, &subjects, can(FileRights::WRITE)).unwrap();
    assert_eq!(writers.bits(), 0b010);
    // Only the named subjects count, not those between them.
    assert_eq!(
        retain_passing_subjects(
            SubjectSet::from_bits(0b101).unwrap(),
            &subjects,
            can(FileRights::WRITE)
        ),
        None
    );
    assert_eq!(
        retain_passing_subjects(
            SubjectSet::single(0).unwrap(),
            &subjects,
            can(FileRights::READ)
        ),
        None
    );
    assert_eq!(
        retain_passing_subjects(SubjectSet::single(5).unwrap(), &subjects, |_| true),
        None
    );
}
