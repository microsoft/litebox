// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::AccessError::{Denied, NotOwner, ReadOnly};
use super::*;
use crate::authority::canonicalize_subject;
use litebox_broker_protocol::authority::PrincipalId;

const USER_DOMAIN: DomainId = DomainId(17);
const GROUP_DOMAIN: DomainId = DomainId(42);

const fn user(id: u32) -> Principal {
    Principal {
        domain: USER_DOMAIN,
        id: PrincipalId(id),
    }
}

const fn group(id: u32) -> Principal {
    Principal {
        domain: GROUP_DOMAIN,
        id: PrincipalId(id),
    }
}

const OWNER: Principal = user(1);
const GROUP: Principal = group(1);
const OTHER: Principal = user(2);
const OTHER_GROUP: Principal = group(2);
const NONE: Privileges = Privileges::empty();

fn subject(
    owner: Principal,
    group: Principal,
    identities: &[Principal],
    privileges: Privileges,
) -> Subject {
    let mut subject = Subject {
        owner,
        group,
        identities: identities.to_vec(),
        privileges,
    };
    canonicalize_subject(&mut subject);
    subject
}

/// A subject outside the object's owner and group.
fn stranger(privileges: Privileges) -> Subject {
    subject(OTHER, OTHER_GROUP, &[], privileges)
}

fn root() -> Subject {
    subject(user(0), group(0), &[], Privileges::all())
}

fn mode(bits: u16) -> Access {
    Access::Mode(FileMode::from_bits_retain(bits))
}

fn owned(kind: FileKind, owner: Principal, bits: u16) -> SecurityDescriptor {
    SecurityDescriptor {
        kind,
        owner,
        group: GROUP,
        access: mode(bits),
    }
}

fn file(mode: u16) -> SecurityDescriptor {
    owned(FileKind::File, OWNER, mode)
}

fn dir(mode: u16) -> SecurityDescriptor {
    owned(FileKind::Directory, OWNER, mode)
}

/// The rights `subject` is granted when it requests each alone.
fn single_rights(descriptor: &SecurityDescriptor, subject: &Subject) -> Rights {
    descriptor
        .kind
        .rights()
        .iter()
        .filter(|&right| descriptor.check(subject, right, false).is_ok())
        .collect()
}

#[test]
fn mode_selects_the_first_matching_posix_class() {
    // (subject, class it holds: 0 owner, 1 group, 2 other)
    let cases = [
        (subject(OWNER, OTHER_GROUP, &[], NONE), 0),
        (subject(OWNER, GROUP, &[], NONE), 0),
        (subject(OTHER, GROUP, &[], NONE), 1),
        (subject(OTHER, OTHER_GROUP, &[GROUP], NONE), 1),
        (stranger(NONE), 2),
    ];
    for kind in [FileKind::File, FileKind::Directory] {
        for bits in 0..=0o7777 {
            let descriptor = owned(kind, OWNER, bits);
            let class_bits = |class: u16| (bits >> (6 - 3 * class)) & 0o7;
            let sticky_dir = kind == FileKind::Directory && bits & 0o1000 != 0;
            for (subject, class) in &cases {
                let rwx = class_bits(*class);
                let expected = kind
                    .rights()
                    .iter()
                    .filter(|&right| match right {
                        Rights::READ | Rights::LIST => rwx & 0o4 != 0,
                        Rights::EXECUTE | Rights::TRAVERSE => rwx & 0o1 != 0,
                        Rights::DELETE_CHILD => rwx & 0o2 != 0 && (*class == 0 || !sticky_dir),
                        Rights::WRITE_SECURITY | Rights::WRITE_ATTRIBUTES => *class == 0,
                        // Setting both times to now comes with WRITE_ATTRIBUTES.
                        Rights::TOUCH => *class == 0 || rwx & 0o2 != 0,
                        _ => rwx & 0o2 != 0,
                    })
                    .collect::<Rights>();
                let granted = single_rights(&descriptor, subject);
                assert_eq!(granted, expected, "{kind:?} {bits:o} {subject:?}");
            }
        }
    }
}

#[test]
fn unmapped_owner_and_group_match_no_subject() {
    let unmapped = |bits| SecurityDescriptor {
        owner: Principal::UNMAPPED,
        group: Principal::UNMAPPED,
        ..file(bits)
    };
    let nobody = subject(Principal::UNMAPPED, Principal::UNMAPPED, &[], NONE);
    assert_eq!(
        unmapped(0o770).check(&nobody, Rights::READ, false),
        Err(Denied)
    );
    assert_eq!(unmapped(0o004).check(&nobody, Rights::READ, false), Ok(()));
    assert!(!unmapped(0o777).is_owned_by(&nobody));
    // EXECUTE_ANY counts every x bit, mapped or not.
    assert_eq!(
        unmapped(0o100).check(&root(), Rights::EXECUTE, false),
        Ok(())
    );
}

#[test]
fn each_privilege_adds_only_its_rights() {
    let owner_rights = Rights::WRITE_SECURITY | Rights::WRITE_ATTRIBUTES | Rights::TOUCH;
    let cases = [
        (Privileges::READ_ANY, Rights::READ, Rights::LIST),
        (Privileges::LOOKUP_ANY, Rights::empty(), Rights::TRAVERSE),
        (Privileges::TRAVERSE_ANY, Rights::empty(), Rights::TRAVERSE),
        (
            Privileges::WRITE_ANY,
            Rights::WRITE | Rights::TOUCH,
            ENTRY_CHANGES | Rights::TOUCH,
        ),
        (Privileges::EXECUTE_ANY, Rights::empty(), Rights::empty()),
        (Privileges::ACT_AS_OWNER, owner_rights, owner_rights),
        (
            Privileges::TAKE_OWNERSHIP | Privileges::SET_ANY_OWNER,
            Rights::empty(),
            Rights::empty(),
        ),
        (
            Privileges::MANAGE_ELEVATION | Privileges::CHANGE_ROOT,
            Rights::empty(),
            Rights::empty(),
        ),
    ];
    for (privileges, on_file, on_dir) in cases {
        let subject = stranger(privileges);
        assert_eq!(single_rights(&file(0), &subject), on_file, "{privileges:?}");
        assert_eq!(single_rights(&dir(0), &subject), on_dir, "{privileges:?}");
    }
    // Root overrides mode 000, as Linux's DAC override does.
    assert_eq!(
        file(0).check(&root(), Rights::READ | Rights::WRITE, false),
        Ok(())
    );
    assert_eq!(
        dir(0).check(&root(), Rights::LIST | Rights::TRAVERSE, false),
        Ok(())
    );
}

#[test]
fn execute_any_needs_some_execute_bit() {
    let executor = stranger(Privileges::EXECUTE_ANY);
    assert_eq!(
        file(0o666).check(&executor, Rights::EXECUTE, false),
        Err(Denied)
    );
    for bits in [0o100, 0o010, 0o001] {
        assert_eq!(file(bits).check(&executor, Rights::EXECUTE, false), Ok(()));
    }
    let owner = subject(OWNER, GROUP, &[], Privileges::EXECUTE_ANY);
    assert_eq!(file(0o611).check(&owner, Rights::EXECUTE, false), Ok(()));
}

#[test]
fn lookup_any_never_supplies_a_modifying_search() {
    let lookup = stranger(Privileges::LOOKUP_ANY);
    let traverse = stranger(Privileges::TRAVERSE_ANY);
    for right in [Rights::ADD_ENTRY, Rights::DELETE_CHILD, Rights::REPARENT] {
        let request = Rights::TRAVERSE | right;
        assert_eq!(dir(0o002).check(&lookup, request, false), Err(Denied));
        assert_eq!(dir(0o002).check(&traverse, request, false), Ok(()));
        assert_eq!(dir(0o003).check(&lookup, request, false), Ok(()));
    }
    let touch = Rights::TRAVERSE | Rights::TOUCH;
    assert_eq!(dir(0o002).check(&lookup, touch, false), Ok(()));
    let created = dir(0o002).create_child(&lookup, FileKind::File, mode(0), false);
    assert_eq!(created, Err(Denied));
}

#[test]
fn read_only_refuses_every_modifying_right_first() {
    let observing = Rights::READ | Rights::EXECUTE | Rights::LIST | Rights::TRAVERSE;
    let stranger = stranger(NONE);
    for kind in [FileKind::File, FileKind::Directory] {
        let (open, closed) = (owned(kind, OWNER, 0o777), owned(kind, OWNER, 0));
        for right in kind.rights().iter() {
            let expected = if observing.contains(right) {
                (Ok(()), Err(Denied))
            } else {
                (Err(ReadOnly), Err(ReadOnly))
            };
            assert_eq!(open.check(&root(), right, true), expected.0, "{right:?}");
            assert_eq!(
                closed.check(&stranger, right, true),
                expected.1,
                "{right:?}"
            );
        }
    }
    let chmod = SecurityChange {
        access: Some(mode(0)),
        ..SecurityChange::default()
    };
    assert_eq!(file(0).set_security(&stranger, chmod, true), Err(ReadOnly));
    assert_eq!(
        dir(0o1777).check_remove(&stranger, &file(0), true),
        Err(ReadOnly)
    );
    let create = |parent: SecurityDescriptor, subject: &Subject| {
        parent.create_child(subject, FileKind::File, mode(0), true)
    };
    assert_eq!(create(dir(0o777), &root()), Err(ReadOnly));
    assert_eq!(create(dir(0o755), &stranger), Err(ReadOnly));
}

#[test]
fn only_rights_of_the_kind_are_granted() {
    assert_eq!(file(0o777).check(&root(), Rights::LIST, false), Err(Denied));
    assert_eq!(dir(0o777).check(&root(), Rights::WRITE, false), Err(Denied));
    assert_eq!(
        file(0).check(&stranger(NONE), Rights::empty(), false),
        Ok(())
    );
}

#[test]
fn restricted_deletion_needs_ownership_of_the_directory_or_entry() {
    let tmp = dir(0o1777);
    let theirs = owned(FileKind::Directory, user(3), 0o755);
    let mine = owned(FileKind::Directory, OTHER, 0o755);
    let remove =
        |parent: &SecurityDescriptor, subject, entry| parent.check_remove(&subject, entry, false);
    assert_eq!(remove(&tmp, stranger(NONE), &theirs), Err(NotOwner));
    assert_eq!(
        remove(&tmp, stranger(Privileges::WRITE_ANY), &theirs),
        Err(NotOwner)
    );
    assert_eq!(
        remove(&tmp, stranger(Privileges::ACT_AS_OWNER), &theirs),
        Ok(())
    );
    assert_eq!(remove(&tmp, stranger(NONE), &mine), Ok(()));
    assert_eq!(
        remove(&tmp, subject(OWNER, GROUP, &[], NONE), &theirs),
        Ok(())
    );
    assert_eq!(remove(&dir(0o777), stranger(NONE), &theirs), Ok(()));
    assert_eq!(remove(&dir(0o1776), stranger(NONE), &mine), Err(Denied));
    // A directory owner whose write comes from WRITE_ANY qualifies, as in Linux.
    let unwritable = owned(FileKind::Directory, OTHER, 0o1500);
    assert_eq!(
        remove(&unwritable, stranger(Privileges::WRITE_ANY), &theirs),
        Ok(())
    );
    assert_eq!(remove(&unwritable, stranger(NONE), &theirs), Err(Denied));
}

/// A [`SecurityDescriptor::check_rename`] `moves_away` that knows the answer.
fn known(moves_away: bool) -> impl FnOnce() -> Result<bool, core::convert::Infallible> {
    move || Ok(moves_away)
}

#[test]
fn rename_removes_adds_and_reparents() {
    let (parent, new_parent, tmp) = (dir(0o777), dir(0o777), dir(0o1777));
    let rename = |subject, source, new_parent: &SecurityDescriptor, moves_away, replaced| {
        let moves_away = known(moves_away);
        parent
            .check_rename(&subject, source, new_parent, moves_away, replaced, false)
            .unwrap()
    };
    let mine = owned(FileKind::File, OTHER, 0o644);
    let their_file = owned(FileKind::File, user(3), 0o644);
    // The source must be removable and the target must take a new entry.
    let from = |parent: SecurityDescriptor| {
        let moves_away = known(true);
        parent
            .check_rename(
                &stranger(NONE),
                &their_file,
                &new_parent,
                moves_away,
                None,
                false,
            )
            .unwrap()
    };
    assert_eq!(from(dir(0o755)), Err(Denied));
    assert_eq!(from(dir(0o1777)), Err(NotOwner));
    let to = |subject, new_parent: SecurityDescriptor| {
        let moves_away = known(true);
        parent
            .check_rename(&subject, &mine, &new_parent, moves_away, None, false)
            .unwrap()
    };
    assert_eq!(to(stranger(NONE), dir(0o755)), Err(Denied));
    assert_eq!(
        to(stranger(Privileges::LOOKUP_ANY), dir(0o002)),
        Err(Denied)
    );
    assert_eq!(to(stranger(NONE), dir(0o003)), Ok(()));
    // The target directory is checked even when it reports this directory's identity.
    assert_eq!(
        rename(stranger(NONE), &mine, &dir(0o755), false, None),
        Err(Denied)
    );
    // Moving a directory to a new parent also needs REPARENT on it.
    let theirs = owned(FileKind::Directory, user(3), 0o755);
    assert_eq!(
        rename(stranger(NONE), &theirs, &parent, false, None),
        Ok(())
    );
    assert_eq!(
        rename(stranger(NONE), &theirs, &new_parent, true, None),
        Err(Denied)
    );
    let writer = stranger(Privileges::WRITE_ANY);
    assert_eq!(rename(writer, &theirs, &new_parent, true, None), Ok(()));
    // Whether it moves away is asked only when that decides the result.
    let unasked = |subject, source, new_parent: &SecurityDescriptor| {
        parent.check_rename(&subject, source, new_parent, || Err(()), None, false)
    };
    assert_eq!(unasked(stranger(NONE), &theirs, &new_parent), Err(()));
    let mine_dir = owned(FileKind::Directory, OTHER, 0o755);
    assert_eq!(unasked(stranger(NONE), &mine_dir, &new_parent), Ok(Ok(())));
    assert_eq!(
        unasked(stranger(NONE), &theirs, &dir(0o755)),
        Ok(Err(Denied))
    );
    assert_eq!(unasked(stranger(NONE), &mine, &new_parent), Ok(Ok(())));
    // `..` changes with w alone: the other class may write but not search this one.
    let writable = owned(FileKind::Directory, user(3), 0o752);
    assert_eq!(
        rename(stranger(NONE), &writable, &new_parent, true, None),
        Ok(())
    );
    assert_eq!(
        rename(stranger(NONE), &their_file, &new_parent, true, None),
        Ok(())
    );
    // Replacing an entry follows the target's restricted deletion, whatever its identity.
    for moves_away in [true, false] {
        let replace = |replaced| {
            rename(
                stranger(NONE),
                &their_file,
                &tmp,
                moves_away,
                Some(replaced),
            )
        };
        assert_eq!(replace(&mine), Ok(()));
        assert_eq!(replace(&their_file), Err(NotOwner));
    }
}

#[test]
fn setgid_directories_pass_their_group_and_flag_down() {
    let creator = stranger(NONE);
    let create = |parent: &SecurityDescriptor, kind, bits| {
        parent.create_child(&creator, kind, mode(bits), false)
    };
    let created = |kind, group, bits| SecurityDescriptor {
        kind,
        owner: OTHER,
        group,
        access: mode(bits),
    };
    let child = create(&dir(0o2777), FileKind::Directory, 0o777).unwrap();
    assert_eq!(child, created(FileKind::Directory, GROUP, 0o2777));
    let grandchild = create(&child, FileKind::Directory, 0o700).unwrap();
    assert_eq!(grandchild, created(FileKind::Directory, GROUP, 0o2700));
    let file = create(&grandchild, FileKind::File, 0o644);
    assert_eq!(file, Ok(created(FileKind::File, GROUP, 0o644)));
    // Otherwise the creator's group applies; elevation bits are stored as requested.
    let plain = create(&dir(0o777), FileKind::File, 0o6755);
    assert_eq!(plain, Ok(created(FileKind::File, OTHER_GROUP, 0o6755)));
    let plain = create(&dir(0o777), FileKind::Directory, 0o755);
    assert_eq!(plain, Ok(created(FileKind::Directory, OTHER_GROUP, 0o755)));
    assert_eq!(create(&dir(0o755), FileKind::File, 0o644), Err(Denied));
}

#[test]
fn set_security_authorizes_every_supplied_part() {
    let target = file(0o6755);
    let set = |subject, owner, group, bits: Option<u16>| {
        let access = bits.map(mode);
        target
            .set_security(
                &subject,
                SecurityChange {
                    owner,
                    group,
                    access,
                },
                false,
            )
            .map(|(descriptor, _)| descriptor)
    };
    let changed = |owner, group| {
        Ok(SecurityDescriptor {
            owner,
            group,
            ..file(0o6755)
        })
    };
    let owner = || subject(OWNER, OTHER_GROUP, &[group(5)], NONE);

    // Unchanged parts pass with owner standing or SET_ANY_OWNER; empty requests always pass.
    assert_eq!(
        set(owner(), Some(OWNER), Some(GROUP), None),
        Ok(target.clone())
    );
    assert_eq!(set(owner(), None, None, None), Ok(target.clone()));
    assert_eq!(
        set(stranger(NONE), Some(OWNER), Some(GROUP), None),
        Err(NotOwner)
    );
    assert_eq!(set(stranger(NONE), None, None, None), Ok(target.clone()));
    assert_eq!(set(stranger(NONE), None, Some(GROUP), None), Err(NotOwner));
    assert_eq!(
        set(stranger(Privileges::SET_ANY_OWNER), Some(OWNER), None, None),
        Ok(target.clone())
    );

    // Owners give files away only with SET_ANY_OWNER; TAKE_OWNERSHIP takes them only for oneself.
    assert_eq!(set(owner(), Some(OTHER), None, None), Err(NotOwner));
    assert_eq!(
        set(
            stranger(Privileges::SET_ANY_OWNER),
            Some(user(3)),
            Some(group(6)),
            None
        ),
        changed(user(3), group(6))
    );
    let taker = || stranger(Privileges::TAKE_OWNERSHIP);
    assert_eq!(set(taker(), Some(OTHER), None, None), changed(OTHER, GROUP));
    assert_eq!(set(taker(), Some(user(3)), None, None), Err(NotOwner));
    // The group rule looks at the current owner, so taking ownership in the same request does not help.
    assert_eq!(
        set(taker(), Some(OTHER), Some(OTHER_GROUP), None),
        Err(NotOwner)
    );

    // Groups change only to a held group, by the owner; ACT_AS_OWNER does not suffice.
    assert_eq!(
        set(owner(), None, Some(group(5)), None),
        changed(OWNER, group(5))
    );
    assert_eq!(set(owner(), None, Some(group(6)), None), Err(NotOwner));
    let act_as_owner = || stranger(Privileges::ACT_AS_OWNER);
    assert_eq!(
        set(act_as_owner(), None, Some(OTHER_GROUP), None),
        Err(NotOwner)
    );
    assert_eq!(
        set(act_as_owner(), None, Some(GROUP), None),
        Ok(target.clone())
    );

    // Access changes need WRITE_SECURITY, even to the same mode.
    assert_eq!(set(stranger(NONE), None, None, Some(0o6755)), Err(NotOwner));
    assert_eq!(
        set(act_as_owner(), None, None, Some(0o700)),
        Ok(file(0o700))
    );
    // A file's elevation bits are stored as given, even for a group the owner lacks.
    assert_eq!(set(owner(), None, None, Some(0o6700)), Ok(file(0o6700)));

    // On a directory, set-group-ID needs the resulting group or MANAGE_ELEVATION, else it is
    // dropped; a group change alone keeps it.
    let set_dir = |subject, group, bits: Option<u16>| {
        let access = bits.map(mode);
        let change = SecurityChange {
            group,
            access,
            ..SecurityChange::default()
        };
        let changed = dir(0o2775).set_security(&subject, change, false);
        changed.map(|(descriptor, _)| descriptor.access)
    };
    let in_group = subject(OWNER, GROUP, &[], NONE);
    let elevator = subject(OWNER, OTHER_GROUP, &[], Privileges::MANAGE_ELEVATION);
    assert_eq!(set_dir(owner(), None, Some(0o2777)), Ok(mode(0o777)));
    assert_eq!(set_dir(in_group, None, Some(0o2777)), Ok(mode(0o2777)));
    assert_eq!(set_dir(elevator, None, Some(0o2777)), Ok(mode(0o2777)));
    let regroup = set_dir(owner(), Some(group(5)), Some(0o2777));
    assert_eq!(regroup, Ok(mode(0o2777)));
    let any_group = set_dir(stranger(Privileges::SET_ANY_OWNER), Some(group(6)), None);
    assert_eq!(any_group, Ok(mode(0o2775)));
}

#[test]
fn set_security_reports_the_ownership_it_relied_on() {
    let relied_on = |target: SecurityDescriptor, subject: Subject, change| {
        target
            .set_security(&subject, change, false)
            .map(|(_, relied_on)| relied_on)
    };
    let parts = |owner, group, access| SecurityChange {
        owner,
        group,
        access,
    };
    let checked = |owner, group| Ok(CheckedOwnership { owner, group });
    let owner = || subject(OWNER, OTHER_GROUP, &[group(5)], NONE);
    let none = checked(None, None);

    // Empty requests, and parts that privileges alone allow, rely on nothing.
    let empty = SecurityChange::default();
    assert_eq!(relied_on(file(0o644), stranger(NONE), empty), none);
    let give = parts(Some(user(3)), Some(group(6)), None);
    let any_owner = stranger(Privileges::SET_ANY_OWNER);
    assert_eq!(relied_on(file(0o644), any_owner, give), none);
    let take = parts(Some(OTHER), None, None);
    let taker = stranger(Privileges::TAKE_OWNERSHIP);
    assert_eq!(relied_on(file(0o644), taker, take), none);
    let chmod = parts(None, None, Some(mode(0o600)));
    let act_as_owner = || stranger(Privileges::ACT_AS_OWNER);
    assert_eq!(relied_on(file(0o644), act_as_owner(), chmod.clone()), none);

    // Ownership relies on the owner; an unchanged group also on the group.
    assert_eq!(
        relied_on(file(0o644), owner(), chmod),
        checked(Some(OWNER), None)
    );
    let regroup = parts(None, Some(group(5)), None);
    assert_eq!(
        relied_on(file(0o644), owner(), regroup),
        checked(Some(OWNER), None)
    );
    let same = parts(Some(OWNER), Some(GROUP), None);
    assert_eq!(
        relied_on(file(0o644), owner(), same),
        checked(Some(OWNER), Some(GROUP))
    );
    let same_group = parts(None, Some(GROUP), None);
    assert_eq!(
        relied_on(file(0o644), act_as_owner(), same_group),
        checked(None, Some(GROUP))
    );

    // A directory's set-group-ID bit survives a mode change by the group it would keep.
    let elevate = parts(None, None, Some(mode(0o2775)));
    assert_eq!(
        relied_on(dir(0o775), act_as_owner(), elevate.clone()),
        checked(None, Some(GROUP))
    );
    let elevator = stranger(Privileges::ACT_AS_OWNER | Privileges::MANAGE_ELEVATION);
    assert_eq!(relied_on(dir(0o775), elevator, elevate), none);
}

#[test]
fn only_setting_times_to_now_needs_no_ownership() {
    let set_times = |descriptor: SecurityDescriptor, subject: &Subject, read_only| {
        [true, false].map(|to_now| descriptor.set_times(subject, to_now, read_only))
    };
    let owner = subject(OWNER, GROUP, &[], NONE);
    let writer = set_times(file(0o666), &stranger(NONE), false);
    assert_eq!(writer, [Ok(()), Err(NotOwner)]);
    let reader = set_times(file(0o644), &stranger(NONE), false);
    assert_eq!(reader, [Err(Denied), Err(NotOwner)]);
    assert_eq!(set_times(file(0o400), &owner, false), [Ok(()), Ok(())]);
    let read_only = set_times(file(0o400), &owner, true);
    assert_eq!(read_only, [Err(ReadOnly), Err(ReadOnly)]);
}
