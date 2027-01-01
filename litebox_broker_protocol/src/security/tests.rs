// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;

use super::*;

const USERS: DomainId = DomainId(0);
const GROUPS: DomainId = DomainId(1);

fn user(id: u32) -> Principal {
    Principal::new(USERS, id)
}

fn group(id: u32) -> Principal {
    Principal::new(GROUPS, id)
}

fn list(principals: impl IntoIterator<Item = Principal>) -> PrincipalList {
    principals.into_iter().collect()
}

fn groups(ids: impl IntoIterator<Item = u32>) -> PrincipalList {
    list(ids.into_iter().map(group))
}

fn listed_groups(ids: impl IntoIterator<Item = u32>) -> PrincipalSet {
    PrincipalSet::listed(GROUPS, ids)
}

/// Deterministic xorshift generator for randomized model checks.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

// Model of a set over `MODEL_DOMAINS` domains: per domain, bit `i < MODEL_IDS` says whether id
// `i` is held and bit `MODEL_IDS` whether every larger id is.
const MODEL_DOMAINS: u32 = 3;
const MODEL_IDS: u32 = 6;
const TAIL: u32 = 1 << MODEL_IDS;
const TAIL_PROBES: [u32; 3] = [MODEL_IDS, 1000, u32::MAX];

type Model = [u32; MODEL_DOMAINS as usize];

fn ids_of(mask: u32) -> Vec<u32> {
    (0..MODEL_IDS).filter(|id| mask & (1 << id) != 0).collect()
}

/// The canonical set for a model, built without the algebra under test.
fn set_of(model: &Model) -> PrincipalSet {
    let domains = (0..MODEL_DOMAINS)
        .zip(model)
        .filter_map(|(domain, &mask)| {
            let part = if mask & TAIL != 0 {
                IdSet::AllBut(ids_of(!mask & (TAIL - 1)))
            } else if mask == 0 {
                return None;
            } else {
                IdSet::Listed(ids_of(mask))
            };
            Some((DomainId(domain), part))
        })
        .collect();
    PrincipalSet::from_canonical(domains).unwrap()
}

fn model_of(set: &PrincipalSet) -> Model {
    let mut model = [0; MODEL_DOMAINS as usize];
    for (domain, mask) in (0..MODEL_DOMAINS).zip(&mut model) {
        let held = |id| set.contains(Principal::new(DomainId(domain), id));
        for id in (0..MODEL_IDS).filter(|&id| held(id)) {
            *mask |= 1 << id;
        }
        // Every tail id must agree, so a set wrong about one of them doesn't match the model.
        let tail = TAIL_PROBES.map(held);
        assert!(
            tail.iter().all(|&h| h == tail[0]),
            "{set:?} splits the tail"
        );
        if tail[0] {
            *mask |= TAIL;
        }
    }
    model
}

fn check_set_pair(a: &Model, b: &Model) {
    let (pa, pb) = (set_of(a), set_of(b));
    let zip = |op: fn(u32, u32) -> u32| -> Model { core::array::from_fn(|i| op(a[i], b[i])) };
    let cases = [
        (pa.union(&pb), zip(|x, y| x | y)),
        (pa.intersection(&pb), zip(|x, y| x & y)),
        (pa.difference(&pb), zip(|x, y| x & !y)),
    ];
    for (result, expected) in cases {
        // Canonical forms are unique, so the result equals the set built from its model.
        assert_eq!(result, set_of(&expected), "{pa:?} {pb:?}");
    }
    let subset = a.iter().zip(b).all(|(x, y)| x & !y == 0);
    assert_eq!(pa.is_subset(&pb), subset, "{pa:?} ⊆ {pb:?}");
}

fn check_set(model: &Model) {
    let set = set_of(model);
    assert_eq!(model_of(&set), *model);
    let finite = model.iter().all(|mask| mask & TAIL == 0);
    let len = model.iter().map(|mask| mask.count_ones() as usize).sum();
    assert_eq!(set.finite_len(), finite.then_some(len));
    assert_eq!(set.to_list().map(|list| list.len()), finite.then_some(len));
}

#[test]
fn principal_set_algebra_matches_model_exhaustively_in_one_domain() {
    let models: Vec<Model> = (0..2 * TAIL).map(|mask| [mask, 0, 0]).collect();
    for a in &models {
        check_set(a);
        for b in &models {
            check_set_pair(a, b);
        }
    }
}

#[test]
fn principal_set_algebra_matches_model_across_domains() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut random_model = || -> Model {
        core::array::from_fn(|_| match rng.below(3) {
            0 => 0,
            // Any mask of `MODEL_IDS + 1` bits: the ids below `MODEL_IDS` and the tail.
            _ => u32::try_from(rng.below(u64::from(2 * TAIL))).unwrap(),
        })
    };
    for _ in 0..4000 {
        let (a, b) = (random_model(), random_model());
        check_set(&a);
        check_set_pair(&a, &b);
        check_set_pair(&a, &a);
    }
}

#[test]
fn principal_set_constructors_are_canonical() {
    assert!(PrincipalSet::listed(GROUPS, []).is_empty());
    assert_eq!(
        PrincipalSet::listed(GROUPS, [3, 1, 3]),
        PrincipalSet::from_canonical(alloc::vec![(GROUPS, IdSet::Listed(alloc::vec![1, 3]))])
            .unwrap()
    );
    let all_but = PrincipalSet::all_but(GROUPS, [5, 2, 5]);
    assert_eq!(
        all_but.domain(GROUPS),
        Some(&IdSet::AllBut(alloc::vec![2, 5]))
    );
    assert!(
        PrincipalSet::from_canonical(alloc::vec![(GROUPS, IdSet::Listed(Vec::new()))]).is_none()
    );
    assert!(
        PrincipalSet::from_canonical(alloc::vec![(GROUPS, IdSet::AllBut(alloc::vec![2, 1]))])
            .is_none()
    );
    assert!(
        PrincipalSet::from_canonical(alloc::vec![
            (GROUPS, IdSet::AllBut(Vec::new())),
            (USERS, IdSet::AllBut(Vec::new())),
        ])
        .is_none()
    );
}

fn list_of_model(model: &Model) -> PrincipalList {
    (0..MODEL_DOMAINS)
        .zip(model)
        .flat_map(|(domain, &mask)| {
            ids_of(mask)
                .into_iter()
                .map(move |id| Principal::new(DomainId(domain), id))
        })
        .collect()
}

#[test]
fn principal_list_algebra_matches_model() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let random_list = |rng: &mut Rng| -> Model {
        core::array::from_fn(|_| u32::try_from(rng.below(u64::from(TAIL))).unwrap())
    };
    for _ in 0..4000 {
        let (a, b) = (random_list(&mut rng), random_list(&mut rng));
        let (sa, sb) = (list_of_model(&a), list_of_model(&b));
        let zip = |op: fn(u32, u32) -> u32| -> Model { core::array::from_fn(|i| op(a[i], b[i])) };
        assert_eq!(sa.union(&sb), list_of_model(&zip(|x, y| x | y)));
        assert_eq!(sa.intersection(&sb), list_of_model(&zip(|x, y| x & y)));
        assert_eq!(sa.difference(&sb), list_of_model(&zip(|x, y| x & !y)));
        assert_eq!(
            sa.is_subset(&sb),
            a.iter().zip(&b).all(|(x, y)| x & !y == 0)
        );
        assert_eq!(
            sa.is_disjoint(&sb),
            a.iter().zip(&b).all(|(x, y)| x & y == 0)
        );
        assert_eq!(
            sa.len(),
            a.iter().map(|mask| mask.count_ones() as usize).sum()
        );
        assert_eq!(PrincipalSet::from(&sa), set_of(&a));
        assert_eq!(set_of(&a).to_list().as_ref(), Some(&sa));

        let set = random_set_model(&mut rng);
        let pb = set_of(&set);
        let minus: Model = core::array::from_fn(|i| a[i] & !set[i]);
        assert_eq!(sa.difference_set(&pb), list_of_model(&minus));
        assert_eq!(pb.contains_list(&sa), minus.iter().all(|&mask| mask == 0));
        let set_minus: Model = core::array::from_fn(|i| set[i] & !a[i]);
        assert_eq!(pb.difference_list(&sa), set_of(&set_minus));
    }
}

fn random_set_model(rng: &mut Rng) -> Model {
    core::array::from_fn(|_| u32::try_from(rng.below(u64::from(2 * TAIL))).unwrap())
}

#[test]
fn principal_list_insert_iter_and_lookup() {
    let mut principals = PrincipalList::new();
    assert!(principals.insert(group(7)));
    assert!(principals.insert(user(9)));
    assert!(principals.insert(group(2)));
    assert!(!principals.insert(group(7)));
    assert_eq!(principals, list([group(2), user(9), group(7), group(2)]));
    assert_eq!(
        principals.iter().collect::<Vec<_>>(),
        [user(9), group(2), group(7)]
    );
    assert_eq!(principals.ids(GROUPS), [2, 7]);
    assert!(principals.contains(group(2)) && !principals.contains(user(2)));
    assert!(PrincipalList::from_canonical(alloc::vec![(GROUPS, Vec::new())]).is_none());
    assert!(PrincipalList::from_canonical(alloc::vec![(GROUPS, alloc::vec![1, 1])]).is_none());
    assert!(
        PrincipalList::from_canonical(alloc::vec![
            (GROUPS, alloc::vec![1]),
            (GROUPS, alloc::vec![2])
        ])
        .is_none()
    );
    assert!(
        PrincipalList::from_canonical(alloc::vec![
            (GROUPS, alloc::vec![1]),
            (USERS, alloc::vec![1])
        ])
        .is_none()
    );
}

#[test]
fn principal_sameness_never_matches_unmapped() {
    assert!(user(1).same_as(user(1)));
    assert!(!user(1).same_as(user(2)));
    assert!(!user(1).same_as(group(1)));
    assert!(!Principal::UNMAPPED.same_as(Principal::UNMAPPED));
}

#[test]
fn subject_holds_owner_group_and_identities_but_never_unmapped() {
    let mut subject = Subject::new(user(1), group(1));
    subject.identities = groups([10]);
    // A membership both enabled and deny-only is held.
    subject.deny_only = groups([10, 20]);
    for held in [user(1), group(1), group(10)] {
        assert!(subject.holds(held) && subject.holds_for_deny(held));
    }
    assert!(!subject.holds(group(20)) && subject.holds_for_deny(group(20)));
    assert!(!subject.holds(group(30)) && !subject.holds_for_deny(group(30)));
    assert_eq!(subject.validate(), Ok(()));

    let unmapped = Subject::new(Principal::UNMAPPED, Principal::UNMAPPED);
    assert!(!unmapped.holds(Principal::UNMAPPED));
    assert!(!unmapped.holds_for_deny(Principal::UNMAPPED));
    for unmapped in [
        Subject::new(Principal::UNMAPPED, group(1)),
        Subject::new(user(1), Principal::UNMAPPED),
    ] {
        assert_eq!(unmapped.validate(), Err(SecurityError::NamesUnmapped));
    }
    let mut subject_with = |identities, deny_only| {
        subject.identities = identities;
        subject.deny_only = deny_only;
        subject.validate()
    };
    let unmapped_list = list([Principal::new(DomainId::UNMAPPED, 3)]);
    assert_eq!(
        subject_with(unmapped_list.clone(), PrincipalList::new()),
        Err(SecurityError::NamesUnmapped)
    );
    assert_eq!(
        subject_with(PrincipalList::new(), unmapped_list),
        Err(SecurityError::NamesUnmapped)
    );
}

/// A POSIX-like non-root term for uid 1, gid 1 and supplementary groups 10 and 11. Unlike a
/// POSIX root's term, its `grantable` also lists gid 1.
fn posix_term() -> Term {
    Term {
        owners: PrincipalSet::principal(user(1)),
        groups: listed_groups([1]),
        grantable: listed_groups([1, 10, 11]),
        binding: groups([10, 11]),
        privileges: Privileges::empty(),
        no_elevation: false,
    }
}

fn posix_subject() -> Subject {
    Subject {
        identities: groups([10, 11]),
        ..Subject::new(user(1), group(1))
    }
}

/// Root's term: every owner and group choice, the group domain grantable and nothing bound.
fn root_term() -> Term {
    Term {
        owners: PrincipalSet::all_of(USERS),
        groups: PrincipalSet::all_of(GROUPS),
        grantable: PrincipalSet::all_of(GROUPS),
        binding: PrincipalList::new(),
        privileges: Privileges::all(),
        no_elevation: false,
    }
}

#[test]
fn admits_checks_each_conjunct() {
    let term = posix_term();
    let subject = posix_subject();
    assert!(term.admits(&subject));

    let changed = |change: fn(&mut Subject)| {
        let mut subject = posix_subject();
        change(&mut subject);
        term.admits(&subject)
    };
    assert!(!changed(|s| s.owner = user(2)));
    assert!(!changed(|s| s.group = group(2)));
    assert!(!changed(|s| {
        s.identities.insert(group(12));
    }));
    // Dropping a binding membership is refused, keeping it deny-only is not.
    assert!(!changed(|s| s.identities = groups([10])));
    assert!(changed(|s| {
        s.identities = groups([10]);
        s.deny_only = groups([11]);
    }));
    assert!(changed(|s| {
        s.identities = PrincipalList::new();
        s.deny_only = groups([10, 11]);
    }));
    assert!(!changed(|s| s.privileges = Privileges::READ_ANY));
    // A subject's privileges must all be the term's, not just overlap them.
    let reader = Term {
        privileges: Privileges::READ_ANY,
        ..posix_term()
    };
    assert!(!reader.admits(&Subject {
        privileges: Privileges::READ_ANY | Privileges::WRITE_ANY,
        ..posix_subject()
    }));
    assert!(changed(|s| s.deny_only = groups([99])));
    // Holding a binding membership as the group covers it.
    let binds_group = Term {
        binding: groups([1, 10, 11]),
        ..posix_term()
    };
    assert!(binds_group.admits(&subject));
    // Only a principal of the binding's domain covers it: uid 1 is not gid 1.
    let other_group = Term {
        groups: listed_groups([1, 2]),
        ..binds_group.clone()
    };
    let mut regrouped = Subject {
        group: group(2),
        ..posix_subject()
    };
    assert!(!other_group.admits(&regrouped));
    regrouped.identities.insert(group(1));
    assert!(other_group.admits(&regrouped));

    // A deny-only membership cannot be a subject's group, since groups match allow entries.
    let keeps_audit = Term {
        groups: listed_groups([1, 20]),
        binding: groups([10, 11, 20]),
        ..posix_term()
    };
    let mut audit = Subject {
        deny_only: groups([20]),
        ..posix_subject()
    };
    assert!(keeps_audit.admits(&audit));
    audit.group = group(20);
    audit.deny_only = groups([1]);
    assert!(!keeps_audit.admits(&audit));
    assert!(!keeps_audit.admits(&posix_subject()));
    // Nor can it be a subject's owner.
    let binds_owner = Term {
        binding: list([user(1), group(10), group(11)]),
        ..posix_term()
    };
    assert!(!binds_owner.admits(&subject));
    let grants_owner = Term {
        grantable: binds_owner
            .grantable
            .union(&PrincipalSet::principal(user(1))),
        ..binds_owner.clone()
    };
    assert!(grants_owner.admits(&subject));
    // Every binding domain is covered: here gid 11 is missing, and deny-only gid 12 is not it.
    assert!(!grants_owner.admits(&Subject {
        identities: groups([10]),
        deny_only: groups([12]),
        ..posix_subject()
    }));

    let unmapped = Subject::new(Principal::UNMAPPED, group(1));
    assert!(!root_term().admits(&unmapped));
}

#[test]
fn restriction_shrinks_choices_and_grows_binding() {
    let old = posix_term();
    assert!(old.is_restriction_of(&old));
    let restricted = |change: fn(&mut Term)| {
        let mut term = posix_term();
        change(&mut term);
        term.is_restriction_of(&old)
    };
    assert!(restricted(|t| t.grantable = listed_groups([1, 10])));
    assert!(!restricted(|t| t.grantable = listed_groups([1, 10, 11, 12])));
    assert!(!restricted(|t| t.owners = PrincipalSet::all_of(USERS)));
    assert!(restricted(|t| t.groups = PrincipalSet::new()));
    assert!(!restricted(|t| t.groups = listed_groups([1, 2])));
    assert!(restricted(|t| t.binding = groups([1, 10, 11])));
    assert!(!restricted(|t| t.binding = groups([10])));
    assert!(!restricted(|t| t.privileges = Privileges::READ_ANY));
    // Keeping a privilege does not make adding another a restriction.
    let reader = Term {
        privileges: Privileges::READ_ANY,
        ..posix_term()
    };
    let writer = Term {
        privileges: Privileges::READ_ANY | Privileges::WRITE_ANY,
        ..posix_term()
    };
    assert!(!writer.is_restriction_of(&reader));
    assert!(restricted(|t| t.no_elevation = true));

    let no_elevation = Term {
        no_elevation: true,
        ..posix_term()
    };
    assert!(!old.is_restriction_of(&no_elevation));
    assert!(posix_term().is_restriction_of(&root_term()));
    assert!(!root_term().is_restriction_of(&posix_term()));
}

#[test]
fn meet_is_the_greatest_restriction_and_bounds_binding() {
    let a = Term {
        privileges: Privileges::READ_ANY | Privileges::WRITE_ANY,
        ..posix_term()
    };
    let b = Term {
        owners: PrincipalSet::all_of(USERS),
        groups: listed_groups([1, 2]),
        grantable: PrincipalSet::all_but(GROUPS, [11]),
        binding: groups([12]),
        privileges: Privileges::READ_ANY | Privileges::EXECUTE_ANY,
        no_elevation: true,
    };
    let meet = a.meet(&b).unwrap();
    assert_eq!(
        meet,
        Term {
            owners: PrincipalSet::principal(user(1)),
            groups: listed_groups([1]),
            grantable: listed_groups([1, 10]),
            binding: groups([10, 11, 12]),
            privileges: Privileges::READ_ANY,
            no_elevation: true,
        }
    );
    assert!(meet.is_restriction_of(&a) && meet.is_restriction_of(&b));
    assert_eq!(b.meet(&a).as_ref(), Ok(&meet));
    assert_eq!(b.meet(&b), Ok(b.clone()));

    let bound = u32::try_from(MAX_BINDING).unwrap();
    let low = Term {
        binding: groups(0..=bound / 2),
        ..Term::default()
    };
    let high = Term {
        binding: groups(bound / 2..bound),
        ..Term::default()
    };
    assert_eq!(low.meet(&high).unwrap().binding.len(), MAX_BINDING);
    let over = Term {
        binding: groups(bound / 2..=bound),
        ..Term::default()
    };
    assert_eq!(low.meet(&over), Err(SecurityError::BindingTooLarge));
}

#[test]
fn offered_choices_leave_out_deny_only_memberships() {
    let term = Term {
        owners: listed_groups([20]).union(&PrincipalSet::principal(user(1))),
        groups: PrincipalSet::all_of(GROUPS),
        grantable: PrincipalSet::all_but(GROUPS, [20, 21]),
        binding: groups([10, 20, 21]),
        ..Term::default()
    };
    assert_eq!(term.deny_only_memberships(), groups([20, 21]));
    assert_eq!(term.offered_owners(), PrincipalSet::principal(user(1)));
    assert_eq!(
        term.offered_groups(),
        PrincipalSet::all_but(GROUPS, [20, 21])
    );
    assert_eq!(posix_term().offered_groups(), listed_groups([1]));
}

#[test]
fn release_leaves_out_binding_user_and_few_choices() {
    // The supplementary groups are bound and gid 1 is the only group choice, so none is released.
    assert!(posix_term().release(None).is_empty());
    // Root offers more than MAX_BINDING choices, so it releases every membership.
    assert_eq!(root_term().release(None), PrincipalSet::all_of(GROUPS));

    // A term offering only gids 1 and 2 as group choices releases neither, only grantable gid 3.
    let two_groups = Term {
        groups: listed_groups([1, 2]),
        grantable: listed_groups([1, 2, 3]),
        ..Term::default()
    };
    assert_eq!(two_groups.release(None), listed_groups([3]));
    // Likewise for owner choices.
    let two_owners = Term {
        owners: PrincipalSet::listed(USERS, [1, 2]),
        grantable: PrincipalSet::listed(USERS, [1, 2, 3]),
        ..Term::default()
    };
    assert_eq!(two_owners.release(None), PrincipalSet::listed(USERS, [3]));

    // An NT-like term whose user is also grantable: every subject holds the user.
    let nt = Term {
        owners: PrincipalSet::all_of(USERS),
        groups: PrincipalSet::all_of(GROUPS),
        grantable: listed_groups([5, 6, 7]).union(&PrincipalSet::principal(user(1))),
        binding: groups([7]),
        ..Term::default()
    };
    let released = listed_groups([5, 6]);
    assert_eq!(nt.release(Some(user(1))), released);
    assert_eq!(
        nt.release(None),
        released.union(&PrincipalSet::principal(user(1)))
    );

    // Owner (or group) choices count against the bound only while there are at most
    // MAX_BINDING of them, deny-only ones left out.
    let bound = u32::try_from(MAX_BINDING).unwrap();
    let wide = |groups_offered: u32, deny_only: bool| Term {
        groups: listed_groups(0..groups_offered),
        grantable: PrincipalSet::all_of(GROUPS).difference(&if deny_only {
            listed_groups([0])
        } else {
            PrincipalSet::new()
        }),
        binding: if deny_only {
            groups([0])
        } else {
            PrincipalList::new()
        },
        ..Term::default()
    };
    assert_eq!(
        wide(bound, false).release(None),
        PrincipalSet::all_but(GROUPS, 0..bound)
    );
    assert_eq!(
        wide(bound + 1, false).release(None),
        PrincipalSet::all_of(GROUPS)
    );
    // One of `bound + 1` listed groups is deny-only, leaving exactly MAX_BINDING offered.
    assert_eq!(
        wide(bound + 1, true).release(None),
        PrincipalSet::all_but(GROUPS, 0..=bound)
    );
}

#[test]
fn delegable_part_offers_choices_and_release() {
    let term = Term {
        groups: listed_groups([1, 20]),
        binding: groups([10, 11, 20]),
        privileges: Privileges::READ_ANY,
        no_elevation: true,
        ..posix_term()
    };
    assert_eq!(
        term.delegable_part(None),
        Term {
            owners: PrincipalSet::principal(user(1)),
            groups: listed_groups([1]),
            grantable: PrincipalSet::new(),
            binding: PrincipalList::new(),
            privileges: Privileges::READ_ANY,
            no_elevation: false,
        }
    );
    let root = root_term();
    let part = root.delegable_part(None);
    assert_eq!(part, root_term());
    let placer = Subject::new(user(0), group(0));
    assert!(root.delegates(&placer, &part, None));
    let placer = Subject {
        deny_only: groups([20]),
        ..posix_subject()
    };
    assert!(term.admits(&placer));
    assert!(term.delegates(&placer, &term.delegable_part(None), None));
}

#[test]
fn delegation_bounds_grants_by_offers_privileges_and_release() {
    let root = root_term();
    let root_subject = Subject::new(user(0), group(0));
    assert!(root.delegates(&root_subject, &Term::run_as_owner(user(5)), None));
    assert!(root.delegates(&root_subject, &Term::run_as_group(group(5)), None));
    assert!(!root.delegates(
        &root_subject,
        &Term::run_as_owner(Principal::UNMAPPED),
        None
    ));
    assert!(!root.delegates(&root_subject, &Term::run_as_group(user(5)), None));

    let term = Term {
        owners: PrincipalSet::principal(user(1)).union(&listed_groups([20])),
        groups: listed_groups([1, 20]),
        grantable: listed_groups([1, 10, 11]),
        binding: groups([10, 11, 20]),
        privileges: Privileges::EXECUTE_ANY,
        ..posix_term()
    };
    let placer = Subject {
        deny_only: groups([20]),
        ..posix_subject()
    };
    assert!(term.admits(&placer));
    // Even without privileges, a term delegates grants of the placer's own user and group.
    let ordinary = Term {
        privileges: Privileges::empty(),
        ..term.clone()
    };
    assert!(ordinary.delegates(&placer, &Term::run_as_owner(user(1)), None));
    assert!(ordinary.delegates(&placer, &Term::run_as_group(group(1)), None));
    let delegates = |grant: &Term| term.delegates(&placer, grant, None);
    assert!(!delegates(&Term::run_as_owner(user(2))));
    // The placer-group exception: a member places a grant for a group it holds.
    assert!(delegates(&Term::run_as_group(group(10))));
    assert!(!delegates(&Term::run_as_group(group(12))));
    // It covers groups only: the term offers gid 10 as no owner.
    assert!(!delegates(&Term::run_as_owner(group(10))));
    // Every extra group is checked, not just the first.
    assert!(delegates(&Term {
        groups: listed_groups([1, 10, 11]),
        ..Term::default()
    }));
    assert!(!delegates(&Term {
        groups: listed_groups([10, 12]),
        ..Term::default()
    }));
    // Only the extras must be held: an offered group the placer lacks is placed with them.
    let offers_two = Term {
        groups: listed_groups([1, 2, 20]),
        ..term.clone()
    };
    let grant = Term {
        groups: listed_groups([2, 10]),
        ..Term::default()
    };
    assert!(offers_two.delegates(&placer, &grant, None));
    // The placer's owner is no group it may place.
    assert!(!delegates(&Term::run_as_group(user(1))));
    // Deny-only memberships are neither offered nor held.
    assert!(!delegates(&Term::run_as_owner(group(20))));
    assert!(!delegates(&Term::run_as_group(group(20))));
    assert!(!delegates(&Term {
        groups: PrincipalSet::all_of(GROUPS),
        ..Term::default()
    }));
    assert!(delegates(&Term {
        privileges: Privileges::EXECUTE_ANY,
        ..Term::run_as_owner(user(1))
    }));
    // A grant's privileges must all be the term's, not just overlap them.
    assert!(!delegates(&Term {
        privileges: Privileges::EXECUTE_ANY | Privileges::READ_ANY,
        ..Term::default()
    }));
    assert!(!delegates(&Term {
        binding: groups([10]),
        ..Term::default()
    }));
    // Gid 10 is bound, so the placer cannot delegate it as a grantable membership.
    assert!(!delegates(&Term {
        grantable: listed_groups([10]),
        ..Term::default()
    }));
    // Gid 1 is the only group choice, so it is not released.
    assert!(!delegates(&Term {
        grantable: listed_groups([1]),
        ..Term::default()
    }));
    // `no_elevation` is not compared, on the placer's term or on the grant.
    let no_new_privs = Term {
        no_elevation: true,
        ..term.clone()
    };
    assert!(no_new_privs.delegates(&placer, &Term::run_as_owner(user(1)), None));
    let grant = Term {
        no_elevation: true,
        ..Term::run_as_owner(user(1))
    };
    assert!(term.delegates(&placer, &grant, None));
}

#[test]
fn validation_bounds_binding_and_refuses_unmapped() {
    let bound = u32::try_from(MAX_BINDING).unwrap();
    let with = |change: &dyn Fn(&mut Term)| {
        let mut term = posix_term();
        change(&mut term);
        term.validate()
    };
    assert_eq!(with(&|_| ()), Ok(()));
    assert_eq!(with(&|t| t.binding = groups(0..bound)), Ok(()));
    assert_eq!(
        with(&|t| t.binding = groups(0..=bound)),
        Err(SecurityError::BindingTooLarge)
    );
    let unmapped = Principal::new(DomainId::UNMAPPED, 7);
    let all_unmapped = PrincipalSet::all_of(DomainId::UNMAPPED);
    let refused: [&dyn Fn(&mut Term); 4] = [
        &|t| t.owners = PrincipalSet::principal(unmapped),
        &|t| t.groups = all_unmapped.clone(),
        &|t| t.grantable = PrincipalSet::all_but(DomainId::UNMAPPED, [7]),
        &|t| t.binding = list([unmapped]),
    ];
    for change in refused {
        assert_eq!(with(change), Err(SecurityError::NamesUnmapped));
    }
    let unknown = Privileges::from_bits_retain(!Privileges::all().bits());
    assert_eq!(
        with(&|t| t.privileges = Privileges::READ_ANY | unknown),
        Err(SecurityError::UnknownPrivileges)
    );
    assert_eq!(root_term().validate(), Ok(()));
}

#[test]
fn subject_sets_are_non_empty_and_bounded() {
    assert_eq!(SubjectSet::from_bits(0), None);
    assert_eq!(SubjectSet::single(MAX_SUBJECTS), None);
}

/// A change to a value under test, and the error validation then returns.
type Refusal<T> = (&'static dyn Fn(&mut T), SecurityError);

fn posix_credential() -> Credential {
    Credential {
        user: None,
        term: posix_term(),
        subjects: alloc::vec![posix_subject(); 5],
        native: Vec::new(),
    }
}

#[test]
fn credential_validation_checks_subjects_term_and_bounds() {
    let with = |change: &dyn Fn(&mut Credential)| {
        let mut credential = posix_credential();
        change(&mut credential);
        credential.validate()
    };
    assert_eq!(with(&|c| c.subjects.truncate(1)), Ok(()));
    assert_eq!(
        with(&|c| c.native = alloc::vec![7; MAX_NATIVE_SIZE]),
        Ok(())
    );
    let refused: [Refusal<Credential>; 6] = [
        (&|c| c.subjects.clear(), SecurityError::SubjectCount),
        (
            &|c| c.subjects = alloc::vec![posix_subject(); MAX_SUBJECTS + 1],
            SecurityError::SubjectCount,
        ),
        (
            &|c| c.native = alloc::vec![7; MAX_NATIVE_SIZE + 1],
            SecurityError::NativeTooLarge,
        ),
        (
            &|c| c.subjects[2].deny_only = list([Principal::new(DomainId::UNMAPPED, 1)]),
            SecurityError::NamesUnmapped,
        ),
        (
            &|c| c.term.privileges = Privileges::from_bits_retain(!Privileges::all().bits()),
            SecurityError::UnknownPrivileges,
        ),
        (
            &|c| c.subjects[4].identities = groups([10]),
            SecurityError::NotAdmitted,
        ),
    ];
    for (change, error) in refused {
        assert_eq!(with(change), Err(error));
    }
}

#[test]
fn credential_validation_bounds_encoded_size_and_ids() {
    // Eight subjects, each holding its own list of 40,000 groups, encode in more than a sequence.
    let wide = |index: u32| groups(index * 40_000..(index + 1) * 40_000);
    let mut credential = Credential {
        user: None,
        term: Term {
            grantable: PrincipalSet::all_of(GROUPS),
            ..posix_term()
        },
        subjects: Vec::new(),
        native: Vec::new(),
    };
    credential.term.binding = PrincipalList::new();
    for index in 0..u32::try_from(MAX_SUBJECTS).unwrap() {
        credential.subjects.push(Subject {
            identities: wide(index),
            ..posix_subject()
        });
    }
    assert!(credential.encoded_len() > MAX_CREDENTIAL_SIZE as usize);
    assert_eq!(
        credential.validate(),
        Err(SecurityError::CredentialTooLarge)
    );
    // The same lists shared by every subject encode once, so the credential is small.
    for subject in &mut credential.subjects {
        subject.identities = wide(0);
    }
    assert!(credential.encoded_len() < MAX_CREDENTIAL_SIZE as usize);
    assert_eq!(credential.validate(), Ok(()));
    // A 160,000-id list is encoded once but counted eight times: seven identity lists and one
    // deny-only list. The term's owner set, group set and binding count one id each,
    // leaving room for exactly 30,717 `AllBut` exclusions, which decoding accepts too.
    for subject in &mut credential.subjects {
        subject.identities = groups(0..160_000);
    }
    let last = credential.subjects.last_mut().unwrap();
    last.deny_only = core::mem::take(&mut last.identities);
    credential.term.binding = groups([1]);
    credential.term.grantable = PrincipalSet::all_but(GROUPS, 200_000..230_717);
    assert_eq!(credential.validate(), Ok(()));
    assert_eq!(
        Credential::from_bytes(&credential.to_bytes().unwrap()).as_ref(),
        Ok(&credential)
    );
    // One more id, in a second domain, is over the limit.
    credential.term.grantable = credential
        .term
        .grantable
        .union(&PrincipalSet::listed(DomainId(2), [0]));
    assert!(credential.encoded_len() < MAX_CREDENTIAL_SIZE as usize);
    assert_eq!(
        credential.validate(),
        Err(SecurityError::CredentialTooLarge)
    );
    // Decoding counts ids across the term and subjects as it goes, so it refuses the payload
    // before reaching its end: cut short by a byte, it is too large, not malformed.
    let bytes = credential.to_bytes().unwrap();
    assert_eq!(
        Credential::from_bytes(&bytes[..bytes.len() - 1]),
        Err(CredentialCodecError::Refused(
            SecurityError::CredentialTooLarge
        ))
    );
    // One subject's long list, padded by `native`, fills the encoding exactly; a byte more is over.
    credential.term.grantable = PrincipalSet::all_of(GROUPS);
    credential.subjects.truncate(1);
    credential.subjects[0].identities = groups(0..1);
    let room = MAX_CREDENTIAL_SIZE as usize - credential.encoded_len();
    credential.subjects[0].identities = groups(0..=u32::try_from(room / 4).unwrap());
    credential.native = alloc::vec![7; MAX_CREDENTIAL_SIZE as usize - credential.encoded_len()];
    assert_eq!(credential.validate(), Ok(()));
    let bytes = credential.to_bytes().unwrap();
    assert_eq!(bytes.len(), MAX_CREDENTIAL_SIZE as usize);
    assert_eq!(Credential::from_bytes(&bytes).as_ref(), Ok(&credential));
    credential.native.push(7);
    assert_eq!(
        credential.validate(),
        Err(SecurityError::CredentialTooLarge)
    );
    assert_eq!(
        credential.to_bytes(),
        Err(CredentialCodecError::Refused(
            SecurityError::CredentialTooLarge
        ))
    );
}

#[test]
fn credential_user_is_held_offered_and_fixed() {
    let mut credential = posix_credential();
    credential.user = Some(user(1));
    credential.term.grantable = credential
        .term
        .grantable
        .union(&PrincipalSet::principal(user(1)));
    assert_eq!(credential.validate_change(&credential), Ok(()));

    let mut not_held = credential.clone();
    not_held.subjects[3].owner = user(2);
    not_held.term.owners = PrincipalSet::listed(USERS, [1, 2]);
    // A deny-only membership is not held.
    not_held.subjects[3].deny_only.insert(user(1));
    assert_eq!(not_held.validate(), Err(SecurityError::UserNotHeld));

    let mut not_grantable = posix_credential();
    not_grantable.user = Some(user(1));
    assert_eq!(not_grantable.validate(), Err(SecurityError::UserNotOffered));

    // Every subject holds user 5 as an identity, but the term does not offer it as an owner.
    let mut not_owner = posix_credential();
    not_owner.user = Some(user(5));
    not_owner.term.grantable = not_owner
        .term
        .grantable
        .union(&PrincipalSet::principal(user(5)));
    for subject in &mut not_owner.subjects {
        subject.identities.insert(user(5));
    }
    assert_eq!(not_owner.validate(), Err(SecurityError::UserNotOffered));

    let mut unmapped = posix_credential();
    unmapped.user = Some(Principal::UNMAPPED);
    assert_eq!(unmapped.validate(), Err(SecurityError::NamesUnmapped));

    let mut changed = credential.clone();
    changed.user = None;
    assert_eq!(
        changed.validate_change(&credential),
        Err(SecurityError::UserChanged)
    );
    assert_eq!(
        credential.validate_change(&posix_credential()),
        Err(SecurityError::UserChanged)
    );
}

#[test]
fn credential_changes_restrict_the_term() {
    let old = posix_credential();
    assert_eq!(old.validate_change(&old), Ok(()));

    let mut narrowed = old.clone();
    narrowed.term.grantable = listed_groups([1, 10]);
    narrowed.term.binding = groups([10, 11]);
    narrowed.subjects = alloc::vec![Subject {
        identities: groups([10]),
        deny_only: groups([11]),
        ..posix_subject()
    }];
    assert_eq!(narrowed.validate_change(&old), Ok(()));
    assert_eq!(
        old.validate_change(&narrowed),
        Err(SecurityError::NotRestriction)
    );

    // A change is checked as a credential first.
    let mut root = old.clone();
    root.term = root_term();
    let mut invalid = old.clone();
    invalid.subjects[0].owner = user(2);
    assert_eq!(
        invalid.validate_change(&root),
        Err(SecurityError::NotAdmitted)
    );
}

#[test]
fn root_security_validation_checks_presentation_and_one_subject_credential() {
    let root = RootSecurity {
        credential: Credential {
            user: None,
            term: posix_term(),
            subjects: alloc::vec![posix_subject()],
            native: alloc::vec![1, 2],
        },
        presentation: alloc::vec![3; MAX_PRESENTATION_SIZE],
    };
    assert_eq!(root.validate(), Ok(()));

    // The presentation map's bound, the one subject, then the credential's checks.
    let refused: [Refusal<RootSecurity>; 3] = [
        (
            &|r| r.presentation.push(0),
            SecurityError::PresentationTooLarge,
        ),
        (
            &|r| r.credential.subjects.push(posix_subject()),
            SecurityError::SubjectCount,
        ),
        (
            &|r| r.credential.subjects[0].group = group(2),
            SecurityError::NotAdmitted,
        ),
    ];
    for (change, error) in refused {
        let mut refused = root.clone();
        change(&mut refused);
        assert_eq!(refused.validate(), Err(error));
    }
}
