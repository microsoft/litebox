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

fn set(principals: impl IntoIterator<Item = Principal>) -> PrincipalSet {
    principals.into_iter().collect()
}

fn groups(ids: impl IntoIterator<Item = u32>) -> PrincipalSet {
    set(ids.into_iter().map(group))
}

fn listed_groups(ids: impl IntoIterator<Item = u32>) -> Pattern {
    Pattern::listed(GROUPS, ids)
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

// Model of a pattern over `MODEL_DOMAINS` domains: per domain, bit `i < MODEL_IDS` says whether id
// `i` is held and bit `MODEL_IDS` whether every larger id is.
const MODEL_DOMAINS: u32 = 3;
const MODEL_IDS: u32 = 6;
const TAIL: u32 = 1 << MODEL_IDS;
const TAIL_PROBES: [u32; 3] = [MODEL_IDS, 1000, u32::MAX];

type Model = [u32; MODEL_DOMAINS as usize];

fn ids_of(mask: u32) -> Vec<u32> {
    (0..MODEL_IDS).filter(|id| mask & (1 << id) != 0).collect()
}

/// The canonical pattern for a model, built without the algebra under test.
fn pattern_of(model: &Model) -> Pattern {
    let domains = (0..MODEL_DOMAINS)
        .zip(model)
        .filter_map(|(domain, &mask)| {
            let part = if mask & TAIL != 0 {
                DomainPattern::AllBut(ids_of(!mask & (TAIL - 1)))
            } else if mask == 0 {
                return None;
            } else {
                DomainPattern::Listed(ids_of(mask))
            };
            Some((DomainId(domain), part))
        })
        .collect();
    Pattern::from_canonical(domains).unwrap()
}

fn model_of(pattern: &Pattern) -> Model {
    let mut model = [0; MODEL_DOMAINS as usize];
    for (domain, mask) in (0..MODEL_DOMAINS).zip(&mut model) {
        let held = |id| pattern.contains(Principal::new(DomainId(domain), id));
        for id in (0..MODEL_IDS).filter(|&id| held(id)) {
            *mask |= 1 << id;
        }
        // Every tail id must agree, so a pattern wrong about one of them doesn't match the model.
        let tail = TAIL_PROBES.map(held);
        assert!(
            tail.iter().all(|&h| h == tail[0]),
            "{pattern:?} splits the tail"
        );
        if tail[0] {
            *mask |= TAIL;
        }
    }
    model
}

fn assert_canonical(pattern: &Pattern) {
    let parts = pattern
        .domains()
        .map(|(d, part)| (d, part.clone()))
        .collect();
    assert_eq!(Pattern::from_canonical(parts).as_ref(), Some(pattern));
}

fn check_pattern_pair(a: &Model, b: &Model) {
    let (pa, pb) = (pattern_of(a), pattern_of(b));
    let zip = |op: fn(u32, u32) -> u32| -> Model { core::array::from_fn(|i| op(a[i], b[i])) };
    let cases = [
        (pa.union(&pb), zip(|x, y| x | y)),
        (pa.intersection(&pb), zip(|x, y| x & y)),
        (pa.difference(&pb), zip(|x, y| x & !y)),
    ];
    for (result, expected) in cases {
        assert_canonical(&result);
        // Canonical forms are unique, so the result equals the pattern built from its model.
        assert_eq!(result, pattern_of(&expected), "{pa:?} {pb:?}");
        assert_eq!(model_of(&result), expected);
    }
    let subset = a.iter().zip(b).all(|(x, y)| x & !y == 0);
    assert_eq!(pa.is_subset(&pb), subset, "{pa:?} ⊆ {pb:?}");
    let finite = a.iter().all(|mask| mask & TAIL == 0);
    let len = a.iter().map(|mask| mask.count_ones() as usize).sum();
    assert_eq!(pa.finite_len(), finite.then_some(len));
    assert_eq!(pa.to_set().map(|set| set.len()), finite.then_some(len));
}

#[test]
fn pattern_algebra_matches_model_exhaustively_in_one_domain() {
    let models: Vec<Model> = (0..2 * TAIL).map(|mask| [mask, 0, 0]).collect();
    for a in &models {
        assert_eq!(model_of(&pattern_of(a)), *a);
        for b in &models {
            check_pattern_pair(a, b);
        }
    }
}

#[test]
fn pattern_algebra_matches_model_across_domains() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut random_model = || -> Model {
        core::array::from_fn(|_| match rng.below(3) {
            0 => 0,
            // Truncation keeps the low `MODEL_IDS + 1` bits, as the model uses.
            _ => u32::try_from(rng.below(u64::from(2 * TAIL))).unwrap(),
        })
    };
    for _ in 0..4000 {
        let (a, b) = (random_model(), random_model());
        check_pattern_pair(&a, &b);
        check_pattern_pair(&a, &a);
    }
}

#[test]
fn pattern_constructors_are_canonical() {
    assert!(Pattern::listed(GROUPS, []).is_empty());
    assert_eq!(
        Pattern::listed(GROUPS, [3, 1, 3]),
        Pattern::from_canonical(alloc::vec![(
            GROUPS,
            DomainPattern::Listed(alloc::vec![1, 3])
        )])
        .unwrap()
    );
    let all_but = Pattern::all_but(GROUPS, [5, 2, 5]);
    assert_eq!(
        all_but.domain(GROUPS),
        Some(&DomainPattern::AllBut(alloc::vec![2, 5]))
    );
    assert!(Pattern::all_of(GROUPS).contains(group(u32::MAX)));
    assert!(!Pattern::all_of(GROUPS).contains(user(0)));
    assert_eq!(Pattern::all_of(GROUPS).finite_len(), None);
    assert!(
        Pattern::from_canonical(alloc::vec![(GROUPS, DomainPattern::Listed(Vec::new()))]).is_none()
    );
    assert!(
        Pattern::from_canonical(alloc::vec![(
            GROUPS,
            DomainPattern::AllBut(alloc::vec![2, 1])
        )])
        .is_none()
    );
    assert!(
        Pattern::from_canonical(alloc::vec![
            (GROUPS, DomainPattern::AllBut(Vec::new())),
            (USERS, DomainPattern::AllBut(Vec::new())),
        ])
        .is_none()
    );
}

fn set_of_model(model: &Model) -> PrincipalSet {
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
fn principal_set_algebra_matches_model() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let random_set = |rng: &mut Rng| -> Model {
        core::array::from_fn(|_| u32::try_from(rng.below(u64::from(TAIL))).unwrap())
    };
    for _ in 0..4000 {
        let (a, b) = (random_set(&mut rng), random_set(&mut rng));
        let (sa, sb) = (set_of_model(&a), set_of_model(&b));
        let zip = |op: fn(u32, u32) -> u32| -> Model { core::array::from_fn(|i| op(a[i], b[i])) };
        assert_eq!(sa.union(&sb), set_of_model(&zip(|x, y| x | y)));
        assert_eq!(sa.intersection(&sb), set_of_model(&zip(|x, y| x & y)));
        assert_eq!(sa.difference(&sb), set_of_model(&zip(|x, y| x & !y)));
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
        assert_eq!(Pattern::from(&sa), pattern_of(&a));
        assert_eq!(pattern_of(&a).to_set().as_ref(), Some(&sa));

        let pattern = random_pattern_model(&mut rng);
        let pb = pattern_of(&pattern);
        let minus: Model = core::array::from_fn(|i| a[i] & !pattern[i]);
        assert_eq!(sa.difference_pattern(&pb), set_of_model(&minus));
        assert_eq!(pb.contains_set(&sa), minus.iter().all(|&mask| mask == 0));
        let pattern_minus: Model = core::array::from_fn(|i| pattern[i] & !a[i]);
        assert_eq!(pb.difference_set(&sa), pattern_of(&pattern_minus));
    }
}

fn random_pattern_model(rng: &mut Rng) -> Model {
    core::array::from_fn(|_| u32::try_from(rng.below(u64::from(2 * TAIL))).unwrap())
}

#[test]
fn principal_set_insert_iter_and_lookup() {
    let mut principals = PrincipalSet::new();
    assert!(principals.is_empty());
    assert!(principals.insert(group(7)));
    assert!(principals.insert(user(9)));
    assert!(principals.insert(group(2)));
    assert!(!principals.insert(group(7)));
    assert_eq!(principals, set([group(2), user(9), group(7), group(2)]));
    assert_eq!(
        principals.iter().collect::<Vec<_>>(),
        [user(9), group(2), group(7)]
    );
    assert_eq!(principals.ids(GROUPS), [2, 7]);
    assert!(principals.contains(group(2)) && !principals.contains(group(3)));
    assert!(principals.names_domain(USERS) && !principals.names_domain(DomainId(5)));
    assert!(PrincipalSet::from_canonical(alloc::vec![(GROUPS, Vec::new())]).is_none());
    assert!(PrincipalSet::from_canonical(alloc::vec![(GROUPS, alloc::vec![1, 1])]).is_none());
}

#[test]
fn principal_sameness_never_matches_unmapped() {
    assert!(user(1).same_as(user(1)));
    assert!(!user(1).same_as(user(2)));
    assert!(!user(1).same_as(group(1)));
    assert!(!Principal::UNMAPPED.same_as(Principal::UNMAPPED));
    assert!(Principal::UNMAPPED.is_unmapped());
}

#[test]
fn subject_holds_owner_group_and_identities_but_never_unmapped() {
    let mut subject = Subject::new(user(1), group(1));
    subject.identities = groups([10]);
    subject.deny_only = groups([20]);
    for held in [user(1), group(1), group(10)] {
        assert!(subject.holds(held) && subject.holds_for_deny(held));
    }
    assert!(!subject.holds(group(20)) && subject.holds_for_deny(group(20)));
    assert!(!subject.holds(group(30)) && !subject.holds_for_deny(group(30)));
    assert_eq!(subject.validate(), Ok(()));

    let unmapped = Subject::new(Principal::UNMAPPED, Principal::UNMAPPED);
    assert!(!unmapped.holds(Principal::UNMAPPED));
    assert!(!unmapped.holds_for_deny(Principal::UNMAPPED));
    assert_eq!(unmapped.validate(), Err(SecurityError::NamesUnmapped));
    let mut subject_with = |identities, deny_only| {
        subject.identities = identities;
        subject.deny_only = deny_only;
        subject.validate()
    };
    let unmapped_set = set([Principal::new(DomainId::UNMAPPED, 3)]);
    assert_eq!(
        subject_with(unmapped_set.clone(), PrincipalSet::new()),
        Err(SecurityError::NamesUnmapped)
    );
    assert_eq!(
        subject_with(PrincipalSet::new(), unmapped_set),
        Err(SecurityError::NamesUnmapped)
    );
}

/// A non-root POSIX term for uid 1, gid 1 and supplementary groups 10 and 11.
fn posix_term() -> Term {
    Term {
        owners: Pattern::principal(user(1)),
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
        owners: Pattern::all_of(USERS),
        groups: Pattern::all_of(GROUPS),
        grantable: Pattern::all_of(GROUPS),
        binding: PrincipalSet::new(),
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
    assert!(!changed(|s| s.privileges = Privileges::READ_ANY));
    assert!(changed(|s| s.deny_only = groups([99])));
    // Holding a binding membership as the group covers it.
    let binds_group = Term {
        binding: groups([1, 10, 11]),
        ..posix_term()
    };
    assert!(binds_group.admits(&subject));

    // A deny-only membership cannot be a slot's group, since groups match allow entries.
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
    assert!(!restricted(|t| t.owners = Pattern::all_of(USERS)));
    assert!(restricted(|t| t.groups = Pattern::new()));
    assert!(!restricted(|t| t.groups = listed_groups([1, 2])));
    assert!(restricted(|t| t.binding = groups([1, 10, 11])));
    assert!(!restricted(|t| t.binding = groups([10])));
    assert!(!restricted(|t| t.privileges = Privileges::READ_ANY));
    assert!(restricted(|t| t.no_elevation = true));

    let no_elevation = Term {
        no_elevation: true,
        ..posix_term()
    };
    assert!(!old.is_restriction_of(&no_elevation));
    assert!(no_elevation.is_restriction_of(&old));
    assert!(posix_term().is_restriction_of(&root_term()));
    assert!(!root_term().is_restriction_of(&posix_term()));
}

#[test]
fn meet_is_the_greatest_restriction_and_bounds_binding() {
    let a = posix_term();
    let b = Term {
        owners: Pattern::all_of(USERS),
        groups: listed_groups([1, 2]),
        grantable: Pattern::all_but(GROUPS, [11]),
        binding: groups([12]),
        privileges: Privileges::READ_ANY,
        no_elevation: true,
    };
    let meet = a.meet(&b).unwrap();
    assert_eq!(
        meet,
        Term {
            owners: Pattern::principal(user(1)),
            groups: listed_groups([1]),
            grantable: listed_groups([1, 10]),
            binding: groups([10, 11, 12]),
            privileges: Privileges::empty(),
            no_elevation: true,
        }
    );
    assert!(meet.is_restriction_of(&a) && meet.is_restriction_of(&b));
    assert_eq!(a.meet(&a), Ok(a.clone()));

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
        owners: listed_groups([20]).union(&Pattern::principal(user(1))),
        groups: Pattern::all_of(GROUPS),
        grantable: Pattern::all_but(GROUPS, [20, 21]),
        binding: groups([10, 20, 21]),
        ..Term::default()
    };
    assert_eq!(term.deny_only_memberships(), groups([20, 21]));
    assert_eq!(term.offered_owners(), Pattern::principal(user(1)));
    assert_eq!(term.offered_groups(), Pattern::all_but(GROUPS, [20, 21]));
    assert_eq!(posix_term().offered_groups(), listed_groups([1]));
}

#[test]
fn release_leaves_out_binding_user_and_few_choices() {
    // A non-root POSIX term releases nothing: its one group choice is always held.
    assert!(posix_term().release(None).is_empty());
    // Root offers more than MAX_BINDING choices, so it releases every membership.
    assert_eq!(root_term().release(None), Pattern::all_of(GROUPS));

    // A term offering only the groups a and b releases neither.
    let two_groups = Term {
        groups: listed_groups([1, 2]),
        grantable: listed_groups([1, 2, 3]),
        ..Term::default()
    };
    assert_eq!(two_groups.release(None), listed_groups([3]));

    // An NT-like term whose user is also grantable: every slot holds the user.
    let nt = Term {
        owners: Pattern::all_of(USERS),
        groups: Pattern::all_of(GROUPS),
        grantable: listed_groups([5, 6, 7]).union(&Pattern::principal(user(1))),
        binding: groups([7]),
        ..Term::default()
    };
    let released = listed_groups([5, 6]);
    assert_eq!(nt.release(Some(user(1))), released);
    assert_eq!(
        nt.release(None),
        released.union(&Pattern::principal(user(1)))
    );

    // Owner (or group) choices count against the bound only while there are at most
    // MAX_BINDING of them, deny-only ones left out.
    let bound = u32::try_from(MAX_BINDING).unwrap();
    let wide = |groups_offered: u32, deny_only: bool| Term {
        groups: listed_groups(0..groups_offered),
        grantable: Pattern::all_of(GROUPS).difference(&if deny_only {
            listed_groups([0])
        } else {
            Pattern::new()
        }),
        binding: if deny_only {
            groups([0])
        } else {
            PrincipalSet::new()
        },
        ..Term::default()
    };
    assert_eq!(
        wide(bound, false).release(None),
        Pattern::all_but(GROUPS, 0..bound)
    );
    assert_eq!(
        wide(bound + 1, false).release(None),
        Pattern::all_of(GROUPS)
    );
    // One of `bound + 1` listed groups is deny-only, leaving exactly MAX_BINDING offered.
    assert_eq!(
        wide(bound + 1, true).release(None),
        Pattern::all_but(GROUPS, 0..=bound)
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
            owners: Pattern::principal(user(1)),
            groups: listed_groups([1]),
            grantable: Pattern::new(),
            binding: PrincipalSet::new(),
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
    let delegates = |grant: &Term| term.delegates(&placer, grant, None);
    assert!(delegates(&Term::run_as_owner(user(1))));
    assert!(!delegates(&Term::run_as_owner(user(2))));
    assert!(delegates(&Term::run_as_group(group(1))));
    // The placer-group exception: a member places a grant for a group it holds.
    assert!(delegates(&Term::run_as_group(group(10))));
    assert!(!delegates(&Term::run_as_group(group(12))));
    // Deny-only memberships are neither offered nor held.
    assert!(!delegates(&Term::run_as_group(group(20))));
    assert!(!delegates(&Term {
        groups: Pattern::all_of(GROUPS),
        ..Term::default()
    }));
    assert!(delegates(&Term {
        privileges: Privileges::EXECUTE_ANY,
        ..Term::run_as_owner(user(1))
    }));
    assert!(!delegates(&Term {
        privileges: Privileges::READ_ANY,
        ..Term::default()
    }));
    assert!(!delegates(&Term {
        binding: groups([10]),
        ..Term::default()
    }));
    // A non-root term releases nothing, so it delegates nothing grantable.
    assert!(!delegates(&Term {
        grantable: listed_groups([10]),
        ..Term::default()
    }));
    // `no_elevation` is not compared.
    let no_new_privs = Term {
        no_elevation: true,
        ..term.clone()
    };
    assert!(no_new_privs.delegates(&placer, &Term::run_as_owner(user(1)), None));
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
    let all_unmapped = Pattern::all_of(DomainId::UNMAPPED);
    let refused: [&dyn Fn(&mut Term); 5] = [
        &|t| t.owners = Pattern::principal(unmapped),
        &|t| t.groups = all_unmapped.clone(),
        &|t| t.grantable = Pattern::all_but(DomainId::UNMAPPED, [7]),
        &|t| t.binding = set([unmapped]),
        &|t| t.owners = Pattern::principal(Principal::UNMAPPED),
    ];
    for change in refused {
        assert_eq!(with(change), Err(SecurityError::NamesUnmapped));
    }
    let unknown = Privileges::from_bits_retain(!Privileges::all().bits());
    assert_eq!(
        with(&|t| t.privileges = Privileges::READ_ANY | unknown),
        Err(SecurityError::UnknownPrivileges)
    );
    assert_eq!(Term::run_as_owner(user(1)).validate(), Ok(()));
    assert_eq!(root_term().validate(), Ok(()));
}

#[test]
fn principal_only_terms_name_one_choice() {
    let owner = Term::run_as_owner(user(3));
    assert_eq!(owner.owners, Pattern::principal(user(3)));
    assert!(owner.groups.is_empty() && owner.grantable.is_empty() && owner.binding.is_empty());
    assert_eq!(owner.privileges, Privileges::empty());
    let grant = Term::run_as_group(group(3));
    assert_eq!(grant.groups, Pattern::principal(group(3)));
    assert!(grant.owners.is_empty() && grant.grantable.is_empty());
}

#[test]
fn slot_sets_are_non_empty_and_bounded() {
    assert_eq!(SlotSet::from_bits(0), None);
    assert_eq!(SlotSet::single(MAX_SLOTS), None);
    let slots = SlotSet::from_bits(0b1000_0101).unwrap();
    assert_eq!(slots.iter().collect::<Vec<_>>(), [0, 2, 7]);
    assert!(slots.contains(2) && !slots.contains(1) && !slots.contains(MAX_SLOTS));
    assert_eq!(SlotSet::single(3).unwrap().bits(), 0b1000);
}

/// A change to a value under test, and the error validation then returns.
type Refusal<T> = (&'static dyn Fn(&mut T), SecurityError);

fn posix_credential() -> Credential {
    Credential {
        user: None,
        term: posix_term(),
        slots: alloc::vec![posix_subject(); 5],
        native: Vec::new(),
    }
}

#[test]
fn credential_validation_checks_slots_term_and_bounds() {
    let with = |change: &dyn Fn(&mut Credential)| {
        let mut credential = posix_credential();
        change(&mut credential);
        credential.validate()
    };
    assert_eq!(with(&|_| ()), Ok(()));
    assert_eq!(with(&|c| c.slots.truncate(1)), Ok(()));
    assert_eq!(
        with(&|c| c.native = alloc::vec![7; MAX_NATIVE_SIZE]),
        Ok(())
    );
    let refused: [Refusal<Credential>; 8] = [
        (&|c| c.slots.clear(), SecurityError::SlotCount),
        (
            &|c| c.slots = alloc::vec![posix_subject(); MAX_SLOTS + 1],
            SecurityError::SlotCount,
        ),
        (
            &|c| c.native = alloc::vec![7; MAX_NATIVE_SIZE + 1],
            SecurityError::NativeTooLarge,
        ),
        (
            &|c| c.term.binding = groups(0..=u32::try_from(MAX_BINDING).unwrap()),
            SecurityError::BindingTooLarge,
        ),
        (
            &|c| c.term.owners = c.term.owners.union(&Pattern::all_of(DomainId::UNMAPPED)),
            SecurityError::NamesUnmapped,
        ),
        (
            &|c| c.slots[2].deny_only = set([Principal::new(DomainId::UNMAPPED, 1)]),
            SecurityError::NamesUnmapped,
        ),
        (
            &|c| c.slots[4].identities = groups([10]),
            SecurityError::NotAdmitted,
        ),
        (
            &|c| c.slots[1].privileges = Privileges::READ_ANY,
            SecurityError::NotAdmitted,
        ),
    ];
    for (change, error) in refused {
        assert_eq!(with(change), Err(error));
    }
}

#[test]
fn credential_validation_bounds_encoded_size_and_ids() {
    // Eight slots, each holding its own list of 40,000 groups, encode in more than a sequence.
    let wide = |slot: u32| groups(slot * 40_000..(slot + 1) * 40_000);
    let mut credential = Credential {
        user: None,
        term: Term {
            grantable: Pattern::all_of(GROUPS),
            ..posix_term()
        },
        slots: Vec::new(),
        native: Vec::new(),
    };
    credential.term.binding = PrincipalSet::new();
    for slot in 0..u32::try_from(MAX_SLOTS).unwrap() {
        credential.slots.push(Subject {
            identities: wide(slot),
            ..posix_subject()
        });
    }
    assert!(credential.encoded_len() > MAX_CREDENTIAL_SIZE as usize);
    assert_eq!(
        credential.validate(),
        Err(SecurityError::CredentialTooLarge)
    );
    // The same lists shared by every slot encode once, so the credential is small.
    for slot in &mut credential.slots {
        slot.identities = wide(0);
    }
    assert!(credential.encoded_len() < MAX_CREDENTIAL_SIZE as usize);
    assert_eq!(credential.validate(), Ok(()));
    // A longer shared list still encodes once, but every slot counts its ids.
    for slot in &mut credential.slots {
        slot.identities = groups(0..164_000);
    }
    assert!(credential.encoded_len() < MAX_CREDENTIAL_SIZE as usize);
    assert_eq!(
        credential.validate(),
        Err(SecurityError::CredentialTooLarge)
    );
}

#[test]
fn credential_user_is_held_offered_and_fixed() {
    let mut credential = posix_credential();
    credential.user = Some(user(1));
    credential.term.grantable = credential
        .term
        .grantable
        .union(&Pattern::principal(user(1)));
    assert_eq!(credential.validate(), Ok(()));

    let mut not_held = credential.clone();
    not_held.slots[3].owner = user(2);
    not_held.term.owners = Pattern::listed(USERS, [1, 2]);
    assert_eq!(not_held.validate(), Err(SecurityError::UserNotHeld));

    let mut not_grantable = posix_credential();
    not_grantable.user = Some(user(1));
    assert_eq!(not_grantable.validate(), Err(SecurityError::UserNotOffered));

    // Every slot holds user 5 as an identity, but the term offers no slot to act as it.
    let mut not_owner = posix_credential();
    not_owner.user = Some(user(5));
    not_owner.term.grantable = not_owner.term.grantable.union(&Pattern::principal(user(5)));
    for slot in &mut not_owner.slots {
        slot.identities.insert(user(5));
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
    narrowed.slots = alloc::vec![Subject {
        identities: groups([10]),
        deny_only: groups([11]),
        ..posix_subject()
    }];
    assert_eq!(narrowed.validate_change(&old), Ok(()));
    assert_eq!(
        old.validate_change(&narrowed),
        Err(SecurityError::NotRestriction)
    );

    let mut root = old.clone();
    root.term = root_term();
    assert_eq!(old.validate_change(&root), Ok(()));
    assert_eq!(
        root.validate_change(&old),
        Err(SecurityError::NotRestriction)
    );
    // A change is checked as a credential first.
    let mut invalid = old.clone();
    invalid.slots[0].owner = user(2);
    assert_eq!(
        invalid.validate_change(&root),
        Err(SecurityError::NotAdmitted)
    );
}

#[test]
fn launch_validation_checks_presentation_and_initial_credential() {
    let launch = Launch {
        term: posix_term(),
        subject: posix_subject(),
        user: None,
        native: alloc::vec![1, 2],
        presentation: alloc::vec![3; MAX_PRESENTATION_SIZE],
    };
    assert_eq!(launch.validate(), Ok(()));
    let (credential, presentation) = launch.clone().into_parts();
    assert_eq!(
        credential,
        Credential {
            user: None,
            term: posix_term(),
            slots: alloc::vec![posix_subject()],
            native: alloc::vec![1, 2],
        }
    );
    assert_eq!(presentation, launch.presentation);

    let refused: [Refusal<Launch>; 4] = [
        (
            &|l| l.presentation.push(0),
            SecurityError::PresentationTooLarge,
        ),
        (
            &|l| l.native = alloc::vec![0; MAX_NATIVE_SIZE + 1],
            SecurityError::NativeTooLarge,
        ),
        (&|l| l.subject.group = group(2), SecurityError::NotAdmitted),
        (&|l| l.user = Some(user(1)), SecurityError::UserNotOffered),
    ];
    for (change, error) in refused {
        let mut refused = launch.clone();
        change(&mut refused);
        assert_eq!(refused.validate(), Err(error));
    }
}
