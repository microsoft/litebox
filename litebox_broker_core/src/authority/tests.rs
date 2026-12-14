// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use alloc::vec;
use litebox_broker_protocol::authority::{MAX_SET_DOMAINS, MAX_SET_PRINCIPALS, PrincipalId};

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

fn exact(p: Principal) -> PrincipalPattern {
    PrincipalPattern {
        exact: [p].into(),
        ..PrincipalPattern::default()
    }
}

fn term(owner: Principal) -> AuthorityTerm {
    AuthorityTerm {
        owners: exact(owner),
        groups: exact(group(1)),
        ..AuthorityTerm::default()
    }
}

fn subject(owner: Principal) -> Subject {
    Subject {
        owner,
        group: group(1),
        identities: Vec::new(),
        privileges: Privileges::empty(),
    }
}

fn principal(domain: u32, id: u32) -> Principal {
    Principal {
        domain: DomainId(domain),
        id: PrincipalId(id),
    }
}

fn full_principals(domain: u32) -> Vec<Principal> {
    (0..MAX_SET_PRINCIPALS)
        .map(|id| principal(domain, u32::try_from(id).unwrap()))
        .collect()
}

/// Wildcards that cover none of the domains [`full_term`] names exactly.
fn full_pattern(domain: u32) -> PrincipalPattern {
    PrincipalPattern {
        exact: full_principals(domain),
        domains: (100..).take(MAX_SET_DOMAINS).map(DomainId).collect(),
    }
}

/// Distinct canonical privilege sets for `variant < 32`: no bit used here
/// implies or requires another.
fn privileges(variant: u32) -> Privileges {
    const INDEPENDENT: [Privileges; 5] = [
        Privileges::READ_ANY,
        Privileges::WRITE_ANY,
        Privileges::ACT_AS_OWNER,
        Privileges::MANAGE_ELEVATION,
        Privileges::CHANGE_ROOT,
    ];
    assert_eq!(variant >> INDEPENDENT.len(), 0);
    INDEPENDENT
        .into_iter()
        .enumerate()
        .filter(|&(bit, _)| variant >> bit & 1 != 0)
        .map(|(_, privilege)| privilege)
        .collect()
}

/// A valid canonical term with every list at its ceiling.
fn full_term(variant: u32) -> AuthorityTerm {
    AuthorityTerm {
        owners: full_pattern(1),
        groups: full_pattern(2),
        required: full_principals(3),
        optional: full_pattern(4),
        privileges: privileges(variant),
    }
}

/// Distinct valid canonical terms.
fn small_term(variant: u32) -> AuthorityTerm {
    AuthorityTerm {
        privileges: privileges(variant),
        ..AuthorityTerm::default()
    }
}

/// The terms an authority built from `terms` keeps.
fn canonical(
    terms: impl IntoIterator<Item = AuthorityTerm>,
) -> Result<Vec<AuthorityTerm>, AuthorityError> {
    Authority::new(terms).map(|authority| authority.terms().to_vec())
}

/// The authority built from `terms`, if it is a restriction of `authority` (the check
/// `BrokerProcess::restrict_authority` makes).
fn narrowed(
    authority: &Authority,
    terms: impl IntoIterator<Item = AuthorityTerm>,
) -> Option<Authority> {
    let proposed = Authority::new(terms).unwrap();
    proposed.is_restriction_of(authority).then_some(proposed)
}

#[test]
fn ceilings_bound_terms_and_lists() {
    let terms: Vec<AuthorityTerm> = (0..MAX_AUTHORITY_TERMS)
        .map(|index| full_term(u32::try_from(index).unwrap()))
        .collect();
    assert_eq!(canonical(terms.clone()), Ok(terms));

    let terms: Vec<AuthorityTerm> = (0..=MAX_AUTHORITY_TERMS)
        .map(|index| small_term(u32::try_from(index).unwrap()))
        .collect();
    assert_eq!(canonical(terms), Err(AuthorityError::TooManyTerms));
    // Repeats do not count against the ceiling.
    let repeated = vec![AuthorityTerm::default(); MAX_AUTHORITY_TERMS + 1];
    assert_eq!(canonical(repeated), Ok(vec![AuthorityTerm::default()]));

    let mut term = full_term(0);
    term.required.push(principal(3, u32::MAX));
    assert_eq!(canonical([term]), Err(AuthorityError::SetTooLarge));
    // Limits apply as given, counting repeats and exact principals a wildcard covers.
    let term = AuthorityTerm {
        required: vec![principal(3, 0); MAX_SET_PRINCIPALS + 1],
        ..AuthorityTerm::default()
    };
    assert_eq!(canonical([term]), Err(AuthorityError::SetTooLarge));
    let mut term = AuthorityTerm::default();
    term.owners.domains = vec![DomainId(1)];
    term.owners.exact = full_principals(1);
    term.owners.exact.push(principal(1, u32::MAX));
    assert_eq!(canonical([term]), Err(AuthorityError::SetTooLarge));
}

#[test]
fn terms_count_once_canonical() {
    let canonical_term = AuthorityTerm {
        owners: PrincipalPattern {
            exact: Vec::new(),
            domains: vec![DomainId(1)],
        },
        required: vec![principal(2, 5)],
        optional: PrincipalPattern {
            exact: vec![principal(2, 6)],
            domains: Vec::new(),
        },
        privileges: Privileges::LOOKUP_ANY
            | Privileges::TRAVERSE_ANY
            | Privileges::TAKE_OWNERSHIP
            | Privileges::SET_ANY_OWNER,
        ..AuthorityTerm::default()
    };
    // Each differs only in list order, repeats, and what the rest of the term
    // already implies.
    let redundant = (0..=u32::try_from(MAX_AUTHORITY_TERMS).unwrap()).map(|id| {
        let mut term = canonical_term.clone();
        term.owners.exact = vec![principal(1, id), principal(1, id)];
        term.required = vec![principal(2, 5), principal(2, 5)];
        term.optional.exact = vec![principal(2, 6), principal(2, 5), principal(2, 6)];
        term.privileges = Privileges::TRAVERSE_ANY | Privileges::SET_ANY_OWNER;
        term
    });
    assert_eq!(canonical(redundant), Ok(vec![canonical_term]));
}

#[test]
fn invalid_terms_are_not_normalized_away() {
    let valid = AuthorityTerm {
        owners: PrincipalPattern {
            exact: Vec::new(),
            domains: vec![DomainId(1)],
        },
        ..AuthorityTerm::default()
    };
    let mut unmapped = valid.clone();
    unmapped.optional.exact = vec![Principal::UNMAPPED];
    let mut unmapped_domain = valid.clone();
    unmapped_domain.groups.domains = vec![DomainId(3), DomainId(5), DomainId::UNMAPPED];
    let mut execute = valid.clone();
    execute.privileges = Privileges::EXECUTE_ANY | Privileges::TRAVERSE_ANY;
    let mut unknown = valid.clone();
    unknown.privileges = Privileges::from_bits_retain(1 << 31);
    for (invalid, error) in [
        (unmapped, AuthorityError::UnmappedPrincipal),
        (unmapped_domain, AuthorityError::UnmappedPrincipal),
        (execute, AuthorityError::InvalidPrivileges),
        (unknown, AuthorityError::InvalidPrivileges),
    ] {
        // Distinct valid terms fill the ceiling, then the invalid term follows.
        let mut terms: Vec<AuthorityTerm> = (0..MAX_AUTHORITY_TERMS)
            .map(|index| small_term(u32::try_from(index).unwrap()))
            .collect();
        terms.push(invalid);
        assert_eq!(canonical(terms), Err(error));
    }
}

#[test]
fn alternative_terms_do_not_combine() {
    let mut first = term(user(1));
    let second = AuthorityTerm {
        privileges: Privileges::WRITE_ANY,
        ..term(user(3))
    };
    let authority = Authority::new([first.clone(), second]).unwrap();
    let mut s = subject(user(1));
    assert!(authority.admits(&s));
    s.privileges = Privileges::WRITE_ANY;
    assert!(!authority.admits(&s));
    s.owner = user(3);
    assert!(authority.admits(&s));

    first.privileges = Privileges::WRITE_ANY;
    assert!(
        !Authority::new([first])
            .unwrap()
            .is_restriction_of(&authority)
    );
}

#[test]
fn canonical_lists_ignore_order_and_repeats() {
    let t = AuthorityTerm {
        required: vec![group(3), group(2)],
        privileges: Privileges::TRAVERSE_ANY | Privileges::SET_ANY_OWNER,
        ..term(user(1))
    };
    let authority = Authority::new([t]).unwrap();
    let mut s = Subject {
        identities: vec![group(3), group(2), group(3)],
        privileges: Privileges::TRAVERSE_ANY | Privileges::SET_ANY_OWNER,
        ..subject(user(1))
    };
    canonicalize_subject(&mut s);
    assert_eq!(s.identities, [group(2), group(3)]);
    assert_eq!(
        s.privileges,
        Privileges::LOOKUP_ANY
            | Privileges::TRAVERSE_ANY
            | Privileges::TAKE_OWNERSHIP
            | Privileges::SET_ANY_OWNER
    );
    assert!(authority.admits(&s));
}

#[test]
fn owner_group_choice_is_not_a_membership() {
    let membership = group(1); // Also the primary group.
    let original = AuthorityTerm {
        required: [membership].into(),
        optional: exact(group(9)),
        ..term(user(1))
    };
    let mut authority = Authority::new([original.clone()]).unwrap();
    let mut s = subject(user(1));
    assert!(!authority.admits(&s));
    s.identities.push(membership);
    assert!(authority.admits(&s));
    s.group = group(9);
    s.identities.push(group(9));
    assert!(!authority.admits(&s));

    // Narrow the group choices while keeping the mandatory membership.
    let mut initial = original;
    initial.groups.exact.push(group(2));
    authority = Authority::new([initial.clone()]).unwrap();
    let mut filtered = AuthorityTerm {
        groups: exact(group(2)),
        ..initial.clone()
    };
    authority = narrowed(&authority, [filtered.clone()]).unwrap();
    let mut filtered_subject = Subject {
        group: group(2),
        ..subject(user(1))
    };
    assert!(!authority.admits(&filtered_subject));
    filtered_subject.identities.push(membership);
    assert!(authority.admits(&filtered_subject));

    filtered.required = Vec::new();
    assert!(narrowed(&authority, [filtered]).is_none());
    assert!(narrowed(&authority, [initial]).is_none());
}

#[test]
fn restriction_respects_domains_and_preserves_required_identities() {
    let mut parent = term(user(1));
    parent.owners.domains.push(USER_DOMAIN);
    parent.optional.domains.push(GROUP_DOMAIN);
    let authority = Authority::new([parent]).unwrap();
    let mut child = term(user(u32::MAX));
    child.required.push(group(8));

    let mut wrong_domain = child.clone();
    wrong_domain.owners = exact(group(u32::MAX));
    assert!(narrowed(&authority, [wrong_domain]).is_none());
    let authority = narrowed(&authority, [child.clone()]).unwrap();
    child.required = Vec::new();
    child.optional.exact.push(group(8));
    assert!(narrowed(&authority, [child]).is_none());
}

#[test]
fn giving_up_only_the_stronger_privilege_survives_restriction() {
    for (stronger, weaker) in [
        (Privileges::TRAVERSE_ANY, Privileges::LOOKUP_ANY),
        (Privileges::SET_ANY_OWNER, Privileges::TAKE_OWNERSHIP),
    ] {
        let mut t = AuthorityTerm {
            privileges: stronger,
            ..term(user(1))
        };
        let authority = Authority::new([t.clone()]).unwrap();
        t.privileges = weaker;
        let authority = narrowed(&authority, [t.clone()]).unwrap();
        assert!(authority.admits(&Subject {
            privileges: weaker,
            ..subject(user(1))
        }));
        t.privileges = stronger;
        assert!(narrowed(&authority, [t]).is_none());
    }
}

#[test]
fn bound_counts_distinct_terms_not_threads_and_never_partially_commits() {
    let mut broad = term(user(1));
    broad.owners.domains.push(USER_DOMAIN);
    let mut equivalent = broad.clone();
    equivalent.owners.exact.push(user(2));
    let authority = Authority::new(
        core::iter::repeat_n(broad.clone(), MAX_AUTHORITY_TERMS + 1).chain([equivalent]),
    )
    .unwrap();
    assert_eq!(authority.terms().len(), 1);
    let narrower = (0..u32::try_from(MAX_AUTHORITY_TERMS).unwrap()).map(|id| {
        let mut t = broad.clone();
        t.owners = exact(user(id));
        t
    });
    // Keep distinct terms even if another thread's broad term subsumes them.
    assert_eq!(
        Authority::new(narrower.clone().chain([broad.clone()])),
        Err(AuthorityError::TooManyTerms)
    );
    let authority = narrowed(&authority, narrower).unwrap();
    assert_eq!(authority.terms().len(), MAX_AUTHORITY_TERMS);
    let authority = narrowed(&authority, []).unwrap();
    assert!(!authority.admits(&subject(user(1))));
    assert!(narrowed(&authority, [broad]).is_none());
}

#[test]
fn over_domains_admits_any_principal_of_its_domains_only() {
    let authority =
        Authority::over_domains(USER_DOMAIN, GROUP_DOMAIN, Privileges::READ_ANY).unwrap();
    let mut s = subject(user(7));
    s.group = group(8);
    s.identities = vec![group(9)];
    s.privileges = Privileges::READ_ANY;
    assert!(authority.admits(&s));
    for wrong in [
        Subject {
            owner: group(7),
            ..s.clone()
        },
        Subject {
            group: user(8),
            ..s.clone()
        },
        Subject {
            identities: vec![user(9)],
            ..s.clone()
        },
        Subject {
            privileges: Privileges::all(),
            ..s.clone()
        },
    ] {
        assert!(!authority.admits(&wrong));
    }
}

mod process {
    use super::*;
    use crate::test_support::{TestBroker, TestBrokerBuilder};
    use crate::{BrokerError, BrokerProcess, CallerCredential, DeploymentSetting, PolicyEngine};
    use alloc::sync::Arc;
    use litebox_broker_protocol::process::{AllocateChildRequest, CpuTime, ProcessExitStatus};

    fn broker(root_terms: impl IntoIterator<Item = AuthorityTerm>) -> TestBroker {
        TestBrokerBuilder::new(
            PolicyEngine::default_deny().with_process_duplication_enabled(true),
            DeploymentSetting {
                root_authority: Authority::new(root_terms).unwrap(),
                file_service: crate::test_support::FILE_SERVICE,
            },
        )
        .build()
        .unwrap()
    }

    fn root(broker: &TestBroker) -> Arc<BrokerProcess> {
        let process = broker
            .create_process(CallerCredential::HostGuaranteed)
            .unwrap();
        process.complete_start().unwrap();
        process
    }

    #[test]
    fn subjects_are_private_and_rechecked_after_restriction() {
        let a = term(user(7));
        let broker = broker([a.clone(), term(user(8))]);
        let process = root(&broker);
        let other = root(&broker);
        let kept = process.create_subject(subject(user(7))).unwrap();
        let lost = process.create_subject(subject(user(8))).unwrap();
        assert_eq!(other.subject(lost), Err(BrokerError::UnknownObject));
        assert!(
            process
                .duplicate_object_references_to(&[kept], &other)
                .is_err()
        );

        let id = process.id();
        assert_eq!(
            process.restrict_authority(id, vec![a.clone(), term(user(9))]),
            Err(BrokerError::PolicyDenied)
        );
        let too_many = (0..=u32::try_from(MAX_AUTHORITY_TERMS).unwrap()).map(|id| {
            let mut t = a.clone();
            t.required.push(group(id));
            t
        });
        assert_eq!(
            process.restrict_authority(id, too_many.collect()),
            Err(BrokerError::ResourceExhausted)
        );
        assert!(process.subject(lost).is_ok());
        process.restrict_authority(id, vec![a]).unwrap();
        assert_eq!(process.subject(kept).map(|s| s.owner), Ok(user(7)));
        assert_eq!(process.subject(lost), Err(BrokerError::StaleSubject));
        assert_eq!(
            process.create_subject(subject(user(8))),
            Err(BrokerError::PolicyDenied)
        );
        assert!(other.create_subject(subject(user(8))).is_ok());
        process.close_object_reference(lost).unwrap();
        assert_eq!(process.subject(lost), Err(BrokerError::UnknownObject));
    }

    #[test]
    fn only_the_creator_restricts_a_pending_child_which_starts_with_its_authority() {
        let a = term(user(1));
        let broker = broker([a.clone(), term(user(2))]);
        let ancestor = root(&broker);
        let creator_id = ancestor
            .allocate_child_process(AllocateChildRequest::default())
            .unwrap()
            .process_id;
        let creator = ancestor.take_child_process(creator_id).unwrap();
        creator.complete_start().unwrap();
        creator
            .restrict_authority(creator.id(), vec![a.clone()])
            .unwrap();
        // A sibling's parent is the ancestor, but its creator is `creator`.
        let sibling_id = creator
            .allocate_child_process(AllocateChildRequest {
                sibling: true,
                ..AllocateChildRequest::default()
            })
            .unwrap()
            .process_id;
        assert_eq!(
            ancestor.restrict_authority(sibling_id, Vec::new()),
            Err(BrokerError::UnknownObject)
        );
        assert_eq!(
            creator.restrict_authority(sibling_id, vec![term(user(2))]),
            Err(BrokerError::PolicyDenied)
        );
        creator.restrict_authority(sibling_id, Vec::new()).unwrap();
        let sibling = creator.take_child_process(sibling_id).unwrap();
        assert_eq!(sibling.authority().terms(), []);
        assert_eq!(creator.authority().terms(), [a]);
        assert_eq!(
            creator.restrict_authority(sibling_id, Vec::new()),
            Err(BrokerError::UnknownObject)
        );
        assert!(ancestor.authority().admits(&subject(user(2))));
        // An unreaped child keeps no authority.
        creator
            .complete_exit(ProcessExitStatus::Exited { code: 0 }, CpuTime::default())
            .unwrap();
        assert_eq!(creator.authority().terms(), []);
    }

    #[test]
    fn each_pending_child_is_restricted_on_its_own() {
        let (a, b) = (term(user(1)), term(user(2)));
        let broker = broker([a.clone(), b.clone()]);
        let creator = root(&broker);
        let allocate = || {
            creator
                .allocate_child_process(AllocateChildRequest::default())
                .unwrap()
                .process_id
        };
        let (first_id, second_id) = (allocate(), allocate());
        creator
            .restrict_authority(first_id, vec![a.clone()])
            .unwrap();
        creator
            .restrict_authority(second_id, vec![b.clone()])
            .unwrap();
        assert_eq!(
            creator.restrict_authority(first_id, vec![b.clone()]),
            Err(BrokerError::PolicyDenied)
        );
        let first = creator.take_child_process(first_id).unwrap();
        assert_eq!(
            creator.restrict_authority(first_id, Vec::new()),
            Err(BrokerError::UnknownObject)
        );
        // The second child stays pending, and so restrictable by its creator only.
        first.complete_start().unwrap();
        assert_eq!(
            first.restrict_authority(second_id, Vec::new()),
            Err(BrokerError::UnknownObject)
        );
        let second = creator.take_child_process(second_id).unwrap();
        assert_eq!(first.authority().terms(), [a]);
        assert_eq!(second.authority().terms(), [b]);
        assert_eq!(creator.authority().terms().len(), 2);
    }
}
