// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use litebox_broker_protocol::authority::sorted_set::SortedSet;
use litebox_broker_protocol::authority::{DomainId, MAX_AUTHORITY_TERMS, PrincipalId, Privileges};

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

fn exact(p: Principal) -> PrincipalSelector {
    PrincipalSelector {
        exact: [p].into(),
        ..PrincipalSelector::default()
    }
}

fn term(owner: Principal) -> Term {
    let slots = Slots {
        owners: exact(owner),
        groups: exact(group(1)),
    };
    Term {
        access: slots.clone(),
        identity: slots,
        ..Term::default()
    }
}

fn subject(owner: Principal) -> Subject {
    Subject {
        scope: Scope::Access,
        owner,
        group: group(1),
        identities: SortedSet::new(),
        deny_only: SortedSet::new(),
        privileges: Privileges::empty(),
    }
}

#[test]
fn scopes_and_alternative_terms_do_not_combine() {
    let mut first = term(user(1));
    first.access.owners = exact(user(2));
    let second = Term {
        privileges: Privileges::SIGNAL_ANY,
        ..term(user(3))
    };
    let authority = Authority::new([first.clone(), second]).unwrap();
    let mut s = subject(user(2));
    assert!(authority.admits(&s));
    s.scope = Scope::Identity;
    assert!(!authority.admits(&s));
    s.owner = user(1);
    assert!(authority.admits(&s));
    s.privileges = Privileges::SIGNAL_ANY;
    assert!(!authority.admits(&s));
    s.owner = user(3);
    assert!(authority.admits(&s));

    first.privileges = Privileges::SIGNAL_ANY;
    assert!(
        !Authority::new([first])
            .unwrap()
            .is_restriction_of(&authority)
    );
}

#[test]
fn restriction_requires_both_scopes_to_fit_one_parent_term() {
    let a = term(user(1));
    let b = term(user(2));
    let mut authority = Authority::new([a.clone(), b.clone()]).unwrap();
    let mixed = Term {
        access: a.access,
        identity: b.identity,
        ..Term::default()
    };
    assert_eq!(
        authority.restrict([mixed]),
        Err(AuthorityError::NotRestriction)
    );
}

#[test]
fn unmapped_deny_only_principal_does_not_confer_membership() {
    let authority = Authority::new([term(user(1))]).unwrap();
    let mut s = subject(user(1));
    s.deny_only.try_insert(Principal::UNMAPPED).unwrap();
    assert!(authority.admits(&s));
    s.identities.try_insert(Principal::UNMAPPED).unwrap();
    assert!(!authority.admits(&s));
}

#[test]
fn slot_is_not_a_membership_and_deny_only_is_not_optional() {
    let membership = group(1); // Also the primary group.
    let original = Term {
        required: [membership].into(),
        optional: exact(group(9)),
        ..term(user(1))
    };
    let mut authority = Authority::new([original.clone()]).unwrap();
    let mut s = subject(user(1));
    assert!(!authority.admits(&s));
    s.identities.try_insert(membership).unwrap();
    assert!(authority.admits(&s));
    s.group = group(9);
    s.identities.try_insert(group(9)).unwrap();
    assert!(!authority.admits(&s));

    // Narrow the group slot before moving the mandatory membership to deny-only.
    let mut initial = original;
    initial.access.groups.exact.try_insert(group(2)).unwrap();
    initial.identity.groups.exact.try_insert(group(2)).unwrap();
    authority = Authority::new([initial.clone()]).unwrap();
    let mut filtered = Term {
        access: Slots {
            groups: exact(group(2)),
            ..initial.access.clone()
        },
        identity: Slots {
            groups: exact(group(2)),
            ..initial.identity.clone()
        },
        ..initial.clone()
    };
    filtered.required = SortedSet::new();
    filtered.deny_only.try_insert(membership).unwrap();
    authority.restrict([filtered.clone()]).unwrap();
    let mut filtered_subject = Subject {
        group: group(2),
        ..subject(user(1))
    };
    assert!(!authority.admits(&filtered_subject));
    filtered_subject.deny_only.try_insert(membership).unwrap();
    assert!(authority.admits(&filtered_subject));
    filtered_subject.identities.try_insert(membership).unwrap();
    assert!(!authority.admits(&filtered_subject));

    filtered.deny_only = SortedSet::new();
    assert_eq!(
        authority.restrict([filtered]),
        Err(AuthorityError::NotRestriction)
    );
    assert_eq!(
        authority.restrict([initial]),
        Err(AuthorityError::NotRestriction)
    );
}

#[test]
fn restriction_respects_domains_and_preserves_required_identities() {
    let mut parent = term(user(1));
    parent
        .access
        .owners
        .domains
        .try_insert(USER_DOMAIN)
        .unwrap();
    parent.optional.domains.try_insert(GROUP_DOMAIN).unwrap();
    let mut authority = Authority::new([parent]).unwrap();
    let mut child = term(user(u32::MAX));
    child.identity.owners = exact(user(1));
    child.required.try_insert(group(8)).unwrap();

    let mut wrong_domain = child.clone();
    wrong_domain.access.owners = exact(group(u32::MAX));
    assert_eq!(
        authority.restrict([wrong_domain]),
        Err(AuthorityError::NotRestriction)
    );
    authority.restrict([child.clone()]).unwrap();
    child.required = SortedSet::new();
    child.optional.exact.try_insert(group(8)).unwrap();
    let before = authority.clone();
    assert_eq!(
        authority.restrict([child]),
        Err(AuthorityError::NotRestriction)
    );
    assert_eq!(authority, before);
}

#[test]
fn invalid_terms_are_rejected_even_on_initial_assignment() {
    let mut t = term(user(1));
    t.identity.owners.domains.try_insert(GROUP_DOMAIN).unwrap();
    t.deny_only.try_insert(group(77)).unwrap();
    assert_eq!(
        Authority::new([t]),
        Err(AuthorityError::InvalidTerms(TermsError::DenyOnlyOverlap))
    );

    let mut t = term(user(1));
    t.optional.domains.try_insert(DomainId::UNMAPPED).unwrap();
    assert_eq!(
        Authority::new([t]),
        Err(AuthorityError::InvalidTerms(TermsError::UnmappedPrincipal))
    );

    for privileges in [
        Privileges::EXECUTE_ANY,
        Privileges::from_bits_retain(1 << 31),
    ] {
        let t = Term {
            privileges,
            ..term(user(1))
        };
        assert_eq!(
            Authority::new([t]),
            Err(AuthorityError::InvalidTerms(TermsError::InvalidPrivileges))
        );
    }
}

#[test]
fn narrower_directory_search_survives_restriction() {
    let mut t = Term {
        privileges: Privileges::TRAVERSE_ANY,
        ..term(user(1))
    };
    let mut authority = Authority::new([t.clone()]).unwrap();
    t.privileges = Privileges::LOOKUP_ANY;
    authority.restrict([t.clone()]).unwrap();
    assert!(authority.admits(&Subject {
        privileges: Privileges::LOOKUP_ANY,
        ..subject(user(1))
    }));
    t.privileges = Privileges::TRAVERSE_ANY;
    assert_eq!(authority.restrict([t]), Err(AuthorityError::NotRestriction));
}

#[test]
fn bound_counts_distinct_terms_not_threads_and_never_partially_commits() {
    let mut broad = term(user(1));
    broad.access.owners.domains.try_insert(USER_DOMAIN).unwrap();
    let mut equivalent = broad.clone();
    equivalent.access.owners.exact.try_insert(user(2)).unwrap();
    let mut authority = Authority::new(
        core::iter::repeat_n(broad.clone(), MAX_AUTHORITY_TERMS + 1).chain([equivalent]),
    )
    .unwrap();
    assert_eq!(authority.terms().len(), 1);
    let before = authority.clone();
    let narrower = (0..u32::try_from(MAX_AUTHORITY_TERMS).unwrap()).map(|id| {
        let mut t = broad.clone();
        t.access.owners = exact(user(id));
        t
    });
    // Keep distinct terms even if another thread's broad term subsumes them.
    assert_eq!(
        authority.restrict(narrower.clone().chain([broad.clone()])),
        Err(AuthorityError::InvalidTerms(TermsError::TooManyTerms))
    );
    assert_eq!(authority, before);
    authority.restrict(narrower).unwrap();
    assert_eq!(authority.terms().len(), MAX_AUTHORITY_TERMS);
    authority.restrict([]).unwrap();
    assert!(!authority.admits(&subject(user(1))));
    assert_eq!(
        authority.restrict([broad]),
        Err(AuthorityError::NotRestriction)
    );
}
