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
    let choices = OwnerGroupChoices {
        owners: exact(owner),
        groups: exact(group(1)),
    };
    AuthorityTerm {
        object_access: choices.clone(),
        process_interaction: choices,
        ..AuthorityTerm::default()
    }
}

fn subject(owner: Principal) -> Subject {
    Subject {
        used_for: CredentialUse::ObjectAccess,
        owner,
        group: group(1),
        identities: Vec::new(),
        deny_only: Vec::new(),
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
    let choices = OwnerGroupChoices {
        owners: full_pattern(1),
        groups: full_pattern(2),
    };
    AuthorityTerm {
        object_access: choices.clone(),
        process_interaction: choices,
        required: full_principals(3),
        optional: full_pattern(4),
        deny_only: full_principals(5),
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
    Authority::new(terms).map(|authority| authority.terms().cloned().collect())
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
    term.object_access.owners.domains = vec![DomainId(1)];
    term.object_access.owners.exact = full_principals(1);
    term.object_access.owners.exact.push(principal(1, u32::MAX));
    assert_eq!(canonical([term]), Err(AuthorityError::SetTooLarge));
}

#[test]
fn terms_count_once_canonical() {
    let canonical_term = AuthorityTerm {
        object_access: OwnerGroupChoices {
            owners: PrincipalPattern {
                exact: Vec::new(),
                domains: vec![DomainId(1)],
            },
            groups: PrincipalPattern::default(),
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
        term.object_access.owners.exact = vec![principal(1, id), principal(1, id)];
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
        object_access: OwnerGroupChoices {
            owners: PrincipalPattern {
                exact: Vec::new(),
                domains: vec![DomainId(1)],
            },
            groups: PrincipalPattern::default(),
        },
        ..AuthorityTerm::default()
    };
    let mut overlap = valid.clone();
    overlap.object_access.owners.exact = vec![principal(1, 7)];
    overlap.deny_only = vec![principal(1, 7)];
    let mut required_overlap = valid.clone();
    required_overlap.required = vec![principal(2, 7)];
    required_overlap.optional.exact = vec![principal(2, 7)];
    required_overlap.deny_only = vec![principal(2, 7)];
    // No pattern matches here, and the deny-only list arrives unsorted.
    let mut required_deny_only = valid.clone();
    required_deny_only.required = vec![principal(2, 7)];
    required_deny_only.deny_only = vec![principal(2, 7), principal(2, 6)];
    let mut selected_deny_only = valid.clone();
    selected_deny_only.optional.exact = vec![principal(2, 9), principal(2, 7)];
    selected_deny_only.deny_only = vec![principal(2, 9)];
    let mut domain_deny_only = valid.clone();
    domain_deny_only.optional.domains = vec![DomainId(3), DomainId(5), DomainId(2)];
    domain_deny_only.deny_only = vec![principal(2, 1)];
    let mut unmapped = valid.clone();
    unmapped.optional.exact = vec![Principal::UNMAPPED];
    let mut unmapped_domain = valid.clone();
    unmapped_domain.process_interaction.groups.domains =
        vec![DomainId(3), DomainId(5), DomainId::UNMAPPED];
    let mut execute = valid.clone();
    execute.privileges = Privileges::EXECUTE_ANY | Privileges::TRAVERSE_ANY;
    let mut unknown = valid.clone();
    unknown.privileges = Privileges::from_bits_retain(1 << 31);
    for (invalid, error) in [
        (overlap, AuthorityError::DenyOnlyOverlap),
        (required_overlap, AuthorityError::DenyOnlyOverlap),
        (required_deny_only, AuthorityError::DenyOnlyOverlap),
        (selected_deny_only, AuthorityError::DenyOnlyOverlap),
        (domain_deny_only, AuthorityError::DenyOnlyOverlap),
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
fn uses_and_alternative_terms_do_not_combine() {
    let mut first = term(user(1));
    first.object_access.owners = exact(user(2));
    let second = AuthorityTerm {
        privileges: Privileges::WRITE_ANY,
        ..term(user(3))
    };
    let authority = Authority::new([first.clone(), second]).unwrap();
    let mut s = subject(user(2));
    assert!(authority.admits(&s));
    s.used_for = CredentialUse::ProcessInteraction;
    assert!(!authority.admits(&s));
    s.owner = user(1);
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
fn restriction_requires_both_uses_to_fit_one_parent_term() {
    let a = term(user(1));
    let b = term(user(2));
    let mut authority = Authority::new([a.clone(), b.clone()]).unwrap();
    let mixed = AuthorityTerm {
        object_access: a.object_access,
        process_interaction: b.process_interaction,
        ..AuthorityTerm::default()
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
    s.deny_only.push(Principal::UNMAPPED);
    assert!(authority.admits(&s));
    s.identities.push(Principal::UNMAPPED);
    assert!(!authority.admits(&s));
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
        deny_only: vec![group(9), group(8), group(9)],
        privileges: Privileges::TRAVERSE_ANY | Privileges::SET_ANY_OWNER,
        ..subject(user(1))
    };
    canonicalize_subject(&mut s);
    assert_eq!(s.identities, [group(2), group(3)]);
    assert_eq!(s.deny_only, [group(8), group(9)]);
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
fn owner_group_choice_is_not_a_membership_and_deny_only_is_not_optional() {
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

    // Narrow the group choices before moving the mandatory membership to deny-only.
    let mut initial = original;
    initial.object_access.groups.exact.push(group(2));
    initial.process_interaction.groups.exact.push(group(2));
    authority = Authority::new([initial.clone()]).unwrap();
    let mut filtered = AuthorityTerm {
        object_access: OwnerGroupChoices {
            groups: exact(group(2)),
            ..initial.object_access.clone()
        },
        process_interaction: OwnerGroupChoices {
            groups: exact(group(2)),
            ..initial.process_interaction.clone()
        },
        ..initial.clone()
    };
    filtered.required = Vec::new();
    filtered.deny_only.push(membership);
    authority.restrict([filtered.clone()]).unwrap();
    let mut filtered_subject = Subject {
        group: group(2),
        ..subject(user(1))
    };
    assert!(!authority.admits(&filtered_subject));
    filtered_subject.deny_only.push(membership);
    assert!(authority.admits(&filtered_subject));
    filtered_subject.identities.push(membership);
    assert!(!authority.admits(&filtered_subject));

    filtered.deny_only = Vec::new();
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
    parent.object_access.owners.domains.push(USER_DOMAIN);
    parent.optional.domains.push(GROUP_DOMAIN);
    let mut authority = Authority::new([parent]).unwrap();
    let mut child = term(user(u32::MAX));
    child.process_interaction.owners = exact(user(1));
    child.required.push(group(8));

    let mut wrong_domain = child.clone();
    wrong_domain.object_access.owners = exact(group(u32::MAX));
    assert_eq!(
        authority.restrict([wrong_domain]),
        Err(AuthorityError::NotRestriction)
    );
    authority.restrict([child.clone()]).unwrap();
    child.required = Vec::new();
    child.optional.exact.push(group(8));
    let before = authority.clone();
    assert_eq!(
        authority.restrict([child]),
        Err(AuthorityError::NotRestriction)
    );
    assert_eq!(authority, before);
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
        let mut authority = Authority::new([t.clone()]).unwrap();
        t.privileges = weaker;
        authority.restrict([t.clone()]).unwrap();
        assert!(authority.admits(&Subject {
            privileges: weaker,
            ..subject(user(1))
        }));
        t.privileges = stronger;
        assert_eq!(authority.restrict([t]), Err(AuthorityError::NotRestriction));
    }
}

#[test]
fn bound_counts_distinct_terms_not_threads_and_never_partially_commits() {
    let mut broad = term(user(1));
    broad.object_access.owners.domains.push(USER_DOMAIN);
    let mut equivalent = broad.clone();
    equivalent.object_access.owners.exact.push(user(2));
    let mut authority = Authority::new(
        core::iter::repeat_n(broad.clone(), MAX_AUTHORITY_TERMS + 1).chain([equivalent]),
    )
    .unwrap();
    assert_eq!(authority.terms().len(), 1);
    let before = authority.clone();
    let narrower = (0..u32::try_from(MAX_AUTHORITY_TERMS).unwrap()).map(|id| {
        let mut t = broad.clone();
        t.object_access.owners = exact(user(id));
        t
    });
    // Keep distinct terms even if another thread's broad term subsumes them.
    assert_eq!(
        authority.restrict(narrower.clone().chain([broad.clone()])),
        Err(AuthorityError::TooManyTerms)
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
