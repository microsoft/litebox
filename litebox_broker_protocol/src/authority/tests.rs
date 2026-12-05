// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec;
use alloc::vec::Vec;

use super::*;

const USER_DOMAIN: DomainId = DomainId(1);

fn principal(domain: u32, id: u32) -> Principal {
    Principal {
        domain: DomainId(domain),
        id: PrincipalId(id),
    }
}

fn full_principals(domain: u32) -> SortedSet<Principal> {
    SortedSet::try_from_iter(
        (0..MAX_SET_PRINCIPALS).map(|id| principal(domain, u32::try_from(id).unwrap())),
    )
    .unwrap()
}

/// Wildcards that cover none of the domains [`full_term`] names exactly.
fn full_selector(domain: u32) -> PrincipalSelector {
    PrincipalSelector {
        exact: full_principals(domain),
        domains: SortedSet::try_from_iter((100..).take(MAX_SET_DOMAINS).map(DomainId)).unwrap(),
    }
}

/// A valid canonical term with every set at its ceiling.
fn full_term(variant: u32) -> Term {
    let slots = Slots {
        owners: full_selector(1),
        groups: full_selector(2),
    };
    Term {
        access: slots.clone(),
        identity: slots,
        required: full_principals(3),
        optional: full_selector(4),
        deny_only: full_principals(5),
        privileges: Privileges::from_bits(variant << 5).unwrap(),
    }
}

/// Distinct valid canonical terms.
fn small_term(variant: u32) -> Term {
    Term {
        privileges: Privileges::from_bits(variant << 5).unwrap(),
        ..Term::default()
    }
}

#[test]
fn ceilings_bound_terms_and_sets() {
    let terms: Vec<Term> = (0..MAX_AUTHORITY_TERMS)
        .map(|index| full_term(u32::try_from(index).unwrap()))
        .collect();
    assert_eq!(canonical_terms(terms.clone()), Ok(terms));

    let terms: Vec<Term> = (0..=MAX_AUTHORITY_TERMS)
        .map(|index| small_term(u32::try_from(index).unwrap()))
        .collect();
    assert_eq!(canonical_terms(terms), Err(TermsError::TooManyTerms));
    // Repeats do not count against the ceiling.
    let repeated = vec![Term::default(); MAX_AUTHORITY_TERMS + 1];
    assert_eq!(canonical_terms(repeated), Ok(vec![Term::default()]));

    let mut term = Term::default();
    term.identity.groups.domains =
        SortedSet::try_from_iter((1..).take(MAX_SET_DOMAINS + 1).map(DomainId)).unwrap();
    assert!(!term.within_size_limits());
    assert_eq!(canonical_terms([term]), Err(TermsError::SetTooLarge));
    let mut term = full_term(0);
    term.required.try_insert(principal(3, u32::MAX)).unwrap();
    assert_eq!(canonical_terms([term]), Err(TermsError::SetTooLarge));
    // Limits apply as given, even to exact principals a wildcard covers.
    let mut term = Term::default();
    term.access.owners.domains = SortedSet::from([USER_DOMAIN]);
    term.access.owners.exact = full_principals(1);
    term.access
        .owners
        .exact
        .try_insert(principal(1, u32::MAX))
        .unwrap();
    assert_eq!(canonical_terms([term]), Err(TermsError::SetTooLarge));

    let mut subject = Subject {
        scope: Scope::Identity,
        owner: principal(1, 0),
        group: principal(2, 0),
        identities: full_principals(2),
        deny_only: full_principals(3),
        privileges: Privileges::all(),
    };
    assert!(subject.within_size_limits());
    subject.deny_only.try_insert(principal(4, 0)).unwrap();
    assert!(!subject.within_size_limits());
}

#[test]
fn terms_count_once_canonical() {
    let canonical = Term {
        access: Slots {
            owners: PrincipalSelector {
                exact: SortedSet::new(),
                domains: SortedSet::from([USER_DOMAIN]),
            },
            groups: PrincipalSelector::default(),
        },
        required: SortedSet::from([principal(2, 5)]),
        optional: PrincipalSelector {
            exact: SortedSet::from([principal(2, 6)]),
            domains: SortedSet::new(),
        },
        privileges: Privileges::LOOKUP_ANY | Privileges::TRAVERSE_ANY,
        ..Term::default()
    };
    // Each differs only in what the rest of the term already implies.
    let redundant = (0..=u32::try_from(MAX_AUTHORITY_TERMS).unwrap()).map(|id| {
        let mut term = canonical.clone();
        term.access.owners.exact = SortedSet::from([principal(1, id)]);
        term.optional.exact.try_insert(principal(2, 5)).unwrap();
        term.privileges = Privileges::TRAVERSE_ANY;
        term
    });
    assert_eq!(canonical_terms(redundant), Ok(vec![canonical]));
}

#[test]
fn invalid_terms_are_not_normalized_away() {
    let valid = Term {
        access: Slots {
            owners: PrincipalSelector {
                exact: SortedSet::new(),
                domains: SortedSet::from([USER_DOMAIN]),
            },
            groups: PrincipalSelector::default(),
        },
        ..Term::default()
    };
    let mut overlap = valid.clone();
    overlap.access.owners.exact = SortedSet::from([principal(1, 7)]);
    overlap.deny_only = SortedSet::from([principal(1, 7)]);
    let mut required_overlap = valid.clone();
    required_overlap.required = SortedSet::from([principal(2, 7)]);
    required_overlap.optional.exact = SortedSet::from([principal(2, 7)]);
    required_overlap.deny_only = SortedSet::from([principal(2, 7)]);
    let mut unmapped = valid.clone();
    unmapped.optional.exact = SortedSet::from([Principal::UNMAPPED]);
    let mut unmapped_domain = valid.clone();
    unmapped_domain.identity.groups.domains = SortedSet::from([DomainId::UNMAPPED]);
    let mut execute = valid.clone();
    execute.privileges = Privileges::EXECUTE_ANY | Privileges::TRAVERSE_ANY;
    let mut unknown = valid.clone();
    unknown.privileges = Privileges::from_bits_retain(1 << 31);
    for (invalid, error) in [
        (overlap, TermsError::DenyOnlyOverlap),
        (required_overlap, TermsError::DenyOnlyOverlap),
        (unmapped, TermsError::UnmappedPrincipal),
        (unmapped_domain, TermsError::UnmappedPrincipal),
        (execute, TermsError::InvalidPrivileges),
        (unknown, TermsError::InvalidPrivileges),
    ] {
        // Valid repeats fill the ceiling, then the invalid term follows.
        let mut terms = vec![valid.clone(); MAX_AUTHORITY_TERMS];
        terms.push(invalid);
        assert_eq!(canonical_terms(terms), Err(error));
    }
}
