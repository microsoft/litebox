// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;

use crate::security::{
    Credential, CredentialCodecError, DomainId, MAX_CREDENTIAL_SIZE, Principal, PrincipalList,
    PrincipalSet, Privileges, SecurityError, Subject, SubjectSet, Term,
};
use crate::wire::{Decoder, Wire, WireError};

const USERS: DomainId = DomainId(0);
const GROUPS: DomainId = DomainId(1);

fn groups(ids: impl IntoIterator<Item = u32>) -> PrincipalList {
    ids.into_iter()
        .map(|id| Principal::new(GROUPS, id))
        .collect()
}

fn wire_decode<T: Wire>(bytes: &[u8]) -> Result<T, WireError> {
    let mut decoder = Decoder::new(bytes);
    let value = T::decode(&mut decoder)?;
    decoder.finish()?;
    Ok(value)
}

fn sample_term() -> Term {
    Term {
        owners: PrincipalSet::principal(Principal::new(USERS, 1)),
        groups: PrincipalSet::listed(GROUPS, [1, 2]),
        grantable: PrincipalSet::all_but(GROUPS, [20]).union(&PrincipalSet::all_of(DomainId(7))),
        binding: groups([10, 20]),
        privileges: Privileges::READ_ANY | Privileges::MANAGE_VIEWS,
        no_elevation: true,
    }
}

fn sample_subject() -> Subject {
    Subject {
        identities: groups([10, 11]),
        deny_only: groups([20]),
        privileges: Privileges::READ_ANY,
        ..Subject::new(Principal::new(USERS, 1), Principal::new(GROUPS, 1))
    }
}

#[test]
fn decoding_refuses_an_empty_subject_set() {
    assert_eq!(wire_decode::<SubjectSet>(&[0]), Err(WireError::InvalidTag));
}

fn sample_credential() -> Credential {
    Credential {
        user: None,
        term: sample_term(),
        subjects: alloc::vec![
            sample_subject(),
            Subject {
                privileges: Privileges::empty(),
                ..sample_subject()
            },
        ],
        native: alloc::vec![1, 2, 3],
    }
}

fn le(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// The encoding of [`minimal_credential`], built by hand from the layout.
fn minimal_bytes() -> Vec<u8> {
    let mut bytes = le(&[1, 1, 1]); // One list: [1].
    bytes.push(0); // No user.
    for domain in [USERS.0, GROUPS.0] {
        bytes.extend(le(&[1, domain])); // Owners, then groups: listed [1].
        bytes.push(0);
        bytes.extend(le(&[0]));
    }
    bytes.extend(le(&[0, 0, 0])); // No grantable, no binding, no privileges.
    bytes.extend([0, 1]); // Elevation allowed; one subject.
    bytes.extend(le(&[USERS.0, 1, GROUPS.0, 1, 0, 0, 0, 0])); // The subject; no native data.
    bytes
}

fn minimal_credential() -> Credential {
    let owner = Principal::new(USERS, 1);
    let group = Principal::new(GROUPS, 1);
    Credential {
        user: None,
        term: Term {
            owners: PrincipalSet::principal(owner),
            groups: PrincipalSet::principal(group),
            ..Term::default()
        },
        subjects: alloc::vec![Subject::new(owner, group)],
        native: Vec::new(),
    }
}

// Offsets in `minimal_bytes`.
const OWNERS_KIND: usize = 21;
const OWNERS_LIST: usize = 22;
const GROUPS_LIST: usize = 35;
const USER_TAG: usize = 12;
const PRIVILEGES: usize = 47;

#[test]
fn credentials_round_trip() {
    let credential = sample_credential();
    let bytes = credential.to_bytes().unwrap();
    assert_eq!(bytes.len(), credential.encoded_len());
    assert_eq!(Credential::from_bytes(&bytes), Ok(credential.clone()));

    let mut with_user = credential;
    let user = Principal::new(USERS, 1);
    with_user.user = Some(user);
    with_user.term.grantable = with_user
        .term
        .grantable
        .union(&PrincipalSet::principal(user));
    with_user.native.clear();
    let bytes = with_user.to_bytes().unwrap();
    assert_eq!(bytes.len(), with_user.encoded_len());
    assert_eq!(Credential::from_bytes(&bytes), Ok(with_user));

    assert_eq!(minimal_credential().to_bytes(), Ok(minimal_bytes()));
    assert_eq!(
        Credential::from_bytes(&minimal_bytes()),
        Ok(minimal_credential())
    );
}

/// A Linux-shaped credential: 4 owners, 4 groups, `n` supplementary groups bound and grantable
/// with the 4 gids, and 5 subjects each holding the `n` groups.
fn linux_credential(n: u32) -> Credential {
    let supplementary = 1000..1000 + n;
    let term = Term {
        owners: PrincipalSet::listed(USERS, 0..4),
        groups: PrincipalSet::listed(GROUPS, 0..4),
        grantable: PrincipalSet::listed(GROUPS, (0..4).chain(supplementary.clone())),
        binding: groups(supplementary.clone()),
        privileges: Privileges::empty(),
        no_elevation: false,
    };
    let subject = Subject {
        identities: groups(supplementary),
        ..Subject::new(Principal::new(USERS, 0), Principal::new(GROUPS, 0))
    };
    Credential {
        user: None,
        term,
        subjects: alloc::vec![subject; 5],
        native: Vec::new(),
    }
}

#[test]
fn linux_credentials_encode_each_group_list_once() {
    // 290 bytes plus 8 per supplementary group: the groups once alone (binding and the subjects'
    // identities) and once with the gids (grantable). Owners and groups share the list 0..4.
    for n in [16, 65_536] {
        let credential = linux_credential(n);
        let bytes = credential.to_bytes().unwrap();
        assert_eq!(bytes.len(), 290 + 8 * usize::try_from(n).unwrap());
        assert_eq!(Credential::from_bytes(&bytes).as_ref(), Ok(&credential));
    }
}

#[test]
fn decoding_refuses_non_canonical_tables() {
    let decode = |bytes: &[u8]| Credential::from_bytes(bytes);
    let with_table = |table: &[u32]| {
        let mut bytes = le(table);
        bytes.extend_from_slice(&minimal_bytes()[12..]);
        bytes
    };
    let tables: [&[u32]; 3] = [
        // An unused list.
        &[2, 1, 1, 1, 2],
        // Counts the payload cannot hold.
        &[u32::MAX, 1, 1],
        &[1, u32::MAX, 1],
    ];
    for table in tables {
        assert_eq!(
            decode(&with_table(table)),
            Err(CredentialCodecError::Malformed),
            "{table:?}"
        );
    }
    // Two used lists, then the same lists repeated or out of order.
    let mut credential = minimal_credential();
    let group = Principal::new(GROUPS, 2);
    credential.term.groups = PrincipalSet::principal(group);
    credential.subjects[0].group = group;
    let bytes = credential.to_bytes().unwrap();
    assert_eq!(bytes[..20], le(&[2, 1, 1, 1, 2]));
    assert_eq!(decode(&bytes), Ok(credential));
    for table in [[2, 1, 2, 1, 1], [2, 1, 1, 1, 1]] {
        let mut bytes = bytes.clone();
        bytes[..20].copy_from_slice(&le(&table));
        assert_eq!(
            decode(&bytes),
            Err(CredentialCodecError::Malformed),
            "{table:?}"
        );
    }
    // A used id list whose ids are not strictly ascending, in a set and in a list.
    let mut in_set = minimal_credential();
    in_set.term.grantable = PrincipalSet::listed(GROUPS, [2, 3]);
    let mut in_list = minimal_credential();
    in_list.subjects[0].deny_only = groups([2, 3]);
    for credential in [in_set, in_list] {
        let bytes = credential.to_bytes().unwrap();
        assert_eq!(bytes[12..24], le(&[2, 2, 3]));
        for ids in [[3, 2], [2, 2]] {
            let mut bytes = bytes.clone();
            bytes[16..24].copy_from_slice(&le(&ids));
            assert_eq!(decode(&bytes), Err(CredentialCodecError::Malformed));
        }
    }
}

#[test]
fn decoding_refuses_non_canonical_and_invalid_values() {
    let decode = |bytes: &[u8]| Credential::from_bytes(bytes);
    let with = |offset: usize, value: &[u8]| {
        let mut bytes = minimal_bytes();
        bytes[offset..offset + value.len()].copy_from_slice(value);
        decode(&bytes)
    };
    assert_eq!(
        with(OWNERS_LIST, &le(&[1])),
        Err(CredentialCodecError::Malformed)
    );
    assert_eq!(
        with(OWNERS_KIND, &[2]),
        Err(CredentialCodecError::Malformed)
    );
    assert_eq!(with(USER_TAG, &[2]), Err(CredentialCodecError::Malformed));
    assert_eq!(
        with(PRIVILEGES, &le(&[u32::MAX])),
        Err(CredentialCodecError::Malformed)
    );
    assert_eq!(
        with(PRIVILEGES + 4, &[2]),
        Err(CredentialCodecError::Malformed)
    );
    // Owners listing no ids: the table holds [] and [1], and only owners use [].
    let mut empty_listed = le(&[2, 0, 1, 1]);
    empty_listed.extend_from_slice(&minimal_bytes()[12..]);
    empty_listed[GROUPS_LIST + 4..GROUPS_LIST + 8].copy_from_slice(&le(&[1]));
    empty_listed[OWNERS_LIST + 4..OWNERS_LIST + 8].copy_from_slice(&le(&[0]));
    assert_eq!(decode(&empty_listed), Err(CredentialCodecError::Malformed));
    // Domains repeated within a set.
    let mut repeated = minimal_bytes();
    let owners = [
        le(&[2, 0]),
        alloc::vec![0],
        le(&[0, 0]),
        alloc::vec![0],
        le(&[0]),
    ];
    repeated.splice(13..26, owners.concat());
    assert_eq!(decode(&repeated), Err(CredentialCodecError::Malformed));

    let mut trailing = minimal_bytes();
    trailing.push(0);
    assert_eq!(decode(&trailing), Err(CredentialCodecError::Malformed));
    let too_large = alloc::vec![0; MAX_CREDENTIAL_SIZE as usize + 1];
    assert_eq!(
        decode(&too_large),
        Err(CredentialCodecError::Refused(
            SecurityError::CredentialTooLarge
        ))
    );
}

#[test]
fn decoding_refuses_what_the_model_refuses() {
    let mut not_admitted = minimal_credential();
    not_admitted.subjects[0].group = Principal::new(GROUPS, 2);
    assert_eq!(
        Credential::from_bytes(&not_admitted.to_bytes().unwrap()),
        Err(CredentialCodecError::Refused(SecurityError::NotAdmitted))
    );
}

#[test]
fn every_truncation_is_refused() {
    let bytes = sample_credential().to_bytes().unwrap();
    for len in 0..bytes.len() {
        assert!(Credential::from_bytes(&bytes[..len]).is_err(), "{len}");
    }
}
