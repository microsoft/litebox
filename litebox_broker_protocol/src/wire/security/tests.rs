// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;

use crate::fs::FileMode;
use crate::security::{
    ActAs, Credential, CredentialRef, DomainId, FileRights, MAX_BINDING, MAX_CREDENTIAL_IDS,
    MAX_CREDENTIAL_SIZE, ModeDescriptor, Pattern, Principal, PrincipalSet, Privileges,
    SecurityCodecError, SecurityError, SlotSet, Subject, Term,
};
use crate::wire::{Decoder, Encoder, Wire, WireError};
use crate::{ProcessId, ThreadId};

const USERS: DomainId = DomainId(0);
const GROUPS: DomainId = DomainId(1);

fn groups(ids: impl IntoIterator<Item = u32>) -> PrincipalSet {
    ids.into_iter()
        .map(|id| Principal::new(GROUPS, id))
        .collect()
}

fn wire_bytes<T: Wire>(value: &T) -> Vec<u8> {
    let mut encoder = Encoder::default();
    value.encode(&mut encoder);
    assert!(encoder.bytes.len() <= T::MAX_SIZE);
    encoder.finish()
}

fn wire_decode<T: Wire>(bytes: &[u8]) -> Result<T, WireError> {
    let mut decoder = Decoder::new(bytes);
    let value = T::decode(&mut decoder)?;
    decoder.finish()?;
    Ok(value)
}

fn sample_term() -> Term {
    Term {
        owners: Pattern::principal(Principal::new(USERS, 1)),
        groups: Pattern::listed(GROUPS, [1, 2]),
        grantable: Pattern::all_but(GROUPS, [20]).union(&Pattern::all_of(DomainId(7))),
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
fn fixed_size_values_round_trip() {
    let act_as = ActAs {
        credential: CredentialRef::PendingChild(ProcessId(9)),
        slots: SlotSet::from_bits(0b101).unwrap(),
    };
    assert_eq!(wire_decode::<ActAs>(&wire_bytes(&act_as)), Ok(act_as));
    let thread = CredentialRef::Thread(ThreadId(3));
    assert_eq!(
        wire_decode::<CredentialRef>(&wire_bytes(&thread)),
        Ok(thread)
    );
    let descriptor = ModeDescriptor {
        owner: Principal::UNMAPPED,
        group: Principal::new(GROUPS, 5),
        mode: FileMode::SUPPORTED,
    };
    assert_eq!(
        wire_decode::<ModeDescriptor>(&wire_bytes(&descriptor)),
        Ok(descriptor)
    );
    let rights = FileRights::all();
    assert_eq!(wire_decode::<FileRights>(&wire_bytes(&rights)), Ok(rights));
    assert_eq!(
        wire_decode::<Privileges>(&wire_bytes(&Privileges::all())),
        Ok(Privileges::all())
    );
}

#[test]
fn fixed_size_values_refuse_unknown_values() {
    assert_eq!(wire_decode::<SlotSet>(&[0]), Err(WireError::InvalidTag));
    assert_eq!(
        wire_decode::<CredentialRef>(&[2, 0, 0, 0, 0]),
        Err(WireError::InvalidTag)
    );
    let mut descriptor = wire_bytes(&ModeDescriptor {
        owner: Principal::new(USERS, 1),
        group: Principal::new(GROUPS, 1),
        mode: FileMode::empty(),
    });
    let mode_offset = descriptor.len() - 2;
    descriptor[mode_offset..].copy_from_slice(&0o10000_u16.to_le_bytes());
    assert_eq!(
        wire_decode::<ModeDescriptor>(&descriptor),
        Err(WireError::InvalidTag)
    );
    let unknown_right = (FileRights::all().bits() << 1).to_le_bytes();
    assert_eq!(
        wire_decode::<FileRights>(&unknown_right),
        Err(WireError::InvalidTag)
    );
    let unknown_privilege = (Privileges::all().bits() + 1).to_le_bytes();
    assert_eq!(
        wire_decode::<Privileges>(&unknown_privilege),
        Err(WireError::InvalidTag)
    );
}

fn sample_credential() -> Credential {
    Credential {
        user: None,
        term: sample_term(),
        slots: alloc::vec![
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
    bytes.extend([0, 1]); // Elevation allowed; one slot.
    bytes.extend(le(&[USERS.0, 1, GROUPS.0, 1, 0, 0, 0, 0])); // The slot; no native data.
    bytes
}

fn minimal_credential() -> Credential {
    let owner = Principal::new(USERS, 1);
    let group = Principal::new(GROUPS, 1);
    Credential {
        user: None,
        term: Term {
            owners: Pattern::principal(owner),
            groups: Pattern::principal(group),
            ..Term::default()
        },
        slots: alloc::vec![Subject::new(owner, group)],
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
    with_user.term.grantable = with_user.term.grantable.union(&Pattern::principal(user));
    with_user.native.clear();
    let bytes = with_user.to_bytes().unwrap();
    assert_eq!(Credential::from_bytes(&bytes), Ok(with_user));

    assert_eq!(minimal_credential().to_bytes(), Ok(minimal_bytes()));
    assert_eq!(
        Credential::from_bytes(&minimal_bytes()),
        Ok(minimal_credential())
    );
}

/// A Linux-shaped credential: 4 owners, 4 groups, `n` supplementary groups bound and grantable
/// with the 4 gids, and 5 slots each holding the `n` groups.
fn linux_credential(n: u32) -> Credential {
    let supplementary = 1000..1000 + n;
    let term = Term {
        owners: Pattern::listed(USERS, 0..4),
        groups: Pattern::listed(GROUPS, 0..4),
        grantable: Pattern::listed(GROUPS, (0..4).chain(supplementary.clone())),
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
        slots: alloc::vec![subject; 5],
        native: Vec::new(),
    }
}

#[test]
fn linux_credentials_encode_each_group_list_once() {
    // 290 bytes plus 8 per supplementary group: the groups once alone (binding and the slots'
    // identities) and once with the gids (grantable). Owners and groups share the list 0..4.
    for n in [16, 1_024, 65_536] {
        let credential = linux_credential(n);
        let bytes = credential.to_bytes().unwrap();
        assert_eq!(bytes.len(), 290 + 8 * usize::try_from(n).unwrap());
        assert_eq!(Credential::from_bytes(&bytes).as_ref(), Ok(&credential));
    }
    assert!(linux_credential(65_536).encoded_len() < MAX_CREDENTIAL_SIZE as usize);
}

#[test]
fn full_binding_and_grantable_round_trip() {
    let bound = u32::try_from(MAX_BINDING).unwrap();
    let mut credential = minimal_credential();
    credential.term.binding = groups(0..bound);
    credential.term.grantable = Pattern::listed(GROUPS, 0..bound);
    credential.slots[0].identities = groups(0..bound);
    let bytes = credential.to_bytes().unwrap();
    assert_eq!(
        bytes.len(),
        minimal_bytes().len() + 4 + 4 * MAX_BINDING + 9 + 8 + 8
    );
    assert_eq!(Credential::from_bytes(&bytes), Ok(credential));
}

#[test]
fn decoding_refuses_non_canonical_tables() {
    let decode = |bytes: &[u8]| Credential::from_bytes(bytes);
    let with_table = |table: &[u32]| {
        let mut bytes = le(table);
        bytes.extend_from_slice(&minimal_bytes()[12..]);
        bytes
    };
    assert_eq!(decode(&with_table(&[1, 1, 1])), Ok(minimal_credential()));
    let cases: [(&[u32], SecurityCodecError); 7] = [
        // An unused list.
        (&[2, 1, 1, 1, 2], SecurityCodecError::NonCanonical),
        (&[2, 0, 1, 1], SecurityCodecError::NonCanonical),
        // A repeated list, and lists out of order.
        (&[2, 1, 1, 1, 1], SecurityCodecError::NonCanonical),
        (&[2, 1, 2, 1, 1], SecurityCodecError::NonCanonical),
        // Counts the payload cannot hold.
        (&[u32::MAX, 1, 1], SecurityCodecError::Truncated),
        (&[1, u32::MAX, 1], SecurityCodecError::Truncated),
        // No list for the owners' and groups' index.
        (&[0], SecurityCodecError::InvalidValue),
    ];
    for (table, error) in cases {
        assert_eq!(decode(&with_table(table)), Err(error), "{table:?}");
    }
    // Used lists whose ids are not strictly ascending.
    let mut credential = minimal_credential();
    credential.slots[0].identities = groups([2, 3]);
    credential.term.grantable = Pattern::listed(GROUPS, [2, 3]);
    let bytes = credential.to_bytes().unwrap();
    assert_eq!(bytes[12..24], le(&[2, 2, 3]));
    for ids in [[3, 2], [2, 2]] {
        let mut bytes = bytes.clone();
        bytes[16..24].copy_from_slice(&le(&ids));
        assert_eq!(decode(&bytes), Err(SecurityCodecError::NonCanonical));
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
        Err(SecurityCodecError::InvalidValue)
    );
    assert_eq!(
        with(OWNERS_KIND, &[2]),
        Err(SecurityCodecError::InvalidValue)
    );
    assert_eq!(with(USER_TAG, &[2]), Err(SecurityCodecError::InvalidValue));
    assert_eq!(
        with(PRIVILEGES, &le(&[u32::MAX])),
        Err(SecurityCodecError::InvalidValue)
    );
    assert_eq!(
        with(PRIVILEGES + 4, &[2]),
        Err(SecurityCodecError::InvalidValue)
    );
    // Owners listing no ids: the table holds [] and [1], and only owners use [].
    let mut empty_listed = le(&[2, 0, 1, 1]);
    empty_listed.extend_from_slice(&minimal_bytes()[12..]);
    empty_listed[GROUPS_LIST + 4..GROUPS_LIST + 8].copy_from_slice(&le(&[1]));
    empty_listed[OWNERS_LIST + 4..OWNERS_LIST + 8].copy_from_slice(&le(&[0]));
    assert_eq!(decode(&empty_listed), Err(SecurityCodecError::NonCanonical));
    // Domains repeated within a pattern.
    let mut repeated = minimal_bytes();
    let owners = [
        le(&[2, 0]),
        alloc::vec![0],
        le(&[0, 0]),
        alloc::vec![0],
        le(&[0]),
    ];
    repeated.splice(13..26, owners.concat());
    assert_eq!(decode(&repeated), Err(SecurityCodecError::NonCanonical));

    let mut trailing = minimal_bytes();
    trailing.push(0);
    assert_eq!(decode(&trailing), Err(SecurityCodecError::TrailingBytes));
    let too_large = alloc::vec![0; MAX_CREDENTIAL_SIZE as usize + 1];
    assert_eq!(decode(&too_large), Err(SecurityCodecError::TooLarge));
}

#[test]
fn decoding_refuses_what_the_model_refuses() {
    let refused = |credential: &Credential| {
        Credential::from_bytes(&credential.to_bytes().unwrap()).unwrap_err()
    };
    let mut no_slot = minimal_credential();
    no_slot.slots.clear();
    assert_eq!(
        refused(&no_slot),
        SecurityCodecError::Refused(SecurityError::SlotCount)
    );
    let mut unmapped = minimal_credential();
    unmapped.term.grantable = Pattern::all_of(DomainId::UNMAPPED);
    assert_eq!(
        refused(&unmapped),
        SecurityCodecError::Refused(SecurityError::NamesUnmapped)
    );
    let mut not_admitted = minimal_credential();
    not_admitted.slots[0].group = Principal::new(GROUPS, 2);
    assert_eq!(
        refused(&not_admitted),
        SecurityCodecError::Refused(SecurityError::NotAdmitted)
    );
}

#[test]
fn decoding_stops_before_expanding_past_the_id_bound() {
    // One list of 65,536 ids, used by grantable in 21 domains: 1,376,256 ids from 256 KiB.
    let len = u32::try_from(MAX_BINDING).unwrap();
    let domains = u32::try_from(MAX_CREDENTIAL_IDS / MAX_BINDING + 1).unwrap();
    let mut bytes = le(&[1, len]);
    bytes.extend(le(&(0..len).collect::<Vec<_>>()));
    bytes.push(0);
    bytes.extend(le(&[0, 0, domains]));
    for domain in 0..domains {
        bytes.extend(le(&[domain]));
        bytes.push(0);
        bytes.extend(le(&[0]));
    }
    // The payload ends here, so a decoder that read on would report truncation instead.
    assert_eq!(
        Credential::from_bytes(&bytes),
        Err(SecurityCodecError::Refused(
            SecurityError::CredentialTooLarge
        ))
    );
}

#[test]
fn encoding_refuses_what_does_not_fit() {
    let mut credential = minimal_credential();
    credential.term.grantable = Pattern::all_of(GROUPS);
    credential.slots = (0..8)
        .map(|slot| Subject {
            identities: groups(slot * 40_000..(slot + 1) * 40_000),
            ..minimal_credential().slots[0].clone()
        })
        .collect();
    assert_eq!(credential.to_bytes(), Err(SecurityCodecError::TooLarge));
    credential.slots = alloc::vec![minimal_credential().slots[0].clone(); 256];
    assert_eq!(
        credential.to_bytes(),
        Err(SecurityCodecError::Refused(SecurityError::SlotCount))
    );
}

#[test]
fn every_truncation_is_refused() {
    let bytes = sample_credential().to_bytes().unwrap();
    for len in 0..bytes.len() {
        assert!(Credential::from_bytes(&bytes[..len]).is_err(), "{len}");
    }
}
