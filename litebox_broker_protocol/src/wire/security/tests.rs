// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::vec::Vec;

use crate::fs::FileMode;
use crate::security::{
    ActAs, CredentialRef, DomainId, FileRights, MAX_BINDING, ModeDescriptor, Pattern, Principal,
    PrincipalSet, Privileges, SecurityCodecError, SecurityError, SlotSet, Subject, Term,
};
use crate::wire::{Decoder, Encoder, Wire, WireError};
use crate::{ProcessId, ThreadId};

const USERS: DomainId = DomainId(0);
const GROUPS: DomainId = DomainId(1);
const LIMIT: usize = 1 << 24;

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

#[test]
fn payloads_round_trip() {
    let set = groups([1, 5, 9]).union(&[Principal::new(USERS, 3)].into_iter().collect());
    let bytes = set.to_bytes().unwrap();
    assert_eq!(bytes.len(), set.encoded_len());
    assert_eq!(PrincipalSet::from_bytes(&bytes, LIMIT), Ok(set));
    let empty = PrincipalSet::new();
    assert_eq!(
        PrincipalSet::from_bytes(&empty.to_bytes().unwrap(), 4),
        Ok(empty)
    );

    let pattern = sample_term()
        .grantable
        .union(&Pattern::listed(USERS, [4, 2]));
    let bytes = pattern.to_bytes().unwrap();
    assert_eq!(bytes.len(), pattern.encoded_len());
    assert_eq!(Pattern::from_bytes(&bytes, LIMIT), Ok(pattern));

    let subject = sample_subject();
    let bytes = subject.to_bytes().unwrap();
    assert_eq!(bytes.len(), subject.encoded_len());
    assert_eq!(Subject::from_bytes(&bytes, LIMIT), Ok(subject));

    let term = sample_term();
    let bytes = term.to_bytes().unwrap();
    assert_eq!(bytes.len(), term.encoded_len());
    assert_eq!(Term::from_bytes(&bytes, bytes.len()), Ok(term));
}

#[test]
fn full_binding_round_trips_compactly() {
    let bound = u32::try_from(MAX_BINDING).unwrap();
    let term = Term {
        binding: groups(0..bound),
        grantable: Pattern::listed(GROUPS, 0..bound),
        ..Term::default()
    };
    let bytes = term.to_bytes().unwrap();
    // Three empty-or-one-domain patterns and one set, each four bytes per id.
    assert_eq!(
        bytes.len(),
        4 + 4 + (4 + 9 + 4 * MAX_BINDING) + (4 + 8 + 4 * MAX_BINDING) + 5
    );
    assert_eq!(Term::from_bytes(&bytes, LIMIT), Ok(term));
}

/// A Linux-shaped credential payload: a term with 4 owners, 4 groups, `n` supplementary groups
/// bound and grantable with the 4 gids, and 5 subjects each holding the `n` groups.
fn linux_credential_size(n: u32) -> usize {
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
    let term_bytes = term.to_bytes().unwrap();
    let subject_bytes = subject.to_bytes().unwrap();
    assert_eq!(Term::from_bytes(&term_bytes, LIMIT).as_ref(), Ok(&term));
    assert_eq!(
        Subject::from_bytes(&subject_bytes, LIMIT).as_ref(),
        Ok(&subject)
    );
    term_bytes.len() + 5 * subject_bytes.len()
}

#[test]
fn linux_credential_payload_sizes() {
    // 284 bytes plus 28 per supplementary group: 8 in the term (grantable and binding) and 4 in
    // each of the 5 subjects.
    assert_eq!(linux_credential_size(16), 732);
    assert_eq!(linux_credential_size(1_024), 28_956);
    assert_eq!(linux_credential_size(65_536), 1_835_292);
}

fn le(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

#[test]
fn set_decoding_refuses_non_canonical_and_hostile_input() {
    let decode = |bytes: &[u8]| PrincipalSet::from_bytes(bytes, LIMIT);
    assert_eq!(decode(&le(&[1, 1, 2, 3, 4])), Ok(groups([3, 4])));
    let cases: [(&[u32], SecurityCodecError); 8] = [
        (&[1, 1, 2, 4, 3], SecurityCodecError::NonCanonical),
        (&[1, 1, 2, 3, 3], SecurityCodecError::NonCanonical),
        (&[1, 1, 0], SecurityCodecError::NonCanonical),
        (&[2, 1, 1, 3, 0, 1, 4], SecurityCodecError::NonCanonical),
        (&[2, 1, 1, 3, 1, 1, 4], SecurityCodecError::NonCanonical),
        (&[1, 1, u32::MAX, 3], SecurityCodecError::Truncated),
        (&[u32::MAX, 1, 1, 3], SecurityCodecError::Truncated),
        (&[1, 1, 2, 3], SecurityCodecError::Truncated),
    ];
    for (words, error) in cases {
        assert_eq!(decode(&le(words)), Err(error), "{words:?}");
    }
    let mut trailing = le(&[1, 1, 1, 3]);
    trailing.push(0);
    assert_eq!(decode(&trailing), Err(SecurityCodecError::TrailingBytes));
    assert_eq!(
        PrincipalSet::from_bytes(&le(&[1, 1, 1, 3]), 15),
        Err(SecurityCodecError::TooLarge)
    );
}

#[test]
fn pattern_decoding_refuses_non_canonical_and_hostile_input() {
    let pattern = |domain: u32, kind: u8, ids: &[u32]| -> Vec<u8> {
        let mut bytes = le(&[1, domain]);
        bytes.push(kind);
        bytes.extend(le(&[u32::try_from(ids.len()).unwrap()]));
        bytes.extend(le(ids));
        bytes
    };
    let decode = |bytes: &[u8]| Pattern::from_bytes(bytes, LIMIT);
    assert_eq!(decode(&pattern(1, 1, &[])), Ok(Pattern::all_of(GROUPS)));
    assert_eq!(
        decode(&pattern(1, 1, &[2, 5])),
        Ok(Pattern::all_but(GROUPS, [2, 5]))
    );
    assert_eq!(
        decode(&pattern(1, 0, &[])),
        Err(SecurityCodecError::NonCanonical)
    );
    assert_eq!(
        decode(&pattern(1, 1, &[5, 2])),
        Err(SecurityCodecError::NonCanonical)
    );
    assert_eq!(
        decode(&pattern(1, 1, &[5, 5])),
        Err(SecurityCodecError::NonCanonical)
    );
    assert_eq!(
        decode(&pattern(1, 2, &[5])),
        Err(SecurityCodecError::InvalidValue)
    );
    let mut repeated = le(&[2, 1]);
    repeated.push(1);
    repeated.extend(le(&[0, 1]));
    repeated.push(0);
    repeated.extend(le(&[1, 3]));
    assert_eq!(decode(&repeated), Err(SecurityCodecError::NonCanonical));
}

#[test]
fn term_and_subject_decoding_refuse_what_the_model_refuses() {
    let unmapped = Term {
        owners: Pattern::all_of(DomainId::UNMAPPED),
        ..Term::default()
    };
    assert_eq!(
        Term::from_bytes(&unmapped.to_bytes().unwrap(), LIMIT),
        Err(SecurityCodecError::Refused(SecurityError::NamesUnmapped))
    );
    let bound = u32::try_from(MAX_BINDING).unwrap();
    let too_large = Term {
        binding: groups(0..=bound),
        ..Term::default()
    };
    assert_eq!(
        Term::from_bytes(&too_large.to_bytes().unwrap(), LIMIT),
        Err(SecurityCodecError::Refused(SecurityError::BindingTooLarge))
    );
    let subject = Subject::new(Principal::UNMAPPED, Principal::new(GROUPS, 1));
    assert_eq!(
        Subject::from_bytes(&subject.to_bytes().unwrap(), LIMIT),
        Err(SecurityCodecError::Refused(SecurityError::NamesUnmapped))
    );

    let mut bytes = sample_term().to_bytes().unwrap();
    let last = bytes.len() - 1;
    bytes[last] = 2;
    assert_eq!(
        Term::from_bytes(&bytes, LIMIT),
        Err(SecurityCodecError::InvalidValue)
    );
    let privileges = last - 4;
    bytes[privileges..last].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(
        Term::from_bytes(&bytes, LIMIT),
        Err(SecurityCodecError::InvalidValue)
    );
}

#[test]
fn every_truncation_is_refused() {
    let term = sample_term().to_bytes().unwrap();
    for len in 0..term.len() {
        assert!(Term::from_bytes(&term[..len], LIMIT).is_err(), "{len}");
    }
    let subject = sample_subject().to_bytes().unwrap();
    for len in 0..subject.len() {
        assert!(
            Subject::from_bytes(&subject[..len], LIMIT).is_err(),
            "{len}"
        );
    }
}
