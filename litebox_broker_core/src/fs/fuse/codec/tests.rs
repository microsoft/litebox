// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use alloc::vec;

struct Local;

impl Session for Local {
    fn exchange(&self, request: &[u8]) -> Result<Vec<u8>, TransportError> {
        Ok(process(request))
    }
}

struct Answer(Vec<u8>);

impl Session for Answer {
    fn exchange(&self, _: &[u8]) -> Result<Vec<u8>, TransportError> {
        Ok(self.0.clone())
    }
}

#[test]
fn only_bounded_tagged_snapshots_are_accepted() {
    assert_eq!(process(&[]), [0]);
    assert_eq!(process(&[9; 17]), [0]); // obsolete frame grant
    assert_eq!(process(&vec![LINK; MAX_METADATA + 2]), [0]);
    let raw = [0; abi::OPEN_OUT_SIZE];
    let wrong_type = Answer(project(WRITE, &raw));
    assert!(matches!(
        Decoder::default().parse(Opcode::Open, &raw, Some(&wrong_type)),
        Err(Error::Io)
    ));
}

#[test]
fn malformed_server_response_does_not_poison_the_next_exchange() {
    let session = Local;
    let mut decoder = Decoder::default();
    assert!(matches!(
        decoder.parse(Opcode::Open, &[0; 8], Some(&session)),
        Err(Error::InvalidResponse)
    ));
    let mut raw = [0; abi::OPEN_OUT_SIZE];
    raw[..8].copy_from_slice(&42u64.to_le_bytes());
    let Decoded::Open(open) = decoder.parse(Opcode::Open, &raw, Some(&session)).unwrap() else {
        panic!("not an open result")
    };
    assert_eq!(open.fh, 42);
    // Replaying a projection for a different file handle fails closed.
    let previous = Answer(project(OPEN, &raw));
    raw[0] ^= 1;
    assert!(matches!(
        decoder.parse(Opcode::Open, &raw, Some(&previous)),
        Err(Error::Io)
    ));
}

#[test]
fn init_preserves_negotiated_limits_and_compatibility_layout() {
    let mut raw = [0; abi::INIT_OUT_SIZE];
    raw[..4].copy_from_slice(&abi::KERNEL_VERSION.to_le_bytes());
    raw[4..8].copy_from_slice(&abi::KERNEL_MINOR_VERSION.to_le_bytes());
    raw[12..16].copy_from_slice(&(abi::INIT_MAX_PAGES | abi::INIT_BIG_WRITES).to_le_bytes());
    raw[20..24].copy_from_slice(&65536u32.to_le_bytes());
    raw[28..30].copy_from_slice(&32u16.to_le_bytes());
    for (len, pages) in [(24, None), (29, None), (30, Some(32)), (64, Some(32))] {
        let snapshot = &raw[..len];
        let mut answer = project(INIT, snapshot);
        let Decoded::Init(init) = verify(INIT, snapshot, &answer).unwrap() else {
            panic!("not an init reply")
        };
        assert_eq!((init.max_write, init.max_pages), (65536, pages));
        answer[13] ^= 1;
        assert!(verify(INIT, snapshot, &answer).is_err());
    }
}

#[test]
fn create_cannot_substitute_a_node_handle_or_attributes() {
    let mut raw = [0; abi::ENTRY_OUT_SIZE + abi::OPEN_OUT_SIZE];
    raw[..8].copy_from_slice(&5u64.to_le_bytes());
    raw[40..48].copy_from_slice(&61u64.to_le_bytes());
    raw[100..104].copy_from_slice(&(abi::S_IFREG | 0o644).to_le_bytes());
    raw[128..136].copy_from_slice(&97u64.to_le_bytes());
    let projection = project(CREATE, &raw);
    let Decoded::Created(entry, open) = verify(CREATE, &raw, &projection).unwrap() else {
        panic!("not a create result")
    };
    assert_eq!((entry.nodeid, entry.attr.ino, open.fh), (5, 61, 97));
    for i in 0..projection.len() {
        let mut changed = projection.clone();
        changed[i] ^= 1;
        assert!(verify(CREATE, &raw, &changed).is_err(), "changed byte {i}");
        assert!(verify(CREATE, &raw, &projection[..i]).is_err());
    }
    // Even a matching projection cannot bless an out-of-range file size.
    raw[48..56].copy_from_slice(&u64::MAX.to_le_bytes());
    let mut forged = projection;
    forged[17..25].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(verify(CREATE, &raw, &forged).is_err());
}

#[test]
fn directory_index_must_cover_the_exact_snapshot() {
    let mut record = [0; 32];
    record[16..20].copy_from_slice(&3u32.to_le_bytes());
    record[24..27].copy_from_slice(b"abc");
    let mut raw = record.repeat(MAX_METADATA / record.len());
    let Decoded::Directory(entries) = Decoder::default()
        .parse(Opcode::Readdir, &raw, Some(&Local))
        .unwrap()
    else {
        panic!("not a directory result")
    };
    assert_eq!(entries.len(), 2048);
    assert_eq!(entries[2047].name, b"abc");
    let index = project(DIR, &raw);
    assert!(verify(DIR, &raw, &index[..index.len() - abi::DIRENT_SIZE]).is_err());
    let mut wrong = index.clone();
    wrong[9] ^= 1; // directory cookie
    assert!(verify(DIR, &raw, &wrong).is_err());
    raw[25] = b'/';
    assert!(verify(DIR, &raw, &index).is_err());
    assert_eq!(project(DIR, &raw), vec![0]);
}

#[test]
fn reuse_requires_an_exact_snapshot_and_rechecks_the_projection() {
    fn written(result: Result<Decoded<'_>, Error>) {
        assert!(matches!(result, Ok(Decoded::Written(256))));
    }
    let mut decoder = Decoder::default();
    let mut ack = [0; abi::WRITE_OUT_SIZE];
    ack[..4].copy_from_slice(&256u32.to_le_bytes());
    let rejected = Answer(vec![0]);
    written(decoder.parse(Opcode::Write, &ack, Some(&Local)));
    written(decoder.parse(Opcode::Write, &ack, Some(&rejected)));
    // Even changing only the padding requires a fresh decode.
    ack[7] = 1;
    assert!(matches!(
        decoder.parse(Opcode::Write, &ack, Some(&rejected)),
        Err(Error::InvalidResponse)
    ));
    written(decoder.parse(Opcode::Write, &ack, Some(&Local)));
    // A cached projection is not a substitute for verification.
    decoder.recent[1].1[1] ^= 1;
    assert!(matches!(
        decoder.parse(Opcode::Write, &ack, Some(&Local)),
        Err(Error::Io)
    ));
}

#[test]
fn no_forged_write_count() {
    let mut ack = [0; abi::WRITE_OUT_SIZE];
    ack[..4].copy_from_slice(&256u32.to_le_bytes());
    let mut reply = project(WRITE, &ack);
    reply[1] += 1;
    assert!(matches!(
        Decoder::default().parse(Opcode::Write, &ack, Some(&Answer(reply))),
        Err(Error::Io)
    ));
}
