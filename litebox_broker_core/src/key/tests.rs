// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::sync::Arc;
use core::sync::atomic::Ordering;

use litebox_broker_protocol::key::{
    KeyError, KeyFormat, KeyId, KeyScope, KeyType, MAX_KEY_READ_SIZE,
};
use litebox_broker_protocol::process::AllocateChildRequest;

use super::{join_session_keyring, keyring_id};
use crate::test_support::{TestBroker, TestBrokerBuilder};
use crate::{
    BrokerCoreLimits, BrokerError, BrokerProcess, CallerCredential, ObjectRights, PolicyEngine,
};

const SESSION: KeyScope = KeyScope::Session;

fn broker(limits: BrokerCoreLimits) -> TestBroker {
    TestBrokerBuilder::new(
        PolicyEngine::with_unauthenticated_rights(ObjectRights::empty())
            .with_process_duplication_enabled(true),
    )
    .with_limits(limits)
    .build()
    .unwrap()
}

fn process(broker: &TestBroker) -> Arc<BrokerProcess> {
    let process = broker
        .create_process(CallerCredential::Unauthenticated)
        .unwrap();
    process.complete_start().unwrap();
    process
}

fn add(process: &BrokerProcess, name: &[u8], payload: &[u8]) -> super::KeyResult<KeyId> {
    super::add(process, SESSION, KeyType::Data, name, payload).unwrap()
}

fn child(parent: &BrokerProcess) -> Arc<BrokerProcess> {
    let id = parent
        .allocate_child_process(AllocateChildRequest::new(parent.initial_thread_id()))
        .unwrap()
        .process_id;
    parent.take_child_process(id).unwrap()
}

#[test]
fn siblings_do_not_share_a_keyring_their_parent_never_created() {
    let parent = process(&broker(BrokerCoreLimits::DEFAULT));
    let first = child(&parent);
    let key = add(&first, b"disk", b"secret").unwrap();
    let id = keyring_id(&first, SESSION, false).unwrap().unwrap();
    assert_eq!(keyring_id(&first, SESSION, true), Ok(Ok(id)));

    let second = child(&parent);
    assert_eq!(
        keyring_id(&second, KeyScope::SessionById(id), true),
        Ok(Err(KeyError::Unavailable))
    );
    assert_eq!(
        super::info(&second, SESSION, key),
        Ok(Err(KeyError::Unavailable))
    );
    assert_eq!(
        keyring_id(&second, SESSION, false),
        Ok(Err(KeyError::Unavailable))
    );
    assert_ne!(keyring_id(&second, SESSION, true).unwrap().unwrap(), id);
    assert_eq!(
        keyring_id(&parent, SESSION, false),
        Ok(Err(KeyError::Unavailable))
    );
}

#[test]
fn explicit_keyring_ids_do_not_follow_a_session_change() {
    let parent = process(&broker(BrokerCoreLimits::DEFAULT));
    let old = KeyScope::SessionById(keyring_id(&parent, SESSION, true).unwrap().unwrap());
    let child = child(&parent);
    let shared = add(&child, b"disk", b"old").unwrap();
    assert_eq!(
        super::search(&parent, old, KeyType::Data, b"disk").unwrap(),
        Ok(shared)
    );

    join_session_keyring(&child, None).unwrap().unwrap();
    let new = add(&child, b"disk", b"new").unwrap();
    assert_eq!(
        super::info(&child, SESSION, shared).unwrap(),
        Err(KeyError::Unavailable)
    );
    assert_eq!(
        super::search(&child, old, KeyType::Data, b"disk").unwrap(),
        Err(KeyError::Unavailable)
    );
    assert_eq!(
        super::add(&child, old, KeyType::Data, b"disk", b"old").unwrap(),
        Err(KeyError::Unavailable)
    );
    assert_eq!(
        super::clear(&child, old).unwrap(),
        Err(KeyError::Unavailable)
    );
    let mut data = [0; 3];
    super::read(&child, new, KeyFormat::Raw, &mut data)
        .unwrap()
        .unwrap();
    assert_eq!(&data, b"new");
}

#[test]
fn named_keyrings_are_shared_and_charged_once_per_job() {
    let broker = broker(BrokerCoreLimits::DEFAULT.with_key_limits((2, 1), 1, 1));
    let first = process(&broker);
    let second = process(&broker);
    let other = process(&TestBroker {
        job: crate::job::Job::new(None),
        ..broker
    });
    let id = join_session_keyring(&first, Some(b"a")).unwrap().unwrap();
    assert_eq!(join_session_keyring(&second, Some(b"a")), Ok(Ok(id)));
    let anonymous = join_session_keyring(&first, None).unwrap().unwrap();
    let lookup =
        |p: &BrokerProcess, name: &[u8]| super::search(p, SESSION, KeyType::Keyring, name).unwrap();
    assert_eq!(lookup(&second, b"a"), Ok(id));
    assert_eq!(lookup(&first, b"a"), Err(KeyError::Unavailable));
    assert_eq!(lookup(&first, b""), Ok(anonymous));
    assert_eq!(
        join_session_keyring(&first, Some(b"b")),
        Err(BrokerError::ResourceExhausted)
    );
    assert_ne!(
        join_session_keyring(&other, Some(b"a")).unwrap().unwrap(),
        id
    );
    join_session_keyring(&second, None).unwrap().unwrap();
    join_session_keyring(&first, Some(b"b")).unwrap().unwrap();
}

#[test]
fn a_full_keyring_still_fits_in_one_read() {
    let process = process(&broker(BrokerCoreLimits {
        max_keys_per_keyring: usize::MAX,
        ..BrokerCoreLimits::DEFAULT
    }));
    let mut ids = alloc::vec::Vec::new();
    for index in 0..MAX_KEY_READ_SIZE as usize / size_of::<u32>() {
        let id = add(&process, &index.to_ne_bytes(), b"").unwrap();
        ids.extend_from_slice(&id.get().to_ne_bytes());
    }
    assert_eq!(add(&process, b"extra", b""), Err(KeyError::NoSpace));
    let ring = keyring_id(&process, SESSION, false).unwrap().unwrap();
    let mut short = [0xaa; 7];
    assert_eq!(
        super::read(&process, ring, KeyFormat::Raw, &mut short).unwrap(),
        Err(KeyError::ShortBuffer(u32::try_from(ids.len()).unwrap()))
    );
    assert_eq!(short, [0xaa; 7]);
    let mut output = alloc::vec![0; MAX_KEY_READ_SIZE as usize];
    let n = super::read(&process, ring, KeyFormat::Raw, &mut output)
        .unwrap()
        .unwrap();
    assert_eq!(&output[..n], ids);
}

#[test]
fn unlink_clear_and_exit_release_ids_and_bytes() {
    let broker = broker(BrokerCoreLimits::DEFAULT);
    let process = process(&broker);
    let initial = broker.core.key_ids.lock().allocated();
    let released = || {
        assert_eq!(broker.core.key_ids.lock().allocated(), initial);
        assert_eq!(broker.core.key_bytes.load(Ordering::Relaxed), 0);
        assert_eq!(broker.job.key_bytes.load(Ordering::Relaxed), 0);
    };
    let key = add(&process, b"disk", b"secret").unwrap();
    super::unlink(&process, SESSION, key).unwrap().unwrap();
    released();
    let ring = super::keyring(&process, SESSION, false).unwrap().unwrap();
    assert_eq!(ring.keys.lock().capacity(), 0);
    add(&process, b"disk", b"secret").unwrap();
    super::clear(&process, SESSION).unwrap().unwrap();
    released();

    join_session_keyring(&process, Some(b"shared"))
        .unwrap()
        .unwrap();
    add(&process, b"disk", b"secret").unwrap();
    process.cleanup(true);
    assert_eq!(
        add(&process, b"disk", b"secret"),
        Err(KeyError::Unavailable)
    );
    assert_eq!(
        keyring_id(&process, SESSION, true),
        Ok(Err(KeyError::Unavailable))
    );
    released();
    assert_eq!(
        join_session_keyring(&process, None).unwrap(),
        Err(KeyError::Unavailable)
    );
}

#[test]
fn updates_respect_keyring_job_and_broker_limits() {
    // Each job can fill two rings with a 10-byte key each. The broker can hold three.
    let charge = (size_of::<super::KeyObject>() + 10) as u64;
    let broker = broker(BrokerCoreLimits::DEFAULT.with_key_limits((3 * charge, 2 * charge), 1, 11));
    let first = process(&broker);
    let second = process(&broker);
    let other = process(&TestBroker {
        job: crate::job::Job::new(None),
        ..broker
    });
    let disk = add(&first, b"disk", b"secret").unwrap();
    assert_eq!(add(&first, b"x", b""), Err(KeyError::NoSpace));
    assert_eq!(add(&first, b"disk", b"12345678"), Err(KeyError::NoSpace));
    let swap = add(&second, b"swap", b"secret").unwrap();
    assert_eq!(add(&first, b"disk", b"1234567"), Err(KeyError::NoSpace));
    let third = add(&other, b"disk", b"secret").unwrap();
    assert_eq!(add(&other, b"disk", b"1234567"), Err(KeyError::NoSpace));
    assert_eq!(other.job.key_bytes.load(Ordering::Relaxed), charge);
    assert_eq!(add(&second, b"swap", b""), Ok(swap));
    assert_eq!(add(&other, b"disk", b"1234567"), Ok(third));
    assert_eq!(add(&first, b"disk", b"1234567"), Ok(disk));
}

#[test]
fn only_instances_of_the_same_ta_share_a_derived_key() {
    use litebox_broker_protocol::key::{Kdf, KeyOperation, PERSISTENT_ROOT_KEY_NAME, ProgramId};
    use litebox_platform::key::software::SoftwareRoots;

    let broker = broker(BrokerCoreLimits::DEFAULT);
    let roots = SoftwareRoots::new(Some([0x11; 32]), None);
    broker
        .core
        .install_key_provider(Arc::new(roots), None)
        .unwrap();
    let first = process(&broker);
    let second = process(&broker);
    let ta = |id| KeyScope::Program(ProgramId::Ta { uuid: [id; 16] });
    let lookup =
        |scope| super::search(&first, scope, KeyType::Root, PERSISTENT_ROOT_KEY_NAME).unwrap();
    let root = lookup(ta(1)).unwrap();
    join_session_keyring(&first, None).unwrap().unwrap();
    assert_eq!(lookup(SESSION), Err(KeyError::Unavailable));
    assert_eq!(
        super::info(&first, SESSION, root).unwrap(),
        Err(KeyError::Unavailable)
    );
    assert_eq!(
        super::read(&first, root, KeyFormat::Raw, &mut [0; 32]).unwrap(),
        Err(KeyError::Unavailable)
    );

    let operation = KeyOperation::Derive {
        kdf: Kdf::HmacSha256,
        key_length: 32,
    };
    let derive = |process: &BrokerProcess, scope| {
        let mut output = [0; 32];
        super::compute(
            process,
            scope,
            root,
            operation,
            &3u32.to_le_bytes(),
            &mut output,
        )
        .unwrap()
        .map(|_| output)
    };
    let key = derive(&first, ta(1)).unwrap();
    assert_eq!(derive(&second, ta(1)).unwrap(), key);
    assert_eq!(
        keyring_id(&second, SESSION, false),
        Ok(Err(KeyError::Unavailable))
    );
    assert_ne!(derive(&first, ta(2)).unwrap(), key);
    assert_eq!(derive(&first, SESSION), Err(KeyError::Unsupported));
}
