// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use litebox_broker_protocol::key::{
    KeyError, KeyFormat, KeyId, KeyInfo, KeyScope, KeyType, MAX_KEY_READ_SIZE, is_valid_key_input,
    is_valid_key_name,
};
use spin::{Mutex, Once};
use zeroize::Zeroizing;

use crate::id::{IdAllocator, MAX_ALLOCATED_ID};
use crate::{BrokerCoreLimits, BrokerError, BrokerProcess, Result, quota};

pub type KeyResult<T> = core::result::Result<T, KeyError>;

const KEY_ID_SIZE: usize = size_of::<u32>();
const MAX_READABLE_KEYS: usize = MAX_KEY_READ_SIZE as usize / KEY_ID_SIZE;

#[derive(Clone)]
pub(crate) enum SessionKeyring {
    Absent,
    Joined(Arc<Keyring>),
    /// Teardown must prevent a later request from installing a new keyring.
    Closed,
}

#[derive(Default)]
pub(crate) struct Keyring {
    /// Adding the first key need not allocate an ID for the keyring itself.
    id: Once<KeyLease>,
    name: Option<Vec<u8>>,
    keys: Mutex<Vec<KeyObject>>,
}

struct KeyObject {
    name: Vec<u8>,
    payload: Zeroizing<Vec<u8>>,
    lease: KeyLease,
}

struct KeyLease {
    id: KeyId,
    ids: Arc<Mutex<IdAllocator>>,
    total: Arc<AtomicU64>,
    job_bytes: Arc<AtomicU64>,
    bytes: u64,
}

impl KeyLease {
    fn new(process: &BrokerProcess) -> Result<Self> {
        const _: () = assert!(MAX_ALLOCATED_ID <= i32::MAX.cast_unsigned());
        let core = &process.core;
        let id = core.key_ids.lock().allocate()?;
        Ok(Self {
            id: KeyId::new(id).ok_or(BrokerError::Internal)?,
            ids: Arc::clone(&core.key_ids),
            total: Arc::clone(&core.key_bytes),
            job_bytes: Arc::clone(&process.job.key_bytes),
            bytes: 0,
        })
    }

    fn release(&self, bytes: u64) {
        self.total.fetch_sub(bytes, Ordering::Relaxed);
        self.job_bytes.fetch_sub(bytes, Ordering::Relaxed);
    }

    fn resize(&mut self, bytes: u64, limits: &BrokerCoreLimits) -> bool {
        if bytes > self.bytes {
            let extra = bytes - self.bytes;
            if !quota::try_add(&self.job_bytes, extra, limits.max_key_bytes_per_job) {
                return false;
            }
            if !quota::try_add(&self.total, extra, limits.max_total_key_bytes) {
                self.job_bytes.fetch_sub(extra, Ordering::Relaxed);
                return false;
            }
        } else if bytes < self.bytes {
            self.release(self.bytes - bytes);
        }
        self.bytes = bytes;
        true
    }
}

impl Drop for KeyLease {
    fn drop(&mut self) {
        self.ids.lock().release(self.id.get());
        self.release(self.bytes);
    }
}

impl Keyring {
    fn id(&self, process: &BrokerProcess) -> Result<KeyId> {
        let lease = self.id.try_call_once(|| {
            let mut lease = KeyLease::new(process)?;
            let bytes = self.name.as_ref().map_or(0, Vec::len) as u64;
            if !lease.resize(bytes, &process.core.limits) {
                return Err(BrokerError::ResourceExhausted);
            }
            Ok(lease)
        })?;
        Ok(lease.id)
    }

    fn has_id(&self, id: KeyId) -> bool {
        self.id.get().is_some_and(|lease| lease.id == id)
    }
}

fn keyring(
    process: &BrokerProcess,
    scope: KeyScope,
    create: bool,
) -> Result<KeyResult<Arc<Keyring>>> {
    process
        .core
        .policy
        .authorize_key_access(process.caller_credential)?;
    let expected = match scope {
        KeyScope::Session => None,
        KeyScope::SessionById(id) => Some(id),
        _ => return Ok(Err(KeyError::Unsupported)),
    };
    // Select or create under one lock. A concurrent join cannot redirect the operation.
    let ring = {
        let mut session = process.session_keyring.lock();
        match &*session {
            SessionKeyring::Joined(ring) => Arc::clone(ring),
            SessionKeyring::Absent if create && expected.is_none() => {
                let ring = Arc::default();
                *session = SessionKeyring::Joined(Arc::clone(&ring));
                ring
            }
            SessionKeyring::Absent | SessionKeyring::Closed => {
                return Ok(Err(KeyError::Unavailable));
            }
        }
    };
    if let Some(id) = expected
        && !ring.has_id(id)
    {
        return Ok(Err(if find(&ring.keys.lock(), id).is_ok() {
            KeyError::NotKeyring
        } else {
            KeyError::Unavailable
        }));
    }
    Ok(Ok(ring))
}

pub fn search(
    process: &BrokerProcess,
    scope: KeyScope,
    key_type: KeyType,
    name: &[u8],
) -> Result<KeyResult<KeyId>> {
    let ring = match keyring(process, scope, false)? {
        Ok(ring) => ring,
        Err(error) => return Ok(Err(error)),
    };
    match key_type {
        KeyType::Keyring if ring.name.as_deref().unwrap_or_default() == name => {
            ring.id(process).map(Ok)
        }
        KeyType::Data => Ok(ring
            .keys
            .lock()
            .iter()
            .find(|key| key.name == name)
            .map(|key| key.lease.id)
            .ok_or(KeyError::Unavailable)),
        _ => Ok(Err(KeyError::Unavailable)),
    }
}

pub fn add(
    process: &BrokerProcess,
    scope: KeyScope,
    key_type: KeyType,
    name: &[u8],
    payload: &[u8],
) -> Result<KeyResult<KeyId>> {
    if !is_valid_key_input(name.len(), payload.len()) {
        return Err(BrokerError::InvalidArgument);
    }
    if key_type != KeyType::Data {
        return Ok(Err(KeyError::Unsupported));
    }
    let ring = match keyring(process, scope, true)? {
        Ok(ring) => ring,
        Err(error) => return Ok(Err(error)),
    };
    let limits = &process.core.limits;
    let mut keys = ring.keys.lock();
    let other_bytes: usize = keys
        .iter()
        .filter(|key| key.name != name)
        .map(|key| key.name.len() + key.payload.len())
        .sum();
    let bytes = name.len() + payload.len();
    if other_bytes + bytes > limits.max_key_bytes_per_keyring {
        return Ok(Err(KeyError::NoSpace));
    }

    let charge = (bytes + size_of::<KeyObject>()) as u64;
    let payload = Zeroizing::new(try_copy(payload)?);
    if let Some(key) = keys.iter_mut().find(|key| key.name == name) {
        if !key.lease.resize(charge, limits) {
            return Ok(Err(KeyError::NoSpace));
        }
        key.payload = payload;
        return Ok(Ok(key.lease.id));
    }
    if keys.len() >= limits.max_keys_per_keyring.min(MAX_READABLE_KEYS) {
        return Ok(Err(KeyError::NoSpace));
    }
    let mut lease = KeyLease::new(process)?;
    if !lease.resize(charge, limits) {
        return Ok(Err(KeyError::NoSpace));
    }
    let id = lease.id;
    keys.try_reserve(1).map_err(|_| BrokerError::OutOfMemory)?;
    keys.push(KeyObject {
        lease,
        name: try_copy(name)?,
        payload,
    });
    Ok(Ok(id))
}

fn find(keys: &[KeyObject], id: KeyId) -> KeyResult<&KeyObject> {
    keys.iter()
        .find(|key| key.lease.id == id)
        .ok_or(KeyError::Unavailable)
}

pub fn info(process: &BrokerProcess, scope: KeyScope, id: KeyId) -> Result<KeyResult<KeyInfo>> {
    Ok(keyring(process, scope, false)?.and_then(|ring| {
        let keys = ring.keys.lock();
        let (key_type, size) = if ring.has_id(id) {
            (KeyType::Keyring, keys.len() * KEY_ID_SIZE)
        } else {
            (KeyType::Data, find(&keys, id)?.payload.len())
        };
        Ok(KeyInfo {
            key_type,
            size: u32::try_from(size).map_err(|_| KeyError::InvalidArgument)?,
        })
    }))
}

fn output_prefix(output: &mut [u8], len: usize) -> KeyResult<&mut [u8]> {
    let needed = u32::try_from(len).map_err(|_| KeyError::InvalidArgument)?;
    output.get_mut(..len).ok_or(KeyError::ShortBuffer(needed))
}

pub fn read(
    process: &BrokerProcess,
    id: KeyId,
    format: KeyFormat,
    output: &mut [u8],
) -> Result<KeyResult<usize>> {
    Ok(
        keyring(process, KeyScope::Session, false)?.and_then(|ring| {
            let keys = ring.keys.lock();
            let data: &[u8] = match format {
                KeyFormat::Raw if ring.has_id(id) => {
                    let bytes = output_prefix(output, keys.len() * KEY_ID_SIZE)?;
                    let (ids, _) = bytes.as_chunks_mut::<KEY_ID_SIZE>();
                    for (key, id) in keys.iter().zip(ids) {
                        *id = key.lease.id.get().to_ne_bytes();
                    }
                    return Ok(bytes.len());
                }
                KeyFormat::Name if ring.has_id(id) => ring.name.as_deref().unwrap_or_default(),
                KeyFormat::Raw => &find(&keys, id)?.payload,
                KeyFormat::Name => &find(&keys, id)?.name,
                _ => return Err(KeyError::Unsupported),
            };
            output_prefix(output, data.len())?.copy_from_slice(data);
            Ok(data.len())
        }),
    )
}

pub fn unlink(process: &BrokerProcess, scope: KeyScope, id: KeyId) -> Result<KeyResult<()>> {
    Ok(keyring(process, scope, false)?.and_then(|ring| {
        if ring.has_id(id) {
            return Err(KeyError::NotLinked);
        }
        let mut keys = ring.keys.lock();
        let index = keys
            .iter()
            .position(|key| key.lease.id == id)
            .ok_or(KeyError::Unavailable)?;
        keys.swap_remove(index);
        if keys.is_empty() {
            *keys = Vec::new();
        }
        Ok(())
    }))
}

pub fn clear(process: &BrokerProcess, scope: KeyScope) -> Result<KeyResult<()>> {
    Ok(keyring(process, scope, false)?.map(|ring| *ring.keys.lock() = Vec::new()))
}

pub fn keyring_id(
    process: &BrokerProcess,
    scope: KeyScope,
    create: bool,
) -> Result<KeyResult<KeyId>> {
    match keyring(process, scope, create)? {
        Ok(ring) => ring.id(process).map(Ok),
        Err(error) => Ok(Err(error)),
    }
}

fn named_session_keyring(process: &BrokerProcess, name: &[u8]) -> Result<Arc<Keyring>> {
    if !is_valid_key_name(name.len()) {
        return Err(BrokerError::InvalidArgument);
    }
    let mut rings = process.job.named_session_keyrings.lock();
    rings.retain(|ring| ring.strong_count() != 0);
    if let Some(ring) = rings
        .iter()
        .filter_map(Weak::upgrade)
        .find(|ring| ring.name.as_deref() == Some(name))
    {
        return Ok(ring);
    }
    rings.try_reserve(1).map_err(|_| BrokerError::OutOfMemory)?;
    let ring = Arc::new(Keyring {
        name: Some(try_copy(name)?),
        ..Keyring::default()
    });
    rings.push(Arc::downgrade(&ring));
    Ok(ring)
}

pub fn join_session_keyring(
    process: &BrokerProcess,
    name: Option<&[u8]>,
) -> Result<KeyResult<KeyId>> {
    process
        .core
        .policy
        .authorize_key_access(process.caller_credential)?;
    let mut session_keyring = process.session_keyring.lock();
    if matches!(*session_keyring, SessionKeyring::Closed) {
        return Ok(Err(KeyError::Unavailable));
    }
    let ring = match name {
        Some(name) => named_session_keyring(process, name)?,
        None => Arc::default(),
    };
    let id = ring.id(process)?;
    *session_keyring = SessionKeyring::Joined(ring);
    Ok(Ok(id))
}

fn try_copy(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes.len())
        .map_err(|_| BrokerError::OutOfMemory)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

#[cfg(test)]
mod tests;
