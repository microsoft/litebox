// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use litebox_broker_protocol::key::{
    ATTESTATION_KEY_NAME, KEY_USAGE_SIZE, Kdf, KeyError, KeyFormat, KeyId, KeyInfo, KeyOperation,
    KeyScope, KeyType, MAX_KEY_READ_SIZE, PER_BOOT_ROOT_KEY_NAME, PERSISTENT_ROOT_KEY_NAME,
    ProgramId, TA_ATTRIBUTES_SIZE, TaAttributes, is_valid_derivation, is_valid_key_input,
    is_valid_key_name,
};
use litebox_platform::key::{DerivedKeyProvider, RootKey};
use spin::{Mutex, Once};
use zeroize::Zeroizing;

use crate::id::{IdAllocator, MAX_ALLOCATED_ID};
use crate::{BrokerCore, BrokerCoreLimits, BrokerError, BrokerProcess, Result, job::Job, quota};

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
    /// System keys stay with the platform and have no readable payload.
    system: Option<SystemKey>,
}

struct KeyLease {
    id: KeyId,
    ids: Arc<Mutex<IdAllocator>>,
    total: Arc<AtomicU64>,
    /// System keys have no owning job and carry no byte charge.
    job_bytes: Option<Arc<AtomicU64>>,
    bytes: u64,
}

impl KeyLease {
    fn new(core: &BrokerCore, job: Option<&Job>) -> Result<Self> {
        const _: () = assert!(MAX_ALLOCATED_ID <= i32::MAX.cast_unsigned());
        let id = core.key_ids.lock().allocate()?;
        Ok(Self {
            id: KeyId::new(id).ok_or(BrokerError::Internal)?,
            ids: Arc::clone(&core.key_ids),
            total: Arc::clone(&core.key_bytes),
            job_bytes: job.map(|job| Arc::clone(&job.key_bytes)),
            bytes: 0,
        })
    }

    fn release(&self, bytes: u64) {
        self.total.fetch_sub(bytes, Ordering::Relaxed);
        if let Some(job) = &self.job_bytes {
            job.fetch_sub(bytes, Ordering::Relaxed);
        }
    }

    fn resize(&mut self, bytes: u64, limits: &BrokerCoreLimits) -> bool {
        if bytes > self.bytes {
            let Some(job) = &self.job_bytes else {
                return false;
            };
            let extra = bytes - self.bytes;
            if !quota::try_add(job, extra, limits.max_key_bytes_per_job) {
                return false;
            }
            if !quota::try_add(&self.total, extra, limits.max_total_key_bytes) {
                job.fetch_sub(extra, Ordering::Relaxed);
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

#[derive(Clone, Copy)]
enum SystemKey {
    Root(RootKey),
    Attestation,
}

impl SystemKey {
    const ALL: [Self; 3] = [
        Self::Root(RootKey::Persistent),
        Self::Root(RootKey::PerBoot),
        Self::Attestation,
    ];

    fn key_type(self) -> KeyType {
        match self {
            Self::Root(_) => KeyType::Root,
            Self::Attestation => KeyType::Asymmetric,
        }
    }

    fn name(self) -> &'static [u8] {
        match self {
            Self::Root(RootKey::Persistent) => PERSISTENT_ROOT_KEY_NAME,
            Self::Root(RootKey::PerBoot) => PER_BOOT_ROOT_KEY_NAME,
            Self::Attestation => ATTESTATION_KEY_NAME,
        }
    }
}

/// Deployment claims the broker includes in every endorsement.
pub struct EndorsementConfig {
    pub isolation_solution: [u8; 4],
    /// DER certificate of the key that signs runtime-loaded images, or empty.
    pub signing_cert: &'static [u8],
    /// Whether the deployment may run debuggable or unverified code.
    pub debug: bool,
}

pub(crate) struct SystemKeys {
    provider: Arc<dyn DerivedKeyProvider>,
    endorsement: Option<EndorsementConfig>,
    public_key: Once<[u8; attestation::PUBLIC_KEY_LEN]>,
    keyring: Arc<Keyring>,
}

impl SystemKeys {
    fn info(&self, key: SystemKey) -> KeyResult<KeyInfo> {
        let overhead = match key {
            SystemKey::Root(root) if self.provider.can_derive(root) => 0,
            SystemKey::Root(_) => return Err(KeyError::Unavailable),
            SystemKey::Attestation => {
                self.public_key()?;
                self.endorsement()?.overhead()
            }
        };
        Ok(KeyInfo {
            key_type: key.key_type(),
            size: 0,
            endorsement_overhead: u32::try_from(overhead).map_err(|_| KeyError::InvalidArgument)?,
        })
    }

    fn endorsement(&self) -> KeyResult<&EndorsementConfig> {
        self.endorsement.as_ref().ok_or(KeyError::Unavailable)
    }

    fn find(&self, matches: impl Fn(&KeyObject) -> bool) -> Option<(KeyId, SystemKey)> {
        self.keyring
            .keys
            .lock()
            .iter()
            .find_map(|key| matches(key).then_some((key.lease.id, key.system?)))
    }
}

impl BrokerCore {
    /// Returns `PolicyDenied` if the system keyring is already installed.
    pub fn install_key_provider(
        &self,
        provider: Arc<dyn DerivedKeyProvider>,
        endorsement: Option<EndorsementConfig>,
    ) -> Result<()> {
        let mut keys = Vec::new();
        keys.try_reserve_exact(SystemKey::ALL.len())
            .map_err(|_| BrokerError::OutOfMemory)?;
        for system in SystemKey::ALL {
            keys.push(KeyObject {
                name: try_copy(system.name())?,
                payload: Zeroizing::default(),
                lease: KeyLease::new(self, None)?,
                system: Some(system),
            });
        }
        let keyring = Arc::new(Keyring {
            keys: Mutex::new(keys),
            ..Keyring::default()
        });
        let mut installed = false;
        self.system_keys.call_once(|| {
            installed = true;
            SystemKeys {
                provider,
                endorsement,
                public_key: Once::new(),
                keyring,
            }
        });
        if installed {
            Ok(())
        } else {
            Err(BrokerError::PolicyDenied)
        }
    }

    fn system_keys(&self) -> KeyResult<&SystemKeys> {
        self.system_keys.get().ok_or(KeyError::Unavailable)
    }
}

impl Keyring {
    fn id(&self, process: &BrokerProcess) -> Result<KeyId> {
        let lease = self.id.try_call_once(|| {
            let mut lease = KeyLease::new(&process.core, Some(&process.job))?;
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
    if let KeyScope::Program(_) = scope {
        process
            .core
            .policy
            .authorize_key_access(process.caller_credential)?;
        return Ok(process.core.system_keys().and_then(|system| {
            let (id, key) = system
                .find(|key| {
                    key.system.is_some_and(|own| own.key_type() == key_type) && key.name == name
                })
                .ok_or(KeyError::Unavailable)?;
            system.info(key)?;
            Ok(id)
        }));
    }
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
    let mut lease = KeyLease::new(&process.core, Some(&process.job))?;
    if !lease.resize(charge, limits) {
        return Ok(Err(KeyError::NoSpace));
    }
    let id = lease.id;
    keys.try_reserve(1).map_err(|_| BrokerError::OutOfMemory)?;
    keys.push(KeyObject {
        lease,
        name: try_copy(name)?,
        payload,
        system: None,
    });
    Ok(Ok(id))
}

fn find(keys: &[KeyObject], id: KeyId) -> KeyResult<&KeyObject> {
    keys.iter()
        .find(|key| key.lease.id == id)
        .ok_or(KeyError::Unavailable)
}

pub fn info(process: &BrokerProcess, scope: KeyScope, id: KeyId) -> Result<KeyResult<KeyInfo>> {
    if let KeyScope::Program(_) = scope {
        process
            .core
            .policy
            .authorize_key_access(process.caller_credential)?;
        return Ok(process.core.system_keys().and_then(|system| {
            let (_, key) = system
                .find(|key| key.lease.id == id)
                .ok_or(KeyError::Unavailable)?;
            system.info(key)
        }));
    }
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
            endorsement_overhead: 0,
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

pub fn compute(
    process: &BrokerProcess,
    scope: KeyScope,
    key: KeyId,
    operation: KeyOperation,
    input: &[u8],
    output: &mut [u8],
) -> Result<KeyResult<usize>> {
    process
        .core
        .policy
        .authorize_key_access(process.caller_credential)?;
    // TODO: As with `FileUser`, the broker trusts the shim to supply the TA UUID and attributes.
    // Can a broker-held user credential identify the TA for derivation and endorsement,
    // or do we need a separate program identity?
    let KeyScope::Program(ProgramId::Ta { uuid }) = scope else {
        return Ok(Err(KeyError::Unsupported));
    };
    Ok(process.core.system_keys().and_then(|system| {
        let (_, key) = system
            .find(|own| own.lease.id == key)
            .ok_or(KeyError::Unavailable)?;
        match (key, operation) {
            (
                SystemKey::Root(root),
                KeyOperation::Derive {
                    kdf: Kdf::HmacSha256,
                    key_length,
                },
            ) => {
                if !is_valid_derivation(input.len(), usize::from(key_length)) {
                    return Err(KeyError::InvalidArgument);
                }
                let output = output
                    .get_mut(..usize::from(key_length))
                    .ok_or(KeyError::ShortBuffer(u32::from(key_length)))?;
                // TODO: Separate OP-TEE's HUK context construction from generic derivation.
                // Preserve `usage || uuid || rest` so existing TAs derive the same keys.
                let (usage, rest) = input.split_at(KEY_USAGE_SIZE as usize);
                let info = [usage, &uuid, rest].concat();
                system
                    .provider
                    .derive_hmac_sha256(root, &info, output)
                    .map_err(|_| KeyError::Unavailable)?;
                Ok(output.len())
            }
            (SystemKey::Attestation, KeyOperation::Endorse(framing)) => {
                let (attributes, data) = input
                    .split_first_chunk::<TA_ATTRIBUTES_SIZE>()
                    .ok_or(KeyError::InvalidArgument)?;
                let attributes =
                    TaAttributes::from_bytes(attributes).ok_or(KeyError::InvalidArgument)?;
                system.endorse(framing, &uuid, &attributes, data, output)
            }
            _ => Err(KeyError::Unsupported),
        }
    }))
}

fn try_copy(bytes: &[u8]) -> Result<Vec<u8>> {
    let mut copy = Vec::new();
    copy.try_reserve_exact(bytes.len())
        .map_err(|_| BrokerError::OutOfMemory)?;
    copy.extend_from_slice(bytes);
    Ok(copy)
}

mod attestation;

#[cfg(test)]
mod tests;
