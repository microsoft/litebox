// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Key payloads are copied to shim memory. The shim decides what to expose to the guest.

use thiserror::Error;

use crate::LiteBox;
use crate::broker::error::BrokerControlError;
use crate::broker::{KeyControl, KeyControlResult};
use crate::sync::RawSyncPrimitivesProvider;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::key::{
    KeyError as BrokerKeyError, KeyFormat, KeyId, KeyInfo, KeyOperation, KeyScope, KeyType,
    MAX_KEY_READ_SIZE, MAX_KEY_TRANSFER_SIZE, is_valid_key_input, is_valid_key_name,
};

#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyError {
    #[error("key unavailable")]
    Unavailable,
    #[error("the specified key is not a keyring")]
    NotKeyring,
    #[error("key is not linked to this keyring")]
    NotLinked,
    #[error("unsupported key operation")]
    Unsupported,
    #[error("invalid key operation input")]
    InvalidArgument,
    #[error("output needs {0} bytes")]
    ShortBuffer(usize),
    #[error("no room for more keys")]
    NoSpace,
    #[error("broker out of memory")]
    NoMemory,
    #[error("key access denied")]
    AccessDenied,
    #[error("no broker")]
    NoBroker,
    #[error("broker request failed: {0}")]
    Broker(#[source] ErrorCode),
}

impl From<BrokerKeyError> for KeyError {
    fn from(error: BrokerKeyError) -> Self {
        match error {
            BrokerKeyError::Unavailable => Self::Unavailable,
            BrokerKeyError::NotKeyring => Self::NotKeyring,
            BrokerKeyError::NotLinked => Self::NotLinked,
            BrokerKeyError::InvalidArgument => Self::InvalidArgument,
            BrokerKeyError::ShortBuffer(length) => Self::ShortBuffer(length as usize),
            BrokerKeyError::NoSpace => Self::NoSpace,
            _ => Self::Unsupported,
        }
    }
}

impl From<BrokerControlError> for KeyError {
    fn from(error: BrokerControlError) -> Self {
        match error {
            BrokerControlError::Broker(ErrorCode::OutOfMemory) => Self::NoMemory,
            BrokerControlError::Broker(ErrorCode::ResourceExhausted) => Self::NoSpace,
            BrokerControlError::Broker(ErrorCode::PolicyDenied) => Self::AccessDenied,
            error => Self::Broker(error.into()),
        }
    }
}

impl<Platform: RawSyncPrimitivesProvider> LiteBox<Platform> {
    fn key_request<T>(
        &self,
        send: impl FnOnce(&dyn KeyControl) -> KeyControlResult<T>,
    ) -> Result<T, KeyError> {
        let broker = self.broker_control().ok_or(KeyError::NoBroker)?;
        Ok(send(broker.as_ref())??)
    }

    /// Names are byte-exact. For `KeyType::Keyring`, an empty name matches an anonymous keyring.
    pub fn search_key(
        &self,
        scope: KeyScope,
        key_type: KeyType,
        name: &[u8],
    ) -> Result<KeyId, KeyError> {
        if !key_type.is_valid_search_name(name.len()) {
            return Err(KeyError::InvalidArgument);
        }
        self.key_request(|broker| broker.search_key(scope, key_type, name))
    }

    /// Creates a missing session keyring. Updates preserve the key's ID.
    pub fn add_key(
        &self,
        scope: KeyScope,
        key_type: KeyType,
        name: &[u8],
        payload: &[u8],
    ) -> Result<KeyId, KeyError> {
        if !is_valid_key_input(name.len(), payload.len()) {
            return Err(KeyError::InvalidArgument);
        }
        self.key_request(|broker| broker.add_key(scope, key_type, name, payload))
    }

    pub fn key_info(&self, scope: KeyScope, key: KeyId) -> Result<KeyInfo, KeyError> {
        self.key_request(|broker| broker.key_info(scope, key))
    }

    pub fn read_key(
        &self,
        key: KeyId,
        format: KeyFormat,
        output: &mut [u8],
    ) -> Result<usize, KeyError> {
        let limit = output.len().min(MAX_KEY_READ_SIZE as usize);
        self.key_request(|broker| broker.read_key(key, format, &mut output[..limit]))
    }

    pub fn unlink_key(&self, scope: KeyScope, key: KeyId) -> Result<(), KeyError> {
        self.key_request(|broker| broker.unlink_key(scope, key))
    }

    pub fn clear_keyring(&self, scope: KeyScope) -> Result<(), KeyError> {
        self.key_request(|broker| broker.clear_keyring(scope))
    }

    /// With `create`, install an anonymous session keyring only if none exists.
    pub fn keyring_id(&self, scope: KeyScope, create: bool) -> Result<KeyId, KeyError> {
        self.key_request(|broker| broker.keyring_id(scope, create))
    }

    /// Names are local to the job. `None` always creates a new anonymous keyring.
    pub fn join_session_keyring(&self, name: Option<&[u8]>) -> Result<KeyId, KeyError> {
        if name.is_some_and(|name| !is_valid_key_name(name.len())) {
            return Err(KeyError::InvalidArgument);
        }
        self.key_request(|broker| broker.join_session_keyring(name))
    }

    pub fn compute_with_key(
        &self,
        scope: KeyScope,
        key: KeyId,
        operation: KeyOperation,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<usize, KeyError> {
        if output.is_empty()
            || output.len() > MAX_KEY_TRANSFER_SIZE as usize
            || input.len() > MAX_KEY_TRANSFER_SIZE as usize
            || !operation.accepts_input(input.len())
        {
            return Err(KeyError::InvalidArgument);
        }
        let needed = operation.min_output_length();
        if output.len() < needed {
            return Err(KeyError::ShortBuffer(needed));
        }
        self.key_request(|broker| broker.compute_with_key(scope, key, operation, input, output))
    }
}
