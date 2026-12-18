// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Key IDs are broker-wide, but a caller reaches only its scope's keyring and its keys.
//! Within a keyring, keys are looked up by type and an opaque, byte-exact name.
//! A child inherits its creator's session keyring only if one exists at creation.
//! Adding a data key to `Session` creates a missing keyring; program replacement keeps it.

use thiserror::Error;

use crate::shared_buffer::{SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence};

pub const MAX_KEY_NAME_SIZE: u32 = 4096;
pub const MAX_KEY_PAYLOAD_SIZE: u32 = 32767;

pub const MAX_KEY_TRANSFER_SLOT_COUNT: u32 = 1;

pub const MAX_KEY_TRANSFER_SIZE: u32 = SHARED_BUFFER_SLOT_SIZE * MAX_KEY_TRANSFER_SLOT_COUNT;

const _: () = assert!(
    MAX_KEY_TRANSFER_SLOT_COUNT as usize <= crate::shared_buffer::MAX_SHARED_BUFFER_SEQUENCE_SLOTS
);
const _: () = assert!(MAX_KEY_NAME_SIZE + MAX_KEY_PAYLOAD_SIZE <= MAX_KEY_TRANSFER_SIZE);

pub const MAX_KEY_READ_SIZE: u32 = MAX_KEY_PAYLOAD_SIZE;
const _: () = assert!(MAX_KEY_NAME_SIZE <= MAX_KEY_READ_SIZE);

wire_struct! {
    /// A broker-wide key or keyring ID in `1..=i32::MAX`.
    #[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
    pub struct KeyId {
        pub(crate) id: u32,
    }
    validate |key| KeyId::new(key.id).is_some()
}

impl KeyId {
    #[must_use]
    pub fn new(id: u32) -> Option<Self> {
        (id != 0 && i32::try_from(id).is_ok()).then_some(Self { id })
    }

    #[must_use]
    pub fn get(self) -> u32 {
        self.id
    }
}

wire_enum! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum KeyScope {
        Session,
        /// The caller's session keyring only if it still has this ID.
        SessionById(KeyId),
    }
}

wire_enum! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum KeyType {
        /// An opaque byte payload its holders may read.
        Data,
        /// Reads as its keys' IDs, in native endianness.
        Keyring,
    }
}

impl KeyType {
    /// An anonymous keyring has an empty name, as returned by `KeyFormat::Name`.
    #[must_use]
    pub fn is_valid_search_name(self, length: usize) -> bool {
        (self == Self::Keyring && length == 0) || is_valid_key_name(length)
    }
}

wire_enum! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum KeyFormat {
        Raw,
        /// The name bytes, or no bytes for an anonymous keyring.
        Name,
    }
}

wire_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct KeyInfo {
        pub key_type: KeyType,
        /// Readable length.
        pub size: u32,
    }
}

wire_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SearchKeyRequest {
        pub scope: KeyScope,
        pub key_type: KeyType,
        /// The key name.
        pub buffer: SharedBufferSequence,
    }
    validate |request| request.key_type.is_valid_search_name(request.buffer.length() as usize)
}

wire_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct AddKeyRequest {
        pub scope: KeyScope,
        pub key_type: KeyType,
        pub name_length: u16,
        pub payload_length: u16,
        /// The name, then the payload.
        pub buffer: SharedBufferSequence,
    }
    validate |request| is_valid_key_input(
        usize::from(request.name_length),
        usize::from(request.payload_length),
    ) && request.buffer.length() == u32::from(request.name_length) + u32::from(request.payload_length)
}

wire_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReadKeyRequest {
        pub key: KeyId,
        pub format: KeyFormat,
        pub buffer: SharedBufferSequence,
    }
    validate |request| request.buffer.length() <= MAX_KEY_TRANSFER_SIZE
}

wire_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct UnlinkKeyRequest {
        pub scope: KeyScope,
        pub key: KeyId,
    }
}

#[must_use]
pub fn is_valid_key_input(name_len: usize, payload_len: usize) -> bool {
    is_valid_key_name(name_len) && payload_len <= MAX_KEY_PAYLOAD_SIZE as usize
}

#[must_use]
pub fn is_valid_key_name(length: usize) -> bool {
    (1..=MAX_KEY_NAME_SIZE as usize).contains(&length)
}

wire_enum! {
    #[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum KeyError {
        /// Missing and inaccessible keys are indistinguishable.
        #[error("key unavailable")]
        Unavailable,
        #[error("unsupported key operation")]
        Unsupported,
        #[error("invalid key operation input")]
        InvalidArgument,
        #[error("output needs {0} bytes")]
        ShortBuffer(u32),
        #[error("no room for more keys")]
        NoSpace,
        #[error("the specified key is not a keyring")]
        NotKeyring,
        #[error("key is not linked to this keyring")]
        NotLinked,
    }
}

wire_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct JoinSessionKeyringRequest {
        /// `None` creates an anonymous keyring; a name joins or creates one in this job.
        pub name: Option<SharedBufferSequence>,
    }
    validate |request| request
        .name
        .is_none_or(|name| is_valid_key_name(name.length() as usize))
}
