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

/// Room for IDKS endorsements of up to 64 KiB of data, plus their overhead.
pub const MAX_KEY_TRANSFER_SLOT_COUNT: u32 = 2;

pub const MAX_KEY_TRANSFER_SIZE: u32 = SHARED_BUFFER_SLOT_SIZE * MAX_KEY_TRANSFER_SLOT_COUNT;

const _: () = assert!(
    MAX_KEY_TRANSFER_SLOT_COUNT as usize <= crate::shared_buffer::MAX_SHARED_BUFFER_SEQUENCE_SLOTS
);
const _: () = assert!(MAX_KEY_NAME_SIZE + MAX_KEY_PAYLOAD_SIZE <= MAX_KEY_TRANSFER_SIZE);

pub const MAX_KEY_READ_SIZE: u32 = MAX_KEY_PAYLOAD_SIZE;
const _: () = assert!(MAX_KEY_NAME_SIZE <= MAX_KEY_READ_SIZE);

pub const MAX_KEY_CONTEXT_SIZE: u32 = 2048;

pub const KEY_USAGE_SIZE: u32 = 4;

pub const MAX_DERIVED_KEY_SIZE: u32 = 32;

pub const PERSISTENT_ROOT_KEY_NAME: &[u8] = b"persistent";

pub const PER_BOOT_ROOT_KEY_NAME: &[u8] = b"per-boot";

pub const ATTESTATION_KEY_NAME: &[u8] = b"litebox:attestation";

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
        /// System keys are usable but never readable. Derivations bind the program ID.
        Program(ProgramId),
    }
}

wire_enum! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum ProgramId {
        /// The shim supplies the TA identity, as it supplies a file request's user.
        Ta {
            /// Little-endian `TEE_UUID` layout.
            uuid: [u8; 16],
        },
    }
}

/// Shim-provided claims at the start of an endorsement request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaAttributes {
    pub version: u32,
    /// SHA-256 of the TA image.
    pub digest: [u8; 32],
    pub loaded_at_runtime: bool,
}

pub const TA_ATTRIBUTES_SIZE: usize = 4 + 32 + 1;

impl TaAttributes {
    #[must_use]
    pub fn to_bytes(&self) -> [u8; TA_ATTRIBUTES_SIZE] {
        let mut bytes = [0; TA_ATTRIBUTES_SIZE];
        bytes[..4].copy_from_slice(&self.version.to_le_bytes());
        bytes[4..36].copy_from_slice(&self.digest);
        bytes[36] = u8::from(self.loaded_at_runtime);
        bytes
    }

    #[must_use]
    pub fn from_bytes(bytes: &[u8; TA_ATTRIBUTES_SIZE]) -> Option<Self> {
        let mut version = [0; 4];
        version.copy_from_slice(&bytes[..4]);
        let mut digest = [0; 32];
        digest.copy_from_slice(&bytes[4..36]);
        let loaded_at_runtime = match bytes[36] {
            0 => false,
            1 => true,
            _ => return None,
        };
        Some(Self {
            version: u32::from_le_bytes(version),
            digest,
            loaded_at_runtime,
        })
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
        Root,
        Asymmetric,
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
    pub enum Kdf {
        HmacSha256,
    }
}

wire_enum! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum EndorsementFraming {
        /// Inside the statement.
        Embedded,
        /// Before the statement, which records its length.
        Prefix,
    }
}

wire_enum! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum KeyOperation {
        /// The broker inserts the program ID after the little-endian 32-bit usage.
        Derive { kdf: Kdf, key_length: u8 },
        /// Input is [`TaAttributes`] followed by data. The broker supplies the deployment
        /// claims and signs the complete IDKS statement, never caller-selected bytes alone.
        Endorse(EndorsementFraming),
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
        /// Bytes added to the caller's data, including the signature.
        pub endorsement_overhead: u32,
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

wire_struct! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ComputeKeyRequest {
        pub scope: KeyScope,
        pub key: KeyId,
        pub operation: KeyOperation,
        pub input_length: u32,
        /// Output overwrites the input.
        pub buffer: SharedBufferSequence,
    }
    validate |request| request.buffer.length() <= MAX_KEY_TRANSFER_SIZE
        && request.input_length <= request.buffer.length()
        && request.operation.accepts_input(request.input_length as usize)
        && request.operation.min_output_length() <= request.buffer.length() as usize
}

#[must_use]
pub fn is_valid_derivation(context_length: usize, key_length: usize) -> bool {
    (KEY_USAGE_SIZE as usize..=MAX_KEY_CONTEXT_SIZE as usize).contains(&context_length)
        && (1..=MAX_DERIVED_KEY_SIZE as usize).contains(&key_length)
}

impl KeyOperation {
    /// A malformed request terminates the association.
    #[must_use]
    pub fn accepts_input(self, input_length: usize) -> bool {
        match self {
            Self::Derive { key_length, .. } => {
                is_valid_derivation(input_length, usize::from(key_length))
            }
            Self::Endorse(_) => input_length >= TA_ATTRIBUTES_SIZE,
        }
    }

    /// `None` if only the buffer bounds it.
    #[must_use]
    pub fn max_output_length(self) -> Option<usize> {
        match self {
            Self::Derive { key_length, .. } => Some(usize::from(key_length)),
            Self::Endorse(_) => None,
        }
    }

    #[must_use]
    pub fn min_output_length(self) -> usize {
        match self {
            Self::Derive { key_length, .. } => usize::from(key_length),
            Self::Endorse(_) => 0,
        }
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
