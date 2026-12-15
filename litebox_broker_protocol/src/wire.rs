// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Positional, little-endian broker control-channel codec, without padding.
//!
//! Family DTO modules declare types and their wire layouts together. This module
//! keeps framing, the per-family codecs for special values and bitflags, and the
//! codecs for variable-size values carried in shared buffers.
//! Enum tags are zero-based declaration ordinals; options use a strict boolean
//! followed by the value only when present. Handshake and active frames start
//! with distinct phase bytes. Notifications have their own channel and no phase.

use alloc::vec::Vec;
use thiserror::Error;

use crate::authority::{AuthorityTerm, MAX_AUTHORITY_TERMS, Subject};
use crate::message::{
    BrokerHandshakeRequest, BrokerHandshakeResponse, BrokerNotification, BrokerRequest,
    BrokerResponse,
};
use crate::shared_buffer::{MAX_SHARED_BUFFER_SEQUENCE_SLOTS, SHARED_BUFFER_SLOT_SIZE};

pub(crate) use primitive::{Decoder, Encoder};

mod authority;
mod fs;
mod primitive;
mod process;
mod readiness_queue;
mod shared_futex;
mod socket;
mod terminal;
mod vsock_socket;

// Leading phase byte lets handshake/active enums reuse tag spaces and rejects wrong-phase frames before decoding the body.
const HANDSHAKE_PHASE: u8 = 0;
const ACTIVE_PHASE: u8 = 1;

/// Maximum byte length of any encoded active request or response.
pub const MAX_ENCODED_ACTIVE_MESSAGE_SIZE: usize =
    1 + max_size(&[BrokerRequest::MAX_SIZE, BrokerResponse::MAX_SIZE]);

/// Maximum byte length of any encoded broker notification.
pub const MAX_ENCODED_NOTIFICATION_SIZE: usize = BrokerNotification::MAX_SIZE;

/// Error produced while encoding or decoding a broker wire message.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireError {
    #[error("truncated broker wire frame")]
    TruncatedFrame,
    #[error("trailing broker wire bytes")]
    TrailingBytes,
    #[error("invalid broker wire tag")]
    InvalidTag,
    #[error("broker wire message is not valid in this protocol phase")]
    WrongMessagePhase,
    #[error("broker wire offset overflow")]
    OffsetOverflow,
    #[error("broker wire value exceeds the protocol size limits")]
    TooLarge,
    #[error("broker wire value allocation failed")]
    OutOfMemory,
}

pub(crate) trait Wire: Sized {
    const MAX_SIZE: usize;

    fn encode(&self, encoder: &mut Encoder);
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, WireError>;
}

pub(crate) const fn max_size(sizes: &[usize]) -> usize {
    let mut maximum = 0;
    let mut remaining = sizes;
    while let Some((&size, rest)) = remaining.split_first() {
        maximum = if size > maximum { size } else { maximum };
        remaining = rest;
    }
    maximum
}

/// Encodes `value` into a fixed-size slot, zero-filling the bytes after it, for
/// arrays of values in shared buffers.
pub(crate) fn encode_padded<T: Wire, const N: usize>(value: &T) -> [u8; N] {
    const { assert!(T::MAX_SIZE <= N) };
    let mut encoder = Encoder::default();
    value.encode(&mut encoder);
    let bytes = encoder.finish();
    let mut slot = [0; N];
    slot[..bytes.len()].copy_from_slice(&bytes);
    slot
}

/// Decodes a value [`encode_padded`] produced, rejecting nonzero fill.
pub(crate) fn decode_padded<T: Wire>(slot: &[u8]) -> Result<T, WireError> {
    let mut decoder = Decoder::new(slot);
    let value = T::decode(&mut decoder)?;
    if decoder.remaining().iter().any(|&byte| byte != 0) {
        return Err(WireError::TrailingBytes);
    }
    Ok(value)
}

fn encode_frame<T: Wire>(phase: u8, value: &T) -> Vec<u8> {
    let mut encoder = Encoder {
        bytes: Vec::with_capacity(1 + T::MAX_SIZE),
    };
    phase.encode(&mut encoder);
    value.encode(&mut encoder);
    encoder.finish()
}

fn decode_frame<T: Wire>(frame: &[u8], expected_phase: u8) -> Result<T, WireError> {
    let mut decoder = Decoder::new(frame);
    match u8::decode(&mut decoder)? {
        phase if phase == expected_phase => {}
        HANDSHAKE_PHASE | ACTIVE_PHASE => return Err(WireError::WrongMessagePhase),
        _ => return Err(WireError::InvalidTag),
    }
    let value = T::decode(&mut decoder)?;
    decoder.finish()?;
    Ok(value)
}

/// Encodes a broker handshake request body, including its non-empty phase tag.
pub fn encode_handshake_request(request: &BrokerHandshakeRequest) -> Vec<u8> {
    encode_frame(HANDSHAKE_PHASE, request)
}

/// Decodes a broker handshake request body.
pub fn decode_handshake_request(frame: &[u8]) -> Result<BrokerHandshakeRequest, WireError> {
    decode_frame(frame, HANDSHAKE_PHASE)
}

/// Encodes a broker request body, including its non-empty phase tag.
pub fn encode_request(request: &BrokerRequest) -> Vec<u8> {
    encode_frame(ACTIVE_PHASE, request)
}

/// Decodes a broker request body.
pub fn decode_request(frame: &[u8]) -> Result<BrokerRequest, WireError> {
    decode_frame(frame, ACTIVE_PHASE)
}

/// Encodes a broker handshake response body, including its non-empty phase tag.
pub fn encode_handshake_response(response: &BrokerHandshakeResponse) -> Vec<u8> {
    encode_frame(HANDSHAKE_PHASE, response)
}

/// Decodes a broker handshake response body.
pub fn decode_handshake_response(frame: &[u8]) -> Result<BrokerHandshakeResponse, WireError> {
    decode_frame(frame, HANDSHAKE_PHASE)
}

/// Encodes a broker response body, including its non-empty phase tag.
pub fn encode_response(response: &BrokerResponse) -> Vec<u8> {
    encode_frame(ACTIVE_PHASE, response)
}

/// Decodes a broker response body.
pub fn decode_response(frame: &[u8]) -> Result<BrokerResponse, WireError> {
    decode_frame(frame, ACTIVE_PHASE)
}

/// Encodes a broker notification body, including its non-empty enum tag.
pub fn encode_notification(notification: &BrokerNotification) -> Vec<u8> {
    let mut encoder = Encoder {
        bytes: Vec::with_capacity(MAX_ENCODED_NOTIFICATION_SIZE),
    };
    notification.encode(&mut encoder);
    encoder.finish()
}

/// Decodes a broker notification body.
pub fn decode_notification(frame: &[u8]) -> Result<BrokerNotification, WireError> {
    let mut decoder = Decoder::new(frame);
    let notification = BrokerNotification::decode(&mut decoder)?;
    decoder.finish()?;
    Ok(notification)
}

/// Maximum byte length of authority terms as [`encode_terms`] encodes them,
/// which fits one shared-buffer sequence.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion below bounds the size"
)]
pub const MAX_ENCODED_TERMS_SIZE: u32 =
    authority::list_size(MAX_AUTHORITY_TERMS, AuthorityTerm::MAX_SIZE) as u32;
const _: () = assert!(
    MAX_ENCODED_TERMS_SIZE as usize
        <= MAX_SHARED_BUFFER_SEQUENCE_SLOTS * SHARED_BUFFER_SLOT_SIZE as usize
);

/// Maximum byte length of a subject as [`encode_subject`] encodes it, which
/// fits one shared-buffer slot.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the assertion below bounds the size"
)]
pub const MAX_ENCODED_SUBJECT_SIZE: u32 = Subject::MAX_SIZE as u32;
const _: () = assert!(MAX_ENCODED_SUBJECT_SIZE <= SHARED_BUFFER_SLOT_SIZE);

/// An encoder with room for exactly `size` bytes.
fn reserved_encoder(size: usize) -> Result<Encoder, WireError> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size)
        .map_err(|_| WireError::OutOfMemory)?;
    Ok(Encoder { bytes })
}

/// Encodes `terms` for a shared buffer, as given: the broker validates and
/// canonicalizes the terms it decodes.
///
/// Fails with [`WireError::TooLarge`] if there are more than
/// [`MAX_AUTHORITY_TERMS`] terms, even repeated ones, or one is not
/// [`AuthorityTerm::within_size_limits`].
pub fn encode_terms(terms: &[AuthorityTerm]) -> Result<Vec<u8>, WireError> {
    if terms.len() > MAX_AUTHORITY_TERMS || !terms.iter().all(AuthorityTerm::within_size_limits) {
        return Err(WireError::TooLarge);
    }
    let mut encoder = reserved_encoder(authority::terms_size(terms))?;
    authority::encode_list(terms, &mut encoder);
    Ok(encoder.finish())
}

/// Decodes terms that [`encode_terms`] encoded, in their encoded order.
pub fn decode_terms(bytes: &[u8]) -> Result<Vec<AuthorityTerm>, WireError> {
    let mut decoder = Decoder::new(bytes);
    let terms = authority::decode_list(&mut decoder, MAX_AUTHORITY_TERMS)?;
    decoder.finish()?;
    Ok(terms)
}

/// Encodes `subject` for a shared buffer, as given: the broker canonicalizes
/// the subject it decodes.
///
/// Fails with [`WireError::TooLarge`] if the subject is not
/// [`Subject::within_size_limits`].
pub fn encode_subject(subject: &Subject) -> Result<Vec<u8>, WireError> {
    if !subject.within_size_limits() {
        return Err(WireError::TooLarge);
    }
    let mut encoder = reserved_encoder(authority::subject_size(subject))?;
    subject.encode(&mut encoder);
    Ok(encoder.finish())
}

/// Decodes a subject that [`encode_subject`] encoded.
pub fn decode_subject(bytes: &[u8]) -> Result<Subject, WireError> {
    let mut decoder = Decoder::new(bytes);
    let subject = Subject::decode(&mut decoder)?;
    decoder.finish()?;
    Ok(subject)
}

#[cfg(test)]
mod tests;
