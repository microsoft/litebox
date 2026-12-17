// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! One grant at a time for a single-port virtio console. Slot positions are
//! local to the current grant; neither direction carries console contents.

use crate::envelope::Protocol;
use alloc::vec::Vec;
use zerocopy::{FromBytes, Immutable, IntoBytes};

#[derive(Clone, Copy, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct Grant {
    /// Number of device completions in `rx`.
    pub completed: u16,
    /// Lengths in FIFO order. Zero is a returned empty buffer, not EOF.
    pub rx: [u16; 16],
    /// Available receive buffers, excluding this batch's completions.
    pub free: u16,
    /// Number of staged output buffers, including the last partial one.
    pub staged: u16,
}

#[derive(Clone, Copy, Debug, Default, FromBytes, Immutable, IntoBytes)]
#[repr(C)]
pub struct Commands {
    /// Bit i: make RX completion i readable. Recycle all other completions.
    pub deliver: u16,
    /// Number of free or recycled slots to post.
    pub refill: u16,
    /// Length in slots of the TX prefix to post with one notification.
    pub transmit: u16,
}

impl Grant {
    pub fn encode(&self) -> Option<Vec<u8>> {
        Protocol::VIRTIO_CONSOLE.wrap(self.as_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let grant = Self::read_from_bytes(Protocol::VIRTIO_CONSOLE.single_payload(bytes)?).ok()?;
        (usize::from(grant.completed) <= grant.rx.len()).then_some(grant)
    }
}

impl Commands {
    pub fn encode(&self) -> Option<Vec<u8>> {
        Protocol::VIRTIO_CONSOLE.wrap(self.as_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        Self::read_from_bytes(Protocol::VIRTIO_CONSOLE.single_payload(bytes)?).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn console_messages_have_a_direction_and_a_bounded_count() {
        let mut grant = Grant::default();
        let bytes = grant.encode().unwrap();
        assert!(Grant::decode(&bytes).is_some());
        assert!(Commands::decode(&bytes).is_none());
        grant.completed = 17;
        assert!(Grant::decode(&grant.encode().unwrap()).is_none());
        let mut reply = Commands::default().encode().unwrap();
        assert!(Commands::decode(&reply).is_some());
        assert!(Grant::decode(&reply).is_none());
        assert!(Commands::decode(&reply[..reply.len() - 1]).is_none());
        reply[..4].copy_from_slice(Protocol::VIRTIO_NET.as_bytes());
        assert!(Commands::decode(&reply).is_none());
    }
}
