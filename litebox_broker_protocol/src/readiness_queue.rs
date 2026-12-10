// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Readiness queue protocol types.
//!
//! A readiness queue watches other broker objects and queues entries whose
//! watched readiness occurs, so one wait covers many objects. Every reference
//! to a queue shares its entries. An entry is identified by its target object
//! together with a caller-chosen key, so one object may be watched under
//! several keys.

use bitflags::bitflags;
use thiserror::Error;

use crate::readiness::ReadinessFlags;

/// Maximum number of ready events one take-ready request returns.
pub const MAX_READINESS_QUEUE_EVENTS: u32 = 4096;

/// Encoded size in bytes of one [`ReadyEvent`] in a take-ready buffer.
pub const READY_EVENT_SIZE: u32 = 12;

bitflags! {
    /// How a readiness queue entry reports its watched readiness.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct ReadinessQueueEntryFlags: u8 {
        /// Report the entry once each time its target publishes watched
        /// readiness, rather than for as long as that readiness persists.
        const EDGE_TRIGGERED = 1 << 0;
        /// Disable the entry after it is reported once, until it is modified.
        const ONE_SHOT = 1 << 1;
    }
}

wire_struct! {
    /// What a readiness queue entry watches and how it reports it.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct ReadinessQueueInterest {
        /// Target readiness to report. Other target readiness is ignored.
        pub readiness: ReadinessFlags,
        /// Reporting mode.
        pub flags: ReadinessQueueEntryFlags,
        /// Caller-chosen value returned with each of the entry's events.
        pub token: u64,
    }
}

/// One ready entry reported by a readiness queue.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadyEvent {
    /// The entry's token.
    pub token: u64,
    /// The entry's watched readiness that its target currently has.
    pub readiness: ReadinessFlags,
}

impl ReadyEvent {
    /// Returns this event's encoding in a take-ready buffer.
    #[must_use]
    pub fn encode(self) -> [u8; READY_EVENT_SIZE as usize] {
        let mut bytes = [0; READY_EVENT_SIZE as usize];
        bytes[..8].copy_from_slice(&self.token.to_le_bytes());
        bytes[8..].copy_from_slice(&self.readiness.0.to_le_bytes());
        bytes
    }

    /// Decodes an event from its encoding in a take-ready buffer.
    #[must_use]
    pub fn decode(bytes: &[u8; READY_EVENT_SIZE as usize]) -> Self {
        let mut token = [0; 8];
        token.copy_from_slice(&bytes[..8]);
        let mut readiness = [0; 4];
        readiness.copy_from_slice(&bytes[8..]);
        Self {
            token: u64::from_le_bytes(token),
            readiness: ReadinessFlags(u32::from_le_bytes(readiness)),
        }
    }
}

wire_enum! {
    /// Readiness queue operation failure that is meaningful to the guest ABI.
    #[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum ReadinessQueueError {
        #[error("the queue already has an entry for the object and key")]
        AlreadyRegistered,
        #[error("the queue has no entry for the object and key")]
        NotRegistered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_event_encoding_round_trips() {
        let event = ReadyEvent {
            token: 0x0102_0304_0506_0708,
            readiness: ReadinessFlags::READ | ReadinessFlags::CLOSED,
        };
        let bytes = event.encode();
        assert_eq!(&bytes[..8], &0x0102_0304_0506_0708u64.to_le_bytes());
        assert_eq!(ReadyEvent::decode(&bytes), event);
    }
}
