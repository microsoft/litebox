// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Readiness queue protocol types.
//!
//! A readiness queue watches other broker objects and queues entries whose
//! watched readiness occurs, so one wait covers many objects. Every reference
//! to a queue shares its entries. An entry is identified by its target object
//! together with a caller-chosen key, so one object may be watched under
//! several keys.
//!
//! Some objects' readiness is the guest's state rather than the broker's, such
//! as which signals a signal mask selects are pending. A queue keeps entries
//! for them like any other, but never queues them: their holders list them as
//! [`GuestEntry`]s, decide which are ready, and claim each one they report, so
//! concurrent waiters report a one-shot entry, or an edge-triggered entry's
//! edge, only once.

use bitflags::bitflags;
use thiserror::Error;

use crate::readiness::ReadinessFlags;

/// Maximum number of ready events one take-ready request returns.
pub const MAX_READINESS_QUEUE_EVENTS: u32 = 4096;

/// Encoded size in bytes of one [`ReadyEvent`] in a take-ready buffer.
pub const READY_EVENT_SIZE: u32 = 12;

/// Encoded size in bytes of one [`GuestEntry`] in a list buffer.
pub const GUEST_ENTRY_SIZE: u32 = 48;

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

/// One enabled entry whose readiness the guest decides.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GuestEntry {
    /// The entry's ID, stable while the entry exists.
    pub id: u64,
    /// How many times the entry was modified or claimed at a new edge,
    /// wrapping, so callers can tell a revised entry from the one they saw.
    pub revision: u32,
    /// The entry's watched readiness, reporting mode, and token.
    pub interest: ReadinessQueueInterest,
    /// The target's guest state, which only the guest interprets.
    pub state: u64,
    /// The edge an edge-triggered entry was last claimed at since it was
    /// added or modified, if any.
    pub claimed_edge: Option<u64>,
}

impl GuestEntry {
    /// Returns this entry's encoding in a list buffer.
    #[must_use]
    pub fn encode(self) -> [u8; GUEST_ENTRY_SIZE as usize] {
        let mut bytes = [0; GUEST_ENTRY_SIZE as usize];
        bytes[..8].copy_from_slice(&self.id.to_le_bytes());
        bytes[8..16].copy_from_slice(&self.interest.token.to_le_bytes());
        bytes[16..24].copy_from_slice(&self.state.to_le_bytes());
        bytes[24..28].copy_from_slice(&self.interest.readiness.0.to_le_bytes());
        bytes[28..32].copy_from_slice(&self.revision.to_le_bytes());
        bytes[32] = self.interest.flags.bits();
        if let Some(edge) = self.claimed_edge {
            bytes[33] = 1;
            bytes[40..48].copy_from_slice(&edge.to_le_bytes());
        }
        bytes
    }

    /// Decodes an entry from its encoding in a list buffer, dropping unknown
    /// reporting flags.
    #[must_use]
    pub fn decode(bytes: &[u8; GUEST_ENTRY_SIZE as usize]) -> Self {
        let u64_at = |offset: usize| {
            let mut word = [0; 8];
            word.copy_from_slice(&bytes[offset..offset + 8]);
            u64::from_le_bytes(word)
        };
        let u32_at = |offset: usize| {
            let mut word = [0; 4];
            word.copy_from_slice(&bytes[offset..offset + 4]);
            u32::from_le_bytes(word)
        };
        Self {
            id: u64_at(0),
            revision: u32_at(28),
            interest: ReadinessQueueInterest {
                readiness: ReadinessFlags(u32_at(24)),
                flags: ReadinessQueueEntryFlags::from_bits_truncate(bytes[32]),
                token: u64_at(8),
            },
            state: u64_at(16),
            claimed_edge: (bytes[33] != 0).then(|| u64_at(40)),
        }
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

    #[test]
    fn guest_entry_encoding_round_trips() {
        let entry = GuestEntry {
            id: 7,
            revision: 0x0a0b_0c0d,
            interest: ReadinessQueueInterest {
                readiness: ReadinessFlags::READ | ReadinessFlags::ERROR,
                flags: ReadinessQueueEntryFlags::EDGE_TRIGGERED
                    | ReadinessQueueEntryFlags::ONE_SHOT,
                token: 0x0102_0304_0506_0708,
            },
            state: 0x8000_0000_0000_0001,
            claimed_edge: Some(0x1122_3344_5566_7788),
        };
        assert_eq!(GuestEntry::decode(&entry.encode()), entry);
        let unclaimed = GuestEntry {
            claimed_edge: None,
            ..entry
        };
        assert_eq!(GuestEntry::decode(&unclaimed.encode()), unclaimed);
    }
}
