// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-issued IDs, not guest-supplied keys. Keep values dense because
//! every socket operation scans the live entries to publish readiness.
//! Removal moves the last entry, so iteration order is unspecified. Keys
//! remain monotonic: retired TCP flows may still have a live driver grant.

use alloc::vec::Vec;
use litebox_broker_core::{BrokerError, Result};

#[cfg(test)]
mod tests;

const FREE: usize = usize::MAX;

pub(super) struct Slots<T> {
    // A live slot holds its dense position; a free one links the free list.
    positions: Vec<usize>,
    first_free: usize,
    entries: Vec<(u64, T)>,
    limit: usize,
    // Low bits select a slot. The remaining bits never repeat, even when
    // the last object is dropped while its ID is still in a driver turn.
    stride: u64,
    generation: u64,
}

impl<T> Slots<T> {
    pub fn new(limit: usize) -> Self {
        // At most 32 index bits, leaving at least 32 generation bits.
        // With the VM's 1024 socket limit the split is 10/54.
        let limit = limit.min(u32::MAX as usize);
        Self {
            positions: Vec::new(),
            first_free: FREE,
            entries: Vec::new(),
            limit,
            stride: (limit as u64).next_power_of_two(),
            generation: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&u64, &T)> {
        self.entries.iter().map(|(id, value)| (id, value))
    }

    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.entries.iter().map(|(_, value)| value)
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.entries.iter_mut().map(|(_, value)| value)
    }

    fn slot(&self, id: u64) -> usize {
        usize::try_from(id & (self.stride - 1)).expect("slot fits usize")
    }

    fn position(&self, id: u64) -> Option<usize> {
        // Even a free-list link may be in bounds. Only a full ID match
        // proves that the referenced live value belongs to this caller.
        let at = *self.positions.get(self.slot(id))?;
        (self.entries.get(at)?.0 == id).then_some(at)
    }

    pub fn get(&self, id: u64) -> Option<&T> {
        Some(&self.entries[self.position(id)?].1)
    }

    pub fn get_mut(&mut self, id: u64) -> Option<&mut T> {
        let at = self.position(id)?;
        Some(&mut self.entries[at].1)
    }

    /// Reserve before consuming a queued accept or publishing readiness.
    /// The stack lock excludes intervening insertions.
    pub fn reserve(&mut self) -> Result<()> {
        if self.generation.checked_add(self.stride).is_none() || self.len() >= self.limit {
            return Err(BrokerError::ResourceExhausted);
        }
        if self.first_free == FREE {
            self.positions
                .try_reserve(1)
                .map_err(|_| BrokerError::OutOfMemory)?;
        }
        self.entries
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)
    }

    pub fn insert_reserved(&mut self, value: T) -> u64 {
        debug_assert!(self.len() < self.limit);
        let slot = if self.first_free == FREE {
            self.positions.push(self.entries.len());
            self.positions.len() - 1
        } else {
            let slot = self.first_free;
            self.first_free = core::mem::replace(&mut self.positions[slot], self.entries.len());
            slot
        };
        let id = self.generation | slot as u64;
        self.generation = self
            .generation
            .checked_add(self.stride)
            .expect("ID reserved before insertion");
        self.entries.push((id, value));
        id
    }

    pub fn remove(&mut self, id: u64) -> Option<T> {
        let at = self.position(id)?;
        let (_, value) = self.entries.swap_remove(at);
        if let Some((moved, _)) = self.entries.get(at) {
            let slot = self.slot(*moved);
            self.positions[slot] = at;
        }
        if self.entries.is_empty() {
            // Release high-water storage but never reset the ID sequence.
            self.entries = Vec::new();
            self.positions = Vec::new();
            self.first_free = FREE;
        } else {
            let slot = self.slot(id);
            self.positions[slot] = self.first_free;
            self.first_free = slot;
        }
        Some(value)
    }
}
