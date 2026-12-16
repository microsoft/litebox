// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned readiness queue operations.
//!
//! Each entry holds a registration in its target's watchers, and a
//! publication that includes the entry's watched readiness queues the entry.
//! Taking ready entries re-checks each target's current readiness, so stale
//! publications report nothing.
//!
//! Entries for objects whose readiness the guest decides are never queued:
//! the process that added one lists it with its target's guest state, decides
//! whether it is ready, and claims each one it reports, so that concurrent
//! waiters report a one-shot entry, or an edge-triggered entry's edge, only
//! once. Listing starts after the entry last claimed, and takes alternate
//! between the queued entries and these, so neither kind hides the other.
//!
//! Lock order: a target's locks, then a queue's state, then its watchers. A
//! queue never touches a target while holding its state, and drops targets
//! only after releasing it, since dropping an object may publish to the
//! queue.

use alloc::collections::VecDeque;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use hashbrown::HashMap;
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fd::FdPollState;
use litebox_broker_protocol::fs::{FileAccessMode, FileOpenFlags, FileStatusFlags};
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::readiness_queue::{
    GuestEntry, ReadinessQueueEntryFlags, ReadinessQueueError, ReadinessQueueInterest, ReadyEvent,
};
use spin::Mutex;
use spin::rwlock::RwLock;

#[cfg(test)]
use crate::object::ObjectRights;
use crate::object::{self, ObjectEntry, StatusFlags};
use crate::process::ProcessKey;
use crate::quota::QuotaReservation;
use crate::readiness::{ReadinessRegistration, ReadinessSink, ReadinessWatchers};
use crate::{BrokerError, BrokerProcess, Result};

/// Guest-visible result of a readiness queue operation.
pub type ReadinessQueueResult<T> = core::result::Result<T, ReadinessQueueError>;

/// Creates an empty readiness queue, whose reference publishes readiness
/// through `readiness_sink`.
pub fn create(
    process: &BrokerProcess,
    readiness_sink: &Arc<dyn ReadinessSink>,
) -> Result<ObjectHandle> {
    let status = StatusFlags::new(FileOpenFlags::NONE)?;
    let rights = process
        .core
        .policy
        .principal_object_rights(process.caller_credential)?;
    let reference = process.reserve_object_reference(rights)?;
    let registration = ReadinessRegistration::new(reference.handle(), Arc::clone(readiness_sink));
    let queue = Queue::new();
    queue.watchers.lock().watch(&registration)?;
    reference.commit_with_readiness(
        ObjectEntry::ReadinessQueue(ReadinessQueueObject { queue, status }),
        Some(registration),
    )
}

/// Adds an entry watching `target` under `key`, queueing it at once if the
/// target already has the watched readiness.
///
/// Fails with `UnsupportedOperation` if the target's readiness cannot be
/// watched, as for a readiness queue.
#[cfg(test)]
pub(crate) fn add(
    process: &BrokerProcess,
    queue: ObjectHandle,
    target: ObjectHandle,
    key: u64,
    interest: ReadinessQueueInterest,
) -> Result<ReadinessQueueResult<()>> {
    let queue = authorized_queue(process, queue, ObjectRights::WRITE)?;
    let target = process.authorized_object(target, ObjectRights::WAIT)?;
    queue.add(process, &target, key, interest)
}

/// Replaces the interest of the entry watching `target` under `key`,
/// re-enabling it and queueing it if the target has the new watched
/// readiness.
#[cfg(test)]
fn modify(
    process: &BrokerProcess,
    queue: ObjectHandle,
    target: ObjectHandle,
    key: u64,
    interest: ReadinessQueueInterest,
) -> Result<ReadinessQueueResult<()>> {
    let queue = authorized_queue(process, queue, ObjectRights::WRITE)?;
    let target = process.authorized_object(target, ObjectRights::WAIT)?;
    Ok(queue.modify(&target, key, interest))
}

/// Removes the entry watching `target` under `key`.
#[cfg(test)]
fn remove(
    process: &BrokerProcess,
    queue: ObjectHandle,
    target: ObjectHandle,
    key: u64,
) -> Result<ReadinessQueueResult<()>> {
    let queue = authorized_queue(process, queue, ObjectRights::WRITE)?;
    let target = process.authorized_object(target, ObjectRights::WAIT)?;
    Ok(queue.remove(&target, key))
}

/// Events a take returned.
#[derive(Debug, PartialEq, Eq)]
pub struct Taken {
    /// The events of the ready entries taken.
    pub events: Vec<ReadyEvent>,
    /// How many enabled entries whose readiness the guest decides the
    /// caller added.
    pub guest_entries: usize,
    /// Whether guest entries have priority on this take.
    pub guest_turn: bool,
}

#[cfg(test)]
pub(crate) fn take_ready(
    process: &BrokerProcess,
    queue: ObjectHandle,
    max_events: usize,
) -> Result<Taken> {
    let queue = authorized_queue(process, queue, ObjectRights::WAIT)?;
    queue.take(process, max_events)
}

/// Lists up to `max_entries` of the enabled entries whose readiness the guest
/// decides that `process` added, in ID order from the first after `after`, or
/// if `None`, after the one last claimed, wrapping around, and removing those
/// whose targets closed.
#[cfg(test)]
pub(crate) fn list_guest_entries(
    process: &BrokerProcess,
    queue: ObjectHandle,
    after: Option<u64>,
    max_entries: usize,
) -> Result<Vec<GuestEntry>> {
    let queue = authorized_queue(process, queue, ObjectRights::WAIT)?;
    queue.list_guest_entries(process, after, max_entries)
}

#[cfg(test)]
pub(crate) fn claim_guest_entry(
    process: &BrokerProcess,
    queue: ObjectHandle,
    entry: GuestEntry,
    edge: u64,
) -> Result<bool> {
    let queue = authorized_queue(process, queue, ObjectRights::WAIT)?;
    Ok(queue.claim_guest_entry(process, entry.id, entry.revision, Some(edge)))
}

#[cfg(test)]
fn authorized_queue(
    process: &BrokerProcess,
    handle: ObjectHandle,
    rights: ObjectRights,
) -> Result<Arc<Queue>> {
    queue_from_object(process.authorized_object(handle, rights)?.as_ref())
}

pub(crate) fn queue_from_object(object: &RwLock<ObjectEntry>) -> Result<Arc<Queue>> {
    match &*object.read() {
        ObjectEntry::ReadinessQueue(queue) => Ok(Arc::clone(&queue.queue)),
        _ => Err(BrokerError::InvalidRights),
    }
}

/// A readiness queue, whose references share its entries and status flags.
pub(crate) struct ReadinessQueueObject {
    queue: Arc<Queue>,
    status: StatusFlags,
}

impl ReadinessQueueObject {
    pub(crate) fn poll_state(&self, process: &BrokerProcess, object: ObjectHandle) -> FdPollState {
        let mut state = self.queue.state.lock();
        let flags = state.readiness();
        if flags.is_empty() && state.guest_count(process.key()) != 0 {
            FdPollState::GuestQueue(object)
        } else {
            FdPollState::Ready { object, flags }
        }
    }

    /// Returns `READ` if any entry is queued.
    pub(crate) fn readiness(&self) -> ReadinessFlags {
        self.queue.state.lock().readiness()
    }

    /// Publishes this queue's later readiness changes through `registration`
    /// until every clone of `registration` drops.
    pub(crate) fn watch(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.queue.watchers.lock().watch(registration)
    }

    /// Returns the queue's access mode and status flags.
    pub(crate) fn get_status_flags(&self) -> FileStatusFlags {
        self.status.get(FileAccessMode::ReadWrite)
    }

    /// Changes the status flags in `mask` to their values in `flags`.
    pub(crate) fn set_status_flags(&mut self, mask: FileOpenFlags, flags: FileOpenFlags) {
        self.status.set(mask, flags);
    }
}

pub(crate) struct Queue {
    state: Mutex<QueueState>,
    /// Registrations of the queue's references, woken when an entry is
    /// queued.
    watchers: Mutex<ReadinessWatchers>,
    /// Sink of every entry's registration, keyed by entry ID.
    entry_sink: Arc<dyn ReadinessSink>,
}

#[derive(Default)]
struct QueueState {
    entries: HashMap<u64, Entry>,
    entry_ids: HashMap<EntryKey, u64>,
    /// Queued entry IDs and the sequence numbers they were queued with.
    ready: VecDeque<(u64, u64)>,
    /// Whether a caller found no entry queued since the queue last woke its
    /// watchers, so it may be waiting while a take holds entries it will
    /// queue again.
    found_empty: bool,
    guest_owners: HashMap<ProcessKey, GuestOwner>,
    next_id: u64,
    next_sequence: u64,
}

#[derive(Default)]
struct GuestOwner {
    /// Sorted IDs. Capacity also covers disabled one-shots so rearming cannot fail.
    enabled: Vec<u64>,
    total: usize,
    /// The ID to list entries whose readiness the guest decides from: the
    /// one after the entry last claimed.
    cursor: u64,
    /// Whether the next take that finds entries queued while there are
    /// enabled guest entries leaves them for the guest's entries.
    guest_next: bool,
}

impl GuestOwner {
    fn enable(&mut self, id: u64) {
        let index = self.enabled.partition_point(|&other| other < id);
        self.enabled.insert(index, id);
    }

    fn disable(&mut self, id: u64) {
        let index = self
            .enabled
            .binary_search(&id)
            .expect("enabled guest entry");
        self.enabled.remove(index);
    }
}

/// Identifies an entry by its caller-chosen key and its target's address.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct EntryKey {
    key: u64,
    target: usize,
}

impl EntryKey {
    fn new(key: u64, target: &Arc<RwLock<ObjectEntry>>) -> Self {
        Self {
            key,
            target: Arc::as_ptr(target).addr(),
        }
    }
}

struct Entry {
    key: EntryKey,
    /// The watched object, held weakly so that the entry does not keep it
    /// open. Its allocation stays live, so its address is not reused while
    /// the entry exists.
    target: Weak<RwLock<ObjectEntry>>,
    interest: ReadinessQueueInterest,
    /// Whether the entry may be queued, which is false once a one-shot entry
    /// has reported an event.
    enabled: bool,
    queued: bool,
    /// Whether the guest decides the entry's readiness, so it is never
    /// queued.
    guest: bool,
    /// The process that added the entry, which alone decides a guest entry's
    /// readiness.
    owner: ProcessKey,
    /// How many times the entry was modified, or a guest entry claimed at a
    /// new edge, wrapping.
    revision: u32,
    /// The guest's edge an edge-triggered guest entry was last claimed at
    /// since it was added or modified.
    claimed_edge: Option<u64>,
    _registration: ReadinessRegistration,
    _quota: QuotaReservation,
}

impl Entry {
    fn guest_revision(&self, generation: u32) -> u64 {
        (u64::from(generation) << 32) | u64::from(self.revision)
    }
}

impl Queue {
    fn new() -> Arc<Self> {
        Arc::new_cyclic(|queue| Self {
            state: Mutex::new(QueueState::default()),
            watchers: Mutex::new(ReadinessWatchers::default()),
            entry_sink: Arc::new(EntrySink(queue.clone())),
        })
    }

    pub(crate) fn add(
        &self,
        process: &BrokerProcess,
        target: &Arc<RwLock<ObjectEntry>>,
        key: u64,
        interest: ReadinessQueueInterest,
    ) -> Result<ReadinessQueueResult<()>> {
        let key = EntryKey::new(key, target);
        if self.state.lock().entry_ids.contains_key(&key) {
            return Ok(Err(ReadinessQueueError::AlreadyRegistered));
        }
        let quota = self.reserve_entry(process)?;
        let id = {
            let mut state = self.state.lock();
            let id = state.next_id;
            state.next_id += 1;
            id
        };
        let registration =
            ReadinessRegistration::new(ObjectHandle(id), Arc::clone(&self.entry_sink));
        let guest = {
            let target = target.read();
            target.add_watcher(&registration)?;
            target.guest_readiness_state().is_some()
        };
        {
            let mut state = self.state.lock();
            if state.entry_ids.contains_key(&key) {
                return Ok(Err(ReadinessQueueError::AlreadyRegistered));
            }
            // Each entry is queued at most once, so this keeps queueing from
            // allocating.
            let ready_capacity = (state.entries.len() + 1).saturating_sub(state.ready.len());
            state
                .ready
                .try_reserve(ready_capacity)
                .map_err(|_| BrokerError::OutOfMemory)?;
            state
                .entries
                .try_reserve(1)
                .map_err(|_| BrokerError::OutOfMemory)?;
            state
                .entry_ids
                .try_reserve(1)
                .map_err(|_| BrokerError::OutOfMemory)?;
            if guest {
                state
                    .guest_owners
                    .try_reserve(1)
                    .map_err(|_| BrokerError::OutOfMemory)?;
                let owner = state.guest_owners.entry(process.key()).or_default();
                if owner
                    .enabled
                    .try_reserve(owner.total + 1 - owner.enabled.len())
                    .is_err()
                {
                    if owner.total == 0 {
                        state.guest_owners.remove(&process.key());
                    }
                    return Err(BrokerError::OutOfMemory);
                }
                owner.enable(id);
                owner.total += 1;
            }
            state.entry_ids.insert(key, id);
            state.entries.insert(
                id,
                Entry {
                    key,
                    target: Arc::downgrade(target),
                    interest,
                    enabled: true,
                    queued: false,
                    guest,
                    owner: process.key(),
                    revision: 0,
                    claimed_edge: None,
                    _registration: registration,
                    _quota: quota,
                },
            );
        }
        // Publications before the entry was inserted were ignored.
        self.poll(id, target);
        if guest {
            self.wake_for_guest_entry();
        }
        Ok(Ok(()))
    }

    pub(crate) fn modify(
        &self,
        target: &Arc<RwLock<ObjectEntry>>,
        key: u64,
        interest: ReadinessQueueInterest,
    ) -> ReadinessQueueResult<()> {
        let (id, guest) = {
            let mut state = self.state.lock();
            let Some(&id) = state.entry_ids.get(&EntryKey::new(key, target)) else {
                return Err(ReadinessQueueError::NotRegistered);
            };
            let entry = state
                .entries
                .get_mut(&id)
                .expect("every entry ID maps to an entry");
            entry.interest = interest;
            let enabled = core::mem::replace(&mut entry.enabled, true);
            entry.revision = entry.revision.wrapping_add(1);
            entry.claimed_edge = None;
            let (guest, owner) = (entry.guest, entry.owner);
            if guest && !enabled {
                state.guest_owner_mut(owner).enable(id);
            }
            (id, guest)
        };
        self.poll(id, target);
        if guest {
            self.wake_for_guest_entry();
        }
        Ok(())
    }

    pub(crate) fn remove(
        &self,
        target: &Arc<RwLock<ObjectEntry>>,
        key: u64,
    ) -> ReadinessQueueResult<()> {
        let removed = {
            let mut state = self.state.lock();
            let Some(&id) = state.entry_ids.get(&EntryKey::new(key, target)) else {
                return Err(ReadinessQueueError::NotRegistered);
            };
            state.remove(id)
        };
        drop(removed);
        Ok(())
    }

    fn take_ready(&self, max_events: usize) -> Result<Vec<ReadyEvent>> {
        let mut events = Vec::new();
        events
            .try_reserve_exact(max_events)
            .map_err(|_| BrokerError::OutOfMemory)?;
        // Entries queued during this call, including level-triggered entries
        // it queues again, are left for the next call.
        let end = self.state.lock().next_sequence;
        while events.len() < max_events {
            let (id, target) = {
                let mut state = self.state.lock();
                let Some(&(id, sequence)) = state.ready.front() else {
                    break;
                };
                if sequence >= end {
                    break;
                }
                state.ready.pop_front();
                let entry = state
                    .entries
                    .get_mut(&id)
                    .expect("every queued entry ID maps to an entry");
                entry.queued = false;
                (id, entry.target.clone())
            };
            let readiness = target
                .upgrade()
                .map(|target| object::readiness(&target).unwrap_or_default());
            let mut state = self.state.lock();
            let Some(readiness) = readiness else {
                // Like Linux, an entry is removed once its target closes.
                let removed = state.remove(id);
                drop(state);
                drop(removed);
                continue;
            };
            let Some(entry) = state.entries.get_mut(&id) else {
                continue;
            };
            let readiness = readiness & entry.interest.readiness;
            if !entry.enabled || readiness.is_empty() {
                continue;
            }
            events.push(ReadyEvent {
                token: entry.interest.token,
                readiness,
            });
            let flags = entry.interest.flags;
            if flags.contains(ReadinessQueueEntryFlags::ONE_SHOT) {
                entry.enabled = false;
            } else if !flags.contains(ReadinessQueueEntryFlags::EDGE_TRIGGERED) {
                state.queue(id, readiness);
            }
        }
        // Entries queued again by a take woke no waiters, so like Linux, wake
        // them if any remain queued and a caller found none meanwhile, or this
        // call skipped some.
        let wake = {
            let mut state = self.state.lock();
            if state.ready.is_empty() {
                state.found_empty |= events.is_empty();
                false
            } else {
                let wake = state.found_empty || events.is_empty();
                state.found_empty &= !wake;
                wake
            }
        };
        if wake {
            self.watchers.lock().publish(ReadinessFlags::READ);
        }
        Ok(events)
    }

    /// Takes up to `max_events` events from the ready entries without
    /// waiting, returning none if no entry is ready.
    ///
    /// A level-triggered entry stays queued after reporting an event, a
    /// one-shot entry is disabled until modified, and an edge-triggered entry
    /// is queued again by its target's next publication.
    ///
    /// While the queue also has enabled entries whose readiness the guest
    /// decides that `process` added, every other take that finds entries
    /// queued takes none, giving the guest's entries the first turn.
    pub(crate) fn take(&self, process: &BrokerProcess, max_events: usize) -> Result<Taken> {
        let owner = process.key();
        let guest_turn = {
            let mut state = self.state.lock();
            let ready = !state.ready.is_empty();
            state.guest_owners.get_mut(&owner).is_some_and(|owner| {
                let contended = ready && !owner.enabled.is_empty();
                let guest_turn = contended && owner.guest_next;
                owner.guest_next = contended && !guest_turn;
                guest_turn
            })
        };
        let events = if guest_turn {
            Vec::new()
        } else {
            self.take_ready(max_events)?
        };
        let guest_entries = self.state.lock().guest_count(owner);
        Ok(Taken {
            events,
            guest_entries,
            guest_turn,
        })
    }

    pub(crate) fn list_guest_entries(
        &self,
        process: &BrokerProcess,
        after: Option<u64>,
        max_entries: usize,
    ) -> Result<Vec<GuestEntry>> {
        let owner = process.key();
        let (start, limit) = {
            let state = self.state.lock();
            let Some(guest) = state
                .guest_owners
                .get(&owner)
                .filter(|guest| !guest.enabled.is_empty())
            else {
                return Ok(Vec::new());
            };
            (
                after.map_or(guest.cursor, |after| after.wrapping_add(1)),
                guest.enabled.len(),
            )
        };
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(limit.min(max_entries))
            .map_err(|_| BrokerError::OutOfMemory)?;
        // Look up each successor by ID because closing a target can shift the index.
        let mut next = start;
        for _ in 0..limit {
            if entries.len() == max_entries {
                break;
            }
            let (id, target) = {
                let state = self.state.lock();
                let Some(guest) = state.guest_owners.get(&owner) else {
                    break;
                };
                let ids = &guest.enabled;
                let index = ids.partition_point(|&id| id < next);
                let Some(&id) = ids.get(index).or_else(|| ids.first()) else {
                    break;
                };
                if id.wrapping_sub(start) < next.wrapping_sub(start) {
                    break;
                }
                (id, state.entries[&id].target.clone())
            };
            next = id.wrapping_add(1);
            if let Some(entry) = self.guest_entry(id, &target) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    /// Returns entry `id` with its target's guest state if it is still an
    /// enabled entry whose readiness the guest decides, removing it if its
    /// target closed.
    fn guest_entry(&self, id: u64, target: &Weak<RwLock<ObjectEntry>>) -> Option<GuestEntry> {
        // Read the target's state without holding the queue's state.
        let guest_state = target
            .upgrade()
            .map(|target| target.read().guest_readiness_state());
        let mut state = self.state.lock();
        let Some(guest_state) = guest_state else {
            // Like Linux, an entry is removed once its target closes.
            let removed = state.remove(id);
            drop(state);
            drop(removed);
            return None;
        };
        let entry = state.entries.get(&id).filter(|entry| entry.enabled)?;
        let (state, generation) = guest_state.expect("a guest entry's target keeps its kind");
        Some(GuestEntry {
            id,
            revision: entry.guest_revision(generation),
            claimed_edge: entry.claimed_edge,
            interest: entry.interest,
            state,
        })
    }

    pub(crate) fn claim_guest_entry(
        &self,
        process: &BrokerProcess,
        id: u64,
        revision: u64,
        edge: Option<u64>,
    ) -> bool {
        let owner = process.key();
        let claimable = |entry: &Entry| entry.guest && entry.enabled && entry.owner == owner;
        let target = {
            let state = self.state.lock();
            match state.entries.get(&id) {
                Some(entry) if claimable(entry) => entry.target.clone(),
                _ => return false,
            }
        };
        // Keep the target open through the claim, dropping it only after
        // releasing the queue's state.
        let Some(target) = target.upgrade() else {
            let removed = self.state.lock().remove(id);
            drop(removed);
            return false;
        };
        // Hold the target read lock through the claim so a mask change cannot slip
        // between validating its generation and consuming the registration.
        let target_state = target.read();
        let Some((_, generation)) = target_state.guest_readiness_state() else {
            return false;
        };
        {
            let mut state = self.state.lock();
            let state = &mut *state;
            let Some(entry) = state.entries.get_mut(&id).filter(|entry| claimable(entry)) else {
                return false;
            };
            if entry.guest_revision(generation) != revision {
                return false;
            }
            let Some(edge) = edge else { return true };
            let flags = entry.interest.flags;
            if flags.contains(ReadinessQueueEntryFlags::ONE_SHOT) {
                entry.enabled = false;
                state.guest_owner_mut(owner).disable(id);
            } else if flags.contains(ReadinessQueueEntryFlags::EDGE_TRIGGERED) {
                if entry.claimed_edge == Some(edge) {
                    return false;
                }
                entry.claimed_edge = Some(edge);
                // A claim listed before this one can no longer succeed.
                entry.revision = entry.revision.wrapping_add(1);
            }
            state.guest_owner_mut(owner).cursor = id.wrapping_add(1);
            true
        }
    }

    /// Wakes the queue's waiters to check a guest entry that was added or
    /// modified, which the guest may find ready, as Linux checks an entry it
    /// adds or modifies.
    fn wake_for_guest_entry(&self) {
        self.state.lock().found_empty = false;
        self.watchers.lock().publish(ReadinessFlags::READ);
    }

    /// Charges a new entry to the broker and to `process`, first removing
    /// entries whose targets closed if either quota is exhausted.
    fn reserve_entry(&self, process: &BrokerProcess) -> Result<QuotaReservation> {
        let reserve = || {
            QuotaReservation::new(
                (
                    &process.core.readiness_queue_entries,
                    process.core.limits.max_readiness_queue_entries,
                ),
                (
                    &process.readiness_queue_entries,
                    process.core.limits.max_readiness_queue_entries_per_process,
                ),
                None,
            )
        };
        match reserve() {
            Err(BrokerError::ResourceExhausted) => {
                self.remove_closed_entries();
                reserve()
            }
            result => result,
        }
    }

    /// Removes entries whose targets closed, which only queue themselves
    /// for removal if their targets publish after closing.
    fn remove_closed_entries(&self) {
        let mut state = self.state.lock();
        let QueueState {
            entries,
            entry_ids,
            ready,
            guest_owners,
            ..
        } = &mut *state;
        entries.retain(|&id, entry| {
            let keep = entry.target.strong_count() != 0;
            if !keep && entry.guest {
                remove_guest_entry(guest_owners, id, entry);
            }
            keep
        });
        entry_ids.retain(|_, id| entries.contains_key(id));
        ready.retain(|(id, _)| entries.contains_key(id));
    }

    /// Queues entry `id` if its target has its watched readiness.
    fn poll(&self, id: u64, target: &RwLock<ObjectEntry>) {
        let readiness = object::readiness(target).unwrap_or_default();
        self.entry_changed(id, readiness);
    }

    /// Queues entry `id` if `readiness` includes its watched readiness,
    /// waking the queue's waiters if it did.
    fn entry_changed(&self, id: u64, readiness: ReadinessFlags) {
        let queued = {
            let mut state = self.state.lock();
            let queued = state.queue(id, readiness);
            state.found_empty &= !queued;
            queued
        };
        if queued {
            self.watchers.lock().publish(ReadinessFlags::READ);
        }
    }
}

fn remove_guest_entry(owners: &mut HashMap<ProcessKey, GuestOwner>, id: u64, entry: &Entry) {
    let owner = owners
        .get_mut(&entry.owner)
        .expect("a process's guest entries are counted");
    if entry.enabled {
        owner.disable(id);
    }
    owner.total -= 1;
    if owner.total == 0 {
        owners.remove(&entry.owner);
    }
}

impl QueueState {
    fn readiness(&mut self) -> ReadinessFlags {
        if self.ready.is_empty() {
            self.found_empty = true;
            ReadinessFlags::default()
        } else {
            ReadinessFlags::READ
        }
    }

    /// Returns how many enabled entries whose readiness the guest decides
    /// `owner` added.
    fn guest_count(&self, owner: ProcessKey) -> usize {
        self.guest_owners
            .get(&owner)
            .map_or(0, |guest| guest.enabled.len())
    }

    fn guest_owner_mut(&mut self, owner: ProcessKey) -> &mut GuestOwner {
        self.guest_owners
            .get_mut(&owner)
            .expect("a process's guest entries are counted")
    }

    /// Queues entry `id` if it is enabled, is not already queued, and
    /// `readiness` includes its watched readiness, returning whether it did.
    fn queue(&mut self, id: u64, readiness: ReadinessFlags) -> bool {
        let Some(entry) = self.entries.get_mut(&id) else {
            return false;
        };
        if !entry.enabled
            || entry.queued
            || entry.guest
            || (readiness & entry.interest.readiness).is_empty()
        {
            return false;
        }
        entry.queued = true;
        let sequence = self.next_sequence;
        self.next_sequence += 1;
        self.ready.push_back((id, sequence));
        true
    }

    /// Removes entry `id`, which the caller drops after releasing the
    /// queue's state.
    fn remove(&mut self, id: u64) -> Option<Entry> {
        let entry = self.entries.remove(&id)?;
        self.entry_ids.remove(&entry.key);
        if entry.guest {
            remove_guest_entry(&mut self.guest_owners, id, &entry);
        }
        if entry.queued {
            self.ready.retain(|(queued, _)| *queued != id);
        }
        Some(entry)
    }
}

/// Sink of one queue's entry registrations, which queues an entry when its
/// target publishes.
struct EntrySink(Weak<Queue>);

impl ReadinessSink for EntrySink {
    fn max_tracked_objects(&self) -> usize {
        usize::MAX
    }

    fn publish(&self, handle: ObjectHandle, readiness: ReadinessFlags) -> Result<()> {
        if let Some(queue) = self.0.upgrade() {
            queue.entry_changed(handle.0, readiness);
        }
        Ok(())
    }

    fn republish(&self, handle: ObjectHandle, readiness: ReadinessFlags) -> Result<()> {
        self.publish(handle, readiness)
    }

    fn retire(&self, _handle: ObjectHandle) {}
}

#[cfg(test)]
mod tests;
