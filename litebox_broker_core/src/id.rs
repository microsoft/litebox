// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Shared broker ID allocation for processes, threads and shared segments.

use hashbrown::{HashMap, TryReserveError};
use vstd::prelude::*;

use crate::{BrokerError, Result};

#[cfg(verus_only)]
include!("specs/id_s.rs");
#[cfg(verus_only)]
include!("proofs/id_p.rs");

/// Highest numeric process or thread identity allocated by the broker.
///
/// Linux reserves the next value, `0x3fff_ffff`, as its futex TID mask.
/// uLiteBox uses that reserved value for the synthetic Windows CSR server
/// identity and never allocates it to a guest process or thread.
#[verus_spec]
pub(crate) const MAX_ALLOCATED_ID: u32 = 0x3fff_fffe;

/// An allocated exclusive numeric ID.
#[verus_verify]
pub(crate) struct Id {
    value: u32,
    #[cfg(verus_only)]
    instance: Ghost<IdInstance>,
    #[cfg(verus_only)]
    token: Tracked<AllocationToken>,
    #[cfg(verus_only)]
    registration: Tracked<Option<RegistrationToken>>,
}

impl Id {
    /// Returns the numeric identity without transferring allocation ownership.
    #[verus_verify(dual_spec)]
    #[verus_spec(
        returns
            self.value(),
    )]
    pub(crate) fn value(&self) -> u32 {
        self.value
    }
}

#[verus_verify]
struct IdAuthorityState {
    /// The number of users of each allocated ID, which is reused only once
    /// it has none.
    counts: HashMap<u32, usize>,
    #[cfg(verus_only)]
    authority: Tracked<IdAuthority>,
    failed: bool,
}

#[verus_verify]
pub(crate) struct IdAllocator {
    next: u32,
    max_id: u32,
    occupied: IdAuthorityState,
}

#[verus_verify]
impl IdAllocator {
    #[verus_spec(ret =>
        ensures
            ret is Ok ==> {
                &&& ret.unwrap()@.max_id == max_id
                &&& ret.unwrap()@.authority.is_empty()
            },
            ret is Err <==> !(1 <= max_id <= MAX_ALLOCATED_ID),
            ret is Err ==> ret == Err(BrokerError::ResourceExhausted),
    )]
    pub(crate) fn new(max_id: u32) -> Result<Self> {
        if max_id == 0 || max_id > MAX_ALLOCATED_ID {
            return Err(BrokerError::ResourceExhausted);
        }
        Ok(Self {
            next: 1,
            max_id,
            occupied: IdAuthorityState {
                counts: HashMap::new(),
                #[cfg(verus_only)]
                authority: verus_exec_expr!(Tracked(IdAuthority::new())),
                failed: false,
            },
        })
    }

    /// Allocates an unused ID with one user.
    #[verus_spec(result =>
        ensures
            result is Err
                ==> matches!(result, Err(BrokerError::ResourceExhausted) | Err(BrokerError::OutOfMemory)),
            final(self).instance() == old(self).instance(),
            result is Ok ==> result->Ok_0.instance() == old(self).instance(),
            result is Ok ==> result->Ok_0.owns_registration(),
    )]
    pub(crate) fn allocate(&mut self) -> Result<Id> {
        proof! {
            use_type_invariant(&*self);
        }
        if self.occupied.failed || self.occupied.counts.len() >= self.max_id as usize {
            return Err(BrokerError::ResourceExhausted);
        }
        self.occupied.counts.try_reserve(1).map_err(
            #[cfg_attr(
                    verus_only,
                    verus_spec(error: BrokerError => ensures error == BrokerError::OutOfMemory)
                )]
            |_: TryReserveError| BrokerError::OutOfMemory,
        )?;

        let first = self.next;
        #[cfg_attr(
            verus_only,
            verus_spec(
                invariant
                    self.scanning_from(*old(self), first),
                decreases self.scan_distance(first),
            )
        )]
        loop {
            proof! {
                use_type_invariant(&*self);
            }
            let candidate = self.next;
            self.next = if candidate == self.max_id {
                1
            } else {
                candidate + 1
            };
            if !self.occupied.counts.contains_key(&candidate) {
                let id = self.occupied.insert(candidate);
                return Ok(id);
            }
            if self.next == first {
                return Err(BrokerError::ResourceExhausted);
            }
        }
    }

    /// Adds a user of the allocated ID `id`.
    #[verus_spec(
        with
            Tracked(token): Tracked<&mut Tracked<Option<AllocationToken>>>,
        requires
            old(self)@.authority.allocated@.contains_key(id)
                ==> old(self)@.authority.allocated@[id] < usize::MAX,
            old(token)@ is Some,
            old(self)@.authority.instance().allocates(old(token)@->0, id),
        ensures
            final(self).retain_post(*old(self), id, final(token)@),
    )]
    pub(crate) fn retain(&mut self, id: u32) {
        proof! {
            use_type_invariant(&*self);
        }
        proof_with!(Tracked(token));
        self.occupied.retain(id);
    }

    /// Removes a user of `id`, which becomes free for reuse once it has none.
    ///
    /// The last user returns the ID's registration claim, so it is no longer
    /// registered.
    #[verus_spec(
        with
            Tracked(token): Tracked<&mut Tracked<Option<AllocationToken>>>,
            Tracked(registration): Tracked<&mut Tracked<Option<RegistrationToken>>>,
        requires
            old(token)@ is Some,
            old(self)@.authority.instance().allocates(old(token)@->0, id),
            old(token)@->0.value() == 1 ==> old(registration)@ is Some,
            registration_of(old(registration)@, old(self)@.authority.instance(), id),
        ensures
            final(self).release_post(*old(self), id, final(token)@),
    )]
    pub(crate) fn release(&mut self, id: u32) {
        proof! {
            use_type_invariant(&*self);
        }
        proof_with!(Tracked(token), Tracked(registration));
        self.occupied.release(id);
    }

    /// Removes the user of `id` that this handle owns, as [`Self::release`]
    /// does.
    #[verus_spec(
        requires
            id.instance() == old(self).instance(),
            id.owns_registration(),
        ensures
            final(self).instance() == old(self).instance(),
    )]
    #[cfg_attr(verus_only, verifier::allow(non_exec_ghost_tracked_wrappers))]
    pub(crate) fn release_id(&mut self, id: Id) {
        let value = id.value();
        proof_decl! {
            use_type_invariant(&id);
            let tracked mut token = Tracked(Some(id.token.get()));
            let tracked mut registration = Tracked(id.registration.get());
        }
        proof_with!(Tracked(&mut token), Tracked(&mut registration));
        self.release(value);
    }

    /// Returns how many IDs are allocated.
    #[verus_spec(count =>
        ensures
            count == self.allocated_ids().len(),
    )]
    pub(crate) fn allocated(&self) -> usize {
        proof! {
            use_type_invariant(self);
        }
        self.occupied.counts.len()
    }

    /// Returns whether `id` has a user.
    #[cfg(test)]
    pub(crate) fn is_allocated(&self, id: u32) -> bool {
        self.occupied.counts.contains_key(&id)
    }
}

#[verus_verify]
impl IdAuthorityState {
    #[verus_spec(ret =>
        requires
            old(self).inv(),
            !old(self).counts.contents().contains_key(id),
            old(self).counts.spare_capacity() > 0,
        ensures
            final(self).insert_post(*old(self), id, ret),
        no_unwind
    )]
    fn insert(&mut self, id: u32) -> Id {
        self.counts.insert(id, 1);
        Id {
            value: id,
            #[cfg(verus_only)]
            instance: verus_exec_expr!(Ghost(self.authority@.instance())),
            #[cfg(verus_only)]
            token: verus_exec_expr!(Tracked(self.authority.borrow_mut().allocated.insert(id, 1))),
            #[cfg(verus_only)]
            registration: verus_exec_expr!(Tracked(Some(
                self.authority.borrow_mut().registered.insert(id)
            ))),
        }
    }

    #[verus_spec(
        with
            Tracked(token): Tracked<&mut Tracked<Option<AllocationToken>>>,
        requires
            old(self).inv(),
            old(token)@ is Some,
            old(self).authority@.instance().allocates(old(token)@->0, id),
            old(self).counts.contents().contains_key(id) ==> old(self).counts.contents()[id]
                < usize::MAX,
        ensures
            final(self).retain_post(*old(self), id, final(token)@),
        no_unwind
    )]
    fn retain(&mut self, id: u32) {
        proof_decl! {
            let ghost before = self.counts.contents();
            token.borrow().tracked_borrow().agree(&self.authority.borrow().allocated);
        }
        match self.counts.get_mut(&id) {
            Some(users) => *users += 1,
            None => self.failed = true,
        }
        proof! {
            let tracked mut registration = Tracked(None);
            update_allocation_count(
                id,
                before,
                self.counts.contents(),
                self.authority.borrow_mut(),
                token,
                &mut registration,
            );
        }
    }

    #[verus_spec(
        with
            Tracked(token): Tracked<&mut Tracked<Option<AllocationToken>>>,
            Tracked(registration): Tracked<&mut Tracked<Option<RegistrationToken>>>,
        requires
            old(self).inv(),
            old(token)@ is Some,
            old(self).authority@.instance().allocates(old(token)@->0, id),
            old(token)@->0.value() == 1 ==> old(registration)@ is Some,
            registration_of(old(registration)@, old(self).authority@.instance(), id),
        ensures
            final(self).release_post(*old(self), id, final(token)@),
        no_unwind
    )]
    fn release(&mut self, id: u32) {
        proof_decl! {
            let ghost before = self.counts.contents();
            token.borrow().tracked_borrow().agree(&self.authority.borrow().allocated);
        }
        let Some(users) = self.counts.get_mut(&id) else {
            self.failed = true;
            return;
        };
        *users -= 1;
        if *users == 0 {
            self.counts.remove(&id);
        }
        proof! {
            update_allocation_count(
                id,
                before,
                self.counts.contents(),
                self.authority.borrow_mut(),
                token,
                registration,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{IdAllocator, MAX_ALLOCATED_ID};
    use crate::BrokerError;

    #[test]
    fn allocator_rotates_and_reuses_released_ids() {
        let mut allocator = IdAllocator::new(2).unwrap();
        let first = allocator.allocate().unwrap();
        let second = allocator.allocate().unwrap();
        assert!(matches!(
            allocator.allocate(),
            Err(BrokerError::ResourceExhausted)
        ));

        allocator.release(first.value());

        assert_eq!(allocator.allocate().unwrap().value(), first.value());
        assert_ne!(first.value(), second.value());
    }

    #[test]
    fn allocator_reuses_an_id_only_after_its_last_user_releases_it() {
        let mut allocator = IdAllocator::new(2).unwrap();
        let shared = allocator.allocate().unwrap();
        allocator.retain(shared.value());
        allocator.release(shared.value());
        let other = allocator.allocate().unwrap();
        assert!(matches!(
            allocator.allocate(),
            Err(BrokerError::ResourceExhausted)
        ));

        allocator.release(shared.value());

        assert_eq!(allocator.allocate().unwrap().value(), shared.value());
        assert_ne!(shared.value(), other.value());
    }

    #[test]
    fn allocator_rejects_ids_outside_the_guest_range() {
        assert!(matches!(
            IdAllocator::new(0),
            Err(BrokerError::ResourceExhausted)
        ));
        assert!(matches!(
            IdAllocator::new(MAX_ALLOCATED_ID + 1),
            Err(BrokerError::ResourceExhausted)
        ));
    }
}
