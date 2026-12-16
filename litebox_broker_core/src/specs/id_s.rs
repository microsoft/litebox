// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use vlitebox_externals::hashbrown_s::{HashMapSpec, hash_map_inv};
use vstd::resource::Loc;
use vstd::resource::iset::{GhostISetAuth, GhostISingleton};
use vstd::resource::imap::{GhostIMapAuth, GhostIPointsTo};

verus! {

broadcast use {
    vlitebox_externals::hashbrown_s::group_hash_axioms,
    finite_ids::u32_set_new_properties,
};

/// The numeric value of an allocated ID.
pub(crate) type IdValue = u32;

/// Authoritative claims on live IDs, paired with the executable occupied map.
pub(crate) tracked struct IdAuthority {
    /// The number of users of each live ID.
    pub(crate) allocated: GhostIMapAuth<IdValue, usize>,
    /// The live IDs, each of which has one registration claim.
    pub(crate) registered: GhostISetAuth<IdValue>,
}

/// The ghost locations of an allocator instance's claims.
pub(crate) ghost struct IdInstance {
    pub(crate) allocated: Loc,
    pub(crate) registered: Loc,
}

/// Exclusive ownership of one live ID in an allocator instance.
pub(crate) type AllocationToken = GhostIPointsTo<IdValue, usize>;

/// Exclusive right to register one live ID, which is minted with the ID and
/// deleted when the ID is freed.
pub(crate) type RegistrationToken = GhostISingleton<IdValue>;

impl IdAuthority {
    pub(crate) open spec fn instance(self) -> IdInstance {
        IdInstance { allocated: self.allocated.id(), registered: self.registered.id() }
    }

    pub(crate) open spec fn is_empty(self) -> bool {
        &&& self.allocated@ == IMap::<IdValue, usize>::empty()
        &&& self.registered@ == ISet::<IdValue>::empty()
    }
}

impl IdInstance {
    /// `token` is the allocation claim on `id` in this instance.
    pub(crate) open spec fn allocates(self, token: AllocationToken, id: IdValue) -> bool {
        &&& token.id() == self.allocated
        &&& token.key() == id
    }

    /// `token` is the registration claim on `id` in this instance.
    pub(crate) open spec fn registers(self, token: RegistrationToken, id: IdValue) -> bool {
        &&& token.id() == self.registered
        &&& token@ == id
    }
}

/// `authority` holds an allocation and a registration claim for each ID in
/// `counts`, the allocation claim recording its number of users.
pub(crate) open spec fn claims_match(authority: IdAuthority, counts: Map<IdValue, usize>) -> bool {
    &&& forall|id: IdValue| #[trigger]
        authority.allocated@.contains_key(id) <==> counts.contains_key(id)
    &&& forall|id: IdValue| #[trigger]
        authority.registered@.contains(id) <==> counts.contains_key(id)
    &&& forall|id: IdValue| #[trigger]
        counts.contains_key(id) ==> {
            &&& authority.allocated@[id] == counts[id]
            &&& counts[id] > 0
        }
}

/// `registration`, if present, is the registration claim on `id` in `instance`.
pub(crate) open spec fn registration_of(
    registration: Option<RegistrationToken>,
    instance: IdInstance,
    id: IdValue,
) -> bool {
    registration is Some ==> instance.registers(registration->0, id)
}

/// Logical allocator state and its inclusive upper ID bound.
pub(crate) ghost struct IdAllocatorView {
    pub(crate) authority: IdAuthority,
    pub(crate) max_id: u32,
}

impl View for IdAllocator {
    type V = IdAllocatorView;

    closed spec fn view(&self) -> IdAllocatorView {
        IdAllocatorView { authority: self.occupied.authority@, max_id: self.max_id }
    }
}

impl Id {
    #[verifier::type_invariant]
    closed spec fn inv(&self) -> bool {
        &&& self.instance@.allocates(self.token@, self.value)
        &&& registration_of(self.registration@, self.instance@, self.value)
    }

    /// This handle still holds its ID's registration claim.
    pub(crate) closed spec fn owns_registration(&self) -> bool {
        self.registration@ is Some
    }

    /// The allocator instance that issued this ID.
    pub(crate) closed spec fn instance(&self) -> IdInstance {
        self.instance@
    }
}

impl IdAllocator {
    /// The instance of the IDs this allocator issues.
    pub(crate) closed spec fn instance(&self) -> IdInstance {
        self@.authority.instance()
    }

    /// The IDs that have users.
    pub(crate) closed spec fn allocated_ids(&self) -> Set<IdValue> {
        self.occupied.counts.contents().dom()
    }
}

impl IdAuthorityState {
    /// Boundary consistency, enforced by the containing allocator's type invariant.
    closed spec fn inv(&self) -> bool {
        &&& hash_map_inv(&self.counts)
        &&& claims_match(self.authority@, self.counts.contents())
    }

    closed spec fn update_post(
        &self,
        before: Self,
        id: IdValue,
        token: Option<AllocationToken>,
    ) -> bool {
        &&& self.inv()
        &&& self.authority@.instance() == before.authority@.instance()
        &&& token is Some <==> self.counts.contents().contains_key(id)
        &&& token is Some ==> self.authority@.instance().allocates(token->0, id)
    }

    closed spec fn insert_post(&self, before: Self, id: IdValue, ret: Id) -> bool {
        &&& self.update_post(before, id, Some(ret.token@))
        &&& self.counts.contents() == before.counts.contents().insert(id, 1)
        &&& self.failed == before.failed
        &&& ret.value == id
        &&& ret.instance() == self.authority@.instance()
        &&& ret.owns_registration()
    }

    closed spec fn retain_post(
        &self,
        before: Self,
        id: IdValue,
        token: Option<AllocationToken>,
    ) -> bool {
        &&& self.update_post(before, id, token)
        &&& retain_counts_post(
            before.counts.contents(),
            self.counts.contents(),
            before.failed,
            self.failed,
            id,
        )
    }

    closed spec fn release_post(
        &self,
        before: Self,
        id: IdValue,
        token: Option<AllocationToken>,
    ) -> bool {
        let before_counts = before.counts.contents();
        let counts = self.counts.contents();

        &&& self.update_post(before, id, token)
        &&& if before_counts.contains_key(id) {
            &&& self.failed == before.failed
            &&& counts =~= if before_counts[id] == 1 {
                before_counts.remove(id)
            } else {
                before_counts.insert(id, (before_counts[id] - 1) as usize)
            }
        } else {
            &&& self.failed
            &&& counts == before_counts
        }
    }
}

closed spec fn retain_counts_post(
    before: Map<IdValue, usize>,
    after: Map<IdValue, usize>,
    failed_before: bool,
    failed_after: bool,
    id: IdValue,
) -> bool {
    if before.contains_key(id) {
        &&& failed_after == failed_before
        &&& after == before.insert(id, (before[id] + 1) as usize)
    } else {
        &&& failed_after
        &&& after == before
    }
}

impl IdAllocator {
    #[verifier::type_invariant]
    pub(crate) closed spec fn inv(&self) -> bool {
        &&& self.occupied.inv()
        &&& 1 <= self@.max_id <= MAX_ALLOCATED_ID
        &&& Set::new(|id: IdValue| 1 <= id <= self@.max_id).unwrap().contains(self.next)
        &&& self.allocated_ids().subset_of(Set::new(|id: IdValue| 1 <= id <= self@.max_id).unwrap())
    }

    pub(crate) closed spec fn allocate_post(&self, before: Self, result: Result<Id>) -> bool {
        &&& self@.max_id == before@.max_id
        &&& self.occupied.failed == before.occupied.failed
        &&& self@.authority.instance() == before@.authority.instance()
        &&& match result {
            Ok(id) => {
                &&& 1 <= id.value <= self@.max_id
                &&& !before.occupied.counts.contents().contains_key(id.value)
                &&& self.occupied.counts.contents() == before.occupied.counts.contents().insert(
                    id.value,
                    1,
                )
                &&& self.next == if id.value == self@.max_id {
                    1u32
                } else {
                    (id.value + 1) as u32
                }
                &&& id.instance() == self@.authority.instance()
            },
            Err(error) => {
                &&& error == BrokerError::ResourceExhausted || error == BrokerError::OutOfMemory
                &&& self.occupied.counts.contents() == before.occupied.counts.contents()
                &&& self@.authority == before@.authority
                &&& self.next == before.next
            },
        }
    }

    closed spec fn scanning_from(&self, before: Self, first: u32) -> bool {
        &&& self@.max_id == before@.max_id
        &&& self@.authority == before@.authority
        &&& self.occupied.failed == before.occupied.failed
        &&& self.occupied.counts.spare_capacity() > 0
        &&& 1 <= first <= self@.max_id
    }

    closed spec fn scan_distance(&self, first: u32) -> int {
        if self.next >= first {
            (self@.max_id as int) - self.next + first
        } else {
            (first as int) - self.next
        }
    }

    pub(crate) closed spec fn retain_post(
        &self,
        before: Self,
        id: IdValue,
        token: Option<AllocationToken>,
    ) -> bool {
        &&& self@.max_id == before@.max_id
        &&& self.next == before.next
        &&& self.occupied.retain_post(before.occupied, id, token)
    }

    pub(crate) closed spec fn release_post(
        &self,
        before: Self,
        id: IdValue,
        token: Option<AllocationToken>,
    ) -> bool {
        &&& self@.max_id == before@.max_id
        &&& self.next == before.next
        &&& self.occupied.release_post(before.occupied, id, token)
    }
}

} // verus!
