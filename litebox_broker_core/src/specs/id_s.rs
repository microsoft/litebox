// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use vlitebox_externals::hashbrown_s::{HashMapSpec, hash_map_inv};
use vstd::resource::map::{GhostMapAuth, GhostPointsTo};

verus! {

broadcast use {
    vlitebox_externals::hashbrown_s::group_hash_axioms,
    finite_ids::u32_set_new_properties,
};

/// Authoritative allocation counts, paired with the executable occupied map.
pub(crate) type IdAuthority = GhostMapAuth<u32, usize>;

/// Exclusive ownership of one live ID in an allocator instance.
pub(crate) type AllocationToken = GhostPointsTo<u32, usize>;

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
        self.token@.key() == self.value
    }
}

impl IdAuthorityState {
    /// Boundary consistency, enforced by the containing allocator's type invariant.
    closed spec fn inv(&self) -> bool {
        &&& hash_map_inv(&self.counts)
        &&& self.authority@@ == self.counts.contents()
        &&& forall|id: u32| #[trigger]
            self.authority@@.contains_key(id) ==> self.authority@@[id] > 0
    }

    closed spec fn update_post(
        &self,
        before: Self,
        id: u32,
        token: Option<AllocationToken>,
    ) -> bool {
        &&& self.inv()
        &&& self.authority@.id() == before.authority@.id()
        &&& token is Some <==> self.authority@@.contains_key(id)
        &&& token is Some ==> token->0.id() == self.authority@.id() && token->0.key() == id
    }

    closed spec fn insert_post(&self, before: Self, id: u32, ret: Id) -> bool {
        &&& self.update_post(before, id, Some(ret.token@))
        &&& self.counts.contents() == before.counts.contents().insert(id, 1)
        &&& self.failed == before.failed
        &&& ret.value == id
    }

    closed spec fn retain_post(
        &self,
        before: Self,
        id: u32,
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
        id: u32,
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
    before: Map<u32, usize>,
    after: Map<u32, usize>,
    failed_before: bool,
    failed_after: bool,
    id: u32,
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
        &&& Set::new(|id: u32| 1 <= id <= self@.max_id).unwrap().contains(self.next)
        &&& self@.authority@.dom().subset_of(Set::new(|id: u32| 1 <= id <= self@.max_id).unwrap())
    }

    pub(crate) closed spec fn allocate_post(&self, before: Self, result: Result<Id>) -> bool {
        &&& self@.max_id == before@.max_id
        &&& self.occupied.failed == before.occupied.failed
        &&& self@.authority.id() == before@.authority.id()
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
                &&& id.token@.id() == self@.authority.id()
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
        id: u32,
        token: Option<AllocationToken>,
    ) -> bool {
        &&& self@.max_id == before@.max_id
        &&& self.next == before.next
        &&& self.occupied.retain_post(before.occupied, id, token)
    }

    pub(crate) closed spec fn release_post(
        &self,
        before: Self,
        id: u32,
        token: Option<AllocationToken>,
    ) -> bool {
        &&& self@.max_id == before@.max_id
        &&& self.next == before.next
        &&& self.occupied.release_post(before.occupied, id, token)
    }
}

} // verus!
