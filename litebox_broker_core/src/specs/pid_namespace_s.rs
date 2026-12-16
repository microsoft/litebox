// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::id::{IdInstance, RegistrationToken};
use spin::rwlock::RwLockWriteGuard;
use vlitebox_externals::hashbrown_s::{HashMapSpec, hash_map_inv};
use vlitebox_externals::spin_s::{LockGuardSpec, LockSpec};

verus! {

/// An allocator lock invariant: the allocator issues IDs of `instance`.
pub(crate) open spec fn id_allocator_inv<'a>(instance: IdInstance) -> spec_fn(
    &'a IdAllocator,
) -> bool {
    |allocator: &IdAllocator| allocator.instance() == instance
}

/// Each thread in `registry` holds the registration claim on its ID, issued by
/// the allocator `instance`.
pub(crate) open spec fn registry_inv(
    registry: &HashMap<ThreadId, BrokerThreadInfo>,
    instance: IdInstance,
) -> bool {
    &&& hash_map_inv(registry)
    &&& forall|thread: ThreadId| #[trigger]
        registry.contents().contains_key(thread) ==> registry.contents()[thread].registers(
            instance,
            thread.0,
        )
}

/// A thread registry lock invariant: [`registry_inv`] for `instance`.
pub(crate) open spec fn registry_lock_inv<'a>(instance: IdInstance) -> spec_fn(
    &'a HashMap<ThreadId, BrokerThreadInfo>,
) -> bool {
    |registry: &HashMap<ThreadId, BrokerThreadInfo>| registry_inv(registry, instance)
}

/// `guard` write-locks the thread registry of `namespace`, which satisfies
/// its invariant.
pub(crate) open spec fn registry_guard_of(
    guard: &RwLockWriteGuard<HashMap<ThreadId, BrokerThreadInfo>>,
    namespace: PidNamespace,
) -> bool {
    &&& guard@.lock.inv == Some(registry_lock_inv(namespace.instance()))
    &&& registry_inv(guard@.value, namespace.instance())
}

/// Each namespace is nested in the next one, and the last is top level.
pub(crate) closed spec fn nested_chain(namespaces: Seq<PidNamespace>) -> bool {
    &&& namespaces.len() > 0
    &&& forall|i: int|
        0 <= i < namespaces.len() - 1 ==> {
            &&& #[trigger] namespaces[i].parent is Some
            &&& *namespaces[i].parent->0 == namespaces[i + 1]
        }
    &&& namespaces.last().parent is None
}

/// `iter` yields each namespace in `namespaces` with the ID in `values`.
#[verifier::prophetic]
pub(crate) open spec fn yields_ids<'a, I: Iterator<Item = (&'a Arc<PidNamespace>, u32)>>(
    iter: I,
    namespaces: Seq<PidNamespace>,
    values: Seq<u32>,
) -> bool {
    &&& iter.obeys_prophetic_iter_laws()
    &&& IteratorSpec::remaining(&iter).len() == namespaces.len()
    &&& IteratorSpec::produces(&iter).len() == namespaces.len()
    &&& forall|k: int|
        0 <= k < namespaces.len() && #[trigger] IteratorSpec::produces(&iter)[k] ==> {
            &&& **IteratorSpec::remaining(&iter)[k].0 == namespaces[k]
            &&& IteratorSpec::remaining(&iter)[k].1 == values[k]
        }
}

impl PidNamespace {
    /// The instance of the IDs that its allocator issues.
    pub(crate) closed spec fn instance(&self) -> IdInstance {
        self.instance@
    }

    /// Its allocator issues IDs of its instance, and its thread registry
    /// keeps their registration claims.
    #[verifier::type_invariant]
    closed spec fn inv(&self) -> bool {
        &&& self.id_allocator@.inv == Some(id_allocator_inv(self.instance@))
        &&& self.threads@.inv == Some(registry_lock_inv(self.instance@))
    }
}

impl PerNamespaceIds {
    /// Each namespace, own namespace first.
    pub(crate) closed spec fn namespaces(&self) -> Seq<PidNamespace> {
        self.ids_by_namespace@.map_values(|entry: (Arc<PidNamespace>, Id)| *entry.0)
    }

    /// The ID in each namespace, own namespace first.
    pub(crate) closed spec fn values(&self) -> Seq<u32> {
        self.ids_by_namespace@.map_values(|entry: (Arc<PidNamespace>, Id)| entry.1.value())
    }

    /// It has an ID in its own namespace and in each namespace above it.
    pub(crate) closed spec fn wf(&self) -> bool {
        nested_chain(self.namespaces())
    }

    /// Each ID is issued by its namespace's allocator and still holds its
    /// registration claim.
    pub(crate) closed spec fn unregistered(&self) -> bool {
        forall|i: int|
            0 <= i < self.ids_by_namespace@.len() ==> {
                &&& (#[trigger] self.ids_by_namespace@[i]).1.instance()
                    == self.ids_by_namespace@[i].0.instance()
                &&& self.ids_by_namespace@[i].1.owns_registration()
            }
    }

    /// `tokens` holds the registration claim on each of the first `count` IDs.
    pub(crate) open spec fn registrations(
        &self,
        tokens: Map<int, RegistrationToken>,
        count: int,
    ) -> bool {
        forall|i: int|
            0 <= i < count ==> {
                &&& #[trigger] tokens.contains_key(i)
                &&& self.namespaces()[i].instance().registers(tokens[i], self.values()[i])
            }
    }

    /// Its own namespace.
    pub(crate) closed spec fn own_namespace(&self) -> PidNamespace {
        *self.ids_by_namespace@[0].0
    }

    /// Its ID in its own namespace.
    pub(crate) closed spec fn own_value(&self) -> u32 {
        self.ids_by_namespace@[0].1.value()
    }

    /// The allocator instance of its ID in its own namespace.
    pub(crate) closed spec fn own_instance(&self) -> IdInstance {
        self.ids_by_namespace@[0].1.instance()
    }
}

} // verus!
