// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::id::IdInstance;
use crate::pid_namespace::{registry_guard_of, registry_inv};
use spin::rwlock::RwLockWriteGuard;
use vlitebox_externals::hashbrown_s::{hash_map_inv, hash_map_wf, obeys_key_model};
use vlitebox_externals::spin_s::LockSpec;
use vstd::std_specs::cmp::PartialEqSpec;

verus! {

/// Inserting `id` into `map` returns `None`: no key in `map` equals it.
pub(crate) open spec fn thread_slot_vacant<V>(map: &HashMap<ThreadId, V>, id: ThreadId) -> bool {
    &&& obeys_key_model::<ThreadId>()
    &&& hash_map_inv(map)
    &&& forall|key: ThreadId| #[trigger] map.contents().contains_key(key) ==> !id.eq_spec(&key)
}

/// Each thread's own ID is its key in `threads`, issued by the allocator
/// `instance`.
pub(crate) closed spec fn thread_registry_inv(
    threads: &HashMap<ThreadId, PerNamespaceIds>,
    instance: IdInstance,
) -> bool {
    &&& hash_map_inv(threads)
    &&& forall|key: ThreadId| #[trigger]
        threads.contents().contains_key(key) ==> {
            let ids = threads.contents()[key];

            &&& ids.wf()
            &&& ids.own_value() == key.0
            &&& ids.own_instance() == instance
        }
}

/// The thread table lock invariant: [`thread_registry_inv`] for `instance`.
pub(crate) open spec fn thread_table_inv<'a>(instance: IdInstance) -> spec_fn(
    &'a HashMap<ThreadId, PerNamespaceIds>,
) -> bool {
    |threads: &HashMap<ThreadId, PerNamespaceIds>| thread_registry_inv(threads, instance)
}

/// Each of `registries` write-locks the thread registry of one of
/// `namespaces`, top level first.
pub(crate) open spec fn registries_locked<'a>(
    registries: Seq<RwLockWriteGuard<'a, HashMap<ThreadId, BrokerThreadInfo>>>,
    namespaces: Seq<PidNamespace>,
) -> bool {
    &&& registries.len() == namespaces.len()
    &&& forall|i: int|
        0 <= i < registries.len() ==> registry_guard_of(
            &#[trigger] registries[i],
            namespaces[namespaces.len() - 1 - i],
        )
}

impl BrokerThreadInfo {
    /// It holds the registration claim on `id` issued by the allocator
    /// `instance`.
    pub(crate) closed spec fn registers(&self, instance: IdInstance, id: u32) -> bool {
        instance.registers(self.registration@, id)
    }
}

impl BrokerProcess {
    /// Its own PID namespace.
    pub(crate) closed spec fn own_namespace(&self) -> PidNamespace {
        self.ids.own_namespace()
    }

    /// The allocator instance of its thread IDs.
    pub(crate) closed spec fn thread_instance(&self) -> IdInstance {
        self.own_namespace().instance()
    }

    /// Its thread table keeps thread IDs from its own namespace's allocator.
    #[verifier::type_invariant]
    closed spec fn inv(&self) -> bool {
        &&& self.ids.wf()
        &&& self.threads@.inv == Some(thread_table_inv(self.thread_instance()))
    }
}

} // verus!
