// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use vlitebox_externals::hashbrown_s::tracked_borrow_value;
use core::iter::Zip;
use crate::pid_namespace::yields_ids;
use vstd::std_specs::iter::{zip_post, zip_postcondition};

verus! {

/// No thread in `threads` has the own ID of `ids`, which this caller owns.
proof fn lemma_thread_slot_vacant(
    tracked threads: &HashMap<ThreadId, PerNamespaceIds>,
    tracked ids: &mut PerNamespaceIds,
    instance: IdInstance,
)
    requires
        thread_registry_inv(threads, instance),
        old(ids).wf(),
        old(ids).own_instance() == instance,
    ensures
        final(ids).wf(),
        final(ids).own_value() == old(ids).own_value(),
        final(ids).own_instance() == instance,
        thread_slot_vacant(threads, ThreadId(old(ids).own_value())),
{
    if exists|key: ThreadId| #[trigger]
        threads.contents().contains_key(key) && key.0 == ids.own_value() {
        let key = choose|key: ThreadId| #[trigger]
            threads.contents().contains_key(key) && key.0 == ids.own_value();
        let tracked other = tracked_borrow_value(threads, key);

        ids.lemma_own_distinct(other);
    }
}

/// No thread in the registry `guard` locks has `id`, whose registration claim
/// this caller owns.
proof fn lemma_registry_slot_vacant(
    tracked guard: &RwLockWriteGuard<HashMap<ThreadId, BrokerThreadInfo>>,
    tracked registration: &mut RegistrationToken,
    instance: IdInstance,
    id: u32,
)
    requires
        registry_inv(guard@.value, instance),
        instance.registers(*old(registration), id),
    ensures
        instance.registers(*final(registration), id),
        thread_slot_vacant(guard@.value, ThreadId(id)),
{
    broadcast use vlitebox_externals::hashbrown_s::axiom_thread_id_obeys_hash_table_key_model;

    let tracked registry = guard.tracked_borrow_value();
    if exists|key: ThreadId| #[trigger] registry.contents().contains_key(key) && key.0 == id {
        let key = choose|key: ThreadId| #[trigger]
            registry.contents().contains_key(key) && key.0 == id;
        let tracked other = tracked_borrow_value(registry, key);

        registration.disjoint(other.registration.borrow());
    }
}

/// Zipping two iterators of `len` items pairs their items index-wise.
proof fn lemma_zip_items<A: Iterator, B: Iterator>(zip: Zip<A, B>, len: nat)
    requires
        zip_iter_fst(zip).obeys_prophetic_iter_laws(),
        zip_post(zip_iter_fst(zip), zip_iter_snd(zip), zip),
        IteratorSpec::remaining(&zip_iter_fst(zip)).len() == len,
        IteratorSpec::produces(&zip_iter_fst(zip)).len() == len,
        IteratorSpec::remaining(&zip_iter_snd(zip)).len() == len,
        IteratorSpec::produces(&zip_iter_snd(zip)).len() == len,
    ensures
        IteratorSpec::remaining(&zip).len() == len,
        IteratorSpec::produces(&zip).len() == len,
        forall|k: int|
            0 <= k < len ==> #[trigger] IteratorSpec::remaining(&zip)[k] == (
                IteratorSpec::remaining(&zip_iter_fst(zip))[k],
                IteratorSpec::remaining(&zip_iter_snd(zip))[k],
            ),
        forall|k: int|
            0 <= k < len && #[trigger] IteratorSpec::produces(&zip)[k] ==> {
                &&& IteratorSpec::produces(&zip_iter_fst(zip))[k]
                &&& IteratorSpec::produces(&zip_iter_snd(zip))[k]
            },
{
    zip_postcondition(zip_iter_fst(zip), zip_iter_snd(zip), zip);
}

/// Each registration pair pairs a thread registry from `guards` with the ID
/// in its namespace, the registries running top level first.
proof fn lemma_registration_pairs<'a, G: 'a, A, B, C>(
    pairs: Zip<Zip<A, B>, C>,
    guards: Seq<G>,
    namespaces: Seq<PidNamespace>,
    values: Seq<u32>,
    owners: Seq<u32>,
) where
    A: Iterator<Item = &'a mut G>,
    B: Iterator<Item = (&'a Arc<PidNamespace>, u32)>,
    C: Iterator<Item = (&'a Arc<PidNamespace>, u32)>,

    requires
        zip_post(zip_iter_fst(pairs), zip_iter_snd(pairs), pairs),
        zip_post(
            zip_iter_fst(zip_iter_fst(pairs)),
            zip_iter_snd(zip_iter_fst(pairs)),
            zip_iter_fst(pairs),
        ),
        zip_iter_fst(zip_iter_fst(pairs)).obeys_prophetic_iter_laws(),
        IteratorSpec::remaining(&zip_iter_fst(zip_iter_fst(pairs))).len() == guards.len(),
        IteratorSpec::produces(&zip_iter_fst(zip_iter_fst(pairs))).len() == guards.len(),
        guards.len() == namespaces.len(),
        values.len() == namespaces.len(),
        yields_ids(zip_iter_snd(zip_iter_fst(pairs)), namespaces.reverse(), values.reverse()),
        yields_ids(zip_iter_snd(pairs), namespaces.reverse(), owners.reverse()),
    ensures
        IteratorSpec::remaining(&pairs).len() == guards.len(),
        IteratorSpec::produces(&pairs).len() == guards.len(),
        forall|k: int|
            #![trigger IteratorSpec::remaining(&pairs)[k]]
            #![trigger IteratorSpec::remaining(&zip_iter_fst(zip_iter_fst(pairs)))[k]]
            0 <= k < guards.len() ==> IteratorSpec::remaining(&pairs)[k].0.0
                == IteratorSpec::remaining(&zip_iter_fst(zip_iter_fst(pairs)))[k],
        forall|k: int|
            0 <= k < guards.len() && IteratorSpec::produces(&pairs)[k] ==> (
            #[trigger] IteratorSpec::remaining(&pairs)[k]).0.1.1 == values[values.len() - 1 - k],
{
    let inner = zip_iter_fst(pairs);
    lemma_zip_items(inner, guards.len());
    lemma_zip_items(pairs, guards.len());

    assert forall|k: int| 0 <= k < guards.len() && IteratorSpec::produces(&pairs)[k] implies (
    #[trigger] IteratorSpec::remaining(&pairs)[k]).0.1.1 == values[values.len() - 1 - k] by {
        assert(IteratorSpec::produces(&inner)[k]);
        assert(IteratorSpec::produces(&zip_iter_snd(inner))[k]);
        assert(IteratorSpec::remaining(&inner)[k].1 == IteratorSpec::remaining(
            &zip_iter_snd(inner),
        )[k]);
        assert(values.reverse()[k] == values[values.len() - 1 - k]);
    }
}

} // verus!
