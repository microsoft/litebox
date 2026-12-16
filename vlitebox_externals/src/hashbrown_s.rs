// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Hashbrown counterparts of `vstd::std_specs::hash`.
//!
//! Keep shared models and contracts aligned with
//! <https://github.com/verus-lang/verus/blob/main/source/vstd/std_specs/hash.rs>.
//! Hashbrown uses `Equivalent` queries and allocator-api2 allocators. Its contents
//! use a local trait because implementing vstd's `View` here violates Rust's orphan rule.
//! Shared hash predicates stay local because vstd's hash module requires `std`.
//!
//! Different from vstd's spec, this adds stricter requirements to ensure unwinding safety and deterministic behavior.

use ::hashbrown::{DefaultHashBuilder, Equivalent, HashMap, TryReserveError};
use allocator_api2::alloc::{Allocator, Global};
use core::borrow::Borrow;
use core::hash::{BuildHasher, Hash, Hasher};
use litebox_broker_protocol::ThreadId;
use vstd::laws_eq::obeys_concrete_eq;
use vstd::prelude::*;
use vstd::std_specs::borrow::BorrowSpec;
use vstd::std_specs::cmp::PartialEqSpec;

verus! {

#[verifier::external_trait_specification]
pub unsafe trait ExAllocator {
    type ExternalTraitSpecificationFor: Allocator;
}

#[verifier::external_type_specification]
pub struct ExGlobal(Global);

/// Hashbrown's default allocator, exposed for concrete map-component contracts.
pub type DefaultHashMapAllocator = Global;

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExDefaultHashBuilder(DefaultHashBuilder);

#[verifier::external_type_specification]
#[verifier::external_body]
#[verifier::accept_recursive_types(K)]
#[verifier::accept_recursive_types(V)]
#[verifier::reject_recursive_types(S)]
#[verifier::reject_recursive_types(A)]
pub struct ExHashMap<K, V, S, A: Allocator>(HashMap<K, V, S, A>);

#[verifier::external_type_specification]
pub struct ExTryReserveError(TryReserveError);

#[verifier::external_trait_specification]
#[verifier::external_trait_extension(EquivalentSpec via EquivalentSpecImpl)]
pub trait ExEquivalent<K: ?Sized> {
    type ExternalTraitSpecificationFor: Equivalent<K>;

    spec fn obeys_equivalent_spec() -> bool;

    spec fn equivalent_spec(&self, key: &K) -> bool;

    fn equivalent(&self, key: &K) -> (result: bool)
        ensures
            Self::obeys_equivalent_spec() ==> result == self.equivalent_spec(key),
    ;
}

#[verifier::assume_external_impl]
impl<Q: ?Sized, K: ?Sized> EquivalentSpecImpl<K> for Q where Q: Eq, K: Borrow<Q> {
    open spec fn obeys_equivalent_spec() -> bool {
        &&& Q::obeys_eq_spec()
        &&& <K as BorrowSpec<Q>>::obeys_borrow_spec()
    }

    open spec fn equivalent_spec(&self, key: &K) -> bool {
        self.eq_spec(<K as BorrowSpec<Q>>::borrow_spec(key))
    }
}

#[verifier::external_trait_specification]
pub trait ExBuildHasher {
    type ExternalTraitSpecificationFor: BuildHasher;

    type Hasher: Hasher;
}

pub trait HashMapSpec<K, V> {
    spec fn contents(&self) -> Map<K, V>;

    spec fn spare_capacity(&self) -> nat;
}

impl<K, V, S, A: Allocator> HashMapSpec<K, V> for HashMap<K, V, S, A> {
    uninterp spec fn contents(&self) -> Map<K, V>;

    uninterp spec fn spare_capacity(&self) -> nat;
}

/// Faithful executable equality, equivalence laws, deterministic hashing,
/// equal hashes for executable-equal keys, and identity-preserving cloning.
/// For sized keys, `hash_slice` must also be deterministic and respect
/// elementwise executable equality.
pub uninterp spec fn obeys_key_model<Key: ?Sized>() -> bool;

pub broadcast axiom fn axiom_key_model_implies_obeys_eq<Key: Hash + Eq + ?Sized>()
    requires
        #[trigger] obeys_key_model::<Key>(),
    ensures
        <Key as PartialEqSpec>::obeys_eq_spec(),
        forall|a: &Key| #[trigger] a.eq_spec(a),
        forall|a: &Key, b: &Key| #[trigger] a.eq_spec(b) <==> b.eq_spec(a),
        forall|a: &Key, b: &Key, c: &Key|
            a.eq_spec(b) && #[trigger] b.eq_spec(c) ==> #[trigger] a.eq_spec(c),
;

pub broadcast axiom fn axiom_u32_obeys_hash_table_key_model()
    ensures
        #[trigger] obeys_key_model::<u32>(),
;

/// Builders give the same digest for the same sequence of writes.
pub uninterp spec fn builds_valid_hashers<T: ?Sized>() -> bool;

pub broadcast axiom fn axiom_default_hash_builder_builds_valid_hashers()
    ensures
        #[trigger] builds_valid_hashers::<DefaultHashBuilder>(),
;

/// Hashbrown's counterpart of `borrowed_key_hashing_matches`: queries hash like
/// equivalent stored keys, as required by `Equivalent`'s contract.
pub uninterp spec fn equivalent_key_hashing_matches<
    Key: Hash + Eq,
    Q: Hash + Equivalent<Key> + ?Sized,
>() -> bool;

pub broadcast axiom fn axiom_equivalent_key_hashing_matches_self<Q: Hash + Eq>()
    ensures
        #[trigger] equivalent_key_hashing_matches::<Q, Q>(),
;

/// Entries are stored in the buckets determined by their keys' hashes.
pub uninterp spec fn hash_map_wf<Key, Value, S, A: Allocator>(
    m: &HashMap<Key, Value, S, A>,
) -> bool;

pub open spec fn hash_map_inv<Key: Eq + Hash, Value, S, A: Allocator>(
    m: &HashMap<Key, Value, S, A>,
) -> bool {
    &&& hash_map_wf(m)
    &&& forall|k1: Key, k2: Key|
        {
            &&& #[trigger] m.contents().contains_key(k1)
            &&& #[trigger] m.contents().contains_key(k2)
            &&& k1 != k2
        } ==> !k1.eq_spec(&k2)
}

pub uninterp spec fn spec_hash_map_len<Key, Value, S, A: Allocator>(
    m: &HashMap<Key, Value, S, A>,
) -> usize;

pub broadcast axiom fn axiom_spec_hash_map_len<Key, Value, S, A: Allocator>(
    m: &HashMap<Key, Value, S, A>,
)
    ensures
        obeys_key_model::<Key>() && builds_valid_hashers::<S>() ==> #[trigger] spec_hash_map_len(m)
            == m.contents().len(),
;

#[verifier::when_used_as_spec(spec_hash_map_len)]
pub assume_specification<Key, Value, S, A: Allocator>[ HashMap::<Key, Value, S, A>::len ](
    m: &HashMap<Key, Value, S, A>,
) -> (len: usize)
    ensures
        len == spec_hash_map_len(m),
    no_unwind
;

pub assume_specification<Key, Value>[ HashMap::<Key, Value>::new ]() -> (m: HashMap<Key, Value>)
    ensures
        m.contents() == Map::<Key, Value>::empty(),
        hash_map_wf(&m),
        m.spare_capacity() == 0,
;

pub open spec fn hash_map_insert_ensures<Key: Eq + Hash, Value, S: BuildHasher, A: Allocator>(
    old_m: &HashMap<Key, Value, S, A>,
    final_m: &HashMap<Key, Value, S, A>,
    k: Key,
    v: Value,
    result: Option<Value>,
) -> bool {
    ({
        &&& obeys_key_model::<Key>()
        &&& builds_valid_hashers::<S>()
        &&& hash_map_inv(old_m)
    }) ==> {
        &&& hash_map_inv(final_m)
        &&& match result {
            Some(old_value) => exists|stored_key: Key|
                {
                    &&& #[trigger] old_m.contents().contains_key(stored_key)
                    &&& k.eq_spec(&stored_key)
                    &&& old_value == old_m.contents()[stored_key]
                    &&& final_m.contents() == old_m.contents().insert(stored_key, v)
                },
            None => {
                &&& forall|stored_key: Key| #[trigger]
                    old_m.contents().contains_key(stored_key) ==> !k.eq_spec(&stored_key)
                &&& final_m.contents() == old_m.contents().insert(k, v)
            },
        }
    }
}

pub assume_specification<Key: Eq + Hash, Value, S: BuildHasher, A: Allocator>[ HashMap::<
    Key,
    Value,
    S,
    A,
>::insert ](m: &mut HashMap<Key, Value, S, A>, k: Key, v: Value) -> (result: Option<Value>)
    requires
        non_unwinding_map_components::<Key, Value, S, A>() && old(m).spare_capacity() > 0,
    ensures
        hash_map_wf(old(m)) ==> hash_map_wf(final(m)),
        hash_map_insert_ensures(old(m), final(m), k, v, result),
    no_unwind
;

pub open spec fn hash_map_contains_key_ensures<
    Key: Hash + Eq,
    Value,
    S: BuildHasher,
    A: Allocator,
    Q: Hash + Equivalent<Key> + ?Sized,
>(m: &HashMap<Key, Value, S, A>, k: &Q, result: bool) -> bool {
    ({
        &&& obeys_key_model::<Key>()
        &&& builds_valid_hashers::<S>()
        &&& <Q as EquivalentSpec<Key>>::obeys_equivalent_spec()
        &&& hash_map_inv(m)
    }) ==> {
        result == exists|key: Key|
            {
                &&& #[trigger] m.contents().contains_key(key)
                &&& k.equivalent_spec(&key)
            }
    }
}

pub assume_specification<
    Key: Hash + Eq,
    Value,
    S: BuildHasher,
    A: Allocator,
    Q: Hash + Equivalent<Key> + ?Sized,
>[ HashMap::<Key, Value, S, A>::contains_key::<Q> ](
    m: &HashMap<Key, Value, S, A>,
    k: &Q,
) -> (result: bool)
    requires
        equivalent_key_hashing_matches::<Key, Q>(),
    ensures
        hash_map_contains_key_ensures(m, k, result),
;

pub open spec fn hash_map_remove_ensures<
    Key: Hash + Eq,
    Value,
    S: BuildHasher,
    A: Allocator,
    Q: Hash + Equivalent<Key> + ?Sized,
>(
    old_m: &HashMap<Key, Value, S, A>,
    final_m: &HashMap<Key, Value, S, A>,
    k: &Q,
    result: Option<Value>,
) -> bool {
    ({
        &&& obeys_key_model::<Key>()
        &&& builds_valid_hashers::<S>()
        &&& <Q as EquivalentSpec<Key>>::obeys_equivalent_spec()
        &&& hash_map_inv(old_m)
    }) ==> {
        &&& hash_map_inv(final_m)
        &&& match result {
            Some(v) => exists|key: Key|
                {
                    &&& #[trigger] old_m.contents().contains_key(key)
                    &&& k.equivalent_spec(&key)
                    &&& old_m.contents()[key] == v
                    &&& final_m.contents() == old_m.contents().remove(key)
                },
            None => {
                &&& forall|key: Key| #[trigger]
                    old_m.contents().contains_key(key) ==> !k.equivalent_spec(&key)
                &&& final_m.contents() == old_m.contents()
            },
        }
    }
}

pub assume_specification<
    Key: Hash + Eq,
    Value,
    S: BuildHasher,
    A: Allocator,
    Q: Hash + Equivalent<Key> + ?Sized,
>[ HashMap::<Key, Value, S, A>::remove::<Q> ](m: &mut HashMap<Key, Value, S, A>, k: &Q) -> (result:
    Option<Value>)
    requires
        equivalent_key_hashing_matches::<Key, Q>(),
        non_unwinding_map_components::<Key, Value, S, A>(),
        non_unwinding_query::<Key, Q>(),
    ensures
        hash_map_wf(old(m)) ==> hash_map_wf(final(m)),
        hash_map_remove_ensures(old(m), final(m), k, result),
    no_unwind
;

// Hashbrown-only extensions: keep these apart from the shared vstd contracts.
/// Hashing, equality, allocation, and key destruction do not unwind.
pub uninterp spec fn non_unwinding_map_components<K, V, S, A>() -> bool;

/// Hashing and comparing a borrowed query do not unwind.
pub uninterp spec fn non_unwinding_query<K, Q: ?Sized>() -> bool;

pub broadcast axiom fn u32_usize_no_unwind_model()
    ensures
        #[trigger] non_unwinding_map_components::<u32, usize, DefaultHashBuilder, Global>(),
        #[trigger] non_unwinding_query::<u32, u32>(),
;

/// Trusted non-unwinding components for maps keyed by `ThreadId`.
pub broadcast axiom fn thread_id_map_components_do_not_unwind<V>()
    ensures
        #[trigger] non_unwinding_map_components::<ThreadId, V, DefaultHashBuilder, Global>(),
;

/// Borrows the value stored under `key` in tracked code, as
/// `vstd::slice::tracked_borrow` does for slices.
pub axiom fn tracked_borrow_value<K, V, S, A: Allocator>(
    tracked m: &HashMap<K, V, S, A>,
    key: K,
) -> (tracked value: &V)
    requires
        m.contents().contains_key(key),
    ensures
        *value == m.contents()[key],
;

/// `ThreadId` derives its equality and hashing from its `u32` field.
pub broadcast axiom fn axiom_thread_id_obeys_hash_table_key_model()
    ensures
        #[trigger] obeys_key_model::<ThreadId>(),
;

pub assume_specification<K: Eq + Hash, V, S: BuildHasher, A: Allocator>[ HashMap::<
    K,
    V,
    S,
    A,
>::try_reserve ](m: &mut HashMap<K, V, S, A>, additional: usize) -> (result: Result<
    (),
    TryReserveError,
>)
    requires
        non_unwinding_map_components::<K, V, S, A>(),
    ensures
        final(m).contents() == old(m).contents(),
        hash_map_wf(old(m)) ==> hash_map_wf(final(m)),
        result is Ok ==> final(m).spare_capacity() >= additional,
    no_unwind
;

#[verifier::prophetic]
pub open spec fn hash_map_get_mut_ensures<
    Key: Hash + Eq,
    Value,
    S: BuildHasher,
    A: Allocator,
    Q: Hash + Equivalent<Key> + ?Sized,
>(
    old_m: &HashMap<Key, Value, S, A>,
    final_m: &HashMap<Key, Value, S, A>,
    k: &Q,
    result: Option<&mut Value>,
) -> bool {
    ({
        &&& obeys_key_model::<Key>()
        &&& builds_valid_hashers::<S>()
        &&& <Q as EquivalentSpec<Key>>::obeys_equivalent_spec()
        &&& hash_map_inv(old_m)
    }) ==> {
        &&& hash_map_inv(final_m)
        &&& match result {
            Some(value) => exists|key: Key|
                {
                    &&& #[trigger] old_m.contents().contains_key(key)
                    &&& k.equivalent_spec(&key)
                    &&& *value == old_m.contents()[key]
                    &&& final_m.contents() == old_m.contents().insert(key, *final(value))
                },
            None => {
                &&& forall|key: Key| #[trigger]
                    old_m.contents().contains_key(key) ==> !k.equivalent_spec(&key)
                &&& final_m.contents() == old_m.contents()
            },
        }
    }
}

pub assume_specification<
    'a,
    Key: Eq + Hash,
    Value,
    S: BuildHasher,
    A: Allocator,
    Q: Hash + Equivalent<Key> + ?Sized,
>[ HashMap::<Key, Value, S, A>::get_mut::<Q> ](
    m: &'a mut HashMap<Key, Value, S, A>,
    k: &Q,
) -> (result: Option<&'a mut Value>)
    requires
        equivalent_key_hashing_matches::<Key, Q>(),
        non_unwinding_map_components::<Key, Value, S, A>(),
        non_unwinding_query::<Key, Q>(),
    ensures
        hash_map_wf(old(m)) ==> hash_map_wf(final(m)),
        hash_map_get_mut_ensures(old(m), final(m), k, result),
    no_unwind
;

pub broadcast group group_hash_axioms {
    axiom_key_model_implies_obeys_eq,
    axiom_u32_obeys_hash_table_key_model,
    axiom_default_hash_builder_builds_valid_hashers,
    axiom_equivalent_key_hashing_matches_self,
    axiom_spec_hash_map_len,
    lemma_hash_map_insert_ensures_if_obeys_concrete_eq,
    lemma_hash_map_contains_key_ensures_if_obeys_concrete_eq,
    lemma_hash_map_remove_ensures_if_obeys_concrete_eq,
    u32_usize_no_unwind_model,
}

} // verus!

include!("proofs/hashbrown_p.rs");
