// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Hash-map registrations and structural-key behavioral contracts.

use ::hashbrown::{DefaultHashBuilder, Equivalent, HashMap, TryReserveError};
use allocator_api2::alloc::{Allocator, Global};
use core::hash::{BuildHasher, Hash, Hasher};
use vstd::prelude::*;

verus! {

#[verifier::external_trait_specification]
pub unsafe trait ExAllocator {
    type ExternalTraitSpecificationFor: Allocator;
}

#[verifier::external_type_specification]
pub struct ExGlobal(Global);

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
pub trait ExEquivalent<K: ?Sized> {
    type ExternalTraitSpecificationFor: Equivalent<K>;
}

#[verifier::external_trait_specification]
pub trait ExBuildHasher {
    type ExternalTraitSpecificationFor: BuildHasher;

    type Hasher: Hasher;
}

pub trait HashMapSpec<K, V> {
    spec fn contents(&self) -> Map<K, V>;
}

impl<K, V, S, A: Allocator> HashMapSpec<K, V> for HashMap<K, V, S, A> {
    uninterp spec fn contents(&self) -> Map<K, V>;
}

/// Keys have deterministic hashing and executable equality equal to structural equality.
pub uninterp spec fn structural_keys<K>() -> bool;

/// The builder produces hashers that respect equal keys.
pub uninterp spec fn valid_hash_builder<S>() -> bool;

/// Queries hash and compare exactly like the key returned by `query_key`.
pub uninterp spec fn compatible_query<K, Q: ?Sized>() -> bool;

pub uninterp spec fn query_key<K, Q: ?Sized>(query: &Q) -> K;

pub broadcast axiom fn u32_key_model()
    ensures
        #[trigger] structural_keys::<u32>(),
        #[trigger] compatible_query::<u32, u32>(),
;

pub broadcast axiom fn u32_query_key(query: u32)
    ensures
        #[trigger] query_key::<u32, u32>(&query) == query,
;

pub broadcast axiom fn default_hash_builder_model()
    ensures
        #[trigger] valid_hash_builder::<DefaultHashBuilder>(),
;

pub assume_specification<K, V>[ HashMap::<K, V>::new ]() -> (map: HashMap<K, V>)
    ensures
        map.contents() == Map::<K, V>::empty(),
;

pub assume_specification<K, V, S, A: Allocator>[ HashMap::<K, V, S, A>::len ](
    map: &HashMap<K, V, S, A>,
) -> (len: usize)
    ensures
        structural_keys::<K>() ==> len == map.contents().len(),
;

pub assume_specification<K: Eq + Hash, V, S: BuildHasher, A: Allocator>[ HashMap::<
    K,
    V,
    S,
    A,
>::try_reserve ](map: &mut HashMap<K, V, S, A>, additional: usize) -> Result<(), TryReserveError>
    ensures
        structural_keys::<K>() && valid_hash_builder::<S>() ==> final(map).contents() == old(
            map,
        ).contents(),
;

pub assume_specification<
    K: Eq + Hash,
    V,
    S: BuildHasher,
    A: Allocator,
    Q: Hash + Equivalent<K> + ?Sized,
>[ HashMap::<K, V, S, A>::contains_key ](map: &HashMap<K, V, S, A>, query: &Q) -> (found: bool)
    ensures
        structural_keys::<K>() && valid_hash_builder::<S>() && compatible_query::<K, Q>() ==> found
            == map.contents().contains_key(query_key::<K, Q>(query)),
;

pub assume_specification<K: Eq + Hash, V, S: BuildHasher, A: Allocator>[ HashMap::<
    K,
    V,
    S,
    A,
>::insert ](map: &mut HashMap<K, V, S, A>, key: K, value: V) -> (previous: Option<V>)
    ensures
        structural_keys::<K>() && valid_hash_builder::<S>() ==> {
            &&& final(map).contents() == old(map).contents().insert(key, value)
            &&& previous == if old(map).contents().contains_key(key) {
                Some(old(map).contents()[key])
            } else {
                None
            }
        },
;

pub broadcast group group_hashbrown {
    u32_key_model,
    u32_query_key,
    default_hash_builder_model,
}

pub assume_specification<
    'a,
    K: Eq + Hash,
    V,
    S: BuildHasher,
    A: Allocator,
    Q: Hash + Equivalent<K> + ?Sized,
>[ HashMap::<K, V, S, A>::get_mut ](map: &'a mut HashMap<K, V, S, A>, query: &Q) -> (value: Option<
    &'a mut V,
>)
    ensures
        structural_keys::<K>() && valid_hash_builder::<S>() && compatible_query::<K, Q>() ==> {
            let key = query_key::<K, Q>(query);
            match value {
                Some(value) => {
                    &&& old(map).contents().contains_key(key)
                    &&& *value == old(map).contents()[key]
                    &&& final(map).contents() == old(map).contents().insert(key, *final(value))
                },
                None => {
                    &&& !old(map).contents().contains_key(key)
                    &&& final(map).contents() == old(map).contents()
                },
            }
        },
;

pub assume_specification<
    K: Eq + Hash,
    V,
    S: BuildHasher,
    A: Allocator,
    Q: Hash + Equivalent<K> + ?Sized,
>[ HashMap::<K, V, S, A>::remove ](map: &mut HashMap<K, V, S, A>, query: &Q) -> (previous: Option<
    V,
>)
    ensures
        structural_keys::<K>() && valid_hash_builder::<S>() && compatible_query::<K, Q>() ==> {
            let key = query_key::<K, Q>(query);
            &&& final(map).contents() == old(map).contents().remove(key)
            &&& previous == if old(map).contents().contains_key(key) {
                Some(old(map).contents()[key])
            } else {
                None
            }
        },
;

} // verus!
