// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

verus! {

pub broadcast proof fn lemma_hash_map_insert_ensures_if_obeys_concrete_eq<
    Key: Eq + Hash,
    Value,
    S: BuildHasher,
    A: Allocator,
>(
    old_m: &HashMap<Key, Value, S, A>,
    final_m: &HashMap<Key, Value, S, A>,
    k: Key,
    v: Value,
    result: Option<Value>,
)
    requires
        obeys_key_model::<Key>(),
        builds_valid_hashers::<S>(),
        obeys_concrete_eq::<Key>(),
        hash_map_inv(old_m),
        #[trigger] hash_map_insert_ensures(old_m, final_m, k, v, result),
    ensures
        final_m.contents() == old_m.contents().insert(k, v),
        match result {
            Some(old_value) => old_m.contents().contains_key(k) && old_value == old_m.contents()[k],
            None => !old_m.contents().contains_key(k),
        },
{
    reveal(obeys_concrete_eq);
}

pub broadcast proof fn lemma_hash_map_contains_key_ensures_if_obeys_concrete_eq<
    Key: Eq + Hash,
    Value,
    S: BuildHasher,
    A: Allocator,
>(m: &HashMap<Key, Value, S, A>, k: &Key, result: bool)
    requires
        obeys_key_model::<Key>(),
        builds_valid_hashers::<S>(),
        obeys_concrete_eq::<Key>(),
        hash_map_inv(m),
        #[trigger] hash_map_contains_key_ensures(m, k, result),
    ensures
        result == m.contents().contains_key(*k),
{
    reveal(obeys_concrete_eq);
}

pub broadcast proof fn lemma_hash_map_remove_ensures_if_obeys_concrete_eq<
    Key: Eq + Hash,
    Value,
    S: BuildHasher,
    A: Allocator,
>(
    old_m: &HashMap<Key, Value, S, A>,
    final_m: &HashMap<Key, Value, S, A>,
    k: &Key,
    result: Option<Value>,
)
    requires
        obeys_key_model::<Key>(),
        builds_valid_hashers::<S>(),
        obeys_concrete_eq::<Key>(),
        hash_map_inv(old_m),
        #[trigger] hash_map_remove_ensures(old_m, final_m, k, result),
    ensures
        final_m.contents() == old_m.contents().remove(*k),
        match result {
            Some(v) => old_m.contents().contains_key(*k) && v == old_m.contents()[*k],
            None => !old_m.contents().contains_key(*k),
        },
{
    reveal(obeys_concrete_eq);

    if result is None {
        assert(!old_m.contents().contains_key(*k));
        assert(old_m.contents().remove(*k) =~= old_m.contents());
    }
}

} // verus!
