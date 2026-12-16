// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

mod finite_ids {
    use super::*;

    verus! {

pub(super) broadcast proof fn u32_set_new_properties(f: spec_fn(u32) -> bool)
    ensures
        #[trigger] Set::<u32>::new(f) is Some,
        forall|id: u32| #[trigger] Set::<u32>::new(f).unwrap().contains(id) <==> f(id),
{
    <u32 as vstd::set_lib::FiniteFull>::full_properties();

    let all = Set::<u32>::full().unwrap().to_iset();
    let ids = ISet::new(f);
    assert(ids.subset_of(all));
    vstd::iset_lib::lemma_iset_subset_finite(all, ids);
}

} // verus!
}

verus! {

proof fn update_allocation_count(
    id: u32,
    contents: Map<u32, usize>,
    tracked authority: &mut IdAuthority,
    tracked token: &mut Tracked<Option<AllocationToken>>,
)
    requires
        old(token)@ is Some,
        old(token)@->0.id() == old(authority).id(),
        old(token)@->0.key() == id,
        contents =~= if contents.contains_key(id) {
            old(authority)@.insert(id, contents[id])
        } else {
            old(authority)@.remove(id)
        },
    ensures
        final(authority).id() == old(authority).id(),
        final(authority)@ == contents,
        final(token)@ is Some <==> final(authority)@.contains_key(id),
        final(token)@ is Some ==> final(token)@->0.id() == final(authority).id()
            && final(token)@->0.key() == id,
{
    token.borrow().tracked_borrow().agree(authority);

    let tracked mut owned = token.borrow_mut().tracked_take();
    if contents.contains_key(id) {
        owned.update(authority, contents[id]);
        *token.borrow_mut() = Some(owned);
    } else {
        authority.delete_points_to(owned);
    }
}

} // verus!
