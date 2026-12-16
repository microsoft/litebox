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

impl IdAuthority {
    pub(crate) proof fn new() -> (tracked authority: Self)
        ensures
            authority.is_empty(),
    {
        IdAuthority {
            allocated: GhostIMapAuth::new(IMap::empty()).0,
            registered: GhostISetAuth::new(ISet::empty()).0,
        }
    }
}

proof fn update_allocation_count(
    id: IdValue,
    before: Map<IdValue, usize>,
    contents: Map<IdValue, usize>,
    tracked authority: &mut IdAuthority,
    tracked token: &mut Tracked<Option<AllocationToken>>,
    tracked registration: &mut Tracked<Option<RegistrationToken>>,
)
    requires
        claims_match(*old(authority), before),
        old(token)@ is Some,
        old(authority).instance().allocates(old(token)@->0, id),
        registration_of(old(registration)@, old(authority).instance(), id),
        !contents.contains_key(id) ==> old(registration)@ is Some,
        contents.contains_key(id) ==> contents[id] > 0,
        contents =~= if contents.contains_key(id) {
            before.insert(id, contents[id])
        } else {
            before.remove(id)
        },
    ensures
        final(authority).instance() == old(authority).instance(),
        claims_match(*final(authority), contents),
        final(token)@ is Some <==> contents.contains_key(id),
        final(token)@ is Some ==> final(authority).instance().allocates(final(token)@->0, id),
        final(registration)@ == if contents.contains_key(id) {
            old(registration)@
        } else {
            None
        },
{
    token.borrow().tracked_borrow().agree(&authority.allocated);

    let tracked mut owned = token.borrow_mut().tracked_take();
    if contents.contains_key(id) {
        owned.update(&mut authority.allocated, contents[id]);
        *token.borrow_mut() = Some(owned);
    } else {
        authority.allocated.delete_points_to(owned);
        authority.registered.delete_singleton(registration.borrow_mut().tracked_take());
    }
}

} // verus!

verus! {

impl Id {
    /// Two IDs from the same allocator instance, one owned exclusively, differ.
    pub(crate) proof fn lemma_distinct(tracked &mut self, tracked other: &Id)
        requires
            old(self).instance() == other.instance(),
        ensures
            final(self).value() == old(self).value(),
            final(self).instance() == old(self).instance(),
            final(self).value() != other.value(),
    {
        use_type_invariant(&*self);
        use_type_invariant(other);

        self.token.borrow_mut().disjoint(other.token.borrow());
    }

    /// Takes this handle's registration claim, to be held by the registry
    /// entry of its ID.
    pub(crate) proof fn take_registration(tracked &mut self) -> (tracked registration:
        RegistrationToken)
        requires
            old(self).owns_registration(),
        ensures
            final(self).value() == old(self).value(),
            final(self).instance() == old(self).instance(),
            !final(self).owns_registration(),
            old(self).instance().registers(registration, old(self).value()),
    {
        use_type_invariant(&*self);

        self.registration.borrow_mut().tracked_take()
    }
}

} // verus!
