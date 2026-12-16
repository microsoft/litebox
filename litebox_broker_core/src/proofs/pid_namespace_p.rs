// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

verus! {

impl PerNamespaceIds {
    /// Own IDs from the same allocator instance, one owned exclusively, differ.
    pub(crate) proof fn lemma_own_distinct(tracked &mut self, tracked other: &Self)
        requires
            old(self).wf(),
            other.wf(),
            old(self).own_instance() == other.own_instance(),
        ensures
            final(self).wf(),
            final(self).own_value() == old(self).own_value(),
            final(self).own_instance() == old(self).own_instance(),
            final(self).own_value() != other.own_value(),
    {
        let ghost before = self.ids_by_namespace@;
        let tracked own = vstd::slice::tracked_borrow_mut(&mut *self.ids_by_namespace, 0);
        let tracked other_own = vstd::slice::tracked_borrow(&*other.ids_by_namespace, 0);

        own.1.lemma_distinct(&other_own.1);
        assert(self.namespaces() =~= before.map_values(|entry: (Arc<PidNamespace>, Id)| *entry.0));
    }

    /// IDs with the same own namespace have IDs in the same namespaces.
    pub(crate) proof fn lemma_same_namespaces(&self, other: &Self)
        requires
            self.wf(),
            other.wf(),
            self.own_namespace() == other.own_namespace(),
        ensures
            self.namespaces() == other.namespaces(),
    {
        lemma_nested_chain_unique(self.namespaces(), other.namespaces(), 0);
        assert(self.namespaces() =~= self.namespaces().subrange(0, self.namespaces().len() as int));
        assert(other.namespaces() =~= other.namespaces().subrange(
            0,
            other.namespaces().len() as int,
        ));
    }

    /// Takes the registration claim of each ID, keyed by its index.
    pub(crate) proof fn take_registrations(tracked &mut self) -> (tracked tokens: Map<
        int,
        RegistrationToken,
    >)
        requires
            old(self).wf(),
            old(self).unregistered(),
        ensures
            final(self).namespaces() == old(self).namespaces(),
            final(self).values() == old(self).values(),
            final(self).wf() == old(self).wf(),
            final(self).own_value() == old(self).own_value(),
            final(self).own_instance() == old(self).own_instance(),
            final(self).values().len() == final(self).namespaces().len(),
            final(self).registrations(tokens, final(self).namespaces().len() as int),
    {
        let tracked tokens = self.take_first_registrations(self.ids_by_namespace@.len() as nat);
        assert(self.namespaces() =~= old(self).namespaces());
        assert(self.values() =~= old(self).values());
        tokens
    }

    proof fn take_first_registrations(tracked &mut self, count: nat) -> (tracked tokens: Map<
        int,
        RegistrationToken,
    >)
        requires
            count <= old(self).ids_by_namespace@.len(),
            old(self).unregistered(),
        ensures
            final(self).ids_by_namespace@.len() == old(self).ids_by_namespace@.len(),
            forall|i: int|
                0 <= i < old(self).ids_by_namespace@.len() ==> {
                    &&& (#[trigger] final(self).ids_by_namespace@[i]).0 == old(
                        self,
                    ).ids_by_namespace@[i].0
                    &&& final(self).ids_by_namespace@[i].1.value() == old(
                        self,
                    ).ids_by_namespace@[i].1.value()
                    &&& final(self).ids_by_namespace@[i].1.instance() == old(
                        self,
                    ).ids_by_namespace@[i].1.instance()
                    &&& count <= i ==> final(self).ids_by_namespace@[i].1.owns_registration()
                },
            forall|i: int|
                0 <= i < count ==> {
                    &&& #[trigger] tokens.contains_key(i)
                    &&& old(self).ids_by_namespace@[i].0.instance().registers(
                        tokens[i],
                        old(self).ids_by_namespace@[i].1.value(),
                    )
                },
        decreases count,
    {
        if count == 0 {
            return Map::tracked_empty();
        }
        let tracked mut tokens = self.take_first_registrations((count - 1) as nat);
        let ghost before = self.ids_by_namespace@;
        let tracked entry = vstd::slice::tracked_borrow_mut(&mut *self.ids_by_namespace, count - 1);

        tokens.tracked_insert(count - 1, entry.1.take_registration());
        assert(self.ids_by_namespace@ == before.update(
            count - 1,
            self.ids_by_namespace@[count - 1],
        ));
        tokens
    }
}

/// Two nested chains that agree at `i` agree from `i` on.
proof fn lemma_nested_chain_unique(a: Seq<PidNamespace>, b: Seq<PidNamespace>, i: int)
    requires
        nested_chain(a),
        nested_chain(b),
        0 <= i < a.len(),
        i < b.len(),
        a[i] == b[i],
    ensures
        a.subrange(i, a.len() as int) == b.subrange(i, b.len() as int),
    decreases a.len() - i,
{
    if i + 1 < a.len() {
        assert(b[i].parent is Some);
        lemma_nested_chain_unique(a, b, i + 1);
        assert(a.subrange(i, a.len() as int) =~= seq![a[i]] + a.subrange(i + 1, a.len() as int));
        assert(b.subrange(i, b.len() as int) =~= seq![b[i]] + b.subrange(i + 1, b.len() as int));
    } else if i + 1 < b.len() {
        assert(b[i].parent is Some);
    } else {
        assert(a.subrange(i, a.len() as int) =~= b.subrange(i, b.len() as int));
    }
}

} // verus!
