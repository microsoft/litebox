// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use vlitebox_externals::hashbrown_s::{hash_map_inv, obeys_key_model};
use vstd::std_specs::cmp::PartialEqSpec;

verus! {

impl BrokerProcess {
    /// Inserting `id` into `map` returns `None`: no key in `map` equals it.
    pub(crate) open spec fn thread_slot_vacant<V>(
        map: &HashMap<ThreadId, V>,
        id: ThreadId,
    ) -> bool {
        &&& obeys_key_model::<ThreadId>()
        &&& hash_map_inv(map)
        &&& forall|key: ThreadId| #[trigger] map.contents().contains_key(key) ==> !id.eq_spec(&key)
    }
}

} // verus!
