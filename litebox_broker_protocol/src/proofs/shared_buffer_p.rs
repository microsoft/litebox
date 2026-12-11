// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::specs::shared_buffer_s::SharedBufferLayoutView;
use vstd::arithmetic::mul;
use vstd::prelude::*;

verus! {

impl SharedBufferLayoutView {
    pub proof fn lemma_range_no_overflow(self, slot: int, length: usize)
        requires
            self.wf(),
            0 <= slot < self.slot_count,
            length <= self.slot_size,
        ensures
            0 <= slot * self.slot_size <= slot * self.slot_size + length <= self.total_len
                <= usize::MAX,
    {
        let slot_size = self.slot_size as int;
        let slot_count = self.slot_count as int;

        mul::lemma_mul_is_commutative(slot_size, slot_count);
        mul::lemma_mul_nonnegative(slot, slot_size);
        mul::lemma_mul_inequality(slot + 1, slot_count, slot_size);
        mul::lemma_mul_is_distributive_add_other_way(slot_size, slot, 1);
    }
}

} // verus!
