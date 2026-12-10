// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::shared_buffer::{
    MAX_SHARED_BUFFER_SEQUENCE_SLOTS, SHARED_BUFFER_SLOT_COUNT, SHARED_BUFFER_SLOT_SIZE,
    SharedBufferLayout, SharedBufferLayoutError, SharedBufferSequence, SharedBufferSlotIndex,
};
use core::ops::Range;
use vstd::prelude::*;
use vstd::std_specs::cmp::PartialEqSpecImpl;
use vstd::view::View;

verus! {

pub open spec const SHARED_BUFFER_LAYOUT_SPEC: SharedBufferLayout = SharedBufferLayout::new_spec(
    SHARED_BUFFER_SLOT_SIZE,
    SHARED_BUFFER_SLOT_COUNT,
);

pub ghost struct SharedBufferLayoutView {
    pub slot_size: u32,
    pub slot_count: u32,
    pub total_len: usize,
}

impl SharedBufferLayoutView {
    pub open spec fn new(slot_size: u32, slot_count: u32) -> SharedBufferLayoutView {
        SharedBufferLayoutView {
            slot_size,
            slot_count,
            total_len: (slot_size * slot_count) as usize,
        }
    }

    pub open spec fn wf(&self) -> bool {
        self.total_len == self.slot_size * self.slot_count > 0
    }
}

impl View for SharedBufferLayout {
    type V = SharedBufferLayoutView;

    open spec fn view(&self) -> SharedBufferLayoutView {
        SharedBufferLayoutView {
            slot_size: self.slot_size(),
            slot_count: self.slot_count(),
            total_len: self.total_len(),
        }
    }
}

impl View for SharedBufferSlotIndex {
    type V = int;

    open spec fn view(&self) -> int {
        self.0 as int
    }
}

impl PartialEqSpecImpl<SharedBufferSlotIndex> for SharedBufferSlotIndex {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &SharedBufferSlotIndex) -> bool {
        self@ == other@
    }
}

pub ghost struct SharedBufferSequenceView {
    pub slot_indices: Seq<SharedBufferSlotIndex>,
    pub length: u32,
}

impl SharedBufferSequenceView {
    pub open spec fn new(
        slot_indices: Seq<SharedBufferSlotIndex>,
        length: u32,
    ) -> SharedBufferSequenceView {
        SharedBufferSequenceView { slot_indices, length }
    }

    pub open spec fn wf(&self) -> bool {
        &&& 0 < self.slot_indices.len() <= MAX_SHARED_BUFFER_SEQUENCE_SLOTS
        &&& forall|i: int, j: int|
            0 <= i < j < self.slot_indices.len() ==> self.slot_indices[i] != self.slot_indices[j]
    }
}

impl SharedBufferLayout {
    #[verifier::type_invariant]
    pub open spec fn wf(self) -> bool {
        self@.wf()
    }

    pub open spec fn range_ens(
        self,
        slot: SharedBufferSlotIndex,
        length: usize,
        result: Result<Range<usize>, SharedBufferLayoutError>,
    ) -> bool {
        if slot@ >= self@.slot_count || length > self@.slot_size {
            result is Err
        } else {
            let offset = slot@ * self@.slot_size;

            &&& result is Ok
            &&& result.unwrap().start == offset
            &&& result.unwrap().end == offset + length
        }
    }
}

impl SharedBufferSequence {
    #[verifier::type_invariant]
    pub open spec fn wf(self) -> bool {
        &&& self.slot_count() == self@.slot_indices.len()
        &&& self@.wf()
    }

    pub open spec fn new_ensures(
        slot_indices: Seq<SharedBufferSlotIndex>,
        length: u32,
        result: Result<Self, SharedBufferLayoutError>,
    ) -> bool {
        let input = SharedBufferSequenceView::new(slot_indices, length);
        &&& input.wf() == (result is Ok)
        &&& result is Ok ==> result.unwrap()@ == input
    }
}

} // verus!
