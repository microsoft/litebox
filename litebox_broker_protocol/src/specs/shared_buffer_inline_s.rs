// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

// These are inline specifications for shared buffer layout and sequence.
// We need inline specs for accessing private fields of the shared buffer structures.

use crate::specs::shared_buffer_s::{SharedBufferLayoutView, SharedBufferSequenceView};

verus! {

impl SharedBufferLayout {
    pub closed spec fn new_spec(slot_size: u32, slot_count: u32) -> Self {
        let total_len = (slot_size * slot_count) as usize;
        Self { slot_size, slot_count, total_len }
    }
}

impl View for SharedBufferSequence {
    type V = SharedBufferSequenceView;

    closed spec fn view(&self) -> Self::V {
        SharedBufferSequenceView {
            slot_indices: self.slot_indices@.take(self.slot_count as int),
            length: self.length(),
        }
    }
}

impl SharedBufferSequence {
    pub closed spec fn slot_count(self) -> nat {
        self.slot_count as nat
    }
}

} // verus!
