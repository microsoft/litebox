// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use crate::ThreadId;
use vstd::prelude::*;
use vstd::std_specs::cmp::PartialEqSpecImpl;

verus! {

impl PartialEqSpecImpl<ThreadId> for ThreadId {
    open spec fn obeys_eq_spec() -> bool {
        true
    }

    open spec fn eq_spec(&self, other: &ThreadId) -> bool {
        self.0 == other.0
    }
}

} // verus!
