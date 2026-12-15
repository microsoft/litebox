// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use vstd::prelude::*;

verus! {

#[verifier::external_type_specification]
pub struct ExJobState(JobState);

#[verifier::external_trait_specification]
pub trait ExProcessLifecycleSink: Send + Sync {
    type ExternalTraitSpecificationFor: ProcessLifecycleSink;
}

} // verus!
