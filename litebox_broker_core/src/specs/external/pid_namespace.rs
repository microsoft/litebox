// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use vstd::prelude::*;

verus! {

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExPidNamespaceId(PidNamespaceId);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExQuotaReservation(QuotaReservation);

#[verifier::external_type_specification]
pub struct ExPidNamespaceOptions(PidNamespaceOptions);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExIdAllocator(IdAllocator);

#[verifier::external_type_specification]
pub struct ExProcessId(ProcessId);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExControllingTerminals(ControllingTerminals);

} // verus!
