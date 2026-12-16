// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use vstd::prelude::*;

verus! {

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExProcessSegments(crate::segment::ProcessSegments);

#[verifier::external_type_specification]
pub struct ExFsState(FsState);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExHeldFile(crate::fs::HeldFile);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExProcessKey(ProcessKey);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExProcessTreeNode(ProcessTreeNode);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExBrokerProcessState(BrokerProcessState);

#[verifier::external_type_specification]
pub struct ExCallerCredential(CallerCredential);

#[verifier::external_type_specification]
pub struct ExProcessReferences(ProcessReferences);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExFdTable(crate::fd::FdTable);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSocketAccount(SocketAccount);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExProcessSignals(ProcessSignals);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExExitReadiness(ExitReadiness);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExAssociationCancellation(AssociationCancellation);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSharedHostNames(SharedHostNames);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExIoState(IoState);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExCredentialObject(CredentialObject);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSessionKeyring(crate::key::SessionKeyring);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExFdRetries(crate::fd::FdRetries);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExPendingOpen(crate::fd::PendingOpen);

} // verus!
