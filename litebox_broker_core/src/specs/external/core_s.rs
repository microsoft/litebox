// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use super::*;
use vstd::prelude::*;

verus! {

#[verifier::external_trait_specification]
pub trait ExRandomProvider: Send + Sync {
    type ExternalTraitSpecificationFor: RandomProvider;
}

#[verifier::external_trait_specification]
pub trait ExSocketProvider: Send + Sync {
    type ExternalTraitSpecificationFor: SocketProvider;
}

#[verifier::external_trait_specification]
pub trait ExVsockProvider: Send + Sync {
    type ExternalTraitSpecificationFor: VsockProvider;
}

#[verifier::external_trait_specification]
pub trait ExTimerProvider: Send + Sync {
    type ExternalTraitSpecificationFor: TimerProvider;
}

#[verifier::external_type_specification]
pub struct ExSocketAddressing(SocketAddressing);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExBrokerSocketPorts(BrokerSocketPorts);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExPolicyEngine(PolicyEngine);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSegmentService(segment::SegmentService);

#[verifier::external_type_specification]
pub struct ExObjectHandle(ObjectHandle);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSecurityError(litebox_broker_protocol::security::SecurityError);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExObjectReference(ObjectReference);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExUnixSockets(unix_socket::UnixSockets);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSharedFutexes(shared_futex::SharedFutexes);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExKeyring(key::Keyring);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExSystemKeys(key::SystemKeys);

#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExTcpInterception(socket::TcpInterception);

} // verus!
