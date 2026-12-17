// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Requests about the credentials the broker holds for this process.

use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::security::{
    CommitRejection, CommitScope, Credential, CredentialRef, CredentialVersion,
};

use crate::{LiteBox, sync::RawSyncPrimitivesProvider};

impl<Platform: RawSyncPrimitivesProvider> LiteBox<Platform> {
    /// Reads the credential `holder`, one of this process's threads or pending
    /// children, holds, with its version.
    ///
    /// Fails with [`ErrorCode::UnknownObject`] if `holder` is not this
    /// process's, and with [`ErrorCode::PeerClosed`] without a broker, once
    /// this process stops running, or once the pending child `holder` names no
    /// longer awaits startup.
    pub fn read_credential(
        &self,
        holder: CredentialRef,
    ) -> Result<(CredentialVersion, Credential), ErrorCode> {
        Ok(self
            .broker_control()
            .ok_or(ErrorCode::PeerClosed)?
            .read_credential(holder)?)
    }

    /// Replaces the credential `holder` holds by `credential` in `scope`, if
    /// `holder` still has `version`, and returns the new version.
    ///
    /// Returns [`CommitRejection::Conflict`] with the holder's current
    /// credential if it has another version and the proposal is valid on its
    /// own, and [`CommitRejection::Refused`] if the model refuses the change.
    /// Fails as [`Self::read_credential`] does, and with
    /// [`ErrorCode::ResourceExhausted`] once versions run out.
    pub fn commit_credential(
        &self,
        holder: CredentialRef,
        version: CredentialVersion,
        scope: CommitScope,
        credential: &Credential,
    ) -> Result<Result<CredentialVersion, CommitRejection>, ErrorCode> {
        Ok(self
            .broker_control()
            .ok_or(ErrorCode::PeerClosed)?
            .commit_credential(holder, version, scope, credential)?)
    }
}
