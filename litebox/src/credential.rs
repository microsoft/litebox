// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Requests about the credentials the broker holds for this process.

use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::security::{CommitScope, Credential, CredentialRef, SecurityError};

use crate::{LiteBox, sync::RawSyncPrimitivesProvider};

impl<Platform: RawSyncPrimitivesProvider> LiteBox<Platform> {
    /// Reads the credential `holder`, one of this process's threads or pending
    /// children, holds.
    ///
    /// Fails with [`ErrorCode::UnknownObject`] if `holder` is not this
    /// process's, and with [`ErrorCode::PeerClosed`] without a broker, once
    /// this process stops running, or once the pending child `holder` names no
    /// longer awaits startup.
    pub fn read_credential(&self, holder: CredentialRef) -> Result<Credential, ErrorCode> {
        Ok(self
            .broker_control()
            .ok_or(ErrorCode::PeerClosed)?
            .read_credential(holder)?)
    }

    /// Replaces the credential `holder` holds by `credential` in `scope`.
    ///
    /// The broker checks the change against the credential `holder` has when
    /// it lands, so a caller that computes `credential` from an earlier read
    /// serializes its own changes to that credential. Returns the model's
    /// refusal if it refuses the change, and fails as [`Self::read_credential`]
    /// does.
    pub fn commit_credential(
        &self,
        holder: CredentialRef,
        scope: CommitScope,
        credential: &Credential,
    ) -> Result<Result<(), SecurityError>, ErrorCode> {
        Ok(self
            .broker_control()
            .ok_or(ErrorCode::PeerClosed)?
            .commit_credential(holder, scope, credential)?)
    }
}
