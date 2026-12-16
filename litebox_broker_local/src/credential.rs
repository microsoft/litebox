// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::boxed::Box;
use alloc::vec::Vec;

use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, CredentialRequest, CredentialResponse,
};
use litebox_broker_protocol::security::{
    CommitCredentialRequest, CommitRejection, CommitScope, Credential, CredentialRef,
    CredentialSnapshot, CredentialVersion, MAX_CREDENTIAL_SIZE, ReadCredentialRequest,
    SecurityCodecError, SecurityError,
};
use litebox_broker_protocol::shared_buffer::SharedBufferSequence;
use litebox_broker_transport::channel::LocalCallChannel;

use crate::{BrokerLocal, BrokerLocalError, Result};

impl<Channel: LocalCallChannel> BrokerLocal<Channel> {
    /// Reads the credential `holder` holds, with its version.
    ///
    /// The broker writes the credential into `buffer`; one of
    /// [`MAX_CREDENTIAL_SIZE`] bytes holds every credential.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for a different operation or a
    /// malformed credential.
    pub fn read_credential(
        &self,
        holder: CredentialRef,
        buffer: SharedBufferSequence,
    ) -> Result<(CredentialVersion, Credential), Channel::Error> {
        Self::check_credential_buffer(buffer)?;
        match self.request_credential(CredentialRequest::Read(ReadCredentialRequest {
            holder,
            buffer,
        }))? {
            CredentialResponse::Read(snapshot) => self.decode_credential(buffer, snapshot),
            response => panic!("broker returned unexpected credential read response: {response:?}"),
        }
    }

    /// Replaces the credential `holder` holds by `credential` in `scope`, if
    /// `holder` still has `version`, and returns the new version.
    ///
    /// Returns the holder's current credential if it has another version, and
    /// the model's refusal if it refuses the change. `buffer` carries the
    /// credential both ways; one of [`MAX_CREDENTIAL_SIZE`] bytes always suffices.
    ///
    /// # Panics
    ///
    /// Panics if the broker returns a response for a different operation or a
    /// malformed credential.
    pub fn commit_credential(
        &self,
        holder: CredentialRef,
        version: CredentialVersion,
        scope: CommitScope,
        credential: &Credential,
        buffer: SharedBufferSequence,
    ) -> Result<core::result::Result<CredentialVersion, CommitRejection>, Channel::Error> {
        Self::check_credential_buffer(buffer)?;
        let encoded = match credential.to_bytes() {
            Ok(encoded) => encoded,
            Err(SecurityCodecError::TooLarge) => {
                return Ok(Err(CommitRejection::Refused(
                    SecurityError::CredentialTooLarge,
                )));
            }
            Err(SecurityCodecError::Refused(error)) => {
                return Ok(Err(CommitRejection::Refused(error)));
            }
            Err(SecurityCodecError::OutOfMemory) => {
                return Err(BrokerLocalError::Broker(ErrorCode::OutOfMemory));
            }
            Err(error) => unreachable!("encoding a credential cannot fail with {error:?}"),
        };
        let length = u32::try_from(encoded.len())
            .ok()
            .filter(|length| *length <= buffer.length())
            .ok_or(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))?;
        self.write_shared_buffer_at(buffer, 0, &encoded);
        match self.request_credential(CredentialRequest::Commit(CommitCredentialRequest {
            holder,
            version,
            scope,
            length,
            buffer,
        }))? {
            CredentialResponse::Committed(version) => Ok(Ok(version)),
            CredentialResponse::Conflict(snapshot) => {
                let (version, credential) = self.decode_credential(buffer, snapshot)?;
                Ok(Err(CommitRejection::Conflict {
                    version,
                    credential: Box::new(credential),
                }))
            }
            CredentialResponse::Refused(error) => Ok(Err(CommitRejection::Refused(error))),
            response @ CredentialResponse::Read(_) => {
                panic!("broker returned unexpected credential commit response: {response:?}")
            }
        }
    }

    /// Refuses a buffer the broker would refuse as malformed.
    fn check_credential_buffer(buffer: SharedBufferSequence) -> Result<(), Channel::Error> {
        if buffer.length() > MAX_CREDENTIAL_SIZE {
            return Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted));
        }
        Ok(())
    }

    /// Decodes the credential the broker wrote into `buffer`.
    fn decode_credential(
        &self,
        buffer: SharedBufferSequence,
        snapshot: CredentialSnapshot,
    ) -> Result<(CredentialVersion, Credential), Channel::Error> {
        assert!(
            snapshot.length <= buffer.length(),
            "broker returned an oversized credential"
        );
        let mut encoded = Vec::new();
        encoded
            .try_reserve_exact(snapshot.length as usize)
            .map_err(|_| BrokerLocalError::Broker(ErrorCode::OutOfMemory))?;
        encoded.resize(snapshot.length as usize, 0);
        self.read_shared_buffer(buffer, &mut encoded);
        match Credential::from_bytes(&encoded) {
            Ok(credential) => Ok((snapshot.version, credential)),
            Err(SecurityCodecError::OutOfMemory) => {
                Err(BrokerLocalError::Broker(ErrorCode::OutOfMemory))
            }
            Err(error) => panic!("broker returned a malformed credential: {error}"),
        }
    }

    fn request_credential(
        &self,
        request: CredentialRequest,
    ) -> Result<CredentialResponse, Channel::Error> {
        match self.request(BrokerOperation::Credential(request))? {
            BrokerResult::Credential(response) => Ok(response),
            BrokerResult::Error(error) => Err(BrokerLocalError::Broker(error)),
            response => panic!("broker returned unexpected credential response: {response:?}"),
        }
    }
}
