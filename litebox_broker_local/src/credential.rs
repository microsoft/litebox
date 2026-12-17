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
    /// The broker writes the credential into `buffer`, which may be at most
    /// [`MAX_CREDENTIAL_SIZE`] bytes. If it is longer, or the credential does
    /// not fit, the call fails with [`ErrorCode::ResourceExhausted`]; one of
    /// [`MAX_CREDENTIAL_SIZE`] bytes holds every credential.
    ///
    /// # Panics
    ///
    /// Panics if the broker reports an unrecoverable error, or returns a
    /// response for a different operation or a malformed credential.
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
    /// Returns the holder's current credential if it has another version and
    /// the proposal is valid on its own, and the model's refusal if it refuses
    /// the change, such as [`SecurityError::CredentialTooLarge`] for a proposal
    /// whose encoding exceeds [`MAX_CREDENTIAL_SIZE`]. `buffer` carries the
    /// credential both ways and may be at most [`MAX_CREDENTIAL_SIZE`] bytes:
    /// if it is longer, or a proposal within that limit or the conflict
    /// response does not fit, the call fails with
    /// [`ErrorCode::ResourceExhausted`]; one of [`MAX_CREDENTIAL_SIZE`] bytes
    /// always suffices.
    ///
    /// # Panics
    ///
    /// Panics if the buffer sequence is inconsistent, or if the broker reports
    /// an unrecoverable error or returns a response for a different operation
    /// or a malformed credential.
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

    /// Refuses a buffer larger than any credential request may use.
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

#[cfg(test)]
mod tests {
    use alloc::vec;

    use litebox_broker_protocol::ThreadId;
    use litebox_broker_protocol::security::{DomainId, Principal, PrincipalSet, Subject, Term};
    use litebox_broker_protocol::shared_buffer::{
        MAX_SHARED_BUFFER_SEQUENCE_SLOTS, SHARED_BUFFER_SLOT_SIZE, SharedBufferSlotIndex,
    };

    use super::*;
    use crate::test_support::test_broker_local;
    use crate::tests::{FakeControlChannel, noop_shared_memory};

    fn credential_with_native(native: Vec<u8>) -> Credential {
        let owner = Principal::new(DomainId(1), 1);
        let group = Principal::new(DomainId(2), 1);
        Credential {
            user: None,
            term: Term {
                owners: PrincipalSet::principal(owner),
                groups: PrincipalSet::principal(group),
                ..Term::default()
            },
            slots: vec![Subject::new(owner, group)],
            native,
        }
    }

    /// Returns a sequence of `length` bytes, which must be nonzero, over as many slots as it needs,
    /// but at most as many as a sequence may have.
    fn buffer(length: u32) -> SharedBufferSequence {
        let slots: Vec<_> = (0..length.div_ceil(SHARED_BUFFER_SLOT_SIZE))
            .take(MAX_SHARED_BUFFER_SEQUENCE_SLOTS)
            .map(SharedBufferSlotIndex)
            .collect();
        SharedBufferSequence::new(&slots, length).unwrap()
    }

    #[test]
    fn credential_calls_refuse_a_buffer_over_the_limit_before_request() {
        // No consistent sequence is longer than `MAX_CREDENTIAL_SIZE`, so this one claims a byte
        // past its slots.
        let long = buffer(MAX_CREDENTIAL_SIZE + 1);
        let local = test_broker_local(FakeControlChannel::new(None, None), noop_shared_memory());
        let holder = CredentialRef::Thread(ThreadId(1));

        assert!(matches!(
            local.read_credential(holder, long),
            Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))
        ));
        assert!(matches!(
            local.commit_credential(
                holder,
                CredentialVersion(0),
                CommitScope::Holder,
                &credential_with_native(Vec::new()),
                long,
            ),
            Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))
        ));
        assert!(local.channel.sent_request.borrow().is_none());
    }

    #[test]
    fn commit_needs_a_buffer_the_credential_fits() {
        let credential = credential_with_native(Vec::new());
        let length = u32::try_from(credential.to_bytes().unwrap().len()).unwrap();
        let commit = |local: &BrokerLocal<FakeControlChannel>, length| {
            local.commit_credential(
                CredentialRef::Thread(ThreadId(1)),
                CredentialVersion(0),
                CommitScope::Holder,
                &credential,
                buffer(length),
            )
        };

        let local = test_broker_local(FakeControlChannel::new(None, None), noop_shared_memory());
        assert!(matches!(
            commit(&local, length - 1),
            Err(BrokerLocalError::Broker(ErrorCode::ResourceExhausted))
        ));
        assert!(local.channel.sent_request.borrow().is_none());

        let committed =
            BrokerResult::Credential(CredentialResponse::Committed(CredentialVersion(1)));
        let local = test_broker_local(
            FakeControlChannel::new(None, Some(committed)),
            noop_shared_memory(),
        );
        assert!(matches!(
            commit(&local, length),
            Ok(Ok(CredentialVersion(1)))
        ));
    }

    #[test]
    fn commit_refuses_an_unencodable_credential_before_request() {
        let mut slots = credential_with_native(Vec::new());
        slots.slots = vec![slots.slots[0].clone(); 256];
        for (credential, refusal) in [
            (
                credential_with_native(vec![0; MAX_CREDENTIAL_SIZE as usize]),
                SecurityError::CredentialTooLarge,
            ),
            (slots, SecurityError::SlotCount),
        ] {
            let local =
                test_broker_local(FakeControlChannel::new(None, None), noop_shared_memory());
            assert!(matches!(
                local.commit_credential(
                    CredentialRef::Thread(ThreadId(1)),
                    CredentialVersion(0),
                    CommitScope::Holder,
                    &credential,
                    buffer(MAX_CREDENTIAL_SIZE),
                ),
                Ok(Err(CommitRejection::Refused(error))) if error == refusal
            ));
            assert!(local.channel.sent_request.borrow().is_none());
        }
    }
}
