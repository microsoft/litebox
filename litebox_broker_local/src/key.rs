// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use core::mem::DropGuard;
use litebox_broker_protocol::key::{
    AddKeyRequest, ComputeKeyRequest, JoinSessionKeyringRequest, KeyError, KeyFormat, KeyId,
    KeyInfo, KeyOperation, KeyScope, KeyType, MAX_KEY_TRANSFER_SIZE, ReadKeyRequest,
    SearchKeyRequest, UnlinkKeyRequest, is_valid_key_input, is_valid_key_name,
};
use litebox_broker_protocol::message::{BrokerOperation, BrokerResult, KeyRequest, KeyResponse};
use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_LAYOUT, SharedBufferSequence};
use litebox_broker_transport::channel::LocalCallChannel;
use litebox_broker_transport::shared_memory::SharedBuffer;
use litebox_platform::buffer::{Buffer as _, Fault, ReadBuffer as _, WriteBuffer as _};

use crate::{BrokerLocal, BrokerLocalError, Result};

type KeyResult<T> = core::result::Result<T, KeyError>;

macro_rules! key_request {
    ($local:expr, $request:expr, $pattern:pat => $value:expr) => {
        match $local.request(BrokerOperation::Key($request))? {
            BrokerResult::Key($pattern) => Ok(Ok($value)),
            BrokerResult::Key(KeyResponse::Failed(error)) => Ok(Err(error)),
            response => panic!("broker returned unexpected key response: {response:?}"),
        }
    };
}

fn wipe(data: &mut SharedBuffer<'_>) -> core::result::Result<(), Fault> {
    const ZEROES: &[u8] = &[0; 1024];
    let len = data.len();
    for offset in (0..len).step_by(ZEROES.len()) {
        let n = (len - offset).min(ZEROES.len());
        data.copy_from_slice_at(offset, &ZEROES[..n])?;
    }
    Ok(())
}

fn valid_key_buffer(buffer: SharedBufferSequence, length: usize) -> bool {
    buffer.length() <= MAX_KEY_TRANSFER_SIZE
        && buffer.length() as usize == length
        && buffer.descriptors(SHARED_BUFFER_LAYOUT).is_ok()
}

impl<Channel: LocalCallChannel> BrokerLocal<Channel> {
    fn with_key_buffer<T>(
        &self,
        buffer: SharedBufferSequence,
        transfer: impl FnOnce(&mut SharedBuffer<'_>) -> Result<T, Channel::Error>,
    ) -> Result<T, Channel::Error> {
        let data = self
            .shared_buffers
            .buffer(buffer, buffer.length() as usize)
            .map_err(|_| BrokerLocalError::Fault)?;
        let mut shared = DropGuard::new(data, |mut data| {
            // Best effort on unwind or if the explicit wipe failed.
            let _ = wipe(&mut data);
        });
        let result = transfer(&mut shared);
        if wipe(&mut shared).is_ok() {
            DropGuard::dismiss(shared);
            return result;
        }
        // A failed wipe must retire the association. Preserve errors that already do so.
        match result {
            Ok(_) | Err(BrokerLocalError::Broker(_) | BrokerLocalError::Fault) => {
                Err(BrokerLocalError::KeyBufferWipeFailed)
            }
            Err(
                BrokerLocalError::Channel(_)
                | BrokerLocalError::ChannelClosed
                | BrokerLocalError::RequestIdExhausted
                | BrokerLocalError::UnexpectedResponseId { .. }
                | BrokerLocalError::KeyBufferWipeFailed,
            ) => result,
        }
    }

    pub fn search_key(
        &self,
        scope: KeyScope,
        key_type: KeyType,
        buffer: SharedBufferSequence,
        name: &[u8],
    ) -> Result<KeyResult<KeyId>, Channel::Error> {
        if !key_type.is_valid_search_name(name.len()) || !valid_key_buffer(buffer, name.len()) {
            return Ok(Err(KeyError::InvalidArgument));
        }
        self.copy_to_shared_buffer(buffer, 0, &name)?;
        let request = SearchKeyRequest {
            scope,
            key_type,
            buffer,
        };
        key_request!(self, KeyRequest::Search(request), KeyResponse::Found(id) => id)
    }

    /// # Panics
    /// Panics if the broker returns a mismatched response.
    pub fn add_key(
        &self,
        scope: KeyScope,
        key_type: KeyType,
        buffer: SharedBufferSequence,
        name: &[u8],
        payload: &[u8],
    ) -> Result<KeyResult<KeyId>, Channel::Error> {
        if !is_valid_key_input(name.len(), payload.len())
            || !valid_key_buffer(buffer, name.len() + payload.len())
        {
            return Ok(Err(KeyError::InvalidArgument));
        }
        let request = AddKeyRequest {
            scope,
            key_type,
            name_length: u16::try_from(name.len()).unwrap(),
            payload_length: u16::try_from(payload.len()).unwrap(),
            buffer,
        };
        self.with_key_buffer(buffer, |shared| {
            shared.copy_from_slice_at(0, name)?;
            shared.copy_from_slice_at(name.len(), payload)?;
            key_request!(self, KeyRequest::Add(request), KeyResponse::Added(id) => id)
        })
    }

    pub fn key_info(
        &self,
        scope: KeyScope,
        key: KeyId,
    ) -> Result<KeyResult<KeyInfo>, Channel::Error> {
        key_request!(self, KeyRequest::Info { scope, key }, KeyResponse::Info(info) => info)
    }

    /// # Panics
    /// Panics if the response exceeds `output`'s length.
    pub fn read_key(
        &self,
        key: KeyId,
        format: KeyFormat,
        buffer: SharedBufferSequence,
        output: &mut [u8],
    ) -> Result<KeyResult<usize>, Channel::Error> {
        if !valid_key_buffer(buffer, output.len()) {
            return Ok(Err(KeyError::InvalidArgument));
        }
        let request = ReadKeyRequest {
            key,
            format,
            buffer,
        };
        self.with_key_buffer(buffer, |shared| {
            key_request!(self, KeyRequest::Read(request), KeyResponse::Read(length) => {
                let length = length as usize;
                shared.copy_to_slice_at(0, &mut output[..length])?;
                length
            })
        })
    }

    pub fn unlink_key(&self, scope: KeyScope, key: KeyId) -> Result<KeyResult<()>, Channel::Error> {
        let request = UnlinkKeyRequest { scope, key };
        key_request!(self, KeyRequest::Unlink(request), KeyResponse::Unlinked => ())
    }

    pub fn clear_keyring(&self, scope: KeyScope) -> Result<KeyResult<()>, Channel::Error> {
        key_request!(self, KeyRequest::Clear(scope), KeyResponse::Cleared => ())
    }

    pub fn keyring_id(
        &self,
        scope: KeyScope,
        create: bool,
    ) -> Result<KeyResult<KeyId>, Channel::Error> {
        key_request!(self, KeyRequest::KeyringId { scope, create }, KeyResponse::KeyringId(id) => id)
    }

    pub fn join_session_keyring(
        &self,
        name: Option<(SharedBufferSequence, &[u8])>,
    ) -> Result<KeyResult<KeyId>, Channel::Error> {
        let name = if let Some((buffer, name)) = name {
            if !is_valid_key_name(name.len()) || !valid_key_buffer(buffer, name.len()) {
                return Ok(Err(KeyError::InvalidArgument));
            }
            self.copy_to_shared_buffer(buffer, 0, &name)?;
            Some(buffer)
        } else {
            None
        };
        let request = JoinSessionKeyringRequest { name };
        key_request!(self, KeyRequest::JoinSessionKeyring(request), KeyResponse::JoinedSessionKeyring(id) => id)
    }

    /// Input and output share a buffer sized for the larger of the two.
    ///
    /// # Panics
    ///
    /// Panics on a mismatched or overlong response.
    pub fn compute_with_key(
        &self,
        scope: KeyScope,
        key: KeyId,
        operation: KeyOperation,
        buffer: SharedBufferSequence,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<KeyResult<usize>, Channel::Error> {
        if output.is_empty()
            || !valid_key_buffer(buffer, input.len().max(output.len()))
            || !operation.accepts_input(input.len())
        {
            return Ok(Err(KeyError::InvalidArgument));
        }
        // Otherwise the broker could write a key into the buffer that this cannot copy out.
        let needed = operation.min_output_length();
        if output.len() < needed {
            return Ok(Err(KeyError::ShortBuffer(u32::try_from(needed).unwrap())));
        }
        let request = ComputeKeyRequest {
            scope,
            key,
            operation,
            input_length: u32::try_from(input.len()).unwrap(),
            buffer,
        };
        self.with_key_buffer(buffer, |shared| {
            shared.copy_from_slice_at(0, input)?;
            key_request!(self, KeyRequest::Compute(request), KeyResponse::Computed(length) => {
                assert!(length <= buffer.length(), "broker reported output longer than its buffer");
                let Some(output) = output.get_mut(..length as usize) else {
                    return Ok(Err(KeyError::ShortBuffer(length)));
                };
                shared.copy_to_slice_at(0, output)?;
                output.len()
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_broker_local;
    use crate::tests::{FakeControlChannel, noop_shared_memory};
    use alloc::sync::Arc;
    use litebox_broker_protocol::error::ErrorCode;
    use litebox_broker_protocol::shared_buffer::{SHARED_BUFFER_POOL_SIZE, SharedBufferSlotIndex};
    use litebox_broker_transport::shared_memory::{
        OnDemandSharedMemory, SharedMemory, SharedMemoryError,
    };

    struct ReadOnly;

    impl SharedMemory for ReadOnly {
        fn len(&self) -> usize {
            SHARED_BUFFER_POOL_SIZE
        }

        fn read(&self, _: usize, bytes: &mut [u8]) -> core::result::Result<(), SharedMemoryError> {
            bytes.fill(0);
            Ok(())
        }

        fn write(&self, _: usize, _: &[u8]) -> core::result::Result<(), SharedMemoryError> {
            Err(SharedMemoryError::AccessFailed)
        }
    }

    #[test]
    fn invalid_key_lengths_never_reach_the_channel() {
        use litebox_broker_protocol::key::{Kdf, MAX_KEY_PAYLOAD_SIZE};
        use litebox_broker_protocol::shared_buffer::SHARED_BUFFER_SLOT_SIZE;

        let local = test_broker_local(FakeControlChannel::new(None, None), noop_shared_memory());
        let buffer = |len: u32| {
            let count = len.div_ceil(SHARED_BUFFER_SLOT_SIZE).max(1);
            let slots: alloc::vec::Vec<_> = (0..count).map(SharedBufferSlotIndex).collect();
            SharedBufferSequence::new(&slots, len).unwrap()
        };
        let scope = KeyScope::Session;
        let payload = alloc::vec![0; MAX_KEY_PAYLOAD_SIZE as usize + 1];
        let add = local.add_key(
            scope,
            KeyType::Data,
            buffer(MAX_KEY_PAYLOAD_SIZE + 2),
            b"a",
            &payload,
        );
        let search = local.search_key(scope, KeyType::Data, buffer(0), b"");
        let join = local.join_session_keyring(Some((buffer(0), b"")));
        for result in [add, search, join] {
            assert_eq!(result.unwrap(), Err(KeyError::InvalidArgument));
        }
        let id = KeyId::new(1).unwrap();
        let oversized = buffer(MAX_KEY_TRANSFER_SIZE + 1);
        let mut output = alloc::vec![0; oversized.length() as usize];
        let read = local.read_key(id, KeyFormat::Raw, oversized, &mut output);
        assert_eq!(read.unwrap(), Err(KeyError::InvalidArgument));
        let derive = KeyOperation::Derive {
            kdf: Kdf::HmacSha256,
            key_length: 1,
        };
        let result = local.compute_with_key(scope, id, derive, buffer(1), b"", &mut [0]);
        assert_eq!(result.unwrap(), Err(KeyError::InvalidArgument));
    }

    #[test]
    fn failed_wipe_overrides_recoverable_errors_but_not_channel_errors() {
        let buffer = SharedBufferSequence::new(&[SharedBufferSlotIndex(0)], 6).unwrap();
        let local = test_broker_local(FakeControlChannel::new(None, None), Arc::new(ReadOnly));
        let transfer = |result| local.with_key_buffer(buffer, |_| result);
        assert!(matches!(
            transfer(Ok(())),
            Err(BrokerLocalError::KeyBufferWipeFailed)
        ));
        assert!(matches!(
            transfer(Err(BrokerLocalError::Broker(ErrorCode::PolicyDenied))),
            Err(BrokerLocalError::KeyBufferWipeFailed)
        ));
        assert!(matches!(
            transfer(Err(BrokerLocalError::ChannelClosed)),
            Err(BrokerLocalError::ChannelClosed)
        ));
    }

    #[test]
    fn failed_read_wipes_exactly_the_leased_bytes() {
        let memory = Arc::new(OnDemandSharedMemory::new());
        let reply = BrokerResult::Error(ErrorCode::PolicyDenied);
        let local = test_broker_local(FakeControlChannel::new(None, Some(reply)), memory.clone());
        let buffer = SharedBufferSequence::new(&[SharedBufferSlotIndex(0)], 1025).unwrap();
        let key = KeyId::new(1).unwrap();
        memory.write(0, &[0xff; 1026]).unwrap();
        assert!(matches!(
            local.read_key(key, KeyFormat::Raw, buffer, &mut [0; 1025]),
            Err(BrokerLocalError::Broker(ErrorCode::PolicyDenied))
        ));
        let mut bytes = [0xff; 1026];
        memory.read(0, &mut bytes).unwrap();
        assert_eq!(bytes[..1025], [0; 1025]);
        assert_eq!(bytes[1025], 0xff);
    }
}
