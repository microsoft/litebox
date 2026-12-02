// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use litebox_broker_protocol::memory::{FindFreeRequest, MemoryError, Region, SetRegionRequest};
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, MemoryRequest, MemoryResponse,
};
use litebox_broker_transport::channel::LocalCallChannel;

use crate::{BrokerLocal, BrokerLocalError, Result};

/// The outcome of an address-space request: its result, or a guest-visible error.
type MemoryResult<T> = core::result::Result<T, MemoryError>;

/// Matches `$response` against the response pattern for its request, or panics.
macro_rules! expect_memory_response {
    ($response:expr, $pattern:pat => $value:expr) => {
        match $response {
            $pattern => Ok(Ok($value)),
            MemoryResponse::Failed(error) => Ok(Err(error)),
            response => panic!("broker returned unexpected memory response: {response:?}"),
        }
    };
}

/// The broker's record of this process's guest address space. Each method
/// panics if the broker returns a response for another operation.
impl<Channel: LocalCallChannel> BrokerLocal<Channel> {
    /// Records what a range of the address space now holds.
    pub fn set_memory_region(
        &self,
        request: SetRegionRequest,
    ) -> Result<MemoryResult<()>, Channel::Error> {
        expect_memory_response!(
            self.request_memory(MemoryRequest::Set(request))?,
            MemoryResponse::Set => ()
        )
    }

    /// Reads the first recorded region that ends past `address`.
    pub fn next_memory_region(
        &self,
        address: u64,
    ) -> Result<MemoryResult<Option<Region>>, Channel::Error> {
        expect_memory_response!(
            self.request_memory(MemoryRequest::Next(address))?,
            MemoryResponse::Next(region) => region
        )
    }

    /// Finds a free range for a new region.
    pub fn find_free_memory(
        &self,
        request: FindFreeRequest,
    ) -> Result<MemoryResult<Option<u64>>, Channel::Error> {
        expect_memory_response!(
            self.request_memory(MemoryRequest::FindFree(request))?,
            MemoryResponse::FindFree(start) => start
        )
    }

    /// Ends a change to the address space, ending the attachments it left unmapped.
    pub fn end_memory_change(&self) -> Result<MemoryResult<()>, Channel::Error> {
        expect_memory_response!(
            self.request_memory(MemoryRequest::EndChange)?,
            MemoryResponse::EndChange => ()
        )
    }

    fn request_memory(&self, request: MemoryRequest) -> Result<MemoryResponse, Channel::Error> {
        match self.request(BrokerOperation::Memory(request))? {
            BrokerResult::Memory(response) => Ok(response),
            BrokerResult::Error(error) => Err(BrokerLocalError::Broker(error)),
            response => panic!("broker returned unexpected memory response: {response:?}"),
        }
    }
}
