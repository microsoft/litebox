// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The broker's record of the guest address space.

use crate::LiteBox;
use crate::broker::MemoryControlResult;
use crate::broker::error::BrokerControlError;
use crate::sync::RawSyncPrimitivesProvider;
use litebox_broker_protocol::memory::{FindFreeRequest, MemoryError, Region, SetRegionRequest};
use litebox_platform::time::TimeProvider;

/// Failure recording the guest address space.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum MemoryRecordError {
    #[error("no broker records the address space")]
    Unavailable,
    #[error("invalid range or attachment")]
    Invalid,
    #[error("too many regions")]
    NoSpace,
    #[error("address-space record service failed")]
    ServiceFailed,
}

impl From<MemoryError> for MemoryRecordError {
    fn from(error: MemoryError) -> Self {
        match error {
            MemoryError::InvalidArgument => Self::Invalid,
            MemoryError::NoSpace => Self::NoSpace,
        }
    }
}

impl From<BrokerControlError> for MemoryRecordError {
    fn from(_: BrokerControlError) -> Self {
        Self::ServiceFailed
    }
}

fn memory_result<T>(result: MemoryControlResult<T>) -> Result<T, MemoryRecordError> {
    Ok(result??)
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> LiteBox<Platform> {
    /// Whether a broker keeps the record of the guest address space.
    pub fn records_memory(&self) -> bool {
        self.broker_control().is_some()
    }

    fn memory_broker(
        &self,
    ) -> Result<alloc::sync::Arc<dyn crate::broker::BrokerControl>, MemoryRecordError> {
        self.broker_control().ok_or(MemoryRecordError::Unavailable)
    }

    /// Records what a range of the guest address space now holds.
    pub fn set_memory_region(&self, request: SetRegionRequest) -> Result<(), MemoryRecordError> {
        memory_result(self.memory_broker()?.set_memory_region(request))
    }

    /// Reads the first recorded region that ends past `address`.
    pub fn next_memory_region(&self, address: u64) -> Result<Option<Region>, MemoryRecordError> {
        memory_result(self.memory_broker()?.next_memory_region(address))
    }

    /// Finds a free range of the guest address space for a new region.
    pub fn find_free_memory(
        &self,
        request: FindFreeRequest,
    ) -> Result<Option<u64>, MemoryRecordError> {
        memory_result(self.memory_broker()?.find_free_memory(request))
    }

    /// Ends a change to the guest address space: the segment attachments that no
    /// region maps any more end.
    pub fn end_memory_change(&self) -> Result<(), MemoryRecordError> {
        memory_result(self.memory_broker()?.end_memory_change())
    }
}
