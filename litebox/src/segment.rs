// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Keyed shared-memory segments.

use crate::LiteBox;
use crate::broker::error::BrokerControlError;
use crate::broker::{SegmentControl, SegmentControlResult};
use crate::fs::SharedFileObject;
use crate::platform::SharedObjectProvider;
use crate::platform::page_mgmt::SharedObjectReceiveError;
use crate::sync::RawSyncPrimitivesProvider;
use alloc::sync::Arc;
use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::segment::{
    AttachSegmentRequest, GetSegmentRequest, SegmentAreas, SegmentError as BrokerSegmentError,
    SegmentId, SegmentInfo, SegmentSlotStatus, SegmentSlotStatusRequest, SegmentStatus,
    SetSegmentRequest,
};
use litebox_platform::time::TimeProvider;

/// Failure accessing a shared segment.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum SegmentError {
    #[error("shared segments unavailable")]
    Unavailable,
    #[error("shared segment key already in use")]
    Exists,
    #[error("no segment has this key")]
    Missing,
    #[error("invalid segment ID, size or attachment")]
    Invalid,
    #[error("insufficient access rights")]
    AccessDenied,
    #[error("shared segment capacity exhausted")]
    NoSpace,
    #[error("insufficient memory")]
    NoMemory,
    #[error("shared segment I/O failed")]
    Io,
    #[error("segment service failed")]
    ServiceFailed,
}

impl From<BrokerSegmentError> for SegmentError {
    fn from(error: BrokerSegmentError) -> Self {
        match error {
            BrokerSegmentError::Unavailable => Self::Unavailable,
            BrokerSegmentError::Exists => Self::Exists,
            BrokerSegmentError::Missing => Self::Missing,
            BrokerSegmentError::InvalidArgument => Self::Invalid,
            BrokerSegmentError::AccessDenied => Self::AccessDenied,
            BrokerSegmentError::NoSpace => Self::NoSpace,
            BrokerSegmentError::Io => Self::Io,
        }
    }
}

impl From<BrokerControlError> for SegmentError {
    fn from(error: BrokerControlError) -> Self {
        match error {
            BrokerControlError::Broker(ErrorCode::OutOfMemory) => Self::NoMemory,
            BrokerControlError::Broker(ErrorCode::ResourceExhausted) => Self::NoSpace,
            // The association may not use segments.
            BrokerControlError::Broker(ErrorCode::PolicyDenied) => Self::AccessDenied,
            BrokerControlError::Broker(ErrorCode::UnsupportedOperation) => Self::Unavailable,
            _ => Self::ServiceFailed,
        }
    }
}

impl From<SharedObjectReceiveError> for SegmentError {
    fn from(error: SharedObjectReceiveError) -> Self {
        match error {
            SharedObjectReceiveError::UnsupportedByPlatform => Self::Unavailable,
            SharedObjectReceiveError::OutOfMemory => Self::NoMemory,
            SharedObjectReceiveError::Io => Self::Io,
        }
    }
}

fn segment_result<T>(result: SegmentControlResult<T>) -> Result<T, SegmentError> {
    Ok(result??)
}

/// An attached segment's backing object.
pub struct SegmentAttachment<Object> {
    /// The backing object, covering the page-rounded segment.
    pub object: SharedFileObject<Object>,
    /// The segment's byte length, before rounding to pages.
    pub size: u64,
}

impl<Platform: RawSyncPrimitivesProvider + TimeProvider> LiteBox<Platform> {
    fn segment_broker(&self) -> Result<Arc<dyn SegmentControl>, SegmentError> {
        let broker = self.broker_control().ok_or(SegmentError::Unavailable)?;
        Ok(broker)
    }

    /// Gets the ID of the segment with `request.key`, or creates a
    /// zero-filled one as `request` allows. Key 0 always creates.
    pub fn get_segment(&self, request: GetSegmentRequest) -> Result<SegmentId, SegmentError> {
        segment_result(self.segment_broker()?.get_segment(request))
    }

    /// Reads the segment's metadata.
    pub fn segment_status(&self, id: SegmentId) -> Result<SegmentStatus, SegmentError> {
        segment_result(self.segment_broker()?.segment_status(id))
    }

    /// Reads the metadata of the segment in `slot`, a small index that
    /// enumerates this process's namespace.
    pub fn segment_slot_status(&self, slot: u32) -> Result<SegmentSlotStatus, SegmentError> {
        segment_result(
            self.segment_broker()?
                .segment_slot_status(SegmentSlotStatusRequest { slot }),
        )
    }

    /// Summarizes this process's namespace and the segment limits that apply to it.
    pub fn segment_info(&self) -> Result<SegmentInfo, SegmentError> {
        segment_result(self.segment_broker()?.segment_info())
    }

    /// Changes the segment's permission bits.
    pub fn set_segment(&self, request: SetSegmentRequest) -> Result<(), SegmentError> {
        segment_result(self.segment_broker()?.set_segment(request))
    }

    /// Unpublishes the segment's key; existing attachments keep it alive.
    pub fn remove_segment(&self, id: SegmentId) -> Result<(), SegmentError> {
        segment_result(self.segment_broker()?.remove_segment(id))
    }

    /// Attaches segment `request.id`, which counts one more area of it mapped
    /// by this process, takes its backing object from `platform`, and maps it
    /// with `map`. Unless `map` succeeds, the area is released again.
    ///
    /// Fails if the segment cannot be attached or its object taken; otherwise
    /// returns what `map` returns.
    pub fn attach_segment<Provider, const ALIGN: usize, T, E>(
        &self,
        platform: &Provider,
        request: AttachSegmentRequest,
        map: impl FnOnce(SegmentAttachment<Provider::SharedObject>) -> Result<T, E>,
    ) -> Result<Result<T, E>, SegmentError>
    where
        Provider: SharedObjectProvider<ALIGN>,
    {
        let broker = self.segment_broker()?;
        let attached = segment_result(broker.attach_segment(request))?;
        // SAFETY: The broker delivered this handle to this process before answering; it is
        // taken only here.
        let taken = unsafe { SharedFileObject::take(platform, attached.mapping) };
        let mapped = taken.map(|object| {
            map(SegmentAttachment {
                object,
                size: attached.size,
            })
        });
        if !matches!(mapped, Ok(Ok(_))) {
            let areas = SegmentAreas {
                id: request.id,
                count: 1,
            };
            if let Err(error) = segment_result(broker.release_segment(areas)) {
                // The broker releases the area when this process ends.
                litebox_util_log::warn!(error:?; "failed to release an unmapped segment area");
            }
        }
        Ok(mapped?)
    }

    /// Counts `areas.count` more areas of a segment this process already
    /// maps.
    pub fn retain_segment(&self, areas: SegmentAreas) -> Result<(), SegmentError> {
        segment_result(self.segment_broker()?.retain_segment(areas))
    }

    /// Stops counting `areas.count` areas of a segment this process no longer
    /// maps.
    pub fn release_segment(&self, areas: SegmentAreas) -> Result<(), SegmentError> {
        segment_result(self.segment_broker()?.release_segment(areas))
    }
}
