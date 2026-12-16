// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned signal masks.

use crate::object::{ObjectEntry, StatusFlags};
use crate::{BrokerProcess, Result};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fs::{FileAccessMode, FileOpenFlags, FileStatusFlags};

/// Creates a signal mask holding `mask`, with the status flags `flags`, which must be within
/// [`FileOpenFlags::STATUS`].
pub fn create(process: &BrokerProcess, mask: u64, flags: FileOpenFlags) -> Result<ObjectHandle> {
    let status = StatusFlags::new(flags)?;
    process.create_object_reference(ObjectEntry::SignalMask(SignalMaskObject { mask, status }))
}

/// A signal mask, whose references share its bits and status flags.
pub(crate) struct SignalMaskObject {
    mask: u64,
    status: StatusFlags,
}

impl SignalMaskObject {
    /// Replaces the bits with `mask`.
    pub(crate) fn set(&mut self, mask: u64) {
        self.mask = mask;
    }

    pub(crate) fn mask(&self) -> u64 {
        self.mask
    }

    /// Returns the mask's access mode and status flags.
    pub(crate) fn get_status_flags(&self) -> FileStatusFlags {
        self.status.get(FileAccessMode::ReadWrite)
    }

    /// Changes the status flags in `mask` to their values in `flags`.
    pub(crate) fn set_status_flags(&mut self, mask: FileOpenFlags, flags: FileOpenFlags) {
        self.status.set(mask, flags);
    }
}
