// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned signal files.

use crate::object::{ObjectEntry, StatusFlags};
use crate::{BrokerProcess, Result};
use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fs::{FileAccessMode, FileOpenFlags, FileStatusFlags};

/// Creates a signal file holding `mask`, with the status flags `flags`, which must be within
/// [`FileOpenFlags::STATUS`].
pub fn create(process: &BrokerProcess, mask: u64, flags: FileOpenFlags) -> Result<ObjectHandle> {
    let status = StatusFlags::new(flags)?;
    process.create_object_reference(ObjectEntry::SignalFile(SignalFileObject {
        mask,
        generation: 0,
        status,
    }))
}

/// A signal file whose references share its mask and status flags.
pub(crate) struct SignalFileObject {
    mask: u64,
    generation: u32,
    status: StatusFlags,
}

impl SignalFileObject {
    pub(crate) fn set_mask(&mut self, mask: u64) {
        self.mask = mask;
        self.generation = self.generation.wrapping_add(1);
    }

    pub(crate) fn generation(&self) -> u32 {
        self.generation
    }

    pub(crate) fn mask(&self) -> u64 {
        self.mask
    }

    /// Returns the file's access mode and status flags.
    pub(crate) fn get_status_flags(&self) -> FileStatusFlags {
        self.status.get(FileAccessMode::ReadWrite)
    }

    /// Changes the status flags in `mask` to their values in `flags`.
    pub(crate) fn set_status_flags(&mut self, mask: FileOpenFlags, flags: FileOpenFlags) {
        self.status.set(mask, flags);
    }
}
