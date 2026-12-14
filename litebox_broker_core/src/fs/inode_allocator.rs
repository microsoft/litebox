// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use core::sync::atomic::{AtomicU64, Ordering};

use super::NodeInfo;
use super::identity::FileServiceSetting;

/// Hands out [`InodeAllocator`]s, each with its own device id.
///
/// Device IDs are only unique among allocators from the same `InodeAllocators`, so every backend
/// reachable within one filesystem tree must draw from a single instance. Each allocator also
/// carries the tree's [`FileServiceSetting`] to its backend.
#[derive(Debug)]
pub struct InodeAllocators {
    next_device_id: AtomicU64,
    setting: FileServiceSetting,
}

impl InodeAllocators {
    /// Start handing out allocators for a tree configured by `setting`. Device ID 0 is never
    /// handed out.
    #[must_use]
    pub fn new(setting: FileServiceSetting) -> Self {
        Self {
            next_device_id: AtomicU64::new(1),
            setting,
        }
    }

    /// Hand out an allocator for one backend.
    #[must_use]
    pub fn next(&self) -> InodeAllocator {
        InodeAllocator {
            device_id: self.next_device_id.fetch_add(1, Ordering::Relaxed),
            counter: AtomicU64::new(1),
            setting: self.setting,
        }
    }
}

/// Allocator for `(device_id, inode)` pairs scoped to one backend instance.
#[derive(Debug)]
pub struct InodeAllocator {
    device_id: u64,
    counter: AtomicU64,
    setting: FileServiceSetting,
}

impl InodeAllocator {
    /// The configuration of the tree this allocator's backend belongs to.
    #[must_use]
    pub fn setting(&self) -> &FileServiceSetting {
        &self.setting
    }

    /// Allocate a fresh [`NodeInfo`] for a new entry on this backend.
    #[must_use]
    pub fn next(&self) -> NodeInfo {
        let ino = self.counter.fetch_add(1, Ordering::Relaxed);
        NodeInfo {
            dev: self.device_id(),
            ino,
            rdev: None,
        }
    }

    /// The device id this allocator hands out.
    #[must_use]
    pub fn device_id(&self) -> u64 {
        self.device_id
    }
}
