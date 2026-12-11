// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The kernel objects delivered to a process, by handle (see
//! `litebox_common_vm_abi`, Objects), as a host's descriptor table holds what
//! a hosted runner receives.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use litebox_common_vm_abi::{Prot, Status};
use litebox_platform_vm_kernel::mm::shared_memory::SharedMemory;
use litebox_platform_vm_kernel::preempt::KernelMutex;

#[derive(Clone)]
#[non_exhaustive]
pub enum Object {
    /// Shared memory, and the most access its mappings may have.
    Memory {
        memory: Arc<SharedMemory>,
        ceiling: Prot,
    },
}

/// At most this many per process, as Linux's default `RLIMIT_NOFILE` bounds
/// descriptors.
const MAX_OBJECTS: usize = 1024;

/// Gives out handles, never zero, and never reused: a clone's copy of a stale
/// handle names nothing.
#[derive(Default)]
pub(crate) struct Handles(AtomicU64);

/// By handle, ascending.
#[derive(Default)]
pub(crate) struct Objects(KernelMutex<Vec<(u64, Object)>>);

impl Objects {
    /// # Errors
    ///
    /// [`Status::NoMemory`] at [`MAX_OBJECTS`], or if the heap runs out.
    pub(crate) fn deliver(&self, handles: &Handles, object: Object) -> Result<u64, Status> {
        let mut objects = self.0.lock();
        if objects.len() >= MAX_OBJECTS || objects.try_reserve(1).is_err() {
            return Err(Status::NoMemory);
        }
        // Under the lock, so that handles ascend.
        let handle = handles.0.fetch_add(1, Ordering::Relaxed) + 1;
        objects.push((handle, object));
        Ok(handle)
    }

    pub(crate) fn get(&self, handle: u64) -> Option<Object> {
        let objects = self.0.lock();
        let index = Self::find(&objects, handle)?;
        Some(objects[index].1.clone())
    }

    /// Returns the objects for the caller to drop, holding no lock.
    pub(crate) fn release_all(&self) -> Vec<(u64, Object)> {
        core::mem::take(&mut *self.0.lock())
    }

    /// Returns the object for the caller to drop, holding no lock.
    pub(crate) fn release(&self, handle: u64) -> Option<Object> {
        let mut objects = self.0.lock();
        let index = Self::find(&objects, handle)?;
        Some(objects.remove(index).1)
    }

    fn find(objects: &[(u64, Object)], handle: u64) -> Option<usize> {
        objects.binary_search_by_key(&handle, |(h, _)| *h).ok()
    }
}
