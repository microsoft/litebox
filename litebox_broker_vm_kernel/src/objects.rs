// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The kernel objects delivered to a process, by handle (see
//! `litebox_common_vm_abi`, Objects), as a host's descriptor table holds what
//! a hosted runner receives.

use alloc::sync::Arc;
use alloc::vec::Vec;
use litebox_common_vm_abi::Prot;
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

/// By handle, ascending.
#[derive(Default)]
pub(crate) struct Objects(KernelMutex<Vec<(u64, Object)>>);

impl Objects {
    pub(crate) fn get(&self, handle: u64) -> Option<Object> {
        let objects = self.0.lock();
        let index = Self::find(&objects, handle)?;
        Some(objects[index].1.clone())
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
