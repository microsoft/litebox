// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Shared memory for the processes' files and System V segments, in the
//! kernel's [`SharedMemory`], delivered to the processes that map them as
//! objects (see `litebox_common_vm_abi`, Objects).
//!
//! The broker core moves a file into memory when a process first maps it, and
//! creates a segment's memory with the segment (`KernelMemoryProvider`).
//! Asked to map a file or attach a segment, the broker delivers the memory,
//! with the access the process may have, and answers with its handle.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use litebox_broker_core::BrokerProcess;
use litebox_broker_core::fs::errors::{MapSharedError, StorageError};
use litebox_broker_core::fs::shared_storage::{
    CreateSharedMemoryError, HostHandle, SharedFileMemory, SharedFileMemoryProvider,
    SharedFileObject,
};
use litebox_broker_core::fs::storage::{FileStorage, FileStorageMut};
use litebox_broker_host::RequestFailure;
use litebox_broker_protocol::fd::{FdFileOperation, FdOperation, FdRequest, FdResponse};
use litebox_broker_protocol::fs::{FileError, MapFileResponse};
use litebox_broker_protocol::message::{
    BrokerOperation, BrokerResult, SegmentRequest, SegmentResponse,
};
use litebox_broker_protocol::segment::SegmentError;
use litebox_common_vm_abi::{Prot, Status};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use litebox_platform_vm_kernel::mm::shared_memory::{
    Memfd, Reaper, SharedMemory, SharedMemoryError,
};
use litebox_platform_vm_kernel::preempt::KernelMutex;

use crate::objects::Object;

/// Handles `process`'s requests to map a file `MAP_SHARED` or attach a
/// segment, delivering the memory through `deliver`; `None` for other
/// operations.
pub(crate) fn handle(
    registry: &MemoryRegistry,
    deliver: &dyn Fn(Object) -> Result<u64, Status>,
    process: &BrokerProcess,
    operation: &BrokerOperation,
) -> Option<Result<BrokerResult, RequestFailure>> {
    // As Linux allows `PROT_EXEC` on a shared mapping of a file, whatever its
    // mode, on a file system not mounted `noexec`.
    let deliver = |object: &dyn SharedFileObject, writable| {
        let memory = registry.memory(object).ok_or(Status::Unsupported)?;
        deliver(Object::Memory {
            memory,
            ceiling: Prot::from_rwx(true, writable, true),
        })
    };
    match *operation {
        BrokerOperation::Fd(FdRequest {
            pending_child,
            operation:
                FdOperation::File {
                    fd,
                    operation: FdFileOperation::MapShared { end, write },
                },
        }) => Some(process.with_fd_target(pending_child, |target| {
            let response = match litebox_broker_core::fs::fd_map_shared(target, fd, end, write)? {
                Err(error) => FdResponse::FileFailed(error),
                Ok(mapping) => match deliver(&*mapping.object, mapping.writable) {
                    Ok(token) => FdResponse::Mapping(MapFileResponse {
                        memory: mapping.memory_id,
                        token,
                        writable: mapping.writable,
                    }),
                    // As the hosted broker: the runner falls back to a copy.
                    Err(Status::Unsupported) => FdResponse::FileFailed(FileError::NoSuchDevice),
                    Err(_) => FdResponse::FileFailed(FileError::NoSpace),
                },
            };
            Ok(BrokerResult::Fd(response))
        })),
        BrokerOperation::Segment(SegmentRequest::Attach(id)) => Some(
            litebox_broker_core::segment::attach(process, id, |object, writable, _end| {
                deliver(object, writable).map_err(|status| match status {
                    Status::Unsupported => SegmentError::Unavailable,
                    _ => SegmentError::NoSpace,
                })
            })
            .map(|attached| {
                BrokerResult::Segment(
                    attached.map_or_else(SegmentResponse::Failed, SegmentResponse::Attach),
                )
            })
            .map_err(RequestFailure::from),
        ),
        _ => None,
    }
}

/// Creates the kernel shared memory of files and segments, recording each
/// object in its [`MemoryRegistry`], and leaving the frames of those freed in
/// kernel context to its [`Reaper`].
pub(crate) struct KernelMemoryProvider(pub(crate) Arc<MemoryRegistry>, pub(crate) Arc<Reaper>);

impl SharedFileMemoryProvider for KernelMemoryProvider {
    fn create(&self) -> Result<SharedFileMemory, CreateSharedMemoryError> {
        let memfd = Memfd::create(&self.1);
        let object = Arc::new(KernelSharedObject {
            _memory: Arc::clone(memfd.memory()),
            objects: Arc::clone(&self.0),
        });
        self.0
            .0
            .lock()
            .insert(object_key(&*object), Arc::downgrade(memfd.memory()));
        Ok(SharedFileMemory {
            storage: Box::new(MemfdStorage(memfd)),
            object,
        })
    }
}

/// The memory of each live object a [`KernelMemoryProvider`] made, by the
/// object's address: how the objects, which the broker core holds only as
/// `dyn SharedFileObject`, give their memory back. An object removes its entry
/// as it drops, so no entry outlives its object's address.
#[derive(Default)]
pub(crate) struct MemoryRegistry(KernelMutex<BTreeMap<usize, Weak<SharedMemory>>>);

impl MemoryRegistry {
    fn memory(&self, object: &dyn SharedFileObject) -> Option<Arc<SharedMemory>> {
        self.0
            .lock()
            .get(&object_key(object))
            .and_then(Weak::upgrade)
    }
}

fn object_key(object: &dyn SharedFileObject) -> usize {
    core::ptr::from_ref(object).cast::<()>() as usize
}

/// The memory, as the broker core lends it: delivered as an object, never
/// through a host handle.
struct KernelSharedObject {
    /// Keeps the memory alive while the broker core holds the object.
    _memory: Arc<SharedMemory>,
    objects: Arc<MemoryRegistry>,
}

impl Drop for KernelSharedObject {
    fn drop(&mut self) {
        self.objects.0.lock().remove(&object_key(self));
    }
}

impl SharedFileObject for KernelSharedObject {
    fn host_handle(&self, _writable: bool) -> Result<Box<dyn HostHandle + '_>, MapSharedError> {
        Err(MapSharedError::Unsupported)
    }
}

struct MemfdStorage(Memfd);

fn storage_error(error: SharedMemoryError) -> StorageError {
    match error {
        SharedMemoryError::NoMemory | SharedMemoryError::TooLarge => StorageError::NoSpace,
        SharedMemoryError::Fault => StorageError::Fault,
    }
}

impl FileStorage for MemfdStorage {
    fn len(&self) -> Result<usize, StorageError> {
        usize::try_from(self.0.len()).map_err(|_| StorageError::Io)
    }

    fn read_at(&self, offset: usize, buf: &mut dyn ReadBuffer) -> Result<usize, StorageError> {
        self.0.read_at(offset as u64, buf).map_err(storage_error)
    }
}

impl FileStorageMut for MemfdStorage {
    fn write_at(&mut self, offset: usize, buf: &dyn WriteBuffer) -> Result<usize, StorageError> {
        self.0.write_at(offset as u64, buf).map_err(storage_error)
    }

    fn set_len(&mut self, len: usize) -> Result<(), StorageError> {
        self.0.set_len(len as u64).map_err(storage_error)
    }
}
