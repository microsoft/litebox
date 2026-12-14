// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::sync::Weak;
use alloc::vec::Vec;

use litebox_broker_protocol::fs::FileLockOperation;
use litebox_platform::sync::{Mutex, RawSyncPrimitivesProvider};

use crate::{BrokerError, Result};

pub(super) struct FlockTable<Platform: RawSyncPrimitivesProvider>(Mutex<Platform, Vec<Holder>>);

/// Whom a lock contends with: holders of the same key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum LockKey {
    /// A (device, inode) pair.
    Node(u64, u64),
    /// A backend's own (see [`Backend::lock_key`](super::backend::Backend::lock_key)).
    Backend(usize, u64),
}

struct Holder {
    // XXX: lock identity is per-broker; no host flock cooperation, Windows identity, or
    // cross-allocator uniqueness.
    node: LockKey,
    // Weak: lock lives as long as the open description; dead holders are pruned lazily.
    owner: Weak<dyn Send + Sync>,
    kind: FileLockOperation,
}

impl<Platform: RawSyncPrimitivesProvider> FlockTable<Platform> {
    pub(super) fn new() -> Self {
        Self(Mutex::new(Vec::new()))
    }

    pub(super) fn set(
        &self,
        owner: Weak<dyn Send + Sync>,
        request: Option<(LockKey, FileLockOperation)>,
    ) -> Result<bool> {
        let mut holders = self.0.lock();
        holders.retain(|holder| holder.owner.strong_count() != 0);
        let same_owner = |holder: &Holder| holder.owner.ptr_eq(&owner);
        if let Some((node, kind)) = request
            && holders
                .iter()
                .any(|holder| same_owner(holder) && holder.node == node && holder.kind == kind)
        {
            return Ok(true);
        }
        holders.retain(|holder| !same_owner(holder));
        let Some((node, kind)) = request else {
            return Ok(true);
        };
        if holders.iter().any(|holder| {
            holder.node == node
                && (holder.kind != FileLockOperation::Shared || kind != FileLockOperation::Shared)
        }) {
            return Ok(false);
        }
        holders
            .try_reserve(1)
            .map_err(|_| BrokerError::OutOfMemory)?;
        holders.push(Holder { node, owner, kind });
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use alloc::sync::Arc;

    use litebox_broker_protocol::ObjectHandle;
    use litebox_broker_protocol::fd::{FdFileOperation, FdKind, FdResponse, GuestFd};
    use litebox_broker_protocol::fs::{
        FileAccessMode, FileError, FileLockOperation, FileMode, FileOpenFlags,
    };

    use crate::fs;
    use crate::readiness::{ReadinessSink, tests::TestReadinessSink};
    use crate::test_platform::TestPlatform;
    use crate::test_support::{
        TestBroker, TestBrokerBuilder, deployment_setting, privileged_subject,
    };
    use crate::{BrokerError, BrokerProcess, CallerCredential, ObjectRights, PolicyEngine};

    use FileLockOperation::{Exclusive, Shared, Unlock};

    fn broker() -> TestBroker {
        TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all()),
            deployment_setting(),
        )
        .with_file_service(Arc::new(fs::resolver::Resolver::<TestPlatform, _>::new(
            fs::in_mem::InMem::<TestPlatform>::new(
                fs::inode_allocator::InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
            ),
        )))
        .build()
        .unwrap()
    }

    fn open(
        process: &BrokerProcess,
        path: &str,
        access: FileAccessMode,
        flags: FileOpenFlags,
    ) -> GuestFd {
        let readiness: Arc<dyn ReadinessSink> = Arc::new(TestReadinessSink::default());
        let subject = privileged_subject(process);
        let handle = fs::open(
            process,
            None,
            path,
            subject,
            access,
            flags,
            FileMode::RUSR | FileMode::WUSR,
            &readiness,
        )
        .unwrap()
        .unwrap();
        process.close_object_reference(subject).unwrap();
        install(process, handle)
    }

    fn install(process: &BrokerProcess, handle: ObjectHandle) -> GuestFd {
        let sink: Arc<dyn ReadinessSink> = Arc::new(TestReadinessSink::default());
        let ([info], _) = process
            .reserve_fds::<1>(false)
            .unwrap()
            .install(process, process, [(handle, FdKind::File)], &sink)
            .unwrap();
        info.number
    }

    fn lock(
        process: &BrokerProcess,
        fd: GuestFd,
        operation: FileLockOperation,
    ) -> crate::Result<fs::FileResult<()>> {
        let handle = process.fd_info(fd)?.handle;
        match fs::fd_operation(
            process,
            fd,
            FdFileOperation::Lock {
                expected: Some(handle),
                operation,
                wait: false,
            },
            None,
        )? {
            FdResponse::Done => Ok(Ok(())),
            FdResponse::FileFailed(error) => Ok(Err(error)),
            response => panic!("unexpected flock response: {response:?}"),
        }
    }

    #[test]
    fn flock_conflicts_and_conversions() {
        let broker = broker();
        let first = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let second = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let file = open(
            &first,
            "/file",
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
        );
        let reader = open(
            &second,
            "/file",
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
        );
        let writer = open(
            &second,
            "/file",
            FileAccessMode::WriteOnly,
            FileOpenFlags::NONE,
        );

        assert_eq!(lock(&first, file, Unlock), Ok(Ok(())));
        assert_eq!(lock(&first, file, Shared), Ok(Ok(())));
        assert_eq!(lock(&first, file, Shared), Ok(Ok(())));
        assert_eq!(lock(&second, reader, Shared), Ok(Ok(())));
        assert_eq!(
            lock(&second, writer, Exclusive),
            Err(BrokerError::NonBlockingWouldBlock)
        );
        assert_eq!(
            lock(&first, file, Exclusive),
            Err(BrokerError::NonBlockingWouldBlock)
        );
        // The failed upgrade must have released the first description's shared lock.
        assert_eq!(lock(&second, reader, Exclusive), Ok(Ok(())));
        assert_eq!(lock(&second, reader, Exclusive), Ok(Ok(())));
        assert_eq!(
            lock(&first, file, Shared),
            Err(BrokerError::NonBlockingWouldBlock)
        );
        assert_eq!(lock(&first, file, Unlock), Ok(Ok(())));
        assert_eq!(
            lock(&second, writer, Shared),
            Err(BrokerError::NonBlockingWouldBlock)
        );
        assert_eq!(lock(&second, reader, Unlock), Ok(Ok(())));
        assert_eq!(lock(&first, file, Exclusive), Ok(Ok(())));
        assert_eq!(lock(&first, file, Exclusive), Ok(Ok(())));
        assert_eq!(
            lock(&second, writer, Exclusive),
            Err(BrokerError::NonBlockingWouldBlock)
        );
        assert_eq!(
            second.fd_status(
                writer,
                Some((FileOpenFlags::NONBLOCKING, FileOpenFlags::NONBLOCKING))
            ),
            Ok(FdResponse::Done)
        );
        assert_eq!(
            lock(&second, writer, Exclusive),
            Err(BrokerError::NonBlockingWouldBlock)
        );
        assert_eq!(lock(&first, file, Unlock), Ok(Ok(())));
        assert_eq!(lock(&second, writer, Exclusive), Ok(Ok(())));
    }

    #[test]
    fn flock_follows_open_description_and_inode() {
        let broker = broker();
        let first = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let second = broker
            .create_process(CallerCredential::Unauthenticated)
            .unwrap();
        let file = open(
            &first,
            "/file",
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
        );
        let contender = open(
            &second,
            "/file",
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
        );
        assert_eq!(lock(&first, file, Exclusive), Ok(Ok(())));
        let duplicate = first
            .duplicate_fd(file, litebox_broker_protocol::fd::DupTarget::Lowest, false)
            .unwrap()
            .0;
        let inherited = first
            .duplicate_object_references_to(&[duplicate.handle], &second)
            .unwrap()[0];
        let inherited = install(&second, inherited);
        first.close_fd(file).unwrap();
        assert_eq!(
            lock(&second, contender, Shared),
            Err(BrokerError::NonBlockingWouldBlock)
        );
        first.close_fd(duplicate.number).unwrap();
        assert_eq!(lock(&second, inherited, Exclusive), Ok(Ok(())));
        assert_eq!(
            lock(&second, contender, Shared),
            Err(BrokerError::NonBlockingWouldBlock)
        );

        assert_eq!(
            fs::rename(
                &first,
                None,
                "/file",
                None,
                "/renamed",
                privileged_subject(&first)
            ),
            Ok(Ok(()))
        );
        let renamed = open(
            &second,
            "/renamed",
            FileAccessMode::ReadOnly,
            FileOpenFlags::NONE,
        );
        assert_eq!(
            lock(&second, renamed, Shared),
            Err(BrokerError::NonBlockingWouldBlock)
        );
        let replacement = open(
            &first,
            "/file",
            FileAccessMode::ReadWrite,
            FileOpenFlags::CREATE,
        );
        assert_eq!(lock(&first, replacement, Exclusive), Ok(Ok(())));
        assert_eq!(
            lock(&second, renamed, Shared),
            Err(BrokerError::NonBlockingWouldBlock)
        );

        let path_only = open(
            &first,
            "/renamed",
            FileAccessMode::ReadOnly,
            FileOpenFlags::PATH,
        );
        for operation in [Shared, Exclusive, Unlock] {
            assert_eq!(
                lock(&first, path_only, operation),
                Ok(Err(FileError::PathOnly))
            );
        }
        second.close_fd(inherited).unwrap();
        assert_eq!(lock(&second, contender, Exclusive), Ok(Ok(())));
        assert_eq!(
            lock(&second, renamed, Shared),
            Err(BrokerError::NonBlockingWouldBlock)
        );
    }
}
