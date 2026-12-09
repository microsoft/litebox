// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use litebox_broker_protocol::error::ErrorCode;
use litebox_broker_protocol::fd::{
    FdCreate, FdInfo, FdKind, FdOperation, FdPeer, FdRequest, FdResponse, GuestFd,
};
use litebox_broker_protocol::{ObjectHandle, ProcessId};
use litebox_common_linux::errno::Errno;

use super::file::AnyTypedFd;
use super::{
    epoll::EpollFile, inet::InetSocket, pidfd::PidFile, unix::UnixSocket, vsock::VsockSocket,
};
use crate::{GlobalState, ShimPlatform, Task};

// A late duplicate reply may be the only descriptor left for an object whose old
// typed view is still in use by another syscall. Reuse its readiness registration.
enum WeakFd<P: ShimPlatform> {
    Inet(Weak<InetSocket<P>>),
    Epoll(Weak<EpollFile<P>>),
    Unix(Weak<UnixSocket<P>>),
    Vsock(Weak<VsockSocket<P>>),
    Pidfd(Weak<PidFile<P>>),
}

macro_rules! fd_variants {
    ($value:expr, $from:ident, $to:ident, $map:expr) => {
        match $value {
            $from::Inet(fd) => $map(fd).map($to::Inet),
            $from::Epoll(fd) => $map(fd).map($to::Epoll),
            $from::Unix(fd) => $map(fd).map($to::Unix),
            $from::Vsock(fd) => $map(fd).map($to::Vsock),
            $from::Pidfd(fd) => $map(fd).map($to::Pidfd),
        }
    };
}

impl<P: ShimPlatform> WeakFd<P> {
    fn new(fd: &AnyTypedFd<P>) -> Self {
        fd_variants!(fd, AnyTypedFd, WeakFd, |fd| Some(Arc::downgrade(fd))).unwrap()
    }

    fn upgrade(&self) -> Option<AnyTypedFd<P>> {
        fd_variants!(self, WeakFd, AnyTypedFd, Weak::upgrade)
    }
}

pub(crate) struct FilesState<P: ShimPlatform> {
    cache: litebox::sync::RwLock<P, Cache<P>>,
}

pub(crate) enum Fd<P: ShimPlatform> {
    Typed(AnyTypedFd<P>),
    Broker(FdInfo),
}

impl<P: ShimPlatform> Fd<P> {
    pub(super) fn into_typed(self) -> Option<AnyTypedFd<P>> {
        match self {
            Self::Typed(fd) => Some(fd),
            Self::Broker(_) => None,
        }
    }
}

struct Cache<P: ShimPlatform> {
    slots: BTreeMap<GuestFd, (u64, ObjectHandle, Fd<P>)>,
    objects: BTreeMap<ObjectHandle, WeakFd<P>>,
    // Broker replies may apply out of order; retain invalidations until all overlapping
    // in-flight requests have applied theirs.
    // XXX: Add concurrency tests for out-of-order replies (close vs. reuse, dup2 vs. install,
    // close_range vs. a late install) unless this cache is gone first.
    removed: Vec<(GuestFd, GuestFd, u64)>,
    active: usize,
}

impl<P: ShimPlatform> FilesState<P> {
    pub(crate) fn new() -> Self {
        Self {
            cache: litebox::sync::RwLock::new(Cache {
                slots: BTreeMap::new(),
                objects: BTreeMap::new(),
                removed: Vec::new(),
                active: 0,
            }),
        }
    }

    pub(crate) fn typed_fd(&self, raw: i32) -> Result<AnyTypedFd<P>, Errno> {
        self.fd(GuestFd::try_from(raw).map_err(|_| Errno::EBADF)?)?
            .into_typed()
            .ok_or(Errno::EBADF)
    }

    pub(super) fn fd(&self, number: GuestFd) -> Result<Fd<P>, Errno> {
        let cache = self.cache.read();
        let (_, _, fd) = cache.slots.get(&number).ok_or(Errno::EBADF)?;
        Ok(match fd {
            Fd::Typed(fd) => Fd::Typed(fd.clone()),
            Fd::Broker(info) => Fd::Broker(*info),
        })
    }

    pub(crate) fn file_info(&self, handle: ObjectHandle) -> Option<FdInfo> {
        self.cache
            .read()
            .slots
            .values()
            .find_map(|(_, _, fd)| match fd {
                Fd::Broker(info) if info.kind == FdKind::File && info.handle == handle => {
                    Some(*info)
                }
                _ => None,
            })
    }

    pub(super) fn transferable_handle(&self, raw: i32) -> Result<ObjectHandle, Errno> {
        let number = GuestFd::try_from(raw).map_err(|_| Errno::EBADF)?;
        let cache = self.cache.read();
        let (_, handle, fd) = cache.slots.get(&number).ok_or(Errno::EBADF)?;
        if matches!(fd, Fd::Typed(AnyTypedFd::Unix(_))) {
            return Err(Errno::EOPNOTSUPP);
        }
        Ok(*handle)
    }

    pub(crate) fn mutation(&self) -> Mutation<'_, P> {
        self.cache.write().active += 1;
        Mutation(self)
    }

    pub(crate) fn from_broker(
        global: &GlobalState<P>,
        pending_child: Option<ProcessId>,
    ) -> Result<Self, Errno> {
        let (revision, entries) = global
            .litebox
            .list_fds(pending_child, false)
            .map_err(|error| fd_errno(error, Errno::ENOBUFS))?;
        let files = Self::new();
        let mutation = files.mutation();
        for entry in entries {
            mutation.install(global, revision, entry)?;
        }
        drop(mutation);
        Ok(files)
    }
}

pub(crate) struct Mutation<'a, P: ShimPlatform>(&'a FilesState<P>);

impl<P: ShimPlatform> Drop for Mutation<'_, P> {
    fn drop(&mut self) {
        let mut cache = self.0.cache.write();
        cache.active -= 1;
        if cache.active == 0 {
            cache.removed.clear();
        }
        if cache.objects.len() > cache.slots.len().saturating_mul(2).max(64) {
            cache.objects.retain(|_, fd| fd.upgrade().is_some());
        }
    }
}

impl<P: ShimPlatform> Mutation<'_, P> {
    pub(crate) fn install(
        &self,
        global: &GlobalState<P>,
        revision: u64,
        info: FdInfo,
    ) -> Result<Option<ObjectHandle>, Errno> {
        let mut cache = self.0.cache.write();
        if cache
            .slots
            .get(&info.number)
            .is_some_and(|(newer, _, _)| *newer >= revision)
            || cache.removed.iter().any(|&(first, last, newer)| {
                newer >= revision && (first..=last).contains(&info.number)
            })
        {
            return Ok(None);
        }
        let fd = if matches!(
            info.kind,
            FdKind::File | FdKind::Event | FdKind::Timer | FdKind::PipeRead | FdKind::PipeWrite
        ) {
            Fd::Broker(info)
        } else if let Some(fd) = cache.objects.get(&info.handle).and_then(WeakFd::upgrade) {
            Fd::Typed(fd)
        } else {
            let fd = global.borrow_fd(info)?;
            cache.objects.insert(info.handle, WeakFd::new(&fd));
            Fd::Typed(fd)
        };
        let replaced = cache.slots.insert(info.number, (revision, info.handle, fd));
        Ok(replaced.and_then(|(_, _, fd)| closed_file(&cache, fd)))
    }

    pub(crate) fn remove(&self, first: GuestFd, last: GuestFd, revision: u64) -> Vec<ObjectHandle> {
        let mut cache = self.0.cache.write();
        cache.removed.push((first, last, revision));
        let numbers: Vec<_> = cache
            .slots
            .range(first..=last)
            .filter_map(|(&number, (installed, _, _))| (*installed < revision).then_some(number))
            .collect();
        numbers
            .into_iter()
            .filter_map(|number| {
                let (_, _, fd) = cache.slots.remove(&number)?;
                closed_file(&cache, fd)
            })
            .collect()
    }

    pub(crate) fn keep(&self, entries: &[FdInfo]) -> Vec<ObjectHandle> {
        let mut cache = self.0.cache.write();
        let numbers: Vec<_> = cache
            .slots
            .keys()
            .copied()
            .filter(|number| {
                entries
                    .binary_search_by_key(number, |entry| entry.number)
                    .is_err()
            })
            .collect();
        numbers
            .into_iter()
            .filter_map(|number| {
                let (_, _, fd) = cache.slots.remove(&number)?;
                closed_file(&cache, fd)
            })
            .collect()
    }
}

fn closed_file<P: ShimPlatform>(cache: &Cache<P>, fd: Fd<P>) -> Option<ObjectHandle> {
    // XXX: The ELF patch cache is process-wide, but this only checks this descriptor table, so a
    // close here drops patch state that another table (without `CLONE_FILES`) may still use.
    // Keying by handle also lets a reused handle inherit state if a close is not seen here.
    let Fd::Broker(info) = fd else { return None };
    (info.kind == FdKind::File
        && !cache
            .slots
            .values()
            .any(|(_, handle, _)| *handle == info.handle))
    .then_some(info.handle)
}

impl<P: ShimPlatform> GlobalState<P> {
    fn borrow_fd(&self, info: FdInfo) -> Result<AnyTypedFd<P>, Errno> {
        let handle = info.handle;
        Ok(match info.kind {
            FdKind::Inet(kind) => AnyTypedFd::Inet(Arc::new(
                self.litebox.borrow_fd_inet_socket(handle, kind)?.into(),
            )),
            FdKind::Unix(kind) => AnyTypedFd::Unix(Arc::new(
                self.litebox.borrow_fd_unix_socket(handle, kind)?.into(),
            )),
            FdKind::Vsock => AnyTypedFd::Vsock(Arc::new(
                self.litebox.borrow_fd_vsock_socket(handle)?.into(),
            )),
            FdKind::File | FdKind::Event | FdKind::Timer | FdKind::PipeRead | FdKind::PipeWrite => {
                unreachable!("descriptor has no typed view")
            }
            FdKind::Epoll => AnyTypedFd::Epoll(Arc::new(self.borrow_epoll(handle)?)),
            FdKind::Pidfd => AnyTypedFd::Pidfd(Arc::new(self.borrow_pidfd(handle)?)),
        })
    }
}

impl<P: ShimPlatform> Task<P> {
    pub(crate) fn fd(&self, raw: i32) -> Result<Fd<P>, Errno> {
        self.files
            .borrow()
            .fd(GuestFd::try_from(raw).map_err(|_| Errno::EBADF)?)
    }

    pub(super) fn pending_fd_child(&self) -> Option<ProcessId> {
        self.vfork
            .borrow()
            .as_ref()
            .map(|state| state.child.identity().process_id)
    }

    pub(super) fn fd_request(&self, operation: FdOperation) -> Result<FdResponse, Errno> {
        self.fd_request_with_exhaustion_errno(operation, Errno::ENOBUFS)
    }

    fn fd_request_with_exhaustion_errno(
        &self,
        operation: FdOperation,
        exhaustion_errno: Errno,
    ) -> Result<FdResponse, Errno> {
        self.global
            .litebox
            .fd_request(FdRequest {
                pending_child: self.pending_fd_child(),
                operation,
            })
            .map_err(|error| fd_errno(error, exhaustion_errno))
    }

    pub(super) fn create_fds(
        &self,
        object: FdCreate,
        cloexec: bool,
        exhaustion_errno: Errno,
    ) -> Result<(FdInfo, Option<FdInfo>, Option<FdPeer>), Errno> {
        let files = self.files.borrow().clone();
        let mutation = files.mutation();
        let response = self.fd_request_with_exhaustion_errno(
            FdOperation::Create { object, cloexec },
            exhaustion_errno,
        )?;
        self.cache_installed(&mutation, response)
    }

    pub(super) fn create_fd_pair(
        &self,
        object: FdCreate,
        cloexec: bool,
        exhaustion_errno: Errno,
        publish: impl FnOnce(GuestFd, GuestFd) -> Result<(), Errno>,
    ) -> Result<(GuestFd, GuestFd), Errno> {
        let files = self.files.borrow().clone();
        let mutation = files.mutation();
        let response = self.fd_request_with_exhaustion_errno(
            FdOperation::Create { object, cloexec },
            exhaustion_errno,
        )?;
        let FdResponse::Installed {
            first,
            second: Some(second),
            revision,
            ..
        } = response
        else {
            return self
                .cache_installed(&mutation, response)
                .and(Err(Errno::EIO));
        };
        if let Err(error) = publish(first.number, second.number) {
            self.rollback_fds(&mutation, first.number, Some(second.number), revision);
            return Err(error);
        }
        self.cache_installed(&mutation, response)?;
        Ok((first.number, second.number))
    }

    pub(super) fn rollback_fds(
        &self,
        mutation: &Mutation<'_, P>,
        first: GuestFd,
        second: Option<GuestFd>,
        installed: u64,
    ) {
        // XXX: Unlike Linux, fds are installed before guest copyout and rolled back on failure,
        // so other threads can briefly observe them. Needs reserve-then-install.
        if let Ok(FdResponse::RolledBack {
            revision,
            first: removed_first,
            second: removed_second,
        }) = self.fd_request(FdOperation::Rollback {
            first,
            second,
            installed,
        }) {
            if removed_first {
                self.finalize_closed(mutation.remove(first, first, revision));
            }
            if let Some(second) = second.filter(|_| removed_second) {
                self.finalize_closed(mutation.remove(second, second, revision));
            }
        }
    }

    pub(super) fn cache_installed(
        &self,
        mutation: &Mutation<'_, P>,
        response: FdResponse,
    ) -> Result<(FdInfo, Option<FdInfo>, Option<FdPeer>), Errno> {
        match response {
            FdResponse::Installed {
                first,
                second,
                peer,
                revision,
            } => {
                self.finalize_closed(mutation.install(&self.global, revision, first)?);
                if let Some(second) = second {
                    self.finalize_closed(mutation.install(&self.global, revision, second)?);
                }
                Ok((first, second, peer))
            }
            FdResponse::PidfdMissing { thread } => {
                Err(if thread { Errno::ENOENT } else { Errno::ESRCH })
            }
            FdResponse::FileFailed(error) => {
                Err(litebox::fs::errors::OpenError::from(error).into())
            }
            FdResponse::SocketFailed(error) => {
                Err(litebox::inet_socket::errors::SocketAsyncError::from(error).into())
            }
            FdResponse::UnixFailed(error) => {
                Err(litebox::unix_socket::errors::UnixSocketError::Socket(error).into())
            }
            _ => Err(Errno::EIO),
        }
    }

    pub(super) fn finalize_closed(&self, files: impl IntoIterator<Item = ObjectHandle>) {
        for handle in files {
            self.finalize_elf_patch(handle);
        }
    }

    pub(crate) fn commit_exec_fds(&self) -> Result<(), Errno> {
        let files = self.files.borrow().clone();
        let mutation = files.mutation();
        let (_, entries) = self
            .global
            .litebox
            .list_fds(self.pending_fd_child(), true)
            .map_err(|error| fd_errno(error, Errno::ENOBUFS))?;
        self.finalize_closed(mutation.keep(&entries));
        Ok(())
    }
}

pub(crate) fn fd_errno(error: ErrorCode, exhaustion_errno: Errno) -> Errno {
    match error {
        ErrorCode::UnknownObject | ErrorCode::InvalidRights => Errno::EBADF,
        ErrorCode::TooManyOpenFiles => Errno::EMFILE,
        ErrorCode::InvalidArgument => Errno::EINVAL,
        ErrorCode::DescriptorBusy => Errno::EBUSY,
        ErrorCode::WouldBlock | ErrorCode::NonBlockingWouldBlock => Errno::EAGAIN,
        ErrorCode::OutOfMemory => Errno::ENOMEM,
        ErrorCode::ResourceExhausted => exhaustion_errno,
        ErrorCode::PolicyDenied => Errno::EACCES,
        ErrorCode::UnsupportedOperation => Errno::EOPNOTSUPP,
        _ => Errno::EIO,
    }
}
