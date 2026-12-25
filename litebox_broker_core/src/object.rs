// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker-owned objects shared by every object kind.

use alloc::sync::{Arc, Weak};

use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::fd::FdKind;
use litebox_broker_protocol::fs::{
    FileAccessMode, FileMode, FileNodeInfo, FileOpenFlags, FileStatus, FileStatusFlags, FileType,
    FileUser,
};
use litebox_broker_protocol::readiness::ReadinessFlags;
use spin::rwlock::RwLock;

use crate::event::EventObject;
use crate::fs::File;
use crate::pipe::PipeObject;
use crate::process::ProcessObject;
use crate::readiness::{ReadinessRegistration, ReadinessSink};
use crate::readiness_queue::ReadinessQueueObject;
use crate::shared_futex::FutexWaiterObject;
use crate::signal::SignalsObject;
use crate::signal_file::SignalFileObject;
use crate::socket::SocketObject;
use crate::timer::TimerObject;
use crate::unix_socket::{InFlightObject, SocketHold, UnixSocketObject};
use crate::vsock_socket::VsockSocketObject;
use crate::{BrokerError, ProcessKey, Result};

bitflags::bitflags! {
    /// Broker rights attached to an object reference.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct ObjectRights: u32 {
        /// Right to observe or consume object state, including readiness and file reads.
        const WAIT = 1 << 0;
        /// Right to mutate object state, such as file contents or event readiness credits.
        const WRITE = 1 << 1;
    }
}

/// One process's reference to a broker-owned object.
pub(crate) struct ObjectReference {
    pub(crate) object: ObjectGrant,
    pub(crate) owner: ProcessKey,
    /// Whether this reference is released by descriptor-table operations, not CloseObject.
    pub(crate) fd_owned: bool,
    /// Additional associations using a shared descriptor, watched only once per sink.
    pub(crate) fd_readiness: alloc::vec::Vec<(Weak<dyn ReadinessSink>, ReadinessRegistration)>,
    /// Temporary access through the association in which a vfork child runs.
    pub(crate) pending_fd_access: Option<(ProcessKey, Arc<core::sync::atomic::AtomicBool>)>,
    /// Position of this reference's handle in the owner's handle list.
    pub(crate) process_reference_index: usize,
    /// Readiness publication for kinds whose state changes outside this
    /// process's requests, retired when this reference drops. Pipes publish
    /// once shared with another process; sockets, and files whose reads or
    /// writes can fail with `WouldBlock`, publish from the start.
    pub(crate) readiness: Option<ReadinessRegistration>,
}

/// An object and the rights to use it. Cloning a grant keeps the object
/// reachable even if the original descriptor closes during a transfer.
#[derive(Clone)]
pub(crate) struct ObjectGrant {
    object: Arc<RwLock<ObjectEntry>>,
    // Drop the object first so a socket's close precedes its release check.
    unix_hold: Option<SocketHold>,
    pub(crate) rights: ObjectRights,
}

impl ObjectGrant {
    pub(crate) fn new(object: ObjectEntry, rights: ObjectRights) -> Self {
        Self {
            unix_hold: SocketHold::new(&object),
            object: Arc::new(RwLock::new(object)),
            rights,
        }
    }

    pub(crate) fn holds_unix_socket(&self) -> bool {
        self.unix_hold.is_some()
    }

    /// Clones of this `Arc` keep the allocation alive, not the socket's queue.
    pub(crate) fn as_arc(&self) -> &Arc<RwLock<ObjectEntry>> {
        &self.object
    }

    /// Splits the grant. The `Arc` keeps the allocation alive, but only the
    /// hold, present if the object is a Unix socket, keeps the socket's queue.
    pub(crate) fn into_parts(self) -> (Arc<RwLock<ObjectEntry>>, ObjectRights, Option<SocketHold>) {
        (self.object, self.rights, self.unix_hold)
    }
}

impl From<&InFlightObject> for ObjectGrant {
    fn from(entry: &InFlightObject) -> Self {
        Self {
            object: Arc::clone(&entry.object),
            unix_hold: entry.hold_socket(),
            rights: entry.rights,
        }
    }
}

impl core::ops::Deref for ObjectGrant {
    type Target = RwLock<ObjectEntry>;

    fn deref(&self) -> &Self::Target {
        &self.object
    }
}

pub(crate) enum ObjectEntry {
    Event(EventObject),
    File(File),
    UnixSocket(UnixSocketObject),
    Pipe(PipeObject),
    Socket(SocketObject),
    VsockSocket(VsockSocketObject),
    Signals(SignalsObject),
    SignalFile(SignalFileObject),
    Timer(TimerObject),
    ReadinessQueue(ReadinessQueueObject),
    FutexWaiter(FutexWaiterObject),
    Process(ProcessObject),
}

// Each object kind's module defines its own accessor in an `impl ObjectEntry`
// block, so adding a kind does not touch other kinds' operations. Only
// operations that depend on every kind match exhaustively here.
impl ObjectEntry {
    /// Synthesized metadata for objects that do not have a filesystem inode.
    pub(crate) fn non_file_status(&self) -> Result<FileStatus> {
        let (file_type, mode) = match self {
            Self::Pipe(pipe) => (
                FileType::Fifo,
                if pipe.is_read_end() {
                    FileMode::RUSR
                } else {
                    FileMode::WUSR
                },
            ),
            Self::UnixSocket(_) | Self::Socket(_) | Self::VsockSocket(_) => (
                FileType::Socket,
                FileMode::RWXU | FileMode::RWXG | FileMode::RWXO,
            ),
            Self::Event(_)
            | Self::Timer(_)
            | Self::ReadinessQueue(_)
            | Self::Process(_)
            | Self::SignalFile(_) => (FileType::AnonymousInode, FileMode::RUSR | FileMode::WUSR),
            _ => return Err(BrokerError::UnsupportedOperation),
        };
        // XXX: Assign real inode identities and ownership to these objects.
        Ok(FileStatus {
            file_type,
            mode,
            size: 0,
            owner: FileUser::ROOT,
            node_info: FileNodeInfo {
                dev: 0,
                ino: 0,
                rdev: None,
            },
            link_count: 1,
            blksize: 4096,
            times: None,
        })
    }

    /// The procfs link text for a descriptor without a backing filesystem.
    pub(crate) fn non_file_path(&self) -> Result<&'static str> {
        Ok(match self {
            Self::Pipe(_) => "pipe:[0]",
            Self::UnixSocket(_) | Self::Socket(_) | Self::VsockSocket(_) => "socket:[0]",
            Self::Event(_) => "anon_inode:[eventfd]",
            Self::Timer(_) => "anon_inode:[timerfd]",
            Self::ReadinessQueue(_) => "anon_inode:[eventpoll]",
            Self::Process(_) => "anon_inode:[pidfd]",
            Self::SignalFile(_) => "anon_inode:[signalfd]",
            _ => return Err(BrokerError::UnsupportedOperation),
        })
    }

    /// Returns whether references to this object may be duplicated into
    /// another process.
    ///
    /// A duplicable kind whose waiters need wake-ups for changes made by
    /// other processes must also implement [`Self::watch`].
    pub(crate) fn is_duplicable(&self) -> bool {
        self.transferred_fd_kind().is_some()
    }

    /// Returns the kind to install when another process receives this object.
    pub(crate) fn transferred_fd_kind(&self) -> Option<FdKind> {
        Some(match self {
            Self::Event(_) => FdKind::Event,
            Self::File(_) => FdKind::File,
            Self::UnixSocket(socket) => FdKind::Unix(socket.socket_type()),
            Self::Pipe(pipe) if pipe.is_read_end() => FdKind::PipeRead,
            Self::Pipe(_) => FdKind::PipeWrite,
            Self::Socket(socket) => FdKind::Inet(socket.socket_type()),
            Self::VsockSocket(_) => FdKind::Vsock,
            Self::Timer(_) => FdKind::Timer,
            Self::ReadinessQueue(_) => FdKind::Epoll,
            Self::Process(_) => FdKind::Pidfd,
            Self::SignalFile(_) => FdKind::SignalFile,
            // Signals belong to their process and a futex waiter to its thread.
            Self::Signals(_) | Self::FutexWaiter(_) => return None,
        })
    }

    /// Returns a registration that publishes readiness changes to this
    /// object through `readiness_sink` for `handle` until it drops, or `None`
    /// if references to this object need none.
    pub(crate) fn watch(
        &self,
        handle: ObjectHandle,
        readiness_sink: impl Fn() -> Arc<dyn ReadinessSink>,
    ) -> Result<Option<ReadinessRegistration>> {
        let register = || ReadinessRegistration::new(handle, readiness_sink());
        let watch = |watch: &dyn Fn(&ReadinessRegistration) -> Result<()>| {
            let registration = register();
            watch(&registration)?;
            Ok(Some(registration))
        };
        match self {
            Self::File(file) => file.watch(register),
            Self::Event(event) => watch(&|registration| event.watch(registration)),
            Self::UnixSocket(socket) => watch(&|registration| socket.watch(registration)),
            Self::Pipe(pipe) => watch(&|registration| pipe.watch(registration)),
            Self::Socket(socket) => watch(&|registration| socket.watch(registration)),
            Self::VsockSocket(socket) => watch(&|registration| socket.watch(registration)),
            Self::Timer(timer) => watch(&|registration| timer.watch(registration)),
            Self::ReadinessQueue(queue) => watch(&|registration| queue.watch(registration)),
            Self::Process(process) => watch(&|registration| process.watch(registration)),
            // A futex waiter publishes through the registration it was created with, and a
            // signal mask's readiness is the guest's.
            Self::Signals(_) | Self::FutexWaiter(_) | Self::SignalFile(_) => Ok(None),
        }
    }

    /// Publishes this object's later readiness changes through
    /// `registration` until every clone of `registration` drops, such as for
    /// a readiness queue entry watching it.
    ///
    /// Fails with `UnsupportedOperation` if other registrations cannot watch the
    /// object, as for signals, futex waiters, and readiness queues.
    pub(crate) fn add_watcher(&self, registration: &ReadinessRegistration) -> Result<()> {
        match self {
            Self::Event(event) => event.watch(registration),
            Self::File(file) => file.add_watcher(registration),
            Self::UnixSocket(socket) => socket.watch(registration),
            Self::Pipe(pipe) => pipe.watch(registration),
            Self::Socket(socket) => socket.watch(registration),
            Self::VsockSocket(socket) => socket.watch(registration),
            Self::Timer(timer) => timer.watch(registration),
            Self::Process(process) => process.watch(registration),
            Self::Signals(_)
            | Self::ReadinessQueue(_)
            | Self::FutexWaiter(_)
            | Self::SignalFile(_) => Err(BrokerError::UnsupportedOperation),
        }
    }
}

/// Status flags within [`FileOpenFlags::STATUS`] of an object without a file
/// position, which every reference to the object shares.
#[derive(Clone, Copy, Debug)]
pub(crate) struct StatusFlags {
    /// Whether operations that would block fail instead of waiting.
    nonblocking: bool,
    /// Whether append mode is set, which is reported but has no effect
    /// without a file position.
    append: bool,
}

impl StatusFlags {
    /// Creates status flags from `flags`, which must be within
    /// [`FileOpenFlags::STATUS`].
    pub(crate) fn new(flags: FileOpenFlags) -> Result<Self> {
        if !FileOpenFlags::STATUS.contains(flags) {
            return Err(BrokerError::UnsupportedOperation);
        }
        Ok(Self {
            nonblocking: flags.contains(FileOpenFlags::NONBLOCKING),
            append: flags.contains(FileOpenFlags::APPEND),
        })
    }

    /// Returns whether operations that would block fail instead of waiting.
    pub(crate) const fn nonblocking(self) -> bool {
        self.nonblocking
    }

    /// Returns these status flags with the access mode `access`.
    pub(crate) fn get(self, access: FileAccessMode) -> FileStatusFlags {
        let mut flags = FileOpenFlags::NONE;
        for (set, flag) in [
            (self.nonblocking, FileOpenFlags::NONBLOCKING),
            (self.append, FileOpenFlags::APPEND),
        ] {
            if set {
                flags = flags | flag;
            }
        }
        FileStatusFlags { access, flags }
    }

    /// Changes the status flags in `mask` to their values in `flags`.
    pub(crate) fn set(&mut self, mask: FileOpenFlags, flags: FileOpenFlags) {
        if mask.contains(FileOpenFlags::NONBLOCKING) {
            self.nonblocking = flags.contains(FileOpenFlags::NONBLOCKING);
        }
        if mask.contains(FileOpenFlags::APPEND) {
            self.append = flags.contains(FileOpenFlags::APPEND);
        }
    }
}

/// A provider-backed socket resource, whose readiness is read after releasing
/// the object lock.
pub(crate) trait ProvidedReadiness: Send + Sync {
    fn readiness(&self) -> ReadinessFlags;
}

/// Returns the current readiness of an object.
///
/// Socket readiness is queried after releasing the object lock.
pub(crate) fn readiness(object: &RwLock<ObjectEntry>) -> Result<ReadinessFlags> {
    let socket: Arc<dyn ProvidedReadiness> = {
        let object = object.read();
        match &*object {
            ObjectEntry::Event(event) => return Ok(event.readiness()),
            ObjectEntry::File(file) => return file.readiness(),
            ObjectEntry::UnixSocket(socket) => return Ok(socket.readiness()),
            ObjectEntry::Pipe(pipe) => return Ok(pipe.readiness()),
            ObjectEntry::Signals(signals) => return Ok(signals.readiness()),
            ObjectEntry::Timer(timer) => return Ok(timer.readiness()),
            ObjectEntry::ReadinessQueue(queue) => return Ok(queue.readiness()),
            ObjectEntry::FutexWaiter(waiter) => return Ok(waiter.readiness()),
            ObjectEntry::Process(process) => return Ok(process.readiness()),
            // The guest decides when the signals a mask selects are ready.
            ObjectEntry::SignalFile(_) => return Ok(ReadinessFlags::default()),
            ObjectEntry::Socket(socket) => socket.resource(),
            ObjectEntry::VsockSocket(socket) => socket.resource(),
        }
    };
    Ok(socket.readiness())
}

/// Returns the access mode and status flags of an object.
pub(crate) fn get_status_flags(object: &RwLock<ObjectEntry>) -> Result<FileStatusFlags> {
    let file = match &*object.read() {
        ObjectEntry::File(file) => file.clone(),
        ObjectEntry::Event(event) => return Ok(event.get_status_flags()),
        ObjectEntry::UnixSocket(socket) => return Ok(socket.get_status_flags()),
        ObjectEntry::Pipe(pipe) => return Ok(pipe.get_status_flags()),
        ObjectEntry::Timer(timer) => return Ok(timer.get_status_flags()),
        ObjectEntry::ReadinessQueue(queue) => return Ok(queue.get_status_flags()),
        ObjectEntry::Socket(socket) => return Ok(socket.get_status_flags()),
        ObjectEntry::VsockSocket(socket) => return Ok(socket.get_status_flags()),
        ObjectEntry::Process(process) => return Ok(process.get_status_flags()),
        ObjectEntry::SignalFile(file) => return Ok(file.get_status_flags()),
        ObjectEntry::Signals(_) | ObjectEntry::FutexWaiter(_) => {
            return Err(BrokerError::InvalidRights);
        }
    };
    Ok(file.get_status_flags())
}

/// Changes the status flags in `mask` of an object to their values in `flags`.
pub(crate) fn set_status_flags(
    object: &RwLock<ObjectEntry>,
    mask: FileOpenFlags,
    flags: FileOpenFlags,
) -> Result<()> {
    let file = match &mut *object.write() {
        ObjectEntry::File(file) => file.clone(),
        ObjectEntry::UnixSocket(socket) => {
            socket.set_status_flags(mask, flags);
            return Ok(());
        }
        ObjectEntry::Pipe(pipe) => {
            pipe.set_status_flags(mask, flags);
            return Ok(());
        }
        ObjectEntry::Event(event) => {
            event.set_status_flags(mask, flags);
            return Ok(());
        }
        ObjectEntry::Timer(timer) => {
            timer.set_status_flags(mask, flags);
            return Ok(());
        }
        ObjectEntry::ReadinessQueue(queue) => {
            queue.set_status_flags(mask, flags);
            return Ok(());
        }
        ObjectEntry::Socket(socket) => {
            socket.set_status_flags(mask, flags);
            return Ok(());
        }
        ObjectEntry::VsockSocket(socket) => {
            socket.set_status_flags(mask, flags);
            return Ok(());
        }
        ObjectEntry::Process(process) => {
            process.set_status_flags(mask, flags);
            return Ok(());
        }
        ObjectEntry::SignalFile(file) => {
            file.set_status_flags(mask, flags);
            return Ok(());
        }
        ObjectEntry::Signals(_) | ObjectEntry::FutexWaiter(_) => {
            return Err(BrokerError::InvalidRights);
        }
    };
    file.set_status_flags(mask, flags)
}
