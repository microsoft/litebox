// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Linux guest descriptor-table operations. Other object clients use handles directly.

use core::net::SocketAddrV4;
use core::num::TryFromIntError;
use core::time::Duration;

use crate::fs::{
    DirectoryRecordBudget, FileError, FileLockOperation, FileMode, FileOpenFlags, FileSeekWhence,
    FileStatus, FileStatusFlags, FileUser, MapFileResponse, OpenFileRequest, ReadDirectoryResponse,
    SetFileTimes,
};
use crate::process::{ChildExit, JoinedNamespaces, OpenProcessHandleRequest, ResourceLimit};
use crate::readiness::ReadinessFlags;
use crate::readiness_queue::{ReadinessQueueError, ReadinessQueueInterest};
use crate::shared_buffer::{
    MAX_SHARED_BUFFER_SEQUENCE_SLOTS, SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence,
};
use crate::socket::{
    CreateSocketRequest, ReceiveFlags, ReceiveFromSocketResponse, ShutdownMode, SocketError,
    SocketOptionName, SocketOptionValue, SocketType,
};
use crate::terminal::{TerminalOperation, TerminalResponse};
use crate::timer::{CreateTimerRequest, TimerSetting, TimerSpec};
use crate::unix_socket::{CreateUnixSocketRequest, ReceiveOptions, UnixSocketError};
use crate::vsock_socket::{CreateVsockSocketRequest, VsockAddress};
use crate::wire::{Decoder, Encoder, Wire, WireError};
use crate::{ObjectHandle, ProcessId};
use alloc::vec::Vec;

/// Guest file descriptor number in a process's descriptor table.
///
/// The broker core owns allocation and validity rules; the protocol preserves
/// the numeric value without applying semantic checks.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GuestFd(pub u32);

impl TryFrom<i32> for GuestFd {
    type Error = TryFromIntError;

    fn try_from(fd: i32) -> Result<Self, Self::Error> {
        u32::try_from(fd).map(Self)
    }
}

wire_enum! {
    /// Type information needed to build a shim-side view of a broker object.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdKind {
        File,
        PipeRead,
        PipeWrite,
        Inet(SocketType),
        Unix(SocketType),
        Vsock,
        Event,
        Timer,
        Epoll,
        Pidfd,
    }
}

wire_struct! {
    /// One installed descriptor and its (non-owning) handle for object operations.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct FdInfo {
        pub number: GuestFd,
        pub handle: ObjectHandle,
        pub kind: FdKind,
    }
}

/// Maximum length of a non-file descriptor I/O transfer buffer.
pub const MAX_FD_IO_SIZE: u32 = SHARED_BUFFER_SLOT_SIZE;

/// The byte stride of entries in a list response, including padding.
pub const FD_LIST_STRIDE: usize = FdInfo::MAX_SIZE;
/// Maximum number of entries which can be returned in one descriptor snapshot.
// XXX: The fork-time list must fit one shared buffer, which caps open fds well below
// RLIMIT_NOFILE; page the list.
pub const MAX_FD_ENTRIES: usize = FD_LIST_BUFFER_SIZE as usize / FD_LIST_STRIDE;
/// Maximum byte size of a descriptor snapshot.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the buffer layout bounds the slot count"
)]
pub const FD_LIST_BUFFER_SIZE: u32 =
    SHARED_BUFFER_SLOT_SIZE * MAX_SHARED_BUFFER_SEQUENCE_SLOTS as u32;

impl FdInfo {
    /// Encodes the snapshot into a preallocated buffer.
    #[must_use]
    pub fn encode_list(entries: impl IntoIterator<Item = Self>, bytes: Vec<u8>) -> Vec<u8> {
        let mut encoder = Encoder { bytes };
        for entry in entries {
            let end = encoder.bytes.len() + FD_LIST_STRIDE;
            entry.encode(&mut encoder);
            encoder.bytes.resize(end, 0);
        }
        encoder.bytes
    }

    /// Reads one descriptor from a shared-buffer snapshot.
    pub fn read(bytes: &[u8]) -> Result<Self, WireError> {
        Self::decode(&mut Decoder::new(bytes))
    }
}

/// Maximum byte length of a poll descriptor bitmap.
pub const FD_POLL_BITMAP_SIZE: usize = ResourceLimit::MAX_OPEN_FILES.div_ceil(8);

/// One installed descriptor in a poll reply, sorted by descriptor number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdPollEvent {
    pub fd: GuestFd,
    pub object: ObjectHandle,
    pub readiness: ReadinessFlags,
}

// Replies only include installed fds, so this guarantees a maximal poll reply fits in one
// shared buffer.
const _: () = assert!(FdPollEvent::SIZE <= FD_LIST_STRIDE);

impl FdPollEvent {
    /// Byte stride of the fixed-size records in a poll reply.
    pub const SIZE: usize = 13;

    /// Maximum output capacity for a poll of `count` distinct descriptors.
    #[must_use]
    pub fn capacity(count: usize) -> usize {
        count.min(MAX_FD_ENTRIES) * Self::SIZE
    }

    /// Encodes one reply record. All readiness flags used by poll fit in one byte.
    #[must_use]
    pub fn encode(self) -> [u8; Self::SIZE] {
        let mut bytes = [0; Self::SIZE];
        bytes[..4].copy_from_slice(&self.fd.0.to_le_bytes());
        bytes[4..12].copy_from_slice(&self.object.0.to_le_bytes());
        bytes[12] = self.readiness.0.to_le_bytes()[0];
        bytes
    }

    /// Decodes one reply record.
    pub fn decode(bytes: &[u8; Self::SIZE]) -> Self {
        let mut fd = [0; 4];
        fd.copy_from_slice(&bytes[..4]);
        let mut object = [0; 8];
        object.copy_from_slice(&bytes[4..12]);
        Self {
            fd: GuestFd(u32::from_le_bytes(fd)),
            object: ObjectHandle(u64::from_le_bytes(object)),
            readiness: ReadinessFlags(u32::from(bytes[12])),
        }
    }
}

wire_enum! {
    /// Placement of a duplicate.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DupTarget {
        Lowest,
        AtLeast(GuestFd),
        Exact { number: GuestFd, distinct: bool },
    }
}

wire_enum! {
    /// Request that creates and installs one or two descriptors as one operation.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FdCreate {
        Open(OpenFileRequest),
        Pipe { capacity: u64, atomic_write_size: u64, flags: FileOpenFlags },
        /// Creates an unbound, unconnected IPv4 socket.
        Inet(CreateSocketRequest),
        Unix(CreateUnixSocketRequest),
        UnixPair(CreateUnixSocketRequest),
        Vsock(CreateVsockSocketRequest),
        /// Accepts one connection from a TCP listener. `flags` sets only the new socket's
        /// status flags and must be within [`FileOpenFlags::STATUS`].
        AcceptInet { listener: InetTarget, flags: FileOpenFlags },
        AcceptUnix { listener: UnixIoTarget, flags: FileOpenFlags, name: Option<SharedBufferSequence> },
        AcceptVsock { listener: FdIoTarget, flags: FileOpenFlags },
        /// An eventfd; semaphore mode consumes one credit per read instead of the full count.
        Event { initial_count: u64, flags: FileOpenFlags, semaphore: bool },
        Timer(CreateTimerRequest),
        Epoll,
        Pidfd(OpenProcessHandleRequest),
    }
}

wire_enum! {
    /// Looks up a descriptor number or resumes I/O on the previously resolved open file.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdIoTarget {
        /// Start I/O only if this descriptor number still refers to the expected open file.
        Number { fd: GuestFd, handle: ObjectHandle },
        /// Resume I/O using the ID from `FdResponse::WouldBlock` or `FdResponse::Continue`.
        Retry(u64),
        /// File I/O at an explicit position, without advancing the cursor.
        Positioned { fd: GuestFd, handle: ObjectHandle, offset: u64 },
    }
}

impl From<FdInfo> for FdIoTarget {
    fn from(info: FdInfo) -> Self {
        Self::Number {
            fd: info.number,
            handle: info.handle,
        }
    }
}

wire_enum! {
    /// Socket I/O cannot be positioned; omitting the offset keeps Unix requests in one control slot.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum UnixIoTarget {
        Number { fd: GuestFd, handle: ObjectHandle },
        Retry(u64),
    }
}

impl From<UnixIoTarget> for FdIoTarget {
    fn from(target: UnixIoTarget) -> Self {
        match target {
            UnixIoTarget::Number { fd, handle } => Self::Number { fd, handle },
            UnixIoTarget::Retry(retry) => Self::Retry(retry),
        }
    }
}

impl TryFrom<FdIoTarget> for UnixIoTarget {
    type Error = crate::error::ErrorCode;

    fn try_from(target: FdIoTarget) -> Result<Self, Self::Error> {
        match target {
            FdIoTarget::Number { fd, handle } => Ok(Self::Number { fd, handle }),
            FdIoTarget::Retry(retry) => Ok(Self::Retry(retry)),
            FdIoTarget::Positioned { .. } => Err(Self::Error::InvalidArgument),
        }
    }
}

impl From<FdInfo> for UnixIoTarget {
    fn from(info: FdInfo) -> Self {
        Self::Number {
            fd: info.number,
            handle: info.handle,
        }
    }
}

wire_struct! {
    /// A descriptor installed by recvmsg and the revision at which it was installed.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ReceivedFd {
        pub info: FdInfo,
        pub revision: u64,
    }
}

impl ReceivedFd {
    pub const STRIDE: usize = Self::MAX_SIZE;

    #[must_use]
    pub fn encode(self) -> [u8; Self::STRIDE] {
        crate::wire::encode_padded(&self)
    }

    pub fn decode(bytes: &[u8; Self::STRIDE]) -> Result<Self, WireError> {
        crate::wire::decode_padded(bytes)
    }
}

wire_enum! {
    /// Operations on an open Unix socket.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum UnixOperation {
        Bind { buffer: SharedBufferSequence, user: FileUser, mode: FileMode },
        Listen(u32),
        Connect { buffer: SharedBufferSequence, user: FileUser },
        Shutdown(ShutdownMode),
        Name { buffer: SharedBufferSequence, peer: bool },
        SetOption(SocketOptionValue),
        GetOption(SocketOptionName),
        /// An optional encoded destination, then `fds` little-endian u32 numbers, then data.
        Send { buffer: SharedBufferSequence, fds: u8, address_length: u8,
            user: FileUser, nonblocking: bool, more: bool },
        /// Data space, a name slot if requested, and space for `options.max_fds` records.
        Receive { buffer: SharedBufferSequence, capacity: u32, options: ReceiveOptions },
    }
}

wire_enum! {
    /// Starts IPv4 socket I/O by descriptor number or resumes on the retained open file.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum InetTarget {
        /// Start only if the descriptor still refers to the expected open file.
        Number { fd: GuestFd, handle: ObjectHandle },
        /// Resume using the ID from [`FdResponse::InetWouldBlock`] or [`FdResponse::Continue`].
        Retry(u64),
    }
}

impl From<FdInfo> for InetTarget {
    fn from(info: FdInfo) -> Self {
        Self::Number {
            fd: info.number,
            handle: info.handle,
        }
    }
}

impl From<InetTarget> for FdIoTarget {
    fn from(target: InetTarget) -> Self {
        match target {
            InetTarget::Number { fd, handle } => Self::Number { fd, handle },
            InetTarget::Retry(retry) => Self::Retry(retry),
        }
    }
}

wire_enum! {
    /// Operations on an open IPv4 socket.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum InetOperation {
        /// Binds to a local IPv4 address. Port zero requests an ephemeral port.
        Bind(SocketAddrV4),
        /// Starts listening on a TCP socket with the given maximum backlog.
        Listen(u32),
        /// Starts a connect to `address` or checks its progress on retry. A blocking call also
        /// waits for an earlier attempt; with `restart` set, it replaces that attempt if it
        /// was abandoned without connecting.
        Connect { address: SocketAddrV4, restart: bool },
        /// Reads the local address, or the connected peer's address if `peer` is set.
        Name { peer: bool },
        /// Shuts down one or both directions. Shutting down a TCP listener's read side stops
        /// it listening without closing the socket.
        Shutdown(ShutdownMode),
        GetOption(SocketOptionName),
        SetOption(SocketOptionValue),
        /// Takes the oldest pending socket error, if any.
        TakeError,
        /// Sets (`Some`) or reads (`None`) the UDP `IP_RECVERR` flag. This does not enable
        /// an error queue.
        ReceiveErrors(Option<bool>),
        /// Sends staged bytes or receives bytes into the leased shared-buffer region.
        Io { buffer: SharedBufferSequence, transfer: InetTransfer },
    }
}

wire_enum! {
    /// Transfer on an IPv4 socket. The broker selects stream or datagram I/O.
    /// `nonblocking` is per call; a nonblocking socket also returns without waiting.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum InetTransfer {
        /// Sends stream bytes or one complete datagram. TCP ignores `destination`; UDP
        /// uses the connected peer when no destination is specified.
        Send { destination: Option<SocketAddrV4>, nonblocking: bool },
        /// `more` indicates a subsequent stream window in a consuming WAITALL receive.
        /// `preserve_error` leaves a suppressed network error pending after partial progress.
        Receive { flags: ReceiveFlags, more: bool, nonblocking: bool, preserve_error: bool },
    }
}

wire_enum! {
    /// Operations on an open vsock socket.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum VsockOperation {
        Bind(VsockAddress),
        Listen(u32),
        Connect(VsockAddress),
        CheckConnect,
        CancelConnect,
        TakeError,
        Name { peer: bool },
        Shutdown(ShutdownMode),
        /// Wait for data or EOF without consuming data.
        Probe { nonblocking: bool },
        /// Transfer one stream window. `more` marks a write followed by more data.
        Io { buffer: SharedBufferSequence, write: bool, more: bool, nonblocking: bool },
    }
}

wire_enum! {
    /// An object the selected process holds.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileTarget {
        /// A descriptor in the selected table.
        Fd(GuestFd),
        /// The selected process's working directory, or `/` if it has not set one, acting as a
        /// path-only directory descriptor.
        Cwd,
    }
}

wire_enum! {
    /// Starts a wait by descriptor number or resumes it on the retained pidfd.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum PidfdWaitTarget {
        Number(GuestFd),
        Retry(u64),
    }
}

wire_enum! {
    /// Operations specific to open filesystem objects.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdFileOperation {
        Seek { handle: ObjectHandle, offset: i64, whence: FileSeekWhence },
        Truncate(u64),
        Directory { buffer: SharedBufferSequence, budget: DirectoryRecordBudget },
        MapShared { end: u64, write: bool },
        Lock { handle: ObjectHandle, operation: FileLockOperation },
        Chdir(FileUser),
        Sync { data_only: bool },
    }
}

wire_enum! {
    /// Changes to a filesystem object's attributes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FileAttributeOperation {
        SetTimes { user: FileUser, times: SetFileTimes },
        Chmod { user: FileUser, mode: FileMode },
        /// `allow_path` permits a path-only (`O_PATH`) target.
        Chown { user: FileUser, owner: Option<u32>, group: Option<u32>, allow_path: bool },
    }
}

wire_enum! {
    /// How to change an epoll registration.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum EpollControl {
        Add(ReadinessQueueInterest),
        Modify(ReadinessQueueInterest),
        Delete,
    }
}

wire_enum! {
    /// Operations on one broker descriptor table.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FdOperation {
        Create { object: FdCreate, cloexec: bool },
        Close(GuestFd),
        Rollback { first: GuestFd, second: Option<GuestFd>, installed: u64 },
        CloseRange { first: GuestFd, last: GuestFd, cloexec: bool },
        Duplicate { fd: GuestFd, target: DupTarget, cloexec: bool },
        GetCloexec(GuestFd),
        SetCloexec { fd: GuestFd, cloexec: bool },
        List(SharedBufferSequence),
        Exec(Option<SharedBufferSequence>),
        /// Counter reads return one native-endian u64. Eventfd writes contain one native-endian
        /// u64 per staged iovec (one for `write`), applied in order. If a word blocks, the
        /// `WouldBlock` reply counts the bytes already applied; retry with only the remaining words.
        /// Pipe I/O transfers at most one slot. `more` marks a nonempty pipe write window
        /// followed by more data; a blocking write then retains the file across windows.
        /// On a file read, `more` means a previous window already succeeded; do not wait.
        Io { file: FdIoTarget, buffer: SharedBufferSequence, write: bool, more: bool },
        CancelIo(u64),
        Stat(FileTarget),
        /// Reads access mode and status flags from the open file description.
        GetStatus(GuestFd),
        /// Changes flags in `mask` (within [`FileOpenFlags::STATUS`]) to their values in
        /// `flags`.
        SetStatus { fd: GuestFd, mask: FileOpenFlags, flags: FileOpenFlags },
        TimerGet(GuestFd),
        TimerSet { fd: GuestFd, setting: TimerSetting },
        /// The buffer starts with `bitmap_len` bytes (bit `fd % 8` of byte `fd / 8`).
        /// The reply overwrites it with one record per requested installed descriptor.
        /// `nfds` is the syscall's count; it must be at least the number of bits set.
        Poll { nfds: u32, bitmap_len: u32, buffer: SharedBufferSequence },
        File { fd: GuestFd, operation: FdFileOperation },
        FileAttribute { target: FileTarget, operation: FileAttributeOperation },
        Terminal { file: FdIoTarget, operation: TerminalOperation },
        SetIoctlCloexec { fd: GuestFd, cloexec: bool },
        PidfdSignal { fd: GuestFd, signal: u32 },
        /// Collect an exited child, or retain its pidfd in a `WouldBlock` reply for a blocking
        /// wait. If the child is still live, `nohang` returns `Done` and a nonblocking pidfd
        /// without `nohang` fails with `NonBlockingWouldBlock`.
        PidfdWait { target: PidfdWaitTarget, nohang: bool },
        /// Select no namespaces to check that the source still has joinable namespaces.
        PidfdJoin { fd: GuestFd, children_pid_namespace: bool, mount_view: bool },
        Vsock { socket: FdIoTarget, operation: VsockOperation },
        EpollCtl { queue: GuestFd, target: GuestFd, control: EpollControl },
        /// Takes events without waiting. A retry must still address the original queue.
        EpollTake { queue: GuestFd, expected: Option<ObjectHandle>, buffer: SharedBufferSequence },
        Unix { socket: UnixIoTarget, operation: UnixOperation },
        Inet { socket: InetTarget, operation: InetOperation },
    }
}

wire_struct! {
    /// A vfork child specifies its pending process instead of the caller's table.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct FdRequest {
        pub pending_child: Option<ProcessId>,
        pub operation: FdOperation,
    }
}

wire_enum! {
    /// Address returned by an accept request.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdPeer {
        Inet(SocketAddrV4),
        Vsock(VsockAddress),
        Unix(u8),
    }
}

wire_enum! {
    /// Result of a descriptor operation.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FdResponse {
        Installed { revision: u64, first: FdInfo, second: Option<FdInfo>, peer: Option<FdPeer> },
        Changed(u64),
        Cloexec(bool),
        /// The process (or, for `PidfdWait`, a matching child) is missing. Only creation can
        /// report that the requested ID belongs to a thread rather than a process.
        PidfdMissing { thread: bool },
        Listed { revision: u64, entries: u32 },
        RolledBack { revision: u64, first: bool, second: bool },
        FileFailed(FileError),
        /// An ordinary socket failure, distinct from broker and request-validation failures.
        SocketFailed(SocketError),
        UnixFailed(UnixSocketError),
        /// Bytes accepted on write or placed in shared memory on read. An IPv4 TCP read may
        /// report zero for end of stream, read shutdown, or a zero-length receive.
        Io(u32),
        WouldBlock { object: ObjectHandle, retry: u64, transferred: u32 },
        Done,
        Stat(FileStatus),
        Status(FileStatusFlags),
        Timer(TimerSpec),
        /// Number of `FdPollEvent` records written to the shared buffer.
        Polled(u32),
        /// Some or all bytes were transferred. Continue on the same open file without
        /// waiting for readiness.
        Continue { retry: u64, transferred: u32 },
        Offset(u64),
        Directory(ReadDirectoryResponse),
        Mapping(MapFileResponse),
        Terminal(TerminalResponse),
        ChildExit(ChildExit),
        JoinedNamespaces(JoinedNamespaces),
        VsockName(Option<VsockAddress>),
        /// The oldest pending error that was taken, or `None` if there was no pending error.
        SocketError(Option<SocketError>),
        /// A nonblocking connect started.
        Connecting,
        /// A blocking connect was canceled before it completed.
        ConnectInterrupted,
        EpollCtlFailed(ReadinessQueueError),
        /// Ready events written to the shared buffer, and the identity to wait on if empty.
        EpollReady { object: ObjectHandle, count: u32 },
        UnixWouldBlock { object: ObjectHandle, retry: u64, timeout: Option<Duration> },
        UnixName(u8),
        UnixOption(SocketOptionValue),
        UnixReceived { received: u32, length: u32, source_length: u8,
            fds: u32, truncated: bool },
        /// The requested local or peer address, or `None` if it is not set.
        InetName(Option<SocketAddrV4>),
        InetOption(SocketOptionValue),
        InetReceiveErrors(bool),
        InetDatagram(ReceiveFromSocketResponse),
        /// The open socket's identity and retry ID. The timeout is the socket's limit for this
        /// operation, or `None` to wait indefinitely.
        InetWouldBlock { object: ObjectHandle, retry: u64, timeout: Option<Duration>, already_connecting: bool },
    }
}
