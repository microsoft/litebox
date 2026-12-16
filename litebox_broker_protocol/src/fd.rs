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
    CreateSocketRequest, MAX_SOCKET_PEEK_SIZE, ReceiveFromSocketResponse, ShutdownMode,
    SocketError, SocketOptionName, SocketOptionValue, SocketType,
};
use crate::terminal::{TerminalOperation, TerminalResponse};
use crate::timer::{CreateTimerRequest, TimerSetting, TimerSpec};
use crate::unix_socket::{
    CreateUnixSocketRequest, MAX_UNIX_SOCKET_OBJECTS, ReceiveOptions, UNIX_SOCKET_NAME_SLOT,
    UnixSocketError,
};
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
        SignalFile,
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
    pub state: FdPollState,
}

/// Broker readiness or a mask the caller must compare with its pending signals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdPollState {
    Ready {
        object: ObjectHandle,
        flags: ReadinessFlags,
    },
    SignalMask(u64),
    /// A queue with no broker-ready events but enabled entries for this caller to check.
    GuestQueue(ObjectHandle),
}

// Replies only include installed fds, so this guarantees a maximal poll reply fits in one
// shared buffer.
const _: () = assert!(FdPollEvent::SIZE <= FD_LIST_STRIDE);

impl FdPollEvent {
    /// Byte stride of the fixed-size records in a poll reply.
    pub const SIZE: usize = 14;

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
        match self.state {
            FdPollState::Ready { object, flags } => {
                bytes[4..12].copy_from_slice(&object.0.to_le_bytes());
                bytes[12] = flags.0.to_le_bytes()[0];
            }
            FdPollState::SignalMask(mask) => {
                bytes[4..12].copy_from_slice(&mask.to_le_bytes());
                bytes[13] = 1;
            }
            FdPollState::GuestQueue(object) => {
                bytes[4..12].copy_from_slice(&object.0.to_le_bytes());
                bytes[13] = 2;
            }
        }
        bytes
    }

    /// Decodes one reply record.
    pub fn decode(bytes: &[u8; Self::SIZE]) -> Result<Self, WireError> {
        let mut fd = [0; 4];
        fd.copy_from_slice(&bytes[..4]);
        let mut payload = [0; 8];
        payload.copy_from_slice(&bytes[4..12]);
        let payload = u64::from_le_bytes(payload);
        let state = match bytes[13] {
            0 => FdPollState::Ready {
                object: ObjectHandle(payload),
                flags: ReadinessFlags(u32::from(bytes[12])),
            },
            1 if bytes[12] == 0 => FdPollState::SignalMask(payload),
            2 if bytes[12] == 0 => FdPollState::GuestQueue(ObjectHandle(payload)),
            _ => return Err(WireError::InvalidTag),
        };
        Ok(Self {
            fd: GuestFd(u32::from_le_bytes(fd)),
            state,
        })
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
        /// An eventfd; semaphore mode consumes one credit per read instead of the full count.
        Event { initial_count: u64, flags: FileOpenFlags, semaphore: bool },
        Timer(CreateTimerRequest),
        Epoll,
        Pidfd(OpenProcessHandleRequest),
        /// A signal mask whose bits the guest assigns, shared by every reference to it.
        SignalFile { mask: u64, flags: FileOpenFlags },
    }
}

wire_enum! {
    /// Operations on a shared signal mask.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SignalMaskOperation {
        /// A retained read keeps its retry ID until cancellation.
        Query,
        /// Replace the mask for all references to this open file.
        Set(u64),
    }
}

wire_enum! {
    /// Looks up a descriptor number or resumes I/O on the previously resolved open file.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdIoTarget {
        /// If positioned, leave the file's cursor unchanged.
        Number { fd: GuestFd, offset: Option<u64> },
        /// Refer to the open file retained by an earlier I/O response.
        Retry(u64),
    }
}

impl From<FdInfo> for FdIoTarget {
    fn from(info: FdInfo) -> Self {
        Self::Number {
            fd: info.number,
            offset: None,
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
        Seek { offset: i64, whence: FileSeekWhence },
        Truncate(u64),
        Directory { buffer: SharedBufferSequence, budget: DirectoryRecordBudget },
        MapShared { end: u64, write: bool },
        Lock { expected: Option<ObjectHandle>, wait: bool, operation: FileLockOperation },
        Chdir(FileUser),
        Sync { data_only: bool },
        RecordLock,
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
    /// How to interpret an fd transfer buffer.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdIoMode {
        Read,
        /// Another read window following a successful file read, not a blocking retry.
        ReadNext { object: ObjectHandle, mapping: bool },
        /// The number of valid input bytes before a guest copy fault, if any.
        Write { valid: u32 },
        /// As for Write, but the broker must request word staging on an eventfd.
        WriteVector { valid: u32 },
        /// An eventfd writev retry. Each staged word represents one iovec.
        EventWords { fault: bool },
        /// A transfer out of a regular file, for sendfile.
        Sendfile { out: GuestFd },
        /// Load bytes for a private file mapping.
        Map,
        /// Resolve and validate an fd, without transferring data for an empty iovec array.
        EmptyVector,
    }
}

wire_enum! {
    /// An address supplied with a socket call; Unix names use staged bytes.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdSocketAddress {
        Inet(SocketAddrV4),
        Unix(SharedBufferSequence),
        Vsock(VsockAddress),
        Other,
    }
}

wire_enum! {
    /// Looks up a socket by fd number, or uses the socket retained by a blocked call.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SocketTarget {
        Number(GuestFd),
        Retry(u64),
    }
}

impl From<GuestFd> for SocketTarget {
    fn from(fd: GuestFd) -> Self {
        Self::Number(fd)
    }
}

impl From<FdInfo> for SocketTarget {
    fn from(info: FdInfo) -> Self {
        info.number.into()
    }
}

impl From<SocketTarget> for FdIoTarget {
    fn from(target: SocketTarget) -> Self {
        match target {
            SocketTarget::Number(fd) => Self::Number { fd, offset: None },
            SocketTarget::Retry(retry) => Self::Retry(retry),
        }
    }
}

wire_enum! {
    /// A socket option the shim requests after interpreting Linux's level and option numbers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdSocketQuery {
        Value(SocketOptionName),
        Error,
        Type,
        Domain,
        Protocol,
        BufferSize,
        PeerCredentials,
        ReceiveErrors,
        UnsupportedTcp { stream_only: bool },
        UnsupportedIp,
        Unknown,
    }
}

wire_enum! {
    /// Options that may be changed or accepted as advisory hints.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdSocketSetting {
        Value(SocketOptionValue),
        BufferSize,
        TrafficClass,
        ReceiveErrors(bool),
        Tcp { stream_only: bool, accepted: bool },
        InvalidValue { fault: bool, internet_only: bool, stream_only: bool, datagram_only: bool },
        UnsupportedSocket,
        UnsupportedIp,
        /// An IP option that Linux only reads, such as `SO_ORIGINAL_DST`.
        ReadOnlyIp,
        Unknown,
    }
}

wire_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SocketFamily {
        Inet,
        Unix,
        Vsock,
    }
}

/// Largest staged peek, allowing space for Unix ancillary outputs before the family is known.
pub const MAX_SOCKET_PEEK_BUFFER_SIZE: usize = MAX_SOCKET_PEEK_SIZE as usize
    + UNIX_SOCKET_NAME_SLOT
    + MAX_UNIX_SOCKET_OBJECTS as usize * ReceivedFd::STRIDE;
const SOCKET_BUFFER_SLOTS: usize =
    MAX_SOCKET_PEEK_BUFFER_SIZE.div_ceil(SHARED_BUFFER_SLOT_SIZE as usize);
const _: () = assert!(SOCKET_BUFFER_SLOTS <= MAX_SHARED_BUFFER_SEQUENCE_SLOTS);

/// The bounded sequence leaves control-slot room for the rest of the socket request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketBuffer(SharedBufferSequence);

impl SocketBuffer {
    pub fn new(sequence: SharedBufferSequence) -> Result<Self, WireError> {
        if sequence.slot_indices().len() > SOCKET_BUFFER_SLOTS {
            return Err(WireError::InvalidTag);
        }
        Ok(Self(sequence))
    }

    #[must_use]
    pub const fn sequence(self) -> SharedBufferSequence {
        self.0
    }
}

impl Wire for SocketBuffer {
    const MAX_SIZE: usize = 1 + SOCKET_BUFFER_SLOTS * u32::MAX_SIZE + u32::MAX_SIZE;

    fn encode(&self, encoder: &mut Encoder) {
        self.0.encode(encoder);
    }
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, WireError> {
        Self::new(SharedBufferSequence::decode(decoder)?)
    }
}

wire_enum! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SocketDestination {
        None,
        Inet(SocketAddrV4),
        Unix(u8),
        InvalidUnix,
        Other,
        Invalid,
    }
}

wire_struct! {
    /// Family-neutral staging for sendto/sendmsg. Unix name bytes and SCM_RIGHTS numbers precede data.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct SocketSend {
        pub destination: SocketDestination,
        pub user: FileUser,
        pub fds: u8,
        pub unix_control: Option<UnixSocketError>,
        pub inet_control: bool,
        pub udp_control: bool,
        pub inet_unsupported: bool,
        pub unix_unsupported: bool,
        pub out_of_band: bool,
        pub nonblocking: bool,
        pub valid: u32,
        pub more: bool,
    }
}

impl Default for SocketSend {
    fn default() -> Self {
        Self {
            destination: SocketDestination::None,
            user: FileUser::ROOT,
            fds: 0,
            unix_control: None,
            inet_control: false,
            udp_control: false,
            inet_unsupported: false,
            unix_unsupported: false,
            out_of_band: false,
            nonblocking: false,
            valid: 0,
            more: false,
        }
    }
}

wire_struct! {
    /// One receive window; space for an optional Unix name and descriptor records follows the data.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct SocketReceive {
        pub capacity: u32,
        pub writable: u32,
        pub options: ReceiveOptions,
        pub more: bool,
        pub wait_all: bool,
        pub truncate: bool,
        pub unix_unsupported: bool,
        pub vsock_unsupported: bool,
        pub preserve_error: bool,
    }
}

wire_enum! {
    /// Operations that resolve and dispatch sockets in the broker.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum FdSocketOperation {
        Bind { address: FdSocketAddress, user: FileUser, mode: FileMode },
        Connect { address: Option<FdSocketAddress>, user: FileUser, restart: bool },
        CancelConnect,
        Listen(u32),
        Accept { flags: FileOpenFlags, cloexec: bool, name: Option<SharedBufferSequence> },
        Name { peer: bool, buffer: SharedBufferSequence },
        Shutdown(ShutdownMode),
        GetOption(FdSocketQuery),
        SetOption(FdSocketSetting),
        Send { buffer: SocketBuffer, send: SocketSend },
        Receive { buffer: SocketBuffer, receive: SocketReceive },
        /// The shim rejected an argument, but fd and socket validity take precedence.
        Reject,
    }
}

impl FdSocketOperation {
    #[must_use]
    pub const fn buffer(self) -> Option<SharedBufferSequence> {
        match self {
            Self::Bind {
                address: FdSocketAddress::Unix(buffer),
                ..
            }
            | Self::Connect {
                address: Some(FdSocketAddress::Unix(buffer)),
                ..
            }
            | Self::Name { buffer, .. } => Some(buffer),
            Self::Accept { name, .. } => name,
            Self::Send { buffer, .. } | Self::Receive { buffer, .. } => Some(buffer.sequence()),
            _ => None,
        }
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
        Io { file: FdIoTarget, buffer: SharedBufferSequence, mode: FdIoMode, more: bool },
        CancelIo(u64),
        Stat(FileTarget),
        /// Reads access mode and status flags from the open file description.
        GetStatus(GuestFd),
        /// Changes flags in `mask` (within [`FileOpenFlags::STATUS`]) to their values in
        /// `flags`.
        SetStatus { fd: GuestFd, mask: FileOpenFlags, flags: FileOpenFlags },
        TimerGet(GuestFd),
        TimerSet { fd: GuestFd, setting: TimerSetting },
        /// Returns the resulting mask.
        SignalMask { file: FdIoTarget, operation: SignalMaskOperation },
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
        EpollCtl { queue: GuestFd, target: GuestFd, control: EpollControl },
        /// Takes events without waiting. A retry must still address the original queue.
        EpollTake { queue: GuestFd, expected: Option<ObjectHandle>, buffer: SharedBufferSequence },
        /// Writes up to `buffer.length() / GUEST_ENTRY_SIZE` encoded `GuestEntry`s of the
        /// queue's enabled entries whose readiness the guest decides that the caller added, in ID
        /// order from the first after `after`, or if `None`, after the caller's last claim,
        /// wrapping around. Entries whose targets closed are removed instead.
        EpollListGuest {
            queue: GuestFd,
            expected: Option<ObjectHandle>,
            after: Option<u64>,
            buffer: SharedBufferSequence,
        },
        /// Claims the report of an entry whose readiness the guest decides, as listed at
        /// `revision`, atomically with other claims. With no edge, validate the snapshot
        /// without consuming the event or advancing the cursor.
        ///
        /// The claim fails if the entry was removed, disabled, revised, or its target closed
        /// since. Otherwise a one-shot entry is disabled until modified, and an edge-triggered
        /// entry is claimed only if `edge`, a value the guest changes once the entry may be
        /// ready again, differs from the edge it was last claimed at, which it records,
        /// revising the entry. A level-triggered entry is always claimed.
        EpollClaimGuest {
            queue: GuestFd,
            expected: Option<ObjectHandle>,
            id: u64,
            revision: u64,
            edge: Option<u64>,
        },
        Socket { socket: SocketTarget, operation: FdSocketOperation },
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
        /// A blocking read retains the open file until `CancelIo`; other requests return no ID.
        SignalMask { mask: u64, retry: Option<u64> },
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
        ///
        /// `guest_entries` counts the queue's enabled entries whose readiness the guest decides
        /// that the caller added, which `EpollListGuest` lists. `guest_turn` reports that the
        /// take left the queue's ready entries for a later take so that the caller reports those
        /// entries first: while both kinds may be ready, the caller's takes alternate which kind goes first.
        EpollReady { object: ObjectHandle, count: u32, guest_entries: u32, guest_turn: bool },
        /// Number of `GuestEntry` records written to the shared buffer.
        EpollGuestEntries(u32),
        /// Whether `EpollClaimGuest` claimed the entry.
        EpollClaimed(bool),
        SocketWouldBlock { object: ObjectHandle, retry: u64, timeout: Option<Duration>, interest: ReadinessFlags },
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
        /// The eventfd is pinned without applying any bytes from the vector write.
        EventWords(u64),
        Fault,
        /// The peer is closed, and Linux delivers SIGPIPE unless suppressed.
        WriteClosed,
        SocketType(SocketType),
        SocketFamily(SocketFamily),
        SocketValue(u32),
        NoPeerCredentials,
        /// An IPv4 stream consumed bytes without copying them for MSG_TRUNC.
        Discarded(u32),
        ContinueDiscarded { retry: u64, transferred: u32 },
        /// The shim's flock retry must still refer to the open file that was blocked.
        LockBlocked(ObjectHandle),
        /// File data with the identity to check on a succeeding read window or when mapping.
        FileRead { count: u32, object: ObjectHandle, more: bool },
        /// The broker consumed only a prefix of a staged filesystem write window.
        WriteRemainder { retry: u64, transferred: u32 },
    }
}
