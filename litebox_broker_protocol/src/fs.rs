// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Broker fs requests, responses, and ABI-neutral values.

use alloc::string::String;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use bitflags::bitflags;
use thiserror::Error;

use crate::authority::Principal;
use crate::fd::GuestFd;
use crate::shared_buffer::{SHARED_BUFFER_SLOT_SIZE, SharedBufferSequence};
use crate::wire::{Decoder, Encoder, Wire, WireError};
use crate::{ObjectHandle, ProcessId};

/// Maximum number of shared-buffer slots used by one file read or write.
pub const MAX_FILE_TRANSFER_SLOT_COUNT: u32 = 16;

/// Maximum bytes transferred by one logical file read or write.
pub const MAX_FILE_TRANSFER_SIZE: u32 = SHARED_BUFFER_SLOT_SIZE * MAX_FILE_TRANSFER_SLOT_COUNT;

/// Largest position of a broker-owned open file. A seek may move past the end of a file, but not
/// past this position.
pub const MAX_FILE_POSITION: u64 = i64::MAX.cast_unsigned();

const _: () =
    assert!(MAX_FILE_TRANSFER_SLOT_COUNT <= crate::shared_buffer::SHARED_BUFFER_SLOT_COUNT);
const _: () = assert!(
    MAX_FILE_TRANSFER_SLOT_COUNT as usize <= crate::shared_buffer::MAX_SHARED_BUFFER_SEQUENCE_SLOTS
);

bitflags! {
    /// Rights on a file-system object. Which apply depends on the object's kind.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct Rights: u32 {
        /// Read a file's data.
        const READ             = 1 << 0;
        /// Write a file's data.
        const WRITE            = 1 << 1;
        /// Execute a file.
        const EXECUTE          = 1 << 2;
        /// List a directory's entries.
        const LIST             = 1 << 3;
        /// Add an entry to a directory.
        const ADD_ENTRY        = 1 << 4;
        /// Remove any entry from a directory.
        const DELETE_CHILD     = 1 << 5;
        /// Search a directory: look up a name in it.
        const TRAVERSE         = 1 << 6;
        /// Move a directory to a new parent, which changes its `..` entry.
        const REPARENT         = 1 << 7;
        /// Set both of an object's times to now. Granted wherever [`Self::WRITE_ATTRIBUTES`] is.
        const TOUCH            = 1 << 8;
        /// Set an object's times to any value.
        const WRITE_ATTRIBUTES = 1 << 9;
        /// Change an object's access.
        const WRITE_SECURITY   = 1 << 10;
    }
}

wire_enum! {
    /// File object kind.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum FileType {
        /// Regular file.
        RegularFile,
        /// Directory.
        Directory,
        /// Character device.
        CharacterDevice,
        /// Symbolic link.
        SymbolicLink,
        /// Anonymous inode with no file-type mode bits.
        AnonymousInode,
        /// FIFO (including an anonymous pipe).
        Fifo,
        /// Socket.
        Socket,
    }
}

wire_struct! {
    /// Device and inode identity.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct FileNodeInfo {
        /// Device number.
        pub dev: u64,
        /// Inode number.
        pub ino: u64,
        /// Nonzero referenced device number for special files.
        pub rdev: Option<NonZeroU64>,
    }
}

wire_struct! {
    /// A normalized timestamp relative to the Unix epoch.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct FileTimestamp {
        /// Whole seconds since the Unix epoch, possibly negative.
        pub seconds: i64,
        /// Fractional nanoseconds, less than one billion.
        pub nanoseconds: u32,
    }
    validate |value| value.nanoseconds < 1_000_000_000
}

wire_struct! {
    /// Timestamps reported for a fs object.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct FileTimestamps {
        /// Last data access.
        pub accessed: FileTimestamp,
        /// Last data modification.
        pub modified: FileTimestamp,
        /// Last metadata change.
        pub changed: FileTimestamp,
    }
}

wire_enum! {
    /// Update to one fs timestamp.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FileTimeUpdate {
        /// Leave the timestamp unchanged.
        Omit,
        /// Set the timestamp to the filesystem's current time.
        Now,
        /// Set an explicit timestamp.
        Set(FileTimestamp),
    }
}

wire_struct! {
    /// Updates to a fs object's access and modification times.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetFileTimes {
        /// Access time update.
        pub access: FileTimeUpdate,
        /// Modification time update.
        pub modify: FileTimeUpdate,
    }
}

impl SetFileTimes {
    /// Encodes the timestamps followed by a UTF-8 path in one shared-buffer payload.
    #[must_use]
    pub fn encode_path(self, path: &str) -> Vec<u8> {
        encode_with_path(&self, path)
    }

    /// Decodes a timestamp update and its path from the shared buffer.
    pub fn decode_path(bytes: &[u8]) -> Result<(Self, &str), WireError> {
        decode_with_path(bytes)
    }
}

wire_struct! {
    /// Changes to a fs object's owner, group or access; `None` keeps a part.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SecurityDescriptorChange {
        /// New owner, if changed.
        pub owner: Option<Principal>,
        /// New group, if changed.
        pub group: Option<Principal>,
        /// New mode bits, if changed.
        pub access: Option<FileMode>,
    }
}

impl SecurityDescriptorChange {
    /// Encodes the change followed by a UTF-8 path in one shared-buffer payload.
    #[must_use]
    pub fn encode_path(self, path: &str) -> Vec<u8> {
        encode_with_path(&self, path)
    }

    /// Decodes a security descriptor change and its path from the shared buffer.
    pub fn decode_path(bytes: &[u8]) -> Result<(Self, &str), WireError> {
        decode_with_path(bytes)
    }
}

/// Encodes `value` followed by a UTF-8 path in one shared-buffer payload.
fn encode_with_path(value: &impl Wire, path: &str) -> Vec<u8> {
    let mut encoder = Encoder::default();
    value.encode(&mut encoder);
    encoder.bytes.extend_from_slice(path.as_bytes());
    encoder.bytes
}

/// Decodes a value and the UTF-8 path after it from the shared buffer.
fn decode_with_path<T: Wire>(bytes: &[u8]) -> Result<(T, &str), WireError> {
    let mut decoder = Decoder::new(bytes);
    let value = T::decode(&mut decoder)?;
    let path = core::str::from_utf8(decoder.remaining()).map_err(|_| WireError::InvalidTag)?;
    Ok((value, path))
}

wire_struct! {
    /// Status returned for a fs object.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FileStatus {
        /// Object kind.
        pub file_type: FileType,
        /// Permission and special mode bits, excluding object-type bits.
        pub mode: FileMode,
        /// Object size in bytes.
        pub size: u64,
        /// Owner.
        pub owner: Principal,
        /// Group.
        pub group: Principal,
        /// Device and inode identity.
        pub node_info: FileNodeInfo,
        /// Preferred fs I/O block size.
        pub blksize: u64,
        /// Timestamps, when the backing fs provides them.
        pub times: Option<FileTimestamps>,
    }
}

/// One directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDirectoryEntry {
    /// Entry name.
    pub name: String,
    /// Entry kind.
    pub file_type: FileType,
    /// Optional device and inode identity.
    pub ino_info: Option<FileNodeInfo>,
}

wire_enum! {
    /// File operation failure that is meaningful to the guest ABI.
    #[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum FileError {
        #[error("requested access is not allowed")]
        AccessNotAllowed,
        #[error("parent directory does not allow writes")]
        NoWritePermissions,
        #[error("fs is read-only")]
        ReadOnlyFs,
        #[error("object already exists")]
        AlreadyExists,
        #[error("I/O error")]
        Io,
        #[error("no such file or directory")]
        NoSuchFileOrDirectory,
        #[error("directory search permission was denied")]
        NoSearchPermissions,
        #[error("invalid pathname")]
        InvalidPathname,
        #[error("a pathname component is missing")]
        MissingComponent,
        #[error("a pathname component is not a directory")]
        ComponentNotDirectory,
        #[error("object is not a file")]
        NotFile,
        #[error("object was not opened for reading")]
        NotForReading,
        #[error("object was not opened for writing")]
        NotForWriting,
        #[error("invalid file offset")]
        InvalidOffset,
        #[error("object is not seekable")]
        NonSeekable,
        #[error("object is a directory")]
        IsDirectory,
        #[error("object is a terminal device")]
        IsTerminalDevice,
        #[error("caller does not own the object")]
        NotOwner,
        #[error("object is not a directory")]
        NotDirectory,
        #[error("object is busy")]
        Busy,
        #[error("directory is not empty")]
        NotEmpty,
        #[error("operation is not permitted on an O_PATH file descriptor")]
        PathOnly,
        #[error("object is not a terminal")]
        NotTerminal,
        #[error("terminal control is invalid or unsupported")]
        InvalidTerminalControl,
        #[error("too many symbolic links encountered")]
        TooManySymlinks,
        #[error("no such device or address")]
        NoSuchDevice,
        #[error("no space is left on the device")]
        NoSpace,
        #[error("operation is not supported")]
        NotSupported,
        #[error("paths are on different filesystems")]
        CrossDevice,
        #[error("invalid argument")]
        InvalidArgument,
        #[error("invalid descriptor")]
        BadDescriptor,
        #[error("disk quota exceeded")]
        QuotaExceeded,
        #[error("the operation was interrupted")]
        Interrupted,
        #[error("the object does not support synchronization to storage")]
        NotSyncable,
    }
}

wire_enum! {
    /// Seek origin.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FileSeekWhence {
        /// Offset from the beginning of the file.
        RelativeToBeginning,
        /// Offset from the file's current position.
        RelativeToCurrentOffset,
        /// Offset from the end of the file.
        RelativeToEnd,
    }
}

wire_enum! {
    /// Access mode requested when opening a fs object.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub enum FileAccessMode {
        /// Open for reading.
        ReadOnly,
        /// Open for writing.
        WriteOnly,
        /// Open for reading and writing.
        ReadWrite,
    }
}

bitflags! {
    /// ABI-neutral fs permission and special mode bits.
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub struct FileMode: u16 {
        /// User (file owner) has read, write, and execute permission.
        const RWXU = 0o00700;
        /// User has read permission.
        const RUSR = 0o00400;
        /// User has write permission.
        const WUSR = 0o00200;
        /// User has execute permission.
        const XUSR = 0o00100;
        /// Group has read, write, and execute permission.
        const RWXG = 0o00070;
        /// Group has read permission.
        const RGRP = 0o00040;
        /// Group has write permission.
        const WGRP = 0o00020;
        /// Group has execute permission.
        const XGRP = 0o00010;
        /// Others have read, write, and execute permission.
        const RWXO = 0o00007;
        /// Others have read permission.
        const ROTH = 0o00004;
        /// Others have write permission.
        const WOTH = 0o00002;
        /// Others have execute permission.
        const XOTH = 0o00001;
        /// Set-user-ID bit.
        const SUID = 0o0004000;
        /// Set-group-ID bit.
        const SGID = 0o0002000;
        /// Sticky bit.
        const SVTX = 0o0001000;
        /// Every permission and special mode bit this protocol version defines.
        const SUPPORTED = 0o0007777;
    }
}

impl FileMode {
    /// Creates a mode from wider mode bits, discarding bits not defined by this protocol.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "masking with u16-backed supported bits guarantees the result fits in u16"
    )]
    pub fn from_u32_bits_truncate(bits: u32) -> Self {
        let bits = (bits & u32::from(Self::SUPPORTED.bits())) as u16;
        Self::from_bits_retain(bits)
    }
}

/// ABI-neutral fs open flags.
///
/// These values are intentionally independent of target-specific `O_*` bit
/// assignments.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileOpenFlags(u16);

impl FileOpenFlags {
    /// No open flags.
    pub const NONE: Self = Self(0);
    /// Create the object when it does not exist.
    pub const CREATE: Self = Self(1 << 0);
    /// Truncate an existing regular file.
    pub const TRUNCATE: Self = Self(1 << 1);
    /// Do not assign a controlling terminal.
    pub const NO_CONTROLLING_TERMINAL: Self = Self(1 << 2);
    /// Require creation to fail when the object already exists.
    pub const EXCLUSIVE: Self = Self(1 << 3);
    /// Require the opened object to be a directory.
    pub const DIRECTORY: Self = Self(1 << 4);
    /// Request nonblocking operation.
    pub const NONBLOCKING: Self = Self(1 << 5);
    /// Allow large-file operation.
    pub const LARGE_FILE: Self = Self(1 << 6);
    /// Do not follow the final symbolic link.
    pub const NO_FOLLOW: Self = Self(1 << 7);
    /// Append writes to the end of the file.
    pub const APPEND: Self = Self(1 << 8);
    /// Open only for path-based operations.
    pub const PATH: Self = Self(1 << 9);
    /// Every open flag this protocol version defines.
    pub const SUPPORTED: Self = Self(
        Self::CREATE.0
            | Self::TRUNCATE.0
            | Self::NO_CONTROLLING_TERMINAL.0
            | Self::EXCLUSIVE.0
            | Self::DIRECTORY.0
            | Self::NONBLOCKING.0
            | Self::LARGE_FILE.0
            | Self::NO_FOLLOW.0
            | Self::APPEND.0
            | Self::PATH.0,
    );
    /// Status flags that [`SetStatusFlagsRequest`] can change after open.
    pub const STATUS: Self = Self(Self::NONBLOCKING.0 | Self::APPEND.0);

    /// Creates flags when every bit is defined by this protocol version.
    #[must_use]
    pub const fn from_bits(bits: u16) -> Option<Self> {
        if bits & !Self::SUPPORTED.0 == 0 {
            Some(Self(bits))
        } else {
            None
        }
    }

    /// Returns the stable protocol bits.
    #[must_use]
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns whether all flags in `other` are present.
    #[must_use]
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns the union of two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl core::ops::BitOr for FileOpenFlags {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        Self(self.0 | rhs.0)
    }
}

wire_struct! {
    /// Access mode and status flags of an open object.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FileStatusFlags {
        /// Access mode the object was opened with.
        pub access: FileAccessMode,
        /// Status flags within [`FileOpenFlags::STATUS`], plus [`FileOpenFlags::PATH`] for an object
        /// opened only for path-based operations.
        pub flags: FileOpenFlags,
    }
}

wire_struct! {
    /// Changes status flags of an open object, which every reference to the object shares.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetStatusFlagsRequest {
        /// Broker object handle.
        pub handle: ObjectHandle,
        /// Status flags to change, within [`FileOpenFlags::STATUS`].
        pub mask: FileOpenFlags,
        /// New values of the flags in `mask`; flags outside `mask` are ignored.
        pub flags: FileOpenFlags,
    }
}

wire_enum! {
    /// Explicit starting point of a filesystem path walk.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub enum PathAnchor {
        /// An absolute path, with no directory operand.
        #[default]
        None,
        /// A live directory reference owned by the caller.
        Object(ObjectHandle),
        /// The caller's or its pending child's working directory.
        Cwd {
            /// Selects the pending child instead of the caller.
            pending_child: Option<ProcessId>,
        },
        /// A directory descriptor in the caller's table.
        Fd(GuestFd),
        /// A directory descriptor in the pending child's table.
        PendingFd { child: ProcessId, fd: GuestFd },
        /// An absolute path whose process-relative entries use the pending child.
        PendingRoot(ProcessId),
    }
}

impl From<Option<ObjectHandle>> for PathAnchor {
    fn from(dir: Option<ObjectHandle>) -> Self {
        dir.map_or(Self::None, Self::Object)
    }
}

wire_struct! {
    /// Opens or creates a fs object.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct OpenFileRequest {
        /// Explicit path anchor.
        pub dir: PathAnchor,
        /// Shared-buffer region containing one UTF-8 path.
        pub path: SharedBufferSequence,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
        /// Requested access mode.
        pub access: FileAccessMode,
        /// Open flags.
        pub flags: FileOpenFlags,
        /// Creation mode.
        pub mode: FileMode,
    }
}

wire_struct! {
    /// Successful open response.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct OpenFileResponse {
        /// Broker-owned file handle.
        pub handle: ObjectHandle,
    }
}

wire_struct! {
    /// Reads from an open file.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReadFileRequest {
        /// Broker-owned file handle.
        pub handle: ObjectHandle,
        /// Shared-buffer destination sequence.
        pub buffer: SharedBufferSequence,
        /// Explicit offset, or `None` to use and update the shared position.
        pub offset: Option<u64>,
    }
}

wire_struct! {
    /// Successful read response.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReadFileResponse {
        /// Number of bytes read.
        pub read: u32,
    }
}

wire_struct! {
    /// Writes to an open file.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WriteFileRequest {
        /// Broker-owned file handle.
        pub handle: ObjectHandle,
        /// Shared-buffer source sequence.
        pub buffer: SharedBufferSequence,
        /// Explicit offset, or `None` to use and update the shared position.
        pub offset: Option<u64>,
    }
}

wire_struct! {
    /// Successful write response.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct WriteFileResponse {
        /// Number of bytes written.
        pub written: u32,
    }
}

wire_struct! {
    /// Repositions an open file.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SeekFileRequest {
        /// Broker-owned file handle.
        pub handle: ObjectHandle,
        /// Signed offset relative to `whence`.
        pub offset: i64,
        /// Seek origin.
        pub whence: FileSeekWhence,
    }
}

wire_struct! {
    /// Successful seek response.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SeekFileResponse {
        /// Resulting absolute position.
        pub offset: u64,
    }
}

wire_struct! {
    /// Successful map response.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MapFileResponse {
        /// Names the file's shared memory, the same for every caller that maps the file, so that
        /// futexes in it span every process mapping it.
        pub memory: crate::shared_futex::SharedMemoryId,
        /// Tag of the out-of-band delivery of the object.
        pub token: u64,
        /// Whether the delivered object may be mapped writable.
        pub writable: bool,
    }
}

wire_enum! {
    /// Advisory lock operation for an open file.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FileLockOperation {
        /// Acquire a shared lock.
        Shared,
        /// Acquire an exclusive lock.
        Exclusive,
        /// Release the lock.
        Unlock,
    }
}

wire_struct! {
    /// Space available for guest records, each rounded up to `alignment` bytes.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DirectoryRecordBudget {
        /// Maximum bytes that can be written to the guest.
        pub capacity: u32,
        /// Bytes other than the name itself, including any name terminator.
        pub fixed: u16,
        /// Power-of-two record alignment in bytes.
        pub alignment: u16,
    }
    validate |b| b.fixed != 0 && b.alignment.is_power_of_two()
}

impl DirectoryRecordBudget {
    /// Size of a guest record, or `None` for an invalid layout or unrepresentable size.
    #[must_use]
    pub fn record_size(self, name_len: usize) -> Option<usize> {
        if self.fixed == 0 || !self.alignment.is_power_of_two() {
            return None;
        }
        name_len
            .checked_add(usize::from(self.fixed))?
            .checked_next_multiple_of(usize::from(self.alignment))
    }
}

wire_struct! {
    /// Reads one bounded page of directory entries into a shared-buffer region.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReadDirectoryRequest {
        /// Broker-owned directory handle.
        pub handle: ObjectHandle,
        /// Shared-buffer destination for encoded entries.
        pub buffer: SharedBufferSequence,
        /// Start listing at this index, without changing the open directory's cursor.
        pub start: u64,
    }
}

wire_struct! {
    /// Successful directory-read response.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReadDirectoryResponse {
        /// Encoded payload length.
        pub length: u32,
        /// Directory position before the first returned entry.
        ///
        /// In cursor mode this is the count of entries the cursor has already returned. After
        /// deletions it can differ from the index where the read actually resumed, which is just
        /// past the last returned name (`directory_after_name`).
        pub first_index: u64,
        /// Entry index for the next stateless listing request, or `None` for EOF or cursor reads.
        pub next_index: Option<u64>,
    }
}

wire_struct! {
    /// Reads status by path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct PathFileStatusRequest {
        /// Explicit path anchor.
        pub dir: PathAnchor,
        /// Shared-buffer region containing one UTF-8 path.
        pub path: SharedBufferSequence,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
        /// Whether a final symbolic link is followed rather than described itself.
        pub follow_symlinks: bool,
    }
}

wire_struct! {
    /// Changes access and modification times by open handle.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetTimesFileRequest {
        /// Broker-owned file handle.
        pub handle: ObjectHandle,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
        /// Requested timestamp updates.
        pub times: SetFileTimes,
    }
}

wire_struct! {
    /// Creates a symbolic link by path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SymlinkFileRequest {
        /// Explicit link path anchor.
        pub dir: PathAnchor,
        /// Shared-buffer region containing the UTF-8 linkpath followed by the target verbatim.
        pub buffer: SharedBufferSequence,
        /// Length of the linkpath at the start of `buffer`; the remaining bytes are the target.
        pub path_length: u32,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
    }
}

wire_struct! {
    /// Reads the target of a symbolic link by path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ReadLinkFileRequest {
        /// Explicit path anchor.
        pub dir: PathAnchor,
        /// Shared-buffer region whose first `path_length` bytes hold one UTF-8 path; the
        /// broker replaces its contents with the link's target.
        pub buffer: SharedBufferSequence,
        /// Length of the path at the start of `buffer`.
        pub path_length: u32,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
    }
}

wire_struct! {
    /// Successful response carrying a path written to the request's shared buffer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct FilePathResponse {
        /// Length of the path written to the start of the request buffer.
        pub length: u32,
    }
}

wire_struct! {
    /// Reads status by open handle.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct HandleFileStatusRequest {
        /// Broker-owned file handle.
        pub handle: ObjectHandle,
    }
}

wire_struct! {
    /// Reads the current physical absolute path of a directory (or, where the backend cannot
    /// name it, the name it was opened by), or a file's opened name, placed under the current
    /// name of the directory it was opened relative to. A removed directory fails with
    /// [`FileError::NoSuchFileOrDirectory`].
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct HandleFilePathRequest {
        /// Broker-owned file handle.
        pub handle: ObjectHandle,
        /// Shared-buffer region the broker writes the absolute path to.
        pub buffer: SharedBufferSequence,
    }
}

wire_struct! {
    /// Changes an object's owner, group or access by path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SetSecurityDescriptorFileRequest {
        /// Explicit path anchor.
        pub dir: PathAnchor,
        /// Shared-buffer region containing the change followed by the path (see
        /// [`SecurityDescriptorChange::encode_path`]).
        pub path: SharedBufferSequence,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
        /// Whether a final symbolic link is followed rather than changed itself.
        pub follow_symlinks: bool,
    }
}

wire_struct! {
    /// Checks whether a subject holds rights on an object.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct CheckAccessFileRequest {
        /// Explicit path anchor, or the held object itself with an empty path.
        pub dir: PathAnchor,
        /// Shared-buffer region containing a UTF-8 path; empty names the anchor itself.
        pub path: SharedBufferSequence,
        /// Registered subject whose access is checked, for the walk and the final object.
        pub subject: ObjectHandle,
        /// Whether a final symbolic link is followed rather than checked itself.
        pub follow_symlinks: bool,
        /// Rights checked, chosen by the kind of the object found.
        pub rights: AccessMasks,
    }
}

wire_struct! {
    /// Rights a [`CheckAccessFileRequest`] checks, chosen by the kind of the object it names.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct AccessMasks {
        /// Rights checked on a regular file.
        pub file: Rights,
        /// Rights checked on a directory.
        pub directory: Rights,
        /// Rights checked on any other object, as on a file.
        pub other: Rights,
    }
}

wire_struct! {
    /// Removes a file by path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct UnlinkFileRequest {
        /// Explicit path anchor.
        pub dir: PathAnchor,
        /// Shared-buffer region containing one UTF-8 path.
        pub path: SharedBufferSequence,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
    }
}

wire_struct! {
    /// Renames a file or directory by path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RenameFileRequest {
        /// Explicit old path anchor.
        pub old_dir: PathAnchor,
        /// Explicit new path anchor.
        pub new_dir: PathAnchor,
        /// Shared-buffer region containing the old UTF-8 path followed by the new path.
        pub paths: SharedBufferSequence,
        /// Length of the old path at the start of `paths`.
        pub old_path_length: u32,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
    }
}

wire_struct! {
    /// Creates a directory by path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MkdirFileRequest {
        /// Explicit path anchor.
        pub dir: PathAnchor,
        /// Shared-buffer region containing one UTF-8 path.
        pub path: SharedBufferSequence,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
        /// New directory mode.
        pub mode: FileMode,
    }
}

wire_enum! {
    /// What a [`MountFileRequest`] mounts.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum MountOperation {
        /// A fresh tmpfs, as Linux's `mount(NULL, target, "tmpfs", 0, NULL)`.
        InMem,
        /// The source directory, as Linux's `mount(source, target, NULL, MS_BIND, NULL)`.
        Bind,
        /// The mount whose root is the source, as Linux's
        /// `mount(source, target, NULL, MS_MOVE, NULL)`.
        Move,
    }
}

wire_struct! {
    /// Mounts at an absolute directory path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MountFileRequest {
        /// Shared-buffer region containing the absolute source UTF-8 path, for a bind or a move,
        /// followed by the absolute target path.
        pub paths: SharedBufferSequence,
        /// Length of the source path at the start of `paths`; zero for a tmpfs.
        pub source_path_length: u32,
        pub operation: MountOperation,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
    }
}

wire_struct! {
    /// Removes a directory by path.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RmdirFileRequest {
        /// Explicit path anchor.
        pub dir: PathAnchor,
        /// Shared-buffer region containing one UTF-8 path.
        pub path: SharedBufferSequence,
        /// Registered subject the request acts as.
        pub subject: ObjectHandle,
    }
}

/// Error while encoding or decoding a shared directory payload.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum DirectoryPayloadError {
    #[error("directory payload is malformed")]
    Malformed,
    #[error("directory payload exceeds one fs transfer")]
    TooLarge,
}

/// Error while processing a directory payload for an fs transfer.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectoryTransferError {
    #[error(transparent)]
    Payload(#[from] DirectoryPayloadError),
    #[error("directory payload allocation failed")]
    OutOfMemory,
}

impl DirectoryTransferError {
    fn into_payload_error(self) -> DirectoryPayloadError {
        match self {
            Self::Payload(error) => error,
            Self::OutOfMemory => DirectoryPayloadError::TooLarge,
        }
    }
}

/// Encodes directory entries for one fs shared-buffer transfer.
///
/// Allocation failures are reported as [`DirectoryPayloadError::TooLarge`] for
/// compatibility with the original codec API.
pub fn encode_directory_entries(
    entries: &[FileDirectoryEntry],
) -> Result<Vec<u8>, DirectoryPayloadError> {
    let (payload, next_index) =
        encode_directory_entries_chunk(entries, 0, MAX_FILE_TRANSFER_SIZE as usize)
            .map_err(DirectoryTransferError::into_payload_error)?;
    if next_index.is_some() {
        return Err(DirectoryPayloadError::TooLarge);
    }
    Ok(payload)
}

/// Encodes one directory-entry chunk no longer than `maximum_length`.
///
/// `start_index` and the returned continuation index count entries, not bytes.
pub fn encode_directory_entries_chunk(
    entries: &[FileDirectoryEntry],
    start_index: usize,
    maximum_length: usize,
) -> Result<(Vec<u8>, Option<u64>), DirectoryTransferError> {
    let (end_index, encoded_length) =
        directory_entries_chunk_end(entries, start_index, maximum_length)?;
    let mut output = Vec::new();
    output
        .try_reserve_exact(encoded_length)
        .map_err(|_| DirectoryTransferError::OutOfMemory)?;
    output.extend_from_slice(&0u32.to_le_bytes());
    for entry in &entries[start_index..end_index] {
        encode_directory_entry(&mut output, entry)?;
    }
    let count =
        u32::try_from(end_index - start_index).map_err(|_| DirectoryPayloadError::TooLarge)?;
    output[..size_of::<u32>()].copy_from_slice(&count.to_le_bytes());
    let next_index = if end_index == entries.len() {
        None
    } else {
        Some(u64::try_from(end_index).map_err(|_| DirectoryPayloadError::TooLarge)?)
    };
    Ok((output, next_index))
}

/// Decodes directory entries from one fs shared-buffer transfer.
///
/// Allocation failures are reported as [`DirectoryPayloadError::TooLarge`] for
/// compatibility with the original codec API.
pub fn decode_directory_entries(
    payload: &[u8],
) -> Result<Vec<FileDirectoryEntry>, DirectoryPayloadError> {
    try_decode_directory_entries(payload).map_err(DirectoryTransferError::into_payload_error)
}

/// Decodes directory entries while distinguishing allocation failure.
pub fn try_decode_directory_entries(
    payload: &[u8],
) -> Result<Vec<FileDirectoryEntry>, DirectoryTransferError> {
    const MINIMUM_ENTRY_LENGTH: usize = size_of::<u32>() + 2;

    if payload.len() > MAX_FILE_TRANSFER_SIZE as usize {
        return Err(DirectoryPayloadError::TooLarge.into());
    }
    let mut decoder = DirectoryPayloadDecoder { payload, offset: 0 };
    let count = decoder.u32()? as usize;
    if count > (decoder.payload.len() - decoder.offset) / MINIMUM_ENTRY_LENGTH {
        return Err(DirectoryPayloadError::Malformed.into());
    }
    let mut entries = Vec::new();
    entries
        .try_reserve_exact(count)
        .map_err(|_| DirectoryTransferError::OutOfMemory)?;
    for _ in 0..count {
        let name_len = decoder.u32()? as usize;
        let encoded_name = core::str::from_utf8(decoder.take(name_len)?)
            .map_err(|_| DirectoryPayloadError::Malformed)?;
        let mut name = String::new();
        name.try_reserve_exact(encoded_name.len())
            .map_err(|_| DirectoryTransferError::OutOfMemory)?;
        name.push_str(encoded_name);
        let file_type =
            file_type_from_raw(decoder.u8()?).ok_or(DirectoryPayloadError::Malformed)?;
        let ino_info = match decoder.u8()? {
            0 => None,
            1 => {
                let dev = decoder.u64()?;
                let ino = decoder.u64()?;
                let rdev = match decoder.u8()? {
                    0 => None,
                    1 => Some(
                        NonZeroU64::new(decoder.u64()?).ok_or(DirectoryPayloadError::Malformed)?,
                    ),
                    _ => return Err(DirectoryPayloadError::Malformed.into()),
                };
                Some(FileNodeInfo { dev, ino, rdev })
            }
            _ => return Err(DirectoryPayloadError::Malformed.into()),
        };
        entries.push(FileDirectoryEntry {
            name,
            file_type,
            ino_info,
        });
    }
    if decoder.offset != payload.len() {
        return Err(DirectoryPayloadError::Malformed.into());
    }
    Ok(entries)
}

pub(crate) const fn file_type_raw(file_type: FileType) -> u8 {
    match file_type {
        FileType::RegularFile => 0,
        FileType::Directory => 1,
        FileType::CharacterDevice => 2,
        FileType::SymbolicLink => 3,
        FileType::AnonymousInode => 4,
        FileType::Fifo => 5,
        FileType::Socket => 6,
    }
}

pub(crate) const fn file_type_from_raw(raw: u8) -> Option<FileType> {
    match raw {
        0 => Some(FileType::RegularFile),
        1 => Some(FileType::Directory),
        2 => Some(FileType::CharacterDevice),
        3 => Some(FileType::SymbolicLink),
        4 => Some(FileType::AnonymousInode),
        5 => Some(FileType::Fifo),
        6 => Some(FileType::Socket),
        _ => None,
    }
}

fn encoded_directory_entry_length(
    entry: &FileDirectoryEntry,
) -> Result<usize, DirectoryPayloadError> {
    let _ = u32::try_from(entry.name.len()).map_err(|_| DirectoryPayloadError::TooLarge)?;
    size_of::<u32>()
        .checked_add(entry.name.len())
        .and_then(|length| length.checked_add(2))
        .and_then(|length| {
            entry.ino_info.map_or(Some(length), |node_info| {
                length
                    .checked_add(size_of::<u64>() * 2 + 1)
                    .and_then(|length| {
                        node_info
                            .rdev
                            .map_or(Some(length), |_| length.checked_add(size_of::<u64>()))
                    })
            })
        })
        .ok_or(DirectoryPayloadError::TooLarge)
}

fn directory_entries_chunk_end(
    entries: &[FileDirectoryEntry],
    start_index: usize,
    maximum_length: usize,
) -> Result<(usize, usize), DirectoryPayloadError> {
    if start_index > entries.len()
        || !(size_of::<u32>()..=MAX_FILE_TRANSFER_SIZE as usize).contains(&maximum_length)
    {
        return Err(DirectoryPayloadError::TooLarge);
    }
    let mut encoded_length = size_of::<u32>();
    let mut end_index = start_index;
    while let Some(entry) = entries.get(end_index) {
        encoded_length = encoded_length
            .checked_add(encoded_directory_entry_length(entry)?)
            .ok_or(DirectoryPayloadError::TooLarge)?;
        if encoded_length > maximum_length {
            if end_index == start_index {
                return Err(DirectoryPayloadError::TooLarge);
            }
            encoded_length -= encoded_directory_entry_length(entry)?;
            break;
        }
        end_index += 1;
    }
    Ok((end_index, encoded_length))
}

fn encode_directory_entry(
    output: &mut Vec<u8>,
    entry: &FileDirectoryEntry,
) -> Result<(), DirectoryPayloadError> {
    let name = entry.name.as_bytes();
    let name_len = u32::try_from(name.len()).map_err(|_| DirectoryPayloadError::TooLarge)?;
    output.extend_from_slice(&name_len.to_le_bytes());
    output.extend_from_slice(name);
    output.push(file_type_raw(entry.file_type));
    match entry.ino_info {
        Some(node_info) => {
            output.push(1);
            output.extend_from_slice(&node_info.dev.to_le_bytes());
            output.extend_from_slice(&node_info.ino.to_le_bytes());
            match node_info.rdev {
                Some(rdev) => {
                    output.push(1);
                    output.extend_from_slice(&rdev.get().to_le_bytes());
                }
                None => output.push(0),
            }
        }
        None => output.push(0),
    }
    Ok(())
}

struct DirectoryPayloadDecoder<'a> {
    payload: &'a [u8],
    offset: usize,
}

impl<'a> DirectoryPayloadDecoder<'a> {
    fn u8(&mut self) -> Result<u8, DirectoryPayloadError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, DirectoryPayloadError> {
        let bytes = self.take(4)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, DirectoryPayloadError> {
        let bytes = self.take(8)?;
        Ok(u64::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DirectoryPayloadError> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(DirectoryPayloadError::Malformed)?;
        let bytes = self
            .payload
            .get(self.offset..end)
            .ok_or(DirectoryPayloadError::Malformed)?;
        self.offset = end;
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[test]
    fn directory_payload_round_trips_all_entry_shapes() {
        let entries = vec![
            FileDirectoryEntry {
                name: ".".into(),
                file_type: FileType::Directory,
                ino_info: None,
            },
            FileDirectoryEntry {
                name: "regular".into(),
                file_type: FileType::RegularFile,
                ino_info: Some(FileNodeInfo {
                    dev: 2,
                    ino: 3,
                    rdev: None,
                }),
            },
            FileDirectoryEntry {
                name: "device".into(),
                file_type: FileType::CharacterDevice,
                ino_info: Some(FileNodeInfo {
                    dev: 5,
                    ino: 7,
                    rdev: NonZeroU64::new(11),
                }),
            },
            FileDirectoryEntry {
                name: "link".into(),
                file_type: FileType::SymbolicLink,
                ino_info: None,
            },
        ];

        let payload = encode_directory_entries(&entries).unwrap();
        assert_eq!(decode_directory_entries(&payload).unwrap(), entries);
    }

    #[test]
    fn directory_payload_chunks_use_entry_indexes() {
        let entries = [
            FileDirectoryEntry {
                name: "first".into(),
                file_type: FileType::RegularFile,
                ino_info: None,
            },
            FileDirectoryEntry {
                name: "second".into(),
                file_type: FileType::Directory,
                ino_info: None,
            },
            FileDirectoryEntry {
                name: "third".into(),
                file_type: FileType::CharacterDevice,
                ino_info: None,
            },
        ];
        let first_two_length = encode_directory_entries(&entries[..2]).unwrap().len();

        let (first, next_index) =
            encode_directory_entries_chunk(&entries, 0, first_two_length).unwrap();
        assert_eq!(decode_directory_entries(&first).unwrap(), entries[..2]);
        assert_eq!(next_index, Some(2));

        let (last, next_index) =
            encode_directory_entries_chunk(&entries, 2, first_two_length).unwrap();
        assert_eq!(decode_directory_entries(&last).unwrap(), entries[2..]);
        assert_eq!(next_index, None);
    }

    #[test]
    fn directory_payload_rejects_malformed_data() {
        assert_eq!(
            decode_directory_entries(&u32::MAX.to_le_bytes()),
            Err(DirectoryPayloadError::Malformed)
        );

        let valid = encode_directory_entries(&[FileDirectoryEntry {
            name: "entry".into(),
            file_type: FileType::RegularFile,
            ino_info: None,
        }])
        .unwrap();

        for length in 0..valid.len() {
            assert_eq!(
                decode_directory_entries(&valid[..length]),
                Err(DirectoryPayloadError::Malformed)
            );
        }

        let mut trailing = valid.clone();
        trailing.push(0);
        assert_eq!(
            decode_directory_entries(&trailing),
            Err(DirectoryPayloadError::Malformed)
        );

        let mut invalid_utf8 = valid;
        invalid_utf8[8] = 0xff;
        assert_eq!(
            decode_directory_entries(&invalid_utf8),
            Err(DirectoryPayloadError::Malformed)
        );
    }

    #[test]
    fn directory_payload_is_bounded_by_one_transfer() {
        const ENTRY_OVERHEAD: usize = size_of::<u32>() + 2;
        let maximum_name_length =
            MAX_FILE_TRANSFER_SIZE as usize - size_of::<u32>() - ENTRY_OVERHEAD;
        let maximum_entry = FileDirectoryEntry {
            name: "x".repeat(maximum_name_length),
            file_type: FileType::RegularFile,
            ino_info: None,
        };
        let payload = encode_directory_entries(core::slice::from_ref(&maximum_entry)).unwrap();
        assert_eq!(payload.len(), MAX_FILE_TRANSFER_SIZE as usize);
        assert_eq!(decode_directory_entries(&payload).unwrap(), [maximum_entry]);

        let oversized_entry = FileDirectoryEntry {
            name: "x".repeat(maximum_name_length + 1),
            file_type: FileType::RegularFile,
            ino_info: None,
        };
        assert_eq!(
            encode_directory_entries(&[oversized_entry]),
            Err(DirectoryPayloadError::TooLarge)
        );

        let mut oversized_payload = payload;
        oversized_payload.push(0);
        assert_eq!(
            decode_directory_entries(&oversized_payload),
            Err(DirectoryPayloadError::TooLarge)
        );
    }
}
