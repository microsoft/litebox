// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Common Linux-y items suitable for LiteBox

#![no_std]
#![allow(non_camel_case_types)]

use core::ffi::{c_char, c_uint};
use core::time::Duration;
use int_enum::IntEnum;
use litebox::utils::{ReinterpretSignedExt as _, ReinterpretUnsignedExt as _, TruncateExt as _};
use litebox_broker_protocol::fs::{FileMode, FileNodeInfo, FileStatus, FileType, FileUser};
use litebox_broker_protocol::terminal::{
    ControlCharacters, GUEST_ATTRIBUTES_LEN, InputFlags, LocalFlags, OutputFlags, TerminalSettings,
    WindowSize,
};
use syscalls::Sysno;
use zerocopy::{FromBytes, Immutable, IntoBytes};

use crate::signal::SigSet;

pub mod errno;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
pub mod hwcap;
pub mod keyctl;
pub mod loader;
pub mod mm;
pub mod program_startup;
pub mod proxy_environment;
pub mod signal;
mod guest_vector_state {
    cfg_if::cfg_if! {
        if #[cfg(target_arch = "x86_64")] {
            pub type Selected = litebox::arch::x86_64::xstate::XsaveArea;
        } else if #[cfg(target_arch = "aarch64")] {
            pub type Selected = litebox::arch::aarch64::vector::VectorArea;
        } else if #[cfg(target_arch = "riscv64")] {
            pub type Selected = litebox::arch::riscv64::fp::FpState;
        } else {
            pub type Selected = ();
        }
    }
}
pub use guest_vector_state::Selected as GuestVectorState;
pub mod vmem;

extern crate alloc;

use litebox::user_pointers::{UserPtr, UserPtrMut};

#[cfg(test)]
mod tests;

/// Host page size in bytes.
#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
pub const HOST_PAGE_SIZE: usize = 4096;

/// Host page size in bytes.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
pub const HOST_PAGE_SIZE: usize = 16384;

// TODO(jayb): Should errno::Errno be publicly re-exported?

/// Page size required by the supported Linux guest ABIs.
pub const PAGE_SIZE: usize = 4096;

pub const STDIN_FILENO: i32 = 0;
pub const STDOUT_FILENO: i32 = 1;
pub const STDERR_FILENO: i32 = 2;

bitflags::bitflags! {
    /// `shm_perm.mode` of a shared memory segment. Its low nine bits are the segment's mode.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ShmMode: u32 {
        /// The segment is marked for removal.
        const SHM_DEST = 0o1000;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// `shmflg` argument to `shmget(2)`. Its low nine bits are the new segment's mode.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ShmgetFlags: core::ffi::c_int {
        const IPC_CREAT = 0o1000;
        const IPC_EXCL = 0o2000;
        const SHM_HUGETLB = 0o4000;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// `shmflg` argument to `shmat(2)`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ShmatFlags: core::ffi::c_int {
        const SHM_RDONLY = 0o10000;
        const SHM_RND = 0o20000;
        const SHM_REMAP = 0o40000;
        const SHM_EXEC = 0o100000;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

/// `cmd` argument to `shmctl(2)`, limited to the supported commands.
#[repr(i32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, IntEnum)]
pub enum ShmctlCmd {
    /// `IPC_RMID`.
    Remove = 0,
    /// `IPC_SET`.
    Set = 1,
    /// `IPC_STAT`.
    Stat = 2,
    /// `IPC_INFO`, which reads [`ShmLimits`].
    Limits = 3,
    /// `SHM_STAT`, which takes an index rather than a segment ID.
    StatIndex = 13,
    /// `SHM_INFO`, which reads [`ShmUsage`].
    Usage = 14,
    /// `SHM_STAT_ANY`, `SHM_STAT` without the read permission check.
    StatIndexAny = 15,
}

/// Linux `ipc64_perm` on x86-64 and AArch64.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable)]
pub struct IpcPerm {
    pub key: i32,
    pub uid: u32,
    pub gid: u32,
    pub cuid: u32,
    pub cgid: u32,
    pub mode: u32,
    pub seq: u16,
    pub reserved_pad: [u8; 6],
    pub reserved: [u64; 2],
}

/// Linux `shmid64_ds` passed to `shmctl` on x86-64 and AArch64.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable)]
pub struct ShmidDs {
    pub shm_perm: IpcPerm,
    pub shm_segsz: u64,
    pub shm_atime: i64,
    pub shm_dtime: i64,
    pub shm_ctime: i64,
    pub shm_cpid: i32,
    pub shm_lpid: i32,
    pub shm_nattch: u64,
    pub reserved: [u64; 2],
}

/// Linux `shminfo64`, which `shmctl(IPC_INFO)` writes, on x86-64 and AArch64.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable)]
pub struct ShmLimits {
    pub shmmax: u64,
    pub shmmin: u64,
    pub shmmni: u64,
    pub shmseg: u64,
    pub shmall: u64,
    pub unused: [u64; 4],
}

/// Linux `shm_info`, which `shmctl(SHM_INFO)` writes, on x86-64 and AArch64.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable)]
pub struct ShmUsage {
    pub used_ids: i32,
    pub pad: [u8; 4],
    pub shm_tot: u64,
    pub shm_rss: u64,
    pub shm_swp: u64,
    pub swap_attempts: u64,
    pub swap_successes: u64,
}

// linux/futex.h
pub const FUTEX_WAIT: i32 = 0;
pub const FUTEX_WAKE: i32 = 1;
pub const FUTEX_REQUEUE: i32 = 3;

// linux/time.h
pub const CLOCK_REALTIME: i32 = 0;
pub const CLOCK_MONOTONIC: i32 = 1;
pub const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
pub const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
pub const CLOCK_MONOTONIC_RAW: i32 = 4;
pub const CLOCK_REALTIME_COARSE: i32 = 5;
pub const CLOCK_MONOTONIC_COARSE: i32 = 6;
pub const CLOCK_BOOTTIME: i32 = 7;

/// Special value `libc::AT_FDCWD` used to indicate openat should use
/// the current working directory.
pub const AT_FDCWD: i32 = -100;

bitflags::bitflags! {
    /// `O_*` constants for use with open, ...
    #[repr(transparent)]
    #[derive(Copy, Clone, Eq, PartialEq, Hash, Debug)]
    pub struct OFlags: c_uint {
        /// `O_RDONLY`: read-only
        const RDONLY = 0x0;
        /// `O_WRONLY`: write-only
        const WRONLY = 0x1;
        /// `O_RDWR`: read/write.
        ///
        /// This is not equal to `RDONLY | WRONLY`. It's a distinct flag.
        const RDWR = 0x2;
        /// `O_APPEND`: append mode
        const APPEND = 0x400;
        /// `O_ASYNC`: signal-driven I/O
        const ASYNC = 0x2000;
        /// `O_CLOEXEC`: close-on-exec flag
        const CLOEXEC = 0x80000;
        /// `O_CREAT`: if path does not exist, create it as a regular file
        const CREAT = 0x40;
        /// `O_DIRECT`: try to minimize cache effects of I/O
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        const DIRECT = 0x4000;
        #[cfg(target_arch = "aarch64")]
        const DIRECT = 0x10000;
        /// `O_DIRECTORY`: fail if not a directory
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        const DIRECTORY = 0x10000;
        #[cfg(target_arch = "aarch64")]
        const DIRECTORY = 0x4000;
        /// `O_DSYNC`: write operations on the file will complete according to the requirements of
        /// synchronized I/O *data* integrity completion.
        const DSYNC = 0x1000;
        /// `O_EXCL`: exclusive use
        const EXCL = 0x80;
        /// `O_LARGEFILE`: allow large file support
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        const LARGEFILE = 0x8000;
        #[cfg(target_arch = "aarch64")]
        const LARGEFILE = 0x20000;
        /// `O_NOATIME`: do not update access time
        const NOATIME = 0x40000;
        /// `O_NOCTTY`: do not assign controlling terminal
        const NOCTTY = 0x100;
        /// `O_NOFOLLOW`: fail if the path does not point to a regular file
        #[cfg(any(target_arch = "x86_64", target_arch = "riscv64"))]
        const NOFOLLOW = 0x20000;
        #[cfg(target_arch = "aarch64")]
        const NOFOLLOW = 0x8000;
        /// `O_NDELAY`: non-blocking mode (same as NONBLOCK)
        const NDELAY = 0x800;
        /// `O_NONBLOCK`: non-blocking mode (same as NDELAY)
        const NONBLOCK = 0x800;
        /// `O_PATH`: open a file descriptor for path resolution only
        const PATH = 0x200000;
        /// `O_SYNC`: write operations on the file will complete according to the requirements of
        /// synchronized I/O file integrity completion (by contrast with the synchronized I/O data
        /// integrity completion provided by `O_DSYNC`.)
        const SYNC = 0x101000;
        /// `O_TMPFILE`: create an unnamed temporary file
        const TMPFILE = 0x400000 | Self::DIRECTORY.bits();
        /// `O_TRUNC`: truncate the file to zero length
        const TRUNC = 0x200;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;

        /// All file status flags + access modes
        const STATUS_FLAGS_MASK = Self::APPEND.bits()
            | Self::NONBLOCK.bits()
            | Self::DSYNC.bits()
            | Self::ASYNC.bits()
            | Self::DIRECT.bits()
            | Self::LARGEFILE.bits()
            | Self::NOATIME.bits()
            | Self::SYNC.bits()
            | Self::PATH.bits()
            | Self::RDONLY.bits()
            | Self::WRONLY.bits()
            | Self::RDWR.bits();
    }
}

/// Encoding for ioctl commands.
pub mod ioctl {
    /// The number of bits allocated for the ioctl command number field.
    pub const NRBITS: u32 = 8;
    /// The number of bits allocated for the ioctl command type field.
    pub const TYPEBITS: u32 = 8;
    /// The number of bits allocated for the ioctl command size field.
    pub const SIZEBITS: u32 = 14;
    /// The bit offset for the ioctl command number field.
    pub const NRSHIFT: u32 = 0;
    /// The bit offset for the ioctl command type field.
    pub const TYPESHIFT: u32 = NRSHIFT + NRBITS;
    /// The bit offset for the ioctl command size field.
    pub const SIZESHIFT: u32 = TYPESHIFT + TYPEBITS;
    /// The bit offset for the ioctl command direction field.
    pub const DIRSHIFT: u32 = SIZESHIFT + SIZEBITS;
    /// Represents no data transfer direction for the ioctl command.
    pub const NONE: u32 = 0;
    /// Represents the write data transfer direction for the ioctl command.
    pub const WRITE: u32 = 1;
    /// Represents the read data transfer direction for the ioctl command.
    pub const READ: u32 = 2;

    /// Encode an ioctl command.
    #[macro_export]
    macro_rules! ioc {
        ($direction:expr, $type:expr, $number:expr, $size:expr) => {
            (($direction as u32) << $crate::ioctl::DIRSHIFT)
                | (($type as u32) << $crate::ioctl::TYPESHIFT)
                | (($number as u32) << $crate::ioctl::NRSHIFT)
                | (($size as u32) << $crate::ioctl::SIZESHIFT)
        };
    }

    /// Encode an ioctl command that writes.
    #[macro_export]
    macro_rules! iow {
        ($ty:expr, $nr:expr, $sz:expr) => {
            $crate::ioc!($crate::ioctl::WRITE, $ty, $nr, $sz)
        };
    }
}

bitflags::bitflags! {
    /// Desired memory protection of a memory mapping.
    #[derive(Clone, Copy, Debug, PartialEq)]
    pub struct ProtFlags: core::ffi::c_int {
        /// Pages cannot be accessed.
        const PROT_NONE = 0;
        /// Pages can be read.
        const PROT_READ = 1 << 0;
        /// Pages can be written.
        const PROT_WRITE = 1 << 1;
        /// Pages can be executed
        const PROT_EXEC = 1 << 2;
        /// Apply the protection mode down to the beginning of a
        /// mapping that grows downward
        const PROT_GROWSDOWN = 1 << 24;
        /// Apply the protection mode up to the end of a mapping that
        /// grows upwards.
        const PROT_GROWSUP = 1 << 25;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;

        const PROT_READ_EXEC = Self::PROT_READ.bits() | Self::PROT_EXEC.bits();
        const PROT_READ_WRITE = Self::PROT_READ.bits() | Self::PROT_WRITE.bits();
        const PROT_READ_WRITE_EXEC = Self::PROT_READ.bits() | Self::PROT_WRITE.bits() | Self::PROT_EXEC.bits();
    }
}

bitflags::bitflags! {
    /// Additional parameters for [`mmap`].
    #[derive(Clone, Copy, Debug)]
    pub struct MapFlags: core::ffi::c_int {
        /// Share this mapping. Mutually exclusive with `MAP_PRIVATE`.
        const MAP_SHARED = 0x1;
        /// This flag provides the same behavior as MAP_SHARED except that
        /// MAP_SHARED mappings ignore unknown flags in flags.  By contrast,
        /// when creating a mapping using MAP_SHARED_VALIDATE, the kernel
        /// verifies all passed flags are known and fails the mapping with
        /// the error EOPNOTSUPP for unknown flags.
        const MAP_SHARED_VALIDATE = 0x3;
        /// Changes are private
        const MAP_PRIVATE = 0x2;
        /// Interpret addr exactly
        const MAP_FIXED = 0x10;
        /// don't use a file
        const MAP_ANONYMOUS = 0x20;
        /// Synonym for [`MAP_ANONYMOUS`]
        const MAP_ANON = 0x20;
        /// Put the mapping into the first 2GB of the process address space.
        const MAP_32BIT = 0x40;
        /// Used for stacks; indicates to the kernel that the mapping should extend downward in memory.
        const MAP_GROWSDOWN = 0x100;
        /// Mark the mmaped region to be locked in the same way as `mlock(2)`.
        const MAP_LOCKED = 0x2000;
        /// Do not reserve swap space for this mapping.
        const MAP_NORESERVE = 0x4000;
        /// Populate page tables for a mapping.
        const MAP_POPULATE = 0x8000;
        /// Only meaningful when used with `MAP_POPULATE`. Don't perform read-ahead.
        const MAP_NONBLOCK = 0x10000;
        /// Perform synchronous page faults for the mapping
        const MAP_SYNC = 0x80000;
        /// Allocate the mapping using "huge pages".
        const MAP_HUGETLB = 0x40000;
        /// Make use of 2MB huge page
        const MAP_HUGE_2MB = 0x54000000;
        /// Make use of 1GB huge page
        const MAP_HUGE_1GB = 0x78000000;
        /// Place the mapping at exactly the address specified in `addr`, but never clobber an existing range.
        const MAP_FIXED_NOREPLACE = 0x100000;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// Options for access()
    #[derive(Debug, PartialEq)]
    pub struct AccessFlags: core::ffi::c_int {
        /// Test for existence of file.
        const F_OK = 0;
        /// Test for read permission.
        const R_OK = 4;
        /// Test for write permission.
        const W_OK = 2;
        /// Test for execute (search) permission.
        const X_OK = 1;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// Flags that control how the various *at syscalls behave.
    /// E.g., `openat`, `fstatat`, `unlinkat`, etc.
    #[derive(Debug)]
    pub struct AtFlags: core::ffi::c_int {
        /// Allow empty relative pathname, operate on the provided directory file
        /// descriptor instead.
        const AT_EMPTY_PATH = 0x1000;
        /// Don't automount the terminal ("basename") component of pathname if it is a directory
        /// that is an automount point.
        const AT_NO_AUTOMOUNT = 0x800;
        /// Follow symbolic links.
        const AT_SYMLINK_FOLLOW = 0x400;
        /// Used with `faccessat`, the checks for accessibility are performed using the
        /// effective user and group IDs instead of the real user and group ID
        const AT_EACCESS = 0x200;
        /// Do not follow symbolic links.
        const AT_SYMLINK_NOFOLLOW = 0x100;

        /// Type of synchronisation required from statx(), used to control what sort of
        /// synchronization the kernel will do when querying a file on a remote filesystem
        const AT_STATX_SYNC_TYPE = 0x6000;
        /// Do whatever stat() does
        const AT_STATX_SYNC_AS_STAT = 0x0;
        /// Force the attributes to be sync'd with the server
        const AT_STATX_FORCE_SYNC = 0x2000;
        /// Don't sync attributes with the server
        const AT_STATX_DONT_SYNC = 0x4000;

        /// Used with `unlinkat`, remove directory instead of unlinking a file.
        const AT_REMOVEDIR = 0x200;

        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

#[repr(u32)]
#[derive(IntEnum)]
pub enum InodeType {
    /// Anonymous inode with no file-type mode bits.
    Anonymous = 0,
    /// FIFO (named pipe)
    NamedPipe = 0o010000,
    /// character device
    CharDevice = 0o020000,
    /// directory
    Dir = 0o040000,
    /// block device
    BlockDevice = 0o060000,
    /// regular file
    File = 0o100000,
    /// symbolic link
    SymLink = 0o120000,
    /// socket
    Socket = 0o140000,
}

impl From<FileType> for InodeType {
    fn from(value: FileType) -> Self {
        match value {
            FileType::RegularFile => InodeType::File,
            FileType::Directory => InodeType::Dir,
            FileType::CharacterDevice => InodeType::CharDevice,
            FileType::SymbolicLink => InodeType::SymLink,
            FileType::AnonymousInode => InodeType::Anonymous,
            FileType::Fifo => InodeType::NamedPipe,
            FileType::Socket => InodeType::Socket,
            _ => unimplemented!(),
        }
    }
}

#[repr(u8)]
pub enum DirentType {
    /// Unknown
    Unknown = 0,
    /// FIFO (named pipe)
    NamedPipe = 1,
    /// Character device
    CharDevice = 2,
    /// Directory
    Directory = 4,
    /// Block device
    BlockDevice = 6,
    /// Regular file
    Regular = 8,
    /// Symbolic link
    SymLink = 10,
    /// Socket
    Socket = 12,
}

impl From<FileType> for DirentType {
    fn from(value: FileType) -> Self {
        match value {
            FileType::RegularFile => DirentType::Regular,
            FileType::Directory => DirentType::Directory,
            FileType::CharacterDevice => DirentType::CharDevice,
            FileType::SymbolicLink => DirentType::SymLink,
            FileType::AnonymousInode => DirentType::Unknown,
            FileType::Fifo => DirentType::NamedPipe,
            FileType::Socket => DirentType::Socket,
            _ => unimplemented!(),
        }
    }
}

/// Linux's `stat` struct
#[cfg(target_arch = "x86_64")]
#[repr(C, packed)]
#[derive(Clone, Default, PartialEq, Debug, FromBytes, IntoBytes)]
pub struct FileStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_nlink: u64,
    pub st_mode: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    #[expect(clippy::pub_underscore_fields)]
    pub __pad0: core::ffi::c_int,
    pub st_rdev: u64,
    pub st_size: usize,
    pub st_blksize: usize,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    #[expect(clippy::pub_underscore_fields)]
    pub __unused: [i64; 3],
}

/// Linux's generic `struct stat` from `asm-generic/stat.h`, in its LP64 layout.
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
#[repr(C)]
#[derive(Clone, Default, PartialEq, Debug, FromBytes, IntoBytes)]
pub struct FileStat {
    pub st_dev: u64,
    pub st_ino: u64,
    pub st_mode: u32,
    pub st_nlink: u32,
    pub st_uid: u32,
    pub st_gid: u32,
    pub st_rdev: u64,
    #[expect(clippy::pub_underscore_fields)]
    pub __pad1: u64,
    pub st_size: i64,
    pub st_blksize: i32,
    #[expect(clippy::pub_underscore_fields)]
    pub __pad2: i32,
    pub st_blocks: i64,
    pub st_atime: i64,
    pub st_atime_nsec: i64,
    pub st_mtime: i64,
    pub st_mtime_nsec: i64,
    pub st_ctime: i64,
    pub st_ctime_nsec: i64,
    #[expect(clippy::pub_underscore_fields)]
    pub __unused: [u32; 2],
}

/// Linux's `iovec` struct for `writev`
#[derive(Clone, Copy, FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct IoWriteVec {
    pub iov_base: UserPtr<u8>,
    pub iov_len: usize,
}

/// Linux's `iovec` struct for `readv`
#[derive(Clone, Copy, FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct IoReadVec {
    pub iov_base: UserPtrMut<u8>,
    pub iov_len: usize,
}

/// `iovec` struct for both read and write
pub type IoVec = IoReadVec;

/// Returns a file's `st_blocks`: the 512-byte units it occupies.
fn allocated_blocks(file_type: FileType, size: u64) -> u64 {
    match file_type {
        FileType::RegularFile | FileType::Directory => size.div_ceil(512),
        _ => 0,
    }
}

impl TryFrom<FileStatus> for FileStat {
    type Error = errno::Errno;

    fn try_from(value: FileStatus) -> Result<Self, Self::Error> {
        // TODO: add more fields
        let FileStatus {
            file_type,
            mode,
            size,
            owner: FileUser { user, group },
            node_info: FileNodeInfo { dev, ino, rdev },
            link_count,
            blksize: block_size,
            times,
        } = value;
        let times = times.unwrap_or_default();
        let blocks = i64::try_from(allocated_blocks(file_type, size))
            .map_err(|_| errno::Errno::EOVERFLOW)?;
        // Linux exposes signed sizes even where the Rust ABI struct uses `usize`.
        let size = i64::try_from(size).map_err(|_| errno::Errno::EOVERFLOW)?;
        #[cfg(target_arch = "x86_64")]
        let block_size = i64::try_from(block_size).map_err(|_| errno::Errno::EOVERFLOW)?;
        Ok(Self {
            st_dev: dev,
            st_ino: ino,
            #[cfg(target_arch = "x86_64")]
            st_nlink: link_count,
            #[cfg(not(target_arch = "x86_64"))]
            st_nlink: u32::try_from(link_count).map_err(|_| errno::Errno::EOVERFLOW)?,
            st_mode: (u32::from(mode.bits()) | InodeType::from(file_type) as u32).trunc(),
            st_uid: user,
            st_gid: group,
            st_rdev: rdev.map_or(0, core::num::NonZeroU64::get),
            #[cfg(target_arch = "x86_64")]
            st_size: usize::try_from(size).map_err(|_| errno::Errno::EOVERFLOW)?,
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            st_size: size,
            #[cfg(target_arch = "x86_64")]
            st_blksize: usize::try_from(block_size).map_err(|_| errno::Errno::EOVERFLOW)?,
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            st_blksize: i32::try_from(block_size).map_err(|_| errno::Errno::EOVERFLOW)?,
            st_blocks: blocks,
            st_atime: times.accessed.seconds,
            st_atime_nsec: i64::from(times.accessed.nanoseconds),
            st_mtime: times.modified.seconds,
            st_mtime_nsec: i64::from(times.modified.nanoseconds),
            st_ctime: times.changed.seconds,
            st_ctime_nsec: i64::from(times.changed.nanoseconds),
            ..Default::default()
        })
    }
}

bitflags::bitflags! {
    /// Field-selection mask for [`statx`].
    ///
    /// Each bit asks the kernel to fill the corresponding field in [`Statx`].
    /// `STATX__RESERVED` (0x8000_0000) is rejected with `EINVAL` by Linux and
    /// must not appear in user input.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub struct StatxMask: u32 {
        const STATX_TYPE = 0x0000_0001;
        const STATX_MODE = 0x0000_0002;
        const STATX_NLINK = 0x0000_0004;
        const STATX_UID = 0x0000_0008;
        const STATX_GID = 0x0000_0010;
        const STATX_ATIME = 0x0000_0020;
        const STATX_MTIME = 0x0000_0040;
        const STATX_CTIME = 0x0000_0080;
        const STATX_INO = 0x0000_0100;
        const STATX_SIZE = 0x0000_0200;
        const STATX_BLOCKS = 0x0000_0400;
        const STATX_BASIC_STATS = Self::STATX_TYPE.bits()
            | Self::STATX_MODE.bits()
            | Self::STATX_NLINK.bits()
            | Self::STATX_UID.bits()
            | Self::STATX_GID.bits()
            | Self::STATX_ATIME.bits()
            | Self::STATX_MTIME.bits()
            | Self::STATX_CTIME.bits()
            | Self::STATX_INO.bits()
            | Self::STATX_SIZE.bits()
            | Self::STATX_BLOCKS.bits();
        /// The basic-stats fields always filled by LiteBox. Timestamp bits
        /// are added separately when `FileStatus::times` is available.
        const STATX_BASIC_FILLED = Self::STATX_BASIC_STATS.bits()
            & !(Self::STATX_ATIME.bits() | Self::STATX_MTIME.bits() | Self::STATX_CTIME.bits());
        const STATX_BTIME = 0x0000_0800;
        const STATX_MNT_ID = 0x0000_1000;
        const STATX_DIOALIGN = 0x0000_2000;
        const STATX_MNT_ID_UNIQUE = 0x0000_4000;
        const STATX_SUBVOL = 0x0000_8000;
        const STATX_WRITE_ATOMIC = 0x0001_0000;
        const STATX_DIO_READ_ALIGN = 0x0002_0000;

        /// Named constant so callers can spell out the EINVAL check explicitly.
        const STATX__RESERVED = 0x8000_0000;

        /// Accept unknown future bits without truncating; the kernel silently
        /// ignores them and reports the actual filled set via [`Statx::stx_mask`].
        const _ = !0;
    }
}

/// Linux's `struct statx_timestamp` (16 bytes, `linux/stat.h`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, FromBytes, IntoBytes, Immutable)]
pub struct StatxTimestamp {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    #[expect(clippy::pub_underscore_fields)]
    pub __reserved: i32,
}

/// Linux's `struct statx` (256 bytes, `linux/stat.h`).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, FromBytes, IntoBytes, Immutable)]
pub struct Statx {
    pub stx_mask: u32,
    pub stx_blksize: u32,
    pub stx_attributes: u64,
    pub stx_nlink: u32,
    pub stx_uid: u32,
    pub stx_gid: u32,
    pub stx_mode: u16,
    #[expect(clippy::pub_underscore_fields)]
    pub __spare0: [u16; 1],
    pub stx_ino: u64,
    pub stx_size: u64,
    pub stx_blocks: u64,
    pub stx_attributes_mask: u64,
    pub stx_atime: StatxTimestamp,
    pub stx_btime: StatxTimestamp,
    pub stx_ctime: StatxTimestamp,
    pub stx_mtime: StatxTimestamp,
    pub stx_rdev_major: u32,
    pub stx_rdev_minor: u32,
    pub stx_dev_major: u32,
    pub stx_dev_minor: u32,
    pub stx_mnt_id: u64,
    pub stx_dio_mem_align: u32,
    pub stx_dio_offset_align: u32,
    #[expect(clippy::pub_underscore_fields)]
    pub __spare3: [u64; 12],
}

/// Extract the major component from a Linux `dev_t` (matches `major(3)` from glibc).
fn dev_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)).trunc()
}
/// Extract the minor component from a Linux `dev_t` (matches `minor(3)`).
fn dev_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)).trunc()
}

impl TryFrom<FileStatus> for Statx {
    type Error = errno::Errno;

    fn try_from(value: FileStatus) -> Result<Self, Self::Error> {
        let FileStatus {
            file_type,
            mode,
            size,
            owner: FileUser { user, group },
            node_info: FileNodeInfo { dev, ino, rdev },
            link_count,
            blksize: block_size,
            times,
        } = value;
        let rdev = rdev.map_or(0, core::num::NonZeroU64::get);
        let mut statx = Self {
            stx_mask: StatxMask::STATX_BASIC_FILLED.bits(),
            stx_blksize: u32::try_from(block_size).map_err(|_| errno::Errno::EOVERFLOW)?,
            stx_nlink: u32::try_from(link_count).map_err(|_| errno::Errno::EOVERFLOW)?,
            stx_uid: user,
            stx_gid: group,
            stx_mode: (u32::from(mode.bits()) | InodeType::from(file_type) as u32).trunc(),
            stx_ino: ino,
            stx_size: size,
            stx_blocks: allocated_blocks(file_type, size),
            stx_rdev_major: dev_major(rdev),
            stx_rdev_minor: dev_minor(rdev),
            stx_dev_major: dev_major(dev),
            stx_dev_minor: dev_minor(dev),
            ..Default::default()
        };
        if let Some(times) = times {
            statx.stx_mask |=
                (StatxMask::STATX_ATIME | StatxMask::STATX_MTIME | StatxMask::STATX_CTIME).bits();
            statx.stx_atime = statx_timestamp(
                times.accessed.seconds,
                i64::from(times.accessed.nanoseconds),
            );
            statx.stx_mtime = statx_timestamp(
                times.modified.seconds,
                i64::from(times.modified.nanoseconds),
            );
            statx.stx_ctime =
                statx_timestamp(times.changed.seconds, i64::from(times.changed.nanoseconds));
        }
        Ok(statx)
    }
}

fn statx_timestamp(seconds: i64, nanoseconds: i64) -> StatxTimestamp {
    StatxTimestamp {
        tv_sec: seconds,
        tv_nsec: u32::try_from(nanoseconds).unwrap_or(u32::MAX),
        ..Default::default()
    }
}

impl From<FileStat> for Statx {
    fn from(value: FileStat) -> Self {
        Self {
            stx_mask: StatxMask::STATX_BASIC_STATS.bits(),
            #[cfg(target_arch = "x86_64")]
            stx_blksize: value.st_blksize.trunc(),
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            stx_blksize: value.st_blksize.reinterpret_as_unsigned(),
            stx_nlink: value.st_nlink.trunc(),
            stx_uid: value.st_uid,
            stx_gid: value.st_gid,
            stx_mode: value.st_mode.trunc(),
            stx_ino: value.st_ino,
            #[cfg(target_arch = "x86_64")]
            stx_size: value.st_size as u64,
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            stx_size: value.st_size.reinterpret_as_unsigned(),
            stx_blocks: value.st_blocks.reinterpret_as_unsigned(),
            stx_atime: statx_timestamp(value.st_atime, value.st_atime_nsec),
            stx_ctime: statx_timestamp(value.st_ctime, value.st_ctime_nsec),
            stx_mtime: statx_timestamp(value.st_mtime, value.st_mtime_nsec),
            stx_rdev_major: dev_major(value.st_rdev),
            stx_rdev_minor: dev_minor(value.st_rdev),
            stx_dev_major: dev_major(value.st_dev),
            stx_dev_minor: dev_minor(value.st_dev),
            ..Default::default()
        }
    }
}

/// Commands for use with `fcntl`.
#[derive(Debug)]
#[non_exhaustive]
pub enum FcntlArg {
    /// Get the file descriptor flags
    GETFD,
    /// Set the file descriptor flags
    SETFD(FileDescriptorFlags),
    /// Get descriptor status flags
    GETFL,
    /// Set descriptor status flags
    SETFL(OFlags),
    /// Get a file lock
    GETLK(UserPtrMut<Flock>),
    /// Set a file lock
    SETLK(UserPtr<Flock>),
    /// Set a file lock and wait if blocked
    SETLKW(UserPtr<Flock>),
    /// Duplicate file descriptor
    DUPFD { cloexec: bool, min_fd: u32 },
}

#[repr(i16)]
#[derive(Debug, IntEnum)]
pub enum FlockType {
    /// Shared or read lock
    ReadLock = 0,
    /// Exclusive or write lock
    WriteLock = 1,
    /// Remove lock
    Unlock = 2,
}

#[repr(C)]
#[derive(Clone, Debug, FromBytes, IntoBytes)]
pub struct Flock {
    /// Type of lock: F_RDLCK, F_WRLCK, or F_UNLCK
    pub type_: i16,
    /// Where `start' is relative to
    pub whence: i16,
    #[cfg(target_pointer_width = "64")]
    #[doc(hidden)]
    pub __pad0: u32,
    /// Offset where the lock begins
    pub start: usize,
    /// Size of the locked area, 0 means until EOF
    pub len: isize,
    /// Process holding the lock
    pub pid: i32,
    #[cfg(target_pointer_width = "64")]
    #[doc(hidden)]
    pub __pad1: u32,
}

const F_DUPFD: i32 = 0;
const F_DUPFD_CLOEXEC: i32 = 1030;
const F_GETFD: i32 = 1;
const F_SETFD: i32 = 2;
const F_GETFL: i32 = 3;
const F_SETFL: i32 = 4;
const F_GETLK: i32 = 5;
const F_SETLK: i32 = 6;
const F_SETLKW: i32 = 7;

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct FileDescriptorFlags: u32 {
        /// Close-on-exec flag
        const FD_CLOEXEC = 0x1;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

impl FcntlArg {
    pub fn try_from(cmd: i32, arg: usize) -> Option<Self> {
        Some(match cmd {
            F_GETFD => Self::GETFD,
            F_SETFD => Self::SETFD(FileDescriptorFlags::from_bits_truncate(arg.trunc())),
            F_GETFL => Self::GETFL,
            F_SETFL => Self::SETFL(OFlags::from_bits_truncate(arg.trunc())),
            F_GETLK => Self::GETLK(UserPtrMut::from_usize(arg)),
            F_SETLK => Self::SETLK(UserPtr::from_usize(arg)),
            F_SETLKW => Self::SETLKW(UserPtr::from_usize(arg)),
            F_DUPFD => Self::DUPFD {
                cloexec: false,
                min_fd: arg.trunc(),
            },
            F_DUPFD_CLOEXEC => Self::DUPFD {
                cloexec: true,
                min_fd: arg.trunc(),
            },
            _ => return None,
        })
    }
}

bitflags::bitflags! {
    /// `close_range` flags.
    #[derive(Debug, Clone, Copy)]
    pub struct CloseRangeFlags: core::ffi::c_uint {
        /// Unshare the descriptor table before closing.
        const UNSHARE = 1 << 1;
        /// Mark the descriptors close-on-exec instead of closing them.
        const CLOEXEC = 1 << 2;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// `wait4` and `waitid` options.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct WaitOptions: core::ffi::c_uint {
        /// Return immediately if no child has changed state.
        const WNOHANG = 0x1;
        /// Report stopped children; `WSTOPPED` for `waitid`.
        const WUNTRACED = 0x2;
        /// Report terminated children (`waitid` only).
        const WEXITED = 0x4;
        /// Report children continued by `SIGCONT`.
        const WCONTINUED = 0x8;
        /// Leave the reported child waitable (`waitid` only).
        const WNOWAIT = 0x0100_0000;
        /// Wait only for children of the calling thread.
        const WNOTHREAD = 0x2000_0000;
        /// Wait for children regardless of their exit signal.
        const WALL = 0x4000_0000;
        /// Wait only for children whose exit signal is not `SIGCHLD`.
        const WCLONE = 0x8000_0000;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct EfdFlags: core::ffi::c_uint {
        const SEMAPHORE = 1;
        const CLOEXEC = OFlags::CLOEXEC.bits();
        const NONBLOCK = OFlags::NONBLOCK.bits();
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// `signalfd4` flags.
    #[derive(Debug, Clone, Copy)]
    pub struct SfdFlags: core::ffi::c_uint {
        const CLOEXEC = OFlags::CLOEXEC.bits();
        const NONBLOCK = OFlags::NONBLOCK.bits();
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// `timerfd_create` flags.
    #[derive(Debug, Clone, Copy)]
    pub struct TfdFlags: core::ffi::c_uint {
        const CLOEXEC = OFlags::CLOEXEC.bits();
        const NONBLOCK = OFlags::NONBLOCK.bits();
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// `timerfd_settime` flags.
    #[derive(Debug, Clone, Copy)]
    pub struct TfdTimerFlags: core::ffi::c_uint {
        const ABSTIME = 1 << 0;
        const CANCEL_ON_SET = 1 << 1;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// `pidfd_open` flags.
    #[derive(Debug, Clone, Copy)]
    pub struct PidfdFlags: core::ffi::c_uint {
        /// `PIDFD_NONBLOCK`: `waitid` on the descriptor does not block.
        const NONBLOCK = OFlags::NONBLOCK.bits();
        /// `PIDFD_THREAD`: the descriptor refers to a thread rather than a thread group.
        const THREAD = OFlags::EXCL.bits();
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

type cc_t = ::core::ffi::c_uchar;
type tcflag_t = ::core::ffi::c_uint;
type speed_t = ::core::ffi::c_uint;
#[repr(C)]
#[derive(Debug, Clone, FromBytes, IntoBytes, Immutable)]
pub struct Termios {
    pub c_iflag: tcflag_t,
    pub c_oflag: tcflag_t,
    pub c_cflag: tcflag_t,
    pub c_lflag: tcflag_t,
    pub c_line: cc_t,
    pub c_cc: [cc_t; 19usize],
}

/// Linux `struct termios2`: a [`Termios`] followed by explicit input and output speeds.
#[repr(C)]
#[derive(Debug, Clone, FromBytes, IntoBytes)]
pub struct Termios2 {
    pub termios: Termios,
    pub c_ispeed: speed_t,
    pub c_ospeed: speed_t,
}

#[derive(Debug, Clone, FromBytes, IntoBytes)]
#[repr(C)]
pub struct Winsize {
    pub row: u16,
    pub col: u16,
    pub xpixel: u16,
    pub ypixel: u16,
}

const TERMIOS_INPUT: &[(u32, InputFlags)] = &[
    (0x20, InputFlags::STRIP_HIGH_BIT),
    (0x40, InputFlags::NEWLINE_TO_CARRIAGE_RETURN),
    (0x80, InputFlags::IGNORE_CARRIAGE_RETURN),
    (0x100, InputFlags::CARRIAGE_RETURN_TO_NEWLINE),
    (0x400, InputFlags::SOFTWARE_FLOW_CONTROL),
    (0x800, InputFlags::RESTART_OUTPUT_ON_INPUT),
    (0x4000, InputFlags::UTF8_ERASE),
];
const TERMIOS_OUTPUT: &[(u32, OutputFlags)] = &[
    (1, OutputFlags::PROCESS),
    (4, OutputFlags::NEWLINE_TO_CRLF),
    (8, OutputFlags::CARRIAGE_RETURN_TO_NEWLINE),
    (0x10, OutputFlags::OMIT_CARRIAGE_RETURN_AT_COLUMN_ZERO),
    (0x20, OutputFlags::NEWLINE_RETURNS_CARRIAGE),
    // TAB3 is one value of the two-bit TABDLY field; TAB1 and TAB2 are unsupported.
    (0x1800, OutputFlags::EXPAND_TABS),
];
const TERMIOS_LOCAL: &[(u32, LocalFlags)] = &[
    (1, LocalFlags::GENERATE_EVENTS),
    (2, LocalFlags::CANONICAL),
    (8, LocalFlags::ECHO),
    (0x10, LocalFlags::ECHO_ERASE),
    (0x20, LocalFlags::ECHO_KILL),
    (0x40, LocalFlags::ECHO_NEWLINE),
    (0x80, LocalFlags::NO_FLUSH_ON_EVENT),
    (0x200, LocalFlags::ECHO_CONTROL),
    (0x800, LocalFlags::ECHO_KILL_ERASE),
    (0x8000, LocalFlags::EXTENDED_EDITING),
];
// Modes a Linux pseudoterminal stores but never acts on, which the shared
// terminal therefore keeps as `InertTermios`. Input: IGNBRK | BRKINT | IGNPAR |
// INPCK only concern breaks and parity errors, which a pseudoterminal never
// receives; IXOFF | IMAXBEL are ignored.
const TERMIOS_INPUT_INERT: u32 = 0x1 | 0x2 | 0x4 | 0x10 | 0x1000 | 0x2000;
// OFILL | OFDEL and the NL, CR, BS, VT, and FF delays.
const TERMIOS_OUTPUT_INERT: u32 = 0x40 | 0x80 | 0x100 | 0x600 | 0x2000 | 0x4000 | 0x8000;
// The tab delay field: TAB3 expands tabs, but TAB1 and TAB2 are inert.
const TERMIOS_TAB_DELAY: u32 = 0x1800;
// XCASE | FLUSHO | PENDIN.
const TERMIOS_LOCAL_INERT: u32 = 0x4 | 0x1000 | 0x4000;
// VTIME, VSWTC, VSUSP, VDISCARD, and the two unnamed `c_cc` entries. VTIME is
// inert only for canonical reads; timed noncanonical reads are rejected.
const TERMIOS_INERT_CHARACTERS: [usize; 6] = [5, 7, 10, 13, 17, 18];
const VTIME: usize = 5;
// The output speed field (CBAUD). Its CBAUDEX bit selects the extended speeds,
// except alone, as BOTHER, which selects `Termios2`'s arbitrary speed. The input
// speed field (CIBAUD) is the same, shifted; zero there means the output speed.
const TERMIOS_SPEED_FIELD: u32 = 0x100f;
const TERMIOS_SPEED_EXTENDED: u32 = 0x1000;
const TERMIOS_INPUT_SPEED_SHIFT: u32 = 16;
// Like Linux, a pseudoterminal transports eight-bit bytes without parity: CSIZE
// and PARENB are replaced with CS8 | CREAD, and ADDRB stays clear.
const TERMIOS_CONTROL_FORCED: u32 = 0x30 | 0x80;
const TERMIOS_CONTROL_CLEARED: u32 = 0x30 | 0x100 | 0x2000_0000;
// The speeds of B0..=B38400 and then, with CBAUDEX (0x1000), B57600..=B4000000.
const TERMIOS_SPEEDS: [speed_t; 31] = [
    0, 50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600,
    115_200, 230_400, 460_800, 500_000, 576_000, 921_600, 1_000_000, 1_152_000, 1_500_000,
    2_000_000, 2_500_000, 3_000_000, 3_500_000, 4_000_000,
];

/// Termios state that a Linux pseudoterminal stores but never acts on, kept in
/// [`TerminalSettings::guest_attributes`].
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes, Immutable)]
struct InertTermios {
    c_iflag: tcflag_t,
    c_oflag: tcflag_t,
    c_cflag: tcflag_t,
    c_lflag: tcflag_t,
    /// The `c_cc` entries at [`TERMIOS_INERT_CHARACTERS`].
    c_cc: [cc_t; TERMIOS_INERT_CHARACTERS.len()],
    c_line: cc_t,
    _reserved: [u8; 9],
}

impl InertTermios {
    /// A new Linux pseudoterminal's state: B38400 | CS8 | CREAD, VSUSP `^Z`, and
    /// VDISCARD `^O`.
    const DEFAULT: Self = Self {
        c_iflag: 0,
        c_oflag: 0,
        c_cflag: 0xf | TERMIOS_CONTROL_FORCED,
        c_lflag: 0,
        c_cc: [0, 0, 0x1a, 0x0f, 0, 0],
        c_line: 0,
        _reserved: [0; 9],
    };

    /// Encodes as the difference from [`Self::DEFAULT`], so a new terminal's
    /// zeroed attributes decode as Linux's defaults.
    fn encode(&self) -> [u8; GUEST_ATTRIBUTES_LEN] {
        let mut attributes = [0; GUEST_ATTRIBUTES_LEN];
        for (attribute, (byte, default)) in attributes
            .iter_mut()
            .zip(self.as_bytes().iter().zip(Self::DEFAULT.as_bytes()))
        {
            *attribute = byte ^ default;
        }
        attributes
    }

    fn decode(attributes: &[u8; GUEST_ATTRIBUTES_LEN]) -> Self {
        let mut inert = Self::DEFAULT;
        for (byte, attribute) in inert.as_mut_bytes().iter_mut().zip(attributes) {
            *byte ^= attribute;
        }
        inert
    }
}

const _: () = assert!(size_of::<InertTermios>() == GUEST_ATTRIBUTES_LEN);

/// The speed that a speed-field `code` other than BOTHER selects.
fn termios_speed(code: u32) -> speed_t {
    let index = if code & TERMIOS_SPEED_EXTENDED == 0 {
        code
    } else {
        (code & !TERMIOS_SPEED_EXTENDED) + 15
    };
    TERMIOS_SPEEDS.get(index as usize).copied().unwrap_or(0)
}

/// The output and input speeds that `c_cflag` selects.
fn termios_speeds(c_cflag: tcflag_t) -> (speed_t, speed_t) {
    let output = termios_speed(c_cflag & TERMIOS_SPEED_FIELD);
    match (c_cflag >> TERMIOS_INPUT_SPEED_SHIFT) & TERMIOS_SPEED_FIELD {
        0 => (output, output),
        input => (output, termios_speed(input)),
    }
}

/// Maps termios mode bits through `table`, matching each entry's whole value;
/// `None` if any bit is left unmatched.
fn termios_flags<F: bitflags::Flags + Copy>(bits: u32, table: &[(u32, F)]) -> Option<F> {
    let mut rest = bits;
    let mut flags = F::empty();
    for &(value, flag) in table {
        if rest & value == value {
            flags.insert(flag);
            rest &= !value;
        }
    }
    (rest == 0).then_some(flags)
}

impl From<TerminalSettings> for Termios {
    fn from(settings: TerminalSettings) -> Self {
        let inert = InertTermios::decode(&settings.guest_attributes);
        let c = settings.characters;
        let mut c_cc = [
            c.interrupt,
            c.quit,
            c.erase,
            c.kill,
            c.end_of_file,
            0,
            settings.minimum_read,
            0,
            c.start,
            c.stop,
            0,
            c.end_of_line,
            c.reprint,
            0,
            c.word_erase,
            c.literal_next,
            c.end_of_line2,
            0,
            0,
        ];
        for (index, value) in TERMIOS_INERT_CHARACTERS.into_iter().zip(inert.c_cc) {
            c_cc[index] = value;
        }
        Termios {
            c_iflag: TERMIOS_INPUT
                .iter()
                .filter(|(_, f)| settings.input.contains(*f))
                .map(|(b, _)| *b)
                .sum::<u32>()
                | (inert.c_iflag & TERMIOS_INPUT_INERT),
            c_oflag: TERMIOS_OUTPUT
                .iter()
                .filter(|(_, f)| settings.output.contains(*f))
                .map(|(b, _)| *b)
                .sum::<u32>()
                | (inert.c_oflag & (TERMIOS_OUTPUT_INERT | TERMIOS_TAB_DELAY)),
            c_lflag: TERMIOS_LOCAL
                .iter()
                .filter(|(_, f)| settings.local.contains(*f))
                .map(|(b, _)| *b)
                .sum::<u32>()
                | (inert.c_lflag & TERMIOS_LOCAL_INERT),
            c_cflag: inert.c_cflag,
            c_line: inert.c_line,
            c_cc,
        }
    }
}

impl TryFrom<&Termios> for TerminalSettings {
    type Error = errno::Errno;

    /// Fails with `EINVAL` for settings that a Linux pseudoterminal acts on but
    /// the shared terminal does not support.
    fn try_from(termios: &Termios) -> Result<Self, errno::Errno> {
        let output_inert = if termios.c_oflag & TERMIOS_TAB_DELAY == TERMIOS_TAB_DELAY {
            TERMIOS_OUTPUT_INERT
        } else {
            TERMIOS_OUTPUT_INERT | TERMIOS_TAB_DELAY
        };
        let (Some(input), Some(output), Some(local)) = (
            termios_flags(termios.c_iflag & !TERMIOS_INPUT_INERT, TERMIOS_INPUT),
            termios_flags(termios.c_oflag & !output_inert, TERMIOS_OUTPUT),
            termios_flags(termios.c_lflag & !TERMIOS_LOCAL_INERT, TERMIOS_LOCAL),
        ) else {
            return Err(errno::Errno::EINVAL);
        };
        let c = termios.c_cc;
        // Arbitrary speeds are not stored, and timed reads are not emulated.
        if [0, TERMIOS_INPUT_SPEED_SHIFT]
            .into_iter()
            .any(|shift| (termios.c_cflag >> shift) & TERMIOS_SPEED_FIELD == TERMIOS_SPEED_EXTENDED)
            || (!local.contains(LocalFlags::CANONICAL) && c[VTIME] != 0)
        {
            return Err(errno::Errno::EINVAL);
        }
        let inert = InertTermios {
            c_iflag: termios.c_iflag & TERMIOS_INPUT_INERT,
            c_oflag: termios.c_oflag & output_inert,
            c_cflag: (termios.c_cflag & !TERMIOS_CONTROL_CLEARED) | TERMIOS_CONTROL_FORCED,
            c_lflag: termios.c_lflag & TERMIOS_LOCAL_INERT,
            c_cc: TERMIOS_INERT_CHARACTERS.map(|index| c[index]),
            c_line: termios.c_line,
            _reserved: [0; 9],
        };
        let settings = Self {
            input,
            output,
            local,
            characters: ControlCharacters {
                interrupt: c[0],
                quit: c[1],
                erase: c[2],
                kill: c[3],
                end_of_file: c[4],
                start: c[8],
                stop: c[9],
                end_of_line: c[11],
                reprint: c[12],
                word_erase: c[14],
                literal_next: c[15],
                end_of_line2: c[16],
            },
            minimum_read: c[6],
            guest_attributes: inert.encode(),
        };
        if !settings.is_supported() {
            return Err(errno::Errno::EINVAL);
        }
        Ok(settings)
    }
}

impl From<TerminalSettings> for Termios2 {
    fn from(settings: TerminalSettings) -> Self {
        let termios = Termios::from(settings);
        let (output, input) = termios_speeds(termios.c_cflag);
        Self {
            termios,
            c_ispeed: input,
            c_ospeed: output,
        }
    }
}

impl TryFrom<&Termios2> for TerminalSettings {
    type Error = errno::Errno;

    /// Like Linux, ignores the explicit speeds, which `c_cflag` supersedes unless it selects
    /// arbitrary speeds (BOTHER), an unsupported setting.
    fn try_from(termios: &Termios2) -> Result<Self, errno::Errno> {
        Self::try_from(&termios.termios)
    }
}

impl From<WindowSize> for Winsize {
    fn from(size: WindowSize) -> Self {
        Self {
            row: size.rows,
            col: size.columns,
            xpixel: size.x_pixels,
            ypixel: size.y_pixels,
        }
    }
}

impl From<Winsize> for WindowSize {
    fn from(size: Winsize) -> Self {
        Self {
            rows: size.row,
            columns: size.col,
            x_pixels: size.xpixel,
            y_pixels: size.ypixel,
        }
    }
}

#[cfg(test)]
mod termios_tests {
    use super::*;
    use crate::errno::Errno;

    fn round_trip(termios: &Termios) -> Result<Termios, Errno> {
        TerminalSettings::try_from(termios).map(Termios::from)
    }

    #[test]
    fn new_terminals_report_linux_defaults_and_settings_round_trip() {
        let settings = TerminalSettings::default();
        let termios = Termios::from(settings);
        assert_eq!(termios.c_cflag, 0xbf); // B38400 | CS8 | CREAD
        assert_eq!((termios.c_cc[10], termios.c_cc[13]), (0x1a, 0x0f)); // VSUSP, VDISCARD
        assert_eq!(TerminalSettings::try_from(&termios), Ok(settings));
        let mut raw = termios;
        raw.c_iflag = 0;
        raw.c_oflag = 0;
        raw.c_lflag = 0;
        assert_eq!(round_trip(&raw).unwrap().as_bytes(), raw.as_bytes());
    }

    #[test]
    fn inert_modes_round_trip_without_changing_behavior() {
        let settings = TerminalSettings::default();
        let mut termios = Termios::from(settings);
        termios.c_iflag |= TERMIOS_INPUT_INERT;
        termios.c_oflag |= TERMIOS_OUTPUT_INERT;
        termios.c_lflag |= TERMIOS_LOCAL_INERT;
        termios.c_cflag = 0xd | 0x30 | 0x80 | 0x40 | 0x400 | 0x800 | (0xf << 16); // CSTOPB, HUPCL, CLOCAL
        termios.c_line = 2;
        for (value, index) in (1..).zip(TERMIOS_INERT_CHARACTERS) {
            termios.c_cc[index] = value;
        }
        let stored = TerminalSettings::try_from(&termios).unwrap();
        assert_eq!(
            TerminalSettings {
                guest_attributes: settings.guest_attributes,
                ..stored
            },
            settings
        );
        assert_eq!(Termios::from(stored).as_bytes(), termios.as_bytes());
    }

    #[test]
    fn control_modes_are_normalized_like_linux() {
        let mut termios = Termios::from(TerminalSettings::default());
        termios.c_cflag = 0xf | 0x20 | 0x100 | 0x200 | 0x2000_0000; // CS7, PARENB, PARODD, ADDRB
        assert_eq!(
            round_trip(&termios).unwrap().c_cflag,
            0xf | 0x30 | 0x80 | 0x200
        );
    }

    #[test]
    fn tab_expansion_and_tab_delays_round_trip() {
        let mut termios = Termios::from(TerminalSettings::default());
        for (tab_delay, expands) in [(0x800, false), (0x1000, false), (0x1800, true)] {
            termios.c_oflag = 1 | tab_delay;
            let settings = TerminalSettings::try_from(&termios).unwrap();
            assert_eq!(settings.output.contains(OutputFlags::EXPAND_TABS), expands);
            assert_eq!(Termios::from(settings).c_oflag, termios.c_oflag);
        }
    }

    #[test]
    fn termios2_speeds_follow_the_control_modes() {
        assert_eq!(core::mem::size_of::<Termios2>(), 0x2c);
        let mut termios = Termios2::from(TerminalSettings::default());
        assert_eq!((termios.c_ispeed, termios.c_ospeed), (38400, 38400));
        // Like Linux, `c_cflag` speeds other than BOTHER supersede the explicit ones, and an input
        // speed of B0 means the output speed.
        for (c_cflag_speeds, input, output) in [
            (0xd, 9600, 9600),                           // B9600
            (0x1 | (0xf << 16), 38400, 50),              // B50, input B38400
            (0x1001 | (0x100f << 16), 4_000_000, 57600), // B57600, input B4000000
        ] {
            termios.termios.c_cflag = c_cflag_speeds | 0x30 | 0x80;
            termios.c_ispeed = 1;
            termios.c_ospeed = 2;
            let reported = Termios2::from(TerminalSettings::try_from(&termios).unwrap());
            assert_eq!(reported.termios.c_cflag, termios.termios.c_cflag);
            assert_eq!((reported.c_ispeed, reported.c_ospeed), (input, output));
        }
    }
}

pub const TCGETS: u32 = 0x5401;
pub const TCSETS: u32 = 0x5402;
pub const TCSETSW: u32 = 0x5403;
pub const TCSETSF: u32 = 0x5404;
pub const TCSBRK: u32 = 0x5409;
pub const TCFLSH: u32 = 0x540b;
pub const TIOCSCTTY: u32 = 0x540e;
pub const TIOCGPGRP: u32 = 0x540f;
pub const TIOCSPGRP: u32 = 0x5410;
pub const TIOCGWINSZ: u32 = 0x5413;
pub const TIOCSWINSZ: u32 = 0x5414;
pub const FIONBIO: u32 = 0x5421;
pub const TIOCGSID: u32 = 0x5429;
pub const TCGETS2: u32 = 0x802c542a;
pub const TCSETS2: u32 = 0x402c542b;
pub const TCSETSW2: u32 = 0x402c542c;
pub const TCSETSF2: u32 = 0x402c542d;
pub const FIOCLEX: u32 = 0x5451;
pub const TIOCGPTN: u32 = 0x80045430;
pub const TIOCSPTLCK: u32 = 0x40045431;
pub const TIOCGPTLCK: u32 = 0x80045439;

/// Commands for use with `ioctl`.
#[non_exhaustive]
#[derive(Debug)]
pub enum IoctlArg {
    /// Get the current serial port settings.
    TCGETS(UserPtrMut<Termios>),
    /// Set the current serial port settings.
    TCSETS(UserPtr<Termios>),
    /// Set attributes after draining output.
    TCSETSW(UserPtr<Termios>),
    /// Set attributes after draining output and discarding input.
    TCSETSF(UserPtr<Termios>),
    /// Like [`Self::TCGETS`], with explicit speeds.
    TCGETS2(UserPtrMut<Termios2>),
    /// Like [`Self::TCSETS`], with explicit speeds.
    TCSETS2(UserPtr<Termios2>),
    /// Like [`Self::TCSETSW`], with explicit speeds.
    TCSETSW2(UserPtr<Termios2>),
    /// Like [`Self::TCSETSF`], with explicit speeds.
    TCSETSF2(UserPtr<Termios2>),
    /// Drain output when nonzero; zero requests an unsupported serial break.
    TCSBRK(u32),
    /// Discard input (0), output (1), or both (2).
    TCFLSH(u32),
    /// Make the terminal the caller's controlling terminal, stealing it from
    /// another session when nonzero.
    TIOCSCTTY(u32),
    /// Get window size.
    TIOCGWINSZ(UserPtrMut<Winsize>),
    /// Set window size.
    TIOCSWINSZ(UserPtr<Winsize>),
    /// Get the terminal's foreground process group.
    TIOCGPGRP(UserPtrMut<i32>),
    /// Set the terminal's foreground process group.
    TIOCSPGRP(UserPtr<i32>),
    /// Get the session the terminal controls.
    TIOCGSID(UserPtrMut<i32>),
    /// Obtain device unit number, which can be used to generate
    /// the filename of the pseudo-terminal slave device.
    TIOCGPTN(UserPtrMut<u32>),
    /// Lock (nonzero) or unlock (zero) the pseudo-terminal slave device.
    TIOCSPTLCK(UserPtr<i32>),
    /// Get whether the pseudo-terminal slave device is locked.
    TIOCGPTLCK(UserPtrMut<i32>),
    /// Enables or disables non-blocking mode
    FIONBIO(UserPtr<i32>),
    /// Set close on exec
    FIOCLEX,
    Raw {
        cmd: u32,
        arg: UserPtrMut<u8>,
    },
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct MRemapFlags: u32 {
        /// Permit the kernel to relocate the mapping to a new virtual address, if necessary.
        const MREMAP_MAYMOVE = 1;
        /// Place the mapping at exactly the address specified in `new_address`.
        const MREMAP_FIXED = 2;
        /// Don't unmap the old mapping.
        /// This is only valid when `MREMAP_FIXED` is also specified.
        const MREMAP_DONTUNMAP = 4;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

bitflags::bitflags! {
    /// Flags controlling synchronization of memory mappings with their backing files.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct MsyncFlags: u32 {
        /// Schedule the write-back without waiting for it.
        const MS_ASYNC = 1;
        /// Invalidate other mappings of the same file.
        const MS_INVALIDATE = 2;
        /// Write back and wait for the write-back to complete.
        const MS_SYNC = 4;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

#[repr(u32)]
#[non_exhaustive]
#[derive(Debug, IntEnum)]
pub enum AddressFamily {
    UNIX = 1,
    INET = 2,
    INET6 = 10,
    NETLINK = 16,
    VSOCK = 40,
}

/// `PF_VSOCK`, the protocol an `AF_VSOCK` socket takes besides 0.
pub const PF_VSOCK: u8 = 40;

/// `VMADDR_FLAG_TO_HOST`, the only [`SockAddrVm::svm_flags`] bit Linux accepts.
pub const VMADDR_FLAG_TO_HOST: u8 = 1;

/// `struct sockaddr_vm`, an `AF_VSOCK` address.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
pub struct SockAddrVm {
    pub svm_family: u16,
    pub svm_reserved1: u16,
    pub svm_port: u32,
    pub svm_cid: u32,
    pub svm_flags: u8,
    pub svm_zero: [u8; 3],
}

const _: () = assert!(size_of::<SockAddrVm>() == 16);

#[repr(u32)]
#[non_exhaustive]
#[derive(Clone, Copy, Debug, IntEnum)]
pub enum SockType {
    Stream = 1,
    Datagram = 2,
    Raw = 3,
    SeqPacket = 5,
}

bitflags::bitflags! {
    #[derive(Debug, Clone, Copy)]
    pub struct SockFlags: core::ffi::c_uint {
        const NONBLOCK = OFlags::NONBLOCK.bits();
        const CLOEXEC = OFlags::CLOEXEC.bits();
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

/// struct for SO_LINGER option
#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct Linger {
    pub onoff: u32,  /* Linger active		*/
    pub linger: u32, /* How long to linger for	*/
}

/// IP Protocols
#[repr(u8)]
#[non_exhaustive]
#[derive(IntEnum, Debug)]
pub enum IPProtocol {
    Default = 0,
    ICMP = 1,
    TCP = 6,
    UDP = 17,
    RAW = 255,
}

#[repr(u8)]
#[derive(Debug, IntEnum)]
pub enum UnixProtocol {
    Default = 0,
    UNIX = 1,
}

#[repr(u32)]
#[non_exhaustive]
#[derive(Debug, IntEnum, Clone, Copy)]
pub enum IpOption {
    TOS = 1,
    RECVERR = 11,
    /// `SO_ORIGINAL_DST`.
    ORIGINAL_DST = 80,
}

#[repr(u32)]
#[derive(Debug, IntEnum, Clone, Copy)]
pub enum SocketOption {
    REUSEADDR = 2,
    TYPE = 3,
    ERROR = 4,
    BROADCAST = 6,
    SNDBUF = 7,
    RCVBUF = 8,
    KEEPALIVE = 9,
    /// This option controls the action taken when unsent messages queue on
    /// a socket and close() is performed. If SO_LINGER is set, the system
    /// shall block the process during close() until it can transmit the data
    /// or until the time expires.
    LINGER = 13,
    PEERCRED = 17,
    RCVTIMEO = 20,
    SNDTIMEO = 21,
}

#[repr(u32)]
#[derive(Debug, IntEnum, Clone, Copy)]
pub enum TcpOption {
    NODELAY = 1,
    CORK = 3,
    /// Start keeplives after this period
    KEEPIDLE = 4,
    /// Interval between keepalives
    KEEPINTVL = 5,
    /// Number of keepalives before death
    KEEPCNT = 6,
    INFO = 11,
    CONGESTION = 13,
}

#[derive(Debug, Clone, Copy)]
pub enum SocketOptionName {
    IP(IpOption),
    Socket(SocketOption),
    TCP(TcpOption),
}

#[repr(u32)]
#[derive(Debug, IntEnum)]
pub enum SocketOptionLevel {
    IP = 0,
    SOCKET = 1,
    TCP = 6,
    UDP = 17,
    RAW = 255,
}

impl SocketOptionName {
    pub fn try_from(level: u32, optname: u32) -> Option<Self> {
        let level = SocketOptionLevel::try_from(level).ok()?;
        match level {
            SocketOptionLevel::IP => Some(Self::IP(IpOption::try_from(optname).ok()?)),
            SocketOptionLevel::SOCKET => Some(Self::Socket(SocketOption::try_from(optname).ok()?)),
            SocketOptionLevel::TCP => Some(Self::TCP(TcpOption::try_from(optname).ok()?)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct Ucred {
    pub pid: u32,
    pub uid: u32,
    pub gid: u32,
}

// Linux's LP64 `__kernel_old_time_t` and `__kernel_suseconds_t` are both signed `long`.
cfg_if::cfg_if! {
    if #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64"))] {
        pub type time_t = i64;
        pub type suseconds_t = i64;
    } else {
        compile_error!("Unsupported architecture");
    }
}

/// Set a file timestamp to the current time.
pub const UTIME_NOW: u64 = (1 << 30) - 1;
/// Leave a file timestamp unchanged.
pub const UTIME_OMIT: u64 = (1 << 30) - 2;

/// Linux's `struct utimbuf` for `utime`.
#[repr(C)]
#[derive(Debug, Clone, Copy, Default, FromBytes, IntoBytes, Immutable)]
pub struct Utimbuf {
    pub actime: i64,
    pub modtime: i64,
}

/// timespec from [Linux](https://elixir.bootlin.com/linux/v5.19.17/source/include/uapi/linux/time_types.h#L7)
#[derive(Debug, Clone, Copy, PartialOrd, PartialEq, Eq, FromBytes, IntoBytes, Default)]
#[repr(C)]
pub struct Timespec {
    /// Seconds.
    pub tv_sec: i64,

    /// Nanoseconds. Must be less than 1_000_000_000.
    pub tv_nsec: u64,
}

impl TryFrom<Timespec> for Duration {
    type Error = errno::Errno;

    fn try_from(value: Timespec) -> Result<Self, Self::Error> {
        // On 32-bit architectures, `tv_nsec` may be defined in user mode as
        // pointer sized. Ignore any high padding bits.
        let nsec: usize = value.tv_nsec.trunc();
        if nsec >= 1_000_000_000 {
            return Err(errno::Errno::EINVAL);
        }
        Ok(Duration::new(
            u64::try_from(value.tv_sec).map_err(|_| errno::Errno::EINVAL)?,
            nsec.trunc(),
        ))
    }
}

impl From<Duration> for Timespec {
    fn from(value: Duration) -> Self {
        Timespec {
            tv_sec: value.as_secs().reinterpret_as_signed(),
            tv_nsec: value.subsec_nanos().into(),
        }
    }
}

/// itimerspec from [Linux](https://elixir.bootlin.com/linux/v5.19.17/source/include/uapi/linux/time_types.h#L12)
#[derive(Debug, Clone, Copy, PartialEq, Eq, FromBytes, IntoBytes, Default)]
#[repr(C)]
pub struct Itimerspec {
    /// Timer period.
    pub it_interval: Timespec,

    /// Time until the next expiration.
    pub it_value: Timespec,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes)]
pub struct Timespec32 {
    pub tv_sec: i32,
    pub tv_nsec: u32,
}

impl From<Timespec32> for Timespec {
    fn from(value: Timespec32) -> Self {
        Timespec {
            tv_sec: value.tv_sec.into(),
            tv_nsec: value.tv_nsec.into(),
        }
    }
}

impl TryFrom<Timespec32> for Duration {
    type Error = errno::Errno;

    fn try_from(value: Timespec32) -> Result<Self, Self::Error> {
        Timespec::from(value).try_into()
    }
}

impl From<Duration> for Timespec32 {
    fn from(value: Duration) -> Self {
        Timespec32 {
            // Silently truncate if needed, just like Linux would do.
            tv_sec: value.as_secs().reinterpret_as_signed().trunc(),
            tv_nsec: value.subsec_nanos(),
        }
    }
}

#[repr(C)]
#[derive(Default, Clone, Copy, FromBytes, IntoBytes, Immutable)]
pub struct TimeVal {
    pub tv_sec: time_t,
    pub tv_usec: suseconds_t,
}

impl TimeVal {
    /// Converts a `select` timeout. Like Linux, this carries whole seconds out of
    /// `tv_usec` before validating; the plain `TryFrom` conversion requires a
    /// normalized value.
    fn select_timeout(self) -> Result<Duration, errno::Errno> {
        let normalized = Self {
            tv_sec: self
                .tv_sec
                .checked_add(self.tv_usec / 1_000_000)
                .ok_or(errno::Errno::EINVAL)?,
            tv_usec: self.tv_usec % 1_000_000,
        };
        normalized.try_into()
    }
}

/// Linux `struct rusage`.
///
/// Counters use the guest's 64-bit `long`, not the host's `c_long`.
#[repr(C)]
#[derive(Default, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[allow(clippy::struct_field_names, reason = "field names match Linux")]
pub struct Rusage {
    /// User time used.
    ru_utime: TimeVal,
    /// System time used.
    ru_stime: TimeVal,
    /// Maximum resident set size.
    ru_maxrss: i64,
    /// Integral shared memory size.
    ru_ixrss: i64,
    /// Integral unshared data size.
    ru_idrss: i64,
    /// Integral unshared stack size.
    ru_isrss: i64,
    /// Page reclaims.
    ru_minflt: i64,
    /// Page faults.
    ru_majflt: i64,
    /// Swaps.
    ru_nswap: i64,
    /// Block input operations.
    ru_inblock: i64,
    /// Block output operations.
    ru_oublock: i64,
    /// Messages sent.
    ru_msgsnd: i64,
    /// Messages received.
    ru_msgrcv: i64,
    /// Signals received.
    ru_nsignals: i64,
    /// Voluntary context switches.
    ru_nvcsw: i64,
    /// Involuntary context switches.
    ru_nivcsw: i64,
}

impl Rusage {
    /// Returns the usage of `user` and `system` CPU time, with the other counters zero.
    pub fn from_cpu_time(user: Duration, system: Duration) -> Self {
        Self {
            ru_utime: user.into(),
            ru_stime: system.into(),
            ..Self::default()
        }
    }
}

/// Clock ticks per second of the `clock_t` values reported to user space (`USER_HZ`).
pub const USER_HZ: u32 = 100;

/// Converts `duration` to `clock_t` ticks of [`USER_HZ`], saturating on overflow.
pub fn clock_ticks(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis() / u128::from(1000 / USER_HZ)).unwrap_or(i64::MAX)
}

/// Linux `struct tms`, in `clock_t` ticks of [`USER_HZ`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, FromBytes, IntoBytes, Immutable)]
pub struct Tms {
    /// User time used.
    pub tms_utime: i64,
    /// System time used.
    pub tms_stime: i64,
    /// User time used by waited-for children.
    pub tms_cutime: i64,
    /// System time used by waited-for children.
    pub tms_cstime: i64,
}
#[repr(C)]
#[derive(Clone, Default, FromBytes, IntoBytes, Immutable)]
pub struct ItimerVal {
    /// Timer interval
    interval: TimeVal,
    /// Current value
    value: TimeVal,
}

impl ItimerVal {
    pub fn new(interval: TimeVal, value: TimeVal) -> Self {
        Self { interval, value }
    }

    /// `it_value = duration`, `it_interval = 0` (single-shot timer).
    pub fn single_shot(duration: Duration) -> Self {
        Self::new(TimeVal::from(Duration::ZERO), TimeVal::from(duration))
    }

    pub fn it_interval(&self) -> TimeVal {
        self.interval
    }

    pub fn it_value(&self) -> TimeVal {
        self.value
    }
}

impl TryFrom<TimeVal> for Duration {
    type Error = errno::Errno;

    fn try_from(value: TimeVal) -> Result<Self, Self::Error> {
        let usec = u32::try_from(value.tv_usec).map_err(|_| errno::Errno::EINVAL)?;
        if usec >= 1_000_000 {
            return Err(errno::Errno::EINVAL);
        }
        Ok(Duration::new(
            u64::try_from(value.tv_sec).map_err(|_| errno::Errno::EINVAL)?,
            usec * 1000,
        ))
    }
}

impl From<Duration> for TimeVal {
    fn from(value: Duration) -> Self {
        TimeVal {
            // Silently truncate if needed, just like Linux would do.
            tv_sec: value.as_secs().reinterpret_as_signed().trunc(),
            #[cfg_attr(target_pointer_width = "32", expect(clippy::useless_conversion))]
            tv_usec: value.subsec_micros().into(),
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes)]
pub struct TimeZone {
    tz_minuteswest: i32,
    tz_dsttime: i32,
}

impl TimeZone {
    /// Create a new TimeZone with the given minutes west of UTC and DST time flag
    pub fn new(tz_minuteswest: i32, tz_dsttime: i32) -> Self {
        Self {
            tz_minuteswest,
            tz_dsttime,
        }
    }
}

/// Codes for the `arch_prctl` syscall.
#[repr(u32)]
#[non_exhaustive]
#[derive(Debug, IntEnum)]
pub enum ArchPrctlCode {
    /// Set the 64-bit base for the FS register
    #[cfg(target_arch = "x86_64")]
    SetFs = 0x1002,
    /// Return the 64-bit base value for the FS register of the calling thread
    #[cfg(target_arch = "x86_64")]
    GetFs = 0x1003,

    /* CET (Control-flow Enforcement Technology) ralated operations; each of these simply will return EINVAL */
    CETStatus = 0x3001,
    CETDisable = 0x3002,
    CETLock = 0x3003,
}

/// Argument for the `arch_prctl` syscall, corresponding to the [`ArchPrctlCode`] enum.
#[non_exhaustive]
#[derive(Debug)]
pub enum ArchPrctlArg {
    #[cfg(target_arch = "x86_64")]
    SetFs(usize),
    #[cfg(target_arch = "x86_64")]
    GetFs(UserPtrMut<usize>),

    CETStatus,
    CETDisable,
    CETLock,
}

/// Flags for the clone3 system call as defined in `/usr/include/linux/sched.h`.
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(transparent)]
pub struct CloneFlags(u64);

bitflags::bitflags! {
    impl CloneFlags: u64 {
        /// Set if VM shared between processes
        const VM      = 0x00000100;
        /// Set if fs info shared between processes
        const FS      = 0x00000200;
        /// Set if open files shared between processes
        const FILES   = 0x00000400;
        /// Set if signal handlers and blocked signals shared
        const SIGHAND = 0x00000800;
        /// Set if a pidfd should be placed in parent
        const PIDFD   = 0x00001000;
        /// Set if we want to let tracing continue on the child too
        const PTRACE  = 0x00002000;
        /// Set if the parent wants the child to wake it up on mm_release
        const VFORK   = 0x00004000;
        /// Set if we want to have the same parent as the cloner
        const PARENT  = 0x00008000;
        /// Same thread group
        const THREAD  = 0x00010000;
        /// New mount namespace group
        const NEWNS   = 0x00020000;
        /// Share system V SEM_UNDO semantics
        const SYSVSEM = 0x00040000;
        /// Create a new TLS for the child
        const SETTLS  = 0x00080000;

        /// Set the TID in the parent
        const PARENT_SETTID  = 0x00100000;
        /// Clear the TID in the child
        const CHILD_CLEARTID = 0x00200000;
        /// Ignored.
        const DETACHED      = 0x00400000;
        /// Set if the tracing process can't force CLONE_PTRACE on this clone
        const UNTRACED       = 0x00800000;
        /// Set the TID in the child
        const CHILD_SETTID   = 0x01000000;
        /// New cgroup namespace
        const NEWCGROUP      = 0x02000000;
        /// New uts namespace
        const NEWUTS         = 0x04000000;
        /// New ipc namespace
        const NEWIPC         = 0x08000000;
        /// New user namespace
        const NEWUSER        = 0x10000000;
        /// New pid namespace
        const NEWPID         = 0x20000000;
        /// New network namespace
        const NEWNET         = 0x40000000;
        /// Clone io context
        const IO             = 0x80000000;

        /// Clear any signal handler and reset to SIG_DFL.
        const CLEAR_SIGHAND = 0x100000000;
        /// Clone into a specific cgroup given the right permissions.
        const INTO_CGROUP   = 0x200000000;

        /// New time namespace
        const NEWTIME = 0x00000080;

        const _ = !0; // Externally defined flags
    }
}

/// Arguments for the `clone3` syscall.
#[repr(C, align(8))]
#[derive(Clone, Debug, FromBytes, IntoBytes)]
pub struct CloneArgs {
    pub flags: CloneFlags,
    pub pidfd: u64,
    pub child_tid: u64,
    pub parent_tid: u64,
    pub exit_signal: u64,
    pub stack: u64,
    pub stack_size: u64,
    pub tls: u64,
    pub set_tid: u64,
    pub set_tid_size: u64,
    pub cgroup: u64,
}

/// Task command name length
pub const TASK_COMM_LEN: usize = 16;

pub struct TaskParams {
    /// Process ID
    pub pid: i32,
    /// The initial uid.
    pub uid: u32,
    /// The initial effective uid.
    pub euid: u32,
    /// The initial gid.
    pub gid: u32,
    /// The initial effective gid.
    pub egid: u32,
    /// The initially blocked signals.
    pub blocked_signals: SigSet,
    /// The signals initially ignored; all other dispositions start as default.
    pub ignored_signals: SigSet,
    /// Queued signals pending at start for the process or its main thread, with their `siginfo`.
    pub pending_signals: program_startup::PendingSignalQueues,
    /// Whether the broker already has this process's descriptor table from its parent.
    pub inherited: bool,
    /// Initial launch directory, or `None` to keep the broker's working directory.
    pub cwd: Option<program_startup::InheritedCwd>,
    /// The file mode creation mask inherited from the parent, or `None` to start with `0o022`.
    pub umask: Option<u32>,
    /// The resource limits inherited from the parent, or `None` to start with the defaults.
    pub resource_limits: Option<ResourceLimitValues>,
    /// Whether the initial thread starts with `no_new_privs` set, as kept across `execve`.
    pub no_new_privs: bool,
    /// The initial thread's CPU affinity mask, as kept across `execve`, or `None` for all CPUs.
    pub cpu_affinity: Option<u32>,
    /// Whether the initial thread starts with `PR_SVE_VL_INHERIT` set, as kept across `execve`.
    #[cfg(target_arch = "aarch64")]
    pub sve_vl_inherit: bool,
    /// The filename the program was executed with, exposed as `AT_EXECFN`, or `None` to use the
    /// program path as given to the loader.
    pub execfn: Option<alloc::string::String>,
}

/// The longest host name or NIS domain name, in bytes, not counting a terminating NUL (Linux's
/// `__NEW_UTS_LEN`).
pub const UTS_NAME_LENGTH: usize = 64;

// Every name Linux accepts fits in LiteBox's host names.
const _: () =
    assert!(UTS_NAME_LENGTH <= litebox_broker_protocol::process::MAX_HOST_NAME_SIZE as usize);

#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct Utsname {
    pub sysname: [u8; 65],
    pub nodename: [u8; 65],
    pub release: [u8; 65],
    pub version: [u8; 65],
    pub machine: [u8; 65],
    pub domainname: [u8; 65],
}

/// Linux's 64-bit `struct statfs`.
#[cfg(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
))]
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, FromBytes, IntoBytes, Immutable)]
pub struct Statfs {
    pub f_type: i64,
    pub f_bsize: i64,
    pub f_blocks: u64,
    pub f_bfree: u64,
    pub f_bavail: u64,
    pub f_files: u64,
    pub f_ffree: u64,
    pub f_fsid: [i32; 2],
    pub f_namelen: i64,
    pub f_frsize: i64,
    pub f_flags: i64,
    pub f_spare: [i64; 4],
}

bitflags::bitflags! {
    #[derive(Debug)]
    /// Flags for the `getrandom` syscall.
    pub struct RngFlags: i32 {
        /// When reading from the random source, getrandom() blocks if no random bytes are available,
        /// and when reading from the urandom source, it blocks if the entropy pool has not yet been initialized.
        const NONBLOCK = 1;
        /// Random bytes are drawn from the random source (i.e., same as `/dev/random`)
        /// instead of the urandom source.
        const RANDOM = 2;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

#[cfg(not(target_arch = "riscv32"))]
pub type rlim_t = usize;

/// Used by getrlimit and setrlimit syscalls
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, FromBytes, IntoBytes, Immutable)]
pub struct Rlimit {
    pub rlim_cur: rlim_t,
    pub rlim_max: rlim_t,
}

/// Used by prlimit64 syscall
#[repr(C)]
#[derive(Clone, Copy, FromBytes, IntoBytes)]
pub struct Rlimit64 {
    pub rlim_cur: u64,
    pub rlim_max: u64,
}

pub fn rlimit_to_rlimit64(rlim: Rlimit) -> Rlimit64 {
    Rlimit64 {
        rlim_cur: if rlim.rlim_cur == rlim_t::MAX {
            u64::MAX
        } else {
            rlim.rlim_cur as u64
        },
        rlim_max: if rlim.rlim_max == rlim_t::MAX {
            u64::MAX
        } else {
            rlim.rlim_max as u64
        },
    }
}

pub fn rlimit64_to_rlimit(rlim: Rlimit64) -> Rlimit {
    Rlimit {
        rlim_cur: if rlim.rlim_cur >= rlim_t::MAX as u64 {
            rlim_t::MAX
        } else {
            rlim.rlim_cur.trunc()
        },
        rlim_max: if rlim.rlim_max >= rlim_t::MAX as u64 {
            rlim_t::MAX
        } else {
            rlim.rlim_max.trunc()
        },
    }
}

#[repr(i32)]
#[derive(Clone, Copy, Debug, IntEnum)]
pub enum RlimitResource {
    /// CPU time in sec
    CPU = 0,
    /// Max filesize
    FSIZE = 1,
    /// Max data size
    DATA = 2,
    /// Max stack size
    STACK = 3,
    /// Max core file size
    CORE = 4,
    /// Max resident set size
    RSS = 5,
    /// Max number of processes
    NPROC = 6,
    /// Max number of open files
    NOFILE = 7,
    /// Max number of locked memory
    MEMLOCK = 8,
    /// Max address space
    AS = 9,
    /// Max number of file locks held
    LOCKS = 10,
    /// Max number of pending signals
    SIGPENDING = 11,
    /// Max bytes in POSIX mqueues
    MSGQUEUE = 12,
    /// max nice prio allowed to raise to 0-39 for nice level 19 .. -20
    NICE = 13,
    /// Max realtime priority
    RTPRIO = 14,
    /// timeout for RT tasks in us
    RTTIME = 15,
}
impl RlimitResource {
    /// Maximum value for RlimitResource
    pub const RLIM_NLIMITS: usize = RlimitResource::RTTIME as usize + 1;
}

/// Shim-owned soft and hard limits. NOFILE has no slot because it lives in the broker.
pub type ResourceLimitValues = [Rlimit; RlimitResource::RLIM_NLIMITS - 1];

impl RlimitResource {
    /// Index in the shim's limit array, or `None` for broker-owned NOFILE.
    pub const fn shim_limit_index(self) -> Option<usize> {
        match self {
            Self::NOFILE => None,
            _ if (self as usize) < Self::NOFILE as usize => Some(self as usize),
            _ => Some(self as usize - 1),
        }
    }
}

// FUTURE: The rust compiler is currently confused (in the shim, where a pointer
// to this is taken) by the overly recursive nature of the trait bounds if we
// actually set the types up for this the way they are in the comments, rather
// than the `usize`s (Note: the separate issue of `Unaligned` when using that
// variant is fixed simply by using `zerocopy::Usize`, and is not the issue
// being referred to here).  Using the RobustList based types here causes a
// E0275 (see `rustc --explain E0275`) on `Sized` and `FromBytes`. There is some
// belief that minor restructuring should allow rustc to properly discover that
// all the requirements are satisfied, but currently, that is considered beyond
// the scope of the changes in the PR that introduced the
// `FromBytes`/`IntoBytes` implementation here.
/// XXX: The types in this struct might be changed to stronger types in the
/// future.
#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct RobustList {
    pub next: usize, // Platform::RawConstPointer<RobustList<Platform>>,
}

#[repr(C)]
#[derive(Clone, FromBytes, IntoBytes)]
// FUTURE: The rust compiler is currently confused (in the shim, where a pointer
// to this is taken) by the overly recursive nature of the trait bounds if we
// actually set the types up for this the way they are in the comments, rather
// than the `usize`s (Note: the separate issue of `Unaligned` when using that
// variant is fixed simply by using `zerocopy::Usize`, and is not the issue
// being referred to here).  Using the RobustList based types here causes a
// E0275 (see `rustc --explain E0275`) on `Sized` and `FromBytes`. There is some
// belief that minor restructuring should allow rustc to properly discover that
// all the requirements are satisfied, but currently, that is considered beyond
// the scope of the changes in the PR that introduced the
// `FromBytes`/`IntoBytes` implementation here.
/// XXX: The types in this struct might be changed to stronger types in the
/// future.
pub struct RobustListHead {
    /// The head of the list. Points back to itself if empty.
    pub list: RobustList, // RobustList<Platform>,
    /// This relative offset is set by user-space, it gives the kernel
    /// the relative position of the futex field to examine. This way
    /// we keep userspace flexible, to freely shape its data-structure,
    /// without hardcoding any particular offset into the kernel.
    pub futex_offset: usize,
    /// The death of the thread may race with userspace setting
    /// up a lock's links. So to handle this race, userspace first
    /// sets this field to the address of the to-be-taken lock,
    /// then does the lock acquire, and then adds itself to the
    /// list, and then clears this field. Hence the kernel will
    /// always have full knowledge of all locks that the thread
    /// _might_ have taken. We check the owner TID in any case,
    /// so only truly owned locks will be handled.
    pub list_op_pending: usize, // Platform::RawConstPointer<RobustList<Platform>>,
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct EpollCreateFlags: core::ffi::c_uint {
        const EPOLL_CLOEXEC = OFlags::CLOEXEC.bits();
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

#[repr(i32)]
#[derive(Debug, IntEnum, PartialEq, Eq)]
pub enum EpollOp {
    EpollCtlAdd = 1,
    EpollCtlDel = 2,
    EpollCtlMod = 3,
}

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(C)]
#[cfg_attr(target_arch = "x86_64", repr(packed))]
pub struct EpollEvent {
    pub events: u32,
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    pub padding: u32,
    pub data: u64,
}

impl EpollEvent {
    pub fn new(events: u32, data: u64) -> Self {
        Self {
            events,
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            padding: 0,
            data,
        }
    }
}

#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(C)]
pub struct Pollfd {
    pub fd: i32,
    pub events: i16,
    pub revents: i16,
}

#[repr(i32)]
#[derive(Debug, IntEnum)]
pub enum MadviseBehavior {
    /// Normal behavior, no special treatment
    Normal = 0,
    /// Expect random page references
    Random = 1,
    /// Expect sequential page references
    Sequential = 2,
    /// Will need these pages
    WillNeed = 3,
    /// Do not expect access in the near future
    DontNeed = 4,

    /* common parameters: try to keep these consistent across architectures */
    /// Free pages only if memory pressure
    Free = 8,
    /// Remove these pages & resources
    Remove = 9,
    /// Don't inherit across fork
    DontFork = 10,
    /// Do inherit across fork
    DoFork = 11,
    /// Poison a page for testing
    HWPoison = 100,
    /// Soft offline page for testing
    SoftOffline = 101,

    /// KSM may merge identical pages
    Mergeable = 12,
    /// KSM may not merge identical pages
    Unmergeable = 13,
    /// Worth backing with hugepages
    HugePage = 14,
    /// Not worth backing with hugepages
    NoHugePage = 15,

    /// Explicitly exclude from core dumps,
    /// overrides the coredump filter bits
    DontDump = 16,
    /// Clear the MADV_DONTDUMP flag
    DoDump = 17,

    /// Zero memory on fork, child only
    WipeOnFork = 18,
    /// Undo MADV_WIPEONFORK
    KeepOnFork = 19,

    // Deactivate these pages
    Cold = 20,
    /// reclaim these pages
    Pageout = 21,

    /// populate (prefault) page tables readable
    PopulateRead = 22,
    /// populate (prefault) page tables writable
    PopulateWrite = 23,

    /// like DONTNEED, but drop locked pages too
    DontNeedLocked = 24,
}

/// Synthetic total RAM, in bytes, reported by `sysinfo`.
pub const SYNTHETIC_TOTAL_RAM_BYTES: usize = 4 * 1024 * 1024 * 1024;
/// Synthetic free RAM, in bytes, reported by `sysinfo`.
pub const SYNTHETIC_FREE_RAM_BYTES: usize = 2 * 1024 * 1024 * 1024;

/// Linux's `struct sysinfo`.
#[repr(C)]
#[derive(Clone, Debug, Default, FromBytes, IntoBytes)]
pub struct Sysinfo {
    /// Seconds since boot
    pub uptime: usize,
    /// 1, 5, and 15 minute load averages
    pub loads: [usize; 3],
    /// Total usable main memory size
    pub totalram: usize,
    /// Available memory size
    pub freeram: usize,
    /// Amount of shared memory
    pub sharedram: usize,
    /// Memory used by buffers
    pub bufferram: usize,
    /// Total swap space size
    pub totalswap: usize,
    /// swap space still available
    pub freeswap: usize,
    /// Number of current processes
    pub procs: u16,
    /// Explicit padding for m68k
    pub pad: u16,
    /// Padding that aligns `totalhigh`.
    #[allow(clippy::pub_underscore_fields)]
    pub _pad_high: u32,
    /// Total high memory size
    pub totalhigh: usize,
    /// Available high memory size
    pub freehigh: usize,
    /// Memory unit size in bytes
    pub mem_unit: u32,
    /// Padding: libc5 uses this..
    #[allow(clippy::pub_underscore_fields)]
    pub _f: [u8; 20 - 2 * core::mem::size_of::<usize>() - core::mem::size_of::<u32>()],
    /// Padding that rounds the size up to the alignment of `usize`.
    #[allow(clippy::pub_underscore_fields)]
    pub _pad_end: u32,
}

bitflags::bitflags! {
    /// Represents a set of Linux capabilities.
    pub struct CapSet: u64 {
        const CHOWN = 1 << 0;
        const DAC_OVERRIDE = 1 << 1;
        const DAC_READ_SEARCH = 1 << 2;
        const FOWNER = 1 << 3;
        const FSETID = 1 << 4;
        const KILL = 1 << 5;
        const SETGID = 1 << 6;
        const SETUID = 1 << 7;
        const SETPCAP = 1 << 8;
        const LINUX_IMMUTABLE = 1 << 9;
        const NET_BIND_SERVICE = 1 << 10;
        const NET_BROADCAST = 1 << 11;
        const NET_ADMIN = 1 << 12;
        const NET_RAW = 1 << 13;
        const IPC_LOCK = 1 << 14;
        const IPC_OWNER = 1 << 15;
        const SYS_MODULE = 1 << 16;
        const SYS_RAWIO = 1 << 17;
        const SYS_CHROOT = 1 << 18;
        const SYS_PTRACE = 1 << 19;
        const SYS_PACCT = 1 << 20;
        const SYS_ADMIN = 1 << 21;
        const SYS_BOOT = 1 << 22;
        const SYS_NICE = 1 << 23;
        const SYS_RESOURCE = 1 << 24;
        const SYS_TIME = 1 << 25;
        const SYS_TTY_CONFIG = 1 << 26;
        const MKNOD = 1 << 27;
        const LEASE = 1 << 28;
        const AUDIT_WRITE = 1 << 29;
        const AUDIT_CONTROL = 1 << 30;
        const SETFCAP = 1 << 31;
        const MAC_OVERRIDE = 1 << 32;
        const MAC_ADMIN = 1 << 33;
        const SYSLOG = 1 << 34;
        const WAKE_ALARM = 1 << 35;
        const BLOCK_SUSPEND = 1 << 36;
        const AUDIT_READ = 1 << 37;
        const PERFMON = 1 << 38;
        const BPF = 1 << 39;
        const CHECKPOINT_RESTORE = 1u64 << 40;

        const LAST_CAP = Self::CHECKPOINT_RESTORE.bits();
        const _ = !0; // Externally defined flags
    }
}

/// Header structure used for the `capget` and `capset` syscalls.
#[repr(C)]
#[derive(Clone, Debug, FromBytes, IntoBytes)]
pub struct CapHeader {
    pub version: u32,
    pub pid: u32,
}

/// Data structure used for the `capget` and `capset` syscalls.
#[repr(C)]
#[derive(Clone, Debug, FromBytes, IntoBytes)]
pub struct CapData {
    pub effective: u32,
    pub permitted: u32,
    pub inheritable: u32,
}

/// Linux scheduling policies recognized by the scheduling syscalls.
#[repr(i32)]
#[derive(Debug, Clone, Copy, IntEnum)]
pub enum SchedPolicy {
    /// `SCHED_OTHER`.
    Other = 0,
    /// `SCHED_FIFO`.
    Fifo = 1,
    /// `SCHED_RR`.
    RoundRobin = 2,
    /// `SCHED_BATCH`.
    Batch = 3,
    /// `SCHED_IDLE`.
    Idle = 5,
}

impl SchedPolicy {
    /// The range of static priorities accepted by this policy.
    #[must_use]
    pub fn priorities(self) -> core::ops::RangeInclusive<usize> {
        match self {
            Self::Fifo | Self::RoundRobin => 1..=99,
            Self::Other | Self::Batch | Self::Idle => 0..=0,
        }
    }
}

/// Linux's `struct sched_param`.
#[repr(C)]
#[derive(Clone, Debug, Default, FromBytes, IntoBytes)]
pub struct SchedParam {
    pub sched_priority: i32,
}

#[repr(C, packed)]
#[derive(Clone, FromBytes, IntoBytes)]
pub struct LinuxDirent64 {
    /// Inode number
    pub ino: u64,
    /// Filesystem-specific value with no specific meaning to user space.
    /// We use it to locate a directory entry
    pub off: u64,
    /// Length of this dirent (including the following name and padding)
    pub len: u16,
    /// File type
    pub typ: u8,
    /// File name (null-terminated)
    ///
    /// This is a flexible array member (FAM) with variable length. The actual name data
    /// follows immediately after this struct in memory.
    #[allow(clippy::pub_underscore_fields)]
    pub __name: [u8; 0],
}

/// A clock named by a clock ID.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClockId {
    RealTime,
    Monotonic,
    MonotonicRaw,
    RealTimeCoarse,
    MonotonicCoarse,
    BootTime,
    /// A clock measuring CPU time.
    Cpu(CpuClock),
}

impl TryFrom<i32> for ClockId {
    type Error = i32;

    /// Decodes `clock_id`, returning it back if it names no supported clock.
    fn try_from(clock_id: i32) -> Result<Self, i32> {
        Ok(match clock_id {
            CLOCK_REALTIME => Self::RealTime,
            CLOCK_MONOTONIC => Self::Monotonic,
            CLOCK_PROCESS_CPUTIME_ID => Self::Cpu(CpuClock {
                target: CpuClockTarget::Process(0),
                kind: CpuClockKind::Sched,
            }),
            CLOCK_THREAD_CPUTIME_ID => Self::Cpu(CpuClock {
                target: CpuClockTarget::Thread(0),
                kind: CpuClockKind::Sched,
            }),
            CLOCK_MONOTONIC_RAW => Self::MonotonicRaw,
            CLOCK_REALTIME_COARSE => Self::RealTimeCoarse,
            CLOCK_MONOTONIC_COARSE => Self::MonotonicCoarse,
            CLOCK_BOOTTIME => Self::BootTime,
            // A negative clock ID encodes a CPU clock as `!id << 3 | thread << 2 | kind`. Kind 3
            // names no CPU clock, but a clock backed by a file descriptor if thread is 0.
            ..0 => {
                let kind = match clock_id & 3 {
                    0 => CpuClockKind::Prof,
                    1 => CpuClockKind::Virt,
                    2 => CpuClockKind::Sched,
                    _ => return Err(clock_id),
                };
                let id = !(clock_id >> 3);
                let target = if clock_id & 4 == 0 {
                    CpuClockTarget::Process(id)
                } else {
                    CpuClockTarget::Thread(id)
                };
                Self::Cpu(CpuClock { target, kind })
            }
            _ => return Err(clock_id),
        })
    }
}

/// A clock measuring the CPU time of a process or thread, as named by `CLOCK_PROCESS_CPUTIME_ID`,
/// `CLOCK_THREAD_CPUTIME_ID`, or a negative clock ID such as those from `clock_getcpuclockid` and
/// `pthread_getcpuclockid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuClock {
    pub target: CpuClockTarget,
    pub kind: CpuClockKind,
}

/// The process or thread whose CPU time a [`CpuClock`] measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuClockTarget {
    /// The process with this ID, or the caller's process if 0.
    Process(i32),
    /// The thread with this ID, or the calling thread if 0.
    Thread(i32),
}

/// The CPU time a [`CpuClock`] counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuClockKind {
    /// User and system time.
    Prof,
    /// User time.
    Virt,
    /// Time scheduled on a CPU.
    Sched,
}

#[cfg(test)]
mod clock_id_tests {
    use super::*;

    #[test]
    fn decodes_cpu_clocks() {
        let cpu = |target, kind| Ok(ClockId::Cpu(CpuClock { target, kind }));
        assert_eq!(
            ClockId::try_from(CLOCK_PROCESS_CPUTIME_ID),
            cpu(CpuClockTarget::Process(0), CpuClockKind::Sched)
        );
        assert_eq!(
            ClockId::try_from(CLOCK_THREAD_CPUTIME_ID),
            cpu(CpuClockTarget::Thread(0), CpuClockKind::Sched)
        );
        // `clock_getcpuclockid(0)`.
        assert_eq!(
            ClockId::try_from(-6),
            cpu(CpuClockTarget::Process(0), CpuClockKind::Sched)
        );
        // `pthread_getcpuclockid` for thread 42.
        assert_eq!(
            ClockId::try_from((!42 << 3) | 4 | 2),
            cpu(CpuClockTarget::Thread(42), CpuClockKind::Sched)
        );
        assert_eq!(
            ClockId::try_from(!7 << 3),
            cpu(CpuClockTarget::Process(7), CpuClockKind::Prof)
        );
        assert_eq!(
            ClockId::try_from((!7 << 3) | 1),
            cpu(CpuClockTarget::Process(7), CpuClockKind::Virt)
        );
        // Clocks backed by a file descriptor, an invalid kind, and unassigned IDs.
        for clock_id in [(!3 << 3) | 3, (!3 << 3) | 4 | 3, 12] {
            assert_eq!(ClockId::try_from(clock_id), Err(clock_id));
        }
    }
}

bitflags::bitflags! {
    #[derive(Debug)]
    pub struct TimerFlags: i32 {
        const ABSTIME = 0x1; // TIMER_ABSTIME
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

#[non_exhaustive]
#[repr(i32)]
#[derive(Debug, IntEnum, PartialEq)]
pub enum FutexOperation {
    Wait = 0,
    Wake = 1,
    WaitBitset = 9,
    WakeBitset = 10,
}

bitflags::bitflags! {
    #[derive(Clone, Copy, Debug)]
    pub struct FutexFlags: i32 {
        const PRIVATE = 0x80; // FUTEX_PRIVATE_FLAG
        const CLOCK_REALTIME = 0x100; // FUTEX_CLOCK_REALTIME
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;

        const FUTEX_CMD_MASK = !(FutexFlags::PRIVATE.bits() | FutexFlags::CLOCK_REALTIME.bits());
    }
}

#[non_exhaustive]
#[derive(Debug)]
pub enum FutexArgs {
    Wait {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
        val: u32,
        /// Note: for FUTEX_WAIT, timeout is interpreted as a relative
        /// value. This differs from other futex operations, where
        /// timeout is interpreted as an absolute value.
        timeout: TimeParam,
    },
    WaitBitset {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
        val: u32,
        timeout: TimeParam,
        bitmask: u32,
    },
    Wake {
        addr: UserPtrMut<u32>,
        flags: FutexFlags,
        count: u32,
    },
    /// Wakes waiters on `addr` whose `FUTEX_WAIT_BITSET` bitset intersects `bitmask`.
    WakeBitset {
        /// The futex word whose waiters to wake.
        addr: UserPtrMut<u32>,
        /// Option flags, such as [`FutexFlags::PRIVATE`].
        flags: FutexFlags,
        /// The most waiters to wake.
        count: u32,
        /// The bitset that selects waiters.
        bitmask: u32,
    },
}

impl FutexArgs {
    /// Returns the option flags of the operation, such as [`FutexFlags::PRIVATE`].
    pub fn flags(&self) -> FutexFlags {
        match *self {
            FutexArgs::Wait { flags, .. }
            | FutexArgs::WaitBitset { flags, .. }
            | FutexArgs::Wake { flags, .. }
            | FutexArgs::WakeBitset { flags, .. } => flags,
        }
    }

    /// Returns the operation's timeout, or [`TimeParam::None`] if it takes none.
    pub fn timeout(&self) -> TimeParam {
        match *self {
            FutexArgs::Wait { timeout, .. } | FutexArgs::WaitBitset { timeout, .. } => timeout,
            FutexArgs::Wake { .. } | FutexArgs::WakeBitset { .. } => TimeParam::None,
        }
    }
}

#[repr(u32)]
#[derive(Debug, IntEnum)]
pub enum PrctlOption {
    SetPDeathSig = 1,
    GetPDeathSig = 2,
    GetDumpable = 3,
    SetDumpable = 4,
    GetUnalign = 5,
    SetUnalign = 6,
    GetKeepCaps = 7,
    SetKeepCaps = 8,
    GetFpEmu = 9,
    SetFpEmu = 10,
    GetFpExc = 11,
    SetFpExc = 12,
    GetTiming = 13,
    SetTiming = 14,
    /// PR_SET_NAME: set process name
    SetName = 15,
    /// PR_GET_NAME: Get process name
    GetName = 16,
    GetEndian = 19,
    SetEndian = 20,
    GetSeccomp = 21,
    SetSeccomp = 22,
    /// PR_CAPBSET_READ: read the calling thread's capability bounding set
    CapBSetRead = 23,
    CapBSetDrop = 24,
    GetTSC = 25,
    SetTSC = 26,
    GetSecureBits = 27,
    SetSecureBits = 28,
    SetTimerSlack = 29,
    GetTimerSlack = 30,
    TaskPerfEventsDisable = 31,
    TaskPerfEventsEnable = 32,
    MCEKill = 33,
    MCEKillGet = 34,
    SetMM = 35,
    SetChildSubreaper = 36,
    GetChildSubreaper = 37,
    SetNoNewPrivs = 38,
    GetNoNewPrivs = 39,
    GetTidAddress = 40,
    SetTHPDisable = 41,
    GetTHPDisable = 42,
    // No longer implemented, but left here to ensure the numbers stay reserved:
    // MpxEnableManagement = 43,
    // MpxDisableManagement = 44,
    SetFpMode = 45,
    GetFpMode = 46,
    CapAmbient = 47,
    /// PR_SVE_SET_VL
    #[cfg(target_arch = "aarch64")]
    SveSetVl = 50,
    /// PR_SVE_GET_VL
    #[cfg(target_arch = "aarch64")]
    SveGetVl = 51,
}

#[cfg(target_arch = "aarch64")]
bitflags::bitflags! {
    /// Flags of `prctl(PR_SVE_SET_VL)` alongside the vector length in bits 0-15.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct SveSetVlFlags: usize {
        /// `PR_SVE_VL_INHERIT`: keep the vector length across `execve`.
        const INHERIT = 1 << 17;
        /// `PR_SVE_SET_VL_ONEXEC`: defer the change until the next `execve`.
        const ONEXEC = 1 << 18;
    }
}

#[non_exhaustive]
#[derive(Debug)]
pub enum PrctlArg {
    /// PR_SET_PDEATHSIG: set the calling thread's parent-death signal, or 0 for none
    SetPDeathSig(usize),
    /// PR_GET_PDEATHSIG: read the calling thread's parent-death signal
    GetPDeathSig(UserPtrMut<i32>),
    SetName(UserPtr<u8>),
    GetName(UserPtrMut<u8>),
    CapBSetRead(usize),
    /// PR_SET_CHILD_SUBREAPER: set whether this process adopts orphaned descendants
    SetChildSubreaper(usize),
    /// PR_GET_CHILD_SUBREAPER: read whether this process adopts orphaned descendants
    GetChildSubreaper(UserPtrMut<i32>),
    /// PR_GET_DUMPABLE: read whether this process is dumpable
    GetDumpable,
    /// PR_SET_DUMPABLE: set whether this process is dumpable
    SetDumpable(bool),
    /// PR_SET_NO_NEW_PRIVS: set the calling thread's `no_new_privs` flag, which can't be cleared
    SetNoNewPrivs,
    /// PR_GET_NO_NEW_PRIVS: read the calling thread's `no_new_privs` flag
    GetNoNewPrivs,
    /// PR_SVE_SET_VL: request vector length `vl` in bytes
    #[cfg(target_arch = "aarch64")]
    SveSetVl {
        vl: u16,
        flags: SveSetVlFlags,
    },
    /// PR_SVE_GET_VL
    #[cfg(target_arch = "aarch64")]
    SveGetVl,
}

#[repr(i32)]
#[derive(Debug, IntEnum)]
pub enum IntervalTimer {
    /// This timer counts down in real (i.e., wall clock) time.  At each expiration, a SIGALRM signal is generated.
    Real = 0,
    /// This timer counts down against the user-mode CPU time consumed by the process. The measurement includes CPU time
    /// consumed by all threads in the process. At each expiration, a SIGVTALRM signal is generated.
    Virtual = 1,
    /// This timer counts down against the total (i.e., both user and system) CPU time consumed by the process.
    /// The measurement includes CPU time consumed by all threads in the process. At each expiration, a SIGPROF signal is generated.
    Prof = 2,
}

/// Flags for the `receive` function.
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(transparent)]
pub struct ReceiveFlags(u32);

bitflags::bitflags! {
    impl ReceiveFlags: u32 {
        /// `MSG_CMSG_CLOEXEC`: close-on-exec for the associated file descriptor
        const CMSG_CLOEXEC = 0x40000000;
        /// `MSG_CTRUNC`: some control data was discarded, reported in `msg_flags`
        const CTRUNC = 0x8;
        /// `MSG_DONTWAIT`: non-blocking operation
        const DONTWAIT = 0x40;
        /// `MSG_ERRQUEUE`: destination for error messages
        const ERRQUEUE = 0x2000;
        /// `MSG_OOB`: requests receipt of out-of-band data
        const OOB = 0x1;
        /// `MSG_PEEK`: requests to peek at incoming messages
        const PEEK = 0x2;
        /// `MSG_TRUNC`: truncate the message
        const TRUNC = 0x20;
        /// `MSG_WAITALL`: wait for the full amount of data
        const WAITALL = 0x100;
        /// `MSG_WAITFORONE`: `recvmmsg` only — turn on `MSG_DONTWAIT` after the
        /// first message has been received.
        const WAITFORONE = 0x10000;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

/// Flags for the `send` function.
#[derive(Clone, Copy, Debug, FromBytes, IntoBytes)]
#[repr(C)]
pub struct SendFlags(u32);

bitflags::bitflags! {
    impl SendFlags: u32 {
        /// `MSG_CONFIRM`: requests confirmation of the message delivery.
        const CONFIRM = 0x800;
        /// `MSG_DONTROUTE`: send the message directly to the interface, bypassing routing.
        const DONTROUTE = 0x4;
        /// `MSG_DONTWAIT`: non-blocking operation, do not wait for buffer space to become available.
        const DONTWAIT = 0x40;
        /// `MSG_EOR`: indicates the end of a record for message-oriented sockets.
        const EOR = 0x80;
        /// `MSG_MORE`: indicates that more data will follow.
        const MORE = 0x8000;
        /// `MSG_NOSIGNAL`: prevents the sending of SIGPIPE signals when writing to a socket that is closed.
        const NOSIGNAL = 0x4000;
        /// `MSG_OOB`: sends out-of-band data.
        const OOB = 0x1;
        /// <https://docs.rs/bitflags/*/bitflags/#externally-defined-flags>
        const _ = !0;
    }
}

/// Packaged sigset pointer with its size, used by `pselect6` syscall.
#[derive(Clone, Copy, FromBytes)]
#[repr(C)]
pub struct SigSetPack {
    pub sigset: UserPtr<SigSet>,
    pub size: usize,
}

#[derive(Debug, Clone, Copy, FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct UserMsgHdr {
    /// ptr to socket address structure
    pub msg_name: UserPtrMut<u8>,
    /// size of socket address structure
    pub msg_namelen: u32,
    /// Explicit padding to match the 4-byte gap that Linux's naturally-aligned
    /// `struct user_msghdr` has between `msg_namelen` and `msg_iov` on 64-bit.
    #[cfg(target_pointer_width = "64")]
    _pad: u32,
    /// ptr to an array of `iovec` structures
    pub msg_iov: UserPtr<IoVec>,
    /// number of elements in msg_iov
    pub msg_iovlen: usize,
    /// ptr to ancillary data
    pub msg_control: UserPtr<u8>,
    /// number of bytes of ancillary data
    pub msg_controllen: usize,
    /// flags on received message
    pub msg_flags: ReceiveFlags,
    /// Explicit trailing padding to match the 4-byte gap after `msg_flags` in
    /// Linux's naturally-aligned `struct user_msghdr` on 64-bit (total size 56).
    #[cfg(target_pointer_width = "64")]
    _pad2: u32,
}

/// Linux's `struct cmsghdr`, which heads each control message in a `msghdr`'s ancillary data.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, Immutable)]
#[repr(C)]
pub struct CmsgHdr {
    /// Length of the message, header included.
    pub cmsg_len: usize,
    /// Level of the message, such as [`SocketOptionLevel::SOCKET`].
    pub cmsg_level: i32,
    /// Type of the message within its level, such as a [`SocketControlMessageType`] for
    /// [`SocketOptionLevel::SOCKET`].
    pub cmsg_type: i32,
}

impl CmsgHdr {
    /// `CMSG_LEN(0)`: the length of the header, which a message's data follows.
    pub const LEN: usize = Self::align(size_of::<Self>());

    /// Rounds `length` up as `CMSG_ALIGN` does.
    #[must_use]
    pub const fn align(length: usize) -> usize {
        length.next_multiple_of(size_of::<usize>())
    }
}

/// Linux's `SCM_MAX_FD`, the most descriptors the `SCM_RIGHTS` messages of one `sendmsg` pass.
pub const SCM_MAX_FD: usize = 253;

/// Type of a `SOL_SOCKET` control message.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, IntEnum)]
pub enum SocketControlMessageType {
    /// `SCM_RIGHTS`, which passes descriptors.
    Rights = 1,
    /// `SCM_CREDENTIALS`, which passes credentials.
    Credentials = 2,
}

/// A control message's level and type, as [`SocketOptionName`] is a socket option's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocketControlMessageName {
    /// A `SOL_IP` message, of a type LiteBox doesn't interpret.
    IP(i32),
    /// A `SOL_SOCKET` message.
    Socket(SocketControlMessageType),
    /// A `SOL_UDP` message, of a type LiteBox doesn't interpret.
    UDP(i32),
}

impl SocketControlMessageName {
    /// Returns the name of a message of `level` and `kind`, or `None` for a level with no control
    /// messages LiteBox knows, which every socket ignores.
    ///
    /// Fails with `EINVAL` for an unknown `SOL_SOCKET` type, which every socket that parses
    /// control messages rejects, as Linux's `sock_cmsg_send` and `__scm_send` do.
    pub fn try_from(level: i32, kind: i32) -> Result<Option<Self>, errno::Errno> {
        let Ok(level) = SocketOptionLevel::try_from(level.cast_unsigned()) else {
            return Ok(None);
        };
        Ok(match level {
            SocketOptionLevel::IP => Some(Self::IP(kind)),
            SocketOptionLevel::SOCKET => Some(Self::Socket(
                SocketControlMessageType::try_from(kind).map_err(|_| errno::Errno::EINVAL)?,
            )),
            SocketOptionLevel::UDP => Some(Self::UDP(kind)),
            SocketOptionLevel::TCP | SocketOptionLevel::RAW => None,
        })
    }
}

/// Linux's `struct mmsghdr`: a `msghdr` paired with the number of bytes
/// transmitted, used by `sendmmsg`/`recvmmsg`.
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes)]
#[repr(C, packed)]
pub struct UserMmsgHdr {
    /// the per-message `msghdr`
    pub msg_hdr: UserMsgHdr,
    /// bytes transmitted for this entry, written back by the kernel
    pub msg_len: u32,
    #[cfg(target_pointer_width = "64")]
    _pad: u32,
}

#[repr(i32)]
#[derive(Debug, IntEnum)]
pub enum SocketcallType {
    Socket = 1,
    Bind = 2,
    Connect = 3,
    Listen = 4,
    Accept = 5,
    GetSockname = 6,
    GetPeername = 7,
    Socketpair = 8,
    Send = 9,
    Recv = 10,
    Sendto = 11,
    Recvfrom = 12,
    Shutdown = 13,
    Setsockopt = 14,
    Getsockopt = 15,
    Sendmsg = 16,
    Recvmsg = 17,
    Accept4 = 18,
    Recvmmsg = 19,
    Sendmmsg = 20,
}

/// `how` argument to the `shutdown(2)` syscall.
#[repr(i32)]
#[derive(Debug, Clone, Copy, IntEnum)]
pub enum ShutdownHow {
    /// `SHUT_RD`.
    Read = 0,
    /// `SHUT_WR`.
    Write = 1,
    /// `SHUT_RDWR`.
    Both = 2,
}

impl ShutdownHow {
    /// Returns `true` when this `how` disables the receive side (`SHUT_RD` or `SHUT_RDWR`).
    #[must_use]
    pub fn is_shutdown_read(self) -> bool {
        matches!(self, Self::Read | Self::Both)
    }
    /// Returns `true` when this `how` disables the send side (`SHUT_WR` or `SHUT_RDWR`).
    #[must_use]
    pub fn is_shutdown_write(self) -> bool {
        matches!(self, Self::Write | Self::Both)
    }
}

/// `idtype` argument to the `waitid(2)` syscall.
#[repr(i32)]
#[derive(Debug, Clone, Copy, IntEnum)]
pub enum WaitIdType {
    /// `P_ALL`.
    All = 0,
    /// `P_PID`.
    Pid = 1,
    /// `P_PGID`.
    Pgid = 2,
    /// `P_PIDFD`.
    Pidfd = 3,
}

/// The IDs a `set*uid` or `set*gid` syscall asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetIds {
    /// `setuid`/`setgid`.
    Id(u32),
    /// `setreuid`/`setregid`: the real and effective IDs.
    RealEffective(u32, u32),
    /// `setresuid`/`setresgid`: the real, effective and saved IDs.
    RealEffectiveSaved(u32, u32, u32),
}

/// Request to syscall handler
#[non_exhaustive]
#[derive(Debug)]
pub enum SyscallRequest {
    Fork,
    Vfork,
    Wait4 {
        pid: i32,
        wstatus: Option<UserPtrMut<i32>>,
        options: WaitOptions,
        rusage: Option<UserPtrMut<Rusage>>,
    },
    Waitid {
        idtype: i32,
        id: i32,
        infop: Option<UserPtrMut<signal::Siginfo>>,
        options: WaitOptions,
        rusage: Option<UserPtrMut<Rusage>>,
    },
    Exit {
        status: i32,
    },
    ExitGroup {
        status: i32,
    },
    Read {
        fd: i32,
        buf: UserPtrMut<u8>,
        count: usize,
    },
    Write {
        fd: i32,
        buf: UserPtr<u8>,
        count: usize,
    },
    Lseek {
        fd: i32,
        offset: isize,
        whence: i32,
    },
    Close {
        fd: i32,
    },
    Flock {
        fd: i32,
        operation: i32,
    },
    CloseRange {
        first: u32,
        last: u32,
        flags: CloseRangeFlags,
    },
    Stat {
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<FileStat>,
    },
    Fstat {
        fd: i32,
        buf: UserPtrMut<FileStat>,
    },
    Lstat {
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<FileStat>,
    },
    Mkdirat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        mode: u32,
    },
    Mount {
        source: Option<UserPtr<c_char>>,
        target: UserPtr<c_char>,
        filesystemtype: Option<UserPtr<c_char>>,
        mountflags: usize,
        data: Option<UserPtr<u8>>,
    },
    Symlinkat {
        target: UserPtr<c_char>,
        dirfd: i32,
        linkpath: UserPtr<c_char>,
    },
    Chdir {
        pathname: UserPtr<c_char>,
    },
    Fchdir {
        fd: i32,
    },
    Fchmod {
        fd: i32,
        mode: u32,
    },
    Fchmodat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        mode: u32,
    },
    Utimensat {
        dirfd: i32,
        /// NULL operates on `dirfd` itself (used by `futimens`).
        pathname: Option<UserPtr<c_char>>,
        /// Points to [atime, mtime]; NULL sets both to the current time.
        times: Option<UserPtr<Timespec>>,
        flags: AtFlags,
    },
    Fchown {
        fd: i32,
        owner: u32,
        group: u32,
    },
    Fchownat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        owner: u32,
        group: u32,
        flags: AtFlags,
    },
    Mmap {
        addr: usize,
        length: usize,
        prot: ProtFlags,
        flags: MapFlags,
        fd: i32,
        offset: usize,
    },
    Shmget {
        key: i32,
        size: usize,
        shmflg: ShmgetFlags,
    },
    Shmat {
        shmid: i32,
        shmaddr: usize,
        shmflg: ShmatFlags,
    },
    Shmdt {
        shmaddr: usize,
    },
    Shmctl {
        shmid: i32,
        cmd: ShmctlCmd,
        buf: UserPtrMut<ShmidDs>,
    },
    Mprotect {
        addr: UserPtrMut<u8>,
        length: usize,
        prot: ProtFlags,
    },
    Munmap {
        addr: UserPtrMut<u8>,
        length: usize,
    },
    Mremap {
        old_addr: UserPtrMut<u8>,
        old_size: usize,
        new_size: usize,
        flags: MRemapFlags,
        new_addr: usize,
    },
    Brk {
        addr: UserPtrMut<u8>,
    },
    RtSigprocmask {
        how: signal::SigmaskHow,
        set: Option<UserPtr<SigSet>>,
        oldset: Option<UserPtrMut<SigSet>>,
        sigsetsize: usize,
    },
    RtSigpending {
        set: UserPtrMut<SigSet>,
        sigsetsize: usize,
    },
    RtSigtimedwait {
        set: UserPtr<SigSet>,
        info: Option<UserPtrMut<signal::Siginfo>>,
        timeout: TimeParam,
        sigsetsize: usize,
    },
    RtSigsuspend {
        mask: UserPtr<SigSet>,
        sigsetsize: usize,
    },
    RtSigaction {
        signum: signal::Signal,
        act: Option<UserPtr<signal::SigAction>>,
        oldact: Option<UserPtrMut<signal::SigAction>>,
        sigsetsize: usize,
    },
    RtSigreturn,
    Kill {
        pid: i32,
        sig: i32,
    },
    Tkill {
        tid: i32,
        sig: i32,
    },
    Tgkill {
        tgid: i32,
        tid: i32,
        sig: i32,
    },
    PidfdOpen {
        pid: i32,
        flags: PidfdFlags,
    },
    PidfdSendSignal {
        pidfd: i32,
        sig: i32,
        info: Option<UserPtr<signal::Siginfo>>,
        flags: u32,
    },
    Sigaltstack {
        ss: Option<UserPtr<signal::SigAltStack>>,
        old_ss: Option<UserPtrMut<signal::SigAltStack>>,
    },
    Ioctl {
        fd: i32,
        arg: IoctlArg,
    },
    Pread64 {
        fd: i32,
        buf: UserPtrMut<u8>,
        count: usize,
        offset: i64,
    },
    Pwrite64 {
        fd: i32,
        buf: UserPtr<u8>,
        count: usize,
        offset: i64,
    },
    Sendfile {
        out_fd: i32,
        in_fd: i32,
        offset: Option<UserPtrMut<i64>>,
        count: usize,
    },
    Readv {
        fd: i32,
        iovec: UserPtr<IoReadVec>,
        iovcnt: usize,
    },
    Writev {
        fd: i32,
        iovec: UserPtr<IoWriteVec>,
        iovcnt: usize,
    },
    Preadv {
        fd: i32,
        iovec: UserPtr<IoReadVec>,
        iovcnt: usize,
        pos_l: usize,
        pos_h: usize,
    },
    Pwritev {
        fd: i32,
        iovec: UserPtr<IoWriteVec>,
        iovcnt: usize,
        pos_l: usize,
        pos_h: usize,
    },
    Faccessat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        mode: AccessFlags,
        flags: AtFlags,
    },
    Madvise {
        addr: UserPtrMut<u8>,
        length: usize,
        behavior: MadviseBehavior,
    },
    Msync {
        addr: UserPtrMut<u8>,
        length: usize,
        flags: MsyncFlags,
    },
    Dup {
        oldfd: i32,
        newfd: Option<i32>,
        flags: Option<OFlags>,
    },
    Socket {
        domain: u32,
        type_and_flags: u32,
        protocol: u8,
    },
    Socketpair {
        domain: u32,
        type_and_flags: u32,
        protocol: u8,
        sockvec: UserPtrMut<u32>,
    },
    Connect {
        sockfd: i32,
        sockaddr: UserPtr<u8>,
        addrlen: usize,
    },
    Accept {
        sockfd: i32,
        addr: Option<UserPtrMut<u8>>,
        addrlen: Option<UserPtrMut<u32>>,
        flags: SockFlags,
    },
    Sendto {
        sockfd: i32,
        buf: UserPtr<u8>,
        len: usize,
        flags: SendFlags,
        addr: Option<UserPtr<u8>>,
        addrlen: u32,
    },
    Sendmsg {
        sockfd: i32,
        msg: UserPtr<UserMsgHdr>,
        flags: SendFlags,
    },
    Sendmmsg {
        sockfd: i32,
        msgvec: UserPtrMut<UserMmsgHdr>,
        vlen: u32,
        flags: SendFlags,
    },
    Recvfrom {
        sockfd: i32,
        buf: UserPtrMut<u8>,
        len: usize,
        flags: ReceiveFlags,
        addr: Option<UserPtrMut<u8>>,
        addrlen: UserPtrMut<u32>,
    },
    Recvmsg {
        sockfd: i32,
        msg: UserPtrMut<UserMsgHdr>,
        flags: ReceiveFlags,
    },
    Recvmmsg {
        sockfd: i32,
        msgvec: UserPtrMut<UserMmsgHdr>,
        vlen: u32,
        flags: ReceiveFlags,
        timeout: TimeParam,
    },
    Shutdown {
        sockfd: i32,
        how: i32,
    },
    Bind {
        sockfd: i32,
        sockaddr: UserPtr<u8>,
        addrlen: usize,
    },
    Listen {
        sockfd: i32,
        backlog: u16,
    },
    Setsockopt {
        sockfd: i32,
        level: u32,
        optname: u32,
        optval: UserPtr<u8>,
        optlen: usize,
    },
    Getsockopt {
        sockfd: i32,
        level: u32,
        optname: u32,
        optval: UserPtrMut<u8>,
        optlen: UserPtrMut<u32>,
    },
    Getsockname {
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    },
    Getpeername {
        sockfd: i32,
        addr: UserPtrMut<u8>,
        addrlen: UserPtrMut<u32>,
    },
    Uname {
        buf: UserPtrMut<Utsname>,
    },
    Sethostname {
        name: UserPtr<u8>,
        len: i32,
    },
    Setdomainname {
        name: UserPtr<u8>,
        len: i32,
    },
    Statfs {
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<Statfs>,
    },
    Fstatfs {
        fd: i32,
        buf: UserPtrMut<Statfs>,
    },
    Fcntl {
        fd: i32,
        arg: FcntlArg,
    },
    Getcwd {
        buf: UserPtrMut<u8>,
        size: usize,
    },
    EpollCtl {
        epfd: i32,
        op: EpollOp,
        fd: i32,
        event: UserPtr<EpollEvent>,
    },
    EpollPwait {
        epfd: i32,
        events: UserPtrMut<EpollEvent>,
        maxevents: u32,
        timeout: i32,
        sigmask: Option<UserPtr<SigSet>>,
        sigsetsize: usize,
    },
    EpollCreate {
        size: i32,
        flags: EpollCreateFlags,
    },
    Poll {
        fds: UserPtrMut<Pollfd>,
        nfds: usize,
        timeout: TimeParam,
    },
    Ppoll {
        fds: UserPtrMut<Pollfd>,
        nfds: usize,
        timeout: TimeParam,
        sigmask: Option<UserPtr<SigSet>>,
        sigsetsize: usize,
    },
    Pselect {
        nfds: u32,
        readfds: Option<UserPtrMut<usize>>,
        writefds: Option<UserPtrMut<usize>>,
        exceptfds: Option<UserPtrMut<usize>>,
        timeout: TimeParam,
        sigsetpack: Option<UserPtr<SigSetPack>>,
    },
    ArchPrctl {
        arg: ArchPrctlArg,
    },
    Readlink {
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<u8>,
        bufsiz: i32,
    },
    Readlinkat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<u8>,
        bufsiz: i32,
    },
    Openat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        flags: OFlags,
        mode: FileMode,
    },
    Ftruncate {
        fd: i32,
        length: usize,
    },
    /// `fsync`, or `fdatasync` when `data_only` is set.
    Fsync {
        fd: i32,
        data_only: bool,
    },
    Mknodat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        mode_and_type: u32,
        dev: u32,
    },
    Unlinkat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        flags: AtFlags,
    },
    Renameat2 {
        olddirfd: i32,
        oldpath: UserPtr<c_char>,
        newdirfd: i32,
        newpath: UserPtr<c_char>,
        flags: u32,
    },
    Newfstatat {
        dirfd: i32,
        pathname: UserPtr<c_char>,
        buf: UserPtrMut<FileStat>,
        flags: AtFlags,
    },
    #[cfg(target_arch = "x86_64")]
    Utime {
        pathname: UserPtr<c_char>,
        times: Option<UserPtr<Utimbuf>>,
    },
    #[cfg(target_arch = "x86_64")]
    Utimes {
        pathname: UserPtr<c_char>,
        times: Option<UserPtr<TimeVal>>,
    },
    #[cfg(target_arch = "x86_64")]
    Futimesat {
        dirfd: i32,
        pathname: Option<UserPtr<c_char>>,
        times: Option<UserPtr<TimeVal>>,
    },
    Eventfd2 {
        initval: u32,
        flags: EfdFlags,
    },
    Pipe2 {
        pipefd: UserPtrMut<u32>,
        flags: OFlags,
    },
    Clone {
        args: CloneArgs,
    },
    Clone3 {
        args: UserPtr<CloneArgs>,
        /// The size in bytes of the caller's version of the structure at `args`.
        size: usize,
    },
    /// Manipulate thread-local storage information.
    /// Returns `ENOSYS` on x86_64.
    SetThreadArea {
        user_desc: UserPtrMut<u8>,
    },
    ClockGettime {
        clockid: i32,
        tp: TimeParam,
    },
    ClockGetres {
        clockid: i32,
        res: TimeParam,
    },
    ClockNanosleep {
        clockid: i32,
        flags: TimerFlags,
        request: TimeParam,
        remain: TimeParam,
    },
    Gettimeofday {
        tv: Option<UserPtrMut<TimeVal>>,
        tz: Option<UserPtrMut<TimeZone>>,
    },
    Time {
        tloc: Option<UserPtrMut<time_t>>,
    },
    Getrusage {
        who: i32,
        usage: UserPtrMut<Rusage>,
    },
    Times {
        buf: Option<UserPtrMut<Tms>>,
    },
    Getrlimit {
        resource: RlimitResource,
        rlim: UserPtrMut<Rlimit>,
    },
    Setrlimit {
        resource: RlimitResource,
        rlim: UserPtr<Rlimit>,
    },
    Prlimit {
        pid: i32,
        /// The resource for which the limit is being queried.
        resource: RlimitResource,
        /// If the new_limit argument is not a None, then the rlimit structure to which it points
        /// is used to set new values for the soft and hard limits for resource.
        new_limit: Option<UserPtr<Rlimit64>>,
        /// If the old_limit argument is not a None, then a successful call to prlimit() places the
        /// previous soft and hard limits for resource in the rlimit structure pointed to by old_limit.
        old_limit: Option<UserPtrMut<Rlimit64>>,
    },
    SetTidAddress {
        tidptr: UserPtrMut<i32>,
    },
    Gettid,
    SetRobustList {
        head: usize,
    },
    GetRobustList {
        pid: Option<i32>,
        head: UserPtrMut<usize>,
        len: UserPtrMut<usize>,
    },
    GetRandom {
        buf: UserPtrMut<u8>,
        count: usize,
        flags: RngFlags,
    },
    AddKey {
        key_type: UserPtr<c_char>,
        description: UserPtr<c_char>,
        payload: UserPtr<u8>,
        plen: usize,
        keyring: i32,
    },
    RequestKey {
        key_type: UserPtr<c_char>,
        description: UserPtr<c_char>,
        callout_info: UserPtr<c_char>,
        dest_keyring: i32,
    },
    Keyctl {
        operation: keyctl::KeyctlOperation,
        arg2: usize,
        arg3: usize,
        arg4: usize,
        arg5: usize,
    },
    Getpid,
    Getppid,
    Unshare {
        flags: CloneFlags,
    },
    Setns {
        fd: i32,
        nstype: CloneFlags,
    },
    Setpgid {
        pid: i32,
        pgid: i32,
    },
    Getpgid {
        pid: i32,
    },
    Getpgrp,
    Setsid,
    Getsid {
        pid: i32,
    },
    Getuid,
    Geteuid,
    Getgid,
    Getegid,
    Getgroups {
        size: i32,
        list: UserPtrMut<u32>,
    },
    /// `setuid`, `setreuid` and `setresuid`.
    SetUserIds {
        ids: SetIds,
    },
    /// `setgid`, `setregid` and `setresgid`.
    SetGroupIds {
        ids: SetIds,
    },
    Getresuid {
        ruid: UserPtrMut<u32>,
        euid: UserPtrMut<u32>,
        suid: UserPtrMut<u32>,
    },
    Getresgid {
        rgid: UserPtrMut<u32>,
        egid: UserPtrMut<u32>,
        sgid: UserPtrMut<u32>,
    },
    Sysinfo {
        buf: UserPtrMut<Sysinfo>,
    },
    CapGet {
        header: UserPtrMut<CapHeader>,
        data: Option<UserPtrMut<CapData>>,
    },
    GetDirent64 {
        fd: i32,
        dirp: UserPtrMut<u8>,
        count: usize,
    },
    SchedGetAffinity {
        pid: i32,
        len: u32,
        mask: UserPtrMut<u8>,
    },
    SchedSetAffinity {
        pid: i32,
        len: u32,
        mask: UserPtr<u8>,
    },
    SchedGetParam {
        pid: i32,
        param: Option<UserPtrMut<SchedParam>>,
    },
    SchedGetScheduler {
        pid: i32,
    },
    SchedSetParam {
        pid: i32,
        param: Option<UserPtr<SchedParam>>,
    },
    SchedSetScheduler {
        pid: i32,
        policy: i32,
        param: Option<UserPtr<SchedParam>>,
    },
    SchedGetPriorityMax {
        policy: SchedPolicy,
    },
    SchedGetPriorityMin {
        policy: SchedPolicy,
    },
    SchedYield,
    Membarrier {
        command: i32,
        flags: u32,
    },
    Futex {
        args: FutexArgs,
    },
    Execve {
        pathname: UserPtr<c_char>,
        argv: UserPtr<UserPtr<c_char>>,
        envp: UserPtr<UserPtr<c_char>>,
    },
    Umask {
        mask: u32,
    },
    Prctl {
        args: PrctlArg,
    },
    Alarm {
        seconds: u32,
    },
    Pause,
    RestartSyscall,
    SetITimer {
        which: IntervalTimer,
        new_value: Option<UserPtr<ItimerVal>>,
        old_value: Option<UserPtrMut<ItimerVal>>,
    },
    GetITimer {
        which: IntervalTimer,
        curr_value: UserPtrMut<ItimerVal>,
    },
    Statx {
        dirfd: i32,
        pathname: Option<UserPtr<c_char>>,
        flags: AtFlags,
        mask: StatxMask,
        statxbuf: UserPtrMut<Statx>,
    },
    TimerfdCreate {
        clockid: i32,
        flags: TfdFlags,
    },
    Signalfd4 {
        fd: i32,
        mask: UserPtr<SigSet>,
        sizemask: usize,
        flags: SfdFlags,
    },
    TimerfdSettime {
        fd: i32,
        flags: TfdTimerFlags,
        new_value: UserPtr<Itimerspec>,
        old_value: Option<UserPtrMut<Itimerspec>>,
    },
    TimerfdGettime {
        fd: i32,
        curr_value: UserPtrMut<Itimerspec>,
    },
}

impl SyscallRequest {
    /// Take the raw syscall number and arguments, and provide a stronger-typed `SyscallRequest`.
    ///
    /// Returns `Ok` if a valid translation exists, if no such translation exists, returns the [`Errno`](errno::Errno) for it.
    ///
    /// # Panics
    ///
    /// Ideally, this function would not panic. However, since it is currently under development, it
    /// is allowed to panic upon receiving a syscall number (or arguments) that it does not know how
    /// to handle.
    // NOTE: This function is intended to be mostly trivial (in the future, we intend to replace
    // this entire function with a simple type-driven macro), thus any non-trivial parsing should
    // happen outside of this. Roughly speaking, if it is a simple integer, pointer, or a flag
    // field, it is fine; anything more complex should not attempt to do more, and must instead
    // perform the actual "parsing" outside. It is ok to introduce new `impl`s for
    // `ReinterpretTruncatedFromUsize` in order to support stronger types (especially if one desires
    // a fail-free parse), but also quite helpful is to define a `TryFrom<i32>` and use the `:?`
    // combinator (which will return `EINVAL` upon parse failure).
    pub fn try_from_raw(
        syscall_number: usize,
        ctx: &PtRegs,
        log_unsupported: impl Fn(core::fmt::Arguments<'_>),
    ) -> Result<Self, errno::Errno> {
        let unsupported_einval = |args: core::fmt::Arguments<'_>| {
            log_unsupported(args);
            errno::Errno::EINVAL
        };
        // sys_req! is a convenience macro that automatically takes the correct numbered arguments
        // (in the order of field specification); due to some Rust restrictions, we need to manually
        // specify pointers by adding the `:*` to that field, but otherwise everything else about
        // conversion to the type is automatically inferred.
        //
        // See below for example usage, but generally speaking, you just need to specify the fields
        // in order; if something needs to be a pointer and you forget (or accidentally mark
        // something as a pointer) the type checker will complain and remind you (due to the nice
        // attributes on the relevant traits), so you shouldn't need to worry about that.
        //
        // NOTE: This macro should seldom (if ever) be updated. Usually if you think you need to
        // update this, you probably need to introduce an `impl` instead.
        macro_rules! sys_req {
            ($id:ident { $( $field:ident $(:$star:tt)?),* $(,)? }) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ 0, 1, 2, 3, 4, 5 ] [ ]
                )
            };
            (@[$id:ident] [ $f:ident $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: ctx.sys_req_arg($n), ]
                )
            };
            (@[$id:ident] [ $f:ident : * $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: ctx.sys_req_ptr($n), ]
                )
            };
            (@[$id:ident] [ $f:ident : ? $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: ctx.sys_req_arg::<i32>($n).try_into().or(Err(errno::Errno::EINVAL))?, ]
                )
            };
            (@[$id:ident] [ $f:ident : { =*> $e:expr } $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                // `{ =*> e }`: temporary syntax to support removing some hard-coded bits
                // NOTE: Please do NOT use this for any new syscalls added
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: { $e ( ctx.sys_req_ptr($n) ) }, ]
                )
            };
            (@[$id:ident] [ $f:ident : { => $e:expr } $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                // `{ => e }`: temporary syntax to support removing some hard-coded bits
                // NOTE: Please do NOT use this for any new syscalls added
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: { $e ( ctx.sys_req_arg($n) ) }, ]
                )
            };
            (@[$id:ident] [ $f:ident : { $e:expr } $(,)? $($field:ident $(:$star:tt)?),* ] [ $n:literal $(,)? $($ns:literal),* ] [ $($tail:tt)* ]) => {
                sys_req!(
                    @[$id] [ $( $field $(:$star)? ),* ] [ $($ns),* ] [ $($tail)* $f: $e, ]
                )
            };
            (@[$id:ident] [ ] [ $($ns:literal),* ] [ $($tail:tt)* ]) => {
                SyscallRequest::$id { $($tail)* }
            };
        }

        let sysno = Sysno::new(syscall_number).ok_or_else(|| {
            log_unsupported(format_args!("unknown syscall {syscall_number}"));
            errno::Errno::ENOSYS
        })?;
        let dispatcher = match sysno {
            Sysno::read => sys_req!(Read { fd, buf:*, count }),
            Sysno::write => sys_req!(Write { fd, buf:*, count }),
            Sysno::close => sys_req!(Close { fd }),
            Sysno::flock => sys_req!(Flock { fd, operation }),
            Sysno::close_range => sys_req!(CloseRange { first, last, flags }),
            Sysno::lseek => sys_req!(Lseek { fd, offset, whence }),
            #[cfg(target_arch = "x86_64")]
            Sysno::stat => sys_req!(Stat { pathname:*, buf:* }),
            Sysno::fstat => sys_req!(Fstat { fd, buf:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::lstat => sys_req!(Lstat { pathname:*, buf:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::mkdir => SyscallRequest::Mkdirat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                mode: ctx.sys_req_arg(1),
            },
            Sysno::mkdirat => sys_req!(Mkdirat { dirfd, pathname:*, mode }),
            Sysno::mount => {
                sys_req!(Mount { source:*, target:*, filesystemtype:*, mountflags, data:* })
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::symlink => SyscallRequest::Symlinkat {
                target: ctx.sys_req_ptr(0),
                dirfd: AT_FDCWD,
                linkpath: ctx.sys_req_ptr(1),
            },
            Sysno::symlinkat => sys_req!(Symlinkat { target:*, dirfd, linkpath:* }),
            Sysno::chdir => sys_req!(Chdir { pathname:* }),
            Sysno::fchdir => sys_req!(Fchdir { fd }),
            #[cfg(target_arch = "x86_64")]
            Sysno::chmod => SyscallRequest::Fchmodat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                mode: ctx.sys_req_arg(1),
            },
            Sysno::fchmodat => sys_req!(Fchmodat { dirfd, pathname:*, mode }),
            Sysno::fchmod => sys_req!(Fchmod { fd, mode }),
            Sysno::utimensat => sys_req!(Utimensat { dirfd, pathname:*, times:*, flags }),
            #[cfg(target_arch = "x86_64")]
            Sysno::chown => SyscallRequest::Fchownat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                owner: ctx.sys_req_arg(1),
                group: ctx.sys_req_arg(2),
                flags: AtFlags::empty(),
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::lchown => SyscallRequest::Fchownat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                owner: ctx.sys_req_arg(1),
                group: ctx.sys_req_arg(2),
                flags: AtFlags::AT_SYMLINK_NOFOLLOW,
            },
            Sysno::fchownat => sys_req!(Fchownat { dirfd, pathname:*, owner, group, flags }),
            Sysno::fchown => sys_req!(Fchown { fd, owner, group }),
            Sysno::mmap => sys_req!(Mmap {
                addr,
                length,
                prot,
                flags,
                fd,
                offset,
            }),
            Sysno::mprotect => sys_req!(Mprotect { addr:*, length, prot }),
            Sysno::munmap => sys_req!(Munmap { addr:*, length }),
            Sysno::shmget => sys_req!(Shmget { key, size, shmflg }),
            Sysno::shmat => sys_req!(Shmat {
                shmid,
                shmaddr,
                shmflg
            }),
            Sysno::shmdt => sys_req!(Shmdt { shmaddr }),
            Sysno::shmctl => sys_req!(Shmctl { shmid, cmd:?, buf:* }),
            Sysno::brk => sys_req!(Brk { addr:* }),
            Sysno::mremap => sys_req!(Mremap { old_addr:*, old_size, new_size, flags, new_addr }),
            Sysno::rt_sigprocmask => sys_req!(RtSigprocmask {
                how:?,
                set:*,
                oldset:*,
                sigsetsize,
            }),
            Sysno::rt_sigpending => sys_req!(RtSigpending { set:*, sigsetsize }),
            Sysno::rt_sigtimedwait => sys_req!(RtSigtimedwait {
                set:*,
                info:*,
                timeout: { =*> TimeParam::timespec_old },
                sigsetsize,
            }),
            Sysno::rt_sigsuspend => sys_req!(RtSigsuspend { mask:*, sigsetsize }),
            Sysno::rt_sigaction => sys_req!(RtSigaction {
                signum:?,
                act:*,
                oldact:*,
                sigsetsize,
            }),
            Sysno::rt_sigreturn => SyscallRequest::RtSigreturn,
            Sysno::kill => sys_req!(Kill { pid, sig }),
            Sysno::tkill => sys_req!(Tkill { tid, sig }),
            Sysno::tgkill => sys_req!(Tgkill { tgid, tid, sig }),
            Sysno::pidfd_open => sys_req!(PidfdOpen { pid, flags }),
            Sysno::pidfd_send_signal => sys_req!(PidfdSendSignal { pidfd, sig, info:*, flags }),
            Sysno::sigaltstack => sys_req!(Sigaltstack { ss:*, old_ss:* }),
            Sysno::ioctl => SyscallRequest::Ioctl {
                fd: ctx.sys_req_arg(0),
                arg: {
                    let cmd = ctx.sys_req_arg(1);
                    match cmd {
                        TCGETS => IoctlArg::TCGETS(ctx.sys_req_ptr(2)),
                        TCSETS => IoctlArg::TCSETS(ctx.sys_req_ptr(2)),
                        TCSETSW => IoctlArg::TCSETSW(ctx.sys_req_ptr(2)),
                        TCSETSF => IoctlArg::TCSETSF(ctx.sys_req_ptr(2)),
                        TCGETS2 => IoctlArg::TCGETS2(ctx.sys_req_ptr(2)),
                        TCSETS2 => IoctlArg::TCSETS2(ctx.sys_req_ptr(2)),
                        TCSETSW2 => IoctlArg::TCSETSW2(ctx.sys_req_ptr(2)),
                        TCSETSF2 => IoctlArg::TCSETSF2(ctx.sys_req_ptr(2)),
                        TCSBRK => IoctlArg::TCSBRK(ctx.sys_req_arg(2)),
                        TCFLSH => IoctlArg::TCFLSH(ctx.sys_req_arg(2)),
                        TIOCSCTTY => IoctlArg::TIOCSCTTY(ctx.sys_req_arg(2)),
                        TIOCGWINSZ => IoctlArg::TIOCGWINSZ(ctx.sys_req_ptr(2)),
                        TIOCSWINSZ => IoctlArg::TIOCSWINSZ(ctx.sys_req_ptr(2)),
                        TIOCGPGRP => IoctlArg::TIOCGPGRP(ctx.sys_req_ptr(2)),
                        TIOCSPGRP => IoctlArg::TIOCSPGRP(ctx.sys_req_ptr(2)),
                        TIOCGSID => IoctlArg::TIOCGSID(ctx.sys_req_ptr(2)),
                        TIOCGPTN => IoctlArg::TIOCGPTN(ctx.sys_req_ptr(2)),
                        TIOCSPTLCK => IoctlArg::TIOCSPTLCK(ctx.sys_req_ptr(2)),
                        TIOCGPTLCK => IoctlArg::TIOCGPTLCK(ctx.sys_req_ptr(2)),
                        FIONBIO => IoctlArg::FIONBIO(ctx.sys_req_ptr(2)),
                        FIOCLEX => IoctlArg::FIOCLEX,
                        _ => IoctlArg::Raw {
                            cmd,
                            arg: ctx.sys_req_ptr(2),
                        },
                    }
                },
            },
            Sysno::pread64 => sys_req!(Pread64 {
                fd,
                buf:*,
                count,
                offset
            }),
            Sysno::pwrite64 => sys_req!(Pwrite64 {
                fd,
                buf:*,
                count,
                offset
            }),
            Sysno::sendfile => sys_req!(Sendfile { out_fd, in_fd, offset:*, count }),
            Sysno::readv => sys_req!(Readv { fd, iovec:*, iovcnt }),
            Sysno::writev => sys_req!(Writev { fd, iovec:*, iovcnt }),
            Sysno::preadv => sys_req!(Preadv { fd, iovec:*, iovcnt, pos_l, pos_h }),
            Sysno::pwritev => sys_req!(Pwritev { fd, iovec:*, iovcnt, pos_l, pos_h }),
            #[cfg(target_arch = "x86_64")]
            Sysno::access => SyscallRequest::Faccessat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                mode: ctx.sys_req_arg(1),
                flags: AtFlags::empty(),
            },
            Sysno::faccessat => SyscallRequest::Faccessat {
                dirfd: ctx.sys_req_arg(0),
                pathname: ctx.sys_req_ptr(1),
                mode: ctx.sys_req_arg(2),
                flags: AtFlags::empty(),
            },
            Sysno::faccessat2 => sys_req!(Faccessat { dirfd, pathname:*, mode, flags }),
            #[cfg(target_arch = "x86_64")]
            Sysno::pipe => sys_req!(Pipe2 { pipefd:*, flags: { OFlags::empty() } }),
            Sysno::pipe2 => sys_req!(Pipe2 { pipefd:* ,flags }),
            Sysno::madvise => sys_req!(Madvise { addr:*, length, behavior:? }),
            Sysno::msync => sys_req!(Msync { addr:*, length, flags }),
            Sysno::dup => SyscallRequest::Dup {
                oldfd: ctx.sys_req_arg(0),
                newfd: None,
                flags: None,
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::dup2 => SyscallRequest::Dup {
                oldfd: ctx.sys_req_arg(0),
                newfd: Some(ctx.sys_req_arg(1)),
                flags: None,
            },
            Sysno::dup3 => SyscallRequest::Dup {
                oldfd: ctx.sys_req_arg(0),
                newfd: Some(ctx.sys_req_arg(1)),
                flags: Some(ctx.sys_req_arg(2)),
            },
            Sysno::socket => sys_req!(Socket {
                domain,
                type_and_flags,
                protocol,
            }),
            Sysno::socketpair => sys_req!(Socketpair {
                domain,
                type_and_flags,
                protocol,
                sockvec: *,
            }),
            Sysno::connect => sys_req!(Connect { sockfd, sockaddr:*, addrlen }),
            Sysno::accept => sys_req!(Accept {
                sockfd,
                addr:*,
                addrlen:*,
                flags: { SockFlags::empty() }
            }),
            Sysno::accept4 => sys_req!(Accept { sockfd, addr:*, addrlen:*, flags }),
            Sysno::sendto => sys_req!(Sendto { sockfd, buf:*, len, flags, addr:*, addrlen }),
            Sysno::sendmsg => sys_req!(Sendmsg { sockfd, msg:*, flags }),
            Sysno::sendmmsg => sys_req!(Sendmmsg { sockfd, msgvec:*, vlen, flags }),
            Sysno::recvfrom => sys_req!(Recvfrom { sockfd, buf:*, len, flags, addr:*, addrlen:*, }),
            Sysno::recvmsg => sys_req!(Recvmsg { sockfd, msg:*, flags }),
            Sysno::recvmmsg => sys_req!(Recvmmsg {
                sockfd,
                msgvec:*,
                vlen,
                flags,
                timeout: { =*> TimeParam::timespec_old }
            }),
            Sysno::shutdown => sys_req!(Shutdown { sockfd, how }),
            Sysno::bind => sys_req!(Bind { sockfd, sockaddr:*, addrlen }),
            Sysno::listen => sys_req!(Listen { sockfd, backlog }),
            Sysno::setsockopt => sys_req!(Setsockopt {
                sockfd,
                level,
                optname,
                optval:*,
                optlen,
            }),
            Sysno::getsockopt => sys_req!(Getsockopt {
                sockfd,
                level,
                optname,
                optval:*,
                optlen:*,
            }),
            Sysno::getsockname => sys_req!(Getsockname { sockfd, addr:*, addrlen:* }),
            Sysno::getpeername => sys_req!(Getpeername { sockfd, addr:*, addrlen:* }),
            Sysno::exit => sys_req!(Exit { status }),
            Sysno::exit_group => sys_req!(ExitGroup { status }),
            #[cfg(target_arch = "x86_64")]
            Sysno::fork => SyscallRequest::Fork,
            #[cfg(target_arch = "x86_64")]
            Sysno::vfork => SyscallRequest::Vfork,
            Sysno::wait4 => sys_req!(Wait4 { pid, wstatus:*, options, rusage:* }),
            Sysno::waitid => sys_req!(Waitid { idtype, id, infop:*, options, rusage:* }),
            Sysno::uname => sys_req!(Uname { buf:* }),
            Sysno::sethostname => sys_req!(Sethostname { name:*, len }),
            Sysno::setdomainname => sys_req!(Setdomainname { name:*, len }),
            Sysno::statfs => sys_req!(Statfs { pathname:*, buf:* }),
            // LiteBox's file systems keep no extended attributes.
            Sysno::setxattr
            | Sysno::lsetxattr
            | Sysno::fsetxattr
            | Sysno::getxattr
            | Sysno::lgetxattr
            | Sysno::fgetxattr
            | Sysno::listxattr
            | Sysno::llistxattr
            | Sysno::flistxattr
            | Sysno::removexattr
            | Sysno::lremovexattr
            | Sysno::fremovexattr => {
                log_unsupported(format_args!("unsupported syscall {sysno:?}"));
                return Err(errno::Errno::EOPNOTSUPP);
            }
            Sysno::fallocate => {
                log_unsupported(format_args!("unsupported syscall {sysno:?}"));
                return Err(errno::Errno::EOPNOTSUPP);
            }
            Sysno::fstatfs => sys_req!(Fstatfs { fd, buf:* }),
            Sysno::fcntl => {
                let cmd: i32 = ctx.sys_req_arg(1);
                let arg = ctx.sys_req_arg(2);
                SyscallRequest::Fcntl {
                    fd: ctx.sys_req_arg(0),
                    arg: FcntlArg::try_from(cmd, arg).ok_or_else(|| {
                        unsupported_einval(format_args!("fcntl(cmd = {cmd}, arg = {arg})"))
                    })?,
                }
            }
            Sysno::gettimeofday => sys_req!(Gettimeofday { tv:*, tz:* }),
            Sysno::getrusage => sys_req!(Getrusage { who, usage:* }),
            Sysno::times => sys_req!(Times { buf:* }),
            Sysno::clock_gettime => {
                sys_req!(ClockGettime { clockid, tp: { =*> TimeParam::timespec_old } })
            }
            Sysno::clock_getres => {
                sys_req!(ClockGetres { clockid, res: { =*> TimeParam::timespec_old } })
            }
            Sysno::clock_nanosleep => {
                sys_req!(ClockNanosleep {
                    clockid,
                    flags,
                    request: { =*> TimeParam::timespec_old },
                    remain: { =*> TimeParam::timespec_old },
                })
            }
            Sysno::nanosleep => sys_req!(ClockNanosleep {
                request: { =*> TimeParam::timespec_old },
                remain: { =*> TimeParam::timespec_old },
                clockid: { CLOCK_MONOTONIC },
                flags: { TimerFlags::empty() },
            }),
            #[cfg(target_arch = "x86_64")]
            Sysno::time => sys_req!(Time { tloc:* }),
            Sysno::getcwd => sys_req!(Getcwd { buf:*, size }),
            #[cfg(target_arch = "x86_64")]
            Sysno::readlink => sys_req!(Readlink { pathname:*, buf:* ,bufsiz }),
            Sysno::readlinkat => sys_req!(Readlinkat { dirfd, pathname:*, buf:*, bufsiz }),
            Sysno::getrlimit => sys_req!(Getrlimit { resource:?, rlim:* }),
            Sysno::setrlimit => sys_req!(Setrlimit { resource:?, rlim:* }),
            Sysno::prlimit64 => sys_req!(Prlimit { pid, resource:?, new_limit:*, old_limit:* }),
            Sysno::getpid => SyscallRequest::Getpid,
            Sysno::getppid => SyscallRequest::Getppid,
            Sysno::unshare => SyscallRequest::Unshare {
                flags: CloneFlags::from_bits_retain(ctx.syscall_arg(0) as u64),
            },
            Sysno::setns => SyscallRequest::Setns {
                fd: ctx.sys_req_arg(0),
                // Sign-extended, as Linux widens the `int`.
                nstype: CloneFlags::from_bits_retain(
                    i64::from(ctx.sys_req_arg::<i32>(1)).cast_unsigned(),
                ),
            },
            Sysno::setpgid => sys_req!(Setpgid { pid, pgid }),
            Sysno::getpgid => sys_req!(Getpgid { pid }),
            #[cfg(target_arch = "x86_64")]
            Sysno::getpgrp => SyscallRequest::Getpgrp,
            Sysno::setsid => SyscallRequest::Setsid,
            Sysno::getsid => sys_req!(Getsid { pid }),
            Sysno::getuid => SyscallRequest::Getuid,
            Sysno::getgid => SyscallRequest::Getgid,
            Sysno::geteuid => SyscallRequest::Geteuid,
            Sysno::getegid => SyscallRequest::Getegid,
            Sysno::getgroups => sys_req!(Getgroups { size, list:* }),
            Sysno::setuid => SyscallRequest::SetUserIds {
                ids: SetIds::Id(ctx.sys_req_arg(0)),
            },
            Sysno::setreuid => SyscallRequest::SetUserIds {
                ids: SetIds::RealEffective(ctx.sys_req_arg(0), ctx.sys_req_arg(1)),
            },
            Sysno::setresuid => SyscallRequest::SetUserIds {
                ids: SetIds::RealEffectiveSaved(
                    ctx.sys_req_arg(0),
                    ctx.sys_req_arg(1),
                    ctx.sys_req_arg(2),
                ),
            },
            Sysno::setgid => SyscallRequest::SetGroupIds {
                ids: SetIds::Id(ctx.sys_req_arg(0)),
            },
            Sysno::setregid => SyscallRequest::SetGroupIds {
                ids: SetIds::RealEffective(ctx.sys_req_arg(0), ctx.sys_req_arg(1)),
            },
            Sysno::setresgid => SyscallRequest::SetGroupIds {
                ids: SetIds::RealEffectiveSaved(
                    ctx.sys_req_arg(0),
                    ctx.sys_req_arg(1),
                    ctx.sys_req_arg(2),
                ),
            },
            Sysno::getresuid => sys_req!(Getresuid { ruid:*, euid:*, suid:* }),
            Sysno::getresgid => sys_req!(Getresgid { rgid:*, egid:*, sgid:* }),
            Sysno::epoll_ctl => sys_req!(EpollCtl { epfd, op:?, fd, event:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::epoll_wait => {
                sys_req!(EpollPwait { epfd, events:*, maxevents, timeout, sigmask: { None }, sigsetsize: { 0 }, })
            }
            Sysno::epoll_pwait => {
                sys_req!(EpollPwait { epfd, events:*, maxevents, timeout, sigmask:*, sigsetsize })
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::epoll_create => sys_req!(EpollCreate {
                size,
                flags: { EpollCreateFlags::empty() }
            }),
            Sysno::epoll_create1 => sys_req!(EpollCreate { flags, size: { 1 } }),
            Sysno::ppoll => {
                sys_req!(Ppoll { fds:*, nfds, timeout: { =*> TimeParam::timespec_old }, sigmask:*, sigsetsize })
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::poll => sys_req!(Poll { fds:*, nfds, timeout: { => TimeParam::Milliseconds } }),
            #[cfg(target_arch = "x86_64")]
            Sysno::select => {
                sys_req!(Pselect {
                    nfds,
                    readfds:*,
                    writefds:*,
                    exceptfds:*,
                    timeout: { =*> TimeParam::timeval },
                    sigsetpack: { None },
                })
            }
            Sysno::pselect6 => {
                sys_req!(Pselect {
                    nfds,
                    readfds:*,
                    writefds:*,
                    exceptfds:*,
                    timeout: { =*> TimeParam::timespec_old },
                    sigsetpack:*,
                })
            }
            Sysno::prctl => {
                let op: u32 = ctx.sys_req_arg(0);
                if let Ok(op) = PrctlOption::try_from(op) {
                    match op {
                        PrctlOption::SetPDeathSig => SyscallRequest::Prctl {
                            args: PrctlArg::SetPDeathSig(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::GetPDeathSig => SyscallRequest::Prctl {
                            args: PrctlArg::GetPDeathSig(ctx.sys_req_ptr(1)),
                        },
                        PrctlOption::SetName => SyscallRequest::Prctl {
                            args: PrctlArg::SetName(ctx.sys_req_ptr(1)),
                        },
                        PrctlOption::GetName => SyscallRequest::Prctl {
                            args: PrctlArg::GetName(ctx.sys_req_ptr(1)),
                        },
                        PrctlOption::CapBSetRead => SyscallRequest::Prctl {
                            args: PrctlArg::CapBSetRead(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::SetChildSubreaper => SyscallRequest::Prctl {
                            args: PrctlArg::SetChildSubreaper(ctx.sys_req_arg(1)),
                        },
                        PrctlOption::GetChildSubreaper => SyscallRequest::Prctl {
                            args: PrctlArg::GetChildSubreaper(ctx.sys_req_ptr(1)),
                        },
                        PrctlOption::GetDumpable => SyscallRequest::Prctl {
                            args: PrctlArg::GetDumpable,
                        },
                        PrctlOption::SetDumpable => {
                            // Like Linux, only `SUID_DUMP_DISABLE` (0) and `SUID_DUMP_USER` (1).
                            let dumpable = match ctx.sys_req_arg::<usize>(1) {
                                0 => false,
                                1 => true,
                                _ => return Err(errno::Errno::EINVAL),
                            };
                            SyscallRequest::Prctl {
                                args: PrctlArg::SetDumpable(dumpable),
                            }
                        }
                        PrctlOption::SetNoNewPrivs => {
                            // Like Linux, the second argument must be 1 and the others zero.
                            let args: [usize; 4] = core::array::from_fn(|i| ctx.sys_req_arg(i + 1));
                            if args != [1, 0, 0, 0] {
                                return Err(errno::Errno::EINVAL);
                            }
                            SyscallRequest::Prctl {
                                args: PrctlArg::SetNoNewPrivs,
                            }
                        }
                        PrctlOption::GetNoNewPrivs => {
                            // Like Linux, the unused arguments must be zero.
                            let args: [usize; 4] = core::array::from_fn(|i| ctx.sys_req_arg(i + 1));
                            if args != [0; 4] {
                                return Err(errno::Errno::EINVAL);
                            }
                            SyscallRequest::Prctl {
                                args: PrctlArg::GetNoNewPrivs,
                            }
                        }
                        #[cfg(target_arch = "aarch64")]
                        PrctlOption::SveSetVl => {
                            let arg: usize = ctx.sys_req_arg(1);
                            let vl: u16 = arg.trunc();
                            let flags = SveSetVlFlags::from_bits(arg & !usize::from(u16::MAX))
                                .ok_or(errno::Errno::EINVAL)?;
                            SyscallRequest::Prctl {
                                args: PrctlArg::SveSetVl { vl, flags },
                            }
                        }
                        #[cfg(target_arch = "aarch64")]
                        PrctlOption::SveGetVl => SyscallRequest::Prctl {
                            args: PrctlArg::SveGetVl,
                        },
                        _ => {
                            return Err(unsupported_einval(format_args!("prctl({op:?})")));
                        }
                    }
                } else {
                    return Err(errno::Errno::EINVAL);
                }
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::arch_prctl => {
                let code: u32 = ctx.sys_req_arg(0);
                let code = ArchPrctlCode::try_from(code)
                    .map_err(|_| unsupported_einval(format_args!("arch_prctl(code = {code})")))?;
                let arg = match code {
                    #[cfg(target_arch = "x86_64")]
                    ArchPrctlCode::SetFs => ArchPrctlArg::SetFs(ctx.sys_req_arg(1)),
                    #[cfg(target_arch = "x86_64")]
                    ArchPrctlCode::GetFs => ArchPrctlArg::GetFs(ctx.sys_req_ptr(1)),
                    ArchPrctlCode::CETStatus => ArchPrctlArg::CETStatus,
                    ArchPrctlCode::CETDisable => ArchPrctlArg::CETDisable,
                    ArchPrctlCode::CETLock => ArchPrctlArg::CETLock,
                };
                SyscallRequest::ArchPrctl { arg }
            }
            Sysno::gettid => SyscallRequest::Gettid,
            #[cfg(target_arch = "x86_64")]
            Sysno::set_thread_area => sys_req!(SetThreadArea { user_desc:* }),
            Sysno::set_tid_address => sys_req!(SetTidAddress { tidptr:* }),
            Sysno::openat => sys_req!(Openat { dirfd,pathname:*,flags,mode }),
            #[cfg(target_arch = "x86_64")]
            Sysno::open => {
                // open is equivalent to openat with dirfd AT_FDCWD
                SyscallRequest::Openat {
                    dirfd: AT_FDCWD,
                    pathname: ctx.sys_req_ptr(0),
                    flags: ctx.sys_req_arg(1),
                    mode: ctx.sys_req_arg(2),
                }
            }
            Sysno::mknodat => sys_req!(Mknodat { dirfd,pathname:*,mode_and_type,dev }),
            #[cfg(target_arch = "x86_64")]
            Sysno::mknod => SyscallRequest::Mknodat {
                dirfd: AT_FDCWD,
                pathname: ctx.sys_req_ptr(0),
                mode_and_type: ctx.sys_req_arg(1),
                dev: ctx.sys_req_arg(2),
            },
            Sysno::renameat2 => sys_req!(Renameat2 { olddirfd,oldpath:*,newdirfd,newpath:*,flags }),
            // RISC-V omits __ARCH_WANT_RENAMEAT; syscall 38 is unassigned.
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            Sysno::renameat => SyscallRequest::Renameat2 {
                olddirfd: ctx.sys_req_arg(0),
                oldpath: ctx.sys_req_ptr(1),
                newdirfd: ctx.sys_req_arg(2),
                newpath: ctx.sys_req_ptr(3),
                flags: 0,
            },
            #[cfg(target_arch = "x86_64")]
            Sysno::rename => SyscallRequest::Renameat2 {
                olddirfd: AT_FDCWD,
                oldpath: ctx.sys_req_ptr(0),
                newdirfd: AT_FDCWD,
                newpath: ctx.sys_req_ptr(1),
                flags: 0,
            },
            Sysno::unlinkat => sys_req!(Unlinkat { dirfd,pathname:*,flags }),
            #[cfg(target_arch = "x86_64")]
            Sysno::unlink => {
                // unlink is equivalent to unlinkat with dirfd AT_FDCWD and flags 0
                SyscallRequest::Unlinkat {
                    dirfd: AT_FDCWD,
                    pathname: ctx.sys_req_ptr(0),
                    flags: AtFlags::empty(),
                }
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::rmdir => {
                // rmdir is equivalent to unlinkat with dirfd AT_FDCWD and AT_REMOVEDIR
                SyscallRequest::Unlinkat {
                    dirfd: AT_FDCWD,
                    pathname: ctx.sys_req_ptr(0),
                    flags: AtFlags::AT_REMOVEDIR,
                }
            }
            #[cfg(target_arch = "x86_64")]
            Sysno::creat => {
                // creat is equivalent to open with flags O_CREAT|O_WRONLY|O_TRUNC
                SyscallRequest::Openat {
                    dirfd: AT_FDCWD,
                    pathname: ctx.sys_req_ptr(0),
                    flags: OFlags::CREAT | OFlags::WRONLY | OFlags::TRUNC,
                    mode: ctx.sys_req_arg(1),
                }
            }
            Sysno::ftruncate => sys_req!(Ftruncate { fd, length }),
            Sysno::fsync => sys_req!(Fsync {
                fd,
                data_only: { false }
            }),
            Sysno::fdatasync => sys_req!(Fsync {
                fd,
                data_only: { true }
            }),
            #[cfg(target_arch = "x86_64")]
            Sysno::utime => sys_req!(Utime { pathname:*, times:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::utimes => sys_req!(Utimes { pathname:*, times:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::futimesat => sys_req!(Futimesat { dirfd, pathname:*, times:* }),
            #[cfg(target_arch = "x86_64")]
            Sysno::newfstatat => sys_req!(Newfstatat { dirfd,pathname:*,buf:*,flags }),
            #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
            Sysno::fstatat => sys_req!(Newfstatat { dirfd,pathname:*,buf:*,flags }),
            #[cfg(target_arch = "x86_64")]
            Sysno::eventfd => SyscallRequest::Eventfd2 {
                initval: ctx.sys_req_arg(0),
                flags: EfdFlags::empty(),
            },
            Sysno::eventfd2 => sys_req!(Eventfd2 { initval, flags }),
            Sysno::timerfd_create => sys_req!(TimerfdCreate { clockid, flags }),
            #[cfg(target_arch = "x86_64")]
            Sysno::signalfd => SyscallRequest::Signalfd4 {
                fd: ctx.sys_req_arg(0),
                mask: ctx.sys_req_ptr(1),
                sizemask: ctx.sys_req_arg(2),
                flags: SfdFlags::empty(),
            },
            Sysno::signalfd4 => sys_req!(Signalfd4 { fd, mask:*, sizemask, flags }),
            Sysno::timerfd_settime => {
                sys_req!(TimerfdSettime { fd, flags, new_value:*, old_value:* })
            }
            Sysno::timerfd_gettime => sys_req!(TimerfdGettime { fd, curr_value:* }),
            Sysno::getrandom => sys_req!(GetRandom { buf:*,count,flags }),
            Sysno::add_key => {
                sys_req!(AddKey { key_type:*, description:*, payload:*, plen, keyring })
            }
            Sysno::request_key => {
                sys_req!(RequestKey { key_type:*, description:*, callout_info:*, dest_keyring })
            }
            Sysno::keyctl => sys_req!(Keyctl {
                operation: {
                    ctx.sys_req_arg::<i32>(0)
                        .try_into()
                        .map_err(|_| errno::Errno::EOPNOTSUPP)?
                },
                arg2,
                arg3,
                arg4,
                arg5
            }),
            Sysno::clone => {
                let args = CloneArgs {
                    // The upper 32 bits are clone3-specific. The low 8 bits are the exit signal.
                    flags: CloneFlags::from_bits_retain(ctx.syscall_arg(0) as u64 & 0xffffff00),
                    stack: ctx.sys_req_arg(1),
                    parent_tid: ctx.sys_req_arg(2),
                    // The order of the `child_tid` and `tls` arguments depends on
                    // CONFIG_CLONE_BACKWARDS (see kernel/fork.c): when set, the layout
                    // is (..., tls=arg3, child_tid=arg4); otherwise it is
                    // (..., child_tid=arg3, tls=arg4). Both arm64 and RISC-V select
                    // CLONE_BACKWARDS; x86_64 does not.
                    child_tid: ctx.sys_req_arg(if cfg!(target_arch = "x86_64") { 3 } else { 4 }),
                    tls: ctx.sys_req_arg(if cfg!(target_arch = "x86_64") { 4 } else { 3 }),
                    pidfd: ctx.sys_req_arg(2), // aliases parent_tid
                    exit_signal: ctx.syscall_arg(0) as u64 & 0xff,
                    stack_size: 0,
                    set_tid: 0,
                    set_tid_size: 0,
                    cgroup: 0,
                };
                SyscallRequest::Clone { args }
            }
            Sysno::clone3 => sys_req!(Clone3 { args:*, size }),
            Sysno::set_robust_list => {
                if ctx.sys_req_arg::<usize>(1) == size_of::<RobustListHead>() {
                    sys_req!(SetRobustList { head })
                } else {
                    return Err(errno::Errno::EINVAL);
                }
            }
            Sysno::get_robust_list => {
                let pid = ctx.sys_req_arg(0);
                SyscallRequest::GetRobustList {
                    pid: if pid == 0 { None } else { Some(pid) },
                    head: ctx.sys_req_ptr(1),
                    len: ctx.sys_req_ptr(2),
                }
            }
            Sysno::sysinfo => sys_req!(Sysinfo { buf:* }),
            Sysno::capget => sys_req!(CapGet { header:*,data:* }),
            Sysno::getdents64 => sys_req!(GetDirent64 { fd,dirp:*,count }),
            Sysno::sched_getaffinity => sys_req!(SchedGetAffinity { pid, len, mask:* }),
            Sysno::sched_setaffinity => sys_req!(SchedSetAffinity { pid, len, mask:* }),
            Sysno::sched_getparam => sys_req!(SchedGetParam { pid, param:* }),
            Sysno::sched_getscheduler => sys_req!(SchedGetScheduler { pid }),
            Sysno::sched_setparam => sys_req!(SchedSetParam { pid, param:* }),
            Sysno::sched_setscheduler => sys_req!(SchedSetScheduler { pid, policy, param:* }),
            Sysno::sched_get_priority_max => sys_req!(SchedGetPriorityMax { policy:? }),
            Sysno::sched_get_priority_min => sys_req!(SchedGetPriorityMin { policy:? }),
            Sysno::sched_yield => SyscallRequest::SchedYield,
            // The third argument, a CPU ID, is only for commands LiteBox does not support.
            Sysno::membarrier => sys_req!(Membarrier { command, flags }),
            Sysno::futex => Self::parse_futex(ctx, TimeParam::timespec_old, unsupported_einval)?,
            Sysno::execve => sys_req!(Execve { pathname:*, argv:*, envp:* }),
            Sysno::umask => sys_req!(Umask { mask }),
            #[cfg(target_arch = "x86_64")]
            Sysno::alarm => sys_req!(Alarm { seconds }),
            #[cfg(target_arch = "x86_64")]
            Sysno::pause => SyscallRequest::Pause,
            Sysno::restart_syscall => SyscallRequest::RestartSyscall,
            Sysno::setitimer => sys_req!(SetITimer { which:?, new_value:*, old_value:* }),
            Sysno::getitimer => sys_req!(GetITimer { which:?, curr_value:* }),
            Sysno::statx => sys_req!(Statx {
                dirfd,
                pathname:*,
                flags,
                mask,
                statxbuf:*,
            }),
            // Noisy unsupported syscalls.
            Sysno::io_uring_setup | Sysno::rseq => {
                return Err(errno::Errno::ENOSYS);
            }
            sysno => {
                log_unsupported(format_args!("unsupported syscall {sysno:?}"));
                return Err(errno::Errno::ENOSYS);
            }
        };
        Ok(dispatcher)
    }

    fn parse_futex<T: FromBytes + IntoBytes>(
        ctx: &PtRegs,
        time_param: impl FnOnce(Option<UserPtrMut<T>>) -> TimeParam,
        unsupported_einval: impl Fn(core::fmt::Arguments<'_>) -> errno::Errno,
    ) -> Result<SyscallRequest, errno::Errno> {
        let addr = ctx.sys_req_ptr(0);
        let op_and_flags: i32 = ctx.sys_req_arg(1);
        let op = op_and_flags & FutexFlags::FUTEX_CMD_MASK.bits();
        let flags = op_and_flags & !FutexFlags::FUTEX_CMD_MASK.bits();
        let cmd = FutexOperation::try_from(op)
            .map_err(|_| unsupported_einval(format_args!("futex(op = {op})")))?;
        let flags = FutexFlags::from_bits(flags)
            .ok_or_else(|| unsupported_einval(format_args!("futex(flags = {flags})")))?;
        let val = ctx.sys_req_arg(2);
        let timeout = time_param(ctx.sys_req_ptr(3));
        let args = match cmd {
            FutexOperation::Wait => FutexArgs::Wait {
                addr,
                flags,
                val,
                timeout,
            },
            FutexOperation::WaitBitset => FutexArgs::WaitBitset {
                addr,
                flags,
                val,
                timeout,
                bitmask: ctx.sys_req_arg(5),
            },
            FutexOperation::Wake => FutexArgs::Wake {
                addr,
                flags,
                count: val,
            },
            FutexOperation::WakeBitset => FutexArgs::WakeBitset {
                addr,
                flags,
                count: val,
                bitmask: ctx.sys_req_arg(5),
            },
        };
        Ok(SyscallRequest::Futex { args })
    }
}

#[derive(Clone, Copy, Debug)]
pub enum TimeParam {
    None,
    Milliseconds(i32),
    TimeVal(UserPtrMut<TimeVal>),
    Timespec32(UserPtrMut<Timespec32>),
    Timespec64(UserPtrMut<Timespec>),
}

impl TimeParam {
    /// Return a `TimeParam` for a 64-bit timespec pointer.
    pub fn timespec64(tp: Option<UserPtrMut<Timespec>>) -> Self {
        tp.map_or(TimeParam::None, TimeParam::Timespec64)
    }

    /// Return a `TimeParam` for a 32-bit timespec pointer.
    pub fn timespec32(tp: Option<UserPtrMut<Timespec32>>) -> Self {
        tp.map_or(TimeParam::None, TimeParam::Timespec32)
    }

    /// Return a `TimeParam` for the old timespec pointer type, which is
    /// architecture dependent.
    pub fn timespec_old(tp: Option<UserPtrMut<Timespec>>) -> Self {
        Self::timespec64(tp)
    }

    /// Return a `TimeParam` for a timeval pointer.
    pub fn timeval(tp: Option<UserPtrMut<TimeVal>>) -> Self {
        tp.map_or(TimeParam::None, TimeParam::TimeVal)
    }

    /// Convert a generic timeout argument into a `Timeout` enum.
    pub fn read<P: litebox::platform::RawPointerProvider>(
        &self,
    ) -> Result<Option<Duration>, errno::Errno> {
        let v = match *self {
            TimeParam::None => return Ok(None),
            TimeParam::Milliseconds(s) => {
                // Negative values indicate an infinite timeout.
                let Ok(s) = s.try_into() else {
                    return Ok(None);
                };
                Duration::from_millis(s)
            }
            TimeParam::TimeVal(tv) => {
                let tv = tv.read_at_offset::<P>(0).ok_or(errno::Errno::EFAULT)?;
                tv.select_timeout()?
            }
            TimeParam::Timespec32(ts) => {
                let ts = ts.read_at_offset::<P>(0).ok_or(errno::Errno::EFAULT)?;
                Duration::try_from(ts).map_err(|_| errno::Errno::EINVAL)?
            }
            TimeParam::Timespec64(ts) => {
                let ts = ts.read_at_offset::<P>(0).ok_or(errno::Errno::EFAULT)?;
                Duration::try_from(ts).map_err(|_| errno::Errno::EINVAL)?
            }
        };
        Ok(Some(v))
    }

    /// Write a value to the time parameter.
    pub fn write<P: litebox::platform::RawPointerProvider>(
        &self,
        duration: Duration,
    ) -> Result<(), errno::Errno> {
        match *self {
            TimeParam::None | TimeParam::Milliseconds(_) => Ok(()),
            TimeParam::TimeVal(tv_ptr) => {
                tv_ptr
                    .write_at_offset::<P>(0, duration.into())
                    .ok_or(errno::Errno::EFAULT)?;
                Ok(())
            }
            TimeParam::Timespec32(ts_ptr) => {
                ts_ptr
                    .write_at_offset::<P>(0, duration.into())
                    .ok_or(errno::Errno::EFAULT)?;
                Ok(())
            }
            TimeParam::Timespec64(ts_ptr) => {
                ts_ptr
                    .write_at_offset::<P>(0, duration.into())
                    .ok_or(errno::Errno::EFAULT)?;
                Ok(())
            }
        }
    }
}

/// Context saved when entering the kernel
///
/// pt_regs from [Linux](https://elixir.bootlin.com/linux/v5.19.17/source/arch/x86/include/asm/ptrace.h#L59)
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Debug, Default, FromBytes, IntoBytes, Immutable)]
pub struct PtRegs {
    /*
     * C ABI says these regs are callee-preserved. They aren't saved on kernel entry
     * unless syscall needs a complete, fully filled "struct pt_regs".
     */
    pub r15: usize,
    pub r14: usize,
    pub r13: usize,
    pub r12: usize,
    pub rbp: usize,
    pub rbx: usize,
    /* These regs are callee-clobbered. Always saved on kernel entry. */
    pub r11: usize,
    pub r10: usize,
    pub r9: usize,
    pub r8: usize,
    pub rax: usize,
    pub rcx: usize,
    pub rdx: usize,
    pub rsi: usize,
    pub rdi: usize,

    /*
     * On syscall entry, this is syscall#. On CPU exception, this is error code.
     * On hw interrupt, it's IRQ number:
     */
    pub orig_rax: usize,
    /* Return frame for iretq */
    pub rip: usize,
    pub cs: usize,
    pub eflags: usize,
    pub rsp: usize,
    pub ss: usize,
    /* top of stack page */
}

/// Context saved when entering the kernel.
///
/// pt_regs from [Linux](https://elixir.bootlin.com/linux/v5.19.17/source/arch/arm64/include/asm/ptrace.h#L178)
#[cfg(target_arch = "aarch64")]
#[repr(C, align(16))]
#[derive(Clone, Debug, Default, FromBytes, IntoBytes, Immutable)]
pub struct PtRegs {
    /// General-purpose registers x0-x30.
    pub regs: [usize; litebox::arch::aarch64::GENERAL_REGISTER_COUNT],
    /// Stack pointer.
    pub sp: usize,
    /// Program counter.
    pub pc: usize,
    /// Saved processor state (PSTATE/SPSR).
    pub pstate: u64,

    pub orig_x0: usize,

    // little endian
    pub syscallno: i32,
    pub unused2: u32,
    /* add remaining fields if needed */
}

/// Saved RV64 guest integer context. Through `t6` this matches the RISC-V Linux
/// UAPI `user_regs_struct`: the PC followed by x1..x31 (x0 is always zero).
/// LiteBox appends the original syscall argument, not the kernel's supervisor CSRs.
#[cfg(target_arch = "riscv64")]
#[repr(C)]
#[derive(Clone, Debug, Default, FromBytes, IntoBytes, Immutable)]
pub struct PtRegs {
    /// Guest resume PC, not the gate continuation in live `t0`.
    pub pc: usize,
    pub ra: usize,
    pub sp: usize,
    /// Reported as 0 and ignored on resume: physical `gp` points to LiteBox's
    /// per-thread block, and rewritten guests never use `gp`.
    pub gp: usize,
    /// Guest TLS pointer.
    pub tp: usize,
    /// Guest `t0` (the gate's `spill`), not the live continuation.
    pub t0: usize,
    pub t1: usize,
    pub t2: usize,
    pub s0: usize,
    pub s1: usize,
    /// Argument zero on entry; result on return.
    pub a0: usize,
    pub a1: usize,
    pub a2: usize,
    pub a3: usize,
    pub a4: usize,
    pub a5: usize,
    pub a6: usize,
    /// Linux syscall number.
    pub a7: usize,
    pub s2: usize,
    pub s3: usize,
    pub s4: usize,
    pub s5: usize,
    pub s6: usize,
    pub s7: usize,
    pub s8: usize,
    pub s9: usize,
    pub s10: usize,
    pub s11: usize,
    pub t3: usize,
    pub t4: usize,
    pub t5: usize,
    pub t6: usize,
    /// `a0` captured at syscall entry before installing a return value.
    pub orig_a0: usize,
}

#[cfg(target_arch = "x86_64")]
pub mod arch {
    use litebox::arch::x86_64::RFlags;

    pub const USER_CS: usize = 0x33;
    pub const USER_DS: usize = 0x2b;
    /// RFLAGS bits a guest may keep when returning to user mode.
    pub const SAFE_USER_EFLAGS: RFlags = RFlags::CF
        .union(RFlags::FIXED)
        .union(RFlags::PF)
        .union(RFlags::AF)
        .union(RFlags::ZF)
        .union(RFlags::SF)
        .union(RFlags::IF)
        .union(RFlags::DF)
        .union(RFlags::OF)
        .union(RFlags::RF)
        .union(RFlags::ID);
}

#[cfg(target_arch = "aarch64")]
pub mod arch {
    use litebox::arch::aarch64::{PSR_DIT_BIT, PSR_NZCV_MASK, PSR_SSBS_BIT};

    /// PSTATE bits a guest may keep when returning to EL0.
    pub const SAFE_USER_PSTATE: u64 = PSR_NZCV_MASK | PSR_SSBS_BIT | PSR_DIT_BIT;

    /// The arm64 kernel's `pt_regs::syscallno` sentinel for "this context is not
    /// in a syscall" (`NO_SYSCALL` in `arch/arm64/include/asm/ptrace.h`).
    ///
    /// Platforms write this on the exception and interrupt paths so the shim can
    /// tell an in-flight syscall from one that never happened.
    pub const NO_SYSCALL: i32 = -1;

    /// Returns whether `base` lies within LiteBox's guest address range.
    #[must_use]
    pub fn is_valid_user_tls_base(base: usize) -> bool {
        base < litebox::arch::aarch64::USER_ADDR_END
    }
}

impl PtRegs {
    /// Returns whether the instruction and stack pointers are in the architecture's user range.
    #[must_use]
    pub fn has_user_return_addresses(&self) -> bool {
        #[cfg(target_arch = "aarch64")]
        use litebox::arch::aarch64 as arch;
        #[cfg(target_arch = "riscv64")]
        use litebox::arch::riscv64 as arch;
        #[cfg(target_arch = "x86_64")]
        use litebox::arch::x86_64 as arch;

        #[cfg(target_arch = "x86_64")]
        let sp = self.rsp;
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        let sp = self.sp;

        let user_range = arch::USER_ADDR_MIN..arch::USER_ADDR_END;
        user_range.contains(&self.get_ip()) && user_range.contains(&sp)
    }

    /// Sanitizes CPU state and normalizes the context to the x86_64 Linux user ABI.
    ///
    /// Returns `false` if `rip` or `rsp` are outside the x86_64 Linux user address range.
    /// On success, privileged or unsafe RFLAGS bits are cleared, the fixed
    /// RFLAGS bit is set, interrupts are enabled, and the user CS/SS selectors
    /// are set to the x86_64 Linux ABI values.
    #[cfg(target_arch = "x86_64")]
    #[must_use]
    pub fn sanitize_for_user_return(&mut self) -> bool {
        use litebox::arch::x86_64::RFlags;

        if !self.has_user_return_addresses() {
            return false;
        }
        self.eflags = ((RFlags::from_bits_retain(self.eflags as u64) & arch::SAFE_USER_EFLAGS)
            | RFlags::FIXED
            | RFlags::IF)
            .bits()
            .trunc();
        self.cs = arch::USER_CS;
        self.ss = arch::USER_DS;
        true
    }

    /// Sanitizes CPU state and normalizes the context to the aarch64 Linux user ABI.
    ///
    /// Returns `false` if `pc` or `sp` are outside the aarch64 Linux user address
    /// range. On success, `pstate` is coerced to a clean AArch64 EL0t state: the
    /// guest keeps only the condition flags and benign mitigation bits. Every
    /// other bit is cleared, forcing EL0t, AArch64 execution state, unmasked
    /// exceptions, and no illegal-state or single-step.
    #[cfg(target_arch = "aarch64")]
    #[must_use]
    pub fn sanitize_for_user_return(&mut self) -> bool {
        if !self.has_user_return_addresses() {
            return false;
        }
        self.pstate &= arch::SAFE_USER_PSTATE;
        true
    }

    /// Validates the context for return to RV64 Linux user mode.
    ///
    /// Returns `false` if `pc` or `sp` are outside the RV64 user address range, or if
    /// `pc` is not 2-byte aligned. The frame holds no privileged state, so nothing is modified.
    #[cfg(target_arch = "riscv64")]
    #[must_use]
    pub fn sanitize_for_user_return(&mut self) -> bool {
        self.has_user_return_addresses() && self.pc.is_multiple_of(2)
    }

    /// Returns the Linux syscall number saved at entry.
    pub fn syscall_number(&self) -> usize {
        #[cfg(target_arch = "x86_64")]
        {
            self.orig_rax
        }
        // AArch64 syscall ABI: `w8`, mirrored in `pt_regs::syscallno`.
        #[cfg(target_arch = "aarch64")]
        {
            self.syscallno.cast_unsigned() as usize
        }
        #[cfg(target_arch = "riscv64")]
        {
            self.a7
        }
    }

    /// Installs a raw Linux return value without changing the saved syscall arguments.
    pub fn set_syscall_result(&mut self, value: usize) {
        #[cfg(target_arch = "x86_64")]
        {
            self.rax = value;
        }
        #[cfg(target_arch = "aarch64")]
        {
            self.regs[0] = value;
        }
        #[cfg(target_arch = "riscv64")]
        {
            self.a0 = value;
        }
    }

    /// Get the `idx`th syscall argument.
    ///
    /// # Panics
    ///
    /// If `idx` is greater than 5, this function will panic.
    #[cfg(target_arch = "x86_64")]
    pub fn syscall_arg(&self, idx: usize) -> usize {
        match idx {
            0 => self.rdi,
            1 => self.rsi,
            2 => self.rdx,
            3 => self.r10,
            4 => self.r8,
            5 => self.r9,
            _ => panic!("Invalid syscall argument index: {idx}"),
        }
    }

    /// Get the `idx`th syscall argument.
    ///
    /// # Panics
    ///
    /// If `idx` is greater than 5, this function will panic.
    #[cfg(target_arch = "aarch64")]
    pub fn syscall_arg(&self, idx: usize) -> usize {
        match idx {
            // Not `regs[0]`: the arm64 kernel overwrites it with `-ENOSYS` on
            // syscall entry and keeps the caller's `x0` in `orig_x0`, which is
            // what `syscall_get_arguments` reads.
            0 => self.orig_x0,
            1..6 => self.regs[idx],
            _ => panic!("Invalid syscall argument index: {idx}"),
        }
    }

    /// Returns the syscall argument captured at entry, even after `a0` holds a result.
    ///
    /// # Panics
    ///
    /// Panics if `idx` is greater than 5.
    #[cfg(target_arch = "riscv64")]
    pub fn syscall_arg(&self, idx: usize) -> usize {
        match idx {
            0 => self.orig_a0,
            1 => self.a1,
            2 => self.a2,
            3 => self.a3,
            4 => self.a4,
            5 => self.a5,
            _ => panic!("Invalid syscall argument index: {idx}"),
        }
    }

    // (Private-only, only to be used via `SyscallRequest::try_from_raw`), get the `idx`th syscall
    // argument, reinterpret-truncated to the necessary type.
    fn sys_req_arg<T: ReinterpretTruncatedFromUsize>(&self, idx: usize) -> T {
        T::reinterpret_truncated_from_usize(self.syscall_arg(idx))
    }
    // (Private-only, only to be used via `SyscallRequest::try_from_raw`), get the `idx`th syscall
    // argument, reinterpreted to the necessary pointer type.
    fn sys_req_ptr<T: Clone, P: ReinterpretUsizeAsPtr<T>>(&self, idx: usize) -> P {
        P::reinterpret_usize_as_ptr(self.syscall_arg(idx))
    }

    /// Get the instruction pointer (IP)
    #[cfg(target_arch = "x86_64")]
    pub fn get_ip(&self) -> usize {
        self.rip
    }

    /// Get the instruction pointer (IP)
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    pub fn get_ip(&self) -> usize {
        self.pc
    }

    /// Set the stack pointer
    pub fn set_stack_pointer(&mut self, sp: usize) {
        #[cfg(target_arch = "x86_64")]
        {
            self.rsp = sp;
        }
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        {
            self.sp = sp;
        }
    }
}

// This trait is to be used _only_ be `PtRegs`, and exists to simplify
// `SyscallRequest::try_from_raw`. It reinterprets `usize` values (via truncation and
// sign-reinterpretation and such) to a variety of values useful for `SyscallRequest`.
//
// IMPORTANT: this always silently performs truncation. This is why it should not be used for
// anything other than for `SyscallReuqest::try_from_raw`.
#[diagnostic::on_unimplemented(
    message = "If you are trying to use a pointer for the sys_req macro, you might want to `:*` it. Alternatively, you might be looking for `sys_req_ptr` rather than `sys_req_arg`."
)]
pub trait ReinterpretTruncatedFromUsize: Sized {
    fn reinterpret_truncated_from_usize(v: usize) -> Self;
}
impl ReinterpretTruncatedFromUsize for u64 {
    fn reinterpret_truncated_from_usize(v: usize) -> Self {
        v as u64
    }
}
impl ReinterpretTruncatedFromUsize for i64 {
    fn reinterpret_truncated_from_usize(v: usize) -> Self {
        v.reinterpret_as_signed() as i64
    }
}
impl ReinterpretTruncatedFromUsize for isize {
    fn reinterpret_truncated_from_usize(v: usize) -> Self {
        v.reinterpret_as_signed()
    }
}
macro_rules! reinterpret_truncated_from_usize_for {
    (
        unsigned [$($uty:ty),* $(,)?],
        signed [$($sty:ty),* $(,)?],
        flags [$($fty:ty),* $(,)?],
    ) => {
        $(
            impl ReinterpretTruncatedFromUsize for $uty {
                fn reinterpret_truncated_from_usize(v: usize) -> Self {
                    v.trunc()
                }
            }
        )*
        $(
            impl ReinterpretTruncatedFromUsize for $sty {
                fn reinterpret_truncated_from_usize(v: usize) -> Self {
                    v.reinterpret_as_signed().trunc()
                }
            }
        )*
        $(
            impl ReinterpretTruncatedFromUsize for $fty {
                fn reinterpret_truncated_from_usize(v: usize) -> Self {
                    <$fty>::from_bits_truncate(
                        <_ as ReinterpretTruncatedFromUsize>::reinterpret_truncated_from_usize(v),
                    )
                }
            }
        )*
    };
}
reinterpret_truncated_from_usize_for! {
    unsigned [usize, u8, u16, u32],
    signed [i8, i16, i32],
    flags [
        ProtFlags,
        MapFlags,
        MRemapFlags,
        MsyncFlags,
        AccessFlags,
        CloseRangeFlags,
        WaitOptions,
        FileMode,
        OFlags,
        AtFlags,
        SockFlags,
        SendFlags,
        ReceiveFlags,
        EpollCreateFlags,
        EfdFlags,
        TfdFlags,
        TfdTimerFlags,
        SfdFlags,
        PidfdFlags,
        RngFlags,
        TimerFlags,
        StatxMask,
        ShmgetFlags,
        ShmatFlags,
    ],
}

// See similar usage constraints as `ReinterpretTruncatedFromUsize`. It is somewhat unfortunate that
// we cannot just merge this nicely with the `ReinterpretTruncatedFromUsize` trait due to some
// details of Rust's trait restrictions, but thankfully we only need two traits---one for the base
// types, and one for the platform-generic ones.
//
// Note that the `T` here is fully unused, it exists only to get past a
// non-conflicting-implementations constraint that exists in Rust; it helps us make the two
// implementations below disjoint.
//
// Also, note how it is only implemented on `RawConstPointer` but will also work with
// `RawMutPointer` because `RawMutPointer` declares `RawConstPointer` as a super-trait.
#[diagnostic::on_unimplemented(
    message = "If you are trying to use a non-pointer for the sys_req macro, you might want remove the `:*` for it. Alternatively, you might be looking for `sys_req_arg` rather than `sys_req_ptr`."
)]
pub trait ReinterpretUsizeAsPtr<T>: Sized {
    fn reinterpret_usize_as_ptr(v: usize) -> Self;
}
impl<T> ReinterpretUsizeAsPtr<core::marker::PhantomData<((), T)>> for UserPtr<T> {
    fn reinterpret_usize_as_ptr(v: usize) -> Self {
        UserPtr::from_usize(v)
    }
}
impl<T> ReinterpretUsizeAsPtr<core::marker::PhantomData<((), T)>> for UserPtrMut<T> {
    fn reinterpret_usize_as_ptr(v: usize) -> Self {
        UserPtrMut::from_usize(v)
    }
}
impl<T> ReinterpretUsizeAsPtr<core::marker::PhantomData<(bool, T)>> for Option<UserPtr<T>> {
    fn reinterpret_usize_as_ptr(v: usize) -> Self {
        if v == 0 {
            None
        } else {
            Some(UserPtr::from_usize(v))
        }
    }
}
impl<T> ReinterpretUsizeAsPtr<core::marker::PhantomData<(bool, T)>> for Option<UserPtrMut<T>> {
    fn reinterpret_usize_as_ptr(v: usize) -> Self {
        if v == 0 {
            None
        } else {
            Some(UserPtrMut::from_usize(v))
        }
    }
}
