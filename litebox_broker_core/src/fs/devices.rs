// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Unix-y devices [`super::backend::Backend`].
//!
//! Provides `{stdin,stdout,tty,null,zero,full,urandom,...}` entries, intended to be mounted at
//! `/dev`, and pseudo-terminals: opening `ptmx` creates a pair and opens its manager, and
//! `pts/<index>` names each pair's subsidiary.

use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};

use super::backend::{
    Backend, BackendHandles, Caller, CreationMetadata, DirHandle, FileHandle, FileTerminal,
    HandleRef, LinkTarget, PermissionCheck, PermissionInfo, Resolution, ResolvedDir, ResolvedFile,
    ResolvedTarget, SeekBehavior,
};
use super::errors::{
    ChmodError, ChownError, FileStatusError, MkdirError, OpenError, PathError, ReadDirError,
    ReadError, RenameError, ResolutionError, RmdirError, SymlinkError, SyncError, TruncateError,
    UnlinkError, WalkError, WriteError,
};
use super::inode_allocator::InodeAllocator;
use super::{DirEntry, FileStatus, FileType, Mode, NodeInfo, OFlags, UserInfo};
use crate::pseudo_terminal::{ManagerFile, PseudoTerminal, PseudoTerminals, SubsidiaryFile};
use crate::random::RandomProvider;
use crate::readiness::{ReadinessRegistration, ReadinessSource};
use crate::stdio::{StdioOutputStream, StdioProvider, StdioProviderError, StdioStream};
use crate::terminal::TerminalEndpoint;
use crate::transfer::bounce_buffer;

/// Block size for stdio devices and /dev/tty
const STDIO_BLOCK_SIZE: u64 = 1024;
/// Block size for /dev/null, /dev/zero, /dev/full and /dev/urandom.
const MEMORY_BLOCK_SIZE: u64 = 0x1000;

/// Device number for all 3 stdio devices.
const STDIO_RDEV: Option<core::num::NonZeroU64> = core::num::NonZeroU64::new(34822);
/// Device number for /dev/tty (major=5, minor=0).
const TTY_RDEV: Option<core::num::NonZeroU64> = core::num::NonZeroU64::new(0x500);
/// Device number for /dev/null (major=1, minor=3).
const NULL_RDEV: Option<core::num::NonZeroU64> = core::num::NonZeroU64::new(0x103);
/// Device number for /dev/zero (major=1, minor=5).
const ZERO_RDEV: Option<core::num::NonZeroU64> = core::num::NonZeroU64::new(0x105);
/// Device number for /dev/full (major=1, minor=7).
const FULL_RDEV: Option<core::num::NonZeroU64> = core::num::NonZeroU64::new(0x107);
/// Device number for /dev/urandom (major=1, minor=9).
const URANDOM_RDEV: Option<core::num::NonZeroU64> = core::num::NonZeroU64::new(0x109);
/// Device number for /dev/ptmx (major=5, minor=2).
const PTMX_RDEV: Option<core::num::NonZeroU64> = core::num::NonZeroU64::new(0x502);

/// Name of the directory of pseudo-terminal subsidiaries.
const PTS_DIR_NAME: &str = "pts";
const FD_TARGET: &str = "/proc/self/fd";
/// Major device number of pseudo-terminal subsidiaries, whose minors are their indices.
const PTS_MAJOR: u64 = 136;

/// The device number of the subsidiary with index `index`, encoded as `makedev` does.
fn pts_rdev(index: u32) -> core::num::NonZeroU64 {
    let minor = u64::from(index);
    core::num::NonZeroU64::new((minor & 0xff) | (PTS_MAJOR << 8) | ((minor & !0xff) << 12))
        .expect("the major number is nonzero")
}

/// The index that `name` spells in canonical decimal, if any.
fn pts_index(name: &str) -> Option<u32> {
    if !name.bytes().all(|byte| byte.is_ascii_digit()) || (name.len() > 1 && name.starts_with('0'))
    {
        return None;
    }
    name.parse().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Device {
    Stdin,
    Stdout,
    Stderr,
    Tty,
    Null,
    Zero,
    /// Reads like `Zero`, but every write fails for lack of space.
    Full,
    URandom,
    /// Creates a pseudo-terminal pair when opened, other than by path.
    Ptmx,
}

impl Device {
    const ALL: &'static [(&'static str, Device)] = &[
        ("stdin", Device::Stdin),
        ("stdout", Device::Stdout),
        ("stderr", Device::Stderr),
        ("tty", Device::Tty),
        ("null", Device::Null),
        ("zero", Device::Zero),
        ("full", Device::Full),
        ("urandom", Device::URandom),
        ("ptmx", Device::Ptmx),
    ];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, d)| *d)
    }

    fn stdio_stream(self) -> Option<StdioStream> {
        match self {
            Device::Stdin => Some(StdioStream::Stdin),
            Device::Stdout => Some(StdioStream::Stdout),
            Device::Stderr => Some(StdioStream::Stderr),
            Device::Tty
            | Device::Null
            | Device::Zero
            | Device::Full
            | Device::URandom
            | Device::Ptmx => None,
        }
    }

    fn file_status(self, devices: &Devices) -> FileStatus {
        let (node_info, blksize) = match self {
            Device::Stdin | Device::Stdout | Device::Stderr => {
                (devices.stdio_inode, STDIO_BLOCK_SIZE)
            }
            Device::Tty => (devices.tty_inode, STDIO_BLOCK_SIZE),
            Device::Null => (devices.null_inode, MEMORY_BLOCK_SIZE),
            Device::Zero => (devices.zero_inode, MEMORY_BLOCK_SIZE),
            Device::Full => (devices.full_inode, MEMORY_BLOCK_SIZE),
            Device::URandom => (devices.urandom_inode, MEMORY_BLOCK_SIZE),
            Device::Ptmx => (devices.ptmx_inode, STDIO_BLOCK_SIZE),
        };
        let mode = if self.stdio_stream().is_some() {
            Mode::RUSR | Mode::WUSR | Mode::WGRP
        } else {
            Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP | Mode::ROTH | Mode::WOTH
        };
        FileStatus {
            file_type: FileType::CharacterDevice,
            mode,
            size: 0,
            owner: UserInfo::ROOT,
            times: None,
            node_info,
            link_count: 1,
            blksize,
        }
    }
}

/// A [`super::backend::Backend`] that supports Unix-y devices.
pub struct Devices {
    /// Stable inode info for this backend's root directory.
    root_inode: NodeInfo,
    /// Stable inode info for the `pts` directory.
    pts_inode: NodeInfo,
    /// Stable inode info for the `fd` symlink to `/proc/self/fd`.
    fd_inode: NodeInfo,
    /// Stable inode info shared by `stdin`, `stdout`, and `stderr`.
    stdio_inode: NodeInfo,
    /// Stable inode info for `tty`.
    tty_inode: NodeInfo,
    /// Stable inode info for `null`.
    null_inode: NodeInfo,
    /// Stable inode info for `zero`.
    zero_inode: NodeInfo,
    /// Stable inode info for `full`.
    full_inode: NodeInfo,
    /// Stable inode info for `urandom`.
    urandom_inode: NodeInfo,
    /// Stable inode info for `ptmx`.
    ptmx_inode: NodeInfo,
    /// Inode number of the subsidiary with index zero; later indices follow it.
    first_pts_ino: u64,
    /// Host standard streams behind `stdin`, `stdout`, and `stderr`.
    stdio: Arc<dyn StdioProvider>,
    /// Randomness behind `urandom`.
    random: Arc<dyn RandomProvider>,
    /// Pseudo-terminal pairs that `ptmx` created.
    pseudo_terminals: PseudoTerminals,
    /// Allocated the directories' and devices' inodes. It must allocate no more,
    /// since subsidiaries' inode numbers start at `first_pts_ino`.
    _alloc: InodeAllocator,
}

impl Devices {
    /// Construct a new `Devices` backend over the given providers.
    #[must_use]
    pub fn new(
        allocator: InodeAllocator,
        stdio: Arc<dyn StdioProvider>,
        random: Arc<dyn RandomProvider>,
    ) -> Self {
        let root_inode = allocator.next();
        let pts_inode = allocator.next();
        let stdio_inode = NodeInfo {
            rdev: STDIO_RDEV,
            ..allocator.next()
        };
        let tty_inode = NodeInfo {
            rdev: TTY_RDEV,
            ..allocator.next()
        };
        let null_inode = NodeInfo {
            rdev: NULL_RDEV,
            ..allocator.next()
        };
        let urandom_inode = NodeInfo {
            rdev: URANDOM_RDEV,
            ..allocator.next()
        };
        let ptmx_inode = NodeInfo {
            rdev: PTMX_RDEV,
            ..allocator.next()
        };
        let fd_inode = allocator.next();
        let zero_inode = NodeInfo {
            rdev: ZERO_RDEV,
            ..allocator.next()
        };
        let full_inode = NodeInfo {
            rdev: FULL_RDEV,
            ..allocator.next()
        };
        let first_pts_ino = allocator.next().ino;
        Self {
            root_inode,
            pts_inode,
            fd_inode,
            stdio_inode,
            tty_inode,
            null_inode,
            zero_inode,
            full_inode,
            urandom_inode,
            ptmx_inode,
            first_pts_ino,
            stdio,
            random,
            pseudo_terminals: PseudoTerminals::new(),
            _alloc: allocator,
        }
    }

    fn fd_link_status(&self) -> FileStatus {
        FileStatus {
            file_type: FileType::SymbolicLink,
            mode: Mode::RWXU | Mode::RWXG | Mode::RWXO,
            size: FD_TARGET.len() as u64,
            owner: UserInfo::ROOT,
            times: None,
            node_info: self.fd_inode,
            link_count: 1,
            blksize: super::DEFAULT_DIRECTORY_SIZE,
        }
    }

    /// The pair whose subsidiary `name` names, while its manager is open.
    fn pseudo_terminal(&self, name: &str) -> Option<Arc<PseudoTerminal>> {
        self.pseudo_terminals.get(pts_index(name)?)
    }

    fn subsidiary_status(&self, index: u32, linked: bool) -> FileStatus {
        FileStatus {
            file_type: FileType::CharacterDevice,
            mode: Mode::RUSR | Mode::WUSR | Mode::WGRP,
            size: 0,
            owner: UserInfo::ROOT,
            times: None,
            node_info: NodeInfo {
                dev: self.pts_inode.dev,
                ino: self.first_pts_ino + u64::from(index),
                rdev: Some(pts_rdev(index)),
            },
            link_count: u64::from(linked),
            blksize: STDIO_BLOCK_SIZE,
        }
    }

    /// Terminal endpoint behind `device`, through which its I/O goes.
    fn endpoint(&self, device: Device) -> Option<Arc<dyn TerminalEndpoint>> {
        if !self.stdio.is_terminal(device.stdio_stream()?) {
            return None;
        }
        self.stdio.terminal()
    }
}

/// Readiness of one standard stream, for files open on its device.
struct StdioReadiness {
    stdio: Arc<dyn StdioProvider>,
    stream: StdioStream,
}

impl ReadinessSource for StdioReadiness {
    fn readiness(&self) -> ReadinessFlags {
        self.stdio.readiness(self.stream)
    }

    fn watch(&self, registration: &ReadinessRegistration) -> crate::Result<()> {
        self.stdio.watch(self.stream, registration)
    }
}

/// Resolved device, without opening it or creating a pseudo-terminal pair.
pub struct DeviceResolvedFile(DeviceResolvedTarget);

enum DeviceResolvedTarget {
    FdLink,
    Device(Device),
    Subsidiary {
        index: u32,
        pair: Arc<PseudoTerminal>,
    },
}

/// Owned file handle; identifies which device backs this fd.
#[derive(Clone)]
pub struct DeviceFileHandle(DeviceFile);

#[derive(Clone)]
enum DeviceFile {
    FdLink,
    Device(Device),
    /// The manager of a pair that opening `ptmx` created.
    Manager(Arc<ManagerFile>),
    Subsidiary {
        index: u32,
        file: Arc<SubsidiaryFile>,
    },
    SubsidiaryPath {
        index: u32,
        pair: Weak<PseudoTerminal>,
    },
}

impl DeviceFile {
    fn terminal(&self) -> Option<Arc<dyn TerminalEndpoint>> {
        match self {
            DeviceFile::Device(_) | DeviceFile::FdLink | DeviceFile::SubsidiaryPath { .. } => None,
            DeviceFile::Manager(file) => Some(file.endpoint().clone()),
            DeviceFile::Subsidiary { file, .. } => Some(file.endpoint().clone()),
        }
    }
}

/// Directory handle
// For devices, since no borrows are needed, we reuse this type for both the walking handles as
// well as the dir handles.
#[derive(Debug, Clone, Copy)]
pub enum DeviceDirHandle {
    /// The backend's root.
    Root,
    /// The directory of pseudo-terminal subsidiaries.
    Pts,
}

impl BackendHandles for Devices {
    type ResolvedDir<'a> = DeviceDirHandle;
    type ResolvedFile<'a> = DeviceResolvedFile;
    type FileHandle = DeviceFileHandle;
    type DirHandle = DeviceDirHandle;
}

impl Backend for Devices {
    fn terminal(&self, h: &FileHandle) -> Option<FileTerminal> {
        match &h.get_typed::<Self>().0 {
            DeviceFile::Device(Device::Tty) => Some(FileTerminal::OpenersControlling),
            DeviceFile::Device(device) => self.endpoint(*device).map(FileTerminal::Fixed),
            file => file.terminal().map(FileTerminal::Fixed),
        }
    }

    fn root(&self, _caller: Caller<'_>) -> Result<ResolvedDir<'_>, WalkError> {
        Ok(ResolvedDir::from_typed::<Self>(
            DeviceDirHandle::Root,
            PermissionCheck::ByBackend,
        ))
    }

    fn resolve<'a>(
        &'a self,
        _caller: Caller<'_>,
        from: ResolvedDir<'a>,
        components: &[&str],
        _authorize_dir_lookup: &dyn Fn(&PermissionInfo) -> Result<(), WalkError>,
    ) -> Result<Resolution<'a>, ResolutionError> {
        if components.is_empty() {
            return Ok(Resolution::Found(ResolvedTarget::Dir(from)));
        }
        let mut dir = from.into_typed::<Self>();
        for (index, &component) in components.iter().enumerate() {
            let target = match dir {
                DeviceDirHandle::Root if component == "fd" => Some(DeviceResolvedTarget::FdLink),
                DeviceDirHandle::Root if component == PTS_DIR_NAME => {
                    dir = DeviceDirHandle::Pts;
                    continue;
                }
                DeviceDirHandle::Root => {
                    Device::from_name(component).map(DeviceResolvedTarget::Device)
                }
                DeviceDirHandle::Pts => {
                    self.pseudo_terminal(component)
                        .map(|pair| DeviceResolvedTarget::Subsidiary {
                            index: pts_index(component).unwrap(),
                            pair,
                        })
                }
            };
            match target {
                Some(target) if index + 1 == components.len() => {
                    let file_type = match target {
                        DeviceResolvedTarget::FdLink => FileType::SymbolicLink,
                        _ => FileType::CharacterDevice,
                    };
                    return Ok(Resolution::Found(ResolvedTarget::File(
                        ResolvedFile::from_typed::<Self>(
                            DeviceResolvedFile(target),
                            PermissionCheck::ByBackend,
                            file_type,
                        ),
                    )));
                }
                Some(_) => {
                    return Err(ResolutionError {
                        component: Some(index + 1),
                        error: PathError::ComponentNotADirectory.into(),
                    });
                }
                None if index + 1 == components.len() => {
                    return Ok(Resolution::MissingFinal {
                        parent: ResolvedDir::from_typed::<Self>(dir, PermissionCheck::ByBackend),
                    });
                }
                None => {
                    return Err(ResolutionError {
                        component: Some(index),
                        error: PathError::NoSuchFileOrDirectory.into(),
                    });
                }
            }
        }
        Ok(Resolution::Found(ResolvedTarget::Dir(
            ResolvedDir::from_typed::<Self>(dir, PermissionCheck::ByBackend),
        )))
    }

    fn read_link_at(
        &self,
        _caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<String, WalkError> {
        if matches!(dir.get_typed::<Self>(), DeviceDirHandle::Root) && name == "fd" {
            return Ok(String::from(FD_TARGET));
        }
        Err(PathError::InvalidPathname.into())
    }

    fn follow_link_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<LinkTarget, WalkError> {
        self.read_link_at(caller, dir, name).map(LinkTarget::Path)
    }

    fn open_dir(&self, dir: ResolvedDir<'_>, _flags: OFlags) -> Result<DirHandle, OpenError> {
        Ok(DirHandle::from_typed::<Self>(dir.into_typed::<Self>()))
    }

    fn walking_dir_at<'a>(&'a self, dir: &DirHandle) -> Result<ResolvedDir<'a>, WalkError> {
        Ok(ResolvedDir::from_typed::<Self>(
            *dir.get_typed::<Self>(),
            PermissionCheck::ByBackend,
        ))
    }

    fn dir_path(
        &self,
        _caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<Vec<String>>, WalkError> {
        Ok(Some(match dir.get_typed::<Self>() {
            DeviceDirHandle::Root => Vec::new(),
            DeviceDirHandle::Pts => alloc::vec!["pts".into()],
        }))
    }

    fn parent_dir(
        &self,
        _caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<DirHandle>, WalkError> {
        Ok(match dir.get_typed::<Self>() {
            DeviceDirHandle::Root => None,
            DeviceDirHandle::Pts => Some(DirHandle::from_typed::<Self>(DeviceDirHandle::Root)),
        })
    }

    fn lookup_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<Option<DirEntry>, WalkError> {
        let parent =
            ResolvedDir::from_typed::<Self>(*dir.get_typed::<Self>(), PermissionCheck::ByBackend);
        super::backend::lookup_by_resolution(self, caller, parent, name)
    }

    fn check_search_permission(&self, _dir: &ResolvedDir<'_>) -> Result<(), WalkError> {
        // Device directories are searchable by everyone.
        Ok(())
    }

    fn open_file(&self, file: ResolvedFile<'_>, flags: OFlags) -> Result<FileHandle, OpenError> {
        let DeviceResolvedFile(target) = file.into_typed::<Self>();
        if flags.contains(OFlags::DIRECTORY) {
            return Err(OpenError::PathError(PathError::ComponentNotADirectory));
        }
        let path_only = flags.contains(OFlags::PATH);
        let file = match target {
            DeviceResolvedTarget::FdLink if path_only => DeviceFile::FdLink,
            DeviceResolvedTarget::FdLink => return Err(PathError::TooManySymlinks.into()),
            DeviceResolvedTarget::Device(Device::Ptmx) if !path_only => {
                DeviceFile::Manager(Arc::new(self.pseudo_terminals.open_manager()?))
            }
            DeviceResolvedTarget::Device(device) => DeviceFile::Device(device),
            DeviceResolvedTarget::Subsidiary { index, pair } if path_only => {
                DeviceFile::SubsidiaryPath {
                    index,
                    pair: Arc::downgrade(&pair),
                }
            }
            DeviceResolvedTarget::Subsidiary { index, pair } => DeviceFile::Subsidiary {
                index,
                file: Arc::new(pair.open_subsidiary()?),
            },
        };
        let item = FileHandle::from_typed::<Self>(DeviceFileHandle(file));

        if flags.contains(OFlags::TRUNC) {
            // Note: matching Linux behavior, this does not actually perform any truncation, and
            // instead, it is silently ignored if you attempt to truncate upon opening a device.
            debug_assert!(matches!(
                self.truncate(&item, 0, None),
                Err(TruncateError::IsTerminalDevice)
            ));
        }

        Ok(item)
    }

    fn reopen_file(&self, file: FileHandle, flags: OFlags) -> Result<FileHandle, OpenError> {
        if flags.contains(OFlags::PATH) {
            // XXX: A live PTY handle keeps its endpoint open here. Linux O_PATH pins only the node.
            return Ok(file);
        }
        let target = match &file.get_typed::<Self>().0 {
            DeviceFile::FdLink => return Err(PathError::TooManySymlinks.into()),
            DeviceFile::Device(device) => DeviceResolvedTarget::Device(*device),
            DeviceFile::Subsidiary { index, file } => DeviceResolvedTarget::Subsidiary {
                index: *index,
                pair: Arc::clone(file.endpoint()),
            },
            // XXX: A manager or a path-only subsidiary doesn't carry a reopenable device here.
            _ => return Err(OpenError::NotSupported),
        };
        self.open_file(
            ResolvedFile::from_typed::<Self>(
                DeviceResolvedFile(target),
                PermissionCheck::ByBackend,
                FileType::CharacterDevice,
            ),
            flags,
        )
    }

    fn list_dir_at(
        &self,
        _caller: Caller<'_>,
        handle: DirHandle,
    ) -> Result<Vec<DirEntry>, ReadDirError> {
        Ok(match handle.into_typed::<Self>() {
            DeviceDirHandle::Root => Device::ALL
                .iter()
                .map(|(n, d)| DirEntry {
                    name: String::from(*n),
                    file_type: FileType::CharacterDevice,
                    ino_info: Some(d.file_status(self).node_info),
                })
                .chain([
                    DirEntry {
                        name: String::from("fd"),
                        file_type: FileType::SymbolicLink,
                        ino_info: Some(self.fd_inode),
                    },
                    DirEntry {
                        name: String::from(PTS_DIR_NAME),
                        file_type: FileType::Directory,
                        ino_info: Some(self.pts_inode),
                    },
                ])
                .collect(),
            DeviceDirHandle::Pts => self
                .pseudo_terminals
                .indices()
                .into_iter()
                .map(|index| DirEntry {
                    name: index.to_string(),
                    file_type: FileType::CharacterDevice,
                    ino_info: Some(self.subsidiary_status(index, true).node_info),
                })
                .collect(),
        })
    }

    fn read(
        &self,
        h: &FileHandle,
        buf: &mut dyn ReadBuffer,
        _offset: usize,
    ) -> Result<usize, ReadError> {
        let device = match &h.get_typed::<Self>().0 {
            DeviceFile::Device(device) => *device,
            file => return file.terminal().ok_or(ReadError::Io)?.read(buf),
        };
        match device {
            // Opening `ptmx` yields a manager, so only `O_PATH` handles, which the resolver bars
            // from I/O, hold `Ptmx`. The resolver routes I/O through a `tty` handle to the
            // opener's controlling terminal.
            Device::Ptmx | Device::Tty => Err(ReadError::Io),
            Device::Stdout | Device::Stderr => Err(ReadError::NotForReading),
            Device::Null => Ok(0),
            Device::Zero | Device::Full => {
                const ZEROES: &[u8] = &[0; 4096];
                let len = buf.len();
                for offset in (0..len).step_by(ZEROES.len()) {
                    let count = (len - offset).min(ZEROES.len());
                    buf.copy_from_slice_at(offset, &ZEROES[..count])?;
                }
                Ok(len)
            }
            Device::Stdin if buf.is_empty() => Ok(0),
            Device::Stdin => match self.endpoint(device) {
                Some(terminal) => terminal.read(buf),
                None => self.stdio.read(buf).map_err(|error| match error {
                    StdioProviderError::WouldBlock => ReadError::WouldBlock,
                    StdioProviderError::Broker(error) => ReadError::Broker(error),
                    _ => ReadError::Io,
                }),
            },
            Device::URandom => {
                let mut bytes = bounce_buffer(buf.len())?;
                self.random.fill(&mut bytes).map_err(|_| ReadError::Io)?;
                buf.copy_from_slice_at(0, &bytes)?;
                Ok(bytes.len())
            }
        }
    }

    fn write(
        &self,
        h: &FileHandle,
        buf: &dyn WriteBuffer,
        _offset: usize,
    ) -> Result<usize, WriteError> {
        let device = match &h.get_typed::<Self>().0 {
            DeviceFile::Device(device) => *device,
            file => return file.terminal().ok_or(WriteError::Io)?.write(buf),
        };
        match device {
            // See `read`.
            Device::Ptmx | Device::Tty => return Err(WriteError::Io),
            Device::Stdin => return Err(WriteError::NotForWriting),
            Device::Null | Device::Zero | Device::URandom => return Ok(buf.len()),
            // Even an empty write fails.
            Device::Full => return Err(WriteError::NoSpace),
            Device::Stdout | Device::Stderr if buf.is_empty() => return Ok(0),
            Device::Stdout | Device::Stderr => {}
        }
        if let Some(terminal) = self.endpoint(device) {
            return terminal.write(buf);
        }
        let stream = match device {
            Device::Stdout => StdioOutputStream::Stdout,
            Device::Stderr => StdioOutputStream::Stderr,
            _ => return Err(WriteError::Io),
        };
        self.stdio.write(stream, buf).map_err(|error| match error {
            StdioProviderError::WouldBlock => WriteError::WouldBlock,
            StdioProviderError::Broker(error) => WriteError::Broker(error),
            _ => WriteError::Io,
        })
    }

    fn truncate(
        &self,
        _h: &FileHandle,
        _len: usize,
        _size_limit: Option<u64>,
    ) -> Result<(), TruncateError> {
        Err(TruncateError::IsTerminalDevice)
    }

    /// Devices hold no storage to flush; their directories have nothing to flush either.
    fn sync(&self, h: HandleRef<'_>, _data_only: bool) -> Result<(), SyncError> {
        match h {
            HandleRef::File(_) => Err(SyncError::NotSyncable),
            HandleRef::Dir(_) => Ok(()),
        }
    }

    fn seek_behavior(&self, h: &FileHandle) -> SeekBehavior {
        match h.get_typed::<Self>().0 {
            DeviceFile::Device(Device::Null | Device::Zero | Device::Full | Device::URandom) => {
                SeekBehavior::ZeroPosition
            }
            DeviceFile::Device(
                Device::Stdin | Device::Stdout | Device::Stderr | Device::Tty | Device::Ptmx,
            )
            | DeviceFile::FdLink
            | DeviceFile::Manager(_)
            | DeviceFile::SubsidiaryPath { .. }
            | DeviceFile::Subsidiary { .. } => SeekBehavior::NonSeekable,
        }
    }

    fn readiness_source(&self, h: &FileHandle) -> Option<Arc<dyn ReadinessSource>> {
        let device = match &h.get_typed::<Self>().0 {
            DeviceFile::Device(device) => *device,
            file => {
                return file
                    .terminal()
                    .map(|terminal| terminal as Arc<dyn ReadinessSource>);
            }
        };
        if let Some(terminal) = self.endpoint(device) {
            return Some(terminal);
        }
        let stream = device.stdio_stream()?;
        Some(Arc::new(StdioReadiness {
            stdio: Arc::clone(&self.stdio),
            stream,
        }))
    }

    fn status(&self, _caller: Caller<'_>, h: HandleRef<'_>) -> Result<FileStatus, FileStatusError> {
        match h {
            HandleRef::File(h) => Ok(match &h.get_typed::<Self>().0 {
                DeviceFile::FdLink => self.fd_link_status(),
                DeviceFile::Device(device) => device.file_status(self),
                DeviceFile::Manager(_) => Device::Ptmx.file_status(self),
                DeviceFile::Subsidiary { index, file } => {
                    self.subsidiary_status(*index, file.endpoint().manager_open())
                }
                DeviceFile::SubsidiaryPath { index, pair } => {
                    self.subsidiary_status(*index, pair.upgrade().is_some_and(|p| p.manager_open()))
                }
            }),
            HandleRef::Dir(h) => {
                let (node_info, link_count) = match h.get_typed::<Self>() {
                    // The root's only subdirectory, `pts`, adds a third link via `pts/..`.
                    DeviceDirHandle::Root => (self.root_inode, 3),
                    DeviceDirHandle::Pts => (self.pts_inode, 2),
                };
                Ok(FileStatus {
                    file_type: FileType::Directory,
                    mode: Mode::RWXU | Mode::RGRP | Mode::XGRP | Mode::ROTH | Mode::XOTH,
                    size: super::DEFAULT_DIRECTORY_SIZE,
                    owner: UserInfo::ROOT,
                    times: None,
                    node_info,
                    link_count,
                    blksize: super::DEFAULT_DIRECTORY_SIZE,
                })
            }
        }
    }

    fn resolved_status(
        &self,
        caller: Caller<'_>,
        target: &ResolvedTarget<'_>,
    ) -> Result<FileStatus, FileStatusError> {
        match target {
            ResolvedTarget::File(h) => Ok(match &h.get_typed::<Self>().0 {
                DeviceResolvedTarget::FdLink => self.fd_link_status(),
                DeviceResolvedTarget::Device(device) => device.file_status(self),
                DeviceResolvedTarget::Subsidiary { index, pair } => {
                    self.subsidiary_status(*index, pair.manager_open())
                }
            }),
            ResolvedTarget::Dir(h) => self.status(
                caller,
                HandleRef::Dir(&DirHandle::from_typed::<Self>(*h.get_typed::<Self>())),
            ),
        }
    }

    fn create_file_at(
        &self,
        _dir: ResolvedDir<'_>,
        _name: &str,
        _metadata: CreationMetadata,
    ) -> Result<FileHandle, OpenError> {
        Err(OpenError::ReadOnlyFileSystem)
    }

    fn symlink_at(
        &self,
        _dir: ResolvedDir<'_>,
        _name: &str,
        _target: &str,
        _metadata: CreationMetadata,
    ) -> Result<(), SymlinkError> {
        Err(SymlinkError::ReadOnlyFileSystem)
    }

    fn mkdir_at(
        &self,
        _dir: ResolvedDir<'_>,
        _name: &str,
        _metadata: CreationMetadata,
    ) -> Result<DirHandle, MkdirError> {
        Err(MkdirError::ReadOnlyFileSystem)
    }

    fn unlink_at(
        &self,
        _caller_uid: u32,
        _dir: ResolvedDir<'_>,
        _name: &str,
    ) -> Result<(), UnlinkError> {
        Err(UnlinkError::ReadOnlyFileSystem)
    }

    fn rename_at(
        &self,
        _caller_uid: u32,
        _old_dir: DirHandle,
        _old_name: &str,
        _new_dir: DirHandle,
        _new_name: &str,
    ) -> Result<(), RenameError> {
        Err(RenameError::ReadOnlyFileSystem)
    }

    fn rmdir_at(
        &self,
        _caller_uid: u32,
        _dir: ResolvedDir<'_>,
        _name: &str,
    ) -> Result<(), RmdirError> {
        Err(RmdirError::ReadOnlyFileSystem)
    }

    fn set_times(
        &self,
        _target: ResolvedTarget<'_>,
        _times: &super::SetFileTimes,
    ) -> Result<(), super::errors::SetTimesError> {
        Ok(())
    }

    fn chmod(
        &self,
        _h: ResolvedTarget<'_>,
        _mode: Mode,
        _checked_user: Option<u32>,
    ) -> Result<(), ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn try_chmod_handle(
        &self,
        _h: HandleRef<'_>,
        _mode: Mode,
        _checked_user: Option<u32>,
    ) -> Result<bool, ChmodError> {
        Err(ChmodError::ReadOnlyFileSystem)
    }

    fn chown(
        &self,
        _h: ResolvedTarget<'_>,
        _user: Option<u32>,
        _group: Option<u32>,
        _checked_owner: Option<UserInfo>,
    ) -> Result<(), ChownError> {
        Err(ChownError::ReadOnlyFileSystem)
    }

    fn try_chown_handle(
        &self,
        _h: HandleRef<'_>,
        _user: Option<u32>,
        _group: Option<u32>,
        _checked_owner: Option<UserInfo>,
    ) -> Result<bool, ChownError> {
        Err(ChownError::ReadOnlyFileSystem)
    }
}
