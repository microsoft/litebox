// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Read-only process directories, links to process state, and generated files.
//!
//! `task` lists the process's threads using their guest-visible IDs.

// XXX: The broker retains parentage per process, not per creating thread. List each
// child once under the leader so supervisors scanning all tasks find every child
// without making a multithreaded process appear single-threaded.

use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use hashbrown::HashMap;
use litebox_broker_protocol::{
    ProcessId, ThreadId,
    fd::GuestFd,
    fs::{FileError, MAX_FILE_POSITION},
};
use litebox_platform::buffer::{ReadBuffer, WriteBuffer};
use spin::Mutex;

use super::backend::{
    Backend, BackendHandles, Caller, CreationMetadata, DirHandle, FileHandle, HandleRef,
    LinkTarget, PermissionCheck, PermissionInfo, Resolution, ResolvedDir, ResolvedFile,
    ResolvedTarget, SeekBehavior,
};
use super::errors::{
    ChmodError, ChownError, FileStatusError, MkdirError, OpenError, PathError, ReadDirError,
    ReadError, RenameError, ResolutionError, RmdirError, SetTimesError, SymlinkError, SyncError,
    TruncateError, UnlinkError, WalkError, WriteError,
};
use super::inode_allocator::InodeAllocator;
use super::service::HeldObject;
use super::{
    DEFAULT_DIRECTORY_SIZE, DirEntry, FileStatus, FileType, Mode, NodeInfo, OFlags, SetFileTimes,
    UserInfo,
};
use crate::pid_namespace::PidNamespace;
use crate::process::WorkerKey;
use crate::{BrokerProcess, ProcessKey};

/// The broker's procfs, intended to be mounted at `/proc` for Linux guests.
// XXX: Linux uses the mounter's PID namespace, not the caller's; bind mounts to one to match.
pub struct ProcFs {
    root: NodeInfo,
    self_link: NodeInfo,
    meminfo_inode: NodeInfo,
    allocator: InodeAllocator,
    // Per mount: a process can appear in several procfs mounts.
    pid_inodes: Mutex<HashMap<ProcessKey, (Weak<BrokerProcess>, ProcessInodes)>>,
}

#[derive(Clone, Copy)]
struct ProcessInodes {
    dir: NodeInfo,
    cwd: NodeInfo,
    exe: NodeInfo,
    root: NodeInfo,
    fd_dir: NodeInfo,
    tasks: NodeInfo,
    leader: NodeInfo,
    children: NodeInfo,
}

/// Fd links and nonleader tasks use broker-wide IDs in the top half of the inode space,
/// which the mount's own allocator never reaches.
fn dynamic_inode(parent: NodeInfo, id: u64) -> NodeInfo {
    NodeInfo {
        ino: 1 << 63 | id,
        ..parent
    }
}

impl ProcessInodes {
    fn link(&self, link: ProcessLink) -> NodeInfo {
        match link {
            ProcessLink::Cwd => self.cwd,
            ProcessLink::Exe => self.exe,
            ProcessLink::Root => self.root,
        }
    }
}

/// A symlink in a process directory.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ProcessLink {
    /// `cwd`, the process's working directory.
    Cwd,
    /// `exe`, the file of the program image the process runs.
    Exe,
    /// `root`, the process's root directory.
    Root,
}

impl ProcessLink {
    const ALL: [Self; 3] = [Self::Cwd, Self::Exe, Self::Root];

    fn name(self) -> &'static str {
        match self {
            Self::Cwd => "cwd",
            Self::Exe => "exe",
            Self::Root => "root",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|link| link.name() == name)
    }
}

/// Identity of a procfs symlink.
#[derive(Clone)]
pub enum Symlink {
    /// A link to the caller's PID directory.
    SelfLink,
    /// A link in a process's directory.
    Process(Weak<BrokerProcess>, ProcessLink),
    /// A descriptor number in a process's fd table.
    Fd(Weak<BrokerProcess>, GuestFd),
}

/// Identity of a procfs file.
#[derive(Clone)]
pub enum ProcFile {
    /// A symbolic link.
    Link(Symlink),
    /// A regular file whose contents are generated on read.
    Generated(GeneratedFile),
    /// `task/<tid>/children`. Reopening through an fd keeps the original PID namespace
    /// but starts a fresh cursor.
    Children {
        task: Task,
        namespace: Weak<PidNamespace>,
        /// The task's IDs in the opening namespace, which still name the file after task exit.
        opened_ids: (ProcessId, ThreadId),
        /// Only an open, readable leader file needs a cursor.
        reader: Option<Arc<Mutex<ChildReader>>>,
    },
}

/// A sequential read resumes at a child index, not a byte offset into a changing list.
#[derive(Default)]
pub struct ChildReader {
    offset: usize,
    next_child: usize,
    // Finish a partially read PID even if the child has since been reaped.
    pending: String,
}

impl ChildReader {
    /// A seek (length zero) or discontinuous read counts bytes in the current list.
    /// Even past EOF, remember the requested offset and the number of children skipped.
    fn prepare(
        &mut self,
        process: &Weak<BrokerProcess>,
        namespace: &Weak<PidNamespace>,
        offset: usize,
        len: usize,
    ) {
        let skip = if offset == self.offset {
            0
        } else {
            self.offset = offset;
            self.next_child = 0;
            self.pending.clear();
            offset
        };
        let end = skip.saturating_add(len);
        if self.pending.len() < end
            && let Ok(process) = Directory::live_process(process)
            && let Some(namespace) = namespace.upgrade()
        {
            // Each PID and its trailing space contribute at least two bytes.
            let limit = (end - self.pending.len()).div_ceil(2);
            for pid in process.child_ids(&namespace, self.next_child, limit) {
                write!(self.pending, "{} ", pid.0).unwrap();
                self.next_child += 1;
                if self.pending.len() >= end {
                    break;
                }
            }
        }
        self.pending.drain(..skip.min(self.pending.len()));
    }
}

impl ProcFile {
    fn attributes(&self) -> (FileType, Mode) {
        match self {
            Self::Link(Symlink::Fd(..)) => (FileType::SymbolicLink, Mode::RWXU),
            Self::Link(_) => (FileType::SymbolicLink, LINK_MODE),
            Self::Generated(_) | Self::Children { .. } => (FileType::RegularFile, GENERATED_MODE),
        }
    }
}

/// A generated file in the procfs root.
#[derive(Clone, Copy)]
pub enum GeneratedFile {
    /// Synthetic memory and swap statistics.
    Meminfo,
}

impl GeneratedFile {
    const ALL: &'static [(&'static str, Self)] = &[("meminfo", Self::Meminfo)];

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, f)| *f)
    }

    fn inode(self, procfs: &ProcFs) -> NodeInfo {
        match self {
            Self::Meminfo => procfs.meminfo_inode,
        }
    }

    fn contents(self) -> String {
        match self {
            Self::Meminfo => {
                // XXX: Duplicated from litebox_common_linux::SYNTHETIC_*_RAM_BYTES; keep in sync.
                const SYNTHETIC_TOTAL_RAM_BYTES: usize = 4 * 1024 * 1024 * 1024;
                const SYNTHETIC_FREE_RAM_BYTES: usize = 2 * 1024 * 1024 * 1024;
                let mut contents = String::new();
                let total_kb = SYNTHETIC_TOTAL_RAM_BYTES / 1024;
                let free_kb = SYNTHETIC_FREE_RAM_BYTES / 1024;
                for (name, value) in [
                    ("MemTotal:", total_kb),
                    ("MemFree:", free_kb),
                    ("MemAvailable:", free_kb),
                    ("Buffers:", 0),
                    ("Cached:", 0),
                    ("SwapTotal:", 0),
                    ("SwapFree:", 0),
                    ("Shmem:", 0),
                    ("CommitLimit:", 0),
                    ("Committed_AS:", 0),
                ] {
                    writeln!(contents, "{name:<16}{value:>8} kB").unwrap();
                }
                contents
            }
        }
    }
}

/// Identity of a procfs directory, including the process's lifetime rather than just its PID.
#[derive(Clone)]
pub enum Directory {
    /// The mount root.
    Root,
    /// A process directory. The handle does not keep the process alive.
    Process(Weak<BrokerProcess>),
    /// The process's descriptor directory, without holding the process alive.
    Fds(Weak<BrokerProcess>),
    /// `<pid>/task`.
    Tasks(Weak<BrokerProcess>, NodeInfo),
    /// `<pid>/task/<tid>`.
    Task(Task),
}

/// The leader uses the process ID, including while its exit is retained.
#[derive(Clone)]
pub struct Task {
    process: Weak<BrokerProcess>,
    worker: Option<WorkerKey>,
    dir: NodeInfo,
    children: NodeInfo,
}

impl Task {
    fn visible_ids(&self, caller: Caller<'_>) -> Result<(ProcessId, ThreadId), PathError> {
        let (process, pid) = Directory::visible_process(&self.process, caller)?;
        let tid = match self.worker {
            None => ThreadId(pid.0),
            Some(worker) => process
                .worker_id(worker, requester(caller)?.pid_namespace())
                .ok_or(PathError::NoSuchFileOrDirectory)?,
        };
        Ok((pid, tid))
    }

    fn path((pid, tid): (ProcessId, ThreadId)) -> Vec<String> {
        vec![pid.0.to_string(), String::from("task"), tid.0.to_string()]
    }
}

impl Directory {
    fn live_process(process: &Weak<BrokerProcess>) -> Result<Arc<BrokerProcess>, PathError> {
        process
            .upgrade()
            .filter(|p| !p.is_released())
            .ok_or(PathError::NoSuchFileOrDirectory)
    }

    fn visible_process(
        process: &Weak<BrokerProcess>,
        caller: Caller<'_>,
    ) -> Result<(Arc<BrokerProcess>, ProcessId), PathError> {
        let process = Self::live_process(process)?;
        let pid = process
            .process_id_in_namespace(requester(caller)?.pid_namespace())
            .ok_or(PathError::NoSuchFileOrDirectory)?;
        Ok((process, pid))
    }

    fn own_process(
        process: &Weak<BrokerProcess>,
        caller: Caller<'_>,
    ) -> Result<Arc<BrokerProcess>, PathError> {
        let process = Self::live_process(process)?;
        // XXX: Use a ptrace-style access check for another process's procfs links.
        if process.key() != requester(caller)?.key() {
            return Err(PathError::NoSearchPerms);
        }
        Ok(process)
    }

    fn held_fd(
        process: &Weak<BrokerProcess>,
        caller: Caller<'_>,
        name: &str,
    ) -> Result<HeldObject, PathError> {
        let target = Self::own_process(process, caller)?;
        let (object, rights) = parse_fd(name)
            .and_then(|number| {
                target
                    .initial_task()
                    .and_then(|task| task.fd_object(number))
                    .ok()
            })
            .ok_or(PathError::NoSuchFileOrDirectory)?;
        Ok(HeldObject::from_object(object, rights))
    }
}

fn requester(caller: Caller<'_>) -> Result<&BrokerProcess, PathError> {
    caller.process().ok_or(PathError::NoSuchFileOrDirectory)
}

fn parse_pid(name: &str) -> Option<ProcessId> {
    if !name.starts_with(|c| matches!(c, '1'..='9')) {
        return None;
    }
    name.parse().ok().map(ProcessId)
}

fn parse_fd(name: &str) -> Option<GuestFd> {
    if name == "0" || name.starts_with(|c| matches!(c, '1'..='9')) {
        name.parse().ok().map(GuestFd)
    } else {
        None
    }
}

fn permissions(mode: Mode) -> PermissionCheck {
    PermissionCheck::ByResolver(PermissionInfo {
        mode,
        owner: UserInfo::ROOT,
        on_read_only_fs: true,
    })
}

const DIR_MODE: Mode = Mode::RUSR
    .union(Mode::XUSR)
    .union(Mode::RGRP)
    .union(Mode::XGRP)
    .union(Mode::ROTH)
    .union(Mode::XOTH);
const LINK_MODE: Mode = Mode::RWXU.union(Mode::RWXG).union(Mode::RWXO);
const GENERATED_MODE: Mode = Mode::RUSR.union(Mode::RGRP).union(Mode::ROTH);

impl ProcFs {
    /// Constructs a procfs view. Processes are discovered from each request's caller.
    #[must_use]
    pub fn new(allocator: InodeAllocator) -> Self {
        Self {
            root: allocator.next(),
            self_link: allocator.next(),
            meminfo_inode: allocator.next(),
            allocator,
            pid_inodes: Mutex::new(HashMap::new()),
        }
    }

    pub(super) fn caller_relative_name(name: &str) -> bool {
        matches!(name, "self" | "thread-self") || parse_pid(name).is_some()
    }

    fn resolved_dir<'a>(dir: Directory) -> ResolvedDir<'a> {
        ResolvedDir::from_typed::<Self>(dir, permissions(DIR_MODE))
    }

    fn resolved_file<'a>(file: ProcFile) -> ResolvedFile<'a> {
        let (file_type, mode) = file.attributes();
        ResolvedFile::from_typed::<Self>(file, permissions(mode), file_type)
    }

    fn process_inodes(&self, process: &Arc<BrokerProcess>) -> ProcessInodes {
        let mut inodes = self.pid_inodes.lock();
        let key = process.key();
        if let Some((_, inode)) = inodes.get(&key) {
            return *inode;
        }
        // Don't upgrade the weak refs: dropping the last strong ref would run process cleanup.
        inodes.retain(|_, (process, _)| process.strong_count() != 0);
        let nodes = ProcessInodes {
            dir: self.allocator.next(),
            cwd: self.allocator.next(),
            exe: self.allocator.next(),
            root: self.allocator.next(),
            fd_dir: self.allocator.next(),
            tasks: self.allocator.next(),
            leader: self.allocator.next(),
            children: self.allocator.next(),
        };
        inodes.insert(key, (Arc::downgrade(process), nodes));
        nodes
    }

    fn directory_status(&self, dir: &Directory) -> Result<FileStatus, FileStatusError> {
        let mut link_count = 1;
        let node_info = match dir {
            Directory::Root => self.root,
            Directory::Process(process) => {
                let process = Directory::live_process(process)?;
                self.process_inodes(&process).dir
            }
            Directory::Tasks(p, inode) => {
                // Only the two directory links remain after the process is reaped.
                link_count = Directory::live_process(p).map_or(2, |p| 3 + p.worker_count() as u64);
                *inode
            }
            Directory::Task(task) => task.dir,
            // Like Linux, access is checked when the fd directory is looked up, not on a held handle.
            Directory::Fds(process) => {
                let process = Directory::live_process(process)?;
                self.process_inodes(&process).fd_dir
            }
        };
        Ok(FileStatus {
            file_type: FileType::Directory,
            mode: DIR_MODE,
            size: DEFAULT_DIRECTORY_SIZE,
            owner: UserInfo::ROOT,
            node_info,
            times: None,
            link_count,
            blksize: DEFAULT_DIRECTORY_SIZE,
        })
    }

    fn file_status(
        &self,
        caller: Caller<'_>,
        file: &ProcFile,
    ) -> Result<FileStatus, FileStatusError> {
        let (file_type, mode) = file.attributes();
        let (node_info, size) = match file {
            ProcFile::Link(Symlink::SelfLink) => (
                self.self_link,
                requester(caller)?.id().0.to_string().len() as u64,
            ),
            ProcFile::Link(Symlink::Process(process, link)) => (
                self.process_inodes(&Directory::live_process(process)?)
                    .link(*link),
                0,
            ),
            ProcFile::Link(Symlink::Fd(process, number)) => {
                let process = Directory::own_process(process, caller)?;
                let id = process
                    .initial_task()
                    .and_then(|task| task.fd_slot_id(*number))
                    .map_err(|_| PathError::NoSuchFileOrDirectory)?;
                let fd_dir = self.process_inodes(&process).fd_dir;
                (dynamic_inode(fd_dir, id), 0)
            }
            ProcFile::Generated(file) => (file.inode(self), 0),
            ProcFile::Children { task, .. } => (task.children, 0),
        };
        Ok(FileStatus {
            file_type,
            mode,
            size,
            owner: UserInfo::ROOT,
            node_info,
            times: None,
            link_count: 1,
            blksize: DEFAULT_DIRECTORY_SIZE,
        })
    }
}

impl BackendHandles for ProcFs {
    type ResolvedDir<'a> = Directory;
    type ResolvedFile<'a> = ProcFile;
    type DirHandle = Directory;
    type FileHandle = ProcFile;
}

impl Backend for ProcFs {
    fn root(&self, _caller: Caller<'_>) -> Result<ResolvedDir<'_>, WalkError> {
        Ok(Self::resolved_dir(Directory::Root))
    }

    fn resolve<'a>(
        &'a self,
        caller: Caller<'_>,
        from: ResolvedDir<'a>,
        components: &[&str],
        authorize_dir_lookup: &dyn Fn(&PermissionInfo) -> Result<(), WalkError>,
    ) -> Result<Resolution<'a>, ResolutionError> {
        let mut current = from;
        for (index, &name) in components.iter().enumerate() {
            let fail = |error| ResolutionError {
                component: Some(index),
                error,
            };
            let PermissionCheck::ByResolver(info) = &current.permissions else {
                unreachable!()
            };
            authorize_dir_lookup(info).map_err(fail)?;
            let file = match current.get_typed::<Self>() {
                Directory::Root if name == "self" && caller.process().is_some() => {
                    Some(ProcFile::Link(Symlink::SelfLink))
                }
                Directory::Root => {
                    if let Some(target) = caller.process().and_then(|process| {
                        process
                            .pid_namespace()
                            .registered_process(parse_pid(name)?)
                            .ok()
                    }) {
                        current = Self::resolved_dir(Directory::Process(Arc::downgrade(&target)));
                        continue;
                    }
                    GeneratedFile::from_name(name).map(ProcFile::Generated)
                }
                Directory::Process(target) => {
                    let (process, _) = Directory::visible_process(target, caller)
                        .map_err(|error| fail(error.into()))?;
                    if name == "task" {
                        current = Self::resolved_dir(Directory::Tasks(
                            target.clone(),
                            self.process_inodes(&process).tasks,
                        ));
                        continue;
                    }
                    if name == "fd" {
                        Directory::own_process(target, caller)
                            .map_err(|error| fail(error.into()))?;
                        current = Self::resolved_dir(Directory::Fds(target.clone()));
                        continue;
                    }
                    ProcessLink::from_name(name)
                        .map(|link| ProcFile::Link(Symlink::Process(target.clone(), link)))
                }
                Directory::Tasks(target, _) => {
                    let (process, pid) = Directory::visible_process(target, caller)
                        .map_err(|error| fail(error.into()))?;
                    let caller = requester(caller).map_err(|error| fail(error.into()))?;
                    let nodes = self.process_inodes(&process);
                    let task = parse_pid(name).and_then(|id| {
                        if id == pid {
                            return Some(Task {
                                process: target.clone(),
                                worker: None,
                                dir: nodes.leader,
                                children: nodes.children,
                            });
                        }
                        let worker = process.worker_key(caller.pid_namespace(), ThreadId(id.0))?;
                        Some(Task {
                            process: target.clone(),
                            worker: Some(worker),
                            dir: dynamic_inode(nodes.tasks, worker.dir_id()),
                            children: dynamic_inode(nodes.tasks, worker.children_id()),
                        })
                    });
                    if let Some(task) = task {
                        current = Self::resolved_dir(Directory::Task(task));
                        continue;
                    }
                    None
                }
                Directory::Task(task) => {
                    let opened_ids = task
                        .visible_ids(caller)
                        .map_err(|error| fail(error.into()))?;
                    let caller = requester(caller).map_err(|error| fail(error.into()))?;
                    (name == "children").then(|| ProcFile::Children {
                        task: task.clone(),
                        namespace: Arc::downgrade(caller.pid_namespace()),
                        opened_ids,
                        reader: None,
                    })
                }
                Directory::Fds(target) => {
                    let process = Directory::own_process(target, caller)
                        .map_err(|error| fail(error.into()))?;
                    parse_fd(name)
                        .filter(|&number| {
                            process
                                .initial_task()
                                .and_then(|task| task.fd_handle(number))
                                .is_ok()
                        })
                        .map(|number| ProcFile::Link(Symlink::Fd(target.clone(), number)))
                }
            };
            if let Some(file) = file {
                if index + 1 < components.len() {
                    return Err(ResolutionError {
                        component: Some(index + 1),
                        error: PathError::ComponentNotADirectory.into(),
                    });
                }
                return Ok(Resolution::Found(ResolvedTarget::File(
                    Self::resolved_file(file),
                )));
            }
            return if index + 1 == components.len() {
                Ok(Resolution::MissingFinal { parent: current })
            } else {
                Err(fail(PathError::NoSuchFileOrDirectory.into()))
            };
        }
        Ok(Resolution::Found(ResolvedTarget::Dir(current)))
    }

    fn read_link_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<String, WalkError> {
        let dir = dir.get_typed::<Self>();
        let path = match (dir, ProcessLink::from_name(name)) {
            (Directory::Root, _) if name == "self" => {
                return Ok(requester(caller)?.id().0.to_string());
            }
            (Directory::Process(target), Some(link)) => {
                let target = Directory::own_process(target, caller)?;
                // XXX: Linux shows "<path> (deleted)" for a removed cwd or executable.
                match link {
                    ProcessLink::Cwd => target
                        .initial_task()
                        .and_then(|task| super::service::cwd_path(&task, caller)),
                    ProcessLink::Exe => super::service::executable_path(&target, caller),
                    // XXX: Report the process's own root once the broker supports chroot.
                    ProcessLink::Root => Ok(Ok(String::from("/"))),
                }
            }
            (Directory::Fds(target), _) => {
                // XXX: Linux appends " (deleted)" to removed files. The broker's path lookup also
                // uses the open-time basename for non-directories, even after a rename.
                Directory::held_fd(target, caller, name)?.path(caller)
            }
            _ => return Err(PathError::NoSuchFileOrDirectory.into()),
        };
        match path {
            Ok(Ok(path)) => Ok(path),
            Ok(Err(FileError::NoSuchFileOrDirectory)) | Err(crate::BrokerError::UnknownObject) => {
                Err(PathError::NoSuchFileOrDirectory.into())
            }
            Ok(Err(FileError::NoSearchPermissions)) => Err(PathError::NoSearchPerms.into()),
            _ => Err(WalkError::Io),
        }
    }

    fn follow_link_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<LinkTarget, WalkError> {
        match (dir.get_typed::<Self>(), ProcessLink::from_name(name)) {
            (Directory::Process(target), Some(link)) => {
                let target = Directory::own_process(target, caller)?;
                Ok(match link {
                    ProcessLink::Cwd => target
                        .initial_task()
                        .map_err(|_| PathError::NoSuchFileOrDirectory)?
                        .fs_state
                        .cwd
                        .lock()
                        .clone()
                        .map_or_else(
                            || LinkTarget::Path(String::from("/")),
                            |file| LinkTarget::Object(HeldObject::from_file(file)),
                        ),
                    ProcessLink::Exe => LinkTarget::Object(HeldObject::from_file(
                        target
                            .executable
                            .lock()
                            .clone()
                            .ok_or(PathError::NoSuchFileOrDirectory)?,
                    )),
                    ProcessLink::Root => LinkTarget::Path(String::from("/")),
                })
            }
            (Directory::Fds(target), _) => Ok(LinkTarget::Object(Directory::held_fd(
                target, caller, name,
            )?)),
            _ => self.read_link_at(caller, dir, name).map(LinkTarget::Path),
        }
    }

    fn open_dir(&self, dir: ResolvedDir<'_>, flags: OFlags) -> Result<DirHandle, OpenError> {
        if flags.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::CREAT | OFlags::TRUNC) {
            return Err(OpenError::IsDirectory);
        }
        Ok(DirHandle::from_typed::<Self>(dir.into_typed::<Self>()))
    }

    fn walking_dir_at<'a>(&'a self, dir: &DirHandle) -> Result<ResolvedDir<'a>, WalkError> {
        let dir = dir.get_typed::<Self>();
        if let Directory::Process(process)
        | Directory::Fds(process)
        | Directory::Tasks(process, _)
        | Directory::Task(Task { process, .. }) = dir
        {
            Directory::live_process(process)?;
        }
        Ok(Self::resolved_dir(dir.clone()))
    }

    fn dir_path(
        &self,
        caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<Vec<String>>, WalkError> {
        let pid = |p: &Weak<BrokerProcess>| {
            Directory::visible_process(p, caller).map(|(_, pid)| pid.0.to_string())
        };
        Ok(Some(match dir.get_typed::<Self>() {
            Directory::Root => Vec::new(),
            // A contextless walking snapshot cannot name a PID directory.
            _ if caller.process().is_none() => return Ok(None),
            Directory::Process(p) => vec![pid(p)?],
            Directory::Fds(p) => vec![pid(p)?, String::from("fd")],
            Directory::Tasks(p, _) => vec![pid(p)?, String::from("task")],
            Directory::Task(task) => Task::path(task.visible_ids(caller)?),
        }))
    }

    fn file_path(
        &self,
        caller: Caller<'_>,
        file: &FileHandle,
    ) -> Result<Option<Vec<String>>, WalkError> {
        let ProcFile::Children {
            task,
            namespace,
            opened_ids,
            ..
        } = file.get_typed::<Self>()
        else {
            return Ok(None);
        };
        // The name survives task exit, but the opener's IDs are meaningful only in its namespace.
        let ids = if namespace.as_ptr() == Arc::as_ptr(requester(caller)?.pid_namespace()) {
            *opened_ids
        } else {
            task.visible_ids(caller)?
        };
        let mut path = Task::path(ids);
        path.push(String::from("children"));
        Ok(Some(path))
    }

    fn parent_dir(
        &self,
        caller: Caller<'_>,
        dir: &DirHandle,
    ) -> Result<Option<DirHandle>, WalkError> {
        let parent = match dir.get_typed::<Self>() {
            Directory::Root => return Ok(None),
            Directory::Process(p) => {
                Directory::visible_process(p, caller)?;
                Directory::Root
            }
            Directory::Tasks(p, _) => {
                Directory::visible_process(p, caller)?;
                Directory::Process(p.clone())
            }
            Directory::Task(task) => {
                let (process, _) = Directory::visible_process(&task.process, caller)?;
                Directory::Tasks(task.process.clone(), self.process_inodes(&process).tasks)
            }
            Directory::Fds(p) => {
                Directory::own_process(p, caller)?;
                Directory::Process(p.clone())
            }
        };
        Ok(Some(DirHandle::from_typed::<Self>(parent)))
    }

    fn lookup_at(
        &self,
        caller: Caller<'_>,
        dir: &ResolvedDir<'_>,
        name: &str,
    ) -> Result<Option<DirEntry>, WalkError> {
        let parent = Self::resolved_dir(dir.get_typed::<Self>().clone());
        super::backend::lookup_by_resolution(self, caller, parent, name)
    }

    fn check_search_permission(&self, _dir: &ResolvedDir<'_>) -> Result<(), WalkError> {
        Ok(())
    }

    fn open_file(&self, file: ResolvedFile<'_>, flags: OFlags) -> Result<FileHandle, OpenError> {
        let mut file = file.into_typed::<Self>();
        match file {
            ProcFile::Link(_) => assert!(flags.contains(OFlags::PATH | OFlags::NOFOLLOW)),
            ProcFile::Generated(_) | ProcFile::Children { .. } => {
                if flags.contains(OFlags::DIRECTORY) {
                    return Err(PathError::ComponentNotADirectory.into());
                }
                if flags.intersects(OFlags::WRONLY | OFlags::RDWR | OFlags::TRUNC) {
                    return Err(OpenError::ReadOnlyFileSystem);
                }
            }
        }
        if let ProcFile::Children { task, reader, .. } = &mut file {
            *reader = (task.worker.is_none() && !flags.contains(OFlags::PATH)).then(Arc::default);
        }
        Ok(FileHandle::from_typed::<Self>(file))
    }

    fn reopen_file(&self, file: FileHandle, flags: OFlags) -> Result<FileHandle, OpenError> {
        match *file.get_typed::<Self>() {
            // This handle names the symlink itself, not its target. Linux returns ELOOP when
            // an fd link lands directly on a symlink and the open is not O_PATH.
            ProcFile::Link(_) if !flags.contains(OFlags::PATH) => {
                Err(PathError::TooManySymlinks.into())
            }
            ProcFile::Link(_) => Ok(file),
            ProcFile::Generated(_) | ProcFile::Children { .. } => {
                self.open_file(Self::resolved_file(file.into_typed::<Self>()), flags)
            }
        }
    }

    fn list_dir_at(
        &self,
        caller: Caller<'_>,
        handle: DirHandle,
    ) -> Result<Vec<DirEntry>, ReadDirError> {
        fn directory(name: impl ToString, inode: NodeInfo) -> DirEntry {
            DirEntry {
                name: name.to_string(),
                file_type: FileType::Directory,
                ino_info: Some(inode),
            }
        }

        match handle.get_typed::<Self>() {
            Directory::Process(p) => {
                let (process, _) =
                    Directory::visible_process(p, caller).map_err(|_| ReadDirError::Removed)?;
                let inodes = self.process_inodes(&process);
                return Ok(ProcessLink::ALL
                    .into_iter()
                    .map(|link| DirEntry {
                        name: String::from(link.name()),
                        file_type: FileType::SymbolicLink,
                        ino_info: Some(inodes.link(link)),
                    })
                    .chain([
                        directory("fd", inodes.fd_dir),
                        directory("task", inodes.tasks),
                    ])
                    .collect());
            }
            Directory::Tasks(p, _) => {
                let (process, pid) =
                    Directory::visible_process(p, caller).map_err(|_| ReadDirError::Removed)?;
                let caller = requester(caller).map_err(|_| ReadDirError::Removed)?;
                let nodes = self.process_inodes(&process);
                let mut entries = vec![directory(pid.0, nodes.leader)];
                for (tid, worker) in process.workers(caller.pid_namespace()) {
                    entries.push(directory(
                        tid.0,
                        dynamic_inode(nodes.tasks, worker.dir_id()),
                    ));
                }
                return Ok(entries);
            }
            Directory::Task(task) => {
                task.visible_ids(caller)
                    .map_err(|_| ReadDirError::Removed)?;
                return Ok(vec![DirEntry {
                    name: String::from("children"),
                    file_type: FileType::RegularFile,
                    ino_info: Some(task.children),
                }]);
            }
            Directory::Fds(p) => {
                let process = Directory::live_process(p).map_err(|_| ReadDirError::Removed)?;
                let inodes = self.process_inodes(&process);
                return Ok(process
                    .initial_task()
                    .map_err(|_| ReadDirError::Removed)?
                    .open_fds()
                    .into_iter()
                    .map(|(number, id)| DirEntry {
                        name: number.0.to_string(),
                        file_type: FileType::SymbolicLink,
                        ino_info: Some(dynamic_inode(inodes.fd_dir, id)),
                    })
                    .collect());
            }
            Directory::Root => {}
        }
        let mut entries = Vec::new();
        if let Some(process) = caller.process() {
            let namespace = process.pid_namespace();
            entries.push(DirEntry {
                name: String::from("self"),
                file_type: FileType::SymbolicLink,
                ino_info: Some(self.self_link),
            });
            entries.extend(namespace.registered_processes().into_iter().map(|process| {
                let pid = process
                    .process_id_in_namespace(namespace)
                    .expect("registered in namespace");
                directory(pid.0, self.process_inodes(&process).dir)
            }));
        }
        entries.extend(GeneratedFile::ALL.iter().map(|(name, file)| DirEntry {
            name: String::from(*name),
            file_type: FileType::RegularFile,
            ino_info: Some(file.inode(self)),
        }));
        Ok(entries)
    }

    fn status(&self, caller: Caller<'_>, h: HandleRef<'_>) -> Result<FileStatus, FileStatusError> {
        match h {
            HandleRef::Dir(dir) => self.directory_status(dir.get_typed::<Self>()),
            HandleRef::File(file) => self.file_status(caller, file.get_typed::<Self>()),
        }
    }

    fn resolved_status(
        &self,
        caller: Caller<'_>,
        target: &ResolvedTarget<'_>,
    ) -> Result<FileStatus, FileStatusError> {
        match target {
            ResolvedTarget::Dir(dir) => {
                let dir = dir.get_typed::<Self>();
                match dir {
                    Directory::Process(p)
                    | Directory::Tasks(p, _)
                    | Directory::Task(Task { process: p, .. }) => {
                        Directory::visible_process(p, caller)?;
                    }
                    Directory::Root | Directory::Fds(_) => {}
                }
                self.directory_status(dir)
            }
            ResolvedTarget::File(file) => self.file_status(caller, file.get_typed::<Self>()),
        }
    }

    fn read(
        &self,
        h: &FileHandle,
        buf: &mut dyn ReadBuffer,
        offset: usize,
    ) -> Result<usize, ReadError> {
        let contents = match h.get_typed::<Self>() {
            ProcFile::Link(_) => return Err(ReadError::NotForReading),
            ProcFile::Generated(file) => file.contents(),
            ProcFile::Children {
                task,
                namespace,
                reader,
                ..
            } => {
                if buf.is_empty() {
                    return Ok(0);
                }
                if offset
                    .checked_add(buf.len())
                    .is_none_or(|end| end as u64 > MAX_FILE_POSITION)
                {
                    return Err(crate::BrokerError::InvalidArgument.into());
                }
                let Some(reader) = reader else { return Ok(0) };
                let mut reader = reader.lock();
                reader.prepare(&task.process, namespace, offset, buf.len());
                let len = reader.pending.len().min(buf.len());
                if len != 0 {
                    buf.copy_from_slice_at(0, &reader.pending.as_bytes()[..len])?;
                    reader.pending.drain(..len);
                    reader.offset += len;
                }
                return Ok(len);
            }
        };
        let Some(remaining) = contents.as_bytes().get(offset..) else {
            return Ok(0);
        };
        let len = remaining.len().min(buf.len());
        if len != 0 {
            buf.copy_from_slice_at(0, &remaining[..len])?;
        }
        Ok(len)
    }

    fn write(
        &self,
        _h: &FileHandle,
        _buf: &dyn WriteBuffer,
        _offset: usize,
    ) -> Result<usize, WriteError> {
        Err(WriteError::NotForWriting)
    }

    fn truncate(
        &self,
        _h: &FileHandle,
        _length: usize,
        _size_limit: Option<u64>,
    ) -> Result<(), TruncateError> {
        Err(TruncateError::NotForWriting)
    }

    /// Synthetic files have no storage to flush.
    fn sync(&self, _h: HandleRef<'_>, _data_only: bool) -> Result<(), SyncError> {
        Err(SyncError::NotSyncable)
    }

    fn reposition(&self, h: &FileHandle, offset: usize) {
        if let ProcFile::Children {
            task,
            namespace,
            reader: Some(reader),
            ..
        } = h.get_typed::<Self>()
        {
            reader.lock().prepare(&task.process, namespace, offset, 0);
        }
    }

    fn seek_behavior(&self, h: &FileHandle) -> SeekBehavior {
        match h.get_typed::<Self>() {
            ProcFile::Link(_) => SeekBehavior::NonSeekable,
            ProcFile::Generated(_) => SeekBehavior::PositionBased,
            ProcFile::Children { .. } => SeekBehavior::PositionBasedNoEnd,
        }
    }

    fn create_file_at(
        &self,
        _parent: ResolvedDir<'_>,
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
        _parent: ResolvedDir<'_>,
        _name: &str,
        _metadata: CreationMetadata,
    ) -> Result<DirHandle, MkdirError> {
        Err(MkdirError::ReadOnlyFileSystem)
    }

    fn unlink_at(
        &self,
        _caller_uid: u32,
        _parent: ResolvedDir<'_>,
        _name: &str,
    ) -> Result<(), UnlinkError> {
        Err(UnlinkError::ReadOnlyFileSystem)
    }

    fn rmdir_at(
        &self,
        _caller_uid: u32,
        _parent: ResolvedDir<'_>,
        _name: &str,
    ) -> Result<(), RmdirError> {
        Err(RmdirError::ReadOnlyFileSystem)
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

    fn set_times(
        &self,
        _h: ResolvedTarget<'_>,
        _times: &SetFileTimes,
    ) -> Result<(), SetTimesError> {
        Err(SetTimesError::ReadOnlyFileSystem)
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
