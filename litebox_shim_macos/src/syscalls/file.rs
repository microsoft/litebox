// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Guest descriptor namespace and LiteBox file operations.

use crate::{ShimPlatform, Task};
use alloc::{borrow::Cow, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicU32, Ordering};
use litebox::{
    LiteBox,
    credential::RegisteredSubject,
    fd::{FdEnabledSubsystem, FdEnabledSubsystemEntry, RawDescriptorStorage, TypedFd},
    fs::errors::{
        FilePathError, FileStatusError, OpenError, PathError, ReadError, StatusFlagsError,
        TruncateError, WriteError,
    },
    process::ProcessError,
    sync::RwLock,
};
use litebox_broker_protocol::fs::{
    FileAccessMode, FileMode, FileOpenFlags, FileSeekWhence, FileStatus, FileType,
};
use litebox_common_macos::{
    FileDescriptorFlags, OpenFlags, PAGE_SIZE, PATH_MAX, Stat64,
    errno::Errno,
    syscall::{FcntlArg, IoctlArg, fcntl},
    user_pointers::{UserPtr, UserPtrMut},
};

/// XNU's default soft `RLIMIT_NOFILE` (`NOFILE`, bsd/sys/param.h; launchd's maxfiles 256). It also
/// keeps every `fd_into_specific_raw_integer` target within that function's 256-slot growth bound.
const MAX_FDS: usize = 256;

pub(crate) struct FileSubsystem<P: ShimPlatform>(core::marker::PhantomData<P>);
impl<P: ShimPlatform> FdEnabledSubsystem for FileSubsystem<P> {
    type Entry = File<P>;
}

impl<P: ShimPlatform> FdEnabledSubsystemEntry for File<P> {}

pub(crate) type FileFd<P> = TypedFd<FileSubsystem<P>>;

/// A file descriptor's open file description.
pub(crate) struct File<P: ShimPlatform> {
    description: Arc<litebox::fs::File<P>>,
    /// Whether the guest opened it by path. Inherited descriptors (such as
    /// stdio) were not: they have no path in the guest's namespace, so
    /// `openat` and `F_GETPATH` refuse them.
    opened_by_path: bool,
    /// XNU file status flags LiteBox files have no behavior for
    /// ([`XNU_ONLY_STATUS_FLAGS`]): recorded for `F_GETFL` only.
    xnu_status: Arc<AtomicU32>,
}

impl<P: ShimPlatform> From<litebox::fs::File<P>> for File<P> {
    fn from(file: litebox::fs::File<P>) -> Self {
        Self {
            description: Arc::new(file),
            opened_by_path: false,
            xnu_status: Arc::new(AtomicU32::new(0)),
        }
    }
}

/// Darwin `fcntl.h` file status flags (`O_*` / `F*`).
const O_NONBLOCK: u32 = 0x4;
const O_APPEND: u32 = 0x8;
const O_ASYNC: u32 = 0x40;
const O_FSYNC: u32 = 0x80;
const O_DSYNC: u32 = 0x40_0000;
const FNOCACHE: u32 = 0x4_0000;
/// `FCNTLFLAGS`: what `F_SETFL` can change.
const FCNTL_FLAGS: u32 = O_APPEND | O_ASYNC | O_FSYNC | O_DSYNC | O_NONBLOCK;
/// Status flags XNU records that have no LiteBox behavior: no SIGIO, every
/// write is as durable as the broker makes it, and there is no unified
/// buffer cache to bypass.
const XNU_ONLY_STATUS_FLAGS: u32 = O_ASYNC | O_FSYNC | O_DSYNC | FNOCACHE;

/// The path before each `..` component of `path` that follows another
/// component, which namei must reach as a directory. Consecutive slashes
/// name one separator (POSIX XBD 4.13, pathname resolution), so an absolute
/// prefix starts with one `/`.
fn dot_dot_parents(path: &str) -> Vec<String> {
    let mut parents = Vec::new();
    let mut prefix = String::from(if path.starts_with('/') { "/" } else { "" });
    for component in path.split('/').filter(|component| !component.is_empty()) {
        if component == ".." && !prefix.is_empty() {
            parents.push(prefix.clone());
        }
        if !prefix.is_empty() && !prefix.ends_with('/') {
            prefix.push('/');
        }
        prefix.push_str(component);
    }
    parents
}

/// `path` named from the root, which is every guest's working directory, keeping its `.` and
/// `..` components and any trailing slash for the lookup.
pub(super) fn rooted_at_cwd(path: &str) -> Cow<'_, str> {
    if path.starts_with('/') {
        Cow::Borrowed(path)
    } else {
        Cow::Owned(alloc::format!("/{path}"))
    }
}

pub(crate) struct FilesState<P: ShimPlatform> {
    litebox: Arc<LiteBox<P>>,
    raw: RwLock<P, RawDescriptorStorage>,
}

impl<P: ShimPlatform> FilesState<P> {
    pub(crate) fn new(litebox: Arc<LiteBox<P>>) -> Self {
        Self {
            litebox,
            raw: RwLock::new(RawDescriptorStorage::new()),
        }
    }

    pub(crate) fn insert_file(&self, file: litebox::fs::File<P>) -> Result<u32, Errno> {
        let fd = self
            .litebox
            .descriptor_table_mut()
            .insert::<FileSubsystem<P>>(file);
        self.insert_fd(fd)
    }

    fn insert_fd(&self, fd: FileFd<P>) -> Result<u32, Errno> {
        let mut raw = self.raw.write();
        if raw.iter_alive().count() >= MAX_FDS {
            drop(raw);
            self.remove(&fd);
            return Err(Errno::EMFILE);
        }
        Ok(u32::try_from(raw.fd_into_raw_integer(fd)).expect("fd bounded by MAX_FDS"))
    }

    pub(crate) fn typed_fd(&self, fd: i32) -> Result<Arc<FileFd<P>>, Errno> {
        self.raw
            .read()
            .fd_from_raw_integer::<FileSubsystem<P>>(usize::try_from(fd).map_err(|_| Errno::EBADF)?)
            .map_err(|_| Errno::EBADF)
    }

    fn opened_by_path(&self, fd: &FileFd<P>) -> Result<bool, Errno> {
        self.litebox
            .descriptor_table()
            .with_entry(fd, |file| file.opened_by_path)
            .ok_or(Errno::EBADF)
    }

    fn xnu_status(&self, fd: &FileFd<P>) -> Result<Arc<AtomicU32>, Errno> {
        self.litebox
            .descriptor_table()
            .with_entry(fd, |file| Arc::clone(&file.xnu_status))
            .ok_or(Errno::EBADF)
    }

    /// Returns the file at `fd`, without holding the descriptor table.
    pub(crate) fn file(&self, fd: &FileFd<P>) -> Result<Arc<litebox::fs::File<P>>, Errno> {
        self.litebox
            .descriptor_table()
            .with_entry(fd, |file| Arc::clone(&file.description))
            .ok_or(Errno::EBADF)
    }

    fn consume(&self, fd: usize) -> Result<Arc<FileFd<P>>, Errno> {
        self.raw
            .write()
            .fd_consume_raw_integer::<FileSubsystem<P>>(fd)
            .map_err(|_| Errno::EBADF)
    }

    /// Removes `fd` from the descriptor table, dropping its file once no duplicate refers to it.
    fn remove(&self, fd: &FileFd<P>) {
        let entry = self.litebox.descriptor_table_mut().remove(fd);
        // Drop the file without holding the descriptor table.
        drop(entry);
    }

    pub(crate) fn close(&self, fd: i32) -> Result<(), Errno> {
        let fd = self.consume(usize::try_from(fd).map_err(|_| Errno::EBADF)?)?;
        self.remove(&fd);
        Ok(())
    }

    /// XNU's `dup2`: `old` must be open, `new` must be below the descriptor
    /// limit, `old == new` is a no-op, and an open `new` is closed first.
    pub(crate) fn dup2(&self, old: i32, new: i32) -> Result<u32, Errno> {
        let old_fd = self.typed_fd(old)?;
        let new_raw = usize::try_from(new)
            .ok()
            .filter(|new| *new < MAX_FDS)
            .ok_or(Errno::EBADF)?;
        if old == new {
            return Ok(new.cast_unsigned());
        }
        let duplicate = self
            .litebox
            .descriptor_table_mut()
            .duplicate(&old_fd)
            .ok_or(Errno::EBADF)?;
        let replaced = {
            let mut raw = self.raw.write();
            let replaced = raw.fd_consume_raw_integer::<FileSubsystem<P>>(new_raw).ok();
            let stored = raw.fd_into_specific_raw_integer(duplicate, new_raw);
            assert!(stored, "dup2 target was just vacated");
            replaced
        };
        if let Some(replaced) = replaced {
            self.remove(&replaced);
        }
        Ok(new.cast_unsigned())
    }

    pub(crate) fn dup(&self, fd: i32) -> Result<u32, Errno> {
        let fd = self.typed_fd(fd)?;
        let duplicate = self
            .litebox
            .descriptor_table_mut()
            .duplicate(&fd)
            .ok_or(Errno::EBADF)?;
        self.insert_fd(duplicate)
    }

    /// `F_DUPFD`: duplicate `fd` onto the lowest free descriptor at or above
    /// `minimum`, which must be below the descriptor limit (`fdalloc`).
    pub(crate) fn dup_from(&self, fd: i32, minimum: i32) -> Result<u32, Errno> {
        let fd = self.typed_fd(fd)?;
        let minimum = usize::try_from(minimum)
            .ok()
            .filter(|minimum| *minimum < MAX_FDS)
            .ok_or(Errno::EINVAL)?;
        let duplicate = self
            .litebox
            .descriptor_table_mut()
            .duplicate(&fd)
            .ok_or(Errno::EBADF)?;
        let mut raw = self.raw.write();
        let Some(free) = (minimum..MAX_FDS).find(|candidate| !raw.is_alive(*candidate)) else {
            drop(raw);
            self.remove(&duplicate);
            return Err(Errno::EMFILE);
        };
        let stored = raw.fd_into_specific_raw_integer(duplicate, free);
        assert!(stored, "descriptor {free} was free");
        Ok(u32::try_from(free).expect("fd bounded by MAX_FDS"))
    }
}

impl<P: ShimPlatform> Drop for FilesState<P> {
    fn drop(&mut self) {
        let alive: Vec<_> = self.raw.read().iter_alive().collect();
        for raw in alive {
            if let Ok(fd) = self.consume(raw) {
                self.remove(&fd);
            }
        }
    }
}

impl<P: ShimPlatform> Task<P> {
    pub(crate) fn sys_open(
        &self,
        path: &str,
        flags: OpenFlags,
        mode: FileMode,
    ) -> Result<u32, Errno> {
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        if path.len() >= PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        self.open_path(path, flags, mode)
    }

    /// `open` of a nonempty `path` whose guest-supplied part was checked
    /// against PATH_MAX: `openat` prefixes its directory's path, which namei
    /// does not count.
    fn open_path(&self, path: &str, flags: OpenFlags, mode: FileMode) -> Result<u32, Errno> {
        if path.as_bytes().contains(&0) {
            return Err(Errno::EINVAL);
        }
        let path = rooted_at_cwd(path);
        let path = path.as_ref();
        if flags.bits() & !OpenFlags::all().bits() != 0 {
            return Err(Errno::EINVAL);
        }
        // vn_open_auth rejects the combination before the lookup.
        if flags.contains(OpenFlags::NOFOLLOW | OpenFlags::NOFOLLOW_ANY) {
            return Err(Errno::EINVAL);
        }
        let access = match flags.bits() & 3 {
            0 => FileAccessMode::ReadOnly,
            1 => FileAccessMode::WriteOnly,
            2 => FileAccessMode::ReadWrite,
            _ => return Err(Errno::EINVAL),
        };
        let mut open_flags = FileOpenFlags::NONE;
        for (guest, broker) in [
            (OpenFlags::CREAT, FileOpenFlags::CREATE),
            (OpenFlags::TRUNC, FileOpenFlags::TRUNCATE),
            (OpenFlags::EXCL, FileOpenFlags::EXCLUSIVE),
            (OpenFlags::APPEND, FileOpenFlags::APPEND),
            (OpenFlags::NONBLOCK, FileOpenFlags::NONBLOCKING),
            // The final component; `path_without_links` checks the rest.
            (OpenFlags::NOFOLLOW_ANY, FileOpenFlags::NO_FOLLOW),
            (OpenFlags::NOCTTY, FileOpenFlags::NO_CONTROLLING_TERMINAL),
            (OpenFlags::DIRECTORY, FileOpenFlags::DIRECTORY),
        ] {
            if flags.contains(guest) {
                open_flags = open_flags.union(broker);
            }
        }
        // namei follows a final link named with a trailing slash despite
        // O_NOFOLLOW (NAMEI_TRAILINGSLASH), but the broker path drops the slash.
        if flags.contains(OpenFlags::NOFOLLOW) && !path.ends_with('/') {
            open_flags = open_flags.union(FileOpenFlags::NO_FOLLOW);
        }
        let context = self.fs_context(self.params.euid, self.params.egid)?;
        let resolved;
        let path = if flags.contains(OpenFlags::NOFOLLOW_ANY) {
            resolved = self.path_without_links(&context, path)?;
            resolved.as_str()
        } else {
            self.check_dot_dot_components(&context, path)?;
            path
        };
        if path.ends_with('/') {
            // namei: a trailing slash names a directory, so it can neither
            // create a file (lookup_validate_creation_path) nor open one.
            if flags.contains(OpenFlags::CREAT) {
                self.global
                    .litebox
                    .path_file_status(&context, None, path, true)
                    .map_err(file_status_error)?;
            }
            open_flags = open_flags.union(FileOpenFlags::DIRECTORY);
        }
        // Until chdir/umask are supported, use cwd "/" and the Linux shim's default umask.
        let mode = mode & !(FileMode::WGRP | FileMode::WOTH);
        // Keep the free slot exclusive until open succeeds and the FD is published.
        // TODO: reserve a slot without holding the FD-table lock across broker IPC.
        let mut raw = self.files.raw.write();
        if raw.iter_alive().count() >= MAX_FDS {
            return Err(Errno::EMFILE);
        }
        let file = self
            .global
            .litebox
            .open_file(&context, None, path, access, open_flags, mode)
            .map_err(open_error)?;
        let mut descriptors = self.global.litebox.descriptor_table_mut();
        let fd = descriptors.insert::<FileSubsystem<P>>(File {
            description: Arc::new(file),
            opened_by_path: true,
            xnu_status: Arc::new(AtomicU32::new(0)),
        });
        if flags.contains(OpenFlags::CLOEXEC) {
            // TODO: honor FD_CLOEXEC when macOS exec is implemented.
            let old = descriptors.set_fd_metadata(&fd, FileDescriptorFlags::FD_CLOEXEC);
            assert!(old.is_none());
        }
        drop(descriptors);
        Ok(u32::try_from(raw.fd_into_raw_integer(fd)).expect("fd bounded by MAX_FDS"))
    }

    /// namei resolves `..` against the directory it reached, so a `..`
    /// after a missing component or a non-directory fails (ENOENT, ENOTDIR)
    /// instead of being removed lexically. Intermediate links are followed
    /// as namei does; the broker still normalizes `..` lexically, so a `..`
    /// after a link names the link's parent, not its target's.
    fn check_dot_dot_components(
        &self,
        context: &litebox::fs::Context,
        path: &str,
    ) -> Result<(), Errno> {
        for parent in dot_dot_parents(path) {
            let status = self
                .global
                .litebox
                .path_file_status(context, None, &parent, true)
                .map_err(file_status_error)?;
            if status.file_type != FileType::Directory {
                return Err(Errno::ENOTDIR);
            }
        }
        Ok(())
    }

    /// NAMEI_NOFOLLOW_ANY (vfs_lookup.c): `path` resolved like namei with no
    /// link followed, from the link-free cwd `/`, as an absolute path whose
    /// `.` and `..` are gone; a trailing slash is kept. Left to right, `.`
    /// stays and `..` goes to the parent (exact, as no link was followed);
    /// every other component that is not the final name is looked up
    /// without following and must be a directory: a symbolic link fails with
    /// ELOOP, anything else with ENOTDIR, a missing one with ENOENT. A
    /// trailing slash makes the last name non-final. The caller handles the
    /// final name. This shim offers no way to create links or rename, so
    /// checking before the open does not race the guest's own operations.
    fn path_without_links(
        &self,
        context: &litebox::fs::Context,
        path: &str,
    ) -> Result<String, Errno> {
        let components: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
        let final_name = match components.last() {
            Some(&name) if !path.ends_with('/') && name != "." && name != ".." => {
                components.len() - 1
            }
            _ => components.len(),
        };
        let mut resolved = String::from("/");
        for (index, &component) in components.iter().enumerate() {
            match component {
                "." => {}
                ".." => {
                    let parent = resolved.rfind('/').expect("absolute");
                    resolved.truncate(parent.max(1));
                }
                name => {
                    if !resolved.ends_with('/') {
                        resolved.push('/');
                    }
                    resolved.push_str(name);
                    if index == final_name {
                        break;
                    }
                    let status = self
                        .global
                        .litebox
                        .path_file_status(context, None, &resolved, false)
                        .map_err(file_status_error)?;
                    match status.file_type {
                        FileType::Directory => {}
                        FileType::SymbolicLink => return Err(Errno::ELOOP),
                        _ => return Err(Errno::ENOTDIR),
                    }
                }
            }
        }
        if path.ends_with('/') && !resolved.ends_with('/') {
            resolved.push('/');
        }
        Ok(resolved)
    }

    pub(crate) fn read_path(path: UserPtr<core::ffi::c_char>) -> Result<String, Errno> {
        let mut bytes = Vec::new();
        while bytes.len() < PATH_MAX {
            let address = path
                .as_usize()
                .checked_add(bytes.len())
                .ok_or(Errno::EFAULT)?;
            let length = (PAGE_SIZE - address % PAGE_SIZE).min(PATH_MAX - bytes.len());
            let chunk = UserPtr::<u8>::from_usize(address)
                .to_owned_slice::<P>(length)
                .ok_or(Errno::EFAULT)?;
            if let Some(end) = chunk.iter().position(|&byte| byte == 0) {
                bytes.extend_from_slice(&chunk[..end]);
                return String::from_utf8(bytes).map_err(|_| Errno::EINVAL);
            }
            bytes.extend_from_slice(&chunk);
        }
        Err(Errno::ENAMETOOLONG)
    }

    /// Read at an explicit offset without changing the shared offset, or use
    /// and advance the shared offset when `offset` is `None`.
    pub(crate) fn do_read(
        &self,
        fd: &FileFd<P>,
        buf: &mut [u8],
        offset: Option<usize>,
    ) -> Result<usize, Errno> {
        let size = self
            .files
            .file(fd)?
            .read(&mut *buf, offset, Some(&self.wait_cx()))
            .map_err(read_error)?;
        if size > buf.len() {
            return Err(Errno::EIO);
        }
        Ok(size)
    }

    pub(crate) fn do_write(&self, fd: &FileFd<P>, buf: &[u8]) -> Result<usize, Errno> {
        let size = self
            .files
            .file(fd)?
            .write(buf, None, Some(&self.wait_cx()))
            .map_err(write_error)?;
        if size > buf.len() {
            return Err(Errno::EIO);
        }
        Ok(size)
    }

    pub(crate) fn sys_close(&self, fd: i32) -> Result<(), Errno> {
        self.files.close(fd)
    }
    pub(crate) fn sys_dup(&self, fd: i32) -> Result<u32, Errno> {
        self.files.dup(fd)
    }
    pub(crate) fn sys_dup2(&self, old: i32, new: i32) -> Result<u32, Errno> {
        self.files.dup2(old, new)
    }

    /// The filesystem context of guest path lookups, acting as user `uid` and group `gid`.
    pub(crate) fn fs_context(&self, uid: u32, gid: u32) -> Result<litebox::fs::Context, Errno> {
        Ok(litebox::fs::Context::new(self.subject(uid, gid)?))
    }

    /// The subject acting as user `uid` and group `gid`. User 0 holds the privileges of the first
    /// term of the process's authority that admits it; others hold none.
    pub(crate) fn subject(&self, uid: u32, gid: u32) -> Result<Arc<RegisteredSubject>, Errno> {
        let (domains, subjects) = self.global.subjects.as_ref().ok_or(Errno::EIO)?;
        subjects
            .get(
                &self.global.litebox,
                domains.user(uid),
                domains.group(gid),
                uid == 0,
            )
            .map_err(|error| match error {
                ProcessError::PolicyDenied => Errno::EPERM,
                ProcessError::Busy | ProcessError::ResourceExhausted => Errno::EAGAIN,
                ProcessError::OutOfMemory => Errno::ENOMEM,
                _ => Errno::EIO,
            })
    }

    /// `status` as the guest sees it.
    fn stat64(&self, status: &FileStatus) -> Result<Stat64, Errno> {
        let (domains, _) = self.global.subjects.as_ref().ok_or(Errno::EIO)?;
        Stat64::from_status(status, domains.uid(status.owner), domains.gid(status.group))
    }

    /// `stat64` (`follow`) and `lstat64`. A trailing slash makes namei
    /// follow a final link either way (NAMEI_TRAILINGSLASH).
    pub(crate) fn sys_stat64(
        &self,
        path: &str,
        buffer: UserPtrMut<Stat64>,
        follow: bool,
    ) -> Result<(), Errno> {
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        let path = rooted_at_cwd(path);
        let context = self.fs_context(self.params.euid, self.params.egid)?;
        let status = self
            .global
            .litebox
            .path_file_status(&context, None, &path, follow || path.ends_with('/'))
            .map_err(file_status_error)?;
        buffer
            .write_at_offset::<P>(0, self.stat64(&status)?)
            .ok_or(Errno::EFAULT)
    }

    pub(crate) fn sys_fstat64(&self, fd: i32, buffer: UserPtrMut<Stat64>) -> Result<(), Errno> {
        let fd = self.files.typed_fd(fd)?;
        let status = self.files.file(&fd)?.status().map_err(file_status_error)?;
        buffer
            .write_at_offset::<P>(0, self.stat64(&status)?)
            .ok_or(Errno::EFAULT)
    }

    /// XNU's `fcntl` for the commands LiteBox files support. Unsupported
    /// commands fail with EINVAL (logged once) — notably code-signature
    /// registration (`F_ADDFILESIGS*`): guest files carry no kernel-validated
    /// signature.
    pub(crate) fn sys_fcntl(&self, fd: i32, arg: FcntlArg) -> Result<usize, Errno> {
        let typed = self.files.typed_fd(fd)?;
        let unsupported = |command: i32| {
            self.log_unsupported_once(
                "fcntl command",
                command.into(),
                format_args!("fd {fd}, command {command}"),
            );
            Err(Errno::EINVAL)
        };
        match arg {
            FcntlArg::DupFd { cloexec, min_fd } => {
                let duplicate = self.files.dup_from(fd, min_fd)?;
                if cloexec {
                    let duplicate_fd = self.files.typed_fd(duplicate.cast_signed())?;
                    self.global
                        .litebox
                        .descriptor_table_mut()
                        .set_fd_metadata(&duplicate_fd, FileDescriptorFlags::FD_CLOEXEC);
                }
                Ok(duplicate as usize)
            }
            FcntlArg::GetFd => {
                let flags = self
                    .global
                    .litebox
                    .descriptor_table()
                    .with_metadata(&typed, |flags: &FileDescriptorFlags| *flags)
                    .unwrap_or_default();
                Ok(flags.bits() as usize)
            }
            FcntlArg::SetFd(flags) => {
                self.global
                    .litebox
                    .descriptor_table_mut()
                    .set_fd_metadata(&typed, flags);
                Ok(0)
            }
            FcntlArg::GetFl => {
                let status = self
                    .files
                    .file(&typed)?
                    .get_status_flags()
                    .map_err(status_flags_error)?;
                let mut flags = match status.access {
                    FileAccessMode::ReadOnly => 0,
                    FileAccessMode::WriteOnly => 1,
                    FileAccessMode::ReadWrite => 2,
                    _ => return Err(Errno::EIO),
                };
                if status.flags.contains(FileOpenFlags::NONBLOCKING) {
                    flags |= O_NONBLOCK;
                }
                if status.flags.contains(FileOpenFlags::APPEND) {
                    flags |= O_APPEND;
                }
                flags |= self.files.xnu_status(&typed)?.load(Ordering::Relaxed);
                Ok(flags as usize)
            }
            FcntlArg::SetFl(flags) => {
                let requested = flags.bits().cast_unsigned() & FCNTL_FLAGS;
                let mut broker = FileOpenFlags::NONE;
                if requested & O_NONBLOCK != 0 {
                    broker = broker.union(FileOpenFlags::NONBLOCKING);
                }
                if requested & O_APPEND != 0 {
                    broker = broker.union(FileOpenFlags::APPEND);
                }
                self.files
                    .file(&typed)?
                    .set_status_flags(FileOpenFlags::STATUS, broker)
                    .map_err(status_flags_error)?;
                let xnu_only = XNU_ONLY_STATUS_FLAGS & FCNTL_FLAGS;
                let xnu_status = self.files.xnu_status(&typed)?;
                xnu_status.update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                    (old & !xnu_only) | (requested & xnu_only)
                });
                Ok(0)
            }
            FcntlArg::NoCache(enable) => {
                // Only recorded: LiteBox files have no buffer cache to bypass.
                let xnu_status = self.files.xnu_status(&typed)?;
                if enable {
                    xnu_status.fetch_or(FNOCACHE, Ordering::Relaxed);
                } else {
                    xnu_status.fetch_and(!FNOCACHE, Ordering::Relaxed);
                }
                Ok(0)
            }
            FcntlArg::CheckLv(check) => {
                // `fchecklv_t`: copied in, then judged by the MAC policies.
                // The guest is unsigned and does not opt into library
                // validation, so AMFI's check allows every file.
                check.to_owned_slice::<P>(24).ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            FcntlArg::GetPath(buffer) => {
                // Only vnodes have a path; XNU fails others with EBADF, as
                // this fails inherited descriptors, which have no path in the
                // guest's namespace. For a vnode XNU returns its current path
                // (vn_getpath_ext), with symbolic links resolved. LiteBox
                // matches this for a directory but reports a file by the
                // name it was opened by, under its directory's current path.
                if !self.files.opened_by_path(&typed)? {
                    return Err(Errno::EBADF);
                }
                let path = self.files.file(&typed)?.path().map_err(file_path_error)?;
                // The caller's buffer holds MAXPATHLEN bytes; vn_getpath_ext
                // fails with ENOSPC rather than copy out more
                // (bsd/vfs/vfs_cache.c build_path_with_parent).
                if path.len() >= PATH_MAX {
                    return Err(Errno::ENOSPC);
                }
                let mut bytes = Vec::with_capacity(path.len() + 1);
                bytes.extend_from_slice(path.as_bytes());
                bytes.push(0);
                buffer
                    .copy_from_slice::<P>(0, &bytes)
                    .ok_or(Errno::EFAULT)?;
                Ok(0)
            }
            FcntlArg::AddFileSigsReturn(_) => unsupported(fcntl::F_ADDFILESIGS_RETURN),
            FcntlArg::Raw { command, .. } => unsupported(command),
        }
    }

    /// `openat`. Every guest's working directory is `/`, so `AT_FDCWD` and
    /// absolute paths open like `open`; other relative paths resolve against
    /// the directory's current path (as `F_GETPATH` reports it), since this
    /// shim emulates namei on paths.
    // XXX: the directory's path is read before the lookup, so a concurrent
    // rename of it can still race; anchoring to its handle would not. This is
    // the missing backport of the Linux shim's anchored lookups (passing the
    // directory as `dir` to the LiteBox path APIs), which would also save the
    // extra `path()` round trip per call; `open_path`'s namei emulation would
    // need to walk from the handle instead of a joined path.
    pub(crate) fn sys_openat(
        &self,
        dirfd: i32,
        path: &str,
        flags: OpenFlags,
        mode: FileMode,
    ) -> Result<u32, Errno> {
        const AT_FDCWD: i32 = -2;
        if dirfd == AT_FDCWD || path.starts_with('/') {
            return self.sys_open(path, flags, mode);
        }
        // nameiat: the descriptor must be an open directory.
        let fd = self.files.typed_fd(dirfd)?;
        let status = self.files.file(&fd)?.status().map_err(file_status_error)?;
        if status.file_type != litebox_broker_protocol::fs::FileType::Directory {
            return Err(Errno::ENOTDIR);
        }
        if !self.files.opened_by_path(&fd)? {
            // An inherited directory descriptor with no path in the guest's namespace.
            self.log_unsupported_once(
                "openat relative to an inherited directory",
                0,
                format_args!(""),
            );
            return Err(Errno::ENOTSUP);
        }
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        if path.len() >= PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        // Not normalized: `open_path` needs the trailing slash and the `..`
        // components to resolve them like namei. Only the guest's `path`
        // counts against PATH_MAX: nameiat starts from the directory's vnode
        // (vfs_lookup.c). The directory's path names an existing directory,
        // and the broker bounds the joined path it accepts. The walk starts
        // from that vnode, so it starts from the directory's current path
        // with links resolved, so a `..` reaches its real parent, and
        // NOFOLLOW_ANY has no link in that prefix to refuse.
        let mut joined = self.files.file(&fd)?.path().map_err(file_path_error)?;
        joined.push('/');
        joined.push_str(path);
        self.open_path(&joined, flags, mode)
    }

    /// `ioctl`. Descriptor-level requests (`FIOCLEX`, `FIONCLEX`) and the
    /// status-flag requests (`FIONBIO`, `FIOASYNC`) are handled like
    /// `sys_generic.c`; `vn_ioctl` accepts the latter and `FIONREAD` on
    /// regular files and directories. Every other request, and every request
    /// to a character device (the non-tty stdio streams), fails with ENOTTY.
    pub(crate) fn sys_ioctl(&self, fd: i32, arg: IoctlArg) -> Result<(), Errno> {
        // sys/ioccom.h: IOCPARM_LEN, IOCPARM_MAX and IOC_IN, applied to the
        // full `u_long` request.
        const IOCPARM_MAX: usize = 8192;
        const IOC_IN: usize = 0x8000_0000;
        // ioctl copies the request's input in before the descriptor lookup;
        // the status-flag requests' input is an `int`.
        let enable = match arg {
            IoctlArg::SetNonBlocking(value) | IoctlArg::SetAsync(value) => {
                value.read_at_offset::<P>(0).ok_or(Errno::EFAULT)? != 0
            }
            IoctlArg::Raw { command, data } => {
                let size = (command >> 16) & 0x1fff;
                if size > IOCPARM_MAX {
                    return Err(Errno::ENOTTY);
                }
                if command & IOC_IN != 0 && size != 0 {
                    UserPtr::<u8>::from_usize(data)
                        .to_owned_slice::<P>(size)
                        .ok_or(Errno::EFAULT)?;
                }
                false
            }
            IoctlArg::SetCloseOnExec | IoctlArg::ClearCloseOnExec | IoctlArg::ReadableBytes(_) => {
                false
            }
        };
        let typed = self.files.typed_fd(fd)?;
        let set_fd_flags = |flags| {
            self.global
                .litebox
                .descriptor_table_mut()
                .set_fd_metadata(&typed, flags);
            Ok(())
        };
        // `vn_ioctl` serves these on regular files and directories only.
        let vnode_file = || {
            let file = self.files.file(&typed)?;
            let status = file.status().map_err(file_status_error)?;
            if !matches!(
                status.file_type,
                FileType::RegularFile | FileType::Directory
            ) {
                return Err(Errno::ENOTTY);
            }
            Ok((file, status))
        };
        match arg {
            IoctlArg::SetCloseOnExec => set_fd_flags(FileDescriptorFlags::FD_CLOEXEC),
            IoctlArg::ClearCloseOnExec => set_fd_flags(FileDescriptorFlags::empty()),
            IoctlArg::SetNonBlocking(_) => {
                let (file, _) = vnode_file()?;
                let flags = if enable {
                    FileOpenFlags::NONBLOCKING
                } else {
                    FileOpenFlags::NONE
                };
                file.set_status_flags(FileOpenFlags::NONBLOCKING, flags)
                    .map_err(status_flags_error)
            }
            IoctlArg::SetAsync(_) => {
                vnode_file()?;
                let xnu_status = self.files.xnu_status(&typed)?;
                if enable {
                    xnu_status.fetch_or(O_ASYNC, Ordering::Relaxed);
                } else {
                    xnu_status.fetch_and(!O_ASYNC, Ordering::Relaxed);
                }
                Ok(())
            }
            IoctlArg::ReadableBytes(count) => {
                let (file, status) = vnode_file()?;
                // Bytes from the shared offset to the end, within [0, INT_MAX].
                let offset = if status.file_type == FileType::Directory {
                    0
                } else {
                    file.seek(0, FileSeekWhence::RelativeToCurrentOffset)
                        .map_err(|_| Errno::EIO)?
                };
                let remaining = status
                    .size
                    .saturating_sub(offset as u64)
                    .min(i32::MAX as u64);
                let remaining = i32::try_from(remaining).expect("clamped to INT_MAX");
                count
                    .write_at_offset::<P>(0, remaining)
                    .ok_or(Errno::EFAULT)
            }
            IoctlArg::Raw { .. } => Err(Errno::ENOTTY),
        }
    }

    /// XNU's `fsctl` on a LiteBox file, found by lookup (no descriptor, no
    /// read permission). Devices are not filesystem objects (ENOTTY);
    /// generic and filesystem-specific commands fail with ENOTSUP: guest
    /// files are not host volumes, and their `VNOP_IOCTL` is `err_ioctl`.
    /// Never forwarded to the host. Final links are followed unless
    /// `options` has FSOPT_NOFOLLOW (except with a trailing slash,
    /// NAMEI_TRAILINGSLASH) or FSOPT_NOFOLLOW_ANY (`fsctl`).
    pub(crate) fn sys_fsctl(
        &self,
        path: &str,
        command: u32,
        data: usize,
        options: u32,
    ) -> Result<(), Errno> {
        // IOCPARM_LEN / IOCPARM_MAX / IOC_IN from sys/ioccom.h.
        const IOCPARM_MAX: usize = 8192;
        const IOC_IN: u32 = 0x8000_0000;
        const FSIOC_FD_ONLY_OPEN_ONCE: u32 = 0xc004_4115;
        // sys/attr.h
        const FSOPT_NOFOLLOW: u32 = 0x1;
        const FSOPT_NOFOLLOW_ANY: u32 = 0x800;
        if command == FSIOC_FD_ONLY_OPEN_ONCE {
            return Err(Errno::EINVAL);
        }
        // namei (LOOKUP): the path must name an existing file.
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        let path = rooted_at_cwd(path);
        let path = path.as_ref();
        // NAMEI_NOFOLLOW_ANY fails on any link, even one named with a trailing slash.
        let follow = options & FSOPT_NOFOLLOW_ANY == 0
            && (options & FSOPT_NOFOLLOW == 0 || path.ends_with('/'));
        let context = self.fs_context(self.params.euid, self.params.egid)?;
        let resolved;
        let path = if options & FSOPT_NOFOLLOW_ANY != 0 {
            resolved = self.path_without_links(&context, path)?;
            resolved.as_str()
        } else {
            self.check_dot_dot_components(&context, path)?;
            path
        };
        let status = self
            .global
            .litebox
            .path_file_status(&context, None, path, follow)
            .map_err(file_status_error)?;
        if path.ends_with('/') && status.file_type != FileType::Directory {
            return Err(Errno::ENOTDIR);
        }
        if status.file_type == FileType::CharacterDevice {
            return Err(Errno::ENOTTY);
        }
        let size = ((command >> 16) & 0x1fff) as usize;
        if size > IOCPARM_MAX {
            return Err(Errno::EINVAL);
        }
        if command & IOC_IN != 0 && size != 0 {
            litebox_common_macos::user_pointers::UserPtr::<u8>::from_usize(data)
                .to_owned_slice::<P>(size)
                .ok_or(Errno::EFAULT)?;
        }
        litebox_util_log::debug!(path:%, command:? = format_args!("{command:#x}"); "unsupported fsctl");
        Err(Errno::ENOTSUP)
    }
}

fn open_error(error: OpenError) -> Errno {
    match error {
        OpenError::AccessNotAllowed | OpenError::NoWritePerms => Errno::EACCES,
        OpenError::ReadOnlyFileSystem => Errno::EROFS,
        OpenError::AlreadyExists => Errno::EEXIST,
        OpenError::NoSuchDevice => Errno::ENXIO,
        OpenError::NoSpace => Errno::ENOSPC,
        OpenError::PathError(error) => path_error(error),
        OpenError::TruncateError(error) => match error {
            TruncateError::ClosedFd => Errno::EBADF,
            TruncateError::IsDirectory => Errno::EISDIR,
            TruncateError::NotForWriting => Errno::EACCES,
            TruncateError::NotOpenForWriting | TruncateError::IsTerminalDevice => Errno::EINVAL,
            TruncateError::Busy => Errno::ETXTBSY,
            TruncateError::NoSpace => Errno::ENOSPC,
            TruncateError::Io => Errno::EIO,
        },
        _ => Errno::EIO,
    }
}

fn file_path_error(error: FilePathError) -> Errno {
    match error {
        FilePathError::ClosedFd => Errno::EBADF,
        FilePathError::NoSuchFileOrDirectory => Errno::ENOENT,
        _ => Errno::EIO,
    }
}

pub(crate) fn path_error(error: PathError) -> Errno {
    match error {
        PathError::NoSuchFileOrDirectory | PathError::MissingComponent => Errno::ENOENT,
        PathError::NoSearchPerms => Errno::EACCES,
        PathError::InvalidPathname => Errno::EINVAL,
        PathError::ComponentNotADirectory => Errno::ENOTDIR,
        // XNU's `namei` and `vn_authorize_open_existing` (`O_NOFOLLOW` on a link) return ELOOP.
        PathError::TooManySymlinks => Errno::ELOOP,
        PathError::BadDescriptor => Errno::EBADF,
    }
}

pub(crate) fn file_status_error(error: FileStatusError) -> Errno {
    match error {
        FileStatusError::ClosedFd => Errno::EBADF,
        FileStatusError::PathError(error) => path_error(error),
        _ => Errno::EIO,
    }
}

fn status_flags_error(error: StatusFlagsError) -> Errno {
    match error {
        StatusFlagsError::ClosedFd | StatusFlagsError::PathOnly => Errno::EBADF,
        _ => Errno::EIO,
    }
}

fn read_error(error: ReadError) -> Errno {
    match error {
        ReadError::ClosedFd | ReadError::NotForReading => Errno::EBADF,
        ReadError::NotAFile => Errno::EISDIR,
        ReadError::WouldBlock => Errno::EAGAIN,
        ReadError::WaitError(_) => Errno::EINTR,
        _ => Errno::EIO,
    }
}

fn write_error(error: WriteError) -> Errno {
    match error {
        WriteError::ClosedFd | WriteError::NotForWriting => Errno::EBADF,
        WriteError::NotAFile => Errno::EISDIR,
        WriteError::WouldBlock => Errno::EAGAIN,
        WriteError::WaitError(_) => Errno::EINTR,
        WriteError::NoSpace => Errno::ENOSPC,
        _ => Errno::EIO,
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    extern crate std;
    use super::*;
    use crate::{MAX_KERNEL_BUF_SIZE, MacosShimBuilder, Process};
    use alloc::vec;
    use core::sync::atomic::AtomicI32;
    use litebox::mm::page::{NonZeroAddress, NonZeroPageSize};
    use litebox::platform::{
        PageManagementProvider as _, RawConstPointer as _, RawMutPointer as _,
    };
    use litebox_broker_core::{
        CallerCredential, ObjectRights, PolicyEngine,
        fs::{
            composer::Composer,
            devices::Devices,
            identity::Ownership,
            in_mem::{InMem, InitialNode},
            resolver::Resolver,
        },
        test_support::{
            FILE_SERVICE, FailingRandomProvider, TestBrokerBuilder, TestStdioProvider,
            deployment_setting, ownership,
        },
    };
    use litebox_broker_host::in_process::InProcessBrokerSetup;
    use litebox_broker_local::BrokerLocal;
    use litebox_broker_protocol::authority::Privileges;
    use litebox_broker_protocol::fs::{
        FileAccessMode, FileMode, FileOpenFlags, FileSeekWhence, FileTimeUpdate, FileTimestamp,
        SetFileTimes,
    };
    use litebox_broker_protocol::shared_buffer::SHARED_BUFFER_POOL_SIZE;
    use litebox_broker_transport::shared_memory::HeapSharedMemory;
    use litebox_common_linux::{PtRegs, vmem::CreatePagesFlags};
    use litebox_common_macos::{
        MmapFlags, PAGE_SIZE, TaskParams, VmProtection,
        syscall::{AccessFlags, nr},
    };
    use litebox_platform_macos_userland::MacosUserland as Platform;

    /// A shim whose LiteBox has `nodes` in memory and the stdio devices at `/dev`.
    fn builder_with_files(nodes: Vec<(&'static str, InitialNode)>) -> MacosShimBuilder<Platform> {
        let platform = Platform::new();
        let fs = Composer::<Platform>::builder(FILE_SERVICE)
            .mount("/", |allocator| {
                InMem::<Platform>::new_initialized(nodes, allocator)
            })
            .mount("/dev", |allocator| {
                Devices::new(
                    allocator,
                    Arc::new(TestStdioProvider::default()),
                    Arc::new(FailingRandomProvider),
                )
            })
            .build()
            .unwrap();
        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_unauthenticated_rights(ObjectRights::all()),
            deployment_setting(),
        )
        .with_file_service(Arc::new(Resolver::<Platform, _>::new(fs)))
        .build()
        .unwrap();
        let setup = InProcessBrokerSetup::with_shared_memory(
            broker
                .create_process(CallerCredential::Unauthenticated)
                .unwrap(),
            Arc::new(HeapSharedMemory::new(SHARED_BUFFER_POOL_SIZE)),
        );
        let readiness = setup.readiness_sink();
        let (local, _startup, ()) = BrokerLocal::negotiate(setup, |setup| {
            let memory = setup.shared_memory();
            Ok((setup.activate()?, memory, ()))
        })
        .unwrap();
        let litebox = LiteBox::new_with_broker_local(platform, local);
        readiness.attach(litebox.broker_notification_dispatcher());
        MacosShimBuilder::new_with_litebox(platform, litebox, crate::tests::DOMAINS)
    }

    fn task_with(builder: MacosShimBuilder<Platform>, params: TaskParams) -> Task<Platform> {
        let shim = builder.build();
        let thread = crate::ThreadState::new(1u64 << 32, shim.global.platform);
        Task {
            global: shim.global,
            files: shim.files,
            params,
            process: Process(Arc::new(AtomicI32::new(-1))),
            thread,
        }
    }

    #[test]
    fn inherited_descriptions_use_the_syscall_dispatcher() {
        let mode = FileMode::RWXU | FileMode::RWXG | FileMode::RWXO;
        let mut builder = builder_with_files(vec![
            (
                "/",
                InitialNode::Directory {
                    mode,
                    owner: ownership(0, 0),
                },
            ),
            (
                "/data",
                InitialNode::File {
                    mode,
                    owner: ownership(0, 0),
                    data: (&b"abcdef"[..]).into(),
                },
            ),
        ]);
        let context = crate::tests::context(builder.litebox(), 1000, Privileges::empty());
        let rw = builder
            .litebox()
            .open_file(
                &context,
                None,
                "/data",
                FileAccessMode::ReadWrite,
                FileOpenFlags::NONE,
                FileMode::empty(),
            )
            .unwrap();
        let ro = builder
            .litebox()
            .open_file(
                &context,
                None,
                "/data",
                FileAccessMode::ReadOnly,
                FileOpenFlags::NONE,
                FileMode::empty(),
            )
            .unwrap();
        assert_eq!(builder.inherit_file(rw), Ok(0));
        assert_eq!(builder.inherit_file(ro), Ok(1));
        let task = task_with(builder, TaskParams::default());
        // SAFETY: a fresh, non-fixed mapping owned by this task.
        let buf = unsafe {
            task.global.mm.create_writable_pages(
                NonZeroAddress::new(Platform::TASK_ADDR_MIN),
                NonZeroPageSize::new(MAX_KERNEL_BUF_SIZE).unwrap(),
                CreatePagesFlags::POPULATE_PAGES_IMMEDIATELY,
                |_| Ok(0),
            )
        }
        .unwrap();
        let invoke = |number, fd, count| {
            let mut ctx = PtRegs::default();
            ctx.regs[16] = number;
            ctx.regs[0] = fd;
            ctx.regs[1] = buf.as_usize();
            ctx.regs[2] = count;
            task.do_syscall(&ctx)
        };
        let max_count = core::ffi::c_int::MAX.cast_unsigned() as usize;
        let source = task.files.typed_fd(0).unwrap();
        let untouched = [0xa5; 16];
        buf.copy_from_slice(0, &untouched).unwrap();
        // The FD and 64 KiB buffer are valid: rejection must precede clamping
        // and must neither transfer data nor advance the shared file offset.
        for number in [nr::READ, nr::READ_NOCANCEL, nr::WRITE, nr::WRITE_NOCANCEL] {
            for count in [max_count + 1, usize::MAX] {
                assert_eq!(invoke(number, 0, count), Err(Errno::EINVAL));
                let file = task.files.file(&source).unwrap();
                assert_eq!(
                    file.seek(0, FileSeekWhence::RelativeToCurrentOffset)
                        .unwrap(),
                    0
                );
                assert_eq!(file.status().unwrap().size, 6);
                assert_eq!(&*buf.to_owned_slice(untouched.len()).unwrap(), &untouched);
            }
        }
        assert_eq!(invoke(nr::READ, 0, 2), Ok(2));
        assert_eq!(&*buf.to_owned_slice(2).unwrap(), b"ab");
        assert_eq!(invoke(nr::DUP, 0, 0), Ok(2));
        assert_eq!(invoke(nr::CLOSE, 0, 0), Ok(0));
        assert_eq!(invoke(nr::READ, 0, 2), Err(Errno::EBADF));
        assert_eq!(task.do_read(&source, &mut [0; 2], None), Err(Errno::EBADF));
        assert_eq!(task.files.file(&source).err(), Some(Errno::EBADF));
        assert_eq!(invoke(nr::READ, 2, 2), Ok(2));
        assert_eq!(&*buf.to_owned_slice(2).unwrap(), b"cd");
        buf.copy_from_slice(0, b"XY").unwrap();
        assert_eq!(invoke(nr::WRITE, 2, 2), Ok(2));
        assert_eq!(invoke(nr::READ, 2, 2), Ok(0));
        assert_eq!(invoke(nr::WRITE, 1, 2), Err(Errno::EBADF));
        assert_eq!(invoke(nr::READ, 1, 6), Ok(6));
        assert_eq!(&*buf.to_owned_slice(6).unwrap(), b"abcdXY");
        // INT_MAX itself is permitted; at EOF it returns zero bytes.
        assert_eq!(invoke(nr::READ, 1, max_count), Ok(0));
        // dup2 replaces an open target, shares the open file description,
        // and validates both descriptors like XNU.
        assert_eq!(task.sys_dup2(1, 1), Ok(1));
        assert_eq!(task.sys_dup2(1, 2), Ok(2));
        assert_eq!(invoke(nr::READ, 2, 1), Ok(0), "shares fd 1's offset");
        assert_eq!(
            invoke(nr::WRITE, 2, 1),
            Err(Errno::EBADF),
            "fd 2 is now read-only"
        );
        assert_eq!(task.sys_dup2(9, 3), Err(Errno::EBADF));
        assert_eq!(task.sys_dup2(1, -1), Err(Errno::EBADF));
        assert_eq!(task.sys_dup2(1, i32::MAX), Err(Errno::EBADF));
        assert_eq!(task.sys_dup2(1, 7), Ok(7));
        assert_eq!(invoke(nr::CLOSE, 7, 0), Ok(0));
        // Sparse targets up to the descriptor limit are valid with a small table.
        let mut ctx = PtRegs::default();
        ctx.regs[16] = nr::DUP2;
        ctx.regs[0] = 1;
        ctx.regs[1] = MAX_FDS - 1;
        assert_eq!(task.do_syscall(&ctx), Ok(MAX_FDS - 1));
        assert_eq!(invoke(nr::READ, MAX_FDS - 1, 1), Ok(0), "shares fd 1");
        assert_eq!(task.sys_dup2(2, 200), Ok(200));
        assert_eq!(
            task.sys_dup2(1, 200),
            Ok(200),
            "replaces an open sparse target"
        );
        assert_eq!(
            task.sys_dup2(1, i32::try_from(MAX_FDS).unwrap()),
            Err(Errno::EBADF)
        );
        assert_eq!(invoke(nr::DUP, 1, 0), Ok(0), "lowest free descriptor");
        for fd in [0, 200, MAX_FDS - 1] {
            assert_eq!(invoke(nr::CLOSE, fd, 0), Ok(0));
        }
        // fsctl resolves the path and never reaches a host volume.
        assert_eq!(
            task.sys_fsctl("/data", 0x4008_4a6a, 0, 0),
            Err(Errno::ENOTSUP)
        );
        assert_eq!(
            task.sys_fsctl("/missing", 0x4008_4a6a, 0, 0),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            task.sys_fsctl("/data", 0x8008_4a6a, 0, 0),
            Err(Errno::EFAULT)
        );
        assert_eq!(
            task.sys_fsctl("/data", 0xc004_4115, 0, 0),
            Err(Errno::EINVAL)
        );
        assert_eq!(invoke(nr::CLOSE, 2, 0), Ok(0));
        assert_eq!(invoke(nr::CLOSE, 2, 0), Err(Errno::EBADF));

        let open = |number, path, flags: OpenFlags, mode| {
            let mut ctx = PtRegs::default();
            ctx.regs[16] = number;
            ctx.regs[0] = path;
            ctx.regs[1] = flags.bits().cast_unsigned() as usize;
            ctx.regs[2] = mode;
            task.do_syscall(&ctx)
        };
        // The terminator is the last mapped byte: open must not read the next page.
        let path_offset = MAX_KERNEL_BUF_SIZE - b"/new\0".len();
        buf.copy_from_slice(path_offset, b"/new\0").unwrap();
        let path = buf.as_usize() + path_offset;
        let flags = OpenFlags::RDWR | OpenFlags::CREAT | OpenFlags::EXCL | OpenFlags::CLOEXEC;
        let created = open(nr::OPEN, path, flags, 0o666).unwrap();
        let descriptor_flags = |fd| {
            let fd = task.files.typed_fd(i32::try_from(fd).unwrap()).unwrap();
            task.global
                .litebox
                .descriptor_table()
                .with_metadata(&fd, |flags: &FileDescriptorFlags| *flags)
        };
        let duplicate = invoke(nr::DUP, created, 0).unwrap();
        assert!(matches!(
            descriptor_flags(duplicate),
            Err(litebox::fd::MetadataError::NoSuchMetadata)
        ));
        assert_eq!(
            descriptor_flags(created).unwrap(),
            FileDescriptorFlags::FD_CLOEXEC
        );
        assert_eq!(invoke(nr::CLOSE, duplicate, 0), Ok(0));
        let status = task
            .files
            .file(
                &task
                    .files
                    .typed_fd(i32::try_from(created).unwrap())
                    .unwrap(),
            )
            .unwrap()
            .status()
            .unwrap();
        assert_eq!(status.mode, FileMode::from_u32_bits_truncate(0o644));
        assert_eq!(
            Ownership {
                owner: status.owner,
                group: status.group
            },
            ownership(1000, 1000)
        );
        assert_eq!(
            open(nr::OPEN_NOCANCEL, path, flags, 0o666),
            Err(Errno::EEXIST)
        );
        buf.copy_from_slice(0, b"new").unwrap();
        assert_eq!(invoke(nr::WRITE, created, 3), Ok(3));
        assert_eq!(invoke(nr::CLOSE, created, 0), Ok(0));
        let reopened = open(nr::OPEN_NOCANCEL, path, OpenFlags::RDONLY, 0).unwrap();
        assert!(matches!(
            descriptor_flags(reopened),
            Err(litebox::fd::MetadataError::NoSuchMetadata)
        ));
        assert_eq!(invoke(nr::READ, reopened, 3), Ok(3));
        assert_eq!(&*buf.to_owned_slice(3).unwrap(), b"new");
        assert_eq!(invoke(nr::CLOSE_NOCANCEL, reopened, 0), Ok(0));
        assert_eq!(open(nr::OPEN, 0, OpenFlags::RDONLY, 0), Err(Errno::EFAULT));
        buf.copy_from_slice(0, &[b'x'; PATH_MAX]).unwrap();
        assert_eq!(
            open(nr::OPEN, buf.as_usize(), OpenFlags::RDONLY, 0),
            Err(Errno::ENAMETOOLONG)
        );
        buf.copy_from_slice(0, b"\0").unwrap();
        assert_eq!(
            open(nr::OPEN, buf.as_usize(), OpenFlags::RDONLY, 0),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            task.sys_open("/data/", OpenFlags::RDONLY, FileMode::empty()),
            Err(Errno::ENOTDIR)
        );
        let relative = task
            .sys_open("data", OpenFlags::RDONLY, FileMode::empty())
            .unwrap();
        task.sys_close(i32::try_from(relative).unwrap()).unwrap();
        let no_follow = task
            .sys_open(
                "/data",
                OpenFlags::RDONLY | OpenFlags::NOFOLLOW_ANY,
                FileMode::empty(),
            )
            .unwrap();
        task.sys_close(i32::try_from(no_follow).unwrap()).unwrap();

        let directory = task
            .sys_open("/", OpenFlags::RDONLY, FileMode::empty())
            .unwrap();
        assert_eq!(
            task.sys_mmap(
                0,
                PAGE_SIZE,
                VmProtection::READ,
                MmapFlags::PRIVATE,
                i32::try_from(directory).unwrap(),
                0,
            ),
            Err(Errno::EINVAL)
        );
        task.sys_close(i32::try_from(directory).unwrap()).unwrap();

        // Publishing a duplicate is atomic with the descriptor limit check.
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let files = &task.files;
                scope.spawn(move || {
                    for _ in 0..100 {
                        let duplicate = i32::try_from(files.dup(1).unwrap()).unwrap();
                        files.close(duplicate).unwrap();
                    }
                });
            }
        });
        for expected in (0..MAX_FDS).filter(|&fd| fd != 1) {
            assert_eq!(task.sys_dup(1), Ok(u32::try_from(expected).unwrap()));
        }
        assert_eq!(task.sys_dup(1), Err(Errno::EMFILE));
        buf.copy_from_slice(0, b"/data\0").unwrap();
        assert_eq!(
            open(
                nr::OPEN,
                buf.as_usize(),
                OpenFlags::WRONLY | OpenFlags::TRUNC,
                0
            ),
            Err(Errno::EMFILE),
        );
        let mut contents = [0; 6];
        assert_eq!(
            task.files
                .file(&task.files.typed_fd(1).unwrap())
                .unwrap()
                .read(&mut contents, Some(0), None)
                .unwrap(),
            6
        );
        assert_eq!(&contents, b"abcdXY");
        buf.copy_from_slice(0, b"/not-created\0").unwrap();
        assert_eq!(
            open(
                nr::OPEN_NOCANCEL,
                buf.as_usize(),
                OpenFlags::WRONLY | OpenFlags::CREAT,
                0o600
            ),
            Err(Errno::EMFILE),
        );
        task.sys_close(12).unwrap();
        assert_eq!(
            open(nr::OPEN, buf.as_usize(), OpenFlags::RDONLY, 0),
            Err(Errno::ENOENT),
        );
        assert_eq!(task.sys_dup(1), Ok(12));
    }

    /// namei probes `/dir/data` for `/dir/data/..`, never `//dir/data`.
    #[test]
    fn dot_dot_parents_are_single_slash_paths() {
        assert_eq!(dot_dot_parents("/dir/data/.."), ["/dir/data"]);
        assert_eq!(
            dot_dot_parents("//dir//data/../.."),
            ["/dir/data", "/dir/data/.."]
        );
        assert_eq!(dot_dot_parents("/.."), ["/"]);
        assert_eq!(dot_dot_parents("dir/../file"), ["dir"]);
        assert_eq!(dot_dot_parents("../file"), Vec::<String>::new());
        assert_eq!(dot_dot_parents("/dir/data"), Vec::<String>::new());
    }

    /// F_GETPATH never copies out more than MAXPATHLEN bytes, even for a file
    /// opened relative to a directory whose canonical path is longer.
    #[test]
    fn getpath_fails_with_enospc_beyond_maxpathlen() {
        const AT_FDCWD: usize = (-2isize).cast_unsigned();
        let mode = FileMode::from_u32_bits_truncate(0o755);
        let component = "c".repeat(200);
        let mut nodes = vec![(
            "/",
            InitialNode::Directory {
                mode,
                owner: ownership(0, 0),
            },
        )];
        let mut path = String::new();
        for _ in 0..6 {
            path.push('/');
            path.push_str(&component);
            nodes.push((
                String::leak(path.clone()),
                InitialNode::Directory {
                    mode,
                    owner: ownership(0, 0),
                },
            ));
        }
        let task = task_with(builder_with_files(nodes), TaskParams::default());
        let call = |number: usize, args: &[usize]| {
            let mut ctx = PtRegs::default();
            ctx.regs[16] = number;
            ctx.regs[..args.len()].copy_from_slice(args);
            task.do_syscall(&ctx)
        };
        let openat = |dirfd: usize, path: &str| {
            let path = alloc::ffi::CString::new(path).unwrap();
            call(nr::OPENAT, &[dirfd, path.as_ptr() as usize, 0, 0]).unwrap()
        };
        let half = alloc::format!("/{component}").repeat(3);
        assert_eq!(half.len(), 603);
        let outer = openat(AT_FDCWD, &half);
        let inner = openat(outer, &half[1..]);
        assert_eq!(path.len(), 1206);
        for command in [50, 102] {
            // A MAXPATHLEN buffer followed by sentinel bytes.
            let mut buffer = [0xa5u8; PATH_MAX + 256];
            let pointer = buffer.as_mut_ptr() as usize;
            assert_eq!(
                call(nr::FCNTL, &[inner, command, pointer]),
                Err(Errno::ENOSPC)
            );
            assert!(buffer.iter().all(|byte| *byte == 0xa5), "{command}");
            // A path that fits, with its NUL, is copied out.
            assert_eq!(call(nr::FCNTL, &[outer, command, pointer]), Ok(0));
            assert_eq!(&buffer[..half.len()], half.as_bytes());
            assert_eq!(buffer[half.len()], 0);
            assert!(buffer[half.len() + 1..].iter().all(|byte| *byte == 0xa5));
        }
    }

    /// openat starts from the directory's current path, with or without
    /// O_NOFOLLOW_ANY, once the directory has been renamed.
    #[test]
    fn openat_follows_a_renamed_directory() {
        const AT_FDCWD: usize = (-2isize).cast_unsigned();
        let mode = FileMode::from_u32_bits_truncate(0o777);
        let task = task_with(
            builder_with_files(vec![
                (
                    "/",
                    InitialNode::Directory {
                        mode,
                        owner: ownership(0, 0),
                    },
                ),
                (
                    "/dir",
                    InitialNode::Directory {
                        mode,
                        owner: ownership(0, 0),
                    },
                ),
                (
                    "/dir/data",
                    InitialNode::File {
                        mode,
                        owner: ownership(0, 0),
                        data: (&b"x"[..]).into(),
                    },
                ),
            ]),
            TaskParams::default(),
        );
        let call = |number: usize, args: &[usize]| {
            let mut ctx = PtRegs::default();
            ctx.regs[16] = number;
            ctx.regs[..args.len()].copy_from_slice(args);
            task.do_syscall(&ctx)
        };
        let openat = |dirfd: usize, path: &core::ffi::CStr, flags: OpenFlags| {
            call(
                nr::OPENAT,
                &[
                    dirfd,
                    path.as_ptr() as usize,
                    flags.bits().cast_unsigned() as usize,
                    0,
                ],
            )
        };
        let get_path = |fd: usize| {
            let mut buffer = [0u8; PATH_MAX];
            call(nr::FCNTL, &[fd, 50, buffer.as_mut_ptr() as usize]).unwrap();
            let end = buffer.iter().position(|byte| *byte == 0).unwrap();
            String::from_utf8(buffer[..end].to_vec()).unwrap()
        };
        let dir = openat(AT_FDCWD, c"/dir", OpenFlags::RDONLY).unwrap();
        task.global
            .litebox
            .rename_file(
                &task.fs_context(1000, 1000).unwrap(),
                None,
                "/dir",
                None,
                "/moved",
            )
            .unwrap();
        for flags in [OpenFlags::RDONLY, OpenFlags::NOFOLLOW_ANY] {
            for path in [c"data", c"../moved/data"] {
                let data = openat(dir, path, flags).unwrap();
                assert_eq!(get_path(data), "/moved/data", "{path:?} {flags:?}");
                assert_eq!(call(nr::CLOSE, &[data]), Ok(0));
            }
            assert_eq!(openat(dir, c"../dir/data", flags), Err(Errno::ENOENT));
        }
    }

    /// F_GETPATH reports the vnode's path, with symbolic links resolved, as
    /// dyld's realpath (open, then F_GETPATH; for a missing leaf, the
    /// directory's F_GETPATH plus the leaf) relies on. Inherited descriptors,
    /// which have no path in the guest's namespace, fail with EBADF.
    #[test]
    fn getpath_reports_the_resolved_path() {
        let mode = FileMode::from_u32_bits_truncate;
        let directory = |bits| InitialNode::Directory {
            mode: mode(bits),
            owner: ownership(0, 0),
        };
        let link = |target: &str| InitialNode::Symlink {
            mode: mode(0o777),
            owner: ownership(0, 0),
            target: target.into(),
        };
        let mut builder = builder_with_files(vec![
            ("/", directory(0o755)),
            ("/lib", directory(0o755)),
            (
                "/lib/libfoo.A.dylib",
                InitialNode::File {
                    mode: mode(0o644),
                    owner: ownership(0, 0),
                    data: (&b"image"[..]).into(),
                },
            ),
            ("/lib/libfoo.dylib", link("libfoo.A.dylib")),
            ("/usr", directory(0o755)),
            ("/usr/lib", link("/lib")),
            ("/usr/libfoo.dylib", link("lib/libfoo.dylib")),
        ]);
        let inherited = builder
            .litebox()
            .open_file(
                &crate::tests::context(builder.litebox(), 1000, Privileges::empty()),
                None,
                "/lib/libfoo.A.dylib",
                FileAccessMode::ReadOnly,
                FileOpenFlags::NONE,
                FileMode::empty(),
            )
            .unwrap();
        let inherited = builder.inherit_file(inherited).unwrap() as usize;
        let task = task_with(builder, TaskParams::default());
        let call = |number: usize, args: &[usize]| {
            let mut ctx = PtRegs::default();
            ctx.regs[16] = number;
            ctx.regs[..args.len()].copy_from_slice(args);
            task.do_syscall(&ctx)
        };
        let open = |path: &core::ffi::CStr, flags: OpenFlags| {
            call(
                nr::OPEN,
                &[
                    path.as_ptr() as usize,
                    flags.bits().cast_unsigned() as usize,
                ],
            )
        };
        let get_path = |fd: usize, command: usize| {
            let mut buffer = [0u8; PATH_MAX];
            call(nr::FCNTL, &[fd, command, buffer.as_mut_ptr() as usize])?;
            let end = buffer.iter().position(|byte| *byte == 0).unwrap();
            Ok::<_, Errno>(String::from_utf8(buffer[..end].to_vec()).unwrap())
        };
        for (path, resolved) in [
            (c"/lib/libfoo.A.dylib", "/lib/libfoo.A.dylib"),
            (c"/lib/libfoo.dylib", "/lib/libfoo.A.dylib"),
            (c"/usr/lib/libfoo.dylib", "/lib/libfoo.A.dylib"),
            (c"/usr/libfoo.dylib", "/lib/libfoo.A.dylib"),
            (c"/usr/./lib/../lib/libfoo.A.dylib", "/lib/libfoo.A.dylib"),
            (c"/usr/lib", "/lib"),
            (c"/usr/lib/", "/lib"),
            (c"/", "/"),
        ] {
            let fd = open(path, OpenFlags::RDONLY).unwrap();
            for command in [50, 102] {
                assert_eq!(get_path(fd, command).as_deref(), Ok(resolved), "{path:?}");
            }
            assert_eq!(call(nr::CLOSE, &[fd]), Ok(0));
        }
        // realpath of a missing leaf: the directory's path, through its link.
        let directory = open(c"/usr/lib", OpenFlags::RDONLY | OpenFlags::DIRECTORY).unwrap();
        assert_eq!(get_path(directory, 50).as_deref(), Ok("/lib"));
        let duplicate = call(nr::DUP, &[directory]).unwrap();
        assert_eq!(get_path(duplicate, 50).as_deref(), Ok("/lib"));
        for command in [50, 102] {
            assert_eq!(get_path(inherited, command), Err(Errno::EBADF));
        }
        assert_eq!(get_path(999, 50), Err(Errno::EBADF));
    }

    /// namei follows intermediate links always and a final link unless the
    /// call asks not to (lstat64, O_NOFOLLOW, FSOPT_NOFOLLOW); a trailing
    /// slash still follows it.
    #[test]
    fn final_symbolic_links_follow_namei() {
        use litebox_common_macos::Stat64;
        const FSOPT_NOFOLLOW: u32 = 0x1;
        const FSOPT_NOFOLLOW_ANY: u32 = 0x800;
        const O_SYMLINK: i32 = 0x0020_0000;
        let mode = FileMode::from_u32_bits_truncate;
        let link = |target: &str| InitialNode::Symlink {
            mode: mode(0o777),
            owner: ownership(0, 0),
            target: target.into(),
        };
        let builder = builder_with_files(vec![
            (
                "/",
                InitialNode::Directory {
                    mode: mode(0o777),
                    owner: ownership(0, 0),
                },
            ),
            (
                "/dir",
                InitialNode::Directory {
                    mode: mode(0o755),
                    owner: ownership(0, 0),
                },
            ),
            (
                "/dir/data",
                InitialNode::File {
                    mode: mode(0o644),
                    owner: ownership(0, 0),
                    data: (&b"0123456789"[..]).into(),
                },
            ),
            ("/link", link("/dir/data")),
            ("/dirlink", link("dir")),
            ("/dangling", link("/missing")),
        ]);
        let task = task_with(builder, TaskParams::default());
        let call = |number: usize, args: &[usize]| {
            let mut ctx = PtRegs::default();
            ctx.regs[16] = number;
            ctx.regs[..args.len()].copy_from_slice(args);
            task.do_syscall(&ctx)
        };
        let ptr = |s: &core::ffi::CStr| s.as_ptr() as usize;
        let open = |path: &core::ffi::CStr, flags: i32| {
            call(
                nr::OPEN,
                &[ptr(path), flags.cast_unsigned() as usize, 0o644],
            )
        };
        let close = |fd: usize| assert_eq!(call(nr::CLOSE, &[fd]), Ok(0));

        let mut stat = Stat64::default();
        let stat_ptr = core::ptr::from_mut(&mut stat) as usize;
        assert_eq!(call(nr::STAT64, &[ptr(c"/link"), stat_ptr]), Ok(0));
        assert_eq!((stat.mode, stat.size), (0o100_644, 10));
        assert_eq!(call(nr::LSTAT64, &[ptr(c"/link"), stat_ptr]), Ok(0));
        assert_eq!(stat.mode, 0o120_777);
        assert_eq!(
            call(nr::STAT64, &[ptr(c"/dangling"), stat_ptr]),
            Err(Errno::ENOENT)
        );
        assert_eq!(call(nr::LSTAT64, &[ptr(c"/dangling"), stat_ptr]), Ok(0));
        assert_eq!(stat.mode & 0o170_000, 0o120_000);
        assert_eq!(call(nr::LSTAT64, &[ptr(c"/dirlink/"), stat_ptr]), Ok(0));
        assert_eq!(stat.mode, 0o040_755);
        assert_eq!(call(nr::LSTAT64, &[ptr(c"/dirlink/data"), stat_ptr]), Ok(0));
        assert_eq!(stat.mode, 0o100_644);
        // Relative names resolve from the working directory, `/`.
        assert_eq!(call(nr::STAT64, &[ptr(c"link"), stat_ptr]), Ok(0));
        assert_eq!(stat.mode, 0o100_644);
        assert_eq!(call(nr::LSTAT64, &[ptr(c"dirlink/data"), stat_ptr]), Ok(0));
        assert_eq!(stat.mode, 0o100_644);
        assert_eq!(call(nr::LSTAT64, &[ptr(c"link"), stat_ptr]), Ok(0));
        assert_eq!(stat.mode, 0o120_777);

        // fsctl: a dangling final link fails the lookup only when followed.
        let fsctl = |path: &str, options: u32| task.sys_fsctl(path, 0x4008_4a6a, 0, options);
        assert_eq!(fsctl("/dangling", 0), Err(Errno::ENOENT));
        assert_eq!(fsctl("/dangling", FSOPT_NOFOLLOW), Err(Errno::ENOTSUP));
        assert_eq!(fsctl("/dangling", FSOPT_NOFOLLOW_ANY), Err(Errno::ENOTSUP));
        assert_eq!(fsctl("/link/", 0), Err(Errno::ENOTDIR));
        assert_eq!(fsctl("/dangling/", FSOPT_NOFOLLOW), Err(Errno::ENOENT));
        assert_eq!(fsctl("/dir/data", FSOPT_NOFOLLOW_ANY), Err(Errno::ENOTSUP));
        assert_eq!(fsctl("dir/./data", FSOPT_NOFOLLOW_ANY), Err(Errno::ENOTSUP));
        for (path, error) in [
            ("/dirlink/data", Errno::ELOOP),
            ("/link/../dir/data", Errno::ELOOP),
            ("/dangling/../dir/data", Errno::ELOOP),
            ("/dirlink/missing/../data", Errno::ELOOP),
            ("/dir/../dirlink/", Errno::ELOOP),
            ("/dir/data/.", Errno::ENOTDIR),
            ("dir/data/.", Errno::ENOTDIR),
        ] {
            assert_eq!(fsctl(path, FSOPT_NOFOLLOW_ANY), Err(error), "{path}");
        }
        assert_eq!(fsctl("/link/..", 0), Err(Errno::ENOTDIR));

        // open: O_NOFOLLOW refuses a final link with ELOOP (vn_open_auth).
        let fd = open(c"/link", 0).unwrap();
        close(fd);
        assert_eq!(
            open(c"/link", OpenFlags::NOFOLLOW.bits()),
            Err(Errno::ELOOP)
        );
        assert_eq!(
            open(c"/link", OpenFlags::NOFOLLOW_ANY.bits()),
            Err(Errno::ELOOP)
        );
        let fd = open(c"/dirlink/", OpenFlags::NOFOLLOW.bits()).unwrap();
        close(fd);
        let fd = open(c"/dirlink/data", OpenFlags::NOFOLLOW.bits()).unwrap();
        close(fd);
        // O_NOFOLLOW_ANY refuses a link anywhere in the path (NAMEI_NOFOLLOW_ANY).
        let fd = open(c"/dir/data", OpenFlags::NOFOLLOW_ANY.bits()).unwrap();
        close(fd);
        let fd = open(c"dir/./data", OpenFlags::NOFOLLOW_ANY.bits()).unwrap();
        close(fd);
        for (path, error) in [
            (c"/dirlink/data", Errno::ELOOP),
            (c"dirlink/data", Errno::ELOOP),
            (c"/dir/../dirlink/data", Errno::ELOOP),
            (c"/link/../dir/data", Errno::ELOOP),
            (c"/dangling/../dir/data", Errno::ELOOP),
            (c"/dirlink/missing/../data", Errno::ELOOP),
            (c"/dir/../dirlink/", Errno::ELOOP),
            (c"/dir/data/.", Errno::ENOTDIR),
            (c"dir/data/.", Errno::ENOTDIR),
        ] {
            assert_eq!(
                open(path, OpenFlags::NOFOLLOW_ANY.bits()),
                Err(error),
                "{path:?}"
            );
        }
        // openat starts from the directory's vnode, reached through a link.
        let directory = open(c"/dirlink", OpenFlags::RDONLY.bits()).unwrap();
        let openat = |path: &core::ffi::CStr| {
            call(
                nr::OPENAT,
                &[
                    directory,
                    ptr(path),
                    OpenFlags::NOFOLLOW_ANY.bits().cast_unsigned() as usize,
                    0,
                ],
            )
        };
        close(openat(c"data").unwrap());
        assert_eq!(openat(c"../dirlink/data"), Err(Errno::ELOOP));
        close(directory);
        assert_eq!(
            open(
                c"/link",
                (OpenFlags::NOFOLLOW | OpenFlags::NOFOLLOW_ANY).bits()
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(open(c"/link", O_SYMLINK), Err(Errno::EINVAL));

        // access follows the final link.
        assert_eq!(call(nr::ACCESS, &[ptr(c"/link"), 4]), Ok(0));
        assert_eq!(call(nr::ACCESS, &[ptr(c"link"), 4]), Ok(0));
        assert_eq!(
            call(nr::ACCESS, &[ptr(c"/dangling"), 0]),
            Err(Errno::ENOENT)
        );
    }

    /// stat64/fstat64, openat, fcntl, ioctl, fsctl and access against a small
    /// guest filesystem, through the dispatcher.
    #[test]
    fn file_syscalls_follow_xnu() {
        use litebox_common_macos::Stat64;
        const AT_FDCWD: usize = (-2isize).cast_unsigned();
        const FIOCLEX: usize = 0x2000_6601;
        const FIONREAD: usize = 0x4004_667f;
        const FIONBIO: usize = 0x8004_667e;
        const FIOASYNC: usize = 0x8004_667d;
        let user = ownership(1000, 1000);
        let other = ownership(2000, 2000);
        let mode = FileMode::from_u32_bits_truncate;
        let builder = builder_with_files(vec![
            (
                "/",
                InitialNode::Directory {
                    mode: mode(0o777),
                    owner: ownership(0, 0),
                },
            ),
            (
                "/dir",
                InitialNode::Directory {
                    mode: mode(0o755),
                    owner: user,
                },
            ),
            (
                "/dir/data",
                InitialNode::File {
                    mode: mode(0o640),
                    owner: user,
                    data: (&b"0123456789"[..]).into(),
                },
            ),
            (
                "/dir/sub",
                InitialNode::Directory {
                    mode: mode(0o777),
                    owner: user,
                },
            ),
            (
                "/script",
                InitialNode::File {
                    mode: mode(0o751),
                    owner: other,
                    data: (&b"#!"[..]).into(),
                },
            ),
            (
                "/group-only",
                InitialNode::File {
                    mode: mode(0o040),
                    owner: ownership(2000, 1000),
                    data: (&b""[..]).into(),
                },
            ),
            (
                "/secret",
                InitialNode::File {
                    mode: mode(0o000),
                    owner: ownership(0, 0),
                    data: (&b"x"[..]).into(),
                },
            ),
            (
                "/locked",
                InitialNode::Directory {
                    mode: mode(0o000),
                    owner: ownership(0, 0),
                },
            ),
        ]);
        let task = task_with(builder, TaskParams::default());
        let call = |number: usize, args: &[usize]| {
            let mut ctx = PtRegs::default();
            ctx.regs[16] = number;
            ctx.regs[..args.len()].copy_from_slice(args);
            task.do_syscall(&ctx)
        };
        let ptr = |s: &core::ffi::CStr| s.as_ptr() as usize;
        let openat = |dirfd: usize, path: &core::ffi::CStr, flags: OpenFlags| {
            call(
                nr::OPENAT,
                &[
                    dirfd,
                    ptr(path),
                    flags.bits().cast_unsigned() as usize,
                    0o644,
                ],
            )
        };
        let close = |fd: usize| assert_eq!(call(nr::CLOSE, &[fd]), Ok(0));
        let mut path_buffer = [0u8; PATH_MAX];
        let get_path = |fd: usize, buffer: &mut [u8]| {
            call(nr::FCNTL, &[fd, 50, buffer.as_mut_ptr() as usize])?;
            let end = buffer.iter().position(|byte| *byte == 0).unwrap();
            Ok::<_, Errno>(String::from_utf8(buffer[..end].to_vec()).unwrap())
        };

        // stat64 / fstat64: the Darwin layout and mode bits.
        let mut stat = Stat64::default();
        let stat_ptr = core::ptr::from_mut(&mut stat) as usize;
        assert_eq!(call(nr::STAT64, &[ptr(c"/dir/data"), stat_ptr]), Ok(0));
        assert_eq!((stat.mode, stat.size, stat.nlink), (0o100_640, 10, 1));
        assert_eq!((stat.uid, stat.gid, stat.blocks), (1000, 1000, 1));
        assert_eq!(stat.times, [[0; 2]; 4]);
        assert_ne!(stat.ino, 0);
        let data_ino = stat.ino;
        assert_eq!(call(nr::LSTAT64, &[ptr(c"/dir"), stat_ptr]), Ok(0));
        assert_eq!(stat.mode, 0o040_755);
        assert_eq!(
            call(nr::STAT64, &[ptr(c"/missing"), stat_ptr]),
            Err(Errno::ENOENT)
        );
        assert_eq!(
            call(nr::STAT64, &[ptr(c"/dir/data"), 0x10]),
            Err(Errno::EFAULT)
        );

        // openat: AT_FDCWD, a directory descriptor, trailing slashes, `..`.
        let dir = openat(AT_FDCWD, c"/dir", OpenFlags::RDONLY).unwrap();
        let data = openat(dir, c"data", OpenFlags::RDWR).unwrap();
        assert_eq!(get_path(data, &mut path_buffer).as_deref(), Ok("/dir/data"));
        task.files
            .file(&task.files.typed_fd(i32::try_from(data).unwrap()).unwrap())
            .unwrap()
            .set_times(
                &task.fs_context(1000, 1000).unwrap(),
                &SetFileTimes {
                    access: FileTimeUpdate::Set(FileTimestamp {
                        seconds: -123,
                        nanoseconds: 999_999_999,
                    }),
                    modify: FileTimeUpdate::Set(FileTimestamp {
                        seconds: 456,
                        nanoseconds: 123_456_789,
                    }),
                },
            )
            .unwrap();
        let expected_times = [[-123, 999_999_999], [456, 123_456_789], [0, 0], [0, 0]];
        for number in [nr::STAT64, nr::LSTAT64] {
            assert_eq!(call(number, &[ptr(c"/dir/data"), stat_ptr]), Ok(0));
            assert_eq!(stat.times, expected_times);
        }
        assert_eq!(call(nr::FSTAT64, &[data, stat_ptr]), Ok(0));
        assert_eq!((stat.ino, stat.size), (data_ino, 10));
        assert_eq!(stat.times, expected_times);
        assert_eq!(call(nr::FSTAT64, &[data, 0x10]), Err(Errno::EFAULT));
        assert_eq!(call(nr::FSTAT64, &[999, stat_ptr]), Err(Errno::EBADF));
        assert_eq!(call(nr::FSTAT64, &[dir, stat_ptr]), Ok(0));
        assert_eq!(stat.mode, 0o040_755);
        assert_eq!(stat.times, [[0; 2]; 4]);
        assert_eq!(
            openat(dir, c"data/", OpenFlags::RDONLY),
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            openat(dir, c"data/..", OpenFlags::RDONLY),
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            openat(AT_FDCWD, c"/dir/data/../sub", OpenFlags::RDONLY),
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            openat(dir, c"missing/../data", OpenFlags::RDONLY),
            Err(Errno::ENOENT)
        );
        let sub = openat(dir, c"sub/", OpenFlags::RDONLY).unwrap();
        assert_eq!(get_path(sub, &mut path_buffer).as_deref(), Ok("/dir/sub"));
        close(sub);
        let parent = openat(dir, c"sub/../data", OpenFlags::RDONLY).unwrap();
        assert_eq!(
            get_path(parent, &mut path_buffer).as_deref(),
            Ok("/dir/data")
        );
        close(parent);
        // A trailing slash can never create a file.
        let create = OpenFlags::RDWR | OpenFlags::CREAT;
        assert_eq!(openat(dir, c"new/", create), Err(Errno::ENOENT));
        assert_eq!(openat(dir, c"data/", create), Err(Errno::ENOTDIR));
        assert_eq!(
            call(nr::STAT64, &[ptr(c"/dir/new"), stat_ptr]),
            Err(Errno::ENOENT)
        );
        let created = openat(dir, c"new", create).unwrap();
        assert_eq!(
            get_path(created, &mut path_buffer).as_deref(),
            Ok("/dir/new")
        );
        close(created);
        // PATH_MAX bounds the guest's pathname, not the directory prefix.
        let mut long = "./".repeat(508);
        long.push_str("data");
        assert_eq!(long.len(), PATH_MAX - 4);
        let long = alloc::ffi::CString::new(long).unwrap();
        let long_data = openat(dir, &long, OpenFlags::RDONLY).unwrap();
        assert_eq!(
            get_path(long_data, &mut path_buffer).as_deref(),
            Ok("/dir/data")
        );
        close(long_data);
        let mut too_long = "./".repeat(510);
        too_long.push_str("data");
        let too_long = alloc::ffi::CString::new(too_long).unwrap();
        assert_eq!(
            openat(dir, &too_long, OpenFlags::RDONLY),
            Err(Errno::ENAMETOOLONG)
        );
        assert_eq!(openat(data, c"x", OpenFlags::RDONLY), Err(Errno::ENOTDIR));
        assert_eq!(openat(999, c"x", OpenFlags::RDONLY), Err(Errno::EBADF));
        assert_eq!(openat(dir, c"", OpenFlags::RDONLY), Err(Errno::ENOENT));

        // fcntl: descriptor and status flags, duplication, signatures.
        assert_eq!(call(nr::FCNTL, &[data, 50, 0x10]), Err(Errno::EFAULT));
        assert_eq!(call(nr::FCNTL, &[data, 1, 0]), Ok(0));
        assert_eq!(call(nr::FCNTL, &[data, 2, 1]), Ok(0));
        assert_eq!(call(nr::FCNTL_NOCANCEL, &[data, 1, 0]), Ok(1));
        assert_eq!(call(nr::FCNTL, &[data, 2, 0]), Ok(0));
        assert_eq!(call(nr::FCNTL, &[data, 3, 0]), Ok(2), "O_RDWR");
        assert_eq!(call(nr::FCNTL, &[dir, 3, 0]), Ok(0), "O_RDONLY");
        // O_NONBLOCK | O_APPEND | O_ASYNC; O_CREAT is not a status flag.
        assert_eq!(call(nr::FCNTL, &[data, 4, 0x4 | 0x8 | 0x40 | 0x200]), Ok(0));
        assert_eq!(call(nr::FCNTL, &[data, 3, 0]), Ok(2 | 0x4 | 0x8 | 0x40));
        let file = task
            .files
            .file(&task.files.typed_fd(i32::try_from(data).unwrap()).unwrap())
            .unwrap();
        let status = file.get_status_flags().unwrap();
        assert!(
            status
                .flags
                .contains(FileOpenFlags::NONBLOCKING | FileOpenFlags::APPEND)
        );
        // F_NOCACHE is recorded like XNU's FNOCACHE.
        assert_eq!(call(nr::FCNTL, &[data, 48, 1]), Ok(0));
        assert_eq!(
            call(nr::FCNTL, &[data, 3, 0]),
            Ok(2 | 0x4 | 0x8 | 0x40 | 0x4_0000)
        );
        assert_eq!(call(nr::FCNTL, &[data, 48, 0]), Ok(0));
        assert_eq!(call(nr::FCNTL, &[data, 4, 0]), Ok(0));
        assert_eq!(call(nr::FCNTL, &[data, 3, 0]), Ok(2));
        // F_DUPFD / F_DUPFD_CLOEXEC: lowest free descriptor at or above the minimum.
        let duplicate = call(nr::FCNTL, &[data, 0, 10]).unwrap();
        assert_eq!(duplicate, 10);
        assert_eq!(call(nr::FCNTL, &[duplicate, 1, 0]), Ok(0));
        assert_eq!(call(nr::FCNTL, &[data, 67, 10]), Ok(11));
        assert_eq!(call(nr::FCNTL, &[11, 1, 0]), Ok(1));
        assert_eq!(get_path(11, &mut path_buffer).as_deref(), Ok("/dir/data"));
        assert_eq!(call(nr::FCNTL, &[data, 0, MAX_FDS - 1]), Ok(MAX_FDS - 1));
        assert_eq!(call(nr::FCNTL, &[data, 0, MAX_FDS - 1]), Err(Errno::EMFILE));
        assert_eq!(call(nr::FCNTL, &[data, 0, MAX_FDS]), Err(Errno::EINVAL));
        assert_eq!(call(nr::FCNTL, &[data, 0, usize::MAX]), Err(Errno::EINVAL));
        for fd in [10, 11, MAX_FDS - 1] {
            close(fd);
        }
        // F_CHECK_LV: library validation allows the unsigned guest.
        let check_lv = [0u64; 3];
        assert_eq!(
            call(nr::FCNTL, &[data, 98, check_lv.as_ptr() as usize]),
            Ok(0)
        );
        assert_eq!(call(nr::FCNTL, &[data, 98, 0x10]), Err(Errno::EFAULT));
        // F_ADDFILESIGS_RETURN: guest files carry no kernel-validated signature.
        assert_eq!(
            call(nr::FCNTL, &[data, 97, check_lv.as_ptr() as usize]),
            Err(Errno::EINVAL)
        );
        assert_eq!(call(nr::FCNTL, &[999, 1, 0]), Err(Errno::EBADF));

        // ioctl: descriptor requests, vn_ioctl's FIONREAD/FIONBIO/FIOASYNC.
        let mut count = -1i32;
        let count_ptr = core::ptr::from_mut(&mut count) as usize;
        assert_eq!(call(nr::IOCTL, &[data, FIONREAD, count_ptr]), Ok(0));
        assert_eq!(count, 10);
        assert_eq!(
            call(nr::READ, &[data, path_buffer.as_mut_ptr() as usize, 4]),
            Ok(4)
        );
        assert_eq!(call(nr::IOCTL, &[data, FIONREAD, count_ptr]), Ok(0));
        assert_eq!(count, 6);
        assert_eq!(call(nr::IOCTL, &[dir, FIONREAD, count_ptr]), Ok(0));
        assert_eq!(call(nr::IOCTL, &[data, FIONREAD, 0x10]), Err(Errno::EFAULT));
        let on = 1i32;
        let off = 0i32;
        assert_eq!(
            call(
                nr::IOCTL,
                &[data, FIONBIO, core::ptr::from_ref(&on) as usize]
            ),
            Ok(0)
        );
        assert_eq!(
            call(
                nr::IOCTL,
                &[dir, FIOASYNC, core::ptr::from_ref(&on) as usize]
            ),
            Ok(0)
        );
        assert_eq!(call(nr::FCNTL, &[data, 3, 0]), Ok(2 | 0x4));
        assert_eq!(call(nr::FCNTL, &[dir, 3, 0]), Ok(0x40));
        assert_eq!(
            call(
                nr::IOCTL,
                &[data, FIONBIO, core::ptr::from_ref(&off) as usize]
            ),
            Ok(0)
        );
        assert_eq!(call(nr::FCNTL, &[data, 3, 0]), Ok(2));
        assert_eq!(call(nr::IOCTL, &[data, FIONBIO, 0x10]), Err(Errno::EFAULT));
        // A sign-extended FIONBIO is another `u_long` request: vn_ioctl
        // rejects it after the 4-byte copyin, and O_NONBLOCK stays clear.
        assert_eq!(
            call(
                nr::IOCTL,
                &[
                    data,
                    0xffff_ffff_8004_667e,
                    core::ptr::from_ref(&on) as usize
                ]
            ),
            Err(Errno::ENOTTY)
        );
        assert_eq!(
            call(nr::IOCTL, &[data, 0xffff_ffff_8004_667e, 0x10]),
            Err(Errno::EFAULT)
        );
        assert_eq!(call(nr::FCNTL, &[data, 3, 0]), Ok(2));
        assert_eq!(call(nr::IOCTL, &[data, FIOCLEX, 0]), Ok(0));
        assert_eq!(call(nr::FCNTL, &[data, 1, 0]), Ok(1));
        // Terminal requests on a regular file; any FIO request on a device.
        assert_eq!(
            call(nr::IOCTL, &[data, 0x4008_7468, count_ptr]),
            Err(Errno::ENOTTY)
        );
        let null = openat(AT_FDCWD, c"/dev/null", OpenFlags::RDWR).unwrap();
        assert_eq!(call(nr::FSTAT64, &[null, stat_ptr]), Ok(0));
        assert_eq!(stat.mode & 0o170_000, 0o020_000);
        assert_eq!(
            call(nr::IOCTL, &[null, FIONREAD, count_ptr]),
            Err(Errno::ENOTTY)
        );
        assert_eq!(call(nr::IOCTL, &[999, FIOCLEX, 0]), Err(Errno::EBADF));
        close(null);

        // fsctl: lookup only, no read permission, devices are not volumes.
        assert_eq!(
            task.sys_fsctl("/secret", 0x4008_4a6a, 0, 0),
            Err(Errno::ENOTSUP)
        );
        assert_eq!(
            task.sys_fsctl("/dev/null", 0x4008_4a6a, 0, 0),
            Err(Errno::ENOTTY)
        );
        assert_eq!(
            task.sys_fsctl("/dir/data/", 0x4008_4a6a, 0, 0),
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            task.sys_fsctl("/dir/data/..", 0x4008_4a6a, 0, 0),
            Err(Errno::ENOTDIR)
        );

        // access with the real credentials (uid/gid 1000).
        let access = |path: &core::ffi::CStr, mode: usize| call(nr::ACCESS, &[ptr(path), mode]);
        assert_eq!(access(c"/dir/data", 0), Ok(0));
        assert_eq!(access(c"/dir/data", 4 | 2), Ok(0));
        assert_eq!(access(c"/dir/data", 1), Err(Errno::EACCES));
        assert_eq!(access(c"/group-only", 4), Ok(0));
        assert_eq!(access(c"/group-only", 2), Err(Errno::EACCES));
        assert_eq!(access(c"/script", 1), Ok(0));
        assert_eq!(access(c"/script", 4), Err(Errno::EACCES));
        assert_eq!(access(c"/dir", 1), Ok(0));
        assert_eq!(access(c"/locked", 1), Err(Errno::EACCES));
        assert_eq!(access(c"/missing", 0), Err(Errno::ENOENT));
        // Bits beyond R/W/X and the extended rights are ignored, as access1 does.
        assert_eq!(access(c"/dir/data", 0x10 | 4), Ok(0));
        // The extended _READ_OK, _WRITE_OK, _EXECUTE_OK and _APPEND_OK rights
        // replace R/W/X (access1 passes `mode >> 8` to vnode_authorize).
        let (read, write, execute, delete, append) = (1 << 9, 1 << 10, 1 << 11, 1 << 12, 1 << 13);
        assert_eq!(access(c"/dir/data", read | write | append), Ok(0));
        assert_eq!(access(c"/dir/data", execute), Err(Errno::EACCES));
        assert_eq!(access(c"/dir", write | execute | append), Ok(0));
        assert_eq!(access(c"/group-only", read), Ok(0));
        assert_eq!(access(c"/group-only", append), Err(Errno::EACCES));
        assert_eq!(access(c"/script", execute | 4), Ok(0));
        assert_eq!(access(c"/script", read), Err(Errno::EACCES));
        // _DELETE_OK is unsupported, which is reported only once the path is found.
        assert_eq!(access(c"/missing", delete), Err(Errno::ENOENT));
        assert_eq!(access(c"/dir/data", delete), Err(Errno::ENOTSUP));

        close(data);
        close(dir);

        // Root: everything except executing a regular file with no x bit.
        let root = Task {
            global: Arc::clone(&task.global),
            files: Arc::clone(&task.files),
            params: TaskParams {
                uid: 0,
                euid: 0,
                gid: 0,
                egid: 0,
                ..TaskParams::default()
            },
            process: Process(Arc::new(AtomicI32::new(-1))),
            thread: crate::ThreadState::new(2u64 << 32, task.global.platform),
        };
        let root_access = |path: &str, mode: AccessFlags| root.sys_access(path, mode);
        let (r, w, x) = (AccessFlags::R_OK, AccessFlags::W_OK, AccessFlags::X_OK);
        assert_eq!(root_access("/locked", r | w | x), Ok(()));
        assert_eq!(root_access("/secret", r | w), Ok(()));
        assert_eq!(root_access("/secret", x), Err(Errno::EPERM));
        assert_eq!(root_access("/secret", r | x), Err(Errno::EPERM));
        assert_eq!(
            root_access("/secret", AccessFlags::_EXECUTE_OK),
            Err(Errno::EPERM)
        );
        assert_eq!(
            root_access("/locked", AccessFlags::_READ_OK | AccessFlags::_WRITE_OK),
            Ok(())
        );
        assert_eq!(root_access("/group-only", x), Err(Errno::EPERM));
        assert_eq!(root_access("/script", x), Ok(()));
        // A device is not a regular file, so root may execute it without an x bit.
        assert_eq!(root_access("/dev/null", x), Ok(()));
    }
}
