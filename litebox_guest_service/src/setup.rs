// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! A container's setup, as `runc init`: the container's init process, the guest service execed in
//! its namespaces (see `process::create_entry`), makes its root and opens its terminal, waits for
//! its start, then execs the container's program. Execed, it may allocate, as the forked child may
//! not.

use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, FromRawFd as _, RawFd};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};

use litebox_guest_service_protocol::guest_service::Process;
use protobuf::Message as _;

use crate::process;

/// The command-line argument that selects this mode.
pub const MODE: &CStr = c"init";
/// The socket to the guest service.
pub const CONTROL: RawFd = 3;

/// What the guest service sends first: each field's length, 4 bytes little-endian, then its bytes.
pub struct Spec {
    pub process: Process,
    /// The mount to make the root, or the mount point for `image`.
    pub root: String,
    pub image: Option<String>,
    /// The directories to bind into `image`'s root, then their paths in it, parents first.
    pub volumes: Vec<(String, String)>,
}

/// More than a ttrpc request holds.
const MAX_FIELD: usize = 16 << 20;

impl Spec {
    pub fn encode(&self) -> protobuf::Result<Vec<u8>> {
        let process = self.process.write_to_bytes()?;
        let image = self.image.as_deref().unwrap_or_default().as_bytes();
        // Paths hold no NUL.
        let volumes: Vec<u8> = (self.volumes.iter())
            .flat_map(|(source, destination)| [source, destination])
            .flat_map(|path| path.bytes().chain([0]))
            .collect();
        let mut encoded = Vec::new();
        for field in [&process[..], self.root.as_bytes(), image, &volumes] {
            let length = u32::try_from(field.len()).unwrap_or(u32::MAX);
            encoded.extend_from_slice(&length.to_le_bytes());
            encoded.extend_from_slice(field);
        }
        Ok(encoded)
    }

    fn read(mut socket: &UnixStream) -> io::Result<Self> {
        let mut field = || -> io::Result<Vec<u8>> {
            let mut length = [0; 4];
            socket.read_exact(&mut length)?;
            let length = usize::try_from(u32::from_le_bytes(length)).unwrap_or(usize::MAX);
            if length > MAX_FIELD {
                return Err(invalid("an oversized setup"));
            }
            let mut bytes = vec![0; length];
            socket.read_exact(&mut bytes)?;
            Ok(bytes)
        };
        let text = |bytes: Vec<u8>| String::from_utf8(bytes).map_err(|_| invalid("not UTF-8"));
        let process = Process::parse_from_bytes(&field()?).map_err(io::Error::other)?;
        let root = text(field()?)?;
        let image = Some(text(field()?)?).filter(|image| !image.is_empty());
        let paths = text(field()?)?;
        let mut paths = paths.split_terminator('\0').map(str::to_owned);
        let mut volumes = Vec::new();
        while let Some(source) = paths.next() {
            let destination = paths
                .next()
                .ok_or_else(|| invalid("a volume without a path"))?;
            volumes.push((source, destination));
        }
        Ok(Self {
            process,
            root,
            image,
            volumes,
        })
    }
}

pub fn run() -> ! {
    // SAFETY: the guest service passed this socket at this descriptor, which nothing else owns.
    let control = unsafe { UnixStream::from_raw_fd(CONTROL) };
    // Its end at `execve` tells the guest service that the program runs.
    // SAFETY: F_SETFD takes only integers.
    unsafe { libc::fcntl(CONTROL, libc::F_SETFD, libc::FD_CLOEXEC) };
    let arguments =
        Spec::read(&control).unwrap_or_else(|error| fail(&control, process::SETUP, &error));
    let manager = setup(&arguments).unwrap_or_else(|(stage, error)| fail(&control, stage, &error));
    let fd = manager.as_ref().map(|(manager, _)| manager.as_raw_fd());
    process::send_ready(control.as_raw_fd(), fd)
        .unwrap_or_else(|error| fail(&control, process::WAIT, &error));
    // The guest service has its own copy of the manager.
    let terminal = manager.map(|(_, name)| name);
    let mut go = [0];
    match (&control).read(&mut go) {
        Ok(1) => {}
        // The guest service removed the container, or ended.
        Ok(_) => std::process::exit(127),
        Err(error) => fail(&control, process::WAIT, &error),
    }
    let error = process::run_program(&arguments.process, terminal.as_deref(), control.as_raw_fd());
    fail(&control, process::EXECVE, &error)
}

fn fail(control: &UnixStream, stage: u8, error: &io::Error) -> ! {
    let errno = error.raw_os_error().unwrap_or(libc::EIO).to_ne_bytes();
    let mut report = vec![stage];
    report.extend_from_slice(&errno);
    report.extend(
        error
            .to_string()
            .bytes()
            .take(process::MAX_REPORT - report.len()),
    );
    let _ = (&*control).write_all(&report);
    std::process::exit(127)
}

type Failure = (u8, io::Error);

/// Returns the terminal's manager and subsidiary's name, if any.
fn setup(arguments: &Spec) -> Result<Option<(File, CString)>, Failure> {
    let at = |stage| move |error| (stage, error);
    // As runc does, out of the guest service's session even without a terminal.
    // SAFETY: setsid takes nothing.
    if unsafe { libc::setsid() } < 0 {
        return Err((0, io::Error::last_os_error()));
    }
    mount(None, "/", None, libc::MS_REC | libc::MS_PRIVATE).map_err(at(process::PRIVATE))?;
    let root = Path::new(&arguments.root);
    if let Some(image) = &arguments.image {
        // TODO: on the VM, a tmpfs's files cannot be mapped shared until the VM supports shared
        // file mappings and its broker registers `ComposerBuilder::runtime_shared_memory`, as the
        // userland broker does.
        mount(None, &arguments.root, Some("tmpfs"), 0).map_err(at(process::MOUNT))?;
        unpack(Path::new(image), root).map_err(at(process::UNPACK))?;
        for (source, destination) in &arguments.volumes {
            let target = format!("{}{destination}", arguments.root);
            mount(Some(source), &target, None, libc::MS_BIND).map_err(at(process::VOLUME))?;
        }
    }
    mount(Some(&arguments.root), "/", None, libc::MS_MOVE).map_err(at(process::ROOT))?;
    if !arguments.process.terminal {
        return Ok(None);
    }
    let process = &arguments.process;
    process::new_terminal(process.rows, process.columns)
        .map(Some)
        .map_err(at(process::TERMINAL))
}

fn mount(
    source: Option<&str>,
    target: &str,
    kind: Option<&str>,
    flags: libc::c_ulong,
) -> io::Result<()> {
    let cstring = |value: &str| CString::new(value).map_err(io::Error::other);
    let source = source.map(cstring).transpose()?;
    let target = cstring(target)?;
    let kind = kind.map(cstring).transpose()?;
    let pointer = |value: &Option<CString>| value.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
    // SAFETY: the strings are NUL-terminated and outlive the call; no data is passed.
    let mounted = unsafe {
        libc::mount(
            pointer(&source),
            target.as_ptr(),
            pointer(&kind),
            flags,
            std::ptr::null(),
        )
    };
    if mounted < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// As `tar::Archive::unpack`, but with the root's mode, which it skips, and hard links as copies
/// of their targets' entries, as LiteBox has none. Entries stay inside `root` (`unpack_in`), as
/// with containerd's unpacking: the image's contents are the client's and host's to vouch for. As
/// with a pod archive (see `TarRo`), each path is archived once, a hard link names an earlier
/// entry, and entries other than files, directories, symlinks and hard links are skipped.
fn unpack(image: &Path, root: &Path) -> io::Result<()> {
    let open = || -> io::Result<tar::Archive<File>> {
        let mut archive = tar::Archive::new(File::open(image)?);
        archive.set_preserve_permissions(true);
        Ok(archive)
    };
    let mut archive = open()?;
    let mut root_mode = None;
    // Last, so that their modes keep out none of their entries.
    let mut directories = Vec::new();
    // Each hard link's target, the entry it names, through other links.
    let mut targets = HashMap::<PathBuf, PathBuf>::new();
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = normal(&entry.path()?);
        let kind = entry.header().entry_type();
        if path.as_os_str().is_empty() {
            if kind.is_dir() {
                root_mode = Some(entry.header().mode()?);
            }
            continue;
        }
        match kind {
            tar::EntryType::Directory => directories.push(entry),
            tar::EntryType::Link => {
                let target = entry
                    .link_name()?
                    .ok_or_else(|| invalid("a link without a target"))?;
                let target = normal(&target);
                let target = targets.get(&target).cloned().unwrap_or(target);
                targets.insert(path, target);
            }
            tar::EntryType::Regular | tar::EntryType::Continuous | tar::EntryType::Symlink => {
                entry.unpack_in(root)?;
            }
            _ => {}
        }
    }
    if !targets.is_empty() {
        copy_links(&File::open(image)?, root, &targets)?;
    }
    directories.sort_by_key(|directory| {
        let path = directory.path_bytes();
        std::cmp::Reverse(
            normal(Path::new(std::ffi::OsStr::from_bytes(&path)))
                .components()
                .count(),
        )
    });
    for mut directory in directories {
        directory.unpack_in(root)?;
    }
    // Where the broker mounts its own (see `move_mount`), which an image may lack.
    for (name, mode) in [("proc", 0o555), ("dev", 0o755)] {
        match std::fs::DirBuilder::new()
            .mode(mode)
            .create(root.join(name))
        {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            created => created?,
        }
    }
    // As the containerd shim gives a pod archive's root without an entry.
    let mode = root_mode.unwrap_or(0o755);
    std::fs::set_permissions(root, std::fs::Permissions::from_mode(mode))
}

/// The largest entry that hard links name whose data `copy_links` reads once, for all of them.
const MAX_HELD_LINK_DATA: u64 = 8 << 20;

/// Unpacks each entry of `archive` that hard links name, by `targets`, at their paths: from its
/// own header, so that neither their modes nor their kinds matter, with its times as `tar`'s
/// unpacking sets them, and its data read from the archive `data` at its offsets, once if small (see
/// [`MAX_HELD_LINK_DATA`]), else as each copy is written. As `unpack`, skips other kinds than files
/// and symlinks.
fn copy_links(data: &File, root: &Path, targets: &HashMap<PathBuf, PathBuf>) -> io::Result<()> {
    use std::os::unix::fs::{FileExt as _, OpenOptionsExt as _};

    let mut links = HashMap::<&Path, Vec<&Path>>::new();
    for (link, target) in targets {
        links.entry(target).or_default().push(link);
    }
    let root = root.canonicalize()?;
    // Positional reads leave the scan's offset where it is.
    let mut archive = tar::Archive::new(data);
    // Over the payloads it does not need.
    for entry in archive.entries_with_seek()? {
        let entry = entry?;
        let Some(paths) = links.remove(normal(&entry.path()?).as_path()) else {
            continue;
        };
        let header = entry.header();
        let kind = header.entry_type();
        // As `tar`'s unpacking, a file without one has the default, as the umask leaves it.
        let mode = header.mode().ok();
        let time = modified_time(header);
        let target = entry.link_name()?.map(Cow::into_owned);
        let (start, size) = (entry.raw_file_position(), entry.size());
        let held = if size <= MAX_HELD_LINK_DATA
            && matches!(kind, tar::EntryType::Regular | tar::EntryType::Continuous)
        {
            let mut held = vec![0; usize::try_from(size).map_err(io::Error::other)?];
            data.read_exact_at(&mut held, start)?;
            Some(held)
        } else {
            None
        };
        for path in paths {
            let Some(at) = inside(&root, path)? else {
                continue;
            };
            match kind {
                tar::EntryType::Regular | tar::EntryType::Continuous => {
                    let mut file = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(if mode.is_some() { 0o600 } else { 0o666 })
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&at)?;
                    if let Some(held) = &held {
                        file.write_all(held)?;
                    } else {
                        let mut buffer = vec![0; 1 << 16];
                        let mut offset = 0;
                        while offset < size {
                            let length = usize::try_from((size - offset).min(1 << 16))
                                .map_err(io::Error::other)?;
                            data.read_exact_at(&mut buffer[..length], start + offset)?;
                            file.write_all(&buffer[..length])?;
                            offset += length as u64;
                        }
                    }
                    if let Some(time) = time {
                        filetime::set_file_handle_times(&file, Some(time), Some(time))?;
                    }
                    if let Some(mode) = mode {
                        file.set_permissions(std::fs::Permissions::from_mode(mode))?;
                    }
                }
                tar::EntryType::Symlink => {
                    let target = target
                        .as_deref()
                        .ok_or_else(|| invalid("a symlink without a target"))?;
                    std::os::unix::fs::symlink(target, &at)?;
                    if let Some(time) = time {
                        filetime::set_symlink_file_times(&at, time, time)?;
                    }
                }
                _ => {}
            }
        }
    }
    match links.into_keys().next() {
        Some(target) => Err(invalid(&format!(
            "a link to {}, which is not before it",
            target.display()
        ))),
        None => Ok(()),
    }
}

/// As `tar`'s unpacking reads it: none if unreadable (the containerd shim writes none), 1 for 0,
/// and signed, as a GNU header holds one before the epoch.
fn modified_time(header: &tar::Header) -> Option<filetime::FileTime> {
    let seconds = header.mtime().ok()?;
    let seconds = if seconds == 0 { 1 } else { seconds }.cast_signed();
    Some(filetime::FileTime::from_unix_time(seconds, 0))
}

/// Where the relative `path` goes in `root`, canonical, as `tar::Entry::unpack_in` places an
/// entry: `None` if `path` leaves `root`. Each missing parent directory is made once its own
/// parent resolves inside `root`; fails if one does not.
fn inside(root: &Path, path: &Path) -> io::Result<Option<PathBuf>> {
    if path.as_os_str().is_empty()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Ok(None);
    }
    let at = root.join(path);
    let parent = at.parent().unwrap_or(root);
    let check = |directory: &Path| {
        if directory.canonicalize()?.starts_with(root) {
            Ok(())
        } else {
            Err(invalid(&format!(
                "{} is outside the root",
                directory.display()
            )))
        }
    };
    let missing: Vec<&Path> = (parent.ancestors())
        .take_while(|directory| directory.symlink_metadata().is_err())
        .collect();
    for directory in missing.into_iter().rev() {
        check(directory.parent().unwrap_or(root))?;
        match std::fs::create_dir(directory) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            created => created?,
        }
    }
    check(parent)?;
    Ok(Some(at))
}

/// `path` without `.`: an archive's entries may spell it `./`.
fn normal(path: &Path) -> PathBuf {
    path.components()
        .filter(|component| *component != Component::CurDir)
        .collect()
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

    use tar::{Builder, EntryType, Header};

    use super::unpack;

    #[test]
    fn an_image_unpacks_with_its_modes_and_hard_links_copied() {
        // Each link is a copy of its target's entry, whichever its mode or kind.
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let mut builder = Builder::new(std::fs::File::create(&image).unwrap());
        let mut append = |path: &str, kind, mode, link: Option<&str>, data: &[u8]| {
            let mut header = Header::new_gnu();
            header.set_path(path).unwrap();
            header.set_entry_type(kind);
            header.set_mode(mode);
            header.set_size(data.len() as u64);
            if let Some(link) = link {
                header.set_link_name(link).unwrap();
            }
            header.set_cksum();
            builder.append(&header, data).unwrap();
        };
        append("./", EntryType::Directory, 0o750, None, b"");
        // Written to before its mode closes it.
        append("bin/", EntryType::Directory, 0o555, None, b"");
        append("bin/empty/", EntryType::Directory, 0o755, None, b"");
        append("bin/tool", EntryType::Regular, 0o755, None, b"tool");
        // Its target's mode, not its own.
        append("bin/again", EntryType::Link, 0o644, Some("bin/tool"), b"");
        append(
            "./bin/twice",
            EntryType::Link,
            0o644,
            Some("bin/again"),
            b"",
        );
        append("secret", EntryType::Regular, 0, None, b"secret");
        append("secret-link", EntryType::Link, 0o644, Some("./secret"), b"");
        append("bin/sh", EntryType::Symlink, 0o777, Some("tool"), b"");
        append("bin/sh-link", EntryType::Link, 0o644, Some("bin/sh"), b"");
        append("fifo", EntryType::Fifo, 0o644, None, b"");
        builder.into_inner().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        unpack(&image, &root).unwrap();
        let status = |path: &str| std::fs::metadata(root.join(path)).unwrap();
        let mode = |path: &str| status(path).mode() & 0o7777;
        assert_eq!(
            [
                mode(""),
                mode("bin"),
                mode("bin/again"),
                mode("proc"),
                mode("dev")
            ],
            [0o750, 0o555, 0o755, 0o555, 0o755]
        );
        assert_eq!(std::fs::read(root.join("bin/again")).unwrap(), b"tool");
        assert_eq!(std::fs::read(root.join("bin/twice")).unwrap(), b"tool");
        assert_ne!(status("bin/tool").ino(), status("bin/again").ino());
        assert_eq!(mode("secret-link"), 0);
        assert!(!root.join("fifo").exists());
        assert_eq!(
            std::fs::read_link(root.join("bin/sh-link")).unwrap(),
            std::path::Path::new("tool")
        );
        std::fs::set_permissions(root.join("bin"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// No directory is made where a link's parent resolves outside the root.
    #[test]
    fn a_link_below_a_symlink_out_of_the_root_makes_nothing_there() {
        let dir = tempfile::tempdir().unwrap();
        let outside = dir.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let image = dir.path().join("image.tar");
        let mut builder = Builder::new(std::fs::File::create(&image).unwrap());
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(4);
        builder
            .append_data(&mut header, "tool", b"tool".as_slice())
            .unwrap();
        let mut symlink = Header::new_gnu();
        symlink.set_entry_type(EntryType::Symlink);
        symlink.set_size(0);
        builder.append_link(&mut symlink, "out", &outside).unwrap();
        let mut link = Header::new_gnu();
        link.set_entry_type(EntryType::Link);
        link.set_size(0);
        builder
            .append_link(&mut link, "out/sub/alias", "tool")
            .unwrap();
        builder.into_inner().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        assert!(unpack(&image, &root).is_err());
        assert!(!outside.join("sub").exists());
    }

    /// A link to an entry too large to hold is copied from the archive as it is written.
    #[test]
    fn a_link_to_a_large_file_is_copied_from_the_archive() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let mut builder = Builder::new(std::fs::File::create(&image).unwrap());
        let size = usize::try_from(super::MAX_HELD_LINK_DATA).unwrap() + 1;
        let data: Vec<u8> = (0..size)
            .map(|at| u8::try_from(at % 251).unwrap())
            .collect();
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o644);
        header.set_size(data.len() as u64);
        builder
            .append_data(&mut header, "big", data.as_slice())
            .unwrap();
        let mut link = Header::new_gnu();
        link.set_entry_type(EntryType::Link);
        link.set_size(0);
        builder.append_link(&mut link, "alias", "big").unwrap();
        builder.into_inner().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        unpack(&image, &root).unwrap();
        assert!(std::fs::read(root.join("alias")).unwrap() == data);
    }

    /// A short link to an entry whose long path needs ustar's prefix lands at its own path.
    #[test]
    fn a_short_link_to_a_long_path_unpacks_at_its_own_path() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let mut builder = Builder::new(std::fs::File::create(&image).unwrap());
        let long = format!("{}/tool", "d".repeat(120));
        let mut header = Header::new_ustar();
        header.set_path(&long).unwrap();
        header.set_entry_type(EntryType::Regular);
        header.set_mode(0o755);
        header.set_size(4);
        // As the containerd shim writes it, without a modification time.
        header.as_old_mut().mtime = [0; 12];
        header.set_cksum();
        builder.append(&header, b"tool".as_slice()).unwrap();
        let mut link = Header::new_gnu();
        link.set_entry_type(EntryType::Link);
        link.set_mode(0o644);
        link.set_size(0);
        builder.append_link(&mut link, "ztool", &long).unwrap();
        builder.into_inner().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        unpack(&image, &root).unwrap();
        assert_eq!(std::fs::read(root.join("ztool")).unwrap(), b"tool");
        assert!(!root.join("d".repeat(120)).join("ztool").exists());
    }
}
