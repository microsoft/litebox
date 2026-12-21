// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Repackages an image for the broker, assigning ownership to the fixed guest user ([`GUEST_ID`])
//! for now.
//! The image is a tar archive or, on Unix, a directory.

#[cfg(unix)]
mod directory;
mod host;

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{self, BufWriter, Read, Write};
use std::net::{IpAddr, SocketAddrV4};
use std::path::{Path, PathBuf};

use litebox_broker_core::socket::{
    GUEST_IPV4_ADDRESS, HOST_GATEWAY_IPV4_ADDRESS, SocketAddressing,
};
use tar_core::EntryType;
use tar_core::builder::{EntryBuilder, ExtensionMode, HeaderBuilder};

#[cfg(unix)]
use self::directory::Directory;
use crate::spec::{Bind, NetworkMode, SERVED_PATHS};
use crate::{Result, internal, invalid, unsupported};

/// The guest user and group, guest root, which own everything in the archive. The guest service
/// runs as guest root to create the containers' namespaces, and so, until it can switch to the OCI
/// user, does every container process (see [`crate::spec::process`]).
// XXX: temporary for container processes, until LiteBox supports `setuid`: the archive should then
// keep the image's owners, and the guest service, which stays root for the namespaces, switch each
// container's init and exec processes to the OCI user before `execve`; their children inherit it.
pub const GUEST_ID: u16 = 0;

/// A directory's mode in the archive, from the image's `mode`.
// XXX: `| 0o700` works around [`GUEST_ID`]'s ownership for now: LiteBox holds root to the owner
// bits, which Linux does not, so the owner, guest root, could not traverse what RHEL-family images
// ship as `/root` 0550 or `/usr/bin` 0555. It goes with `GUEST_ID`.
fn directory_mode(mode: u32) -> u32 {
    (mode & 0o777) | 0o700
}
/// Where the archive holds the guest service, the broker's root process, outside the container's
/// root file system.
pub const GUEST_SERVICE_PATH: &str = "/.litebox/guest-service";
/// A directory the shim creates, with the mode runc's `MkdirAll` gives it.
const NEW_DIRECTORY: Node = Node::Directory { mode: 0o755 };
/// Bounds the symlinks followed while resolving one path, as Linux does.
const MAX_SYMLINKS: usize = 40;
/// Caps open directories during traversal and parent paths created per tar entry.
const MAX_IMAGE_DEPTH: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Node {
    Directory { mode: u32 },
    File { source: Source, mode: u32 },
    Symlink(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    /// The file at this path in the image.
    #[cfg(unix)]
    Image(String),
    Archive {
        offset: u64,
        size: u64,
    },
    /// A host file, the operator's: a bind source or the guest service.
    Host(PathBuf),
    Data(Vec<u8>),
}

/// A file's content, opened to archive it (see `RootFs::open`).
struct Opened<'a> {
    content: Box<dyn Read + 'a>,
    size: u64,
    /// A directory image's file with other names: its identity, and the file again, which keeps
    /// its inode from naming another while it is held.
    linked: Option<(Payload, File)>,
}

/// What names a file's content, which an archive holds once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Payload {
    /// At this offset of an archive image.
    Archive(u64),
    /// A directory image's file with other names, by host device and inode, as opened.
    #[cfg(unix)]
    Image(u64, u64),
}

#[derive(Debug)]
enum Image {
    #[cfg(unix)]
    Directory(Directory),
    Archive(File),
}

/// The container's root file system, by path relative to its `/`.
#[derive(Debug)]
pub struct RootFs {
    nodes: BTreeMap<String, Node>,
    /// The image's root directory, or a new one's if the image has no entry for it.
    root: Node,
    image: Image,
    /// The host's guest service, which the archive holds beside the container's root.
    guest_service: PathBuf,
    /// The directory binds, which the broker serves (`--mount-ro`, or `--mount` for writable ones),
    /// at their resolved destinations: relative to `/` while `build` runs, absolute once it
    /// returns.
    pub binds: Vec<Bind>,
    /// The init process's working directory, resolved as runc resolves it.
    pub cwd: String,
    /// The guest's `/etc/passwd`, for `HOME`.
    pub passwd: Vec<u8>,
}

/// `parent/name`, relative.
fn join(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn is_at_or_below(path: &str, base: &str) -> bool {
    path.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Whether a bind's `source` is a directory, as [`RootFs::build`] takes it.
#[cfg(windows)]
pub fn is_directory(source: &Path) -> bool {
    host::metadata(source).is_ok_and(|metadata| metadata.is_dir())
}

/// Fails unless the guest finds a bind at `below` its directory bind of source `source` as the
/// shim does: neither through a symlink, which the guest resolves, nor below a file.
pub fn check_below(source: &Path, below: &str, at: &str) -> Result<()> {
    let mut path = source.to_owned();
    for component in components(below) {
        path.push(component);
        match std::fs::symlink_metadata(&path) {
            // The mount makes its mount point.
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(invalid(format!(
                    "cannot inspect {} for the bind at {at}: {error}",
                    path.display()
                )));
            }
            Ok(metadata) if metadata.is_symlink() => {
                return Err(unsupported(format!(
                    "the bind at {at} is below the symlink {}, in a directory bind, which is not \
                     supported yet",
                    path.display()
                )));
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(invalid(format!(
                    "the bind at {at} lies at or below {}, which is no directory",
                    path.display()
                )));
            }
            Ok(_) => {}
        }
    }
    Ok(())
}

/// Whether [`RootFs::build`] takes writable directory binds.
#[derive(Clone, Copy, Debug)]
pub enum WritableBinds {
    /// Refused, with why and any remedy, before the host changes.
    Refused(&'static str),
    /// Taken; what the shim makes in them is the broker's user's, `(uid, gid)`, if not the
    /// daemon's.
    #[cfg_attr(
        all(windows, not(test)),
        expect(dead_code, reason = "Windows refuses writable directory binds")
    )]
    Taken(Option<(u32, u32)>),
}

impl WritableBinds {
    fn owner(self) -> Option<(u32, u32)> {
        match self {
            Self::Taken(owner) => owner,
            Self::Refused(_) => None,
        }
    }
}

/// Creates the missing directories of `below` in `source`, a writable bind's, as runc makes a mount
/// point or working directory there: mode 0755 under the shim's umask, `owner`'s but for a group a
/// set-group-ID parent passes down. A shared volume can change meanwhile, so this walks from held
/// directories, with search permission alone and following no symlink, and removes a directory it
/// cannot give to `owner`.
#[cfg(target_os = "linux")]
fn create_below(source: &Path, below: &str, at: &str, owner: Option<(u32, u32)>) -> Result<()> {
    use rustix::fs::{AtFlags, CWD, Gid, Mode, OFlags, Uid};
    let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut dir = rustix::fs::openat(
        CWD,
        source,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|error| {
        internal(format!(
            "cannot open {} for {at}: {error}",
            source.display()
        ))
    })?;
    let mut path = source.to_owned();
    for component in components(below) {
        path.push(component);
        let failed = |what: &str, error: rustix::io::Errno| {
            internal(format!(
                "cannot {what} {} for {at}: {error}",
                path.display()
            ))
        };
        let opened = match rustix::fs::openat(&dir, component, flags, Mode::empty()) {
            Err(rustix::io::Errno::NOENT) => None,
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                // For `check_below`'s diagnostic.
                return check_below(source, below, at).and(Err(invalid(format!(
                    "{} for {at} is no directory",
                    path.display()
                ))));
            }
            opened => Some(opened.map_err(|error| failed("open", error))?),
        };
        dir = if let Some(opened) = opened {
            opened
        } else {
            rustix::fs::mkdirat(&dir, component, Mode::from_raw_mode(0o755))
                .map_err(|error| failed("create", error))?;
            let made = rustix::fs::openat(&dir, component, flags, Mode::empty())
                .map_err(|error| failed("open", error))?;
            if let Some((uid, gid)) = owner {
                let inherited = rustix::fs::fstat(&made).map(|stat| stat.st_mode & 0o2000 != 0);
                let given = inherited.and_then(|inherited| {
                    let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
                    let group = (!inherited).then_some(gid);
                    rustix::fs::chownat(&made, "", Some(uid), group, AtFlags::EMPTY_PATH)
                });
                if let Err(error) = given {
                    let _ = rustix::fs::unlinkat(&dir, component, AtFlags::REMOVEDIR);
                    return Err(failed("give the broker's user", error));
                }
            }
            made
        };
    }
    Ok(())
}

/// Writable directory binds are Linux's only (see [`WritableBinds`]).
#[cfg(not(target_os = "linux"))]
fn create_below(_: &Path, _: &str, at: &str, _: Option<(u32, u32)>) -> Result<()> {
    Err(unsupported(format!(
        "the writable directory bind at {at}: no directory is made"
    )))
}

fn components(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/')
        .filter(|component| !component.is_empty() && *component != ".")
}

fn check_depth(path: &str) -> Result<()> {
    if components(path).count() > MAX_IMAGE_DEPTH {
        return Err(unsupported(format!(
            "the image's directories are nested deeper than {MAX_IMAGE_DEPTH} levels"
        )));
    }
    Ok(())
}

/// Also returns the mode of the image's root, if it has one.
fn open_image(path: &Path, nodes: &mut BTreeMap<String, Node>) -> Result<(Image, Option<u32>)> {
    let failed =
        |error: io::Error| internal(format!("cannot read the image {}: {error}", path.display()));
    let image = host::open(path).map_err(failed)?;
    let metadata = image.metadata().map_err(failed)?;
    if metadata.is_dir() {
        #[cfg(unix)]
        return Directory::scan(image, nodes)
            .map(|(directory, mode)| (Image::Directory(directory), Some(mode)));
        #[cfg(windows)]
        return Err(unsupported(format!(
            "the image {} is a directory, whose files lost their Linux modes and symlinks on \
             Windows: use a tar archive of the image instead",
            path.display()
        )));
    }
    if !metadata.is_file() {
        return Err(failed(io::Error::other("not a regular file")));
    }
    let root = scan_archive(nodes, &image)?;
    Ok((Image::Archive(image), root))
}

fn unreadable(error: impl std::fmt::Display) -> crate::ttrpc::Error {
    internal(format!("cannot read the image's archive: {error}"))
}

/// Does not follow symlink parents or resolve forward hard links.
fn scan_archive(nodes: &mut BTreeMap<String, Node>, archive: &File) -> Result<Option<u32>> {
    // The tar crate ends quietly where a truncated archive ends.
    let length = archive.metadata().map_err(unreadable)?.len();
    let mut entries = tar::Archive::new(archive);
    let mut root = None;
    for entry in entries.entries_with_seek().map_err(unreadable)? {
        add(nodes, &mut root, &entry.map_err(unreadable)?, length)?;
    }
    Ok(root)
}

fn add(
    nodes: &mut BTreeMap<String, Node>,
    root: &mut Option<u32>,
    entry: &tar::Entry<'_, impl Read>,
    length: u64,
) -> Result<()> {
    let raw = entry.path_bytes();
    // The broker reads a ustar field up to its first NUL, which a PAX record's path may hold.
    let path = std::str::from_utf8(&raw)
        .ok()
        .filter(|path| !path.contains('\0'));
    let Some(path) = path.and_then(normalize) else {
        let raw = String::from_utf8_lossy(&raw);
        log::warn!(
            "left {raw:?} out of the root archive: it is not UTF-8, holds a NUL, or leaves the root"
        );
        return Ok(());
    };
    let header = entry.header();
    let mode = || -> Result<u32> { Ok(header.mode().map_err(unreadable)? & 0o777) };
    let Some(top) = components(&path).next() else {
        if header.entry_type().is_dir() {
            *root = Some(directory_mode(mode()?));
        }
        return Ok(());
    };
    if SERVED_PATHS.iter().any(|served| served[1..] == *top) {
        nodes.insert(top.to_owned(), NEW_DIRECTORY);
        return Ok(());
    }
    let directory = if header.entry_type().is_dir() {
        path.as_str()
    } else {
        parent(&path)
    };
    check_depth(directory)?;
    let mode = mode()?;
    let link_name = || {
        let name = entry.link_name_bytes()?.into_owned();
        String::from_utf8(name)
            .ok()
            .filter(|name| !name.contains('\0'))
    };
    let node = match header.entry_type() {
        tar::EntryType::Directory => Ok(Node::Directory {
            mode: directory_mode(mode),
        }),
        tar::EntryType::Regular | tar::EntryType::Continuous => {
            let (offset, size) = (entry.raw_file_position(), entry.size());
            // A PAX header sets `size` to any `u64`.
            if offset.checked_add(size).is_none_or(|end| end > length) {
                return Err(unreadable("it is truncated"));
            }
            let source = Source::Archive { offset, size };
            Ok(Node::File { source, mode })
        }
        tar::EntryType::Symlink => link_name()
            .map(Node::Symlink)
            .ok_or_else(|| "its target is not UTF-8, or holds a NUL".to_owned()),
        tar::EntryType::Link => link_name()
            .as_deref()
            .and_then(normalize)
            .and_then(|target| nodes.get(&target))
            .filter(|node| matches!(node, Node::File { .. } | Node::Symlink(_)))
            .cloned()
            .ok_or_else(|| "it links to no earlier file".to_owned()),
        tar::EntryType::XGlobalHeader => return Ok(()),
        other => Err(format!("it is a {other:?} entry")),
    };
    match node {
        Ok(node) if create_parents(nodes, &path) => {
            let replaces_directory = matches!(nodes.get(&path), Some(Node::Directory { .. }));
            if replaces_directory && !matches!(node, Node::Directory { .. }) {
                nodes.retain(|key, _| !is_at_or_below(key, &path));
            }
            nodes.insert(path, node);
        }
        Ok(_) => {}
        Err(why) => {
            // Unsupported entries still shadow earlier entries.
            log::warn!("left {path:?} out of the root archive: {why}");
            nodes.retain(|key, _| !is_at_or_below(key, &path));
        }
    }
    Ok(())
}

fn create_parents(nodes: &mut BTreeMap<String, Node>, path: &str) -> bool {
    let mut directory = String::new();
    for component in components(parent(path)) {
        directory = join(&directory, component);
        if !matches!(
            nodes.entry(directory.clone()).or_insert(NEW_DIRECTORY),
            Node::Directory { .. }
        ) {
            log::warn!("left {path:?} out of the root archive: {directory:?} is no directory");
            return false;
        }
    }
    true
}

fn normalize(path: &str) -> Option<String> {
    let mut normalized: Vec<&str> = Vec::new();
    for component in components(path) {
        if component == ".." {
            return None;
        }
        normalized.push(component);
    }
    Some(normalized.join("/"))
}

struct Slice<'file> {
    file: &'file File,
    offset: u64,
    left: u64,
}

impl Read for Slice<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = usize::try_from(self.left).map_or(buffer.len(), |left| left.min(buffer.len()));
        if length == 0 {
            return Ok(0);
        }
        let read = host::read_at(self.file, &mut buffer[..length], self.offset)?;
        self.offset += read as u64;
        self.left -= read as u64;
        Ok(read)
    }
}

impl RootFs {
    /// `cwd` is created as runc creates it. `writable` takes or refuses writable directory binds,
    /// refused ones before the host changes. `dns` gives the guest's `/etc/resolv.conf` unless a
    /// bind supplies one, when it is not looked up (see [`Dns::resolv_conf`]); a file bound there is
    /// rewritten (see [`rewrite_resolv_conf`]). Both keep only the nameservers that guests reach
    /// in `network_mode` (see [`reachable`]).
    pub fn build(
        image: &Path,
        guest_service: &Path,
        binds: &[Bind],
        cwd: &str,
        dns: &impl DnsSource,
        network_mode: NetworkMode,
        writable: WritableBinds,
    ) -> Result<Self> {
        let mut nodes = BTreeMap::new();
        let (image, root) = open_image(image, &mut nodes)?;
        let mut fs = Self {
            nodes,
            root: root.map_or(NEW_DIRECTORY, |mode| Node::Directory { mode }),
            image,
            guest_service: guest_service.to_owned(),
            binds: Vec::new(),
            cwd: String::new(),
            passwd: Vec::new(),
        };
        let mut bound = Vec::with_capacity(binds.len());
        for bind in binds {
            bound.push(fs.bind(bind, network_mode, writable)?);
        }
        fs.set_resolv_conf(&bound, dns, network_mode)?;
        fs.cwd = fs.resolve(cwd, true)?;
        let covering = (fs.binds.iter())
            .filter(|bind| is_at_or_below(&fs.cwd, &bind.destination))
            .max_by_key(|bind| bind.destination.len());
        let created = match covering {
            None => fs.create_directories(&fs.cwd.clone()),
            Some(bind) if !bind.read_only => {
                let below = fs.cwd[bind.destination.len()..].trim_start_matches('/');
                create_below(&bind.source, below, cwd, writable.owner())
            }
            Some(_) => Ok(()),
        };
        if let Err(error) = created {
            log::warn!("cannot create the working directory: {error:?}");
        }
        fs.passwd = fs.read_passwd();
        fs.cwd.insert(0, '/');
        for bind in &mut fs.binds {
            bind.destination.insert(0, '/');
        }
        Ok(fs)
    }

    /// The content of `/etc/passwd`, if it is a file.
    fn read_passwd(&self) -> Vec<u8> {
        let mut passwd = Vec::new();
        if let Ok(path) = self.resolve("/etc/passwd", true)
            && let Some(Node::File { source, .. }) = self.nodes.get(&path)
            && let Ok(Opened {
                content: mut file, ..
            }) = self.open(source, false)
        {
            let _ = file.read_to_end(&mut passwd);
        }
        passwd
    }

    /// Resolves the guest path `path`: symlinks are followed in every component but the last (and
    /// in the last with `follow_last`), `..` is physical, and missing components stay as they are.
    /// Returns the path relative to `/`.
    fn resolve(&self, path: &str, follow_last: bool) -> Result<String> {
        let mut resolved: Vec<String> = Vec::new();
        let mut pending: Vec<String> = components(path).rev().map(str::to_owned).collect();
        let mut links = 0;
        while let Some(component) = pending.pop() {
            if component == ".." {
                // Below a directory bind, the guest takes `..` from the host's names, which the shim
                // does not resolve.
                let current = resolved.join("/");
                if (self.binds.iter()).any(|bound| {
                    is_at_or_below(&current, &bound.destination) && current != bound.destination
                }) {
                    return Err(unsupported(format!(
                        "{path:?} goes up from {:?}, in a directory bind, which is not supported yet",
                        format!("/{current}")
                    )));
                }
                resolved.pop();
                continue;
            }
            resolved.push(component);
            if let Some(Node::Symlink(target)) = self.nodes.get(&resolved.join("/"))
                && (follow_last || !pending.is_empty())
            {
                links += 1;
                if links > MAX_SYMLINKS {
                    return Err(invalid(format!("too many levels of symlinks in {path:?}")));
                }
                resolved.pop();
                if target.starts_with('/') {
                    resolved.clear();
                }
                pending.extend(components(target).rev().map(str::to_owned));
            }
        }
        Ok(resolved.join("/"))
    }

    /// Creates the missing directories of the relative path `path`, as runc does.
    fn create_directories(&mut self, path: &str) -> Result<()> {
        let mut directory = String::new();
        for component in components(path) {
            directory = join(&directory, component);
            match self.nodes.entry(directory.clone()).or_insert(NEW_DIRECTORY) {
                Node::Directory { .. } => {}
                _ => {
                    return Err(invalid(format!(
                        "{:?} is not a directory",
                        format!("/{directory}")
                    )));
                }
            }
        }
        Ok(())
    }

    fn remove_below(&mut self, path: &str) {
        self.nodes.retain(|key, _| !is_at_or_below(key, path));
    }

    /// Like a file bind, `dns`'s file replaces a symlink there, but a bind covering the path or the
    /// symlink's target wins, even over an image's directory there.
    fn set_resolv_conf(
        &mut self,
        bound: &[String],
        dns: &impl DnsSource,
        network_mode: NetworkMode,
    ) -> Result<()> {
        let target = self.resolve("/etc/resolv.conf", true);
        if (target.as_ref()).is_ok_and(|target| bound.iter().any(|at| is_at_or_below(target, at))) {
            return Ok(());
        }
        let Some(content) = dns.dns()?.and_then(|dns| dns.resolv_conf(network_mode)) else {
            return Ok(());
        };
        let path = self.resolve("/etc/resolv.conf", false)?;
        if matches!(self.nodes.get(&path), Some(Node::Directory { .. })) {
            return Err(invalid("the image's /etc/resolv.conf is a directory"));
        }
        self.create_directories(parent(&path))?;
        let source = Source::Data(content);
        self.nodes.insert(
            path,
            Node::File {
                source,
                mode: 0o644,
            },
        );
        Ok(())
    }

    /// Applies `bind`: a directory is served by the broker over what the image has there, or over
    /// an earlier directory bind's host files; a file is copied, `/etc/resolv.conf` rewritten (see
    /// [`rewrite_resolv_conf`]). As a later mount does, a bind covers the directory binds at or
    /// below it. A directory bind follows a symlink at its destination, as runc does; a file bind
    /// replaces it instead,
    /// deliberately: the image does not choose where a host file lands, and reading the old path
    /// still gives the bound content. Returns where it lands, relative to `/`.
    fn bind(
        &mut self,
        bind: &Bind,
        network_mode: NetworkMode,
        writable: WritableBinds,
    ) -> Result<String> {
        let at = &bind.destination;
        let metadata = host::metadata(&bind.source).map_err(|error| {
            invalid(format!(
                "cannot inspect the source of the bind at {at}: {error}"
            ))
        })?;
        if let WritableBinds::Refused(why) = writable
            && metadata.is_dir()
            && !bind.read_only
        {
            return Err(unsupported(format!(
                "the writable directory bind at {at} {why}"
            )));
        }
        // No path holds a NUL (see `add`), which the VM's `binds` ends its fields with.
        let resolved = self.resolve(at, metadata.is_dir())?;
        let reserved = resolved.is_empty()
            || SERVED_PATHS
                .iter()
                .any(|served| is_at_or_below(&resolved, &served[1..]));
        let enclosing = (self.binds.iter())
            .filter(|bound| {
                is_at_or_below(&resolved, &bound.destination) && bound.destination != resolved
            })
            .max_by_key(|bound| bound.destination.len());
        let why = if reserved {
            Some("is reserved")
        } else if enclosing.is_some() && !metadata.is_dir() {
            // The archive cannot place a file among a directory bind's host files.
            Some("is in a directory bind, where file binds are not supported yet")
        } else if enclosing.is_some() && cfg!(windows) {
            // Windows names are case-insensitive, unlike the broker's mount paths.
            Some("is in a directory bind, which Windows does not nest yet")
        } else {
            None
        };
        if let Some(why) = why {
            return Err(unsupported(format!(
                "the bind at {at} resolves to {:?}, which {why}",
                format!("/{resolved}")
            )));
        }
        if let Some(enclosing) = enclosing {
            let below = &resolved[enclosing.destination.len() + 1..];
            if enclosing.read_only {
                check_below(&enclosing.source, below, at)?;
            } else {
                create_below(&enclosing.source, below, at, writable.owner())?;
            }
        }
        self.binds
            .retain(|bound| !is_at_or_below(&bound.destination, &resolved));
        if metadata.is_dir() {
            self.create_directories(&resolved)?;
            self.remove_below(&resolved);
            self.nodes.insert(resolved.clone(), NEW_DIRECTORY);
            self.binds.push(Bind {
                destination: resolved.clone(),
                ..bind.clone()
            });
        } else if metadata.is_file() {
            if matches!(self.nodes.get(&resolved), Some(Node::Directory { .. })) {
                return Err(invalid(format!(
                    "the file bound at {at} would replace a directory"
                )));
            }
            self.create_directories(parent(&resolved))?;
            let resolv_conf = self.resolve("/etc/resolv.conf", false);
            let source = if resolv_conf.is_ok_and(|path| path == resolved) {
                let mut content = Vec::new();
                host::open(&bind.source)
                    .and_then(|mut file| file.read_to_end(&mut content))
                    .map_err(|error| {
                        internal(format!("cannot read {}: {error}", bind.source.display()))
                    })?;
                let fallback = || {
                    if cfg!(target_os = "linux") {
                        std::fs::read("/run/systemd/resolve/resolv.conf").unwrap_or_default()
                    } else {
                        // Windows has no systemd-resolved, and there the path is on the current
                        // drive, where any user may create it.
                        Vec::new()
                    }
                };
                Source::Data(rewrite_resolv_conf(&content, network_mode, fallback))
            } else {
                Source::Host(bind.source.clone())
            };
            // A read-only bind's copy has no write permission.
            let mode = host::mode(&metadata) & if bind.read_only { 0o555 } else { 0o777 };
            self.nodes
                .insert(resolved.clone(), Node::File { source, mode });
        } else {
            return Err(unsupported(format!(
                "the source of the bind at {at} is no directory nor regular file"
            )));
        }
        Ok(resolved)
    }

    /// Opens `source`'s content, and its size, and, if `pin`, for a directory image's file with
    /// other names, its identity as opened, with the file again, which keeps its inode from naming
    /// another.
    fn open<'a>(&'a self, source: &'a Source, pin: bool) -> io::Result<Opened<'a>> {
        let file = match (source, &self.image) {
            (Source::Data(data), _) => {
                return Ok(Opened {
                    content: Box::new(data.as_slice()),
                    size: data.len() as u64,
                    linked: None,
                });
            }
            (Source::Archive { offset, size }, Image::Archive(file)) => {
                let slice = Slice {
                    file,
                    offset: *offset,
                    left: *size,
                };
                return Ok(Opened {
                    content: Box::new(slice),
                    size: *size,
                    linked: None,
                });
            }
            (Source::Host(path), _) => host::open(path)?,
            #[cfg(unix)]
            (Source::Image(path), Image::Directory(directory)) => directory.open(path)?,
            #[cfg(unix)]
            _ => return Err(io::Error::other("not from this image")),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::other("not a regular file"));
        }
        #[cfg(unix)]
        let payload = {
            use std::os::unix::fs::MetadataExt as _;
            (pin && matches!(source, Source::Image(_)) && metadata.nlink() > 1)
                .then(|| file.try_clone().ok())
                .flatten()
                .map(|held| (Payload::Image(metadata.dev(), metadata.ino()), held))
        };
        #[cfg(windows)]
        let payload = {
            let _ = pin;
            None
        };
        Ok(Opened {
            size: metadata.len(),
            content: Box::new(file),
            linked: payload,
        })
    }

    /// Writes a pod's archive of this container alone to `output`: the guest service at
    /// [`GUEST_SERVICE_PATH`], and every node below `root`, the container's root (see
    /// `litebox_guest_service_protocol::container_root`), parents first. Returns it open for
    /// reading too, as `output` may name another file once written.
    pub fn write_archive(&self, output: &Path, root: &str) -> Result<File> {
        self.write_archive_holding(output, root, held_files_budget())
    }

    /// As `write_archive`, holding at most `max_held` files open (see `write`).
    fn write_archive_holding(&self, output: &Path, root: &str, max_held: usize) -> Result<File> {
        let guest_service = Node::File {
            source: Source::Host(self.guest_service.clone()),
            mode: 0o755,
        };
        let root = root.trim_start_matches('/');
        // The root and its parents have entries of their own, which the broker requires of a root.
        let directories = (root.match_indices('/'))
            .map(|(end, _)| (root[..end].to_owned(), &NEW_DIRECTORY))
            .chain([(root.to_owned(), &self.root)]);
        let nodes = [
            (".litebox".to_owned(), &NEW_DIRECTORY),
            (GUEST_SERVICE_PATH[1..].to_owned(), &guest_service),
        ]
        .into_iter()
        .chain(directories)
        .chain((self.nodes.iter()).map(|(path, node)| (format!("{root}/{path}"), node)));
        let file = host::create(output)
            .map_err(|error| internal(format!("cannot write {}: {error}", output.display())))?;
        self.write(file, &output.display().to_string(), nodes, max_held)
    }

    /// Writes this container's image, `name`, to the new `file`: its root's nodes, the root's as
    /// `.` (see `litebox_guest_service_protocol::container_image`).
    pub fn write_image(&self, file: File, name: &str) -> Result<File> {
        let nodes = [(".".to_owned(), &self.root)]
            .into_iter()
            .chain((self.nodes.iter()).map(|(path, node)| (path.clone(), node)));
        self.write(file, name, nodes, held_files_budget())
    }

    fn write<'a>(
        &'a self,
        file: File,
        output: &str,
        nodes: impl Iterator<Item = (String, &'a Node)>,
        max_held: usize,
    ) -> Result<File> {
        let failed = |error: io::Error| internal(format!("cannot write {output}: {error}"));
        let mut writer = BufWriter::new(file);
        // An image's hard links write their content once, under the first name; the broker still
        // gives each name an inode of its own, with its target's mode.
        // Each directory image's file, held open while it may name others (see `open`).
        let mut payloads = HashMap::<_, (String, Option<File>)>::new();
        let mut held_files = 0;
        // Until descriptors run out: then the held ones are let go, and linked files written again.
        let mut pin = true;
        for (path, node) in nodes {
            let empty = || Box::new(io::empty());
            // An archive image's content is known by its offset before it is read; a directory
            // image's only as opened, as the host may replace its names meanwhile.
            let archived = match node {
                Node::File {
                    source: Source::Archive { offset, .. },
                    mode,
                } => Some((Payload::Archive(*offset), *mode)),
                _ => None,
            };
            let first =
                archived.and_then(|payload| payloads.get(&payload).map(|(first, _)| first.clone()));
            let (entry_type, mode, content, size, link): (_, _, Box<dyn Read>, _, _) =
                match (node, first) {
                    (Node::Directory { mode }, _) => {
                        (EntryType::Directory, *mode, empty(), 0, None)
                    }
                    (Node::Symlink(target), _) => {
                        (EntryType::Symlink, 0o777, empty(), 0, Some(target.clone()))
                    }
                    (Node::File { mode, .. }, Some(first)) => {
                        (EntryType::Link, *mode, empty(), 0, Some(first))
                    }
                    (Node::File { source, mode }, None) => {
                        match self.open(source, pin).or_else(|error| {
                            if !pin || !out_of_descriptors(&error) {
                                return Err(error);
                            }
                            pin = false;
                            payloads.retain(|_, (_, held)| held.is_none());
                            self.open(source, false)
                        }) {
                            Ok(Opened {
                                content,
                                size,
                                linked,
                            }) => {
                                let (payload, held) = match linked {
                                    Some((payload, held)) => (Some((payload, *mode)), Some(held)),
                                    None => (archived, None),
                                };
                                if let Some((first, _)) =
                                    payload.and_then(|payload| payloads.get(&payload))
                                {
                                    (EntryType::Link, *mode, empty(), 0, Some(first.clone()))
                                } else {
                                    // With too many held, the next ones' content is written again.
                                    if let Some(payload) = payload
                                        && (held.is_none() || held_files < max_held)
                                    {
                                        held_files += usize::from(held.is_some());
                                        payloads.insert(payload, (path.clone(), held));
                                    }
                                    (EntryType::Regular, *mode, content, size, None)
                                }
                            }
                            // The host's files, the guest service and file binds, are no image's to
                            // lose.
                            Err(error) if matches!(source, Source::Host(_)) => {
                                return Err(internal(format!("cannot archive {path:?}: {error}")));
                            }
                            Err(error) => {
                                log::warn!("left {path:?} out of the root archive: {error}");
                                continue;
                            }
                        }
                    }
                };
            let mut entry = entry_builder(&path, size);
            if let Some(link) = link {
                entry.link_name(link);
            }
            entry.entry_type(entry_type);
            append(&mut writer, &mut entry, mode, content, size).map_err(failed)?;
        }
        finish(writer).map_err(failed)
    }
}

/// Whether `error` is for lack of descriptors, of the process or the system.
fn out_of_descriptors(error: &io::Error) -> bool {
    #[cfg(unix)]
    return matches!(error.raw_os_error(), Some(libc::EMFILE | libc::ENFILE));
    #[cfg(windows)]
    {
        let _ = error;
        false
    }
}

/// The most directory image files that writing an archive holds open, to tell their other names.
#[cfg(unix)]
const MAX_HELD_FILES: usize = 256;

/// The descriptors that writing an archive leaves to the rest of the containerd shim.
#[cfg(unix)]
const RESERVED_DESCRIPTORS: usize = 64;

/// How many directory image files writing an archive may hold open now: up to `MAX_HELD_FILES`,
/// leaving `RESERVED_DESCRIPTORS` of those the process may still open.
fn held_files_budget() -> usize {
    #[cfg(unix)]
    {
        let limit = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
        let Ok(open) = std::fs::read_dir("/proc/self/fd") else {
            return 0;
        };
        let limit = limit.map_or(usize::MAX, |limit| {
            usize::try_from(limit).unwrap_or(usize::MAX)
        });
        (limit.saturating_sub(open.count()))
            .saturating_sub(RESERVED_DESCRIPTORS)
            .min(MAX_HELD_FILES)
    }
    // Held only for their identities, which Windows' files go without.
    #[cfg(windows)]
    0
}

/// The longest ustar prefix, and size.
const USTAR_PREFIX_MAX: usize = 155;
const USTAR_SIZE_MAX: u64 = 0o777_7777_7777;

/// A builder of the entry at `path` of `size` bytes: a ustar header if `path` needs its prefix and
/// fits it, which costs no extension records; otherwise a GNU header, with a long name record if
/// `path` needs one. Either takes a long link target as GNU's record.
fn entry_builder(path: &str, size: u64) -> EntryBuilder {
    const NAME_MAX: usize = 100;
    let split = (path.len() > NAME_MAX && size <= USTAR_SIZE_MAX)
        .then(|| {
            // The longest name that fits, after a `/`.
            (path.match_indices('/'))
                .map(|(at, _)| at)
                .find(|&at| path.len() - at - 1 <= NAME_MAX)
                .filter(|&at| at <= USTAR_PREFIX_MAX && at + 1 < path.len())
        })
        .flatten();
    let Some(at) = split else {
        let mut entry = EntryBuilder::new_gnu();
        entry.path(path);
        return entry;
    };
    let mut entry = EntryBuilder::with_mode(HeaderBuilder::new_ustar(), ExtensionMode::Gnu);
    entry.path(&path[at + 1..]);
    entry
        .header_mut()
        .prefix(&path[..at])
        .expect("the prefix fits");
    entry
}

/// Appends `entry`, owned by the guest user, with exactly `size` bytes of `content` (so that a
/// file that changed cannot corrupt the archive), padded to a whole block.
pub(crate) fn append(
    writer: &mut impl Write,
    entry: &mut EntryBuilder,
    mode: u32,
    content: Box<dyn Read + '_>,
    size: u64,
) -> io::Result<()> {
    entry
        .mode(mode)
        .and_then(|entry| entry.uid(GUEST_ID.into()))
        .and_then(|entry| entry.gid(GUEST_ID.into()))
        .and_then(|entry| entry.size(size))
        .map_err(io::Error::other)?;
    writer.write_all(&entry.finish_bytes())?;
    let padded = size.next_multiple_of(512);
    io::copy(
        &mut content.take(size).chain(io::repeat(0)).take(padded),
        writer,
    )?;
    Ok(())
}

/// Ends the archive on `writer` with its end-of-archive marker, and flushes it.
pub(crate) fn finish(mut writer: BufWriter<File>) -> io::Result<File> {
    writer.write_all(&[0; 1024])?;
    writer.into_inner().map_err(io::IntoInnerError::into_error)
}

/// The home directory of `uid` in `passwd`, or `/`.
pub fn home(passwd: &[u8], uid: u32) -> String {
    String::from_utf8_lossy(passwd)
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields.get(2).and_then(|field| field.parse().ok()) == Some(uid))
        .map_or_else(
            || "/".to_owned(),
            |fields| fields.get(5).copied().unwrap_or_default().to_owned(),
        )
}

/// Appended to the guest's `resolv.conf`, for glibc: guests have no IPv6 yet.
// TODO: drop it once LiteBox's guest sockets have IPv6.
const IPV4_ONLY: &str = "# Added by the LiteBox shim: IPv4 only, for glibc.\noptions no-aaaa";

/// A network's DNS settings, each word without whitespace.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Dns {
    pub search: Vec<String>,
    pub servers: Vec<IpAddr>,
    pub options: Vec<String>,
}

/// Where the guest's DNS settings come from, when no bind supplies its `/etc/resolv.conf`.
pub trait DnsSource {
    /// `None` keeps the image's `/etc/resolv.conf`.
    fn dns(&self) -> Result<Option<Dns>>;
}

impl Dns {
    /// The guest's `/etc/resolv.conf`, or `None` if no nameserver is reachable.
    fn resolv_conf(&self, network_mode: NetworkMode) -> Option<Vec<u8>> {
        let servers: Vec<&IpAddr> = (self.servers.iter())
            .filter(|server| reachable(**server, network_mode, true))
            .collect();
        if servers.is_empty() {
            return None;
        }
        let mut lines = Vec::new();
        if !self.search.is_empty() {
            lines.push(format!("search {}", self.search.join(" ")));
        }
        lines.extend(servers.iter().map(|server| format!("nameserver {server}")));
        if !self.options.is_empty() {
            lines.push(format!("options {}", self.options.join(" ")));
        }
        lines.push(IPV4_ONLY.to_owned());
        Some((lines.join("\n") + "\n").into_bytes())
    }
}

/// Whether the nameserver is reachable before applying egress policy. Only host mode shares
/// loopback, and only with a resolver list from the same namespace (`local`). Direct attachment
/// shares the pod interface but has its own loopback. Unlike isolated mode, it does not reserve
/// 10.0.2.1 and 10.0.2.15 for the host gateway and guest.
fn reachable(ip: IpAddr, network_mode: NetworkMode, local: bool) -> bool {
    let IpAddr::V4(ip) = ip else {
        return false;
    };
    if network_mode == NetworkMode::Isolated
        && [HOST_GATEWAY_IPV4_ADDRESS, GUEST_IPV4_ADDRESS].contains(&ip)
    {
        return false;
    }
    let loopback_reaches = local && network_mode == NetworkMode::Host;
    let broker = if network_mode == NetworkMode::Host {
        SocketAddressing::Host
    } else {
        SocketAddressing::Isolated
    };
    (broker.normalize_destination(SocketAddrV4::new(ip, 53)))
        .is_ok_and(|destination| loopback_reaches || !destination.ip().is_loopback())
}

/// The guest's copy of a bound `resolv.conf`: with only the nameservers that guests reach with the
/// broker's network mode (see [`reachable`]), those of `fallback` (systemd-resolved's list on
/// Linux, for the daemon's namespace) if none is left, and [`IPV4_ONLY`].
fn rewrite_resolv_conf(
    content: &[u8],
    network_mode: NetworkMode,
    fallback: impl FnOnce() -> Vec<u8>,
) -> Vec<u8> {
    let nameserver = |line: &str| -> Option<IpAddr> {
        let mut words = line.split_whitespace();
        (words.next()? == "nameserver").then_some(())?;
        let address = words.next()?;
        // Resolvers take a scope on an IPv6 address only, and ignore an IPv4 one with a scope.
        match address.split_once('%') {
            Some((address, _scope)) => address.parse().ok().map(IpAddr::V6),
            None => address.parse().ok(),
        }
    };
    let mut rewritten = String::new();
    let mut kept = 0;
    for line in String::from_utf8_lossy(content).lines() {
        match nameserver(line) {
            Some(ip) if !reachable(ip, network_mode, true) => continue,
            // glibc and musl read only the lines that start with the keyword, and musl only those
            // that its 256-byte buffer holds whole.
            Some(_) if line.starts_with("nameserver") && line.len() < 255 => kept += 1,
            _ => {}
        }
        rewritten.push_str(line);
        rewritten.push('\n');
    }
    if kept == 0 {
        for line in String::from_utf8_lossy(&fallback()).lines() {
            if nameserver(line).is_some_and(|ip| reachable(ip, network_mode, false)) {
                rewritten.push_str(line.trim());
                rewritten.push('\n');
            }
        }
    }
    rewritten.push_str(IPV4_ONLY);
    rewritten.push('\n');
    rewritten.into_bytes()
}

#[cfg(test)]
mod tests {
    use tar_core::parse::{Limits, ParseEvent, Parser};

    use super::*;
    use crate::spec::Network;

    pub(super) fn code<T: std::fmt::Debug>(result: Result<T>) -> crate::ttrpc::Code {
        match result {
            Err(crate::ttrpc::Error::RpcStatus(status)) => status.code(),
            other => panic!("not a failed status: {other:?}"),
        }
    }

    type Entry = (String, EntryType, u32, Option<String>, Vec<u8>);

    fn entry(path: &str, entry_type: EntryType, mode: u32, content: &[u8]) -> Entry {
        (path.to_owned(), entry_type, mode, None, content.to_vec())
    }

    fn link(path: &str, entry_type: EntryType, target: &str) -> Entry {
        (
            path.to_owned(),
            entry_type,
            0o777,
            Some(target.to_owned()),
            Vec::new(),
        )
    }

    fn archive(entries: &[Entry]) -> Vec<u8> {
        let mut data = Vec::new();
        for (path, entry_type, mode, target, content) in entries {
            let mut builder = EntryBuilder::new_gnu();
            builder.path(path).entry_type(*entry_type);
            if let Some(target) = target {
                builder.link_name(target);
            }
            let size = content.len() as u64;
            append(&mut data, &mut builder, *mode, Box::new(&content[..]), size).unwrap();
        }
        data.extend_from_slice(&[0; 1024]);
        data
    }

    fn entries(data: &[u8]) -> Vec<Entry> {
        let (mut parser, mut offset, mut entries) = (Parser::new(Limits::default()), 0, Vec::new());
        while let ParseEvent::Entry { consumed, entry } = parser.parse(&data[offset..]).unwrap() {
            assert_eq!((entry.uid, entry.gid), (0, 0));
            let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
            let target = entry.link_target.as_deref().map(text);
            let content = &data[offset + consumed..][..usize::try_from(entry.size).unwrap()];
            let path = text(&entry.path);
            entries.push((path, entry.entry_type, entry.mode, target, content.to_vec()));
            offset += consumed + usize::try_from(entry.size.next_multiple_of(512)).unwrap();
        }
        entries
    }

    #[test]
    fn an_archive_image_is_taken_as_extracting_it_would_create_it() {
        use EntryType::{Char, Directory, Link, Regular, Symlink};
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let passwd = b"root:x:0:0::/root:/bin/sh\n";
        let image_entries = [
            // The root's mode is kept, as for every directory (see `directory_mode`).
            entry("./", Directory, 0o550, b""),
            // The guest user traverses every directory (see `directory_mode`).
            entry("./usr/", Directory, 0o500, b""),
            entry("./usr/bin/tool", Regular, 0o755, b"tool"),
            link("bin", Symlink, "usr/bin"),
            link("usr/bin/again", Link, "./usr/bin/tool"),
            entry("../escape", Regular, 0o644, b"x"),
            entry("usr/../../escape", Regular, 0o644, b"x"),
            entry("dev/null", Char, 0o666, b""),
            entry("old/gone", Regular, 0o644, b"gone"),
            entry("old", Regular, 0o600, b"new"),
            entry("bin/below", Regular, 0o644, b"x"),
            link("early", Link, "etc/passwd"),
            entry("etc/passwd", Regular, 0o644, passwd),
        ];
        std::fs::write(&image, archive(&image_entries)).unwrap();
        let guest = dir.path().join("guest");
        std::fs::write(&guest, "guest").unwrap();
        let fs = RootFs::build(
            &image,
            &guest,
            &[],
            "/bin/work",
            &Network::Daemon,
            NetworkMode::Isolated,
            WritableBinds::Taken(None),
        )
        .unwrap();
        assert_eq!(fs.cwd, "/usr/bin/work");
        assert_eq!(home(&fs.passwd, 0), "/root");
        let output = dir.path().join("rootfs.tar");
        fs.write_archive(&output, "/run/c/rootfs").unwrap();
        let at = |path: &str| format!("run/c/rootfs/{path}");
        let below = |path: &str, entry_type, mode, content: &[u8]| {
            entry(&at(path), entry_type, mode, content)
        };
        assert_eq!(
            entries(&std::fs::read(&output).unwrap()),
            [
                entry(".litebox", Directory, 0o755, b""),
                entry(".litebox/guest-service", Regular, 0o755, b"guest"),
                entry("run", Directory, 0o755, b""),
                entry("run/c", Directory, 0o755, b""),
                entry("run/c/rootfs", Directory, 0o750, b""),
                link(&at("bin"), Symlink, "usr/bin"),
                below("dev", Directory, 0o755, b""),
                below("etc", Directory, 0o755, b""),
                below("etc/passwd", Regular, 0o644, passwd),
                below("old", Regular, 0o600, b"new"),
                below("usr", Directory, 0o700, b""),
                below("usr/bin", Directory, 0o755, b""),
                below("usr/bin/again", Regular, 0o755, b"tool"),
                (
                    at("usr/bin/tool"),
                    Link,
                    0o755,
                    Some(at("usr/bin/again")),
                    Vec::new()
                ),
                below("usr/bin/work", Directory, 0o755, b""),
            ]
        );
    }

    #[test]
    fn long_paths_take_extension_records_only_past_ustar_s_prefix() {
        use EntryType::{Directory, Regular};
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let long_name = "n".repeat(101);
        let image_entries = [
            entry("usr/bin/busybox", Regular, 0o755, b"busybox"),
            // No split leaves a name that fits.
            entry(&long_name, Regular, 0o644, b"x"),
        ];
        std::fs::write(&image, archive(&image_entries)).unwrap();
        let guest = dir.path().join("guest");
        std::fs::write(&guest, "guest").unwrap();
        let fs = RootFs::build(
            &image,
            &guest,
            &[],
            "/",
            &Network::Daemon,
            NetworkMode::Isolated,
            WritableBinds::Taken(None),
        )
        .unwrap();
        let output = dir.path().join("rootfs.tar");
        let root = format!("/run/containers/{}/rootfs", "i".repeat(64));
        fs.write_archive(&output, &root).unwrap();
        let data = std::fs::read(&output).unwrap();
        let written = entries(&data);
        let at = |path: &str| format!("{}/{path}", &root[1..]);
        let paths: Vec<_> = written.iter().map(|entry| entry.0.clone()).collect();
        for expected in [at("usr/bin/busybox"), at(&long_name)] {
            assert!(paths.contains(&expected), "{paths:?}");
        }
        assert!(written.contains(&entry(&at("usr/bin"), Directory, 0o755, b"")));
        // A header each, but for the long name's record (a header and its block), and the end.
        let content: usize = (written.iter())
            .map(|entry| entry.4.len().next_multiple_of(512))
            .sum();
        assert_eq!(data.len(), written.len() * 512 + content + 1024 + 1024);
    }

    #[test]
    fn paths_and_targets_with_nuls_are_left_out() {
        let dir = tempfile::tempdir().unwrap();
        // PAX records, unlike ustar fields, hold NULs: written to a field, these would read as
        // `etc/hosts`, the file, and as a directory of that name.
        let nul_path = format!("etc/hosts\0{}/{}", "x".repeat(50), "y".repeat(45));
        let nul_target = format!("/etc\0{}", "x".repeat(100));
        let image_entries = [
            entry("etc/hosts", EntryType::Regular, 0o644, b"real"),
            entry(&nul_path, EntryType::Regular, 0o644, b"fake"),
            link("link", EntryType::Symlink, &nul_target),
        ];
        let mut data = Vec::new();
        for (path, entry_type, mode, target, content) in &image_entries {
            let mut builder = EntryBuilder::new_ustar();
            builder.path(path).entry_type(*entry_type);
            if let Some(target) = target {
                builder.link_name(target);
            }
            let size = content.len() as u64;
            append(&mut data, &mut builder, *mode, Box::new(&content[..]), size).unwrap();
        }
        data.extend_from_slice(&[0; 1024]);
        let image = dir.path().join("image.tar");
        std::fs::write(&image, data).unwrap();
        let guest = dir.path().join("guest");
        std::fs::write(&guest, "guest").unwrap();
        let fs = RootFs::build(
            &image,
            &guest,
            &[],
            "/",
            &Network::Daemon,
            NetworkMode::Isolated,
            WritableBinds::Taken(None),
        )
        .unwrap();
        let output = dir.path().join("rootfs.tar");
        fs.write_archive(&output, "/run/c/rootfs").unwrap();
        let written = entries(&std::fs::read(&output).unwrap());
        let below: Vec<_> = (written.iter())
            .filter_map(|entry| Some((entry.0.strip_prefix("run/c/rootfs/")?, &entry.4[..])))
            .collect();
        assert_eq!(below, [("etc", &b""[..]), ("etc/hosts", b"real")]);
    }

    #[test]
    fn a_truncated_archive_image_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (image, guest) = (dir.path().join("image.tar"), dir.path().join("guest"));
        std::fs::write(&guest, "guest").unwrap();
        let data = archive(&[entry("file", EntryType::Regular, 0o644, &[1; 1000])]);
        // Without its end-of-archive marker, it is whole.
        std::fs::write(&image, &data[..512 + 1024]).unwrap();
        RootFs::build(
            &image,
            &guest,
            &[],
            "/",
            &Network::Daemon,
            NetworkMode::Isolated,
            WritableBinds::Taken(None),
        )
        .unwrap();
        // Without some of its content, or of its header, it is not.
        for length in [512 + 100, 300] {
            std::fs::write(&image, &data[..length]).unwrap();
            let built = RootFs::build(
                &image,
                &guest,
                &[],
                "/",
                &Network::Daemon,
                NetworkMode::Isolated,
                WritableBinds::Taken(None),
            );
            assert_eq!(code(built), crate::ttrpc::Code::INTERNAL, "{length}");
        }
    }

    #[test]
    fn a_file_bind_that_cannot_be_read_fails_the_archive() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let image_entries = [entry("etc/hostname", EntryType::Regular, 0o644, b"x")];
        std::fs::write(&image, archive(&image_entries)).unwrap();
        let source = dir.path().join("hosts");
        std::fs::write(&source, "hosts\n").unwrap();
        let bind = Bind {
            source: source.clone(),
            destination: "/etc/hosts".to_owned(),
            read_only: true,
        };
        let guest = dir.path().join("guest");
        File::create(&guest).unwrap();
        let fs = RootFs::build(
            &image,
            &guest,
            &[bind],
            "/",
            &Network::Daemon,
            NetworkMode::Isolated,
            WritableBinds::Taken(None),
        )
        .unwrap();
        std::fs::remove_file(&source).unwrap();
        let Err(crate::ttrpc::Error::RpcStatus(status)) =
            fs.write_archive(&dir.path().join("rootfs.tar"), "/run/c/rootfs")
        else {
            panic!("a file bind that cannot be read was left out");
        };
        assert!(status.message.contains("etc/hosts"), "{status:?}");
    }

    /// In a writable bind, as runc does, a missing working directory and a nested bind's missing
    /// mount point are made, the walk there needing search permission alone; in a read-only one,
    /// neither is.
    #[cfg(target_os = "linux")]
    #[test]
    fn writable_binds_get_their_missing_directories() {
        use std::os::unix::fs::PermissionsExt as _;
        // Each test runs in a process of its own.
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        std::fs::write(&image, archive(&[])).unwrap();
        let guest = dir.path().join("guest");
        File::create(&guest).unwrap();
        std::fs::create_dir(dir.path().join("input")).unwrap();
        let bind = |source: &str, destination: &str, read_only| Bind {
            source: dir.path().join(source),
            destination: destination.to_owned(),
            read_only,
        };
        let (data, locked) = (dir.path().join("data"), dir.path().join("data/locked"));
        let permissions = |mode| std::fs::Permissions::from_mode(mode);
        for read_only in [true, false] {
            let _ = std::fs::remove_dir_all(&data);
            std::fs::create_dir_all(&locked).unwrap();
            std::fs::set_permissions(&locked, permissions(0o300)).unwrap();
            let binds = [
                bind("data", "/data", read_only),
                bind("input", "/data/sub/input", true),
            ];
            let built = RootFs::build(
                &image,
                &guest,
                &binds,
                "/data/locked/work",
                &Network::Daemon,
                NetworkMode::Isolated,
                WritableBinds::Taken(None),
            );
            std::fs::set_permissions(&locked, permissions(0o755)).unwrap();
            built.unwrap();
            for path in ["data/sub", "data/sub/input", "data/locked/work"] {
                let metadata = std::fs::metadata(dir.path().join(path));
                let made = metadata
                    .ok()
                    .map(|metadata| metadata.permissions().mode() & 0o7777);
                assert_eq!(made, (!read_only).then_some(0o755), "{path}");
            }
        }
    }

    /// A refused writable directory bind changes nothing on the host.
    #[test]
    fn refused_writable_binds_change_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        std::fs::write(&image, archive(&[])).unwrap();
        let guest = dir.path().join("guest");
        File::create(&guest).unwrap();
        for name in ["data", "input"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        let bind = |source: &str, destination: &str, read_only| Bind {
            source: dir.path().join(source),
            destination: destination.to_owned(),
            read_only,
        };
        let binds = [
            bind("data", "/data", false),
            bind("input", "/data/sub/input", true),
        ];
        let built = RootFs::build(
            &image,
            &guest,
            &binds,
            "/data/work",
            &Network::Daemon,
            NetworkMode::Isolated,
            WritableBinds::Refused("is not supported here"),
        );
        assert_eq!(code(built), crate::ttrpc::Code::UNIMPLEMENTED);
        assert_eq!(
            std::fs::read_dir(dir.path().join("data")).unwrap().count(),
            0
        );
    }

    /// In a writable bind, the shim leaves no directory it cannot give the broker's user, for a retry
    /// to take as made, and makes none through a symlink.
    #[cfg(target_os = "linux")]
    #[test]
    fn writable_binds_keep_nothing_half_made() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        std::fs::write(&image, archive(&[])).unwrap();
        let guest = dir.path().join("guest");
        File::create(&guest).unwrap();
        for name in ["data", "input", "elsewhere"] {
            std::fs::create_dir(dir.path().join(name)).unwrap();
        }
        std::os::unix::fs::symlink(dir.path().join("elsewhere"), dir.path().join("data/link"))
            .unwrap();
        let bind = |source: &str, destination: &str, read_only| Bind {
            source: dir.path().join(source),
            destination: destination.to_owned(),
            read_only,
        };
        let make = |input: &str, cwd, writable| {
            let binds = [bind("data", "/data", false), bind("input", input, true)];
            RootFs::build(
                &image,
                &guest,
                &binds,
                cwd,
                &Network::Daemon,
                NetworkMode::Isolated,
                writable,
            )
        };
        let entries = |path: &str| std::fs::read_dir(dir.path().join(path)).unwrap().count();
        if !rustix::process::geteuid().is_root() {
            // Not the daemon's to give away.
            let built = make(
                "/data/sub/input",
                "/",
                WritableBinds::Taken(Some((4242, 4243))),
            );
            assert_eq!(code(built), crate::ttrpc::Code::INTERNAL);
            assert_eq!(entries("data"), 1);
        }
        let built = make("/data/link/sub/input", "/", WritableBinds::Taken(None));
        assert_eq!(code(built), crate::ttrpc::Code::UNIMPLEMENTED);
        assert_eq!(entries("elsewhere"), 0);
    }

    #[test]
    fn binds_cannot_resolve_to_reserved_paths() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let image_entries = [link("up", EntryType::Symlink, "../..")];
        std::fs::write(&image, archive(&image_entries)).unwrap();
        let (file, data) = (dir.path().join("file"), dir.path().to_owned());
        std::fs::write(&file, "x").unwrap();
        for (source, at) in [(&data, "/up"), (&data, "/proc/x")] {
            let bind = Bind {
                source: source.clone(),
                destination: at.to_owned(),
                read_only: true,
            };
            let built = RootFs::build(
                &image,
                &file,
                &[bind],
                "/",
                &Network::Daemon,
                NetworkMode::Isolated,
                WritableBinds::Taken(None),
            );
            assert_eq!(code(built), crate::ttrpc::Code::UNIMPLEMENTED, "{at}");
        }
    }

    #[test]
    fn binds_do_not_resolve_through_targets_with_nuls() {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let mut pax = tar_core::builder::PaxBuilder::new();
        pax.linkpath(b"a\0b");
        let image_entries = [
            entry("pax", EntryType::XHeader, 0o644, &pax.finish()),
            link("d", EntryType::Symlink, "x"),
        ];
        std::fs::write(&image, archive(&image_entries)).unwrap();
        let guest = dir.path().join("guest");
        std::fs::write(&guest, "guest").unwrap();
        let bind = Bind {
            source: dir.path().to_owned(),
            destination: "/d".to_owned(),
            read_only: true,
        };
        // The symlink is left out (see `add`): the bind makes `/d` a directory.
        let fs = RootFs::build(
            &image,
            &guest,
            &[bind],
            "/",
            &Network::Daemon,
            NetworkMode::Isolated,
            WritableBinds::Taken(None),
        )
        .unwrap();
        assert_eq!(fs.binds[0].destination, "/d");
    }

    /// Below a directory bind, the guest follows the host's names, which the shim does not resolve.
    #[cfg(unix)]
    #[test]
    fn binds_nest_only_where_the_guest_finds_them() {
        use crate::ttrpc::Code;
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("image.tar");
        let up = link("up", EntryType::Symlink, "/data/current/../config");
        std::fs::write(&image, archive(&[up])).unwrap();
        let guest = dir.path().join("guest");
        std::fs::write(&guest, "guest").unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir_all(data.join("v2")).unwrap();
        std::os::unix::fs::symlink("v2", data.join("current")).unwrap();
        std::fs::write(data.join("f"), "x").unwrap();
        let bind = |source: &Path, destination: &str| Bind {
            source: source.to_owned(),
            destination: destination.to_owned(),
            read_only: true,
        };
        for (nested, expected) in [
            ("/data/current/config", Some(Code::UNIMPLEMENTED)),
            ("/up", Some(Code::UNIMPLEMENTED)),
            ("/data/f", Some(Code::INVALID_ARGUMENT)),
            ("/data/f/x", Some(Code::INVALID_ARGUMENT)),
            ("/data/v2/config", None),
            ("/data/missing/config", None),
        ] {
            let binds = [bind(&data, "/data"), bind(dir.path(), nested)];
            let built = RootFs::build(
                &image,
                &guest,
                &binds,
                "/",
                &Network::Daemon,
                NetworkMode::Isolated,
                WritableBinds::Taken(None),
            );
            match expected {
                Some(expected) => assert_eq!(code(built), expected, "{nested}"),
                None => assert!(built.is_ok(), "{nested}"),
            }
        }
    }

    /// A network's DNS settings, or a lookup that must not happen.
    enum Lookup {
        Given(Dns),
        Refused,
    }

    impl DnsSource for Lookup {
        fn dns(&self) -> Result<Option<Dns>> {
            match self {
                Self::Given(dns) => Ok(Some(dns.clone())),
                Self::Refused => Err(internal("looked up")),
            }
        }
    }

    #[test]
    fn a_networks_dns_replaces_the_images_resolv_conf_unless_a_bind_does() {
        let dir = tempfile::tempdir().unwrap();
        let (image, guest) = (dir.path().join("image.tar"), dir.path().join("guest"));
        std::fs::write(&guest, "guest").unwrap();
        let image_entries = [
            entry("etc/", EntryType::Directory, 0o755, b""),
            link(
                "etc/resolv.conf",
                EntryType::Symlink,
                "/run/stub-resolv.conf",
            ),
        ];
        std::fs::write(&image, archive(&image_entries)).unwrap();
        let isolated = NetworkMode::Isolated;
        let resolv_conf = |binds: &[Bind], lookup: Lookup, network_mode, output: &str| {
            let fs = RootFs::build(
                &image,
                &guest,
                binds,
                "/",
                &lookup,
                network_mode,
                WritableBinds::Taken(None),
            )
            .unwrap();
            let output = dir.path().join(output);
            fs.write_archive(&output, "/r").unwrap();
            let entries = entries(&std::fs::read(&output).unwrap());
            let entry = (entries.into_iter()).find(|entry| entry.0 == "r/etc/resolv.conf");
            let (_, entry_type, mode, _, content) = entry.expect("no /etc/resolv.conf");
            (entry_type, mode, String::from_utf8(content).unwrap())
        };
        let options = "# Added by the LiteBox shim: IPv4 only, for glibc.\noptions no-aaaa\n";
        let dns = |servers: &[&str]| Dns {
            search: vec!["s.example".to_owned()],
            servers: (servers.iter()).map(|ip| ip.parse().unwrap()).collect(),
            options: vec!["ndots:5".to_owned()],
        };
        // The broker answers at 10.0.2.1 and 10.0.2.15 itself.
        let given = ["127.0.0.53", "10.0.2.1", "192.0.2.1", "10.0.2.15"];
        assert_eq!(
            resolv_conf(&[], Lookup::Given(dns(&given)), isolated, "given.tar"),
            (
                EntryType::Regular,
                0o644,
                format!("search s.example\nnameserver 192.0.2.1\noptions ndots:5\n{options}")
            )
        );
        // Host-addressed guests reach the namespace's loopback, and its hosts at any address.
        let (_, _, host) = resolv_conf(
            &[],
            Lookup::Given(dns(&given)),
            NetworkMode::Host,
            "host.tar",
        );
        let servers = given.map(|ip| format!("nameserver {ip}\n")).concat();
        assert_eq!(
            host,
            format!("search s.example\n{servers}options ndots:5\n{options}")
        );
        let unreachable = dns(&["2001:db8::1", "10.0.2.1", "10.0.2.15", "240.0.0.1"]);
        let (kept, ..) = resolv_conf(&[], Lookup::Given(unreachable), isolated, "unreachable.tar");
        assert_eq!(kept, EntryType::Symlink);
        let source = dir.path().join("resolv.conf");
        std::fs::write(&source, "nameserver 192.0.2.9\n").unwrap();
        let bind = Bind {
            source,
            destination: "/etc/resolv.conf".to_owned(),
            read_only: true,
        };
        let (_, _, bound) = resolv_conf(&[bind], Lookup::Refused, isolated, "bound.tar");
        assert_eq!(bound, format!("nameserver 192.0.2.9\n{options}"));
    }

    #[test]
    fn a_resolv_conf_keeps_the_nameservers_guests_reach() {
        let options = "# Added by the LiteBox shim: IPv4 only, for glibc.\noptions no-aaaa\n";
        let isolated = NetworkMode::Isolated;
        // A private network's loopback, gateway and guest address are the broker's.
        let kept = rewrite_resolv_conf(
            b"search x\nnameserver 127.0.0.53\nnameserver 10.0.2.1\nnameserver 192.0.2.1\nnameserver 10.0.2.15\n",
            isolated,
            || unreachable!(),
        );
        assert_eq!(
            String::from_utf8(kept).unwrap(),
            format!("search x\nnameserver 192.0.2.1\n{options}")
        );
        // Without any left (guests have no IPv6 yet), systemd-resolved's.
        let fallback = || {
            b"nameserver ::1\nnameserver 2001:db8::2\nnameserver 192.0.2.2 # upstream\n".to_vec()
        };
        let replaced = rewrite_resolv_conf(
            b"nameserver 0.0.0.0\nnameserver 2001:db8::1",
            isolated,
            fallback,
        );
        assert_eq!(
            String::from_utf8(replaced).unwrap(),
            format!("nameserver 192.0.2.2 # upstream\n{options}")
        );
        // Lines that guests' resolvers ignore leave none either.
        let long = format!("nameserver 192.0.2.1 #{}", "x".repeat(240));
        for ignored in [" nameserver 192.0.2.1", "nameserver 192.0.2.1%eth0", &long] {
            let replaced =
                rewrite_resolv_conf(format!("{ignored}\n").as_bytes(), isolated, fallback);
            assert_eq!(
                String::from_utf8(replaced).unwrap(),
                format!("{ignored}\nnameserver 192.0.2.2 # upstream\n{options}")
            );
        }
        #[cfg(target_os = "linux")]
        {
            let replaced =
                rewrite_resolv_conf(b"nameserver 127.0.0.53\n", NetworkMode::Direct, || {
                    b"nameserver 10.0.2.1\nnameserver 10.0.2.15\n".to_vec()
                });
            assert_eq!(
                String::from_utf8(replaced).unwrap(),
                format!("nameserver 10.0.2.1\nnameserver 10.0.2.15\n{options}")
            );
        }
        // Host-addressed guests reach their namespace's loopback, Docker's DNS at 127.0.0.11, say,
        // and 10.0.2.1 there is a host's, but no multicast address, nor the daemon's loopback,
        // which systemd-resolved's list names.
        let host = NetworkMode::Host;
        let kept = rewrite_resolv_conf(
            b"nameserver 127.0.0.11\nnameserver 0.0.0.0\nnameserver 10.0.2.1\nnameserver 224.0.0.1\nnameserver ::1\nnameserver fe80::1%lo\n",
            host,
            || unreachable!(),
        );
        assert_eq!(
            String::from_utf8(kept).unwrap(),
            format!("nameserver 127.0.0.11\nnameserver 0.0.0.0\nnameserver 10.0.2.1\n{options}")
        );
        let replaced = rewrite_resolv_conf(b"nameserver 224.0.0.1\n", host, || {
            b"nameserver 127.0.0.53\nnameserver 192.0.2.2\n".to_vec()
        });
        assert_eq!(
            String::from_utf8(replaced).unwrap(),
            format!("nameserver 192.0.2.2\n{options}")
        );
    }
}
