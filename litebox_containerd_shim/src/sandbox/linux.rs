// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Linux: the broker, or the [`vm`], below a [`guardian`], which ends it and its runners with the
//! daemon, in the container's network namespace; LiteBox's Linux runner; and containerd's root
//! file system, [`mount`]ed.

mod cgroup;
mod guardian;
mod mount;
mod vm;

use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString, OsString};
use std::fs::{File, Permissions};
use std::io::{self, Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::{AsFd as _, AsRawFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use litebox_guest_service_protocol::VOLUMES;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions};
use rustix::thread::{Gid, Uid, UnshareFlags};

use self::guardian::{GUARDIAN_MODE, VM_GUARDIAN_MODE};
pub(crate) use self::mount::{mount_rootfs, unmount_rootfs};
use super::{
    Backend, Broker, Ended, RootMount, STOP_TIMEOUT, StateDir, broker_arguments, broker_program,
    log_lines, program, stable_name,
};
use crate::rootfs::{Dns, DnsSource, check_below};
use crate::spec::{Bind, Network, NetworkMode, Plan};
use crate::{Result, internal, unsupported};

/// The installed name of LiteBox's Linux runner, which the broker runs once per guest process.
const RUNNER: &str = "litebox_runner_linux_userland";

/// Who runs as an unprivileged host user, `(uid, gid)`, instead of the daemon's (see the crate's
/// doc).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Deprivileged {
    /// Nobody: everything runs as the daemon's user.
    #[default]
    Nobody,
    /// The guardian, and the broker and its runners, or the VM's device daemon and VMM.
    Broker(u32, u32),
    /// Only the runners (`LITEBOX_ROOT_BROKER=1`).
    Runners(u32, u32),
}

fn uid_map() -> io::Result<String> {
    match std::fs::read_to_string("/proc/self/uid_map") {
        // Without user namespaces, there is only the initial one.
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok("0 0 4294967295".to_owned()),
        map => map,
    }
}

/// Who runs as an unprivileged host user (see the crate's doc); fails if `LITEBOX_USER` or
/// `LITEBOX_ROOT_BROKER` is malformed.
pub fn deprivileged() -> Result<Deprivileged> {
    let var = |name| std::env::var_os(name).map(|value| value.to_string_lossy().into_owned());
    let uid_map =
        uid_map().map_err(|err| internal(format!("cannot read /proc/self/uid_map: {err}")))?;
    let root = rustix::process::geteuid().is_root();
    choose(
        root,
        &uid_map,
        var("LITEBOX_USER").as_deref(),
        var("LITEBOX_ROOT_BROKER").as_deref(),
    )
    .map_err(|message| crate::error(crate::ttrpc::Code::FAILED_PRECONDITION, message))
}

/// [`deprivileged`]'s choice for a daemon that is `root` or not, in the user namespace of
/// `uid_map`, with `LITEBOX_USER` set to `user` and `LITEBOX_ROOT_BROKER` to `root_broker`.
fn choose(
    root: bool,
    uid_map: &str,
    user: Option<&str>,
    root_broker: Option<&str>,
) -> std::result::Result<Deprivileged, String> {
    let root_broker = match root_broker {
        None | Some("0") => false,
        Some("1") => true,
        Some(value) => return Err(format!("LITEBOX_ROOT_BROKER is {value:?}, not 0 or 1")),
    };
    // Neither root's nor 4294967295, which `setresuid` takes for "unchanged".
    let id = |id: &str| id.parse().ok().filter(|id| ![0, u32::MAX].contains(id));
    let user = match user {
        Some(value) => {
            let (uid, gid) = value.split_once(':').unwrap_or((value, value));
            let malformed =
                || format!("LITEBOX_USER is {value:?}, not a numeric uid[:gid] without 0");
            Some((
                id(uid).ok_or_else(malformed)?,
                id(gid).ok_or_else(malformed)?,
            ))
        }
        // Only where its uid 0 maps to an outer 0, conservatively the host's: rootless
        // containerd's root is the host's user.
        None if uid_map
            .lines()
            .any(|line| line.split_whitespace().take(2).eq(["0", "0"])) =>
        {
            Some((2_100_000_000, 2_100_000_000))
        }
        None => None,
    };
    Ok(match user.filter(|_| root) {
        None => Deprivileged::Nobody,
        Some((uid, gid)) if root_broker => Deprivileged::Runners(uid, gid),
        Some((uid, gid)) => Deprivileged::Broker(uid, gid),
    })
}

/// Whether `namespace` is the daemon's own network namespace.
fn is_daemons(namespace: &File) -> io::Result<bool> {
    let id = |stat: rustix::fs::Stat| (stat.st_dev, stat.st_ino);
    let daemons = rustix::fs::stat("/proc/self/ns/net")?;
    Ok(id(rustix::fs::fstat(namespace)?) == id(daemons))
}

/// The broker's network namespace, opened once for a Create, so that what Create decides from it
/// holds for the broker.
pub struct BrokerNetwork {
    /// The namespace that the broker joins, if the spec names one.
    joined: Option<File>,
    /// Whether it is the container's own: a new one, or a joined one other than the daemon's.
    /// Joined by path, the daemon's is still the daemon's, whose sysctls runc refuses.
    own: bool,
    pub mode: NetworkMode,
}

impl BrokerNetwork {
    /// Opens the namespace of `network` for the broker of `backend`.
    pub fn open(backend: Backend, network: &Network, pod: bool) -> Result<Self> {
        let joined = match network {
            Network::Join(path) => Some(open_network_namespace(path).map_err(|error| {
                crate::error(
                    crate::ttrpc::Code::FAILED_PRECONDITION,
                    format!(
                        "cannot open the network namespace {}: {error}",
                        path.display()
                    ),
                )
            })?),
            Network::Daemon | Network::New => None,
        };
        let own = match &joined {
            Some(joined) => !is_daemons(joined).map_err(|error| {
                internal(format!("cannot identify the network namespace: {error}"))
            })?,
            None => *network == Network::New,
        };
        let mode = match backend {
            Backend::Userland if own => NetworkMode::Host,
            Backend::Vm(_) if pod && own && joined.is_some() => NetworkMode::Direct,
            Backend::Userland | Backend::Vm(_) => NetworkMode::Isolated,
        };
        Ok(Self { joined, own, mode })
    }
}

/// Runs a guardian or the mount mode, and exits, if this executable's `args` ask for it.
pub fn run_private_mode(args: &[OsString]) {
    match args.get(1).and_then(|arg| arg.to_str()) {
        Some(GUARDIAN_MODE) => guardian::main(guardian::guard_broker, &args[2..]),
        Some(VM_GUARDIAN_MODE) => guardian::main(guardian::guard_vm, &args[2..]),
        Some(mount::MOUNT_MODE) => mount::main(&args[2..]),
        _ => {}
    }
}

/// The directory of every container's socket directory: `<root>/.vsock`, below the state root.
pub fn socket_root(root: &Path) -> PathBuf {
    root.join(".vsock")
}

/// The socket directory of the container `id` in `namespace`: `<root>/.vsock/<hash>`, where
/// `root` is the state root.
pub fn socket_dir(root: &Path, namespace: &str, id: &str) -> PathBuf {
    socket_root(root).join(stable_name(&[namespace.as_bytes(), id.as_bytes()]))
}

/// The broker's temporary directory, where it creates its control sockets: `tmp` in the state
/// directory `path`; with a root broker, the socket directory `sockets`, whose plain path (unlike
/// the guardian's descriptor's) its runners can follow.
pub fn temp_dir(path: &Path, sockets: &Path, deprivileged: Deprivileged) -> PathBuf {
    match deprivileged {
        Deprivileged::Runners(..) => sockets.to_owned(),
        Deprivileged::Nobody | Deprivileged::Broker(..) => path.join("tmp"),
    }
}

/// Gives who runs as an unprivileged user what they need of `state`'s directories, for `backend`.
pub fn grant_access(state: &StateDir, backend: Backend) -> io::Result<()> {
    if matches!(backend, Backend::Vm(_)) {
        // The VMM opens the payload there by path, which nobody else may replace (its `policy`
        // limits the guest); an earlier container's broker user may own the directory.
        let (group, mode) = match state.deprivileged {
            Deprivileged::Broker(_, gid) => (Some(gid), 0o710),
            Deprivileged::Nobody | Deprivileged::Runners(..) => (None, 0o700),
        };
        let daemon = rustix::process::geteuid().as_raw();
        std::os::unix::fs::lchown(&state.path, Some(daemon), group)?;
        std::fs::set_permissions(&state.path, Permissions::from_mode(mode))?;
    }
    match state.deprivileged {
        Deprivileged::Nobody => Ok(()),
        // The VMM's user uses the temporary and socket directories.
        Deprivileged::Broker(uid, gid) if matches!(backend, Backend::Vm(_)) => {
            [&state.temp(), &state.sockets]
                .into_iter()
                .try_for_each(|dir| std::os::unix::fs::lchown(dir, Some(uid), Some(gid)))
        }
        // The broker's user reads the archive there, and uses the temporary and socket directories.
        Deprivileged::Broker(uid, gid) => [&state.path, &state.temp(), &state.sockets]
            .into_iter()
            .try_for_each(|dir| std::os::unix::fs::lchown(dir, Some(uid), Some(gid))),
        // The runners' control sockets go there, but nobody else may reach the bridge.
        Deprivileged::Runners(_, gid) => {
            std::os::unix::fs::lchown(&state.sockets, None, Some(gid))?;
            std::fs::set_permissions(&state.sockets, Permissions::from_mode(0o710))
        }
    }
}

/// A pod's images (see [`StateDir::images`]), staged and removed through the directory as opened
/// before the broker ran, never by its path, which a broker that owns the state directory could
/// redirect.
pub struct Images {
    directory: OwnedFd,
    /// The broker's user's group, if another user's, which reads them.
    group: Option<u32>,
}

impl Images {
    pub fn create(&self, name: &str) -> io::Result<File> {
        use rustix::fs::{Mode, OFlags};
        let flags =
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = File::from(rustix::fs::openat(
            &self.directory,
            name,
            flags,
            Mode::from_raw_mode(0o600),
        )?);
        if let Some(gid) = self.group {
            std::os::unix::fs::fchown(&file, None, Some(gid))?;
            file.set_permissions(Permissions::from_mode(0o640))?;
        }
        Ok(file)
    }

    pub fn remove(&self, name: &str) -> io::Result<()> {
        rustix::fs::unlinkat(&self.directory, name, rustix::fs::AtFlags::empty())?;
        Ok(())
    }
}

/// Opens `state`'s new `images`, which the broker's user, if another, lists, whatever the daemon's
/// umask.
pub fn open_images(state: &StateDir, images: &Path) -> io::Result<Images> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = rustix::fs::open(images, flags, Mode::empty())?;
    let group = match state.deprivileged {
        Deprivileged::Broker(_, gid) => Some(gid),
        Deprivileged::Nobody | Deprivileged::Runners(..) => None,
    };
    if let Some(gid) = group {
        rustix::fs::fchown(&directory, None, Some(rustix::fs::Gid::from_raw(gid)))?;
        rustix::fs::fchmod(&directory, Mode::from_raw_mode(0o750))?;
    }
    Ok(Images { directory, group })
}

/// A pod's volumes (see [`StateDir::volumes`]): links at `<id>/<index>` to the application
/// containers' directory binds, whose sources are mounted once each, as the host has them, in
/// `staged`: through `virtiofsd`, each mount's files have node IDs of their own, which key the
/// guest's `flock`s. The broker serves `staged` both writable and read-only, and the links, which
/// only the guest resolves, to the view each bind needs. All is made through the directories as
/// opened, never by their paths, which a broker that owns the state directory could redirect.
// TODO: on the VM, a bind of a directory below another bind's source, such as a Kubernetes subPath,
// which the kubelet bind-mounts on its own, is staged apart, so `flock`s through the two never
// contend.
pub struct Volumes {
    path: PathBuf,
    directory: OwnedFd,
    staged: OwnedFd,
    /// The containers that bind each staged mount, by its name.
    bound: Mutex<HashMap<String, HashSet<String>>>,
}

const STAGED: &str = "staged";
/// Beside `VOLUMES`, the guest's views of [`STAGED`].
const WRITABLE: &str = "volumes-rw";
const READ_ONLY: &str = "volumes-ro";

impl Volumes {
    pub fn binds(&self) -> Vec<Bind> {
        let view = |name: &str, read_only| Bind {
            source: self.path.with_file_name(STAGED),
            destination: Path::new(VOLUMES)
                .with_file_name(name)
                .display()
                .to_string(),
            read_only,
        };
        vec![
            Bind {
                source: self.path.clone(),
                destination: VOLUMES.to_owned(),
                read_only: true,
            },
            view(WRITABLE, false),
            view(READ_ONLY, true),
        ]
    }

    /// Stages `binds`' sources and links them at `<id>/<index>`, read-only unless writable (see
    /// `litebox_guest_service_protocol::container_volume`), parents first. What is staged before
    /// a failure stays until [`Self::remove`].
    pub fn stage(&self, id: &str, binds: &[&Bind]) -> Result<()> {
        use rustix::fs::Mode;
        let mode = Mode::from_raw_mode(0o755);
        let failed = |what: &str, error: rustix::io::Errno| {
            internal(format!(
                "cannot {what} the directory binds, which need mount privilege: {error}"
            ))
        };
        rustix::fs::mkdirat(&self.directory, id, mode).map_err(|error| failed("stage", error))?;
        let container =
            open_directory(&self.directory, id).map_err(|error| failed("stage", error))?;
        rustix::fs::fchmod(&container, mode).map_err(|error| failed("stage", error))?;
        let mut staged = Vec::with_capacity(binds.len());
        for (index, bind) in binds.iter().enumerate() {
            let view = if bind.read_only { READ_ONLY } else { WRITABLE };
            let linked = self.share(id, &bind.source).and_then(|name| {
                let link = format!("../../{view}/{name}");
                rustix::fs::symlinkat(link, &container, index.to_string().as_str())?;
                Ok(name)
            });
            staged.push(linked.map_err(|error| failed("stage", error))?);
        }
        // As the guest finds them, without the sources' unbindable mounts. A mount point missing
        // from an enclosing bind is not made: in a read-only one, runc cannot either, and in a
        // writable one, which other containers may change meanwhile, it could follow a symlink.
        let at = |index: usize| {
            format!(
                "/proc/self/fd/{}/{}",
                self.staged.as_raw_fd(),
                staged[index]
            )
        };
        for bind in binds {
            let enclosing = (binds.iter().enumerate())
                .filter(|(_, other)| {
                    bind.destination
                        .strip_prefix(other.destination.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
                })
                .max_by_key(|(_, other)| other.destination.len());
            if let Some((index, other)) = enclosing {
                let below = &bind.destination[other.destination.len() + 1..];
                check_below(Path::new(&at(index)), below, &bind.destination)?;
                if !Path::new(&at(index)).join(below).is_dir() {
                    return Err(unsupported(format!(
                        "the directory bind at {} needs its mount point in the directory bind at \
                         {}, which has none",
                        bind.destination, other.destination
                    )));
                }
            }
        }
        Ok(())
    }

    /// Stages `source` unless already staged, adds `id` to the containers that bind it, and
    /// returns its name in [`STAGED`].
    fn share(&self, id: &str, source: &Path) -> rustix::io::Result<String> {
        use rustix::mount::MoveMountFlags;
        let mounts = clone_mounts(source, false)?;
        // Unique while staged: the mount holds the directory.
        let status = rustix::fs::fstat(&mounts)?;
        let name = format!("{}-{}", status.st_dev, status.st_ino);
        let mut bound = self.bound.lock().expect("the volumes' lock is poisoned");
        if !bound.contains_key(&name) {
            let mode = rustix::fs::Mode::from_raw_mode(0o755);
            match rustix::fs::mkdirat(&self.staged, &name, mode) {
                // Left by a failure.
                Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                Err(error) => return Err(error),
            }
            rustix::mount::move_mount(
                mounts,
                c"",
                &self.staged,
                name.as_str(),
                MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
            )?;
        }
        bound.entry(name.clone()).or_default().insert(id.to_owned());
        Ok(name)
    }

    /// Removes what [`Self::stage`] linked for `id`, if anything, and unmounts what no other
    /// container binds.
    pub fn remove(&self, id: &str) {
        let removed = (|| {
            let container = match open_directory(&self.directory, id) {
                Err(rustix::io::Errno::NOENT) => return Ok(()),
                opened => opened?,
            };
            let mut names = Vec::new();
            for entry in rustix::fs::Dir::read_from(&container)? {
                let name = entry?.file_name().to_owned();
                if !matches!(name.as_bytes(), b"." | b"..") {
                    names.push(name);
                }
            }
            for name in names {
                rustix::fs::unlinkat(&container, &name, rustix::fs::AtFlags::empty())?;
            }
            rustix::fs::unlinkat(&self.directory, id, rustix::fs::AtFlags::REMOVEDIR)?;
            Ok::<_, io::Error>(())
        })();
        if let Err(error) = removed {
            log::warn!("cannot remove the volumes of {id}: {error}");
        }
        let mut bound = self.bound.lock().expect("the volumes' lock is poisoned");
        bound.retain(|name, ids| {
            if !ids.remove(id) || !ids.is_empty() {
                return true;
            }
            // Never descended into: the volume is the host's.
            let path = format!("/proc/self/fd/{}/{name}", self.staged.as_raw_fd());
            if let Err(error) = unmount_rootfs(Path::new(&path)) {
                // Still staged, for a later container.
                log::warn!("cannot remove the staged volume {name}: {error}");
                return true;
            }
            let _ =
                rustix::fs::unlinkat(&self.staged, name.as_str(), rustix::fs::AtFlags::REMOVEDIR);
            false
        });
    }
}

/// `state`'s share, the tmpfs that this daemon mounted there on the first call (see
/// `vm/share.rs`), as opened then: the state directory may be the broker's user's, so that its
/// path may lead elsewhere.
fn share(state: &StateDir) -> rustix::io::Result<BorrowedFd<'_>> {
    use rustix::fs::{CWD, Mode};
    use rustix::mount::{MountFlags, MountPropagationFlags};
    if let Some(share) = state.share.get() {
        return Ok(share.as_fd());
    }
    let path = state.share();
    rustix::fs::mkdirat(CWD, &path, Mode::from_raw_mode(0o755))?;
    let mounted = (|| {
        let flags = MountFlags::NOSUID | MountFlags::NODEV | MountFlags::NOEXEC;
        rustix::mount::mount("litebox-share", &path, "tmpfs", flags, c"mode=0755,size=1m")?;
        // Left out of clones of sources that hold it (`/var/lib` holds the default state root).
        rustix::mount::mount_change(&path, MountPropagationFlags::UNBINDABLE)?;
        open_directory(CWD, &path)
    })();
    let directory = mounted.inspect_err(|_| {
        let _ = unmount_rootfs(&path);
        let _ = rustix::fs::rmdir(&path);
    })?;
    Ok(state.share.get_or_init(|| directory).as_fd())
}

/// Creates `state`'s [`Volumes`] before the broker runs, in its [`share`]; `None` on the userland
/// backend without mount privilege.
pub fn create_volumes(state: &StateDir, backend: Backend) -> Result<Option<Volumes>> {
    let path = state.volumes();
    let failed = |error: io::Error| {
        internal(format!(
            "cannot create {}, which needs mount privilege: {error}",
            path.display()
        ))
    };
    let share = match share(state) {
        Err(rustix::io::Errno::PERM) if backend == Backend::Userland => return Ok(None),
        share => share.map_err(|error| failed(error.into()))?,
    };
    let mode = rustix::fs::Mode::from_raw_mode(0o755);
    let create = |name: &str| {
        let created = rustix::fs::mkdirat(share, name, mode)
            .and_then(|()| open_directory(share, name))
            .and_then(|directory| {
                rustix::fs::fchmod(&directory, mode)?;
                Ok(directory)
            });
        created.map_err(|error| failed(error.into()))
    };
    Ok(Some(Volumes {
        directory: create("volumes")?,
        staged: create(STAGED)?,
        path,
        bound: Mutex::default(),
    }))
}

fn open_directory(
    directory: impl rustix::fd::AsFd,
    path: impl rustix::path::Arg,
) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(directory, path, flags, Mode::empty())
}

/// A detached clone of the mounts at and below `source`, private, so that no later host mount
/// reaches it, and read-only if `read_only`.
fn clone_mounts(source: &Path, read_only: bool) -> rustix::io::Result<OwnedFd> {
    use rustix::fs::CWD;
    use rustix::mount::OpenTreeFlags;
    let flags = OpenTreeFlags::OPEN_TREE_CLONE
        | OpenTreeFlags::OPEN_TREE_CLOEXEC
        | OpenTreeFlags::AT_RECURSIVE;
    let tree = rustix::mount::open_tree(CWD, source, flags)?;
    let attr = libc::mount_attr {
        attr_set: if read_only {
            libc::MOUNT_ATTR_RDONLY
        } else {
            0
        },
        attr_clr: 0,
        propagation: libc::MS_PRIVATE,
        userns_fd: 0,
    };
    // SAFETY: `mount_setattr` reads `attr`, of the size given, and the empty path.
    let set = unsafe {
        libc::syscall(
            libc::SYS_mount_setattr,
            tree.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH | libc::AT_RECURSIVE,
            &raw const attr,
            size_of::<libc::mount_attr>(),
        )
    };
    if set < 0 {
        return Err(
            rustix::io::Errno::from_io_error(&io::Error::last_os_error())
                .unwrap_or(rustix::io::Errno::IO),
        );
    }
    Ok(tree)
}

/// Lets the broker's user, if another, read `file` of `state`, whatever the daemon's umask.
fn grant_read(state: &StateDir, file: &File) -> io::Result<()> {
    if let Deprivileged::Broker(_, gid) = state.deprivileged {
        std::os::unix::fs::fchown(file, None, Some(gid))?;
        file.set_permissions(Permissions::from_mode(0o640))?;
    }
    Ok(())
}

/// Opens the network namespace at `path`, close-on-exec as std opens every file. It refuses any
/// other file, even one that `setns` takes: a process's pidfd would join that process's current
/// namespace, which may be the daemon's.
fn open_network_namespace(path: &Path) -> io::Result<File> {
    // Never blocking (on a FIFO, say).
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    // SAFETY: `NS_GET_NSTYPE` takes no argument; on a file other than a namespace, it fails.
    let kind = unsafe { libc::ioctl(file.as_raw_fd(), libc::NS_GET_NSTYPE) };
    let error = io::Error::last_os_error();
    match kind {
        libc::CLONE_NEWNET => Ok(file),
        // Another error, `EPERM` from a seccomp policy say, is not the file's.
        -1 if error.raw_os_error() != Some(libc::ENOTTY) => Err(error),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a network namespace",
        )),
    }
}

/// Brings up loopback in the new network namespace, as runc does. Runs in `pre_exec`.
fn bring_up_loopback() -> io::Result<()> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType};

    let socket = rustix::net::socket_with(
        AddressFamily::INET,
        SocketType::DGRAM,
        SocketFlags::CLOEXEC,
        None,
    )?;
    // SAFETY: zero is valid for `ifreq`. Both ioctls use it synchronously on our socket,
    // and SIOCGIFFLAGS fills the union's flags field before we read it.
    unsafe {
        let mut lo: libc::ifreq = std::mem::zeroed();
        lo.ifr_name[..2].copy_from_slice(&[b'l' as libc::c_char, b'o' as libc::c_char]);
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS, &raw mut lo) < 0 {
            return Err(io::Error::last_os_error());
        }
        lo.ifr_ifru.ifru_flags |= libc::c_short::try_from(libc::IFF_UP).expect("a 16-bit flag");
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCSIFFLAGS, &raw const lo) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Writes a sysctl in `pre_exec`. The path is already NUL-terminated to avoid allocation.
fn write_sysctl(path: &CStr, value: &str) -> rustix::io::Result<()> {
    use rustix::fs::{Mode, OFlags};

    let file = rustix::fs::open(path, OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())?;
    // A short write applied only part of the value (e.g. a list longer than a page).
    // A second write would be a separate setting, not a continuation.
    if rustix::io::write(file, value.as_bytes())? != value.len() {
        return Err(rustix::io::Errno::MSGSIZE);
    }
    Ok(())
}

/// The broker's guardian, which ends it and everything below it.
pub struct Tree {
    guardian: Pid,
    /// The daemon's end of the lifeline: its end makes the guardian kill everything below it.
    lifeline: UnixStream,
    /// Whether connections through the bridge may start (see `vm::VSOCK_STARTED`).
    vsock_started: Arc<AtomicBool>,
    attachment: Mutex<Option<vm::network::Attachment>>,
}

impl Tree {
    pub(super) fn detach(&self) {
        self.attachment.lock().expect("lock poisoned").take();
    }

    pub(super) fn bridge_open(&self) -> bool {
        self.vsock_started.load(Ordering::Relaxed)
    }
}

/// Cgroup errors leave state for retry. Unmount errors may follow a successful unmount
/// without the bundle lock, so they are only reported.
pub fn remove_leftovers(state: &StateDir, bundle: &Path) -> std::result::Result<(), String> {
    if state.lock.is_some() {
        if let Err(error) = RootMount::unmount_leftovers(bundle) {
            crate::report(format!("{error:?}"));
        }
        state
            .cleanup_cgroup()
            .map_err(|err| format!("cannot remove cgroup: {err}"))?;
    }
    Ok(())
}

/// None: the guest keeps its image's `/etc/resolv.conf`, or a bind's (CRI binds the pod's).
impl DnsSource for Network {
    fn dns(&self) -> Result<Option<Dns>> {
        Ok(None)
    }
}

impl Broker {
    /// Fails if the broker of `backend` cannot run `plan`.
    pub fn check(backend: Backend, plan: &Plan) -> Result<()> {
        if plan.cgroup.is_some() {
            cgroup::check().map_err(|err| {
                crate::error(crate::ttrpc::Code::FAILED_PRECONDITION, err.to_string())
            })?;
        }
        match backend {
            Backend::Userland => Ok(()),
            Backend::Vm(vmm) => vm::check(vmm, plan),
        }
    }

    /// Spawns the broker of `backend` serving `state`'s `archive` and the directory `binds` in
    /// `opened`, as `plan` says; calls `exited` once it exited, after [`Broker::wait`] reports it.
    pub fn spawn(
        backend: Backend,
        state: &StateDir,
        archive: File,
        binds: &[Bind],
        plan: &Plan,
        opened: BrokerNetwork,
        exited: impl FnOnce() + Send + 'static,
    ) -> Result<Self> {
        let failed = |error: io::Error| internal(format!("cannot start the broker: {error}"));
        let network = &plan.network;
        let BrokerNetwork { joined, own, mode } = opened;
        let (lifeline, guardian_socket) = UnixStream::pair().map_err(failed)?;
        // The child's own link to the daemon's executable, which it can follow after `setresuid`.
        let mut command = Command::new("/proc/self/exe");
        let scope = matches!(
            plan.cgroup.as_ref().map(|c| &c.target),
            Some(crate::spec::cgroup::Target::Scope { .. })
        );
        command.arg(match backend {
            Backend::Userland => GUARDIAN_MODE,
            Backend::Vm(_) => VM_GUARDIAN_MODE,
        });
        if scope {
            command.arg(guardian::WAIT_SCOPE);
        }
        let mut attachment = None;
        let mut ram = None;
        match backend {
            Backend::Userland => {
                // Runners of another user cannot follow the guardian's `/proc/<pid>/fd`: they get
                // the plain path of the (short) socket directory.
                let how = match state.deprivileged {
                    // Below it, `/litebox-broker-userland-XXXXXX/broker.sock` (43 bytes) must fit
                    // a socket's address (107 bytes); with the socket directory's 24, 40 are left.
                    Deprivileged::Runners(..) if state.sockets.as_os_str().len() > 107 - 43 => {
                        return Err(crate::error(
                            crate::ttrpc::Code::FAILED_PRECONDITION,
                            "with LITEBOX_ROOT_BROKER=1, the state root (LITEBOX_SHIM_STATE_ROOT) \
                             must be at most 40 bytes long",
                        ));
                    }
                    Deprivileged::Runners(..) => "plain",
                    Deprivileged::Nobody | Deprivileged::Broker(..) => "fd",
                };
                command.arg(state.temp()).arg(how).arg(broker_program());
                if let Deprivileged::Runners(uid, gid) = state.deprivileged {
                    command.arg("--runner-user").arg(format!("{uid}:{gid}"));
                }
                if mode == NetworkMode::Host {
                    // Guest sockets are the namespace's, at the addresses and ports the guests
                    // bind, so its port mappings (Docker's, CNI's) reach guest servers.
                    command.args(["--network", "host"]);
                }
                // The broker opens the archive by path.
                grant_read(state, &archive).map_err(failed)?;
                let runner = program("LITEBOX_RUNNER", RUNNER);
                command.args(broker_arguments(
                    &state.bridge(),
                    &state.archive(),
                    binds,
                    plan,
                    &runner,
                ));
            }
            Backend::Vm(vmm) => {
                if mode == NetworkMode::Direct {
                    let namespace = joined
                        .as_ref()
                        .ok_or_else(|| internal("direct VM needs a pod network namespace"))?;
                    let device = vm::network::Attachment::new(namespace).map_err(|error| {
                        internal(format!("cannot attach the VM to the pod network: {error}"))
                    })?;
                    command.args(["tap", "--"]);
                    attachment = Some(device);
                }
                ram = Some(vm::guardian_arguments(
                    vmm,
                    &mut command,
                    state,
                    archive,
                    binds,
                    plan,
                    attachment.as_ref(),
                )?);
            }
        }
        let (stderr, stderr_end) = io::pipe().map_err(failed)?;
        if let (Backend::Vm(_), Deprivileged::Broker(uid, gid)) = (backend, state.deprivileged) {
            vm::give_stderr(&stderr_end, uid, gid).map_err(failed)?;
        }
        command
            .stdin(OwnedFd::from(guardian_socket))
            .stdout(Stdio::piped())
            .stderr(stderr_end)
            .current_dir("/")
            // The broker's processes share the guardian's group.
            .process_group(0);
        let new = *network == Network::New;
        let sysctl = if own { &plan.sysctl[..] } else { &[] };
        let names: Vec<&str> = sysctl.iter().map(|(path, _)| path.as_str()).collect();
        let names = if names.is_empty() {
            String::new()
        } else {
            format!(" with the sysctls {names:?}")
        };
        // Prepared here: the hook may not allocate.
        let sysctl = sysctl
            .iter()
            .map(|(path, value)| {
                let path = CString::new(format!("/proc/sys/{path}"));
                Ok((
                    path.map_err(|_| internal("a sysctl with a NUL"))?,
                    value.clone(),
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let run_as = if let Deprivileged::Broker(uid, gid) = state.deprivileged {
            let kvm_group = match backend {
                Backend::Userland => None,
                Backend::Vm(_) => vm::kvm_group().map(Gid::from_raw),
            };
            Some((Uid::from_raw(uid), Gid::from_raw(gid), kvm_group))
        } else {
            None
        };
        let procs = cgroup::create(state, plan, ram)?;
        // SAFETY: only system calls on borrowed or owned descriptors and data prepared before
        // fork. NEWNET does not unshare the file descriptor table.
        unsafe {
            command.pre_exec(move || {
                if let Some(procs) = &procs
                    && libc::write(procs.as_raw_fd(), c"0".as_ptr().cast(), 1) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                // Before the privilege drop: both need `CAP_SYS_ADMIN`. Call setns directly:
                // rustix's libc backend can use dlsym, which may take a lock after fork.
                if let Some(joined) = &joined
                    && libc::setns(joined.as_raw_fd(), libc::CLONE_NEWNET) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if new {
                    rustix::thread::unshare_unsafe(UnshareFlags::NEWNET)?;
                    bring_up_loopback()?;
                }
                // Set as root, in the namespace: `/proc/sys/net` is the opener's namespace's.
                for (path, value) in &sysctl {
                    write_sysctl(path, value)?;
                }
                if let Some((uid, gid, kvm_group)) = run_as {
                    // The forked child has only this thread.
                    rustix::thread::set_thread_groups(kvm_group.as_slice())?;
                    rustix::thread::set_thread_res_gid(gid, gid, gid)?;
                    rustix::thread::set_thread_res_uid(uid, uid, uid)?;
                    rustix::thread::set_no_new_privs(true)?;
                }
                // The guardian takes none of the daemon's other descriptors.
                libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                );
                Ok(())
            });
        }
        let mut guardian = command.spawn().map_err(|error| match network {
            Network::Daemon => failed(error),
            Network::Join(_) | Network::New => internal(format!(
                "cannot start the broker in the container's network namespace{names}: {error}"
            )),
        })?;
        // Release the guardian's end so that an early exit gives EOF instead of a stuck PID read.
        drop(command);
        let release = || -> Result<()> {
            if scope {
                cgroup::start_scope(state, plan, ram, guardian.id())?;
                (&lifeline).write_all(&[1]).map_err(failed)?;
            }
            if let Some(device) = &attachment {
                guardian::send_tap(&lifeline, &device.tap).map_err(failed)?;
            }
            Ok(())
        };
        if let Err(error) = release() {
            // It has no children yet. If stopped, it would miss its lifeline's end.
            drop(lifeline);
            let _ = guardian.kill();
            let _ = guardian.wait();
            return Err(error);
        }
        let vsock_started = Arc::new(AtomicBool::new(backend == Backend::Userland));
        let seen = Arc::clone(&vsock_started);
        let _ = log_lines(
            "stdout",
            guardian.stdout.take().expect("piped"),
            move |line| {
                if line == vm::VSOCK_STARTED {
                    seen.store(true, Ordering::Relaxed);
                }
            },
        );
        let stderr = Mutex::new(log_lines("stderr", stderr, |_| {}));
        let group = Pid::from_child(&guardian);
        let ended = Arc::new(Ended::default());
        let reaper = Arc::clone(&ended);
        std::thread::spawn(move || {
            // Before the guardian is reaped, its pid names its group alone: whatever it left there
            // goes with it.
            while matches!(
                rustix::process::waitid(
                    WaitId::Pid(group),
                    WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
                ),
                Err(rustix::io::Errno::INTR)
            ) {}
            let _ = rustix::process::kill_process_group(group, Signal::KILL);
            // Serialize releasing the PID with stop's last check before signaling the group.
            // waitid above has already observed the exit without reaping it.
            let status = {
                let mut done = reaper.ended.lock().expect("lock poisoned");
                let status = guardian.wait();
                *done = true;
                reaper.changed.notify_all();
                status
            };
            log::info!("the broker exited: {status:?}");
            // After `ended`, which callers wait for while they hold the shim's locks.
            exited();
        });
        let mut pid = [0u8; 4];
        let broker = Self {
            pid: 0,
            ended,
            stderr,
            tree: Tree {
                guardian: group,
                lifeline,
                vsock_started,
                attachment: Mutex::new(attachment),
            },
        };
        (&broker.tree.lifeline)
            .read_exact(&mut pid)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::UnexpectedEof {
                    let why = broker.last_words();
                    internal(format!("the guardian could not start the broker: {why}"))
                } else {
                    failed(error)
                }
            })?;
        Ok(Self {
            pid: u32::from_le_bytes(pid),
            ..broker
        })
    }

    /// Ends the broker and everything below it.
    pub fn stop(&self) {
        let _ = self.tree.lifeline.shutdown(Shutdown::Both);
        if !self.wait(STOP_TIMEOUT) {
            let done = self.ended.ended.lock().expect("lock poisoned");
            if *done {
                return;
            }
            let _ = rustix::process::kill_process_group(self.tree.guardian, Signal::KILL);
            drop(done);
            log::error!("the broker's guardian did not exit in time; killing its group");
            self.wait(STOP_TIMEOUT);
        }
    }
}

#[cfg(test)]
mod tests {
    use litebox_guest_service_protocol::ContainerId;
    use std::path::{Path, PathBuf};

    use super::{Deprivileged, choose, write_sysctl};
    use crate::sandbox::StateDir;

    #[test]
    fn sysctl_writes_the_value_verbatim_and_propagates_write_errors() {
        let setting = tempfile::NamedTempFile::new().unwrap();
        let path = std::ffi::CString::new(setting.path().as_os_str().as_encoded_bytes()).unwrap();
        write_sysctl(&path, "10 20").unwrap();
        assert_eq!(std::fs::read(setting.path()).unwrap(), b"10 20");
        assert_eq!(
            write_sysctl(c"/dev/full", "1"),
            Err(rustix::io::Errno::NOSPC)
        );
    }

    #[test]
    fn root_runs_the_broker_or_its_runners_as_litebox_user_or_by_default_as_the_host_s_root() {
        let (initial, rootless) = (
            "         0          0 4294967295\n",
            "0 1002 1\n1 231072 65536\n",
        );
        let default = Deprivileged::Broker(2_100_000_000, 2_100_000_000);
        assert_eq!(choose(true, initial, None, None), Ok(default));
        assert_eq!(choose(true, "1 1000 1\n0 0 1\n", None, None), Ok(default));
        assert_eq!(
            choose(true, rootless, None, Some("1")),
            Ok(Deprivileged::Nobody)
        );
        assert_eq!(
            choose(true, rootless, Some("5:6"), Some("0")),
            Ok(Deprivileged::Broker(5, 6))
        );
        assert_eq!(
            choose(true, initial, Some("5"), Some("1")),
            Ok(Deprivileged::Runners(5, 5))
        );
        assert_eq!(
            choose(false, initial, Some("5"), None),
            Ok(Deprivileged::Nobody)
        );
        for bad in ["", "0", "0:0", "5:0", "4294967295", "5:", "x", "1:2:3"] {
            assert!(choose(true, initial, Some(bad), None).is_err(), "{bad}");
        }
        for bad in ["", "true", "2"] {
            assert!(choose(true, initial, None, Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_sockets_are_below_the_state_root() {
        let state = StateDir::at(
            PathBuf::from("/state"),
            "default",
            ContainerId::new("c").unwrap(),
        );
        assert_eq!(state.roots, [Path::new("/state")]);
        let bridge = "/state/.vsock/633d08cc16cc911b/vsock";
        assert_eq!(state.bridge(), Path::new(bridge));
        let control = state
            .temp()
            .join("litebox-broker-userland-XXXXXX/broker.sock");
        let expected = "/state/default/c/tmp/litebox-broker-userland-XXXXXX/broker.sock";
        assert_eq!(control, Path::new(expected));
    }
}
