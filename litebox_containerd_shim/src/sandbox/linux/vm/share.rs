// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The VM's directory binds, staged for one `virtiofsd`. Each directory mount below a bind is a
//! guest backend of its own, so that distinct host file systems never share a device ID; a file's
//! mount, or one whose path is not UTF-8, shares its bind's.
//!
//! Assumed: `virtiofsd` can search every mount the shim finds, and the host does not move them
//! while the VM runs.

use std::collections::HashMap;
use std::os::fd::{AsRawFd as _, BorrowedFd};
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, Mode, StatxFlags};
use rustix::mount::MoveMountFlags;

use super::super::super::StateDir;
use super::super::clone_mounts;
use super::{SHARE_TAG, add_bind};
use crate::rootfs::check_below;
use crate::spec::Bind;
use crate::{Result, internal};

/// Returns the kernel's `binds`. Mounts made before a failure stay until the share is detached. A
/// bind of a directory in the share, such as a pod's volumes, is served as it is, so that mounts
/// made there later reach the guest.
pub(super) fn mount(state: &StateDir, binds: &[Bind]) -> Result<Vec<u8>> {
    let share = state.share();
    let failed = |what: &str, path: &Path, error: rustix::io::Errno| {
        internal(format!(
            "cannot {what} {} for the VM's directory binds, which need mount privilege: {error}",
            path.display()
        ))
    };
    let handle = super::super::share(state).map_err(|error| failed("mount", &share, error))?;
    // Through the share as mounted, which its path may not lead to.
    let at = |name: &str| PathBuf::from(format!("/proc/self/fd/{}/{name}", handle.as_raw_fd()));
    let (shared, binds): (Vec<&Bind>, Vec<&Bind>) = binds
        .iter()
        .partition(|bind| bind.source.starts_with(&share));
    let binds: Vec<Bind> = binds.into_iter().cloned().collect();
    let mut staged = Vec::with_capacity(binds.len());
    for (index, bind) in binds.iter().enumerate() {
        let name = index.to_string();
        rustix::fs::mkdirat(handle, &name, Mode::from_raw_mode(0o755))
            .map_err(|error| failed("create", &share.join(&name), error))?;
        stage(&bind.source, handle, &name, bind.read_only)
            .map_err(|error| failed("stage", &bind.source, error))?;
        let id = rustix::fs::statx(handle, &name, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::MNT_ID)
            .map_err(|error| failed("find the mount at", &share.join(&name), error))?
            .stx_mnt_id;
        staged.push(id);
    }
    // Against what `virtiofsd` exports, which lacks the sources' unbindable mounts.
    for bind in &binds {
        let enclosing = (binds.iter().enumerate())
            .filter(|(_, other)| {
                at_or_below(&bind.destination, &other.destination)
                    && other.destination != bind.destination
            })
            .max_by_key(|(_, other)| other.destination.len());
        if let Some((index, other)) = enclosing {
            let below = &bind.destination[other.destination.len() + 1..];
            check_below(&at(&index.to_string()), below, &bind.destination)?;
        }
    }
    let mounts = std::fs::read("/proc/self/mountinfo")
        .map_err(|error| internal(format!("cannot read the host's mounts: {error}")))?;
    let is_dir = |point: &Path| std::fs::metadata(point).is_ok_and(|metadata| metadata.is_dir());
    let mut kernel_binds = kernel_binds(&mount_table(&mounts), &staged, &binds, is_dir)?;
    // TODO: give each host file system below a pod's volumes a device ID of its own, as the staged
    // binds' mounts get (see `kernel_binds`): through one backend, their files may report the same
    // (device, inode) pair, though their `flock`s and Unix sockets, keyed by the server's node
    // IDs, never meet.
    for bind in shared {
        let directory = bind.source.strip_prefix(&share).ok().and_then(Path::to_str);
        let directory = directory.ok_or_else(|| {
            internal(format!(
                "the bind at {} has no UTF-8 path in the share",
                bind.destination
            ))
        })?;
        add_bind(
            &mut kernel_binds,
            SHARE_TAG,
            &format!("/{directory}"),
            &bind.destination,
            !bind.read_only,
        );
    }
    Ok(kernel_binds)
}

/// Paths come from `mounts`, whose spelling of the share may differ from the state root's
/// (`/run` for `/var/run`, say).
fn kernel_binds(
    mounts: &[Mount],
    staged: &[u64],
    binds: &[Bind],
    is_dir: impl Fn(&Path) -> bool,
) -> Result<Vec<u8>> {
    let tree = Tree::new(mounts);
    let mut kernel_binds = Vec::new();
    for (&id, (index, bind)) in staged.iter().zip(binds.iter().enumerate()) {
        let root = tree.by_id.get(&id).ok_or_else(|| {
            internal(format!(
                "the staged mount of the bind at {} is not among the host's",
                bind.destination
            ))
        })?;
        // A bind nested in this one covers its mounts there, as a later mount would.
        let nested: Vec<&str> = (binds.iter())
            .map(|other| other.destination.as_str())
            .filter(|other| at_or_below(other, &bind.destination) && *other != bind.destination)
            .collect();
        for point in tree.visible(id) {
            let Some(relative) = point.strip_prefix(&root.point).ok().and_then(Path::to_str) else {
                continue;
            };
            if !relative.is_empty() && !is_dir(point) {
                continue;
            }
            let below = format!("{}/{relative}", bind.destination);
            if !relative.is_empty() && nested.iter().any(|other| at_or_below(&below, other)) {
                continue;
            }
            let (directory, destination) = if relative.is_empty() {
                (format!("/{index}"), bind.destination.clone())
            } else {
                (
                    format!("/{index}/{relative}"),
                    format!("{}/{relative}", bind.destination),
                )
            };
            let writable = !bind.read_only;
            add_bind(
                &mut kernel_binds,
                SHARE_TAG,
                &directory,
                &destination,
                writable,
            );
        }
    }
    Ok(kernel_binds)
}

fn at_or_below(path: &str, base: &str) -> bool {
    path.strip_prefix(base)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Private, so that no later host mount reaches the clone.
fn stage(
    source: &Path,
    share: BorrowedFd<'_>,
    name: &str,
    read_only: bool,
) -> rustix::io::Result<()> {
    rustix::mount::move_mount(
        clone_mounts(source, read_only)?,
        c"",
        share,
        name,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH,
    )
}

/// A line of `/proc/self/mountinfo`.
#[derive(Debug)]
struct Mount {
    id: u64,
    parent: u64,
    point: PathBuf,
}

fn mount_table(mounts: &[u8]) -> Vec<Mount> {
    use std::os::unix::ffi::OsStringExt as _;
    let number = |field: &[u8]| std::str::from_utf8(field).ok()?.parse().ok();
    mounts
        .split(|&byte| byte == b'\n')
        .filter_map(|line| {
            let mut fields = line.split(|&byte| byte == b' ');
            let id = number(fields.next()?)?;
            let parent = number(fields.next()?)?;
            let point = fields.nth(2)?;
            let point = PathBuf::from(std::ffi::OsString::from_vec(unescape(point)));
            Some(Mount { id, parent, point })
        })
        .collect()
}

/// A mountinfo field, whose space, tab, line feed and backslash are octal escapes.
fn unescape(field: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(field.len());
    let mut rest = field;
    while let Some((&byte, tail)) = rest.split_first() {
        let octal = tail
            .get(..3)
            .filter(|digits| digits.iter().all(|d| (b'0'..=b'7').contains(d)));
        match octal {
            Some(digits) if byte == b'\\' => {
                let value = digits
                    .iter()
                    .fold(0u32, |value, d| value * 8 + u32::from(d - b'0'));
                bytes.push(u8::try_from(value).unwrap_or(byte));
                rest = &tail[3..];
            }
            _ => {
                bytes.push(byte);
                rest = tail;
            }
        }
    }
    bytes
}

struct Tree<'a> {
    by_id: HashMap<u64, &'a Mount>,
    children: HashMap<u64, Vec<&'a Mount>>,
}

impl<'a> Tree<'a> {
    fn new(mounts: &'a [Mount]) -> Self {
        let mut children: HashMap<u64, Vec<&Mount>> = HashMap::new();
        for mount in mounts.iter().filter(|mount| mount.parent != mount.id) {
            children.entry(mount.parent).or_default().push(mount);
        }
        let by_id = mounts.iter().map(|mount| (mount.id, mount)).collect();
        Self { by_id, children }
    }

    fn children(&self, id: u64) -> &[&'a Mount] {
        self.children.get(&id).map_or(&[], Vec::as_slice)
    }

    /// A mount at its parent's root covers the parent and its siblings; a sibling at or above
    /// another's point covers it, as one mounted later inside it would be its child.
    fn visible(&self, root: u64) -> Vec<&'a Path> {
        let mut found = Vec::new();
        let mut pending = vec![root];
        while let Some(mut id) = pending.pop() {
            let Some(mount) = self.by_id.get(&id) else {
                continue;
            };
            let mut point = &mount.point;
            while let Some(top) = self.children(id).iter().find(|child| child.point == *point) {
                (id, point) = (top.id, &top.point);
            }
            found.push(point.as_path());
            let siblings = self.children(id);
            let mut points: HashMap<&Path, usize> = HashMap::new();
            for sibling in siblings {
                *points.entry(&sibling.point).or_default() += 1;
            }
            for child in siblings {
                let covered = child.point.ancestors().any(|point| {
                    let at = points.get(point).copied().unwrap_or(0);
                    if point == child.point { at > 1 } else { at > 0 }
                });
                if !covered {
                    pending.push(child.id);
                }
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Tree, kernel_binds, mount_table};
    use crate::spec::Bind;

    /// The share's path as the kernel has it, whatever the state root's spelling (`/var/run` for
    /// `/run`, say).
    #[test]
    fn binds_are_the_staged_mounts_and_those_visible_below() {
        let mounts = mount_table(
            b"30 1 0:2 / /run/lbx/share/0 ro - tmpfs t rw\n\
              31 30 0:3 / /run/lbx/share/0/m ro - tmpfs t rw\n\
            32 30 0:4 /f /run/lbx/share/0/f ro - ext4 /dev/a rw\n",
        );
        let bind = Bind {
            source: "/src".into(),
            destination: "/data".to_owned(),
            read_only: true,
        };
        let is_dir = |point: &Path| point != Path::new("/run/lbx/share/0/f");
        let binds = kernel_binds(&mounts, &[30], std::slice::from_ref(&bind), is_dir).unwrap();
        // Not the file's.
        assert_eq!(binds, b"share\0/0\0/data\0ro\0share\0/0/m\0/data/m\0ro\0");
        assert!(kernel_binds(&mounts, &[40], &[bind], is_dir).is_err());
    }

    #[test]
    fn mount_points_are_unescaped() {
        let mounts = b"22 1 0:21 / / rw - ext4 /dev/a rw\n\
            30 22 0:30 / /data/a\\040b rw - tmpfs tmpfs rw\n\
            31 22 0:31 / /x\\134y rw - tmpfs tmpfs rw\n";
        let points: Vec<_> = (mount_table(mounts).into_iter())
            .map(|mount| mount.point)
            .collect();
        assert_eq!(
            points,
            [Path::new("/"), Path::new("/data/a b"), Path::new("/x\\y")]
        );
    }

    /// By parents, not by lines' order: 33, listed first, was moved into 32 after it was mounted.
    #[test]
    fn visible_mounts_follow_parents() {
        let mounts = mount_table(
            b"33 32 0:1 / /s/b/moved rw - tmpfs t rw\n\
              30 1 0:2 / /s rw - tmpfs t rw\n\
              31 30 0:3 / /s/a rw - tmpfs t rw\n\
              32 30 0:4 / /s/b rw - tmpfs t rw\n\
              34 31 0:5 / /s/a/c rw - tmpfs t rw\n\
              35 30 0:6 / /s/a/d rw - tmpfs t rw\n\
              36 32 0:7 / /s/b rw - tmpfs t rw\n\
              37 36 0:8 / /s/b/e rw - tmpfs t rw\n\
              40 1 0:9 / /other rw - tmpfs t rw\n",
        );
        let mut found = Tree::new(&mounts).visible(30);
        found.sort();
        // 35 is below 31, its sibling; 33 below 36, which covers 32.
        assert_eq!(
            found,
            ["/s", "/s/a", "/s/a/c", "/s/b", "/s/b/e"].map(Path::new)
        );
    }
}
