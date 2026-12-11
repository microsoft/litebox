// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Host directories over FUSE ([`Share`]), e.g., virtiofsd behind a virtio-fs
//! device: the payload's `binds` ([`parse`]) mount their directories, as
//! `litebox_broker_userland`'s `--mount` and `--mount-ro HOST:GUEST` do: only
//! [`ReadOnly`] keeps a read-only one so, as the backend would write. Each is a
//! backend of its own, with a device ID of its own, on one connection, so that
//! directories of distinct host file systems never report the same (device,
//! inode) pair. Symlink targets are passed through unchanged: an absolute one
//! resolves from the guest's root, not from the share's.
//!
//! [`ReadOnly`]: litebox_broker_core::fs::read_only::ReadOnly

use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use litebox_broker_core::fs::fuse::transport::Transport;
use litebox_broker_core::fs::fuse::{self, Connection, Fuse};
use litebox_broker_core::fs::inode_allocator::InodeAllocator;
use litebox_platform_vm_kernel::VmKernel;

/// A FUSE server's export, whose directories `binds` mount.
pub struct Share {
    /// Names it to binds, e.g., a virtio-fs device's tag.
    pub tag: String,
    /// Reaches the FUSE server.
    pub transport: Box<dyn Transport>,
    pub binds: Vec<Bind>,
}

/// The directory `directory` of the [`Share`] `tag`'s export, at `path`.
#[derive(Debug, PartialEq, Eq)]
pub struct Bind {
    pub tag: String,
    /// Absolute and normalized; `/` for all of the export.
    pub directory: String,
    /// Absolute and normalized, neither `/` nor in `/dev` or `/proc`, which
    /// the broker serves, and unlike any other bind's.
    pub path: String,
    pub writable: bool,
}

/// Why [`parse`] rejected `binds`.
#[derive(Debug)]
pub struct BindsError {
    /// From 1.
    pub bind: usize,
}

impl fmt::Display for BindsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "bind {} is not a tag, a directory, a path and `ro` or `rw`, each ended by a NUL, \
             the paths absolute and normalized, the latter neither `/`, in `/dev` or `/proc`, nor \
             another bind's, the directory nested in another of its share's only as on the host, \
             if not the same",
            self.bind
        )
    }
}

impl core::error::Error for BindsError {}

/// Parses `binds` (see the [crate] docs).
///
/// # Errors
///
/// If `binds` does not follow the format.
pub fn parse(binds: &[u8]) -> Result<Vec<Bind>, BindsError> {
    let mut parsed: Vec<Bind> = Vec::new();
    if binds.is_empty() {
        return Ok(parsed);
    }
    let fields: Vec<&[u8]> = (binds.strip_suffix(&[0]).ok_or(BindsError { bind: 1 })?)
        .split(|&byte| byte == 0)
        .collect();
    for (index, fields) in fields.chunks(4).enumerate() {
        let error = BindsError { bind: index + 1 };
        let &[tag, directory, path, mode] = fields else {
            return Err(error);
        };
        let writable = match mode {
            b"ro" => false,
            b"rw" => true,
            _ => return Err(error),
        };
        let text = core::str::from_utf8;
        let (Ok(tag), Ok(directory), Ok(path)) = (text(tag), text(directory), text(path)) else {
            return Err(error);
        };
        let reserved = ["/dev", "/proc"].iter().any(|served| {
            path == *served
                || path
                    .strip_prefix(served)
                    .is_some_and(|rest| rest.starts_with('/'))
        });
        // A directory is two backends' only if bound twice, as Linux can bind one: one below
        // another's is mounted at its place there.
        let overlapping = (parsed.iter().filter(|bind| bind.tag == tag)).any(|bind| {
            let nested = |outer: (&str, &str), inner: (&str, &str)| {
                below(inner.0, outer.0).is_some_and(|rest| inner.1 == [outer.1, rest].join("/"))
            };
            let (this, other) = (
                (directory, path),
                (bind.directory.as_str(), bind.path.as_str()),
            );
            let overlaps = below(directory, &bind.directory).is_some()
                || below(&bind.directory, directory).is_some();
            overlaps && !nested(other, this) && !nested(this, other)
        });
        if tag.is_empty()
            || !(normalized(directory) || directory == "/")
            || !normalized(path)
            || reserved
            || overlapping
            || parsed.iter().any(|bind| bind.path == path)
        {
            return Err(error);
        }
        parsed.push(Bind {
            tag: tag.into(),
            directory: directory.into(),
            path: path.into(),
            writable,
        });
    }
    Ok(parsed)
}

/// The rest of the directory `inner` below the directory `outer`, if it is below.
fn below<'a>(inner: &'a str, outer: &str) -> Option<&'a str> {
    let rest = if outer == "/" {
        inner.strip_prefix('/')
    } else {
        inner.strip_prefix(outer)?.strip_prefix('/')
    };
    rest.filter(|rest| !rest.is_empty())
}

/// Whether `path` is absolute and normalized, and not `/`: the `Composer`
/// panics on other mount paths.
fn normalized(path: &str) -> bool {
    path.strip_prefix('/').is_some_and(|relative| {
        relative
            .split('/')
            .all(|component| !matches!(component, "" | "." | ".."))
    })
}

/// A [`Bind`]'s directory.
pub(crate) type ShareFs = Fuse<VmKernel, Box<dyn Transport>>;

/// Connects to the FUSE server at the other end of `transport`
/// (`FUSE_INIT`).
///
/// # Errors
///
/// The server could not be reached, or refused the protocol.
pub(crate) fn connect(
    transport: Box<dyn Transport>,
) -> Result<Connection<VmKernel, Box<dyn Transport>>, fuse::Error> {
    Connection::new(transport)
}

/// `directory` of `connection`'s export.
///
/// # Errors
///
/// The server could not find it, or it is no directory.
pub(crate) fn open(
    connection: &Connection<VmKernel, Box<dyn Transport>>,
    directory: &str,
    allocator: InodeAllocator,
) -> Result<ShareFs, fuse::Error> {
    Fuse::new(connection, directory, allocator)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binds_parse() {
        let bind = |tag: &str, directory: &str, path: &str, writable| Bind {
            tag: tag.into(),
            directory: directory.into(),
            path: path.into(),
            writable,
        };
        assert_eq!(parse(b"").unwrap(), []);
        // As the containerd shim writes them: any name but NUL's.
        assert_eq!(
            parse(b"a\0/\0/mnt/all\0ro\0b\0/team data\0/a\nb\0rw\0b\0/x\0/procs\0ro\0").unwrap(),
            [
                bind("a", "/", "/mnt/all", false),
                bind("b", "/team data", "/a\nb", true),
                bind("b", "/x", "/procs", false),
            ]
        );
        // The same directory twice, and nested as on the host.
        assert_eq!(parse(b"a\0/0\0/a\0ro\0a\0/0\0/b\0rw\0").unwrap().len(), 2);
        assert_eq!(
            parse(b"a\0/0/m\0/data/m\0rw\0a\0/0\0/data\0ro\0a\0/1\0/one\0ro\0b\0/0\0/b\0ro\0")
                .unwrap()
                .len(),
            4
        );
    }

    #[test]
    fn binds_reject_others() {
        for (binds, bad) in [
            (&b"a\0/0\0/data\0ro"[..], 1),
            (b"a\0/0\0/data\0", 1),
            (b"a\0/0\0/data\0rx\0", 1),
            (b"\0/0\0/data\0ro\0", 1),
            (b"a\0/0\0data\0ro\0", 1),
            (b"a\x000\0/data\0ro\0", 1),
            (b"a\0/0\0/\0ro\0", 1),
            (b"a\0/0\0/dev\0ro\0", 1),
            (b"a\0/0\0/dev/x\0ro\0", 1),
            (b"a\0/0\0/proc\0ro\0", 1),
            (b"a\0/0\0/proc/1\0ro\0", 1),
            (b"a\0/0\0/a//b\0ro\0", 1),
            (b"a\0/0\0/a/../b\0ro\0", 1),
            (b"a\0/0/\0/a\0ro\0", 1),
            (b"a\0/0\0/a\0ro\0b\0/1\0/a\0rw\0", 2),
            (b"a\0/0\0/a\0ro\0\xff\0/0\0/b\0ro\0", 2),
            (b"a\0/0\0/a\0ro\0b\0/1\0/b\0", 2),
            // One directory in two backends, below where the other is bound.
            (b"a\0/0\0/a\0ro\0a\0/0/sub\0/b\0ro\0", 2),
            (b"a\0/0/sub\0/b\0ro\0a\0/0\0/a\0ro\0", 2),
            (b"a\0/\0/a\0ro\0a\0/0\0/b\0ro\0", 2),
        ] {
            assert!(
                matches!(parse(binds), Err(BindsError { bind }) if bind == bad),
                "{binds:?}"
            );
        }
    }
}
