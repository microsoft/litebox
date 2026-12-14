// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! 9P filesystem semantics, exercised against a real `diod` server.
//!
//! These tests drive the broker-core resolver over the [`NineP`] backend, so they cover the
//! client's protocol handling and the resolver semantics layered on it. They need `diod`
//! installed (`apt install diod`).

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use crate::fs::backend::Caller;
use crate::fs::errors::{
    FileStatusError, MkdirError, OpenError, PathError, ReadDirError, ReadError, RmdirError,
    SeekError, SetSecurityError, TruncateError, UnlinkError, WriteError,
};
use crate::fs::inode_allocator::{InodeAllocator, InodeAllocators};
use crate::fs::resolver::Resolver;
use crate::fs::{FileType, Mode, OFlags, SeekWhence};
use crate::test_platform::TestPlatform;
use crate::test_support::{FaultingBuffer, IDENTITIES};

use super::{NineP, transport};

/// A resolver over a 9P backend reached through `T`.
type NinePFs<T> = Resolver<TestPlatform, NineP<TestPlatform, T>>;

const USER: &litebox_broker_protocol::authority::Subject = &crate::test_support::subject(
    1000,
    1000,
    litebox_broker_protocol::authority::Privileges::empty(),
);

/// Attach to `server` over `transport`, building the backend the tests resolve paths through.
fn attach<T: transport::Read + transport::Write>(
    transport: T,
    server: &DiodServer,
    inode_allocator: InodeAllocator,
) -> NineP<TestPlatform, T> {
    let aname = server.export_path().to_str().unwrap();
    let username = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| std::string::String::from("nobody"));
    NineP::new(transport, 65536, &username, aname, inode_allocator)
        .expect("failed to create 9P filesystem")
}

// ---------------------------------------------------------------------------
// diod server management
// ---------------------------------------------------------------------------

/// A temporary directory exported over 9P by `diod`.
///
/// Each [`DiodServer::connect`] serves the export through its own `diod`
/// process over that process's stdin and stdout, so concurrent tests never
/// contend for ports.
struct DiodServer {
    export_dir: tempfile::TempDir,
}

impl DiodServer {
    /// Create a fresh temporary directory to export.
    fn start() -> Self {
        let export_dir = tempfile::tempdir().expect("failed to create temp dir");
        Self { export_dir }
    }

    /// Start a `diod` process that serves the export over its stdin and stdout.
    fn connect(&self) -> DiodTransport {
        let mut diod = Command::new("diod")
            .args(["--foreground", "--no-auth", "--export"])
            .arg(self.export_path())
            .args(["--rfdno", "0", "--wfdno", "1"])
            .args(["--nwthreads", "1", "-d", "100000"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to start diod – is it installed? (`apt install diod`)");
        let requests = diod.stdin.take().unwrap();
        let responses = diod.stdout.take().unwrap();
        DiodTransport {
            diod,
            requests,
            responses,
        }
    }

    /// Path to the exported directory on the host.
    fn export_path(&self) -> &Path {
        self.export_dir.path()
    }
}

/// A connection to a dedicated `diod` process that implements the litebox 9P
/// transport traits.
struct DiodTransport {
    diod: Child,
    requests: ChildStdin,
    responses: ChildStdout,
}

impl transport::Read for DiodTransport {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, transport::ReadError> {
        self.responses.read(buf).map_err(|_| transport::ReadError)
    }
}

impl transport::Write for DiodTransport {
    fn write(&mut self, buf: &[u8]) -> Result<usize, transport::WriteError> {
        self.requests.write(buf).map_err(|_| transport::WriteError)
    }
}

impl Drop for DiodTransport {
    fn drop(&mut self) {
        let _ = self.diod.kill();
        let _ = self.diod.wait();
        if let Some(mut stderr) = self.diod.stderr.take() {
            let mut output = std::string::String::new();
            let _ = stderr.read_to_string(&mut output);
            if !output.is_empty() {
                std::eprintln!("--- diod stderr ---\n{output}\n--- end diod stderr ---");
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Helper: create a connected 9P filesystem
// ---------------------------------------------------------------------------

fn connect_9p(server: &DiodServer) -> NinePFs<DiodTransport> {
    let transport = server.connect();
    Resolver::new(attach(
        transport,
        server,
        InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
    ))
}

#[test]
fn set_times_round_trips_signed_times_and_preserves_omit() {
    use crate::fs::{FileTimeUpdate, FileTimestamp, SetFileTimes};
    let server = DiodServer::start();
    std::fs::write(server.export_path().join("file"), b"data").unwrap();
    let fs = connect_9p(&server);
    let accessed = FileTimestamp {
        seconds: -123,
        nanoseconds: 987_654_321,
    };
    let modified = FileTimestamp {
        seconds: 456,
        nanoseconds: 123_456_789,
    };
    fs.set_times_at(
        USER,
        "/file",
        true,
        &SetFileTimes {
            access: FileTimeUpdate::Set(accessed),
            modify: FileTimeUpdate::Set(modified),
        },
    )
    .unwrap();
    let status = fs
        .file_status(USER, None, "/file", true)
        .unwrap()
        .times
        .unwrap();
    assert_eq!(status.accessed, accessed);
    assert_eq!(status.modified, modified);
    fs.set_times_at(
        USER,
        "/file",
        true,
        &SetFileTimes {
            access: FileTimeUpdate::Omit,
            modify: FileTimeUpdate::Now,
        },
    )
    .unwrap();
    let status = fs
        .file_status(USER, None, "/file", true)
        .unwrap()
        .times
        .unwrap();
    assert_eq!(status.accessed, accessed);
    assert!(status.modified.seconds > modified.seconds);
    let before = status;
    fs.set_times_at(
        USER,
        "/file",
        true,
        &SetFileTimes {
            access: FileTimeUpdate::Omit,
            modify: FileTimeUpdate::Omit,
        },
    )
    .unwrap();
    assert_eq!(
        fs.file_status(USER, None, "/file", true)
            .unwrap()
            .times
            .unwrap(),
        before
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn overlay_authorizes_logical_targets_even_with_a_self_enforcing_lower() {
    use crate::fs::errors::{PathError, SetSecurityError};
    use crate::fs::in_mem::{InMem, InitialNode};
    use crate::fs::overlay::Overlay;
    use crate::test_support::{ownership, subject};
    use litebox_broker_protocol::authority::Privileges;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let server = DiodServer::start();
    let file = server.export_path().join("private-file");
    std::fs::write(&file, b"server-owned data").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let dir = server.export_path().join("private-dir");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(dir.join("hidden"), b"hidden").unwrap();
    let metadata = std::fs::metadata(&file).unwrap();
    let user = &subject(
        metadata.uid().wrapping_add(1),
        metadata.gid().wrapping_add(1),
        Privileges::empty(),
    );
    let direct = connect_9p(&server);
    drop(
        direct
            .open(user, None, "/private-file", OFlags::RDONLY, Mode::empty())
            .unwrap(),
    );

    let allocators = InodeAllocators::new(crate::test_support::FILE_SERVICE);
    let upper = InMem::<TestPlatform>::new_initialized(
        [(
            "/",
            InitialNode::Directory {
                mode: Mode::RWXU | Mode::RWXG | Mode::RWXO,
                owner: ownership(0, 0),
            },
        )],
        allocators.next(),
    );
    let backend = Overlay::<TestPlatform>::new(
        upper,
        attach(server.connect(), &server, allocators.next()),
        allocators.next(),
    );
    let fs = Resolver::<TestPlatform, _>::new(backend);
    for flags in [OFlags::RDONLY, OFlags::WRONLY | OFlags::TRUNC] {
        assert!(matches!(
            fs.open(user, None, "/private-file", flags, Mode::empty()),
            Err(OpenError::AccessNotAllowed)
        ));
    }
    assert!(matches!(
        fs.open(user, None, "/private-dir", OFlags::RDONLY, Mode::empty()),
        Err(OpenError::AccessNotAllowed)
    ));
    assert!(matches!(
        fs.open(
            user,
            None,
            "/private-dir/hidden",
            OFlags::PATH,
            Mode::empty()
        ),
        Err(OpenError::PathError(PathError::NoSearchPerms))
    ));
    assert!(matches!(
        fs.chmod(user, None, "/private-file", Mode::RWXU),
        Err(SetSecurityError::NotTheOwner)
    ));
    assert!(matches!(
        fs.chown(
            user,
            None,
            "/private-file",
            true,
            Some(metadata.uid().wrapping_add(1)),
            None
        ),
        Err(SetSecurityError::NotTheOwner)
    ));
    let fd = fs
        .open(user, None, "/private-file", OFlags::PATH, Mode::empty())
        .unwrap();
    assert_eq!(fs.handle_status(Caller::default(), &fd).unwrap().size, 17);
    drop(fd);
    assert_eq!(std::fs::read(&file).unwrap(), b"server-owned data");
}

/// A transport counting the `Tgetattr` requests written through it.
struct GetattrCounter {
    inner: DiodTransport,
    getattrs: std::sync::Arc<AtomicUsize>,
}

impl transport::Read for GetattrCounter {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, transport::ReadError> {
        self.inner.read(buf)
    }
}

impl transport::Write for GetattrCounter {
    fn write(&mut self, buf: &[u8]) -> Result<usize, transport::WriteError> {
        // Each message is written whole, as `size[4] type[1] ...`; 24 is `Tgetattr`.
        if buf.get(4) == Some(&24) {
            self.getattrs.fetch_add(1, Ordering::SeqCst);
        }
        self.inner.write(buf)
    }
}

/// An overlay of a writable in-memory upper over `server`'s export, counting the `Tgetattr`
/// requests the lower layer sends.
fn counted_overlay(
    server: &DiodServer,
) -> (
    Resolver<TestPlatform, crate::fs::overlay::Overlay<TestPlatform>>,
    std::sync::Arc<AtomicUsize>,
) {
    use crate::fs::in_mem::{InMem, InitialNode};
    use crate::fs::overlay::Overlay;
    use crate::test_support::ownership;

    let getattrs = std::sync::Arc::new(AtomicUsize::new(0));
    let allocators = InodeAllocators::new(crate::test_support::FILE_SERVICE);
    let upper = InMem::<TestPlatform>::new_initialized(
        [(
            "/",
            InitialNode::Directory {
                mode: Mode::RWXU | Mode::RWXG | Mode::RWXO,
                owner: ownership(0, 0),
            },
        )],
        allocators.next(),
    );
    let lower = attach(
        GetattrCounter {
            inner: server.connect(),
            getattrs: getattrs.clone(),
        },
        server,
        allocators.next(),
    );
    let fs = Resolver::new(Overlay::<TestPlatform>::new(
        upper,
        lower,
        allocators.next(),
    ));
    (fs, getattrs)
}

/// An overlay resolves a lower file with its status, which the resolver's rename identity check
/// then reads without asking the server again.
#[test]
fn overlay_rename_over_a_lower_file_fetches_its_status_once() {
    use crate::test_support::subject;
    use litebox_broker_protocol::authority::Privileges;

    let server = DiodServer::start();
    std::fs::write(server.export_path().join("f"), b"lower").unwrap();
    let (fs, getattrs) = counted_overlay(&server);
    let root = &subject(0, 0, Privileges::all());
    drop(
        fs.open(root, None, "/g", OFlags::CREAT | OFlags::WRONLY, Mode::RWXU)
            .unwrap(),
    );
    let before = getattrs.load(Ordering::SeqCst);
    fs.rename(root, None, "/g", None, "/f").unwrap();
    // The overlay's own, as it walks `/` and finds `/f` with the status the rename reuses.
    assert_eq!(getattrs.load(Ordering::SeqCst) - before, 7);
    assert_eq!(fs.file_status(root, None, "/f", true).unwrap().size, 0);
}

/// Opening a lower-only file, and copying it up to write it or change its mode, reuse the status
/// the overlay resolved it with.
#[test]
fn overlay_lower_file_open_and_copy_up_fetch_its_status_once() {
    use crate::test_support::subject;
    use litebox_broker_protocol::authority::Privileges;

    let server = DiodServer::start();
    for name in ["read", "write", "chmod"] {
        std::fs::write(server.export_path().join(name), b"lower").unwrap();
    }
    let (fs, getattrs) = counted_overlay(&server);
    let root = &subject(0, 0, Privileges::all());
    let counted = |operation: &dyn Fn()| {
        let before = getattrs.load(Ordering::SeqCst);
        operation();
        getattrs.load(Ordering::SeqCst) - before
    };
    let counts = [
        counted(&|| {
            drop(
                fs.open(root, None, "/read", OFlags::RDONLY, Mode::empty())
                    .unwrap(),
            );
        }),
        counted(&|| {
            drop(
                fs.open(root, None, "/write", OFlags::WRONLY, Mode::empty())
                    .unwrap(),
            );
        }),
        counted(&|| fs.chmod(root, None, "/chmod", Mode::RUSR).unwrap()),
    ];
    // Each walks `/` and finds the file with the status it reuses; 4 each when it was refetched.
    assert_eq!(counts, [3, 3, 3]);
    assert_eq!(
        std::fs::read(server.export_path().join("write")).unwrap(),
        b"lower"
    );
}

#[test]
fn test_nine_p_create_and_read_file() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // Create a file and write to it
    let mut fd = fs
        .open(
            USER,
            None,
            "/hello.txt",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .expect("failed to create file via 9P");

    let data = b"Hello from litebox 9P!";
    let written = fs
        .write(&mut fd, data, None)
        .expect("failed to write via 9P");
    assert_eq!(written, data.len());

    drop(fd);

    // Verify the file exists on the host
    let host_path = server.export_path().join("hello.txt");
    assert!(host_path.exists(), "file should exist on host");
    let host_content = std::fs::read_to_string(&host_path).unwrap();
    assert_eq!(host_content, "Hello from litebox 9P!");

    // Read the file back through 9P
    let mut fd = fs
        .open(USER, None, "/hello.txt", OFlags::RDONLY, Mode::empty())
        .expect("failed to open file for reading via 9P");

    let mut buf = alloc::vec![0u8; 256];
    let bytes_read = fs
        .read(&mut fd, &mut buf, None)
        .expect("failed to read via 9P");
    assert_eq!(&buf[..bytes_read], data);

    drop(fd);
}

#[test]
fn test_nine_p_mkdir_and_readdir() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // Create directories
    fs.mkdir(USER, None, "/subdir", Mode::RWXU)
        .expect("failed to mkdir via 9P");
    fs.mkdir(USER, None, "/subdir/nested", Mode::RWXU)
        .expect("failed to mkdir nested via 9P");

    // Create a file inside the subdirectory
    let mut fd = fs
        .open(
            USER,
            None,
            "/subdir/file.txt",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .expect("failed to create file in subdir");
    fs.write(&mut fd, b"nested content", None).unwrap();
    drop(fd);

    // Read the root directory
    let fd = fs
        .open(
            USER,
            None,
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("failed to open root dir");
    let entries = fs
        .read_dir(Caller::default(), &fd)
        .expect("failed to readdir root");
    drop(fd);

    let names: alloc::vec::Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"subdir"),
        "root should contain 'subdir', got: {names:?}"
    );

    // Read the subdirectory
    let fd = fs
        .open(
            USER,
            None,
            "/subdir",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("failed to open subdir");
    let entries = fs
        .read_dir(Caller::default(), &fd)
        .expect("failed to readdir subdir");
    drop(fd);

    let names: alloc::vec::Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"nested"),
        "subdir should contain 'nested', got: {names:?}"
    );
    assert!(
        names.contains(&"file.txt"),
        "subdir should contain 'file.txt', got: {names:?}"
    );
}

#[test]
fn test_nine_p_unlink_and_rmdir() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // Create a file, then delete it
    let fd = fs
        .open(
            USER,
            None,
            "/to_delete.txt",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .expect("failed to create file");
    drop(fd);

    fs.unlink(USER, None, "/to_delete.txt")
        .expect("failed to unlink file via 9P");

    // Verify the file is gone
    assert!(
        fs.open(USER, None, "/to_delete.txt", OFlags::RDONLY, Mode::empty())
            .is_err(),
        "file should no longer exist"
    );

    // Create a directory, then remove it
    fs.mkdir(USER, None, "/to_remove", Mode::RWXU)
        .expect("failed to mkdir");
    fs.rmdir(USER, None, "/to_remove")
        .expect("failed to rmdir via 9P");

    // Verify the directory is gone on the host
    assert!(
        !server.export_path().join("to_remove").exists(),
        "directory should no longer exist on host"
    );
}

#[test]
fn tremove_fallback_preserves_entries_of_the_wrong_kind() {
    let server = DiodServer::start();
    std::fs::write(server.export_path().join("file"), b"keep").unwrap();
    std::fs::create_dir(server.export_path().join("dir")).unwrap();
    let backend = attach(
        server.connect(),
        &server,
        InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
    );
    backend.unlinkat_supported.store(false, Ordering::SeqCst);
    let fs = Resolver::<TestPlatform, _>::new(backend);

    assert!(matches!(
        fs.unlink(USER, None, "/dir"),
        Err(UnlinkError::IsADirectory)
    ));
    assert!(matches!(
        fs.rmdir(USER, None, "/file"),
        Err(RmdirError::NotADirectory)
    ));
    assert!(server.export_path().join("dir").is_dir());
    assert_eq!(
        std::fs::read(server.export_path().join("file")).unwrap(),
        b"keep"
    );
    fs.unlink(USER, None, "/file").unwrap();
    fs.rmdir(USER, None, "/dir").unwrap();
}

#[test]
fn test_nine_p_seek_and_partial_read() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // Write a file with known content
    let mut fd = fs
        .open(
            USER,
            None,
            "/seek_test.txt",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .expect("failed to create file");
    fs.write(&mut fd, b"ABCDEFGHIJ", None).unwrap();
    drop(fd);

    // Open for reading and seek
    let mut fd = fs
        .open(USER, None, "/seek_test.txt", OFlags::RDONLY, Mode::empty())
        .expect("failed to open file for reading");

    // Seek to offset 5
    let pos = fs
        .seek(&mut fd, 5, SeekWhence::RelativeToBeginning)
        .expect("failed to seek");
    assert_eq!(pos, 5);

    // Read from offset 5 → should get "FGHIJ"
    let mut buf = alloc::vec![0u8; 10];
    let n = fs.read(&mut fd, &mut buf, None).expect("failed to read");
    assert_eq!(&buf[..n], b"FGHIJ");

    drop(fd);
}

#[test]
fn test_nine_p_truncate() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // Write a file
    let mut fd = fs
        .open(
            USER,
            None,
            "/trunc_test.txt",
            OFlags::CREAT | OFlags::RDWR,
            Mode::RWXU,
        )
        .expect("failed to create file");
    fs.write(&mut fd, b"Hello, World!", None).unwrap();

    // Truncate to 5 bytes
    fs.truncate(&mut fd, 5, true)
        .expect("failed to truncate via 9P");
    drop(fd);

    // Verify on host
    let content = std::fs::read_to_string(server.export_path().join("trunc_test.txt")).unwrap();
    assert_eq!(content, "Hello");
}

#[test]
fn test_nine_p_sync() {
    let server = DiodServer::start();
    let fs = Resolver::<TestPlatform, _>::new(attach(
        server.connect(),
        &server,
        InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
    ));
    let writer = fs
        .open(
            USER,
            None,
            "/sync_test.txt",
            OFlags::CREAT | OFlags::RDWR,
            Mode::RWXU,
        )
        .unwrap();
    let reader = fs
        .open(USER, None, "/sync_test.txt", OFlags::RDONLY, Mode::empty())
        .unwrap();
    let dir = fs
        .open(USER, None, "/", OFlags::RDONLY, Mode::empty())
        .unwrap();
    for entry in [&writer, &reader, &dir] {
        for data_only in [false, true] {
            fs.sync(entry, data_only).expect("failed to sync via 9P");
        }
    }
}

#[test]
fn test_nine_p_host_files_visible() {
    let server = DiodServer::start();

    // Pre-populate some files on the host side
    std::fs::write(server.export_path().join("host_file.txt"), "from host").unwrap();
    std::fs::create_dir(server.export_path().join("host_dir")).unwrap();
    std::fs::write(
        server.export_path().join("host_dir/inner.txt"),
        "inner content",
    )
    .unwrap();

    let fs = connect_9p(&server);

    // Read file created on the host through 9P
    let mut fd = fs
        .open(USER, None, "/host_file.txt", OFlags::RDONLY, Mode::empty())
        .expect("failed to open host file via 9P");
    let mut buf = alloc::vec![0u8; 256];
    let n = fs.read(&mut fd, &mut buf, None).unwrap();
    assert_eq!(&buf[..n], b"from host");
    drop(fd);

    // List host directory through 9P
    let fd = fs
        .open(
            USER,
            None,
            "/host_dir",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("failed to open host dir via 9P");
    let entries = fs.read_dir(Caller::default(), &fd).unwrap();
    drop(fd);

    let names: alloc::vec::Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"inner.txt"),
        "host_dir should contain 'inner.txt', got: {names:?}"
    );
}

#[test]
fn test_nine_p_host_symlinks() {
    let server = DiodServer::start();
    let export = server.export_path();
    std::fs::create_dir(export.join("dir")).unwrap();
    std::fs::write(export.join("dir/file"), "target").unwrap();
    std::os::unix::fs::symlink("file", export.join("dir/rel")).unwrap();
    std::os::unix::fs::symlink("/dir", export.join("abs")).unwrap();
    std::os::unix::fs::symlink("abs/rel", export.join("chain")).unwrap();
    std::os::unix::fs::symlink("loop", export.join("loop")).unwrap();

    let fs = connect_9p(&server);
    let read = |path| {
        let mut fd = fs
            .open(USER, None, path, OFlags::RDONLY, Mode::empty())
            .unwrap_or_else(|error| panic!("open {path}: {error:?}"));
        let mut buf = alloc::vec![0u8; 16];
        let n = fs.read(&mut fd, &mut buf, None).unwrap();
        buf.truncate(n);
        buf
    };

    // Relative targets resolve from the link's directory, absolute ones from the export root, and
    // links are followed both as the final component and mid-path.
    assert_eq!(read("/dir/rel"), b"target");
    assert_eq!(read("/abs/file"), b"target");
    assert_eq!(read("/abs/rel"), b"target");
    assert_eq!(read("/chain"), b"target");

    assert_eq!(fs.read_link(USER, None, "/abs").unwrap(), "/dir");
    assert_eq!(fs.read_link(USER, None, "/abs/rel").unwrap(), "file");
    assert!(fs.read_link(USER, None, "/dir/file").is_err());

    let status = |path, follow| fs.file_status(USER, None, path, follow).unwrap().file_type;
    assert_eq!(status("/chain", false), FileType::SymbolicLink);
    assert_eq!(status("/chain", true), FileType::RegularFile);
    assert_eq!(status("/abs", true), FileType::Directory);

    assert!(matches!(
        fs.open(USER, None, "/loop", OFlags::RDONLY, Mode::empty()),
        Err(OpenError::PathError(
            crate::fs::errors::PathError::TooManySymlinks
        ))
    ));

    let fd = fs
        .open(
            USER,
            None,
            "/dir",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
    let entries = fs.read_dir(Caller::default(), &fd).unwrap();
    let rel = entries.iter().find(|entry| entry.name == "rel").unwrap();
    assert_eq!(rel.file_type, FileType::SymbolicLink);
}

// ---------------------------------------------------------------------------
// Broken-connection transport: wraps DiodTransport and breaks after N writes
// ---------------------------------------------------------------------------

/// A transport wrapper that allows a fixed number of write-message calls to
/// succeed, then fails all subsequent I/O. This simulates a connection that
/// breaks in the middle of a process.
///
/// Reads are only failed once a write has actually been rejected, so the
/// response to the last successful write is still received.
struct BrokenTransport {
    inner: DiodTransport,
    /// Number of `write` calls remaining before the connection "breaks".
    remaining_writes: AtomicUsize,
    /// Set to `true` once a write has been rejected.
    broken: AtomicBool,
}

impl BrokenTransport {
    /// Create a new `BrokenTransport` that allows `allowed_writes` successful
    /// `write` calls before all I/O starts failing.
    fn new(inner: DiodTransport, allowed_writes: usize) -> Self {
        Self {
            inner,
            remaining_writes: AtomicUsize::new(allowed_writes),
            broken: AtomicBool::new(false),
        }
    }
}

impl transport::Read for BrokenTransport {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, transport::ReadError> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(transport::ReadError);
        }
        self.inner.read(buf)
    }
}

impl transport::Write for BrokenTransport {
    fn write(&mut self, buf: &[u8]) -> Result<usize, transport::WriteError> {
        if self.remaining_writes.load(Ordering::SeqCst) == 0 {
            self.broken.store(true, Ordering::SeqCst);
            return Err(transport::WriteError);
        }
        self.remaining_writes.fetch_sub(1, Ordering::SeqCst);
        self.inner.write(buf)
    }
}

/// Helper: connect to a diod server and build a `Resolver` backed by
/// `BrokenTransport` that will break after `allowed_writes` write calls.
///
/// The version handshake and attach each consume one write, so
/// `allowed_writes` must be >= 2 for the filesystem to be constructed
/// successfully. Any FS operation after construction will consume one
/// additional write.
fn connect_9p_broken(server: &DiodServer, allowed_writes: usize) -> NinePFs<BrokenTransport> {
    let transport = server.connect();
    Resolver::new(attach(
        BrokenTransport::new(transport, allowed_writes),
        server,
        InodeAllocators::new(crate::test_support::FILE_SERVICE).next(),
    ))
}

// ---------------------------------------------------------------------------
// Broken-connection failure tests
// ---------------------------------------------------------------------------

/// Opening a file should fail with an I/O-class error when the connection
/// breaks after the filesystem has been attached.
#[test]
fn test_nine_p_broken_open() {
    let server = DiodServer::start();
    // 2 writes: version + attach. The next write (open's walk) will fail.
    let fs = connect_9p_broken(&server, 2);

    let result = fs.open(USER, None, "/anything.txt", OFlags::RDONLY, Mode::empty());
    assert!(matches!(result, Err(OpenError::Io)));
}

/// Reading from an fd obtained before the break should fail.
#[test]
fn test_nine_p_broken_read() {
    let server = DiodServer::start();

    // A nested path also verifies that the resolution pass batches ordinary components.
    std::fs::create_dir_all(server.export_path().join("parent/nested")).unwrap();
    std::fs::write(
        server.export_path().join("parent/nested/read_me.txt"),
        b"data",
    )
    .unwrap();

    // 4 writes: version + attach + walk (reused by the open) + lopen.
    // Then read will fail.
    let fs = connect_9p_broken(&server, 4);
    let mut fd = fs
        .open(
            USER,
            None,
            "/parent/nested/read_me.txt",
            OFlags::RDONLY,
            Mode::empty(),
        )
        .expect("open should succeed before break");

    let mut buf = alloc::vec![0u8; 64];
    let result = fs.read(&mut fd, &mut buf, None);
    assert!(matches!(result, Err(ReadError::Io)));
}

/// A read whose connection breaks after its first `Tread` returns what that `Tread` read.
#[test]
fn test_nine_p_broken_read_after_progress() {
    let server = DiodServer::start();

    let data: alloc::vec::Vec<u8> = (0..100_000)
        .map(|i: usize| u8::try_from(i % 251).unwrap())
        .collect();
    std::fs::write(server.export_path().join("read_me.bin"), &data).unwrap();

    // 5 writes: version + attach + walk (reused by the open) + lopen + the first Tread.
    // The second Tread fails.
    let fs = connect_9p_broken(&server, 5);
    let mut fd = fs
        .open(USER, None, "/read_me.bin", OFlags::RDONLY, Mode::empty())
        .expect("open should succeed before break");

    let mut buf = alloc::vec![0u8; data.len()];
    let n = fs
        .read(&mut fd, &mut buf, None)
        .expect("read should return the first Tread's bytes");
    assert!(n > 0 && n < data.len());
    assert_eq!(buf[..n], data[..n]);
}

/// A read whose copy faults after its first `Tread` fails, and leaves the file position where it
/// was.
#[test]
fn test_nine_p_faulting_read_after_progress() {
    let server = DiodServer::start();

    let data: alloc::vec::Vec<u8> = (0..100_000)
        .map(|i: usize| u8::try_from(i % 251).unwrap())
        .collect();
    std::fs::write(server.export_path().join("read_me.bin"), &data).unwrap();

    let fs = connect_9p(&server);
    let mut fd = fs
        .open(USER, None, "/read_me.bin", OFlags::RDONLY, Mode::empty())
        .expect("open should succeed");

    // A `Tread` carries at most 65512 bytes, so the first copy succeeds and a later one faults.
    let mut faulting = FaultingBuffer::new(data.len(), 70_000);
    let result = fs.read(&mut fd, &mut faulting, None);
    assert!(matches!(result, Err(ReadError::Broker(_))));

    let mut buf = alloc::vec![0u8; data.len()];
    let n = fs
        .read(&mut fd, &mut buf, None)
        .expect("read should succeed");
    assert_eq!(n, data.len());
    assert_eq!(buf, data);
}

/// Writing to an fd obtained before the break should fail.
#[test]
fn test_nine_p_broken_write() {
    let server = DiodServer::start();

    // 5 writes: version + attach + walk (reporting the missing file) + the clone of the parent
    // directory's fid + create. Then write will fail.
    let fs = connect_9p_broken(&server, 5);
    let mut fd = fs
        .open(
            USER,
            None,
            "/write_me.txt",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .expect("create should succeed before break");

    let result = fs.write(&mut fd, b"data", None);
    assert!(matches!(result, Err(WriteError::Io)));
}

/// mkdir should fail when the connection is broken.
#[test]
fn test_nine_p_broken_mkdir() {
    let server = DiodServer::start();
    let fs = connect_9p_broken(&server, 2);

    let result = fs.mkdir(USER, None, "/broken_dir", Mode::RWXU);
    assert!(matches!(result, Err(MkdirError::Io)));
}

/// readdir should fail when the connection breaks during the directory read.
#[test]
fn test_nine_p_broken_readdir() {
    let server = DiodServer::start();

    // 4 writes: version + attach + clone of the root fid for reading + lopen. The first Treaddir
    // fails.
    let fs = connect_9p_broken(&server, 4);
    let fd = fs
        .open(
            USER,
            None,
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("open dir should succeed before break");

    let result = fs.read_dir(Caller::default(), &fd);
    assert!(matches!(result, Err(ReadDirError::Io)));
}

/// unlink should fail when the connection is broken.
#[test]
fn test_nine_p_broken_unlink() {
    let server = DiodServer::start();

    std::fs::write(server.export_path().join("to_unlink.txt"), b"").unwrap();

    let fs = connect_9p_broken(&server, 2);
    let result = fs.unlink(USER, None, "/to_unlink.txt");
    assert!(matches!(result, Err(UnlinkError::Io)));
}

/// rmdir should fail when the connection is broken.
#[test]
fn test_nine_p_broken_rmdir() {
    let server = DiodServer::start();

    std::fs::create_dir(server.export_path().join("to_rmdir")).unwrap();

    let fs = connect_9p_broken(&server, 2);
    let result = fs.rmdir(USER, None, "/to_rmdir");
    assert!(matches!(result, Err(RmdirError::Io)));
}

/// file_status should fail when the connection is broken.
#[test]
fn test_nine_p_broken_file_status() {
    let server = DiodServer::start();
    let fs = connect_9p_broken(&server, 2);

    let result = fs.file_status(USER, None, "/", true);
    assert!(matches!(result, Err(FileStatusError::Io)));
}

/// Opens add no status request: a read-only resolver open, and a write-only open through the
/// broker's open (the macOS shim's direct open), are a walk and an `lopen`, so they succeed
/// although the `getattr` that would follow fails. `CheckAccess` always gets the status, so even
/// an existence check reports a failing `getattr`.
#[test]
fn opens_skip_the_status_that_access_checks_need() {
    use crate::fs::{FileService, check_access, open};
    use crate::readiness::{ReadinessSink, tests::TestReadinessSink};
    use crate::test_support::{TestBrokerBuilder, deployment_setting, privileged_subject};
    use crate::{CallerCredential, ObjectRights, PolicyEngine};
    use alloc::sync::Arc;
    use litebox_broker_protocol::fs::{
        AccessMasks, FileAccessMode, FileError, FileMode, FileOpenFlags, PathAnchor,
    };

    let server = DiodServer::start();
    std::fs::write(server.export_path().join("file"), b"data").unwrap();
    // 4 writes: version + attach + walk + lopen. The getattr after them fails.
    let fs = connect_9p_broken(&server, 4);
    let file = fs
        .open(USER, None, "/file", OFlags::RDONLY, Mode::empty())
        .expect("a read-only open needs no getattr");
    assert!(matches!(
        fs.handle_status(Caller::default(), &file),
        Err(FileStatusError::Io)
    ));

    let broker = TestBrokerBuilder::new(
        PolicyEngine::with_unauthenticated_rights(ObjectRights::all()),
        deployment_setting(),
    )
    .build()
    .unwrap();
    // A root process whose 9P connection breaks after `allowed_writes`, and a subject for it.
    let process = |allowed_writes| {
        let fs: Arc<dyn FileService> = Arc::new(connect_9p_broken(&server, allowed_writes));
        let process = broker
            .core
            .create_process(
                CallerCredential::Unauthenticated,
                &broker.pid_namespace,
                &fs,
                &broker.job,
                broker.host_names.clone(),
                None,
            )
            .unwrap();
        let subject = privileged_subject(&process);
        (process, subject)
    };
    let (writer, subject) = process(4);
    let sink: Arc<dyn ReadinessSink> = Arc::new(TestReadinessSink::default());
    open(
        &writer,
        PathAnchor::None,
        "/file",
        subject,
        FileAccessMode::WriteOnly,
        FileOpenFlags::NONE,
        FileMode::empty(),
        &sink,
    )
    .unwrap()
    .expect("a write-only open needs no getattr");

    // 4 writes: version + attach + walk + getattr.
    let exists = |allowed_writes| {
        let (process, subject) = process(allowed_writes);
        check_access(
            &process,
            PathAnchor::None,
            "/file",
            subject,
            true,
            AccessMasks::default(),
        )
        .unwrap()
    };
    assert_eq!(exists(4), Ok(()));
    assert_eq!(exists(3), Err(FileError::Io));
}

/// truncate should fail when the connection breaks after open.
#[test]
fn test_nine_p_broken_truncate() {
    let server = DiodServer::start();

    std::fs::write(server.export_path().join("to_trunc.txt"), b"some data").unwrap();

    // 4 writes: version + attach + walk (reused by the open) + lopen.
    // Then truncate will fail.
    let fs = connect_9p_broken(&server, 4);
    let mut fd = fs
        .open(USER, None, "/to_trunc.txt", OFlags::RDWR, Mode::empty())
        .expect("open should succeed before break");

    let result = fs.truncate(&mut fd, 0, true);
    assert!(matches!(result, Err(TruncateError::Io)));
}

/// seek (RelativeToEnd, which requires a getattr) should fail when broken.
#[test]
fn test_nine_p_broken_seek() {
    let server = DiodServer::start();

    std::fs::write(server.export_path().join("to_seek.txt"), b"data").unwrap();

    // 4 writes: version + attach + walk (reused by the open) + lopen.
    // Then the getattr for seek will fail.
    let fs = connect_9p_broken(&server, 4);
    let mut fd = fs
        .open(USER, None, "/to_seek.txt", OFlags::RDONLY, Mode::empty())
        .expect("open should succeed before break");

    let result = fs.seek(&mut fd, -1, SeekWhence::RelativeToEnd);
    assert!(matches!(result, Err(SeekError::Io)));
}

#[test]
fn test_nine_p_deep_path_walk() {
    use core::fmt::Write as _;

    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // Create a path deeper than MAXWELEM (13) to exercise walk_chunked
    let mut path = std::string::String::new();
    for i in 0..20 {
        path.push('/');
        write!(path, "d{i}").unwrap();
        fs.mkdir(USER, None, &path, Mode::RWXU)
            .expect("failed to mkdir deep path component");
    }

    // Create a file at the bottom
    let file_path = path.clone() + "/deep_file.txt";
    let mut fd = fs
        .open(
            USER,
            None,
            &file_path,
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .expect("failed to create file in deep path");
    fs.write(&mut fd, b"deep content", None).unwrap();
    drop(fd);

    // Read it back
    let mut fd = fs
        .open(USER, None, &file_path, OFlags::RDONLY, Mode::empty())
        .expect("failed to open file in deep path");
    let mut buf = alloc::vec![0u8; 64];
    let n = fs.read(&mut fd, &mut buf, None).unwrap();
    assert_eq!(&buf[..n], b"deep content");
    drop(fd);

    // Verify file_status works through the deep path
    let status = fs
        .file_status(USER, None, &file_path, true)
        .expect("failed to stat deep file");
    assert_eq!(status.file_type, FileType::RegularFile);
    assert_eq!(status.size, 12);
}

#[cfg(target_os = "linux")]
#[test]
fn test_nine_p_chmod() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // Create a file
    let fd = fs
        .open(
            USER,
            None,
            "/chmod_test.txt",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .expect("failed to create file");
    drop(fd);

    // Change permissions to read-only for user
    fs.chmod(USER, None, "/chmod_test.txt", Mode::RUSR)
        .expect("chmod failed");

    // Verify via host filesystem
    let host_path = server.export_path().join("chmod_test.txt");
    let metadata = std::fs::metadata(&host_path).unwrap();
    let host_mode = std::os::unix::fs::PermissionsExt::mode(&metadata.permissions());
    assert_eq!(
        host_mode & 0o777,
        0o400,
        "permissions should be read-only for user"
    );

    // Also verify via 9P file_status
    let status = fs
        .file_status(USER, None, "/chmod_test.txt", true)
        .expect("file_status failed");
    assert!(status.mode.contains(Mode::RUSR), "mode should contain RUSR");
    assert!(
        !status.mode.contains(Mode::WUSR),
        "mode should not contain WUSR"
    );
}

#[test]
fn test_nine_p_chown() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // Create a file
    let fd = fs
        .open(
            USER,
            None,
            "/chown_test.txt",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .expect("failed to create file");
    drop(fd);

    // Get current ownership
    let status_before = fs
        .file_status(USER, None, "/chown_test.txt", true)
        .expect("file_status failed");

    // Change group to the same value (chown to a different uid/gid requires root)
    fs.chown(
        USER,
        None,
        "/chown_test.txt",
        true,
        IDENTITIES.owner_id(status_before.owner),
        IDENTITIES.group_id(status_before.group),
    )
    .expect("chown failed");
    // Not through an open file: diod changes objects by path, so walking to the open one could
    // change a replacement instead.
    let file = fs
        .open(USER, None, "/chown_test.txt", OFlags::RDONLY, Mode::empty())
        .expect("failed to open file");
    assert!(matches!(
        fs.chown_handle(USER, &file, None, IDENTITIES.group_id(status_before.group)),
        Err(SetSecurityError::NotSupported)
    ));

    // Verify ownership hasn't changed
    let status_after = fs
        .file_status(USER, None, "/chown_test.txt", true)
        .expect("file_status failed after chown");
    assert_eq!(status_after.owner, status_before.owner);
    assert_eq!(status_after.group, status_before.group);
}

#[test]
fn test_nine_p_handle_status() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // Create a file with known content
    let mut fd = fs
        .open(
            USER,
            None,
            "/fd_stat_test.txt",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .expect("failed to create file");
    fs.write(&mut fd, b"hello fd_stat", None).unwrap();
    drop(fd);

    // Open the file and check the open-handle status
    let fd = fs
        .open(
            USER,
            None,
            "/fd_stat_test.txt",
            OFlags::RDONLY,
            Mode::empty(),
        )
        .expect("failed to open file");

    let status = fs
        .handle_status(Caller::default(), &fd)
        .expect("handle status failed");
    assert_eq!(status.file_type, FileType::RegularFile);
    assert_eq!(status.size, 13, "file size should be 13 bytes");

    // Also check the handle status on a directory
    drop(fd);

    let fd = fs
        .open(
            USER,
            None,
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .expect("failed to open root dir");
    let status = fs
        .handle_status(Caller::default(), &fd)
        .expect("handle status on dir failed");
    assert_eq!(status.file_type, FileType::Directory);
    drop(fd);
}

#[test]
fn test_nine_p_large_read_write() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    // The msize is 65536 and IOHDRSZ is 24, so the max per-message payload
    // is 65512 bytes. Write data larger than that to verify the client
    // correctly caps per-message size.
    let data_size = 100_000;
    let data: alloc::vec::Vec<u8> = (0..data_size)
        .map(|i: usize| u8::try_from(i % 251).unwrap())
        .collect();

    let mut fd = fs
        .open(
            USER,
            None,
            "/large_test.bin",
            OFlags::CREAT | OFlags::RDWR,
            Mode::RWXU,
        )
        .expect("failed to create file");

    // Write in a loop (the client caps each write to msize - IOHDRSZ)
    let mut written = 0;
    while written < data.len() {
        let n = fs
            .write(&mut fd, &&data[written..], None)
            .expect("write failed");
        assert!(n > 0, "write should make progress");
        written += n;
    }
    assert_eq!(written, data.len());

    drop(fd);

    // Read it all back in one call, with room to spare: the client sends as many `Tread`s as it
    // takes and stops at the end of the file.
    let mut fd = fs
        .open(USER, None, "/large_test.bin", OFlags::RDONLY, Mode::empty())
        .expect("failed to open file for reading");

    let mut read_buf = alloc::vec![0u8; data_size + 1];
    let n = fs.read(&mut fd, &mut read_buf, None).expect("read failed");
    assert_eq!(n, data.len());
    assert_eq!(read_buf[..n], data);

    drop(fd);
}

#[test]
fn test_nine_p_explicit_offset_read_write() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);

    let mut fd = fs
        .open(
            USER,
            None,
            "/offset_test.txt",
            OFlags::CREAT | OFlags::RDWR,
            Mode::RWXU,
        )
        .expect("failed to create file");

    // Write "AAAAAAAAAA" at offset 0 using implicit offset
    fs.write(&mut fd, b"AAAAAAAAAA", None).unwrap();

    // Write "BBBBB" at explicit offset 5 — should NOT change the fd offset
    let n = fs
        .write(&mut fd, b"BBBBB", Some(5))
        .expect("explicit offset write failed");
    assert_eq!(n, 5);

    // The fd offset should still be 10 (from the first write), not 10
    // Write "C" using implicit offset — should go at offset 10
    fs.write(&mut fd, b"C", None).unwrap();

    drop(fd);

    // Verify the final file content on host: "AAAAABBBBBC"
    let host_content =
        std::fs::read_to_string(server.export_path().join("offset_test.txt")).unwrap();
    assert_eq!(host_content, "AAAAABBBBBC");

    // Now test explicit offset reads
    let mut fd = fs
        .open(
            USER,
            None,
            "/offset_test.txt",
            OFlags::RDONLY,
            Mode::empty(),
        )
        .expect("failed to open for reading");

    // Read 5 bytes at explicit offset 5 → "BBBBB"
    let mut buf = alloc::vec![0u8; 5];
    let n = fs
        .read(&mut fd, &mut buf, Some(5))
        .expect("explicit offset read failed");
    assert_eq!(n, 5);
    assert_eq!(&buf[..n], b"BBBBB");

    // fd offset should still be 0 (explicit offset doesn't change it)
    // Read using implicit offset → should start at 0
    let mut buf = alloc::vec![0u8; 11];
    let n = fs
        .read(&mut fd, &mut buf, None)
        .expect("implicit read failed");
    assert_eq!(&buf[..n], b"AAAAABBBBBC");

    drop(fd);
}

#[test]
fn test_nine_p_append_mode_changes_after_open() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);
    let host_path = server.export_path().join("append.txt");
    std::fs::write(&host_path, "ab").unwrap();

    let mut fd = fs
        .open(
            USER,
            None,
            "/append.txt",
            OFlags::WRONLY | OFlags::APPEND,
            Mode::empty(),
        )
        .expect("failed to open for appending");
    fs.write(&mut fd, b"c", None).unwrap();
    assert_eq!(std::fs::read_to_string(&host_path).unwrap(), "abc");

    // Clearing the status flag after open makes writes use the file offset again.
    fd.set_append(false);
    fs.seek(&mut fd, 0, SeekWhence::RelativeToBeginning)
        .unwrap();
    fs.write(&mut fd, b"x", None).unwrap();
    assert_eq!(std::fs::read_to_string(&host_path).unwrap(), "xbc");
    drop(fd);
}

#[test]
fn nine_p_held_directories_name_and_walk() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);
    fs.mkdir(USER, None, "/d", Mode::RWXU).unwrap();
    fs.mkdir(USER, None, "/d/sub", Mode::RWXU).unwrap();
    let root = fs
        .open(USER, None, "/", OFlags::PATH, Mode::empty())
        .unwrap();
    assert_eq!(fs.handle_path(Caller::default(), &root, &fs).unwrap(), "/");
    // 9P cannot name other directories, so they report the name they were opened by.
    let sub = fs
        .open(
            USER,
            None,
            "/d/sub",
            OFlags::RDONLY | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
    assert_eq!(
        fs.handle_path(Caller::default(), &sub, &fs).unwrap(),
        "/d/sub"
    );
    // A directory opened for reading still walks relative paths and lists afterwards.
    drop(
        fs.open(
            USER,
            Some(sub.anchor()),
            "f",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .unwrap(),
    );
    assert!(
        fs.read_dir(Caller::default(), &sub)
            .unwrap()
            .iter()
            .any(|entry| entry.name == "f")
    );
    let parent = fs
        .open(USER, Some(sub.anchor()), "..", OFlags::PATH, Mode::empty())
        .unwrap();
    assert_eq!(
        fs.handle_status(Caller::default(), &parent)
            .unwrap()
            .node_info,
        fs.file_status(USER, None, "/d", true).unwrap().node_info
    );
    let above_root = fs
        .open(
            USER,
            Some(root.anchor()),
            "../d",
            OFlags::PATH,
            Mode::empty(),
        )
        .unwrap();
    assert_eq!(
        fs.handle_status(Caller::default(), &above_root)
            .unwrap()
            .node_info,
        fs.file_status(USER, None, "/d", true).unwrap().node_info
    );
}

#[test]
fn nine_p_held_directory_search_is_checked_by_the_server() {
    use crate::fs::errors::PathError;
    use std::os::unix::fs::PermissionsExt;

    let server = DiodServer::start();
    let fs = connect_9p(&server);
    let host = server.export_path().join("d");
    std::fs::create_dir(&host).unwrap();
    let d = fs
        .open(
            USER,
            None,
            "/d",
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
    assert!(fs.file_status(USER, Some(d.anchor()), ".", true).is_ok());

    std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o000)).unwrap();
    // The server enforces its own credentials, so match what the host allows: an unprivileged
    // server is refused, as Linux refuses `fstatat(fd, ".")`/`openat(fd, "..")` without search.
    let host_allows_search = std::fs::metadata(host.join(".")).is_ok();
    let status = fs.file_status(USER, Some(d.anchor()), ".", true);
    let parent = fs.open(USER, Some(d.anchor()), "..", OFlags::PATH, Mode::empty());
    std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o755)).unwrap();

    if host_allows_search {
        assert!(status.is_ok());
        assert!(parent.is_ok());
    } else {
        assert!(matches!(
            status,
            Err(FileStatusError::PathError(PathError::NoSearchPerms))
        ));
        assert!(matches!(
            parent,
            Err(OpenError::PathError(PathError::NoSearchPerms))
        ));
    }
    // Restoring search permission makes the held directory walkable again.
    assert!(fs.file_status(USER, Some(d.anchor()), ".", true).is_ok());
    let parent = fs
        .open(USER, Some(d.anchor()), "..", OFlags::PATH, Mode::empty())
        .unwrap();
    assert_eq!(
        fs.handle_path(Caller::default(), &parent, &fs).unwrap(),
        "/"
    );
}

#[test]
fn nine_p_removed_held_directory_has_no_name() {
    use crate::fs::errors::{PathError, WalkError};

    let server = DiodServer::start();
    let fs = connect_9p(&server);
    fs.mkdir(USER, None, "/gone", Mode::RWXU).unwrap();
    let held = [OFlags::RDONLY, OFlags::PATH].map(|flags| {
        fs.open(
            USER,
            None,
            "/gone",
            flags | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap()
    });
    for gone in &held {
        assert_eq!(
            fs.handle_path(Caller::default(), gone, &fs).unwrap(),
            "/gone"
        );
    }

    fs.rmdir(USER, None, "/gone").unwrap();

    // Like Linux, an unlinked directory has no name, rather than the name it was opened by.
    for gone in &held {
        assert!(matches!(
            fs.handle_path(Caller::default(), gone, &fs),
            Err(WalkError::PathError(PathError::NoSuchFileOrDirectory))
        ));
    }
    // Linux: getdents64 on a removed directory fails with ENOENT (probed natively).
    assert!(matches!(
        fs.read_dir(Caller::default(), &held[0]),
        Err(ReadDirError::Removed)
    ));
}

#[test]
fn nine_p_held_directory_never_acts_on_a_replacement() {
    let server = DiodServer::start();
    let fs = connect_9p(&server);
    fs.mkdir(USER, None, "/old", Mode::RWXU).unwrap();
    fs.mkdir(USER, None, "/old/sub", Mode::RWXU).unwrap();
    let sub = fs
        .open(
            USER,
            None,
            "/old/sub",
            OFlags::PATH | OFlags::DIRECTORY,
            Mode::empty(),
        )
        .unwrap();
    drop(
        fs.open(
            USER,
            Some(sub.anchor()),
            "f",
            OFlags::CREAT | OFlags::WRONLY,
            Mode::RWXU,
        )
        .unwrap(),
    );

    fs.rename(USER, None, "/old", None, "/new").unwrap();
    fs.mkdir(USER, None, "/old", Mode::RWXU).unwrap();
    fs.mkdir(USER, None, "/old/sub", Mode::RWXU).unwrap();

    // The held directory either still refers to the renamed directory or, on servers that track
    // fids by path (diod), fails as removed; it never resolves to the one now at its old path.
    match fs.file_status(USER, Some(sub.anchor()), "f", true) {
        Ok(status) => assert_eq!(
            status.node_info,
            fs.file_status(USER, None, "/new/sub/f", true)
                .unwrap()
                .node_info
        ),
        Err(error) => assert!(
            matches!(
                error,
                FileStatusError::PathError(PathError::NoSuchFileOrDirectory)
            ),
            "{error:?}"
        ),
    }
    match fs.mkdir(USER, Some(sub.anchor()), "x", Mode::RWXU) {
        Ok(()) => assert!(server.export_path().join("new/sub/x").is_dir()),
        Err(error) => assert!(
            matches!(
                error,
                MkdirError::PathError(PathError::NoSuchFileOrDirectory)
            ),
            "{error:?}"
        ),
    }
    assert!(!server.export_path().join("old/sub/x").exists());
}

/// An owner or group a `getattr` omits is unmapped, so no subject gets that class's bits: a
/// subject in group 0 is not taken for the group of a file whose group went unreported.
#[test]
fn omitted_owners_and_groups_match_no_subject() {
    use super::fcall::{GetattrMask, Qid, QidType, Rgetattr, Stat, Time};
    use crate::descriptor::SecurityDescriptor;
    use litebox_broker_protocol::authority::{Principal, Privileges};
    use litebox_broker_protocol::fs::Rights;

    let status = |mode, valid| {
        let time = Time::default();
        let attr = Rgetattr {
            valid: GetattrMask::MODE | valid,
            qid: Qid {
                typ: QidType::FILE,
                version: 0,
                path: 1,
            },
            stat: Stat {
                mode,
                uid: 0,
                gid: 0,
                nlink: 1,
                rdev: 0,
                size: 0,
                blksize: 0,
                blocks: 0,
                atime: time,
                mtime: time,
                ctime: time,
                btime: time,
                generation: 0,
                data_version: 0,
            },
        };
        super::rgetattr_to_file_status(&attr, 0, IDENTITIES).unwrap()
    };
    let omitted = status(0o040, GetattrMask::empty());
    assert_eq!(
        (omitted.owner, omitted.group),
        (Principal::UNMAPPED, Principal::UNMAPPED)
    );
    let reported = GetattrMask::UID | GetattrMask::GID;
    let readable = |mode, valid, privileges| {
        let subject = crate::test_support::subject(1000, 0, privileges);
        SecurityDescriptor::from(&status(mode, valid))
            .check(&subject, Rights::READ, false)
            .is_ok()
    };
    assert!(!readable(0o040, GetattrMask::empty(), Privileges::empty()));
    assert!(readable(0o040, reported, Privileges::empty()));
    assert!(readable(0o004, GetattrMask::empty(), Privileges::empty()));
    assert!(!readable(0o004, reported, Privileges::empty()));
    assert!(readable(0o000, GetattrMask::empty(), Privileges::all()));
}
