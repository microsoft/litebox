// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Spawning processes, their standard streams, and waiting for them.

use std::ffi::{CStr, CString, c_char, c_int, c_uint};
use std::fs::File;
use std::io::{self, IoSlice, IoSliceMut, Read as _, Write as _};
use std::net::Shutdown;
use std::os::fd::{AsFd as _, AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use litebox_guest_service_protocol::guest_service::Process;
use rustix::io::{Errno, retry_on_intr};
use rustix::net::{
    self, RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use rustix::process::{Pid, WaitOptions};
use rustix::termios::Winsize;
use tokio::io::unix::AsyncFd;
use tokio::io::{Interest, Ready};
use ttrpc::Code;

/// The search path when the environment has none, as runc's.
const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const HANG_UP_RETRY: Duration = Duration::from_millis(20);

/// A failed request, as ttrpc answers it.
pub fn status(code: Code, message: impl ToString) -> ttrpc::Error {
    ttrpc::Error::RpcStatus(ttrpc::get_status(code, message))
}

fn os_error(what: &str, error: &io::Error) -> ttrpc::Error {
    status(Code::INTERNAL, format!("{what}: {error}"))
}

/// The host ends of a process's standard streams, non-blocking; a terminal's manager is its
/// stdin and stdout.
pub struct Streams {
    pub stdin: Option<File>,
    pub stdout: File,
    pub stderr: Option<File>,
}

/// The ends of its standard streams that a process gets.
pub enum ChildStdio {
    Pipes([OwnedFd; 3]),
    /// A terminal's subsidiary, which the process opens by name in its namespaces, so that
    /// `ttyname` reports a name it can reopen.
    Terminal(CString),
    /// A terminal that the helper opens in the process's namespaces, whose `/dev` the guest
    /// service does not see; [`spawn`] registers its manager.
    NewTerminal {
        rows: u32,
        columns: u32,
    },
}

impl Streams {
    /// New pipes, or a terminal of the guest service's `/dev`, for a process in its namespaces.
    pub fn new(process: &Process) -> Result<(Self, ChildStdio), ttrpc::Error> {
        if process.terminal {
            return open_terminal(process)
                .map_err(|error| os_error("cannot open a terminal", &error));
        }
        Self::pipes()
    }

    pub fn of_terminal(manager: File) -> io::Result<Self> {
        set_nonblocking(manager.as_fd())?;
        Ok(Self {
            stdin: Some(manager.try_clone()?),
            stdout: manager,
            stderr: None,
        })
    }

    pub fn pipes() -> Result<(Self, ChildStdio), ttrpc::Error> {
        let pipe = |host_reads: bool| -> io::Result<(File, OwnedFd)> {
            let (reader, writer) = io::pipe()?;
            let (host, child) = if host_reads {
                (OwnedFd::from(reader), OwnedFd::from(writer))
            } else {
                (OwnedFd::from(writer), OwnedFd::from(reader))
            };
            set_nonblocking(host.as_fd())?;
            Ok((File::from(host), child))
        };
        let pipes = (|| Ok::<_, io::Error>((pipe(false)?, pipe(true)?, pipe(true)?)))()
            .map_err(|error| os_error("pipe", &error))?;
        let ((stdin, child_stdin), (stdout, child_stdout), (stderr, child_stderr)) = pipes;
        let streams = Self {
            stdin: Some(stdin),
            stdout,
            stderr: Some(stderr),
        };
        Ok((
            streams,
            ChildStdio::Pipes([child_stdin, child_stdout, child_stderr]),
        ))
    }
}

fn set_nonblocking(fd: BorrowedFd<'_>) -> io::Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    fcntl_setfl(fd, fcntl_getfl(fd)? | OFlags::NONBLOCK)?;
    Ok(())
}

fn open_terminal(process: &Process) -> io::Result<(Streams, ChildStdio)> {
    let (manager, subsidiary) = new_terminal(process.rows, process.columns)?;
    Ok((
        Streams::of_terminal(manager)?,
        ChildStdio::Terminal(subsidiary),
    ))
}

/// Used after `clone` too: pass a C string so no path conversion allocates.
fn open_manager() -> rustix::io::Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags};

    let flags = OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC;
    let manager = rustix::fs::open(c"/dev/ptmx", flags, Mode::empty())?;
    rustix::pty::unlockpt(&manager)?;
    Ok(manager)
}

/// Opens a terminal of `/dev/ptmx`, of `rows` and `columns`: its manager and its subsidiary's name.
pub fn new_terminal(rows: u32, columns: u32) -> io::Result<(File, CString)> {
    let manager = File::from(open_manager()?);
    let subsidiary = rustix::pty::ptsname(&manager, Vec::new())?;
    set_window_size(&manager, rows, columns)?;
    Ok((manager, subsidiary))
}

/// Sets the size of the terminal of `manager`, which signals its foreground process group.
pub fn set_window_size(manager: &File, rows: u32, columns: u32) -> io::Result<()> {
    rustix::termios::tcsetwinsize(manager, window_size(rows, columns))?;
    Ok(())
}

/// Runs `io` on `file` until it does not block. A terminal's manager reports a hang-up while its
/// subsidiary is closed, and the runtime keeps reporting it once seen: tries without other
/// readiness are spaced by [`HANG_UP_RETRY`] rather than spin.
pub async fn when_ready<T>(
    file: &AsyncFd<File>,
    interest: Interest,
    mut io: impl FnMut(&File) -> io::Result<T>,
) -> io::Result<T> {
    loop {
        let hung_up_only = {
            let mut guard = file.ready(interest).await?;
            let hung_up_only = (guard.ready() & (Ready::READABLE | Ready::WRITABLE)).is_empty();
            match guard.try_io(|file| io(file.get_ref())) {
                Ok(result) => return result,
                Err(_would_block) => hung_up_only,
            }
        };
        if hung_up_only {
            tokio::time::sleep(HANG_UP_RETRY).await;
        }
    }
}

/// The steps of a process's start that can fail, as it reports them.
const STAGES: [&str; 18] = [
    "setsid",
    "setting the controlling terminal",
    "redirecting stdio",
    "chdir",
    "execve",
    "joining the namespaces",
    "clone",
    "handing the process over",
    "waiting to run",
    "making mounts private",
    "entering the container's root",
    "looking up the program",
    "starting the container's setup",
    "mounting the container's root",
    "unpacking the image",
    "opening a terminal",
    "waiting to start",
    "binding a volume",
];

/// The stage that fails when no executable file is found for the program.
const LOOKUP: u8 = 11;
// A container's setup's stages (see `STAGES`).
pub const EXECVE: u8 = 4;
pub const PRIVATE: u8 = 9;
pub const ROOT: u8 = 10;
pub const SETUP: u8 = 12;
pub const MOUNT: u8 = 13;
pub const UNPACK: u8 = 14;
pub const TERMINAL: u8 = 15;
pub const WAIT: u8 = 16;
pub const VOLUME: u8 = 17;
/// What a container's setup sends once ready, with its terminal's manager, if any. A failure
/// sends a stage, an errno, and maybe the error's text.
pub const READY: u8 = u8::MAX;

/// The namespaces of a spawned process.
#[derive(Clone, Copy, Debug)]
pub enum Namespaces<'a> {
    /// The guest service's.
    Shared,
    /// Those of the process a pidfd refers to: only guest root may join them.
    Of(BorrowedFd<'a>),
}

/// A spawned process.
#[derive(Debug)]
pub struct Spawned {
    pub pid: libc::pid_t,
    /// Names the process even once its pid names another.
    pub pidfd: OwnedFd,
}

/// What a process execs, prepared before a fork: the child may not allocate.
struct Prepared {
    program: CString,
    /// `PATH`'s, unless `program` names a path.
    search: Option<CString>,
    /// Room for any candidate (see [`find_program`]).
    scratch: Vec<u8>,
    cwd: CString,
    // What `argv` and `envp` point into.
    _strings: (Vec<CString>, Vec<CString>),
    argv: Vec<*const c_char>,
    envp: Vec<*const c_char>,
}

impl Prepared {
    fn new(process: &Process) -> Result<Self, ttrpc::Error> {
        let invalid =
            |what: &str| status(Code::INVALID_ARGUMENT, format!("{what} holds a NUL byte"));
        let program = process
            .args
            .first()
            .ok_or_else(|| status(Code::INVALID_ARGUMENT, "no args"))?;
        let strings = |values: &[String], what| {
            values
                .iter()
                .map(|value| CString::new(value.as_bytes()).map_err(|_| invalid(what)))
                .collect::<Result<Vec<_>, _>>()
        };
        let (args, env) = (
            strings(&process.args, "args")?,
            strings(&process.env, "env")?,
        );
        // As `execvp` looks for it, but in the child, where paths and symlinks are the container's.
        let search = (!program.contains('/'))
            .then(|| {
                let search = (process.env.iter())
                    .find_map(|var| var.strip_prefix("PATH="))
                    .unwrap_or(DEFAULT_PATH);
                CString::new(search).map_err(|_| invalid("env"))
            })
            .transpose()?;
        // Room for the longest candidate, which the child builds each candidate in.
        let longest = (search.iter())
            .flat_map(|search| search.to_bytes().split(|&byte| byte == b':'))
            .map(<[u8]>::len)
            .max()
            .unwrap_or(0);
        let pointers = |strings: &[CString]| -> Vec<*const c_char> {
            strings
                .iter()
                .map(|s| s.as_ptr())
                .chain([std::ptr::null()])
                .collect()
        };
        let (arg_pointers, env_pointers) = (pointers(&args), pointers(&env));
        Ok(Self {
            program: CString::new(program.as_bytes()).map_err(|_| invalid("args"))?,
            search,
            scratch: vec![0_u8; longest + program.len() + 2],
            cwd: CString::new(process.cwd.as_bytes()).map_err(|_| invalid("cwd"))?,
            _strings: (args, env),
            argv: arg_pointers,
            envp: env_pointers,
        })
    }
}

pub const MAX_REPORT: usize = 4096;

fn reported(failure: &[u8], program: &str) -> ttrpc::Error {
    match *failure {
        [LOOKUP, ..] => status(
            Code::NOT_FOUND,
            format!("{program:?}: executable file not found"),
        ),
        [stage, e0, e1, e2, e3, ref text @ ..] => {
            let stage = STAGES.get(usize::from(stage)).copied().unwrap_or("setup");
            if text.is_empty() {
                let errno = i32::from_ne_bytes([e0, e1, e2, e3]);
                os_error(stage, &io::Error::from_raw_os_error(errno))
            } else {
                let text = String::from_utf8_lossy(text);
                status(Code::INTERNAL, format!("{stage}: {text}"))
            }
        }
        _ => status(Code::INTERNAL, "a truncated start report"),
    }
}

/// Forks and execs `process` with `stdio` in a session of its own, in `namespaces`, and returns it
/// once `execve` succeeded; a child that failed is reaped. Every
/// descriptor of the guest service is close-on-exec, so the process gets only its stdio.
///
/// To join namespaces, which LiteBox allows only a single-threaded process, a forked helper
/// joins them, then creates the process as its sibling, the guest service's child, as runc's
/// `nsexec` does. The helper hands its pidfd over before it runs, so that it runs only once the
/// guest service can name it, and once `register` took a [`ChildStdio::NewTerminal`]'s manager,
/// which, failing, keeps it from running.
pub fn spawn<T>(
    process: &Process,
    stdio: &ChildStdio,
    namespaces: Namespaces<'_>,
    register: impl FnOnce(Option<File>) -> Result<T, ttrpc::Error>,
) -> Result<(Spawned, T), ttrpc::Error> {
    spawn_with(process, stdio, namespaces, register, false)
}

/// As [`spawn`]; with `lose_handoff`, for tests, which can't join namespaces without root, a
/// helper skips joining and loses its process before handing it over.
fn spawn_with<T>(
    process: &Process,
    stdio: &ChildStdio,
    namespaces: Namespaces<'_>,
    register: impl FnOnce(Option<File>) -> Result<T, ttrpc::Error>,
    lose_handoff: bool,
) -> Result<(Spawned, T), ttrpc::Error> {
    let mut prepared = Prepared::new(process)?;
    let (mut report, report_writer) = io::pipe().map_err(|error| os_error("pipe", &error))?;
    let writer = report_writer.as_fd();
    let spawned = match namespaces {
        Namespaces::Of(init) => {
            let (go, go_writer) = io::pipe().map_err(|error| os_error("pipe", &error))?;
            let (socket, helper_socket) =
                UnixStream::pair().map_err(|error| os_error("socketpair", &error))?;
            let handoff = Handoff {
                socket: helper_socket,
                go,
                go_writer,
                lose: lose_handoff,
            };
            let (helper, mut go_writer) =
                spawn_join_helper(init, &mut prepared, stdio, writer, handoff)
                    .map_err(|error| os_error("clone", &error))?;
            let received = receive(&socket);
            // Unless the reaper reaped it first.
            let _ = wait(helper, true);
            match received {
                // It runs, now that it can be named; or, without its go, exits without running.
                Ok(Some((pid, [Some(pidfd), manager]))) => {
                    let registered = register(manager.map(File::from))?;
                    go_writer
                        .write_all(&[1])
                        .map_err(|error| os_error("letting the process run", &error))?;
                    Some((Spawned { pid, pidfd }, registered))
                }
                // The helper failed, as it reported.
                Ok(None) => None,
                // Without its go, it exits without running.
                Ok(Some(_)) => return Err(status(Code::INTERNAL, "no pidfd")),
                Err(error) => return Err(os_error("receiving the process's pidfd", &error)),
            }
        }
        Namespaces::Shared => {
            let registered = register(None)?;
            let process = spawn_shared(&mut prepared, stdio, writer)
                .map_err(|error| os_error("clone", &error))?;
            Some((process, registered))
        }
    };
    drop(report_writer);
    // The report pipe ends at `execve`, being close-on-exec, or carries the failed stage.
    let mut failure = Vec::new();
    let _ = report.read_to_end(&mut failure);
    if failure.is_empty() {
        return spawned.ok_or_else(|| status(Code::INTERNAL, "the helper ended without a report"));
    }
    if let Some((process, _)) = &spawned {
        // Unless the reaper reaped it first.
        let _ = wait(process.pid, true);
    }
    Err(reported(&failure, &process.args[0]))
}

/// A container's init process, ready to run its program (see [`start_entry`]).
pub struct Created {
    pub pid: libc::pid_t,
    pub pidfd: OwnedFd,
    pub control: UnixStream,
    pub manager: Option<File>,
}

pub struct Root<'a> {
    /// The guest service's executable.
    pub setup: &'a CStr,
    /// The container's root's mount, or its mount point for `image`.
    pub path: &'a str,
    pub image: Option<&'a str>,
    /// The directories bound into an image's root, by their paths in it, parents first.
    pub volumes: Vec<(String, String)>,
}

pub struct Cloned {
    pub pid: libc::pid_t,
    pidfd: OwnedFd,
    control: UnixStream,
}

/// Clones a container's init process into new PID and mount namespaces, where it execs the guest
/// service's setup (see `crate::setup`), as runc's `create` does `runc init`.
pub fn create_entry(
    process: &Process,
    pipes: Option<[OwnedFd; 3]>,
    root: &Root<'_>,
) -> Result<Cloned, ttrpc::Error> {
    // Fails a bad one now rather than at its start.
    Prepared::new(process)?;
    // Over its socket: the program's arguments and environment would not fit beside its own.
    let spec = crate::setup::Spec {
        process: process.clone(),
        root: root.path.to_owned(),
        image: root.image.map(str::to_owned),
        volumes: root.volumes.clone(),
    }
    .encode()
    .map_err(|error| status(Code::INTERNAL, format!("cannot encode the setup: {error}")))?;
    let (control, setup_control) =
        UnixStream::pair().map_err(|error| os_error("socketpair", &error))?;
    let Spawned { pid, pidfd } = spawn_setup(root.setup, pipes.as_ref(), setup_control.as_fd())
        .map_err(|error| os_error("clone", &error))?;
    // Before the spec's write, which a setup that ended would otherwise block, with its socket.
    drop((setup_control, pipes));
    // A setup that failed to start reported it instead; one that waits for the rest fails at EOF.
    if (&control).write_all(&spec).is_err() {
        let _ = control.shutdown(Shutdown::Write);
    }
    Ok(Cloned {
        pid,
        pidfd,
        control,
    })
}

/// Waits for a container's init process to make its root; one that failed ends.
pub async fn wait_ready(cloned: Cloned, program: &str) -> Result<Created, ttrpc::Error> {
    let Cloned {
        pid,
        pidfd,
        control,
    } = cloned;
    let mut message = [0; MAX_REPORT];
    let error = match receive_ready(control, &mut message).await {
        Ok((control, 1, manager)) if message[0] == READY => {
            return Ok(Created {
                pid,
                pidfd,
                control,
                manager: manager.map(File::from),
            });
        }
        Ok((_, 0, _)) => status(Code::INTERNAL, "the setup ended unreported"),
        Ok((_, length, _)) => reported(&message[..length], program),
        Err(error) => os_error("waiting for the setup", &error),
    };
    // With its root's mount, which pins the mount point.
    kill_and_wait(&pidfd).await;
    Err(error)
}

/// Kills the process `pidfd` names, and waits for its end without reaping it, which the reaper
/// does.
pub async fn kill_and_wait(pidfd: &OwnedFd) {
    let _ = signal(pidfd, libc::SIGKILL);
    // Readable once it ended.
    if let Ok(pidfd) = AsyncFd::with_interest(pidfd.as_fd(), Interest::READABLE) {
        let _ = pidfd.readable().await;
    }
}

/// Lets a container's init process run `program`; returns once it execed it.
pub fn start_entry(mut control: UnixStream, program: &str) -> Result<(), ttrpc::Error> {
    control
        .write_all(&[1])
        .map_err(|error| os_error("starting the container", &error))?;
    // Close-on-exec.
    let mut failure = Vec::new();
    control
        .read_to_end(&mut failure)
        .map_err(|error| os_error("starting the container", &error))?;
    if failure.is_empty() {
        return Ok(());
    }
    Err(reported(&failure, program))
}

/// `/dev/pts/`, a decimal 32-bit index, and a NUL.
const TERMINAL_NAME: usize = b"/dev/pts/4294967295\0".len();

fn window_size(rows: u32, columns: u32) -> Winsize {
    Winsize {
        ws_row: u16::try_from(rows).unwrap_or(u16::MAX),
        ws_col: u16::try_from(columns).unwrap_or(u16::MAX),
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

/// Like `new_terminal`, but the forked helper cannot allocate a `CString` with `ptsname`.
fn open_new_terminal(
    name: &mut [u8; TERMINAL_NAME],
    size: Winsize,
) -> rustix::io::Result<(OwnedFd, &CStr)> {
    let manager = open_manager()?;
    let mut index: c_uint = 0;
    // SAFETY: TIOCGPTN writes one unsigned int to the supplied pointer.
    if unsafe { libc::ioctl(manager.as_raw_fd(), libc::TIOCGPTN, &raw mut index) } < 0 {
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return Err(Errno::from_raw_os_error(errno));
    }
    rustix::termios::tcsetwinsize(&manager, size)?;
    let prefix = b"/dev/pts/";
    let index = rustix::path::DecInt::new(index);
    let digits = index.as_c_str().to_bytes_with_nul();
    let (path, suffix) = name.split_at_mut(prefix.len());
    path.copy_from_slice(prefix);
    suffix[..digits.len()].copy_from_slice(digits);
    let name = CStr::from_bytes_until_nul(name).map_err(|_| Errno::INVAL)?;
    Ok((manager, name))
}

/// Only the parent returns from these launchers. The child must never run a caller's callback.
fn spawn_shared(
    prepared: &mut Prepared,
    stdio: &ChildStdio,
    report: BorrowedFd<'_>,
) -> io::Result<Spawned> {
    // SAFETY: `child` only makes async-signal-safe calls, then execs or exits.
    match unsafe { clone_with_pidfd(CloneMode::Shared) }? {
        Some(process) => Ok(process),
        None => child(prepared, stdio, None, report),
    }
}

/// The parent keeps only the writer that lets the process run. Dropping the helper's
/// socket here lets the parent observe EOF if the helper exits without a handoff.
fn spawn_join_helper(
    init: BorrowedFd<'_>,
    prepared: &mut Prepared,
    stdio: &ChildStdio,
    report: BorrowedFd<'_>,
    handoff: Handoff,
) -> io::Result<(libc::pid_t, io::PipeWriter)> {
    // SAFETY: `join_and_spawn` makes only async-signal-safe calls and never returns.
    match unsafe { clone(None) }? {
        0 => join_and_spawn(init, prepared, stdio, report, handoff),
        pid => Ok((pid, handoff.go_writer)),
    }
}

/// Execs the guest service's setup in new PID and mount namespaces.
fn spawn_setup(
    setup: &CStr,
    pipes: Option<&[OwnedFd; 3]>,
    report: BorrowedFd<'_>,
) -> io::Result<Spawned> {
    let argv = [
        c"litebox-guest-service".as_ptr(),
        crate::setup::MODE.as_ptr(),
        std::ptr::null(),
    ];
    let envp = [std::ptr::null::<c_char>()];
    let fds = pipes.map(|pipes| pipes.each_ref().map(AsRawFd::as_raw_fd));
    // SAFETY: the child only redirects descriptors, execs or reports failure and exits.
    if let Some(process) = unsafe { clone_with_pidfd(CloneMode::ContainerInit) }? {
        return Ok(process);
    }
    // SAFETY: the descriptors are borrowed for this call. `setup` and the null-terminated
    // argument and environment arrays remain valid through execve.
    unsafe {
        for (target, fd) in fds.into_iter().flatten().enumerate() {
            if libc::dup2(fd, c_int::try_from(target).unwrap_or_default()) < 0 {
                fail(report, 2);
            }
        }
        // Open across `execve`.
        if libc::dup2(report.as_raw_fd(), crate::setup::CONTROL) < 0 {
            fail(report, SETUP);
        }
        libc::execve(setup.as_ptr(), argv.as_ptr(), envp.as_ptr());
        fail(report, SETUP)
    }
}

/// The only placements for processes that the service tracks through a pidfd.
enum CloneMode {
    Shared,
    ContainerInit,
    /// The helper's sibling, so the guest service reaps it.
    NamespaceChild,
}

/// Returns the child and its pidfd in the parent, and `None` in the child.
///
/// # Safety
///
/// The child may make only async-signal-safe calls until it execs or exits.
unsafe fn clone_with_pidfd(mode: CloneMode) -> io::Result<Option<Spawned>> {
    let mut pidfd = -1;
    // SAFETY: the caller upholds the post-fork restrictions in the child.
    let pid = unsafe { clone(Some((mode, &mut pidfd))) }?;
    if pid == 0 {
        return Ok(None);
    }
    // SAFETY: CLONE_PIDFD created this descriptor in the parent, which now owns it.
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd) };
    Ok(Some(Spawned { pid, pidfd }))
}

/// Forks a helper (`None`) or a process with a pidfd. Returns 0 in the child.
///
/// # Safety
///
/// The child may make only async-signal-safe calls until it execs or exits.
unsafe fn clone(process: Option<(CloneMode, &mut RawFd)>) -> io::Result<libc::pid_t> {
    let (flags, pidfd) = match process {
        None => (libc::SIGCHLD, std::ptr::null_mut()),
        Some((mode, fd)) => {
            let placement = match mode {
                CloneMode::Shared => 0,
                CloneMode::ContainerInit => libc::CLONE_NEWPID | libc::CLONE_NEWNS,
                CloneMode::NamespaceChild => libc::CLONE_PARENT,
            };
            (
                libc::SIGCHLD | libc::CLONE_PIDFD | placement,
                std::ptr::from_mut(fd),
            )
        }
    };
    // SAFETY: no mode shares memory or the descriptor table, and CLONE_PIDFD always
    // has a writable slot. The caller controls the child's execution until exec or exit.
    let pid = unsafe {
        libc::syscall(
            libc::SYS_clone,
            libc::c_ulong::from(flags.cast_unsigned()),
            0usize,
            pidfd,
            0usize,
            0usize,
        )
    };
    if pid < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(libc::pid_t::try_from(pid).expect("clone returns a pid"))
}

/// How a helper hands the process it creates over to the guest service.
struct Handoff {
    /// Where it sends the process's pid and pidfd, and a terminal's manager.
    socket: UnixStream,
    /// What the process waits on before it runs, which ends without a byte if the guest service
    /// failed to take it; and the guest service's end, which the helper closes.
    go: io::PipeReader,
    go_writer: io::PipeWriter,
    /// Whether to skip joining and lose the process before handing it over (see [`spawn_with`]).
    lose: bool,
}

/// The pidfd and, for a terminal, its manager. The helper may only use stack storage.
const CONTROL_SPACE: usize = rustix::cmsg_space!(ScmRights(2));

/// `rustix` requires this storage for ancillary data and handles all initialization and reads.
fn control_buffer<const N: usize>() -> [std::mem::MaybeUninit<u8>; N] {
    [std::mem::MaybeUninit::uninit(); N]
}

/// Sends `data` with up to two descriptors: async-signal-safe.
fn send_fds(socket: &UnixStream, data: &[u8], fds: &[BorrowedFd<'_>]) -> rustix::io::Result<()> {
    let mut space = control_buffer::<CONTROL_SPACE>();
    let mut control = SendAncillaryBuffer::new(&mut space);
    if !fds.is_empty() && !control.push(SendAncillaryMessage::ScmRights(fds)) {
        return Err(Errno::INVAL);
    }
    let iov = [IoSlice::new(data)];
    let sent = retry_on_intr(|| net::sendmsg(socket, &iov, &mut control, SendFlags::empty()))?;
    // A short write already transferred the descriptors; don't send them again.
    if sent != data.len() {
        return Err(Errno::IO);
    }
    Ok(())
}

/// Receives into `data` a message with up to two descriptors; returns its length.
fn receive_fds(
    socket: &UnixStream,
    data: &mut [u8],
    flags: RecvFlags,
) -> io::Result<(usize, [Option<OwnedFd>; 2])> {
    let mut space = control_buffer::<CONTROL_SPACE>();
    let mut control = RecvAncillaryBuffer::new(&mut space);
    let mut iov = [IoSliceMut::new(data)];
    let flags = flags | RecvFlags::CMSG_CLOEXEC;
    let received = retry_on_intr(|| net::recvmsg(socket, &mut iov, &mut control, flags))?;
    if received.flags.contains(ReturnFlags::CTRUNC) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "truncated descriptors",
        ));
    }
    let fds = match control.drain().next() {
        Some(RecvAncillaryMessage::ScmRights(mut fds)) => [fds.next(), fds.next()],
        _ => [None, None],
    };
    Ok((received.bytes, fds))
}

/// Receives the pid and descriptors a helper sends on `socket`, or none if it ended without.
fn receive(socket: &UnixStream) -> io::Result<Option<(libc::pid_t, [Option<OwnedFd>; 2])>> {
    let mut pid = [0; 4];
    match receive_fds(socket, &mut pid, RecvFlags::empty())? {
        (0, _) => Ok(None),
        (4, fds) => Ok(Some((libc::pid_t::from_ne_bytes(pid), fds))),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a truncated handoff",
        )),
    }
}

/// Receives a setup's report on `socket`, which it returns, without blocking the runtime.
async fn receive_ready(
    socket: UnixStream,
    data: &mut [u8],
) -> io::Result<(UnixStream, usize, Option<OwnedFd>)> {
    let socket = AsyncFd::with_interest(socket, Interest::READABLE)?;
    let received = loop {
        let mut guard = socket.readable().await?;
        if let Ok(received) =
            guard.try_io(|socket| receive_fds(socket.get_ref(), data, RecvFlags::DONTWAIT))
        {
            break received;
        }
    };
    let (length, [manager, _]) = received?;
    Ok((socket.into_inner(), length, manager))
}

pub fn send_ready(socket: &UnixStream, manager: Option<BorrowedFd<'_>>) -> io::Result<()> {
    Ok(send_fds(socket, &[READY], manager.as_slice())?)
}

/// Reports a failed libc call: async-signal-safe.
fn fail(report: BorrowedFd<'_>, stage: u8) -> ! {
    let errno = io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EIO);
    fail_with_errno(report, stage, errno)
}

/// Reports the failed `stage` on `report` and exits. `rustix` returns errors without setting errno.
fn fail_with_errno(report: BorrowedFd<'_>, stage: u8, errno: c_int) -> ! {
    let errno = errno.to_ne_bytes();
    let message = [stage, errno[0], errno[1], errno[2], errno[3]];
    let _ = retry_on_intr(|| rustix::io::write(report, &message));
    exit_child(127)
}

fn exit_child(code: c_int) -> ! {
    // SAFETY: the forked child must exit without running destructors or atexit handlers.
    unsafe { libc::_exit(code) }
}

fn join_namespaces(init: BorrowedFd<'_>) -> rustix::io::Result<()> {
    use rustix::thread::{ThreadNameSpaceType, move_into_thread_name_spaces};

    move_into_thread_name_spaces(
        init,
        ThreadNameSpaceType::PROCESS_ID | ThreadNameSpaceType::MOUNT,
    )
}

/// The forked helper: joins the namespaces of the process the pidfd `init` refers to, opens a
/// terminal there, and creates the process as its sibling. Async-signal-safe calls only.
fn join_and_spawn(
    init: BorrowedFd<'_>,
    prepared: &mut Prepared,
    stdio: &ChildStdio,
    report: BorrowedFd<'_>,
    handoff: Handoff,
) -> ! {
    // So that the process sees the end of `go` if the guest service drops its end.
    drop(handoff.go_writer);
    if !handoff.lose
        && let Err(error) = join_namespaces(init)
    {
        fail_with_errno(report, 5, error.raw_os_error());
    }
    let mut name = [0; TERMINAL_NAME];
    let (manager, terminal) = if let &ChildStdio::NewTerminal { rows, columns } = stdio {
        let (manager, path) = open_new_terminal(&mut name, window_size(rows, columns))
            .unwrap_or_else(|error| fail_with_errno(report, TERMINAL, error.raw_os_error()));
        (Some(manager), Some(path))
    } else {
        (None, None)
    };
    // SAFETY: the child only waits for permission, then execs or exits without allocating.
    let Some(Spawned { pid, pidfd }) = (unsafe { clone_with_pidfd(CloneMode::NamespaceChild) })
        .unwrap_or_else(|error| {
            fail_with_errno(report, 6, error.raw_os_error().unwrap_or(libc::EIO))
        })
    else {
        // So that the guest service sees the end of `socket` if the helper ends first.
        drop((handoff.socket, manager));
        match retry_on_intr(|| rustix::io::read(&handoff.go, &mut [0_u8; 1])) {
            Ok(1) => child(prepared, stdio, terminal, report),
            // The guest service failed the spawn already.
            Ok(_) => exit_child(127),
            Err(error) => fail_with_errno(report, 8, error.raw_os_error()),
        }
    };
    // Without it, the guest service drops `go`, so the process exits without running.
    if handoff.lose {
        fail_with_errno(report, 7, libc::EIO);
    }
    let data = pid.to_ne_bytes();
    let sent = match manager.as_ref() {
        Some(manager) => send_fds(&handoff.socket, &data, &[pidfd.as_fd(), manager.as_fd()]),
        None => send_fds(&handoff.socket, &data, &[pidfd.as_fd()]),
    };
    if let Err(error) = sent {
        fail_with_errno(report, 7, error.raw_os_error());
    }
    exit_child(0)
}

/// The forked child: async-signal-safe calls only.
fn child(
    prepared: &mut Prepared,
    stdio: &ChildStdio,
    terminal: Option<&CStr>,
    report: BorrowedFd<'_>,
) -> ! {
    // As runc does, out of the guest service's session even without a terminal.
    if let Err(error) = rustix::process::setsid() {
        fail_with_errno(report, 0, error.raw_os_error());
    }
    let (fds, terminal) = match stdio {
        ChildStdio::Pipes(fds) => (fds.each_ref().map(AsRawFd::as_raw_fd), None),
        ChildStdio::Terminal(name) => ([0, 1, 2], Some(name.as_c_str())),
        ChildStdio::NewTerminal { .. } => match terminal {
            Some(path) => ([0, 1, 2], Some(path)),
            None => fail_with_errno(report, TERMINAL, libc::EINVAL),
        },
    };
    run(prepared, fds, terminal, report)
}

/// Execs `process`, with the terminal `terminal` or the standard streams it has, as a container's
/// setup does; returns only if `process` is invalid, which its creation checked.
pub fn run_program(
    process: &Process,
    terminal: Option<&CStr>,
    report: BorrowedFd<'_>,
) -> io::Error {
    let mut prepared = match Prepared::new(process) {
        Ok(prepared) => prepared,
        Err(error) => return io::Error::new(io::ErrorKind::InvalidInput, error.to_string()),
    };
    run(&mut prepared, [0, 1, 2], terminal, report)
}

/// Async-signal-safe calls only.
fn run(
    prepared: &mut Prepared,
    fds: [RawFd; 3],
    terminal: Option<&CStr>,
    report: BorrowedFd<'_>,
) -> ! {
    let fail = |stage| fail(report, stage);
    // SAFETY: these calls take valid pointers to data that outlives them, or integers.
    unsafe {
        // The guest service ignores `SIGPIPE`, as Rust programs do, which `execve` would keep.
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGPIPE, &raw const action, std::ptr::null_mut());
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut empty);
        libc::sigprocmask(libc::SIG_SETMASK, &raw const empty, std::ptr::null_mut());
        // In its namespaces, where the terminal's name is its own.
        let fds = match terminal {
            Some(name) => {
                let fd = libc::open(name.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
                if fd < 0 {
                    fail(2);
                }
                if libc::ioctl(fd, libc::TIOCSCTTY, 0) < 0 {
                    fail(1);
                }
                [fd; 3]
            }
            None => fds,
        };
        for (target, fd) in fds.into_iter().enumerate() {
            if libc::dup2(fd, c_int::try_from(target).unwrap_or_default()) < 0 {
                fail(2);
            }
        }
        // The pipes close on `execve`; the terminal, opened here, must not stay open as well.
        if terminal.is_some() && fds[0] > libc::STDERR_FILENO {
            libc::close(fds[0]);
        }
    }
    if let Err(error) = rustix::process::chdir(prepared.cwd.as_c_str()) {
        fail_with_errno(report, 3, error.raw_os_error());
    }
    let Some(path) = find_program(
        &prepared.program,
        prepared.search.as_deref(),
        &mut prepared.scratch,
    ) else {
        fail_with_errno(report, LOOKUP, libc::ENOENT)
    };
    // SAFETY: `prepared` keeps the NUL-terminated strings and both null-ended arrays alive.
    unsafe {
        libc::execve(
            path.as_ptr(),
            prepared.argv.as_ptr(),
            prepared.envp.as_ptr(),
        )
    };
    fail(EXECVE)
}

/// The first candidate for `program` in `search`'s directories, or `program` itself without them,
/// that is an executable regular file, as `execve` would check it. Candidates are built in
/// `scratch`, which has room for any. Async-signal-safe.
fn find_program<'a>(
    program: &'a CStr,
    search: Option<&CStr>,
    scratch: &'a mut [u8],
) -> Option<&'a CStr> {
    use rustix::fs::{Access, FileType, access, stat};

    let executable = |path: &CStr| {
        stat(path)
            .is_ok_and(|status| FileType::from_raw_mode(status.st_mode) == FileType::RegularFile)
            && access(path, Access::EXEC_OK).is_ok()
    };
    let Some(search) = search else {
        return executable(program).then_some(program);
    };
    let program = program.to_bytes_with_nul();
    for directory in search.to_bytes().split(|&byte| byte == b':') {
        // An empty directory is the working directory: don't prefix a slash.
        let prefix = directory.len() + usize::from(!directory.is_empty());
        let length = prefix + program.len();
        let candidate = scratch.get_mut(..length)?;
        if !directory.is_empty() {
            candidate[..directory.len()].copy_from_slice(directory);
            candidate[directory.len()] = b'/';
        }
        candidate[prefix..].copy_from_slice(program);
        if executable(CStr::from_bytes_with_nul(candidate).ok()?) {
            return CStr::from_bytes_with_nul(&scratch[..length]).ok();
        }
    }
    None
}

/// How a process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    /// With an exit code.
    Exited { code: u32 },
    /// By a signal.
    Signaled { signal: u32 },
}

impl ExitStatus {
    /// As a Unix shell reports it: the exit code, or 128 plus the signal's number.
    pub fn unix_shell_exit_code(self) -> i32 {
        match self {
            Self::Exited { code } => code.cast_signed(),
            Self::Signaled { signal } => signal.cast_signed() + 128,
        }
    }
}

/// Waits for any child to end, without blocking if `block` is unset; returns its pid and its exit
/// status, `None` if none ended yet.
pub fn wait_any(block: bool) -> io::Result<Option<(libc::pid_t, ExitStatus)>> {
    wait(-1, block)
}

pub(super) fn wait(pid: libc::pid_t, block: bool) -> io::Result<Option<(libc::pid_t, ExitStatus)>> {
    let options = if block {
        WaitOptions::empty()
    } else {
        WaitOptions::NOHANG
    };
    let waited = if pid == -1 {
        // waitpid(None, ...) would only wait for children in our own process group.
        rustix::process::wait(options)
    } else {
        rustix::process::waitpid(Pid::from_raw(pid), options)
    }?;
    let Some((pid, status)) = waited else {
        return Ok(None);
    };
    let status = if let Some(signal) = status.terminating_signal() {
        ExitStatus::Signaled {
            signal: signal.cast_unsigned(),
        }
    } else if let Some(code) = status.exit_status() {
        ExitStatus::Exited {
            code: code.cast_unsigned(),
        }
    } else {
        return Ok(None);
    };
    Ok(Some((pid.as_raw_pid(), status)))
}

/// Sends `signal` to the process `pidfd` names, whatever has its pid since.
pub fn signal(pidfd: &OwnedFd, signal: c_int) -> io::Result<()> {
    // SAFETY: pidfd_send_signal takes a descriptor, a signal number, no signal information, and
    // no flags.
    let sent = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            signal,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Sends `signal` to every process of the PID namespace of the process `init` names but that one,
/// as `kill(-1)` does in there: from a child of a forked helper that joins it. Fails with `ESRCH`
/// if `init` has ended.
pub async fn signal_namespace(init: BorrowedFd<'_>, signal: c_int) -> io::Result<()> {
    let report = spawn_signal_helper(init, signal)?;
    // The reaper reaps the helper.
    set_nonblocking(report.as_fd())?;
    let report = AsyncFd::new(File::from(OwnedFd::from(report)))?;
    let mut errno = Vec::new();
    when_ready(&report, Interest::READABLE, |mut file| {
        file.read_to_end(&mut errno)
    })
    .await?;
    match <[u8; 4]>::try_from(errno.get(..4).unwrap_or_default()) {
        Ok(errno) => Err(io::Error::from_raw_os_error(c_int::from_ne_bytes(errno))),
        Err(_) => Ok(()),
    }
}

/// The report pipe ends when both the helper and its child exit. Either may write an errno.
fn spawn_signal_helper(init: BorrowedFd<'_>, signal: c_int) -> io::Result<io::PipeReader> {
    let (report, report_writer) = io::pipe()?;
    // SAFETY: the helper and its child make only async-signal-safe calls, then exit.
    let helper = unsafe { clone(None) }?;
    if helper == 0 {
        let report = |errno: c_int| {
            let _ = retry_on_intr(|| rustix::io::write(&report_writer, &errno.to_ne_bytes()));
        };
        // Its mount namespace too: its child is seen in the container.
        if let Err(error) = join_namespaces(init) {
            report(error.raw_os_error());
            exit_child(0);
        }
        // SAFETY: the child only signals, reports an error if needed, and exits.
        match unsafe { clone(None) } {
            Ok(0) => {
                // ESRCH: no other process.
                if let Err(error) = kill(-1, signal)
                    && error.raw_os_error() != Some(libc::ESRCH)
                {
                    report(error.raw_os_error().unwrap_or(libc::EIO));
                }
            }
            Ok(child) => {
                let _ = wait(child, true);
            }
            Err(error) => report(error.raw_os_error().unwrap_or(libc::EIO)),
        }
        exit_child(0)
    }
    Ok(report)
}

/// Sends `signal` to `pid`; -1 is every guest process but the guest service, LiteBox's process 1.
pub fn kill(pid: libc::pid_t, signal: c_int) -> io::Result<()> {
    // SAFETY: kill takes only integers.
    if unsafe { libc::kill(pid, signal) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs::OpenOptions;
    use std::io::{Read as _, Write as _};
    use std::os::fd::{AsFd as _, OwnedFd};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::os::unix::net::UnixStream;
    use std::path::Path;
    use std::time::Duration;

    use litebox_guest_service_protocol::guest_service::Process;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use ttrpc::Code;

    use super::{
        ChildStdio, ExitStatus, Namespaces, Spawned, Streams, signal, spawn_with, wait, when_ready,
    };

    fn spawn(
        process: &Process,
        stdio: &ChildStdio,
        namespaces: Namespaces<'_>,
    ) -> Result<Spawned, ttrpc::Error> {
        super::spawn(process, stdio, namespaces, |_| Ok(())).map(|(spawned, ())| spawned)
    }

    fn write(path: &Path, content: &str, mode: u32) {
        std::fs::write(path, content).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Never opened: a child that another test forks while it is open for writing would make its
    /// `execve` fail with `ETXTBSY`.
    fn empty_executable(path: &Path) {
        use rustix::fs::{CWD, FileType, Mode, mknodat};

        mknodat(CWD, path, FileType::RegularFile, Mode::empty(), 0).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn process(args: &[&str], cwd: &str) -> Process {
        Process {
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            env: vec!["PATH=/usr/bin:/bin".to_owned()],
            cwd: cwd.to_owned(),
            ..Default::default()
        }
    }

    /// The code and message of a spawn that fails.
    fn failure(process: &Process) -> (Code, String) {
        let (_streams, child) = Streams::new(process).unwrap();
        match spawn(process, &child, Namespaces::Shared) {
            Err(ttrpc::Error::RpcStatus(status)) => (status.code(), status.message),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_program_found_but_not_executable_is_passed_over() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        std::fs::create_dir(cwd.join("a")).unwrap();
        std::fs::create_dir(cwd.join("b")).unwrap();
        empty_executable(&cwd.join("a/program"));
        std::fs::set_permissions(
            cwd.join("a/program"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::os::unix::fs::symlink("/bin/true", cwd.join("b/program")).unwrap();
        let mut found = process(&["program"], cwd.to_str().unwrap());
        found.env = vec!["PATH=/no/such:a:b".to_owned()];
        let (_streams, child) = Streams::new(&found).unwrap();
        let spawned = spawn(&found, &child, Namespaces::Shared).unwrap();
        assert_eq!(
            wait(spawned.pid, true).unwrap(),
            Some((spawned.pid, ExitStatus::Exited { code: 0 }))
        );

        found.env = vec!["PATH=a".to_owned()];
        let (code, message) = failure(&found);
        assert_eq!(code, Code::NOT_FOUND, "{message}");
    }

    #[test]
    fn lookup_reuses_the_longest_candidate_buffer_for_an_empty_path_entry() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path();
        std::os::unix::fs::symlink("/bin/true", cwd.join("program")).unwrap();
        let mut spec = process(&["program"], cwd.to_str().unwrap());
        spec.env = vec!["PATH=missing-directory::another".to_owned()];
        let (_streams, child) = Streams::new(&spec).unwrap();
        let pid = spawn(&spec, &child, Namespaces::Shared).unwrap().pid;
        assert_eq!(
            wait(pid, true).unwrap(),
            Some((pid, ExitStatus::Exited { code: 0 }))
        );
    }

    #[test]
    fn the_helper_opens_the_same_terminal_that_its_path_names() {
        let mut name = [0xff; super::TERMINAL_NAME];
        let size = super::window_size(30, 100);
        let (manager, path) = super::open_new_terminal(&mut name, size).unwrap();
        assert_eq!(
            path,
            rustix::pty::ptsname(&manager, Vec::new())
                .unwrap()
                .as_c_str()
        );
        assert_eq!(rustix::termios::tcgetwinsize(&manager).unwrap(), size);
        let flags = rustix::io::fcntl_getfd(&manager).unwrap();
        assert!(flags.contains(rustix::io::FdFlags::CLOEXEC));
    }

    #[test]
    fn a_process_runs_in_a_session_of_its_own() {
        let process = process(&["sh", "-c", "read line; exit 3"], "/");
        let (mut streams, child) = Streams::new(&process).unwrap();
        let pid = spawn(&process, &child, Namespaces::Shared).unwrap().pid;
        // `state ppid pgrp session ...`, while it waits for its input.
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let fields: Vec<&str> = stat.rsplit_once(") ").unwrap().1.split(' ').collect();
        assert_eq!(fields[2..4], [pid.to_string(), pid.to_string()]);
        assert_eq!(wait(pid, false).unwrap(), None);
        streams.stdin = None;
        assert_eq!(
            wait(pid, true).unwrap(),
            Some((pid, ExitStatus::Exited { code: 3 }))
        );
    }

    #[test]
    fn a_signal_death_is_told_apart_from_an_exit_with_its_status() {
        let exited = ExitStatus::Exited { code: 134 };
        let signaled = ExitStatus::Signaled {
            signal: libc::SIGABRT.cast_unsigned(),
        };
        for (script, exit_status) in [("exit 134", exited), ("kill -ABRT $$", signaled)] {
            let process = process(&["sh", "-c", script], "/");
            let (_streams, child) = Streams::new(&process).unwrap();
            let pid = spawn(&process, &child, Namespaces::Shared).unwrap().pid;
            assert_eq!(
                wait(pid, true).unwrap(),
                Some((pid, exit_status)),
                "{script}"
            );
        }
        assert_eq!(
            exited.unix_shell_exit_code(),
            signaled.unix_shell_exit_code()
        );
    }

    #[test]
    fn a_spawned_process_is_signaled_through_its_pidfd() {
        let process = process(&["sh", "-c", "read line"], "/");
        let (_streams, child) = Streams::new(&process).unwrap();
        let spawned = spawn(&process, &child, Namespaces::Shared).unwrap();
        let pidfd = spawned.pidfd;
        signal(&pidfd, libc::SIGKILL).unwrap();
        let killed = ExitStatus::Signaled {
            signal: libc::SIGKILL.cast_unsigned(),
        };
        let pid = spawned.pid;
        assert_eq!(wait(pid, true).unwrap(), Some((pid, killed)));
        // Its pidfd names the reaped process still, which no signal reaches.
        let gone = signal(&pidfd, libc::SIGKILL).unwrap_err();
        assert_eq!(gone.raw_os_error(), Some(libc::ESRCH));
    }

    /// A pidfd for this process.
    fn own_pidfd() -> OwnedFd {
        use rustix::process::{PidfdFlags, getpid, pidfd_open};

        pidfd_open(getpid(), PidfdFlags::empty()).unwrap()
    }

    #[test]
    fn a_handoff_preserves_descriptor_order_and_sets_close_on_exec() {
        use rustix::io::{FdFlags, fcntl_getfd};

        let (sender, receiver) = UnixStream::pair().unwrap();
        let pidfd = own_pidfd();
        let (reader, mut writer) = std::io::pipe().unwrap();
        let pid = rustix::process::getpid().as_raw_pid();
        super::send_fds(
            &sender,
            &pid.to_ne_bytes(),
            &[pidfd.as_fd(), reader.as_fd()],
        )
        .unwrap();
        drop((sender, pidfd, reader));
        let Some((handed_pid, [Some(pidfd), Some(reader)])) = super::receive(&receiver).unwrap()
        else {
            panic!("missing handoff");
        };
        assert_eq!(handed_pid, pid);
        for fd in [&pidfd, &reader] {
            assert!(fcntl_getfd(fd).unwrap().contains(FdFlags::CLOEXEC));
        }
        signal(&pidfd, 0).unwrap();
        writer.write_all(b"x").unwrap();
        let mut data = [0];
        std::fs::File::from(reader).read_exact(&mut data).unwrap();
        assert_eq!(&data, b"x");
        assert!(super::receive(&receiver).unwrap().is_none());
    }

    #[test]
    fn a_handoff_with_truncated_descriptors_is_rejected() {
        use std::io::{ErrorKind, IoSlice};
        use std::os::fd::RawFd;

        use rustix::net::{
            RecvFlags, SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg,
        };

        // QEMU user mode doubles the host control buffer. Exceed it with the descriptors alone.
        const COUNT: usize = 2 * super::CONTROL_SPACE / size_of::<RawFd>() + 1;
        let (sender, receiver) = UnixStream::pair().unwrap();
        let (reader, _writer) = std::io::pipe().unwrap();
        let fds = [reader.as_fd(); COUNT];
        let mut space = super::control_buffer::<{ rustix::cmsg_space!(ScmRights(COUNT)) }>();
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        let data = [IoSlice::new(b"x")];
        assert_eq!(
            sendmsg(&sender, &data, &mut control, SendFlags::empty()).unwrap(),
            1
        );

        let error = super::receive_fds(&receiver, &mut [0], RecvFlags::empty()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn setup_reports_readiness_with_or_without_a_manager() {
        let (manager, _) = super::new_terminal(24, 80).unwrap();
        for fd in [None, Some(manager.as_fd())] {
            let (sender, receiver) = UnixStream::pair().unwrap();
            super::send_ready(&sender, fd).unwrap();
            let mut data = [0; super::MAX_REPORT];
            let (_, length, terminal) = super::receive_ready(receiver, &mut data).await.unwrap();
            assert_eq!(&data[..length], &[super::READY]);
            assert_eq!(terminal.is_some(), fd.is_some());
            if let Some(terminal) = terminal {
                let size = rustix::termios::tcgetwinsize(terminal).unwrap();
                assert_eq!((size.ws_row, size.ws_col), (24, 80));
            }
        }
    }

    #[test]
    fn a_process_that_joins_namespaces_is_a_child_of_the_caller() {
        // This process's own namespaces, which only root may join.
        let own = own_pidfd();
        let process = process(&["sh", "-c", "exit 4"], "/");
        let (_streams, child) = Streams::new(&process).unwrap();
        let denied = std::io::Error::from_raw_os_error(libc::EPERM);
        let denied = format!("joining the namespaces: {denied}");
        match spawn(&process, &child, Namespaces::Of(own.as_fd())) {
            // The helper's sibling.
            Ok(spawned) => {
                let exited = ExitStatus::Exited { code: 4 };
                assert_eq!(
                    wait(spawned.pid, true).unwrap(),
                    Some((spawned.pid, exited))
                );
            }
            // Without the privilege to join, as unprivileged or in a container that withholds it.
            Err(ttrpc::Error::RpcStatus(status)) if status.message == denied => {}
            Err(error) => panic!("{error:?}"),
        }
    }

    /// A helper that loses its process before handing it over fails the spawn, and the process
    /// exits without running.
    #[test]
    fn a_process_that_its_helper_loses_never_runs() {
        let own = own_pidfd();
        let dir = tempfile::tempdir().unwrap();
        let ran = dir.path().join("ran");
        let script = format!("touch {}", ran.display());
        let process = process(&["sh", "-c", &script], "/");
        let (_streams, child) = Streams::new(&process).unwrap();
        let spawned = spawn_with(
            &process,
            &child,
            Namespaces::Of(own.as_fd()),
            |_| Ok(()),
            true,
        );
        let Err(ttrpc::Error::RpcStatus(status)) = spawned else {
            panic!("{spawned:?}")
        };
        let message = status.message;
        assert!(
            message.starts_with("handing the process over: "),
            "{message}"
        );
        // It ended before the spawn did, since the report pipe ends only with it.
        assert!(!ran.exists());
    }

    #[test]
    fn a_failed_spawn_names_its_stage() {
        let missing = failure(&process(&["missing-program"], "/"));
        assert_eq!(missing.0, Code::NOT_FOUND);
        let (code, message) = failure(&process(&["/bin/sh"], "/no/such/directory"));
        assert_eq!(code, Code::INTERNAL);
        assert!(message.starts_with("chdir: "), "{message}");
        let dir = tempfile::tempdir().unwrap();
        empty_executable(&dir.path().join("program"));
        let (code, message) = failure(&process(&["./program"], dir.path().to_str().unwrap()));
        assert_eq!(code, Code::INTERNAL);
        assert!(
            message.starts_with("execve: Exec format error"),
            "{message}"
        );
        // Found, but not run: no missing program, though `execve` fails with `ENOENT`.
        write(
            &dir.path().join("script"),
            "#!/no/such/interpreter\n",
            0o755,
        );
        let script = process(&["./script"], dir.path().to_str().unwrap());
        // Another test's child, forked before it execs, may hold the script open for writing.
        let (code, message) = (0..100)
            .map(|_| failure(&script))
            .find(|(_, message)| !message.contains("Text file busy"))
            .unwrap();
        assert_eq!(code, Code::INTERNAL);
        assert!(
            message.starts_with("execve: No such file or directory"),
            "{message}"
        );
    }

    #[test]
    fn a_terminal_s_reads_wait_again_once_its_subsidiary_reopens() {
        let process = Process {
            terminal: true,
            ..Default::default()
        };
        let (streams, child) = Streams::new(&process).unwrap();
        let ChildStdio::Terminal(name) = child else {
            panic!("no terminal")
        };
        let path = std::ffi::OsStr::from_bytes(name.as_bytes()).to_owned();
        let open = || {
            OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOCTTY)
                .open(&path)
                .unwrap()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let manager = AsyncFd::new(streams.stdout).unwrap();
            let tries = Cell::new(0);
            let read = || {
                when_ready(&manager, Interest::READABLE, |file| {
                    // A spinning read would starve the timeout below.
                    tries.set(tries.get() + 1);
                    assert!(tries.get() <= 100, "the read spins");
                    let mut data = [0; 16];
                    let read = (&*file).read(&mut data)?;
                    Ok(data[..read].to_vec())
                })
            };
            open().write_all(b"one").unwrap();
            assert_eq!(read().await.unwrap(), b"one");
            let hung_up = read().await.unwrap_err();
            assert_eq!(hung_up.raw_os_error(), Some(libc::EIO));
            let mut subsidiary = open();
            let waited = tokio::time::timeout(Duration::from_millis(200), read()).await;
            assert!(waited.is_err(), "{waited:?}");
            subsidiary.write_all(b"two").unwrap();
            assert_eq!(read().await.unwrap(), b"two");
        });
    }
}
