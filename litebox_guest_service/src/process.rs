// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Spawning processes, their standard streams, and waiting for them.

use std::ffi::{CStr, CString, c_char, c_int, c_uint};
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd as _, OwnedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use litebox_guest_service_protocol::guest_service::Process;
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
    /// The name of a terminal's subsidiary, as the process sees it, which it opens once in its
    /// namespaces, so that the name its descriptors report is its own (`ttyname`).
    Terminal(CString),
}

impl Streams {
    /// New pipes, or a new terminal of `dev`'s if `process` asks for one: the `/dev` the process
    /// sees, whose terminals its own can be reopened by name.
    pub fn new(process: &Process, dev: &Path) -> Result<(Self, ChildStdio), ttrpc::Error> {
        if process.terminal {
            return open_terminal(process, dev)
                .map_err(|error| os_error("cannot open a terminal", &error));
        }
        let pipe = |host_reads: bool| -> io::Result<(File, OwnedFd)> {
            let (reader, writer) = io::pipe()?;
            let (host, child) = if host_reads {
                (OwnedFd::from(reader), OwnedFd::from(writer))
            } else {
                (OwnedFd::from(writer), OwnedFd::from(reader))
            };
            set_nonblocking(host.as_raw_fd())?;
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

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: F_GETFL and F_SETFL take only integers.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn open_terminal(process: &Process, dev: &Path) -> io::Result<(Streams, ChildStdio)> {
    let manager = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY | libc::O_NONBLOCK)
        .open(dev.join("ptmx"))?;
    let unlocked: c_int = 0;
    let mut index: c_uint = 0;
    // SAFETY: TIOCSPTLCK reads an int, and TIOCGPTN writes an unsigned int, at valid pointers.
    if unsafe { libc::ioctl(manager.as_raw_fd(), libc::TIOCSPTLCK, &raw const unlocked) } < 0
        || unsafe { libc::ioctl(manager.as_raw_fd(), libc::TIOCGPTN, &raw mut index) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    set_window_size(&manager, process.rows, process.columns)?;
    let subsidiary = CString::new(format!("/dev/pts/{index}")).map_err(io::Error::other)?;
    let streams = Streams {
        stdin: Some(manager.try_clone()?),
        stdout: manager,
        stderr: None,
    };
    Ok((streams, ChildStdio::Terminal(subsidiary)))
}

/// Sets the size of the terminal of `manager`, which signals its foreground process group.
pub fn set_window_size(manager: &File, rows: u32, columns: u32) -> io::Result<()> {
    let size = libc::winsize {
        ws_row: u16::try_from(rows).unwrap_or(u16::MAX),
        ws_col: u16::try_from(columns).unwrap_or(u16::MAX),
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: TIOCSWINSZ reads a `winsize` at a valid pointer.
    if unsafe { libc::ioctl(manager.as_raw_fd(), libc::TIOCSWINSZ, &raw const size) } < 0 {
        return Err(io::Error::last_os_error());
    }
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

/// The steps of the child that can fail, as it reports them.
const STAGES: [&str; 12] = [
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
];

/// The stage that fails when no executable file is found for the program.
const LOOKUP: u8 = 11;

/// The namespaces of a spawned process.
#[derive(Clone, Copy, Debug)]
pub enum Namespaces<'a> {
    /// The guest service's.
    Shared,
    /// New PID and mount namespaces, of which the process is the first, its init, with the mount
    /// at `root` moved onto `/`: only guest root may create them.
    New { root: &'a CStr },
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

/// Forks and execs `process` with `stdio` in a session of its own, in `namespaces`, and returns it
/// once `execve` succeeded; a child that failed is reaped. Every
/// descriptor of the guest service is close-on-exec, so the process gets only its stdio.
///
/// To join namespaces, which LiteBox allows only a single-threaded process, a forked helper
/// joins them, then creates the process as its sibling, the guest service's child, as runc's
/// `nsexec` does. The helper hands its pidfd over before it runs, so that it runs only once the
/// guest service can name it.
pub fn spawn(
    process: &Process,
    stdio: &ChildStdio,
    namespaces: Namespaces<'_>,
) -> Result<Spawned, ttrpc::Error> {
    spawn_with(process, stdio, namespaces, false)
}

/// As [`spawn`]; with `lose_handoff`, for tests, which can't join namespaces without root, a
/// helper skips joining and loses its process before handing it over.
fn spawn_with(
    process: &Process,
    stdio: &ChildStdio,
    namespaces: Namespaces<'_>,
    lose_handoff: bool,
) -> Result<Spawned, ttrpc::Error> {
    let invalid = |what: &str| status(Code::INVALID_ARGUMENT, format!("{what} holds a NUL byte"));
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
    let (arg_strings, env_strings) = (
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
    let program_string = CString::new(program.as_bytes()).map_err(|_| invalid("args"))?;
    // Room for the longest candidate, which the child builds each candidate in.
    let longest = (search.iter())
        .flat_map(|search| search.to_bytes().split(|&byte| byte == b':'))
        .map(<[u8]>::len)
        .max()
        .unwrap_or(0);
    let mut scratch = vec![0_u8; longest + program.len() + 2];
    let cwd = CString::new(process.cwd.as_bytes()).map_err(|_| invalid("cwd"))?;
    let pointers = |strings: &[CString]| -> Vec<*const c_char> {
        strings
            .iter()
            .map(|s| s.as_ptr())
            .chain([std::ptr::null()])
            .collect()
    };
    let (argv, envp) = (pointers(&arg_strings), pointers(&env_strings));
    let (fds, terminal) = match stdio {
        ChildStdio::Pipes(fds) => (fds.each_ref().map(AsRawFd::as_raw_fd), None),
        ChildStdio::Terminal(name) => ([-1; 3], Some(name.as_c_str())),
    };
    let (mut report, report_writer) = io::pipe().map_err(|error| os_error("pipe", &error))?;
    let exec = Exec {
        program: &program_string,
        search: search.as_deref(),
        scratch: scratch.as_mut_ptr(),
        root: match namespaces {
            Namespaces::New { root } => Some(root),
            _ => None,
        },
        argv: &argv,
        envp: &envp,
        cwd: &cwd,
        fds,
        terminal,
        report: report_writer.as_raw_fd(),
    };
    let (pid, pidfd) = match namespaces {
        Namespaces::Of(init) => {
            let (go, mut go_writer) = io::pipe().map_err(|error| os_error("pipe", &error))?;
            let (socket, helper_socket) =
                UnixStream::pair().map_err(|error| os_error("socketpair", &error))?;
            let mut control = control_buffer();
            let handoff = Handoff {
                socket: helper_socket.as_raw_fd(),
                control: control.as_mut_ptr(),
                go: go.as_raw_fd(),
                go_writer: go_writer.as_raw_fd(),
                lose: lose_handoff,
            };
            // SAFETY: as `fork`: the helper makes only async-signal-safe calls on data prepared
            // above, then exits.
            let helper = unsafe { clone(libc::SIGCHLD, std::ptr::null_mut()) }
                .map_err(|error| os_error("clone", &error))?;
            if helper == 0 {
                join_and_spawn(init.as_raw_fd(), &exec, &handoff);
            }
            drop((go, helper_socket));
            let received = receive_pidfd(&socket);
            // Unless the reaper reaped it first.
            // SAFETY: waitpid accepts a null status.
            unsafe { libc::waitpid(helper, std::ptr::null_mut(), 0) };
            match received {
                // It runs, now that it can be named; or, without its go, exits without running.
                Ok(Some((pid, pidfd))) => {
                    go_writer
                        .write_all(&[1])
                        .map_err(|error| os_error("letting the process run", &error))?;
                    (Some(pid), Some(pidfd))
                }
                // The helper failed, as it reported.
                Ok(None) => (None, None),
                // Without its go, it exits without running.
                Err(error) => return Err(os_error("receiving the process's pidfd", &error)),
            }
        }
        Namespaces::Shared | Namespaces::New { .. } => {
            let new_namespace = match namespaces {
                Namespaces::New { .. } => libc::CLONE_NEWPID | libc::CLONE_NEWNS,
                _ => 0,
            };
            let mut pidfd: c_int = -1;
            // SAFETY: as `fork`, with a pidfd written to `pidfd`: the child makes only
            // async-signal-safe calls on data prepared above, then execs or exits.
            let pid = unsafe {
                clone(
                    libc::SIGCHLD | libc::CLONE_PIDFD | new_namespace,
                    &raw mut pidfd,
                )
            }
            .map_err(|error| os_error("clone", &error))?;
            if pid == 0 {
                child(&exec);
            }
            // SAFETY: the kernel created this descriptor, which nothing else owns.
            (Some(pid), Some(unsafe { OwnedFd::from_raw_fd(pidfd) }))
        }
    };
    drop(report_writer);
    // The report pipe ends at `execve`, being close-on-exec, or carries the failed stage.
    let mut failure = Vec::new();
    let _ = report.read_to_end(&mut failure);
    if failure.is_empty() {
        let (Some(pid), Some(pidfd)) = (pid, pidfd) else {
            return Err(status(Code::INTERNAL, "the helper ended without a report"));
        };
        return Ok(Spawned { pid, pidfd });
    }
    if let Some(pid) = pid {
        // Unless the reaper reaped it first.
        // SAFETY: waitpid accepts a null status.
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
    }
    match *failure {
        [LOOKUP, ..] => Err(status(
            Code::NOT_FOUND,
            format!("{program:?}: executable file not found"),
        )),
        [stage, e0, e1, e2, e3, ..] => Err(os_error(
            STAGES.get(usize::from(stage)).copied().unwrap_or("setup"),
            &io::Error::from_raw_os_error(i32::from_ne_bytes([e0, e1, e2, e3])),
        )),
        _ => Err(status(Code::INTERNAL, "a truncated start report")),
    }
}

/// What the forked child execs, prepared before the fork.
struct Exec<'a> {
    program: &'a CStr,
    /// The directories to look for `program` in, as `PATH` lists them, unless it names a path.
    search: Option<&'a CStr>,
    /// Room for any candidate (see [`find_program`]).
    scratch: *mut u8,
    /// The mount to move onto `/` first, for a container's init.
    root: Option<&'a CStr>,
    argv: &'a [*const c_char],
    envp: &'a [*const c_char],
    cwd: &'a CString,
    /// The pipes to make its standard streams, unless it gets the terminal `terminal`.
    fds: [RawFd; 3],
    terminal: Option<&'a CStr>,
    /// Where a failed stage is reported.
    report: RawFd,
}

/// Forks with `clone` `flags`, writing a pidfd to `pidfd` with `CLONE_PIDFD`, and returns the
/// child's pid, or 0 in the child.
///
/// # Safety
///
/// As `fork`: the child may make only async-signal-safe calls until it execs or exits.
unsafe fn clone(flags: c_int, pidfd: *mut c_int) -> io::Result<libc::pid_t> {
    // SAFETY: as the caller ensures; without a stack, the child runs on a copy of the caller's.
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
    /// Where it sends the process's pid and pidfd.
    socket: RawFd,
    /// A buffer prepared for the pidfd's control message (see [`control_buffer`]).
    control: *mut libc::cmsghdr,
    /// What the process waits on before it runs, which ends without a byte if the guest service
    /// failed to take it; and the guest service's end, which the helper closes.
    go: RawFd,
    go_writer: RawFd,
    /// Whether to skip joining and lose the process before handing it over (see [`spawn_with`]).
    lose: bool,
}

/// The size of a control message that passes one descriptor.
fn control_space() -> usize {
    // SAFETY: CMSG_SPACE computes a size.
    let space = unsafe { libc::CMSG_SPACE(c_uint::try_from(size_of::<c_int>()).unwrap_or(4)) };
    usize::try_from(space).expect("a control message's size fits usize")
}

/// A buffer for a control message that passes one descriptor, aligned for its header.
fn control_buffer() -> Vec<libc::cmsghdr> {
    // SAFETY: an all-zero header is a valid value.
    let zeroed = unsafe { std::mem::zeroed() };
    vec![zeroed; control_space().div_ceil(size_of::<libc::cmsghdr>())]
}

/// `length` as `T`, a field's type, which differs between C libraries, such as `msghdr`'s
/// `msg_controllen`: async-signal-safe.
fn fit<T: TryFrom<usize> + Default>(length: usize) -> T {
    T::try_from(length).unwrap_or_default()
}

/// A message of the 4 bytes at `data`, with the control message buffer `control`.
fn message(data: &mut [u8; 4], iov: &mut libc::iovec, control: *mut libc::cmsghdr) -> libc::msghdr {
    *iov = libc::iovec {
        iov_base: data.as_mut_ptr().cast(),
        iov_len: data.len(),
    };
    // SAFETY: an all-zero message is a valid value, whose fields are set below.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = iov;
    message.msg_iovlen = 1;
    message.msg_control = control.cast();
    message.msg_controllen = fit(control_space());
    message
}

/// Sends `pid` and its `pidfd` as `handoff` says: async-signal-safe. Returns whether it did.
fn send_pidfd(handoff: &Handoff, pid: libc::pid_t, pidfd: c_int) -> bool {
    let mut pid = pid.to_ne_bytes();
    let mut iov = libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    };
    let message = message(&mut pid, &mut iov, handoff.control);
    // SAFETY: the message's pointers are to buffers that outlive the call, and `control`, aligned
    // for its header, holds one descriptor's control message, within which the fields written are.
    unsafe {
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        (*header).cmsg_len = fit(usize::try_from(libc::CMSG_LEN(4)).unwrap_or_default());
        libc::CMSG_DATA(header)
            .cast::<c_int>()
            .write_unaligned(pidfd);
        libc::sendmsg(handoff.socket, &raw const message, 0) == 4
    }
}

/// Receives the pid and pidfd a helper sends on `socket`, or none if it ended without.
fn receive_pidfd(socket: &UnixStream) -> io::Result<Option<(libc::pid_t, OwnedFd)>> {
    let mut pid = [0; 4];
    let mut control = control_buffer();
    let mut iov = libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    };
    let mut message = message(&mut pid, &mut iov, control.as_mut_ptr());
    // SAFETY: the message's pointers are to buffers that outlive the call, and a control message
    // the kernel wrote is read within `control`, aligned for its header.
    unsafe {
        let received = libc::recvmsg(socket.as_raw_fd(), &raw mut message, libc::MSG_CMSG_CLOEXEC);
        if received < 0 {
            return Err(io::Error::last_os_error());
        }
        if received == 0 {
            return Ok(None);
        }
        let header = libc::CMSG_FIRSTHDR(&raw const message);
        let pidfd = (!header.is_null()
            && (*header).cmsg_level == libc::SOL_SOCKET
            && (*header).cmsg_type == libc::SCM_RIGHTS)
            .then(|| {
                OwnedFd::from_raw_fd(libc::CMSG_DATA(header).cast::<c_int>().read_unaligned())
            });
        match pidfd {
            Some(pidfd) if received == 4 => Ok(Some((libc::pid_t::from_ne_bytes(pid), pidfd))),
            _ => Err(io::Error::new(io::ErrorKind::InvalidData, "no pidfd")),
        }
    }
}

/// Reports the failed `stage`, with `errno`, on `report`, and exits: async-signal-safe.
fn fail(report: RawFd, stage: u8) -> ! {
    // SAFETY: errno is this thread's; `message` outlives the write.
    unsafe {
        let errno = (*libc::__errno_location()).to_ne_bytes();
        let message = [stage, errno[0], errno[1], errno[2], errno[3]];
        libc::write(report, message.as_ptr().cast(), message.len());
        libc::_exit(127)
    }
}

/// The forked helper: joins the PID namespace of the process the pidfd `init` refers to for its
/// children, creates the process there as its sibling, and hands it over as `handoff` says.
/// Async-signal-safe calls only.
fn join_and_spawn(init: RawFd, exec: &Exec<'_>, handoff: &Handoff) -> ! {
    // SAFETY: these calls take integers, or valid pointers to data that outlives them.
    unsafe {
        // So that the process sees the end of `go` if the guest service drops its end.
        libc::close(handoff.go_writer);
        if !handoff.lose && libc::setns(init, libc::CLONE_NEWPID | libc::CLONE_NEWNS) < 0 {
            fail(exec.report, 5);
        }
        let mut pidfd: c_int = -1;
        let flags = libc::CLONE_PARENT | libc::CLONE_PIDFD | libc::SIGCHLD;
        let Ok(pid) = clone(flags, &raw mut pidfd) else {
            fail(exec.report, 6)
        };
        if pid == 0 {
            // So that the guest service sees the end of `socket` if the helper ends first.
            libc::close(handoff.socket);
            let mut go = 0_u8;
            loop {
                match libc::read(handoff.go, (&raw mut go).cast(), 1) {
                    1 => child(exec),
                    // The guest service failed the spawn already.
                    0 => libc::_exit(127),
                    -1 if *libc::__errno_location() == libc::EINTR => {}
                    _ => fail(exec.report, 8),
                }
            }
        }
        // Without it, the guest service drops `go`, so the process exits without running.
        if handoff.lose || !send_pidfd(handoff, pid, pidfd) {
            fail(exec.report, 7);
        }
        libc::_exit(0)
    }
}

/// The forked child: async-signal-safe calls only.
fn child(exec: &Exec<'_>) -> ! {
    let &Exec {
        program,
        search,
        scratch,
        root,
        argv,
        envp,
        cwd,
        fds,
        terminal,
        report,
    } = exec;
    let fail = |stage| fail(report, stage);
    // SAFETY: these calls take valid pointers to data that outlives them, or integers.
    unsafe {
        // As runc does, out of the guest service's session even without a terminal.
        if libc::setsid() < 0 {
            fail(0);
        }
        // The guest service ignores `SIGPIPE`, as Rust programs do, which `execve` would keep.
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = libc::SIG_DFL;
        libc::sigaction(libc::SIGPIPE, &raw const action, std::ptr::null_mut());
        let mut empty: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&raw mut empty);
        libc::sigprocmask(libc::SIG_SETMASK, &raw const empty, std::ptr::null_mut());
        if let Some(root) = root {
            let private = libc::MS_REC | libc::MS_PRIVATE;
            if libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                private,
                std::ptr::null(),
            ) < 0
            {
                fail(9);
            }
            let flags = libc::MS_MOVE;
            if libc::mount(
                root.as_ptr(),
                c"/".as_ptr(),
                std::ptr::null(),
                flags,
                std::ptr::null(),
            ) < 0
            {
                fail(10);
            }
        }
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
        if libc::chdir(cwd.as_ptr()) < 0 {
            fail(3);
        }
        let Some(path) = find_program(program, search, scratch) else {
            *libc::__errno_location() = libc::ENOENT;
            self::fail(report, LOOKUP)
        };
        libc::execve(path, argv.as_ptr(), envp.as_ptr());
        fail(4)
    }
}

/// The first candidate for `program` in `search`'s directories, or `program` itself without them,
/// that is an executable regular file, as `execve` would check it. Candidates are built in
/// `scratch`, which has room for any. Async-signal-safe.
///
/// # Safety
///
/// `scratch` must be writable for the longest candidate and its NUL.
unsafe fn find_program(
    program: &CStr,
    search: Option<&CStr>,
    scratch: *mut u8,
) -> Option<*const c_char> {
    let executable = |path: *const c_char| {
        // SAFETY: `path` is NUL-terminated, and `status` is written by `stat` only.
        unsafe {
            let mut status: libc::stat = std::mem::zeroed();
            libc::stat(path, &raw mut status) == 0
                && status.st_mode & libc::S_IFMT == libc::S_IFREG
                && libc::access(path, libc::X_OK) == 0
        }
    };
    let Some(search) = search else {
        return executable(program.as_ptr()).then_some(program.as_ptr());
    };
    for directory in search.to_bytes().split(|&byte| byte == b':') {
        let mut length = 0;
        let mut push = |bytes: &[u8]| {
            // SAFETY: the caller ensures room for any candidate, which these bytes make up.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), scratch.add(length), bytes.len());
            };
            length += bytes.len();
        };
        // An empty directory is the working directory.
        if !directory.is_empty() {
            push(directory);
            push(b"/");
        }
        push(program.to_bytes());
        push(&[0]);
        if executable(scratch.cast()) {
            return Some(scratch.cast());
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

fn wait(pid: libc::pid_t, block: bool) -> io::Result<Option<(libc::pid_t, ExitStatus)>> {
    let mut status: c_int = 0;
    let options = if block { 0 } else { libc::WNOHANG };
    // SAFETY: `status` is a valid, writable int.
    let pid = unsafe { libc::waitpid(pid, &raw mut status, options) };
    match pid {
        0 => Ok(None),
        pid if pid < 0 => Err(io::Error::last_os_error()),
        pid if libc::WIFSIGNALED(status) => {
            let signal = libc::WTERMSIG(status).cast_unsigned();
            Ok(Some((pid, ExitStatus::Signaled { signal })))
        }
        pid => {
            let code = libc::WEXITSTATUS(status).cast_unsigned();
            Ok(Some((pid, ExitStatus::Exited { code })))
        }
    }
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
    use std::ffi::CString;
    use std::fs::OpenOptions;
    use std::io::{Read as _, Write as _};
    use std::os::unix::ffi::OsStrExt as _;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    use std::path::Path;
    use std::time::Duration;

    use litebox_guest_service_protocol::guest_service::Process;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use ttrpc::Code;

    use std::os::fd::{AsFd as _, FromRawFd as _, OwnedFd};

    use super::{
        ChildStdio, ExitStatus, Namespaces, Streams, signal, spawn, spawn_with, wait, when_ready,
    };

    fn write(path: &Path, content: &str, mode: u32) {
        std::fs::write(path, content).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// Never opened: a child that another test forks while it is open for writing would make its
    /// `execve` fail with `ETXTBSY`.
    fn empty_executable(path: &Path) {
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a NUL-terminated string.
        assert_eq!(unsafe { libc::mknod(c_path.as_ptr(), libc::S_IFREG, 0) }, 0);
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
        let (_streams, child) = Streams::new(process, Path::new("/dev")).unwrap();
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
        let (_streams, child) = Streams::new(&found, Path::new("/dev")).unwrap();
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
    fn a_process_runs_in_a_session_of_its_own() {
        let process = process(&["sh", "-c", "read line; exit 3"], "/");
        let (mut streams, child) = Streams::new(&process, Path::new("/dev")).unwrap();
        let pid = spawn(&process, &child, Namespaces::Shared).unwrap().pid;
        // `state ppid pgrp session ...`, while it waits for its input.
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let fields: Vec<&str> = stat.rsplit_once(") ").unwrap().1.split(' ').collect();
        assert_eq!(fields[2..4], [pid.to_string(), pid.to_string()]);
        streams.stdin = None;
        let mut status = 0;
        // SAFETY: `status` is a valid, writable int.
        assert_eq!(unsafe { libc::waitpid(pid, &raw mut status, 0) }, pid);
        assert_eq!(libc::WEXITSTATUS(status), 3);
    }

    #[test]
    fn a_signal_death_is_told_apart_from_an_exit_with_its_status() {
        let exited = ExitStatus::Exited { code: 134 };
        let signaled = ExitStatus::Signaled {
            signal: libc::SIGABRT.cast_unsigned(),
        };
        for (script, exit_status) in [("exit 134", exited), ("kill -ABRT $$", signaled)] {
            let process = process(&["sh", "-c", script], "/");
            let (_streams, child) = Streams::new(&process, Path::new("/dev")).unwrap();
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
        let (_streams, child) = Streams::new(&process, Path::new("/dev")).unwrap();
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
        // SAFETY: pidfd_open takes a pid and no flags.
        let own = unsafe { libc::syscall(libc::SYS_pidfd_open, std::process::id(), 0) };
        // SAFETY: pidfd_open created this descriptor, which nothing else owns.
        unsafe { OwnedFd::from_raw_fd(i32::try_from(own).unwrap()) }
    }

    #[test]
    fn a_process_that_joins_namespaces_is_a_child_of_the_caller() {
        // This process's own namespaces, which only root may join.
        let own = own_pidfd();
        let process = process(&["sh", "-c", "exit 4"], "/");
        let (_streams, child) = Streams::new(&process, Path::new("/dev")).unwrap();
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
        let (_streams, child) = Streams::new(&process, Path::new("/dev")).unwrap();
        let spawned = spawn_with(&process, &child, Namespaces::Of(own.as_fd()), true);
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
        let (streams, child) = Streams::new(&process, Path::new("/dev")).unwrap();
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
