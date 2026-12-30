// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! The broker's guardian: this executable in a private mode, the broker's parent, so that no
//! broker process outlives the daemon, which it would not notice.
//!
//! The guardian is a child subreaper, so runners orphaned below it become its children. It holds
//! a lifeline to the daemon, a socket that ends when the daemon dies or stops the container; then,
//! or when one of its children exits, it kills and reaps everything below it, and exits with the
//! broker's status (the VMM's for the VM). Its children die with it (their parent-death
//! signal), and the daemon kills the guardian's process group, which they share, if the guardian
//! itself was killed.

use std::ffi::OsString;
use std::io::{self, Write as _};
use std::os::fd::{AsFd, AsRawFd as _, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec};
use rustix::fs::{Mode, OFlags};
use rustix::process::{Pid, PidfdFlags, Signal, WaitOptions};

use crate::stdio::spawn_with_fds;

/// The leading argument of the broker's guardian mode, which containerd never passes.
pub const GUARDIAN_MODE: &str = "__litebox-guardian";
/// The leading argument of the VM's guardian mode, which containerd never passes.
pub const VM_GUARDIAN_MODE: &str = "__litebox-vm-guardian";
pub(super) const WAIT_SCOPE: &str = "--wait-scope";
/// A `listen` daemon's listening socket (see [`guard_vm`]).
pub const LISTENER_FD: RawFd = 3;
/// The VMM's connection to its `connect` daemon (see [`guard_vm`]).
pub const DEVICE_FD: RawFd = 4;
/// Consecutive with `DEVICE_FD` so QEMU can inherit both in one `spawn_with_fds`.
pub const TAP_FD: RawFd = DEVICE_FD + 1;
/// How long a `connect` daemon may take to listen on its socket.
const DAEMON_TIMEOUT: Duration = Duration::from_secs(10);

/// Runs the guardian `guard` ([`guard_broker`] or [`guard_vm`]) with `args`, and exits.
pub(super) fn main(guard: fn(&[OsString]) -> io::Result<i32>, args: &[OsString]) -> ! {
    // The broker's sockets are its user's only, whatever containerd's umask.
    rustix::process::umask(Mode::from_raw_mode(0o077));
    // EOF before the release means that Create failed.
    let args = if let [first, rest @ ..] = args
        && first == WAIT_SCOPE
    {
        if !matches!(
            rustix::io::read(rustix::stdio::stdin(), &mut [0u8; 1]),
            Ok(1)
        ) {
            std::process::exit(125);
        }
        rest
    } else {
        args
    };
    let code = guard(args);
    std::process::exit(code.unwrap_or_else(|error| {
        eprintln!("litebox guardian: {error}");
        125
    }))
}

/// Takes the lifeline from stdin, and makes this process a child subreaper.
fn lifeline() -> io::Result<UnixStream> {
    // Keep a close-on-exec copy and give the guardian's children only /dev/null on stdin.
    let lifeline = UnixStream::from(rustix::stdio::stdin().try_clone_to_owned()?);
    lifeline
        .peer_addr()
        .map_err(|_| io::Error::other("no lifeline"))?;
    rustix::stdio::dup2_stdin(std::fs::File::open("/dev/null")?)?;
    rustix::process::set_child_subreaper(Some(rustix::process::getpid()))?;
    Ok(lifeline)
}

/// Spawns `command` as a child that dies with this process, and a pidfd of it.
fn spawn(
    mut command: Command,
    inherited: Option<(RawFd, &[BorrowedFd<'_>])>,
) -> io::Result<(Child, OwnedFd)> {
    let me = rustix::process::getpid();
    let die_with_guardian = move || {
        rustix::process::set_parent_process_death_signal(Some(Signal::KILL))?;
        // The guardian may have died before the death signal was armed.
        if rustix::process::getppid() != Some(me) {
            return Err(rustix::io::Errno::SRCH.into());
        }
        Ok(())
    };
    // SAFETY: the hook only calls prctl and getppid, without allocating or taking locks.
    unsafe { command.pre_exec(die_with_guardian) };
    let program = command.get_program().to_owned();
    let child = match inherited {
        Some((first, fds)) => spawn_with_fds(command, first, fds),
        None => command.spawn(),
    }
    .map_err(|error| {
        let program = Path::new(&program).display();
        io::Error::new(error.kind(), format!("cannot start {program}: {error}"))
    })?;
    let pidfd = rustix::process::pidfd_open(Pid::from_child(&child), PidfdFlags::empty())?;
    Ok((child, pidfd))
}

/// The broker's guardian, with the broker's temporary directory, how to give it (`plain` or
/// `fd`), and the broker's program and arguments.
pub(super) fn guard_broker(args: &[OsString]) -> io::Result<i32> {
    let [temp, how, program, broker_args @ ..] = args else {
        return Err(io::Error::other("this mode is private to the shim"));
    };
    let lifeline = lifeline()?;
    // The broker creates its sockets there, a path that could be too long for a socket's address:
    // with `fd`, it reaches it through this descriptor instead (see `Broker::spawn`).
    let temp_fd;
    let tmpdir: OsString = match how.to_str() {
        Some("plain") => temp.clone(),
        Some("fd") => {
            let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC;
            temp_fd = rustix::fs::open(temp, flags, Mode::empty())?;
            format!("/proc/{}/fd/{}", std::process::id(), temp_fd.as_raw_fd()).into()
        }
        _ => return Err(io::Error::other("this mode is private to the shim")),
    };
    let mut command = Command::new(program);
    command.args(broker_args).env("TMPDIR", tmpdir);
    let broker = spawn(command, None)?;
    guard(&lifeline, broker, &[])
}

const TAP_SPACE: usize = rustix::cmsg_space!(ScmRights(1));

/// Only the VMM should inherit the TAP across exec.
pub(super) fn send_tap(lifeline: &UnixStream, tap: &impl AsFd) -> io::Result<()> {
    use rustix::net::{SendAncillaryBuffer, SendAncillaryMessage, SendFlags, sendmsg};
    let mut space = Vec::with_capacity(TAP_SPACE);
    let mut control = SendAncillaryBuffer::new(space.spare_capacity_mut());
    let fds = [tap.as_fd()];
    if !control.push(SendAncillaryMessage::ScmRights(&fds)) {
        return Err(io::Error::other("no space for the TAP descriptor"));
    }
    sendmsg(
        lifeline,
        &[io::IoSlice::new(&[0])],
        &mut control,
        SendFlags::NOSIGNAL,
    )?;
    Ok(())
}

fn receive_tap(lifeline: &UnixStream) -> io::Result<OwnedFd> {
    use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, recvmsg};
    let mut space = Vec::with_capacity(TAP_SPACE);
    let mut control = RecvAncillaryBuffer::new(space.spare_capacity_mut());
    recvmsg(
        lifeline,
        &mut [io::IoSliceMut::new(&mut [0])],
        &mut control,
        RecvFlags::CMSG_CLOEXEC,
    )?;
    let tap = match control.drain().next() {
        Some(RecvAncillaryMessage::ScmRights(mut fds)) => fds.next(),
        _ => None,
    };
    tap.ok_or_else(|| io::Error::other("missing TAP descriptor"))
}

/// The VM's guardian, with the VM's device daemons, each `connect SOCKET PROGRAM ARGS...`,
/// `listen SOCKET PROGRAM ARGS...` or `run PROGRAM ARGS...`, and then the VMM's command, separated
/// by `--` (see `vm::guardian_arguments`):
///
/// - `tap`: take a TAP from the lifeline for the VMM's [`TAP_FD`].
/// - `connect`: a daemon that listens on `SOCKET`, to which the guardian connects once it does, for
///   the VMM to take as [`DEVICE_FD`]; one at most.
/// - `listen`: a daemon that takes `SOCKET`, which the guardian binds, as [`LISTENER_FD`], so that
///   the VMM may connect to it at once.
/// - `run`: a daemon that listens on a socket of its own, to which the VMM connects, retrying until
///   it does.
pub(super) fn guard_vm(args: &[OsString]) -> io::Result<i32> {
    let private = || io::Error::other("this mode is private to the shim");
    let mut commands: Vec<&[OsString]> = args.split(|arg| arg == "--").collect();
    let Some((vmm, vmm_args)) = commands.pop().and_then(<[OsString]>::split_first) else {
        return Err(private());
    };
    let lifeline = lifeline()?;
    let mut daemons = Vec::new();
    let mut connection = None;
    let mut tap = None;
    for daemon in commands {
        let (mode, daemon) = daemon.split_first().ok_or_else(private)?;
        if mode == "tap" && daemon.is_empty() && tap.is_none() {
            tap = Some(receive_tap(&lifeline)?);
            continue;
        }
        if mode == "run" {
            let [program, daemon_args @ ..] = daemon else {
                return Err(private());
            };
            let mut command = Command::new(program);
            command.args(daemon_args);
            let spawned = spawn(command, None)?;
            daemons.push(Helper::new(spawned, program));
            continue;
        }
        let [socket, program, daemon_args @ ..] = daemon else {
            return Err(private());
        };
        let mut command = Command::new(program);
        command.args(daemon_args);
        match mode.to_str() {
            Some("listen") => {
                let listener = UnixListener::bind(socket)?;
                let spawned = spawn(command, Some((LISTENER_FD, &[listener.as_fd()])))?;
                daemons.push(Helper::new(spawned, program));
            }
            Some("connect") if connection.is_none() => {
                let daemon = Helper::new(spawn(command, None)?, program);
                let connected = connect_daemon(Path::new(socket), &lifeline, &daemon.pidfd)?;
                connection = Some(connected);
                daemons.push(daemon);
            }
            _ => return Err(private()),
        }
    }
    let mut command = Command::new(vmm);
    command.args(vmm_args);
    // Only the VMM keeps the connection, so the daemon sees it end with the VMM.
    let vm = match (connection, tap) {
        (Some(socket), Some(tap)) => {
            spawn(command, Some((DEVICE_FD, &[socket.as_fd(), tap.as_fd()])))?
        }
        (Some(socket), None) => spawn(command, Some((DEVICE_FD, &[socket.as_fd()])))?,
        (None, Some(tap)) => spawn(command, Some((TAP_FD, &[tap.as_fd()])))?,
        (None, None) => spawn(command, None)?,
    };
    guard(&lifeline, vm, &daemons)
}

/// Connects to a `connect` daemon's `socket` once it listens, for the VMM to take: a VMM's
/// connection may fail if refused, and a probe may end the daemon's one session. Waits up to
/// [`DAEMON_TIMEOUT`] while the `lifeline` and the `daemon_pidfd` are not readable.
fn connect_daemon(
    socket: &Path,
    lifeline: &impl AsFd,
    daemon_pidfd: &impl AsFd,
) -> io::Result<UnixStream> {
    let deadline = Instant::now() + DAEMON_TIMEOUT;
    let poll_interval = Timespec::try_from(Duration::from_millis(10)).expect("in range");
    loop {
        let refused = match UnixStream::connect(socket) {
            Ok(connection) => return Ok(connection),
            Err(error) => error,
        };
        let mut fds = [
            PollFd::new(lifeline, PollFlags::IN),
            PollFd::new(daemon_pidfd, PollFlags::IN),
        ];
        let why = match rustix::event::poll(&mut fds, Some(&poll_interval)) {
            Ok(0) | Err(rustix::io::Errno::INTR) if Instant::now() < deadline => continue,
            Ok(0) | Err(rustix::io::Errno::INTR) => "did not listen in time",
            _ => "exited, or the lifeline ended, before it listened",
        };
        return Err(io::Error::other(format!(
            "the device daemon {why} on {}: {refused}",
            socket.display()
        )));
    }
}

/// A child that `main` needs (see [`guard`]).
struct Helper {
    pidfd: OwnedFd,
    pid: Pid,
    program: OsString,
}

impl Helper {
    fn new((child, pidfd): (Child, OwnedFd), program: &OsString) -> Self {
        Self {
            pidfd,
            pid: Pid::from_child(&child),
            program: program.clone(),
        }
    }
}

/// Reports the pid of `main`, the broker's, on the `lifeline`, and waits for the lifeline's end,
/// or `main`'s, or a helper's, which it reports last on stderr, as the shim reports the broker's
/// last words. Then kills and reaps every child, and returns `main`'s status.
fn guard(
    lifeline: &UnixStream,
    (main, main_pidfd): (Child, OwnedFd),
    helpers: &[Helper],
) -> io::Result<i32> {
    // The children's stdout is their own from here on, so that the daemon sees it end with them.
    let null = std::fs::File::open("/dev/null")?;
    if let Err(error) = rustix::stdio::dup2_stdout(null) {
        crate::report(format_args!(
            "litebox guardian: cannot redirect stdout: {error}"
        ));
    }
    let mut ended = None;
    if (&*lifeline).write_all(&main.id().to_le_bytes()).is_ok() {
        // Any TAP has already been received. Readability now signals the end of the lifeline.
        let mut fds = vec![
            PollFd::new(lifeline, PollFlags::IN),
            PollFd::new(&main_pidfd, PollFlags::IN),
        ];
        fds.extend(
            helpers
                .iter()
                .map(|helper| PollFd::new(&helper.pidfd, PollFlags::IN)),
        );
        while rustix::event::poll(&mut fds, None) == Err(rustix::io::Errno::INTR) {}
        if fds[..2].iter().all(|fd| fd.revents().is_empty()) {
            ended = (helpers.iter().zip(&fds[2..]))
                .find_map(|(helper, fd)| (!fd.revents().is_empty()).then_some(helper));
        }
    }
    let pid = Pid::from_child(&main);
    let _ = rustix::process::kill_process(pid, Signal::KILL);
    let me = std::process::id();
    // Kills and reaps every child, the runners orphaned here meanwhile included, until none is
    // left; unreaped children keep their pids, so the kills reach only them.
    let kill_children = || {
        for child in children(me) {
            let _ = rustix::process::kill_process(child, Signal::KILL);
        }
    };
    kill_children();
    let mut code = 125;
    loop {
        let (reaped, status) = match rustix::process::wait(WaitOptions::NOHANG) {
            Ok(Some(child)) => child,
            // None has exited since: kill those orphaned here meanwhile.
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(5));
                kill_children();
                continue;
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return Ok(code),
        };
        if reaped == pid {
            let signaled = status.terminating_signal().map(|signal| 128 + signal);
            code = status.exit_status().or(signaled).unwrap_or(code);
        } else if let Some(helper) = ended.filter(|helper| helper.pid == reaped) {
            let how = if let Some(exit) = status.exit_status() {
                format!("exit status {exit}")
            } else if let Some(signal) = status.terminating_signal() {
                format!("signal {signal}")
            } else {
                continue;
            };
            let program = Path::new(&helper.program).display();
            eprintln!("litebox guardian: {program} ended ({how})");
        }
    }
}

/// The children of the process `parent`, from `/proc/<pid>/stat` (which, unlike
/// `/proc/<pid>/task/<tid>/children`, every kernel has).
fn children(parent: u32) -> Vec<Pid> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    entries
        .filter_map(|entry| {
            let child = entry.ok()?.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{child}/stat")).ok()?;
            let its_parent: u32 = stat.rsplit_once(") ")?.1.split(' ').nth(1)?.parse().ok()?;
            (its_parent == parent)
                .then(|| Pid::from_raw(child))
                .flatten()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_guardian_waits_for_a_late_tap() {
        let (daemon, guardian) = UnixStream::pair().unwrap();
        let (sender, tid) = std::sync::mpsc::channel();
        let receiver = std::thread::spawn(move || {
            sender.send(rustix::thread::gettid()).unwrap();
            receive_tap(&guardian)
        });
        let stat = format!("/proc/self/task/{}/stat", tid.recv().unwrap());
        let deadline = Instant::now() + Duration::from_mins(1);
        while !receiver.is_finished()
            && !std::fs::read_to_string(&stat).is_ok_and(|stat| stat.contains(") S "))
        {
            assert!(
                Instant::now() < deadline,
                "the receiver neither ended nor slept"
            );
            std::thread::yield_now();
        }
        send_tap(&daemon, &std::fs::File::open("/dev/null").unwrap()).unwrap();
        receiver.join().unwrap().unwrap();
    }
}
