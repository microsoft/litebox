// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Runs `programs.json` entries in the guest service's container, and checks how each run ended.

use std::fs::File;
use std::io::Write as _;
use std::sync::{Condvar, Mutex, PoisonError};
use std::thread;

use anyhow::{Context as _, Result, bail, ensure};
use litebox_guest_service_protocol::guest_service::{
    CloseStdinRequest, CreateContainerRequest, ExecProcessRequest, Process, ReadStreamRequest,
    ReleaseProcessRequest, RemoveContainerRequest, SignalProcessRequest, StartContainerRequest,
    TtyWinResizeRequest, WaitProcessRequest, WriteStreamRequest,
};
use litebox_guest_service_protocol::guest_service_ttrpc::GuestServiceClient;
use ttrpc::context;

use crate::programs::{Entry, ExitStatus, Run, TERMINAL_COLUMNS, TERMINAL_ROWS};

/// The IDs of the container that runs the entries, from the pod archive or an image. Every ID but
/// `CONTAINER` needs an image, `/run/images/<ID>.tar`.
const CONTAINER: &str = "test";
const IMAGE_CONTAINER: &str = "image";
const SIBLING: &str = "sibling";
const TURN: &str = "turn";
/// How long the sibling must outlive the container's end.
const SIBLING_WAIT_NS: i64 = 1_000_000_000;
/// The container's init process's exec ID.
const INIT: &str = "";
/// The most bytes one read asks for: the most the guest service returns.
const READ_LEN: u32 = 64 * 1024;
/// How long the guest service may take to answer [`Container::answers`]'s probe.
const PROBE_TIMEOUT_NS: i64 = 10_000_000_000;
/// The signal that ends the container's init.
const SIGKILL: u32 = 9;

/// A guest service's container, which runs entries.
pub struct Container {
    service: GuestServiceClient,
    /// Where every run's output also goes, as it comes.
    output: Option<Mutex<File>>,
    /// The `console_stdin` runs' input.
    input: Vec<u8>,
    id: &'static str,
    sibling: bool,
}

/// Finds a line `ready` (as a terminal ends it too: `ready\r`) in output that comes in pieces.
#[derive(Default)]
struct ReadyLine {
    /// The current line so far, up to a `ready\r`'s length: a longer one is not it.
    line: Vec<u8>,
    seen: bool,
}

impl ReadyLine {
    /// Whether the output so far, `data` included, has the line.
    fn feed(&mut self, data: &[u8]) -> bool {
        for &byte in data {
            if self.seen {
                break;
            }
            if byte == b'\n' {
                self.seen = matches!(self.line.as_slice(), b"ready" | b"ready\r");
                self.line.clear();
            } else if self.line.len() <= b"ready\r".len() {
                self.line.push(byte);
            }
        }
        self.seen
    }
}

/// A run's progress: `ready` seen, ended, and its standard output so far.
#[derive(Default)]
struct Progress {
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Default)]
struct State {
    ready: bool,
    ended: bool,
    stdout: Vec<u8>,
}

impl Progress {
    fn update(&self, update: impl FnOnce(&mut State)) {
        update(&mut self.state.lock().unwrap_or_else(PoisonError::into_inner));
        self.changed.notify_all();
    }

    /// Waits until the run is ready or ended; true if ready.
    fn wait_ready(&self) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = self
            .changed
            .wait_while(state, |state| !state.ready && !state.ended)
            .unwrap_or_else(PoisonError::into_inner);
        state.ready
    }

    /// Waits for `text` in the standard output at or after `from`, and returns the offset after
    /// it, or `None` if the run ended first.
    fn wait_output(&self, text: &[u8], from: usize) -> Option<usize> {
        let find = |state: &State| {
            state.stdout[from..]
                .windows(text.len())
                .position(|window| window == text)
                .map(|at| from + at + text.len())
        };
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let state = self
            .changed
            .wait_while(state, |state| find(state).is_none() && !state.ended)
            .unwrap_or_else(PoisonError::into_inner);
        find(&state)
    }
}

/// How an entry's runs ended.
#[derive(Default)]
pub struct EntryResult {
    /// The failed runs, as `run INDEX (LABEL)`.
    pub failures: Vec<String>,
    /// Whether the connection to the guest service failed (e.g., as the VM ended).
    pub lost: bool,
}

/// Whether `error` is the guest service's reply, which leaves its connection working.
fn answered(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|cause| matches!(cause.downcast_ref(), Some(ttrpc::Error::RpcStatus(_))))
}

/// How a run ended.
struct Outcome {
    exit_status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
}

/// Creates and starts the container `container_id`, with `init`, which runs until killed, as its
/// init process.
fn start_container(service: &GuestServiceClient, container_id: &str, init: &str) -> Result<()> {
    let process = Process {
        args: vec![init.to_owned()],
        cwd: "/".to_owned(),
        ..Default::default()
    };
    let create = CreateContainerRequest {
        container_id: container_id.to_owned(),
        process: Some(process).into(),
        ..Default::default()
    };
    service
        .create_container(context::Context::default(), &create)
        .context("CreateContainer")?;
    let start = StartContainerRequest {
        container_id: container_id.to_owned(),
        ..Default::default()
    };
    service
        .start_container(context::Context::default(), &start)
        .context("StartContainer")?;
    let close = CloseStdinRequest {
        container_id: container_id.to_owned(),
        exec_id: INIT.to_owned(),
        ..Default::default()
    };
    service
        .close_stdin(context::Context::default(), &close)
        .context("CloseStdin of the container's init")?;
    Ok(())
}

fn remove_container(service: &GuestServiceClient, container_id: &str) -> Result<()> {
    let remove = RemoveContainerRequest {
        container_id: container_id.to_owned(),
        ..Default::default()
    };
    service
        .remove_container(context::Context::default(), &remove)
        .context("RemoveContainer")?;
    Ok(())
}

/// Kills the container's init process, with `all` its other processes too, checks that it was
/// running, and removes the container.
fn end_container(service: &GuestServiceClient, container_id: &str, all: bool) -> Result<()> {
    let signal = SignalProcessRequest {
        container_id: container_id.to_owned(),
        exec_id: INIT.to_owned(),
        signal: SIGKILL,
        all,
        ..Default::default()
    };
    service
        .signal_process(context::Context::default(), &signal)
        .context("SignalProcess of the container's init")?;
    let wait = WaitProcessRequest {
        container_id: container_id.to_owned(),
        exec_id: INIT.to_owned(),
        ..Default::default()
    };
    let response = service
        .wait_process(context::Context::default(), &wait)
        .context("WaitProcess")?;
    let exit_status = ExitStatus::reported(response.status, response.signal);
    ensure!(
        exit_status == ExitStatus::Signaled { signal: SIGKILL },
        "the container {container_id:?}'s init {exit_status} before it was killed"
    );
    remove_container(service, container_id)
}

impl Container {
    /// Creates and starts the container, with `init`, which runs until [`Self::end`] kills it, as
    /// its init process. With `siblings`, it is from an image, as are another container, which runs
    /// beside it, and that many more, which run in turn before it, beyond the guest's runtime
    /// mounts.
    pub fn start(
        service: GuestServiceClient,
        init: &str,
        siblings: usize,
        output: Option<File>,
        input: Vec<u8>,
    ) -> Result<Self> {
        if siblings > 0 {
            start_container(&service, SIBLING, init).context("the sibling")?;
            for turn in 0..siblings {
                start_container(&service, TURN, init)
                    .and_then(|()| end_container(&service, TURN, false))
                    .with_context(|| format!("turn {turn}"))?;
            }
        }
        let id = if siblings > 0 {
            IMAGE_CONTAINER
        } else {
            CONTAINER
        };
        start_container(&service, id, init)?;
        Ok(Self {
            id,
            service,
            output: output.map(Mutex::new),
            input,
            sibling: siblings > 0,
        })
    }

    /// Kills the container's processes, and checks that the sibling, if any, outlives them.
    pub fn end(self) -> Result<()> {
        end_container(&self.service, self.id, self.sibling)?;
        if self.sibling {
            let wait = WaitProcessRequest {
                container_id: SIBLING.to_owned(),
                exec_id: INIT.to_owned(),
                ..Default::default()
            };
            match (self.service).wait_process(context::with_timeout(SIBLING_WAIT_NS), &wait) {
                Ok(exit) => bail!("the sibling ended with the container: {exit:?}"),
                Err(ttrpc::Error::RpcStatus(status))
                    if status.code() != ttrpc::Code::DEADLINE_EXCEEDED =>
                {
                    bail!("waiting for the sibling: {status:?}")
                }
                // Locally or in the guest service.
                Err(_) => {}
            }
            end_container(&self.service, SIBLING, false).context("the sibling")?;
        }
        Ok(())
    }

    /// Runs `entry`, whose first run is run `first`, and checks how its runs ended.
    pub fn run_entry(&self, first: usize, entry: &Entry) -> EntryResult {
        let runs = entry.runs();
        let outcomes: Vec<Result<Outcome>> = thread::scope(|scope| {
            let started: Vec<_> = (first..)
                .zip(runs)
                .map(|(index, run)| scope.spawn(move || self.run(index, run)))
                .collect();
            started
                .into_iter()
                .map(|run| {
                    run.join()
                        .unwrap_or_else(|_| bail!("the run's thread panicked"))
                })
                .collect()
        });
        let mut result = EntryResult::default();
        for ((index, run), outcome) in (first..).zip(runs).zip(outcomes) {
            let run_label = format!("run {index} ({})", run.label());
            result.lost |= outcome
                .as_ref()
                .is_err_and(|error| !answered(error) && !self.answers());
            match outcome.and_then(|outcome| check(run, &outcome)) {
                Ok(()) => println!("PASS  {run_label}"),
                Err(error) => {
                    println!("FAIL  {run_label}: {error:#}");
                    result.failures.push(run_label);
                }
            }
        }
        result
    }

    /// Whether the guest service still answers: a run's error that is not its reply may also be
    /// the client's own (e.g., an oversized request), or a lost connection.
    fn answers(&self) -> bool {
        let probe = SignalProcessRequest {
            container_id: self.id.to_owned(),
            exec_id: INIT.to_owned(),
            signal: 0,
            ..Default::default()
        };
        match self
            .service
            .signal_process(context::with_timeout(PROBE_TIMEOUT_NS), &probe)
        {
            Ok(_) | Err(ttrpc::Error::RpcStatus(_)) => true,
            Err(_) => false,
        }
    }

    /// Runs `run`, number `index`, in an exec process of its own.
    fn run(&self, index: usize, run: &Run) -> Result<Outcome> {
        let exec_id = format!("run-{index}");
        let process = Process {
            args: run.argv.clone(),
            env: run.envp.clone(),
            cwd: "/".to_owned(),
            terminal: run.terminal,
            rows: if run.terminal { TERMINAL_ROWS } else { 0 },
            columns: if run.terminal { TERMINAL_COLUMNS } else { 0 },
            ..Default::default()
        };
        let exec = ExecProcessRequest {
            container_id: self.id.to_owned(),
            exec_id: exec_id.clone(),
            process: Some(process).into(),
            ..Default::default()
        };
        self.service
            .exec_process(context::Context::default(), &exec)
            .context("ExecProcess")?;
        let progress = Progress::default();
        thread::scope(|scope| {
            let stdout = scope.spawn(|| self.read(&exec_id, Stream::Stdout, &progress));
            let stderr = scope.spawn(|| self.read(&exec_id, Stream::Stderr, &progress));
            let stdin = scope.spawn(|| self.feed(&exec_id, run, &progress));
            let exit_status = self.wait(&exec_id);
            progress.update(|state| state.ended = true);
            let joined = |reader: thread::ScopedJoinHandle<'_, Result<Vec<u8>>>| {
                reader
                    .join()
                    .unwrap_or_else(|_| bail!("the reader's thread panicked"))
            };
            let outcome = exit_status.and_then(|exit_status| {
                Ok(Outcome {
                    exit_status,
                    stdout: joined(stdout).context("ReadStdout")?,
                    stderr: joined(stderr).context("ReadStderr")?,
                })
            });
            // Releasing the process closes its streams, which ends the stdin thread's writes; so
            // join it after.
            let released = self.release(&exec_id);
            let _ = stdin.join();
            released.and(outcome)
        })
    }

    /// Gives the run its standard input (see the `programs.json` format): failures to write are
    /// not the run's, which need not read it all.
    fn feed(&self, exec_id: &str, run: &Run, progress: &Progress) {
        if !run.script.is_empty() {
            self.play(exec_id, run, progress);
            return;
        }
        let input = if run.console_stdin {
            if !progress.wait_ready() {
                return;
            }
            &self.input
        } else {
            run.stdin.as_bytes()
        };
        if !input.is_empty() {
            let write = WriteStreamRequest {
                container_id: self.id.to_owned(),
                exec_id: exec_id.to_owned(),
                data: input.to_vec(),
                ..Default::default()
            };
            let _ = self
                .service
                .write_stdin(context::Context::default(), &write);
        }
        if !run.console_stdin && !run.terminal {
            let close = CloseStdinRequest {
                container_id: self.id.to_owned(),
                exec_id: exec_id.to_owned(),
                ..Default::default()
            };
            let _ = self
                .service
                .close_stdin(context::Context::default(), &close);
        }
    }

    /// Plays `run`'s `script`, until it or the run ends.
    fn play(&self, exec_id: &str, run: &Run, progress: &Progress) {
        let mut from = 0;
        for step in &run.script {
            if !step.wait.is_empty() {
                let Some(after) = progress.wait_output(step.wait.as_bytes(), from) else {
                    return;
                };
                from = after;
            }
            if let Some([row, column]) = step.resize {
                let resize = TtyWinResizeRequest {
                    container_id: self.id.to_owned(),
                    exec_id: exec_id.to_owned(),
                    row,
                    column,
                    ..Default::default()
                };
                let _ = self
                    .service
                    .tty_win_resize(context::Context::default(), &resize);
            }
            if !step.send.is_empty() {
                let write = WriteStreamRequest {
                    container_id: self.id.to_owned(),
                    exec_id: exec_id.to_owned(),
                    data: step.send.as_bytes().to_vec(),
                    ..Default::default()
                };
                let _ = self
                    .service
                    .write_stdin(context::Context::default(), &write);
            }
        }
    }

    /// Reads `stream` until its end, copying it to the output; standard output also updates
    /// `progress`.
    fn read(&self, exec_id: &str, stream: Stream, progress: &Progress) -> Result<Vec<u8>> {
        let mut recorded = Vec::new();
        let mut ready = ReadyLine::default();
        let request = ReadStreamRequest {
            container_id: self.id.to_owned(),
            exec_id: exec_id.to_owned(),
            len: READ_LEN,
            ..Default::default()
        };
        loop {
            let response = match stream {
                Stream::Stdout => self
                    .service
                    .read_stdout(context::Context::default(), &request)?,
                Stream::Stderr => self
                    .service
                    .read_stderr(context::Context::default(), &request)?,
            };
            if response.data.is_empty() {
                return Ok(recorded);
            }
            if let Some(output) = &self.output {
                let mut output = output.lock().unwrap_or_else(PoisonError::into_inner);
                output.write_all(&response.data)?;
                output.flush()?;
            }
            recorded.extend_from_slice(&response.data);
            if matches!(stream, Stream::Stdout) {
                let ready_now = ready.feed(&response.data);
                progress.update(|state| {
                    state.ready |= ready_now;
                    state.stdout.extend_from_slice(&response.data);
                });
            }
        }
    }

    /// The exit status of the process `exec_id`, once it exited.
    fn wait(&self, exec_id: &str) -> Result<ExitStatus> {
        let wait = WaitProcessRequest {
            container_id: self.id.to_owned(),
            exec_id: exec_id.to_owned(),
            ..Default::default()
        };
        let response = self
            .service
            .wait_process(context::Context::default(), &wait)
            .context("WaitProcess")?;
        Ok(ExitStatus::reported(response.status, response.signal))
    }

    fn release(&self, exec_id: &str) -> Result<()> {
        let release = ReleaseProcessRequest {
            container_id: self.id.to_owned(),
            exec_id: exec_id.to_owned(),
            ..Default::default()
        };
        self.service
            .release_process(context::Context::default(), &release)
            .context("ReleaseProcess")?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Stream {
    Stdout,
    Stderr,
}

/// Checks how `run` ended.
fn check(run: &Run, outcome: &Outcome) -> Result<()> {
    let expected = run.expected_exit_status();
    ensure!(
        outcome.exit_status == expected,
        "{}, expected {expected}",
        outcome.exit_status
    );
    for (what, expected, actual) in [
        ("stdout", &run.expect_stdout, &outcome.stdout),
        ("stderr", &run.expect_stderr, &outcome.stderr),
    ] {
        let Some(expected) = expected else {
            continue;
        };
        ensure!(
            expected.as_bytes() == actual.as_slice(),
            "{what} was {:?}, expected {expected:?}",
            String::from_utf8_lossy(actual)
        );
    }
    let stdout = String::from_utf8_lossy(&outcome.stdout);
    for expected in &run.expect_stdout_contains {
        ensure!(
            stdout.contains(expected.as_str()),
            "stdout was {stdout:?}, without {expected:?}"
        );
    }
    for expected in &run.expect_stdout_lines {
        ensure!(
            stdout
                .lines()
                .any(|line| line.trim_end_matches('\r') == expected),
            "stdout was {stdout:?}, without the line {expected:?}"
        );
    }
    for unexpected in &run.expect_stdout_lacks {
        ensure!(
            !stdout.contains(unexpected.as_str()),
            "stdout was {stdout:?}, with {unexpected:?}"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::ReadyLine;

    #[test]
    fn a_ready_line_is_found_across_pieces() {
        let mut ready = ReadyLine::default();
        assert!(!ready.feed(b"not ready\nrea"));
        assert!(!ready.feed(b"dy"));
        assert!(ready.feed(b"\nmore"));
        assert!(ready.feed(b""));
        let mut terminal = ReadyLine::default();
        assert!(terminal.feed(b"ready\r\n"));
        for output in [&b"ready"[..], b"already\n", b"ready!\n", b"readyready\n"] {
            assert!(!ReadyLine::default().feed(output), "{output:?}");
        }
    }
}
