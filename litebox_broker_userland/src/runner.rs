// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Reusable ownership for one out-of-process LiteBox runner.

use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::io::{Error as IoError, ErrorKind, Result as IoResult};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use litebox_broker_core::BrokerCore;
use litebox_broker_core::fs::FileService;
use litebox_broker_core::fs::identity::NumericIdentityMap;
use litebox_broker_core::pid_namespace::PidNamespace;
use litebox_broker_core::terminal::TerminalEndpoint;
use litebox_broker_protocol::process::{CpuTime, ProcessExitStatus, ResourceKind, ResourceLimit};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(all(windows, target_arch = "x86_64"))]
mod windows;

use crate::process_launcher::{PendingRunnerAssociation, UserlandProcessLauncher};
#[cfg(target_os = "linux")]
pub(crate) use linux::create_image;
#[cfg(target_os = "linux")]
use linux::wait_for_runner_event;
#[cfg(target_os = "linux")]
use linux::{
    AdoptedProcess, AuthenticatedClone, HostCpuTimeLimit, PlatformRunnerEndpoint, adopt,
    authenticate_clone,
};
#[cfg(target_os = "linux")]
pub(crate) use linux::{
    ChildConnection, SharedObjectSenders, deliver_child_connection, is_out_of_descriptors,
};
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use windows::create_image;
#[cfg(all(windows, target_arch = "x86_64"))]
use windows::wait_for_runner_event;
#[cfg(all(windows, target_arch = "x86_64"))]
use windows::{
    AdoptedProcess, AuthenticatedClone, HostCpuTimeLimit, PlatformRunnerEndpoint, adopt,
    authenticate_clone,
};
#[cfg(all(windows, target_arch = "x86_64"))]
pub(crate) use windows::{
    ChildConnection, SharedObjectSenders, deliver_child_connection, is_out_of_descriptors,
};

const SETUP_TIMEOUT: Duration = Duration::from_secs(5);
const PROCESS_EXIT_OBSERVATION_TIMEOUT: Duration = Duration::from_secs(5);
/// How often runner connections and exits are rechecked where readiness waits
/// are unavailable (Windows, and Linux when a runner's pidfd cannot be opened).
const RUNNER_POLL_INTERVAL: Duration = Duration::from_millis(1);

/// Configuration for starting one out-of-process runner.
///
/// Dynamically started descendants use the same executable without the root
/// arguments and derive their role from broker startup data.
#[derive(Clone)]
pub struct RunnerConfig {
    executable: PathBuf,
    arguments: Vec<OsString>,
    proxy_url: Option<String>,
    identities: NumericIdentityMap,
    #[cfg(target_os = "linux")]
    disable_aslr: bool,
    #[cfg(target_os = "linux")]
    runner_user: Option<(u32, u32)>,
}

impl RunnerConfig {
    /// Creates runner configuration with opaque arguments passed after the
    /// broker transport arguments. Runners show their guests the principals of
    /// `identities`' domains as numeric user and group IDs.
    #[must_use]
    pub fn new(
        executable: PathBuf,
        arguments: Vec<OsString>,
        identities: NumericIdentityMap,
    ) -> Self {
        Self {
            executable,
            arguments,
            proxy_url: None,
            identities,
            #[cfg(target_os = "linux")]
            disable_aslr: false,
            #[cfg(target_os = "linux")]
            runner_user: None,
        }
    }

    /// Starts runners with address-space layout randomization disabled.
    ///
    /// Runners started from a parent's memory image rely on every runner
    /// sharing the same host layout.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_aslr_disabled(mut self) -> Self {
        self.disable_aslr = true;
        self
    }

    /// Starts runners as the host user `(uid, gid)`, if any.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_runner_user(mut self, user: Option<(u32, u32)>) -> Self {
        self.runner_user = user;
        self
    }

    /// Configures the HTTP proxy URL passed to the runner.
    #[must_use]
    pub fn with_proxy_url(mut self, proxy_url: String) -> Self {
        self.proxy_url = Some(proxy_url);
        self
    }

    fn arguments(&self, control_channel: &OsStr) -> Vec<OsString> {
        let mut arguments =
            broker_arguments(control_channel, self.proxy_url.as_deref(), self.identities);
        arguments.extend(self.arguments.iter().cloned());
        arguments
    }

    pub(crate) fn without_initial_arguments(&self) -> Self {
        Self {
            executable: self.executable.clone(),
            arguments: Vec::new(),
            proxy_url: self.proxy_url.clone(),
            identities: self.identities,
            #[cfg(target_os = "linux")]
            disable_aslr: self.disable_aslr,
            #[cfg(target_os = "linux")]
            runner_user: self.runner_user,
        }
    }
}

/// The arguments that connect a runner to its broker: the control channel, the proxy URL, if
/// any, and the domains of `identities`.
#[must_use]
pub fn broker_arguments(
    control_channel: &OsStr,
    proxy_url: Option<&str>,
    identities: NumericIdentityMap,
) -> Vec<OsString> {
    let mut arguments = vec![
        OsString::from("--unstable"),
        OsString::from("--broker-control-channel"),
        control_channel.to_os_string(),
    ];
    if let Some(proxy_url) = proxy_url {
        arguments.push(OsString::from("--broker-proxy-url"));
        arguments.push(OsString::from(proxy_url));
    }
    for (option, domain) in [
        ("--broker-owner-domain", identities.owner_domain()),
        ("--broker-group-domain", identities.group_domain()),
    ] {
        arguments.extend([OsString::from(option), OsString::from(domain.0.to_string())]);
    }
    arguments
}

/// Registration counts of supervised runners, keyed by host process ID.
pub(crate) type SupervisedRunners = HashMap<u32, usize>;

/// One out-of-process runner and its dedicated broker control endpoint.
///
/// Dropping an instance before [`Self::run_process_to_completion`] completes
/// terminates and reaps the runner.
pub(crate) struct RunnerInstance {
    runner: Arc<Mutex<RunnerProcess>>,
    shutdown: Arc<RunnerShutdown>,
    endpoint: PlatformRunnerEndpoint,
    setup_deadline: Instant,
}

struct RunnerShutdown {
    runner: Arc<Mutex<RunnerProcess>>,
    state: Mutex<RunnerShutdownState>,
    changed: Condvar,
    termination_dispatched: AtomicBool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RunnerShutdownState {
    Active,
    Terminating,
    Retired,
}

/// A runner process spawned by this broker or natively cloned by another runner.
pub(super) struct RunnerProcess {
    kind: RunnerKind,
    /// The runner's exit, once a wait observed it.
    exit: Option<RunnerExit>,
    /// The host's limit on the runner's CPU time.
    cpu_time_limit: HostCpuTimeLimit,
}

/// How a runner process came to be supervised.
pub(super) enum RunnerKind {
    Spawned(Child),
    Adopted(AdoptedProcess),
}

/// An exited runner's exit status and the CPU time it used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RunnerExit {
    status: ExitStatus,
    cpu_time: CpuTime,
}

impl RunnerProcess {
    pub(super) const fn new(kind: RunnerKind) -> Self {
        Self {
            kind,
            exit: None,
            cpu_time_limit: HostCpuTimeLimit::new(),
        }
    }

    fn id(&self) -> u32 {
        self.kind.id()
    }

    /// Returns the runner's exit if it exited, waiting for the exit only once.
    fn try_wait(&mut self) -> IoResult<Option<RunnerExit>> {
        if self.exit.is_none() {
            self.exit = self.kind.try_wait()?;
        }
        Ok(self.exit)
    }

    fn kill(&mut self) -> IoResult<()> {
        // Once the runner's exit is observed, its process ID may name another process.
        if self.exit.is_some() {
            return Ok(());
        }
        match &mut self.kind {
            RunnerKind::Spawned(process) => process.kill(),
            RunnerKind::Adopted(process) => process.kill(),
        }
    }

    /// Holds the runner to the hard limit `limit` on `resource`, killing it if
    /// the host fails to.
    fn enforce_limit(&mut self, resource: ResourceKind, limit: ResourceLimit) {
        // Once the runner's exit is observed, its process ID may name another process.
        if self.exit.is_some() {
            return;
        }
        // The broker itself bounds the other resources.
        if resource == ResourceKind::CpuTime
            && self.cpu_time_limit.lower(&self.kind, limit.hard()).is_err()
        {
            let _ = self.kill();
        }
    }
}

impl RunnerKind {
    fn id(&self) -> u32 {
        match self {
            Self::Spawned(process) => process.id(),
            Self::Adopted(process) => process.id(),
        }
    }
}

pub(crate) struct RunnerCompletion {
    result: IoResult<ExitStatus>,
    abnormal: bool,
    runner_signal: Option<i32>,
    runner_exit_code: Option<i32>,
    cpu_time: CpuTime,
    broker_termination: bool,
}

impl RunnerCompletion {
    pub(crate) fn panicked() -> Self {
        Self {
            result: Err(IoError::other("runner supervision thread panicked")),
            abnormal: true,
            runner_signal: None,
            runner_exit_code: None,
            cpu_time: CpuTime::default(),
            broker_termination: false,
        }
    }

    /// Returns the CPU time the runner used, or zero if its exit was not observed.
    pub(crate) const fn cpu_time(&self) -> CpuTime {
        self.cpu_time
    }

    pub(crate) fn is_abnormal(&self, thread_panicked: bool) -> bool {
        thread_panicked
            || self.abnormal
            || runner_signal_is_abnormal(self.runner_signal, self.broker_termination)
            || runner_exit_code_is_crash(self.runner_exit_code)
    }

    pub(crate) fn into_result(self) -> IoResult<ExitStatus> {
        self.result
    }

    /// The guest's exit status as the runner's host exit gives it, if the guest didn't report one.
    pub(crate) fn process_exit_status(&self) -> ProcessExitStatus {
        if let Some(signal) = self.runner_signal {
            ProcessExitStatus::Signaled {
                signal: signal.cast_unsigned(),
            }
        } else if self.broker_termination {
            // As Linux kills the rest of an ended PID namespace, whatever the exit code that the
            // host gives a terminated runner (Windows's `TerminateProcess` gives 1).
            ProcessExitStatus::Signaled {
                signal: LINUX_SIGKILL.cast_unsigned(),
            }
        } else if let Some(code) = self.runner_exit_code {
            ProcessExitStatus::Exited {
                code: code.cast_unsigned(),
            }
        } else {
            ProcessExitStatus::Unknown
        }
    }
}

impl RunnerShutdown {
    fn shutdown(&self) {
        let mut state = self.state.lock().expect("runner shutdown mutex poisoned");
        loop {
            match *state {
                RunnerShutdownState::Active => {
                    *state = RunnerShutdownState::Terminating;
                    break;
                }
                RunnerShutdownState::Terminating => {
                    state = self
                        .changed
                        .wait(state)
                        .expect("runner shutdown mutex poisoned");
                }
                RunnerShutdownState::Retired => return,
            }
        }
        drop(state);
        let termination_dispatched = {
            // Serialize observation and termination so collecting an exit
            // status can never expose a reusable PID between the check and
            // the kill request.
            let mut runner = self.runner.lock().expect("runner process mutex poisoned");
            match runner.try_wait() {
                Ok(Some(_)) => false,
                Ok(None) => runner.kill().is_ok(),
                Err(_) => {
                    let _ = runner.kill();
                    false
                }
            }
        };
        if termination_dispatched {
            self.termination_dispatched.store(true, Ordering::Release);
        }
        let mut state = self.state.lock().expect("runner shutdown mutex poisoned");
        debug_assert_eq!(*state, RunnerShutdownState::Terminating);
        *state = RunnerShutdownState::Retired;
        self.changed.notify_all();
    }

    fn retire(&self) {
        let mut state = self.state.lock().expect("runner shutdown mutex poisoned");
        while *state == RunnerShutdownState::Terminating {
            state = self
                .changed
                .wait(state)
                .expect("runner shutdown mutex poisoned");
        }
        *state = RunnerShutdownState::Retired;
        self.changed.notify_all();
    }

    fn has_exited(&self) -> IoResult<bool> {
        runner_has_exited(&self.runner)
    }

    fn termination_was_dispatched(&self) -> bool {
        self.termination_dispatched.load(Ordering::Acquire)
    }

    fn wait_for_exit(&self, timeout: Duration) -> IoResult<bool> {
        let deadline = Instant::now() + timeout;
        loop {
            if self.has_exited()? {
                return Ok(true);
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            wait_for_runner_event(&self.runner, None, Some(remaining))?;
        }
    }
}

/// Makes `command` start a runner without the host's standard streams.
///
/// The guest can use the runner's descriptors or handles through raw system calls, so a standard
/// stream connected to a terminal, console, pipe, or socket would let it read or send data the
/// broker never sees. The standard streams therefore refer to the null device, except standard
/// error in debug builds, which stays inherited for runner diagnostics. Guest standard streams
/// are the broker's, not these.
fn use_null_standard_streams(command: &mut Command) {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(if cfg!(debug_assertions) {
            Stdio::inherit()
        } else {
            Stdio::null()
        });
}

impl RunnerInstance {
    /// Creates the runner's dedicated control endpoint and starts the runner.
    pub(crate) fn start(config: RunnerConfig) -> IoResult<Self> {
        let setup_deadline = Instant::now() + SETUP_TIMEOUT;
        let endpoint = PlatformRunnerEndpoint::create()?;
        let mut command = Command::new(&config.executable);
        command.args(config.arguments(endpoint.control_channel()));
        use_null_standard_streams(&mut command);
        #[cfg(target_os = "linux")]
        linux::inherit_only_standard_streams(&mut command);
        #[cfg(target_os = "linux")]
        if config.disable_aslr {
            linux::disable_aslr(&mut command);
        }
        #[cfg(target_os = "linux")]
        if let Some(user) = config.runner_user {
            linux::run_as(&mut command, &endpoint, user)?;
        }
        let runner = Arc::new(Mutex::new(RunnerProcess::new(RunnerKind::Spawned(
            crate::socket::spawn_runner(&mut command)?,
        ))));
        let shutdown = Arc::new(RunnerShutdown {
            runner: Arc::clone(&runner),
            state: Mutex::new(RunnerShutdownState::Active),
            changed: Condvar::new(),
            termination_dispatched: AtomicBool::new(false),
        });
        Ok(Self {
            runner,
            shutdown,
            endpoint,
            setup_deadline,
        })
    }

    /// Authenticates the runner that `runner_descriptor` names.
    pub(crate) fn authenticate_clone(
        runner_descriptor: Vec<u8>,
        connection: Option<ChildConnection>,
    ) -> IoResult<AuthenticatedClone> {
        authenticate_clone(
            runner_descriptor,
            connection,
            Instant::now() + SETUP_TIMEOUT,
        )
    }

    /// Adopts `clone`, a runner natively cloned by `parent`.
    ///
    /// `supervised` holds the host process IDs of every runner the broker supervises, none of
    /// which may be adopted again. The caller must hold the lock under which runners become
    /// supervised until it registers the adopted runner, so that no runner is reaped meanwhile
    /// and its process ID reused for the clone's.
    pub(crate) fn adopt(
        parent: &Arc<Mutex<RunnerProcess>>,
        clone: AuthenticatedClone,
        supervised: &SupervisedRunners,
    ) -> IoResult<Self> {
        let setup_deadline = Instant::now() + SETUP_TIMEOUT;
        let (runner, endpoint) = adopt(parent, clone, supervised)?;
        let runner = Arc::new(Mutex::new(runner));
        let shutdown = Arc::new(RunnerShutdown {
            runner: Arc::clone(&runner),
            state: Mutex::new(RunnerShutdownState::Active),
            changed: Condvar::new(),
            termination_dispatched: AtomicBool::new(false),
        });
        Ok(Self {
            runner,
            shutdown,
            endpoint,
            setup_deadline,
        })
    }

    /// Returns the runner's host process ID.
    pub(crate) fn host_process_id(&self) -> u32 {
        self.runner
            .lock()
            .expect("runner process mutex poisoned")
            .id()
    }
    pub(crate) fn runner_process(&self) -> Arc<Mutex<RunnerProcess>> {
        Arc::clone(&self.runner)
    }

    pub(crate) const fn setup_deadline(&self) -> Instant {
        self.setup_deadline
    }

    pub(crate) fn run_process_to_completion(
        mut self,
        association: PendingRunnerAssociation,
        launcher: Arc<UserlandProcessLauncher>,
    ) -> RunnerCompletion {
        let process = Arc::clone(&association.process);
        let shutdown = Arc::clone(&self.shutdown);
        process.install_shutdown(Arc::new(move || shutdown.shutdown()));
        let runner = Arc::clone(&self.runner);
        process.enforce_resource_limits(Arc::new(move |resource, limit| {
            runner
                .lock()
                .expect("runner process mutex poisoned")
                .enforce_limit(resource, limit);
        }));
        let association_result =
            self.endpoint
                .serve(&self.runner, association, self.setup_deadline, launcher);
        self.endpoint.close();
        let shutdown_was_expected = process.shutdown_was_expected();
        let mut abnormal = association_result.abnormal;
        let runner_exited = if !shutdown_was_expected && !association_result.abnormal {
            self.shutdown
                .wait_for_exit(PROCESS_EXIT_OBSERVATION_TIMEOUT)
        } else {
            self.shutdown.has_exited()
        };
        match runner_exited {
            Ok(true) => {}
            Ok(false) => {
                if !shutdown_was_expected {
                    abnormal = true;
                }
                self.shutdown.shutdown();
            }
            Err(_) => {
                abnormal = true;
                self.shutdown.shutdown();
            }
        }
        self.shutdown.retire();
        let runner_exit = wait_for_runner_exit(&self.runner);
        if runner_exit.is_err() {
            abnormal = true;
        }
        let cpu_time = runner_exit
            .as_ref()
            .map_or(CpuTime::default(), |exit| exit.cpu_time);
        let runner_status = runner_exit.map(|exit| exit.status);
        let runner_signal = runner_status
            .as_ref()
            .ok()
            .copied()
            .and_then(runner_exit_signal);
        let runner_exit_code = runner_status.as_ref().ok().and_then(ExitStatus::code);
        let result = runner_status.and_then(|runner_status| {
            runner_exited.map(|_| ())?;
            association_result.result?;
            Ok(runner_status)
        });
        RunnerCompletion {
            result,
            abnormal,
            runner_signal,
            runner_exit_code,
            cpu_time,
            broker_termination: self.shutdown.termination_was_dispatched(),
        }
    }
}

/// Makes `command` start its process as the host user `(uid, gid)`, without supplementary groups.
#[cfg(target_os = "linux")]
pub fn set_host_user(command: &mut Command, user: (u32, u32)) {
    linux::set_host_user(command, user);
}

/// Launches and supervises a root runner process on `core` and everything it
/// starts, returning once they have all ended.
///
/// The root runs in `pid_namespace` and a new job, opening files through `fs`,
/// with `terminal`, if any, as its controlling terminal. Every process it
/// starts inherits these.
pub fn run_to_completion(
    config: RunnerConfig,
    core: &Arc<BrokerCore>,
    pid_namespace: Arc<PidNamespace>,
    fs: Arc<dyn FileService>,
    terminal: Option<Arc<dyn TerminalEndpoint>>,
) -> IoResult<ExitStatus> {
    UserlandProcessLauncher::run_root(config, core, pid_namespace, fs, terminal)
}

impl Drop for RunnerInstance {
    fn drop(&mut self) {
        self.endpoint.close();
        self.shutdown.shutdown();
        self.shutdown.retire();
        let _ = wait_for_runner_exit(&self.runner);
    }
}

#[cfg(target_os = "linux")]
fn runner_exit_signal(status: ExitStatus) -> Option<i32> {
    use std::os::unix::process::ExitStatusExt;

    status.signal()
}

#[cfg(not(target_os = "linux"))]
fn runner_exit_signal(_status: ExitStatus) -> Option<i32> {
    None
}

/// The guest's `SIGKILL`, and the host's on Linux.
const LINUX_SIGKILL: i32 = 9;

#[cfg(target_os = "linux")]
const fn runner_signal_is_abnormal(signal: Option<i32>, broker_termination: bool) -> bool {
    matches!(signal, Some(signal) if signal != LINUX_SIGKILL || !broker_termination)
}

#[cfg(not(target_os = "linux"))]
const fn runner_signal_is_abnormal(_signal: Option<i32>, _broker_termination: bool) -> bool {
    false
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(runner_signal_is_abnormal(Some(LINUX_SIGKILL + 1), true));
    assert!(runner_signal_is_abnormal(Some(LINUX_SIGKILL), false));
    assert!(!runner_signal_is_abnormal(Some(LINUX_SIGKILL), true));
    assert!(!runner_signal_is_abnormal(None, false));
};

#[cfg(all(windows, target_arch = "x86_64"))]
const fn runner_exit_code_is_crash(exit_code: Option<i32>) -> bool {
    matches!(exit_code, Some(code) if code.cast_unsigned() >= 0x8000_0000)
}

#[cfg(not(all(windows, target_arch = "x86_64")))]
const fn runner_exit_code_is_crash(_exit_code: Option<i32>) -> bool {
    false
}

#[cfg(all(windows, target_arch = "x86_64"))]
const _: () = {
    let access_violation = 0xc000_0005_u32.cast_signed();
    let breakpoint = 0x8000_0003_u32.cast_signed();
    assert!(runner_exit_code_is_crash(Some(access_violation)));
    assert!(runner_exit_code_is_crash(Some(breakpoint)));
};

fn accept_runner_channel<Channel>(
    deadline: Instant,
    channel_name: &'static str,
    mut runner_status: impl FnMut() -> IoResult<Option<String>>,
    mut try_accept: impl FnMut() -> IoResult<Channel>,
    mut wait: impl FnMut(Duration) -> IoResult<()>,
) -> IoResult<Channel> {
    loop {
        if let Some(status) = runner_status()? {
            return Err(IoError::new(
                ErrorKind::BrokenPipe,
                format!("runner {status} before connecting its {channel_name} channel"),
            ));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(IoError::new(
                ErrorKind::TimedOut,
                format!("timed out waiting for runner {channel_name} channel"),
            ));
        }
        match try_accept() {
            Ok(channel) => return Ok(channel),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
        wait(remaining)?;
    }
}

fn runner_has_exited(runner: &Arc<Mutex<RunnerProcess>>) -> IoResult<bool> {
    // A pre-authentication caller stops accepting before acting on `true`;
    // post-authentication callers no longer rely on PID-based authentication.
    runner
        .lock()
        .expect("runner process mutex poisoned")
        .try_wait()
        .map(|status| status.is_some())
}

fn wait_for_runner_exit(runner: &Arc<Mutex<RunnerProcess>>) -> IoResult<RunnerExit> {
    loop {
        if let Some(exit) = runner
            .lock()
            .expect("runner process mutex poisoned")
            .try_wait()?
        {
            return Ok(exit);
        }
        wait_for_runner_event(runner, None, None)?;
    }
}

#[cfg(test)]
mod tests {
    use litebox_broker_protocol::process::{CpuTime, ProcessExitStatus};

    use super::{LINUX_SIGKILL, RunnerCompletion};

    #[cfg(target_os = "linux")]
    use std::sync::{Arc, Condvar, Mutex, atomic::AtomicBool, mpsc};
    #[cfg(target_os = "linux")]
    use std::time::Duration;

    /// A runner that ended with `exit_code`, terminated by the broker or not.
    fn completion(exit_code: i32, broker_termination: bool) -> RunnerCompletion {
        RunnerCompletion {
            result: Err(std::io::Error::other("unused")),
            abnormal: false,
            runner_signal: None,
            runner_exit_code: Some(exit_code),
            cpu_time: CpuTime::default(),
            broker_termination,
        }
    }

    #[test]
    fn a_runner_the_broker_terminates_ends_its_guest_with_sigkill() {
        let killed = ProcessExitStatus::Signaled {
            signal: LINUX_SIGKILL.cast_unsigned(),
        };
        assert_eq!(completion(1, true).process_exit_status(), killed);
        let exited = ProcessExitStatus::Exited { code: 1 };
        assert_eq!(completion(1, false).process_exit_status(), exited);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_startup_preserves_runner_connection_error() {
        use litebox_broker_core::test_support::{
            IDENTITIES, TestBrokerBuilder, deployment_setting,
        };
        use litebox_broker_core::{ObjectRights, PolicyEngine};

        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_host_guaranteed_rights(ObjectRights::all()),
            deployment_setting(),
        )
        .build()
        .unwrap();
        let error = super::run_to_completion(
            super::RunnerConfig::new("/bin/false".into(), Vec::new(), IDENTITIES),
            &broker.core,
            Arc::clone(&broker.pid_namespace),
            Arc::clone(&broker.fs),
            None,
        )
        .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe);
        assert!(
            error
                .to_string()
                .contains("runner exited before connecting its control channel"),
            "unexpected root startup error: {error}"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn root_startup_preserves_runner_spawn_error() {
        use litebox_broker_core::test_support::{
            IDENTITIES, TestBrokerBuilder, deployment_setting,
        };
        use litebox_broker_core::{ObjectRights, PolicyEngine};

        let broker = TestBrokerBuilder::new(
            PolicyEngine::with_host_guaranteed_rights(ObjectRights::all()),
            deployment_setting(),
        )
        .build()
        .unwrap();
        let error = super::run_to_completion(
            super::RunnerConfig::new("/nonexistent/runner".into(), Vec::new(), IDENTITIES),
            &broker.core,
            Arc::clone(&broker.pid_namespace),
            Arc::clone(&broker.fs),
            None,
        )
        .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{error}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn runners_get_null_standard_streams() {
        use std::process::Command;

        let null_streams = if cfg!(debug_assertions) {
            "0 1"
        } else {
            "0 1 2"
        };
        // The shell's own descriptors, since a command substitution's output is a pipe.
        let check = format!(
            r#"for fd in {null_streams}; do [ "$(readlink /proc/$$/fd/$fd)" = /dev/null ] || exit 1; done"#
        );
        let mut command = Command::new("sh");
        command.args(["-c", &check]);
        super::use_null_standard_streams(&mut command);
        assert!(command.status().unwrap().success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shutdown_can_terminate_while_runner_waits_for_exit() {
        use super::{
            RunnerKind, RunnerProcess, RunnerShutdown, RunnerShutdownState, wait_for_runner_exit,
        };
        use std::process::Command;

        let runner = Arc::new(Mutex::new(RunnerProcess::new(RunnerKind::Spawned(
            Command::new("sh")
                .args(["-c", "exec sleep 30"])
                .spawn()
                .unwrap(),
        ))));
        let shutdown = RunnerShutdown {
            runner: Arc::clone(&runner),
            state: Mutex::new(RunnerShutdownState::Active),
            changed: Condvar::new(),
            termination_dispatched: AtomicBool::new(false),
        };
        let waiting = Arc::clone(&runner);
        let (finished, completion) = mpsc::sync_channel(1);
        let waiter = std::thread::spawn(move || {
            let exit = wait_for_runner_exit(&waiting).unwrap();
            finished.send(exit.status).unwrap();
        });

        shutdown.shutdown();
        assert!(shutdown.termination_was_dispatched());
        assert!(
            !completion
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .success()
        );
        waiter.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn shutdown_after_observed_exit_records_no_termination() {
        use super::{
            RunnerKind, RunnerProcess, RunnerShutdown, RunnerShutdownState, wait_for_runner_exit,
        };
        use std::process::Command;

        let runner = Arc::new(Mutex::new(RunnerProcess::new(RunnerKind::Spawned(
            Command::new("sh").args(["-c", "exit 1"]).spawn().unwrap(),
        ))));
        let shutdown = RunnerShutdown {
            runner: Arc::clone(&runner),
            state: Mutex::new(RunnerShutdownState::Active),
            changed: Condvar::new(),
            termination_dispatched: AtomicBool::new(false),
        };
        assert!(shutdown.wait_for_exit(Duration::from_secs(1)).unwrap());

        shutdown.shutdown();
        shutdown.retire();

        assert!(!shutdown.termination_was_dispatched());
        assert!(!wait_for_runner_exit(&runner).unwrap().status.success());
    }
}
