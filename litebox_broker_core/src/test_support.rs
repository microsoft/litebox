// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//! Strict default providers for constructing brokers in tests.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, VecDeque};
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::net::SocketAddrV4;
use core::time::Duration;

use litebox_broker_protocol::ObjectHandle;
use litebox_broker_protocol::authority::{DomainId, Privileges, Subject};
use litebox_broker_protocol::fs::FileError;
use litebox_broker_protocol::process::HostNames;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::socket::{ReceiveFlags, ReceiveFromFlags, SocketOutcome};
use litebox_broker_protocol::terminal::{
    TerminalEvents, TerminalOperation, TerminalResponse, TerminalSettings, WindowSize,
};
use litebox_platform::buffer::{Buffer, Fault, RawBytes, ReadBuffer, WriteBuffer};
use spin::Mutex;

use crate::descriptor::{Access, SecurityChange};
use crate::{
    BrokerCore, BrokerCoreLimits, BrokerProcess, CallerCredential, DeploymentSetting, PolicyEngine,
    ProcessLifecycleSink, Result,
    authority::Authority,
    fs::{
        FileResult, FileService, Mode, UnsupportedFileService,
        errors::{ReadError, SetSecurityError, WriteError},
        identity::{FileServiceSetting, NumericIdentityMap, Ownership},
        resolver::{Context, DirAnchor, Resolver, ResolverEntry},
        shared_storage::SharedFileMemoryProvider,
    },
    job::Job,
    pid_namespace::{PidNamespace, PidNamespaceId},
    random::{RandomProvider, RandomProviderError},
    readiness::{
        ReadinessRegistration, ReadinessSource, ReadinessWatchers, SharedReadinessWatchers,
    },
    socket::{self, PlatformStreamReceive, SocketProvider, UnsupportedSocketProvider},
    stdio::{StdioOutputStream, StdioProvider, StdioProviderError, StdioStream},
    terminal::{TerminalEndpoint, TerminalEventSink, TerminalOwner},
    timer::{Alarm, TimerProvider, UnsupportedTimerProvider},
    transfer::take_from_queue,
    vsock_socket::VsockProvider,
};

/// The domain of the owners [`deployment_setting`] admits.
pub const OWNER_DOMAIN: DomainId = DomainId(1);
/// The domain of the groups and memberships [`deployment_setting`] admits.
pub const GROUP_DOMAIN: DomainId = DomainId(2);

/// Numeric owners in [`OWNER_DOMAIN`] and groups in [`GROUP_DOMAIN`].
pub const IDENTITIES: NumericIdentityMap =
    NumericIdentityMap::new(OWNER_DOMAIN, GROUP_DOMAIN).expect("the domains differ");

/// A file-service setting over [`IDENTITIES`] whose system objects have id 0 as their owner and
/// group, and whose empty tar images have id 1000 as theirs.
pub const FILE_SERVICE: FileServiceSetting = FileServiceSetting {
    identities: IDENTITIES,
    system: Ownership {
        owner: IDENTITIES.owner(0),
        group: IDENTITIES.group(0),
    },
    empty_archive: Ownership {
        owner: IDENTITIES.owner(1000),
        group: IDENTITIES.group(1000),
    },
};

/// An ownership by numeric owner `owner` and group `group` of [`IDENTITIES`].
#[must_use]
pub const fn ownership(owner: u32, group: u32) -> Ownership {
    Ownership {
        owner: IDENTITIES.owner(owner as u64),
        group: IDENTITIES.group(group as u64),
    }
}

/// A subject acting as numeric owner `owner` and group `group` of [`IDENTITIES`], with no
/// memberships, to access objects with `privileges`.
#[must_use]
pub const fn subject(owner: u32, group: u32, privileges: Privileges) -> Subject {
    Subject {
        owner: IDENTITIES.owner(owner as u64),
        group: IDENTITIES.group(group as u64),
        identities: Vec::new(),
        privileges,
    }
}

/// Registers with `process` a subject acting as numeric owner and group 0 with every privilege.
#[must_use]
#[expect(clippy::missing_panics_doc, reason = "test helper")]
pub fn privileged_subject(process: &BrokerProcess) -> ObjectHandle {
    process
        .create_subject(subject(0, 0, Privileges::all()))
        .unwrap()
}

impl<
    Platform: litebox_platform::sync::RawSyncPrimitivesProvider,
    Backend: crate::fs::backend::Backend + 'static,
> Resolver<Platform, Backend>
{
    /// Changes the mode at `path` the way the shim's `chmod` does.
    ///
    /// # Errors
    ///
    /// See [`Resolver::set_security`].
    pub fn chmod<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
        mode: Mode,
    ) -> core::result::Result<(), SetSecurityError> {
        self.set_security(context, anchor, path, true, mode_change(mode))
    }

    /// Changes the mode of `entry` the way the shim's `fchmod` does.
    ///
    /// # Errors
    ///
    /// See [`Resolver::set_security_handle`].
    pub fn chmod_handle<'a>(
        &self,
        context: impl Into<Context<'a>>,
        entry: &ResolverEntry<Backend>,
        mode: Mode,
    ) -> core::result::Result<(), SetSecurityError> {
        self.set_security_handle(context, entry, mode_change(mode))
    }

    /// Changes the numeric owner and group at `path` the way the shim's `chown` does, or its
    /// `lchown` unless `follow_symlinks`.
    ///
    /// # Errors
    ///
    /// See [`Resolver::set_security`].
    pub fn chown<'a>(
        &self,
        context: impl Into<Context<'a>>,
        anchor: Option<DirAnchor>,
        path: &str,
        follow_symlinks: bool,
        owner: Option<u32>,
        group: Option<u32>,
    ) -> core::result::Result<(), SetSecurityError> {
        let change = ownership_change(owner, group);
        self.set_security(context, anchor, path, follow_symlinks, change)
    }

    /// Changes the numeric owner and group of `entry` the way the shim's `fchown` does.
    ///
    /// # Errors
    ///
    /// See [`Resolver::set_security_handle`].
    pub fn chown_handle<'a>(
        &self,
        context: impl Into<Context<'a>>,
        entry: &ResolverEntry<Backend>,
        owner: Option<u32>,
        group: Option<u32>,
    ) -> core::result::Result<(), SetSecurityError> {
        self.set_security_handle(context, entry, ownership_change(owner, group))
    }
}

/// A change setting only the numeric owner and group supplied.
#[must_use]
pub fn ownership_change(owner: Option<u32>, group: Option<u32>) -> SecurityChange {
    SecurityChange {
        owner: owner.map(|owner| IDENTITIES.owner(owner.into())),
        group: group.map(|group| IDENTITIES.group(group.into())),
        access: None,
    }
}

/// A change setting only the mode.
#[must_use]
pub const fn mode_change(mode: Mode) -> SecurityChange {
    SecurityChange {
        owner: None,
        group: None,
        access: Some(Access::Mode(mode)),
    }
}

/// A deployment setting whose root authority admits any owner in
/// [`OWNER_DOMAIN`] with any group and memberships in [`GROUP_DOMAIN`] and
/// every privilege, and whose file service has [`FILE_SERVICE`].
#[must_use]
#[expect(clippy::missing_panics_doc, reason = "the authority is valid")]
pub fn deployment_setting() -> DeploymentSetting {
    DeploymentSetting {
        root_authority: Authority::over_domains(OWNER_DOMAIN, GROUP_DOMAIN, Privileges::all())
            .unwrap(),
        file_service: FILE_SERVICE,
    }
}

/// Builder for a [`TestBroker`] with strict providers that reject unexpected
/// operations.
pub struct TestBrokerBuilder {
    policy: PolicyEngine,
    deployment: DeploymentSetting,
    limits: BrokerCoreLimits,
    socket_provider: Arc<dyn SocketProvider>,
    vsock_provider: Option<Arc<dyn VsockProvider>>,
    random_provider: Arc<dyn RandomProvider>,
    timer_provider: Arc<dyn TimerProvider>,
    segment_memory_provider: Option<Arc<dyn SharedFileMemoryProvider>>,
    fs: Arc<dyn FileService>,
    lifecycle_sink: Option<Arc<dyn ProcessLifecycleSink>>,
    host_names: HostNames,
}

impl TestBrokerBuilder {
    /// Creates a builder with the given policy and deployment setting, default
    /// limits, and strict providers.
    #[must_use]
    pub fn new(policy: PolicyEngine, deployment: DeploymentSetting) -> Self {
        Self {
            policy,
            deployment,
            limits: BrokerCoreLimits::DEFAULT,
            socket_provider: Arc::new(UnsupportedSocketProvider),
            vsock_provider: None,
            random_provider: Arc::new(FailingRandomProvider),
            timer_provider: Arc::new(UnsupportedTimerProvider),
            segment_memory_provider: None,
            fs: Arc::new(UnsupportedFileService),
            lifecycle_sink: None,
            host_names: HostNames::default(),
        }
    }

    /// Overrides the default authority-state limits.
    #[must_use]
    pub const fn with_limits(mut self, limits: BrokerCoreLimits) -> Self {
        self.limits = limits;
        self
    }

    /// Installs the socket provider used by the test.
    #[must_use]
    pub fn with_socket_provider(mut self, provider: Arc<dyn SocketProvider>) -> Self {
        self.socket_provider = provider;
        self
    }

    /// Installs the vsock provider used by the test.
    #[must_use]
    pub fn with_vsock_provider(mut self, provider: Arc<dyn VsockProvider>) -> Self {
        self.vsock_provider = Some(provider);
        self
    }

    /// Installs the random provider used by the test.
    #[must_use]
    pub fn with_random_provider(mut self, provider: Arc<dyn RandomProvider>) -> Self {
        self.random_provider = provider;
        self
    }

    /// Installs the timer provider used by the test.
    #[must_use]
    pub fn with_timer_provider(mut self, provider: Arc<dyn TimerProvider>) -> Self {
        self.timer_provider = provider;
        self
    }

    /// Installs the provider of keyed shared segment storage used by the test.
    #[must_use]
    pub fn with_segment_memory_provider(
        mut self,
        provider: Arc<dyn SharedFileMemoryProvider>,
    ) -> Self {
        self.segment_memory_provider = Some(provider);
        self
    }

    /// Installs the broker-authoritative file service used by the test.
    #[must_use]
    pub fn with_file_service(mut self, fs: Arc<dyn FileService>) -> Self {
        self.fs = fs;
        self
    }

    /// Installs the sink to which the broker's job publishes lifecycle
    /// changes.
    #[must_use]
    pub fn with_process_lifecycle_sink(mut self, sink: Arc<dyn ProcessLifecycleSink>) -> Self {
        self.lifecycle_sink = Some(sink);
        self
    }

    /// Sets the host names root processes start with, which are empty by
    /// default.
    #[must_use]
    pub fn with_host_names(mut self, host_names: HostNames) -> Self {
        self.host_names = host_names;
        self
    }

    /// Constructs the broker core, a PID namespace on it, and a job.
    ///
    /// A process may construct only one broker core for its lifetime; test
    /// binaries using this builder must therefore run with process-per-test
    /// isolation.
    pub fn build(self) -> Result<TestBroker> {
        let core = BrokerCore::new(
            self.policy,
            self.deployment,
            self.limits,
            self.socket_provider,
            self.vsock_provider,
            self.random_provider,
            self.timer_provider,
            self.segment_memory_provider,
        )?;
        let pid_namespace = Arc::new(PidNamespace::new(&core)?);
        Ok(TestBroker {
            core,
            pid_namespace,
            fs: self.fs,
            job: Job::new(self.lifecycle_sink),
            host_names: self.host_names,
        })
    }
}

/// A broker core, and the PID namespace, file service, job and initial host
/// names of the root processes a test creates.
#[derive(Clone)]
pub struct TestBroker {
    /// The core.
    pub core: Arc<BrokerCore>,
    /// The PID namespace of the roots.
    pub pid_namespace: Arc<PidNamespace>,
    /// The file service of the roots.
    pub fs: Arc<dyn FileService>,
    /// The job of the roots.
    pub job: Arc<Job>,
    /// The host names each root starts with.
    pub host_names: HostNames,
}

impl TestBroker {
    /// Creates a root process without a terminal; see
    /// [`BrokerCore::create_process`].
    pub fn create_process(
        &self,
        caller_credential: CallerCredential,
    ) -> Result<Arc<BrokerProcess>> {
        self.create_process_with_terminal(caller_credential, None)
    }

    /// Creates a root process whose session acquires `terminal`, if given;
    /// see [`BrokerCore::create_process`].
    pub fn create_process_with_terminal(
        &self,
        caller_credential: CallerCredential,
        terminal: Option<Arc<dyn TerminalEndpoint>>,
    ) -> Result<Arc<BrokerProcess>> {
        self.core.create_process(
            caller_credential,
            &self.pid_namespace,
            &self.fs,
            &self.job,
            self.host_names.clone(),
            terminal,
        )
    }

    /// Returns a broker on this core with this file service and host names,
    /// `pid_namespace` and a new job.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_pid_namespace(&self, pid_namespace: Arc<PidNamespace>) -> Self {
        Self {
            core: Arc::clone(&self.core),
            pid_namespace,
            fs: Arc::clone(&self.fs),
            job: Job::new(None),
            host_names: self.host_names.clone(),
        }
    }
}

/// Random provider whose fills always fail.
pub struct FailingRandomProvider;

impl RandomProvider for FailingRandomProvider {
    fn fill(&self, _output: &mut [u8]) -> core::result::Result<(), RandomProviderError> {
        Err(RandomProviderError)
    }
}

/// Functional standard-I/O provider for tests.
///
/// Reads drain buffered input, and writes are recorded. Reads of empty input
/// report end-of-file unless [`Self::with_open_input`] keeps standard input
/// open. The guest terminal, given by [`Self::with_controlling_terminal`] or
/// [`Self::with_terminal`], reads input queued by
/// [`Self::push_terminal_input`] and records writes that
/// [`Self::terminal_writes`] returns.
pub struct TestStdioProvider {
    input: Mutex<TestStdioInput>,
    input_watchers: Mutex<ReadinessWatchers>,
    writes: Mutex<Vec<(StdioOutputStream, Vec<u8>)>>,
    /// Whether each stream, indexed by [`StdioStream`], refers to the terminal.
    is_terminal: [bool; 3],
    terminal: Option<Arc<TestTerminal>>,
}

impl Default for TestStdioProvider {
    fn default() -> Self {
        Self {
            input: Mutex::new(TestStdioInput {
                bytes: VecDeque::new(),
                open: false,
                blocked_reads: 0,
            }),
            input_watchers: Mutex::new(ReadinessWatchers::default()),
            writes: Mutex::new(Vec::new()),
            is_terminal: [false; 3],
            terminal: None,
        }
    }
}

impl TestStdioProvider {
    /// Makes `stream` refer to this provider's terminal.
    #[must_use]
    pub fn with_terminal(mut self, stream: StdioStream) -> Self {
        self.is_terminal[stream as usize] = true;
        self.with_controlling_terminal()
    }

    /// Gives the broker a terminal, which no stream refers to unless marked
    /// with [`Self::with_terminal`].
    #[must_use]
    pub fn with_controlling_terminal(mut self) -> Self {
        self.terminal.get_or_insert_default();
        self
    }

    /// Keeps standard input open, so reads of empty input fail with
    /// [`StdioProviderError::WouldBlock`] until [`Self::close_input`].
    #[must_use]
    pub fn with_open_input(self) -> Self {
        self.input.lock().open = true;
        self
    }

    /// Appends bytes that subsequent standard-input reads will drain.
    pub fn push_input(&self, input: &[u8]) {
        self.input.lock().bytes.extend(input.iter().copied());
        self.input_watchers.lock().publish(ReadinessFlags::READ);
    }

    /// Closes standard input, so reads report end-of-file once buffered input
    /// drains.
    pub fn close_input(&self) {
        self.input.lock().open = false;
        self.input_watchers.lock().publish(ReadinessFlags::READ);
    }

    /// Returns how many standard-input reads have failed with
    /// [`StdioProviderError::WouldBlock`].
    ///
    /// A waiting reader reads again after it starts listening for input, so a
    /// test that waits for this count to advance before pushing input or
    /// interrupting the reader does not depend on timing.
    pub fn blocked_input_reads(&self) -> usize {
        self.input.lock().blocked_reads
    }

    /// Returns a snapshot of the recorded standard-output writes.
    pub fn writes(&self) -> Vec<(StdioOutputStream, Vec<u8>)> {
        self.writes.lock().clone()
    }

    fn test_terminal(&self) -> &TestTerminal {
        self.terminal
            .as_deref()
            .expect("the test provider has no terminal")
    }

    /// Appends bytes that subsequent terminal endpoint reads will drain.
    ///
    /// # Panics
    ///
    /// Panics if the provider has no terminal.
    pub fn push_terminal_input(&self, input: &[u8]) {
        let mut state = self.test_terminal().0.lock();
        state.input.extend(input.iter().copied());
        state
            .watchers
            .publish(ReadinessFlags::READ | ReadinessFlags::WRITE);
    }

    /// Returns a snapshot of the recorded terminal endpoint writes.
    ///
    /// # Panics
    ///
    /// Panics if the provider has no terminal.
    pub fn terminal_writes(&self) -> Vec<Vec<u8>> {
        self.test_terminal().0.lock().writes.clone()
    }

    /// Posts `events` from the terminal to the process group attached to it.
    ///
    /// # Panics
    ///
    /// Panics if the provider has no terminal or none is attached.
    pub fn post_terminal_events(&self, events: TerminalEvents) {
        let sink = self.test_terminal().0.lock().sink.clone();
        sink.expect("no process group is attached to the terminal")
            .post(events);
    }
}

impl StdioProvider for TestStdioProvider {
    fn terminal(&self) -> Option<Arc<dyn TerminalEndpoint>> {
        self.terminal
            .clone()
            .map(|terminal| terminal as Arc<dyn TerminalEndpoint>)
    }

    fn is_terminal(&self, stream: StdioStream) -> bool {
        self.is_terminal[stream as usize]
    }

    fn read(&self, output: &mut dyn ReadBuffer) -> core::result::Result<usize, StdioProviderError> {
        let mut input = self.input.lock();
        if input.bytes.is_empty() && input.open {
            input.blocked_reads += 1;
            return Err(StdioProviderError::WouldBlock);
        }
        let read = input.bytes.len().min(output.len());
        take_from_queue(&mut input.bytes, read, output)?;
        Ok(read)
    }

    fn write(
        &self,
        stream: StdioOutputStream,
        input: &dyn WriteBuffer,
    ) -> core::result::Result<usize, StdioProviderError> {
        let mut data = alloc::vec![0; input.len()];
        input.copy_to_slice_at(0, &mut data)?;
        self.writes.lock().push((stream, data));
        Ok(input.len())
    }

    fn readiness(&self, stream: StdioStream) -> ReadinessFlags {
        match stream {
            StdioStream::Stdin => {
                let input = self.input.lock();
                if input.bytes.is_empty() && input.open {
                    ReadinessFlags::default()
                } else {
                    ReadinessFlags::READ
                }
            }
            StdioStream::Stdout | StdioStream::Stderr => ReadinessFlags::WRITE,
        }
    }

    fn watch(&self, stream: StdioStream, registration: &ReadinessRegistration) -> Result<()> {
        match stream {
            StdioStream::Stdin => self.input_watchers.lock().watch(registration),
            StdioStream::Stdout | StdioStream::Stderr => Ok(()),
        }
    }
}

struct TestStdioInput {
    bytes: VecDeque<u8>,
    open: bool,
    blocked_reads: usize,
}

/// Terminal endpoint whose reads drain buffered input, failing with
/// `WouldBlock` while it is empty, and whose writes are recorded.
#[derive(Default)]
struct TestTerminal(Mutex<TestTerminalState>, TerminalOwner);

#[derive(Default)]
struct TestTerminalState {
    settings: TerminalSettings,
    size: WindowSize,
    input: VecDeque<u8>,
    writes: Vec<Vec<u8>>,
    watchers: ReadinessWatchers,
    sink: Option<Arc<dyn TerminalEventSink>>,
}

impl ReadinessSource for TestTerminal {
    fn readiness(&self) -> ReadinessFlags {
        if self.0.lock().input.is_empty() {
            ReadinessFlags::WRITE
        } else {
            ReadinessFlags::READ | ReadinessFlags::WRITE
        }
    }
    fn watch(&self, registration: &ReadinessRegistration) -> Result<()> {
        self.0.lock().watchers.watch(registration)
    }
}

impl TerminalEndpoint for TestTerminal {
    fn read(&self, output: &mut dyn ReadBuffer) -> core::result::Result<usize, ReadError> {
        let input = &mut self.0.lock().input;
        if input.is_empty() && !output.is_empty() {
            return Err(ReadError::WouldBlock);
        }
        let read = input.len().min(output.len());
        take_from_queue(input, read, output)?;
        Ok(read)
    }

    fn write(&self, input: &dyn WriteBuffer) -> core::result::Result<usize, WriteError> {
        let mut data = alloc::vec![0; input.len()];
        input.copy_to_slice_at(0, &mut data)?;
        self.0.lock().writes.push(data);
        Ok(input.len())
    }

    fn attach(&self, sink: Arc<dyn TerminalEventSink>) {
        self.0.lock().sink.get_or_insert(sink);
    }

    fn control(&self, operation: TerminalOperation) -> Result<FileResult<TerminalResponse>> {
        let mut state = self.0.lock();
        Ok(Ok(match operation {
            TerminalOperation::GetSettings => TerminalResponse::Settings(state.settings),
            TerminalOperation::SetSettings { settings, .. } => {
                if !settings.is_supported() {
                    return Ok(Err(FileError::InvalidTerminalControl));
                }
                state.settings = settings;
                TerminalResponse::Done
            }
            TerminalOperation::GetWindowSize => TerminalResponse::WindowSize(state.size),
            TerminalOperation::SetWindowSize(size) => {
                state.size = size;
                TerminalResponse::Done
            }
            TerminalOperation::Flush { .. } | TerminalOperation::Drain => TerminalResponse::Done,
            TerminalOperation::GetSubsidiaryIndex
            | TerminalOperation::GetSubsidiaryLock
            | TerminalOperation::SetSubsidiaryLock(_) => {
                return Ok(Err(FileError::InvalidTerminalControl));
            }
        }))
    }

    fn assign_to(&self, pid_namespace: PidNamespaceId) -> bool {
        self.1.set(pid_namespace)
    }
}

/// Timer provider for tests whose clock advances only through
/// [`Self::advance`].
#[derive(Default)]
pub struct ManualTimerProvider {
    state: Arc<Mutex<ManualTimerState>>,
}

#[derive(Default)]
struct ManualTimerState {
    now: Duration,
    next_alarm: u64,
    alarms: BTreeMap<u64, (Option<Duration>, SharedReadinessWatchers)>,
}

impl ManualTimerProvider {
    /// The wall-clock time, in seconds since the Unix epoch, when the clock
    /// starts.
    pub const EPOCH_SECONDS: u64 = 1_000_000_000;

    /// Advances the clock by `duration` and fires every alarm whose deadline
    /// passed.
    pub fn advance(&self, duration: Duration) {
        let fired: Vec<SharedReadinessWatchers> = {
            let mut state = self.state.lock();
            state.now = state.now.saturating_add(duration);
            let now = state.now;
            state
                .alarms
                .values_mut()
                .filter(|(deadline, _)| deadline.is_some_and(|deadline| deadline <= now))
                .map(|(deadline, watchers)| {
                    *deadline = None;
                    watchers.clone()
                })
                .collect()
        };
        for watchers in fired {
            watchers.publish(ReadinessFlags::READ);
        }
    }

    /// Returns the number of live alarms.
    pub fn alarm_count(&self) -> usize {
        self.state.lock().alarms.len()
    }
}

impl TimerProvider for ManualTimerProvider {
    /// A wall clock that starts at [`ManualTimerProvider::EPOCH_SECONDS`] and
    /// advances with [`Self::now`].
    fn current_time(&self) -> Duration {
        Duration::from_secs(Self::EPOCH_SECONDS) + self.state.lock().now
    }

    fn now(&self) -> Duration {
        self.state.lock().now
    }

    fn create_alarm(&self, watchers: SharedReadinessWatchers) -> Result<Box<dyn Alarm>> {
        let mut state = self.state.lock();
        let id = state.next_alarm;
        state.next_alarm += 1;
        state.alarms.insert(id, (None, watchers));
        Ok(Box::new(ManualAlarm {
            state: Arc::clone(&self.state),
            id,
        }))
    }
}

struct ManualAlarm {
    state: Arc<Mutex<ManualTimerState>>,
    id: u64,
}

impl Alarm for ManualAlarm {
    fn set(&self, deadline: Option<Duration>) {
        if let Some(alarm) = self.state.lock().alarms.get_mut(&self.id) {
            alarm.0 = deadline;
        }
    }
}

impl Drop for ManualAlarm {
    fn drop(&mut self) {
        self.state.lock().alarms.remove(&self.id);
    }
}

/// A buffer of `length` bytes whose copies fault from `fault_at` on, and
/// otherwise copy nothing.
#[derive(Clone, Copy, Debug)]
pub struct FaultingBuffer {
    length: usize,
    fault_at: usize,
}

impl FaultingBuffer {
    /// Creates a buffer of `length` bytes whose copies fault from `fault_at`
    /// on.
    pub const fn new(length: usize, fault_at: usize) -> Self {
        Self { length, fault_at }
    }

    /// Checks a copy of `length` bytes at `offset`.
    ///
    /// # Panics
    ///
    /// Panics if the copy is out of bounds, as for any buffer.
    fn check(&self, offset: usize, length: usize) -> core::result::Result<(), Fault> {
        let end = offset.checked_add(length).unwrap();
        assert!(end <= self.length, "copy out of bounds");
        if end > self.fault_at {
            return Err(Fault);
        }
        Ok(())
    }
}

impl Buffer for FaultingBuffer {
    fn len(&self) -> usize {
        self.length
    }
}

impl ReadBuffer for FaultingBuffer {
    fn copy_from_slice_at(
        &mut self,
        offset: usize,
        source: &[u8],
    ) -> core::result::Result<(), Fault> {
        self.check(offset, source.len())
    }

    fn copy_from_raw_at(
        &mut self,
        offset: usize,
        source: RawBytes<'_>,
    ) -> core::result::Result<(), Fault> {
        self.check(offset, source.len())
    }
}

impl WriteBuffer for FaultingBuffer {
    fn copy_to_slice_at(
        &self,
        offset: usize,
        destination: &mut [u8],
    ) -> core::result::Result<(), Fault> {
        self.check(offset, destination.len())
    }

    fn copy_to_raw_at(
        &self,
        offset: usize,
        destination: RawBytes<'_>,
    ) -> core::result::Result<(), Fault> {
        self.check(offset, destination.len())
    }
}

/// A stream receive's result, with the bytes received.
#[derive(Debug, PartialEq, Eq)]
pub enum StreamData {
    /// The bytes received.
    Received(Vec<u8>),
    /// The peer finished sending.
    EndOfStream,
}

/// Receives up to `length` bytes with [`socket::receive`] into a new vector.
pub fn receive_data(
    process: &BrokerProcess,
    handle: ObjectHandle,
    length: usize,
    flags: ReceiveFlags,
    peek_offset: u32,
    peek_length: u32,
) -> Result<SocketOutcome<StreamData>> {
    let mut data = alloc::vec![0; length];
    let outcome = socket::receive(process, handle, &mut data, flags, peek_offset, peek_length)?;
    Ok(match outcome {
        SocketOutcome::Completed(PlatformStreamReceive::Received(received)) => {
            data.truncate(received);
            SocketOutcome::Completed(StreamData::Received(data))
        }
        SocketOutcome::Completed(PlatformStreamReceive::EndOfStream) => {
            SocketOutcome::Completed(StreamData::EndOfStream)
        }
        SocketOutcome::Failed(error) => SocketOutcome::Failed(error),
    })
}

/// A datagram receive's result, with the bytes received.
#[derive(Debug, PartialEq, Eq)]
pub struct DatagramData {
    /// The bytes received, at most the length requested.
    pub data: Vec<u8>,
    /// The datagram's full length.
    pub datagram_length: usize,
    /// Where the datagram came from.
    pub source_address: SocketAddrV4,
}

/// Receives up to `length` bytes with [`socket::receive_from`] into a new
/// vector.
pub fn receive_data_from(
    process: &BrokerProcess,
    handle: ObjectHandle,
    length: usize,
    flags: ReceiveFromFlags,
) -> Result<SocketOutcome<DatagramData>> {
    let mut data = alloc::vec![0; length];
    let outcome = socket::receive_from(process, handle, &mut data, flags)?;
    Ok(match outcome {
        SocketOutcome::Completed(received) => {
            data.truncate(received.received);
            SocketOutcome::Completed(DatagramData {
                data,
                datagram_length: received.datagram_length,
                source_address: received.source_address,
            })
        }
        SocketOutcome::Failed(error) => SocketOutcome::Failed(error),
    })
}
