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
#[cfg(test)]
use litebox_broker_protocol::fd::{FdIoMode, FdKind, FdResponse, GuestFd};
use litebox_broker_protocol::fs::FileError;
use litebox_broker_protocol::process::HostNames;
use litebox_broker_protocol::readiness::ReadinessFlags;
use litebox_broker_protocol::security::{
    Credential, DomainId, Principal, PrincipalSet, RootSecurity, Subject, Term,
};
use litebox_broker_protocol::socket::{ReceiveFlags, ReceiveFromFlags, SocketOutcome};
use litebox_broker_protocol::terminal::{
    TerminalEvents, TerminalOperation, TerminalResponse, TerminalSettings, WindowSize,
};
use litebox_platform::buffer::{Buffer, Fault, RawBytes, ReadBuffer, WriteBuffer};
use spin::Mutex;

use crate::{
    BrokerCore, BrokerCoreLimits, BrokerProcess, CallerCredential, PolicyEngine,
    ProcessLifecycleSink, Result,
    fs::{
        FileResult, FileService, UnsupportedFileService,
        errors::{ReadError, WriteError},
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

#[cfg(test)]
use crate::{
    BrokerTask,
    readiness::{ReadinessSink, tests::TestReadinessSink},
};

#[cfg(test)]
pub(crate) fn read_fd(task: &BrokerTask<'_>, fd: GuestFd, data: &mut [u8]) -> Result<FdResponse> {
    task.fd_io(fd.into(), data, FdIoMode::Read, false)
}

#[cfg(test)]
pub(crate) fn write_fd(task: &BrokerTask<'_>, fd: GuestFd, data: &mut [u8]) -> Result<FdResponse> {
    let valid = data.len().try_into().unwrap();
    task.fd_io(fd.into(), data, FdIoMode::Write { valid }, false)
}

#[cfg(test)]
pub(crate) fn write_event(task: &BrokerTask<'_>, fd: GuestFd, value: u64) {
    assert_eq!(
        write_fd(task, fd, &mut value.to_ne_bytes()),
        Ok(FdResponse::Io(8))
    );
}

#[cfg(test)]
pub(crate) fn install_fds<const N: usize>(
    process: &BrokerProcess,
    objects: [(ObjectHandle, FdKind); N],
) -> [GuestFd; N] {
    let sink: Arc<dyn ReadinessSink> = Arc::new(TestReadinessSink::default());
    install_fds_with_sink(process, objects, &sink)
}

#[cfg(test)]
pub(crate) fn install_fds_with_sink<const N: usize>(
    process: &BrokerProcess,
    objects: [(ObjectHandle, FdKind); N],
    sink: &Arc<dyn ReadinessSink>,
) -> [GuestFd; N] {
    process
        .initial_task()
        .unwrap()
        .reserve_fds::<N>(false)
        .unwrap()
        .install(process, process, objects, sink)
        .unwrap()
        .0
}

/// Builder for a [`TestBroker`] with strict providers that reject unexpected
/// operations.
pub struct TestBrokerBuilder {
    policy: PolicyEngine,
    limits: BrokerCoreLimits,
    socket_provider: Arc<dyn SocketProvider>,
    vsock_provider: Option<Arc<dyn VsockProvider>>,
    random_provider: Arc<dyn RandomProvider>,
    timer_provider: Arc<dyn TimerProvider>,
    segment_memory_provider: Option<Arc<dyn SharedFileMemoryProvider>>,
    fs: Arc<dyn FileService>,
    lifecycle_sink: Option<Arc<dyn ProcessLifecycleSink>>,
    host_names: HostNames,
    root_security: RootSecurity,
}

/// Returns the security test roots start with by default: one owner and one
/// group, in different domains, with no privileges, user, native data or
/// presentation map.
#[must_use]
pub fn test_root_security() -> RootSecurity {
    let owner = Principal::new(DomainId(1), 1);
    let group = Principal::new(DomainId(2), 1);
    RootSecurity {
        credential: Credential {
            user: None,
            term: Term {
                owners: PrincipalSet::principal(owner),
                groups: PrincipalSet::principal(group),
                ..Term::default()
            },
            subjects: alloc::vec![Subject::new(owner, group)],
            native: Vec::new(),
        },
        presentation: Vec::new(),
    }
}

impl TestBrokerBuilder {
    /// Creates a builder with the given policy, default limits, and strict providers.
    #[must_use]
    pub fn new(policy: PolicyEngine) -> Self {
        Self {
            policy,
            limits: BrokerCoreLimits::DEFAULT,
            socket_provider: Arc::new(UnsupportedSocketProvider),
            vsock_provider: None,
            random_provider: Arc::new(FailingRandomProvider),
            timer_provider: Arc::new(UnsupportedTimerProvider),
            segment_memory_provider: None,
            fs: Arc::new(UnsupportedFileService),
            lifecycle_sink: None,
            host_names: HostNames::default(),
            root_security: test_root_security(),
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

    /// Sets the security root processes start with, [`test_root_security`] by
    /// default.
    #[must_use]
    pub fn with_root_security(mut self, root_security: RootSecurity) -> Self {
        self.root_security = root_security;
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
            root_security: self.root_security,
        })
    }
}

/// A broker core, and the PID namespace, file service, job, initial host
/// names and security of the root processes a test creates.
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
    /// The security each root starts with.
    pub root_security: RootSecurity,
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
            self.root_security.clone(),
        )
    }

    /// Returns a broker on this core with this file service, host names and
    /// root security, `pid_namespace` and a new job.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_pid_namespace(&self, pid_namespace: Arc<PidNamespace>) -> Self {
        Self {
            core: Arc::clone(&self.core),
            pid_namespace,
            fs: Arc::clone(&self.fs),
            job: Job::new(None),
            host_names: self.host_names.clone(),
            root_security: self.root_security.clone(),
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
